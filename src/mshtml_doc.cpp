/*
 * MSHTML Document Extensions: IHTMLDocument4/5/7/8, document-level IHTMLDOMNode1..3,
 * IDocumentRange, IDocumentSelector, IEventTarget, IDispatchEx, IHlinkTarget,
 * IOleDocument/IOleDocumentView, IOleContainer, IOleControl, IOleInPlaceObjectWindowless,
 * IOleInPlaceActiveObject, IViewObjectEx, ICustomDoc, IObjectSafety, IServiceProvider,
 * ISupportErrorInfo, IProvideClassInfo2, IMarkupContainer/2.
 */
#include "mshtml_internal.h"
#include "mshtml_text.h"
#include "util/ascii.h"
#include "util/str_conv.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/locked_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#include <climits>
#include <cstdlib>
#include <cstring>
#include <new>
#include <pthread.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tt_mshtml {

#define DOC_GUID(name, l, w1, w2, b0,b1,b2,b3,b4,b5,b6,b7) \
    static constexpr GUID name = { l, w1, w2, { b0,b1,b2,b3,b4,b5,b6,b7 } }

DOC_GUID(IID_IDispatch_dc,                 0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IDispatchEx_dc,               0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
DOC_GUID(IID_IHTMLDocument2_dc,            0x332C4425, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
DOC_GUID(IID_IHTMLDocument3_dc,            0x3050F485, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHTMLDocument4_dc,            0x3050F69A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHTMLDocument5_dc,            0x3050F80C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHTMLDocument7_dc,            0x305104B8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHTMLDocument8_dc,            0x305107D0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHTMLWindow2_dc,              0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
DOC_GUID(IID_IHTMLDOMNode_dc,              0x3050F5DA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHTMLDOMNode2_dc,             0x3050F80B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHTMLDOMNode3_dc,             0x305106E0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IDocumentRange_dc,            0x305104AF, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IDocumentSelector_dc,         0x30510462, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IEventTarget_dc,              0x305104B9, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IDocumentEvent_dc,            0x305104BC, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IHlinkTarget_dc,              0x79EAC9C4, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DOC_GUID(IID_IOleDocument_dc,              0xB722BCC5, 0x4E68, 0x101B, 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70);
DOC_GUID(IID_IOleDocumentView_dc,          0xB722BCC6, 0x4E68, 0x101B, 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70);
DOC_GUID(IID_IOleContainer_dc,             0x0000011B, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IOleControl_dc,               0xB196B288, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
DOC_GUID(IID_IOleWindow_dc,                0x00000114, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IOleInPlaceObject_dc,         0x00000113, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IOleInPlaceObjectWindowless_dc,0x1C2056CC,0x5EF4, 0x101B, 0x8B,0xC8, 0x00,0xAA,0x00,0x3E,0x3B,0x29);
DOC_GUID(IID_IOleInPlaceActiveObject_dc,   0x00000117, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IViewObject_dc,               0x0000010D, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IViewObject2_dc,              0x00000127, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IViewObjectEx_dc,             0x3AF24292, 0x0C96, 0x11CE, 0xA0,0xCF, 0x00,0xAA,0x00,0x60,0x0A,0xB8);
DOC_GUID(IID_ICustomDoc_dc,                0x3050F3F0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IObjectSafety_dc,             0xCB5BDC81, 0x93C1, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DOC_GUID(IID_IServiceProvider_dc,          0x6D5140C1, 0x7436, 0x11CE, 0x80,0x34, 0x00,0xAA,0x00,0x60,0x09,0xFA);
DOC_GUID(IID_ISupportErrorInfo_dc,         0xDF0B3D60, 0x548F, 0x101B, 0x8E,0x65, 0x08,0x00,0x2B,0x2B,0xD1,0x19);
DOC_GUID(IID_IProvideClassInfo_dc,         0xB196B283, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
DOC_GUID(IID_IProvideClassInfo2_dc,        0xA6BC3AC0, 0xDBAA, 0x11CE, 0x9D,0xE3, 0x00,0xAA,0x00,0x4B,0xB8,0x51);
DOC_GUID(IID_IProvideMultipleClassInfo_dc, 0xA7ABA9C1, 0x8983, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DOC_GUID(IID_IOleDocumentSite_dc,          0xB722BCC7, 0x4E68, 0x101B, 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70);
DOC_GUID(IID_ITargetContainer_dc,          0x7847EC01, 0x2BEC, 0x11D0, 0x82,0xB4, 0x00,0xA0,0xC9,0x0C,0x29,0xC5);
DOC_GUID(IID_IActiveScriptSite_dc,         0xDB01A1E3, 0xA42B, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DOC_GUID(IID_IInternetHostSecurityMgr_dc,  0x3AF280B6, 0xCB3F, 0x11D0, 0x89,0x1E, 0x00,0xC0,0x4F,0xB6,0xBF,0xC4);
DOC_GUID(CLSID_HTMLDocument_dc,            0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13);
DOC_GUID(IID_IMarkupContainer_dc,          0x3050F5F9, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IMarkupContainer2_dc,         0x3050F648, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IMarkupPointer_dc,            0x3050F49F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IMarkupPointer2_dc,           0x3050F675, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_IOleCommandTarget_dc,         0xB722BCCB, 0x4E68, 0x101B, 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70);
DOC_GUID(IID_IEnumUnknown_dc,              0x00000100, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOC_GUID(IID_IHTMLNamespaceCollection_dc,  0x3050F6B8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(DIID_DispHTMLNamespaceColl_dc,    0x3050F550, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(DIID_DispHTMLDocument_dc,         0x3050F55F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(DIID_HTMLDocumentEvents2_dc,      0x3050F613, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOC_GUID(IID_TitaniaDomNode_priv_dc,       0x7410D001, 0x5449, 0x4E41, 0x80,0x01, 0xDE,0xAD,0xBE,0xEF,0x00,0x01);
DOC_GUID(SID_SWebBrowserApp_dc,            0x0002DF05, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);

static constexpr HRESULT kDispEUnknown_dc = (HRESULT)0x80020006u;
static constexpr HRESULT kDispEMember_dc  = (HRESULT)0x80020003u;

/* Exact COM interface definitions */
struct IHTMLDocument4_dc : IDispatch {
    virtual HRESULT WINAPI focus() = 0;
    virtual HRESULT WINAPI hasFocus(VARIANT_BOOL *pfFocus) = 0;
    virtual HRESULT WINAPI put_onselectionchange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onselectionchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_namespaces(IDispatch **p) = 0;
    virtual HRESULT WINAPI createDocumentFromUrl(BSTR bstrUrl, BSTR bstrOptions, void **newDoc) = 0;
    virtual HRESULT WINAPI put_media(BSTR v) = 0;
    virtual HRESULT WINAPI get_media(BSTR *p) = 0;
    virtual HRESULT WINAPI createEventObject(VARIANT *pvarEventObject, void **ppEventObj) = 0;
    virtual HRESULT WINAPI fireEvent(BSTR bstrEventName, VARIANT *pvarEventObject, VARIANT_BOOL *pfCancelled) = 0;
    virtual HRESULT WINAPI createRenderStyle(BSTR v, void **ppIHTMLRenderStyle) = 0;
    virtual HRESULT WINAPI put_oncontrolselect(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncontrolselect(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_URLUnencoded(BSTR *p) = 0;
};

struct IHTMLDocument5_dc : IDispatch {
    virtual HRESULT WINAPI put_onmousewheel(VARIANT v) = 0;      virtual HRESULT WINAPI get_onmousewheel(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_doctype(void **p) = 0;
    virtual HRESULT WINAPI get_implementation(void **p) = 0;
    virtual HRESULT WINAPI createAttribute(BSTR bstrattrName, void **ppattribute) = 0;
    virtual HRESULT WINAPI createComment(BSTR bstrdata, void **ppRetNode) = 0;
    virtual HRESULT WINAPI put_onfocusin(VARIANT v) = 0;         virtual HRESULT WINAPI get_onfocusin(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfocusout(VARIANT v) = 0;        virtual HRESULT WINAPI get_onfocusout(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onactivate(VARIANT v) = 0;        virtual HRESULT WINAPI get_onactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondeactivate(VARIANT v) = 0;      virtual HRESULT WINAPI get_ondeactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforeactivate(VARIANT v) = 0;  virtual HRESULT WINAPI get_onbeforeactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforedeactivate(VARIANT v) = 0;virtual HRESULT WINAPI get_onbeforedeactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_compatMode(BSTR *p) = 0;
};

struct IHTMLDocument7_dc : IDispatch {
    virtual HRESULT WINAPI get_defaultView(void **p) = 0;
    virtual HRESULT WINAPI createCDATASection(BSTR text, void **newCDATASectionNode) = 0;
    virtual HRESULT WINAPI getSelection(void **ppIHTMLSelection) = 0;
    virtual HRESULT WINAPI getElementsByTagNameNS(VARIANT *pvarNS, BSTR bstrLocalName, void **pelColl) = 0;
    virtual HRESULT WINAPI createElementNS(VARIANT *pvarNS, BSTR bstrTag, void **newElem) = 0;
    virtual HRESULT WINAPI createAttributeNS(VARIANT *pvarNS, BSTR bstrAttrName, void **ppAttribute) = 0;
    virtual HRESULT WINAPI put_onmsthumbnailclick(VARIANT v) = 0; virtual HRESULT WINAPI get_onmsthumbnailclick(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_characterSet(BSTR *p) = 0;
    virtual HRESULT WINAPI createElement(BSTR bstrTag, void **newElem) = 0;
    virtual HRESULT WINAPI createAttribute(BSTR bstrAttrName, void **ppAttribute) = 0;
    virtual HRESULT WINAPI getElementsByClassName(BSTR v, void **pel) = 0;
    virtual HRESULT WINAPI createProcessingInstruction(BSTR bstrTarget, BSTR bstrData, void **newPI) = 0;
    virtual HRESULT WINAPI adoptNode(void *pNodeSource, void **ppNodeDest) = 0;
    virtual HRESULT WINAPI put_onmssitemodejumplistitemremoved(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmssitemodejumplistitemremoved(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_all(void **p) = 0;
    virtual HRESULT WINAPI get_inputEncoding(BSTR *p) = 0;
    virtual HRESULT WINAPI get_xmlEncoding(BSTR *p) = 0;
    virtual HRESULT WINAPI put_xmlStandalone(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_xmlStandalone(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_xmlVersion(BSTR v) = 0;            virtual HRESULT WINAPI get_xmlVersion(BSTR *p) = 0;
    virtual HRESULT WINAPI hasAttributes(VARIANT_BOOL *pfHasAttributes) = 0;
    virtual HRESULT WINAPI put_onabort(VARIANT) = 0;          virtual HRESULT WINAPI get_onabort(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onblur(VARIANT) = 0;           virtual HRESULT WINAPI get_onblur(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncanplay(VARIANT) = 0;        virtual HRESULT WINAPI get_oncanplay(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncanplaythrough(VARIANT) = 0; virtual HRESULT WINAPI get_oncanplaythrough(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onchange(VARIANT) = 0;         virtual HRESULT WINAPI get_onchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondrag(VARIANT) = 0;           virtual HRESULT WINAPI get_ondrag(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragend(VARIANT) = 0;        virtual HRESULT WINAPI get_ondragend(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragenter(VARIANT) = 0;      virtual HRESULT WINAPI get_ondragenter(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragleave(VARIANT) = 0;      virtual HRESULT WINAPI get_ondragleave(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragover(VARIANT) = 0;       virtual HRESULT WINAPI get_ondragover(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondrop(VARIANT) = 0;           virtual HRESULT WINAPI get_ondrop(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondurationchange(VARIANT) = 0; virtual HRESULT WINAPI get_ondurationchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onemptied(VARIANT) = 0;        virtual HRESULT WINAPI get_onemptied(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onended(VARIANT) = 0;          virtual HRESULT WINAPI get_onended(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT) = 0;          virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfocus(VARIANT) = 0;          virtual HRESULT WINAPI get_onfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oninput(VARIANT) = 0;          virtual HRESULT WINAPI get_oninput(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT) = 0;           virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onloadeddata(VARIANT) = 0;     virtual HRESULT WINAPI get_onloadeddata(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onloadedmetadata(VARIANT) = 0; virtual HRESULT WINAPI get_onloadedmetadata(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onloadstart(VARIANT) = 0;      virtual HRESULT WINAPI get_onloadstart(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onpause(VARIANT) = 0;          virtual HRESULT WINAPI get_onpause(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onplay(VARIANT) = 0;           virtual HRESULT WINAPI get_onplay(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onplaying(VARIANT) = 0;        virtual HRESULT WINAPI get_onplaying(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onprogress(VARIANT) = 0;       virtual HRESULT WINAPI get_onprogress(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onratechange(VARIANT) = 0;     virtual HRESULT WINAPI get_onratechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onreset(VARIANT) = 0;          virtual HRESULT WINAPI get_onreset(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onscroll(VARIANT) = 0;         virtual HRESULT WINAPI get_onscroll(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onseeked(VARIANT) = 0;         virtual HRESULT WINAPI get_onseeked(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onseeking(VARIANT) = 0;        virtual HRESULT WINAPI get_onseeking(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onselect(VARIANT) = 0;         virtual HRESULT WINAPI get_onselect(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onstalled(VARIANT) = 0;        virtual HRESULT WINAPI get_onstalled(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onsubmit(VARIANT) = 0;         virtual HRESULT WINAPI get_onsubmit(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onsuspend(VARIANT) = 0;        virtual HRESULT WINAPI get_onsuspend(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ontimeupdate(VARIANT) = 0;     virtual HRESULT WINAPI get_ontimeupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onvolumechange(VARIANT) = 0;   virtual HRESULT WINAPI get_onvolumechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onwaiting(VARIANT) = 0;        virtual HRESULT WINAPI get_onwaiting(VARIANT *p) = 0;
    virtual HRESULT WINAPI normalize() = 0;
    virtual HRESULT WINAPI importNode(void *pNodeSource, VARIANT_BOOL fDeep, void **ppNodeDest) = 0;
    virtual HRESULT WINAPI get_parentWindow(void **p) = 0;
    virtual HRESULT WINAPI putref_body(void *v) = 0;
    virtual HRESULT WINAPI get_body(void **p) = 0;
    virtual HRESULT WINAPI get_head(void **p) = 0;
};

struct IWindowForBindingUI_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(const GUID *rguidReason, HWND *phwnd) = 0;
};
static constexpr GUID IID_IWindowForBindingUI_dc = { 0x79EAC9D5, 0xBAFA, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

struct IHTMLEditServices_dc : tt::IUnknown {
    virtual HRESULT WINAPI AddDesigner(void *pIDesigner) = 0;
    virtual HRESULT WINAPI RemoveDesigner(void *pIDesigner) = 0;
    virtual HRESULT WINAPI GetSelectionServices(void *pIContainer, void **ppSelSvc) = 0;
    virtual HRESULT WINAPI MoveToSelectionAnchor(void *pIStartAnchor) = 0;
    virtual HRESULT WINAPI MoveToSelectionEnd(void *pIEndAnchor) = 0;
    virtual HRESULT WINAPI SelectRange(void *pStart, void *pEnd, DWORD eType) = 0;
};
static constexpr GUID SID_SContainerDispatch_dc = { 0xB722BE00, 0x4E68, 0x101B, { 0xA2,0xBC,0x00,0xAA,0x00,0x40,0x47,0x70 } };
static constexpr GUID SID_SHTMLEditServices_dc  = { 0x3050F7F9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static constexpr GUID IID_IHTMLEditServices_dc  = { 0x3050F663, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

struct IHTMLDocument8_dc : IDispatch {
    virtual HRESULT WINAPI put_onmscontentzoom(VARIANT) = 0;     virtual HRESULT WINAPI get_onmscontentzoom(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmspointerdown(VARIANT) = 0;     virtual HRESULT WINAPI get_onmspointerdown(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmspointermove(VARIANT) = 0;     virtual HRESULT WINAPI get_onmspointermove(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmspointerup(VARIANT) = 0;       virtual HRESULT WINAPI get_onmspointerup(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmspointerover(VARIANT) = 0;     virtual HRESULT WINAPI get_onmspointerover(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmspointerout(VARIANT) = 0;      virtual HRESULT WINAPI get_onmspointerout(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmspointercancel(VARIANT) = 0;   virtual HRESULT WINAPI get_onmspointercancel(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmspointerhover(VARIANT) = 0;    virtual HRESULT WINAPI get_onmspointerhover(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmsgesturestart(VARIANT) = 0;    virtual HRESULT WINAPI get_onmsgesturestart(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmsgesturechange(VARIANT) = 0;   virtual HRESULT WINAPI get_onmsgesturechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmsgestureend(VARIANT) = 0;      virtual HRESULT WINAPI get_onmsgestureend(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmsgesturehold(VARIANT) = 0;     virtual HRESULT WINAPI get_onmsgesturehold(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmsgesturetap(VARIANT) = 0;      virtual HRESULT WINAPI get_onmsgesturetap(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmsgesturedoubletap(VARIANT) = 0;virtual HRESULT WINAPI get_onmsgesturedoubletap(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmsinertiastart(VARIANT) = 0;    virtual HRESULT WINAPI get_onmsinertiastart(VARIANT *p) = 0;
    virtual HRESULT WINAPI elementsFromPoint(float x, float y, void **elementsHit) = 0;
    virtual HRESULT WINAPI elementsFromRect(float left, float top, float width, float height, void **elementsHit) = 0;
    virtual HRESULT WINAPI put_onmsmanipulationstatechanged(VARIANT) = 0;
    virtual HRESULT WINAPI get_onmsmanipulationstatechanged(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_msCapsLockWarningOff(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_msCapsLockWarningOff(VARIANT_BOOL *p) = 0;
};

struct IDocumentRange_dc : IDispatch {
    virtual HRESULT WINAPI createRange(void **ppIHTMLDOMRange) = 0;
};

struct IDocumentSelector_dc : IDispatch {
    virtual HRESULT WINAPI querySelector(BSTR v, void **pel) = 0;
    virtual HRESULT WINAPI querySelectorAll(BSTR v, void **pel) = 0;
};

struct IEventTarget_dc : IDispatch {
    virtual HRESULT WINAPI addEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) = 0;
    virtual HRESULT WINAPI removeEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) = 0;
    virtual HRESULT WINAPI dispatchEvent(void *evt, VARIANT_BOOL *pfResult) = 0;
};

struct IDocumentEvent_dc : IDispatch {
    virtual HRESULT WINAPI createEvent(BSTR eventType, void **ppEvent) = 0;
};

struct IDispatchEx_dc : IDispatch {
    virtual HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) = 0;
    virtual HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                    VARIANT *pvarRes, EXCEPINFO *pei, void *pspCaller) = 0;
    virtual HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) = 0;
    virtual HRESULT WINAPI DeleteMemberByDispID(DISPID id) = 0;
    virtual HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) = 0;
    virtual HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) = 0;
    virtual HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) = 0;
};

struct IHTMLDOMNode_dc : IDispatch {
    virtual HRESULT WINAPI get_nodeType(LONG *p) = 0;
    virtual HRESULT WINAPI get_parentNode(void **p) = 0;
    virtual HRESULT WINAPI hasChildNodes(VARIANT_BOOL *fChildren) = 0;
    virtual HRESULT WINAPI get_childNodes(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_attributes(IDispatch **p) = 0;
    virtual HRESULT WINAPI insertBefore(void *newChild, VARIANT refChild, void **node) = 0;
    virtual HRESULT WINAPI removeChild(void *oldChild, void **node) = 0;
    virtual HRESULT WINAPI replaceChild(void *newChild, void *oldChild, void **node) = 0;
    virtual HRESULT WINAPI cloneNode(VARIANT_BOOL fDeep, void **clonedNode) = 0;
    virtual HRESULT WINAPI removeNode(VARIANT_BOOL fDeep, void **removed) = 0;
    virtual HRESULT WINAPI swapNode(void *otherNode, void **swappedNode) = 0;
    virtual HRESULT WINAPI replaceNode(void *replacement, void **replaced) = 0;
    virtual HRESULT WINAPI appendChild(void *newChild, void **node) = 0;
    virtual HRESULT WINAPI get_nodeName(BSTR *p) = 0;
    virtual HRESULT WINAPI put_nodeValue(VARIANT v) = 0;
    virtual HRESULT WINAPI get_nodeValue(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_firstChild(void **p) = 0;
    virtual HRESULT WINAPI get_lastChild(void **p) = 0;
    virtual HRESULT WINAPI get_previousSibling(void **p) = 0;
    virtual HRESULT WINAPI get_nextSibling(void **p) = 0;
};

struct IHTMLDOMNode2_dc : IDispatch {
    virtual HRESULT WINAPI get_ownerDocument(IDispatch **p) = 0;
};

struct IHTMLDOMNode3_dc : IDispatch {
    virtual HRESULT WINAPI put_prefix(VARIANT v) = 0;
    virtual HRESULT WINAPI get_prefix(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_localName(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_namespaceURI(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_textContent(VARIANT v) = 0;
    virtual HRESULT WINAPI get_textContent(VARIANT *p) = 0;
    virtual HRESULT WINAPI isEqualNode(void *otherNode, VARIANT_BOOL *isEqual) = 0;
    virtual HRESULT WINAPI lookupNamespaceURI(VARIANT *pvarPrefix, VARIANT *pvarNamespaceURI) = 0;
    virtual HRESULT WINAPI lookupPrefix(VARIANT *pvarNamespaceURI, VARIANT *pvarPrefix) = 0;
    virtual HRESULT WINAPI isDefaultNamespace(VARIANT *pvarNamespace, VARIANT_BOOL *pfDefaultNamespace) = 0;
    virtual HRESULT WINAPI appendChild(void *newChild, void **node) = 0;
    virtual HRESULT WINAPI insertBefore(void *newChild, VARIANT refChild, void **node) = 0;
    virtual HRESULT WINAPI removeChild(void *oldChild, void **node) = 0;
    virtual HRESULT WINAPI replaceChild(void *newChild, void *oldChild, void **node) = 0;
    virtual HRESULT WINAPI isSameNode(void *otherNode, VARIANT_BOOL *isSame) = 0;
    virtual HRESULT WINAPI compareDocumentPosition(void *otherNode, USHORT *flags) = 0;
    virtual HRESULT WINAPI isSupported(BSTR feature, VARIANT version, VARIANT_BOOL *pfisSupported) = 0;
};

struct IHlinkTarget_dc : tt::IUnknown {
    virtual HRESULT WINAPI SetBrowseContext(tt::IUnknown *pihlbc) = 0;
    virtual HRESULT WINAPI GetBrowseContext(tt::IUnknown **ppihlbc) = 0;
    virtual HRESULT WINAPI Navigate(DWORD grfHLNF, const WCHAR *pwzJumpLocation) = 0;
    virtual HRESULT WINAPI GetMoniker(const WCHAR *pwzLocation, DWORD dwAssign, tt::IUnknown **ppimkLocation) = 0;
    virtual HRESULT WINAPI GetFriendlyName(const WCHAR *pwzLocation, WCHAR **ppwzFriendlyName) = 0;
};

struct RECT_dc { LONG left, top, right, bottom; };
struct SIZE_dc { LONG cx, cy; };
struct POINT_dc { LONG x, y; };

struct IOleDocumentView_dc : tt::IUnknown {
    virtual HRESULT WINAPI SetInPlaceSite(tt::IUnknown *pIPSite) = 0;
    virtual HRESULT WINAPI GetInPlaceSite(tt::IUnknown **ppIPSite) = 0;
    virtual HRESULT WINAPI GetDocument(tt::IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI SetRect(RECT_dc *prcView) = 0;
    virtual HRESULT WINAPI GetRect(RECT_dc *prcView) = 0;
    virtual HRESULT WINAPI SetRectComplex(RECT_dc *prcView, RECT_dc *prcHScroll, RECT_dc *prcVScroll, RECT_dc *prcSizeBox) = 0;
    virtual HRESULT WINAPI Show(BOOL fShow) = 0;
    virtual HRESULT WINAPI UIActivate(BOOL fUIActivate) = 0;
    virtual HRESULT WINAPI Open() = 0;
    virtual HRESULT WINAPI CloseView(DWORD dwReserved) = 0;
    virtual HRESULT WINAPI SaveViewState(tt::IUnknown *pstm) = 0;
    virtual HRESULT WINAPI ApplyViewState(tt::IUnknown *pstm) = 0;
    virtual HRESULT WINAPI Clone(tt::IUnknown *pIPSiteNew, IOleDocumentView_dc **ppViewNew) = 0;
};

struct IOleDocument_dc : tt::IUnknown {
    virtual HRESULT WINAPI CreateView(tt::IUnknown *pIPSite, tt::IUnknown *pstm, DWORD dwReserved, IOleDocumentView_dc **ppView) = 0;
    virtual HRESULT WINAPI GetDocMiscStatus(DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI EnumViews(void **ppEnum, IOleDocumentView_dc **ppView) = 0;
};

struct IEnumUnknown_dc : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, tt::IUnknown **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumUnknown_dc **ppenum) = 0;
};

struct IOleContainer_dc : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(void *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppmkOut) = 0;
    virtual HRESULT WINAPI EnumObjects(DWORD grfFlags, IEnumUnknown_dc **ppenum) = 0;
    virtual HRESULT WINAPI LockContainer(BOOL fLock) = 0;
};

struct CONTROLINFO_dc { ULONG cb; HANDLE hAccel; USHORT cAccel; DWORD dwFlags; };
struct IOleControl_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetControlInfo(CONTROLINFO_dc *pCI) = 0;
    virtual HRESULT WINAPI OnMnemonic(void *pMsg) = 0;
    virtual HRESULT WINAPI OnAmbientPropertyChange(DISPID dispID) = 0;
    virtual HRESULT WINAPI FreezeEvents(BOOL bFreeze) = 0;
};

struct IOleInPlaceObjectWindowless_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
    virtual HRESULT WINAPI InPlaceDeactivate() = 0;
    virtual HRESULT WINAPI UIDeactivate() = 0;
    virtual HRESULT WINAPI SetObjectRects(const RECT_dc *lprcPosRect, const RECT_dc *lprcClipRect) = 0;
    virtual HRESULT WINAPI ReactivateAndUndo() = 0;
    virtual HRESULT WINAPI OnWindowMessage(UINT msg, WPARAM wParam, LPARAM lParam, LRESULT *plResult) = 0;
    virtual HRESULT WINAPI GetDropTarget(void **ppDropTarget) = 0;
};

struct IOleInPlaceActiveObject_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(void *lpmsg) = 0;
    virtual HRESULT WINAPI OnFrameWindowActivate(BOOL fActivate) = 0;
    virtual HRESULT WINAPI OnDocWindowActivate(BOOL fActivate) = 0;
    virtual HRESULT WINAPI ResizeBorder(const RECT_dc *prcBorder, void *pUIWindow, BOOL fFrameWindow) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL fEnable) = 0;
};

struct IViewObjectEx_dc : tt::IUnknown {
    virtual HRESULT WINAPI Draw(DWORD, LONG, void *, void *, HANDLE, HANDLE, const RECT_dc *, const RECT_dc *, void *, ULONG_PTR) = 0;
    virtual HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HANDLE, void **) = 0;
    virtual HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *pdwFreeze) = 0;
    virtual HRESULT WINAPI Unfreeze(DWORD) = 0;
    virtual HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, tt::IUnknown *pAdvSink) = 0;
    virtual HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, tt::IUnknown **ppAdvSink) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, LONG lindex, void *ptd, SIZE_dc *lpsizel) = 0;
    virtual HRESULT WINAPI GetRect(DWORD dwAspect, RECT_dc *pRect) = 0;
    virtual HRESULT WINAPI GetViewStatus(DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI QueryHitPoint(DWORD, const RECT_dc *, POINT_dc, LONG, DWORD *pHit) = 0;
    virtual HRESULT WINAPI QueryHitRect(DWORD, const RECT_dc *, const RECT_dc *, LONG, DWORD *pHit) = 0;
    virtual HRESULT WINAPI GetNaturalExtent(DWORD, LONG, void *, HANDLE, void *, SIZE_dc *pSizel) = 0;
};

struct IAdviseSink_dc : tt::IUnknown {
    virtual void WINAPI OnDataChange(void *, void *) = 0;
    virtual void WINAPI OnViewChange(DWORD dwAspect, LONG lindex) = 0;
};

struct ICustomDoc_dc : tt::IUnknown {
    virtual HRESULT WINAPI SetUIHandler(tt::IUnknown *pUIHandler) = 0;
};

struct IObjectSafety_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *pdwSupported, DWORD *pdwEnabled) = 0;
    virtual HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD dwOptionSetMask, DWORD dwEnabledOptions) = 0;
};

struct IServiceProvider_dc : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct ISupportErrorInfo_dc : tt::IUnknown {
    virtual HRESULT WINAPI InterfaceSupportsErrorInfo(const GUID &riid) = 0;
};

struct IProvideClassInfo2_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) = 0;
    virtual HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) = 0;
};

struct IProvideMultipleClassInfo_dc : IProvideClassInfo2_dc {
    virtual HRESULT WINAPI GetMultiTypeInfoCount(ULONG *pcti) = 0;
    virtual HRESULT WINAPI GetInfoOfIndex(ULONG iti, DWORD dwFlags, ITypeInfo **pptiCoClass,
                                          DWORD *pdwTIFlags, ULONG *pcdispidReserved,
                                          GUID *piidPrimary, GUID *piidSource) = 0;
};

struct IOleDocumentSite_dc : tt::IUnknown {
    virtual HRESULT WINAPI ActivateMe(IOleDocumentView_dc *pViewToActivate) = 0;
};

struct ITargetContainer_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetFrameUrl(WCHAR **ppszFrameSrc) = 0;
    virtual HRESULT WINAPI GetFramesContainer(IOleContainer_dc **ppContainer) = 0;
};

struct IActiveScriptSite_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetLCID(LCID *plcid) = 0;
    virtual HRESULT WINAPI GetItemInfo(const WCHAR *pstrName, DWORD dwReturnMask, tt::IUnknown **ppiunkItem, ITypeInfo **ppti) = 0;
    virtual HRESULT WINAPI GetDocVersionString(BSTR *pbstrVersion) = 0;
    virtual HRESULT WINAPI OnScriptTerminate(const VARIANT *pvarResult, const EXCEPINFO *pexcepinfo) = 0;
    virtual HRESULT WINAPI OnStateChange(DWORD ssScriptState) = 0;
    virtual HRESULT WINAPI OnScriptError(tt::IUnknown *pscripterror) = 0;
    virtual HRESULT WINAPI OnEnterScript() = 0;
    virtual HRESULT WINAPI OnLeaveScript() = 0;
};

struct IInternetHostSecurityManager_dc : tt::IUnknown {
    virtual HRESULT WINAPI GetSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, DWORD_PTR dwReserved) = 0;
    virtual HRESULT WINAPI ProcessUrlAction(DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy, BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI QueryCustomPolicy(const GUID &guidKey, BYTE **ppPolicy, DWORD *pcbPolicy, BYTE *pContext, DWORD cbContext, DWORD dwReserved) = 0;
};

struct IHTMLElementCol_min_dc : IDispatch {
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI put_length(LONG v) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(VARIANT name, VARIANT index, IDispatch **pdisp) = 0;
};
struct IMarkupContainer2_dc : tt::IUnknown {
    virtual HRESULT WINAPI OwningDoc(void **ppDoc) = 0;
    virtual HRESULT WINAPI CreateChangeLog(tt::IUnknown *, void **ppLog, BOOL, BOOL) = 0;
    virtual HRESULT WINAPI RegisterForDirtyRange(tt::IUnknown *, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI UnRegisterForDirtyRange(DWORD) = 0;
    virtual HRESULT WINAPI GetAndClearDirtyRange(DWORD, void *, void *) = 0;
    virtual LONG    WINAPI GetVersionNumber() = 0;
    virtual HRESULT WINAPI GetMasterElement(void **ppElem) = 0;
};

struct IHTMLNamespaceCollection_dc : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI item(VARIANT index, IDispatch **ppNamespace) = 0;
    virtual HRESULT WINAPI add(BSTR bstrNamespace, BSTR bstrUrn, VARIANT implementationUrl, IDispatch **ppNamespace) = 0;
};

class HtmlNamespaceCollectionObj final : public IHTMLNamespaceCollection_dc {
    LONG refs_ = 1;
    struct DispExSub final : IDispatchEx_dc {
        HtmlNamespaceCollectionObj *o_;
        explicit DispExSub(HtmlNamespaceCollectionObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR nm, DWORD, DISPID *pid) override { if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER; *pid = -1; WCHAR *w = nm; static const GUID kN = {}; return nm ? o_->GetIDsOfNames(kN, &w, 1, 0, pid) : kDispEUnknown_dc; }
        HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, void *) override { static const GUID kN = {}; return o_->Invoke(id, kN, l, f, dp, vr, ei, nullptr); }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER; *p = nullptr; return kDispEMember_dc; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (!p || !tt_mem_writable(p, sizeof(DISPID))) return E_POINTER; *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    };
    DispExSub dispex_;
public:
    HtmlNamespaceCollectionObj() : dispex_(this) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_dc || giid == IID_IHTMLNamespaceCollection_dc) {
            AddRef(); *ppv = static_cast<IHTMLNamespaceCollection_dc *>(this); return S_OK;
        }
        if (giid == IID_IDispatchEx_dc) {
            AddRef(); *ppv = static_cast<IDispatchEx_dc *>(&dispex_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(r == 0, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER;
        *t = nullptr;
        if (i != 0) return (HRESULT)0x8002000Bu /* DISP_E_BADINDEX */;
        return tt_mshtml_create_disp_typeinfo(DIID_DispHTMLNamespaceColl_dc, t);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown_dc; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 /* DISPID_VALUE */ && (flags & 2) && res) {
            BSTR b = nullptr;
            HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        return kDispEMember_dc;
    }
    HRESULT WINAPI get_length(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI item(VARIANT, IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_INVALIDARG; }
    HRESULT WINAPI add(BSTR, BSTR, VARIANT, IDispatch **p) override { if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr; return E_NOTIMPL; }
};

/* Empty IEnumUnknown for IOleContainer::EnumObjects */
class EmptyEnumUnknown final : public IEnumUnknown_dc {
    LONG refs_ = 1;
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IEnumUnknown_dc) { AddRef(); *ppv = static_cast<IEnumUnknown_dc *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(r == 0, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, tt::IUnknown **rgelt, ULONG *fetched) override
    {
        if (fetched) { if (!tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER; *fetched = 0; }
        if (celt > 0 && (!rgelt || !tt_probe_write_array(rgelt, celt, sizeof(void *)))) return E_POINTER;
        return (celt == 0) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override { return (celt == 0) ? S_OK : S_FALSE; }
    HRESULT WINAPI Reset() override { return S_OK; }
    HRESULT WINAPI Clone(IEnumUnknown_dc **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = new (std::nothrow) EmptyEnumUnknown();
        return *pp ? S_OK : E_OUTOFMEMORY;
    }
};

static inline bool read_bstr_dc(BSTR b, std::u16string &out)
{
    out.clear();
    if (!b) return true;
    return tt_read_guest_wstr(reinterpret_cast<const WCHAR *>(b), out, 4u * 1024u * 1024u);
}

static inline HRESULT var_null_dc(VARIANT *p)
{
    if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
    p->vt = VT_NULL;
    return S_OK;
}

static inline void safe_guest_release_dc(tt::IUnknown *u)
{
    if (u && !tt_unwind_ending && tt_probe_com_iface(u, 3, true)) { tt::AppCall app; u->Release(); }
}

struct UnwindHostPinDc {
    IMshtmlDocumentHost *h_;
    tt::UnwindUndo undo_;
    static void drop(void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); }
    __attribute__((always_inline)) explicit UnwindHostPinDc(IMshtmlDocumentHost *h)
        : h_(h), undo_(nullptr, drop, /*at_end=*/false)
    {
        if (h_) { h_->host_addref_inner(); undo_.held(h_); }
    }
    __attribute__((always_inline)) ~UnwindHostPinDc()
    {
        undo_.back();
        undo_.end();
        if (h_) h_->host_release_inner();
    }
    UnwindHostPinDc(const UnwindHostPinDc &) = delete;
    UnwindHostPinDc &operator=(const UnwindHostPinDc &) = delete;
};

template <class T>
struct DocPreallocAlloc {
    using value_type = T;
    void *mem;
    explicit DocPreallocAlloc(void *m) noexcept : mem(m) {}
    template <class U> DocPreallocAlloc(const DocPreallocAlloc<U> &o) noexcept : mem(o.mem) {}
    T *allocate(size_t) noexcept
    {
        static_assert(sizeof(T) <= 64 && alignof(T) <= alignof(max_align_t), "control block exceeds 64B");
        void *p = mem;
        mem = nullptr;
        return static_cast<T *>(p);
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const DocPreallocAlloc<U> &) const noexcept { return true; }
    template <class U> bool operator!=(const DocPreallocAlloc<U> &) const noexcept { return false; }
};

static std::shared_ptr<tt::IUnknown> wrap_guest_unk(tt::IUnknown *u)
{
    if (!u || !tt_probe_com_slots(u, {})) return {};
    void *cb = malloc(64);
    if (!cb) return {};
    tt::UnwindUndo cb_u(cb, free);
    { tt::AppCall app; u->AddRef(); }
    cb_u.end();
    return std::shared_ptr<tt::IUnknown>(u, [](tt::IUnknown *p) {
        safe_guest_release_dc(p);
    }, DocPreallocAlloc<char>(cb));
}

template <typename T>
static void dc_drop_sp_box(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *sp = static_cast<std::shared_ptr<T> *>(p);
    std::shared_ptr<T> local(std::move(*sp));
    delete sp;
}

template <typename T>
static void dc_drop_vec_box(void *p)
{
    auto *v = static_cast<std::vector<T> *>(p);
    if (!v || tt_unwind_ending) return;
    if (!v->empty()) {
        tt::UnwindUndo retry(v, dc_drop_vec_box<T>, false, true);
        while (!v->empty()) {
            T cur(std::move(v->back()));
            v->pop_back();
        }
        retry.end();
    }
    delete v;
}

static HRESULT addref_guest_sp_dc(std::shared_ptr<tt::IUnknown> &&sp, tt::IUnknown **out)
{
    auto *kh = new (std::nothrow) std::shared_ptr<tt::IUnknown>(std::move(sp));
    if (!kh) return E_OUTOFMEMORY;
    tt::UnwindUndo kh_u(kh, dc_drop_sp_box<tt::IUnknown>);
    tt::IUnknown *raw = kh->get();
    { tt::AppCall app; raw->AddRef(); }
    bool ok = tt_probe_poke_copy(out, &raw, sizeof(raw));
    if (!ok) {
        safe_guest_release_dc(raw);
        kh_u.end();
        dc_drop_sp_box<tt::IUnknown>(kh);
        return E_POINTER;
    }
    kh_u.end();
    dc_drop_sp_box<tt::IUnknown>(kh);
    return S_OK;
}

/* ================================================================== DocExtensionsImpl */

static inline bool doc_u16_key_bytes(const std::u16string &s, size_t *out) noexcept
{
    size_t chars = 0;
    return tt::checked_add(s.size(), (size_t)1u, &chars) &&
           tt::checked_mul(chars, sizeof(char16_t), out);
}

class DocExtensionsImpl final : public IDocExtensions {
public:
    IMshtmlDocumentHost *host_;
    std::shared_ptr<DomTree> tree_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;

    std::u16string media_;
    std::u16string xml_version_ = u"1.0";
    bool xml_standalone_ = false;
    bool caps_warn_off_ = false;
    bool has_focus_ = false;
    DWORD safety_opts_ = 0;
    RECT_dc view_rect_ = { 0, 0, 0, 0 };
    DWORD view_adv_aspects_ = 0;
    DWORD view_adv_flags_ = 0;
    std::shared_ptr<tt::IUnknown> view_adv_sink_;
    std::shared_ptr<tt::IUnknown> inplace_site_;
    std::shared_ptr<tt::IUnknown> browse_ctx_;
    std::shared_ptr<tt::IUnknown> ui_handler_;
    HWND doc_hwnd_ = nullptr;
    bool in_place_active_ = false;
    std::vector<std::u16string> named_dispids_;
    std::unordered_map<std::u16string, size_t> named_dispid_idx_;
    struct DocExpando {
        DISPID id = 0;
        std::u16string name;
        std::u16string lower_name;
        std::shared_ptr<VariantBox> val;
        bool deleted = false;
    };
    std::vector<DocExpando> doc_expandos_;
    std::unordered_map<std::u16string, size_t> doc_expando_idx_;
    std::unordered_map<std::u16string, size_t> doc_expando_ci_idx_;
    DISPID next_doc_expando_id_ = kDocExpandoBase;
    size_t doc_expando_deleted_ = 0;
    size_t doc_expando_ci_dups_ = 0;
    bool doc_expandos_compacted_ = false;
    static constexpr DISPID kDocExpandoBase = 0x20000;

    int find_doc_expando_id_locked(DISPID id) const
    {
        if (id < kDocExpandoBase || doc_expandos_.empty()) return -1;
        if (!doc_expandos_compacted_) {
            size_t idx = (size_t)(id - kDocExpandoBase);
            if (idx < doc_expandos_.size() && !doc_expandos_[idx].deleted && doc_expandos_[idx].id == id)
                return (int)idx;
            return -1;
        }
        size_t lo = 0, hi = doc_expandos_.size();
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (doc_expandos_[mid].id < id) lo = mid + 1;
            else hi = mid;
        }
        if (lo < doc_expandos_.size() && !doc_expandos_[lo].deleted && doc_expandos_[lo].id == id)
            return (int)lo;
        return -1;
    }

    int find_doc_expando_name_locked(const std::u16string &s, const std::u16string &lower, bool ci) const
    {
        if (!ci) {
            auto it = doc_expando_idx_.find(s);
            if (it != doc_expando_idx_.end() && it->second < doc_expandos_.size() && !doc_expandos_[it->second].deleted)
                return (int)it->second;
            return -1;
        }
        auto cit = doc_expando_ci_idx_.find(lower);
        if (cit != doc_expando_ci_idx_.end() && cit->second < doc_expandos_.size() && !doc_expandos_[cit->second].deleted)
            return (int)cit->second;
        return -1;
    }

    void maybe_compact_doc_expandos_locked()
    {
        if (doc_expando_deleted_ < 32 || doc_expando_deleted_ * 2 < doc_expandos_.size()) return;
        size_t w = 0;
        for (size_t i = 0; i < doc_expandos_.size(); i++) {
            if (doc_expandos_[i].deleted) continue;
            if (w != i) {
                doc_expandos_[w] = std::move(doc_expandos_[i]);
                auto it = doc_expando_idx_.find(doc_expandos_[w].name);
                if (it != doc_expando_idx_.end()) it->second = w;
                auto cit = doc_expando_ci_idx_.find(doc_expandos_[w].lower_name);
                if (cit != doc_expando_ci_idx_.end() && cit->second == i) cit->second = w;
            }
            w++;
        }
        if (w == 0) {
            std::vector<DocExpando>().swap(doc_expandos_);
        } else {
            doc_expandos_.resize(w);
            size_t shrink_bytes = 0;
            if (doc_expandos_.capacity() > 64 && doc_expandos_.capacity() > w * 4 &&
                tt::checked_mul(w, sizeof(DocExpando), &shrink_bytes) && tt::try_alloc_probe(shrink_bytes))
                doc_expandos_.shrink_to_fit();
        }
        doc_expando_deleted_ = 0;
        doc_expandos_compacted_ = true;
    }

    void delete_doc_expando_at_locked(size_t idx, std::shared_ptr<VariantBox> &dropped)
    {
        if (idx >= doc_expandos_.size() || doc_expandos_[idx].deleted) return;
        dropped = std::move(doc_expandos_[idx].val);
        doc_expandos_[idx].deleted = true;
        doc_expando_deleted_++;
        doc_expando_idx_.erase(doc_expandos_[idx].name);
        auto cit = doc_expando_ci_idx_.find(doc_expandos_[idx].lower_name);
        if (cit != doc_expando_ci_idx_.end()) {
            if (cit->second == idx) {
                if (doc_expando_ci_dups_ == 0) {
                    doc_expando_ci_idx_.erase(cit);
                } else {
                    size_t repl = SIZE_MAX;
                    for (size_t j = idx + 1; j < doc_expandos_.size(); j++) {
                        if (!doc_expandos_[j].deleted && doc_expandos_[j].lower_name == doc_expandos_[idx].lower_name) {
                            repl = j;
                            break;
                        }
                    }
                    if (repl != SIZE_MAX) {
                        cit->second = repl;
                        doc_expando_ci_dups_--;
                    } else {
                        doc_expando_ci_idx_.erase(cit);
                    }
                }
            } else if (doc_expando_ci_dups_ > 0) {
                doc_expando_ci_dups_--;
            }
        }
        maybe_compact_doc_expandos_locked();
    }

    HRESULT ensure_doc_expando_locked(const std::u16string &s, const std::u16string &lower, DISPID *out_id)
    {
        auto it = doc_expando_idx_.find(s);
        if (it != doc_expando_idx_.end() && it->second < doc_expandos_.size() && !doc_expandos_[it->second].deleted) {
            *out_id = doc_expandos_[it->second].id;
            return S_OK;
        }
        if (next_doc_expando_id_ == INT_MAX) return E_OUTOFMEMORY;
        size_t kb = 0;
        if (!doc_u16_key_bytes(s, &kb)) return E_OUTOFMEMORY;
        bool need_ci = (doc_expando_ci_idx_.find(lower) == doc_expando_ci_idx_.end());
        size_t b1 = 0, b2 = 0, str_b = 0, total = 0;
        if (!tt::try_vec_grow(doc_expandos_, doc_expandos_.size() + 1) ||
            !tt::hash_insert_probe_bytes(doc_expando_idx_, &b1, kb) ||
            (need_ci && !tt::hash_insert_probe_bytes(doc_expando_ci_idx_, &b2, kb)) ||
            !tt::checked_mul(kb, (size_t)2u, &str_b) ||
            !tt::checked_add(b1, b2, &total) ||
            !tt::checked_add(total, str_b, &total) ||
            !tt::try_alloc_probe(total))
            return E_OUTOFMEMORY;
        DISPID did = next_doc_expando_id_++;
        size_t idx = doc_expandos_.size();
        doc_expandos_.push_back(DocExpando{ did, s, lower, nullptr, false });
        doc_expando_idx_.emplace(s, idx);
        if (need_ci) doc_expando_ci_idx_.emplace(lower, idx);
        else doc_expando_ci_dups_++;
        *out_id = did;
        return S_OK;
    }

    #define DOC_IUNK_DELEGATE \
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return e_->host_->host_qi_doc(r, p); } \
        ULONG WINAPI AddRef() override { return e_->host_->host_addref(); } \
        ULONG WINAPI Release() override { return e_->host_->host_release(); }

    #define DOC_IDISP_DELEGATE \
        DOC_IUNK_DELEGATE \
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return e_->host_->host_raw_dispatch()->GetTypeInfoCount(n); } \
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return e_->host_->host_raw_dispatch()->GetTypeInfo(i, l, t); } \
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *ids) override { return e_->host_->host_raw_dispatch()->GetIDsOfNames(r, nm, c, l, ids); } \
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return e_->host_->host_raw_dispatch()->Invoke(id, r, l, f, dp, vr, ei, ae); }

    struct Doc4Sub final : IHTMLDocument4_dc {
        DocExtensionsImpl *e_; explicit Doc4Sub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI focus() override { pthread_mutex_lock(&e_->mu_); e_->has_focus_ = true; pthread_mutex_unlock(&e_->mu_); return S_OK; }
        HRESULT WINAPI hasFocus(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            *p = tt::locked_copy(e_->mu_, e_->has_focus_) ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI put_onselectionchange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onselectionchange(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_namespaces(IDispatch **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = new (std::nothrow) HtmlNamespaceCollectionObj();
            return *p ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI createDocumentFromUrl(BSTR, BSTR, void **out) override { return e_->host_->host_create_subdoc(out); }
        HRESULT WINAPI put_media(BSTR v) override
        {
            std::u16string s; if (!read_bstr_dc(v, s)) return E_INVALIDARG;
            pthread_mutex_lock(&e_->mu_); e_->media_ = std::move(s); pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_media(BSTR *p) override
        {
            pthread_mutex_lock(&e_->mu_); std::u16string s = e_->media_; pthread_mutex_unlock(&e_->mu_);
            return mshtml_alloc_bstr(s, p);
        }
        HRESULT WINAPI createEventObject(VARIANT *pvarEventObject, void **p) override
        {
            return tt_mshtml_create_event_object(pvarEventObject, p);
        }
        HRESULT WINAPI fireEvent(BSTR bstrEventName, VARIANT *pvarEventObject, VARIANT_BOOL *p) override
        {
            UnwindHostPinDc pin(e_->host_);
            bool ie9 = tt_mshtml_dom_get_document_mode(e_->tree_) >= 9.0f;
            std::vector<EventChainNode> chain;
            chain.push_back(EventChainNode{ e_->host_->host_doc_event_store(), e_->host_->host_raw_dispatch(), true });
            return tt_mshtml_fire_event_on_chain(chain, bstrEventName, pvarEventObject, e_->host_, ie9, p);
        }
        HRESULT WINAPI createRenderStyle(BSTR, void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_oncontrolselect(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncontrolselect(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_URLUnencoded(BSTR *p) override { return mshtml_alloc_bstr(e_->host_->host_get_url(), p); }
    };

    struct Doc5Sub final : IHTMLDocument5_dc {
        DocExtensionsImpl *e_; explicit Doc5Sub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI put_onmousewheel(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmousewheel(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_doctype(void **p) override { return tt_mshtml_dom_get_doctype(e_->tree_, p); }
        HRESULT WINAPI get_implementation(void **p) override { return tt_mshtml_dom_get_implementation(e_->tree_, p); }
        HRESULT WINAPI createAttribute(BSTR name, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(name, s)) return E_INVALIDARG;
            return tt_mshtml_dom_create_attribute(e_->tree_, s, out);
        }
        HRESULT WINAPI createComment(BSTR data, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(data, s)) return E_INVALIDARG;
            return tt_mshtml_dom_create_comment(e_->tree_, s, out);
        }
        HRESULT WINAPI put_onfocusin(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onfocusin(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI put_onfocusout(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onfocusout(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI put_onactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onactivate(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI put_ondeactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondeactivate(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI put_onbeforeactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforeactivate(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI put_onbeforedeactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforedeactivate(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_compatMode(BSTR *p) override
        {
            bool std_m = tt_mshtml_dom_is_standards_mode(e_->tree_);
            return mshtml_alloc_bstr(std_m ? u"CSS1Compat" : u"BackCompat", p);
        }
    };

    struct Doc7Sub final : IHTMLDocument7_dc {
        DocExtensionsImpl *e_; explicit Doc7Sub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI get_defaultView(void **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            if (e_->host_->host_is_detached()) return S_OK;
            return e_->host_->host_get_parent_window(p);
        }
        HRESULT WINAPI createCDATASection(BSTR text, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(text, s)) return E_INVALIDARG;
            return tt_mshtml_dom_create_cdata(e_->tree_, s, out);
        }
        HRESULT WINAPI getSelection(void **p) override { return tt_mshtml_dom_create_selection(e_->tree_, p); }
        HRESULT WINAPI getElementsByTagNameNS(VARIANT *, BSTR local, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(local, s)) return E_INVALIDARG;
            return tt_mshtml_dom_get_elements_by_tag(e_->tree_, s, out);
        }
        HRESULT WINAPI createElementNS(VARIANT *pvarNS, BSTR tag, void **out) override
        {
            std::u16string t, ns;
            if (!read_bstr_dc(tag, t)) return E_INVALIDARG;
            if (pvarNS && tt_mem_readable(pvarNS, sizeof(VARIANT)) && pvarNS->vt == VT_BSTR)
                read_bstr_dc(pvarNS->bstrVal, ns);
            return tt_mshtml_dom_create_element(e_->tree_, t, out, true, ns);
        }
        HRESULT WINAPI createAttributeNS(VARIANT *pvarNS, BSTR name, void **out) override
        {
            std::u16string nm, ns;
            if (!read_bstr_dc(name, nm)) return E_INVALIDARG;
            if (pvarNS && tt_mem_readable(pvarNS, sizeof(VARIANT)) && pvarNS->vt == VT_BSTR)
                read_bstr_dc(pvarNS->bstrVal, ns);
            return tt_mshtml_dom_create_attribute(e_->tree_, nm, out, true, ns);
        }
        HRESULT WINAPI put_onmsthumbnailclick(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmsthumbnailclick(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_characterSet(BSTR *p) override { return mshtml_alloc_bstr(e_->host_->host_get_charset(), p); }
        HRESULT WINAPI createElement(BSTR tag, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(tag, s)) return E_INVALIDARG;
            return tt_mshtml_dom_create_element(e_->tree_, s, out);
        }
        HRESULT WINAPI createAttribute(BSTR name, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(name, s)) return E_INVALIDARG;
            return tt_mshtml_dom_create_attribute(e_->tree_, s, out);
        }
        HRESULT WINAPI getElementsByClassName(BSTR v, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(v, s)) return E_INVALIDARG;
            return tt_mshtml_dom_get_elements_by_class(e_->tree_, s, out);
        }
        HRESULT WINAPI createProcessingInstruction(BSTR, BSTR, void **p) override
        {
            if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr;
            /* Win11 26100 Trident (S143-RP-04): HTML documents return DOM_E_NOT_SUPPORTED_ERR */
            return (HRESULT)0x80700009;
        }
        HRESULT WINAPI adoptNode(void *src, void **out) override { return tt_mshtml_dom_adopt_node(e_->tree_, src, out); }
        HRESULT WINAPI put_onmssitemodejumplistitemremoved(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmssitemodejumplistitemremoved(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_all(void **p) override { return tt_mshtml_dom_get_collection(e_->tree_, DOM_COL_ALL, p); }
        HRESULT WINAPI get_inputEncoding(BSTR *p) override { return mshtml_alloc_bstr(e_->host_->host_get_charset(), p); }
        HRESULT WINAPI get_xmlEncoding(BSTR *p) override { return mshtml_alloc_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_xmlStandalone(VARIANT_BOOL v) override { pthread_mutex_lock(&e_->mu_); e_->xml_standalone_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&e_->mu_); return S_OK; }
        HRESULT WINAPI get_xmlStandalone(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(e_->mu_, e_->xml_standalone_) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI put_xmlVersion(BSTR v) override { std::u16string s; if (!read_bstr_dc(v, s)) return E_INVALIDARG; pthread_mutex_lock(&e_->mu_); e_->xml_version_ = std::move(s); pthread_mutex_unlock(&e_->mu_); return S_OK; }
        HRESULT WINAPI get_xmlVersion(BSTR *p) override { pthread_mutex_lock(&e_->mu_); std::u16string s = e_->xml_version_; pthread_mutex_unlock(&e_->mu_); return mshtml_alloc_bstr(s, p); }
        HRESULT WINAPI hasAttributes(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
        #define D7_EVT(nm) \
            HRESULT WINAPI put_##nm(VARIANT) override { return S_OK; } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return var_null_dc(p); }
        D7_EVT(onabort) D7_EVT(onblur) D7_EVT(oncanplay) D7_EVT(oncanplaythrough) D7_EVT(onchange)
        D7_EVT(ondrag) D7_EVT(ondragend) D7_EVT(ondragenter) D7_EVT(ondragleave) D7_EVT(ondragover) D7_EVT(ondrop)
        D7_EVT(ondurationchange) D7_EVT(onemptied) D7_EVT(onended) D7_EVT(onerror) D7_EVT(onfocus)
        D7_EVT(oninput) D7_EVT(onload) D7_EVT(onloadeddata) D7_EVT(onloadedmetadata) D7_EVT(onloadstart)
        D7_EVT(onpause) D7_EVT(onplay) D7_EVT(onplaying) D7_EVT(onprogress) D7_EVT(onratechange)
        D7_EVT(onreset) D7_EVT(onscroll) D7_EVT(onseeked) D7_EVT(onseeking) D7_EVT(onselect)
        D7_EVT(onstalled) D7_EVT(onsubmit) D7_EVT(onsuspend) D7_EVT(ontimeupdate) D7_EVT(onvolumechange) D7_EVT(onwaiting)
        #undef D7_EVT
        HRESULT WINAPI normalize() override { return S_OK; }
        HRESULT WINAPI importNode(void *src, VARIANT_BOOL fDeep, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            if (!src || !tt_probe_com_slots(src, {})) return E_INVALIDARG;
            UnwindHostPinDc pin(e_->host_);
            IHTMLDOMNode_dc *dn = nullptr;
            GUID g_dn = IID_IHTMLDOMNode_dc;
            HRESULT hr;
            { tt::AppCall app; hr = static_cast<tt::IUnknown *>(src)->QueryInterface(g_dn, reinterpret_cast<void **>(&dn)); }
            if (hr < 0 || !dn) return E_INVALIDARG;
            tt::UnwindUndo dn_u(dn, [](void *p) { safe_guest_release_dc(static_cast<tt::IUnknown *>(p)); });
            void *cloned = nullptr;
            if (tt_probe_com_slots(dn, {15})) {
                tt::AppCall app; hr = dn->cloneNode(fDeep, &cloned);
            } else {
                hr = E_INVALIDARG;
            }
            dn_u.end();
            safe_guest_release_dc(dn);
            if (hr < 0 || !cloned) return hr < 0 ? hr : E_FAIL;
            tt::UnwindUndo cl_u(cloned, [](void *p) { safe_guest_release_dc(static_cast<tt::IUnknown *>(p)); });
            if (!tt_probe_com_slots(cloned, {})) {
                cl_u.end();
                safe_guest_release_dc(static_cast<tt::IUnknown *>(cloned));
                return E_FAIL;
            }
            GUID g_dn3 = IID_IHTMLDOMNode3_dc;
            { tt::AppCall app; hr = static_cast<tt::IUnknown *>(cloned)->QueryInterface(g_dn3, out); }
            cl_u.end();
            safe_guest_release_dc(static_cast<tt::IUnknown *>(cloned));
            return hr;
        }
        HRESULT WINAPI get_parentWindow(void **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            if (e_->host_->host_is_detached()) return S_OK;
            return e_->host_->host_get_parent_window(p);
        }
        HRESULT WINAPI putref_body(void *) override { return S_OK; }
        HRESULT WINAPI get_body(void **p) override { return tt_mshtml_dom_get_body(e_->tree_, p); }
        HRESULT WINAPI get_head(void **p) override { return tt_mshtml_dom_get_head(e_->tree_, p); }
    };

    struct Doc8Sub final : IHTMLDocument8_dc {
        DocExtensionsImpl *e_; explicit Doc8Sub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        #define D8_EVT(nm) \
            HRESULT WINAPI put_##nm(VARIANT) override { return S_OK; } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return var_null_dc(p); }
        D8_EVT(onmscontentzoom) D8_EVT(onmspointerdown) D8_EVT(onmspointermove) D8_EVT(onmspointerup)
        D8_EVT(onmspointerover) D8_EVT(onmspointerout) D8_EVT(onmspointercancel) D8_EVT(onmspointerhover)
        D8_EVT(onmsgesturestart) D8_EVT(onmsgesturechange) D8_EVT(onmsgestureend) D8_EVT(onmsgesturehold)
        D8_EVT(onmsgesturetap) D8_EVT(onmsgesturedoubletap) D8_EVT(onmsinertiastart)
        #undef D8_EVT
        HRESULT WINAPI elementsFromPoint(float x, float y, void **out) override { return tt_mshtml_dom_elements_from_point(e_->tree_, x, y, out); }
        HRESULT WINAPI elementsFromRect(float x, float y, float, float, void **out) override { return tt_mshtml_dom_elements_from_point(e_->tree_, x, y, out); }
        HRESULT WINAPI put_onmsmanipulationstatechanged(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmsmanipulationstatechanged(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI put_msCapsLockWarningOff(VARIANT_BOOL v) override { pthread_mutex_lock(&e_->mu_); e_->caps_warn_off_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&e_->mu_); return S_OK; }
        HRESULT WINAPI get_msCapsLockWarningOff(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(e_->mu_, e_->caps_warn_off_) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    };

    struct DocRangeSub final : IDocumentRange_dc {
        DocExtensionsImpl *e_; explicit DocRangeSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI createRange(void **out) override { return tt_mshtml_dom_create_range(e_->tree_, out); }
    };

    struct DocSelectorSub final : IDocumentSelector_dc {
        DocExtensionsImpl *e_; explicit DocSelectorSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI querySelector(BSTR v, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(v, s)) return E_INVALIDARG;
            return tt_mshtml_dom_query_selector(e_->tree_, s, false, out);
        }
        HRESULT WINAPI querySelectorAll(BSTR v, void **out) override
        {
            std::u16string s; if (!read_bstr_dc(v, s)) return E_INVALIDARG;
            return tt_mshtml_dom_query_selector(e_->tree_, s, true, out);
        }
    };

    struct DocEventTargetSub final : IEventTarget_dc {
        DocExtensionsImpl *e_; explicit DocEventTargetSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI addEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) override
        {
            return tt_mshtml_ev_add_listener(e_->host_->host_doc_event_store(), type, listener, useCapture);
        }
        HRESULT WINAPI removeEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) override
        {
            return tt_mshtml_ev_remove_listener(e_->host_->host_doc_event_store(), type, listener, useCapture);
        }
        HRESULT WINAPI dispatchEvent(void *evt, VARIANT_BOOL *p) override
        {
            UnwindHostPinDc pin(e_->host_);
            bool ie9 = tt_mshtml_dom_get_document_mode(e_->tree_) >= 9.0f;
            std::vector<EventChainNode> chain;
            chain.push_back(EventChainNode{ e_->host_->host_doc_event_store(), e_->host_->host_raw_dispatch(), true });
            void *win_raw = nullptr;
            if (e_->host_->host_get_parent_window(&win_raw) >= 0 && win_raw) {
                chain.push_back(EventChainNode{ e_->host_->host_win_event_store(), static_cast<IDispatch *>(win_raw), false });
            }
            tt::UnwindUndo win_u(win_raw, [](void *x) { if (x) safe_guest_release_dc(static_cast<tt::IUnknown *>(x)); });
            HRESULT hr = tt_mshtml_dispatch_dom_event_on_chain(chain, evt, e_->host_, ie9, p);
            win_u.end();
            if (win_raw) safe_guest_release_dc(static_cast<tt::IUnknown *>(win_raw));
            return hr;
        }
    };

    struct DocEventFactorySub final : IDocumentEvent_dc {
        DocExtensionsImpl *e_; explicit DocEventFactorySub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI createEvent(BSTR eventType, void **ppEvent) override
        {
            if (!ppEvent || !tt_mem_writable(ppEvent, sizeof(void *))) return E_POINTER;
            *ppEvent = nullptr;
            std::u16string s;
            if (!read_bstr_dc(eventType, s) || s.empty()) return (HRESULT)0x80700009u;
            return tt_mshtml_create_dom_event(s, ppEvent);
        }
    };

    struct DocDispExSub final : IDispatchEx_dc {
        DocExtensionsImpl *e_; explicit DocDispExSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return e_->host_->host_raw_dispatch()->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return e_->host_->host_raw_dispatch()->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *ids) override
        {
            return e_->host_->host_raw_dispatch()->GetIDsOfNames(r, nm, c, l, ids);
        }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override
        {
            if (id >= kDocExpandoBase) {
                UnwindHostPinDc pin(e_->host_);
                if (vr && !tt_mem_writable(vr, sizeof(VARIANT))) return E_POINTER;
                if (vr) tt_VariantInit(vr);
                const bool is_put = (f & 4 /* DISPATCH_PROPERTYPUT */) != 0 || (f & 8 /* DISPATCH_PROPERTYPUTREF */) != 0;
                const bool is_get = (f & 2 /* DISPATCH_PROPERTYGET */) != 0;
                const bool is_call = (f & 1 /* DISPATCH_METHOD */) != 0;
                if (is_put) {
                    DISPPARAMS dsnap{};
                    VARIANT arg0{};
                    if (!dp || !tt_probe_peek_copy(&dsnap, dp, sizeof(dsnap)) || dsnap.cArgs < 1 ||
                        !dsnap.rgvarg || !tt_probe_peek_copy(&arg0, dsnap.rgvarg, sizeof(arg0)))
                        return E_INVALIDARG;
                    HRESULT hr = S_OK;
                    auto box = VariantBox::copy_from(arg0, &hr);
                    if (!box) return hr;
                    std::shared_ptr<VariantBox> old;
                    pthread_mutex_lock(&e_->mu_);
                    int eidx = e_->find_doc_expando_id_locked(id);
                    if (eidx >= 0) {
                        old = std::move(e_->doc_expandos_[(size_t)eidx].val);
                        e_->doc_expandos_[(size_t)eidx].val = std::move(box);
                        pthread_mutex_unlock(&e_->mu_);
                        return S_OK;
                    }
                    pthread_mutex_unlock(&e_->mu_);
                    return kDispEMember_dc;
                }
                std::shared_ptr<VariantBox> box;
                bool ok = false;
                pthread_mutex_lock(&e_->mu_);
                int eidx = e_->find_doc_expando_id_locked(id);
                if (eidx >= 0) {
                    ok = true;
                    box = e_->doc_expandos_[(size_t)eidx].val;
                }
                pthread_mutex_unlock(&e_->mu_);
                if (!ok) return kDispEMember_dc;
                if (is_call && !is_get && box && box->v.vt == VT_DISPATCH && box->v.pdispVal &&
                    tt_probe_com_iface(box->v.pdispVal, 7, true)) {
                    auto *bh = new (std::nothrow) std::shared_ptr<VariantBox>(std::move(box));
                    if (!bh) return E_OUTOFMEMORY;
                    tt::UnwindUndo bh_u(bh, dc_drop_sp_box<VariantBox>);
                    DISPPARAMS empty{};
                    DISPPARAMS *use_dp = (dp && tt_mem_readable(dp, sizeof(DISPPARAMS))) ? dp : &empty;
                    GUID kNull{};
                    HRESULT hr;
                    { tt::AppCall app; hr = (*bh)->v.pdispVal->Invoke(0, kNull, l, 1 /* DISPATCH_METHOD */, use_dp, vr, ei, ae); }
                    bh_u.end();
                    dc_drop_sp_box<VariantBox>(bh);
                    return hr;
                }
                if (vr) {
                    if (!box) { tt_VariantInit(vr); return S_OK; }
                    auto *bh = new (std::nothrow) std::shared_ptr<VariantBox>(std::move(box));
                    if (!bh) return E_OUTOFMEMORY;
                    tt::UnwindUndo bh_u(bh, dc_drop_sp_box<VariantBox>);
                    HRESULT hr = tt_VariantCopy(vr, &(*bh)->v);
                    bh_u.end();
                    dc_drop_sp_box<VariantBox>(bh);
                    return hr;
                }
                return S_OK;
            }
            if (id >= 0x10000 && id < kDocExpandoBase && (f & 2)) {
                if (vr && !tt_mem_writable(vr, sizeof(VARIANT))) return E_POINTER;
                if (vr) tt_VariantInit(vr);
                std::u16string nm;
                pthread_mutex_lock(&e_->mu_);
                size_t idx = (size_t)(id - 0x10000);
                if (idx < e_->named_dispids_.size()) nm = e_->named_dispids_[idx];
                pthread_mutex_unlock(&e_->mu_);
                if (!nm.empty()) {
                    void *el = nullptr;
                    if (tt_mshtml_dom_get_element_by_id(e_->tree_, nm, IID_IDispatch_dc, &el) >= 0 && el) {
                        if (vr) { vr->vt = VT_DISPATCH; vr->pdispVal = static_cast<IDispatch *>(el); }
                        else static_cast<IDispatch *>(el)->Release();
                        return S_OK;
                    }
                    void *col_raw = nullptr;
                    if (tt_mshtml_dom_get_elements_by_name(e_->tree_, nm, &col_raw) >= 0 && col_raw) {
                        auto *col = static_cast<IHTMLElementCol_min_dc *>(col_raw);
                        LONG len = 0;
                        col->get_length(&len);
                        if (len == 1) {
                            VARIANT v0{}, ve{}; tt_VariantInit(&v0); tt_VariantInit(&ve);
                            v0.vt = VT_I4; v0.lVal = 0;
                            IDispatch *it = nullptr;
                            if (col->item(v0, ve, &it) >= 0 && it) {
                                col->Release();
                                if (vr) { vr->vt = VT_DISPATCH; vr->pdispVal = it; }
                                else it->Release();
                                return S_OK;
                            }
                        } else if (len > 1) {
                            if (vr) { vr->vt = VT_DISPATCH; vr->pdispVal = col; }
                            else col->Release();
                            return S_OK;
                        }
                        col->Release();
                    }
                }
            }
            return e_->host_->host_raw_dispatch()->Invoke(id, r, l, f, dp, vr, ei, ae);
        }
        HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) override
        {
            DISPID neg = -1;
            if (!pid || !tt_mem_writable(pid, sizeof(DISPID)) || !tt_poke_copy(pid, &neg, sizeof(neg)))
                return E_POINTER;
            if (!bstrName) return kDispEUnknown_dc;
            WCHAR *nm = bstrName;
            static const GUID kNull = {};
            if (GetIDsOfNames(kNull, &nm, 1, 0, pid) == S_OK) return S_OK;
            std::u16string s;
            bool oom = false;
            if (!tt_peek_guest_wstr(reinterpret_cast<const WCHAR *>(bstrName), s, false, &oom))
                return oom ? E_OUTOFMEMORY : kDispEUnknown_dc;
            if (s.empty()) return kDispEUnknown_dc;
            bool ci = (grfdex & 0x8u /* fdexNameCaseInsensitive */) != 0;
            bool ensure = (grfdex & 0x2u /* fdexNameEnsure */) != 0;
            std::u16string lower = tt_u16_ascii_lower(s);
            if (!s.empty() && lower.empty()) return E_OUTOFMEMORY;
            /* Check existing document expandos */
            DISPID hit_did = -1;
            pthread_mutex_lock(&e_->mu_);
            int eidx = e_->find_doc_expando_name_locked(s, lower, ci);
            if (eidx >= 0) hit_did = e_->doc_expandos_[(size_t)eidx].id;
            pthread_mutex_unlock(&e_->mu_);
            if (hit_did != -1) return tt_poke_copy(pid, &hit_did, sizeof(hit_did)) ? S_OK : E_POINTER;
            bool found = false;
            void *el = nullptr;
            if (tt_mshtml_dom_get_element_by_id(e_->tree_, s, IID_IDispatch_dc, &el) >= 0 && el) {
                found = true;
                static_cast<IDispatch *>(el)->Release();
            } else {
                void *col_raw = nullptr;
                if (tt_mshtml_dom_get_elements_by_name(e_->tree_, s, &col_raw) >= 0 && col_raw) {
                    auto *col = static_cast<IHTMLElementCol_min_dc *>(col_raw);
                    LONG len = 0;
                    col->get_length(&len);
                    found = (len > 0);
                    col->Release();
                }
            }
            if (!found) {
                if (ensure) {
                    DISPID did = -1;
                    pthread_mutex_lock(&e_->mu_);
                    HRESULT ehr = e_->ensure_doc_expando_locked(s, lower, &did);
                    pthread_mutex_unlock(&e_->mu_);
                    if (ehr < 0) return ehr;
                    return tt_poke_copy(pid, &did, sizeof(did)) ? S_OK : E_POINTER;
                }
                return kDispEUnknown_dc;
            }
            size_t kb = 0;
            if (!doc_u16_key_bytes(s, &kb)) return E_OUTOFMEMORY;
            pthread_mutex_lock(&e_->mu_);
            DISPID did = -1;
            auto nit = e_->named_dispid_idx_.find(s);
            if (nit != e_->named_dispid_idx_.end()) {
                did = (DISPID)(0x10000 + nit->second);
            } else if (e_->named_dispids_.size() < (size_t)(kDocExpandoBase - 0x10000) &&
                       tt::try_vec_grow(e_->named_dispids_, e_->named_dispids_.size() + 1) &&
                       tt::try_hash_insert_probe(e_->named_dispid_idx_, kb)) {
                size_t idx = e_->named_dispids_.size();
                e_->named_dispids_.push_back(s);
                e_->named_dispid_idx_.emplace(s, idx);
                did = (DISPID)(0x10000 + idx);
            }
            pthread_mutex_unlock(&e_->mu_);
            if (did < 0) return E_OUTOFMEMORY;
            return tt_poke_copy(pid, &did, sizeof(did)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, void *) override
        {
            static const GUID kNull = {};
            return Invoke(id, kNull, lcid, wFlags, pdp, pvarRes, pei, nullptr);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) override
        {
            if (!bstrName) return S_OK;
            std::u16string s;
            bool oom = false;
            if (!tt_peek_guest_wstr(reinterpret_cast<const WCHAR *>(bstrName), s, false, &oom))
                return oom ? E_OUTOFMEMORY : S_OK;
            if (s.empty()) return S_OK;
            bool ci = (grfdex & 0x8u /* fdexNameCaseInsensitive */) != 0;
            std::u16string lower = ci ? tt_u16_ascii_lower(s) : std::u16string{};
            if (ci && lower.empty()) return E_OUTOFMEMORY;
            std::shared_ptr<VariantBox> dropped;
            pthread_mutex_lock(&e_->mu_);
            int idx = e_->find_doc_expando_name_locked(s, lower, ci);
            if (idx >= 0) e_->delete_doc_expando_at_locked((size_t)idx, dropped);
            pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI DeleteMemberByDispID(DISPID id) override
        {
            if (id >= kDocExpandoBase) {
                std::shared_ptr<VariantBox> dropped;
                pthread_mutex_lock(&e_->mu_);
                int idx = e_->find_doc_expando_id_locked(id);
                if (idx >= 0) e_->delete_doc_expando_at_locked((size_t)idx, dropped);
                pthread_mutex_unlock(&e_->mu_);
            }
            return S_OK;
        }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER; *p = nullptr; return kDispEMember_dc; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (!p || !tt_mem_writable(p, sizeof(DISPID))) return E_POINTER; *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    };

    /* Document-level IHTMLDOMNode1..3 delegating operations to tree_->root_ while keeping doc COM identity */
    struct DocNodeSub final : IHTMLDOMNode_dc {
        DocExtensionsImpl *e_; explicit DocNodeSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        IHTMLDOMNode_dc *get_root()
        {
            IHTMLDOMNode_dc *r = nullptr;
            tt_mshtml_dom_get_doc_node(e_->tree_, IID_IHTMLDOMNode_dc, reinterpret_cast<void **>(&r));
            return r;
        }
        HRESULT WINAPI get_nodeType(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 9; return S_OK; }
        HRESULT WINAPI get_parentNode(void **p) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->get_parentNode(p); r->Release(); return hr; }
        HRESULT WINAPI hasChildNodes(VARIANT_BOOL *f) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->hasChildNodes(f); r->Release(); return hr; }
        HRESULT WINAPI get_childNodes(IDispatch **p) override { return tt_mshtml_dom_get_doc_child_nodes(e_->tree_, reinterpret_cast<void **>(p)); }
        HRESULT WINAPI get_attributes(IDispatch **p) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->get_attributes(p); r->Release(); return hr; }
        HRESULT WINAPI insertBefore(void *nc, VARIANT ref, void **out) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->insertBefore(nc, ref, out); r->Release(); return hr; }
        HRESULT WINAPI removeChild(void *oc, void **out) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->removeChild(oc, out); r->Release(); return hr; }
        HRESULT WINAPI replaceChild(void *nc, void *oc, void **out) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->replaceChild(nc, oc, out); r->Release(); return hr; }
        HRESULT WINAPI cloneNode(VARIANT_BOOL f, void **out) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->cloneNode(f, out); r->Release(); return hr; }
        HRESULT WINAPI removeNode(VARIANT_BOOL, void **out) override { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_INVALIDARG; }
        HRESULT WINAPI swapNode(void *, void **out) override { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_INVALIDARG; }
        HRESULT WINAPI replaceNode(void *, void **out) override { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_INVALIDARG; }
        HRESULT WINAPI appendChild(void *nc, void **out) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->appendChild(nc, out); r->Release(); return hr; }
        HRESULT WINAPI get_nodeName(BSTR *p) override { return mshtml_alloc_bstr(u"#document", p); }
        HRESULT WINAPI put_nodeValue(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_nodeValue(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_firstChild(void **p) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->get_firstChild(p); r->Release(); return hr; }
        HRESULT WINAPI get_lastChild(void **p) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->get_lastChild(p); r->Release(); return hr; }
        HRESULT WINAPI get_previousSibling(void **p) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->get_previousSibling(p); r->Release(); return hr; }
        HRESULT WINAPI get_nextSibling(void **p) override { auto *r = get_root(); if (!r) return E_FAIL; HRESULT hr = r->get_nextSibling(p); r->Release(); return hr; }
    };

    struct DocNode2Sub final : IHTMLDOMNode2_dc {
        DocExtensionsImpl *e_; explicit DocNode2Sub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        HRESULT WINAPI get_ownerDocument(IDispatch **p) override
        {
            IHTMLDOMNode2_dc *r = nullptr;
            if (tt_mshtml_dom_get_doc_node(e_->tree_, IID_IHTMLDOMNode2_dc, reinterpret_cast<void **>(&r)) < 0 || !r) {
                if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr;
                return E_FAIL;
            }
            HRESULT hr = r->get_ownerDocument(p);
            r->Release();
            return hr;
        }
    };

    struct DocNode3Sub final : IHTMLDOMNode3_dc {
        DocExtensionsImpl *e_; explicit DocNode3Sub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IDISP_DELEGATE
        IHTMLDOMNode3_dc *get_root3()
        {
            IHTMLDOMNode3_dc *r = nullptr;
            tt_mshtml_dom_get_doc_node(e_->tree_, IID_IHTMLDOMNode3_dc, reinterpret_cast<void **>(&r));
            return r;
        }
        HRESULT WINAPI put_prefix(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_prefix(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_localName(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI get_namespaceURI(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI put_textContent(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_textContent(VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI isEqualNode(void *o, VARIANT_BOOL *p) override { auto *r = get_root3(); if (!r) return E_FAIL; HRESULT hr = r->isEqualNode(o, p); r->Release(); return hr; }
        HRESULT WINAPI lookupNamespaceURI(VARIANT *, VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI lookupPrefix(VARIANT *, VARIANT *p) override { return var_null_dc(p); }
        HRESULT WINAPI isDefaultNamespace(VARIANT *, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI appendChild(void *nc, void **out) override { return e_->node_.appendChild(nc, out); }
        HRESULT WINAPI insertBefore(void *nc, VARIANT ref, void **out) override { return e_->node_.insertBefore(nc, ref, out); }
        HRESULT WINAPI removeChild(void *oc, void **out) override { return e_->node_.removeChild(oc, out); }
        HRESULT WINAPI replaceChild(void *nc, void *oc, void **out) override { return e_->node_.replaceChild(nc, oc, out); }
        HRESULT WINAPI isSameNode(void *o, VARIANT_BOOL *p) override { auto *r = get_root3(); if (!r) return E_FAIL; HRESULT hr = r->isSameNode(o, p); r->Release(); return hr; }
        HRESULT WINAPI compareDocumentPosition(void *o, USHORT *f) override { auto *r = get_root3(); if (!r) return E_FAIL; HRESULT hr = r->compareDocumentPosition(o, f); r->Release(); return hr; }
        HRESULT WINAPI isSupported(BSTR, VARIANT, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    };

    struct HlinkTargetSub final : IHlinkTarget_dc {
        DocExtensionsImpl *e_; explicit HlinkTargetSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI SetBrowseContext(tt::IUnknown *bc) override
        {
            UnwindHostPinDc pin(e_->host_);
            auto next = wrap_guest_unk(bc);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&e_->mu_); old = std::move(e_->browse_ctx_); e_->browse_ctx_ = std::move(next); pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetBrowseContext(tt::IUnknown **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            *pp = nullptr;
            pthread_mutex_lock(&e_->mu_); auto k = e_->browse_ctx_; pthread_mutex_unlock(&e_->mu_);
            if (k) return addref_guest_sp_dc(std::move(k), pp);
            return S_OK;
        }
        HRESULT WINAPI Navigate(DWORD, const WCHAR *loc) override
        {
            UnwindHostPinDc pin(e_->host_);
            if (loc) {
                std::u16string u;
                if (tt_peek_guest_wstr(loc, u, false) && !u.empty()) e_->host_->host_set_url(u);
            }
            IOleDocumentSite_dc *doc_site = nullptr;
            if (e_->host_->host_get_client_site(IID_IOleDocumentSite_dc, reinterpret_cast<void **>(&doc_site)) >= 0 && doc_site) {
                tt::CallRefs refs;
                refs.hold(doc_site, [](void *p) { safe_guest_release_dc(static_cast<IOleDocumentSite_dc *>(p)); });
                if (tt_probe_com_iface(doc_site, 4, true)) {
                    tt::AppCall app; doc_site->ActivateMe(&e_->doc_view_);
                }
            }
            e_->host_->host_set_ready_state(u"complete");
            e_->host_->host_post_doc_ready();
            return S_OK;
        }
        HRESULT WINAPI GetMoniker(const WCHAR *, DWORD, tt::IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetFriendlyName(const WCHAR *, WCHAR **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    };

    struct OleDocViewSub final : IOleDocumentView_dc {
        DocExtensionsImpl *e_; explicit OleDocViewSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI SetInPlaceSite(tt::IUnknown *site) override
        {
            UnwindHostPinDc pin(e_->host_);
            auto next = wrap_guest_unk(site);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&e_->mu_); old = std::move(e_->inplace_site_); e_->inplace_site_ = std::move(next); pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetInPlaceSite(tt::IUnknown **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            *pp = nullptr;
            pthread_mutex_lock(&e_->mu_); auto k = e_->inplace_site_; pthread_mutex_unlock(&e_->mu_);
            if (k) return addref_guest_sp_dc(std::move(k), pp);
            UnwindHostPinDc pin(e_->host_);
            static constexpr GUID IID_IOleInPlaceSite_l = { 0x00000119, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
            void *raw = nullptr;
            if (e_->host_->host_get_client_site(IID_IOleInPlaceSite_l, &raw) >= 0 && raw) {
                if (!tt_probe_poke_copy(pp, &raw, sizeof(raw))) {
                    safe_guest_release_dc(static_cast<tt::IUnknown *>(raw));
                    return E_POINTER;
                }
            }
            return S_OK;
        }
        HRESULT WINAPI GetDocument(tt::IUnknown **pp) override { return e_->host_->host_qi_doc(IID_IUnknown, reinterpret_cast<void **>(pp)); }
        HRESULT WINAPI SetRect(RECT_dc *rc) override
        {
            if (!rc || !tt_mem_readable(rc, sizeof(RECT_dc))) return E_POINTER;
            RECT_dc r{}; memcpy(&r, rc, sizeof(r));
            pthread_mutex_lock(&e_->mu_); e_->view_rect_ = r; pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetRect(RECT_dc *rc) override
        {
            if (!rc || !tt_mem_writable(rc, sizeof(RECT_dc))) return E_POINTER;
            pthread_mutex_lock(&e_->mu_); RECT_dc r = e_->view_rect_; pthread_mutex_unlock(&e_->mu_);
            *rc = r;
            return S_OK;
        }
        HRESULT WINAPI SetRectComplex(RECT_dc *, RECT_dc *, RECT_dc *, RECT_dc *) override { return E_NOTIMPL; }
        HRESULT WINAPI Show(BOOL fShow) override
        {
            if (fShow) e_->activate_in_place();
            return S_OK;
        }
        HRESULT WINAPI UIActivate(BOOL fActivate) override
        {
            if (fActivate) e_->activate_in_place();
            return S_OK;
        }
        HRESULT WINAPI Open() override { return E_NOTIMPL; }
        HRESULT WINAPI CloseView(DWORD) override
        {
            e_->deactivate_in_place();
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&e_->mu_); old = std::move(e_->inplace_site_); pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SaveViewState(tt::IUnknown *) override { return E_NOTIMPL; }
        HRESULT WINAPI ApplyViewState(tt::IUnknown *) override { return E_NOTIMPL; }
        HRESULT WINAPI Clone(tt::IUnknown *, IOleDocumentView_dc **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    };

    struct OleDocSub final : IOleDocument_dc {
        DocExtensionsImpl *e_; explicit OleDocSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI CreateView(tt::IUnknown *site, tt::IUnknown *, DWORD, IOleDocumentView_dc **ppView) override
        {
            if (!ppView || !tt_mem_writable(ppView, sizeof(void *))) return E_POINTER;
            *ppView = nullptr;
            UnwindHostPinDc pin(e_->host_);
            if (site) e_->doc_view_.SetInPlaceSite(site);
            e_->host_->host_addref();
            IOleDocumentView_dc *dv = &e_->doc_view_;
            if (!tt_probe_poke_copy(ppView, &dv, sizeof(dv))) {
                e_->host_->host_release();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI GetDocMiscStatus(DWORD *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER;
            *p = 0;
            return S_OK;
        }
        HRESULT WINAPI EnumViews(void **ppEnum, IOleDocumentView_dc **ppView) override
        {
            if (ppEnum && tt_mem_writable(ppEnum, sizeof(void *))) *ppEnum = nullptr;
            if (!ppView || !tt_mem_writable(ppView, sizeof(void *))) return E_POINTER;
            e_->host_->host_addref();
            *ppView = &e_->doc_view_;
            return S_OK;
        }
    };

    struct OleContainerSub final : IOleContainer_dc {
        DocExtensionsImpl *e_; explicit OleContainerSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI ParseDisplayName(void *, WCHAR *, ULONG *pch, void **ppmk) override
        {
            if (pch && tt_mem_writable(pch, sizeof(ULONG))) *pch = 0;
            if (ppmk && tt_mem_writable(ppmk, sizeof(void *))) *ppmk = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI EnumObjects(DWORD, IEnumUnknown_dc **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            *pp = new (std::nothrow) EmptyEnumUnknown();
            return *pp ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI LockContainer(BOOL) override { return S_OK; }
    };

    struct OleControlSub final : IOleControl_dc {
        DocExtensionsImpl *e_; explicit OleControlSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetControlInfo(CONTROLINFO_dc *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(CONTROLINFO_dc))) return E_POINTER;
            memset(p, 0, sizeof(*p));
            p->cb = sizeof(*p);
            return S_OK;
        }
        HRESULT WINAPI OnMnemonic(void *) override { return S_OK; }
        HRESULT WINAPI OnAmbientPropertyChange(DISPID) override { return S_OK; }
        HRESULT WINAPI FreezeEvents(BOOL) override { return S_OK; }
    };

    struct InPlaceWinlessSub final : IOleInPlaceObjectWindowless_dc {
        DocExtensionsImpl *e_; explicit InPlaceWinlessSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetWindow(HWND *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(HWND))) return E_POINTER;
            pthread_mutex_lock(&e_->mu_); HWND h = e_->doc_hwnd_; pthread_mutex_unlock(&e_->mu_);
            *p = h;
            return h ? S_OK : E_FAIL;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
        HRESULT WINAPI InPlaceDeactivate() override { e_->deactivate_in_place(); return S_OK; }
        HRESULT WINAPI UIDeactivate() override { return S_OK; }
        HRESULT WINAPI SetObjectRects(const RECT_dc *pos, const RECT_dc *) override
        {
            if (!pos || !tt_mem_readable(pos, sizeof(RECT_dc))) return E_INVALIDARG;
            RECT_dc r{}; memcpy(&r, pos, sizeof(r));
            pthread_mutex_lock(&e_->mu_); e_->view_rect_ = r; pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI ReactivateAndUndo() override { return E_NOTIMPL; }
        HRESULT WINAPI OnWindowMessage(UINT, WPARAM, LPARAM, LRESULT *p) override { if (p && tt_mem_writable(p, sizeof(LRESULT))) *p = 0; return S_FALSE; }
        HRESULT WINAPI GetDropTarget(void **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            e_->host_->host_addref();
            *p = static_cast<IDropTarget_dc *>(&e_->drop_target_);
            return S_OK;
        }
    };

    struct InPlaceActiveSub final : IOleInPlaceActiveObject_dc {
        DocExtensionsImpl *e_; explicit InPlaceActiveSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetWindow(HWND *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(HWND))) return E_POINTER;
            pthread_mutex_lock(&e_->mu_); HWND h = e_->doc_hwnd_; pthread_mutex_unlock(&e_->mu_);
            *p = h;
            return h ? S_OK : E_FAIL;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
        HRESULT WINAPI TranslateAccelerator(void *) override { return S_FALSE; }
        HRESULT WINAPI OnFrameWindowActivate(BOOL) override { return S_OK; }
        HRESULT WINAPI OnDocWindowActivate(BOOL) override { return S_OK; }
        HRESULT WINAPI ResizeBorder(const RECT_dc *, void *, BOOL) override { return S_OK; }
        HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
    };

    struct ViewObjSub final : IViewObjectEx_dc {
        DocExtensionsImpl *e_; explicit ViewObjSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI Draw(DWORD aspect, LONG, void *, void *, HANDLE, HANDLE dc, const RECT_dc *bounds, const RECT_dc *, void *, ULONG_PTR) override
        {
            return tt_mshtml_draw_dom_view(aspect, (HDC)dc, bounds, e_->tree_);
        }
        HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HANDLE, void **p) override { if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return S_OK; }
        HRESULT WINAPI Unfreeze(DWORD) override { return S_OK; }
        HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, tt::IUnknown *sink) override
        {
            UnwindHostPinDc pin(e_->host_);
            auto next = wrap_guest_unk(sink);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&e_->mu_);
            e_->view_adv_aspects_ = aspects;
            e_->view_adv_flags_ = advf;
            old = std::move(e_->view_adv_sink_);
            e_->view_adv_sink_ = std::move(next);
            pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
        HRESULT WINAPI GetAdvise(DWORD *pAsp, DWORD *pAdvf, tt::IUnknown **ppSink) override
        {
            if (pAsp && !tt_mem_writable(pAsp, sizeof(DWORD))) return E_POINTER;
            if (pAdvf && !tt_mem_writable(pAdvf, sizeof(DWORD))) return E_POINTER;
            if (ppSink && !tt_mem_writable(ppSink, sizeof(void *))) return E_POINTER;
            pthread_mutex_lock(&e_->mu_);
            DWORD a = e_->view_adv_aspects_, f = e_->view_adv_flags_;
            auto k = e_->view_adv_sink_;
            pthread_mutex_unlock(&e_->mu_);
            if (pAsp) *pAsp = a;
            if (pAdvf) *pAdvf = f;
            if (ppSink) { *ppSink = nullptr; if (k) return addref_guest_sp_dc(std::move(k), ppSink); }
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD, LONG, void *, SIZE_dc *sz) override
        {
            if (!sz || !tt_mem_writable(sz, sizeof(SIZE_dc))) return E_POINTER;
            e_->host_->host_get_extent(&sz->cx, &sz->cy);
            return S_OK;
        }
        HRESULT WINAPI GetRect(DWORD, RECT_dc *rc) override { return e_->doc_view_.GetRect(rc); }
        HRESULT WINAPI GetViewStatus(DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 1; return S_OK; }
        HRESULT WINAPI QueryHitPoint(DWORD, const RECT_dc *, POINT_dc, LONG, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI QueryHitRect(DWORD, const RECT_dc *, const RECT_dc *, LONG, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI GetNaturalExtent(DWORD, LONG, void *, HANDLE, void *, SIZE_dc *sz) override { return GetExtent(1, -1, nullptr, sz); }
    };

    struct CustomDocSub final : ICustomDoc_dc {
        DocExtensionsImpl *e_; explicit CustomDocSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI SetUIHandler(tt::IUnknown *h) override
        {
            UnwindHostPinDc pin(e_->host_);
            auto next = wrap_guest_unk(h);
            std::shared_ptr<tt::IUnknown> old;
            pthread_mutex_lock(&e_->mu_); old = std::move(e_->ui_handler_); e_->ui_handler_ = std::move(next); pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
    };

    struct SafetySub final : IObjectSafety_dc {
        DocExtensionsImpl *e_; explicit SafetySub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &, DWORD *sup, DWORD *ena) override
        {
            if (!sup || !ena || !tt_mem_writable(sup, sizeof(DWORD)) || !tt_mem_writable(ena, sizeof(DWORD))) return E_POINTER;
            *sup = 0x0F; /* INTERFACESAFE_FOR_UNTRUSTED_CALLER | DATA | USES_DISPEX | USES_SECURITY_ID */
            *ena = tt::locked_copy(e_->mu_, e_->safety_opts_);
            return S_OK;
        }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &, DWORD mask, DWORD ena) override
        {
            if (mask & ~0x0Fu) return E_FAIL;
            pthread_mutex_lock(&e_->mu_); e_->safety_opts_ = (e_->safety_opts_ & ~mask) | (ena & mask); pthread_mutex_unlock(&e_->mu_);
            return S_OK;
        }
    };

    struct ServiceProvSub final : IServiceProvider_dc {
        DocExtensionsImpl *e_; explicit ServiceProvSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI QueryService(const GUID &svc, const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID gsvc{}, giid{};
            if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            const GUID *ps = tt_refiid_ptr(svc);
            if (!ps || !tt_mem_readable(ps, sizeof(GUID))) return E_POINTER;
            memcpy(&gsvc, ps, sizeof(GUID));
            if (gsvc == IID_IHTMLWindow2_dc) return e_->host_->host_get_parent_window(ppv);
            if (gsvc == SID_SContainerDispatch_dc) return e_->host_->host_qi_doc(giid, ppv);
            if (gsvc == SID_SHTMLEditServices_dc) {
                if (giid == IID_IUnknown || giid == IID_IHTMLEditServices_dc) {
                    e_->host_->host_addref();
                    *ppv = static_cast<IHTMLEditServices_dc *>(&e_->edit_svc_);
                    return S_OK;
                }
                return E_NOINTERFACE;
            }
            if (gsvc == IID_IWindowForBindingUI_dc) {
                if (giid == IID_IUnknown || giid == IID_IWindowForBindingUI_dc) {
                    e_->host_->host_addref();
                    *ppv = static_cast<IWindowForBindingUI_dc *>(&e_->binding_ui_);
                    return S_OK;
                }
                return E_NOINTERFACE;
            }
            if (gsvc == IID_IInternetHostSecurityMgr_dc) {
                if (giid == IID_IUnknown || giid == IID_IInternetHostSecurityMgr_dc) {
                    e_->host_->host_addref();
                    *ppv = static_cast<IInternetHostSecurityManager_dc *>(&e_->sec_mgr_);
                    return S_OK;
                }
                return E_NOINTERFACE;
            }
            if (gsvc == IID_IActiveScriptSite_dc) {
                if (giid == IID_IUnknown || giid == IID_IActiveScriptSite_dc || giid == IID_IOleCommandTarget_dc)
                    return e_->host_->host_qi_doc(giid == IID_IActiveScriptSite_dc ? IID_IActiveScriptSite_dc : giid, ppv);
            }
            if (gsvc == IID_IHTMLDocument2_dc || gsvc == IID_IHTMLDocument3_dc || gsvc == IID_IOleCommandTarget_dc)
                return e_->host_->host_qi_doc(giid, ppv);
            /* Forward unknown services to client site's IServiceProvider if set */
            UnwindHostPinDc pin(e_->host_);
            IServiceProvider_dc *csp = nullptr;
            if (e_->host_->host_get_client_site(IID_IServiceProvider_dc, reinterpret_cast<void **>(&csp)) >= 0 && csp) {
                tt::CallRefs refs;
                refs.hold(csp, [](void *p) { safe_guest_release_dc(static_cast<IServiceProvider_dc *>(p)); });
                HRESULT hr = E_NOINTERFACE;
                if (tt_probe_com_iface(csp, 4, true)) {
                    tt::AppCall app; hr = csp->QueryService(gsvc, giid, ppv);
                }
                return hr;
            }
            return E_NOINTERFACE;
        }
    };

    struct SupportErrSub final : ISupportErrorInfo_dc {
        DocExtensionsImpl *e_; explicit SupportErrSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI TT_NOSP InterfaceSupportsErrorInfo(const GUID &riid) override
        {
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
            GUID g{}; memcpy(&g, p, sizeof(GUID));
            if (g == IID_IHTMLDocument2_dc || g == IID_IHTMLDocument3_dc || g == IID_IHTMLDocument4_dc ||
                g == IID_IHTMLDocument5_dc || g == IID_IHTMLDocument7_dc || g == IID_IHTMLDocument8_dc ||
                g == IID_IHTMLDOMNode_dc)
                return S_OK;
            return S_FALSE;
        }
    };

    struct ProvideClassSub final : IProvideMultipleClassInfo_dc {
        DocExtensionsImpl *e_; explicit ProvideClassSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) override
        {
            return tt_mshtml_create_disp_typeinfo(CLSID_HTMLDocument_dc, ppTI, true);
        }
        HRESULT WINAPI GetGUID(DWORD kind, GUID *pGUID) override
        {
            if (!pGUID || !tt_mem_writable(pGUID, sizeof(GUID))) return E_POINTER;
            if (kind == 1 /* GUIDKIND_DEFAULT_SOURCE_DISP_IID */) {
                *pGUID = DIID_HTMLDocumentEvents2_dc;
                return S_OK;
            }
            memset(pGUID, 0, sizeof(GUID));
            return E_INVALIDARG;
        }
        HRESULT WINAPI GetMultiTypeInfoCount(ULONG *pcti) override
        {
            if (!pcti || !tt_mem_writable(pcti, sizeof(ULONG))) return E_POINTER;
            *pcti = 1;
            return S_OK;
        }
        HRESULT WINAPI GetInfoOfIndex(ULONG iti, DWORD, ITypeInfo **pptiCoClass,
                                      DWORD *pdwTIFlags, ULONG *pcdispidReserved,
                                      GUID *piidPrimary, GUID *piidSource) override
        {
            if (iti != 0) return E_INVALIDARG;
            if (pptiCoClass) {
                if (!tt_mem_writable(pptiCoClass, sizeof(void *))) return E_POINTER;
                HRESULT hr = tt_mshtml_create_disp_typeinfo(CLSID_HTMLDocument_dc, pptiCoClass, true);
                if (hr < 0) return hr;
            }
            if (pdwTIFlags && tt_mem_writable(pdwTIFlags, sizeof(DWORD))) *pdwTIFlags = 0;
            if (pcdispidReserved && tt_mem_writable(pcdispidReserved, sizeof(ULONG))) *pcdispidReserved = 0;
            if (piidPrimary && tt_mem_writable(piidPrimary, sizeof(GUID))) *piidPrimary = DIID_DispHTMLDocument_dc;
            if (piidSource && tt_mem_writable(piidSource, sizeof(GUID))) *piidSource = DIID_HTMLDocumentEvents2_dc;
            return S_OK;
        }
    };

    struct MarkupContSub final : IMarkupContainer2_dc {
        DocExtensionsImpl *e_; explicit MarkupContSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI OwningDoc(void **ppDoc) override { return e_->host_->host_qi_doc(IID_IHTMLDocument2_dc, ppDoc); }
        HRESULT WINAPI CreateChangeLog(tt::IUnknown *, void **p, BOOL, BOOL) override { if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI RegisterForDirtyRange(tt::IUnknown *, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return E_NOTIMPL; }
        HRESULT WINAPI UnRegisterForDirtyRange(DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI GetAndClearDirtyRange(DWORD, void *, void *) override { return E_NOTIMPL; }
        LONG    WINAPI GetVersionNumber() override { return 1; }
        HRESULT WINAPI TT_NOSP GetMasterElement(void **p) override
        {
            /* Win11 26100 (S149-RP-35): top-level HTMLDocument is not a viewlink slave -> S_OK with *p = NULL. */
            void *master = nullptr;
            if (!p || !tt_probe_poke_copy(p, &master, sizeof(master))) return E_POINTER;
            return S_OK;
        }
    };

    struct TargetContSub final : ITargetContainer_dc {
        DocExtensionsImpl *e_; explicit TargetContSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetFrameUrl(WCHAR **ppszFrameSrc) override
        {
            if (!ppszFrameSrc || !tt_mem_writable(ppszFrameSrc, sizeof(WCHAR *))) return E_POINTER;
            *ppszFrameSrc = nullptr;
            std::u16string u = e_->host_->host_get_url();
            if (u.empty()) u = u"about:blank";
            size_t bytes = (u.size() + 1) * sizeof(WCHAR);
            WCHAR *buf = (WCHAR *)tt_CoTaskMemAlloc(bytes);
            if (!buf) return E_OUTOFMEMORY;
            memcpy(buf, u.c_str(), bytes);
            *ppszFrameSrc = buf;
            return S_OK;
        }
        HRESULT WINAPI GetFramesContainer(IOleContainer_dc **ppContainer) override
        {
            if (!ppContainer || !tt_mem_writable(ppContainer, sizeof(void *))) return E_POINTER;
            *ppContainer = nullptr;
            e_->host_->host_addref();
            *ppContainer = &e_->ole_cont_;
            return S_OK;
        }
    };

    struct ActiveScriptSiteSub final : IActiveScriptSite_dc {
        DocExtensionsImpl *e_; explicit ActiveScriptSiteSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetLCID(LCID *p) override { if (!p || !tt_mem_writable(p, sizeof(LCID))) return E_POINTER; *p = 0x0409; return S_OK; }
        HRESULT WINAPI GetItemInfo(const WCHAR *, DWORD, tt::IUnknown **pu, ITypeInfo **pt) override {
            if (pu && tt_mem_writable(pu, sizeof(void *))) *pu = nullptr;
            if (pt && tt_mem_writable(pt, sizeof(void *))) *pt = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetDocVersionString(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
        HRESULT WINAPI OnScriptTerminate(const VARIANT *, const EXCEPINFO *) override { return S_OK; }
        HRESULT WINAPI OnStateChange(DWORD) override { return S_OK; }
        HRESULT WINAPI OnScriptError(tt::IUnknown *) override { return S_OK; }
        HRESULT WINAPI OnEnterScript() override { return S_OK; }
        HRESULT WINAPI OnLeaveScript() override { return S_OK; }
    };

    struct WindowForBindingUISub final : IWindowForBindingUI_dc {
        DocExtensionsImpl *e_; explicit WindowForBindingUISub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetWindow(const GUID *rguidReason, HWND *phwnd) override
        {
            if (!phwnd || !tt_mem_writable(phwnd, sizeof(HWND))) return E_POINTER;
            *phwnd = nullptr;
            if (rguidReason && !tt_mem_readable(rguidReason, sizeof(GUID))) return E_POINTER;
            pthread_mutex_lock(&e_->mu_);
            HWND h = e_->doc_hwnd_;
            pthread_mutex_unlock(&e_->mu_);
            if (!h) {
                e_->activate_in_place();
                pthread_mutex_lock(&e_->mu_);
                h = e_->doc_hwnd_;
                pthread_mutex_unlock(&e_->mu_);
            }
            *phwnd = h;
            return S_OK;
        }
    };

    struct HostSecMgrSub final : IInternetHostSecurityManager_dc {
        DocExtensionsImpl *e_; explicit HostSecMgrSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI GetSecurityId(BYTE *pbSecurityId, DWORD *pcbSecurityId, DWORD_PTR) override
        {
            if (!pcbSecurityId || !tt_mem_writable(pcbSecurityId, sizeof(DWORD))) return E_POINTER;
            std::u16string url = e_->host_->host_get_url();
            if (url.empty()) url = u"about:blank";
            auto parsed = tt_mshtml_parse_url(url);
            std::string key;
            for (char16_t c : parsed.protocol) key.push_back((c < 128) ? (char)c : '?');
            if (!parsed.host.empty()) {
                for (char16_t c : parsed.host) key.push_back((c < 128) ? (char)c : '?');
            }
            /* Standard 4-byte URLZONE_INTRANET/LOCAL (1) suffix */
            DWORD need = (DWORD)key.size() + 4u;
            if (!pbSecurityId || *pcbSecurityId < need) {
                *pcbSecurityId = need;
                return (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */;
            }
            if (!tt_mem_writable(pbSecurityId, need)) return E_POINTER;
            memcpy(pbSecurityId, key.data(), key.size());
            DWORD zone = 0; /* URLZONE_LOCAL_MACHINE */
            memcpy(pbSecurityId + key.size(), &zone, 4);
            *pcbSecurityId = need;
            return S_OK;
        }
        HRESULT WINAPI ProcessUrlAction(DWORD, BYTE *pPolicy, DWORD cbPolicy, BYTE *, DWORD, DWORD, DWORD) override
        {
            if (!pPolicy || cbPolicy < sizeof(DWORD) || !tt_mem_writable(pPolicy, sizeof(DWORD))) return E_POINTER;
            DWORD allow = 0; /* URLPOLICY_ALLOW */
            memcpy(pPolicy, &allow, sizeof(DWORD));
            return S_OK;
        }
        HRESULT WINAPI QueryCustomPolicy(const GUID &guidKey, BYTE **ppPolicy, DWORD *pcbPolicy, BYTE *pContext, DWORD cbContext, DWORD) override
        {
            if (ppPolicy) {
                if (!tt_mem_writable(ppPolicy, sizeof(void *))) return E_POINTER;
                *ppPolicy = nullptr;
            }
            if (pcbPolicy) {
                if (!tt_mem_writable(pcbPolicy, sizeof(DWORD))) return E_POINTER;
                *pcbPolicy = 0;
            }
            const GUID *pk = tt_refiid_ptr(guidKey);
            if (!pk || !tt_mem_readable(pk, sizeof(GUID))) return E_POINTER;
            GUID gkey{};
            memcpy(&gkey, pk, sizeof(GUID));
            static constexpr GUID kConfirmSafety = { 0x10200490, 0xFA38, 0x11D0, { 0xAC,0x0E,0x00,0xA0,0xC9,0x0F,0xFF,0xC0 } };
            if (!(gkey == kConfirmSafety)) return (HRESULT)0x800C0011u /* INET_E_DEFAULT_ACTION */;

            struct ConfirmSafetyCtx {
                GUID clsid;
                tt::IUnknown *pUnk;
                DWORD dwFlags;
            };
            if (!pContext || cbContext < sizeof(ConfirmSafetyCtx) || !tt_mem_readable(pContext, sizeof(ConfirmSafetyCtx)))
                return E_INVALIDARG;
            ConfirmSafetyCtx cs{};
            memcpy(&cs, pContext, sizeof(cs));
            DWORD policy = 3; /* URLPOLICY_DISALLOW */
            if (cs.pUnk && tt_probe_com_iface(cs.pUnk, 3, true)) {
                static constexpr GUID kIActiveScript = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
                GUID g_as = kIActiveScript;
                tt::IUnknown *as_chk = nullptr;
                { tt::AppCall app; if (cs.pUnk->QueryInterface(g_as, reinterpret_cast<void **>(&as_chk)) < 0) as_chk = nullptr; }
                safe_guest_release_dc(as_chk);

                GUID g_os = IID_IObjectSafety_dc;
                IObjectSafety_dc *os = nullptr;
                { tt::AppCall app; if (cs.pUnk->QueryInterface(g_os, reinterpret_cast<void **>(&os)) < 0) os = nullptr; }
                tt::UnwindUndo os_u(os, [](void *p) { if (p) safe_guest_release_dc(static_cast<tt::IUnknown *>(p)); });
                if (os && tt_probe_com_slots(os, {3, 4})) {
                    DWORD sup = 0, ena = 0;
                    HRESULT hr = E_FAIL;
                    GUID g_dex = IID_IDispatchEx_dc;
                    { tt::AppCall app; hr = os->GetInterfaceSafetyOptions(g_dex, &sup, &ena); }
                    DWORD mask = 0x01u /* CALLER */ | 0x08u /* SECURITY_MANAGER */;
                    if (hr >= 0) {
                        tt::AppCall app;
                        hr = os->SetInterfaceSafetyOptions(g_dex, mask & sup ? (mask & sup) : mask, mask & sup ? (mask & sup) : mask);
                    }
                    if (hr >= 0 && (cs.dwFlags & 1u /* CONFIRMSAFETYACTION_LOADOBJECT */)) {
                        GUID g_disp = IID_IDispatch_dc;
                        tt::AppCall app;
                        hr = os->SetInterfaceSafetyOptions(g_disp, 0x02u /* DATA */, 0x02u /* DATA */);
                    }
                    if (hr >= 0) policy = 0; /* URLPOLICY_ALLOW */
                }
                os_u.end();
                safe_guest_release_dc(os);
            }
            if (ppPolicy && pcbPolicy) {
                BYTE *buf = static_cast<BYTE *>(tt_CoTaskMemAlloc(sizeof(DWORD)));
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, &policy, sizeof(DWORD));
                DWORD sz = sizeof(DWORD);
                if (!tt_probe_poke_copy(ppPolicy, &buf, sizeof(buf))) {
                    tt_CoTaskMemFree(buf);
                    return E_POINTER;
                }
                if (!tt_probe_poke_copy(pcbPolicy, &sz, sizeof(sz))) {
                    BYTE *z = nullptr;
                    tt_probe_poke_copy(ppPolicy, &z, sizeof(z));
                    tt_CoTaskMemFree(buf);
                    return E_POINTER;
                }
            }
            return S_OK;
        }
    };

    struct IDropTarget_dc : tt::IUnknown {
        virtual HRESULT WINAPI DragEnter(void *pDataObj, DWORD grfKeyState, POINT pt, DWORD *pdwEffect) = 0;
        virtual HRESULT WINAPI DragOver(DWORD grfKeyState, POINT pt, DWORD *pdwEffect) = 0;
        virtual HRESULT WINAPI DragLeave() = 0;
        virtual HRESULT WINAPI Drop(void *pDataObj, DWORD grfKeyState, POINT pt, DWORD *pdwEffect) = 0;
    };
    struct DropTargetSub final : IDropTarget_dc {
        DocExtensionsImpl *e_; explicit DropTargetSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI DragEnter(void *, DWORD, POINT, DWORD *pdwEffect) override
        {
            if (pdwEffect && !tt_mem_writable(pdwEffect, sizeof(DWORD))) return E_POINTER;
            if (pdwEffect) *pdwEffect = 0;
            return S_OK;
        }
        HRESULT WINAPI DragOver(DWORD, POINT, DWORD *pdwEffect) override
        {
            if (pdwEffect && !tt_mem_writable(pdwEffect, sizeof(DWORD))) return E_POINTER;
            if (pdwEffect) *pdwEffect = 0;
            return S_OK;
        }
        HRESULT WINAPI DragLeave() override { return S_OK; }
        HRESULT WINAPI Drop(void *, DWORD, POINT, DWORD *pdwEffect) override
        {
            if (pdwEffect && !tt_mem_writable(pdwEffect, sizeof(DWORD))) return E_POINTER;
            if (pdwEffect) *pdwEffect = 0;
            return S_OK;
        }
    };

    struct ISelectionServices_dc : tt::IUnknown {
        virtual HRESULT WINAPI SetSelectionType(DWORD eType, void *pIListener) = 0;
        virtual HRESULT WINAPI GetMarkupContainer(void **ppIContainer) = 0;
        virtual HRESULT WINAPI AddSegment(void *pIStart, void *pIEnd, void **ppISegmentAdded) = 0;
        virtual HRESULT WINAPI AddElementSegment(void *pIElement, void **ppISegmentAdded) = 0;
        virtual HRESULT WINAPI RemoveSegment(void *pISegment) = 0;
        virtual HRESULT WINAPI GetSelectionServicesListener(void **ppISelectionServicesListener) = 0;
    };
    struct ISegment_dc : tt::IUnknown {
        virtual HRESULT WINAPI GetPointers(void *pIStart, void *pIEnd) = 0;
    };
    struct IElementSegment_dc : ISegment_dc {
        virtual HRESULT WINAPI GetElement(void **ppIElement) = 0;
        virtual HRESULT WINAPI SetPrimary(BOOL fPrimary) = 0;
        virtual HRESULT WINAPI IsPrimary(BOOL *pfPrimary) = 0;
    };
    struct SegmentObj final : IElementSegment_dc {
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        tt::ComBox<tt::IUnknown> elem_;
        BOOL primary_ = FALSE;
        explicit SegmentObj(tt::ComBox<tt::IUnknown> el) : elem_(std::move(el)) {}
        ~SegmentObj() { pthread_mutex_destroy(&mu_); }
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *self = static_cast<SegmentObj *>(p);
            if (!self || tt_unwind_ending) return;
            if (auto *n = self->elem_.detach()) {
                tt::UnwindUndo retry(self, destroy);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
                retry.end();
            }
            delete self;
        }
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
        {
            static constexpr GUID kIID_ISeg = { 0x3050F683, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            static constexpr GUID kIID_IElemSeg = { 0x3050F68F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            HRESULT err = E_NOINTERFACE; GUID giid{};
            if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (giid == IID_IUnknown || giid == kIID_ISeg || giid == kIID_IElemSeg) {
                AddRef(); *ppv = static_cast<IElementSegment_dc *>(this); return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this)); return (ULONG)r; }
        HRESULT WINAPI GetPointers(void *, void *) override { return S_OK; }
        HRESULT WINAPI GetElement(void **pp) override
        {
            if (!tt_probe_out_ptr(pp)) return E_POINTER;
            tt::SelfPin<SegmentObj> self_pin(this);
            tt::ComBox<tt::IUnknown> tmp;
            pthread_mutex_lock(&mu_);
            tmp = elem_;
            pthread_mutex_unlock(&mu_);
            HRESULT hr = S_OK;
            {
                tt::ComBoxPin<tt::IUnknown> ep(std::move(tmp));
                if (ep) {
                    tt::IUnknown *u = ep.get();
                    if (!u || !tt_probe_com_slots(u, {1})) {
                        hr = E_FAIL;
                    } else {
                        { tt::AppCall app; u->AddRef(); }
                        void *v = u;
                        if (!tt_probe_poke_copy(pp, &v, sizeof(v))) {
                            tt::com_release_safe(u);
                            hr = E_POINTER;
                        }
                    }
                }
            }
            return hr;
        }
        HRESULT WINAPI SetPrimary(BOOL f) override { pthread_mutex_lock(&mu_); primary_ = f ? TRUE : FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
        HRESULT WINAPI IsPrimary(BOOL *pf) override
        {
            if (!pf || !tt_mem_writable(pf, sizeof(BOOL))) return E_POINTER;
            *pf = tt::locked_copy(mu_, primary_);
            return S_OK;
        }
    };
    struct SelectionServicesObj final : ISelectionServices_dc {
        LONG refs_ = 1;
        pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
        IMshtmlDocumentHost *host_ = nullptr;
        DWORD sel_type_ = 0;
        tt::ComBox<tt::IUnknown> listener_;
        explicit SelectionServicesObj(IMshtmlDocumentHost *h) : host_(h) { if (host_) host_->host_addref(); }
        ~SelectionServicesObj() { pthread_mutex_destroy(&mu_); }
        [[gnu::noinline, gnu::cold]] static void destroy(void *p)
        {
            auto *self = static_cast<SelectionServicesObj *>(p);
            if (!self || tt_unwind_ending) return;
            if (self->listener_ || self->host_) {
                tt::UnwindUndo retry(self, destroy);
                if (auto *n = self->listener_.detach()) {
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    n->release();
                }
                if (IMshtmlDocumentHost *h = self->host_) {
                    self->host_ = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    h->host_release();
                }
                retry.end();
            }
            delete self;
        }
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
        {
            static constexpr GUID kIID_ISelSvc = { 0x3050F684, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            HRESULT err = E_NOINTERFACE; GUID giid{};
            if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (giid == IID_IUnknown || giid == kIID_ISelSvc) { AddRef(); *ppv = static_cast<ISelectionServices_dc *>(this); return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this)); return (ULONG)r; }
        HRESULT WINAPI SetSelectionType(DWORD eType, void *pListener) override
        {
            tt::SelfPin<SelectionServicesObj> self_pin(this);
            tt::ComBox<tt::IUnknown> nb;
            HRESULT hr = S_OK;
            if (pListener) {
                auto *u = static_cast<tt::IUnknown *>(pListener);
                if (!tt_probe_com_slots(u, {1, 2})) hr = E_INVALIDARG;
                else {
                    nb = tt::ComBox<tt::IUnknown>::retain(u);
                    if (!nb) hr = E_OUTOFMEMORY;
                }
            }
            if (hr == S_OK) {
                tt::ComBox<tt::IUnknown> old;
                pthread_mutex_lock(&mu_);
                sel_type_ = eType;
                old = std::move(listener_);
                listener_ = std::move(nb);
                pthread_mutex_unlock(&mu_);
            }
            return hr;
        }
        HRESULT WINAPI GetMarkupContainer(void **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            *pp = nullptr;
            return host_ ? host_->host_qi_doc(IID_IMarkupContainer_dc, pp) : E_FAIL;
        }
        HRESULT WINAPI AddSegment(void *, void *, void **pp) override
        {
            if (pp) {
                if (!tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
                *pp = nullptr;
            }
            auto *seg = new (std::nothrow) SegmentObj(tt::ComBox<tt::IUnknown>{});
            if (!seg) return E_OUTOFMEMORY;
            if (pp) {
                void *v = static_cast<ISegment_dc *>(seg);
                if (!tt_probe_poke_copy(pp, &v, sizeof(v))) {
                    seg->Release();
                    return E_POINTER;
                }
            } else {
                seg->Release();
            }
            return S_OK;
        }
        HRESULT WINAPI AddElementSegment(void *pElem, void **pp) override
        {
            if (pp) {
                if (!tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
                *pp = nullptr;
            }
            tt::SelfPin<SelectionServicesObj> self_pin(this);
            tt::ComBox<tt::IUnknown> eb;
            HRESULT hr = S_OK;
            if (pElem) {
                auto *u = static_cast<tt::IUnknown *>(pElem);
                if (!tt_probe_com_slots(u, {1, 2})) hr = E_INVALIDARG;
                else {
                    eb = tt::ComBox<tt::IUnknown>::retain(u);
                    if (!eb) hr = E_OUTOFMEMORY;
                }
            }
            if (hr == S_OK) {
                auto *seg = new (std::nothrow) SegmentObj(std::move(eb));
                if (!seg) hr = E_OUTOFMEMORY;
                else if (pp) {
                    void *v = static_cast<IElementSegment_dc *>(seg);
                    if (!tt_probe_poke_copy(pp, &v, sizeof(v))) {
                        seg->Release();
                        hr = E_POINTER;
                    }
                } else {
                    seg->Release();
                }
            }
            return hr;
        }
        HRESULT WINAPI RemoveSegment(void *) override { return S_OK; }
        HRESULT WINAPI GetSelectionServicesListener(void **pp) override
        {
            if (!tt_probe_out_ptr(pp)) return E_POINTER;
            tt::SelfPin<SelectionServicesObj> self_pin(this);
            tt::ComBox<tt::IUnknown> tmp;
            pthread_mutex_lock(&mu_);
            tmp = listener_;
            pthread_mutex_unlock(&mu_);
            HRESULT hr = S_OK;
            {
                tt::ComBoxPin<tt::IUnknown> lp(std::move(tmp));
                if (lp) {
                    tt::IUnknown *u = lp.get();
                    if (!u || !tt_probe_com_slots(u, {1})) {
                        hr = E_FAIL;
                    } else {
                        { tt::AppCall app; u->AddRef(); }
                        void *v = u;
                        if (!tt_probe_poke_copy(pp, &v, sizeof(v))) {
                            tt::com_release_safe(u);
                            hr = E_POINTER;
                        }
                    }
                }
            }
            return hr;
        }
    };

    struct HtmlEditServicesSub final : IHTMLEditServices_dc {
        DocExtensionsImpl *e_; explicit HtmlEditServicesSub(DocExtensionsImpl *e) : e_(e) {}
        DOC_IUNK_DELEGATE
        HRESULT WINAPI AddDesigner(void *) override { return S_OK; }
        HRESULT WINAPI RemoveDesigner(void *) override { return S_OK; }
        HRESULT WINAPI GetSelectionServices(void *, void **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            *pp = nullptr;
            auto *s = new (std::nothrow) SelectionServicesObj(e_->host_);
            if (!s) return E_OUTOFMEMORY;
            *pp = static_cast<ISelectionServices_dc *>(s);
            return S_OK;
        }
        HRESULT WINAPI MoveToSelectionAnchor(void *) override { return S_OK; }
        HRESULT WINAPI MoveToSelectionEnd(void *) override { return S_OK; }
        HRESULT WINAPI SelectRange(void *, void *, DWORD) override { return S_OK; }
    };

    Doc4Sub             doc4_;
    Doc5Sub             doc5_;
    Doc7Sub             doc7_;
    Doc8Sub             doc8_;
    DocRangeSub         doc_range_;
    DocSelectorSub      doc_sel_;
    DocEventTargetSub   event_target_;
    DocEventFactorySub  doc_event_;
    DocDispExSub        dispex_;
    DocNodeSub          node_;
    DocNode2Sub         node2_;
    DocNode3Sub         node3_;
    HlinkTargetSub      hlink_;
    OleDocViewSub       doc_view_;
    OleDocSub           ole_doc_;
    OleContainerSub     ole_cont_;
    OleControlSub       ole_ctrl_;
    InPlaceWinlessSub   inplace_;
    InPlaceActiveSub    inplace_active_;
    ViewObjSub          view_obj_;
    CustomDocSub        custom_doc_;
    SafetySub           safety_;
    ServiceProvSub      service_prov_;
    SupportErrSub       support_err_;
    ProvideClassSub     provide_cls_;
    MarkupContSub       markup_cont_;
    TargetContSub       target_cont_;
    ActiveScriptSiteSub script_site_;
    WindowForBindingUISub binding_ui_;
    HostSecMgrSub       sec_mgr_;
    DropTargetSub       drop_target_;
    HtmlEditServicesSub edit_svc_;

    DocExtensionsImpl(IMshtmlDocumentHost *host, std::shared_ptr<DomTree> tree)
        : host_(host), tree_(std::move(tree)),
          doc4_(this), doc5_(this), doc7_(this), doc8_(this), doc_range_(this), doc_sel_(this),
          event_target_(this), doc_event_(this), dispex_(this), node_(this), node2_(this), node3_(this),
          hlink_(this), doc_view_(this), ole_doc_(this), ole_cont_(this), ole_ctrl_(this),
          inplace_(this), inplace_active_(this), view_obj_(this), custom_doc_(this),
          safety_(this), service_prov_(this), support_err_(this), provide_cls_(this),
          markup_cont_(this), target_cont_(this), script_site_(this), binding_ui_(this), sec_mgr_(this),
          drop_target_(this), edit_svc_(this) {}

    void activate_in_place()
    {
        HWND cur = nullptr;
        {
            pthread_mutex_lock(&mu_);
            cur = doc_hwnd_;
            pthread_mutex_unlock(&mu_);
        }
        if (!cur) {
            HWND h = tt_mshtml_create_server_hwnd(nullptr);
            pthread_mutex_lock(&mu_);
            if (!doc_hwnd_) { doc_hwnd_ = h; h = nullptr; }
            cur = doc_hwnd_;
            in_place_active_ = true;
            pthread_mutex_unlock(&mu_);
            if (h) tt_mshtml_destroy_server_hwnd(h);
        }
        if (cur) tt_mshtml_post_update_ui(cur, host_->host_get_doc_token());
    }

    void deactivate_in_place()
    {
        HWND h = nullptr;
        pthread_mutex_lock(&mu_);
        h = doc_hwnd_;
        doc_hwnd_ = nullptr;
        in_place_active_ = false;
        pthread_mutex_unlock(&mu_);
        if (h) tt_mshtml_destroy_server_hwnd(h);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *d = static_cast<DocExtensionsImpl *>(p);
        if (!d || tt_unwind_ending) return;
        const bool has_work = d->doc_hwnd_ != nullptr || !d->doc_expandos_.empty() ||
                              d->ui_handler_ || d->browse_ctx_ || d->inplace_site_ ||
                              d->view_adv_sink_ || d->tree_;
        if (!has_work) return;
        tt::UnwindUndo retry(d, destroy);
        while (!d->doc_expandos_.empty()) {
            DocExpando cur(std::move(d->doc_expandos_.back()));
            d->doc_expandos_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
        auto drop_sp = [](auto &sp) {
            if (!sp) return;
            auto local = std::move(sp);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        };
        drop_sp(d->ui_handler_);
        drop_sp(d->browse_ctx_);
        drop_sp(d->inplace_site_);
        drop_sp(d->view_adv_sink_);
        d->deactivate_in_place();
        drop_sp(d->tree_);
        retry.end();
    }

    void pre_destroy() override { destroy(this); }

    ~DocExtensionsImpl() override
    {
        pthread_mutex_destroy(&mu_);
    }

    HRESULT get_ui_handler(void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        pthread_mutex_lock(&mu_); auto k = ui_handler_; pthread_mutex_unlock(&mu_);
        if (!k) return E_FAIL;
        return addref_guest_sp_dc(std::move(k), reinterpret_cast<tt::IUnknown **>(ppv));
    }

    void post_set_title() override
    {
        pthread_mutex_lock(&mu_); HWND h = doc_hwnd_; pthread_mutex_unlock(&mu_);
        if (h) tt_mshtml_post_update_ui(h, host_->host_get_doc_token(), 1);
    }

    void post_update_ui() override
    {
        pthread_mutex_lock(&mu_); HWND h = doc_hwnd_; pthread_mutex_unlock(&mu_);
        if (h) tt_mshtml_post_update_ui(h, host_->host_get_doc_token(), 0);
    }

    HWND get_doc_hwnd() override
    {
        pthread_mutex_lock(&mu_); HWND h = doc_hwnd_; pthread_mutex_unlock(&mu_);
        return h;
    }

    void clear_expandos() override
    {
        tt::CallRefs refs;
        auto *dropped = new (std::nothrow) std::vector<DocExpando>();
        if (dropped) refs.hold(dropped, dc_drop_vec_box<DocExpando>);
        std::vector<DocExpando> fb;
        pthread_mutex_lock(&mu_);
        if (dropped) dropped->swap(doc_expandos_); else fb.swap(doc_expandos_);
        doc_expando_idx_.clear();
        doc_expando_ci_idx_.clear();
        doc_expando_deleted_ = 0;
        doc_expando_ci_dups_ = 0;
        doc_expandos_compacted_ = false;
        next_doc_expando_id_ = kDocExpandoBase;
        named_dispids_.clear();
        named_dispid_idx_.clear();
        pthread_mutex_unlock(&mu_);
    }

    void fire_view_change() override
    {
        UnwindHostPinDc pin(host_);
        std::shared_ptr<tt::IUnknown> sink;
        pthread_mutex_lock(&mu_);
        sink = view_adv_sink_;
        pthread_mutex_unlock(&mu_);
        if (!sink || !tt_probe_com_iface(sink.get(), 5, true)) return;
        auto *sh = new (std::nothrow) std::shared_ptr<tt::IUnknown>(std::move(sink));
        if (!sh) return;
        tt::UnwindUndo sh_u(sh, dc_drop_sp_box<tt::IUnknown>);
        { tt::AppCall app; static_cast<IAdviseSink_dc *>(sh->get())->OnViewChange(1 /* DVASPECT_CONTENT */, -1); }
        sh_u.end();
        dc_drop_sp_box<tt::IUnknown>(sh);
    }

    HRESULT activate_me() override
    {
        UnwindHostPinDc pin(host_);
        IOleDocumentSite_dc *doc_site = nullptr;
        if (host_->host_get_client_site(IID_IOleDocumentSite_dc, reinterpret_cast<void **>(&doc_site)) >= 0 && doc_site) {
            tt::CallRefs refs;
            refs.hold(doc_site, [](void *p) { safe_guest_release_dc(static_cast<IOleDocumentSite_dc *>(p)); });
            HRESULT hr = E_FAIL;
            if (tt_probe_com_iface(doc_site, 4, true)) {
                tt::AppCall app; hr = doc_site->ActivateMe(&doc_view_);
            }
            return hr;
        }
        return S_OK;
    }

    HRESULT query_service(const GUID &svc, const GUID &iid, void **ppv) override
    {
        return service_prov_.QueryService(svc, iid, ppv);
    }

    HRESULT qi(const GUID &giid, void **ppv) override
    {
        if (giid == IID_IHTMLDocument4_dc) { host_->host_addref(); *ppv = static_cast<IHTMLDocument4_dc *>(&doc4_); return S_OK; }
        if (giid == IID_IHTMLDocument5_dc) { host_->host_addref(); *ppv = static_cast<IHTMLDocument5_dc *>(&doc5_); return S_OK; }
        if (giid == IID_IHTMLDocument7_dc) { host_->host_addref(); *ppv = static_cast<IHTMLDocument7_dc *>(&doc7_); return S_OK; }
        if (giid == IID_IHTMLDocument8_dc) { host_->host_addref(); *ppv = static_cast<IHTMLDocument8_dc *>(&doc8_); return S_OK; }
        if (giid == IID_IDocumentRange_dc) { host_->host_addref(); *ppv = static_cast<IDocumentRange_dc *>(&doc_range_); return S_OK; }
        if (giid == IID_IDocumentSelector_dc) { host_->host_addref(); *ppv = static_cast<IDocumentSelector_dc *>(&doc_sel_); return S_OK; }
        if (giid == IID_IEventTarget_dc) {
            if (tt_mshtml_dom_get_document_mode(tree_) >= 9.0f) {
                host_->host_addref(); *ppv = static_cast<IEventTarget_dc *>(&event_target_); return S_OK;
            }
            return E_NOINTERFACE;
        }
        if (giid == IID_IDocumentEvent_dc) {
            host_->host_addref(); *ppv = static_cast<IDocumentEvent_dc *>(&doc_event_); return S_OK;
        }
        if (giid == IID_IDispatchEx_dc)    { host_->host_addref(); *ppv = static_cast<IDispatchEx_dc *>(&dispex_); return S_OK; }
        if (giid == IID_IHTMLDOMNode_dc)   { host_->host_addref(); *ppv = static_cast<IHTMLDOMNode_dc *>(&node_); return S_OK; }
        if (giid == IID_IHTMLDOMNode2_dc)  { host_->host_addref(); *ppv = static_cast<IHTMLDOMNode2_dc *>(&node2_); return S_OK; }
        if (giid == IID_IHTMLDOMNode3_dc)  { host_->host_addref(); *ppv = static_cast<IHTMLDOMNode3_dc *>(&node3_); return S_OK; }
        if (giid == IID_TitaniaDomNode_priv_dc) { return tt_mshtml_dom_get_doc_node(tree_, giid, ppv); }
        if (giid == IID_IHlinkTarget_dc)   { host_->host_addref(); *ppv = static_cast<IHlinkTarget_dc *>(&hlink_); return S_OK; }
        if (giid == IID_IOleDocument_dc)   { host_->host_addref(); *ppv = static_cast<IOleDocument_dc *>(&ole_doc_); return S_OK; }
        if (giid == IID_IOleDocumentView_dc) { host_->host_addref(); *ppv = static_cast<IOleDocumentView_dc *>(&doc_view_); return S_OK; }
        if (giid == IID_IOleContainer_dc)  { host_->host_addref(); *ppv = static_cast<IOleContainer_dc *>(&ole_cont_); return S_OK; }
        if (giid == IID_IOleControl_dc)    { host_->host_addref(); *ppv = static_cast<IOleControl_dc *>(&ole_ctrl_); return S_OK; }
        if (giid == IID_IOleWindow_dc || giid == IID_IOleInPlaceObject_dc || giid == IID_IOleInPlaceObjectWindowless_dc) {
            host_->host_addref(); *ppv = static_cast<IOleInPlaceObjectWindowless_dc *>(&inplace_); return S_OK;
        }
        if (giid == IID_IOleInPlaceActiveObject_dc) { host_->host_addref(); *ppv = static_cast<IOleInPlaceActiveObject_dc *>(&inplace_active_); return S_OK; }
        if (giid == IID_IViewObject_dc || giid == IID_IViewObject2_dc || giid == IID_IViewObjectEx_dc) {
            host_->host_addref(); *ppv = static_cast<IViewObjectEx_dc *>(&view_obj_); return S_OK;
        }
        if (giid == IID_ICustomDoc_dc)     { host_->host_addref(); *ppv = static_cast<ICustomDoc_dc *>(&custom_doc_); return S_OK; }
        if (giid == IID_IObjectSafety_dc)  { host_->host_addref(); *ppv = static_cast<IObjectSafety_dc *>(&safety_); return S_OK; }
        if (giid == IID_IServiceProvider_dc) { host_->host_addref(); *ppv = static_cast<IServiceProvider_dc *>(&service_prov_); return S_OK; }
        if (giid == IID_ISupportErrorInfo_dc) { host_->host_addref(); *ppv = static_cast<ISupportErrorInfo_dc *>(&support_err_); return S_OK; }
        if (giid == IID_IProvideClassInfo_dc || giid == IID_IProvideClassInfo2_dc || giid == IID_IProvideMultipleClassInfo_dc) {
            host_->host_addref(); *ppv = static_cast<IProvideMultipleClassInfo_dc *>(&provide_cls_); return S_OK;
        }
        if (giid == IID_IMarkupContainer_dc || giid == IID_IMarkupContainer2_dc) {
            host_->host_addref(); *ppv = static_cast<IMarkupContainer2_dc *>(&markup_cont_); return S_OK;
        }
        if (giid == IID_ITargetContainer_dc) {
            host_->host_addref(); *ppv = static_cast<ITargetContainer_dc *>(&target_cont_); return S_OK;
        }
        if (giid == IID_IActiveScriptSite_dc) {
            host_->host_addref(); *ppv = static_cast<IActiveScriptSite_dc *>(&script_site_); return S_OK;
        }
        if (giid == IID_IInternetHostSecurityMgr_dc) {
            host_->host_addref(); *ppv = static_cast<IInternetHostSecurityManager_dc *>(&sec_mgr_); return S_OK;
        }
        static constexpr GUID IID_IDropTarget_dc = { 0x00000122, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        if (giid == IID_IDropTarget_dc) {
            host_->host_addref(); *ppv = static_cast<IDropTarget_dc *>(&drop_target_); return S_OK;
        }
        return E_NOINTERFACE;
    }
};

std::unique_ptr<IDocExtensions> tt_mshtml_create_doc_extensions(IMshtmlDocumentHost *host,
                                                                std::shared_ptr<DomTree> tree)
{
    return std::unique_ptr<IDocExtensions>(new (std::nothrow) DocExtensionsImpl(host, std::move(tree)));
}

/* ================================================================== IMarkupPointer / IMarkupPointer2 */

struct IMarkupPointer_dc : tt::IUnknown {
    virtual HRESULT WINAPI OwningDoc(void **ppDoc) = 0;
    virtual HRESULT WINAPI Gravity(DWORD *pGravity) = 0;
    virtual HRESULT WINAPI SetGravity(DWORD Gravity) = 0;
    virtual HRESULT WINAPI Cling(BOOL *pfCling) = 0;
    virtual HRESULT WINAPI SetCling(BOOL fCLing) = 0;
    virtual HRESULT WINAPI UnPosition() = 0;
    virtual HRESULT WINAPI IsPositioned(BOOL *pfPositioned) = 0;
    virtual HRESULT WINAPI GetContainer(void **ppContainer) = 0;
    virtual HRESULT WINAPI MoveAdjacentToElement(void *pElement, DWORD eAdj) = 0;
    virtual HRESULT WINAPI MoveToPointer(IMarkupPointer_dc *pPointer) = 0;
    virtual HRESULT WINAPI MoveToContainer(void *pContainer, BOOL fAtStart) = 0;
    virtual HRESULT WINAPI Left(BOOL fMove, DWORD *pContext, void **ppElement, LONG *pcch, WCHAR *pchText) = 0;
    virtual HRESULT WINAPI Right(BOOL fMove, DWORD *pContext, void **ppElement, LONG *pcch, WCHAR *pchText) = 0;
    virtual HRESULT WINAPI CurrentScope(void **ppElemCurrent) = 0;
    virtual HRESULT WINAPI IsLeftOf(IMarkupPointer_dc *pPointerThat, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI IsLeftOfOrEqualTo(IMarkupPointer_dc *pPointerThat, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI IsRightOf(IMarkupPointer_dc *pPointerThat, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI IsRightOfOrEqualTo(IMarkupPointer_dc *pPointerThat, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI IsEqualTo(IMarkupPointer_dc *pPointerThat, BOOL *pfAreEqual) = 0;
    virtual HRESULT WINAPI MoveUnit(DWORD muAction) = 0;
    virtual HRESULT WINAPI FindText(WCHAR *pchFindText, DWORD dwFlags, IMarkupPointer_dc *pIEndMatch, IMarkupPointer_dc *pIEndSearch) = 0;
};

struct IMarkupPointer2_dc : IMarkupPointer_dc {
    virtual HRESULT WINAPI IsAtWordBreak(BOOL *pfAtBreak) = 0;
    virtual HRESULT WINAPI GetMarkupPosition(LONG *plMP) = 0;
    virtual HRESULT WINAPI MoveToMarkupPosition(void *pContainer, LONG lMP) = 0;
    virtual HRESULT WINAPI MoveUnitBounded(DWORD muAction, IMarkupPointer_dc *pIBoundary) = 0;
    virtual HRESULT WINAPI IsInsideURL(IMarkupPointer_dc *pRight, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI MoveToContent(void *pIElement, BOOL fAtStart) = 0;
};

class MarkupPointerObj final : public IMarkupPointer2_dc {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_ = nullptr;
    DWORD gravity_ = 0;
    BOOL cling_ = FALSE;
    BOOL positioned_ = FALSE;
    LONG pos_ = 0;
    ~MarkupPointerObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<MarkupPointerObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (IMshtmlDocumentHost *h = self->host_) {
            tt::UnwindUndo retry(self, destroy);
            self->host_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            h->host_release();
            retry.end();
        }
        delete self;
    }
public:
    explicit MarkupPointerObj(IMshtmlDocumentHost *host) : host_(host) { if (host_) host_->host_addref(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IMarkupPointer_dc || giid == IID_IMarkupPointer2_dc) {
            AddRef(); *ppv = static_cast<IMarkupPointer2_dc *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI OwningDoc(void **ppDoc) override
    {
        if (!ppDoc || !tt_mem_writable(ppDoc, sizeof(void *))) return E_POINTER;
        *ppDoc = nullptr;
        return host_ ? host_->host_qi_doc(IID_IHTMLDocument2_dc, ppDoc) : E_FAIL;
    }
    HRESULT WINAPI Gravity(DWORD *pGravity) override { if (!pGravity || !tt_mem_writable(pGravity, sizeof(DWORD))) return E_POINTER; *pGravity = gravity_; return S_OK; }
    HRESULT WINAPI SetGravity(DWORD Gravity) override { gravity_ = Gravity; return S_OK; }
    HRESULT WINAPI Cling(BOOL *pfCling) override { if (!pfCling || !tt_mem_writable(pfCling, sizeof(BOOL))) return E_POINTER; *pfCling = cling_; return S_OK; }
    HRESULT WINAPI SetCling(BOOL fCling) override { cling_ = fCling; return S_OK; }
    HRESULT WINAPI UnPosition() override { positioned_ = FALSE; pos_ = 0; return S_OK; }
    HRESULT WINAPI IsPositioned(BOOL *pfPositioned) override { if (!pfPositioned || !tt_mem_writable(pfPositioned, sizeof(BOOL))) return E_POINTER; *pfPositioned = positioned_; return S_OK; }
    HRESULT WINAPI GetContainer(void **ppContainer) override
    {
        if (!ppContainer || !tt_mem_writable(ppContainer, sizeof(void *))) return E_POINTER;
        *ppContainer = nullptr;
        if (!positioned_ || !host_) return S_OK;
        return host_->host_qi_doc(IID_IMarkupContainer_dc, ppContainer);
    }
    HRESULT WINAPI MoveAdjacentToElement(void *, DWORD) override { positioned_ = TRUE; return S_OK; }
    HRESULT WINAPI MoveToPointer(IMarkupPointer_dc *) override { positioned_ = TRUE; return S_OK; }
    HRESULT WINAPI MoveToContainer(void *, BOOL) override { positioned_ = TRUE; pos_ = 0; return S_OK; }
    HRESULT WINAPI Left(BOOL, DWORD *pContext, void **ppElement, LONG *pcch, WCHAR *) override
    {
        if (pContext && tt_mem_writable(pContext, sizeof(DWORD))) *pContext = 0;
        if (ppElement && tt_mem_writable(ppElement, sizeof(void *))) *ppElement = nullptr;
        if (pcch && tt_mem_writable(pcch, sizeof(LONG))) *pcch = 0;
        return S_OK;
    }
    HRESULT WINAPI Right(BOOL, DWORD *pContext, void **ppElement, LONG *pcch, WCHAR *) override
    {
        if (pContext && tt_mem_writable(pContext, sizeof(DWORD))) *pContext = 0;
        if (ppElement && tt_mem_writable(ppElement, sizeof(void *))) *ppElement = nullptr;
        if (pcch && tt_mem_writable(pcch, sizeof(LONG))) *pcch = 0;
        return S_OK;
    }
    HRESULT WINAPI CurrentScope(void **ppElemCurrent) override
    {
        if (!ppElemCurrent || !tt_mem_writable(ppElemCurrent, sizeof(void *))) return E_POINTER;
        *ppElemCurrent = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI IsLeftOf(IMarkupPointer_dc *, BOOL *pfResult) override { if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_POINTER; *pfResult = FALSE; return S_OK; }
    HRESULT WINAPI IsLeftOfOrEqualTo(IMarkupPointer_dc *, BOOL *pfResult) override { if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_POINTER; *pfResult = TRUE; return S_OK; }
    HRESULT WINAPI IsRightOf(IMarkupPointer_dc *, BOOL *pfResult) override { if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_POINTER; *pfResult = FALSE; return S_OK; }
    HRESULT WINAPI IsRightOfOrEqualTo(IMarkupPointer_dc *, BOOL *pfResult) override { if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_POINTER; *pfResult = TRUE; return S_OK; }
    HRESULT WINAPI IsEqualTo(IMarkupPointer_dc *, BOOL *pfAreEqual) override { if (!pfAreEqual || !tt_mem_writable(pfAreEqual, sizeof(BOOL))) return E_POINTER; *pfAreEqual = TRUE; return S_OK; }
    HRESULT WINAPI MoveUnit(DWORD) override { return S_OK; }
    HRESULT WINAPI FindText(WCHAR *, DWORD, IMarkupPointer_dc *, IMarkupPointer_dc *) override { return S_FALSE; }
    HRESULT WINAPI IsAtWordBreak(BOOL *pfAtBreak) override { if (!pfAtBreak || !tt_mem_writable(pfAtBreak, sizeof(BOOL))) return E_POINTER; *pfAtBreak = TRUE; return S_OK; }
    HRESULT WINAPI GetMarkupPosition(LONG *plMP) override { if (!plMP || !tt_mem_writable(plMP, sizeof(LONG))) return E_POINTER; *plMP = pos_; return S_OK; }
    HRESULT WINAPI MoveToMarkupPosition(void *, LONG lMP) override { positioned_ = TRUE; pos_ = lMP; return S_OK; }
    HRESULT WINAPI MoveUnitBounded(DWORD, IMarkupPointer_dc *) override { return S_OK; }
    HRESULT WINAPI IsInsideURL(IMarkupPointer_dc *, BOOL *pfResult) override { if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_POINTER; *pfResult = FALSE; return S_OK; }
    HRESULT WINAPI MoveToContent(void *, BOOL) override { positioned_ = TRUE; return S_OK; }
};

HRESULT tt_mshtml_create_markup_pointer(IMshtmlDocumentHost *host, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    auto *p = new (std::nothrow) MarkupPointerObj(host);
    if (!p) return E_OUTOFMEMORY;
    *ppv = static_cast<IMarkupPointer_dc *>(p);
    return S_OK;
}

} // namespace tt_mshtml
