/*
 * Trident & DOM Level 2/3 Event Engine:
 * IHTMLEventObj1..4, IDOMEvent, IDOMUIEvent, IDOMMouseEvent, IDOMKeyboardEvent,
 * IDOMCustomEvent, IDOMMessageEvent, IDOMStorageEvent, EventTargetStore,
 * ConnectionPoint event sinks, and capture -> target -> bubble dispatch.
 */
#include "mshtml_internal.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/ascii.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/locked_copy.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/com_cold.h"
#include "util/sysv_lock.h"

#include <pthread.h>
#include <time.h>
#include <atomic>
#include <cstring>
#include <new>
#include <unordered_map>
#include <unordered_set>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

bool tt_is_script_dispatch(const void *p);

namespace tt_mshtml {

HRESULT tt_mshtml_create_data_transfer(bool clipboard_backed, void **ppv);

#define EV_GUID(name, d1, d2, d3, b0, b1, b2, b3, b4, b5, b6, b7) \
    static constexpr GUID name = { d1, d2, d3, { b0, b1, b2, b3, b4, b5, b6, b7 } }

EV_GUID(IID_IDispatch_ev,         0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
EV_GUID(IID_IDispatchEx_ev,       0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
EV_GUID(IID_IConnectionPoint_ev,  0xB196B286, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
EV_GUID(IID_IConnectionPointCont_ev, 0xB196B284, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
EV_GUID(IID_IHTMLEventObj_ev,     0x3050F32D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IHTMLEventObj2_ev,    0x3050F48B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IHTMLEventObj3_ev,    0x3050F680, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IHTMLEventObj4_ev,    0x3050F814, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IHTMLEventObj5_ev,    0x30510478, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IHTMLEventObj6_ev,    0x30510734, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IDOMEvent_ev,         0x305104BA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IDOMUIEvent_ev,       0x305106CA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IDOMMouseEvent_ev,    0x305106CE, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IDOMKeyboardEvent_ev, 0x305106D6, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IDOMCustomEvent_ev,   0x305106DE, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IDOMMessageEvent_ev,  0x30510720, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IDOMStorageEvent_ev,  0x30510722, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IHTMLElement_ev,      0x3050F1FF, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IEventTarget_ev,      0x305104B9, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_IHTMLWindow2_ev,      0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
EV_GUID(DIID_DispCEventObj_ev,    0x3050F558, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(DIID_DispDOMEvent_ev,     0x30590081, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
EV_GUID(IID_TitaniaEventData_priv, 0x7A4B92E1, 0x51C3, 0x4E1F, 0xA8,0x3D, 0x19,0x77,0xE4,0x0B,0x55,0x2C);

static constexpr HRESULT kDispEUnknown_ev = (HRESULT)0x80020006u;
static constexpr HRESULT kDispEMember_ev  = (HRESULT)0x80020003u;
static constexpr HRESULT kDispEBadIdx_ev  = (HRESULT)0x8002000Bu;
static constexpr DISPID  kDispidThis      = -613;

static inline bool read_bstr_ev(BSTR b, std::u16string &out, bool *was_null = nullptr)
{
    out.clear();
    if (was_null) *was_null = (b == nullptr);
    if (!b) return true;
    return tt_peek_guest_wstr(reinterpret_cast<const WCHAR *>(b), out);
}

static std::u16string normalize_ev_name(const std::u16string &raw, bool strip_on)
{
    std::u16string l = tt_u16_ascii_lower(raw);
    if (strip_on && l.size() > 2 && l[0] == u'o' && l[1] == u'n') l.erase(0, 2);
    return l;
}

/* ---- Exact COM Interfaces ---- */
struct IDispatchEx_ev : IDispatch {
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

struct IConnectionPoint_ev : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};

struct IHTMLEventObj_ev : IDispatch {
    virtual HRESULT WINAPI get_srcElement(void **p) = 0;
    virtual HRESULT WINAPI get_altKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_returnValue(VARIANT v) = 0;
    virtual HRESULT WINAPI get_returnValue(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_cancelBubble(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_cancelBubble(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_fromElement(void **p) = 0;
    virtual HRESULT WINAPI get_toElement(void **p) = 0;
    virtual HRESULT WINAPI put_keyCode(LONG v) = 0;
    virtual HRESULT WINAPI get_keyCode(LONG *p) = 0;
    virtual HRESULT WINAPI get_button(LONG *p) = 0;
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI get_qualifier(BSTR *p) = 0;
    virtual HRESULT WINAPI get_reason(LONG *p) = 0;
    virtual HRESULT WINAPI get_x(LONG *p) = 0;
    virtual HRESULT WINAPI get_y(LONG *p) = 0;
    virtual HRESULT WINAPI get_clientX(LONG *p) = 0;
    virtual HRESULT WINAPI get_clientY(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetX(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetY(LONG *p) = 0;
    virtual HRESULT WINAPI get_screenX(LONG *p) = 0;
    virtual HRESULT WINAPI get_screenY(LONG *p) = 0;
    virtual HRESULT WINAPI get_srcFilter(IDispatch **p) = 0;
};

struct IHTMLEventObj2_ev : IDispatch {
    virtual HRESULT WINAPI setAttribute(BSTR name, VARIANT val, LONG flags) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR name, LONG flags, VARIANT *val) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR name, LONG flags, VARIANT_BOOL *ok) = 0;
    virtual HRESULT WINAPI put_propertyName(BSTR v) = 0;
    virtual HRESULT WINAPI get_propertyName(BSTR *p) = 0;
    virtual HRESULT WINAPI putref_bookmarks(void *v) = 0;
    virtual HRESULT WINAPI get_bookmarks(void **p) = 0;
    virtual HRESULT WINAPI putref_recordset(IDispatch *v) = 0;
    virtual HRESULT WINAPI get_recordset(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_dataFld(BSTR v) = 0;
    virtual HRESULT WINAPI get_dataFld(BSTR *p) = 0;
    virtual HRESULT WINAPI putref_boundElements(void *v) = 0;
    virtual HRESULT WINAPI get_boundElements(void **p) = 0;
    virtual HRESULT WINAPI put_repeat(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_repeat(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_srcUrn(BSTR v) = 0;
    virtual HRESULT WINAPI get_srcUrn(BSTR *p) = 0;
    virtual HRESULT WINAPI putref_srcElement(void *v) = 0;
    virtual HRESULT WINAPI get_srcElement(void **p) = 0;
    virtual HRESULT WINAPI put_altKey(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_altKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_ctrlKey(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_shiftKey(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI putref_fromElement(void *v) = 0;
    virtual HRESULT WINAPI get_fromElement(void **p) = 0;
    virtual HRESULT WINAPI putref_toElement(void *v) = 0;
    virtual HRESULT WINAPI get_toElement(void **p) = 0;
    virtual HRESULT WINAPI put_button(LONG v) = 0;
    virtual HRESULT WINAPI get_button(LONG *p) = 0;
    virtual HRESULT WINAPI put_type(BSTR v) = 0;
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI put_qualifier(BSTR v) = 0;
    virtual HRESULT WINAPI get_qualifier(BSTR *p) = 0;
    virtual HRESULT WINAPI put_reason(LONG v) = 0;
    virtual HRESULT WINAPI get_reason(LONG *p) = 0;
    virtual HRESULT WINAPI put_x(LONG v) = 0;
    virtual HRESULT WINAPI get_x(LONG *p) = 0;
    virtual HRESULT WINAPI put_y(LONG v) = 0;
    virtual HRESULT WINAPI get_y(LONG *p) = 0;
    virtual HRESULT WINAPI put_clientX(LONG v) = 0;
    virtual HRESULT WINAPI get_clientX(LONG *p) = 0;
    virtual HRESULT WINAPI put_clientY(LONG v) = 0;
    virtual HRESULT WINAPI get_clientY(LONG *p) = 0;
    virtual HRESULT WINAPI put_offsetX(LONG v) = 0;
    virtual HRESULT WINAPI get_offsetX(LONG *p) = 0;
    virtual HRESULT WINAPI put_offsetY(LONG v) = 0;
    virtual HRESULT WINAPI get_offsetY(LONG *p) = 0;
    virtual HRESULT WINAPI put_screenX(LONG v) = 0;
    virtual HRESULT WINAPI get_screenX(LONG *p) = 0;
    virtual HRESULT WINAPI put_screenY(LONG v) = 0;
    virtual HRESULT WINAPI get_screenY(LONG *p) = 0;
    virtual HRESULT WINAPI putref_srcFilter(IDispatch *v) = 0;
    virtual HRESULT WINAPI get_srcFilter(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_dataTransfer(void **p) = 0;
};

struct IHTMLEventObj3_ev : IDispatch {
    virtual HRESULT WINAPI get_contentOverflow(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_shiftLeft(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_shiftLeft(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_altLeft(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_altLeft(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_ctrlLeft(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_ctrlLeft(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_imeCompositionChange(LONG_PTR *p) = 0;
    virtual HRESULT WINAPI get_imeNotifyCommand(LONG_PTR *p) = 0;
    virtual HRESULT WINAPI get_imeNotifyData(LONG_PTR *p) = 0;
    virtual HRESULT WINAPI get_imeRequest(LONG_PTR *p) = 0;
    virtual HRESULT WINAPI get_imeRequestData(LONG_PTR *p) = 0;
    virtual HRESULT WINAPI get_keyboardLayout(LONG_PTR *p) = 0;
    virtual HRESULT WINAPI get_behaviorCookie(LONG *p) = 0;
    virtual HRESULT WINAPI get_behaviorPart(LONG *p) = 0;
    virtual HRESULT WINAPI get_nextPage(BSTR *p) = 0;
};

struct IHTMLEventObj4_ev : IDispatch {
    virtual HRESULT WINAPI get_wheelDelta(LONG *p) = 0;
};

struct IHTMLEventObj5_ev : IDispatch {
    virtual HRESULT WINAPI put_url(BSTR v) = 0;
    virtual HRESULT WINAPI get_url(BSTR *p) = 0;
    virtual HRESULT WINAPI put_data(BSTR v) = 0;
    virtual HRESULT WINAPI get_data(BSTR *p) = 0;
    virtual HRESULT WINAPI get_source(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_origin(BSTR v) = 0;
    virtual HRESULT WINAPI get_origin(BSTR *p) = 0;
    virtual HRESULT WINAPI put_issession(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_issession(VARIANT_BOOL *p) = 0;
};

struct IHTMLEventObj6_ev : IDispatch {
    virtual HRESULT WINAPI get_actionURL(BSTR *p) = 0;
    virtual HRESULT WINAPI get_buttonID(LONG *p) = 0;
};

struct IDOMEvent_ev : IDispatch {
    virtual HRESULT WINAPI get_bubbles(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_cancelable(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_currentTarget(void **p) = 0;
    virtual HRESULT WINAPI get_defaultPrevented(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_eventPhase(USHORT *p) = 0;
    virtual HRESULT WINAPI get_target(void **p) = 0;
    virtual HRESULT WINAPI get_timeStamp(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI initEvent(BSTR eventType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable) = 0;
    virtual HRESULT WINAPI preventDefault() = 0;
    virtual HRESULT WINAPI stopPropagation() = 0;
    virtual HRESULT WINAPI stopImmediatePropagation() = 0;
    virtual HRESULT WINAPI get_isTrusted(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_cancelBubble(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_cancelBubble(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_srcElement(void **p) = 0;
};

struct IDOMUIEvent_ev : IDispatch {
    virtual HRESULT WINAPI get_view(void **p) = 0;
    virtual HRESULT WINAPI get_detail(LONG *p) = 0;
    virtual HRESULT WINAPI initUIEvent(BSTR eventType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                       void *view, LONG detail) = 0;
};

struct IDOMMouseEvent_ev : IDispatch {
    virtual HRESULT WINAPI get_screenX(LONG *p) = 0;
    virtual HRESULT WINAPI get_screenY(LONG *p) = 0;
    virtual HRESULT WINAPI get_clientX(LONG *p) = 0;
    virtual HRESULT WINAPI get_clientY(LONG *p) = 0;
    virtual HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_altKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_metaKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_button(USHORT *p) = 0;
    virtual HRESULT WINAPI get_relatedTarget(void **p) = 0;
    virtual HRESULT WINAPI initMouseEvent(BSTR eventType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                          void *viewArg, LONG detailArg, LONG screenXArg, LONG screenYArg,
                                          LONG clientXArg, LONG clientYArg, VARIANT_BOOL ctrlKeyArg,
                                          VARIANT_BOOL altKeyArg, VARIANT_BOOL shiftKeyArg, VARIANT_BOOL metaKeyArg,
                                          USHORT buttonArg, void *relatedTargetArg) = 0;
    virtual HRESULT WINAPI getModifierState(BSTR keyArg, VARIANT_BOOL *activated) = 0;
    virtual HRESULT WINAPI get_buttons(USHORT *p) = 0;
    virtual HRESULT WINAPI get_fromElement(void **p) = 0;
    virtual HRESULT WINAPI get_toElement(void **p) = 0;
    virtual HRESULT WINAPI get_x(LONG *p) = 0;
    virtual HRESULT WINAPI get_y(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetX(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetY(LONG *p) = 0;
    virtual HRESULT WINAPI get_pageX(LONG *p) = 0;
    virtual HRESULT WINAPI get_pageY(LONG *p) = 0;
    virtual HRESULT WINAPI get_layerX(LONG *p) = 0;
    virtual HRESULT WINAPI get_layerY(LONG *p) = 0;
    virtual HRESULT WINAPI get_which(USHORT *p) = 0;
};

struct IDOMKeyboardEvent_ev : IDispatch {
    virtual HRESULT WINAPI get_key(BSTR *p) = 0;
    virtual HRESULT WINAPI get_location(ULONG *p) = 0;
    virtual HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_altKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_metaKey(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_repeat(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI getModifierState(BSTR keyArg, VARIANT_BOOL *state) = 0;
    virtual HRESULT WINAPI initKeyboardEvent(BSTR eventType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                             void *viewArg, BSTR keyArg, ULONG locationArg,
                                             BSTR modifiersListArg, VARIANT_BOOL repeat, BSTR locale) = 0;
    virtual HRESULT WINAPI get_keyCode(LONG *p) = 0;
    virtual HRESULT WINAPI get_charCode(LONG *p) = 0;
    virtual HRESULT WINAPI get_which(LONG *p) = 0;
    virtual HRESULT WINAPI get_ie9_char(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_locale(BSTR *p) = 0;
};

struct IDOMCustomEvent_ev : IDispatch {
    virtual HRESULT WINAPI get_detail(VARIANT *p) = 0;
    virtual HRESULT WINAPI initCustomEvent(BSTR eventType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                           VARIANT *detail) = 0;
};

struct IDOMMessageEvent_ev : IDispatch {
    virtual HRESULT WINAPI get_data(BSTR *p) = 0;
    virtual HRESULT WINAPI get_origin(BSTR *p) = 0;
    virtual HRESULT WINAPI get_source(void **p) = 0;
    virtual HRESULT WINAPI initMessageEvent(BSTR eventType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                            BSTR data, BSTR origin, BSTR lastEventId, void *source) = 0;
};

struct IDOMStorageEvent_ev : IDispatch {
    virtual HRESULT WINAPI get_key(BSTR *p) = 0;
    virtual HRESULT WINAPI get_oldValue(BSTR *p) = 0;
    virtual HRESULT WINAPI get_newValue(BSTR *p) = 0;
    virtual HRESULT WINAPI get_url(BSTR *p) = 0;
    virtual HRESULT WINAPI get_storageArea(void **p) = 0;
    virtual HRESULT WINAPI initStorageEvent(BSTR eventType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                            BSTR keyArg, BSTR oldValueArg, BSTR newValueArg,
                                            BSTR urlArg, void *storageAreaArg) = 0;
};

/* ---- Shared EventData ---- */
struct EventData {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    EventKind kind = EventKind::Event;
    std::u16string type;
    bool has_type = false;
    bool bubbles = false;
    bool cancelable = false;
    bool is_trusted = false;
    bool default_prevented = false;
    bool propagation_stopped = false;
    bool immediate_stopped = false;
    bool cancel_bubble = false;
    bool dispatching = false;
    USHORT event_phase = 0;
    ULONGLONG time_stamp = 0;

    std::shared_ptr<VariantBox> return_val; /* null => VT_EMPTY */
    std::shared_ptr<VariantBox> custom_detail;

    tt::ComBox<tt::IUnknown> src_elem;
    tt::ComBox<tt::IUnknown> target;
    tt::ComBox<tt::IUnknown> current_target;
    tt::ComBox<tt::IUnknown> from_elem;
    tt::ComBox<tt::IUnknown> to_elem;
    tt::ComBox<tt::IUnknown> src_filter;
    tt::ComBox<tt::IUnknown> data_transfer;
    tt::ComBox<tt::IUnknown> view;
    tt::ComBox<tt::IUnknown> related_target;
    tt::ComBox<tt::IUnknown> msg_source;
    tt::ComBox<tt::IUnknown> storage_area;
    tt::ComBox<tt::IUnknown> bookmarks;
    tt::ComBox<tt::IUnknown> recordset;
    tt::ComBox<tt::IUnknown> bound_elements;

    bool alt_key = false, ctrl_key = false, shift_key = false, meta_key = false;
    bool alt_left = false, ctrl_left = false, shift_left = false, repeat = false;
    LONG key_code = 0, char_code = 0, button = 0, reason = 0, detail = 0, wheel_delta = 0;
    USHORT buttons = 0, which = 0;
    ULONG location = 0;
    /* Trident synthetic event default coords (events.c:809-816) */
    LONG x = 0, y = 0, offset_x = 0, offset_y = 0;
    LONG client_x = -10, client_y = -10, screen_x = -10, screen_y = -10;
    LONG page_x = 0, page_y = 0, layer_x = 0, layer_y = 0;

    std::u16string qualifier, property_name, data_fld, src_urn, key, locale;
    std::u16string msg_data, msg_origin, msg_last_id;
    bool has_msg_data = false, has_msg_origin = false;
    std::u16string storage_key, storage_old, storage_new, storage_url;
    bool has_storage_key = false, has_storage_old = false, has_storage_new = false, has_storage_url = false;
    bool is_session = false;
    bool ie9_mode = false;
    bool from_create_event_object = false;
    std::unordered_map<std::u16string, std::shared_ptr<VariantBox>> expandos;

    EventData()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_REALTIME, &ts);
        time_stamp = (ULONGLONG)ts.tv_sec * 1000ULL + (ULONGLONG)(ts.tv_nsec / 1000000L);
    }
};

static pthread_mutex_t g_ev_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> g_html_ev_objs;
static std::unordered_set<const void *> g_dom_ev_objs;

template <class V>
static inline void drain_vec_ev(V &v)
{
    while (!v.empty()) {
        auto tmp = std::move(v.back());
        v.pop_back();
    }
}

static void reg_html_ev(const void *p) { tt::SysvScopedLock l(g_ev_reg_mu); if (tt::try_hash_insert_probe(g_html_ev_objs)) g_html_ev_objs.insert(p); }
static void unreg_html_ev(const void *p) { tt::ScopedLock l(g_ev_reg_mu); g_html_ev_objs.erase(p); }
static void reg_dom_ev(const void *p) { tt::SysvScopedLock l(g_ev_reg_mu); if (tt::try_hash_insert_probe(g_dom_ev_objs)) g_dom_ev_objs.insert(p); }
static void unreg_dom_ev(const void *p) { tt::ScopedLock l(g_ev_reg_mu); g_dom_ev_objs.erase(p); }

static HRESULT qi_com_box(tt::IUnknown *raw, const GUID &iid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!raw || !tt_probe_com_iface(raw)) return S_OK;
    void *out_p = nullptr;
    GUID g = iid;
    HRESULT hr;
    { tt::AppCall app; hr = raw->QueryInterface(g, &out_p); }
    if (hr < 0) {
        void *z = nullptr;
        tt_poke_copy(ppv, &z, sizeof(z));
        return S_OK;
    }
    if (!tt_poke_copy(ppv, &out_p, sizeof(out_p))) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(out_p));
        return E_POINTER;
    }
    return S_OK;
}

static HRESULT qi_com_box(const tt::ComBox<tt::IUnknown> &box, const GUID &iid, void **ppv)
{
    return qi_com_box(box.get(), iid, ppv);
}

template <typename T>
static void ev_drop_sp_box(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *sp = static_cast<std::shared_ptr<T> *>(p);
    std::shared_ptr<T> local(std::move(*sp));
    delete sp;
}

template <typename T>
static void ev_drop_combox_ptr(void *p)
{
    if (!p) return;
    auto *b = static_cast<tt::ComBox<T> *>(p);
    auto *n = b->detach();
    delete b;
    if (n && !tt_unwind_ending) n->release();
}

static HRESULT qi_com_box_locked(pthread_mutex_t &mu, const tt::ComBox<tt::IUnknown> &slot, const GUID &iid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    tt::ComBox<tt::IUnknown> tmp;
    pthread_mutex_lock(&mu);
    tmp = slot;
    pthread_mutex_unlock(&mu);
    tt::ComBoxPin<tt::IUnknown> bh(std::move(tmp));
    return qi_com_box(bh.get(), iid, ppv);
}

static HRESULT copy_variant_box_ev(std::shared_ptr<VariantBox> &&box, VARIANT *out)
{
    auto *bh = new (std::nothrow) std::shared_ptr<VariantBox>(std::move(box));
    if (!bh) return E_OUTOFMEMORY;
    tt::UnwindUndo bh_u(bh, ev_drop_sp_box<VariantBox>);
    HRESULT hr = tt_VariantCopy(out, &(*bh)->v);
    bh_u.end();
    ev_drop_sp_box<VariantBox>(bh);
    return hr;
}

static tt::ComBox<tt::IUnknown> box_from_guest(void *unk)
{
    if (!unk || !tt_probe_com_iface(unk)) return {};
    return tt::ComBox<tt::IUnknown>::retain(static_cast<tt::IUnknown *>(unk));
}

/* ---- HtmlEventObj (IHTMLEventObj1..4, does NOT QI for IDOMEvent) ---- */
class HtmlEventObj final : public IHTMLEventObj_ev {
    LONG refs_ = 1;
    std::shared_ptr<EventData> d_;

    struct DispExSub final : public IDispatchEx_ev {
        HtmlEventObj *o_;
        explicit DispExSub(HtmlEventObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR name, DWORD, DISPID *pid) override
        {
            if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
            *pid = -1;
            std::u16string nm;
            if (!read_bstr_ev(name, nm)) return kDispEUnknown_ev;
            if (tt_u16_ieq(nm, u"toString")) { *pid = 1005; return S_OK; }
            return kDispEUnknown_ev;
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, void *) override { return o_->Invoke(id, IID_IUnknown, l, f, dp, res, ei, nullptr); }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (p && tt_mem_writable(p, sizeof(BSTR))) *p = nullptr; return kDispEMember_ev; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (p && tt_mem_writable(p, sizeof(DISPID))) *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    } dispex_{ this };

    struct Ev2Sub final : public IHTMLEventObj2_ev {
        HtmlEventObj *o_;
        explicit Ev2Sub(HtmlEventObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI setAttribute(BSTR name, VARIANT val, LONG) override
        {
            tt::SelfPin<HtmlEventObj> self_pin(o_);
            tt::Box<std::u16string> key;
            if (!key) return E_OUTOFMEMORY;
            {
                std::u16string nm;
                if (!read_bstr_ev(name, nm) || nm.empty()) return E_INVALIDARG;
                *key = tt_u16_ascii_lower(nm);
            }
            auto box = VariantBox::copy_from(val);
            if (!box) return E_OUTOFMEMORY;
            std::shared_ptr<VariantBox> old;
            {
                tt::SysvScopedLock l(o_->d_->mu_);
                auto it = o_->d_->expandos.find(*key);
                if (it != o_->d_->expandos.end()) {
                    old = std::move(it->second);
                    it->second = std::move(box);
                } else {
                    if (!tt::try_hash_insert_probe(o_->d_->expandos)) return E_OUTOFMEMORY;
                    o_->d_->expandos.emplace(std::move(*key), std::move(box));
                }
            }
            return S_OK;
        }
        HRESULT WINAPI getAttribute(BSTR name, LONG, VARIANT *val) override
        {
            if (!val || !tt_mem_writable(val, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(val);
            std::shared_ptr<VariantBox> found;
            {
                std::u16string nm;
                if (!read_bstr_ev(name, nm) || nm.empty()) return E_INVALIDARG;
                std::u16string key = tt_u16_ascii_lower(nm);
                tt::SysvScopedLock l(o_->d_->mu_);
                auto it = o_->d_->expandos.find(key);
                if (it != o_->d_->expandos.end()) found = it->second;
            }
            if (found) return copy_variant_box_ev(std::move(found), val);
            val->vt = VT_NULL;
            return S_OK;
        }
        HRESULT WINAPI removeAttribute(BSTR name, LONG, VARIANT_BOOL *ok) override
        {
            if (ok) { if (!tt_mem_writable(ok, sizeof(VARIANT_BOOL))) return E_POINTER; *ok = VARIANT_FALSE; }
            std::shared_ptr<VariantBox> dropped;
            {
                std::u16string nm;
                if (!read_bstr_ev(name, nm) || nm.empty()) return E_INVALIDARG;
                std::u16string key = tt_u16_ascii_lower(nm);
                tt::SysvScopedLock l(o_->d_->mu_);
                auto it = o_->d_->expandos.find(key);
                if (it != o_->d_->expandos.end()) { dropped = std::move(it->second); o_->d_->expandos.erase(it); }
            }
            if (ok) {
                VARIANT_BOOL v = dropped ? VARIANT_TRUE : VARIANT_FALSE;
                if (!tt_probe_poke_copy(ok, &v, sizeof v)) return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI put_propertyName(BSTR v) override { std::u16string s; if (!read_bstr_ev(v, s)) return E_INVALIDARG; pthread_mutex_lock(&o_->d_->mu_); o_->d_->property_name = std::move(s); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_propertyName(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->property_name; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, !s.empty(), p); }
        HRESULT WINAPI putref_bookmarks(void *v) override { tt::SelfPin<HtmlEventObj> pin(o_); auto nb = box_from_guest(v); tt::ComBox<tt::IUnknown> ob; pthread_mutex_lock(&o_->d_->mu_); ob = std::move(o_->d_->bookmarks); o_->d_->bookmarks = std::move(nb); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_bookmarks(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->bookmarks, IID_IUnknown, p); }
        HRESULT WINAPI putref_recordset(IDispatch *v) override { tt::SelfPin<HtmlEventObj> pin(o_); auto nb = box_from_guest(v); tt::ComBox<tt::IUnknown> ob; pthread_mutex_lock(&o_->d_->mu_); ob = std::move(o_->d_->recordset); o_->d_->recordset = std::move(nb); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_recordset(IDispatch **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->recordset, IID_IDispatch_ev, reinterpret_cast<void **>(p)); }
        HRESULT WINAPI put_dataFld(BSTR v) override { std::u16string s; if (!read_bstr_ev(v, s)) return E_INVALIDARG; pthread_mutex_lock(&o_->d_->mu_); o_->d_->data_fld = std::move(s); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_dataFld(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->data_fld; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, !s.empty(), p); }
        HRESULT WINAPI putref_boundElements(void *v) override { tt::SelfPin<HtmlEventObj> pin(o_); auto nb = box_from_guest(v); tt::ComBox<tt::IUnknown> ob; pthread_mutex_lock(&o_->d_->mu_); ob = std::move(o_->d_->bound_elements); o_->d_->bound_elements = std::move(nb); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_boundElements(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->bound_elements, IID_IUnknown, p); }
        HRESULT WINAPI put_repeat(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->repeat = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_repeat(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->repeat) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI put_srcUrn(BSTR v) override { std::u16string s; if (!read_bstr_ev(v, s)) return E_INVALIDARG; pthread_mutex_lock(&o_->d_->mu_); o_->d_->src_urn = std::move(s); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_srcUrn(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->src_urn; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, !s.empty(), p); }
        HRESULT WINAPI putref_srcElement(void *v) override { tt::SelfPin<HtmlEventObj> pin(o_); auto nb = box_from_guest(v); tt::ComBox<tt::IUnknown> ob; pthread_mutex_lock(&o_->d_->mu_); ob = std::move(o_->d_->src_elem); o_->d_->src_elem = std::move(nb); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_srcElement(void **p) override { return o_->get_srcElement(p); }
        HRESULT WINAPI put_altKey(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->alt_key = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_altKey(VARIANT_BOOL *p) override { return o_->get_altKey(p); }
        HRESULT WINAPI put_ctrlKey(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->ctrl_key = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) override { return o_->get_ctrlKey(p); }
        HRESULT WINAPI put_shiftKey(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->shift_key = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) override { return o_->get_shiftKey(p); }
        HRESULT WINAPI putref_fromElement(void *v) override { tt::SelfPin<HtmlEventObj> pin(o_); auto nb = box_from_guest(v); tt::ComBox<tt::IUnknown> ob; pthread_mutex_lock(&o_->d_->mu_); ob = std::move(o_->d_->from_elem); o_->d_->from_elem = std::move(nb); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_fromElement(void **p) override { return o_->get_fromElement(p); }
        HRESULT WINAPI putref_toElement(void *v) override { tt::SelfPin<HtmlEventObj> pin(o_); auto nb = box_from_guest(v); tt::ComBox<tt::IUnknown> ob; pthread_mutex_lock(&o_->d_->mu_); ob = std::move(o_->d_->to_elem); o_->d_->to_elem = std::move(nb); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_toElement(void **p) override { return o_->get_toElement(p); }
        HRESULT WINAPI put_button(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->button = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_button(LONG *p) override { return o_->get_button(p); }
        HRESULT WINAPI put_type(BSTR v) override { bool is_null = false; std::u16string s; if (!read_bstr_ev(v, s, &is_null)) return E_INVALIDARG; pthread_mutex_lock(&o_->d_->mu_); o_->d_->type = std::move(s); o_->d_->has_type = !is_null; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_type(BSTR *p) override { return o_->get_type(p); }
        HRESULT WINAPI put_qualifier(BSTR v) override { std::u16string s; if (!read_bstr_ev(v, s)) return E_INVALIDARG; pthread_mutex_lock(&o_->d_->mu_); o_->d_->qualifier = std::move(s); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_qualifier(BSTR *p) override { return o_->get_qualifier(p); }
        HRESULT WINAPI put_reason(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->reason = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_reason(LONG *p) override { return o_->get_reason(p); }
        HRESULT WINAPI put_x(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->x = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_x(LONG *p) override { return o_->get_x(p); }
        HRESULT WINAPI put_y(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->y = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_y(LONG *p) override { return o_->get_y(p); }
        HRESULT WINAPI put_clientX(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->client_x = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_clientX(LONG *p) override { return o_->get_clientX(p); }
        HRESULT WINAPI put_clientY(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->client_y = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_clientY(LONG *p) override { return o_->get_clientY(p); }
        HRESULT WINAPI put_offsetX(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->offset_x = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_offsetX(LONG *p) override { return o_->get_offsetX(p); }
        HRESULT WINAPI put_offsetY(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->offset_y = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_offsetY(LONG *p) override { return o_->get_offsetY(p); }
        HRESULT WINAPI put_screenX(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->screen_x = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_screenX(LONG *p) override { return o_->get_screenX(p); }
        HRESULT WINAPI put_screenY(LONG v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->screen_y = v; pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_screenY(LONG *p) override { return o_->get_screenY(p); }
        HRESULT WINAPI putref_srcFilter(IDispatch *v) override { tt::SelfPin<HtmlEventObj> pin(o_); auto nb = box_from_guest(v); tt::ComBox<tt::IUnknown> ob; pthread_mutex_lock(&o_->d_->mu_); ob = std::move(o_->d_->src_filter); o_->d_->src_filter = std::move(nb); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_srcFilter(IDispatch **p) override { return o_->get_srcFilter(p); }
        HRESULT WINAPI get_dataTransfer(void **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            tt::ComBox<tt::IUnknown> cur;
            bool synth = false;
            bool is_cb = false, is_dnd = false;
            pthread_mutex_lock(&o_->d_->mu_);
            {
                std::u16string_view tv(o_->d_->type);
                is_cb = (tt_u16_ieq(tv, u"copy") || tt_u16_ieq(tv, u"cut") || tt_u16_ieq(tv, u"paste") ||
                         tt_u16_ieq(tv, u"beforecopy") || tt_u16_ieq(tv, u"beforecut") || tt_u16_ieq(tv, u"beforepaste"));
                is_dnd = (tt_u16_ieq(tv, u"drag") || tt_u16_ieq(tv, u"dragstart") || tt_u16_ieq(tv, u"dragenter") ||
                          tt_u16_ieq(tv, u"dragover") || tt_u16_ieq(tv, u"dragleave") || tt_u16_ieq(tv, u"drop") || tt_u16_ieq(tv, u"dragend"));
            }
            cur = o_->d_->data_transfer;
            synth = o_->d_->from_create_event_object;
            pthread_mutex_unlock(&o_->d_->mu_);
            if (cur) {
                return qi_com_box_locked(o_->d_->mu_, o_->d_->data_transfer, IID_IUnknown, p);
            }
            /* Win11 26100 (S149-RP-06): synthetic createEventObject() events have NULL dataTransfer even for "drop". */
            if (synth) return S_OK;
            if (!is_cb && !is_dnd) return S_OK;
            void *raw = nullptr;
            HRESULT hr = tt_mshtml_create_data_transfer(is_cb, &raw);
            if (hr < 0 || !raw) return hr < 0 ? hr : E_OUTOFMEMORY;
            auto *u = static_cast<tt::IUnknown *>(raw);
            auto nb = tt::ComBox<tt::IUnknown>::retain(u);
            u->Release();
            if (!nb) return E_OUTOFMEMORY;
            pthread_mutex_lock(&o_->d_->mu_);
            if (!o_->d_->data_transfer) o_->d_->data_transfer = std::move(nb);
            pthread_mutex_unlock(&o_->d_->mu_);
            return qi_com_box_locked(o_->d_->mu_, o_->d_->data_transfer, IID_IUnknown, p);
        }
    } ev2_{ this };

    struct Ev3Sub final : public IHTMLEventObj3_ev {
        HtmlEventObj *o_;
        explicit Ev3Sub(HtmlEventObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_contentOverflow(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI put_shiftLeft(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->shift_left = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_shiftLeft(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->shift_left) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI put_altLeft(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->alt_left = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_altLeft(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->alt_left) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI put_ctrlLeft(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->ctrl_left = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_ctrlLeft(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->ctrl_left) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI get_imeCompositionChange(LONG_PTR *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG_PTR))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_imeNotifyCommand(LONG_PTR *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG_PTR))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_imeNotifyData(LONG_PTR *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG_PTR))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_imeRequest(LONG_PTR *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG_PTR))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_imeRequestData(LONG_PTR *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG_PTR))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_keyboardLayout(LONG_PTR *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG_PTR))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_behaviorCookie(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_behaviorPart(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_nextPage(BSTR *p) override { return mshtml_alloc_bstr_opt(u"", false, p); }
    } ev3_{ this };

    struct Ev4Sub final : public IHTMLEventObj4_ev {
        HtmlEventObj *o_;
        explicit Ev4Sub(HtmlEventObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_wheelDelta(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->wheel_delta); return S_OK; }
    } ev4_{ this };

    struct Ev5Sub final : public IHTMLEventObj5_ev {
        HtmlEventObj *o_;
        explicit Ev5Sub(HtmlEventObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI put_url(BSTR v) override
        {
            if (o_->d_->kind != EventKind::StorageEvent) return kDispEMember_ev;
            if (!v) return E_POINTER;
            std::u16string s;
            if (!read_bstr_ev(v, s)) return E_INVALIDARG;
            pthread_mutex_lock(&o_->d_->mu_);
            o_->d_->storage_url = std::move(s);
            o_->d_->has_storage_url = true;
            pthread_mutex_unlock(&o_->d_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_url(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->storage_url; bool h = o_->d_->has_storage_url; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
        HRESULT WINAPI put_data(BSTR v) override { std::u16string s; if (!read_bstr_ev(v, s)) return E_INVALIDARG; pthread_mutex_lock(&o_->d_->mu_); o_->d_->msg_data = std::move(s); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_data(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->msg_data; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, !s.empty(), p); }
        HRESULT WINAPI get_source(IDispatch **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->msg_source, IID_IDispatch_ev, reinterpret_cast<void **>(p)); }
        HRESULT WINAPI put_origin(BSTR) override { return kDispEMember_ev; }
        HRESULT WINAPI get_origin(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->msg_origin; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, !s.empty(), p); }
        HRESULT WINAPI put_issession(VARIANT_BOOL v) override { pthread_mutex_lock(&o_->d_->mu_); o_->d_->is_session = (v != VARIANT_FALSE); pthread_mutex_unlock(&o_->d_->mu_); return S_OK; }
        HRESULT WINAPI get_issession(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->is_session) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    } ev5_{ this };

    struct Ev6Sub final : public IHTMLEventObj6_ev {
        HtmlEventObj *o_;
        explicit Ev6Sub(HtmlEventObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_actionURL(BSTR *p) override { return mshtml_alloc_bstr_opt(u"", false, p); }
        HRESULT WINAPI get_buttonID(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    } ev6_{ this };

public:
    explicit HtmlEventObj(std::shared_ptr<EventData> d) : d_(std::move(d)) { reg_html_ev(this); }
    ~HtmlEventObj() { unreg_html_ev(this); }
    std::shared_ptr<EventData> data() const { return d_; }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_TitaniaEventData_priv) { AddRef(); *ppv = this; return S_OK; }
        if (giid == IID_IUnknown || giid == IID_IDispatch_ev || giid == IID_IHTMLEventObj_ev) { AddRef(); *ppv = static_cast<IHTMLEventObj_ev *>(this); return S_OK; }
        if (giid == IID_IHTMLEventObj2_ev) { AddRef(); *ppv = static_cast<IHTMLEventObj2_ev *>(&ev2_); return S_OK; }
        if (giid == IID_IHTMLEventObj3_ev) { AddRef(); *ppv = static_cast<IHTMLEventObj3_ev *>(&ev3_); return S_OK; }
        if (giid == IID_IHTMLEventObj4_ev) { AddRef(); *ppv = static_cast<IHTMLEventObj4_ev *>(&ev4_); return S_OK; }
        if (giid == IID_IHTMLEventObj5_ev) { AddRef(); *ppv = static_cast<IHTMLEventObj5_ev *>(&ev5_); return S_OK; }
        if (giid == IID_IHTMLEventObj6_ev) { AddRef(); *ppv = static_cast<IHTMLEventObj6_ev *>(&ev6_); return S_OK; }
        if (giid == IID_IDispatchEx_ev)    { AddRef(); *ppv = static_cast<IDispatchEx_ev *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER;
        *t = nullptr;
        return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispCEventObj_ev, t) : kDispEBadIdx_ev;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)c, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) ||
            !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < c; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        return kDispEUnknown_ev;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        if (id == 1005 && (flags & 3) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object MSEventObj]", &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        return kDispEMember_ev;
    }
    HRESULT WINAPI get_srcElement(void **p) override
    {
        return qi_com_box_locked(d_->mu_, d_->src_elem, IID_IHTMLElement_ev, p);
    }
    HRESULT WINAPI get_altKey(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->alt_key) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->ctrl_key) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->shift_key) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_returnValue(VARIANT v) override
    {
        tt::SelfPin<HtmlEventObj> self_pin(this);
        auto box = VariantBox::copy_from(v);
        if (!box) return E_OUTOFMEMORY;
        std::shared_ptr<VariantBox> old;
        pthread_mutex_lock(&d_->mu_);
        old = std::move(d_->return_val);
        d_->return_val = std::move(box);
        if (v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE && d_->cancelable) d_->default_prevented = true;
        pthread_mutex_unlock(&d_->mu_);
        return S_OK;
    }
    HRESULT WINAPI get_returnValue(VARIANT *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(p);
        std::shared_ptr<VariantBox> snap;
        pthread_mutex_lock(&d_->mu_);
        snap = d_->return_val;
        bool ie9 = d_->ie9_mode;
        pthread_mutex_unlock(&d_->mu_);
        if (snap) return copy_variant_box_ev(std::move(snap), p);
        if (ie9) { p->vt = VT_BOOL; p->boolVal = VARIANT_TRUE; }
        return S_OK;
    }
    HRESULT WINAPI put_cancelBubble(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&d_->mu_);
        d_->cancel_bubble = (v != VARIANT_FALSE);
        if (d_->cancel_bubble) d_->propagation_stopped = true;
        pthread_mutex_unlock(&d_->mu_);
        return S_OK;
    }
    HRESULT WINAPI get_cancelBubble(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&d_->mu_);
        bool cb = d_->cancel_bubble || d_->propagation_stopped;
        pthread_mutex_unlock(&d_->mu_);
        *p = cb ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_fromElement(void **p) override { return qi_com_box_locked(d_->mu_, d_->from_elem, IID_IHTMLElement_ev, p); }
    HRESULT WINAPI get_toElement(void **p) override { return qi_com_box_locked(d_->mu_, d_->to_elem, IID_IHTMLElement_ev, p); }
    HRESULT WINAPI put_keyCode(LONG v) override { pthread_mutex_lock(&d_->mu_); d_->key_code = v; pthread_mutex_unlock(&d_->mu_); return S_OK; }
    HRESULT WINAPI get_keyCode(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->key_code); return S_OK; }
    HRESULT WINAPI get_button(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->button); return S_OK; }
    HRESULT WINAPI get_type(BSTR *p) override { pthread_mutex_lock(&d_->mu_); std::u16string s = d_->type; bool h = d_->has_type; pthread_mutex_unlock(&d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
    HRESULT WINAPI get_qualifier(BSTR *p) override { pthread_mutex_lock(&d_->mu_); std::u16string s = d_->qualifier; pthread_mutex_unlock(&d_->mu_); return mshtml_alloc_bstr_opt(s, !s.empty(), p); }
    HRESULT WINAPI get_reason(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->reason); return S_OK; }
    HRESULT WINAPI get_x(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->x); return S_OK; }
    HRESULT WINAPI get_y(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->y); return S_OK; }
    HRESULT WINAPI get_clientX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->client_x); return S_OK; }
    HRESULT WINAPI get_clientY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->client_y); return S_OK; }
    HRESULT WINAPI get_offsetX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->offset_x); return S_OK; }
    HRESULT WINAPI get_offsetY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->offset_y); return S_OK; }
    HRESULT WINAPI get_screenX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->screen_x); return S_OK; }
    HRESULT WINAPI get_screenY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->screen_y); return S_OK; }
    HRESULT WINAPI get_srcFilter(IDispatch **p) override { return qi_com_box_locked(d_->mu_, d_->src_filter, IID_IDispatch_ev, reinterpret_cast<void **>(p)); }
};

/* ---- DomEventObj (IDOMEvent + selective subtype interfaces; does NOT QI for IHTMLEventObj) ---- */
EV_GUID(IID_TitaniaDomEvent_priv, 0x7A4B92E2, 0x51C3, 0x4E1F, 0xA8,0x3D, 0x19,0x77,0xE4,0x0B,0x55,0x2C);

class DomEventObj final : public IDOMEvent_ev {
    LONG refs_ = 1;
    std::shared_ptr<EventData> d_;

    struct DispExSub final : public IDispatchEx_ev {
        DomEventObj *o_;
        explicit DispExSub(DomEventObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR name, DWORD, DISPID *pid) override
        {
            if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
            *pid = -1;
            std::u16string nm;
            if (!read_bstr_ev(name, nm)) return kDispEUnknown_ev;
            if (tt_u16_ieq(nm, u"data")) { *pid = 1001; return S_OK; }
            if (tt_u16_ieq(nm, u"origin")) { *pid = 1002; return S_OK; }
            if (tt_u16_ieq(nm, u"source")) { *pid = 1003; return S_OK; }
            if (tt_u16_ieq(nm, u"type")) { *pid = 1004; return S_OK; }
            if (tt_u16_ieq(nm, u"toString")) { *pid = 1005; return S_OK; }
            return kDispEUnknown_ev;
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, void *) override
        {
            return o_->Invoke(id, IID_IUnknown, l, f, dp, res, ei, nullptr);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (p && tt_mem_writable(p, sizeof(BSTR))) *p = nullptr; return kDispEMember_ev; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (p && tt_mem_writable(p, sizeof(DISPID))) *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    } dispex_{ this };

    struct UIEvSub final : public IDOMUIEvent_ev {
        DomEventObj *o_;
        explicit UIEvSub(DomEventObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_view(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->view, IID_IHTMLWindow2_ev, p); }
        HRESULT WINAPI get_detail(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->detail); return S_OK; }
        HRESULT WINAPI initUIEvent(BSTR evType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable, void *view, LONG detail) override
        {
            tt::SelfPin<DomEventObj> self_pin(o_);
            HRESULT hr = o_->initEvent(evType, canBubble, cancelable);
            if (hr < 0) return hr;
            auto nb = box_from_guest(view);
            tt::ComBox<tt::IUnknown> ob;
            pthread_mutex_lock(&o_->d_->mu_);
            ob = std::move(o_->d_->view); o_->d_->view = std::move(nb);
            o_->d_->detail = detail;
            pthread_mutex_unlock(&o_->d_->mu_);
            return S_OK;
        }
    } ui_{ this };

    struct MouseEvSub final : public IDOMMouseEvent_ev {
        DomEventObj *o_;
        explicit MouseEvSub(DomEventObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_screenX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->screen_x); return S_OK; }
        HRESULT WINAPI get_screenY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->screen_y); return S_OK; }
        HRESULT WINAPI get_clientX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->client_x); return S_OK; }
        HRESULT WINAPI get_clientY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->client_y); return S_OK; }
        HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->ctrl_key) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->shift_key) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI get_altKey(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->alt_key) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI get_metaKey(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->meta_key) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI get_button(USHORT *p) override { if (!p || !tt_mem_writable(p, sizeof(USHORT))) return E_POINTER; *p = (USHORT)tt::locked_copy(o_->d_->mu_, o_->d_->button); return S_OK; }
        HRESULT WINAPI get_relatedTarget(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->related_target, IID_IEventTarget_ev, p); }
        HRESULT WINAPI initMouseEvent(BSTR evType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                      void *viewArg, LONG detailArg, LONG sx, LONG sy, LONG cx, LONG cy,
                                      VARIANT_BOOL ctrl, VARIANT_BOOL alt, VARIANT_BOOL shift, VARIANT_BOOL meta,
                                      USHORT btn, void *relTarget) override
        {
            tt::SelfPin<DomEventObj> self_pin(o_);
            HRESULT hr = o_->ui_.initUIEvent(evType, canBubble, cancelable, viewArg, detailArg);
            if (hr < 0) return hr;
            auto nr = box_from_guest(relTarget);
            tt::ComBox<tt::IUnknown> old_r;
            pthread_mutex_lock(&o_->d_->mu_);
            o_->d_->screen_x = sx; o_->d_->screen_y = sy;
            o_->d_->client_x = cx; o_->d_->client_y = cy;
            o_->d_->ctrl_key = (ctrl != VARIANT_FALSE); o_->d_->alt_key = (alt != VARIANT_FALSE);
            o_->d_->shift_key = (shift != VARIANT_FALSE); o_->d_->meta_key = (meta != VARIANT_FALSE);
            o_->d_->button = (LONG)btn;
            old_r = std::move(o_->d_->related_target); o_->d_->related_target = std::move(nr);
            pthread_mutex_unlock(&o_->d_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getModifierState(BSTR keyArg, VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            *p = VARIANT_FALSE;
            std::u16string k;
            if (!read_bstr_ev(keyArg, k)) return E_INVALIDARG;
            VARIANT_BOOL st = VARIANT_FALSE;
            pthread_mutex_lock(&o_->d_->mu_);
            if (tt_u16_ieq(k, u"Control")) st = o_->d_->ctrl_key ? VARIANT_TRUE : VARIANT_FALSE;
            else if (tt_u16_ieq(k, u"Shift")) st = o_->d_->shift_key ? VARIANT_TRUE : VARIANT_FALSE;
            else if (tt_u16_ieq(k, u"Alt")) st = o_->d_->alt_key ? VARIANT_TRUE : VARIANT_FALSE;
            else if (tt_u16_ieq(k, u"Meta")) st = o_->d_->meta_key ? VARIANT_TRUE : VARIANT_FALSE;
            pthread_mutex_unlock(&o_->d_->mu_);
            *p = st;
            return S_OK;
        }
        HRESULT WINAPI get_buttons(USHORT *p) override { if (!p || !tt_mem_writable(p, sizeof(USHORT))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->buttons); return S_OK; }
        HRESULT WINAPI get_fromElement(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->from_elem, IID_IHTMLElement_ev, p); }
        HRESULT WINAPI get_toElement(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->to_elem, IID_IHTMLElement_ev, p); }
        HRESULT WINAPI get_x(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->x); return S_OK; }
        HRESULT WINAPI get_y(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->y); return S_OK; }
        HRESULT WINAPI get_offsetX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->offset_x); return S_OK; }
        HRESULT WINAPI get_offsetY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->offset_y); return S_OK; }
        HRESULT WINAPI get_pageX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->page_x); return S_OK; }
        HRESULT WINAPI get_pageY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->page_y); return S_OK; }
        HRESULT WINAPI get_layerX(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->layer_x); return S_OK; }
        HRESULT WINAPI get_layerY(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->layer_y); return S_OK; }
        HRESULT WINAPI get_which(USHORT *p) override { if (!p || !tt_mem_writable(p, sizeof(USHORT))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->which); return S_OK; }
    } mouse_{ this };

    struct KeyEvSub final : public IDOMKeyboardEvent_ev {
        DomEventObj *o_;
        explicit KeyEvSub(DomEventObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_key(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->key; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr(s, p); }
        HRESULT WINAPI get_location(ULONG *p) override { if (!p || !tt_mem_writable(p, sizeof(ULONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->location); return S_OK; }
        HRESULT WINAPI get_ctrlKey(VARIANT_BOOL *p) override { return o_->mouse_.get_ctrlKey(p); }
        HRESULT WINAPI get_shiftKey(VARIANT_BOOL *p) override { return o_->mouse_.get_shiftKey(p); }
        HRESULT WINAPI get_altKey(VARIANT_BOOL *p) override { return o_->mouse_.get_altKey(p); }
        HRESULT WINAPI get_metaKey(VARIANT_BOOL *p) override { return o_->mouse_.get_metaKey(p); }
        HRESULT WINAPI get_repeat(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->repeat) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI getModifierState(BSTR k, VARIANT_BOOL *p) override { return o_->mouse_.getModifierState(k, p); }
        HRESULT WINAPI initKeyboardEvent(BSTR evType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                         void *viewArg, BSTR keyArg, ULONG locArg, BSTR mods,
                                         VARIANT_BOOL rep, BSTR loc) override
        {
            tt::SelfPin<DomEventObj> self_pin(o_);
            HRESULT hr = o_->ui_.initUIEvent(evType, canBubble, cancelable, viewArg, 0);
            if (hr < 0) return hr;
            std::u16string ks, ms, ls;
            if (!read_bstr_ev(keyArg, ks) || !read_bstr_ev(mods, ms) || !read_bstr_ev(loc, ls)) return E_INVALIDARG;
            std::u16string ml = tt_u16_ascii_lower(ms);
            pthread_mutex_lock(&o_->d_->mu_);
            o_->d_->key = std::move(ks);
            o_->d_->location = locArg;
            o_->d_->repeat = (rep != VARIANT_FALSE);
            o_->d_->locale = std::move(ls);
            o_->d_->ctrl_key = (ml.find(u"control") != std::u16string::npos);
            o_->d_->shift_key = (ml.find(u"shift") != std::u16string::npos);
            o_->d_->alt_key = (ml.find(u"alt") != std::u16string::npos);
            o_->d_->meta_key = (ml.find(u"meta") != std::u16string::npos);
            pthread_mutex_unlock(&o_->d_->mu_);
            return S_OK;
        }
        HRESULT WINAPI get_keyCode(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->key_code); return S_OK; }
        HRESULT WINAPI get_charCode(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = tt::locked_copy(o_->d_->mu_, o_->d_->char_code); return S_OK; }
        HRESULT WINAPI get_which(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = (LONG)tt::locked_copy(o_->d_->mu_, o_->d_->which); return S_OK; }
        HRESULT WINAPI get_ie9_char(VARIANT *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(p); p->vt = VT_NULL; return S_OK; }
        HRESULT WINAPI get_locale(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->locale; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr(s, p); }
    } key_{ this };

    struct CustomEvSub final : public IDOMCustomEvent_ev {
        DomEventObj *o_;
        explicit CustomEvSub(DomEventObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_detail(VARIANT *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(p);
            std::shared_ptr<VariantBox> snap;
            pthread_mutex_lock(&o_->d_->mu_);
            snap = o_->d_->custom_detail;
            pthread_mutex_unlock(&o_->d_->mu_);
            if (snap) return copy_variant_box_ev(std::move(snap), p);
            return S_OK;
        }
        HRESULT WINAPI initCustomEvent(BSTR evType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable, VARIANT *detail) override
        {
            tt::SelfPin<DomEventObj> self_pin(o_);
            HRESULT hr = o_->initEvent(evType, canBubble, cancelable);
            if (hr < 0) return hr;
            std::shared_ptr<VariantBox> nb, ob;
            if (detail) {
                if (!tt_mem_readable(detail, sizeof(VARIANT))) return E_POINTER;
                nb = VariantBox::copy_from(*detail);
                if (!nb) return E_OUTOFMEMORY;
            }
            pthread_mutex_lock(&o_->d_->mu_);
            ob = std::move(o_->d_->custom_detail);
            o_->d_->custom_detail = std::move(nb);
            pthread_mutex_unlock(&o_->d_->mu_);
            return S_OK;
        }
    } custom_{ this };

    struct MsgEvSub final : public IDOMMessageEvent_ev {
        DomEventObj *o_;
        explicit MsgEvSub(DomEventObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_data(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->msg_data; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr(s, p); }
        HRESULT WINAPI get_origin(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->msg_origin; bool h = o_->d_->has_msg_origin; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
        HRESULT WINAPI get_source(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->msg_source, IID_IHTMLWindow2_ev, p); }
        HRESULT WINAPI initMessageEvent(BSTR evType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                        BSTR data, BSTR origin, BSTR lastId, void *source) override
        {
            tt::SelfPin<DomEventObj> self_pin(o_);
            HRESULT hr = o_->initEvent(evType, canBubble, cancelable);
            if (hr < 0) return hr;
            bool nd = false, no = false, nl = false;
            std::u16string ds, os, ls;
            if (!read_bstr_ev(data, ds, &nd) || !read_bstr_ev(origin, os, &no) || !read_bstr_ev(lastId, ls, &nl)) return E_INVALIDARG;
            auto ns = box_from_guest(source);
            tt::ComBox<tt::IUnknown> old_s;
            pthread_mutex_lock(&o_->d_->mu_);
            if (!nd) { o_->d_->msg_data = std::move(ds); o_->d_->has_msg_data = true; }
            if (!no) { o_->d_->msg_origin = std::move(os); o_->d_->has_msg_origin = true; }
            if (!nl) { o_->d_->msg_last_id = std::move(ls); }
            old_s = std::move(o_->d_->msg_source); o_->d_->msg_source = std::move(ns);
            pthread_mutex_unlock(&o_->d_->mu_);
            return S_OK;
        }
    } msg_{ this };

    struct StorageEvSub final : public IDOMStorageEvent_ev {
        DomEventObj *o_;
        explicit StorageEvSub(DomEventObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return o_->GetIDsOfNames(r, n, c, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, res, ei, ae); }
        HRESULT WINAPI get_key(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->storage_key; bool h = o_->d_->has_storage_key; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
        HRESULT WINAPI get_oldValue(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->storage_old; bool h = o_->d_->has_storage_old; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
        HRESULT WINAPI get_newValue(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->storage_new; bool h = o_->d_->has_storage_new; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
        HRESULT WINAPI get_url(BSTR *p) override { pthread_mutex_lock(&o_->d_->mu_); std::u16string s = o_->d_->storage_url; bool h = o_->d_->has_storage_url; pthread_mutex_unlock(&o_->d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
        HRESULT WINAPI get_storageArea(void **p) override { return qi_com_box_locked(o_->d_->mu_, o_->d_->storage_area, IID_IDispatch_ev, p); }
        HRESULT WINAPI initStorageEvent(BSTR evType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable,
                                        BSTR keyArg, BSTR oldArg, BSTR newArg, BSTR urlArg, void *area) override
        {
            tt::SelfPin<DomEventObj> self_pin(o_);
            HRESULT hr = o_->initEvent(evType, canBubble, cancelable);
            if (hr < 0) return hr;
            bool nk = false, no = false, nn = false, nu = false;
            std::u16string ks, os, ns, us;
            if (!read_bstr_ev(keyArg, ks, &nk) || !read_bstr_ev(oldArg, os, &no) ||
                !read_bstr_ev(newArg, ns, &nn) || !read_bstr_ev(urlArg, us, &nu)) return E_INVALIDARG;
            auto na = box_from_guest(area);
            tt::ComBox<tt::IUnknown> old_a;
            pthread_mutex_lock(&o_->d_->mu_);
            o_->d_->storage_key = std::move(ks); o_->d_->has_storage_key = !nk;
            o_->d_->storage_old = std::move(os); o_->d_->has_storage_old = !no;
            o_->d_->storage_new = std::move(ns); o_->d_->has_storage_new = !nn;
            o_->d_->storage_url = std::move(us); o_->d_->has_storage_url = !nu;
            old_a = std::move(o_->d_->storage_area); o_->d_->storage_area = std::move(na);
            pthread_mutex_unlock(&o_->d_->mu_);
            return S_OK;
        }
    } storage_{ this };

public:
    explicit DomEventObj(std::shared_ptr<EventData> d) : d_(std::move(d)) { reg_dom_ev(this); }
    ~DomEventObj() { unreg_dom_ev(this); }
    std::shared_ptr<EventData> data() const { return d_; }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_TitaniaDomEvent_priv) { AddRef(); *ppv = this; return S_OK; }
        if (giid == IID_IUnknown || giid == IID_IDispatch_ev || giid == IID_IDOMEvent_ev) {
            AddRef(); *ppv = static_cast<IDOMEvent_ev *>(this); return S_OK;
        }
        if (giid == IID_IDispatchEx_ev) { AddRef(); *ppv = static_cast<IDispatchEx_ev *>(&dispex_); return S_OK; }
        EventKind k = d_->kind;
        if (giid == IID_IDOMUIEvent_ev && (k == EventKind::UIEvent || k == EventKind::MouseEvent || k == EventKind::KeyboardEvent)) {
            AddRef(); *ppv = static_cast<IDOMUIEvent_ev *>(&ui_); return S_OK;
        }
        if (giid == IID_IDOMMouseEvent_ev && k == EventKind::MouseEvent) {
            AddRef(); *ppv = static_cast<IDOMMouseEvent_ev *>(&mouse_); return S_OK;
        }
        if (giid == IID_IDOMKeyboardEvent_ev && k == EventKind::KeyboardEvent) {
            AddRef(); *ppv = static_cast<IDOMKeyboardEvent_ev *>(&key_); return S_OK;
        }
        if (giid == IID_IDOMCustomEvent_ev && k == EventKind::CustomEvent) {
            AddRef(); *ppv = static_cast<IDOMCustomEvent_ev *>(&custom_); return S_OK;
        }
        if (giid == IID_IDOMMessageEvent_ev && k == EventKind::MessageEvent) {
            AddRef(); *ppv = static_cast<IDOMMessageEvent_ev *>(&msg_); return S_OK;
        }
        if (giid == IID_IDOMStorageEvent_ev && k == EventKind::StorageEvent) {
            AddRef(); *ppv = static_cast<IDOMStorageEvent_ev *>(&storage_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER;
        *t = nullptr;
        return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispDOMEvent_ev, t) : kDispEBadIdx_ev;
    }
    [[gnu::noinline]] HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)c, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) ||
            !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < c; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_peek_copy(&name0, names, sizeof(name0))) return E_POINTER;
        std::u16string nm;
        bool oom = false;
        if (!tt_peek_guest_wstr(name0, nm, false, &oom)) return oom ? E_OUTOFMEMORY : kDispEUnknown_ev;
        DISPID found = -1;
        if (tt_u16_ieq(nm, u"data")) found = 1001;
        else if (tt_u16_ieq(nm, u"origin")) found = 1002;
        else if (tt_u16_ieq(nm, u"source")) found = 1003;
        else if (tt_u16_ieq(nm, u"type")) found = 1004;
        else return kDispEUnknown_ev;
        return tt_poke_copy(&ids[0], &found, sizeof(found)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if ((flags & 2) && res) {
            if (id == 0) {
                BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object Event]", &b);
                if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
                return hr;
            }
            if (id == 1001 && d_->kind == EventKind::MessageEvent) {
                pthread_mutex_lock(&d_->mu_);
                bool has = d_->has_msg_data;
                std::u16string s = d_->msg_data;
                pthread_mutex_unlock(&d_->mu_);
                if (!has) return S_OK;
                BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(s, &b);
                if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
                return hr;
            }
            if (id == 1002 && d_->kind == EventKind::MessageEvent) {
                BSTR b = nullptr; HRESULT hr = msg_.get_origin(&b);
                if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
                return hr;
            }
            if (id == 1003 && d_->kind == EventKind::MessageEvent) {
                void *w = nullptr; HRESULT hr = msg_.get_source(&w);
                if (hr >= 0) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(w); }
                return hr;
            }
            if (id == 1004) {
                BSTR b = nullptr; HRESULT hr = get_type(&b);
                if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
                return hr;
            }
        }
        if (id == 1005 && (flags & 3) && res) {
            const char16_t *ts = u"[object Event]";
            switch (d_->kind) {
            case EventKind::StorageEvent:  ts = u"[object StorageEvent]"; break;
            case EventKind::MessageEvent:  ts = u"[object MessageEvent]"; break;
            case EventKind::MouseEvent:    ts = u"[object MouseEvent]"; break;
            case EventKind::KeyboardEvent: ts = u"[object KeyboardEvent]"; break;
            case EventKind::CustomEvent:   ts = u"[object CustomEvent]"; break;
            case EventKind::UIEvent:       ts = u"[object UIEvent]"; break;
            default: break;
            }
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(ts, &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        return kDispEMember_ev;
    }

    HRESULT WINAPI get_bubbles(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->bubbles) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_cancelable(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->cancelable) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_currentTarget(void **p) override { return qi_com_box_locked(d_->mu_, d_->current_target, IID_IEventTarget_ev, p); }
    HRESULT WINAPI get_defaultPrevented(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->default_prevented) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_eventPhase(USHORT *p) override { if (!p || !tt_mem_writable(p, sizeof(USHORT))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->event_phase); return S_OK; }
    HRESULT WINAPI get_target(void **p) override { return qi_com_box_locked(d_->mu_, d_->target, IID_IEventTarget_ev, p); }
    HRESULT WINAPI get_timeStamp(ULONGLONG *p) override { if (!p || !tt_mem_writable(p, sizeof(ULONGLONG))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->time_stamp); return S_OK; }
    HRESULT WINAPI get_type(BSTR *p) override { pthread_mutex_lock(&d_->mu_); std::u16string s = d_->type; bool h = d_->has_type; pthread_mutex_unlock(&d_->mu_); return mshtml_alloc_bstr_opt(s, h, p); }
    HRESULT WINAPI initEvent(BSTR evType, VARIANT_BOOL canBubble, VARIANT_BOOL cancelable) override
    {
        bool is_null = false;
        std::u16string s;
        if (!read_bstr_ev(evType, s, &is_null)) return E_INVALIDARG;
        pthread_mutex_lock(&d_->mu_);
        d_->type = std::move(s);
        d_->has_type = !is_null;
        d_->bubbles = (canBubble != VARIANT_FALSE);
        d_->cancelable = (cancelable != VARIANT_FALSE);
        d_->default_prevented = false;
        d_->propagation_stopped = false;
        d_->immediate_stopped = false;
        d_->cancel_bubble = false;
        pthread_mutex_unlock(&d_->mu_);
        return S_OK;
    }
    HRESULT WINAPI preventDefault() override
    {
        pthread_mutex_lock(&d_->mu_);
        if (d_->cancelable) d_->default_prevented = true;
        pthread_mutex_unlock(&d_->mu_);
        return S_OK;
    }
    HRESULT WINAPI stopPropagation() override
    {
        pthread_mutex_lock(&d_->mu_);
        d_->propagation_stopped = true;
        d_->cancel_bubble = true;
        pthread_mutex_unlock(&d_->mu_);
        return S_OK;
    }
    HRESULT WINAPI stopImmediatePropagation() override
    {
        pthread_mutex_lock(&d_->mu_);
        d_->propagation_stopped = true;
        d_->immediate_stopped = true;
        d_->cancel_bubble = true;
        pthread_mutex_unlock(&d_->mu_);
        return S_OK;
    }
    HRESULT WINAPI get_isTrusted(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = tt::locked_copy(d_->mu_, d_->is_trusted) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_cancelBubble(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&d_->mu_);
        d_->cancel_bubble = (v != VARIANT_FALSE);
        if (d_->cancel_bubble) d_->propagation_stopped = true;
        pthread_mutex_unlock(&d_->mu_);
        return S_OK;
    }
    HRESULT WINAPI get_cancelBubble(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&d_->mu_);
        bool cb = d_->cancel_bubble || d_->propagation_stopped;
        pthread_mutex_unlock(&d_->mu_);
        *p = cb ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_srcElement(void **p) override { return qi_com_box_locked(d_->mu_, d_->src_elem, IID_IHTMLElement_ev, p); }
};

/* ---- EventTargetStore ---- */
struct EvRemovedFlag {
    std::atomic<uint32_t> refs{1};
    std::atomic<bool> flag{false};
    void addref() { refs.fetch_add(1, std::memory_order_relaxed); }
    void release() { if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) TT_COM_DELETE_THIS(); }
};

struct EvRemovedPtr {
    EvRemovedFlag *p = nullptr;
    EvRemovedPtr() = default;
    explicit EvRemovedPtr(EvRemovedFlag *raw) noexcept : p(raw) {}
    EvRemovedPtr(const EvRemovedPtr &o) noexcept : p(o.p) { if (p) p->addref(); }
    EvRemovedPtr(EvRemovedPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    EvRemovedPtr &operator=(const EvRemovedPtr &o) noexcept
    {
        if (p != o.p) {
            EvRemovedFlag *old = p;
            p = o.p;
            if (p) p->addref();
            if (old) old->release();
        }
        return *this;
    }
    EvRemovedPtr &operator=(EvRemovedPtr &&o) noexcept
    {
        if (this != &o) {
            EvRemovedFlag *old = p;
            p = o.p;
            o.p = nullptr;
            if (old) old->release();
        }
        return *this;
    }
    ~EvRemovedPtr() { EvRemovedFlag *old = p; p = nullptr; if (old) old->release(); }
    explicit operator bool() const { return p != nullptr; }
    std::atomic<bool> *operator->() const { return &p->flag; }
    static EvRemovedPtr create() { return EvRemovedPtr(new (std::nothrow) EvRemovedFlag()); }
};

struct AttachedHandler {
    std::u16string type;
    tt::ComBox<IDispatch> disp;
    EvRemovedPtr removed;
};

struct DomListenerEntry {
    std::u16string type;
    tt::ComBox<IDispatch> disp;
    bool capture = false;
    EvRemovedPtr removed;
};

struct CpSinkEntry {
    DWORD cookie = 0;
    GUID diid{};
    bool takes_event_arg = false;
    tt::ComBox<IDispatch> disp;
};

struct EventTargetStore {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<std::u16string, std::shared_ptr<VariantBox>> on_handlers_;
    std::vector<AttachedHandler> attached_;
    std::vector<DomListenerEntry> listeners_;
    std::vector<CpSinkEntry> cp_sinks_;
    DWORD next_cookie_ = 0;

    ~EventTargetStore() { pthread_mutex_destroy(&mu_); }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<EventTargetStore *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->on_handlers_.empty() || !self->attached_.empty() ||
            !self->listeners_.empty() || !self->cp_sinks_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->on_handlers_.empty()) {
                auto it = self->on_handlers_.begin();
                std::shared_ptr<VariantBox> vb = std::move(it->second);
                self->on_handlers_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                vb.reset();
            }
            while (!self->attached_.empty()) {
                tt::ComBoxNode<IDispatch> *n = self->attached_.back().disp.detach();
                self->attached_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!self->listeners_.empty()) {
                tt::ComBoxNode<IDispatch> *n = self->listeners_.back().disp.detach();
                self->listeners_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!self->cp_sinks_.empty()) {
                tt::ComBoxNode<IDispatch> *n = self->cp_sinks_.back().disp.detach();
                self->cp_sinks_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            retry.end();
        }
        delete self;
    }
};

std::shared_ptr<EventTargetStore> tt_mshtml_create_event_store()
{
    auto *raw = new (std::nothrow) EventTargetStore();
    if (!raw) return nullptr;
    if (!tt::try_alloc_probe(sizeof(void *) * 8)) {
        delete raw;
        return nullptr;
    }
    return std::shared_ptr<EventTargetStore>(raw, [](EventTargetStore *p) { EventTargetStore::destroy(p); });
}

/* Drop only script-engine handlers from an EventTargetStore, keeping all program-owned handlers intact. */
void tt_mshtml_ev_drop_script_handlers(const std::shared_ptr<EventTargetStore> &st)
{
    if (!st) return;
    tt::BoxVec<std::shared_ptr<VariantBox>> snap_on;
    tt::BoxVec<tt::ComBox<IDispatch>> snap_disp;
    tt::Box<std::unordered_set<void *>> script_ptrs;
    tt::BoxVec<std::shared_ptr<VariantBox>> drop_on;
    tt::BoxVec<tt::ComBox<IDispatch>> drop_disp;
    if (!snap_on.v || !snap_disp.v || !script_ptrs || !drop_on.v || !drop_disp.v) return;

    size_t want_on = 0, want_disp = 0;
    for (;;) {
        if (want_on && !tt::try_vec_grow(*snap_on.v, want_on)) return;
        if (want_disp && !tt::try_vec_grow(*snap_disp.v, want_disp)) return;
        tt::SysvScopedLock l(st->mu_);
        size_t need_on = st->on_handlers_.size();
        size_t need_disp = 0;
        if (!tt::checked_add(st->attached_.size(), st->listeners_.size(), &need_disp)) return;
        if (need_on > snap_on.v->capacity() || need_disp > snap_disp.v->capacity()) {
            want_on = need_on;
            want_disp = need_disp;
            continue;
        }
        for (const auto &kv : st->on_handlers_)
            if (kv.second && kv.second->v.vt == VT_DISPATCH && kv.second->v.pdispVal)
                snap_on.v->push_back(kv.second);
        for (const auto &a : st->attached_)
            if (a.disp) snap_disp.v->push_back(a.disp);
        for (const auto &li : st->listeners_)
            if (li.disp) snap_disp.v->push_back(li.disp);
        break;
    }

    auto note_script = [&](IDispatch *d) {
        if (d && !script_ptrs->count(d) && ::tt_is_script_dispatch(d) && tt::try_hash_insert_probe(*script_ptrs))
            script_ptrs->insert(d);
    };
    for (const auto &b : *snap_on.v) note_script(b->v.pdispVal);
    for (const auto &c : *snap_disp.v) note_script(c.get());
    drain_vec_ev(*snap_on.v);
    drain_vec_ev(*snap_disp.v);
    if (script_ptrs->empty()) return;

    want_on = 0; want_disp = 0;
    for (;;) {
        if (want_on && !tt::try_vec_grow(*drop_on.v, want_on)) return;
        if (want_disp && !tt::try_vec_grow(*drop_disp.v, want_disp)) return;
        tt::SysvScopedLock l(st->mu_);
        size_t need_on = st->on_handlers_.size();
        size_t need_disp = 0;
        if (!tt::checked_add(st->attached_.size(), st->listeners_.size(), &need_disp)) return;
        if (need_on > drop_on.v->capacity() || need_disp > drop_disp.v->capacity()) {
            want_on = need_on;
            want_disp = need_disp;
            continue;
        }
        for (auto it = st->on_handlers_.begin(); it != st->on_handlers_.end(); ) {
            if (it->second && it->second->v.vt == VT_DISPATCH && script_ptrs->count(it->second->v.pdispVal)) {
                drop_on.v->push_back(std::move(it->second));
                it = st->on_handlers_.erase(it);
            } else {
                ++it;
            }
        }
        size_t w = 0;
        for (size_t i = 0; i < st->attached_.size(); i++) {
            auto &a = st->attached_[i];
            if (a.disp && script_ptrs->count(a.disp.get())) {
                if (a.removed) a.removed->store(true, std::memory_order_release);
                drop_disp.v->push_back(std::move(a.disp));
            } else {
                if (w != i) st->attached_[w] = std::move(a);
                w++;
            }
        }
        st->attached_.resize(w);
        w = 0;
        for (size_t i = 0; i < st->listeners_.size(); i++) {
            auto &li = st->listeners_[i];
            if (li.disp && script_ptrs->count(li.disp.get())) {
                if (li.removed) li.removed->store(true, std::memory_order_release);
                drop_disp.v->push_back(std::move(li.disp));
            } else {
                if (w != i) st->listeners_[w] = std::move(li);
                w++;
            }
        }
        st->listeners_.resize(w);
        break;
    }
    drain_vec_ev(*drop_on.v);
    drain_vec_ev(*drop_disp.v);
}

struct EvStorePin {
    std::shared_ptr<EventTargetStore> st;
    std::u16string key;
    static void drop(EvStorePin *p)
    {
        if (!p || !p->st) return;
        auto rel = std::move(p->st);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        rel.reset();
    }
};

HRESULT WINAPI tt_mshtml_ev_put_on(const std::shared_ptr<EventTargetStore> &st, const char16_t *ev_name,
                                   const VARIANT &v, bool ie9)
{
    if (!st) return E_INVALIDARG;
    const char16_t *nm = ev_name ? ev_name : u"";
    if (v.vt == VT_EMPTY) {
        if (!ie9) return E_NOTIMPL;
        std::shared_ptr<VariantBox> old;
        {
            std::u16string key = normalize_ev_name(nm, true);
            tt::SysvScopedLock l(st->mu_);
            auto it = st->on_handlers_.find(key);
            if (it != st->on_handlers_.end()) { old = std::move(it->second); st->on_handlers_.erase(it); }
        }
        return S_OK;
    }
    if (v.vt == VT_NULL || (v.vt == VT_DISPATCH && v.pdispVal == nullptr)) {
        std::shared_ptr<VariantBox> old;
        {
            std::u16string key = normalize_ev_name(nm, true);
            tt::SysvScopedLock l(st->mu_);
            auto it = st->on_handlers_.find(key);
            if (it != st->on_handlers_.end()) { old = std::move(it->second); st->on_handlers_.erase(it); }
        }
        return S_OK;
    }
    if (v.vt == VT_BSTR) {
        if (ie9) {
            /* IE9+ ignores non-dispatch string assignment to on* property */
            std::shared_ptr<VariantBox> old;
            {
                std::u16string key = normalize_ev_name(nm, true);
                tt::SysvScopedLock l(st->mu_);
                auto it = st->on_handlers_.find(key);
                if (it != st->on_handlers_.end()) { old = std::move(it->second); st->on_handlers_.erase(it); }
            }
            return S_OK;
        }
    } else if (v.vt != VT_DISPATCH) {
        return ie9 ? S_OK : E_INVALIDARG;
    }
    tt::Box<EvStorePin, EvStorePin::drop> pin;
    if (!pin) return E_OUTOFMEMORY;
    pin->st = st;
    pin->key = normalize_ev_name(nm, true);
    EventTargetStore *stp = pin->st.get();
    auto box = VariantBox::copy_from(v);
    if (!box) return E_OUTOFMEMORY;
    std::shared_ptr<VariantBox> old;
    {
        tt::SysvScopedLock l(stp->mu_);
        auto it = stp->on_handlers_.find(pin->key);
        if (it != stp->on_handlers_.end()) {
            old = std::move(it->second);
            it->second = std::move(box);
        } else {
            if (!tt::try_hash_insert_probe(stp->on_handlers_)) return E_OUTOFMEMORY;
            stp->on_handlers_.emplace(std::move(pin->key), std::move(box));
        }
    }
    old.reset();
    return S_OK;
}

HRESULT WINAPI tt_mshtml_ev_get_on(const std::shared_ptr<EventTargetStore> &st, const char16_t *ev_name,
                                   VARIANT *out)
{
    if (!out || !tt_mem_writable(out, sizeof(VARIANT))) return E_POINTER;
    tt_VariantInit(out);
    if (!st) { out->vt = VT_NULL; return S_OK; }
    std::shared_ptr<VariantBox> snap;
    {
        std::u16string key = normalize_ev_name(ev_name ? ev_name : u"", true);
        tt::SysvScopedLock l(st->mu_);
        auto it = st->on_handlers_.find(key);
        if (it != st->on_handlers_.end()) snap = it->second;
    }
    if (!snap) { out->vt = VT_NULL; return S_OK; }
    return copy_variant_box_ev(std::move(snap), out);
}

HRESULT WINAPI tt_mshtml_ev_attach(const std::shared_ptr<EventTargetStore> &st, BSTR ev_name,
                                   IDispatch *disp, VARIANT_BOOL *pfResult)
{
    if (pfResult) {
        if (!tt_mem_writable(pfResult, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfResult = VARIANT_FALSE;
    }
    if (!st || !disp || !tt_probe_com_iface(disp, 7)) return E_INVALIDARG;
    tt::Box<EvStorePin, EvStorePin::drop> pin;
    if (!pin) return E_OUTOFMEMORY;
    {
        std::u16string nm;
        if (!read_bstr_ev(ev_name, nm)) return E_INVALIDARG;
        pin->key = normalize_ev_name(nm, true);
    }
    pin->st = st;
    EventTargetStore *stp = pin->st.get();
    auto box = tt::ComBox<IDispatch>::retain(disp);
    if (!box) return E_OUTOFMEMORY;
    auto rem = EvRemovedPtr::create();
    if (!rem) return E_OUTOFMEMORY;
    {
        tt::SysvScopedLock l(stp->mu_);
        if (!tt::try_vec_grow(stp->attached_, stp->attached_.size() + 1u)) return E_OUTOFMEMORY;
        VARIANT_BOOL vt = VARIANT_TRUE;
        if (pfResult && !tt_poke_copy(pfResult, &vt, sizeof(vt))) return E_POINTER;
        stp->attached_.push_back(AttachedHandler{ std::move(pin->key), std::move(box), std::move(rem) });
    }
    return S_OK;
}

HRESULT WINAPI tt_mshtml_ev_detach(const std::shared_ptr<EventTargetStore> &st, BSTR ev_name, IDispatch *disp)
{
    if (!st) return S_OK;
    tt::ComBox<IDispatch> dropped;
    {
        std::u16string nm;
        if (!read_bstr_ev(ev_name, nm)) return E_INVALIDARG;
        if (!disp) return S_OK;
        std::u16string key = normalize_ev_name(nm, true);
        tt::SysvScopedLock l(st->mu_);
        for (size_t i = st->attached_.size(); i > 0; i--) {
            if (st->attached_[i - 1].type == key && st->attached_[i - 1].disp.get() == disp) {
                if (st->attached_[i - 1].removed)
                    st->attached_[i - 1].removed->store(true, std::memory_order_release);
                dropped = std::move(st->attached_[i - 1].disp);
                st->attached_.erase(st->attached_.begin() + (ptrdiff_t)(i - 1));
                break;
            }
        }
    }
    return S_OK;
}

HRESULT WINAPI tt_mshtml_ev_add_listener(const std::shared_ptr<EventTargetStore> &st, BSTR type,
                                         IDispatch *listener, VARIANT_BOOL useCapture)
{
    if (!st) return E_INVALIDARG;
    tt::Box<EvStorePin, EvStorePin::drop> pin;
    if (!pin) return E_OUTOFMEMORY;
    {
        std::u16string nm;
        if (!read_bstr_ev(type, nm) || nm.empty()) return E_INVALIDARG;
        if (!listener) return S_OK; /* DOM/IE9+: addEventListener(type, NULL, ...) is a S_OK no-op */
        if (!tt_probe_com_iface(listener, 7)) return E_INVALIDARG;
        pin->key = normalize_ev_name(nm, false);
    }
    bool cap = (useCapture != VARIANT_FALSE);
    pin->st = st;
    EventTargetStore *stp = pin->st.get();
    auto box = tt::ComBox<IDispatch>::retain(listener);
    if (!box) return E_OUTOFMEMORY;
    auto rem = EvRemovedPtr::create();
    if (!rem) return E_OUTOFMEMORY;
    {
        tt::SysvScopedLock l(stp->mu_);
        bool dup = false;
        for (const auto &e : stp->listeners_) {
            if (e.type == pin->key && e.disp.get() == listener && e.capture == cap) { dup = true; break; }
        }
        if (!dup) {
            if (!tt::try_vec_grow(stp->listeners_, stp->listeners_.size() + 1u)) return E_OUTOFMEMORY;
            stp->listeners_.push_back(DomListenerEntry{ std::move(pin->key), std::move(box), cap, std::move(rem) });
        }
    }
    return S_OK;
}

HRESULT WINAPI tt_mshtml_ev_remove_listener(const std::shared_ptr<EventTargetStore> &st, BSTR type,
                                            IDispatch *listener, VARIANT_BOOL useCapture)
{
    if (!st) return S_OK;
    tt::ComBox<IDispatch> dropped;
    {
        std::u16string nm;
        if (!read_bstr_ev(type, nm) || nm.empty()) return E_INVALIDARG;
        if (!listener) return S_OK;
        std::u16string key = normalize_ev_name(nm, false);
        bool cap = (useCapture != VARIANT_FALSE);
        tt::SysvScopedLock l(st->mu_);
        for (auto it = st->listeners_.begin(); it != st->listeners_.end(); ++it) {
            if (it->type == key && it->disp.get() == listener && it->capture == cap) {
                if (it->removed) it->removed->store(true, std::memory_order_release);
                dropped = std::move(it->disp);
                st->listeners_.erase(it);
                break;
            }
        }
    }
    return S_OK;
}

HRESULT tt_mshtml_ev_cp_advise(const std::shared_ptr<EventTargetStore> &st, const GUID &diid,
                               bool takes_event_arg, tt::IUnknown *sink, DWORD *cookie)
{
    if (cookie && !tt_mem_writable(cookie, sizeof(DWORD))) return E_POINTER;
    if (!st || !sink || !tt_probe_com_iface(sink)) return E_POINTER;
    tt::Box<EvStorePin, EvStorePin::drop> pin;
    if (!pin) return E_OUTOFMEMORY;
    pin->st = st;
    EventTargetStore *stp = pin->st.get();
    void *disp = nullptr;
    GUID g_disp = IID_IDispatch_ev;
    HRESULT qhr;
    { tt::AppCall app; qhr = sink->QueryInterface(g_disp, &disp); }
    if (qhr < 0 || !disp) return (HRESULT)0x80040202u /* CONNECT_E_CANNOTCONNECT */;
    if (!tt_probe_com_iface(disp, 7)) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(disp));
        return (HRESULT)0x80040202u;
    }
    auto box = tt::ComBox<IDispatch>::adopt(static_cast<IDispatch *>(disp));
    if (!box) return E_OUTOFMEMORY;
    DWORD ck = 0;
    {
        tt::SysvScopedLock l(stp->mu_);
        if (!tt::try_vec_grow(stp->cp_sinks_, stp->cp_sinks_.size() + 1u)) return E_OUTOFMEMORY;
        ck = ++stp->next_cookie_;
        stp->cp_sinks_.push_back(CpSinkEntry{ ck, diid, takes_event_arg, std::move(box) });
    }
    if (cookie && !tt_poke_copy(cookie, &ck, sizeof(ck))) {
        tt_mshtml_ev_cp_unadvise(pin->st, ck);
        return E_POINTER;
    }
    return S_OK;
}

HRESULT tt_mshtml_ev_cp_unadvise(const std::shared_ptr<EventTargetStore> &st, DWORD cookie)
{
    if (!st) return (HRESULT)0x80040200u;
    tt::ComBox<IDispatch> dropped;
    pthread_mutex_lock(&st->mu_);
    for (auto it = st->cp_sinks_.begin(); it != st->cp_sinks_.end(); ++it) {
        if (it->cookie == cookie) {
            dropped = std::move(it->disp);
            st->cp_sinks_.erase(it);
            break;
        }
    }
    pthread_mutex_unlock(&st->mu_);
    return dropped ? S_OK : (HRESULT)0x80040200u /* CONNECT_E_NOCONNECTION */;
}

class StoreConnPointObj final : public IConnectionPoint_ev {
    LONG refs_ = 1;
    std::shared_ptr<EventTargetStore> st_;
    tt::ComBox<tt::IUnknown> owner_;
    GUID diid_;
    bool takes_ev_;
public:
    StoreConnPointObj(std::shared_ptr<EventTargetStore> st, tt::IUnknown *owner, const GUID &diid, bool takes_ev)
        : st_(std::move(st)), owner_(box_from_guest(owner)), diid_(diid), takes_ev_(takes_ev) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IConnectionPoint_ev) { AddRef(); *ppv = static_cast<IConnectionPoint_ev *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StoreConnPointObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->owner_ || self->st_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->owner_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (self->st_) {
                std::shared_ptr<EventTargetStore> sp = std::move(self->st_);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                sp.reset();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetConnectionInterface(GUID *pIID) override
    {
        if (!pIID || !tt_mem_writable(pIID, sizeof(GUID))) return E_POINTER;
        *pIID = diid_;
        return S_OK;
    }
    HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) override
    {
        tt::SelfPin<StoreConnPointObj> self_pin(this);
        return qi_com_box(owner_, IID_IConnectionPointCont_ev, ppCPC);
    }
    HRESULT WINAPI Advise(tt::IUnknown *sink, DWORD *cookie) override
    {
        tt::SelfPin<StoreConnPointObj> self_pin(this);
        return tt_mshtml_ev_cp_advise(st_, diid_, takes_ev_, sink, cookie);
    }
    HRESULT WINAPI Unadvise(DWORD cookie) override
    {
        tt::SelfPin<StoreConnPointObj> self_pin(this);
        return tt_mshtml_ev_cp_unadvise(st_, cookie);
    }
    HRESULT WINAPI EnumConnections(void **ppEnum) override
    {
        if (ppEnum && tt_mem_writable(ppEnum, sizeof(void *))) *ppEnum = nullptr;
        return E_NOTIMPL;
    }
};

HRESULT tt_mshtml_ev_create_cp(const std::shared_ptr<EventTargetStore> &st, tt::IUnknown *owner,
                               const GUID &diid, bool takes_event_arg, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!st) return E_INVALIDARG;
    auto *cp = new (std::nothrow) StoreConnPointObj(st, owner, diid, takes_event_arg);
    if (!cp) return E_OUTOFMEMORY;
    *ppv = static_cast<IConnectionPoint_ev *>(cp);
    return S_OK;
}

/* ---- Event Factories & Helpers ---- */
HRESULT tt_mshtml_create_dom_event(const std::u16string &iface_name, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    EventKind k = EventKind::Event;
    if (tt_u16_ieq(iface_name, u"Event") || tt_u16_ieq(iface_name, u"Events") || tt_u16_ieq(iface_name, u"HTMLEvents"))
        k = EventKind::Event;
    else if (tt_u16_ieq(iface_name, u"UIEvent") || tt_u16_ieq(iface_name, u"UIEvents"))
        k = EventKind::UIEvent;
    else if (tt_u16_ieq(iface_name, u"MouseEvent") || tt_u16_ieq(iface_name, u"MouseEvents"))
        k = EventKind::MouseEvent;
    else if (tt_u16_ieq(iface_name, u"KeyboardEvent"))
        k = EventKind::KeyboardEvent;
    else if (tt_u16_ieq(iface_name, u"CustomEvent"))
        k = EventKind::CustomEvent;
    else if (tt_u16_ieq(iface_name, u"MessageEvent"))
        k = EventKind::MessageEvent;
    else if (tt_u16_ieq(iface_name, u"StorageEvent"))
        k = EventKind::StorageEvent;
    else
        return (HRESULT)0x80700009u /* DOM NOT_SUPPORTED_ERR */;

    auto d = tt::try_make_shared<EventData>();
    if (!d) return E_OUTOFMEMORY;
    d->kind = k;
    d->client_x = d->client_y = d->screen_x = d->screen_y = 0;
    auto *obj = new (std::nothrow) DomEventObj(std::move(d));
    if (!obj) return E_OUTOFMEMORY;
    *ppv = static_cast<IDOMEvent_ev *>(obj);
    return S_OK;
}

HRESULT tt_mshtml_create_event_object(VARIANT *pvarTemplate, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    std::shared_ptr<EventData> d;
    if (pvarTemplate && tt_mem_readable(pvarTemplate, sizeof(VARIANT)) &&
        pvarTemplate->vt == VT_DISPATCH && pvarTemplate->pdispVal) {
        if (auto src = tt_mshtml_extract_event_data(pvarTemplate->pdispVal)) {
            d = tt::try_make_shared<EventData>();
            if (!d) return E_OUTOFMEMORY;
            pthread_mutex_lock(&src->mu_);
            if (!tt::try_str_reserve(d->type, src->type.size()) ||
                !tt::try_str_reserve(d->qualifier, src->qualifier.size()) ||
                !tt::try_str_reserve(d->property_name, src->property_name.size())) {
                pthread_mutex_unlock(&src->mu_);
                return E_OUTOFMEMORY;
            }
            d->kind = src->kind; d->type = src->type; d->has_type = src->has_type;
            d->bubbles = src->bubbles; d->cancelable = src->cancelable;
            d->alt_key = src->alt_key; d->ctrl_key = src->ctrl_key; d->shift_key = src->shift_key;
            d->key_code = src->key_code; d->button = src->button; d->reason = src->reason;
            d->x = src->x; d->y = src->y; d->client_x = src->client_x; d->client_y = src->client_y;
            d->offset_x = src->offset_x; d->offset_y = src->offset_y;
            d->screen_x = src->screen_x; d->screen_y = src->screen_y;
            d->qualifier = src->qualifier; d->property_name = src->property_name;
            pthread_mutex_unlock(&src->mu_);
        }
    }
    if (!d) {
        d = tt::try_make_shared<EventData>();
        if (!d) return E_OUTOFMEMORY;
    }
    d->from_create_event_object = true;
    auto *obj = new (std::nothrow) HtmlEventObj(std::move(d));
    if (!obj) return E_OUTOFMEMORY;
    void *out_p = static_cast<IHTMLEventObj_ev *>(obj);
    if (!tt_poke_copy(ppv, &out_p, sizeof(out_p))) {
        obj->Release();
        return E_POINTER;
    }
    return S_OK;
}

std::shared_ptr<EventData> tt_mshtml_make_event_data(const std::u16string &type, EventKind kind,
                                                     bool bubbles, bool cancelable, bool trusted)
{
    auto d = tt::try_make_shared<EventData>();
    if (!d) return nullptr;
    d->kind = kind;
    d->type = normalize_ev_name(type, true);
    d->has_type = !d->type.empty();
    d->bubbles = bubbles;
    d->cancelable = cancelable;
    d->is_trusted = trusted;
    return d;
}

std::shared_ptr<EventData> tt_mshtml_make_message_event_data(const std::u16string &data,
                                                             const std::u16string &origin,
                                                             IDispatch *source_win)
{
    auto d = tt_mshtml_make_event_data(u"message", EventKind::MessageEvent, false, false, true);
    if (!d) return nullptr;
    d->msg_data = data;
    d->has_msg_data = true;
    d->msg_origin = origin;
    d->has_msg_origin = !origin.empty();
    d->msg_source = box_from_guest(source_win);
    return d;
}

std::shared_ptr<EventData> tt_mshtml_make_storage_event_data(const std::u16string &key,
                                                             const std::u16string &old_v,
                                                             const std::u16string &new_v,
                                                             const std::u16string &url,
                                                             IDispatch *storage_area)
{
    auto d = tt_mshtml_make_event_data(u"storage", EventKind::StorageEvent, false, false, true);
    if (!d) return nullptr;
    d->storage_key = key; d->has_storage_key = true;
    d->storage_old = old_v; d->has_storage_old = !old_v.empty();
    d->storage_new = new_v; d->has_storage_new = !new_v.empty();
    d->storage_url = url; d->has_storage_url = !url.empty();
    d->storage_area = box_from_guest(storage_area);
    return d;
}

std::shared_ptr<EventData> tt_mshtml_extract_event_data(tt::IUnknown *evt_unk)
{
    if (!evt_unk || !tt_probe_com_iface(evt_unk)) return nullptr;
    void *raw = nullptr;
    GUID g_ev = IID_TitaniaEventData_priv;
    HRESULT hr;
    { tt::AppCall app; hr = evt_unk->QueryInterface(g_ev, &raw); }
    if (hr >= 0 && raw) {
        std::shared_ptr<EventData> d;
        bool ours = false;
        pthread_mutex_lock(&g_ev_reg_mu);
        if (g_html_ev_objs.count(raw) != 0) {
            d = static_cast<HtmlEventObj *>(raw)->data();
            ours = true;
        }
        pthread_mutex_unlock(&g_ev_reg_mu);
        if (ours) {
            static_cast<HtmlEventObj *>(raw)->Release();
            return d;
        }
        tt::com_release_safe(static_cast<tt::IUnknown *>(raw));
    }
    raw = nullptr;
    GUID g_dom = IID_TitaniaDomEvent_priv;
    { tt::AppCall app; hr = evt_unk->QueryInterface(g_dom, &raw); }
    if (hr >= 0 && raw) {
        std::shared_ptr<EventData> d;
        bool ours = false;
        pthread_mutex_lock(&g_ev_reg_mu);
        if (g_dom_ev_objs.count(raw) != 0) {
            d = static_cast<DomEventObj *>(raw)->data();
            ours = true;
        }
        pthread_mutex_unlock(&g_ev_reg_mu);
        if (ours) {
            static_cast<DomEventObj *>(raw)->Release();
            return d;
        }
        tt::com_release_safe(static_cast<tt::IUnknown *>(raw));
    }
    return nullptr;
}

void tt_mshtml_event_set_src_and_target(const std::shared_ptr<EventData> &ev,
                                        tt::IUnknown *src_elem, tt::IUnknown *target)
{
    if (!ev) return;
    auto ns = box_from_guest(src_elem);
    auto nt = box_from_guest(target);
    tt::ComBox<tt::IUnknown> os, ot;
    pthread_mutex_lock(&ev->mu_);
    os = std::move(ev->src_elem); ev->src_elem = std::move(ns);
    ot = std::move(ev->target);   ev->target = std::move(nt);
    pthread_mutex_unlock(&ev->mu_);
}

void tt_mshtml_event_set_storage(const std::shared_ptr<EventData> &ev,
                                 bool has_key, const std::u16string &key,
                                 bool has_old, const std::u16string &old_val,
                                 bool has_new, const std::u16string &new_val,
                                 const std::u16string &url, tt::IUnknown *storage_area)
{
    if (!ev) return;
    std::u16string key_c, old_c, new_c, url_c;
    if (!tt::try_str_reserve(key_c, key.size()) ||
        !tt::try_str_reserve(old_c, old_val.size()) ||
        !tt::try_str_reserve(new_c, new_val.size()) ||
        !tt::try_str_reserve(url_c, url.size()))
        return;
    key_c = key; old_c = old_val; new_c = new_val; url_c = url;
    auto na = box_from_guest(storage_area);
    tt::ComBox<tt::IUnknown> old_a;
    pthread_mutex_lock(&ev->mu_);
    ev->has_storage_key = has_key; ev->storage_key = std::move(key_c);
    ev->has_storage_old = has_old; ev->storage_old = std::move(old_c);
    ev->has_storage_new = has_new; ev->storage_new = std::move(new_c);
    ev->has_storage_url = !url_c.empty(); ev->storage_url = std::move(url_c);
    old_a = std::move(ev->storage_area); ev->storage_area = std::move(na);
    pthread_mutex_unlock(&ev->mu_);
}

HRESULT tt_mshtml_wrap_html_event_obj(const std::shared_ptr<EventData> &ev, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!ev) return S_OK;
    auto *obj = new (std::nothrow) HtmlEventObj(ev);
    if (!obj) return E_OUTOFMEMORY;
    *ppv = static_cast<IHTMLEventObj_ev *>(obj);
    return S_OK;
}

HRESULT tt_mshtml_wrap_dom_event_obj(const std::shared_ptr<EventData> &ev, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!ev) return S_OK;
    auto *obj = new (std::nothrow) DomEventObj(ev);
    if (!obj) return E_OUTOFMEMORY;
    *ppv = static_cast<IDOMEvent_ev *>(obj);
    return S_OK;
}

DISPID tt_mshtml_event_dispid(const std::u16string &ev)
{
    if (ev == u"click")            return -600;
    if (ev == u"dblclick")         return -601;
    if (ev == u"keydown")          return -602;
    if (ev == u"keypress")         return -603;
    if (ev == u"keyup")            return -604;
    if (ev == u"mousedown")        return -605;
    if (ev == u"mousemove")        return -606;
    if (ev == u"mouseup")          return -607;
    if (ev == u"readystatechange") return -609;
    if (ev == u"mouseout")         return -2147418103;
    if (ev == u"mouseover")        return -2147418104;
    if (ev == u"focus")            return -2147418111;
    if (ev == u"blur")             return -2147418112;
    if (ev == u"focusin")          return 1048;
    if (ev == u"focusout")         return 1049;
    if (ev == u"submit")           return 1001;
    if (ev == u"load")             return 1003;
    if (ev == u"unload")           return 1008;
    if (ev == u"error")            return 1002;
    if (ev == u"change")           return 1002;
    if (ev == u"storage")          return 1054;
    if (ev == u"storagecommit")    return 1055;
    if (ev == u"message")          return 1066;
    return 0;
}

/* ---- Guest listener invocation helpers (ALWAYS called off-lock under tt::AppCall) ---- */
struct InvokeOut {
    VARIANT res;
    EXCEPINFO ei;
};
static void drop_invoke_out(void *p)
{
    auto *o = static_cast<InvokeOut *>(p);
    if (!o) return;
    BSTR s = o->ei.bstrSource, d = o->ei.bstrDescription, h = o->ei.bstrHelpFile;
    VARIANT v = o->res;
    tt_heap_free(o);
    if (s) tt_SysFreeString(s);
    if (d) tt_SysFreeString(d);
    if (h) tt_SysFreeString(h);
    tt_VariantClear(&v);
}

static void invoke_event_handler(IDispatch *fn, IDispatch *this_disp, IDispatch *arg_ev,
                                 bool attached_style, bool ie9, const std::shared_ptr<EventData> &ev)
{
    if (!fn || !tt_probe_com_iface(fn, 7)) return;
    VARIANT args[2]{};
    DISPID named = kDispidThis;
    DISPPARAMS dp{};
    if (attached_style) {
        args[0].vt = VT_DISPATCH;
        args[0].pdispVal = arg_ev;
        dp.rgvarg = args;
        dp.cArgs = 1;
        dp.cNamedArgs = 0;
        dp.rgdispidNamedArgs = nullptr;
    } else {
        args[0].vt = VT_DISPATCH;
        args[0].pdispVal = this_disp;
        dp.rgvarg = args;
        dp.rgdispidNamedArgs = &named;
        dp.cNamedArgs = 1;
        if (ie9 && arg_ev) {
            args[1].vt = VT_DISPATCH;
            args[1].pdispVal = arg_ev;
            dp.cArgs = 2;
        } else {
            dp.cArgs = 1;
        }
    }
    /* Guest-low (<2 GiB on i386) + non-stack UnwindUndo so res/ei are freed on SEH unwind across Invoke/Release. */
    auto *out = static_cast<InvokeOut *>(tt_heap_alloc(sizeof(InvokeOut), true));
    if (!out) return;
    tt_VariantInit(&out->res);
    tt::UnwindUndo out_undo(out, drop_invoke_out);

    void *dex = nullptr;
    GUID g_dex = IID_IDispatchEx_ev;
    HRESULT qhr;
    { tt::AppCall app; qhr = fn->QueryInterface(g_dex, &dex); }
    if (qhr >= 0 && dex && tt_probe_com_iface(dex, 9)) {
        tt::UnwindUndo dex_undo(dex, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        { tt::AppCall app; static_cast<IDispatchEx_ev *>(dex)->InvokeEx(0, 0, 1 /* DISPATCH_METHOD */, &dp, &out->res, &out->ei, nullptr); }
        dex_undo.end();
        tt::com_release_safe(static_cast<tt::IUnknown *>(dex));
    } else {
        if (dex) tt::com_release_safe(static_cast<tt::IUnknown *>(dex));
        GUID iid_null{};
        { tt::AppCall app; fn->Invoke(0, iid_null, 0, 1 /* DISPATCH_METHOD */, &dp, &out->res, &out->ei, nullptr); }
    }

    if (out->res.vt == VT_BOOL && out->res.boolVal == VARIANT_FALSE && ev) {
        auto box = VariantBox::copy_from(out->res);
        std::shared_ptr<VariantBox> old;
        {
            tt::SysvScopedLock l(ev->mu_);
            old = std::move(ev->return_val);
            ev->return_val = std::move(box);
            if (ev->cancelable) ev->default_prevented = true;
        }
    }
    out_undo.end();
    drop_invoke_out(out);
}

static void invoke_cp_sinks(const std::vector<CpSinkEntry> &sinks, DISPID dispid, IDispatch *html_ev,
                            const std::shared_ptr<EventData> &ev)
{
    if (dispid == 0) return;
    GUID iid_null{};
    for (const auto &s : sinks) {
        IDispatch *d = s.disp.get();
        if (!d || !tt_probe_com_iface(d, 7)) continue;
        VARIANT arg{};
        DISPPARAMS dp{};
        if (s.takes_event_arg) {
            arg.vt = VT_DISPATCH;
            arg.pdispVal = html_ev;
            dp.rgvarg = &arg;
            dp.cArgs = 1;
        }
        auto *out = static_cast<InvokeOut *>(tt_heap_alloc(sizeof(InvokeOut), true));
        if (!out) continue;
        tt_VariantInit(&out->res);
        tt::UnwindUndo out_undo(out, drop_invoke_out);
        UINT arg_err = 0;
        { tt::AppCall app; d->Invoke(dispid, iid_null, 0, 1 /* DISPATCH_METHOD */, &dp, &out->res, &out->ei, &arg_err); }
        if (out->res.vt == VT_BOOL && out->res.boolVal == VARIANT_FALSE && ev) {
            tt::SysvScopedLock l(ev->mu_);
            if (ev->cancelable) ev->default_prevented = true;
        }
        out_undo.end();
        drop_invoke_out(out);
    }
}

/* ---- Core Event Dispatcher ---- */
[[gnu::noinline]] bool tt_mshtml_dispatch_event(const std::shared_ptr<EventData> &ev,
                              const std::vector<EventChainNode> &chain,
                              IMshtmlDocumentHost *host,
                              bool is_fire_event,
                              bool ie9)
{
    if (!ev || chain.empty() || tt_stack_ends(65536)) return true;
    struct SnapHandler {
        tt::ComBox<IDispatch> disp;
        EvRemovedPtr removed;
        bool is_removed() const { return removed && removed->load(std::memory_order_acquire); }
    };
    struct DispatchUndoState {
        std::shared_ptr<EventData> ev;
        IMshtmlDocumentHost *host = nullptr;
        HtmlEventObj *html_ev = nullptr;
        DomEventObj *dom_ev = nullptr;
        IDispatch *compiled = nullptr;
        bool pushed = false;
        /* Keep per-phase handler snapshots & strings on the heap so SEH/longjmp unwind drops them. */
        std::u16string ev_type;
        std::u16string inline_code;
        std::vector<SnapHandler> cap_list;
        std::shared_ptr<VariantBox> on_h;
        std::vector<SnapHandler> att_list;
        std::vector<SnapHandler> dom_list;
        std::vector<CpSinkEntry> cp_list;
    };
    struct DispatchGuard {
        DispatchUndoState *st = nullptr;
        tt::UnwindUndo on_unwind;    /* an exception/longjmp out of a listener (at_end=false: runs on same thread) */
        __attribute__((always_inline)) explicit DispatchGuard(const std::shared_ptr<EventData> &e) : on_unwind([&] {
            auto *u = new (std::nothrow) DispatchUndoState();
            if (!u) return (void *)nullptr;
            bool claimed = false;
            {
                tt::SysvScopedLock l(e->mu_);
                if (!e->dispatching) {
                    e->dispatching = true;
                    claimed = true;
                }
            }
            if (!claimed) {
                delete u;
                return (void *)nullptr;
            }
            u->ev = e;
            st = u;
            return (void *)u;
        }, unwind_drop) {}
        static void unwind_drop(void *p) {
            auto *u = static_cast<DispatchUndoState *>(p);
            if (!u) return;
            /* Restore all internal state before any guest COM Release() runs, and pin all
             * deferred releases in CallRefs so an SEH unwind inside delete u or compiled->Release
             * cannot leak current_target (ob), ev, html_ev, dom_ev, or host. */
            tt::CallRefs refs;
            auto *ob = new (std::nothrow) tt::ComBox<tt::IUnknown>();
            if (ob) refs.hold(ob, ev_drop_combox_ptr<tt::IUnknown>);
            tt::ComBox<tt::IUnknown> ob_fallback;
            if (u->ev) {
                pthread_mutex_lock(&u->ev->mu_);
                if (ob) *ob = std::move(u->ev->current_target);
                else ob_fallback = std::move(u->ev->current_target);
                u->ev->event_phase = 0;
                u->ev->dispatching = false;
                pthread_mutex_unlock(&u->ev->mu_);
            }
            ob_fallback.reset();
            if (u->pushed && u->host) u->host->host_pop_event();
            if (auto *ev_hold = new (std::nothrow) std::shared_ptr<EventData>(std::move(u->ev)))
                refs.hold(ev_hold, ev_drop_sp_box<EventData>);
            if (u->host) refs.hold(u->host, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
            if (u->dom_ev) refs.hold(u->dom_ev, [](void *x) { static_cast<DomEventObj *>(x)->Release(); });
            if (u->html_ev) refs.hold(u->html_ev, [](void *x) { static_cast<HtmlEventObj *>(x)->Release(); });
            if (u->compiled) refs.hold(u->compiled, [](void *x) { tt::com_release_safe(static_cast<IDispatch *>(x)); });
            delete u; /* releases cap_list/on_h/att_list/dom_list/cp_list ComBox refs off-lock */
        }
        void finish_normal() {
            if (!st) return;
            on_unwind.end();
            DispatchUndoState *u = st;
            st = nullptr;
            std::shared_ptr<EventData> ev = std::move(u->ev);
            IMshtmlDocumentHost *host = u->host;
            delete u;
            if (ev) {
                pthread_mutex_lock(&ev->mu_);
                ev->dispatching = false;
                pthread_mutex_unlock(&ev->mu_);
            }
            if (host) host->host_release_inner();
        }
        ~DispatchGuard() {
            if (!st) return;
            on_unwind.end();
            unwind_drop(st);
            st = nullptr;
        }
    };
    tt_undo_left();
    DispatchGuard dguard(ev);
    if (!dguard.st) return true;

    auto &ev_type = dguard.st->ev_type;
    pthread_mutex_lock(&ev->mu_);
    ev_type = normalize_ev_name(ev->type, true);
    bool bubbles = ev->bubbles;
    ev->ie9_mode = ie9;
    pthread_mutex_unlock(&ev->mu_);

    if (ev_type.empty()) return true;

    DISPID dispid = tt_mshtml_event_dispid(ev_type);

    /* Create paired HtmlEventObj (window.event & fireEvent/attachEvent/CP2) and DomEventObj (IE9+ listeners) */
    auto *html_ev_raw = new (std::nothrow) HtmlEventObj(ev);
    auto *dom_ev_raw  = new (std::nothrow) DomEventObj(ev);
    if (!html_ev_raw || !dom_ev_raw) {
        if (html_ev_raw) html_ev_raw->Release();
        if (dom_ev_raw) dom_ev_raw->Release();
        return true;
    }
    dguard.st->html_ev = html_ev_raw;
    dguard.st->dom_ev = dom_ev_raw;
    IDispatch *html_ev_disp = static_cast<IHTMLEventObj_ev *>(html_ev_raw);
    IDispatch *dom_ev_disp  = static_cast<IDOMEvent_ev *>(dom_ev_raw);
    IDispatch *ie9_ev_arg   = is_fire_event ? html_ev_disp : dom_ev_disp;

    if (host) {
        host->host_addref_inner();
        dguard.st->host = host;
        dguard.st->pushed = host->host_push_event(ev);
    }

    auto set_cur_phase = [&](IDispatch *cur, USHORT phase) {
        auto nb = box_from_guest(cur);
        tt::ComBox<tt::IUnknown> ob;
        pthread_mutex_lock(&ev->mu_);
        ob = std::move(ev->current_target);
        ev->current_target = std::move(nb);
        ev->event_phase = phase;
        pthread_mutex_unlock(&ev->mu_);
    };

    auto stopped = [&]() -> bool {
        pthread_mutex_lock(&ev->mu_);
        bool s = ev->propagation_stopped || ev->cancel_bubble;
        pthread_mutex_unlock(&ev->mu_);
        return s;
    };
    auto imm_stopped = [&]() -> bool {
        pthread_mutex_lock(&ev->mu_);
        bool s = ev->immediate_stopped;
        pthread_mutex_unlock(&ev->mu_);
        return s;
    };

    /* Phase 1: Capture (outermost -> target's parent), DOM addEventListener only, skipped on fireEvent */
    if (!is_fire_event && chain.size() > 1) {
        for (size_t idx = chain.size() - 1; idx >= 1 && !stopped(); idx--) {
            const auto &node = chain[idx];
            if (!node.store) continue;
            auto &cap_list = dguard.st->cap_list;
            drain_vec_ev(cap_list);
            {
                tt::SysvScopedLock l(node.store->mu_);
                for (const auto &li : node.store->listeners_) {
                    if (li.capture && li.type == ev_type && tt::try_vec_grow(cap_list, cap_list.size() + 1u))
                        cap_list.push_back(SnapHandler{ li.disp, li.removed });
                }
            }
            if (cap_list.empty()) continue;
            set_cur_phase(node.this_disp, 1 /* CAPTURING_PHASE */);
            for (const auto &cb : cap_list) {
                if (imm_stopped()) break;
                if (cb.is_removed()) continue;
                invoke_event_handler(cb.disp.get(), node.this_disp, ie9_ev_arg, false, ie9, ev);
            }
            drain_vec_ev(cap_list);
        }
    }

    /* Phase 2: Target (chain[0]) + Phase 3: Bubble (chain[1..N-1]) */
    size_t max_idx = bubbles ? chain.size() : 1;
    for (size_t idx = 0; idx < max_idx; idx++) {
        if (idx > 0 && stopped()) break;
        const auto &node = chain[idx];
        set_cur_phase(node.this_disp, idx == 0 ? 2 /* AT_TARGET */ : 3 /* BUBBLING_PHASE */);

        auto &on_h = dguard.st->on_h;
        auto &att_list = dguard.st->att_list;
        auto &dom_list = dguard.st->dom_list;
        auto &cp_list = dguard.st->cp_list;
        on_h.reset();
        drain_vec_ev(att_list);
        drain_vec_ev(dom_list);
        drain_vec_ev(cp_list);

        if (node.store) {
            tt::SysvScopedLock l(node.store->mu_);
            auto it = node.store->on_handlers_.find(ev_type);
            if (it != node.store->on_handlers_.end()) on_h = it->second;
            /* Trident fires attached handlers in LIFO order */
            for (size_t j = node.store->attached_.size(); j > 0; j--) {
                if (node.store->attached_[j - 1].type == ev_type && tt::try_vec_grow(att_list, att_list.size() + 1u))
                    att_list.push_back(SnapHandler{ node.store->attached_[j - 1].disp, node.store->attached_[j - 1].removed });
            }
            if (!is_fire_event) {
                for (const auto &li : node.store->listeners_) {
                    if (li.type != ev_type) continue;
                    if ((idx == 0 || !li.capture) && tt::try_vec_grow(dom_list, dom_list.size() + 1u))
                        dom_list.push_back(SnapHandler{ li.disp, li.removed });
                }
            }
            if (tt::try_vec_grow(cp_list, node.store->cp_sinks_.size())) {
                for (const auto &s : node.store->cp_sinks_) cp_list.push_back(s);
            }
        }

        if (on_h && on_h->v.vt == VT_DISPATCH && on_h->v.pdispVal && !imm_stopped()) {
            invoke_event_handler(on_h->v.pdispVal, node.this_disp, ie9_ev_arg, false, ie9, ev);
        } else if (!imm_stopped() && host) {
            auto &inline_code = dguard.st->inline_code;
            inline_code.clear();
            bool have_code = false;
            if (on_h && on_h->v.vt == VT_BSTR && on_h->v.bstrVal) {
                have_code = read_bstr_ev(on_h->v.bstrVal, inline_code) && !inline_code.empty();
            } else if (!on_h && node.get_inline_attr) {
                have_code = node.get_inline_attr(node.inline_attr_ctx, ev_type, inline_code) && !inline_code.empty();
            }
            if (have_code) {
                IDispatch *compiled = nullptr;
                HRESULT chr = host->host_compile_event_handler(inline_code, u"", u"", &compiled);
                if (chr >= 0 && compiled) {
                    inline_code.clear();
                    dguard.st->compiled = compiled;
                    invoke_event_handler(compiled, node.this_disp, ie9_ev_arg, false, ie9, ev);
                    dguard.st->compiled = nullptr;
                    if (tt_probe_com_iface(compiled, 3, true)) { tt::AppCall app; compiled->Release(); }
                } else {
                    host->host_exec_script(inline_code, u"", nullptr, false);
                }
            }
            inline_code.clear();
        }

        for (const auto &cb : att_list) {
            if (imm_stopped()) break;
            if (cb.is_removed()) continue;
            invoke_event_handler(cb.disp.get(), node.this_disp, html_ev_disp, true, ie9, ev);
        }

        for (const auto &cb : dom_list) {
            if (imm_stopped()) break;
            if (cb.is_removed()) continue;
            invoke_event_handler(cb.disp.get(), node.this_disp, ie9_ev_arg, false, ie9, ev);
        }

        if (!imm_stopped() && !cp_list.empty() && dispid != 0)
            invoke_cp_sinks(cp_list, dispid, html_ev_disp, ev);

        if (!imm_stopped() && node.is_document && host && dispid != 0) {
            if (host->host_fire_doc_cp_event(dispid, html_ev_disp)) {
                pthread_mutex_lock(&ev->mu_);
                if (ev->cancelable) ev->default_prevented = true;
                pthread_mutex_unlock(&ev->mu_);
            }
        }
        on_h.reset();
        drain_vec_ev(att_list);
        drain_vec_ev(dom_list);
        drain_vec_ev(cp_list);
    }

    dguard.on_unwind.back();
    set_cur_phase(nullptr, 0);
    if (dguard.st->pushed && host) {
        dguard.st->pushed = false;
        host->host_pop_event();
    }

    bool cancelled = false;
    pthread_mutex_lock(&ev->mu_);
    cancelled = ev->default_prevented;
    if (!cancelled && ev->return_val && ev->return_val->v.vt == VT_BOOL &&
        ev->return_val->v.boolVal == VARIANT_FALSE)
        cancelled = true;
    pthread_mutex_unlock(&ev->mu_);

    dguard.st->html_ev = nullptr;
    html_ev_raw->Release();
    dguard.st->dom_ev = nullptr;
    dom_ev_raw->Release();
    dguard.finish_normal();
    return !cancelled;
}

/* A handler's exception or longjmp runs no destructor of the caller's locals: what a dispatch keeps (the event, and with it
 * its target) lives on the heap, held by refs */
struct CallEvent { std::shared_ptr<EventData> ev; std::u16string name; };
static CallEvent *hold_call_event(tt::CallRefs &refs)
{
    auto *c = new (std::nothrow) CallEvent();
    if (c) refs.hold(c, [](void *p) { delete static_cast<CallEvent *>(p); });
    return c;
}

[[gnu::noinline]] HRESULT tt_mshtml_fire_event_on_chain(const std::vector<EventChainNode> &chain,
                                      BSTR bstrEventName, VARIANT *pvarEventObject,
                                      IMshtmlDocumentHost *host, bool ie9,
                                      VARIANT_BOOL *pfCancelled)
{
    if (pfCancelled) {
        if (!tt_mem_writable(pfCancelled, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfCancelled = VARIANT_TRUE;
    }
    tt::CallRefs refs;
    CallEvent *c = hold_call_event(refs);
    if (!c) return E_OUTOFMEMORY;
    std::u16string &ev_name = c->name;
    if (!read_bstr_ev(bstrEventName, ev_name) || ev_name.empty()) return E_INVALIDARG;
    ev_name = normalize_ev_name(ev_name, true);

    std::shared_ptr<EventData> &ev = c->ev;
    if (pvarEventObject && tt_mem_readable(pvarEventObject, sizeof(VARIANT)) &&
        pvarEventObject->vt == VT_DISPATCH && pvarEventObject->pdispVal) {
        ev = tt_mshtml_extract_event_data(pvarEventObject->pdispVal);
    }
    if (!ev) {
        bool bubbles = (ev_name == u"click" || ev_name == u"dblclick" || ev_name == u"mousedown" ||
                        ev_name == u"mouseup" || ev_name == u"mousemove" || ev_name == u"mouseover" ||
                        ev_name == u"mouseout" || ev_name == u"keydown" || ev_name == u"keyup" ||
                        ev_name == u"keypress" || ev_name == u"submit" || ev_name == u"focusin" ||
                        ev_name == u"focusout" || ev_name == u"change");
        ev = tt_mshtml_make_event_data(ev_name, EventKind::Event, bubbles, true, false);
        if (!ev) return E_OUTOFMEMORY;
    } else {
        tt_undo_left();
        pthread_mutex_lock(&ev->mu_);
        if (ev->dispatching) {
            pthread_mutex_unlock(&ev->mu_);
            return (HRESULT)0x8070000Bu /* DOM INVALID_STATE_ERR */;
        }
        ev->type = ev_name;
        ev->has_type = true;
        ev->bubbles = true;
        ev->cancel_bubble = false;
        ev->propagation_stopped = false;
        ev->immediate_stopped = false;
        ev->default_prevented = false;
        pthread_mutex_unlock(&ev->mu_);
    }
    if (!chain.empty())
        tt_mshtml_event_set_src_and_target(ev, chain[0].this_disp, chain[0].this_disp);

    bool not_cancelled = tt_mshtml_dispatch_event(ev, chain, host, true, ie9);
    VARIANT_BOOL vb = not_cancelled ? VARIANT_TRUE : VARIANT_FALSE;
    if (pfCancelled && !tt_poke_copy(pfCancelled, &vb, sizeof(vb))) return E_POINTER;
    return S_OK;
}

[[gnu::noinline]] HRESULT tt_mshtml_dispatch_dom_event_on_chain(const std::vector<EventChainNode> &chain,
                                              void *evt_unk, IMshtmlDocumentHost *host,
                                              bool ie9, VARIANT_BOOL *pfResult)
{
    if (pfResult) {
        if (!tt_mem_writable(pfResult, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfResult = VARIANT_TRUE;
    }
    if (!evt_unk) return E_INVALIDARG;
    tt::CallRefs refs;
    CallEvent *c = hold_call_event(refs);
    if (!c) return E_OUTOFMEMORY;
    std::shared_ptr<EventData> &ev = c->ev;
    ev = tt_mshtml_extract_event_data(static_cast<tt::IUnknown *>(evt_unk));
    if (!ev) return E_INVALIDARG;
    tt_undo_left();
    pthread_mutex_lock(&ev->mu_);
    if (ev->dispatching) {
        pthread_mutex_unlock(&ev->mu_);
        return (HRESULT)0x8070000Bu /* DOM INVALID_STATE_ERR */;
    }
    ev->propagation_stopped = false;
    ev->immediate_stopped = false;
    ev->cancel_bubble = false;
    ev->default_prevented = false;
    pthread_mutex_unlock(&ev->mu_);
    if (!chain.empty())
        tt_mshtml_event_set_src_and_target(ev, chain[0].this_disp, chain[0].this_disp);
    bool not_cancelled = tt_mshtml_dispatch_event(ev, chain, host, false, ie9);
    VARIANT_BOOL vb = not_cancelled ? VARIANT_TRUE : VARIANT_FALSE;
    if (pfResult && !tt_poke_copy(pfResult, &vb, sizeof(vb))) return E_POINTER;
    return S_OK;
}

} // namespace tt_mshtml
