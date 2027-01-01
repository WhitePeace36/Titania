/*
 * Trident Core DOM Engine: HTML5/Trident tree, tokenizer/parser/serializer,
 * IHTMLDOMNode1..3, IHTMLDOMTextNode1..2, IHTMLDOMAttribute1..3, IHTMLCommentElement,
 * live collections, IHTMLDOMImplementation/2, IHTMLDOMRange, IHTMLSelectionObject/TxtRange,
 * IHTMLElement1..4,6, IHTMLUniqueName, IEventTarget, IDispatchEx, and typed HTML elements.
 */
#include "mshtml_internal.h"
#include "mshtml_text.h"
#include "util/ascii.h"
#include "util/call_refs.h"
#include "util/str_conv.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/disp_result.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/locked_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/url_pct.h"
#include "util/xml_esc.h"
#include "wic.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <link.h>
#include <new>
#include <pthread.h>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

template <class T>
[[gnu::noinline, gnu::cold]] static void WINAPI tt_com_delete_ms(T *p) { delete p; }

extern HRESULT tt_VariantChangeType(VARIANT *dst, const VARIANT *src, USHORT flags, VARTYPE vt);

bool tt_is_script_dispatch(const void *p);

template <class T>
struct DomPreallocAlloc {
    using value_type = T;
    void *mem;
    explicit DomPreallocAlloc(void *m) noexcept : mem(m) {}
    template <class U> DomPreallocAlloc(const DomPreallocAlloc<U> &o) noexcept : mem(o.mem) {}
    T *allocate(size_t) noexcept
    {
        static_assert(sizeof(T) <= 64 && alignof(T) <= alignof(max_align_t), "control block exceeds 64B");
        void *p = mem;
        mem = nullptr;
        return static_cast<T *>(p);
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const DomPreallocAlloc<U> &) const noexcept { return true; }
    template <class U> bool operator!=(const DomPreallocAlloc<U> &) const noexcept { return false; }
};

template <class T, class... Args>
static std::shared_ptr<T> dom_make_shared_nothrow(Args &&...args)
{
    void *cb = malloc(64);
    if (!cb) return {};
    T *raw = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!raw) { free(cb); return {}; }
    return std::shared_ptr<T>(raw, std::default_delete<T>(), DomPreallocAlloc<char>(cb));
}

template <typename T>
static void dom_drop_sp_box(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *sp = static_cast<std::shared_ptr<T> *>(p);
    std::shared_ptr<T> local(std::move(*sp));
    delete sp;
}

namespace tt_mshtml {

/* Non-COMDAT wrappers so tt_peek_table relocs stay out of COMDAT class methods (H32-AV-05). */
template <typename T>
static inline bool dom_poke(T *dst, T val) { return tt_probe_poke_copy(dst, &val, sizeof(val)); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool dom_peek_wlen(const WCHAR *s, size_t *len) { return tt_peek_len(s, len); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]]
static bool dom_unwrap_byref(const VARIANT &in, VARIANT *out) { return mshtml_unwrap_byref(in, out); }

template <class Obj>
using DomSelfPin = tt::SelfPin<Obj>;

struct DomOwnRange { uintptr_t lo, hi; };
static DomOwnRange mshtml_dom_own_range()
{
    static DomOwnRange r = []() -> DomOwnRange {
        struct dl_find_object o{};
        if (_dl_find_object((void *)&mshtml_dom_own_range, &o) == 0 && o.dlfo_map_end > o.dlfo_map_start)
            return { (uintptr_t)o.dlfo_map_start, (uintptr_t)o.dlfo_map_end };
        return { 0, 0 };
    }();
    return r;
}

static void *g_dom_node_vtbl = nullptr;
static void *g_dom_attr_vtbl = nullptr;
static void *g_txt_range_vtbl = nullptr;

/* Validate vtbl belongs to our binary before QueryInterface, stage IID/out in guest-low scratch (non-LAA i386 safe),
 * and verify the returned object's vtbl matches the exact final C++ class (blocks guest COM mocks & proxy type confusion). */
static void *dom_downcast_qi(tt::IUnknown *u, const GUID &priv_iid, void *expected_vtbl)
{
    if (!u || !expected_vtbl) return nullptr;
    const DomOwnRange own = mshtml_dom_own_range();
    if (!own.lo) return nullptr;
    void *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, u, sizeof(vtbl)) || !vtbl) return nullptr;
    const uintptr_t va = (uintptr_t)vtbl;
    if (va < own.lo || va >= own.hi) return nullptr;
    if (!tt_probe_com_slots(u, {})) return nullptr;
    struct QiScratch { GUID g; void *raw; };
    auto *sc = static_cast<QiScratch *>(tt_heap_alloc(sizeof(QiScratch), true));
    if (!sc) return nullptr;
    tt::UnwindUndo sc_undo(sc, tt_heap_free);
    sc->g = priv_iid;
    sc->raw = nullptr;
    HRESULT hr = E_NOINTERFACE;
    { tt::AppCall app; hr = u->QueryInterface(sc->g, &sc->raw); }
    void *raw = (hr >= 0) ? sc->raw : nullptr;
    sc_undo.end();
    tt_heap_free(sc);
    if (!raw) return nullptr;
    void *raw_vtbl = nullptr;
    if (!tt_probe_peek_copy(&raw_vtbl, raw, sizeof(raw_vtbl)) || raw_vtbl != expected_vtbl)
        return nullptr;
    return raw;
}

void tt_mshtml_ev_drop_script_handlers(const std::shared_ptr<EventTargetStore> &st);

static bool peek_first_disp_arg(const DISPPARAMS *dp, VARIANT *out)
{
    DISPPARAMS dsnap{};
    if (!dp || !tt_probe_peek_copy(&dsnap, dp, sizeof(dsnap)) || dsnap.cArgs < 1 || !dsnap.rgvarg)
        return false;
    return tt_probe_peek_copy(out, dsnap.rgvarg, sizeof(*out));
}

static constexpr HRESULT kEUnexpected  = (HRESULT)0x8000FFFFu;
static constexpr HRESULT kDispEUnknown = (HRESULT)0x80020006u;
static constexpr HRESULT kDispEMember  = (HRESULT)0x80020003u;
static constexpr HRESULT kDispEType    = (HRESULT)0x80020005u;

#define DOM_GUID(name, l, w1, w2, b0,b1,b2,b3,b4,b5,b6,b7) \
    static constexpr GUID name = { l, w1, w2, { b0,b1,b2,b3,b4,b5,b6,b7 } }

DOM_GUID(IID_IDispatch_d,                 0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOM_GUID(IID_IEnumVARIANT_d,              0x00020404, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
DOM_GUID(IID_IDispatchEx_d,               0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
DOM_GUID(IID_IHTMLDocument2_d,            0x332C4425, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
DOM_GUID(IID_IHTMLWindow2_d,              0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);

DOM_GUID(IID_IHTMLDOMNode_d,              0x3050F5DA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMNode2_d,             0x3050F80B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMNode3_d,             0x305106E0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMTextNode_d,          0x3050F4B1, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMTextNode2_d,         0x3050F809, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMAttribute_d,         0x3050F4B0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMAttribute2_d,        0x3050F810, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMAttribute3_d,        0x30510468, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLCommentElement_d,       0x3050F20C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLCommentElement2_d,      0x3050F813, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IDOMDocumentType_d,          0x30510738, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMChildrenCollection_d,0x3050F5AB, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLElementCollection_d,    0x3050F21F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLAttributeCollection_d,  0x3050F4C3, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLAttributeCollection2_d, 0x3050F80A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLAttributeCollection3_d, 0x30510469, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLAttributeCollection4_d, 0x305106FA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMImplementation_d,    0x3050F80D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMImplementation2_d,   0x3051073C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDOMRange_d,             0x305104AE, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLRect_d,                 0x3050F4A3, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLRectCollection_d,       0x3050F4A4, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLSelectionObject_d,      0x3050F25A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLSelectionObject2_d,     0x3050F7EC, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTxtRange_d,             0x3050F220, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IProvideClassInfo_d,         0xB196B283, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
DOM_GUID(IID_IProvideClassInfo2_d,        0xA6BC3AC0, 0xDBAA, 0x11CE, 0x9D,0xE3, 0x00,0xAA,0x00,0x4B,0xB8,0x51);
DOM_GUID(IID_IProvideMultipleClassInfo_d, 0xA7ABA9C1, 0x8983, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
DOM_GUID(IID_IConnectionPointContainer_d, 0xB196B284, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
DOM_GUID(IID_TitaniaTxtRange_priv,        0x7410D003, 0x5449, 0x4E41, 0x80,0x01, 0xDE,0xAD,0xBE,0xEF,0x00,0x03);

DOM_GUID(CLSID_HTMLBody_d,                0x3050F24A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLHtmlElement_d,         0x3050F491, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLHeadElement_d,         0x3050F493, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLTitleElement_d,        0x3050F284, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLAnchorElement_d,       0x3050F248, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLFormElement_d,         0x3050F251, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLInputElement_d,        0x3050F5D8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLSelectElement_d,       0x3050F245, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLOptionElement_d,       0x3050F24D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLTextAreaElement_d,     0x3050F2AC, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLButtonElement_d,       0x3050F2C6, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLImg_d,                 0x3050F241, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLTable_d,               0x3050F26B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLTableRow_d,            0x3050F26D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLTableCell_d,           0x3050F246, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLScriptElement_d,       0x3050F28C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLStyleElement_d,        0x3050F37D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLMetaElement_d,         0x3050F275, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLLinkElement_d,         0x3050F277, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLIFrame_d,              0x3050F316, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLObjectElement_d,       0x3050F24E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLCommentElement_d,      0x3050F317, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLAreaElement_d,         0x3050F283, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLEmbed_d,               0x3050F25D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLUnknownElement_d,      0x3050F268, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(CLSID_HTMLGenericElement_d,      0x3050F4B8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLEmbed_d,            0x3050F52E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IEventTarget_d,              0x305104B9, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLUniqueName_d,           0x3050F4D0, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

DOM_GUID(IID_IHTMLElement_d,              0x3050F1FF, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLElement2_d,             0x3050F434, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLElement3_d,             0x3050F673, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLElement4_d,             0x3050F80F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLElement6_d,             0x305106F8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IElementSelector_d,          0x30510463, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

DOM_GUID(IID_IHTMLHtmlElement_d,          0x3050F81C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLHeadElement_d,          0x3050F81D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTitleElement_d,         0x3050F322, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLBodyElement_d,          0x3050F1D8, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTextContainer_d,        0x3050F230, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLAnchorElement_d,        0x3050F1DA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLAreaElement_d,          0x3050F265, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLButtonElement_d,        0x3050F2BB, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLFormElement_d,          0x3050F1F7, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLInputElement_d,         0x3050F5D2, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLSelectElement_d,        0x3050F244, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLOptionElement_d,        0x3050F211, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTextAreaElement_d,      0x3050F2AA, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLImgElement_d,           0x3050F240, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLLabelElement_d,         0x3050F32A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTable_d,                0x3050F21E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTable2_d,               0x3050F4AD, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTable3_d,               0x3050F829, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTableSection_d,         0x3050F23B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTableRow_d,             0x3050F23C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLTableCell_d,            0x3050F23D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLScriptElement_d,        0x3050F28B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLStyleElement_d,         0x3050F375, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLMetaElement_d,          0x3050F203, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLLinkElement_d,          0x3050F205, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLFrameBase_d,            0x3050F311, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLFrameBase2_d,           0x3050F6DB, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLIFrameElement_d,        0x3050F315, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLIFrameElement2_d,       0x3050F4E6, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLIFrameElement3_d,       0x30510433, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLFrameElement3_d,        0x3051042D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLObjectElement_d,        0x3050F24F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLObjectElement2_d,       0x3050F4CD, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLDivElement_d,           0x3050F200, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLSpanElement_d,          0x3050F3F3, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLGenericElement_d,       0x3050F4B7, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

/* Internal private IID to safely downcast guest COM pointers to our DomNode / DomAttr */
DOM_GUID(IID_TitaniaDomNode_priv,         0x7410D001, 0x5449, 0x4E41, 0x80,0x01, 0xDE,0xAD,0xBE,0xEF,0x00,0x01);
DOM_GUID(IID_TitaniaDomAttr_priv,         0x7410D002, 0x5449, 0x4E41, 0x80,0x01, 0xDE,0xAD,0xBE,0xEF,0x00,0x02);

/* Dispinterface DIIDs for GetTypeInfo */
DOM_GUID(DIID_DispHTMLDOMTextNode_d,      0x3050F565, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLDOMAttribute_d,     0x3050F564, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLCommentElement_d,   0x3050F50A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispDOMDocumentType_d,      0x30590098, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispDOMChildrenColl_d,      0x3050F577, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLElementColl_d,      0x3050F56B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLAttributeColl_d,    0x3050F56C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLDOMImpl_d,          0x3050F58F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLDOMRange_d,         0x3050F5A3, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLHtmlElement_d,      0x3050F560, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLHeadElement_d,      0x3050F561, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLTitleElement_d,     0x3050F516, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLBody_d,             0x3050F507, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLAnchorElement_d,    0x3050F502, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLAreaElement_d,      0x3050F503, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLButtonElement_d,    0x3050F51F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLFormElement_d,      0x3050F510, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLInputElement_d,     0x3050F57D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLSelectElement_d,    0x3050F531, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLOptionElement_d,    0x3050F52B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLTextAreaElement_d,  0x3050F521, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLImg_d,              0x3050F51C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLLabelElement_d,     0x3050F522, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLTable_d,            0x3050F532, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLTableRow_d,         0x3050F535, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLTableCell_d,        0x3050F536, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLScriptElement_d,    0x3050F530, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLStyleElement_d,     0x3050F511, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLMetaElement_d,      0x3050F517, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLLinkElement_d,      0x3050F524, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLIFrame_d,           0x3050F51B, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLFrameElement_d,     0x3050F513, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLObjectElement_d,    0x3050F529, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLDivElement_d,       0x3050F50C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLUnknownElement_d,   0x3050F539, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLGenericElement_d,   0x3050F563, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

/* ================================================================== Exact COM Interfaces */

struct IDispatchEx_d : IDispatch {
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

struct IEnumVARIANT_d : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_d **ppEnum) = 0;
};

struct IHTMLDOMNode_d : IDispatch {
    virtual HRESULT WINAPI get_nodeType(LONG *p) = 0;
    virtual HRESULT WINAPI get_parentNode(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI hasChildNodes(VARIANT_BOOL *fChildren) = 0;
    virtual HRESULT WINAPI get_childNodes(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_attributes(IDispatch **p) = 0;
    virtual HRESULT WINAPI insertBefore(IHTMLDOMNode_d *newChild, VARIANT refChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI removeChild(IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI replaceChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI cloneNode(VARIANT_BOOL fDeep, IHTMLDOMNode_d **clonedNode) = 0;
    virtual HRESULT WINAPI removeNode(VARIANT_BOOL fDeep, IHTMLDOMNode_d **removed) = 0;
    virtual HRESULT WINAPI swapNode(IHTMLDOMNode_d *otherNode, IHTMLDOMNode_d **swappedNode) = 0;
    virtual HRESULT WINAPI replaceNode(IHTMLDOMNode_d *replacement, IHTMLDOMNode_d **replaced) = 0;
    virtual HRESULT WINAPI appendChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI get_nodeName(BSTR *p) = 0;
    virtual HRESULT WINAPI put_nodeValue(VARIANT v) = 0;
    virtual HRESULT WINAPI get_nodeValue(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_firstChild(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_lastChild(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_previousSibling(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_nextSibling(IHTMLDOMNode_d **p) = 0;
};

struct IHTMLDOMNode2_d : IDispatch {
    virtual HRESULT WINAPI get_ownerDocument(IDispatch **p) = 0;
};

struct IHTMLDOMNode3_d : IDispatch {
    virtual HRESULT WINAPI put_prefix(VARIANT v) = 0;
    virtual HRESULT WINAPI get_prefix(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_localName(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_namespaceURI(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_textContent(VARIANT v) = 0;
    virtual HRESULT WINAPI get_textContent(VARIANT *p) = 0;
    virtual HRESULT WINAPI isEqualNode(IHTMLDOMNode3_d *otherNode, VARIANT_BOOL *isEqual) = 0;
    virtual HRESULT WINAPI lookupNamespaceURI(VARIANT *pvarPrefix, VARIANT *pvarNamespaceURI) = 0;
    virtual HRESULT WINAPI lookupPrefix(VARIANT *pvarNamespaceURI, VARIANT *pvarPrefix) = 0;
    virtual HRESULT WINAPI isDefaultNamespace(VARIANT *pvarNamespace, VARIANT_BOOL *pfDefaultNamespace) = 0;
    virtual HRESULT WINAPI appendChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI insertBefore(IHTMLDOMNode_d *newChild, VARIANT refChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI removeChild(IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI replaceChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI isSameNode(IHTMLDOMNode3_d *otherNode, VARIANT_BOOL *isSame) = 0;
    virtual HRESULT WINAPI compareDocumentPosition(IHTMLDOMNode_d *otherNode, USHORT *flags) = 0;
    virtual HRESULT WINAPI isSupported(BSTR feature, VARIANT version, VARIANT_BOOL *pfisSupported) = 0;
};

struct IHTMLDOMTextNode_d : IDispatch {
    virtual HRESULT WINAPI put_data(BSTR v) = 0;
    virtual HRESULT WINAPI get_data(BSTR *p) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI splitText(LONG offset, IHTMLDOMNode_d **pRetNode) = 0;
};

struct IHTMLDOMTextNode2_d : IDispatch {
    virtual HRESULT WINAPI substringData(LONG offset, LONG Count, BSTR *pbstrsubString) = 0;
    virtual HRESULT WINAPI appendData(BSTR bstrstring) = 0;
    virtual HRESULT WINAPI insertData(LONG offset, BSTR bstrstring) = 0;
    virtual HRESULT WINAPI deleteData(LONG offset, LONG Count) = 0;
    virtual HRESULT WINAPI replaceData(LONG offset, LONG Count, BSTR bstrstring) = 0;
};

struct IHTMLDOMAttribute_d : IDispatch {
    virtual HRESULT WINAPI get_nodeName(BSTR *p) = 0;
    virtual HRESULT WINAPI put_nodeValue(VARIANT v) = 0;
    virtual HRESULT WINAPI get_nodeValue(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_specified(VARIANT_BOOL *p) = 0;
};

struct IHTMLDOMAttribute2_d : IDispatch {
    virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;
    virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI get_expando(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_nodeType(LONG *p) = 0;
    virtual HRESULT WINAPI get_parentNode(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_childNodes(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_firstChild(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_lastChild(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_previousSibling(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_nextSibling(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_attributes(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_ownerDocument(IDispatch **p) = 0;
    virtual HRESULT WINAPI insertBefore(IHTMLDOMNode_d *newChild, VARIANT refChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI replaceChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI removeChild(IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI appendChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d **node) = 0;
    virtual HRESULT WINAPI hasChildNodes(VARIANT_BOOL *fChildren) = 0;
    virtual HRESULT WINAPI cloneNode(VARIANT_BOOL fDeep, IHTMLDOMAttribute_d **clonedNode) = 0;
};

struct IHTMLDOMAttribute3_d : IDispatch {
    virtual HRESULT WINAPI put_nodeValue(VARIANT v) = 0;
    virtual HRESULT WINAPI get_nodeValue(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;
    virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI get_specified(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_ownerElement(void **p) = 0;
};

struct IHTMLCommentElement_d : IDispatch {
    virtual HRESULT WINAPI put_text(BSTR v) = 0;
    virtual HRESULT WINAPI get_text(BSTR *p) = 0;
    virtual HRESULT WINAPI put_atomic(LONG v) = 0;
    virtual HRESULT WINAPI get_atomic(LONG *p) = 0;
};

struct IHTMLCommentElement2_d : IDispatch {
    virtual HRESULT WINAPI put_data(BSTR v) = 0;
    virtual HRESULT WINAPI get_data(BSTR *p) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI substringData(LONG offset, LONG count, BSTR *pbstrsubString) = 0;
    virtual HRESULT WINAPI appendData(BSTR bstrstring) = 0;
    virtual HRESULT WINAPI insertData(LONG offset, BSTR bstrstring) = 0;
    virtual HRESULT WINAPI deleteData(LONG offset, LONG count) = 0;
    virtual HRESULT WINAPI replaceData(LONG offset, LONG count, BSTR bstrstring) = 0;
};

struct IDOMDocumentType_d : IDispatch {
    virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI get_entities(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_notations(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_publicId(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_systemId(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_internalSubset(VARIANT *p) = 0;
};

struct IHTMLDOMChildrenCollection_d : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(LONG index, IDispatch **ppItem) = 0;
};

struct IHTMLElementCollection_d : IDispatch {
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI put_length(LONG v) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(VARIANT name, VARIANT index, IDispatch **pdisp) = 0;
    virtual HRESULT WINAPI tags(VARIANT tagName, IDispatch **pdisp) = 0;
};

struct IHTMLAttributeCollection_d : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(VARIANT *name, IDispatch **pdisp) = 0;
};

struct IHTMLAttributeCollection2_d : IDispatch {
    virtual HRESULT WINAPI getNamedItem(BSTR bstrName, IHTMLDOMAttribute_d **newretNode) = 0;
    virtual HRESULT WINAPI setNamedItem(IHTMLDOMAttribute_d *ppNode, IHTMLDOMAttribute_d **newretNode) = 0;
    virtual HRESULT WINAPI removeNamedItem(BSTR bstrName, IHTMLDOMAttribute_d **newretNode) = 0;
};

struct IHTMLAttributeCollection3_d : IDispatch {
    virtual HRESULT WINAPI getNamedItem(BSTR bstrName, IHTMLDOMAttribute_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI setNamedItem(IHTMLDOMAttribute_d *pNodeIn, IHTMLDOMAttribute_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI removeNamedItem(BSTR bstrName, IHTMLDOMAttribute_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI item(LONG index, IHTMLDOMAttribute_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
};

struct IHTMLAttributeCollection4_d : IDispatch {
    virtual HRESULT WINAPI getNamedItemNS(VARIANT *pvarNS, BSTR bstrName, IHTMLDOMAttribute2_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI setNamedItemNS(IHTMLDOMAttribute2_d *pNodeIn, IHTMLDOMAttribute2_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI removeNamedItemNS(VARIANT *pvarNS, BSTR bstrName, IHTMLDOMAttribute2_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI getNamedItem(BSTR bstrName, IHTMLDOMAttribute2_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI setNamedItem(IHTMLDOMAttribute2_d *pNodeIn, IHTMLDOMAttribute2_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI removeNamedItem(BSTR bstrName, IHTMLDOMAttribute2_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI item(LONG index, IHTMLDOMAttribute2_d **ppNodeOut) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
};

struct IHTMLDOMImplementation_d : IDispatch {
    virtual HRESULT WINAPI hasFeature(BSTR bstrfeature, VARIANT version, VARIANT_BOOL *pfHasFeature) = 0;
};

struct IHTMLDOMImplementation2_d : IDispatch {
    virtual HRESULT WINAPI createDocumentType(BSTR bstrQualifiedName, VARIANT *pvarPublicId, VARIANT *pvarSystemId, void **newDocumentType) = 0;
    virtual HRESULT WINAPI createDocument(VARIANT *pvarNS, VARIANT *pvarTagName, void *pDocumentType, void **ppNewDocument) = 0;
    virtual HRESULT WINAPI createHTMLDocument(BSTR bstrTitle, void **ppNewDocument) = 0;
    virtual HRESULT WINAPI hasFeature(BSTR bstrfeature, VARIANT version, VARIANT_BOOL *pfHasFeature) = 0;
};

struct IHTMLRect_d : IDispatch {
    virtual HRESULT WINAPI put_left(LONG v) = 0;
    virtual HRESULT WINAPI get_left(LONG *p) = 0;
    virtual HRESULT WINAPI put_top(LONG v) = 0;
    virtual HRESULT WINAPI get_top(LONG *p) = 0;
    virtual HRESULT WINAPI put_right(LONG v) = 0;
    virtual HRESULT WINAPI get_right(LONG *p) = 0;
    virtual HRESULT WINAPI put_bottom(LONG v) = 0;
    virtual HRESULT WINAPI get_bottom(LONG *p) = 0;
};

struct IHTMLRectCollection_d : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(VARIANT *pvarIndex, VARIANT *pvarResult) = 0;
};

struct IHTMLDOMRange_d : IDispatch {
    virtual HRESULT WINAPI get_startContainer(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_startOffset(LONG *p) = 0;
    virtual HRESULT WINAPI get_endContainer(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI get_endOffset(LONG *p) = 0;
    virtual HRESULT WINAPI get_collapsed(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_commonAncestorContainer(IHTMLDOMNode_d **p) = 0;
    virtual HRESULT WINAPI setStart(IDispatch *refNode, LONG offset) = 0;
    virtual HRESULT WINAPI setEnd(IDispatch *refNode, LONG offset) = 0;
    virtual HRESULT WINAPI setStartBefore(IDispatch *refNode) = 0;
    virtual HRESULT WINAPI setStartAfter(IDispatch *refNode) = 0;
    virtual HRESULT WINAPI setEndBefore(IDispatch *refNode) = 0;
    virtual HRESULT WINAPI setEndAfter(IDispatch *refNode) = 0;
    virtual HRESULT WINAPI collapse(VARIANT_BOOL toStart) = 0;
    virtual HRESULT WINAPI selectNode(IDispatch *refNode) = 0;
    virtual HRESULT WINAPI selectNodeContents(IDispatch *refNode) = 0;
    virtual HRESULT WINAPI compareBoundaryPoints(short how, IDispatch *sourceRange, LONG *compareResult) = 0;
    virtual HRESULT WINAPI deleteContents() = 0;
    virtual HRESULT WINAPI extractContents(IDispatch **ppDocumentFragment) = 0;
    virtual HRESULT WINAPI cloneContents(IDispatch **ppDocumentFragment) = 0;
    virtual HRESULT WINAPI insertNode(IDispatch *newNode) = 0;
    virtual HRESULT WINAPI surroundContents(IDispatch *newParent) = 0;
    virtual HRESULT WINAPI cloneRange(IHTMLDOMRange_d **ppClonedRange) = 0;
    virtual HRESULT WINAPI toString(BSTR *pRangeString) = 0;
    virtual HRESULT WINAPI detach() = 0;
    virtual HRESULT WINAPI getClientRects(IHTMLRectCollection_d **ppRectCol) = 0;
    virtual HRESULT WINAPI getBoundingClientRect(IHTMLRect_d **ppRect) = 0;
};

struct IHTMLTxtRange_d : IDispatch {
    virtual HRESULT WINAPI get_htmlText(BSTR *p) = 0;
    virtual HRESULT WINAPI put_text(BSTR v) = 0;
    virtual HRESULT WINAPI get_text(BSTR *p) = 0;
    virtual HRESULT WINAPI parentElement(void **parent) = 0;
    virtual HRESULT WINAPI duplicate(IHTMLTxtRange_d **Duplicate) = 0;
    virtual HRESULT WINAPI inRange(IHTMLTxtRange_d *Range, VARIANT_BOOL *InRange) = 0;
    virtual HRESULT WINAPI isEqual(IHTMLTxtRange_d *Range, VARIANT_BOOL *IsEqual) = 0;
    virtual HRESULT WINAPI scrollIntoView(VARIANT_BOOL fStart) = 0;
    virtual HRESULT WINAPI collapse(VARIANT_BOOL Start) = 0;
    virtual HRESULT WINAPI expand(BSTR Unit, VARIANT_BOOL *Success) = 0;
    virtual HRESULT WINAPI move(BSTR Unit, LONG Count, LONG *ActualCount) = 0;
    virtual HRESULT WINAPI moveStart(BSTR Unit, LONG Count, LONG *ActualCount) = 0;
    virtual HRESULT WINAPI moveEnd(BSTR Unit, LONG Count, LONG *ActualCount) = 0;
    virtual HRESULT WINAPI select() = 0;
    virtual HRESULT WINAPI pasteHTML(BSTR html) = 0;
    virtual HRESULT WINAPI moveToElementText(void *element) = 0;
    virtual HRESULT WINAPI setEndPoint(BSTR how, IHTMLTxtRange_d *SourceRange) = 0;
    virtual HRESULT WINAPI compareEndPoints(BSTR how, IHTMLTxtRange_d *SourceRange, LONG *ret) = 0;
    virtual HRESULT WINAPI findText(BSTR String, LONG count, LONG Flags, VARIANT_BOOL *Success) = 0;
    virtual HRESULT WINAPI moveToPoint(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI getBookmark(BSTR *Boolmark) = 0;
    virtual HRESULT WINAPI moveToBookmark(BSTR Bookmark, VARIANT_BOOL *Success) = 0;
    virtual HRESULT WINAPI queryCommandSupported(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandEnabled(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandState(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandIndeterm(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandText(BSTR cmdID, BSTR *pcmdText) = 0;
    virtual HRESULT WINAPI queryCommandValue(BSTR cmdID, VARIANT *pcmdValue) = 0;
    virtual HRESULT WINAPI execCommand(BSTR cmdID, VARIANT_BOOL showUI, VARIANT value, VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI execCommandShowHelp(BSTR cmdID, VARIANT_BOOL *pfRet) = 0;
};

struct IHTMLSelectionObject_d : IDispatch {
    virtual HRESULT WINAPI createRange(IDispatch **range) = 0;
    virtual HRESULT WINAPI empty() = 0;
    virtual HRESULT WINAPI clear() = 0;
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
};

struct IEventTarget_d : IDispatch {
    virtual HRESULT WINAPI addEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) = 0;
    virtual HRESULT WINAPI removeEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) = 0;
    virtual HRESULT WINAPI dispatchEvent(void *evt, VARIANT_BOOL *pfResult) = 0;
};

struct IHTMLUniqueName_d : IDispatch {
    virtual HRESULT WINAPI get_uniqueNumber(LONG *p) = 0;
    virtual HRESULT WINAPI get_uniqueID(BSTR *p) = 0;
};

struct IHTMLElement_d : IDispatch {
    virtual HRESULT WINAPI setAttribute(BSTR strAttributeName, VARIANT AttributeValue, LONG lFlags) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR strAttributeName, LONG lFlags, VARIANT *AttributeValue) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR strAttributeName, LONG lFlags, VARIANT_BOOL *pfSuccess) = 0;
    virtual HRESULT WINAPI put_className(BSTR v) = 0;
    virtual HRESULT WINAPI get_className(BSTR *p) = 0;
    virtual HRESULT WINAPI put_id(BSTR v) = 0;
    virtual HRESULT WINAPI get_id(BSTR *p) = 0;
    virtual HRESULT WINAPI get_tagName(BSTR *p) = 0;
    virtual HRESULT WINAPI get_parentElement(IHTMLElement_d **p) = 0;
    virtual HRESULT WINAPI get_style(void **p) = 0;
    virtual HRESULT WINAPI put_onhelp(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onhelp(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onclick(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onclick(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondblclick(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondblclick(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeydown(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeydown(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeyup(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeyup(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onkeypress(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onkeypress(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseout(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseout(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseover(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseover(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmousemove(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmousemove(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmousedown(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmousedown(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseup(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseup(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_document(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_title(BSTR v) = 0;
    virtual HRESULT WINAPI get_title(BSTR *p) = 0;
    virtual HRESULT WINAPI put_language(BSTR v) = 0;
    virtual HRESULT WINAPI get_language(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onselectstart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onselectstart(VARIANT *p) = 0;
    virtual HRESULT WINAPI scrollIntoView(VARIANT varargStart) = 0;
    virtual HRESULT WINAPI contains(IHTMLElement_d *pChild, VARIANT_BOOL *pfResult) = 0;
    virtual HRESULT WINAPI get_sourceIndex(LONG *p) = 0;
    virtual HRESULT WINAPI get_recordNumber(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_lang(BSTR v) = 0;
    virtual HRESULT WINAPI get_lang(BSTR *p) = 0;
    virtual HRESULT WINAPI get_offsetLeft(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetTop(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetWidth(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetHeight(LONG *p) = 0;
    virtual HRESULT WINAPI get_offsetParent(IHTMLElement_d **p) = 0;
    virtual HRESULT WINAPI put_innerHTML(BSTR v) = 0;
    virtual HRESULT WINAPI get_innerHTML(BSTR *p) = 0;
    virtual HRESULT WINAPI put_innerText(BSTR v) = 0;
    virtual HRESULT WINAPI get_innerText(BSTR *p) = 0;
    virtual HRESULT WINAPI put_outerHTML(BSTR v) = 0;
    virtual HRESULT WINAPI get_outerHTML(BSTR *p) = 0;
    virtual HRESULT WINAPI put_outerText(BSTR v) = 0;
    virtual HRESULT WINAPI get_outerText(BSTR *p) = 0;
    virtual HRESULT WINAPI insertAdjacentHTML(BSTR where, BSTR html) = 0;
    virtual HRESULT WINAPI insertAdjacentText(BSTR where, BSTR text) = 0;
    virtual HRESULT WINAPI get_parentTextEdit(IHTMLElement_d **p) = 0;
    virtual HRESULT WINAPI get_isTextEdit(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI click() = 0;
    virtual HRESULT WINAPI get_filters(void **p) = 0;
    virtual HRESULT WINAPI put_ondragstart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondragstart(VARIANT *p) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI put_onbeforeupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onafterupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onafterupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerrorupdate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onerrorupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowexit(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowexit(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowenter(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowenter(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondatasetchanged(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondatasetchanged(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondataavailable(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondataavailable(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondatasetcomplete(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondatasetcomplete(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfilterchange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onfilterchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_children(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_all(IDispatch **p) = 0;
};

struct IHTMLElement2_d : IDispatch {
    virtual HRESULT WINAPI get_scopeName(BSTR *p) = 0;
    virtual HRESULT WINAPI setCapture(VARIANT_BOOL containerCapture) = 0;
    virtual HRESULT WINAPI releaseCapture() = 0;
    virtual HRESULT WINAPI put_onlosecapture(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onlosecapture(VARIANT *p) = 0;
    virtual HRESULT WINAPI componentFromPoint(LONG x, LONG y, BSTR *component) = 0;
    virtual HRESULT WINAPI doScroll(VARIANT component) = 0;
    virtual HRESULT WINAPI put_onscroll(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onscroll(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondrag(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondrag(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragend(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondragend(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragenter(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondragenter(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragover(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondragover(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondragleave(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondragleave(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondrop(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondrop(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforecut(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforecut(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncut(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncut(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforecopy(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforecopy(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncopy(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncopy(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforepaste(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforepaste(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onpaste(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onpaste(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_currentStyle(void **p) = 0;
    virtual HRESULT WINAPI put_onpropertychange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onpropertychange(VARIANT *p) = 0;
    virtual HRESULT WINAPI getClientRects(IHTMLRectCollection_d **pRectCol) = 0;
    virtual HRESULT WINAPI getBoundingClientRect(IHTMLRect_d **pRect) = 0;
    virtual HRESULT WINAPI setExpression(BSTR propname, BSTR expression, BSTR language) = 0;
    virtual HRESULT WINAPI getExpression(BSTR propname, VARIANT *expression) = 0;
    virtual HRESULT WINAPI removeExpression(BSTR propname, VARIANT_BOOL *pfSuccess) = 0;
    virtual HRESULT WINAPI put_tabIndex(short v) = 0;
    virtual HRESULT WINAPI get_tabIndex(short *p) = 0;
    virtual HRESULT WINAPI focus() = 0;
    virtual HRESULT WINAPI put_accessKey(BSTR v) = 0;
    virtual HRESULT WINAPI get_accessKey(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onblur(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onblur(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfocus(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onresize(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onresize(VARIANT *p) = 0;
    virtual HRESULT WINAPI blur() = 0;
    virtual HRESULT WINAPI addFilter(tt::IUnknown *pUnk) = 0;
    virtual HRESULT WINAPI removeFilter(tt::IUnknown *pUnk) = 0;
    virtual HRESULT WINAPI get_clientHeight(LONG *p) = 0;
    virtual HRESULT WINAPI get_clientWidth(LONG *p) = 0;
    virtual HRESULT WINAPI get_clientTop(LONG *p) = 0;
    virtual HRESULT WINAPI get_clientLeft(LONG *p) = 0;
    virtual HRESULT WINAPI attachEvent(BSTR event, IDispatch *pDisp, VARIANT_BOOL *pfResult) = 0;
    virtual HRESULT WINAPI detachEvent(BSTR event, IDispatch *pDisp) = 0;
    virtual HRESULT WINAPI get_readyState(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowsdelete(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowsdelete(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onrowsinserted(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onrowsinserted(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncellchange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncellchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_dir(BSTR v) = 0;
    virtual HRESULT WINAPI get_dir(BSTR *p) = 0;
    virtual HRESULT WINAPI createControlRange(IDispatch **range) = 0;
    virtual HRESULT WINAPI get_scrollHeight(LONG *p) = 0;
    virtual HRESULT WINAPI get_scrollWidth(LONG *p) = 0;
    virtual HRESULT WINAPI put_scrollTop(LONG v) = 0;
    virtual HRESULT WINAPI get_scrollTop(LONG *p) = 0;
    virtual HRESULT WINAPI put_scrollLeft(LONG v) = 0;
    virtual HRESULT WINAPI get_scrollLeft(LONG *p) = 0;
    virtual HRESULT WINAPI clearAttributes() = 0;
    virtual HRESULT WINAPI mergeAttributes(IHTMLElement_d *mergeThis) = 0;
    virtual HRESULT WINAPI put_oncontextmenu(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncontextmenu(VARIANT *p) = 0;
    virtual HRESULT WINAPI insertAdjacentElement(BSTR where, IHTMLElement_d *insertedElement, IHTMLElement_d **inserted) = 0;
    virtual HRESULT WINAPI applyElement(IHTMLElement_d *apply, BSTR where, IHTMLElement_d **applied) = 0;
    virtual HRESULT WINAPI getAdjacentText(BSTR where, BSTR *text) = 0;
    virtual HRESULT WINAPI replaceAdjacentText(BSTR where, BSTR newText, BSTR *oldText) = 0;
    virtual HRESULT WINAPI get_canHaveChildren(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI addBehavior(BSTR bstrUrl, VARIANT *pvarFactory, LONG *pCookie) = 0;
    virtual HRESULT WINAPI removeBehavior(LONG cookie, VARIANT_BOOL *pfResult) = 0;
    virtual HRESULT WINAPI get_runtimeStyle(void **p) = 0;
    virtual HRESULT WINAPI get_behaviorUrns(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_tagUrn(BSTR v) = 0;
    virtual HRESULT WINAPI get_tagUrn(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onbeforeeditfocus(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeeditfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_readyStateValue(LONG *p) = 0;
    virtual HRESULT WINAPI getElementsByTagName(BSTR v, IHTMLElementCollection_d **pelColl) = 0;
};

struct IHTMLElement3_d : IDispatch {
    virtual HRESULT WINAPI mergeAttributes(IHTMLElement_d *mergeThis, VARIANT *pvarFlags) = 0;
    virtual HRESULT WINAPI get_isMultiLine(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_canHaveHTML(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_onlayoutcomplete(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onlayoutcomplete(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onpage(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onpage(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_inflateBlock(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_inflateBlock(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_onbeforedeactivate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforedeactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI setActive() = 0;
    virtual HRESULT WINAPI put_contentEditable(BSTR v) = 0;
    virtual HRESULT WINAPI get_contentEditable(BSTR *p) = 0;
    virtual HRESULT WINAPI get_isContentEditable(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_hideFocus(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_hideFocus(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_isDisabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_onmove(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmove(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncontrolselect(VARIANT v) = 0;
    virtual HRESULT WINAPI get_oncontrolselect(VARIANT *p) = 0;
    virtual HRESULT WINAPI fireEvent(BSTR bstrEventName, VARIANT *pvarEventObject, VARIANT_BOOL *pfCancelled) = 0;
    virtual HRESULT WINAPI put_onresizestart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onresizestart(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onresizeend(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onresizeend(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmovestart(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmovestart(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmoveend(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmoveend(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseenter(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseenter(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onmouseleave(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmouseleave(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onactivate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondeactivate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ondeactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI dragDrop(VARIANT_BOOL *pfRet) = 0;
    virtual HRESULT WINAPI get_glyphMode(LONG *p) = 0;
};

struct IHTMLElement4_d : IDispatch {
    virtual HRESULT WINAPI put_onmousewheel(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmousewheel(VARIANT *p) = 0;
    virtual HRESULT WINAPI normalize() = 0;
    virtual HRESULT WINAPI getAttributeNode(BSTR bstrname, IHTMLDOMAttribute_d **ppAttribute) = 0;
    virtual HRESULT WINAPI setAttributeNode(IHTMLDOMAttribute_d *pattr, IHTMLDOMAttribute_d **ppretAttribute) = 0;
    virtual HRESULT WINAPI removeAttributeNode(IHTMLDOMAttribute_d *pattr, IHTMLDOMAttribute_d **ppretAttribute) = 0;
    virtual HRESULT WINAPI put_onbeforeactivate(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeactivate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfocusin(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onfocusin(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfocusout(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onfocusout(VARIANT *p) = 0;
};

struct IHTMLElement6_d : IDispatch {
    virtual HRESULT WINAPI getAttributeNS(VARIANT *pvarNS, BSTR strAttributeName, VARIANT *AttributeValue) = 0;
    virtual HRESULT WINAPI setAttributeNS(VARIANT *pvarNS, BSTR strAttributeName, VARIANT *pvarAttributeValue) = 0;
    virtual HRESULT WINAPI removeAttributeNS(VARIANT *pvarNS, BSTR strAttributeName) = 0;
    virtual HRESULT WINAPI getAttributeNodeNS(VARIANT *pvarNS, BSTR bstrname, IHTMLDOMAttribute2_d **ppretAttribute) = 0;
    virtual HRESULT WINAPI setAttributeNodeNS(IHTMLDOMAttribute2_d *pattr, IHTMLDOMAttribute2_d **ppretAttribute) = 0;
    virtual HRESULT WINAPI hasAttributeNS(VARIANT *pvarNS, BSTR name, VARIANT_BOOL *pfHasAttribute) = 0;
    virtual HRESULT WINAPI getAttribute(BSTR strAttributeName, VARIANT *AttributeValue) = 0;
    virtual HRESULT WINAPI setAttribute(BSTR strAttributeName, VARIANT *pvarAttributeValue) = 0;
    virtual HRESULT WINAPI removeAttribute(BSTR strAttributeName) = 0;
    virtual HRESULT WINAPI getAttributeNode(BSTR strAttributeName, IHTMLDOMAttribute2_d **ppretAttribute) = 0;
    virtual HRESULT WINAPI setAttributeNode(IHTMLDOMAttribute2_d *pattr, IHTMLDOMAttribute2_d **ppretAttribute) = 0;
    virtual HRESULT WINAPI removeAttributeNode(IHTMLDOMAttribute2_d *pattr, IHTMLDOMAttribute2_d **ppretAttribute) = 0;
    virtual HRESULT WINAPI hasAttribute(BSTR name, VARIANT_BOOL *pfHasAttribute) = 0;
    virtual HRESULT WINAPI getElementsByTagNameNS(VARIANT *varNS, BSTR bstrLocalName, IHTMLElementCollection_d **pelColl) = 0;
    virtual HRESULT WINAPI get_tagName(BSTR *p) = 0;
    virtual HRESULT WINAPI get_nodeName(BSTR *p) = 0;
    virtual HRESULT WINAPI getElementsByClassName(BSTR v, IHTMLElementCollection_d **pel) = 0;
    virtual HRESULT WINAPI msMatchesSelector(BSTR v, VARIANT_BOOL *pfMatches) = 0;
    virtual HRESULT WINAPI put_onabort(VARIANT) = 0;          virtual HRESULT WINAPI get_onabort(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncanplay(VARIANT) = 0;        virtual HRESULT WINAPI get_oncanplay(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_oncanplaythrough(VARIANT) = 0; virtual HRESULT WINAPI get_oncanplaythrough(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onchange(VARIANT) = 0;         virtual HRESULT WINAPI get_onchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ondurationchange(VARIANT) = 0; virtual HRESULT WINAPI get_ondurationchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onemptied(VARIANT) = 0;        virtual HRESULT WINAPI get_onemptied(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onended(VARIANT) = 0;          virtual HRESULT WINAPI get_onended(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT) = 0;          virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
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
    virtual HRESULT WINAPI put_onseeked(VARIANT) = 0;         virtual HRESULT WINAPI get_onseeked(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onseeking(VARIANT) = 0;        virtual HRESULT WINAPI get_onseeking(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onselect(VARIANT) = 0;         virtual HRESULT WINAPI get_onselect(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onstalled(VARIANT) = 0;        virtual HRESULT WINAPI get_onstalled(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onsubmit(VARIANT) = 0;         virtual HRESULT WINAPI get_onsubmit(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onsuspend(VARIANT) = 0;        virtual HRESULT WINAPI get_onsuspend(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ontimeupdate(VARIANT) = 0;     virtual HRESULT WINAPI get_ontimeupdate(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onvolumechange(VARIANT) = 0;   virtual HRESULT WINAPI get_onvolumechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onwaiting(VARIANT) = 0;        virtual HRESULT WINAPI get_onwaiting(VARIANT *p) = 0;
    virtual HRESULT WINAPI hasAttributes(VARIANT_BOOL *pfHasAttributes) = 0;
};

/* Typed HTML Element Interfaces */
struct IHTMLHtmlElement_d : IDispatch {
    virtual HRESULT WINAPI put_version(BSTR v) = 0;
    virtual HRESULT WINAPI get_version(BSTR *p) = 0;
};
struct IHTMLHeadElement_d : IDispatch {
    virtual HRESULT WINAPI put_profile(BSTR v) = 0;
    virtual HRESULT WINAPI get_profile(BSTR *p) = 0;
};
struct IHTMLTitleElement_d : IDispatch {
    virtual HRESULT WINAPI put_text(BSTR v) = 0;
    virtual HRESULT WINAPI get_text(BSTR *p) = 0;
};
struct IHTMLBodyElement_d : IDispatch {
    virtual HRESULT WINAPI put_background(BSTR v) = 0;     virtual HRESULT WINAPI get_background(BSTR *p) = 0;
    virtual HRESULT WINAPI put_bgProperties(BSTR v) = 0;   virtual HRESULT WINAPI get_bgProperties(BSTR *p) = 0;
    virtual HRESULT WINAPI put_leftMargin(VARIANT v) = 0;  virtual HRESULT WINAPI get_leftMargin(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_topMargin(VARIANT v) = 0;   virtual HRESULT WINAPI get_topMargin(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_rightMargin(VARIANT v) = 0; virtual HRESULT WINAPI get_rightMargin(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_bottomMargin(VARIANT v) = 0;virtual HRESULT WINAPI get_bottomMargin(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_noWrap(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_noWrap(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_bgColor(VARIANT v) = 0;     virtual HRESULT WINAPI get_bgColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_text(VARIANT v) = 0;        virtual HRESULT WINAPI get_text(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_link(VARIANT v) = 0;        virtual HRESULT WINAPI get_link(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_vLink(VARIANT v) = 0;       virtual HRESULT WINAPI get_vLink(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_aLink(VARIANT v) = 0;       virtual HRESULT WINAPI get_aLink(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;      virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onunload(VARIANT v) = 0;    virtual HRESULT WINAPI get_onunload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_scroll(BSTR v) = 0;         virtual HRESULT WINAPI get_scroll(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onselect(VARIANT v) = 0;    virtual HRESULT WINAPI get_onselect(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforeunload(VARIANT v) = 0; virtual HRESULT WINAPI get_onbeforeunload(VARIANT *p) = 0;
    virtual HRESULT WINAPI createTextRange(IHTMLTxtRange_d **range) = 0;
};
struct IHTMLTextContainer_d : IDispatch {
    virtual HRESULT WINAPI createControlRange(IDispatch **range) = 0;
    virtual HRESULT WINAPI get_scrollHeight(LONG *p) = 0;
    virtual HRESULT WINAPI get_scrollWidth(LONG *p) = 0;
    virtual HRESULT WINAPI put_scrollTop(LONG v) = 0;
    virtual HRESULT WINAPI get_scrollTop(LONG *p) = 0;
    virtual HRESULT WINAPI put_scrollLeft(LONG v) = 0;
    virtual HRESULT WINAPI get_scrollLeft(LONG *p) = 0;
    virtual HRESULT WINAPI put_onscroll(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onscroll(VARIANT *p) = 0;
};
struct IHTMLAnchorElement_d : IDispatch {
    virtual HRESULT WINAPI put_href(BSTR v) = 0;           virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI put_target(BSTR v) = 0;         virtual HRESULT WINAPI get_target(BSTR *p) = 0;
    virtual HRESULT WINAPI put_rel(BSTR v) = 0;            virtual HRESULT WINAPI get_rel(BSTR *p) = 0;
    virtual HRESULT WINAPI put_rev(BSTR v) = 0;            virtual HRESULT WINAPI get_rev(BSTR *p) = 0;
    virtual HRESULT WINAPI put_urn(BSTR v) = 0;            virtual HRESULT WINAPI get_urn(BSTR *p) = 0;
    virtual HRESULT WINAPI put_Methods(BSTR v) = 0;        virtual HRESULT WINAPI get_Methods(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_host(BSTR v) = 0;           virtual HRESULT WINAPI get_host(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hostname(BSTR v) = 0;       virtual HRESULT WINAPI get_hostname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_pathname(BSTR v) = 0;       virtual HRESULT WINAPI get_pathname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_port(BSTR v) = 0;           virtual HRESULT WINAPI get_port(BSTR *p) = 0;
    virtual HRESULT WINAPI put_protocol(BSTR v) = 0;       virtual HRESULT WINAPI get_protocol(BSTR *p) = 0;
    virtual HRESULT WINAPI put_search(BSTR v) = 0;         virtual HRESULT WINAPI get_search(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hash(BSTR v) = 0;           virtual HRESULT WINAPI get_hash(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onblur(VARIANT v) = 0;      virtual HRESULT WINAPI get_onblur(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfocus(VARIANT v) = 0;     virtual HRESULT WINAPI get_onfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_accessKey(BSTR v) = 0;      virtual HRESULT WINAPI get_accessKey(BSTR *p) = 0;
    virtual HRESULT WINAPI get_protocolLong(BSTR *p) = 0;
    virtual HRESULT WINAPI get_mimeType(BSTR *p) = 0;
    virtual HRESULT WINAPI get_nameProp(BSTR *p) = 0;
    virtual HRESULT WINAPI put_tabIndex(short v) = 0;      virtual HRESULT WINAPI get_tabIndex(short *p) = 0;
    virtual HRESULT WINAPI focus() = 0;
    virtual HRESULT WINAPI blur() = 0;
};
struct IHTMLAreaElement_d : IDispatch {
    virtual HRESULT WINAPI put_shape(BSTR v) = 0;          virtual HRESULT WINAPI get_shape(BSTR *p) = 0;
    virtual HRESULT WINAPI put_coords(BSTR v) = 0;         virtual HRESULT WINAPI get_coords(BSTR *p) = 0;
    virtual HRESULT WINAPI put_href(BSTR v) = 0;           virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI put_target(BSTR v) = 0;         virtual HRESULT WINAPI get_target(BSTR *p) = 0;
    virtual HRESULT WINAPI put_alt(BSTR v) = 0;            virtual HRESULT WINAPI get_alt(BSTR *p) = 0;
    virtual HRESULT WINAPI put_noHref(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_noHref(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_host(BSTR v) = 0;           virtual HRESULT WINAPI get_host(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hostname(BSTR v) = 0;       virtual HRESULT WINAPI get_hostname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_pathname(BSTR v) = 0;       virtual HRESULT WINAPI get_pathname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_port(BSTR v) = 0;           virtual HRESULT WINAPI get_port(BSTR *p) = 0;
    virtual HRESULT WINAPI put_protocol(BSTR v) = 0;       virtual HRESULT WINAPI get_protocol(BSTR *p) = 0;
    virtual HRESULT WINAPI put_search(BSTR v) = 0;         virtual HRESULT WINAPI get_search(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hash(BSTR v) = 0;           virtual HRESULT WINAPI get_hash(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onblur(VARIANT v) = 0;      virtual HRESULT WINAPI get_onblur(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onfocus(VARIANT v) = 0;     virtual HRESULT WINAPI get_onfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_tabIndex(short v) = 0;      virtual HRESULT WINAPI get_tabIndex(short *p) = 0;
    virtual HRESULT WINAPI focus() = 0;
    virtual HRESULT WINAPI blur() = 0;
};
struct IHTMLFormElement_d;
struct IHTMLButtonElement_d : IDispatch {
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;          virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_status(VARIANT v) = 0;      virtual HRESULT WINAPI get_status(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_form(IHTMLFormElement_d **p) = 0;
    virtual HRESULT WINAPI createTextRange(IHTMLTxtRange_d **range) = 0;
};
struct IHTMLFormElement_d : IDispatch {
    virtual HRESULT WINAPI put_action(BSTR v) = 0;         virtual HRESULT WINAPI get_action(BSTR *p) = 0;
    virtual HRESULT WINAPI put_dir(BSTR v) = 0;            virtual HRESULT WINAPI get_dir(BSTR *p) = 0;
    virtual HRESULT WINAPI put_encoding(BSTR v) = 0;       virtual HRESULT WINAPI get_encoding(BSTR *p) = 0;
    virtual HRESULT WINAPI put_method(BSTR v) = 0;         virtual HRESULT WINAPI get_method(BSTR *p) = 0;
    virtual HRESULT WINAPI get_elements(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_target(BSTR v) = 0;         virtual HRESULT WINAPI get_target(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onsubmit(VARIANT v) = 0;    virtual HRESULT WINAPI get_onsubmit(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onreset(VARIANT v) = 0;     virtual HRESULT WINAPI get_onreset(VARIANT *p) = 0;
    virtual HRESULT WINAPI submit() = 0;
    virtual HRESULT WINAPI reset() = 0;
    virtual HRESULT WINAPI put_length(LONG v) = 0;         virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(VARIANT name, VARIANT index, IDispatch **pdisp) = 0;
    virtual HRESULT WINAPI tags(VARIANT tagName, IDispatch **pdisp) = 0;
};
struct IHTMLInputElement_d : IDispatch {
    virtual HRESULT WINAPI put_type(BSTR v) = 0;           virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;          virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_status(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_status(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_form(IHTMLFormElement_d **p) = 0;
    virtual HRESULT WINAPI put_size(LONG v) = 0;           virtual HRESULT WINAPI get_size(LONG *p) = 0;
    virtual HRESULT WINAPI put_maxLength(LONG v) = 0;      virtual HRESULT WINAPI get_maxLength(LONG *p) = 0;
    virtual HRESULT WINAPI select() = 0;
    virtual HRESULT WINAPI put_onchange(VARIANT v) = 0;    virtual HRESULT WINAPI get_onchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onselect(VARIANT v) = 0;    virtual HRESULT WINAPI get_onselect(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_defaultValue(BSTR v) = 0;   virtual HRESULT WINAPI get_defaultValue(BSTR *p) = 0;
    virtual HRESULT WINAPI put_readOnly(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI createTextRange(IHTMLTxtRange_d **range) = 0;
    virtual HRESULT WINAPI put_indeterminate(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_indeterminate(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_defaultChecked(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_defaultChecked(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_checked(VARIANT_BOOL v) = 0;virtual HRESULT WINAPI get_checked(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_border(VARIANT v) = 0;      virtual HRESULT WINAPI get_border(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_vspace(LONG v) = 0;         virtual HRESULT WINAPI get_vspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_hspace(LONG v) = 0;         virtual HRESULT WINAPI get_hspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_alt(BSTR v) = 0;            virtual HRESULT WINAPI get_alt(BSTR *p) = 0;
    virtual HRESULT WINAPI put_src(BSTR v) = 0;            virtual HRESULT WINAPI get_src(BSTR *p) = 0;
    virtual HRESULT WINAPI put_lowsrc(BSTR v) = 0;         virtual HRESULT WINAPI get_lowsrc(BSTR *p) = 0;
    virtual HRESULT WINAPI put_vrml(BSTR v) = 0;           virtual HRESULT WINAPI get_vrml(BSTR *p) = 0;
    virtual HRESULT WINAPI put_dynsrc(BSTR v) = 0;         virtual HRESULT WINAPI get_dynsrc(BSTR *p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI get_complete(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_loop(VARIANT v) = 0;        virtual HRESULT WINAPI get_loop(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;      virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;     virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onabort(VARIANT v) = 0;     virtual HRESULT WINAPI get_onabort(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_width(LONG v) = 0;          virtual HRESULT WINAPI get_width(LONG *p) = 0;
    virtual HRESULT WINAPI put_height(LONG v) = 0;         virtual HRESULT WINAPI get_height(LONG *p) = 0;
    virtual HRESULT WINAPI put_start(BSTR v) = 0;          virtual HRESULT WINAPI get_start(BSTR *p) = 0;
};
struct IHTMLSelectElement_d : IDispatch {
    virtual HRESULT WINAPI put_size(LONG v) = 0;           virtual HRESULT WINAPI get_size(LONG *p) = 0;
    virtual HRESULT WINAPI put_multiple(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_multiple(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI get_options(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_onchange(VARIANT v) = 0;    virtual HRESULT WINAPI get_onchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_selectedIndex(LONG v) = 0;  virtual HRESULT WINAPI get_selectedIndex(LONG *p) = 0;
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;          virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_form(IHTMLFormElement_d **p) = 0;
    virtual HRESULT WINAPI add(IHTMLElement_d *element, VARIANT before) = 0;
    virtual HRESULT WINAPI remove(LONG index) = 0;
    virtual HRESULT WINAPI put_length(LONG v) = 0;         virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(VARIANT name, VARIANT index, IDispatch **pdisp) = 0;
    virtual HRESULT WINAPI tags(VARIANT tagName, IDispatch **pdisp) = 0;
};
struct IHTMLOptionElement_d : IDispatch {
    virtual HRESULT WINAPI put_selected(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_selected(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;          virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI put_defaultSelected(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_defaultSelected(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_index(LONG v) = 0;          virtual HRESULT WINAPI get_index(LONG *p) = 0;
    virtual HRESULT WINAPI put_text(BSTR v) = 0;           virtual HRESULT WINAPI get_text(BSTR *p) = 0;
    virtual HRESULT WINAPI get_form(IHTMLFormElement_d **p) = 0;
};
struct IHTMLTextAreaElement_d : IDispatch {
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;          virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_status(VARIANT v) = 0;      virtual HRESULT WINAPI get_status(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_form(IHTMLFormElement_d **p) = 0;
    virtual HRESULT WINAPI put_defaultValue(BSTR v) = 0;   virtual HRESULT WINAPI get_defaultValue(BSTR *p) = 0;
    virtual HRESULT WINAPI select() = 0;
    virtual HRESULT WINAPI put_onchange(VARIANT v) = 0;    virtual HRESULT WINAPI get_onchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onselect(VARIANT v) = 0;    virtual HRESULT WINAPI get_onselect(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_readOnly(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_rows(LONG v) = 0;           virtual HRESULT WINAPI get_rows(LONG *p) = 0;
    virtual HRESULT WINAPI put_cols(LONG v) = 0;           virtual HRESULT WINAPI get_cols(LONG *p) = 0;
    virtual HRESULT WINAPI put_wrap(BSTR v) = 0;           virtual HRESULT WINAPI get_wrap(BSTR *p) = 0;
    virtual HRESULT WINAPI createTextRange(IHTMLTxtRange_d **range) = 0;
};
struct IHTMLImgElement_d : IDispatch {
    virtual HRESULT WINAPI put_isMap(VARIANT_BOOL v) = 0;  virtual HRESULT WINAPI get_isMap(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_useMap(BSTR v) = 0;         virtual HRESULT WINAPI get_useMap(BSTR *p) = 0;
    virtual HRESULT WINAPI get_mimeType(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileSize(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileCreatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileModifiedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileUpdatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_protocol(BSTR *p) = 0;
    virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI get_nameProp(BSTR *p) = 0;
    virtual HRESULT WINAPI put_border(VARIANT v) = 0;      virtual HRESULT WINAPI get_border(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_vspace(LONG v) = 0;         virtual HRESULT WINAPI get_vspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_hspace(LONG v) = 0;         virtual HRESULT WINAPI get_hspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_alt(BSTR v) = 0;            virtual HRESULT WINAPI get_alt(BSTR *p) = 0;
    virtual HRESULT WINAPI put_src(BSTR v) = 0;            virtual HRESULT WINAPI get_src(BSTR *p) = 0;
    virtual HRESULT WINAPI put_lowsrc(BSTR v) = 0;         virtual HRESULT WINAPI get_lowsrc(BSTR *p) = 0;
    virtual HRESULT WINAPI put_vrml(BSTR v) = 0;           virtual HRESULT WINAPI get_vrml(BSTR *p) = 0;
    virtual HRESULT WINAPI put_dynsrc(BSTR v) = 0;         virtual HRESULT WINAPI get_dynsrc(BSTR *p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI get_complete(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_loop(VARIANT v) = 0;        virtual HRESULT WINAPI get_loop(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;      virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;     virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onabort(VARIANT v) = 0;     virtual HRESULT WINAPI get_onabort(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_width(LONG v) = 0;          virtual HRESULT WINAPI get_width(LONG *p) = 0;
    virtual HRESULT WINAPI put_height(LONG v) = 0;         virtual HRESULT WINAPI get_height(LONG *p) = 0;
    virtual HRESULT WINAPI put_start(BSTR v) = 0;          virtual HRESULT WINAPI get_start(BSTR *p) = 0;
};
struct IHTMLLabelElement_d : IDispatch {
    virtual HRESULT WINAPI put_htmlFor(BSTR v) = 0;        virtual HRESULT WINAPI get_htmlFor(BSTR *p) = 0;
    virtual HRESULT WINAPI put_accessKey(BSTR v) = 0;      virtual HRESULT WINAPI get_accessKey(BSTR *p) = 0;
};
struct IHTMLTableSection_d : IDispatch {
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_vAlign(BSTR v) = 0;         virtual HRESULT WINAPI get_vAlign(BSTR *p) = 0;
    virtual HRESULT WINAPI put_bgColor(VARIANT v) = 0;     virtual HRESULT WINAPI get_bgColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_rows(IHTMLElementCollection_d **p) = 0;
    virtual HRESULT WINAPI insertRow(LONG index, IDispatch **row) = 0;
    virtual HRESULT WINAPI deleteRow(LONG index) = 0;
};
struct IHTMLTable_d : IDispatch {
    virtual HRESULT WINAPI put_cols(LONG v) = 0;           virtual HRESULT WINAPI get_cols(LONG *p) = 0;
    virtual HRESULT WINAPI put_border(VARIANT v) = 0;      virtual HRESULT WINAPI get_border(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_frame(BSTR v) = 0;          virtual HRESULT WINAPI get_frame(BSTR *p) = 0;
    virtual HRESULT WINAPI put_rules(BSTR v) = 0;          virtual HRESULT WINAPI get_rules(BSTR *p) = 0;
    virtual HRESULT WINAPI put_cellSpacing(VARIANT v) = 0; virtual HRESULT WINAPI get_cellSpacing(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_cellPadding(VARIANT v) = 0; virtual HRESULT WINAPI get_cellPadding(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_background(BSTR v) = 0;     virtual HRESULT WINAPI get_background(BSTR *p) = 0;
    virtual HRESULT WINAPI put_bgColor(VARIANT v) = 0;     virtual HRESULT WINAPI get_bgColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColor(VARIANT v) = 0; virtual HRESULT WINAPI get_borderColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColorLight(VARIANT v) = 0; virtual HRESULT WINAPI get_borderColorLight(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColorDark(VARIANT v) = 0;  virtual HRESULT WINAPI get_borderColorDark(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI refresh() = 0;
    virtual HRESULT WINAPI get_rows(IHTMLElementCollection_d **p) = 0;
    virtual HRESULT WINAPI put_width(VARIANT v) = 0;       virtual HRESULT WINAPI get_width(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_height(VARIANT v) = 0;      virtual HRESULT WINAPI get_height(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_dataPageSize(LONG v) = 0;   virtual HRESULT WINAPI get_dataPageSize(LONG *p) = 0;
    virtual HRESULT WINAPI nextPage() = 0;
    virtual HRESULT WINAPI previousPage() = 0;
    virtual HRESULT WINAPI get_tHead(IHTMLTableSection_d **p) = 0;
    virtual HRESULT WINAPI get_tFoot(IHTMLTableSection_d **p) = 0;
    virtual HRESULT WINAPI get_tBodies(IHTMLElementCollection_d **p) = 0;
    virtual HRESULT WINAPI get_caption(void **p) = 0;
    virtual HRESULT WINAPI createTHead(IDispatch **head) = 0;
    virtual HRESULT WINAPI deleteTHead() = 0;
    virtual HRESULT WINAPI createTFoot(IDispatch **foot) = 0;
    virtual HRESULT WINAPI deleteTFoot() = 0;
    virtual HRESULT WINAPI createCaption(void **caption) = 0;
    virtual HRESULT WINAPI deleteCaption() = 0;
    virtual HRESULT WINAPI insertRow(LONG index, IDispatch **row) = 0;
    virtual HRESULT WINAPI deleteRow(LONG index) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0; virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
};
struct IHTMLTable2_d : IDispatch {
    virtual HRESULT WINAPI firstPage() = 0;
    virtual HRESULT WINAPI lastPage() = 0;
    virtual HRESULT WINAPI get_cells(IHTMLElementCollection_d **p) = 0;
    virtual HRESULT WINAPI moveRow(LONG indexFrom, LONG indexTo, IDispatch **row) = 0;
};
struct IHTMLTable3_d : IDispatch {
    virtual HRESULT WINAPI put_summary(BSTR v) = 0;
    virtual HRESULT WINAPI get_summary(BSTR *p) = 0;
};
struct IHTMLTableRow_d : IDispatch {
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_vAlign(BSTR v) = 0;         virtual HRESULT WINAPI get_vAlign(BSTR *p) = 0;
    virtual HRESULT WINAPI put_bgColor(VARIANT v) = 0;     virtual HRESULT WINAPI get_bgColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColor(VARIANT v) = 0; virtual HRESULT WINAPI get_borderColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColorLight(VARIANT v) = 0; virtual HRESULT WINAPI get_borderColorLight(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColorDark(VARIANT v) = 0;  virtual HRESULT WINAPI get_borderColorDark(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_rowIndex(LONG *p) = 0;
    virtual HRESULT WINAPI get_sectionRowIndex(LONG *p) = 0;
    virtual HRESULT WINAPI get_cells(IHTMLElementCollection_d **p) = 0;
    virtual HRESULT WINAPI insertCell(LONG index, IDispatch **cell) = 0;
    virtual HRESULT WINAPI deleteCell(LONG index) = 0;
};
struct IHTMLTableCell_d : IDispatch {
    virtual HRESULT WINAPI put_rowSpan(LONG v) = 0;        virtual HRESULT WINAPI get_rowSpan(LONG *p) = 0;
    virtual HRESULT WINAPI put_colSpan(LONG v) = 0;        virtual HRESULT WINAPI get_colSpan(LONG *p) = 0;
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_vAlign(BSTR v) = 0;         virtual HRESULT WINAPI get_vAlign(BSTR *p) = 0;
    virtual HRESULT WINAPI put_bgColor(VARIANT v) = 0;     virtual HRESULT WINAPI get_bgColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_noWrap(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_noWrap(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_background(BSTR v) = 0;     virtual HRESULT WINAPI get_background(BSTR *p) = 0;
    virtual HRESULT WINAPI put_borderColor(VARIANT v) = 0; virtual HRESULT WINAPI get_borderColor(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColorLight(VARIANT v) = 0; virtual HRESULT WINAPI get_borderColorLight(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_borderColorDark(VARIANT v) = 0;  virtual HRESULT WINAPI get_borderColorDark(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_width(VARIANT v) = 0;       virtual HRESULT WINAPI get_width(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_height(VARIANT v) = 0;      virtual HRESULT WINAPI get_height(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_cellIndex(LONG *p) = 0;
};
struct IHTMLScriptElement_d : IDispatch {
    virtual HRESULT WINAPI put_src(BSTR v) = 0;            virtual HRESULT WINAPI get_src(BSTR *p) = 0;
    virtual HRESULT WINAPI put_htmlFor(BSTR v) = 0;        virtual HRESULT WINAPI get_htmlFor(BSTR *p) = 0;
    virtual HRESULT WINAPI put_event(BSTR v) = 0;          virtual HRESULT WINAPI get_event(BSTR *p) = 0;
    virtual HRESULT WINAPI put_text(BSTR v) = 0;           virtual HRESULT WINAPI get_text(BSTR *p) = 0;
    virtual HRESULT WINAPI put_defer(VARIANT_BOOL v) = 0;  virtual HRESULT WINAPI get_defer(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;     virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_type(BSTR v) = 0;           virtual HRESULT WINAPI get_type(BSTR *p) = 0;
};
struct IHTMLStyleElement_d : IDispatch {
    virtual HRESULT WINAPI put_type(BSTR v) = 0;           virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0; virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;      virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;     virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_styleSheet(void **p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_media(BSTR v) = 0;          virtual HRESULT WINAPI get_media(BSTR *p) = 0;
};
struct IHTMLMetaElement_d : IDispatch {
    virtual HRESULT WINAPI put_httpEquiv(BSTR v) = 0;      virtual HRESULT WINAPI get_httpEquiv(BSTR *p) = 0;
    virtual HRESULT WINAPI put_content(BSTR v) = 0;        virtual HRESULT WINAPI get_content(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_url(BSTR v) = 0;            virtual HRESULT WINAPI get_url(BSTR *p) = 0;
    virtual HRESULT WINAPI put_charset(BSTR v) = 0;        virtual HRESULT WINAPI get_charset(BSTR *p) = 0;
};
struct IHTMLLinkElement_d : IDispatch {
    virtual HRESULT WINAPI put_href(BSTR v) = 0;           virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI put_rel(BSTR v) = 0;            virtual HRESULT WINAPI get_rel(BSTR *p) = 0;
    virtual HRESULT WINAPI put_rev(BSTR v) = 0;            virtual HRESULT WINAPI get_rev(BSTR *p) = 0;
    virtual HRESULT WINAPI put_type(BSTR v) = 0;           virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0; virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;      virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;     virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_styleSheet(void **p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_media(BSTR v) = 0;          virtual HRESULT WINAPI get_media(BSTR *p) = 0;
};
struct IHTMLFrameBase_d : IDispatch {
    virtual HRESULT WINAPI put_src(BSTR v) = 0;            virtual HRESULT WINAPI get_src(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_border(VARIANT v) = 0;      virtual HRESULT WINAPI get_border(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_frameBorder(BSTR v) = 0;    virtual HRESULT WINAPI get_frameBorder(BSTR *p) = 0;
    virtual HRESULT WINAPI put_frameSpacing(VARIANT v) = 0;virtual HRESULT WINAPI get_frameSpacing(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_marginWidth(VARIANT v) = 0; virtual HRESULT WINAPI get_marginWidth(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_marginHeight(VARIANT v) = 0;virtual HRESULT WINAPI get_marginHeight(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_noResize(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_noResize(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_scrolling(BSTR v) = 0;      virtual HRESULT WINAPI get_scrolling(BSTR *p) = 0;
};
struct IHTMLFrameBase2_d : IDispatch {
    virtual HRESULT WINAPI get_contentWindow(void **p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;      virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0; virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI put_allowTransparency(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_allowTransparency(VARIANT_BOOL *p) = 0;
};
struct IHTMLIFrameElement_d : IDispatch {
    virtual HRESULT WINAPI put_vspace(LONG v) = 0;         virtual HRESULT WINAPI get_vspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_hspace(LONG v) = 0;         virtual HRESULT WINAPI get_hspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
};
struct IHTMLIFrameElement2_d : IDispatch {
    virtual HRESULT WINAPI put_height(VARIANT v) = 0;      virtual HRESULT WINAPI get_height(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_width(VARIANT v) = 0;       virtual HRESULT WINAPI get_width(VARIANT *p) = 0;
};
struct IHTMLIFrameElement3_d : IDispatch {
    virtual HRESULT WINAPI get_contentDocument(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_src(BSTR v) = 0;            virtual HRESULT WINAPI get_src(BSTR *p) = 0;
    virtual HRESULT WINAPI put_longDesc(BSTR v) = 0;       virtual HRESULT WINAPI get_longDesc(BSTR *p) = 0;
    virtual HRESULT WINAPI put_frameBorder(BSTR v) = 0;    virtual HRESULT WINAPI get_frameBorder(BSTR *p) = 0;
};
struct IHTMLFrameElement3_d : IDispatch {
    virtual HRESULT WINAPI get_contentDocument(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_src(BSTR v) = 0;            virtual HRESULT WINAPI get_src(BSTR *p) = 0;
    virtual HRESULT WINAPI put_longDesc(BSTR v) = 0;       virtual HRESULT WINAPI get_longDesc(BSTR *p) = 0;
    virtual HRESULT WINAPI put_frameBorder(BSTR v) = 0;    virtual HRESULT WINAPI get_frameBorder(BSTR *p) = 0;
};
struct IHTMLObjectElement_d : IDispatch {
    virtual HRESULT WINAPI get_object(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_classid(BSTR *p) = 0;
    virtual HRESULT WINAPI get_data(BSTR *p) = 0;
    virtual HRESULT WINAPI putref_recordset(IDispatch *v) = 0; virtual HRESULT WINAPI get_recordset(IDispatch **p) = 0;
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;           virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_codeBase(BSTR v) = 0;       virtual HRESULT WINAPI get_codeBase(BSTR *p) = 0;
    virtual HRESULT WINAPI put_codeType(BSTR v) = 0;       virtual HRESULT WINAPI get_codeType(BSTR *p) = 0;
    virtual HRESULT WINAPI put_code(BSTR v) = 0;           virtual HRESULT WINAPI get_code(BSTR *p) = 0;
    virtual HRESULT WINAPI get_BaseHref(BSTR *p) = 0;
    virtual HRESULT WINAPI put_type(BSTR v) = 0;           virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI get_form(IHTMLFormElement_d **p) = 0;
    virtual HRESULT WINAPI put_width(VARIANT v) = 0;       virtual HRESULT WINAPI get_width(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_height(VARIANT v) = 0;      virtual HRESULT WINAPI get_height(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_readyState(LONG *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0; virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;     virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_altHtml(BSTR v) = 0;        virtual HRESULT WINAPI get_altHtml(BSTR *p) = 0;
    virtual HRESULT WINAPI put_vspace(LONG v) = 0;         virtual HRESULT WINAPI get_vspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_hspace(LONG v) = 0;         virtual HRESULT WINAPI get_hspace(LONG *p) = 0;
};
struct IHTMLObjectElement2_d : IDispatch {
    virtual HRESULT WINAPI namedRecordset(BSTR dataMember, VARIANT *hierarchy, IDispatch **ppRecordset) = 0;
    virtual HRESULT WINAPI put_classid(BSTR v) = 0;        virtual HRESULT WINAPI get_classid(BSTR *p) = 0;
    virtual HRESULT WINAPI put_data(BSTR v) = 0;           virtual HRESULT WINAPI get_data(BSTR *p) = 0;
};
struct IHTMLDivElement_d : IDispatch {
    virtual HRESULT WINAPI put_align(BSTR v) = 0;          virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_noWrap(VARIANT_BOOL v) = 0; virtual HRESULT WINAPI get_noWrap(VARIANT_BOOL *p) = 0;
};
struct IHTMLSpanElement_d : IDispatch {};
struct IHTMLGenericElement_d : IDispatch {
    virtual HRESULT WINAPI get_recordset(IDispatch **p) = 0;
    virtual HRESULT WINAPI namedRecordset(BSTR dataMember, VARIANT *hierarchy, IDispatch **ppRecordset) = 0;
};

/* ================================================================== String & VARIANT Helpers */

static inline bool read_bstr_d(BSTR b, std::u16string &out, bool *was_null = nullptr)
{
    out.clear();
    if (was_null) *was_null = (b == nullptr);
    if (!b) return true;
    size_t len = 0, bytes = 0;
    if (!dom_peek_wlen(reinterpret_cast<const WCHAR *>(b), &len)) return false;
    if (!len) return true;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes) || len > out.max_size()) return false;
    if (len > out.capacity()) {
        /* Fallible probe before libstdc++ throwing operator new (-fno-exceptions).
         * shortcut: another thread can take the memory between free and resize. */
        std::u16string().swap(out);
        size_t cap = len < 14 ? 14 : len;
        size_t alloc_chars = 0, alloc_bytes = 0;
        if (!tt::checked_add(cap, (size_t)1, &alloc_chars) ||
            !tt::checked_mul(alloc_chars, sizeof(char16_t), &alloc_bytes))
            return false;
        void *volatile probe = malloc(alloc_bytes);
        if (!probe) return false;
        free(probe);
    }
    out.resize(len);
    if (!tt_probe_peek_copy(&out[0], b, bytes)) { out.clear(); return false; }
    return true;
}

static inline std::u16string to_upper_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) if (c >= u'a' && c <= u'z') c = (char16_t)(c - (u'a' - u'A'));
    return r;
}

static inline std::u16string to_lower_u16(const std::u16string &s)
{
    return tt_u16_ascii_lower(s);
}

static inline bool eq_ci_u16(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = (a[i] >= u'A' && a[i] <= u'Z') ? (char16_t)(a[i] + 32) : a[i];
        char16_t cb = (b[i] >= u'A' && b[i] <= u'Z') ? (char16_t)(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

static inline bool eq_ci_u16_sv(std::u16string_view a, std::u16string_view b) noexcept
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = (a[i] >= u'A' && a[i] <= u'Z') ? (char16_t)(a[i] + 32) : a[i];
        char16_t cb = (b[i] >= u'A' && b[i] <= u'Z') ? (char16_t)(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

static inline bool try_assign_u16(std::u16string &dst, const char16_t *p, size_t n) noexcept
{
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(p, n);
    return true;
}

static inline bool try_assign_u16(std::u16string &dst, std::u16string_view sv) noexcept
{
    return try_assign_u16(dst, sv.data(), sv.size());
}

static inline bool try_lower_u16(std::u16string_view sv, std::u16string &out) noexcept
{
    if (!try_assign_u16(out, sv)) return false;
    for (char16_t &c : out) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    return true;
}

static inline bool try_upper_u16(std::u16string_view sv, std::u16string &out) noexcept
{
    if (!try_assign_u16(out, sv)) return false;
    for (char16_t &c : out) if (c >= u'a' && c <= u'z') c = (char16_t)(c - 32);
    return true;
}

static inline bool is_html_space(char16_t c)
{
    return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n' || c == u'\f';
}

static inline std::u16string trim_u16(const std::u16string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && is_html_space(s[a])) a++;
    while (b > a && is_html_space(s[b - 1])) b--;
    return s.substr(a, b - a);
}

static inline std::u16string long_to_u16(LONG v)
{
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%d", (int)v);
    std::u16string s;
    for (int i = 0; i < n; i++) s.push_back((char16_t)(unsigned char)buf[i]);
    return s;
}

static inline LONG u16_to_long(const std::u16string &s, LONG def_val = 0)
{
    std::u16string t = trim_u16(s);
    if (t.empty()) return def_val;
    std::string u8 = tt_u16_to_utf8(t);
    char *end = nullptr;
    long v = strtol(u8.c_str(), &end, 10);
    return (end && end != u8.c_str()) ? (LONG)v : def_val;
}

static bool variant_to_u16(const VARIANT &in, std::u16string &out, bool *is_null = nullptr)
{
    if (is_null) *is_null = false;
    VARIANT v;
    if (!dom_unwrap_byref(in, &v)) return false;
    switch (v.vt) {
    case VT_EMPTY:
    case VT_NULL:
        if (is_null) *is_null = true;
        out.clear();
        return true;
    case VT_BSTR:
        return read_bstr_d(v.bstrVal, out);
    case VT_I4:  out = long_to_u16(v.lVal); return true;
    case VT_I2:  out = long_to_u16(v.iVal); return true;
    case VT_UI4: out = long_to_u16((LONG)v.ulVal); return true;
    case VT_INT: out = long_to_u16(v.intVal); return true;
    case VT_BOOL: out = (v.boolVal != VARIANT_FALSE) ? u"true" : u"false"; return true;
    default: {
        VARIANT c;
        tt_VariantInit(&c);
        if (tt_VariantChangeType(&c, &v, 0, VT_BSTR) >= 0) {
            bool ok = read_bstr_d(c.bstrVal, out);
            tt_VariantClear(&c);
            return ok;
        }
        return false;
    }
    }
}

static bool variant_to_long(const VARIANT &in, LONG &out)
{
    VARIANT v;
    if (!dom_unwrap_byref(in, &v)) return false;
    switch (v.vt) {
    case VT_I4:  out = v.lVal; return true;
    case VT_I2:  out = v.iVal; return true;
    case VT_UI4: out = (LONG)v.ulVal; return true;
    case VT_UI2: out = (LONG)v.uiVal; return true;
    case VT_INT: out = v.intVal; return true;
    case VT_UINT:out = (LONG)v.uintVal; return true;
    default: return false;
    }
}

static HRESULT variant_set_bstr_opt(const std::u16string &s, bool present, VARIANT *out)
{
    if (!out || !tt_mem_writable(out, sizeof(VARIANT))) return E_POINTER;
    tt_VariantInit(out);
    if (!present) { out->vt = VT_NULL; return S_OK; }
    BSTR b = tt_alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY;
    out->vt = VT_BSTR;
    out->bstrVal = b;
    return S_OK;
}

static HRESULT variant_set_bstr(const std::u16string &s, VARIANT *out)
{
    return variant_set_bstr_opt(s, true, out);
}

static HRESULT dom_copy_variant_box(std::shared_ptr<VariantBox> box, VARIANT *dst)
{
    struct BoxCopy {
        std::shared_ptr<VariantBox> src;
        VARIANT out;
        explicit BoxCopy(std::shared_ptr<VariantBox> b) : src(std::move(b)) { tt_VariantInit(&out); }
        static void drop(void *x)
        {
            auto *b = static_cast<BoxCopy *>(x);
            if (!b || tt_unwind_ending) return;
            tt::UnwindUndo retry(b, drop, false, true);
            if (b->out.vt != VT_EMPTY) {
                VARIANT tmp = b->out;
                tt_VariantInit(&b->out);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_VariantClear(&tmp);
            }
            std::shared_ptr<VariantBox> rel(std::move(b->src));
            retry.end();
            delete b;
        }
    };
    auto *bc = new (std::nothrow) BoxCopy(std::move(box));
    if (!bc) return E_OUTOFMEMORY;
    tt::UnwindUndo bc_u(bc, BoxCopy::drop);
    HRESULT hr = tt_VariantCopy(&bc->out, &bc->src->v);
    bc->src.reset();
    if (hr >= 0) {
        if (tt_probe_poke_copy(dst, &bc->out, sizeof(VARIANT)))
            tt_VariantInit(&bc->out);
        else
            hr = E_POINTER;
    }
    bc_u.end();
    BoxCopy::drop(bc);
    return hr;
}

static bool is_void_tag_upper(const std::u16string &t)
{
    return t == u"AREA" || t == u"BASE" || t == u"BASEFONT" || t == u"BGSOUND" ||
           t == u"BR" || t == u"COL" || t == u"EMBED" || t == u"FRAME" || t == u"HR" ||
           t == u"IMG" || t == u"INPUT" || t == u"ISINDEX" || t == u"LINK" ||
           t == u"META" || t == u"PARAM" || t == u"SOURCE" || t == u"TRACK" || t == u"WBR";
}

static bool is_raw_text_tag_upper(const std::u16string &t)
{
    return t == u"SCRIPT" || t == u"STYLE" || t == u"TITLE" || t == u"TEXTAREA" ||
           t == u"XMP" || t == u"PLAINTEXT" || t == u"NOEMBED" || t == u"NOFRAMES";
}

static bool try_decode_html_entities(std::u16string_view in, std::u16string &out) noexcept
{
    out.clear();
    if (!tt::try_str_reserve(out, in.size())) return false;
    for (size_t i = 0; i < in.size(); ) {
        if (in[i] == u'&') {
            size_t semi = i + 1;   /* near only: a page of '&' without ';' must not be searched to its end each time */
            while (semi < in.size() && semi - i <= 12 && in[semi] != u';') semi++;
            if (semi < in.size() && in[semi] == u';' && semi - i <= 12) {
                std::u16string_view ent = in.substr(i + 1, semi - i - 1);
                if (ent == u"amp" || ent == u"AMP")      { out.push_back(u'&'); i = semi + 1; continue; }
                if (ent == u"lt" || ent == u"LT")        { out.push_back(u'<'); i = semi + 1; continue; }
                if (ent == u"gt" || ent == u"GT")        { out.push_back(u'>'); i = semi + 1; continue; }
                if (ent == u"quot" || ent == u"QUOT")    { out.push_back(u'"'); i = semi + 1; continue; }
                if (ent == u"apos")                      { out.push_back(u'\''); i = semi + 1; continue; }
                if (ent == u"nbsp")                      { out.push_back(0x00A0); i = semi + 1; continue; }
                static constexpr struct { const char16_t *name; char16_t c; } kNamed[] = {
                    { u"ldquo", 0x201C }, { u"rdquo", 0x201D }, { u"lsquo", 0x2018 }, { u"rsquo", 0x2019 },
                    { u"laquo", 0x00AB }, { u"raquo", 0x00BB }, { u"mdash", 0x2014 }, { u"ndash", 0x2013 },
                    { u"hellip", 0x2026 }, { u"middot", 0x00B7 }, { u"bull", 0x2022 }, { u"copy", 0x00A9 },
                    { u"reg", 0x00AE }, { u"trade", 0x2122 }, { u"sect", 0x00A7 }, { u"para", 0x00B6 },
                    { u"deg", 0x00B0 }, { u"yen", 0x00A5 }, { u"times", 0x00D7 }, { u"ensp", 0x2002 },
                    { u"emsp", 0x2003 }, { u"thinsp", 0x2009 }, { u"shy", 0x00AD },
                };
                char16_t named = 0;
                for (const auto &k : kNamed) if (ent == k.name) named = k.c;
                if (named) { out.push_back(named); i = semi + 1; continue; }
                if (ent.size() >= 2 && ent[0] == u'#') {
                    uint32_t cp = 0;
                    bool ok = false;
                    if (ent[1] == u'x' || ent[1] == u'X') {
                        for (size_t k = 2; k < ent.size(); k++) {
                            char16_t c = ent[k];
                            uint32_t d;
                            if (c >= u'0' && c <= u'9') d = (uint32_t)(c - u'0');
                            else if (c >= u'a' && c <= u'f') d = 10u + (uint32_t)(c - u'a');
                            else if (c >= u'A' && c <= u'F') d = 10u + (uint32_t)(c - u'A');
                            else { ok = false; break; }
                            cp = (cp << 4) | d;
                            ok = true;
                        }
                    } else {
                        for (size_t k = 1; k < ent.size(); k++) {
                            char16_t c = ent[k];
                            if (c >= u'0' && c <= u'9') { cp = cp * 10u + (uint32_t)(c - u'0'); ok = true; }
                            else { ok = false; break; }
                        }
                    }
                    if (ok && cp > 0 && cp <= 0x10FFFFu) {
                        if (cp > 0xFFFFu) {
                            out.push_back((char16_t)(0xD7C0u + (cp >> 10)));
                            out.push_back((char16_t)(0xDC00u + (cp & 0x3FFu)));
                        } else out.push_back((char16_t)cp);
                        i = semi + 1;
                        continue;
                    }
                }
            }
        }
        out.push_back(in[i++]);
    }
    return true;
}

static bool append_u16_try(std::u16string &out, const char16_t *s, size_t n) noexcept
{
    if (!n) return true;
    size_t need = 0;
    if (__builtin_add_overflow(out.size(), n, &need) || !tt::try_str_reserve(out, need)) return false;
    out.append(s, n);
    return true;
}

static bool append_u16_try(std::u16string &out, const std::u16string &s) noexcept
{
    return append_u16_try(out, s.data(), s.size());
}

/* ================================================================== Forward Decls & Tree */

class DomNode;
class DomAttr;

enum DomNodeType : LONG {
    DOM_NODE_ELEMENT           = 1,
    DOM_NODE_ATTRIBUTE         = 2,
    DOM_NODE_TEXT              = 3,
    DOM_NODE_CDATA_SECTION     = 4,
    DOM_NODE_PROCESSING_INSTRUCTION = 7,
    DOM_NODE_COMMENT           = 8,
    DOM_NODE_DOCUMENT          = 9,
    DOM_NODE_DOCUMENT_TYPE     = 10,
    DOM_NODE_DOCUMENT_FRAGMENT = 11,
};

/* Pre-parsed simple selector for querySelector / querySelectorAll / msMatchesSelector / <style> cache */
struct ParsedAttrCheck {
    std::u16string name;
    bool has_val = false;
    std::u16string val;
};
struct ParsedSimpleSelector {
    bool has_tag = false;
    std::u16string tag_upper;
    std::vector<std::u16string> ids;
    std::vector<std::u16string> classes;
    std::vector<ParsedAttrCheck> attrs;
};
struct ParsedStyleRule {
    std::vector<ParsedSimpleSelector> clauses;
    std::u16string body;
};

struct DomTree : std::enable_shared_from_this<DomTree> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *host_ = nullptr; /* non-owning weak ptr, cleared in ~HtmlDocumentObj */
    bool is_xmlview_ = false;
    bool mode_locked_ = false;
    bool has_explicit_mode_ = false;
    bool standards_mode_ = true;  /* CSS1Compat vs BackCompat */
    float document_mode_ = 11.0f; /* 5, 7, 8, 9, 10, 11 */
    LONG next_unique_num_ = 1;
    size_t node_count_ = 0;
    size_t max_attrs_ = SIZE_MAX;   /* 0 in tt_mshtml_html_to_text (attrs unused for plain-text render) */
    uint64_t dom_gen_ = 1;          /* bumped on every structural/attribute/text mutation while mu_ is held */
    DomNode *root_ = nullptr;     /* strong ref owned by DomTree, detached in teardown */
    std::u16string raw_xmlview_body_; /* preserved verbatim for CLSID_XMLView */
    std::u16string selection_type_ = u"None";
    std::unordered_set<std::u16string> loaded_img_urls_;
    /* Cached parsed <style> rules + selector bucket index, keyed by dom_gen_ (protected by mu_) */
    uint64_t style_cache_gen_ = 0;
    std::vector<ParsedStyleRule> style_rules_;
    std::unordered_map<std::u16string, std::vector<size_t>> style_by_id_;
    std::unordered_map<std::u16string, std::vector<size_t>> style_by_class_;
    std::unordered_map<std::u16string, std::vector<size_t>> style_by_tag_;
    std::vector<size_t> style_universal_;

    void clear_style_cache_locked()
    {
        style_cache_gen_ = 0;
        style_rules_.clear();
        style_by_id_.clear();
        style_by_class_.clear();
        style_by_tag_.clear();
        style_universal_.clear();
    }

    DomTree(IMshtmlDocumentHost *host, bool is_xmlview) : host_(host), is_xmlview_(is_xmlview) {}
    ~DomTree();

    IMshtmlDocumentHost *try_lock_host_locked()
    {
        if (host_ && host_->host_try_addref()) return host_;
        return nullptr;
    }

    void detach_host_and_teardown();
};

/* Striped leaf locks synchronizing DomNode/DomAttr::tree_ shared_ptr load/store across cross-fragment reparenting. */
struct alignas(64) DomTreeBindStripe {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
};
static DomTreeBindStripe g_dom_tree_bind_mu[64];
static inline pthread_mutex_t &dom_tree_bind_mu(const void *p)
{
    return g_dom_tree_bind_mu[((uintptr_t)p >> 6) & 63u].mu;
}

/* RAII lock for DomNode/DomAttr: snapshots tree_ under dom_tree_bind_mu, locks tree_->mu_,
 * and retries if the node/attr was concurrently rebound to another DomTree; keeps the
 * std::shared_ptr<DomTree> alive until unlock so it always unlocks the exact mutex it locked. */
class DomTreeLock {
    std::shared_ptr<DomTree> t_;
public:
    DomTreeLock() = default;
    template <typename Owner>
    explicit DomTreeLock(const Owner *o) { lock(o); }
    ~DomTreeLock() { unlock(); }
    template <typename Owner>
    void lock(const Owner *o)
    {
        unlock();
        for (;;) {
            t_ = o ? o->load_tree() : nullptr;
            if (!t_) break;
            pthread_mutex_lock(&t_->mu_);
            if (o->load_tree() == t_) break;
            pthread_mutex_unlock(&t_->mu_);
            t_.reset();
        }
    }
    void lock_or(const DomNode *o, const std::shared_ptr<DomTree> &fallback)
    {
        if (o) { lock(o); return; }
        unlock();
        t_ = fallback;
        if (t_) pthread_mutex_lock(&t_->mu_);
    }
    void unlock()
    {
        if (t_) {
            pthread_mutex_unlock(&t_->mu_);
            t_.reset();
        }
    }
    DomTree *get() const { return t_.get(); }
    DomTree *operator->() const { return t_.get(); }
    const std::shared_ptr<DomTree> &ptr() const { return t_; }
    explicit operator bool() const { return t_ != nullptr; }
    DomTreeLock(const DomTreeLock &) = delete;
    DomTreeLock &operator=(const DomTreeLock &) = delete;
};

/* RAII lock for two DomNode/DomAttr owners that may live in different DomTrees (or the same).
 * Locks both trees in deterministic address order and retries on concurrent rebind. */
class DualDomTreeLock {
    std::shared_ptr<DomTree> ta_, tb_;
    pthread_mutex_t *m1_ = nullptr, *m2_ = nullptr;
public:
    DualDomTreeLock() = default;
    template <typename A, typename B>
    DualDomTreeLock(const A *a, const B *b) { lock(a, b); }
    ~DualDomTreeLock() { unlock(); }
    template <typename A, typename B>
    void lock(const A *a, const B *b)
    {
        unlock();
        for (;;) {
            ta_ = a ? a->load_tree() : nullptr;
            tb_ = b ? b->load_tree() : nullptr;
            if (!ta_ && !tb_) break;
            if (ta_ == tb_ || !tb_) {
                m1_ = &ta_->mu_;
                m2_ = nullptr;
            } else if (!ta_) {
                m1_ = &tb_->mu_;
                m2_ = nullptr;
            } else {
                m1_ = &ta_->mu_;
                m2_ = &tb_->mu_;
                if (m1_ > m2_) std::swap(m1_, m2_);
            }
            pthread_mutex_lock(m1_);
            if (m2_) pthread_mutex_lock(m2_);
            if ((!a || a->load_tree() == ta_) && (!b || b->load_tree() == tb_)) break;
            if (m2_) pthread_mutex_unlock(m2_);
            pthread_mutex_unlock(m1_);
            m1_ = m2_ = nullptr;
            ta_.reset(); tb_.reset();
        }
    }
    void unlock()
    {
        if (m2_) { pthread_mutex_unlock(m2_); m2_ = nullptr; }
        if (m1_) { pthread_mutex_unlock(m1_); m1_ = nullptr; }
        ta_.reset(); tb_.reset();
    }
    DomTree *tree_a() const { return ta_.get(); }
    DomTree *tree_b() const { return tb_.get(); }
    DualDomTreeLock(const DualDomTreeLock &) = delete;
    DualDomTreeLock &operator=(const DualDomTreeLock &) = delete;
};

static DomNode *create_node_locked(const std::shared_ptr<DomTree> &tree, DomNodeType type,
                                   std::u16string_view name, std::u16string_view data = {});
[[gnu::noinline, gnu::cold]] static void WINAPI destroy_node_iterative(DomNode *root);
static void parse_html_into_parent_locked(const std::shared_ptr<DomTree> &tree, DomNode *parent,
                                          const std::u16string &html, bool full_document,
                                          std::vector<DomNode *> *deferred_drop = nullptr);
static bool serialize_children_locked(DomNode *node, bool standards_mode, std::u16string &out);
static bool serialize_node_locked(DomNode *node, bool standards_mode, std::u16string &out);
static bool collect_text_locked_try(DomNode *node, std::u16string &out);
static std::u16string collect_text_locked(DomNode *node);
static HRESULT create_children_collection(const std::shared_ptr<DomTree> &tree, DomNode *parent, void **ppv);
static HRESULT query_selector_on_scope(const std::shared_ptr<DomTree> &tree, DomNode *scope,
                                       const std::u16string &sel, bool all, void **ppv);
static HRESULT create_elem_collection(const std::shared_ptr<DomTree> &tree, DomNode *scope,
                                      int filter_kind, const std::u16string &filter_str, void **ppv);
static HRESULT create_attr_collection(const std::shared_ptr<DomTree> &tree, DomNode *owner, void **ppv);
static HRESULT create_txt_range(const std::shared_ptr<DomTree> &tree, DomNode *scope, IHTMLTxtRange_d **out);

/* ================================================================== DomAttr */

class DomAttr final : public IHTMLDOMAttribute_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_priv_;
    DomNode *owner_ = nullptr; /* raw pointer, cleared when removed or owner destroyed */
    std::u16string name_;
    std::u16string ns_uri_;
    std::u16string value_;
    std::shared_ptr<VariantBox> raw_val_;
    bool specified_ = false;
    bool expando_ = false;

    struct Attr2Sub final : public IHTMLDOMAttribute2_d {
        DomAttr *a_;
        explicit Attr2Sub(DomAttr *a) : a_(a) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return a_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return a_->AddRef(); }
        ULONG WINAPI Release() override { return a_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return a_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return a_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return a_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return a_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI get_name(BSTR *p) override { return a_->get_nodeName(p); }
        HRESULT WINAPI put_value(BSTR v) override { return a_->set_value_bstr(v); }
        HRESULT WINAPI get_value(BSTR *p) override { return a_->get_value_bstr(p); }
        HRESULT WINAPI get_expando(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            DomTreeLock _tlk(a_);
            bool e = a_->expando_;
            _tlk.unlock();
            *p = e ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI get_nodeType(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            *p = DOM_NODE_ATTRIBUTE;
            return S_OK;
        }
        HRESULT WINAPI get_parentNode(IHTMLDOMNode_d **p) override { return a_->return_no_node(p); }
        HRESULT WINAPI get_childNodes(IDispatch **p) override { return a_->return_no_disp(p); }
        HRESULT WINAPI get_firstChild(IHTMLDOMNode_d **p) override { return a_->return_no_node(p); }
        HRESULT WINAPI get_lastChild(IHTMLDOMNode_d **p) override { return a_->return_no_node(p); }
        HRESULT WINAPI get_previousSibling(IHTMLDOMNode_d **p) override { return a_->return_no_node(p); }
        HRESULT WINAPI get_nextSibling(IHTMLDOMNode_d **p) override { return a_->return_no_node(p); }
        HRESULT WINAPI get_attributes(IDispatch **p) override { return a_->return_no_disp(p); }
        HRESULT WINAPI get_ownerDocument(IDispatch **p) override { return a_->get_owner_doc(p); }
        HRESULT WINAPI insertBefore(IHTMLDOMNode_d *, VARIANT, IHTMLDOMNode_d **n) override { return a_->return_no_node_opt(n); }
        HRESULT WINAPI replaceChild(IHTMLDOMNode_d *, IHTMLDOMNode_d *, IHTMLDOMNode_d **n) override { return a_->return_no_node_opt(n); }
        HRESULT WINAPI removeChild(IHTMLDOMNode_d *, IHTMLDOMNode_d **n) override { return a_->return_no_node_opt(n); }
        HRESULT WINAPI appendChild(IHTMLDOMNode_d *, IHTMLDOMNode_d **n) override { return a_->return_no_node_opt(n); }
        HRESULT WINAPI hasChildNodes(VARIANT_BOOL *f) override { if (!f || !tt_mem_writable(f, sizeof(VARIANT_BOOL))) return E_POINTER; *f = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI cloneNode(VARIANT_BOOL, IHTMLDOMAttribute_d **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            std::u16string nm, val, ns;
            std::shared_ptr<DomTree> tree_ref;
            bool exp = false, ok = false;
            DomTreeLock _tlk(a_);
            if (try_assign_u16(nm, a_->name_) && try_assign_u16(val, a_->value_) &&
                try_assign_u16(ns, a_->ns_uri_)) {
                tree_ref = _tlk.ptr();
                exp = a_->expando_;
                ok = true;
            }
            _tlk.unlock();
            if (!ok) return E_OUTOFMEMORY;
            auto *c = new (std::nothrow) DomAttr(std::move(tree_ref), std::move(nm), std::move(val), true, exp, std::move(ns));
            if (!c) return E_OUTOFMEMORY;
            *out = c;
            return S_OK;
        }
    };

    struct Attr3Sub final : public IHTMLDOMAttribute3_d {
        DomAttr *a_;
        explicit Attr3Sub(DomAttr *a) : a_(a) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return a_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return a_->AddRef(); }
        ULONG WINAPI Release() override { return a_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return a_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return a_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return a_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return a_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_nodeValue(VARIANT v) override { return a_->put_nodeValue(v); }
        HRESULT WINAPI get_nodeValue(VARIANT *p) override { return a_->get_nodeValue(p); }
        HRESULT WINAPI put_value(BSTR v) override { return a_->set_value_bstr(v); }
        HRESULT WINAPI get_value(BSTR *p) override { return a_->get_value_bstr(p); }
        HRESULT WINAPI get_specified(VARIANT_BOOL *p) override { return a_->get_specified(p); }
        HRESULT WINAPI get_ownerElement(void **p) override;
    };

    struct DispExSub final : public IDispatchEx_d {
        DomAttr *a_;
        explicit DispExSub(DomAttr *a) : a_(a) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return a_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return a_->AddRef(); }
        ULONG WINAPI Release() override { return a_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return a_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return a_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return a_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return a_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR bstrName, DWORD, DISPID *pid) override
        {
            if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
            *pid = -1;
            WCHAR *nm = bstrName;
            static const GUID kNull = {};
            return a_->GetIDsOfNames(kNull, &nm, 1, 0, pid);
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, void *) override
        {
            static const GUID kNull = {};
            return a_->Invoke(id, kNull, lcid, wFlags, pdp, pvarRes, pei, nullptr);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER; *p = nullptr; return kDispEMember; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (!p || !tt_mem_writable(p, sizeof(DISPID))) return E_POINTER; *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    };

    Attr2Sub  attr2_;
    Attr3Sub  attr3_;
    DispExSub dispex_;

public:
    DomAttr(std::shared_ptr<DomTree> tree, std::u16string name, std::u16string value,
            bool specified, bool expando, std::u16string ns_uri = {})
        : tree_priv_(std::move(tree)), name_(std::move(name)), ns_uri_(std::move(ns_uri)),
          value_(std::move(value)), specified_(specified), expando_(expando),
          attr2_(this), attr3_(this), dispex_(this)
    {
        __atomic_store_n(&g_dom_attr_vtbl, *(void *const *)this, __ATOMIC_RELAXED);
    }
    ~DomAttr() = default;

    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    /* Win11 MSHTML parity: IHTMLDOMAttribute2 has no parent/siblings/children/attributes (returns S_OK + NULL) */
    static HRESULT return_no_node(IHTMLDOMNode_d **p) { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return S_OK; }
    static HRESULT return_no_node_opt(IHTMLDOMNode_d **p) { if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr; return S_OK; }
    static HRESULT return_no_disp(IDispatch **p) { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return S_OK; }
    std::shared_ptr<DomTree> load_tree() const
    {
        pthread_mutex_t &m = dom_tree_bind_mu(this);
        pthread_mutex_lock(&m);
        std::shared_ptr<DomTree> t = tree_priv_;
        pthread_mutex_unlock(&m);
        return t;
    }
    void set_tree_locked(const std::shared_ptr<DomTree> &t)
    {
        pthread_mutex_t &m = dom_tree_bind_mu(this);
        pthread_mutex_lock(&m);
        std::shared_ptr<DomTree> old = tree_priv_;
        tree_priv_ = t;
        pthread_mutex_unlock(&m);
    }
    void set_owner_locked(DomNode *owner) { owner_ = owner; }
    void set_removed_locked() { owner_ = nullptr; specified_ = false; expando_ = false; }
    void set_attached_locked(DomNode *owner, bool expando) { owner_ = owner; specified_ = true; expando_ = expando; }
    DomNode *owner_locked() const { return owner_; }
    const std::u16string &name_locked() const { return name_; }
    const std::u16string &value_locked() const { return value_; }
    const std::u16string &ns_uri_locked() const { return ns_uri_; }
    bool specified_locked() const { return specified_; }
    std::shared_ptr<VariantBox> set_value_locked(const std::u16string &v, bool *ok = nullptr)
    {
        if (&v != &value_) {
            if (!tt::try_str_reserve(value_, v.size())) {
                if (ok) *ok = false;
                return {};
            }
            value_ = v;
        }
        specified_ = true;
        if (tree_priv_) tree_priv_->dom_gen_++;
        if (ok) *ok = true;
        return std::move(raw_val_);
    }
    std::shared_ptr<VariantBox> set_raw_box_locked(std::shared_ptr<VariantBox> box, const std::u16string &str_form)
    {
        value_ = str_form;
        specified_ = true;
        if (tree_priv_) tree_priv_->dom_gen_++;
        std::shared_ptr<VariantBox> old = std::move(raw_val_);
        raw_val_ = std::move(box);
        return old;
    }
    std::shared_ptr<VariantBox> get_raw_box_locked() const { return raw_val_; }

    HRESULT get_owner_doc(IDispatch **p)
    {
        if (!p || !tt_mem_writable(p, sizeof(IDispatch *))) return E_POINTER;
        *p = nullptr;
        DomTreeLock _tlk(this);
        IMshtmlDocumentHost *h = _tlk->try_lock_host_locked();
        _tlk.unlock();
        if (!h) return S_OK;
        HRESULT hr = h->host_qi_doc(IID_IDispatch_d, reinterpret_cast<void **>(p));
        h->host_release_inner();
        return hr;
    }

    HRESULT set_value_bstr(BSTR v)
    {
        std::u16string s;
        if (!read_bstr_d(v, s)) return E_INVALIDARG;
        std::shared_ptr<VariantBox> old;
        DomTreeLock _tlk(this);
        value_ = std::move(s);
        specified_ = true;
        old = std::move(raw_val_);
        _tlk->dom_gen_++;
        _tlk.unlock();
        return S_OK;
    }

    HRESULT get_value_bstr(BSTR *p)
    {
        DomTreeLock _tlk(this);
        std::u16string s = value_;
        _tlk.unlock();
        return mshtml_alloc_bstr(s, p);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLDOMAttribute_d) {
            AddRef(); *ppv = static_cast<IHTMLDOMAttribute_d *>(this); return S_OK;
        }
        if (giid == IID_IHTMLDOMAttribute2_d) { AddRef(); *ppv = static_cast<IHTMLDOMAttribute2_d *>(&attr2_); return S_OK; }
        if (giid == IID_IHTMLDOMAttribute3_d) { AddRef(); *ppv = static_cast<IHTMLDOMAttribute3_d *>(&attr3_); return S_OK; }
        if (giid == IID_IDispatchEx_d)        { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        if (giid == IID_TitaniaDomAttr_priv)  { AddRef(); *ppv = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) tt_com_delete_ms(this);
        return (ULONG)r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return (HRESULT)0x8002000Bu;
        return tt_mshtml_create_disp_typeinfo(DIID_DispHTMLDOMAttribute_d, ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!ids || !names || cNames == 0) return E_INVALIDARG;
        size_t nbytes = 0, ibytes = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nbytes) ||
            !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ibytes) ||
            !tt_mem_readable(names, nbytes) || !tt_mem_writable(ids, ibytes))
            return E_POINTER;
        std::u16string nm;
        bool oom = false;
        if (!names[0] || !tt_peek_guest_wstr(names[0], nm, false, &oom)) { ids[0] = -1; return oom ? E_OUTOFMEMORY : kDispEUnknown; }
        if (eq_ci_u16(nm, u"nodeName"))  { ids[0] = 1000; return S_OK; }
        if (eq_ci_u16(nm, u"nodeValue")) { ids[0] = 1001; return S_OK; }
        if (eq_ci_u16(nm, u"specified")) { ids[0] = 1002; return S_OK; }
        if (eq_ci_u16(nm, u"name"))      { ids[0] = 1003; return S_OK; }
        if (eq_ci_u16(nm, u"value"))     { ids[0] = 1004; return S_OK; }
        if (eq_ci_u16(nm, u"expando"))   { ids[0] = 1005; return S_OK; }
        if (eq_ci_u16(nm, u"nodeType"))  { ids[0] = 1006; return S_OK; }
        return kDispEUnknown;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) {
            if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(res);
        }
        bool is_get = (flags & 2) != 0;
        bool is_put = (flags & 4) != 0;
        if (id == 0 && is_get && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        if (is_get && res) {
            if (id == 1000 || id == 1003) { BSTR b = nullptr; HRESULT hr = get_nodeName(&b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
            if (id == 1001) return get_nodeValue(res);
            if (id == 1002) { VARIANT_BOOL v = 0; HRESULT hr = get_specified(&v); if (hr >= 0) { res->vt = VT_BOOL; res->boolVal = v; } return hr; }
            if (id == 1004) { BSTR b = nullptr; HRESULT hr = get_value_bstr(&b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
            if (id == 1005) { VARIANT_BOOL v = 0; HRESULT hr = attr2_.get_expando(&v); if (hr >= 0) { res->vt = VT_BOOL; res->boolVal = v; } return hr; }
            if (id == 1006) { res->vt = VT_I4; res->lVal = DOM_NODE_ATTRIBUTE; return S_OK; }
        }
        VARIANT arg0{};
        if (is_put && peek_first_disp_arg(dp, &arg0)) {
            if (id == 1001 || id == 1004) return put_nodeValue(arg0);
        }
        return kDispEMember;
    }

    HRESULT WINAPI get_nodeName(BSTR *p) override
    {
        DomTreeLock _tlk(this);
        std::u16string s = name_;
        _tlk.unlock();
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI put_nodeValue(VARIANT v) override
    {
        DomSelfPin<DomAttr> self_pin(this);
        std::u16string s;
        if (!variant_to_u16(v, s)) {
            if (v.vt != VT_EMPTY && v.vt != VT_NULL && v.vt != VT_DISPATCH && v.vt != VT_UNKNOWN)
                return E_INVALIDARG;
            s.clear();
        }
        std::shared_ptr<VariantBox> new_box;
        if (v.vt != VT_BSTR) new_box = VariantBox::copy_from(v);
        std::shared_ptr<VariantBox> old_box;
        DomTreeLock _tlk(this);
        value_ = std::move(s);
        specified_ = true;
        old_box = std::move(raw_val_);
        raw_val_ = std::move(new_box);
        _tlk->dom_gen_++;
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_nodeValue(VARIANT *p) override
    {
        VARIANT zv{};
        tt_VariantInit(&zv);
        if (!p || !tt_probe_poke_copy(p, &zv, sizeof(zv))) return E_POINTER;
        std::shared_ptr<VariantBox> box;
        bool empty_unspec = false;
        std::u16string s;
        DomTreeLock _tlk(this);
        if (raw_val_) {
            box = raw_val_;
        } else if (!specified_ && !owner_) {
            empty_unspec = true;
        } else {
            s = value_;
        }
        _tlk.unlock();
        if (box) return dom_copy_variant_box(std::move(box), p);
        if (empty_unspec) return S_OK;
        return variant_set_bstr(s, p);
    }
    HRESULT WINAPI get_specified(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        DomTreeLock _tlk(this);
        bool sp = specified_;
        _tlk.unlock();
        *p = sp ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
};

/* ================================================================== DomNode & Typed Element Interfaces */

struct ITypedElemSub {
    virtual ~ITypedElemSub() = default;
    virtual HRESULT qi(const GUID &iid, void **ppv) = 0;
};

static std::unique_ptr<ITypedElemSub> create_typed_elem_sub(DomNode *node, const std::u16string &tag_upper);
static bool element_matches_simple_selector_locked(DomNode *el, const std::u16string &sel);
static void style_collect_matching_rules_locked(DomTree *tree, DomNode *el, std::vector<std::u16string> &decls_out);

class DomNode final : public IHTMLDOMNode_d {
    std::shared_ptr<DomTree> tree_priv_;
public:
    LONG refs_ = 1;
    DomNodeType type_;
    const std::shared_ptr<DomTree> &tree_locked() const { return tree_priv_; }
    std::shared_ptr<DomTree> load_tree() const
    {
        pthread_mutex_t &m = dom_tree_bind_mu(this);
        pthread_mutex_lock(&m);
        std::shared_ptr<DomTree> t = tree_priv_;
        pthread_mutex_unlock(&m);
        return t;
    }
    void store_tree_locked(const std::shared_ptr<DomTree> &t)
    {
        style_match_tree_ = nullptr;
        style_match_gen_ = 0;
        style_match_idxs_.clear();
        pthread_mutex_t &m = dom_tree_bind_mu(this);
        pthread_mutex_lock(&m);
        std::shared_ptr<DomTree> old = tree_priv_;
        tree_priv_ = t;
        pthread_mutex_unlock(&m);
    }
    std::u16string name_;   /* uppercase tagName for ELEMENT, "#text"/"#comment"/"#document"/doctype name */
    std::u16string ns_uri_;
    std::u16string data_;   /* text / comment / cdata payload */
    std::u16string public_id_;
    std::u16string system_id_;
    LONG unique_num_ = 0;

    DomNode *parent_ = nullptr;         /* raw non-owning pointer, cleared on detach */
    std::vector<DomNode *> children_;   /* each child has 1 strong ref owned by parent */
    std::vector<DomAttr *> attrs_;      /* each attr has 1 strong ref owned by element */
    struct ExpandoEntry {
        std::shared_ptr<VariantBox> val;
        size_t idx = 0;
        bool live = true;
    };
    std::unordered_map<std::u16string, ExpandoEntry> expandos_; /* dynamic properties via IDispatchEx */
    std::vector<std::u16string> expando_order_;
    std::unique_ptr<ITypedElemSub> typed_;
    bool typed_checked_ = false;

    /* Form/input/option live state (independent from default attributes after mutation) */
    bool value_dirty_ = false;
    std::u16string cur_value_;
    bool checked_dirty_ = false;
    bool cur_checked_ = false;
    bool selected_dirty_ = false;
    bool cur_selected_ = false;
    bool indeterminate_ = false;
    bool disabled_prop_ = false;
    LONG scroll_top_ = 0;
    LONG scroll_left_ = 0;
    short tab_index_ = 0;
    bool has_tab_index_ = false;
    std::u16string content_editable_ = u"inherit";
    std::shared_ptr<tt::IUnknown> content_doc_; /* for IFRAME / FRAME */
    std::shared_ptr<FrameNavHook> frame_nav_hook_;
    std::u16string ready_state_ = u"complete";
    bool img_complete_ = false, img_failed_ = false;
    std::shared_ptr<CssStyleStore> inline_style_;
    std::shared_ptr<CssStyleStore> runtime_style_;
    bool style_attr_dirty_ = true;
    const DomTree *style_match_tree_ = nullptr;
    uint64_t style_match_gen_ = 0;
    std::vector<size_t> style_match_idxs_;
    std::shared_ptr<EventTargetStore> ev_store_ = tt_mshtml_create_event_store();
    bool script_executed_ = false;
    bool ax_attempted_ = false;
    std::shared_ptr<IActiveXObjectHost> ax_host_;

    static bool node_get_inline_event_attr(void *ctx, const std::u16string &ev_name, std::u16string &out_code)
    {
        auto *n = static_cast<DomNode *>(ctx);
        if (!n) return false;
        std::u16string attr_nm = u"on" + ev_name;
        DomTreeLock _tlk(n);
        bool ok = n->get_attr_locked(attr_nm, out_code);
        _tlk.unlock();
        return ok && !out_code.empty();
    }

    bool is_attached_to_root_locked() const
    {
        const DomNode *cur = this;
        while (cur) {
            if (cur == tree_priv_->root_ || cur->type_ == DOM_NODE_DOCUMENT) return true;
            cur = cur->parent_;
        }
        return false;
    }

    void ensure_object_activex(bool force_reinit = false);
    void run_script_element();
    void activate_subtree_objects_and_scripts();

    bool is_ie9_mode() const { auto t = load_tree(); return t && tt_mshtml_dom_get_document_mode(t) >= 9.0f; }
    [[gnu::noinline]] HRESULT WINAPI put_ev_on(const char16_t *nm, const VARIANT &v) { return tt_mshtml_ev_put_on(ev_store_, nm, v, is_ie9_mode()); }
    [[gnu::noinline]] HRESULT WINAPI get_ev_on(const char16_t *nm, VARIANT *p) { return tt_mshtml_ev_get_on(ev_store_, nm, p); }

    /* the references of an event's path: refs gives them back at the end of the scope, and when a handler's exception or
     * longjmp unwinds it (no destructor runs then) */
    struct ChainGuard {
        tt::CallRefs refs;
        std::vector<DomNode *> nodes;
        IMshtmlDocumentHost *host = nullptr;
        void *win = nullptr;
        __attribute__((always_inline)) ChainGuard() {}
        void hold_host(IMshtmlDocumentHost *h) { refs.hold(h, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); }); }
    };

    void build_event_chain(ChainGuard &g, std::vector<EventChainNode> &chain, bool include_window = true)
    {
        bool attached = false;
        DomTreeLock _tlk(this);
        DomNode *cur = this;
        while (cur) {
            if (cur->type_ == DOM_NODE_DOCUMENT) { attached = true; break; }
            if (cur == _tlk->root_) { attached = true; break; }
            if (!tt::try_vec_grow(g.nodes, g.nodes.size() + 1)) break;
            cur->add_ref();
            g.refs.hold(cur);
            g.nodes.push_back(cur);
            cur = cur->parent_;
        }
        if (attached && (g.host = _tlk->try_lock_host_locked())) g.hold_host(g.host);
        _tlk.unlock();

        for (DomNode *n : g.nodes) {
            chain.push_back(EventChainNode{ n->ev_store_, static_cast<IDispatch *>(&n->elem_), false,
                                            &DomNode::node_get_inline_event_attr, n });
        }
        if (g.host) {
            chain.push_back(EventChainNode{ g.host->host_doc_event_store(), g.host->host_raw_dispatch(), true });
            const bool win_ok = include_window && g.host->host_get_parent_window(&g.win) >= 0;
            if (g.win) g.refs.hold(static_cast<tt::IUnknown *>(g.win));
            if (win_ok && g.win) {
                chain.push_back(EventChainNode{ tt_mshtml_window_event_store(g.win), tt_mshtml_window_raw_dispatch(g.win), false });
            }
        }
    }

    bool dispatch_simple_event(const std::u16string &ev_name, EventKind kind, bool bubbles, bool cancelable)
    {
        ChainGuard g;
        std::vector<EventChainNode> chain;
        build_event_chain(g, chain, true);
        IMshtmlDocumentHost *ev_host = g.host;
        IMshtmlDocumentHost *extra_host = nullptr;
        if (!ev_host) {
            DomTreeLock _tlk(this);
            extra_host = _tlk->try_lock_host_locked();
            _tlk.unlock();
            if (extra_host) g.hold_host(extra_host);
            ev_host = extra_host;
        }
        /* on the heap, held by g.refs too: a local shared_ptr would keep the event (and its target) for good after an unwind */
        auto *evp = new (std::nothrow) std::shared_ptr<EventData>(tt_mshtml_make_event_data(ev_name, kind, bubbles, cancelable, true));
        if (!evp) return true;
        g.refs.hold(evp, dom_drop_sp_box<EventData>);
        const std::shared_ptr<EventData> &ev = *evp;
        if (!ev) return true;
        bool attached = false;
        DomTreeLock _tlk(this);
        attached = (parent_ != nullptr);
        _tlk.unlock();
        tt::IUnknown *src = (ev_name == u"load" && name_ == u"IMG" && !attached) ? nullptr : static_cast<IDispatch *>(&elem_);
        tt_mshtml_event_set_src_and_target(ev, src, static_cast<IDispatch *>(&elem_));
        return tt_mshtml_dispatch_event(ev, chain, ev_host, false, is_ie9_mode());
    }

    static void drop_node_vec(void *p)
    {
        auto *v = static_cast<std::vector<DomNode *> *>(p);
        if (!v || tt_unwind_ending) return;
        tt::UnwindUndo retry(v, drop_node_vec);
        while (!v->empty()) {
            DomNode *n = v->back();
            v->pop_back();
            if (n) n->Release();
        }
        retry.end();
        delete v;
    }

    struct EvTask { DomNode *n; std::u16string ev; bool mark_complete; std::u16string cache_url; };

    static void async_fire_ev_cb(void *ctx)
    {
        auto *t = static_cast<EvTask *>(ctx);
        if (!t) return;
        tt::UnwindUndo u(t, async_fire_ev_cancel);
        if (t->mark_complete) {
            DomTreeLock _tlk(t->n);
            t->n->img_complete_ = true;
            if (!t->cache_url.empty() && tt::try_hash_insert_probe(_tlk->loaded_img_urls_))
                _tlk->loaded_img_urls_.insert(std::move(t->cache_url));
            _tlk.unlock();
        }
        t->n->dispatch_simple_event(t->ev, EventKind::Event, false, false);
        u.end();
        DomNode *n = t->n;
        delete t;
        if (n) n->Release();
    }

    static void async_fire_ev_cancel(void *ctx)
    {
        auto *t = static_cast<EvTask *>(ctx);
        if (!t || tt_unwind_ending) return;
        DomNode *n = t->n;
        delete t;
        if (n) n->Release();
    }

    void post_simple_event(const std::u16string &ev_name, bool mark_complete = false, const std::u16string &cache_url = {})
    {
        add_ref();
        auto *t = new (std::nothrow) EvTask{ this, ev_name, mark_complete, cache_url };
        if (!t) { Release(); return; }
        tt_mshtml_post_task(async_fire_ev_cb, t, async_fire_ev_cancel);
    }

    /* the body decides, not the status or the type (Windows 11: q1440.doc11.img.*); SVG, for which there is no decoder, is INFERRED */
    static bool is_picture(const tt::TryBuf &buf)
    {
        std::string_view body(buf.data() ? buf.data() : "", buf.size());
        constexpr size_t none = std::string_view::npos;
        size_t text = body.find_first_not_of("\xEF\xBB\xBF \t\r\n");
        if (text == none) return false;
        while (text != none && (!body.compare(text, 4, "<!--") || !body.compare(text, 2, "<?"))) {   /* before the first element */
            text = body[text + 1] == '!' ? body.find("-->", text + 4) : body.find("?>", text + 2);
            if (text != none) text = body.find_first_not_of(" \t\r\n", body.find('>', text) + 1);
        }
        if (text != none && (!body.compare(text, 4, "<svg") || (!body.compare(text, 13, "<!DOCTYPE svg") && body.find("<svg", text) != none))) return true;
        IWICImagingFactory2_ *f = nullptr;
        IWICStream_ *s = nullptr;
        IWICBitmapDecoder_ *dec = nullptr;
        IWICBitmapFrameDecode_ *frame = nullptr;
        const bool ok = SUCCEEDED(wic_create_factory(&f)) && SUCCEEDED(f->CreateStream(&s)) && body.size() <= UINT32_MAX &&
                        SUCCEEDED(s->InitializeFromMemory((BYTE *)body.data(), (DWORD)body.size())) &&
                        SUCCEEDED(f->CreateDecoderFromStream(s, nullptr, WICDecodeMetadataCacheOnDemand, &dec)) && SUCCEEDED(dec->GetFrame(0, &frame));
        if (frame) frame->Release();
        if (dec) dec->Release();
        if (s) s->Release();
        if (f) f->Release();
        return ok;
    }

    void trigger_img_load(const std::u16string &src)
    {
        if (name_ == u"INPUT") {
            std::u16string tp;
            DomTreeLock _tlk(this);
            get_attr_locked(u"type", tp);
            _tlk.unlock();
            if (!tt_u16_ascii_ieq(tp, "image")) return;
        }
        if (src.empty()) return;
        std::u16string slo = to_lower_u16(src.substr(0, 8));
        bool is_http = (slo.rfind(u"http://", 0) == 0 || slo.rfind(u"https://", 0) == 0);
        if (!is_http) {
            DomTreeLock _tlk(this);
            img_complete_ = false;
            _tlk.unlock();
            post_simple_event(u"error");
            return;
        }
        bool cached = false;
        DomTreeLock _tlk(this);
        cached = (_tlk->loaded_img_urls_.count(src) > 0);
        if (!cached) img_complete_ = false;
        img_failed_ = false;
        _tlk.unlock();
        if (cached) {
            if (!is_ie9_mode()) {
                DomTreeLock _tlk(this);
                img_complete_ = true;
                _tlk.unlock();
                dispatch_simple_event(u"load", EventKind::Event, false, false);
            } else {
                post_simple_event(u"load", true, src);
            }
            return;
        }
        struct ImgFetchCtx {
            DomNode *n;
            std::u16string url;
            static void drop(void *q)
            {
                auto *x = static_cast<ImgFetchCtx *>(q);
                if (!x || tt_unwind_ending) return;
                DomNode *n = x->n;
                delete x;
                if (n) n->Release();
            }
        };
        add_ref();
        auto *fctx = new (std::nothrow) ImgFetchCtx{ this, src };
        if (!fctx) { Release(); return; }
        tt_mshtml_fetch_url_async(src, true, [](bool ok, tt::TryBuf body, void *p) {
            auto *c = static_cast<ImgFetchCtx *>(p);
            if (!c) return;
            tt::UnwindUndo c_u(c, ImgFetchCtx::drop);
            ok = ok && is_picture(body);
            DomTreeLock _tlk(c->n);
            c->n->img_failed_ = !ok;
            _tlk.unlock();
            if (ok) {
                DomTreeLock _tlk(c->n);
                c->n->img_complete_ = true;
                if (!c->url.empty() && tt::try_hash_insert_probe(_tlk->loaded_img_urls_))
                    _tlk->loaded_img_urls_.insert(std::move(c->url));
                _tlk.unlock();
                c->n->dispatch_simple_event(u"load", EventKind::Event, false, false);
            } else {
                c->n->dispatch_simple_event(u"error", EventKind::Event, false, false);
            }
            c_u.end();
            DomNode *n = c->n;
            delete c;
            if (n) n->Release();
        }, fctx, ImgFetchCtx::drop);
    }

    void trigger_link_load(const std::u16string &href)
    {
        if (href.empty()) return;
        std::u16string hlo = to_lower_u16(href.substr(0, 8));
        if (hlo.rfind(u"http://", 0) != 0 && hlo.rfind(u"https://", 0) != 0) {
            post_simple_event(u"error");
            return;
        }
        struct LinkFetchCtx {
            DomNode *n;
            static void drop(void *q)
            {
                auto *x = static_cast<LinkFetchCtx *>(q);
                if (!x || tt_unwind_ending) return;
                DomNode *n = x->n;
                delete x;
                if (n) n->Release();
            }
        };
        add_ref();
        auto *fctx = new (std::nothrow) LinkFetchCtx{ this };
        if (!fctx) { Release(); return; }
        /* a sheet that is missing or none is no error, it only has no rules (Windows 11: q1440.doc11.link.*) */
        tt_mshtml_fetch_url_async(href, false, [](bool ok, tt::TryBuf, void *p) {
            auto *c = static_cast<LinkFetchCtx *>(p);
            if (!c) return;
            tt::UnwindUndo c_u(c, LinkFetchCtx::drop);
            c->n->dispatch_simple_event(ok ? u"load" : u"error", EventKind::Event, false, false);
            c_u.end();
            DomNode *n = c->n;
            delete c;
            if (n) n->Release();
        }, fctx, LinkFetchCtx::drop);
    }

    void trigger_iframe_load()
    {
        struct FrameStep {
            DomNode *n;
            int step;
            std::shared_ptr<tt::IUnknown> doc;
            static void drop(void *q)
            {
                auto *x = static_cast<FrameStep *>(q);
                if (!x || tt_unwind_ending) return;
                DomNode *n = x->n;
                std::shared_ptr<tt::IUnknown> doc = std::move(x->doc);
                delete x;
                if (doc) {
                    tt::UnwindUndo n_u(n, [](void *r) { if (r && !tt_unwind_ending) static_cast<DomNode *>(r)->Release(); });
                    doc.reset();
                    n_u.end();
                }
                if (n) n->Release();
            }
        };
        add_ref();
        auto *st = new (std::nothrow) FrameStep{ this, 0, {} };
        if (!st) { Release(); return; }
        tt_mshtml_post_task([](void *p) {
            auto *s = static_cast<FrameStep *>(p);
            if (!s) return;
            tt::UnwindUndo s_u(s, FrameStep::drop);
            DomNode *n = s->n;
            /* Ensure content_doc_ exists */
            DomTreeLock _tlk(n);
            s->doc = n->content_doc_;
            IMshtmlDocumentHost *h = s->doc ? nullptr : _tlk->try_lock_host_locked();
            _tlk.unlock();
            if (!s->doc && h) {
                tt::UnwindUndo h_u(h, [](void *q) { static_cast<IMshtmlDocumentHost *>(q)->host_release_inner(); });
                void *sub = nullptr;
                if (h->host_create_subdoc(&sub) >= 0 && sub) {
                    auto *u = static_cast<tt::IUnknown *>(sub);
                    void *sp_cb = malloc(64);
                    if (!sp_cb) {
                        u->Release();
                    } else {
                        auto sp = std::shared_ptr<tt::IUnknown>(u, [](tt::IUnknown *q){ if (q) q->Release(); }, DomPreallocAlloc<char>(sp_cb));
                        DomTreeLock _tlk(n);
                        if (!n->content_doc_) n->content_doc_ = sp;
                        s->doc = n->content_doc_;
                        _tlk.unlock();
                    }
                }
                h_u.end();
                h->host_release_inner();
            }
            /* Step 1: loading */
            _tlk.lock(n);
            n->ready_state_ = u"loading";
            _tlk.unlock();
            if (s->doc) tt_mshtml_doc_set_readystate(s->doc.get(), u"loading", false);
            n->dispatch_simple_event(u"readystatechange", EventKind::Event, false, false);
            /* Step 2: interactive */
            _tlk.lock(n);
            n->ready_state_ = u"interactive";
            _tlk.unlock();
            if (s->doc) tt_mshtml_doc_set_readystate(s->doc.get(), u"interactive", true);
            n->dispatch_simple_event(u"readystatechange", EventKind::Event, false, false);
            /* Step 3: complete + load */
            _tlk.lock(n);
            n->ready_state_ = u"complete";
            _tlk.unlock();
            if (s->doc) tt_mshtml_doc_set_readystate(s->doc.get(), u"complete", true);
            n->dispatch_simple_event(u"readystatechange", EventKind::Event, false, false);
            n->dispatch_simple_event(u"load", EventKind::Event, false, false);
            s_u.end();
            FrameStep::drop(s);
        }, st, FrameStep::drop);
    }

    /* Sub-objects sharing DomNode's canonical COM identity */
    struct Node2Sub final : public IHTMLDOMNode2_d {
        DomNode *n_;
        explicit Node2Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI get_ownerDocument(IDispatch **p) override { return n_->get_owner_doc_disp(p); }
    };

    struct Node3Sub final : public IHTMLDOMNode3_d {
        DomNode *n_;
        explicit Node3Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_prefix(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_prefix(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI get_localName(VARIANT *p) override
        {
            DomTreeLock _tlk(n_);
            bool is_el = (n_->type_ == DOM_NODE_ELEMENT);
            std::u16string s = is_el ? to_lower_u16(n_->name_) : std::u16string();
            _tlk.unlock();
            return variant_set_bstr_opt(s, is_el, p);
        }
        HRESULT WINAPI get_namespaceURI(VARIANT *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = n_->ns_uri_;
            if (s.empty() && n_->type_ == DOM_NODE_ELEMENT && _tlk->document_mode_ >= 9.0f)
                s = u"http://www.w3.org/1999/xhtml";
            _tlk.unlock();
            return variant_set_bstr_opt(s, !s.empty(), p);
        }
        HRESULT WINAPI put_textContent(VARIANT v) override
        {
            DomSelfPin<DomNode> self_pin(n_);
            std::u16string s;
            if (!variant_to_u16(v, s)) return E_INVALIDARG;
            auto *drop = new (std::nothrow) std::vector<DomNode *>();
            if (!drop) return E_OUTOFMEMORY;
            tt::UnwindUndo drop_u(drop, DomNode::drop_node_vec);
            DomTreeLock _tlk(n_);
            if (n_->type_ == DOM_NODE_TEXT || n_->type_ == DOM_NODE_COMMENT || n_->type_ == DOM_NODE_CDATA_SECTION) {
                n_->data_ = std::move(s);
                _tlk->dom_gen_++;
            } else if (n_->type_ == DOM_NODE_ELEMENT || n_->type_ == DOM_NODE_DOCUMENT_FRAGMENT) {
                if (!n_->children_.empty() && !tt::try_vec_grow(*drop, n_->children_.size())) {
                    _tlk.unlock();
                    drop_u.end();
                    delete drop;
                    return E_OUTOFMEMORY;
                }
                if (!s.empty() && n_->children_.capacity() < 1u &&
                    !tt::try_vec_grow(n_->children_, n_->children_.size() + 1u)) {
                    _tlk.unlock();
                    drop_u.end();
                    delete drop;
                    return E_OUTOFMEMORY;
                }
                DomNode *tn = nullptr;
                if (!s.empty()) {
                    tn = create_node_locked(_tlk.ptr(), DOM_NODE_TEXT, u"#text", s);
                    if (!tn) {
                        _tlk.unlock();
                        drop_u.end();
                        delete drop;
                        return E_OUTOFMEMORY;
                    }
                }
                for (DomNode *ch : n_->children_) { ch->parent_ = nullptr; drop->push_back(ch); }
                n_->children_.clear();
                if (tn) { tn->parent_ = n_; n_->children_.push_back(tn); }
                _tlk->dom_gen_++;
            }
            _tlk.unlock();
            std::u16string().swap(s);
            while (!drop->empty()) { DomNode *ch = drop->back(); drop->pop_back(); ch->Release(); }
            drop_u.end();
            delete drop;
            return S_OK;
        }
        HRESULT WINAPI get_textContent(VARIANT *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
            DomTreeLock _tlk(n_);
            if (n_->type_ == DOM_NODE_DOCUMENT || n_->type_ == DOM_NODE_DOCUMENT_TYPE) {
                _tlk.unlock();
                tt_VariantInit(p); p->vt = VT_NULL;
                return S_OK;
            }
            std::u16string s = collect_text_locked(n_);
            _tlk.unlock();
            return variant_set_bstr(s, p);
        }
        HRESULT WINAPI isEqualNode(IHTMLDOMNode3_d *other, VARIANT_BOOL *eq) override
        {
            if (!eq || !tt_mem_writable(eq, sizeof(VARIANT_BOOL))) return E_POINTER;
            *eq = VARIANT_FALSE;
            DomSelfPin<DomNode> self_pin(n_);
            DomNode *o = downcast_node(other);
            if (!o) return S_OK;
            if (o == n_) {
                o->Release();
                VARIANT_BOOL vb = VARIANT_TRUE;
                return tt_probe_poke_copy(eq, &vb, sizeof(vb)) ? S_OK : E_POINTER;
            }
            bool same = false;
            for (;;) {
                auto t_a = n_->load_tree();
                auto t_b = o->load_tree();
                if (!t_a || !t_b) break;
                if (t_a == t_b) {
                    pthread_mutex_lock(&t_a->mu_);
                    if (n_->load_tree() != t_a || o->load_tree() != t_b) {
                        pthread_mutex_unlock(&t_a->mu_);
                        continue;
                    }
                    same = (n_->type_ == o->type_ && n_->name_ == o->name_ && n_->data_ == o->data_);
                    pthread_mutex_unlock(&t_a->mu_);
                    break;
                }
                DomTree *t1 = t_a.get(), *t2 = t_b.get();
                if (t1 > t2) std::swap(t1, t2);
                pthread_mutex_lock(&t1->mu_);
                pthread_mutex_lock(&t2->mu_);
                if (n_->load_tree() != t_a || o->load_tree() != t_b) {
                    pthread_mutex_unlock(&t2->mu_);
                    pthread_mutex_unlock(&t1->mu_);
                    continue;
                }
                same = (n_->type_ == o->type_ && n_->name_ == o->name_ && n_->data_ == o->data_);
                pthread_mutex_unlock(&t2->mu_);
                pthread_mutex_unlock(&t1->mu_);
                break;
            }
            o->Release();
            VARIANT_BOOL vb = same ? VARIANT_TRUE : VARIANT_FALSE;
            return tt_probe_poke_copy(eq, &vb, sizeof(vb)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI lookupNamespaceURI(VARIANT *, VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI lookupPrefix(VARIANT *, VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI isDefaultNamespace(VARIANT *, VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            *p = VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI TT_NOSP appendChild(IHTMLDOMNode_d *nc, IHTMLDOMNode_d **out) override { return n_->appendChild(nc, out); }
        HRESULT WINAPI insertBefore(IHTMLDOMNode_d *nc, VARIANT ref, IHTMLDOMNode_d **out) override { return n_->insertBefore(nc, ref, out); }
        HRESULT WINAPI removeChild(IHTMLDOMNode_d *oc, IHTMLDOMNode_d **out) override { return n_->removeChild(oc, out); }
        HRESULT WINAPI replaceChild(IHTMLDOMNode_d *nc, IHTMLDOMNode_d *oc, IHTMLDOMNode_d **out) override { return n_->replaceChild(nc, oc, out); }
        HRESULT WINAPI isSameNode(IHTMLDOMNode3_d *other, VARIANT_BOOL *same) override
        {
            if (!same || !tt_mem_writable(same, sizeof(VARIANT_BOOL))) return E_POINTER;
            *same = VARIANT_FALSE;
            DomSelfPin<DomNode> self_pin(n_);
            DomNode *o = downcast_node(other);
            if (!o) return S_OK;
            VARIANT_BOOL vb = (o == n_) ? VARIANT_TRUE : VARIANT_FALSE;
            o->Release();
            return tt_probe_poke_copy(same, &vb, sizeof(vb)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI compareDocumentPosition(IHTMLDOMNode_d *other, USHORT *flags) override
        {
            if (!flags || !tt_mem_writable(flags, sizeof(USHORT))) return E_POINTER;
            *flags = 0;
            DomSelfPin<DomNode> self_pin(n_);
            DomNode *o = downcast_node(other);
            if (!o) return E_INVALIDARG;
            if (o == n_) { o->Release(); return S_OK; }
            USHORT fl = 0;
            DomTreeLock _tlk(n_);
            if (o->load_tree() != _tlk.ptr()) {
                _tlk.unlock();
                fl = (USHORT)(0x01 /* DISCONNECTED */ | 0x20 /* IMPLEMENTATION_SPECIFIC */ |
                              ((uintptr_t)n_ < (uintptr_t)o ? 0x04 : 0x02));
                o->Release();
                return tt_probe_poke_copy(flags, &fl, sizeof(fl)) ? S_OK : E_POINTER;
            }
            /* Build ancestor chains from each node to its root */
            std::vector<DomNode *> chain_a, chain_b;
            for (DomNode *p = n_; p; p = p->parent_) {
                if (!tt::try_vec_grow(chain_a, chain_a.size() + 1)) { _tlk.unlock(); o->Release(); return E_OUTOFMEMORY; }
                chain_a.push_back(p);
            }
            for (DomNode *p = o; p; p = p->parent_) {
                if (!tt::try_vec_grow(chain_b, chain_b.size() + 1)) { _tlk.unlock(); o->Release(); return E_OUTOFMEMORY; }
                chain_b.push_back(p);
            }
            if (chain_a.back() != chain_b.back()) {
                fl = (USHORT)(0x01 /* DISCONNECTED */ | 0x20 /* IMPLEMENTATION_SPECIFIC */ |
                              ((uintptr_t)n_ < (uintptr_t)o ? 0x04 : 0x02));
            } else {
                size_t ia = chain_a.size(), ib = chain_b.size();
                while (ia > 0 && ib > 0 && chain_a[ia - 1] == chain_b[ib - 1]) { ia--; ib--; }
                if (ia == 0) {
                    /* n_ is an ancestor of o -> o is contained by n_ and follows n_ */
                    fl = 0x10 | 0x04; /* CONTAINED_BY | FOLLOWING */
                } else if (ib == 0) {
                    /* o is an ancestor of n_ -> o contains n_ and precedes n_ */
                    fl = 0x08 | 0x02; /* CONTAINS | PRECEDING */
                } else {
                    DomNode *lca = chain_a[ia];
                    DomNode *ca = chain_a[ia - 1];
                    DomNode *cb = chain_b[ib - 1];
                    size_t pos_a = 0, pos_b = 0;
                    for (size_t k = 0; k < lca->children_.size(); k++) {
                        if (lca->children_[k] == ca) pos_a = k;
                        if (lca->children_[k] == cb) pos_b = k;
                    }
                    fl = (pos_a < pos_b) ? 0x04 /* FOLLOWING */ : 0x02 /* PRECEDING */;
                }
            }
            _tlk.unlock();
            o->Release();
            return tt_probe_poke_copy(flags, &fl, sizeof(fl)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI isSupported(BSTR, VARIANT, VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            *p = VARIANT_FALSE;
            return S_OK;
        }
    };

    struct TextSub final : public IHTMLDOMTextNode_d {
        DomNode *n_;
        explicit TextSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_data(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_d(v, s)) return E_INVALIDARG;
            DomTreeLock _tlk(n_);
            n_->data_ = std::move(s);
            _tlk->dom_gen_++;
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_data(BSTR *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = n_->data_;
            _tlk.unlock();
            return mshtml_alloc_bstr(s, p);
        }
        HRESULT WINAPI toString(BSTR *p) override { return mshtml_alloc_bstr(u"[object Text]", p); }
        HRESULT WINAPI get_length(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            DomTreeLock _tlk(n_);
            LONG len = (LONG)n_->data_.size();
            _tlk.unlock();
            *p = len;
            return S_OK;
        }
        HRESULT WINAPI splitText(LONG offset, IHTMLDOMNode_d **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            DomTreeLock _tlk(n_);
            if (offset < 0 || (size_t)offset > n_->data_.size()) {
                _tlk.unlock();
                return E_INVALIDARG;
            }
            std::u16string tail;
            if (!try_assign_u16(tail, n_->data_.data() + (size_t)offset, n_->data_.size() - (size_t)offset)) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            if (n_->parent_ && !tt::try_vec_grow(n_->parent_->children_, n_->parent_->children_.size() + 1u)) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            DomNode *nn = create_node_locked(_tlk.ptr(), DOM_NODE_TEXT, u"#text", tail);
            if (!nn) { _tlk.unlock(); return E_OUTOFMEMORY; }
            n_->data_.resize((size_t)offset);
            _tlk->dom_gen_++;
            if (n_->parent_) {
                auto &sibs = n_->parent_->children_;
                auto it = std::find(sibs.begin(), sibs.end(), n_);
                nn->parent_ = n_->parent_;
                if (it != sibs.end()) sibs.insert(it + 1, nn);
                else sibs.push_back(nn);
                nn->add_ref(); /* extra ref for caller; parent owns initial ref */
            }
            _tlk.unlock();
            if (!dom_poke(out, static_cast<IHTMLDOMNode_d *>(nn))) { nn->Release(); return E_POINTER; }
            return S_OK;
        }
    };

    struct Text2Sub final : public IHTMLDOMTextNode2_d {
        DomNode *n_;
        explicit Text2Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI substringData(LONG offset, LONG count, BSTR *out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
            *out = nullptr;
            DomTreeLock _tlk(n_);
            if (offset < 0 || count < 0 || (size_t)offset > n_->data_.size()) {
                _tlk.unlock();
                return E_INVALIDARG;
            }
            size_t avail = n_->data_.size() - (size_t)offset;
            size_t take = (size_t)count < avail ? (size_t)count : avail;
            std::u16string sub;
            if (!try_assign_u16(sub, n_->data_.data() + (size_t)offset, take)) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            _tlk.unlock();
            return mshtml_alloc_bstr(sub, out);
        }
        HRESULT WINAPI appendData(BSTR str) override
        {
            std::u16string s;
            if (!read_bstr_d(str, s)) return E_INVALIDARG;
            DomTreeLock _tlk(n_);
            if (!append_u16_try(n_->data_, s)) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            _tlk->dom_gen_++;
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI insertData(LONG offset, BSTR str) override
        {
            std::u16string s;
            if (!read_bstr_d(str, s)) return E_INVALIDARG;
            DomTreeLock _tlk(n_);
            if (offset < 0 || (size_t)offset > n_->data_.size()) {
                _tlk.unlock();
                return E_INVALIDARG;
            }
            size_t need = 0;
            if (__builtin_add_overflow(n_->data_.size(), s.size(), &need) || !tt::try_str_reserve(n_->data_, need)) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            n_->data_.insert((size_t)offset, s);
            _tlk->dom_gen_++;
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI deleteData(LONG offset, LONG count) override
        {
            DomTreeLock _tlk(n_);
            if (offset < 0 || count < 0 || (size_t)offset > n_->data_.size()) {
                _tlk.unlock();
                return E_INVALIDARG;
            }
            n_->data_.erase((size_t)offset, (size_t)count);
            _tlk->dom_gen_++;
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI replaceData(LONG offset, LONG count, BSTR str) override
        {
            std::u16string s;
            if (!read_bstr_d(str, s)) return E_INVALIDARG;
            DomTreeLock _tlk(n_);
            if (offset < 0 || count < 0 || (size_t)offset > n_->data_.size()) {
                _tlk.unlock();
                return E_INVALIDARG;
            }
            size_t avail = n_->data_.size() - (size_t)offset;
            size_t del = (size_t)count < avail ? (size_t)count : avail;
            size_t need = 0;
            if (s.size() > del &&
                (__builtin_add_overflow(n_->data_.size() - del, s.size(), &need) || !tt::try_str_reserve(n_->data_, need))) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            n_->data_.replace((size_t)offset, (size_t)count, s);
            _tlk->dom_gen_++;
            _tlk.unlock();
            return S_OK;
        }
    };

    struct Comment2Sub final : public IHTMLCommentElement2_d {
        DomNode *n_;
        explicit Comment2Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_data(BSTR v) override { return n_->text_.put_data(v); }
        HRESULT WINAPI get_data(BSTR *p) override
        {
            if (n_->type_ == DOM_NODE_DOCUMENT_TYPE) {
                DomTreeLock _tlk(n_);
                std::u16string s = u"DOCTYPE " + n_->name_;
                _tlk.unlock();
                return mshtml_alloc_bstr(s, p);
            }
            return n_->text_.get_data(p);
        }
        HRESULT WINAPI get_length(LONG *p) override { return n_->text_.get_length(p); }
        HRESULT WINAPI substringData(LONG offset, LONG count, BSTR *out) override { return n_->text2_.substringData(offset, count, out); }
        HRESULT WINAPI appendData(BSTR str) override { return n_->text2_.appendData(str); }
        HRESULT WINAPI insertData(LONG offset, BSTR str) override { return n_->text2_.insertData(offset, str); }
        HRESULT WINAPI deleteData(LONG offset, LONG count) override { return n_->text2_.deleteData(offset, count); }
        HRESULT WINAPI replaceData(LONG offset, LONG count, BSTR str) override { return n_->text2_.replaceData(offset, count, str); }
    };

    struct CommentSub final : public IHTMLCommentElement_d {
        DomNode *n_;
        explicit CommentSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_text(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_d(v, s)) return E_INVALIDARG;
            /* Strip optional <!-- ... --> wrapper */
            if (s.size() >= 7 && s.compare(0, 4, u"<!--") == 0 && s.compare(s.size() - 3, 3, u"-->") == 0)
                s = s.substr(4, s.size() - 7);
            DomTreeLock _tlk(n_);
            n_->data_ = std::move(s);
            _tlk->dom_gen_++;
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_text(BSTR *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = (n_->type_ == DOM_NODE_DOCUMENT_TYPE)
                ? (u"<!DOCTYPE " + n_->name_ + u">")
                : (u"<!--" + n_->data_ + u"-->");
            _tlk.unlock();
            return mshtml_alloc_bstr(s, p);
        }
        HRESULT WINAPI put_atomic(LONG) override { return S_OK; }
        HRESULT WINAPI get_atomic(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    };

    struct DocTypeSub final : public IDOMDocumentType_d {
        DomNode *n_;
        explicit DocTypeSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI get_name(BSTR *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = n_->name_;
            _tlk.unlock();
            return mshtml_alloc_bstr(s, p);
        }
        HRESULT WINAPI get_entities(IDispatch **p) override { return n_->return_no_disp(p); }
        HRESULT WINAPI get_notations(IDispatch **p) override { return n_->return_no_disp(p); }
        HRESULT WINAPI get_publicId(VARIANT *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = n_->public_id_;
            _tlk.unlock();
            return variant_set_bstr_opt(s, !s.empty(), p);
        }
        HRESULT WINAPI get_systemId(VARIANT *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = n_->system_id_;
            _tlk.unlock();
            return variant_set_bstr_opt(s, !s.empty(), p);
        }
        HRESULT WINAPI get_internalSubset(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    };

    struct EventTargetSub final : public IEventTarget_d {
        DomNode *n_;
        explicit EventTargetSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI addEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) override
        {
            return tt_mshtml_ev_add_listener(n_->ev_store_, type, listener, useCapture);
        }
        HRESULT WINAPI removeEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) override
        {
            return tt_mshtml_ev_remove_listener(n_->ev_store_, type, listener, useCapture);
        }
        HRESULT WINAPI dispatchEvent(void *evt, VARIANT_BOOL *p) override
        {
            ChainGuard g;
            std::vector<EventChainNode> chain;
            n_->build_event_chain(g, chain, true);
            return tt_mshtml_dispatch_dom_event_on_chain(chain, evt, g.host, n_->is_ie9_mode(), p);
        }
    };

    struct UniqueNameSub final : public IHTMLUniqueName_d {
        DomNode *n_;
        explicit UniqueNameSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI get_uniqueNumber(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            DomTreeLock _tlk(n_);
            if (n_->unique_num_ == 0) n_->unique_num_ = _tlk->next_unique_num_++;
            LONG num = n_->unique_num_;
            _tlk.unlock();
            *p = num;
            return S_OK;
        }
        HRESULT WINAPI get_uniqueID(BSTR *p) override
        {
            LONG num = 0;
            HRESULT hr = get_uniqueNumber(&num);
            if (hr < 0) return hr;
            return mshtml_alloc_bstr(u"ms__id" + long_to_u16(num), p);
        }
    };

    struct DispExSub final : public IDispatchEx_d {
        DomNode *n_;
        explicit DispExSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) override;
        HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, void *pspCaller) override;
        HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) override;
        HRESULT WINAPI DeleteMemberByDispID(DISPID id) override;
        HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) override
        {
            if (!pgrfdex || !tt_mem_writable(pgrfdex, sizeof(DWORD))) return E_POINTER;
            *pgrfdex = 0;
            return S_OK;
        }
        HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) override;
        HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) override;
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) override
        {
            if (!ppunk || !tt_mem_writable(ppunk, sizeof(void *))) return E_POINTER;
            *ppunk = nullptr;
            return E_NOTIMPL;
        }
    };

    /* Element COM sub-objects (only returned via QI for ELEMENT and COMMENT nodes) */
    struct ElemSub final : public IHTMLElement_d {
        DomNode *n_;
        explicit ElemSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI setAttribute(BSTR name, VARIANT val, LONG flags) override { return n_->elem_set_attribute(name, val, flags); }
        HRESULT WINAPI getAttribute(BSTR name, LONG flags, VARIANT *out) override { return n_->elem_get_attribute(name, flags, out); }
        HRESULT WINAPI removeAttribute(BSTR name, LONG flags, VARIANT_BOOL *pf) override { return n_->elem_remove_attribute(name, flags, pf); }
        HRESULT WINAPI put_className(BSTR v) override { return n_->set_attr_bstr(u"class", v); }
        HRESULT WINAPI get_className(BSTR *p) override { return n_->get_attr_bstr_opt(u"class", p); }
        HRESULT WINAPI put_id(BSTR v) override { return n_->set_attr_bstr(u"id", v); }
        HRESULT WINAPI get_id(BSTR *p) override { return n_->get_attr_bstr_opt(u"id", p); }
        HRESULT WINAPI get_tagName(BSTR *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = (n_->type_ == DOM_NODE_COMMENT) ? std::u16string(u"!") : n_->name_;
            _tlk.unlock();
            return mshtml_alloc_bstr(s, p);
        }
        HRESULT WINAPI get_parentElement(IHTMLElement_d **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            DomNode *got = nullptr;
            DomTreeLock _tlk(n_);
            DomNode *par = n_->parent_;
            if (par && par->type_ == DOM_NODE_ELEMENT && par->try_addref()) got = par;
            _tlk.unlock();
            if (got && !dom_poke(p, static_cast<IHTMLElement_d *>(&got->elem_))) { got->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI get_style(void **p) override { return tt_mshtml_create_elem_style(&n_->style_bridge_, false, p); }
        HRESULT WINAPI put_onhelp(VARIANT v) override { return n_->put_ev_on(u"help", v); }
        HRESULT WINAPI get_onhelp(VARIANT *p) override { return n_->get_ev_on(u"help", p); }
        HRESULT WINAPI put_onclick(VARIANT v) override { return n_->put_ev_on(u"click", v); }
        HRESULT WINAPI get_onclick(VARIANT *p) override { return n_->get_ev_on(u"click", p); }
        HRESULT WINAPI put_ondblclick(VARIANT v) override { return n_->put_ev_on(u"dblclick", v); }
        HRESULT WINAPI get_ondblclick(VARIANT *p) override { return n_->get_ev_on(u"dblclick", p); }
        HRESULT WINAPI put_onkeydown(VARIANT v) override { return n_->put_ev_on(u"keydown", v); }
        HRESULT WINAPI get_onkeydown(VARIANT *p) override { return n_->get_ev_on(u"keydown", p); }
        HRESULT WINAPI put_onkeyup(VARIANT v) override { return n_->put_ev_on(u"keyup", v); }
        HRESULT WINAPI get_onkeyup(VARIANT *p) override { return n_->get_ev_on(u"keyup", p); }
        HRESULT WINAPI put_onkeypress(VARIANT v) override { return n_->put_ev_on(u"keypress", v); }
        HRESULT WINAPI get_onkeypress(VARIANT *p) override { return n_->get_ev_on(u"keypress", p); }
        HRESULT WINAPI put_onmouseout(VARIANT v) override { return n_->put_ev_on(u"mouseout", v); }
        HRESULT WINAPI get_onmouseout(VARIANT *p) override { return n_->get_ev_on(u"mouseout", p); }
        HRESULT WINAPI put_onmouseover(VARIANT v) override { return n_->put_ev_on(u"mouseover", v); }
        HRESULT WINAPI get_onmouseover(VARIANT *p) override { return n_->get_ev_on(u"mouseover", p); }
        HRESULT WINAPI put_onmousemove(VARIANT v) override { return n_->put_ev_on(u"mousemove", v); }
        HRESULT WINAPI get_onmousemove(VARIANT *p) override { return n_->get_ev_on(u"mousemove", p); }
        HRESULT WINAPI put_onmousedown(VARIANT v) override { return n_->put_ev_on(u"mousedown", v); }
        HRESULT WINAPI get_onmousedown(VARIANT *p) override { return n_->get_ev_on(u"mousedown", p); }
        HRESULT WINAPI put_onmouseup(VARIANT v) override { return n_->put_ev_on(u"mouseup", v); }
        HRESULT WINAPI get_onmouseup(VARIANT *p) override { return n_->get_ev_on(u"mouseup", p); }
        HRESULT WINAPI get_document(IDispatch **p) override { return n_->get_owner_doc_disp(p); }
        HRESULT WINAPI put_title(BSTR v) override { return n_->set_attr_bstr(u"title", v); }
        HRESULT WINAPI get_title(BSTR *p) override { return n_->get_attr_bstr_opt(u"title", p); }
        HRESULT WINAPI put_language(BSTR v) override { return n_->set_attr_bstr(u"language", v); }
        HRESULT WINAPI get_language(BSTR *p) override { return n_->get_attr_bstr_opt(u"language", p); }
        HRESULT WINAPI put_onselectstart(VARIANT v) override { return n_->put_ev_on(u"selectstart", v); }
        HRESULT WINAPI get_onselectstart(VARIANT *p) override { return n_->get_ev_on(u"selectstart", p); }
        HRESULT WINAPI scrollIntoView(VARIANT) override { return S_OK; }
        HRESULT WINAPI contains(IHTMLElement_d *pChild, VARIANT_BOOL *pfResult) override
        {
            if (!pfResult || !tt_mem_writable(pfResult, sizeof(VARIANT_BOOL))) return E_POINTER;
            *pfResult = VARIANT_FALSE;
            DomSelfPin<DomNode> self_pin(n_);
            DomNode *c = downcast_node(pChild);
            if (!c) return S_OK;
            DomTreeLock _tlk(n_);
            if (c->load_tree() != _tlk.ptr()) { _tlk.unlock(); c->Release(); return S_OK; }
            bool found = false;
            for (DomNode *cur = c; cur; cur = cur->parent_) {
                if (cur == n_) { found = true; break; }
            }
            _tlk.unlock();
            c->Release();
            VARIANT_BOOL vb = found ? VARIANT_TRUE : VARIANT_FALSE;
            return tt_probe_poke_copy(pfResult, &vb, sizeof(vb)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI get_sourceIndex(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            DomTreeLock _tlk(n_);
            LONG idx = n_->compute_source_index_locked();
            _tlk.unlock();
            *p = idx;
            return S_OK;
        }
        HRESULT WINAPI get_recordNumber(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_lang(BSTR v) override { return n_->set_attr_bstr(u"lang", v); }
        HRESULT WINAPI get_lang(BSTR *p) override { return n_->get_attr_bstr_opt(u"lang", p); }
        HRESULT WINAPI get_offsetLeft(LONG *p) override   { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_offsetTop(LONG *p) override    { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_offsetWidth(LONG *p) override  { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_offsetHeight(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            DomTreeLock _tlk(n_);
            /* Quirks mode empty body has nonzero viewport offsetHeight in Trident */
            bool is_body = (n_->name_ == u"BODY");
            bool quirks = !_tlk->standards_mode_;
            _tlk.unlock();
            *p = (is_body && quirks) ? 100 : 0;
            return S_OK;
        }
        HRESULT WINAPI get_offsetParent(IHTMLElement_d **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            DomNode *got = nullptr;
            DomTreeLock _tlk(n_);
            if (n_->name_ != u"BODY" && n_->name_ != u"HTML") {
                for (DomNode *cur = n_->parent_; cur; cur = cur->parent_) {
                    if (cur->type_ == DOM_NODE_ELEMENT &&
                        (cur->name_ == u"BODY" || cur->name_ == u"TD" || cur->name_ == u"TH" || cur->name_ == u"TABLE") &&
                        cur->try_addref()) {
                        got = cur;
                        break;
                    }
                }
            }
            _tlk.unlock();
            if (got && !dom_poke(p, static_cast<IHTMLElement_d *>(&got->elem_))) { got->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI put_innerHTML(BSTR v) override { return n_->elem_put_inner_html(v); }
        HRESULT WINAPI get_innerHTML(BSTR *p) override { return n_->elem_get_inner_html(p); }
        HRESULT WINAPI put_innerText(BSTR v) override { return n_->elem_put_inner_text(v); }
        HRESULT WINAPI get_innerText(BSTR *p) override { return n_->elem_get_inner_text(p); }
        HRESULT WINAPI put_outerHTML(BSTR v) override { return n_->elem_put_outer_html(v); }
        HRESULT WINAPI get_outerHTML(BSTR *p) override { return n_->elem_get_outer_html(p); }
        HRESULT WINAPI put_outerText(BSTR v) override { return n_->elem_put_outer_text(v); }
        HRESULT WINAPI get_outerText(BSTR *p) override { return n_->elem_get_inner_text(p); }
        HRESULT WINAPI insertAdjacentHTML(BSTR where, BSTR html) override { return n_->elem_insert_adjacent_html(where, html); }
        HRESULT WINAPI insertAdjacentText(BSTR where, BSTR text) override { return n_->elem_insert_adjacent_text(where, text); }
        HRESULT WINAPI get_parentTextEdit(IHTMLElement_d **p) override { return get_offsetParent(p); }
        HRESULT WINAPI get_isTextEdit(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            DomTreeLock _tlk(n_);
            bool te = (n_->name_ == u"BODY" || n_->name_ == u"TEXTAREA" || n_->name_ == u"INPUT" || n_->name_ == u"BUTTON");
            _tlk.unlock();
            *p = te ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI click() override
        {
            DomNode *self = n_;
            tt::UnwindUndo self_u(self, [](void *p) { static_cast<DomNode *>(p)->Release(); });
            self->add_ref();
            bool not_cancelled = self->dispatch_simple_event(u"click", EventKind::MouseEvent, true, true);
            if (not_cancelled) {
                /* Default action for submit input/button: dispatch submit on ancestor FORM */
                DomNode *form = nullptr;
                DomTreeLock _tlk(self);
                bool is_submit = false;
                if (self->name_ == u"INPUT") {
                    std::u16string ty;
                    if (self->get_attr_locked(u"type", ty) && (eq_ci_u16(ty, u"submit") || eq_ci_u16(ty, u"image")))
                        is_submit = true;
                } else if (self->name_ == u"BUTTON") {
                    std::u16string ty;
                    if (!self->get_attr_locked(u"type", ty) || eq_ci_u16(ty, u"submit")) is_submit = true;
                }
                if (is_submit) {
                    form = self->find_ancestor_tag_locked(u"FORM");
                    if (form && !form->try_addref()) form = nullptr;
                }
                _tlk.unlock();
                if (form) {
                    tt::UnwindUndo form_u(form, [](void *p) { static_cast<DomNode *>(p)->Release(); });
                    form->dispatch_simple_event(u"submit", EventKind::Event, true, true);
                    form_u.end();
                    form->Release();
                }
            }
            self_u.end();
            self->Release();
            return S_OK;
        }
        HRESULT WINAPI get_filters(void **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_ondragstart(VARIANT v) override { return n_->put_ev_on(u"dragstart", v); }
        HRESULT WINAPI get_ondragstart(VARIANT *p) override { return n_->get_ev_on(u"dragstart", p); }
        HRESULT WINAPI toString(BSTR *p) override { return mshtml_alloc_bstr(u"[object]", p); }
        HRESULT WINAPI put_onbeforeupdate(VARIANT v) override { return n_->put_ev_on(u"beforeupdate", v); }
        HRESULT WINAPI get_onbeforeupdate(VARIANT *p) override { return n_->get_ev_on(u"beforeupdate", p); }
        HRESULT WINAPI put_onafterupdate(VARIANT v) override { return n_->put_ev_on(u"afterupdate", v); }
        HRESULT WINAPI get_onafterupdate(VARIANT *p) override { return n_->get_ev_on(u"afterupdate", p); }
        HRESULT WINAPI put_onerrorupdate(VARIANT v) override { return n_->put_ev_on(u"errorupdate", v); }
        HRESULT WINAPI get_onerrorupdate(VARIANT *p) override { return n_->get_ev_on(u"errorupdate", p); }
        HRESULT WINAPI put_onrowexit(VARIANT v) override { return n_->put_ev_on(u"rowexit", v); }
        HRESULT WINAPI get_onrowexit(VARIANT *p) override { return n_->get_ev_on(u"rowexit", p); }
        HRESULT WINAPI put_onrowenter(VARIANT v) override { return n_->put_ev_on(u"rowenter", v); }
        HRESULT WINAPI get_onrowenter(VARIANT *p) override { return n_->get_ev_on(u"rowenter", p); }
        HRESULT WINAPI put_ondatasetchanged(VARIANT v) override { return n_->put_ev_on(u"datasetchanged", v); }
        HRESULT WINAPI get_ondatasetchanged(VARIANT *p) override { return n_->get_ev_on(u"datasetchanged", p); }
        HRESULT WINAPI put_ondataavailable(VARIANT v) override { return n_->put_ev_on(u"dataavailable", v); }
        HRESULT WINAPI get_ondataavailable(VARIANT *p) override { return n_->get_ev_on(u"dataavailable", p); }
        HRESULT WINAPI put_ondatasetcomplete(VARIANT v) override { return n_->put_ev_on(u"datasetcomplete", v); }
        HRESULT WINAPI get_ondatasetcomplete(VARIANT *p) override { return n_->get_ev_on(u"datasetcomplete", p); }
        HRESULT WINAPI put_onfilterchange(VARIANT v) override { return n_->put_ev_on(u"filterchange", v); }
        HRESULT WINAPI get_onfilterchange(VARIANT *p) override { return n_->get_ev_on(u"filterchange", p); }
        HRESULT WINAPI get_children(IDispatch **p) override
        {
            return create_elem_collection(n_->load_tree(), n_, 101 /* direct element children */, {}, reinterpret_cast<void **>(p));
        }
        HRESULT WINAPI get_all(IDispatch **p) override
        {
            return create_elem_collection(n_->load_tree(), n_, 100 /* all descendant elements */, {}, reinterpret_cast<void **>(p));
        }
    };

    struct Elem2Sub final : public IHTMLElement2_d {
        DomNode *n_;
        explicit Elem2Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI get_scopeName(BSTR *p) override { return mshtml_alloc_bstr(u"HTML", p); }
        HRESULT WINAPI setCapture(VARIANT_BOOL) override { return S_OK; }
        HRESULT WINAPI releaseCapture() override { return S_OK; }
        HRESULT WINAPI put_onlosecapture(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onlosecapture(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI componentFromPoint(LONG, LONG, BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
        HRESULT WINAPI doScroll(VARIANT) override { return S_OK; }
        HRESULT WINAPI put_onscroll(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onscroll(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_ondrag(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondrag(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_ondragend(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondragend(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_ondragenter(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondragenter(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_ondragover(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondragover(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_ondragleave(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondragleave(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_ondrop(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondrop(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onbeforecut(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforecut(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_oncut(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncut(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onbeforecopy(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforecopy(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_oncopy(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncopy(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onbeforepaste(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforepaste(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onpaste(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onpaste(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI get_currentStyle(void **p) override { return tt_mshtml_create_current_style(&n_->style_bridge_, p); }
        HRESULT WINAPI put_onpropertychange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onpropertychange(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI getClientRects(IHTMLRectCollection_d **pRectCol) override;
        HRESULT WINAPI getBoundingClientRect(IHTMLRect_d **pRect) override;
        HRESULT WINAPI setExpression(BSTR, BSTR, BSTR) override { return S_OK; }
        HRESULT WINAPI getExpression(BSTR, VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI removeExpression(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI put_tabIndex(short v) override
        {
            DomTreeLock _tlk(n_);
            n_->tab_index_ = v; n_->has_tab_index_ = true;
            n_->set_attr_locked(u"tabindex", long_to_u16(v));
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_tabIndex(short *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(short))) return E_POINTER;
            short ti = 0;
            DomTreeLock _tlk(n_);
            if (n_->has_tab_index_) ti = n_->tab_index_;
            else {
                std::u16string v;
                ti = n_->get_attr_locked(u"tabindex", v) ? (short)u16_to_long(v) : 0;
            }
            _tlk.unlock();
            *p = ti;
            return S_OK;
        }
        HRESULT WINAPI focus() override
        {
            IMshtmlDocumentHost *h = nullptr;
            DomTreeLock _tlk(n_);
            h = _tlk->try_lock_host_locked();
            _tlk.unlock();
            if (h) {
                h->host_set_active_elem(static_cast<IHTMLElement_d *>(&n_->elem_));
                h->host_release_inner();
            }
            n_->dispatch_simple_event(u"focusin", EventKind::UIEvent, true, false);
            n_->dispatch_simple_event(u"focus", EventKind::UIEvent, false, false);
            return S_OK;
        }
        HRESULT WINAPI put_accessKey(BSTR v) override { return n_->set_attr_bstr(u"accesskey", v); }
        HRESULT WINAPI get_accessKey(BSTR *p) override { return n_->get_attr_bstr_opt(u"accesskey", p); }
        HRESULT WINAPI put_onblur(VARIANT v) override { return n_->put_ev_on(u"blur", v); }
        HRESULT WINAPI get_onblur(VARIANT *p) override { return n_->get_ev_on(u"blur", p); }
        HRESULT WINAPI put_onfocus(VARIANT v) override { return n_->put_ev_on(u"focus", v); }
        HRESULT WINAPI get_onfocus(VARIANT *p) override { return n_->get_ev_on(u"focus", p); }
        HRESULT WINAPI put_onresize(VARIANT v) override { return n_->put_ev_on(u"resize", v); }
        HRESULT WINAPI get_onresize(VARIANT *p) override { return n_->get_ev_on(u"resize", p); }
        HRESULT WINAPI blur() override
        {
            n_->dispatch_simple_event(u"focusout", EventKind::UIEvent, true, false);
            n_->dispatch_simple_event(u"blur", EventKind::UIEvent, false, false);
            return S_OK;
        }
        HRESULT WINAPI addFilter(tt::IUnknown *) override { return S_OK; }
        HRESULT WINAPI removeFilter(tt::IUnknown *) override { return S_OK; }
        HRESULT WINAPI get_clientHeight(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_clientWidth(LONG *p) override  { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_clientTop(LONG *p) override    { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_clientLeft(LONG *p) override   { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI attachEvent(BSTR ev, IDispatch *disp, VARIANT_BOOL *p) override
        {
            return tt_mshtml_ev_attach(n_->ev_store_, ev, disp, p);
        }
        HRESULT WINAPI detachEvent(BSTR ev, IDispatch *disp) override
        {
            return tt_mshtml_ev_detach(n_->ev_store_, ev, disp);
        }
        HRESULT WINAPI get_readyState(VARIANT *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string rs = n_->ready_state_;
            _tlk.unlock();
            return variant_set_bstr(rs, p);
        }
        HRESULT WINAPI put_onreadystatechange(VARIANT v) override { return n_->put_ev_on(u"readystatechange", v); }
        HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return n_->get_ev_on(u"readystatechange", p); }
        HRESULT WINAPI put_onrowsdelete(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onrowsdelete(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onrowsinserted(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onrowsinserted(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_oncellchange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncellchange(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_dir(BSTR v) override { return n_->set_attr_bstr(u"dir", v); }
        HRESULT WINAPI get_dir(BSTR *p) override { return n_->get_attr_bstr_opt(u"dir", p); }
        HRESULT WINAPI createControlRange(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_scrollHeight(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_scrollWidth(LONG *p) override  { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI put_scrollTop(LONG v) override { { DomTreeLock _tlk(n_); n_->scroll_top_ = v < 0 ? 0 : v; } return S_OK; }
        HRESULT WINAPI get_scrollTop(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; LONG v; { DomTreeLock _tlk(n_); v = n_->scroll_top_; } *p = v; return S_OK; }
        HRESULT WINAPI put_scrollLeft(LONG v) override { { DomTreeLock _tlk(n_); n_->scroll_left_ = v < 0 ? 0 : v; } return S_OK; }
        HRESULT WINAPI get_scrollLeft(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; LONG v; { DomTreeLock _tlk(n_); v = n_->scroll_left_; } *p = v; return S_OK; }
        HRESULT WINAPI clearAttributes() override
        {
            std::vector<DomAttr *> drop;
            DomTreeLock _tlk(n_);
            if (!tt::try_vec_grow(drop, n_->attrs_.size())) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            for (auto it = n_->attrs_.begin(); it != n_->attrs_.end(); ) {
                const std::u16string &anm = (*it)->name_locked();
                if (eq_ci_u16_sv(anm, u"id") || eq_ci_u16_sv(anm, u"name")) { ++it; continue; }
                (*it)->set_owner_locked(nullptr);
                drop.push_back(*it);
                it = n_->attrs_.erase(it);
            }
            if (!drop.empty()) _tlk->dom_gen_++;
            _tlk.unlock();
            for (DomAttr *a : drop) a->Release();
            return S_OK;
        }
        HRESULT WINAPI mergeAttributes(IHTMLElement_d *mergeThis) override
        {
            DomSelfPin<DomNode> self_pin(n_);
            DomNode *src = downcast_node(mergeThis);
            if (!src) return E_INVALIDARG;
            if (src == n_) { src->Release(); return S_OK; }
            HRESULT hr = S_OK;
            DualDomTreeLock _tlk(n_, src);
            for (DomAttr *a : src->attrs_) {
                const std::u16string &anm = a->name_locked();
                if (eq_ci_u16_sv(anm, u"id") || eq_ci_u16_sv(anm, u"name")) continue;
                if (!n_->set_attr_locked(anm, a->value_locked())) { hr = E_OUTOFMEMORY; break; }
            }
            _tlk.unlock();
            src->Release();
            return hr;
        }
        HRESULT WINAPI put_oncontextmenu(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncontextmenu(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI insertAdjacentElement(BSTR where, IHTMLElement_d *ins, IHTMLElement_d **out) override
        {
            return n_->elem_insert_adjacent_element(where, ins, out);
        }
        HRESULT WINAPI applyElement(IHTMLElement_d *apply, BSTR where, IHTMLElement_d **p) override
        {
            return n_->elem_apply_element(apply, where, p);
        }
        HRESULT WINAPI getAdjacentText(BSTR where, BSTR *text) override { return n_->elem_get_adjacent_text(where, text); }
        HRESULT WINAPI replaceAdjacentText(BSTR where, BSTR newText, BSTR *p) override
        {
            return n_->elem_replace_adjacent_text(where, newText, p);
        }
        HRESULT WINAPI get_canHaveChildren(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            DomTreeLock _tlk(n_);
            bool can = !is_void_tag_upper(n_->name_);
            _tlk.unlock();
            *p = can ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI addBehavior(BSTR, VARIANT *, LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return E_NOTIMPL; }
        HRESULT WINAPI removeBehavior(LONG, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI get_runtimeStyle(void **p) override { return tt_mshtml_create_elem_style(&n_->style_bridge_, true, p); }
        HRESULT WINAPI get_behaviorUrns(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_tagUrn(BSTR) override { return S_OK; }
        HRESULT WINAPI get_tagUrn(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
        HRESULT WINAPI put_onbeforeeditfocus(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforeeditfocus(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI get_readyStateValue(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 4; return S_OK; }
        HRESULT WINAPI getElementsByTagName(BSTR v, IHTMLElementCollection_d **pelColl) override
        {
            std::u16string tag;
            if (!read_bstr_d(v, tag)) return E_INVALIDARG;
            return create_elem_collection(n_->load_tree(), n_, 102 /* by tag */, to_upper_u16(tag), reinterpret_cast<void **>(pelColl));
        }
    };

    struct Elem3Sub final : public IHTMLElement3_d {
        DomNode *n_;
        explicit Elem3Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI mergeAttributes(IHTMLElement_d *m, VARIANT *) override { return n_->elem2_.mergeAttributes(m); }
        HRESULT WINAPI get_isMultiLine(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_TRUE; return S_OK; }
        HRESULT WINAPI get_canHaveHTML(VARIANT_BOOL *p) override { return n_->elem2_.get_canHaveChildren(p); }
        HRESULT WINAPI put_onlayoutcomplete(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onlayoutcomplete(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onpage(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onpage(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_inflateBlock(VARIANT_BOOL) override { return S_OK; }
        HRESULT WINAPI get_inflateBlock(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI put_onbeforedeactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforedeactivate(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI setActive() override { return S_OK; }
        HRESULT WINAPI put_contentEditable(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_d(v, s)) return E_INVALIDARG;
            std::u16string lo = to_lower_u16(s);
            if (lo != u"true" && lo != u"false" && lo != u"inherit") return E_INVALIDARG;
            DomTreeLock _tlk(n_);
            n_->content_editable_ = lo;
            if (lo == u"inherit") n_->remove_attr_locked(u"contenteditable");
            else n_->set_attr_locked(u"contenteditable", lo);
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_contentEditable(BSTR *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = n_->content_editable_;
            std::u16string av;
            if (n_->get_attr_locked(u"contenteditable", av)) {
                std::u16string lo = to_lower_u16(av);
                if (lo == u"true" || lo == u"" || lo == u"false" || lo == u"inherit")
                    s = lo.empty() ? std::u16string(u"true") : lo;
            }
            _tlk.unlock();
            return mshtml_alloc_bstr(s, p);
        }
        HRESULT WINAPI get_isContentEditable(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            bool ce = false;
            DomTreeLock _tlk(n_);
            for (DomNode *cur = n_; cur; cur = cur->parent_) {
                if (cur->type_ != DOM_NODE_ELEMENT) break;
                std::u16string s = cur->content_editable_;
                std::u16string av;
                if (cur->get_attr_locked(u"contenteditable", av)) {
                    std::u16string lo = to_lower_u16(av);
                    if (lo == u"" || lo == u"true") s = u"true";
                    else if (lo == u"false") s = u"false";
                }
                if (s == u"true") { ce = true; break; }
                if (s == u"false") { ce = false; break; }
            }
            _tlk.unlock();
            *p = ce ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI put_hideFocus(VARIANT_BOOL v) override { return n_->set_bool_attr(u"hidefocus", v != VARIANT_FALSE); }
        HRESULT WINAPI get_hideFocus(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"hidefocus", p); }
        HRESULT WINAPI put_disabled(VARIANT_BOOL v) override
        {
            DomTreeLock _tlk(n_);
            n_->disabled_prop_ = (v != VARIANT_FALSE);
            if (n_->disabled_prop_) n_->set_attr_locked(u"disabled", u"");
            else n_->remove_attr_locked(u"disabled");
            _tlk.unlock();
            return S_OK;
        }
        HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            DomTreeLock _tlk(n_);
            bool d = n_->disabled_prop_ || n_->has_attr_locked(u"disabled");
            _tlk.unlock();
            *p = d ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI get_isDisabled(VARIANT_BOOL *p) override { return get_disabled(p); }
        HRESULT WINAPI put_onmove(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmove(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_oncontrolselect(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_oncontrolselect(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI fireEvent(BSTR bstrEventName, VARIANT *pvarEventObject, VARIANT_BOOL *p) override
        {
            ChainGuard g;
            std::vector<EventChainNode> chain;
            n_->build_event_chain(g, chain, false);
            return tt_mshtml_fire_event_on_chain(chain, bstrEventName, pvarEventObject, g.host, n_->is_ie9_mode(), p);
        }
        HRESULT WINAPI put_onresizestart(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onresizestart(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onresizeend(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onresizeend(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onmovestart(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmovestart(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onmoveend(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmoveend(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onmouseenter(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmouseenter(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onmouseleave(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmouseleave(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onactivate(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_ondeactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_ondeactivate(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI dragDrop(VARIANT_BOOL *p) override { if (p && tt_mem_writable(p, sizeof(VARIANT_BOOL))) *p = VARIANT_FALSE; return S_OK; }
        HRESULT WINAPI get_glyphMode(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 0; return S_OK; }
    };

    struct Elem4Sub final : public IHTMLElement4_d {
        DomNode *n_;
        explicit Elem4Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_onmousewheel(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onmousewheel(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI normalize() override
        {
            std::vector<DomNode *> drop;
            HRESULT hr = S_OK;
            DomTreeLock _tlk(n_);
            std::vector<DomNode *> stack;
            if (!tt::try_vec_grow(stack, 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
            stack.push_back(n_);
            while (!stack.empty()) {
                DomNode *cur = stack.back(); stack.pop_back();
                auto &chv = cur->children_;
                size_t w = 0;
                for (size_t r = 0; r < chv.size(); r++) {
                    DomNode *ch = chv[r];
                    if (ch->type_ == DOM_NODE_TEXT) {
                        if (ch->data_.empty()) {
                            if (!tt::try_vec_grow(drop, drop.size() + 1u)) {
                                for (size_t k = r; k < chv.size(); k++) chv[w++] = chv[k];
                                hr = E_OUTOFMEMORY;
                                break;
                            }
                            ch->parent_ = nullptr;
                            drop.push_back(ch);
                            continue;
                        }
                        if (w > 0 && chv[w - 1]->type_ == DOM_NODE_TEXT) {
                            if (!tt::try_vec_grow(drop, drop.size() + 1u) ||
                                !append_u16_try(chv[w - 1]->data_, ch->data_)) {
                                for (size_t k = r; k < chv.size(); k++) chv[w++] = chv[k];
                                hr = E_OUTOFMEMORY;
                                break;
                            }
                            ch->parent_ = nullptr;
                            drop.push_back(ch);
                            continue;
                        }
                    } else if (ch->type_ == DOM_NODE_ELEMENT) {
                        if (!tt::try_vec_grow(stack, stack.size() + 1u)) {
                            for (size_t k = r; k < chv.size(); k++) chv[w++] = chv[k];
                            hr = E_OUTOFMEMORY;
                            break;
                        }
                        stack.push_back(ch);
                    }
                    chv[w++] = ch;
                }
                chv.resize(w);
                if (hr < 0) break;
            }
            if (!drop.empty()) _tlk->dom_gen_++;
            _tlk.unlock();
            for (DomNode *d : drop) d->Release();
            return hr;
        }
        HRESULT WINAPI getAttributeNode(BSTR name, IHTMLDOMAttribute_d **out) override { return n_->get_attr_node(name, out); }
        HRESULT WINAPI setAttributeNode(IHTMLDOMAttribute_d *pattr, IHTMLDOMAttribute_d **out) override { return n_->set_attr_node(pattr, out); }
        HRESULT WINAPI removeAttributeNode(IHTMLDOMAttribute_d *pattr, IHTMLDOMAttribute_d **out) override { return n_->remove_attr_node(pattr, out); }
        HRESULT WINAPI put_onbeforeactivate(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onbeforeactivate(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onfocusin(VARIANT v) override { return n_->put_ev_on(u"focusin", v); }
        HRESULT WINAPI get_onfocusin(VARIANT *p) override { return n_->get_ev_on(u"focusin", p); }
        HRESULT WINAPI put_onfocusout(VARIANT v) override { return n_->put_ev_on(u"focusout", v); }
        HRESULT WINAPI get_onfocusout(VARIANT *p) override { return n_->get_ev_on(u"focusout", p); }
    };

    struct Elem6Sub final : public IHTMLElement6_d {
        DomNode *n_;
        explicit Elem6Sub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI getAttributeNS(VARIANT *, BSTR name, VARIANT *out) override { return n_->elem_get_attribute(name, 2, out); }
        HRESULT WINAPI setAttributeNS(VARIANT *, BSTR name, VARIANT *val) override
        {
            if (!val || !tt_mem_readable(val, sizeof(VARIANT))) return E_INVALIDARG;
            VARIANT v{}; memcpy(&v, val, sizeof(v));
            return n_->elem_set_attribute(name, v, 0);
        }
        HRESULT WINAPI removeAttributeNS(VARIANT *, BSTR name) override { return n_->elem_remove_attribute(name, 0, nullptr); }
        HRESULT WINAPI getAttributeNodeNS(VARIANT *, BSTR name, IHTMLDOMAttribute2_d **out) override { return getAttributeNode(name, out); }
        HRESULT WINAPI setAttributeNodeNS(IHTMLDOMAttribute2_d *a, IHTMLDOMAttribute2_d **out) override { return setAttributeNode(a, out); }
        HRESULT WINAPI hasAttributeNS(VARIANT *, BSTR name, VARIANT_BOOL *p) override { return hasAttribute(name, p); }
        HRESULT WINAPI getAttribute(BSTR name, VARIANT *out) override { return n_->elem_get_attribute(name, 2, out); }
        HRESULT WINAPI setAttribute(BSTR name, VARIANT *val) override
        {
            if (!val || !tt_mem_readable(val, sizeof(VARIANT))) return E_INVALIDARG;
            VARIANT v{}; memcpy(&v, val, sizeof(v));
            return n_->elem_set_attribute(name, v, 0);
        }
        HRESULT WINAPI removeAttribute(BSTR name) override { return n_->elem_remove_attribute(name, 0, nullptr); }
        HRESULT WINAPI getAttributeNode(BSTR name, IHTMLDOMAttribute2_d **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            IHTMLDOMAttribute_d *a = nullptr;
            HRESULT hr = n_->get_attr_node(name, &a, /*specified_only=*/true);
            if (hr < 0 || !a) return hr;
            hr = a->QueryInterface(IID_IHTMLDOMAttribute2_d, reinterpret_cast<void **>(out));
            a->Release();
            return hr;
        }
        HRESULT WINAPI setAttributeNode(IHTMLDOMAttribute2_d *pattr, IHTMLDOMAttribute2_d **out) override
        {
            if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
            DomSelfPin<DomNode> self_pin(n_);
            DomAttr *a = DomNode::downcast_attr(pattr);
            if (!a) return E_INVALIDARG;
            IHTMLDOMAttribute_d *prev = nullptr;
            HRESULT hr = n_->set_attr_node(a, out ? &prev : nullptr);
            a->Release();
            if (hr >= 0 && prev && out) {
                IHTMLDOMAttribute2_d *a2 = nullptr;
                HRESULT qhr = prev->QueryInterface(IID_IHTMLDOMAttribute2_d, reinterpret_cast<void **>(&a2));
                prev->Release();
                if (qhr < 0) return qhr;
                if (!dom_poke(out, a2)) { a2->Release(); return E_POINTER; }
            }
            return hr;
        }
        HRESULT WINAPI removeAttributeNode(IHTMLDOMAttribute2_d *pattr, IHTMLDOMAttribute2_d **out) override
        {
            if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
            DomSelfPin<DomNode> self_pin(n_);
            DomAttr *a = DomNode::downcast_attr(pattr);
            if (!a) return E_INVALIDARG;
            IHTMLDOMAttribute_d *prev = nullptr;
            HRESULT hr = n_->remove_attr_node(a, out ? &prev : nullptr);
            a->Release();
            if (hr >= 0 && prev && out) {
                IHTMLDOMAttribute2_d *a2 = nullptr;
                HRESULT qhr = prev->QueryInterface(IID_IHTMLDOMAttribute2_d, reinterpret_cast<void **>(&a2));
                prev->Release();
                if (qhr < 0) return qhr;
                if (!dom_poke(out, a2)) { a2->Release(); return E_POINTER; }
            }
            return hr;
        }
        HRESULT WINAPI hasAttribute(BSTR name, VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            *p = VARIANT_FALSE;
            std::u16string nm;
            if (!read_bstr_d(name, nm) || nm.empty()) return S_OK;
            DomTreeLock _tlk(n_);
            bool h = n_->has_attr_locked(nm);
            _tlk.unlock();
            *p = h ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
        HRESULT WINAPI getElementsByTagNameNS(VARIANT *, BSTR local, IHTMLElementCollection_d **out) override
        {
            return n_->elem2_.getElementsByTagName(local, out);
        }
        HRESULT WINAPI get_tagName(BSTR *p) override { return n_->elem_.get_tagName(p); }
        HRESULT WINAPI get_nodeName(BSTR *p) override { return n_->get_nodeName(p); }
        HRESULT WINAPI getElementsByClassName(BSTR v, IHTMLElementCollection_d **pel) override
        {
            std::u16string cls;
            if (!read_bstr_d(v, cls)) return E_INVALIDARG;
            return create_elem_collection(n_->load_tree(), n_, 104 /* by class */, cls, reinterpret_cast<void **>(pel));
        }
        HRESULT WINAPI msMatchesSelector(BSTR v, VARIANT_BOOL *p) override;
        #define E6_EVT(nm) \
            HRESULT WINAPI put_##nm(VARIANT) override { return S_OK; } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        E6_EVT(onabort) E6_EVT(oncanplay) E6_EVT(oncanplaythrough) E6_EVT(onchange) E6_EVT(ondurationchange)
        E6_EVT(onemptied) E6_EVT(onended) E6_EVT(onerror) E6_EVT(oninput) E6_EVT(onload) E6_EVT(onloadeddata)
        E6_EVT(onloadedmetadata) E6_EVT(onloadstart) E6_EVT(onpause) E6_EVT(onplay) E6_EVT(onplaying)
        E6_EVT(onprogress) E6_EVT(onratechange) E6_EVT(onreset) E6_EVT(onseeked) E6_EVT(onseeking)
        E6_EVT(onselect) E6_EVT(onstalled) E6_EVT(onsubmit) E6_EVT(onsuspend) E6_EVT(ontimeupdate)
        E6_EVT(onvolumechange) E6_EVT(onwaiting)
        #undef E6_EVT
        HRESULT WINAPI hasAttributes(VARIANT_BOOL *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
            DomTreeLock _tlk(n_);
            bool h = !n_->attrs_.empty();
            _tlk.unlock();
            *p = h ? VARIANT_TRUE : VARIANT_FALSE;
            return S_OK;
        }
    };

    struct IProvideMultipleClassInfo_dom : tt::IUnknown {
        virtual HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) = 0;
        virtual HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) = 0;
        virtual HRESULT WINAPI GetMultiTypeInfoCount(ULONG *pcti) = 0;
        virtual HRESULT WINAPI GetInfoOfIndex(ULONG iti, DWORD dwFlags, ITypeInfo **pptiCoClass,
                                              DWORD *pdwTIFlags, ULONG *pcdispidReserved,
                                              GUID *piidPrimary, GUID *piidSource) = 0;
    };
    struct IConnectionPointContainer_dom : tt::IUnknown {
        virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
        virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, void **ppCP) = 0;
    };
    struct ProvideClassSub final : public IProvideMultipleClassInfo_dom {
        DomNode *n_;
        explicit ProvideClassSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) override
        {
            if (!ppTI || !tt_mem_writable(ppTI, sizeof(void *))) return E_POINTER;
            *ppTI = nullptr;
            return tt_mshtml_create_disp_typeinfo(n_->node_clsid(), ppTI, true);
        }
        HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) override
        {
            if (!pGUID || !tt_mem_writable(pGUID, sizeof(GUID))) return E_POINTER;
            memset(pGUID, 0, sizeof(GUID));
            if (dwGuidKind != 1 /* GUIDKIND_DEFAULT_SOURCE_DISP_IID */) return E_INVALIDARG;
            *pGUID = n_->node_disp_iid();
            return S_OK;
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
                HRESULT hr = tt_mshtml_create_disp_typeinfo(n_->node_clsid(), pptiCoClass, true);
                if (hr < 0) return hr;
            }
            if (pdwTIFlags && tt_mem_writable(pdwTIFlags, sizeof(DWORD))) *pdwTIFlags = 0;
            if (pcdispidReserved && tt_mem_writable(pcdispidReserved, sizeof(ULONG))) *pcdispidReserved = 0;
            if (piidPrimary && tt_mem_writable(piidPrimary, sizeof(GUID))) *piidPrimary = n_->node_disp_iid();
            if (piidSource && tt_mem_writable(piidSource, sizeof(GUID))) *piidSource = n_->node_disp_iid();
            return S_OK;
        }
    };
    struct ConnPointContSub final : public IConnectionPointContainer_dom {
        DomNode *n_;
        explicit ConnPointContSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI EnumConnectionPoints(void **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            *ppEnum = nullptr; return E_NOTIMPL;
        }
        HRESULT WINAPI FindConnectionPoint(const GUID &riid, void **ppCP) override
        {
            if (!ppCP || !tt_mem_writable(ppCP, sizeof(void *))) return E_POINTER;
            *ppCP = nullptr;
            if (!tt_mem_readable(&riid, sizeof(GUID))) return E_POINTER;
            static constexpr GUID DIID_HTMLElementEvents2_l = { 0x3050F60F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            static constexpr GUID DIID_HTMLElementEvents_l  = { 0x3050F33C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            static constexpr GUID DIID_HTMLFormEvents2_l    = { 0x3050F614, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            static constexpr GUID DIID_HTMLInputEvents2_l   = { 0x3050F61C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            static constexpr GUID DIID_HTMLImgEvents2_l     = { 0x3050F616, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            if (riid == DIID_HTMLElementEvents2_l || riid == DIID_HTMLFormEvents2_l ||
                riid == DIID_HTMLInputEvents2_l || riid == DIID_HTMLImgEvents2_l) {
                return tt_mshtml_ev_create_cp(n_->ev_store_, static_cast<IHTMLElement_d *>(&n_->elem_), riid, true, ppCP);
            }
            if (riid == DIID_HTMLElementEvents_l || riid == IID_IDispatch_d) {
                return tt_mshtml_ev_create_cp(n_->ev_store_, static_cast<IHTMLElement_d *>(&n_->elem_), riid, false, ppCP);
            }
            return (HRESULT)0x80040200u; /* CONNECT_E_NOCONNECTION */
        }
    };

    struct IElementSelector_dom : IDispatch {
        virtual HRESULT WINAPI querySelector(BSTR v, IHTMLElement_d **pel) = 0;
        virtual HRESULT WINAPI querySelectorAll(BSTR v, IHTMLDOMChildrenCollection_d **pel) = 0;
    };
    struct ElemSelectorSub final : public IElementSelector_dom {
        DomNode *n_;
        explicit ElemSelectorSub(DomNode *n) : n_(n) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return n_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return n_->AddRef(); }
        ULONG WINAPI Release() override { return n_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return n_->GetTypeInfoCount(c); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return n_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return n_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return n_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI querySelector(BSTR v, IHTMLElement_d **pel) override
        {
            std::u16string s;
            if (!read_bstr_d(v, s)) return E_INVALIDARG;
            return query_selector_on_scope(n_->load_tree(), n_, s, false, reinterpret_cast<void **>(pel));
        }
        HRESULT WINAPI querySelectorAll(BSTR v, IHTMLDOMChildrenCollection_d **pel) override
        {
            std::u16string s;
            if (!read_bstr_d(v, s)) return E_INVALIDARG;
            return query_selector_on_scope(n_->load_tree(), n_, s, true, reinterpret_cast<void **>(pel));
        }
    };

    struct StyleBridgeSub final : public IStyleNodeBridge {
        DomNode *n_;
        explicit StyleBridgeSub(DomNode *n) : n_(n) {}
        void style_addref() override { n_->AddRef(); }
        void style_release() override { n_->Release(); }
        bool style_is_ie9() override
        {
            return n_->is_ie9_mode();
        }
        std::u16string style_get_tag_upper() override
        {
            DomTreeLock _tlk(n_);
            std::u16string t = n_->name_;
            _tlk.unlock();
            return t;
        }
        std::u16string style_get_inline_attr() override
        {
            std::u16string out;
            DomTreeLock _tlk(n_);
            n_->get_attr_locked(u"style", out);
            _tlk.unlock();
            return out;
        }
        void style_set_inline_attr(const std::u16string &css) override
        {
            DomAttr *dropped = nullptr;
            std::shared_ptr<VariantBox> old_box;
            DomTreeLock _tlk(n_);
            if (css.empty()) dropped = n_->remove_attr_locked(u"style");
            else n_->set_attr_locked(u"style", css, false, &old_box);
            n_->style_attr_dirty_ = false;
            _tlk.unlock();
            if (dropped) dropped->Release();
        }
        std::shared_ptr<CssStyleStore> style_get_inline_store() override
        {
            std::shared_ptr<CssStyleStore> st;
            bool need_sync = false;
            std::u16string attr_css;
            DomTreeLock _tlk(n_);
            if (!n_->inline_style_) n_->inline_style_ = tt_mshtml_create_style_store();
            st = n_->inline_style_;
            if (n_->style_attr_dirty_) {
                n_->style_attr_dirty_ = false;
                need_sync = true;
                n_->get_attr_locked(u"style", attr_css);
            }
            _tlk.unlock();
            if (need_sync && st) tt_mshtml_style_store_sync_from_attr(st, attr_css, style_is_ie9());
            return st;
        }
        std::shared_ptr<CssStyleStore> style_get_runtime_store() override
        {
            DomTreeLock _tlk(n_);
            if (!n_->runtime_style_) n_->runtime_style_ = tt_mshtml_create_style_store();
            auto st = n_->runtime_style_;
            _tlk.unlock();
            return st;
        }
        bool style_get_pres_attr(const std::u16string &name, std::u16string &out) override
        {
            DomTreeLock _tlk(n_);
            bool ok = n_->get_attr_locked(name, out);
            _tlk.unlock();
            return ok;
        }
        IStyleNodeBridge *style_get_parent() override
        {
            DomNode *par = nullptr;
            DomTreeLock _tlk(n_);
            if (n_->parent_ && n_->parent_->type_ == DOM_NODE_ELEMENT) {
                par = n_->parent_;
                par->add_ref();
            }
            _tlk.unlock();
            return par ? &par->style_bridge_ : nullptr;
        }
        void style_collect_matching_rules(std::vector<std::u16string> &decls_out) override
        {
            DomTreeLock _tlk(n_);
            if (!_tlk) return;
            if (_tlk->root_ && n_->type_ == DOM_NODE_ELEMENT)
                style_collect_matching_rules_locked(_tlk.ptr().get(), n_, decls_out);
            _tlk.unlock();
        }
    };

    Node2Sub       node2_;
    Node3Sub       node3_;
    TextSub        text_;
    Text2Sub       text2_;
    CommentSub     comment_;
    Comment2Sub    comment2_;
    DocTypeSub     doctype_;
    EventTargetSub event_target_;
    UniqueNameSub  unique_name_;
    DispExSub      dispex_;
    ElemSub        elem_;
    Elem2Sub       elem2_;
    Elem3Sub       elem3_;
    Elem4Sub       elem4_;
    Elem6Sub       elem6_;
    ProvideClassSub provide_cls_;
    ConnPointContSub cpc_;
    ElemSelectorSub elem_sel_;
    StyleBridgeSub style_bridge_;

    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    /* W3C DOM / IE9+ DocumentType has no DTD entities or notations (returns S_OK + NULL) */
    static HRESULT return_no_disp(IDispatch **p) { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return S_OK; }
    DomNode(std::shared_ptr<DomTree> tree, DomNodeType type, std::u16string name, std::u16string data = {})
        : tree_priv_(std::move(tree)), type_(type), name_(std::move(name)), data_(std::move(data)),
          node2_(this), node3_(this), text_(this), text2_(this), comment_(this), comment2_(this), doctype_(this),
          event_target_(this), unique_name_(this), dispex_(this),
          elem_(this), elem2_(this), elem3_(this), elem4_(this), elem6_(this), provide_cls_(this), cpc_(this), elem_sel_(this), style_bridge_(this)
    {
        __atomic_store_n(&g_dom_node_vtbl, *(void *const *)this, __ATOMIC_RELAXED);
    }

    ~DomNode()
    {
        if (ax_host_) {
            auto ax = std::move(ax_host_);
            ax->close();
        }
        if (frame_nav_hook_) {
            pthread_mutex_lock(&frame_nav_hook_->mu);
            frame_nav_hook_->node = nullptr;
            pthread_mutex_unlock(&frame_nav_hook_->mu);
        }
        expandos_.clear();
        expando_order_.clear();
        for (DomAttr *a : attrs_) {
            a->set_owner_locked(nullptr);
            a->Release();
        }
        attrs_.clear();
        /* children_ must already be detached/cleared by destroy_node_iterative */
    }

    static DomNode *downcast_node(tt::IUnknown *u)
    {
        return static_cast<DomNode *>(dom_downcast_qi(u, IID_TitaniaDomNode_priv,
            __atomic_load_n(&g_dom_node_vtbl, __ATOMIC_RELAXED)));
    }

    static DomAttr *downcast_attr(tt::IUnknown *u)
    {
        return static_cast<DomAttr *>(dom_downcast_qi(u, IID_TitaniaDomAttr_priv,
            __atomic_load_n(&g_dom_attr_vtbl, __ATOMIC_RELAXED)));
    }

    /* Attribute helpers (caller holds tree_->mu_) */
    DomAttr *find_attr_locked(const std::u16string &name, bool case_sensitive = false) const
    {
        for (DomAttr *a : attrs_) {
            if (case_sensitive ? (a->name_locked() == name) : eq_ci_u16(a->name_locked(), name))
                return a;
        }
        return nullptr;
    }
    bool has_attr_locked(const std::u16string &name) const { return find_attr_locked(name) != nullptr; }
    WINAPI bool get_attr_locked(const std::u16string &name, std::u16string &out) const
    {
        DomAttr *a = find_attr_locked(name);
        if (!a) return false;
        if (!try_assign_u16(out, a->value_locked())) return false;
        return true;
    }
    DomAttr *set_attr_locked(const std::u16string &name, const std::u16string &val, bool case_sensitive = false,
                             std::shared_ptr<VariantBox> *old_box_out = nullptr)
    {
        DomAttr *a = find_attr_locked(name, case_sensitive);
        if (eq_ci_u16(name, u"style")) style_attr_dirty_ = true;
        if (a) {
            bool ok = true;
            auto old = a->set_value_locked(val, &ok);
            if (!ok) return nullptr;
            if (old_box_out) *old_box_out = std::move(old);
            return a;
        }
        std::u16string store_name, val_copy;
        if (!(case_sensitive ? try_assign_u16(store_name, name) : try_lower_u16(name, store_name)) ||
            !try_assign_u16(val_copy, val) ||
            !tt::try_vec_grow(attrs_, attrs_.size() + 1u))
            return nullptr;
        a = new (std::nothrow) DomAttr(tree_priv_, std::move(store_name), std::move(val_copy), true, false);
        if (!a) return nullptr;
        a->set_owner_locked(this);
        attrs_.push_back(a);
        if (tree_priv_) tree_priv_->dom_gen_++;
        return a;
    }
    DomAttr *remove_attr_locked(const std::u16string &name, bool case_sensitive = false)
    {
        for (auto it = attrs_.begin(); it != attrs_.end(); ++it) {
            if (case_sensitive ? ((*it)->name_locked() == name) : eq_ci_u16((*it)->name_locked(), name)) {
                if (eq_ci_u16(name, u"style")) style_attr_dirty_ = true;
                DomAttr *a = *it;
                attrs_.erase(it);
                a->set_removed_locked();
                if (tree_priv_) tree_priv_->dom_gen_++;
                return a; /* caller must Release off-lock */
            }
        }
        return nullptr;
    }

    /* Convenience attr getters/setters taking tree_->mu_ */
    WINAPI HRESULT set_attr_bstr(const std::u16string &name, BSTR v)
    {
        std::u16string s;
        if (!read_bstr_d(v, s)) return E_INVALIDARG;
        std::shared_ptr<VariantBox> old_box;
        DomTreeLock _tlk(this);
        set_attr_locked(name, s, false, &old_box);
        _tlk.unlock();
        return S_OK;
    }
    WINAPI HRESULT get_attr_bstr_opt(const std::u16string &name, BSTR *p, bool empty_as_null = true)
    {
        DomTreeLock _tlk(this);
        std::u16string s;
        bool has = get_attr_locked(name, s);
        _tlk.unlock();
        return mshtml_alloc_bstr_opt(s, has && (!empty_as_null || !s.empty()), p);
    }
    WINAPI HRESULT get_attr_bstr_def(const std::u16string &name, const std::u16string &def_val, BSTR *p)
    {
        DomTreeLock _tlk(this);
        std::u16string s;
        bool has = get_attr_locked(name, s);
        _tlk.unlock();
        return mshtml_alloc_bstr(has ? s : def_val, p);
    }
    WINAPI HRESULT set_bool_attr(const std::u16string &name, bool on)
    {
        DomAttr *drop = nullptr;
        std::shared_ptr<VariantBox> old_box;
        DomTreeLock _tlk(this);
        if (on) set_attr_locked(name, u"", false, &old_box);
        else drop = remove_attr_locked(name);
        _tlk.unlock();
        if (drop) drop->Release();
        return S_OK;
    }
    WINAPI HRESULT get_bool_attr(const std::u16string &name, VARIANT_BOOL *p)
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        DomTreeLock _tlk(this);
        bool has = has_attr_locked(name);
        _tlk.unlock();
        *p = has ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    WINAPI HRESULT set_var_attr(const char16_t *name, VARIANT v)
    {
        DomSelfPin<DomNode> self_pin(this);
        std::u16string s;
        bool is_null = false;
        if (!variant_to_u16(v, s, &is_null)) return E_INVALIDARG;
        std::u16string nm(name);
        DomAttr *drop = nullptr;
        std::shared_ptr<VariantBox> old_box;
        DomTreeLock _tlk(this);
        if (is_null) drop = remove_attr_locked(nm);
        else set_attr_locked(nm, s, false, &old_box);
        _tlk.unlock();
        std::u16string().swap(s);
        std::u16string().swap(nm);
        if (drop) drop->Release();
        return S_OK;
    }
    WINAPI HRESULT get_var_attr(const std::u16string &name, VARIANT *p)
    {
        DomTreeLock _tlk(this);
        std::u16string s;
        bool has = get_attr_locked(name, s);
        _tlk.unlock();
        return variant_set_bstr_opt(s, has, p);
    }
    WINAPI HRESULT set_long_attr(const std::u16string &name, LONG v)
    {
        std::shared_ptr<VariantBox> old_box;
        DomTreeLock _tlk(this);
        set_attr_locked(name, long_to_u16(v), false, &old_box);
        _tlk.unlock();
        return S_OK;
    }
    WINAPI HRESULT get_long_attr(const std::u16string &name, LONG def_val, LONG *p)
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        DomTreeLock _tlk(this);
        std::u16string s;
        LONG v = get_attr_locked(name, s) ? u16_to_long(s, def_val) : def_val;
        _tlk.unlock();
        *p = v;
        return S_OK;
    }

    DomNode *find_ancestor_tag_locked(const std::u16string &tag_upper) const
    {
        for (DomNode *cur = parent_; cur; cur = cur->parent_) {
            if (cur->type_ == DOM_NODE_ELEMENT && cur->name_ == tag_upper) return cur;
        }
        return nullptr;
    }

    HRESULT get_owner_doc_disp(IDispatch **p)
    {
        if (!p || !tt_mem_writable(p, sizeof(IDispatch *))) return E_POINTER;
        *p = nullptr;
        if (type_ == DOM_NODE_DOCUMENT) return S_OK; /* document.ownerDocument is NULL */
        DomTreeLock _tlk(this);
        IMshtmlDocumentHost *h = _tlk->try_lock_host_locked();
        _tlk.unlock();
        if (!h) return S_OK;
        HRESULT hr = h->host_qi_doc(IID_IDispatch_d, reinterpret_cast<void **>(p));
        h->host_release_inner();
        return hr;
    }

    LONG compute_source_index_locked() const
    {
        if (!tree_priv_->root_) return -1;
        LONG idx = 0;
        std::vector<DomNode *> stack;
        if (!tt::try_vec_grow(stack, 1u)) return -1;
        stack.push_back(tree_priv_->root_);
        while (!stack.empty()) {
            DomNode *cur = stack.back(); stack.pop_back();
            if (cur->type_ == DOM_NODE_ELEMENT) {
                if (cur == this) return idx;
                idx++;
            }
            size_t need = 0;
            if (__builtin_add_overflow(stack.size(), cur->children_.size(), &need) || !tt::try_vec_grow(stack, need))
                return -1;
            for (size_t i = cur->children_.size(); i > 0; i--)
                stack.push_back(cur->children_[i - 1]);
        }
        return -1;
    }

    bool is_ancestor_or_self_locked(DomNode *potential_ancestor) const
    {
        for (const DomNode *cur = this; cur; cur = cur->parent_) {
            if (cur == potential_ancestor) return true;
        }
        return false;
    }

    /* Core IHTMLElement attribute methods */
    WINAPI HRESULT elem_set_attribute(BSTR name, VARIANT val, LONG flags)
    {
        DomSelfPin<DomNode> self_pin(this);
        std::u16string nm;
        if (!name || !read_bstr_d(name, nm) || nm.empty())
            return E_INVALIDARG;
        bool case_sens = (flags & 1) != 0;
        std::u16string v;
        bool is_null = false;
        if (!variant_to_u16(val, v, &is_null)) return E_INVALIDARG;
        if (is_null && val.vt == VT_NULL) v = u"null";
        auto new_box = VariantBox::copy_from(val);
        std::shared_ptr<VariantBox> old1, old2;
        DomTreeLock _tlk(this);
        DomAttr *a = set_attr_locked(nm, v, case_sens, &old1);
        if (a) old2 = a->set_raw_box_locked(std::move(new_box), v);
        std::u16string tag_up = name_;
        _tlk.unlock();
        if (tt_u16_ascii_ieq(nm, "src") && (tag_up == u"IMG" || tag_up == u"INPUT"))
            trigger_img_load(v);
        return S_OK;
    }
    WINAPI HRESULT elem_get_attribute(BSTR name, LONG flags, VARIANT *out)
    {
        if (!out || !tt_mem_writable(out, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(out);
        std::u16string nm;
        if (!name || !read_bstr_d(name, nm) || nm.empty()) {
            out->vt = VT_NULL;
            return S_OK;
        }
        bool case_sens = (flags & 1) != 0;
        bool as_str    = (flags & 2) != 0;
        std::shared_ptr<VariantBox> box;
        bool found = false;
        std::u16string v;
        DomTreeLock _tlk(this);
        DomAttr *a = find_attr_locked(nm, case_sens);
        if (a) {
            found = true;
            if (!as_str) box = a->get_raw_box_locked();
            if (!box) v = a->value_locked();
        }
        _tlk.unlock();
        if (found) {
            std::u16string().swap(nm);
            if (box) {
                HRESULT hr = dom_copy_variant_box(std::move(box), out);
                if (hr >= 0 || hr == E_POINTER || hr == E_OUTOFMEMORY) return hr;
                VARIANT empty{};
                tt_VariantInit(&empty);
                if (!tt_probe_poke_copy(out, &empty, sizeof(empty))) return E_POINTER;
            }
            BSTR b = tt_alloc_bstr(v);
            if (!b) return E_OUTOFMEMORY;
            VARIANT out_v{};
            tt_VariantInit(&out_v);
            out_v.vt = VT_BSTR;
            out_v.bstrVal = b;
            if (!tt_probe_poke_copy(out, &out_v, sizeof(out_v))) { tt_SysFreeString(b); return E_POINTER; }
            return S_OK;
        }
        if (!as_str) {
            std::u16string lo = to_lower_u16(nm);
            if (lo == u"scrollheight" || lo == u"scrollwidth" || lo == u"scrolltop" || lo == u"scrollleft" ||
                lo == u"clientheight" || lo == u"clientwidth" || lo == u"clienttop" || lo == u"clientleft" ||
                lo == u"offsetheight" || lo == u"offsetwidth" || lo == u"offsettop" || lo == u"offsetleft" ||
                lo == u"tabindex" || lo == u"sourceindex") {
                out->vt = VT_I4;
                out->lVal = 0;
                return S_OK;
            }
        }
        out->vt = VT_NULL;
        return S_OK;
    }
    HRESULT elem_remove_attribute(BSTR name, LONG flags, VARIANT_BOOL *pfSuccess)
    {
        if (pfSuccess && !tt_mem_writable(pfSuccess, sizeof(VARIANT_BOOL))) return E_POINTER;
        std::u16string nm;
        if (!name || !read_bstr_d(name, nm) || nm.empty()) {
            if (pfSuccess) *pfSuccess = VARIANT_FALSE;
            return S_OK;
        }
        bool case_sens = (flags & 1) != 0;
        DomTreeLock _tlk(this);
        DomAttr *removed = remove_attr_locked(nm, case_sens);
        _tlk.unlock();
        if (removed) removed->Release();
        if (pfSuccess) *pfSuccess = removed ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }

    static bool is_std_attr_name(const std::u16string &nm)
    {
        if (nm.size() > 2 && (nm[0] == u'o' || nm[0] == u'O') && (nm[1] == u'n' || nm[1] == u'N'))
            return true;
        static const char *kStdAttrs[] = {
            "tabindex", "id", "class", "title", "dir", "lang", "align",
            "accesskey", "style", "name", "value", "type", "href", "src", "disabled",
            "readonly", "checked", "selected", "contenteditable", "hidefocus", "language",
            "aria-label", "role", "draggable", "spellcheck", "datafld", "datasrc",
            "dataformatas", "implementation", "nofocusrect"
        };
        for (const char *sa : kStdAttrs) {
            if (tt_u16_ascii_ieq(nm, sa)) return true;
        }
        return false;
    }

    WINAPI HRESULT get_attr_node(BSTR name, IHTMLDOMAttribute_d **out, bool specified_only = false)
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        std::u16string nm;
        if (!read_bstr_d(name, nm) || nm.empty()) return S_OK;
        std::u16string nm_lo;
        bool want_std = !specified_only && is_std_attr_name(nm);
        if (want_std && !try_lower_u16(nm, nm_lo)) return E_OUTOFMEMORY;
        DomAttr *got = nullptr;
        std::shared_ptr<DomTree> tree_ref;
        DomTreeLock _tlk(this);
        DomAttr *a = find_attr_locked(nm);
        if (a) {
            a->add_ref();
            got = a;
        } else if (want_std) {
            tree_ref = _tlk.ptr();
        }
        _tlk.unlock();
        if (!got && want_std) {
            got = new (std::nothrow) DomAttr(std::move(tree_ref), std::move(nm_lo), u"", false, false);
            if (!got) return E_OUTOFMEMORY;
        }
        if (got && !dom_poke(out, static_cast<IHTMLDOMAttribute_d *>(got))) { got->Release(); return E_POINTER; }
        return S_OK;
    }
    WINAPI HRESULT set_attr_node(IHTMLDOMAttribute_d *pattr, IHTMLDOMAttribute_d **out)
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        DomSelfPin<DomNode> self_pin(this);
        DomAttr *a = downcast_attr(pattr);
        if (!a) return E_INVALIDARG;
        DomAttr *prev = nullptr;
        DomTreeLock _tlk(this);
        if (a->owner_locked() && a->owner_locked() != this) {
            _tlk.unlock();
            a->Release();
            return E_INVALIDARG;
        }
        if (a->owner_locked() != this) {
            if (!tt::try_vec_grow(attrs_, attrs_.size() + 1u)) {
                _tlk.unlock();
                a->Release();
                return E_OUTOFMEMORY;
            }
            prev = remove_attr_locked(a->name_locked());
            a->set_attached_locked(this, !is_std_attr_name(a->name_locked()));
            a->add_ref(); /* element owns 1 ref */
            attrs_.push_back(a);
            _tlk->dom_gen_++;
        }
        _tlk.unlock();
        a->Release(); /* drop downcast ref */
        if (out) {
            if (!dom_poke(out, static_cast<IHTMLDOMAttribute_d *>(prev))) {
                if (prev) prev->Release();
                return E_POINTER;
            }
        } else if (prev) {
            prev->Release();
        }
        return S_OK;
    }
    WINAPI HRESULT remove_attr_node(IHTMLDOMAttribute_d *pattr, IHTMLDOMAttribute_d **out)
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        DomSelfPin<DomNode> self_pin(this);
        DomAttr *a = downcast_attr(pattr);
        if (!a) return E_INVALIDARG;
        bool found = false;
        DomTreeLock _tlk(this);
        for (auto it = attrs_.begin(); it != attrs_.end(); ++it) {
            if (*it == a) {
                attrs_.erase(it);
                a->set_owner_locked(nullptr);
                _tlk->dom_gen_++;
                found = true;
                break;
            }
        }
        _tlk.unlock();
        if (!found) { a->Release(); return E_INVALIDARG; }
        HRESULT hr = S_OK;
        if (out) {
            if (!dom_poke(out, static_cast<IHTMLDOMAttribute_d *>(a))) {
                a->Release(); /* drop element ref */
                hr = E_POINTER;
            }
        } else {
            a->Release(); /* drop element ref */
        }
        a->Release(); /* drop downcast ref */
        return hr;
    }

    /* innerHTML / outerHTML / innerText / insertAdjacent* */
    WINAPI HRESULT elem_put_inner_html(BSTR v)
    {
        std::u16string s;
        if (!read_bstr_d(v, s)) return E_INVALIDARG;
        std::vector<DomNode *> drop;
        DomTreeLock _tlk(this);
        if (_tlk->is_xmlview_ && name_ == u"BODY" && !try_assign_u16(_tlk->raw_xmlview_body_, s)) {
            _tlk.unlock();
            return E_OUTOFMEMORY;
        }
        drop.swap(children_);
        for (DomNode *ch : drop) ch->parent_ = nullptr;
        if (!s.empty()) parse_html_into_parent_locked(_tlk.ptr(), this, s, false);
        _tlk->dom_gen_++;
        _tlk.unlock();
        for (DomNode *ch : drop) ch->Release();
        return S_OK;
    }
    WINAPI HRESULT elem_get_inner_html(BSTR *p)
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        DomTreeLock _tlk(this);
        if (_tlk->is_xmlview_ && name_ == u"BODY" && !_tlk->raw_xmlview_body_.empty()) {
            std::u16string s;
            bool ok = try_assign_u16(s, _tlk->raw_xmlview_body_);
            _tlk.unlock();
            if (!ok) return E_OUTOFMEMORY;
            return mshtml_alloc_bstr(s, p);
        }
        std::u16string s;
        bool ok = serialize_children_locked(this, _tlk->standards_mode_, s);
        _tlk.unlock();
        if (!ok) return E_OUTOFMEMORY;
        return mshtml_alloc_bstr_opt(s, !s.empty(), p);
    }
    WINAPI HRESULT elem_put_inner_text(BSTR v)
    {
        std::u16string s;
        if (!read_bstr_d(v, s)) return E_INVALIDARG;
        std::vector<DomNode *> drop;
        DomTreeLock _tlk(this);
        std::vector<DomNode *> next;
        if (!s.empty()) {
            if (!tt::try_vec_grow(next, 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
            DomNode *tn = create_node_locked(_tlk.ptr(), DOM_NODE_TEXT, u"#text", s);
            if (!tn) { _tlk.unlock(); return E_OUTOFMEMORY; }
            tn->parent_ = this;
            next.push_back(tn);
        }
        drop.swap(children_);
        for (DomNode *ch : drop) ch->parent_ = nullptr;
        children_.swap(next);
        _tlk->dom_gen_++;
        _tlk.unlock();
        for (DomNode *ch : drop) ch->Release();
        return S_OK;
    }
    HRESULT elem_get_inner_text(BSTR *p)
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        DomTreeLock _tlk(this);
        std::u16string s = collect_text_locked(this);
        _tlk.unlock();
        return mshtml_alloc_bstr_opt(s, !s.empty(), p);
    }
    WINAPI HRESULT elem_put_outer_html(BSTR v)
    {
        std::u16string s;
        if (!read_bstr_d(v, s)) return E_INVALIDARG;
        DomNode *drop_self = nullptr, *drop_tmp = nullptr;
        DomTreeLock _tlk(this);
        if (!parent_ || parent_->type_ == DOM_NODE_DOCUMENT ||
            name_ == u"HTML" || name_ == u"HEAD" || name_ == u"BODY" || name_ == u"FRAMESET") {
            _tlk.unlock();
            return (HRESULT)0x800A0258u;
        }
        DomNode *par = parent_;
        auto it = std::find(par->children_.begin(), par->children_.end(), this);
        if (it == par->children_.end()) { _tlk.unlock(); return E_FAIL; }
        size_t pos = (size_t)(it - par->children_.begin());
        DomNode *tmp = create_node_locked(_tlk.ptr(), DOM_NODE_DOCUMENT_FRAGMENT, u"#document-fragment");
        if (!tmp) { _tlk.unlock(); return E_OUTOFMEMORY; }
        if (!s.empty()) parse_html_into_parent_locked(_tlk.ptr(), tmp, s, false);
        /* Replace this with tmp->children_ */
        if (tmp->children_.size() > 1 &&
            !tt::try_vec_grow(par->children_, par->children_.size() + tmp->children_.size() - 1)) {
            _tlk.unlock();
            tmp->Release();
            return E_OUTOFMEMORY;
        }
        parent_ = nullptr;
        drop_self = this; /* drop parent's ref on this */
        if (tmp->children_.empty()) {
            par->children_.erase(par->children_.begin() + (ptrdiff_t)pos);
        } else {
            for (DomNode *ch : tmp->children_) ch->parent_ = par;
            par->children_[pos] = tmp->children_[0];
            if (tmp->children_.size() > 1) {
                par->children_.insert(par->children_.begin() + (ptrdiff_t)(pos + 1),
                                      tmp->children_.begin() + 1, tmp->children_.end());
            }
            tmp->children_.clear();
        }
        _tlk->dom_gen_++;
        drop_tmp = tmp;
        _tlk.unlock();
        if (drop_self) drop_self->Release();
        if (drop_tmp) drop_tmp->Release();
        return S_OK;
    }
    HRESULT elem_get_outer_html(BSTR *p)
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        DomTreeLock _tlk(this);
        std::u16string s;
        bool ok = serialize_node_locked(this, _tlk->standards_mode_, s);
        _tlk.unlock();
        if (!ok) return E_OUTOFMEMORY;
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT elem_put_outer_text(BSTR v)
    {
        std::u16string s;
        if (!read_bstr_d(v, s)) return E_INVALIDARG;
        std::u16string esc_s;
        if (!tt_xml_escape_append_u16(esc_s, s, TT_XML_ESC_TEXT)) return E_OUTOFMEMORY;
        BSTR esc = tt_alloc_bstr(esc_s);
        if (!esc) return E_OUTOFMEMORY;
        HRESULT hr = elem_put_outer_html(esc);
        tt_SysFreeString(esc);
        return hr;
    }
    HRESULT elem_insert_adjacent_html(BSTR where, BSTR html)
    {
        std::u16string w, s;
        if (!read_bstr_d(where, w) || !read_bstr_d(html, s)) return E_INVALIDARG;
        std::u16string wl = to_lower_u16(w);
        bool before_begin = (wl == u"beforebegin"), after_begin = (wl == u"afterbegin");
        bool before_end   = (wl == u"beforeend"),   after_end   = (wl == u"afterend");
        if (!before_begin && !after_begin && !before_end && !after_end) return E_INVALIDARG;

        DomNode *tmp_drop = nullptr;
        DomTreeLock _tlk(this);
        DomNode *target = (before_begin || after_end) ? parent_ : this;
        if (!target || target->type_ == DOM_NODE_DOCUMENT) {
            _tlk.unlock();
            return E_INVALIDARG;
        }
        DomNode *tmp = create_node_locked(_tlk.ptr(), DOM_NODE_DOCUMENT_FRAGMENT, u"#document-fragment");
        if (!tmp) { _tlk.unlock(); return E_OUTOFMEMORY; }
        if (!s.empty()) parse_html_into_parent_locked(_tlk.ptr(), tmp, s, false);
        size_t pos = target->children_.size();
        if (after_begin) pos = 0;
        else if (before_begin || after_end) {
            auto it = std::find(target->children_.begin(), target->children_.end(), this);
            if (it == target->children_.end()) {
                tmp_drop = tmp;
                _tlk.unlock();
                tmp_drop->Release();
                return E_FAIL;
            }
            pos = (size_t)(it - target->children_.begin()) + (after_end ? 1 : 0);
        }
        if (!tmp->children_.empty()) {
            if (!tt::try_vec_grow(target->children_, target->children_.size() + tmp->children_.size())) {
                tmp_drop = tmp;
                _tlk.unlock();
                tmp_drop->Release();
                return E_OUTOFMEMORY;
            }
            for (DomNode *ch : tmp->children_) ch->parent_ = target;
            target->children_.insert(target->children_.begin() + (ptrdiff_t)pos,
                                     tmp->children_.begin(), tmp->children_.end());
            tmp->children_.clear();
        }
        _tlk->dom_gen_++;
        tmp_drop = tmp;
        _tlk.unlock();
        if (tmp_drop) tmp_drop->Release();
        return S_OK;
    }
    HRESULT elem_insert_adjacent_text(BSTR where, BSTR text)
    {
        std::u16string w, s;
        if (!read_bstr_d(where, w) || !read_bstr_d(text, s)) return E_INVALIDARG;
        std::u16string wl = to_lower_u16(w);
        bool before_begin = (wl == u"beforebegin"), after_begin = (wl == u"afterbegin");
        bool before_end   = (wl == u"beforeend"),   after_end   = (wl == u"afterend");
        if (!before_begin && !after_begin && !before_end && !after_end) return E_INVALIDARG;

        DomTreeLock _tlk(this);
        DomNode *target = (before_begin || after_end) ? parent_ : this;
        if (!target || target->type_ == DOM_NODE_DOCUMENT) {
            _tlk.unlock();
            return E_INVALIDARG;
        }
        if (!tt::try_vec_grow(target->children_, target->children_.size() + 1u)) {
            _tlk.unlock();
            return E_OUTOFMEMORY;
        }
        DomNode *tn = create_node_locked(_tlk.ptr(), DOM_NODE_TEXT, u"#text", s);
        if (!tn) { _tlk.unlock(); return E_OUTOFMEMORY; }
        size_t pos = target->children_.size();
        if (after_begin) pos = 0;
        else if (before_begin || after_end) {
            auto it = std::find(target->children_.begin(), target->children_.end(), this);
            pos = (it == target->children_.end()) ? target->children_.size()
                : (size_t)(it - target->children_.begin()) + (after_end ? 1 : 0);
        }
        tn->parent_ = target;
        target->children_.insert(target->children_.begin() + (ptrdiff_t)pos, tn);
        _tlk->dom_gen_++;
        _tlk.unlock();
        return S_OK;
    }
    HRESULT elem_insert_adjacent_element(BSTR where, IHTMLElement_d *ins, IHTMLElement_d **out)
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        bool before_begin = false, after_begin = false, before_end = false, after_end = false;
        {
            std::u16string w;
            if (!read_bstr_d(where, w)) return E_INVALIDARG;
            std::u16string wl = to_lower_u16(w);
            before_begin = (wl == u"beforebegin"); after_begin = (wl == u"afterbegin");
            before_end   = (wl == u"beforeend");   after_end   = (wl == u"afterend");
        }
        if (!before_begin && !after_begin && !before_end && !after_end) return E_INVALIDARG;
        DomSelfPin<DomNode> self_pin(this);
        DomNode *el = downcast_node(ins);
        if (!el || el->type_ != DOM_NODE_ELEMENT) { if (el) el->Release(); return E_INVALIDARG; }

        DomNode *old_par_drop = nullptr;
        DomTreeLock _tlk(this);
        if (el->load_tree() != _tlk.ptr()) {
            _tlk.unlock();
            el->Release();
            return E_INVALIDARG;
        }
        DomNode *target = (before_begin || after_end) ? parent_ : this;
        if (!target || target->type_ == DOM_NODE_DOCUMENT || target->is_ancestor_or_self_locked(el)) {
            _tlk.unlock();
            el->Release();
            return E_INVALIDARG;
        }
        if (el->parent_ != target && !tt::try_vec_grow(target->children_, target->children_.size() + 1u)) {
            _tlk.unlock();
            el->Release();
            return E_OUTOFMEMORY;
        }
        if (el->parent_) {
            auto &old_sibs = el->parent_->children_;
            auto oit = std::find(old_sibs.begin(), old_sibs.end(), el);
            if (oit != old_sibs.end()) { old_sibs.erase(oit); old_par_drop = el; }
            el->parent_ = nullptr;
        }
        size_t pos = target->children_.size();
        if (after_begin) pos = 0;
        else if (before_begin || after_end) {
            auto it = std::find(target->children_.begin(), target->children_.end(), this);
            pos = (it == target->children_.end()) ? target->children_.size()
                : (size_t)(it - target->children_.begin()) + (after_end ? 1 : 0);
        }
        el->add_ref(); /* target owns 1 ref */
        el->parent_ = target;
        target->children_.insert(target->children_.begin() + (ptrdiff_t)pos, el);
        _tlk->dom_gen_++;
        if (out) el->add_ref();
        _tlk.unlock();
        if (old_par_drop) old_par_drop->Release();
        HRESULT hr = S_OK;
        if (out && !dom_poke(out, static_cast<IHTMLElement_d *>(&el->elem_))) { el->Release(); hr = E_POINTER; }
        el->Release(); /* drop downcast ref */
        return hr;
    }
    HRESULT elem_apply_element(IHTMLElement_d *apply, BSTR where, IHTMLElement_d **out)
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        bool outside = false, inside = false;
        {
            std::u16string w;
            if (where && !read_bstr_d(where, w)) return E_INVALIDARG;
            std::u16string wl = w.empty() ? std::u16string(u"outside") : to_lower_u16(w);
            outside = (wl == u"outside"); inside = (wl == u"inside");
        }
        if (!outside && !inside) return E_INVALIDARG;
        DomSelfPin<DomNode> self_pin(this);
        DomNode *el = downcast_node(apply);
        if (!el || el->type_ != DOM_NODE_ELEMENT) { if (el) el->Release(); return E_INVALIDARG; }
        if (el == this) { el->Release(); return E_INVALIDARG; }

        DomNode *old_par_drop = nullptr;
        DomTreeLock _tlk(this);
        if (el->load_tree() != _tlk.ptr() || el->is_ancestor_or_self_locked(this) || this->is_ancestor_or_self_locked(el)) {
            _tlk.unlock();
            el->Release();
            return E_INVALIDARG;
        }
        if (outside) {
            if (!parent_ || parent_->type_ == DOM_NODE_DOCUMENT) {
                _tlk.unlock();
                el->Release();
                return E_INVALIDARG;
            }
            DomNode *par = parent_;
            auto it = std::find(par->children_.begin(), par->children_.end(), this);
            if (it == par->children_.end()) { _tlk.unlock(); el->Release(); return E_FAIL; }
            if (!tt::try_vec_grow(el->children_, el->children_.size() + 1u)) {
                _tlk.unlock();
                el->Release();
                return E_OUTOFMEMORY;
            }
            if (el->parent_) {
                auto &os = el->parent_->children_;
                auto oit = std::find(os.begin(), os.end(), el);
                if (oit != os.end()) { os.erase(oit); old_par_drop = el; }
                el->parent_ = nullptr;
                /* Re-locate `this` in `par->children_` if `el` was a sibling in `par`. */
                it = std::find(par->children_.begin(), par->children_.end(), this);
            }
            el->add_ref();
            el->parent_ = par;
            *it = el; /* el takes our slot in par (par's ref on `this` moves into el->children_) */
            this->parent_ = el;
            el->children_.push_back(this);
            _tlk->dom_gen_++;
        } else {
            size_t el_need = 0;
            if (__builtin_add_overflow(el->children_.size(), children_.size(), &el_need) ||
                !tt::try_vec_grow(el->children_, el_need) ||
                (children_.empty() && !tt::try_vec_grow(children_, children_.size() + 1u))) {
                _tlk.unlock();
                el->Release();
                return E_OUTOFMEMORY;
            }
            if (el->parent_) {
                auto &os = el->parent_->children_;
                auto oit = std::find(os.begin(), os.end(), el);
                if (oit != os.end()) { os.erase(oit); old_par_drop = el; }
                el->parent_ = nullptr;
            }
            for (DomNode *ch : children_) {
                ch->parent_ = el;
                el->children_.push_back(ch);
            }
            children_.clear();
            el->add_ref();
            el->parent_ = this;
            children_.push_back(el);
            _tlk->dom_gen_++;
        }
        if (out) el->add_ref();
        _tlk.unlock();
        if (old_par_drop) old_par_drop->Release();
        HRESULT hr = S_OK;
        if (out && !dom_poke(out, static_cast<IHTMLElement_d *>(&el->elem_))) { el->Release(); hr = E_POINTER; }
        el->Release();
        return hr;
    }
    WINAPI HRESULT elem_replace_adjacent_text(BSTR where, BSTR newText, BSTR *out)
    {
        if (out) { if (!tt_mem_writable(out, sizeof(BSTR))) return E_POINTER; *out = nullptr; }
        std::u16string w, nt;
        if (!read_bstr_d(where, w)) return E_INVALIDARG;
        if (newText && !read_bstr_d(newText, nt)) return E_INVALIDARG;
        std::u16string wl = to_lower_u16(w);
        bool bb = (wl == u"beforebegin"), ab = (wl == u"afterbegin");
        bool be = (wl == u"beforeend"),   ae = (wl == u"afterend");
        if (!bb && !ab && !be && !ae) return E_INVALIDARG;

        std::u16string old_s;
        DomTreeLock _tlk(this);
        DomNode *target = (bb || ae) ? parent_ : this;
        if (!target || target->type_ == DOM_NODE_DOCUMENT) { _tlk.unlock(); return E_INVALIDARG; }
        DomNode *adj = nullptr;
        size_t ins_pos = target->children_.size();
        if (ab) {
            ins_pos = 0;
            if (!children_.empty() && children_.front()->type_ == DOM_NODE_TEXT) adj = children_.front();
        } else if (be) {
            ins_pos = children_.size();
            if (!children_.empty() && children_.back()->type_ == DOM_NODE_TEXT) adj = children_.back();
        } else {
            auto &sibs = target->children_;
            auto it = std::find(sibs.begin(), sibs.end(), this);
            if (it == sibs.end()) { _tlk.unlock(); return E_FAIL; }
            size_t idx = (size_t)(it - sibs.begin());
            ins_pos = ae ? idx + 1 : idx;
            if (bb && idx > 0 && sibs[idx - 1]->type_ == DOM_NODE_TEXT) adj = sibs[idx - 1];
            else if (ae && idx + 1 < sibs.size() && sibs[idx + 1]->type_ == DOM_NODE_TEXT) adj = sibs[idx + 1];
        }
        if (adj) {
            if (out && !try_assign_u16(old_s, adj->data_)) { _tlk.unlock(); return E_OUTOFMEMORY; }
            adj->data_.swap(nt);
            _tlk->dom_gen_++;
        } else if (!nt.empty()) {
            if (!tt::try_vec_grow(target->children_, target->children_.size() + 1u)) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            DomNode *tn = new (std::nothrow) DomNode(_tlk.ptr(), DOM_NODE_TEXT, u"#text", std::move(nt));
            if (!tn) { _tlk.unlock(); return E_OUTOFMEMORY; }
            tn->parent_ = target;
            target->children_.insert(target->children_.begin() + (ptrdiff_t)ins_pos, tn);
            _tlk->dom_gen_++;
        }
        _tlk.unlock();
        return out ? mshtml_alloc_bstr(old_s, out) : S_OK;
    }
    WINAPI HRESULT elem_get_adjacent_text(BSTR where, BSTR *out)
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
        *out = nullptr;
        std::u16string w;
        if (!read_bstr_d(where, w)) return E_INVALIDARG;
        std::u16string wl = to_lower_u16(w);
        DomTreeLock _tlk(this);
        std::u16string res;
        if (wl == u"afterbegin" && !children_.empty() && children_.front()->type_ == DOM_NODE_TEXT)
            res = children_.front()->data_;
        else if (wl == u"beforeend" && !children_.empty() && children_.back()->type_ == DOM_NODE_TEXT)
            res = children_.back()->data_;
        else if ((wl == u"beforebegin" || wl == u"afterend") && parent_) {
            auto &sibs = parent_->children_;
            auto it = std::find(sibs.begin(), sibs.end(), this);
            if (it != sibs.end()) {
                size_t idx = (size_t)(it - sibs.begin());
                if (wl == u"beforebegin" && idx > 0 && sibs[idx - 1]->type_ == DOM_NODE_TEXT)
                    res = sibs[idx - 1]->data_;
                else if (wl == u"afterend" && idx + 1 < sibs.size() && sibs[idx + 1]->type_ == DOM_NODE_TEXT)
                    res = sibs[idx + 1]->data_;
            }
        } else if (wl != u"afterbegin" && wl != u"beforeend" && wl != u"beforebegin" && wl != u"afterend") {
            _tlk.unlock();
            return E_INVALIDARG;
        }
        _tlk.unlock();
        return mshtml_alloc_bstr(res, out);
    }

    /* IUnknown */
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLDOMNode_d) {
            AddRef(); *ppv = static_cast<IHTMLDOMNode_d *>(this); return S_OK;
        }
        if (giid == IID_IHTMLDOMNode2_d) { AddRef(); *ppv = static_cast<IHTMLDOMNode2_d *>(&node2_); return S_OK; }
        if (giid == IID_IHTMLDOMNode3_d) { AddRef(); *ppv = static_cast<IHTMLDOMNode3_d *>(&node3_); return S_OK; }
        if (giid == IID_IDispatchEx_d)   { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        if (giid == IID_TitaniaDomNode_priv) { AddRef(); *ppv = this; return S_OK; }
        if (giid == IID_IEventTarget_d) {
            DomTreeLock _tlk(this);
            bool ie9 = (_tlk->document_mode_ >= 9.0f);
            _tlk.unlock();
            if (ie9) { AddRef(); *ppv = static_cast<IEventTarget_d *>(&event_target_); return S_OK; }
            return E_NOINTERFACE;
        }
        if (type_ == DOM_NODE_TEXT || type_ == DOM_NODE_CDATA_SECTION) {
            if (giid == IID_IHTMLDOMTextNode_d)  { AddRef(); *ppv = static_cast<IHTMLDOMTextNode_d *>(&text_); return S_OK; }
            if (giid == IID_IHTMLDOMTextNode2_d) { AddRef(); *ppv = static_cast<IHTMLDOMTextNode2_d *>(&text2_); return S_OK; }
            return E_NOINTERFACE;
        }
        if (type_ == DOM_NODE_DOCUMENT_TYPE) {
            if (giid == IID_IDOMDocumentType_d)     { AddRef(); *ppv = static_cast<IDOMDocumentType_d *>(&doctype_); return S_OK; }
            if (giid == IID_IHTMLCommentElement_d)  { AddRef(); *ppv = static_cast<IHTMLCommentElement_d *>(&comment_); return S_OK; }
            if (giid == IID_IHTMLCommentElement2_d) { AddRef(); *ppv = static_cast<IHTMLCommentElement2_d *>(&comment2_); return S_OK; }
            if (giid == IID_IHTMLElement_d)         { AddRef(); *ppv = static_cast<IHTMLElement_d *>(&elem_); return S_OK; }
            if (giid == IID_IHTMLElement2_d)        { AddRef(); *ppv = static_cast<IHTMLElement2_d *>(&elem2_); return S_OK; }
            if (giid == IID_IHTMLElement3_d)        { AddRef(); *ppv = static_cast<IHTMLElement3_d *>(&elem3_); return S_OK; }
            if (giid == IID_IHTMLElement4_d)        { AddRef(); *ppv = static_cast<IHTMLElement4_d *>(&elem4_); return S_OK; }
            if (giid == IID_IHTMLElement6_d)        { AddRef(); *ppv = static_cast<IHTMLElement6_d *>(&elem6_); return S_OK; }
            if (giid == IID_IHTMLUniqueName_d)      { AddRef(); *ppv = static_cast<IHTMLUniqueName_d *>(&unique_name_); return S_OK; }
            if (giid == IID_IProvideClassInfo_d || giid == IID_IProvideClassInfo2_d || giid == IID_IProvideMultipleClassInfo_d) {
                AddRef(); *ppv = static_cast<IProvideMultipleClassInfo_dom *>(&provide_cls_); return S_OK;
            }
            if (giid == IID_IConnectionPointContainer_d) {
                AddRef(); *ppv = static_cast<IConnectionPointContainer_dom *>(&cpc_); return S_OK;
            }
            return E_NOINTERFACE;
        }
        if (type_ == DOM_NODE_COMMENT) {
            if (giid == IID_IHTMLCommentElement_d)  { AddRef(); *ppv = static_cast<IHTMLCommentElement_d *>(&comment_); return S_OK; }
            if (giid == IID_IHTMLCommentElement2_d) { AddRef(); *ppv = static_cast<IHTMLCommentElement2_d *>(&comment2_); return S_OK; }
            if (giid == IID_IHTMLElement_d)        { AddRef(); *ppv = static_cast<IHTMLElement_d *>(&elem_); return S_OK; }
            if (giid == IID_IHTMLElement2_d)       { AddRef(); *ppv = static_cast<IHTMLElement2_d *>(&elem2_); return S_OK; }
            if (giid == IID_IHTMLElement3_d)       { AddRef(); *ppv = static_cast<IHTMLElement3_d *>(&elem3_); return S_OK; }
            if (giid == IID_IHTMLElement4_d)       { AddRef(); *ppv = static_cast<IHTMLElement4_d *>(&elem4_); return S_OK; }
            if (giid == IID_IHTMLElement6_d)       { AddRef(); *ppv = static_cast<IHTMLElement6_d *>(&elem6_); return S_OK; }
            if (giid == IID_IHTMLUniqueName_d)     { AddRef(); *ppv = static_cast<IHTMLUniqueName_d *>(&unique_name_); return S_OK; }
            if (giid == IID_IProvideClassInfo_d || giid == IID_IProvideClassInfo2_d || giid == IID_IProvideMultipleClassInfo_d) {
                AddRef(); *ppv = static_cast<IProvideMultipleClassInfo_dom *>(&provide_cls_); return S_OK;
            }
            if (giid == IID_IConnectionPointContainer_d) {
                AddRef(); *ppv = static_cast<IConnectionPointContainer_dom *>(&cpc_); return S_OK;
            }
            return E_NOINTERFACE;
        }
        if (type_ == DOM_NODE_ELEMENT) {
            if (giid == IID_IHTMLElement_d)    { AddRef(); *ppv = static_cast<IHTMLElement_d *>(&elem_); return S_OK; }
            if (giid == IID_IHTMLElement2_d)   { AddRef(); *ppv = static_cast<IHTMLElement2_d *>(&elem2_); return S_OK; }
            if (giid == IID_IHTMLElement3_d)   { AddRef(); *ppv = static_cast<IHTMLElement3_d *>(&elem3_); return S_OK; }
            if (giid == IID_IHTMLElement4_d)   { AddRef(); *ppv = static_cast<IHTMLElement4_d *>(&elem4_); return S_OK; }
            if (giid == IID_IHTMLElement6_d)   { AddRef(); *ppv = static_cast<IHTMLElement6_d *>(&elem6_); return S_OK; }
            if (giid == IID_IElementSelector_d){ AddRef(); *ppv = static_cast<IElementSelector_dom *>(&elem_sel_); return S_OK; }
            if (giid == IID_IHTMLUniqueName_d) { AddRef(); *ppv = static_cast<IHTMLUniqueName_d *>(&unique_name_); return S_OK; }
            if (giid == IID_IProvideClassInfo_d || giid == IID_IProvideClassInfo2_d || giid == IID_IProvideMultipleClassInfo_d) {
                AddRef(); *ppv = static_cast<IProvideMultipleClassInfo_dom *>(&provide_cls_); return S_OK;
            }
            if (giid == IID_IConnectionPointContainer_d) {
                AddRef(); *ppv = static_cast<IConnectionPointContainer_dom *>(&cpc_); return S_OK;
            }
            /* Lazy tag-specific typed interface sub-object */
            DomTreeLock _tlk(this);
            if (!typed_checked_) {
                typed_ = create_typed_elem_sub(this, name_);
                typed_checked_ = true;
            }
            ITypedElemSub *ts = typed_.get();
            std::shared_ptr<IActiveXObjectHost> ax = ax_host_;
            _tlk.unlock();
            if (ts && ts->qi(giid, ppv) == S_OK) return S_OK;
            if (ax) {
                auto *axh = new (std::nothrow) std::shared_ptr<IActiveXObjectHost>(std::move(ax));
                if (!axh) return E_OUTOFMEMORY;
                tt::UnwindUndo ax_u(axh, dom_drop_sp_box<IActiveXObjectHost>);
                HRESULT ahr = (*axh)->query_wrapped_iface(giid, ppv, static_cast<IHTMLDOMNode_d *>(this));
                ax_u.end();
                dom_drop_sp_box<IActiveXObjectHost>(axh);
                if (ahr == S_OK) return S_OK;
            }
        }
        return E_NOINTERFACE;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_node_iterative(this);
        return (ULONG)r;
    }

    GUID node_clsid() const
    {
        if (type_ == DOM_NODE_COMMENT) return CLSID_HTMLCommentElement_d;
        if (name_ == u"BODY") return CLSID_HTMLBody_d;
        if (name_ == u"HTML") return CLSID_HTMLHtmlElement_d;
        if (name_ == u"HEAD") return CLSID_HTMLHeadElement_d;
        if (name_ == u"TITLE") return CLSID_HTMLTitleElement_d;
        if (name_ == u"A") return CLSID_HTMLAnchorElement_d;
        if (name_ == u"FORM") return CLSID_HTMLFormElement_d;
        if (name_ == u"INPUT") return CLSID_HTMLInputElement_d;
        if (name_ == u"SELECT") return CLSID_HTMLSelectElement_d;
        if (name_ == u"OPTION") return CLSID_HTMLOptionElement_d;
        if (name_ == u"TEXTAREA") return CLSID_HTMLTextAreaElement_d;
        if (name_ == u"BUTTON") return CLSID_HTMLButtonElement_d;
        if (name_ == u"IMG") return CLSID_HTMLImg_d;
        if (name_ == u"TABLE") return CLSID_HTMLTable_d;
        if (name_ == u"TR") return CLSID_HTMLTableRow_d;
        if (name_ == u"TD" || name_ == u"TH") return CLSID_HTMLTableCell_d;
        if (name_ == u"SCRIPT") return CLSID_HTMLScriptElement_d;
        if (name_ == u"STYLE") return CLSID_HTMLStyleElement_d;
        if (name_ == u"META") return CLSID_HTMLMetaElement_d;
        if (name_ == u"LINK") return CLSID_HTMLLinkElement_d;
        if (name_ == u"IFRAME") return CLSID_HTMLIFrame_d;
        if (name_ == u"OBJECT") return CLSID_HTMLObjectElement_d;
        if (name_ == u"AREA") return CLSID_HTMLAreaElement_d;
        if (name_ == u"EMBED") return CLSID_HTMLEmbed_d;
        return CLSID_HTMLGenericElement_d;
    }

    /* IDispatch */
    WINAPI GUID node_disp_iid() const
    {
        if (type_ == DOM_NODE_TEXT || type_ == DOM_NODE_CDATA_SECTION) return DIID_DispHTMLDOMTextNode_d;
        if (type_ == DOM_NODE_COMMENT) return DIID_DispHTMLCommentElement_d;
        if (type_ == DOM_NODE_DOCUMENT_TYPE) return DIID_DispDOMDocumentType_d;
        if (name_ == u"HTML") return DIID_DispHTMLHtmlElement_d;
        if (name_ == u"HEAD") return DIID_DispHTMLHeadElement_d;
        if (name_ == u"TITLE") return DIID_DispHTMLTitleElement_d;
        if (name_ == u"BODY") return DIID_DispHTMLBody_d;
        if (name_ == u"A") return DIID_DispHTMLAnchorElement_d;
        if (name_ == u"AREA") return DIID_DispHTMLAreaElement_d;
        if (name_ == u"BUTTON") return DIID_DispHTMLButtonElement_d;
        if (name_ == u"FORM") return DIID_DispHTMLFormElement_d;
        if (name_ == u"INPUT") return DIID_DispHTMLInputElement_d;
        if (name_ == u"SELECT") return DIID_DispHTMLSelectElement_d;
        if (name_ == u"OPTION") return DIID_DispHTMLOptionElement_d;
        if (name_ == u"TEXTAREA") return DIID_DispHTMLTextAreaElement_d;
        if (name_ == u"IMG") return DIID_DispHTMLImg_d;
        if (name_ == u"LABEL") return DIID_DispHTMLLabelElement_d;
        if (name_ == u"TABLE") return DIID_DispHTMLTable_d;
        if (name_ == u"TR") return DIID_DispHTMLTableRow_d;
        if (name_ == u"TD" || name_ == u"TH") return DIID_DispHTMLTableCell_d;
        if (name_ == u"SCRIPT") return DIID_DispHTMLScriptElement_d;
        if (name_ == u"STYLE") return DIID_DispHTMLStyleElement_d;
        if (name_ == u"META") return DIID_DispHTMLMetaElement_d;
        if (name_ == u"LINK") return DIID_DispHTMLLinkElement_d;
        if (name_ == u"IFRAME") return DIID_DispHTMLIFrame_d;
        if (name_ == u"FRAME") return DIID_DispHTMLFrameElement_d;
        if (name_ == u"OBJECT") return DIID_DispHTMLObjectElement_d;
        if (name_ == u"DIV") return DIID_DispHTMLDivElement_d;
        return DIID_DispHTMLGenericElement_d;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return (HRESULT)0x8002000Bu;
        return tt_mshtml_create_disp_typeinfo(node_disp_iid(), ti);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override;

    /* IHTMLDOMNode */
    HRESULT WINAPI get_nodeType(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        if (type_ == DOM_NODE_DOCUMENT_TYPE) {
            DomTreeLock _tlk(this);
            bool ie9 = (_tlk->document_mode_ >= 9.0f);
            _tlk.unlock();
            *p = ie9 ? (LONG)DOM_NODE_DOCUMENT_TYPE : (LONG)DOM_NODE_COMMENT;
            return S_OK;
        }
        *p = (LONG)type_;
        return S_OK;
    }
    HRESULT WINAPI get_parentNode(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *got = nullptr;
        DomTreeLock _tlk(this);
        DomNode *par = parent_;
        if (par) {
            if (par->type_ == DOM_NODE_DOCUMENT) {
                IMshtmlDocumentHost *h = _tlk->try_lock_host_locked();
                _tlk.unlock();
                if (!h) return S_OK;
                HRESULT hr = h->host_qi_doc(IID_IHTMLDOMNode_d, reinterpret_cast<void **>(p));
                h->host_release_inner();
                return hr;
            }
            if (par->try_addref()) got = par;
        }
        _tlk.unlock();
        if (got && !dom_poke(p, static_cast<IHTMLDOMNode_d *>(got))) { got->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI hasChildNodes(VARIANT_BOOL *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof(VARIANT_BOOL))) return E_POINTER;
        DomTreeLock _tlk(this);
        bool has = !children_.empty();
        _tlk.unlock();
        *f = has ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_childNodes(IDispatch **p) override
    {
        return create_children_collection(load_tree(), this, reinterpret_cast<void **>(p));
    }
    HRESULT WINAPI get_attributes(IDispatch **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        if (type_ != DOM_NODE_ELEMENT) return S_OK;
        return create_attr_collection(load_tree(), this, reinterpret_cast<void **>(p));
    }
    HRESULT WINAPI insertBefore(IHTMLDOMNode_d *newChild, VARIANT refChild, IHTMLDOMNode_d **out) override
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        DomSelfPin<DomNode> self_pin(this);
        auto rel_node = [](void *p) { static_cast<DomNode *>(p)->Release(); };
        DomNode *nc = downcast_node(newChild);
        if (!nc) return E_INVALIDARG;
        tt::UnwindUndo nc_u(nc, rel_node);

        /* Unwrap refChild (optional VT_EMPTY/VT_NULL/VT_ERROR or VT_DISPATCH/VT_UNKNOWN) */
        DomNode *ref = nullptr;
        VARIANT rv;
        if (!dom_unwrap_byref(refChild, &rv)) { nc_u.end(); nc->Release(); return E_INVALIDARG; }
        tt::IUnknown *ref_unk = nullptr;
        if (rv.vt == VT_DISPATCH && rv.pdispVal) ref_unk = rv.pdispVal;
        else if (rv.vt == VT_UNKNOWN && rv.punkVal) ref_unk = rv.punkVal;
        else if (rv.vt != VT_EMPTY && rv.vt != VT_NULL && rv.vt != VT_ERROR &&
                 !(rv.vt == VT_DISPATCH && !rv.pdispVal) && !(rv.vt == VT_UNKNOWN && !rv.punkVal)) {
            nc_u.end();
            nc->Release();
            return E_INVALIDARG;
        }
        if (ref_unk) {
            ref = downcast_node(ref_unk);
            if (!ref && tt_probe_com_slots(ref_unk, {})) {
                /* Standard COM unwrap of VARIANT(VT_UNKNOWN|VT_DISPATCH) -> IHTMLDOMNode,
                 * followed by strict downcast_node() verification of the returned interface. */
                struct QiScratch { GUID g; void *out; };
                auto *sc = static_cast<QiScratch *>(tt_heap_alloc(sizeof(QiScratch), true));
                if (!sc) { nc_u.end(); nc->Release(); return E_OUTOFMEMORY; }
                tt::UnwindUndo sc_u(sc, [](void *p) { if (!tt_unwind_ending) tt_heap_free(p); });
                sc->g = IID_IHTMLDOMNode_d;
                sc->out = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                { tt::AppCall app; qhr = ref_unk->QueryInterface(sc->g, &sc->out); }
                void *qi_out = (qhr >= 0) ? sc->out : nullptr;
                sc_u.end();
                tt_heap_free(sc);
                if (qi_out) {
                    auto rel_qi = [](void *p) {
                        if (!tt_unwind_ending && tt_probe_com_slots(p, {2}))
                            tt::com_release_safe(static_cast<tt::IUnknown *>(p));
                    };
                    tt::UnwindUndo qi_u(qi_out, rel_qi);
                    ref = downcast_node(static_cast<tt::IUnknown *>(qi_out));
                    qi_u.end();
                    rel_qi(qi_out);
                }
            }
            if (!ref) { nc_u.end(); nc->Release(); return E_INVALIDARG; }
        }
        tt::UnwindUndo ref_u(ref, [](void *p) { if (p) static_cast<DomNode *>(p)->Release(); });

        std::vector<DomNode *> old_par_drops;
        std::shared_ptr<DomTree> dst_tree, src_tree;
        bool cross_frag = false;
        pthread_mutex_t *m1 = nullptr, *m2 = nullptr;
        for (;;) {
            dst_tree = load_tree();
            src_tree = nc->load_tree();
            std::shared_ptr<DomTree> ref_tree = ref ? ref->load_tree() : nullptr;
            if (!dst_tree || !src_tree || (ref && ref_tree != dst_tree)) {
                ref_u.end(); if (ref) ref->Release();
                nc_u.end(); nc->Release();
                return E_INVALIDARG;
            }
            /* Lock both trees in deterministic address order to prevent AB-BA deadlock */
            m1 = &dst_tree->mu_;
            m2 = (src_tree != dst_tree) ? &src_tree->mu_ : nullptr;
            if (m2 && m1 > m2) std::swap(m1, m2);
            if (m2 == m1) m2 = nullptr;
            pthread_mutex_lock(m1);
            if (m2) pthread_mutex_lock(m2);
            if (load_tree() != dst_tree || nc->load_tree() != src_tree || (ref && ref->load_tree() != dst_tree)) {
                if (m2) pthread_mutex_unlock(m2);
                pthread_mutex_unlock(m1);
                continue;
            }
            cross_frag = (src_tree != dst_tree) &&
                (type_ == DOM_NODE_DOCUMENT_FRAGMENT || nc->type_ == DOM_NODE_DOCUMENT_FRAGMENT ||
                 (dst_tree->root_ && dst_tree->root_->type_ == DOM_NODE_DOCUMENT_FRAGMENT));
            if (!cross_frag && src_tree != dst_tree) {
                if (m2) pthread_mutex_unlock(m2);
                pthread_mutex_unlock(m1);
                ref_u.end(); if (ref) ref->Release();
                nc_u.end(); nc->Release();
                return E_INVALIDARG;
            }
            break;
        }

        HRESULT hr = S_OK;
        auto rebind_subtree_tree_locked = [&](DomNode *root_n) {
            std::vector<DomNode *> st = { root_n };
            while (!st.empty()) {
                DomNode *cur = st.back(); st.pop_back();
                cur->store_tree_locked(dst_tree);
                for (DomAttr *a : cur->attrs_) a->set_tree_locked(dst_tree);
                for (DomNode *ch : cur->children_) st.push_back(ch);
            }
        };
        if (type_ == DOM_NODE_TEXT || type_ == DOM_NODE_COMMENT || type_ == DOM_NODE_CDATA_SECTION ||
            type_ == DOM_NODE_PROCESSING_INSTRUCTION || type_ == DOM_NODE_DOCUMENT_TYPE ||
            is_ancestor_or_self_locked(nc)) {
            hr = E_INVALIDARG;
        }
        size_t pos = children_.size();
        if (hr >= 0 && ref) {
            auto it = std::find(children_.begin(), children_.end(), ref);
            if (it == children_.end()) hr = E_INVALIDARG;
            else pos = (size_t)(it - children_.begin());
        }
        if (hr >= 0 && nc->type_ == DOM_NODE_DOCUMENT_FRAGMENT) {
            for (DomNode *fc : nc->children_) {
                if ((!cross_frag && fc->load_tree() != dst_tree) || is_ancestor_or_self_locked(fc)) {
                    hr = E_INVALIDARG;
                    break;
                }
            }
            if (hr >= 0 && !nc->children_.empty()) {
                if (!tt::try_vec_grow(children_, children_.size() + nc->children_.size())) {
                    hr = E_OUTOFMEMORY;
                } else {
                    std::vector<DomNode *> moved = std::move(nc->children_);
                    nc->children_.clear();
                    for (DomNode *ch : moved) {
                        if (cross_frag) rebind_subtree_tree_locked(ch);
                        ch->parent_ = this;
                    }
                    children_.insert(children_.begin() + (ptrdiff_t)pos, moved.begin(), moved.end());
                    dst_tree->dom_gen_++;
                    if (src_tree != dst_tree) src_tree->dom_gen_++;
                }
            }
        } else if (hr >= 0) {
            if (nc->parent_) {
                auto &osibs = nc->parent_->children_;
                auto oit = std::find(osibs.begin(), osibs.end(), nc);
                if (oit != osibs.end()) {
                    if (nc->parent_ == this && (size_t)(oit - osibs.begin()) < pos) pos--;
                    osibs.erase(oit);
                    old_par_drops.push_back(nc);
                }
                nc->parent_ = nullptr;
            }
            if (cross_frag) rebind_subtree_tree_locked(nc);
            nc->add_ref(); /* parent owns 1 ref */
            nc->parent_ = this;
            children_.insert(children_.begin() + (ptrdiff_t)pos, nc);
            dst_tree->dom_gen_++;
            if (src_tree != dst_tree) src_tree->dom_gen_++;
        }
        DomNode *out_node = nullptr;
        if (hr >= 0 && out) { nc->add_ref(); out_node = nc; }
        std::vector<DomNode *> inserted_for_exec;
        if (hr >= 0 && is_attached_to_root_locked()) {
            if (nc->type_ == DOM_NODE_DOCUMENT_FRAGMENT) {
                for (DomNode *ch : children_) {
                    ch->add_ref();
                    inserted_for_exec.push_back(ch);
                }
            } else {
                nc->add_ref();
                inserted_for_exec.push_back(nc);
            }
        }
        if (m2) pthread_mutex_unlock(m2);
        pthread_mutex_unlock(m1);

        tt::UnwindUndo out_u(out_node, [](void *p) { if (p) static_cast<DomNode *>(p)->Release(); });
        for (DomNode *d : old_par_drops) d->Release();
        if (!inserted_for_exec.empty()) {
            auto *exec_list = new (std::nothrow) std::vector<DomNode *>(std::move(inserted_for_exec));
            if (exec_list) {
                tt::UnwindUndo exec_u(exec_list, DomNode::drop_node_vec);
                for (size_t i = 0; i < exec_list->size(); i++) {
                    DomNode *in = (*exec_list)[i];
                    (*exec_list)[i] = nullptr;
                    tt::UnwindUndo cur_u(in, rel_node);
                    in->activate_subtree_objects_and_scripts();
                    cur_u.end();
                    in->Release();
                }
                exec_u.end();
                delete exec_list;
            } else {
                for (DomNode *in : inserted_for_exec) in->Release();
            }
        }
        out_u.end();
        if (out_node && !dom_poke(out, static_cast<IHTMLDOMNode_d *>(out_node))) { out_node->Release(); hr = E_POINTER; }
        ref_u.end();
        if (ref) ref->Release();
        nc_u.end();
        nc->Release();
        return hr;
    }
    HRESULT WINAPI removeChild(IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **out) override
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        DomSelfPin<DomNode> self_pin(this);
        DomNode *oc = downcast_node(oldChild);
        if (!oc) return E_INVALIDARG;
        bool found = false;
        DomTreeLock _tlk(this);
        auto it = std::find(children_.begin(), children_.end(), oc);
        if (it != children_.end()) {
            children_.erase(it);
            oc->parent_ = nullptr;
            _tlk->dom_gen_++;
            found = true;
        }
        _tlk.unlock();
        if (!found) { oc->Release(); return E_INVALIDARG; }
        HRESULT hr = S_OK;
        if (out) {
            if (!dom_poke(out, static_cast<IHTMLDOMNode_d *>(oc))) {
                oc->Release(); /* drop parent's ref */
                hr = E_POINTER;
            }
        } else {
            oc->Release(); /* drop parent's ref */
        }
        oc->Release(); /* drop downcast ref */
        return hr;
    }
    HRESULT WINAPI replaceChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d *oldChild, IHTMLDOMNode_d **out) override
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        DomSelfPin<DomNode> self_pin(this);
        DomNode *nc = downcast_node(newChild);
        tt::UnwindUndo nc_u(nc, [](void *p) { if (p) static_cast<DomNode *>(p)->Release(); });
        DomNode *oc = downcast_node(oldChild);
        nc_u.end();
        if (!nc || !oc) {
            if (nc) nc->Release();
            if (oc) oc->Release();
            return E_INVALIDARG;
        }
        DomNode *old_par_drop = nullptr;
        std::shared_ptr<DomTree> my_tree;
        for (;;) {
            my_tree = load_tree();
            if (!my_tree) { nc->Release(); oc->Release(); return E_INVALIDARG; }
            pthread_mutex_lock(&my_tree->mu_);
            if (load_tree() != my_tree) { pthread_mutex_unlock(&my_tree->mu_); continue; }
            break;
        }
        if (nc->load_tree() != my_tree || oc->load_tree() != my_tree) {
            pthread_mutex_unlock(&my_tree->mu_);
            nc->Release(); oc->Release();
            return E_INVALIDARG;
        }
        auto it = std::find(children_.begin(), children_.end(), oc);
        if (it == children_.end()) {
            pthread_mutex_unlock(&my_tree->mu_);
            nc->Release(); oc->Release();
            return E_INVALIDARG;
        }
        if (nc == oc) {
            pthread_mutex_unlock(&my_tree->mu_);
            HRESULT hr = S_OK;
            if (out) {
                oc->AddRef();
                if (!dom_poke(out, static_cast<IHTMLDOMNode_d *>(oc))) { oc->Release(); hr = E_POINTER; }
            }
            nc->Release(); oc->Release();
            return hr;
        }
        if (is_ancestor_or_self_locked(nc)) {
            pthread_mutex_unlock(&my_tree->mu_);
            nc->Release(); oc->Release();
            return E_INVALIDARG;
        }
        size_t pos = (size_t)(it - children_.begin());
        if (nc->type_ == DOM_NODE_DOCUMENT_FRAGMENT) {
            for (DomNode *fc : nc->children_) {
                if (fc->load_tree() != my_tree || is_ancestor_or_self_locked(fc)) {
                    pthread_mutex_unlock(&my_tree->mu_);
                    nc->Release(); oc->Release();
                    return E_INVALIDARG;
                }
            }
            if (nc->children_.size() > 1 &&
                !tt::try_vec_grow(children_, children_.size() + nc->children_.size() - 1)) {
                pthread_mutex_unlock(&my_tree->mu_);
                nc->Release(); oc->Release();
                return E_OUTOFMEMORY;
            }
            oc->parent_ = nullptr;
            if (nc->children_.empty()) {
                children_.erase(children_.begin() + (ptrdiff_t)pos);
            } else {
                std::vector<DomNode *> moved = std::move(nc->children_);
                nc->children_.clear();
                for (DomNode *ch : moved) ch->parent_ = this;
                children_[pos] = moved[0];
                if (moved.size() > 1) {
                    children_.insert(children_.begin() + (ptrdiff_t)(pos + 1),
                                     moved.begin() + 1, moved.end());
                }
            }
        } else {
            if (nc->parent_) {
                auto &osibs = nc->parent_->children_;
                auto oit = std::find(osibs.begin(), osibs.end(), nc);
                if (oit != osibs.end()) {
                    if (nc->parent_ == this && (size_t)(oit - osibs.begin()) < pos) pos--;
                    osibs.erase(oit);
                    old_par_drop = nc;
                }
                nc->parent_ = nullptr;
            }
            nc->add_ref();
            nc->parent_ = this;
            children_[pos] = nc;
            oc->parent_ = nullptr;
        }
        my_tree->dom_gen_++;
        pthread_mutex_unlock(&my_tree->mu_);
        if (old_par_drop) old_par_drop->Release();
        nc->Release();
        HRESULT hr = S_OK;
        if (out) {
            if (!dom_poke(out, static_cast<IHTMLDOMNode_d *>(oc))) {
                oc->Release(); /* drop parent's ref */
                hr = E_POINTER;
            }
        } else {
            oc->Release();
        }
        oc->Release(); /* drop downcast ref */
        return hr;
    }
    HRESULT WINAPI cloneNode(VARIANT_BOOL fDeep, IHTMLDOMNode_d **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        DomTreeLock _tlk(this);
        auto clone_one = [&](DomNode *src) -> DomNode * {
            DomNode *c = create_node_locked(_tlk.ptr(), src->type_, src->name_, src->data_);
            if (!c) return nullptr;
            c->ns_uri_ = src->ns_uri_;
            c->public_id_ = src->public_id_;
            c->system_id_ = src->system_id_;
            c->value_dirty_ = src->value_dirty_;
            c->cur_value_ = src->cur_value_;
            c->checked_dirty_ = src->checked_dirty_;
            c->cur_checked_ = src->cur_checked_;
            c->selected_dirty_ = src->selected_dirty_;
            c->cur_selected_ = src->cur_selected_;
            for (DomAttr *a : src->attrs_) c->set_attr_locked(a->name_locked(), a->value_locked());
            return c;
        };
        DomNode *root_clone = clone_one(this);
        if (!root_clone) { _tlk.unlock(); return E_OUTOFMEMORY; }
        if (fDeep != VARIANT_FALSE) {
            struct Frame { DomNode *src; DomNode *dst; };
            std::vector<Frame> stack;
            if (!tt::try_vec_grow(stack, 1u)) { _tlk.unlock(); root_clone->Release(); return E_OUTOFMEMORY; }
            stack.push_back({ this, root_clone });
            while (!stack.empty()) {
                Frame f = stack.back(); stack.pop_back();
                if (!f.src->children_.empty() &&
                    !tt::try_vec_grow(f.dst->children_, f.dst->children_.size() + f.src->children_.size())) {
                    _tlk.unlock(); root_clone->Release(); return E_OUTOFMEMORY;
                }
                for (DomNode *ch : f.src->children_) {
                    DomNode *cc = clone_one(ch);
                    if (!cc) { _tlk.unlock(); root_clone->Release(); return E_OUTOFMEMORY; }
                    cc->parent_ = f.dst;
                    f.dst->children_.push_back(cc);
                    if (!ch->children_.empty()) {
                        if (!tt::try_vec_grow(stack, stack.size() + 1)) {
                            _tlk.unlock(); root_clone->Release(); return E_OUTOFMEMORY;
                        }
                        stack.push_back({ ch, cc });
                    }
                }
            }
        }
        _tlk.unlock();
        if (!dom_poke(out, static_cast<IHTMLDOMNode_d *>(root_clone))) { root_clone->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI removeNode(VARIANT_BOOL fDeep, IHTMLDOMNode_d **out) override
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        bool drop_self = false;
        DomTreeLock _tlk(this);
        if (parent_) {
            auto &sibs = parent_->children_;
            auto it = std::find(sibs.begin(), sibs.end(), this);
            if (it != sibs.end()) {
                size_t pos = (size_t)(it - sibs.begin());
                if (fDeep == VARIANT_FALSE && !children_.empty()) {
                    if (children_.size() > 1 &&
                        !tt::try_vec_grow(sibs, sibs.size() + children_.size() - 1)) {
                        _tlk.unlock();
                        return E_OUTOFMEMORY;
                    }
                    for (DomNode *ch : children_) ch->parent_ = parent_;
                    sibs[pos] = children_[0];
                    if (children_.size() > 1) {
                        sibs.insert(sibs.begin() + (ptrdiff_t)(pos + 1),
                                    children_.begin() + 1, children_.end());
                    }
                    children_.clear();
                } else {
                    sibs.erase(it);
                }
                parent_ = nullptr;
                _tlk->dom_gen_++;
                drop_self = true; /* parent's ref */
            }
        }
        if (out) AddRef();
        _tlk.unlock();
        HRESULT hr = S_OK;
        if (out && !dom_poke(out, static_cast<IHTMLDOMNode_d *>(this))) { Release(); hr = E_POINTER; }
        if (drop_self) Release();
        return hr;
    }
    HRESULT WINAPI swapNode(IHTMLDOMNode_d *otherNode, IHTMLDOMNode_d **out) override
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        DomSelfPin<DomNode> self_pin(this);
        DomNode *o = downcast_node(otherNode);
        if (!o) return E_INVALIDARG;
        DomTreeLock _tlk(this);
        if (o->load_tree() != _tlk.ptr() || o == this || is_ancestor_or_self_locked(o) || o->is_ancestor_or_self_locked(this)) {
            _tlk.unlock();
            o->Release();
            return E_INVALIDARG;
        }
        DomNode *pa = parent_, *pb = o->parent_;
        auto ita = pa ? std::find(pa->children_.begin(), pa->children_.end(), this) : std::vector<DomNode *>::iterator{};
        auto itb = pb ? std::find(pb->children_.begin(), pb->children_.end(), o)    : std::vector<DomNode *>::iterator{};
        if (pa && ita != pa->children_.end() && pb && itb != pb->children_.end()) {
            *ita = o;
            *itb = this;
            parent_ = pb;
            o->parent_ = pa;
            _tlk->dom_gen_++;
        }
        if (out) add_ref();
        _tlk.unlock();
        HRESULT hr = S_OK;
        if (out && !dom_poke(out, static_cast<IHTMLDOMNode_d *>(this))) { Release(); hr = E_POINTER; }
        o->Release();
        return hr;
    }
    HRESULT WINAPI replaceNode(IHTMLDOMNode_d *replacement, IHTMLDOMNode_d **out) override
    {
        if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
        DomTreeLock _tlk(this);
        DomNode *par = parent_;
        if (par && !par->try_addref()) par = nullptr;
        _tlk.unlock();
        if (!par) return E_INVALIDARG;
        tt::UnwindUndo par_u(par, [](void *p) { static_cast<DomNode *>(p)->Release(); });
        HRESULT hr = par->replaceChild(replacement, this, out);
        par_u.end();
        par->Release();
        return hr;
    }
    HRESULT WINAPI TT_NOSP appendChild(IHTMLDOMNode_d *newChild, IHTMLDOMNode_d **out) override
    {
        VARIANT empty;
        tt_VariantInit(&empty);
        return insertBefore(newChild, empty, out);
    }
    HRESULT WINAPI get_nodeName(BSTR *p) override
    {
        DomTreeLock _tlk(this);
        std::u16string s = name_;
        _tlk.unlock();
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI put_nodeValue(VARIANT v) override
    {
        if (type_ != DOM_NODE_TEXT && type_ != DOM_NODE_COMMENT && type_ != DOM_NODE_CDATA_SECTION &&
            type_ != DOM_NODE_PROCESSING_INSTRUCTION)
            return S_OK;
        DomSelfPin<DomNode> self_pin(this);
        std::u16string s;
        if (!variant_to_u16(v, s)) return E_INVALIDARG;
        DomTreeLock _tlk(this);
        data_ = std::move(s);
        _tlk->dom_gen_++;
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_nodeValue(VARIANT *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(p);
        if (type_ != DOM_NODE_TEXT && type_ != DOM_NODE_COMMENT && type_ != DOM_NODE_CDATA_SECTION &&
            type_ != DOM_NODE_PROCESSING_INSTRUCTION) {
            p->vt = VT_NULL;
            return S_OK;
        }
        DomTreeLock _tlk(this);
        std::u16string s = data_;
        _tlk.unlock();
        return variant_set_bstr(s, p);
    }
    HRESULT WINAPI get_firstChild(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *got = nullptr;
        DomTreeLock _tlk(this);
        if (!children_.empty()) { children_.front()->AddRef(); got = children_.front(); }
        _tlk.unlock();
        if (got && !dom_poke(p, static_cast<IHTMLDOMNode_d *>(got))) { got->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_lastChild(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *got = nullptr;
        DomTreeLock _tlk(this);
        if (!children_.empty()) { children_.back()->AddRef(); got = children_.back(); }
        _tlk.unlock();
        if (got && !dom_poke(p, static_cast<IHTMLDOMNode_d *>(got))) { got->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_previousSibling(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *prev = nullptr;
        DomTreeLock _tlk(this);
        if (parent_) {
            auto &sibs = parent_->children_;
            auto it = std::find(sibs.begin(), sibs.end(), this);
            if (it != sibs.end() && it != sibs.begin()) {
                prev = *(it - 1);
                prev->add_ref();
            }
        }
        _tlk.unlock();
        if (prev && !dom_poke(p, static_cast<IHTMLDOMNode_d *>(prev))) { prev->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_nextSibling(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *next = nullptr;
        DomTreeLock _tlk(this);
        if (parent_) {
            auto &sibs = parent_->children_;
            auto it = std::find(sibs.begin(), sibs.end(), this);
            if (it != sibs.end() && (it + 1) != sibs.end()) {
                next = *(it + 1);
                next->add_ref();
            }
        }
        _tlk.unlock();
        if (next && !dom_poke(p, static_cast<IHTMLDOMNode_d *>(next))) { next->Release(); return E_POINTER; }
        return S_OK;
    }
};

HRESULT WINAPI DomAttr::Attr3Sub::get_ownerElement(void **p)
{
    if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
    *p = nullptr;
    DomNode *got = nullptr;
    DomTreeLock _tlk(a_);
    DomNode *o = a_->owner_;
    if (o && o->type_ == DOM_NODE_ELEMENT && o->try_addref()) got = o;
    _tlk.unlock();
    if (got && !dom_poke(p, static_cast<void *>(static_cast<IHTMLElement2_d *>(&got->elem2_)))) { got->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== Iterative Teardown & Tree Ops */

static DomNode *create_node_locked(const std::shared_ptr<DomTree> &tree, DomNodeType type,
                                   std::u16string_view name, std::u16string_view data)
{
    if (!tree) return nullptr;
    std::u16string nm_copy, data_copy;
    if (!try_assign_u16(nm_copy, name) || !try_assign_u16(data_copy, data)) return nullptr;
    auto *n = new (std::nothrow) DomNode(tree, type, std::move(nm_copy), std::move(data_copy));
    if (n) tree->node_count_++;
    return n;
}

[[gnu::noinline, gnu::cold]] static void WINAPI destroy_node_iterative(DomNode *root)
{
    if (!root) return;
    std::vector<DomNode *> work;
    work.push_back(root);
    while (!work.empty()) {
        DomNode *cur = work.back();
        work.pop_back();
        std::shared_ptr<DomTree> tree = cur->load_tree();
        std::vector<DomNode *> kids;
        std::vector<DomAttr *> attrs;
        pthread_mutex_lock(&tree->mu_);
        kids = std::move(cur->children_);
        cur->children_.clear();
        for (DomNode *ch : kids) ch->parent_ = nullptr;
        attrs = std::move(cur->attrs_);
        cur->attrs_.clear();
        for (DomAttr *a : attrs) a->set_owner_locked(nullptr);
        if (tree->node_count_ > 0) tree->node_count_--;
        tree->dom_gen_++;
        pthread_mutex_unlock(&tree->mu_);

        for (DomAttr *a : attrs) a->Release();
        for (DomNode *ch : kids) {
            LONG r = __atomic_sub_fetch(&ch->refs_, 1, __ATOMIC_ACQ_REL);
            if (r == 0) work.push_back(ch);
        }
        delete cur;
    }
}

void DomTree::detach_host_and_teardown()
{
    DomNode *old_root = nullptr;
    pthread_mutex_lock(&mu_);
    host_ = nullptr;
    old_root = root_;
    root_ = nullptr;
    clear_style_cache_locked();
    dom_gen_++;
    pthread_mutex_unlock(&mu_);
    if (old_root) old_root->Release();
}

DomTree::~DomTree()
{
    if (root_) {
        DomNode *r = root_;
        root_ = nullptr;
        r->Release();
    }
    pthread_mutex_destroy(&mu_);
}

/* ================================================================== IDispatch / IDispatchEx on DomNode */

static constexpr DISPID kNodeExpandoBase = 0x10000;

static constexpr DISPID kOnEventDispidBase = 0x2000;
static constexpr const char16_t *kOnEventNames[] = {
    u"help", u"click", u"dblclick", u"keydown", u"keyup", u"keypress",
    u"mouseout", u"mouseover", u"mousemove", u"mousedown", u"mouseup",
    u"selectstart", u"dragstart", u"beforeupdate", u"afterupdate", u"errorupdate",
    u"rowexit", u"rowenter", u"datasetchanged", u"dataavailable", u"datasetcomplete",
    u"filterchange", u"losecapture", u"scroll", u"drag", u"dragend", u"dragenter",
    u"dragover", u"dragleave", u"drop", u"beforecut", u"cut", u"beforecopy", u"copy",
    u"beforepaste", u"paste", u"propertychange", u"blur", u"focus", u"resize",
    u"readystatechange", u"rowsdelete", u"rowsinserted", u"cellchange", u"contextmenu",
    u"beforeeditfocus", u"layoutcomplete", u"page", u"beforedeactivate", u"move",
    u"controlselect", u"resizestart", u"resizeend", u"movestart", u"moveend",
    u"mouseenter", u"mouseleave", u"activate", u"deactivate", u"mousewheel",
    u"beforeactivate", u"focusin", u"focusout", u"abort", u"canplay", u"canplaythrough",
    u"change", u"durationchange", u"emptied", u"ended", u"error", u"input", u"load",
    u"loadeddata", u"loadedmetadata", u"loadstart", u"pause", u"play", u"playing",
    u"progress", u"ratechange", u"reset", u"seeked", u"seeking", u"select", u"stalled",
    u"submit", u"suspend", u"timeupdate", u"volumechange", u"waiting",
};
static constexpr size_t kOnEventCount = sizeof(kOnEventNames) / sizeof(kOnEventNames[0]);

HRESULT WINAPI DomNode::GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids)
{
    if (!ids || !names || cNames == 0) return E_INVALIDARG;
    size_t nbytes = 0, ibytes = 0;
    if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nbytes) ||
        !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ibytes) ||
        !tt_mem_readable(names, nbytes) || !tt_mem_writable(ids, ibytes))
        return E_POINTER;
    std::u16string nm;
    if (!names[0] || !read_bstr_d(reinterpret_cast<BSTR>(names[0]), nm)) { ids[0] = -1; return kDispEUnknown; }
    struct Entry { const char16_t *n; DISPID id; };
    static const Entry kBuiltins[] = {
        { u"innerHTML", 1 }, { u"innerText", 2 }, { u"outerHTML", 3 }, { u"outerText", 4 },
        { u"tagName", 5 },   { u"id", 6 },        { u"className", 7 }, { u"title", 8 },
        { u"nodeName", 9 },  { u"nodeType", 10 }, { u"nodeValue", 11 },{ u"parentNode", 12 },
        { u"parentElement", 13 }, { u"firstChild", 14 }, { u"lastChild", 15 },
        { u"previousSibling", 16 }, { u"nextSibling", 17 }, { u"childNodes", 18 },
        { u"attributes", 19 }, { u"ownerDocument", 20 }, { u"document", 21 },
        { u"children", 22 }, { u"all", 23 }, { u"data", 24 }, { u"length", 25 },
        { u"textContent", 26 }, { u"uniqueID", 27 }, { u"dir", 28 }, { u"lang", 29 },
        { u"href", 30 }, { u"src", 31 }, { u"value", 32 }, { u"name", 33 }, { u"type", 34 },
        { u"style", 35 }, { u"classid", 36 }, { u"object", 37 }, { u"click", 38 },
        { u"text", 39 }, { u"language", 40 },
        { u"attachEvent", 50 }, { u"detachEvent", 51 }, { u"fireEvent", 52 },
        { u"addEventListener", 53 }, { u"removeEventListener", 54 }, { u"dispatchEvent", 55 },
        { u"firstElementChild", 60 }, { u"lastElementChild", 61 },
        { u"previousElementSibling", 62 }, { u"nextElementSibling", 63 }, { u"childElementCount", 64 },
        { u"focus", 70 }, { u"blur", 71 }, { u"contains", 72 }, { u"getElementsByTagName", 73 },
        { u"getBoundingClientRect", 74 }, { u"hasChildNodes", 75 }, { u"scrollIntoView", 76 },
        { u"offsetLeft", 80 }, { u"offsetTop", 81 }, { u"offsetWidth", 82 }, { u"offsetHeight", 83 },
        { u"offsetParent", 84 }, { u"clientLeft", 85 }, { u"clientTop", 86 }, { u"clientWidth", 87 },
        { u"clientHeight", 88 }, { u"scrollLeft", 89 }, { u"scrollTop", 90 }, { u"scrollWidth", 91 },
        { u"scrollHeight", 92 }, { u"tabIndex", 93 }, { u"disabled", 94 }, { u"readyState", 95 },
        { u"currentStyle", 96 }, { u"runtimeStyle", 97 }, { u"sourceIndex", 98 },
        { u"setAttribute", -2147417611 }, { u"getAttribute", -2147417610 }, { u"removeAttribute", -2147417609 },
        { u"insertAdjacentText", (DISPID)0x80010407u }, { u"insertAdjacentHTML", (DISPID)0x80010406u },
        { u"getAttributeNode", (DISPID)0x8001042Eu }, { u"insertBefore", (DISPID)0x8001041Bu },
        { u"appendChild", (DISPID)0x8001041Cu }, { u"removeChild", (DISPID)0x8001041Du },
        { u"replaceChild", (DISPID)0x8001041Eu }, { u"cloneNode", (DISPID)0x8001041Fu },
    };
    for (const Entry &e : kBuiltins) {
        if (eq_ci_u16(nm, e.n)) { ids[0] = e.id; return S_OK; }
    }
    if (nm.size() > 2 && (nm[0] == u'o' || nm[0] == u'O') && (nm[1] == u'n' || nm[1] == u'N')) {
        std::u16string ev = nm.substr(2);
        for (size_t i = 0; i < kOnEventCount; i++) {
            if (eq_ci_u16(ev, kOnEventNames[i])) {
                ids[0] = kOnEventDispidBase + (DISPID)i;
                return S_OK;
            }
        }
    }
    if (type_ == DOM_NODE_ELEMENT && name_ == u"SELECT" && !nm.empty()) {
        constexpr int64_t kMaxSelectIdx = (int64_t)INT32_MAX - 0x50000000;
        bool all_digits = true;
        int64_t idx = 0;
        for (char16_t c : nm) {
            if (c < u'0' || c > u'9') { all_digits = false; break; }
            idx = idx * 10 + (c - u'0');
            if (idx > kMaxSelectIdx) { all_digits = false; break; }
        }
        if (all_digits) {
            ids[0] = (DISPID)(0x50000000 + idx);
            return S_OK;
        }
    }
    std::shared_ptr<IActiveXObjectHost> ax;
    DISPID found_id = -1;
    bool oom = false;
    DomTreeLock _tlk(this);
    auto eit = expandos_.find(nm);
    if (eit != expandos_.end() && eit->second.live) {
        found_id = kNodeExpandoBase + (DISPID)eit->second.idx;
    }
    if (found_id == -1 && _tlk->document_mode_ < 9.0f) {
        if (DomAttr *a = find_attr_locked(nm)) {
            const std::u16string &anm = a->name_locked();
            auto ait = expandos_.find(anm);
            if (ait != expandos_.end()) {
                found_id = kNodeExpandoBase + (DISPID)ait->second.idx;
            } else {
                size_t idx = expando_order_.size();
                if (idx >= (size_t)(kAxDispidBase - kNodeExpandoBase)) {
                    oom = true;
                } else {
                    std::u16string key_map, key_vec;
                    if (!tt::try_str_reserve(key_map, anm.size()) ||
                        !tt::try_str_reserve(key_vec, anm.size()) ||
                        !tt::try_vec_grow(expando_order_, idx + 1)) {
                        oom = true;
                    } else {
                        key_map.assign(anm);
                        key_vec.assign(anm);
                        if (!tt::try_hash_insert_probe(expandos_)) {
                            oom = true;
                        } else {
                            expandos_.emplace(std::move(key_map), ExpandoEntry{ nullptr, idx, false });
                            expando_order_.push_back(std::move(key_vec));
                            found_id = kNodeExpandoBase + (DISPID)idx;
                        }
                    }
                }
            }
        }
    }
    if (found_id == -1 && !oom) ax = ax_host_;
    _tlk.unlock();
    if (oom) return E_OUTOFMEMORY;
    if (found_id != -1) { ids[0] = found_id; return S_OK; }
    if (ax) {
        auto *axh = new (std::nothrow) std::shared_ptr<IActiveXObjectHost>(std::move(ax));
        if (!axh) return E_OUTOFMEMORY;
        tt::UnwindUndo ax_u(axh, dom_drop_sp_box<IActiveXObjectHost>);
        DISPID ax_id = -1;
        HRESULT ahr = (*axh)->forward_get_dispid(nm, 0, &ax_id);
        ax_u.end();
        dom_drop_sp_box<IActiveXObjectHost>(axh);
        if (ahr >= 0) {
            return dom_poke(&ids[0], ax_id) ? S_OK : E_POINTER;
        }
    }
    DISPID unk = -1;
    dom_poke(&ids[0], unk);
    return kDispEUnknown;
}

HRESULT WINAPI DomNode::Invoke(DISPID id, const GUID &, LCID lcid, WORD flags, DISPPARAMS *dp,
                               VARIANT *res, EXCEPINFO *ei, UINT *)
{
    DomSelfPin<DomNode> self_pin(this);
    if (res) {
        if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(res);
    }
    /* Forward remapped ActiveX DISPIDs (kAxDispidBase..kAxDispidMax) before expando/select checks */
    if (id >= kAxDispidBase && id <= kAxDispidMax) {
        std::shared_ptr<IActiveXObjectHost> ax;
        { DomTreeLock _tlk(this); ax = ax_host_; }
        if (!ax) return kDispEMember;
        auto *axh = new (std::nothrow) std::shared_ptr<IActiveXObjectHost>(std::move(ax));
        if (!axh) return E_OUTOFMEMORY;
        tt::UnwindUndo ax_u(axh, dom_drop_sp_box<IActiveXObjectHost>);
        HRESULT hr = (*axh)->forward_invoke(id, lcid, flags, dp, res, ei, nullptr);
        ax_u.end();
        dom_drop_sp_box<IActiveXObjectHost>(axh);
        return hr;
    }
    const bool is_get = (flags & 2) != 0;
    const bool is_put = (flags & 4) != 0 || (flags & 8) != 0;

    if (id >= kOnEventDispidBase && id < kOnEventDispidBase + (DISPID)kOnEventCount) {
        const char16_t *ev_nm = kOnEventNames[id - kOnEventDispidBase];
        if (is_put) {
            VARIANT arg0{};
            if (!peek_first_disp_arg(dp, &arg0)) return E_INVALIDARG;
            return put_ev_on(ev_nm, arg0);
        }
        if (is_get && res) return get_ev_on(ev_nm, res);
        return S_OK;
    }

    if (id >= 0x50000000 && type_ == DOM_NODE_ELEMENT && name_ == u"SELECT") {
        if (is_get && res) {
            size_t want = (size_t)(id - 0x50000000);
            DomNode *opt = nullptr;
            {
                DomTreeLock _tlk(this);
                size_t cur = 0;
                for (DomNode *ch : children_) {
                    if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"OPTION") {
                        if (cur == want) { opt = ch; opt->add_ref(); break; }
                        cur++;
                    }
                }
            }
            if (opt) { res->vt = VT_DISPATCH; res->pdispVal = opt; }
            else res->vt = VT_NULL;
            return S_OK;
        }
        return kDispEMember;
    }

    if (id >= kNodeExpandoBase && id < kAxDispidBase) {
        size_t idx = (size_t)(id - kNodeExpandoBase);
        if (is_get && res) {
            std::shared_ptr<VariantBox> box;
            bool found = false;
            {
                DomTreeLock _tlk(this);
                if (idx < expando_order_.size()) {
                    auto it = expandos_.find(expando_order_[idx]);
                    if (it != expandos_.end() && it->second.live) {
                        found = true;
                        box = it->second.val;
                    }
                }
            }
            if (!found) return kDispEMember;
            if (!box) {
                VARIANT zv{};
                tt_VariantInit(&zv);
                return tt_probe_poke_copy(res, &zv, sizeof(zv)) ? S_OK : E_POINTER;
            }
            return dom_copy_variant_box(std::move(box), res);
        }
        if (is_put) {
            VARIANT arg0{};
            if (!peek_first_disp_arg(dp, &arg0)) return E_INVALIDARG;
            HRESULT hr = S_OK;
            auto box = VariantBox::copy_from(arg0, &hr);
            if (!box) return hr;
            std::u16string sv;
            variant_to_u16(box->v, sv);
            std::shared_ptr<VariantBox> old_slot, old_attr;
            DomTreeLock _tlk(this);
            if (idx < expando_order_.size()) {
                const std::u16string &enm = expando_order_[idx];
                auto it = expandos_.find(enm);
                if (it != expandos_.end()) {
                    old_slot = std::move(it->second.val);
                    it->second.val = box;
                    it->second.live = true;
                }
                DomAttr *a = find_attr_locked(enm);
                if (a) {
                    old_attr = a->set_raw_box_locked(box, sv);
                } else {
                    auto *na = new (std::nothrow) DomAttr(_tlk.ptr(), enm, sv, true, true);
                    if (na) {
                        if (tt::try_vec_grow(attrs_, attrs_.size() + 1)) {
                            old_attr = na->set_raw_box_locked(box, sv);
                            na->set_owner_locked(this);
                            attrs_.push_back(na);
                            _tlk->dom_gen_++;
                        } else {
                            na->Release();
                        }
                    }
                }
                _tlk.unlock();
                return S_OK;
            }
            _tlk.unlock();
            return kDispEMember;
        }
        return kDispEMember;
    }

    if ((flags & 1 /* DISPATCH_METHOD */)) {
        if (id == 38 /* click */) return elem_.click();
        if (id == (DISPID)0x8001041Cu /* appendChild */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            VARIANT v;
            if (!dom_unwrap_byref(args[sdp.cArgs - 1], &v)) return E_INVALIDARG;
            tt::IUnknown *u = (v.vt == VT_DISPATCH) ? static_cast<tt::IUnknown *>(v.pdispVal)
                            : ((v.vt == VT_UNKNOWN) ? v.punkVal : nullptr);
            IHTMLDOMNode_d *nc = nullptr;
            if (u && tt_probe_com_iface(u, 3, true)) {
                GUID g = IID_IHTMLDOMNode_d;
                HRESULT qhr = E_NOINTERFACE;
                { tt::AppCall app; qhr = u->QueryInterface(g, reinterpret_cast<void **>(&nc)); }
                if (qhr < 0) nc = nullptr;
            }
            if (!nc) return E_INVALIDARG;
            tt::UnwindUndo nc_u(nc, [](void *p) { tt::com_release_safe(static_cast<IHTMLDOMNode_d *>(p)); });
            IHTMLDOMNode_d *out_n = nullptr;
            HRESULT hr = appendChild(nc, &out_n);
            tt::UnwindUndo out_u(out_n, [](void *p) { if (p) static_cast<IHTMLDOMNode_d *>(p)->Release(); });
            nc_u.end();
            tt::com_release_safe(nc);
            out_u.end();
            if (hr >= 0 && res) {
                VARIANT out_v{};
                tt_VariantInit(&out_v);
                if (out_n) { out_v.vt = VT_DISPATCH; out_v.pdispVal = out_n; }
                else out_v.vt = VT_NULL;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) {
                    if (out_n) out_n->Release();
                    return E_POINTER;
                }
            } else if (out_n) out_n->Release();
            return hr;
        }
        if (id == (DISPID)0x8001041Du /* removeChild */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            VARIANT v;
            if (!dom_unwrap_byref(args[sdp.cArgs - 1], &v)) return E_INVALIDARG;
            tt::IUnknown *u = (v.vt == VT_DISPATCH) ? static_cast<tt::IUnknown *>(v.pdispVal)
                            : ((v.vt == VT_UNKNOWN) ? v.punkVal : nullptr);
            IHTMLDOMNode_d *oc = nullptr;
            if (u && tt_probe_com_iface(u, 3, true)) {
                GUID g = IID_IHTMLDOMNode_d;
                HRESULT qhr = E_NOINTERFACE;
                { tt::AppCall app; qhr = u->QueryInterface(g, reinterpret_cast<void **>(&oc)); }
                if (qhr < 0) oc = nullptr;
            }
            if (!oc) return E_INVALIDARG;
            tt::UnwindUndo oc_u(oc, [](void *p) { tt::com_release_safe(static_cast<IHTMLDOMNode_d *>(p)); });
            IHTMLDOMNode_d *out_n = nullptr;
            HRESULT hr = removeChild(oc, &out_n);
            tt::UnwindUndo out_u(out_n, [](void *p) { if (p) static_cast<IHTMLDOMNode_d *>(p)->Release(); });
            oc_u.end();
            tt::com_release_safe(oc);
            out_u.end();
            if (hr >= 0 && res) {
                VARIANT out_v{};
                tt_VariantInit(&out_v);
                if (out_n) { out_v.vt = VT_DISPATCH; out_v.pdispVal = out_n; }
                else out_v.vt = VT_NULL;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) {
                    if (out_n) out_n->Release();
                    return E_POINTER;
                }
            } else if (out_n) out_n->Release();
            return hr;
        }
        if (id == -2147417611 /* setAttribute */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 2, &sdp, args)) return E_INVALIDARG;
            std::u16string nm;
            if (!variant_to_u16(args[sdp.cArgs - 1], nm)) return E_INVALIDARG;
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            tt::UnwindUndo bnm_u(bnm, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = elem_.setAttribute(bnm, args[sdp.cArgs - 2], 0);
            bnm_u.end();
            tt_SysFreeString(bnm);
            return hr;
        }
        if (id == -2147417610 /* getAttribute */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            std::u16string nm;
            if (!variant_to_u16(args[sdp.cArgs - 1], nm)) return E_INVALIDARG;
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            tt::UnwindUndo bnm_u(bnm, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = elem_.getAttribute(bnm, 0, res);
            bnm_u.end();
            tt_SysFreeString(bnm);
            return hr;
        }
        if (id == -2147417609 /* removeAttribute */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            std::u16string nm;
            if (!variant_to_u16(args[sdp.cArgs - 1], nm)) return E_INVALIDARG;
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            tt::UnwindUndo bnm_u(bnm, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            VARIANT_BOOL ok_vb = VARIANT_FALSE;
            HRESULT hr = elem_.removeAttribute(bnm, 0, &ok_vb);
            bnm_u.end();
            tt_SysFreeString(bnm);
            if (ok_vb != VARIANT_FALSE) {
                std::shared_ptr<VariantBox> dropped;
                DomTreeLock _tlk(this);
                auto eit = expandos_.find(nm);
                if (eit != expandos_.end() && eit->second.live) {
                    dropped = std::move(eit->second.val);
                    eit->second.live = false;
                }
            }
            if (hr >= 0 && res) {
                VARIANT out_v{}; tt_VariantInit(&out_v); out_v.vt = VT_BOOL; out_v.boolVal = ok_vb;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) return E_POINTER;
            }
            return hr;
        }
        if (id == (DISPID)0x8001041Fu /* cloneNode */) {
            VARIANT_BOOL deep = VARIANT_FALSE;
            DISPPARAMS sdp{}; VARIANT args[64];
            if (mshtml_snapshot_dispparams(dp, 1, &sdp, args)) {
                VARIANT v;
                if (!dom_unwrap_byref(args[sdp.cArgs - 1], &v)) return E_INVALIDARG;
                if (v.vt == VT_BOOL) deep = v.boolVal;
                else if (v.vt == VT_I4 && v.lVal != 0) deep = VARIANT_TRUE;
                else if (v.vt == VT_I2 && v.iVal != 0) deep = VARIANT_TRUE;
            }
            IHTMLDOMNode_d *cl = nullptr;
            HRESULT hr = cloneNode(deep, &cl);
            if (hr >= 0 && res) {
                if (cl) { res->vt = VT_DISPATCH; res->pdispVal = cl; }
                else res->vt = VT_NULL;
            } else if (cl) cl->Release();
            return hr;
        }
        if (id == (DISPID)0x8001042Eu) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            std::u16string nm;
            if (!variant_to_u16(args[0], nm)) return E_INVALIDARG;
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            IHTMLDOMAttribute_d *a = nullptr;
            HRESULT hr = get_attr_node(bnm, &a);
            tt_SysFreeString(bnm);
            if (hr >= 0 && res) {
                if (a) { res->vt = VT_DISPATCH; res->pdispVal = a; }
                else res->vt = VT_NULL;
            } else if (a) {
                a->Release();
            }
            return hr;
        }
        if (id == 50 /* attachEvent */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 2, &sdp, args)) return E_INVALIDARG;
            std::u16string ev;
            if (!variant_to_u16(args[sdp.cArgs - 1], ev)) return E_INVALIDARG;
            VARIANT vf;
            if (!dom_unwrap_byref(args[sdp.cArgs - 2], &vf)) return E_INVALIDARG;
            IDispatch *fn = (vf.vt == VT_DISPATCH) ? vf.pdispVal : nullptr;
            BSTR bev = tt_alloc_bstr(ev);
            if (!bev) return E_OUTOFMEMORY;
            tt::UnwindUndo bev_u(bev, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = elem2_.attachEvent(bev, fn, &ok);
            bev_u.end();
            tt_SysFreeString(bev);
            if (hr >= 0 && res) {
                VARIANT out_v{}; tt_VariantInit(&out_v); out_v.vt = VT_BOOL; out_v.boolVal = ok;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) return E_POINTER;
            }
            return hr;
        }
        if (id == 51 /* detachEvent */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 2, &sdp, args)) return E_INVALIDARG;
            std::u16string ev;
            if (!variant_to_u16(args[sdp.cArgs - 1], ev)) return E_INVALIDARG;
            VARIANT vf;
            if (!dom_unwrap_byref(args[sdp.cArgs - 2], &vf)) return E_INVALIDARG;
            IDispatch *fn = (vf.vt == VT_DISPATCH) ? vf.pdispVal : nullptr;
            BSTR bev = tt_alloc_bstr(ev);
            if (!bev) return E_OUTOFMEMORY;
            tt::UnwindUndo bev_u(bev, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = elem2_.detachEvent(bev, fn);
            bev_u.end();
            tt_SysFreeString(bev);
            return hr;
        }
        if (id == 52 /* fireEvent */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            std::u16string ev;
            if (!variant_to_u16(args[sdp.cArgs - 1], ev)) return E_INVALIDARG;
            VARIANT *ev_obj = (sdp.cArgs >= 2) ? &args[sdp.cArgs - 2] : nullptr;
            BSTR bev = tt_alloc_bstr(ev);
            if (!bev) return E_OUTOFMEMORY;
            tt::UnwindUndo bev_u(bev, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = elem3_.fireEvent(bev, ev_obj, &ok);
            bev_u.end();
            tt_SysFreeString(bev);
            if (hr >= 0 && res) {
                VARIANT out_v{}; tt_VariantInit(&out_v); out_v.vt = VT_BOOL; out_v.boolVal = ok;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) return E_POINTER;
            }
            return hr;
        }
        if (id == 53 /* addEventListener */ || id == 54 /* removeEventListener */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 2, &sdp, args)) return E_INVALIDARG;
            std::u16string ev;
            if (!variant_to_u16(args[sdp.cArgs - 1], ev)) return E_INVALIDARG;
            VARIANT vf;
            if (!dom_unwrap_byref(args[sdp.cArgs - 2], &vf)) return E_INVALIDARG;
            IDispatch *fn = (vf.vt == VT_DISPATCH) ? vf.pdispVal : nullptr;
            VARIANT_BOOL cap = VARIANT_FALSE;
            if (sdp.cArgs >= 3) {
                VARIANT vc;
                if (!dom_unwrap_byref(args[sdp.cArgs - 3], &vc)) return E_INVALIDARG;
                if ((vc.vt == VT_BOOL && vc.boolVal != VARIANT_FALSE) ||
                    (vc.vt == VT_I4 && vc.lVal != 0) || (vc.vt == VT_I2 && vc.iVal != 0))
                    cap = VARIANT_TRUE;
            }
            BSTR bev = tt_alloc_bstr(ev);
            if (!bev) return E_OUTOFMEMORY;
            tt::UnwindUndo bev_u(bev, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = (id == 53) ? event_target_.addEventListener(bev, fn, cap)
                                    : event_target_.removeEventListener(bev, fn, cap);
            bev_u.end();
            tt_SysFreeString(bev);
            return hr;
        }
        if (id == 55 /* dispatchEvent */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            VARIANT ve;
            if (!dom_unwrap_byref(args[sdp.cArgs - 1], &ve)) return E_INVALIDARG;
            void *evt = (ve.vt == VT_DISPATCH) ? static_cast<void *>(ve.pdispVal)
                      : ((ve.vt == VT_UNKNOWN) ? static_cast<void *>(ve.punkVal) : nullptr);
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = event_target_.dispatchEvent(evt, &ok);
            if (hr >= 0 && res) {
                VARIANT out_v{}; tt_VariantInit(&out_v); out_v.vt = VT_BOOL; out_v.boolVal = ok;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) return E_POINTER;
            }
            return hr;
        }
        if (id == 70 /* focus */) return elem2_.focus();
        if (id == 71 /* blur */)  return elem2_.blur();
        if (id == 72 /* contains */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            VARIANT vc;
            if (!dom_unwrap_byref(args[sdp.cArgs - 1], &vc)) return E_INVALIDARG;
            tt::IUnknown *u = (vc.vt == VT_DISPATCH) ? static_cast<tt::IUnknown *>(vc.pdispVal)
                            : ((vc.vt == VT_UNKNOWN) ? vc.punkVal : nullptr);
            IHTMLElement_d *ch = nullptr;
            if (u && tt_probe_com_iface(u, 3, true)) {
                GUID g = IID_IHTMLElement_d;
                HRESULT qhr = E_NOINTERFACE;
                { tt::AppCall app; qhr = u->QueryInterface(g, reinterpret_cast<void **>(&ch)); }
                if (qhr < 0) ch = nullptr;
            }
            tt::UnwindUndo ch_u(ch, [](void *p) { if (p) tt::com_release_safe(static_cast<IHTMLElement_d *>(p)); });
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = elem_.contains(ch, &ok);
            ch_u.end();
            if (ch) tt::com_release_safe(ch);
            if (hr >= 0 && res) {
                VARIANT out_v{}; tt_VariantInit(&out_v); out_v.vt = VT_BOOL; out_v.boolVal = ok;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) return E_POINTER;
            }
            return hr;
        }
        if (id == 73 /* getElementsByTagName */) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(dp, 1, &sdp, args)) return E_INVALIDARG;
            std::u16string tag;
            if (!variant_to_u16(args[sdp.cArgs - 1], tag)) return E_INVALIDARG;
            BSTR bt = tt_alloc_bstr(tag);
            if (!bt) return E_OUTOFMEMORY;
            IHTMLElementCollection_d *coll = nullptr;
            HRESULT hr = elem2_.getElementsByTagName(bt, &coll);
            tt_SysFreeString(bt);
            if (hr >= 0 && res) {
                if (coll) { res->vt = VT_DISPATCH; res->pdispVal = coll; }
                else res->vt = VT_NULL;
            } else if (coll) coll->Release();
            return hr;
        }
        if (id == 74 /* getBoundingClientRect */) {
            IHTMLRect_d *rc = nullptr;
            HRESULT hr = elem2_.getBoundingClientRect(&rc);
            if (hr >= 0 && res) {
                if (rc) { res->vt = VT_DISPATCH; res->pdispVal = rc; }
                else res->vt = VT_NULL;
            } else if (rc) rc->Release();
            return hr;
        }
        if (id == 75 /* hasChildNodes */) {
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = hasChildNodes(&ok);
            if (hr >= 0 && res) { res->vt = VT_BOOL; res->boolVal = ok; }
            return hr;
        }
        if (id == 76 /* scrollIntoView */) {
            VARIANT v{};
            tt_VariantInit(&v);
            return elem_.scrollIntoView(v);
        }
    }

    if (is_get && res) {
        if (id == 0 /* DISPID_VALUE */) {
            std::u16string val = u"[object]";
            if (type_ == DOM_NODE_ELEMENT && name_ == u"A") {
                std::u16string href;
                bool has_href = false;
                { DomTreeLock _tlk(this); has_href = get_attr_locked(u"href", href); }
                if (has_href) val = tt_mshtml_parse_url(href).href;
                else val.clear();
            }
            BSTR b = nullptr;
            HRESULT hr = mshtml_alloc_bstr(val, &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        BSTR b = nullptr;
        HRESULT hr = kDispEMember;
        switch (id) {
        case 1:  hr = elem_.get_innerHTML(&b); break;
        case 2:  hr = elem_.get_innerText(&b); break;
        case 3:  hr = elem_.get_outerHTML(&b); break;
        case 4:  hr = elem_.get_outerText(&b); break;
        case 5:  hr = elem_.get_tagName(&b); break;
        case 6:  hr = elem_.get_id(&b); break;
        case 7:  hr = elem_.get_className(&b); break;
        case 8:  hr = elem_.get_title(&b); break;
        case 9:  hr = get_nodeName(&b); break;
        case 10: res->vt = VT_I4; res->lVal = (LONG)type_; return S_OK;
        case 11: return get_nodeValue(res);
        case 12: { IHTMLDOMNode_d *n = nullptr; hr = get_parentNode(&n); if (hr >= 0) { if (n) { res->vt = VT_DISPATCH; res->pdispVal = n; } else res->vt = VT_NULL; } return hr; }
        case 13: { IHTMLElement_d *e = nullptr; hr = elem_.get_parentElement(&e); if (hr >= 0) { if (e) { res->vt = VT_DISPATCH; res->pdispVal = e; } else res->vt = VT_NULL; } return hr; }
        case 14: { IHTMLDOMNode_d *n = nullptr; hr = get_firstChild(&n); if (hr >= 0) { if (n) { res->vt = VT_DISPATCH; res->pdispVal = n; } else res->vt = VT_NULL; } return hr; }
        case 15: { IHTMLDOMNode_d *n = nullptr; hr = get_lastChild(&n); if (hr >= 0) { if (n) { res->vt = VT_DISPATCH; res->pdispVal = n; } else res->vt = VT_NULL; } return hr; }
        case 16: { IHTMLDOMNode_d *n = nullptr; hr = get_previousSibling(&n); if (hr >= 0) { if (n) { res->vt = VT_DISPATCH; res->pdispVal = n; } else res->vt = VT_NULL; } return hr; }
        case 17: { IHTMLDOMNode_d *n = nullptr; hr = get_nextSibling(&n); if (hr >= 0) { if (n) { res->vt = VT_DISPATCH; res->pdispVal = n; } else res->vt = VT_NULL; } return hr; }
        case 18: { IDispatch *d = nullptr; hr = get_childNodes(&d); if (hr >= 0) { res->vt = VT_DISPATCH; res->pdispVal = d; } return hr; }
        case 19: { IDispatch *d = nullptr; hr = get_attributes(&d); if (hr >= 0) { if (d) { res->vt = VT_DISPATCH; res->pdispVal = d; } else res->vt = VT_NULL; } return hr; }
        case 20:
        case 21: { IDispatch *d = nullptr; hr = get_owner_doc_disp(&d); if (hr >= 0) { if (d) { res->vt = VT_DISPATCH; res->pdispVal = d; } else res->vt = VT_NULL; } return hr; }
        case 22: { IDispatch *d = nullptr; hr = elem_.get_children(&d); if (hr >= 0) { res->vt = VT_DISPATCH; res->pdispVal = d; } return hr; }
        case 23: { IDispatch *d = nullptr; hr = elem_.get_all(&d); if (hr >= 0) { res->vt = VT_DISPATCH; res->pdispVal = d; } return hr; }
        case 24: hr = text_.get_data(&b); break;
        case 25: { LONG l = 0; hr = text_.get_length(&l); if (hr >= 0) { res->vt = VT_I4; res->lVal = l; } return hr; }
        case 26: return node3_.get_textContent(res);
        case 27: hr = unique_name_.get_uniqueID(&b); break;
        case 28: hr = elem2_.get_dir(&b); break;
        case 29: hr = elem_.get_lang(&b); break;
        case 30: hr = get_attr_bstr_opt(u"href", &b, false); break;
        case 31: hr = get_attr_bstr_opt(u"src", &b, false); break;
        case 32: hr = get_attr_bstr_opt(u"value", &b, false); break;
        case 33: hr = get_attr_bstr_opt(u"name", &b, false); break;
        case 34: hr = get_attr_bstr_opt(u"type", &b, false); break;
        case 35: { void *st = nullptr; hr = elem_.get_style(&st); if (hr >= 0 && st) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(st); } return hr; }
        case 36: hr = get_attr_bstr_opt(u"classid", &b, false); break;
        case 37: {
            std::shared_ptr<IActiveXObjectHost> ax;
            { DomTreeLock _tlk(this); ax = ax_host_; }
            if (ax) {
                auto *axh = new (std::nothrow) std::shared_ptr<IActiveXObjectHost>(std::move(ax));
                if (!axh) return E_OUTOFMEMORY;
                tt::UnwindUndo ax_u(axh, dom_drop_sp_box<IActiveXObjectHost>);
                IDispatch *d = nullptr;
                hr = (*axh)->get_object(&d);
                ax_u.end();
                dom_drop_sp_box<IActiveXObjectHost>(axh);
                if (hr >= 0 && d) { res->vt = VT_DISPATCH; res->pdispVal = d; }
                return hr;
            }
            return kDispEMember;
        }
        case 39: hr = elem_get_inner_text(&b); break;
        case 40: hr = get_attr_bstr_opt(u"language", &b, false); break;
        case 60: { /* firstElementChild */
            DomNode *f = nullptr;
            {
                DomTreeLock _tlk(this);
                for (DomNode *ch : children_) if (ch->type_ == DOM_NODE_ELEMENT) { f = ch; f->add_ref(); break; }
            }
            if (f) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(f); } else res->vt = VT_NULL;
            return S_OK;
        }
        case 61: { /* lastElementChild */
            DomNode *f = nullptr;
            {
                DomTreeLock _tlk(this);
                for (auto it = children_.rbegin(); it != children_.rend(); ++it)
                    if ((*it)->type_ == DOM_NODE_ELEMENT) { f = *it; f->add_ref(); break; }
            }
            if (f) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(f); } else res->vt = VT_NULL;
            return S_OK;
        }
        case 62: { /* previousElementSibling */
            DomNode *f = nullptr;
            {
                DomTreeLock _tlk(this);
                if (parent_) {
                    auto &sibs = parent_->children_;
                    auto it = std::find(sibs.begin(), sibs.end(), this);
                    if (it != sibs.end()) {
                        while (it != sibs.begin()) {
                            --it;
                            if ((*it)->type_ == DOM_NODE_ELEMENT) { f = *it; f->add_ref(); break; }
                        }
                    }
                }
            }
            if (f) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(f); } else res->vt = VT_NULL;
            return S_OK;
        }
        case 63: { /* nextElementSibling */
            DomNode *f = nullptr;
            {
                DomTreeLock _tlk(this);
                if (parent_) {
                    auto &sibs = parent_->children_;
                    auto it = std::find(sibs.begin(), sibs.end(), this);
                    if (it != sibs.end()) {
                        for (++it; it != sibs.end(); ++it)
                            if ((*it)->type_ == DOM_NODE_ELEMENT) { f = *it; f->add_ref(); break; }
                    }
                }
            }
            if (f) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(f); } else res->vt = VT_NULL;
            return S_OK;
        }
        case 64: { /* childElementCount */
            LONG cnt = 0;
            {
                DomTreeLock _tlk(this);
                for (DomNode *ch : children_) if (ch->type_ == DOM_NODE_ELEMENT) cnt++;
            }
            res->vt = VT_I4; res->lVal = cnt;
            return S_OK;
        }
        case 80: { LONG v = 0; hr = elem_.get_offsetLeft(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 81: { LONG v = 0; hr = elem_.get_offsetTop(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 82: { LONG v = 0; hr = elem_.get_offsetWidth(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 83: { LONG v = 0; hr = elem_.get_offsetHeight(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 84: { IHTMLElement_d *e = nullptr; hr = elem_.get_offsetParent(&e); if (hr >= 0) { if (e) { res->vt = VT_DISPATCH; res->pdispVal = e; } else res->vt = VT_NULL; } return hr; }
        case 85: { LONG v = 0; hr = elem2_.get_clientLeft(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 86: { LONG v = 0; hr = elem2_.get_clientTop(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 87: { LONG v = 0; hr = elem2_.get_clientWidth(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 88: { LONG v = 0; hr = elem2_.get_clientHeight(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 89: { LONG v = 0; hr = elem2_.get_scrollLeft(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 90: { LONG v = 0; hr = elem2_.get_scrollTop(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 91: { LONG v = 0; hr = elem2_.get_scrollWidth(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 92: { LONG v = 0; hr = elem2_.get_scrollHeight(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        case 93: { short v = 0; hr = elem2_.get_tabIndex(&v); if (hr >= 0) { res->vt = VT_I2; res->iVal = v; } return hr; }
        case 94: { VARIANT_BOOL v = VARIANT_FALSE; hr = elem3_.get_disabled(&v); if (hr >= 0) { res->vt = VT_BOOL; res->boolVal = v; } return hr; }
        case 95: return elem2_.get_readyState(res);
        case 96: { void *st = nullptr; hr = elem2_.get_currentStyle(&st); if (hr >= 0 && st) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(st); } return hr; }
        case 97: { void *st = nullptr; hr = elem2_.get_runtimeStyle(&st); if (hr >= 0 && st) { res->vt = VT_DISPATCH; res->pdispVal = static_cast<IDispatch *>(st); } return hr; }
        case 98: { LONG v = 0; hr = elem_.get_sourceIndex(&v); if (hr >= 0) { res->vt = VT_I4; res->lVal = v; } return hr; }
        default: break;
        }
        if (hr != kDispEMember) {
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
    }
    VARIANT put_arg0{};
    if (is_put && peek_first_disp_arg(dp, &put_arg0)) {
        std::u16string s;
        if (id >= 1 && id <= 40) {
            if (!variant_to_u16(put_arg0, s)) return kDispEType;
            BSTR b = tt_alloc_bstr(s);
            if (!b) return E_OUTOFMEMORY;
            tt::UnwindUndo b_u(b, [](void *p) { if (p && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = kDispEMember;
            switch (id) {
            case 1:  hr = elem_.put_innerHTML(b); break;
            case 2:  hr = elem_.put_innerText(b); break;
            case 3:  hr = elem_.put_outerHTML(b); break;
            case 4:  hr = elem_.put_outerText(b); break;
            case 6:  hr = elem_.put_id(b); break;
            case 7:  hr = elem_.put_className(b); break;
            case 8:  hr = elem_.put_title(b); break;
            case 11: hr = put_nodeValue(put_arg0); break;
            case 24: hr = text_.put_data(b); break;
            case 26: hr = node3_.put_textContent(put_arg0); break;
            case 28: hr = elem2_.put_dir(b); break;
            case 29: hr = elem_.put_lang(b); break;
            case 30: hr = set_attr_bstr(u"href", b); break;
            case 31: hr = set_attr_bstr(u"src", b); break;
            case 32: hr = set_attr_bstr(u"value", b); break;
            case 33: hr = set_attr_bstr(u"name", b); break;
            case 34: hr = set_attr_bstr(u"type", b); break;
            case 36: hr = set_attr_bstr(u"classid", b); if (hr >= 0 && name_ == u"OBJECT") ensure_object_activex(true); break;
            case 39: hr = elem_put_inner_text(b); break;
            case 40: hr = set_attr_bstr(u"language", b); break;
            default: break;
            }
            b_u.end();
            tt_SysFreeString(b);
            if (hr != kDispEMember) return hr;
        }
        if (id == 89 || id == 90) {
            VARIANT v;
            if (!dom_unwrap_byref(put_arg0, &v)) return E_INVALIDARG;
            LONG lv = 0;
            if (v.vt == VT_I4) lv = v.lVal;
            else if (v.vt == VT_I2) lv = v.iVal;
            else if (v.vt == VT_UI4) lv = (LONG)v.ulVal;
            else if (v.vt == VT_INT) lv = v.intVal;
            else if (v.vt == VT_R8) lv = (LONG)v.dblVal;
            else if (v.vt == VT_R4) lv = (LONG)v.fltVal;
            return (id == 89) ? elem2_.put_scrollLeft(lv) : elem2_.put_scrollTop(lv);
        }
        if (id == 93) {
            VARIANT v;
            if (!dom_unwrap_byref(put_arg0, &v)) return E_INVALIDARG;
            short sv = 0;
            if (v.vt == VT_I2) sv = v.iVal;
            else if (v.vt == VT_I4) sv = (short)v.lVal;
            else if (v.vt == VT_UI2) sv = (short)v.uiVal;
            else if (v.vt == VT_R8) sv = (short)v.dblVal;
            return elem2_.put_tabIndex(sv);
        }
        if (id == 94) {
            VARIANT v;
            if (!dom_unwrap_byref(put_arg0, &v)) return E_INVALIDARG;
            bool dis = (v.vt == VT_BOOL && v.boolVal != VARIANT_FALSE) ||
                       (v.vt == VT_I4 && v.lVal != 0) || (v.vt == VT_I2 && v.iVal != 0);
            return elem3_.put_disabled(dis ? VARIANT_TRUE : VARIANT_FALSE);
        }
    }
    return kDispEMember;
}

HRESULT WINAPI DomNode::DispExSub::GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid)
{
    if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
    *pid = -1;
    std::u16string nm;
    if (!bstrName || !read_bstr_d(bstrName, nm))
        return kDispEUnknown;
    WCHAR *w = bstrName;
    static const GUID kNull = {};
    HRESULT hr = n_->GetIDsOfNames(kNull, &w, 1, 0, pid);
    if (hr >= 0) return S_OK;
    if (grfdex & 0x2 /* fdexNameEnsure */) {
        DISPID eid = -1;
        bool oom = false;
        DomTreeLock _tlk(n_);
        auto it = n_->expandos_.find(nm);
        if (it != n_->expandos_.end()) {
            it->second.live = true;
            eid = kNodeExpandoBase + (DISPID)it->second.idx;
        } else {
            size_t idx = n_->expando_order_.size();
            if (idx >= (size_t)(kAxDispidBase - kNodeExpandoBase)) {
                oom = true;
            } else {
                std::u16string key_vec;
                if (!tt::try_str_reserve(key_vec, nm.size()) ||
                    !tt::try_vec_grow(n_->expando_order_, idx + 1)) {
                    oom = true;
                } else {
                    key_vec.assign(nm);
                    if (!tt::try_hash_insert_probe(n_->expandos_)) {
                        oom = true;
                    } else {
                        n_->expandos_.emplace(std::move(nm), DomNode::ExpandoEntry{ nullptr, idx, true });
                        n_->expando_order_.push_back(std::move(key_vec));
                        eid = kNodeExpandoBase + (DISPID)idx;
                    }
                }
            }
        }
        _tlk.unlock();
        if (oom) return E_OUTOFMEMORY;
        *pid = eid;
        return S_OK;
    }
    return kDispEUnknown;
}

HRESULT WINAPI DomNode::DispExSub::InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                            VARIANT *pvarRes, EXCEPINFO *pei, void *pspCaller)
{
    if (pvarRes && !tt_mem_writable(pvarRes, sizeof(VARIANT))) return E_POINTER;
    /* Forward remapped ActiveX DISPIDs with full pei/pspCaller */
    if (id >= kAxDispidBase && id <= kAxDispidMax) {
        std::shared_ptr<IActiveXObjectHost> ax;
        { DomTreeLock _tlk(n_); ax = n_->ax_host_; }
        if (!ax) return kDispEMember;
        auto *axh = new (std::nothrow) std::shared_ptr<IActiveXObjectHost>(std::move(ax));
        if (!axh) return E_OUTOFMEMORY;
        tt::UnwindUndo ax_u(axh, dom_drop_sp_box<IActiveXObjectHost>);
        HRESULT hr = (*axh)->forward_invoke(id, lcid, wFlags, pdp, pvarRes, pei, pspCaller);
        ax_u.end();
        dom_drop_sp_box<IActiveXObjectHost>(axh);
        return hr;
    }
    static const GUID kNull = {};
    return n_->Invoke(id, kNull, lcid, wFlags, pdp, pvarRes, pei, nullptr);
}

HRESULT WINAPI DomNode::DispExSub::DeleteMemberByName(BSTR bstrName, DWORD)
{
    std::u16string nm;
    if (!bstrName || !read_bstr_d(bstrName, nm))
        return S_OK;
    std::shared_ptr<VariantBox> old;
    DomTreeLock _tlk(n_);
    auto it = n_->expandos_.find(nm);
    if (it != n_->expandos_.end() && it->second.live) {
        old = std::move(it->second.val);
        it->second.live = false;
    }
    _tlk.unlock();
    return S_OK;
}

HRESULT WINAPI DomNode::DispExSub::DeleteMemberByDispID(DISPID id)
{
    if (id < kNodeExpandoBase) return S_OK;
    size_t idx = (size_t)(id - kNodeExpandoBase);
    std::shared_ptr<VariantBox> old;
    DomTreeLock _tlk(n_);
    if (idx < n_->expando_order_.size()) {
        auto it = n_->expandos_.find(n_->expando_order_[idx]);
        if (it != n_->expandos_.end() && it->second.live) {
            old = std::move(it->second.val);
            it->second.live = false;
        }
    }
    _tlk.unlock();
    return S_OK;
}

HRESULT WINAPI DomNode::DispExSub::GetMemberName(DISPID id, BSTR *pbstrName)
{
    if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
    *pbstrName = nullptr;
    if (id >= kNodeExpandoBase && id < kAxDispidBase) {
        size_t idx = (size_t)(id - kNodeExpandoBase);
        DomTreeLock _tlk(n_);
        std::u16string nm;
        bool ok = (idx < n_->expando_order_.size());
        if (ok) nm = n_->expando_order_[idx];
        _tlk.unlock();
        return ok ? mshtml_alloc_bstr(nm, pbstrName) : kDispEMember;
    }
    return kDispEMember;
}

HRESULT WINAPI DomNode::DispExSub::GetNextDispID(DWORD, DISPID id, DISPID *pid)
{
    if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
    *pid = -1;
    DISPID next_id = -1;
    DomTreeLock _tlk(n_);
    size_t start = (id == -1) ? 0 : (id >= kNodeExpandoBase ? (size_t)(id - kNodeExpandoBase) + 1 : 0);
    for (size_t i = start; i < n_->expando_order_.size(); i++) {
        auto it = n_->expandos_.find(n_->expando_order_[i]);
        if (it != n_->expandos_.end() && it->second.live) {
            next_id = kNodeExpandoBase + (DISPID)i;
            break;
        }
    }
    _tlk.unlock();
    if (next_id != -1) { *pid = next_id; return S_OK; }
    return S_FALSE;
}

/* ================================================================== Live Collections & Enumerator */

class DomEnumVariant final : public IEnumVARIANT_d {
    LONG refs_ = 1;
    std::vector<IDispatch *> items_; /* AddRef'd snapshots */
    size_t pos_ = 0;

    ~DomEnumVariant()
    {
        for (IDispatch *d : items_) if (d) d->Release();
    }
public:
    explicit DomEnumVariant(std::vector<IDispatch *> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IEnumVARIANT_d) { AddRef(); *ppv = static_cast<IEnumVARIANT_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(DomEnumVariant *p) { delete p; }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *fetched) override
    {
        if (fetched) { if (!tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER; *fetched = 0; }
        if (celt == 0) return S_OK;
        if (!rgVar || !tt_probe_write_array(rgVar, celt, sizeof(VARIANT))) return E_POINTER;
        ULONG n = 0;
        while (n < celt && pos_ < items_.size()) {
            tt_VariantInit(&rgVar[n]);
            rgVar[n].vt = VT_DISPATCH;
            rgVar[n].pdispVal = items_[pos_];
            if (items_[pos_]) items_[pos_]->AddRef();
            pos_++;
            n++;
        }
        if (fetched) *fetched = n;
        return (n == celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = (pos_ < items_.size()) ? (items_.size() - pos_) : 0;
        if (celt <= rem) { pos_ += celt; return S_OK; }
        pos_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_d **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        std::vector<IDispatch *> copy = items_;
        for (IDispatch *d : copy) if (d) d->AddRef();
        auto *e = new (std::nothrow) DomEnumVariant(std::move(copy), pos_);
        if (!e) { for (IDispatch *d : copy) if (d) d->Release(); return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }
};

template<typename Owner>
struct SimpleDispExSub final : IDispatchEx_d {
    Owner *o_;
    explicit SimpleDispExSub(Owner *o) : o_(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
    ULONG WINAPI AddRef() override { return o_->AddRef(); }
    ULONG WINAPI Release() override { return o_->Release(); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, nm, c, l, d); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
    HRESULT WINAPI GetDispID(BSTR nm, DWORD, DISPID *pid) override { if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER; *pid = -1; WCHAR *w = nm; static const GUID kN = {}; return nm ? o_->GetIDsOfNames(kN, &w, 1, 0, pid) : kDispEUnknown; }
    HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, void *) override { static const GUID kN = {}; return o_->Invoke(id, kN, l, f, dp, vr, ei, nullptr); }
    HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
    HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
    HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 0; return S_OK; }
    HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER; *p = nullptr; return kDispEMember; }
    HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (!p || !tt_mem_writable(p, sizeof(DISPID))) return E_POINTER; *p = -1; return S_FALSE; }
    HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
};

class DomChildrenCollection final : public IHTMLDOMChildrenCollection_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    DomNode *parent_; /* AddRef'd */
    SimpleDispExSub<DomChildrenCollection> dispex_;
    ~DomChildrenCollection() { if (parent_) parent_->Release(); }
public:
    DomChildrenCollection(std::shared_ptr<DomTree> tree, DomNode *parent)
        : tree_(std::move(tree)), parent_(parent), dispex_(this)
    {
        if (parent_) parent_->AddRef();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLDOMChildrenCollection_d) {
            AddRef(); *ppv = static_cast<IHTMLDOMChildrenCollection_d *>(this); return S_OK;
        }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(DomChildrenCollection *p) { delete p; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispDOMChildrenColl_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)c, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) || !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < c; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_peek_copy(&name0, &names[0], sizeof(name0))) return E_POINTER;
        std::u16string nm;
        bool oom = false;
        if (!name0 || !tt_peek_guest_wstr(name0, nm, false, &oom))
            return oom ? E_OUTOFMEMORY : kDispEUnknown;
        if (eq_ci_u16(nm, u"length")) { DISPID did = 1500; return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        if (eq_ci_u16(nm, u"item"))   { DISPID did = 0;    return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        /* Numeric index lookup for IDispatchEx */
        if (!nm.empty() && nm.size() <= 9) {
            bool all_dig = true;
            LONG idx = 0;
            for (char16_t ch : nm) {
                if (ch < u'0' || ch > u'9') { all_dig = false; break; }
                idx = idx * 10 + (LONG)(ch - u'0');
            }
            if (all_dig) {
                LONG len = 0; get_length(&len);
                if (idx >= 0 && idx < len) {
                    DISPID did = 0x100000 + idx;
                    return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER;
                }
            }
        }
        return kDispEUnknown;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id >= 0x100000 && (flags & 2)) {
            IDispatch *it = nullptr;
            HRESULT hr = item(id - 0x100000, &it);
            if (hr >= 0 && res) { if (it) { res->vt = VT_DISPATCH; res->pdispVal = it; } else res->vt = VT_NULL; }
            else if (it) it->Release();
            return hr;
        }
        if (id == 1500 && (flags & 2) && res) {
            LONG len = 0; get_length(&len);
            res->vt = VT_I4; res->lVal = len; return S_OK;
        }
        DISPPARAMS ldp{};
        bool has_dp = false;
        if (dp) {
            if (!tt_probe_peek_copy(&ldp, dp, sizeof(ldp))) return E_POINTER;
            has_dp = true;
        }
        if (id == 0 && (flags & 2) && (!has_dp || ldp.cArgs == 0) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        if (id == 0 && has_dp && ldp.cArgs >= 1) {
            VARIANT arg0{};
            if (!ldp.rgvarg || !tt_probe_peek_copy(&arg0, ldp.rgvarg, sizeof(VARIANT))) return E_POINTER;
            LONG idx = -1;
            if (!variant_to_long(arg0, idx)) return kDispEType;
            IDispatch *it = nullptr;
            HRESULT hr = item(idx, &it);
            if (hr >= 0 && res) { if (it) { res->vt = VT_DISPATCH; res->pdispVal = it; } else res->vt = VT_NULL; }
            else if (it) it->Release();
            return hr;
        }
        return kDispEMember;
    }
    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        DomTreeLock _tlk(parent_);
        LONG n = parent_ ? (LONG)parent_->children_.size() : 0;
        _tlk.unlock();
        *p = n;
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::vector<IDispatch *> snap;
        DomTreeLock _tlk(parent_);
        if (parent_) {
            if (!tt::try_vec_grow(snap, parent_->children_.size())) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            for (DomNode *ch : parent_->children_) { ch->add_ref(); snap.push_back(ch); }
        }
        _tlk.unlock();
        auto *e = new (std::nothrow) DomEnumVariant(std::move(snap));
        if (!e) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
        *p = e;
        return S_OK;
    }
    HRESULT WINAPI item(LONG index, IDispatch **ppItem) override
    {
        if (!ppItem || !tt_mem_writable(ppItem, sizeof(void *))) return E_POINTER;
        *ppItem = nullptr;
        if (index < 0) return E_INVALIDARG;
        DomNode *ch = nullptr;
        DomTreeLock _tlk(parent_);
        if (parent_ && (size_t)index < parent_->children_.size()) {
            ch = parent_->children_[(size_t)index];
            ch->add_ref();
        }
        _tlk.unlock();
        if (!ch) return E_INVALIDARG;
        if (!dom_poke(ppItem, static_cast<IDispatch *>(ch))) { ch->Release(); return E_POINTER; }
        return S_OK;
    }
};

static HRESULT create_children_collection(const std::shared_ptr<DomTree> &tree, DomNode *parent, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    auto *c = new (std::nothrow) DomChildrenCollection(tree, parent);
    if (!c) return E_OUTOFMEMORY;
    *ppv = c;
    return S_OK;
}

/* Match helpers for CSS class token list (pre-split once on DomElemCollection) */
static bool try_u16_assign(std::u16string &dst, const char16_t *p, size_t n)
{
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(p, n);
    return true;
}

static bool split_ws_tokens_try(const std::u16string &s, std::vector<std::u16string> &out)
{
    out.clear();
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && is_html_space(s[i])) i++;
        size_t st = i;
        while (i < s.size() && !is_html_space(s[i])) i++;
        if (i > st) {
            std::u16string tok;
            if (!try_u16_assign(tok, s.data() + st, i - st) || !tt::try_vec_grow(out, out.size() + 1))
                return false;
            out.push_back(std::move(tok));
        }
    }
    return true;
}

static bool class_attr_contains_token(const std::u16string &el_cls, const std::u16string &tok)
{
    if (tok.empty() || el_cls.empty()) return false;
    size_t i = 0;
    while (i < el_cls.size()) {
        while (i < el_cls.size() && is_html_space(el_cls[i])) i++;
        size_t st = i;
        while (i < el_cls.size() && !is_html_space(el_cls[i])) i++;
        if (i - st == tok.size() && el_cls.compare(st, tok.size(), tok) == 0) return true;
    }
    return false;
}

static bool element_has_class_tokens_locked(DomNode *el, const std::vector<std::u16string> &want)
{
    if (want.empty()) return false;
    DomAttr *a = el->find_attr_locked(u"class");
    if (!a || a->value_locked().empty()) return false;
    const std::u16string &el_cls = a->value_locked();
    for (const auto &w : want) {
        if (!class_attr_contains_token(el_cls, w)) return false;
    }
    return true;
}

static bool parse_simple_selector_list_try(const std::u16string &sel_raw, std::vector<ParsedSimpleSelector> &out)
{
    out.clear();
    size_t raw_b = 0, raw_e = sel_raw.size();
    while (raw_b < raw_e && is_html_space(sel_raw[raw_b])) raw_b++;
    while (raw_e > raw_b && is_html_space(sel_raw[raw_e - 1])) raw_e--;
    if (raw_b == raw_e) return true;
    size_t pos = raw_b;
    while (pos <= raw_e) {
        size_t comma = sel_raw.find(u',', pos);
        size_t end = (comma == std::u16string::npos || comma > raw_e) ? raw_e : comma;
        size_t pb = pos, pe = end;
        while (pb < pe && is_html_space(sel_raw[pb])) pb++;
        while (pe > pb && is_html_space(sel_raw[pe - 1])) pe--;
        if (pb < pe) {
            ParsedSimpleSelector ps;
            bool ok = true;
            size_t i = pb;
            if (sel_raw[i] == u'*') {
                i++;
            } else if (sel_raw[i] != u'#' && sel_raw[i] != u'.' && sel_raw[i] != u'[') {
                size_t st = i;
                while (i < pe && sel_raw[i] != u'#' && sel_raw[i] != u'.' && sel_raw[i] != u'[' && !is_html_space(sel_raw[i])) i++;
                ps.has_tag = true;
                if (!try_u16_assign(ps.tag_upper, sel_raw.data() + st, i - st)) return false;
                for (char16_t &ch : ps.tag_upper) if (ch >= u'a' && ch <= u'z') ch = (char16_t)(ch - 32);
            }
            while (ok && i < pe) {
                if (sel_raw[i] == u'#') {
                    size_t st = ++i;
                    while (i < pe && sel_raw[i] != u'#' && sel_raw[i] != u'.' && sel_raw[i] != u'[' && !is_html_space(sel_raw[i])) i++;
                    std::u16string id_s;
                    if (!try_u16_assign(id_s, sel_raw.data() + st, i - st) || !tt::try_vec_grow(ps.ids, ps.ids.size() + 1)) return false;
                    ps.ids.push_back(std::move(id_s));
                } else if (sel_raw[i] == u'.') {
                    size_t st = ++i;
                    while (i < pe && sel_raw[i] != u'#' && sel_raw[i] != u'.' && sel_raw[i] != u'[' && !is_html_space(sel_raw[i])) i++;
                    if (i == st) { ok = false; break; }
                    std::u16string cls_s;
                    if (!try_u16_assign(cls_s, sel_raw.data() + st, i - st) || !tt::try_vec_grow(ps.classes, ps.classes.size() + 1)) return false;
                    ps.classes.push_back(std::move(cls_s));
                } else if (sel_raw[i] == u'[') {
                    size_t rb = sel_raw.find(u']', i + 1);
                    if (rb == std::u16string::npos || rb >= pe) { ok = false; break; }
                    size_t ib = i + 1, ie = rb;
                    size_t eq = sel_raw.find(u'=', ib);
                    ParsedAttrCheck ac;
                    if (eq == std::u16string::npos || eq >= ie) {
                        while (ib < ie && is_html_space(sel_raw[ib])) ib++;
                        while (ie > ib && is_html_space(sel_raw[ie - 1])) ie--;
                        if (!try_u16_assign(ac.name, sel_raw.data() + ib, ie - ib)) return false;
                    } else {
                        size_t nb = ib, ne = eq;
                        while (nb < ne && is_html_space(sel_raw[nb])) nb++;
                        while (ne > nb && is_html_space(sel_raw[ne - 1])) ne--;
                        if (!try_u16_assign(ac.name, sel_raw.data() + nb, ne - nb)) return false;
                        ac.has_val = true;
                        size_t vb = eq + 1, ve = ie;
                        while (vb < ve && is_html_space(sel_raw[vb])) vb++;
                        while (ve > vb && is_html_space(sel_raw[ve - 1])) ve--;
                        if (ve - vb >= 2 &&
                            ((sel_raw[vb] == u'"' && sel_raw[ve - 1] == u'"') ||
                             (sel_raw[vb] == u'\'' && sel_raw[ve - 1] == u'\''))) {
                            vb++; ve--;
                        }
                        if (!try_u16_assign(ac.val, sel_raw.data() + vb, ve - vb)) return false;
                    }
                    if (!tt::try_vec_grow(ps.attrs, ps.attrs.size() + 1)) return false;
                    ps.attrs.push_back(std::move(ac));
                    i = rb + 1;
                } else {
                    ok = false; break;
                }
            }
            if (ok) {
                if (!tt::try_vec_grow(out, out.size() + 1)) return false;
                out.push_back(std::move(ps));
            }
        }
        if (comma == std::u16string::npos || comma >= raw_e) break;
        pos = comma + 1;
    }
    return true;
}

static std::vector<ParsedSimpleSelector> parse_simple_selector_list(const std::u16string &sel_raw)
{
    std::vector<ParsedSimpleSelector> out;
    if (!parse_simple_selector_list_try(sel_raw, out)) out.clear();
    return out;
}

static bool element_matches_parsed_selector_locked(DomNode *el, const std::vector<ParsedSimpleSelector> &clauses)
{
    if (!el || el->type_ != DOM_NODE_ELEMENT || clauses.empty()) return false;
    const std::u16string *idv = nullptr, *clsv = nullptr;
    bool id_loaded = false, cls_loaded = false;
    for (const auto &c : clauses) {
        if (c.has_tag && c.tag_upper != el->name_) continue;
        bool ok = true;
        if (!c.ids.empty()) {
            if (!id_loaded) {
                DomAttr *a = el->find_attr_locked(u"id");
                idv = a ? &a->value_locked() : nullptr;
                id_loaded = true;
            }
            for (const auto &want_id : c.ids) {
                if (!idv || *idv != want_id) { ok = false; break; }
            }
            if (!ok) continue;
        }
        if (!c.classes.empty()) {
            if (!cls_loaded) {
                DomAttr *a = el->find_attr_locked(u"class");
                clsv = a ? &a->value_locked() : nullptr;
                cls_loaded = true;
            }
            if (!clsv) continue;
            for (const auto &want_cls : c.classes) {
                if (!class_attr_contains_token(*clsv, want_cls)) { ok = false; break; }
            }
            if (!ok) continue;
        }
        for (const auto &ac : c.attrs) {
            DomAttr *a = el->find_attr_locked(ac.name);
            if (!ac.has_val) {
                if (!a) { ok = false; break; }
            } else {
                if (!a || a->value_locked() != ac.val) { ok = false; break; }
            }
        }
        if (ok) return true;
    }
    return false;
}

static bool element_matches_simple_selector_locked(DomNode *el, const std::u16string &sel_raw)
{
    auto clauses = parse_simple_selector_list(sel_raw);
    return element_matches_parsed_selector_locked(el, clauses);
}

static bool style_bucket_push(std::unordered_map<std::u16string, std::vector<size_t>> &map,
                              const std::u16string &key, size_t rule_idx)
{
    auto it = map.find(key);
    if (it == map.end()) {
        std::u16string kcopy;
        if (!try_u16_assign(kcopy, key.data(), key.size()) || !tt::try_hash_insert_probe(map))
            return false;
        auto ins = map.emplace(std::move(kcopy), std::vector<size_t>());
        it = ins.first;
    }
    if (!it->second.empty() && it->second.back() == rule_idx) return true;
    if (!tt::try_vec_grow(it->second, it->second.size() + 1)) return false;
    it->second.push_back(rule_idx);
    return true;
}

static bool ensure_style_cache_locked(DomTree *tree)
{
    if (!tree) return false;
    if (tree->style_cache_gen_ == tree->dom_gen_) return true;
    tree->clear_style_cache_locked();
    if (!tree->root_) {
        tree->style_cache_gen_ = tree->dom_gen_;
        return true;
    }
    std::vector<DomNode *> st;
    if (!tt::try_vec_grow(st, tree->root_->children_.size())) return false;
    for (size_t i = tree->root_->children_.size(); i > 0; i--)
        st.push_back(tree->root_->children_[i - 1]);
    while (!st.empty()) {
        DomNode *cur = st.back(); st.pop_back();
        if (cur->type_ == DOM_NODE_ELEMENT && cur->name_ == u"STYLE") {
            if (!cur->has_attr_locked(u"disabled")) {
                std::u16string css = collect_text_locked(cur);
                size_t pos = 0;
                while (pos < css.size()) {
                    size_t lb = css.find(u'{', pos);
                    if (lb == std::u16string::npos) break;
                    size_t rb = css.find(u'}', lb + 1);
                    if (rb == std::u16string::npos) break;
                    std::u16string sel_raw;
                    if (!try_u16_assign(sel_raw, css.data() + pos, lb - pos)) { tree->clear_style_cache_locked(); return false; }
                    std::vector<ParsedSimpleSelector> clauses;
                    if (!parse_simple_selector_list_try(sel_raw, clauses)) { tree->clear_style_cache_locked(); return false; }
                    if (!clauses.empty()) {
                        ParsedStyleRule rule;
                        rule.clauses = std::move(clauses);
                        if (!try_u16_assign(rule.body, css.data() + lb + 1, rb - lb - 1) ||
                            !tt::try_vec_grow(tree->style_rules_, tree->style_rules_.size() + 1)) {
                            tree->clear_style_cache_locked();
                            return false;
                        }
                        size_t ridx = tree->style_rules_.size();
                        tree->style_rules_.push_back(std::move(rule));
                        for (const auto &c : tree->style_rules_[ridx].clauses) {
                            bool ok = true;
                            if (!c.ids.empty()) {
                                ok = style_bucket_push(tree->style_by_id_, c.ids[0], ridx);
                            } else if (!c.classes.empty()) {
                                ok = style_bucket_push(tree->style_by_class_, c.classes[0], ridx);
                            } else if (c.has_tag) {
                                ok = style_bucket_push(tree->style_by_tag_, c.tag_upper, ridx);
                            } else {
                                if (tree->style_universal_.empty() || tree->style_universal_.back() != ridx) {
                                    ok = tt::try_vec_grow(tree->style_universal_, tree->style_universal_.size() + 1);
                                    if (ok) tree->style_universal_.push_back(ridx);
                                }
                            }
                            if (!ok) { tree->clear_style_cache_locked(); return false; }
                        }
                    }
                    pos = rb + 1;
                }
            }
        }
        if (!cur->children_.empty()) {
            size_t need = 0;
            if (!tt::checked_add(st.size(), cur->children_.size(), &need) || !tt::try_vec_grow(st, need)) {
                tree->clear_style_cache_locked();
                return false;
            }
            for (size_t i = cur->children_.size(); i > 0; i--)
                st.push_back(cur->children_[i - 1]);
        }
    }
    tree->style_cache_gen_ = tree->dom_gen_;
    return true;
}

static void style_collect_matching_rules_locked(DomTree *tree, DomNode *el, std::vector<std::u16string> &decls_out)
{
    if (!tree || !el || el->type_ != DOM_NODE_ELEMENT) return;
    if (!ensure_style_cache_locked(tree) || tree->style_rules_.empty()) return;
    if (el->style_match_tree_ != tree || el->style_match_gen_ != tree->dom_gen_) {
        el->style_match_idxs_.clear();
        std::vector<size_t> cands;
        auto append_bucket = [&](const std::vector<size_t> &b) -> bool {
            if (b.empty()) return true;
            size_t need = 0;
            if (!tt::checked_add(cands.size(), b.size(), &need) || !tt::try_vec_grow(cands, need)) return false;
            cands.insert(cands.end(), b.begin(), b.end());
            return true;
        };
        bool ok = append_bucket(tree->style_universal_);
        if (ok) {
            auto it = tree->style_by_tag_.find(el->name_);
            if (it != tree->style_by_tag_.end()) ok = append_bucket(it->second);
        }
        if (ok && !tree->style_by_id_.empty()) {
            if (DomAttr *ia = el->find_attr_locked(u"id")) {
                auto it = tree->style_by_id_.find(ia->value_locked());
                if (it != tree->style_by_id_.end()) ok = append_bucket(it->second);
            }
        }
        if (ok && !tree->style_by_class_.empty()) {
            if (DomAttr *ca = el->find_attr_locked(u"class")) {
                const std::u16string &cv = ca->value_locked();
                std::u16string tok;
                size_t i = 0;
                while (ok && i < cv.size()) {
                    while (i < cv.size() && is_html_space(cv[i])) i++;
                    size_t st = i;
                    while (i < cv.size() && !is_html_space(cv[i])) i++;
                    if (i > st) {
                        if (!try_u16_assign(tok, cv.data() + st, i - st)) { ok = false; break; }
                        auto it = tree->style_by_class_.find(tok);
                        if (it != tree->style_by_class_.end()) ok = append_bucket(it->second);
                    }
                }
            }
        }
        if (!ok) { el->style_match_tree_ = nullptr; el->style_match_gen_ = 0; return; }
        if (cands.size() > 1) {
            std::sort(cands.begin(), cands.end());
            cands.erase(std::unique(cands.begin(), cands.end()), cands.end());
        }
        for (size_t ridx : cands) {
            if (element_matches_parsed_selector_locked(el, tree->style_rules_[ridx].clauses)) {
                if (!tt::try_vec_grow(el->style_match_idxs_, el->style_match_idxs_.size() + 1)) {
                    el->style_match_idxs_.clear();
                    el->style_match_tree_ = nullptr;
                    el->style_match_gen_ = 0;
                    return;
                }
                el->style_match_idxs_.push_back(ridx);
            }
        }
        el->style_match_tree_ = tree;
        el->style_match_gen_ = tree->dom_gen_;
    }
    if (!el->style_match_idxs_.empty()) {
        size_t need = 0;
        if (!tt::checked_add(decls_out.size(), el->style_match_idxs_.size(), &need) || !tt::try_vec_grow(decls_out, need))
            return;
        for (size_t ridx : el->style_match_idxs_) {
            std::u16string body;
            const std::u16string &src = tree->style_rules_[ridx].body;
            if (!try_u16_assign(body, src.data(), src.size())) return;
            decls_out.push_back(std::move(body));
        }
    }
}

HRESULT WINAPI DomNode::Elem6Sub::msMatchesSelector(BSTR v, VARIANT_BOOL *p)
{
    if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
    *p = VARIANT_FALSE;
    std::u16string sel;
    if (!read_bstr_d(v, sel) || sel.empty()) return E_INVALIDARG;
    DomTreeLock _tlk(n_);
    bool m = element_matches_simple_selector_locked(n_, sel);
    _tlk.unlock();
    *p = m ? VARIANT_TRUE : VARIANT_FALSE;
    return S_OK;
}

/*
 * Filter kinds for DomElemCollection:
 *   0..9   -> DomCollectionKind (ALL, FORMS, LINKS, ANCHORS, IMAGES, SCRIPTS, APPLETS, EMBEDS, PLUGINS, FRAMES)
 *   100    -> all descendant elements of scope_
 *   101    -> direct element children of scope_
 *   102    -> descendants matching tag filter_str_ (or "*" for all)
 *   103    -> descendants matching name or id == filter_str_
 *   104    -> descendants matching class filter_str_
 *   105    -> descendants matching simple CSS selector filter_str_
 *   106    -> form controls (INPUT/SELECT/TEXTAREA/BUTTON/OBJECT/FIELDSET) under scope_
 *   107    -> SELECT options (OPTION descendants) under scope_
 *   108    -> TABLE rows (TR in THEAD, then TBODY/direct, then TFOOT)
 *   109    -> TABLE tBodies (direct TBODY children)
 *   110    -> TR cells (direct TD/TH children)
 *   111    -> TABLE all cells (TD/TH in rows)
 *   112    -> TableSection rows (direct TR children)
 */
class DomElemCollection final : public IHTMLElementCollection_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    DomNode *scope_ = nullptr; /* AddRef'd when non-null; null means tree_->root_ */
    int filter_kind_ = 0;
    std::u16string filter_str_;
    std::vector<std::u16string> class_tokens_;
    std::vector<ParsedSimpleSelector> parsed_selectors_;
    mutable const DomTree *cache_tree_ = nullptr;
    mutable uint64_t cache_gen_ = 0;
    mutable std::vector<DomNode *> cache_;

    ~DomElemCollection() { if (scope_) scope_->Release(); }

    bool collect_locked(std::vector<DomNode *> &out) const
    {
        DomNode *root = scope_ ? scope_ : tree_->root_;
        if (!root) return true;
        auto push_node = [](std::vector<DomNode *> &v, DomNode *n) -> bool {
            if (!tt::try_vec_grow(v, v.size() + 1)) return false;
            v.push_back(n);
            return true;
        };
        auto push_if_match = [&](DomNode *el) -> bool {
            if (el->type_ != DOM_NODE_ELEMENT && !((filter_kind_ == DOM_COL_ALL || filter_kind_ == 100) && el->type_ == DOM_NODE_COMMENT)) return true;
            bool hit = false;
            switch (filter_kind_) {
            case DOM_COL_ALL:
            case 100: hit = true; break;
            case DOM_COL_FORMS:   hit = (el->name_ == u"FORM"); break;
            case DOM_COL_LINKS:   hit = ((el->name_ == u"A" || el->name_ == u"AREA") && el->has_attr_locked(u"href")); break;
            case DOM_COL_ANCHORS: hit = (el->name_ == u"A" && (el->has_attr_locked(u"name") || el->has_attr_locked(u"id"))); break;
            case DOM_COL_IMAGES:  hit = (el->name_ == u"IMG"); break;
            case DOM_COL_SCRIPTS: hit = (el->name_ == u"SCRIPT"); break;
            case DOM_COL_APPLETS: hit = (el->name_ == u"APPLET"); break;
            case DOM_COL_EMBEDS:
            case DOM_COL_PLUGINS: hit = (el->name_ == u"EMBED"); break;
            case DOM_COL_FRAMES:  hit = (el->name_ == u"IFRAME" || el->name_ == u"FRAME"); break;
            case 102: hit = (filter_str_ == u"*" || el->name_ == filter_str_); break;
            case 103: {
                DomAttr *na = el->find_attr_locked(u"name");
                DomAttr *ia = el->find_attr_locked(u"id");
                hit = ((na && eq_ci_u16(na->value_locked(), filter_str_)) ||
                       (ia && eq_ci_u16(ia->value_locked(), filter_str_)));
                break;
            }
            case 104: hit = element_has_class_tokens_locked(el, class_tokens_); break;
            case 105: hit = element_matches_parsed_selector_locked(el, parsed_selectors_); break;
            case 106:
                hit = (el->name_ == u"INPUT" || el->name_ == u"SELECT" || el->name_ == u"TEXTAREA" ||
                       el->name_ == u"BUTTON" || el->name_ == u"OBJECT" || el->name_ == u"FIELDSET");
                break;
            case 107: hit = (el->name_ == u"OPTION"); break;
            default: break;
            }
            return !hit || push_node(out, el);
        };

        if (filter_kind_ == 101) {
            for (DomNode *ch : root->children_)
                if (ch->type_ == DOM_NODE_ELEMENT && !push_node(out, ch)) return false;
            return true;
        }
        if (filter_kind_ == 109) {
            for (DomNode *ch : root->children_)
                if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TBODY" && !push_node(out, ch)) return false;
            return true;
        }
        if (filter_kind_ == 110) {
            for (DomNode *ch : root->children_)
                if (ch->type_ == DOM_NODE_ELEMENT && (ch->name_ == u"TD" || ch->name_ == u"TH") && !push_node(out, ch)) return false;
            return true;
        }
        if (filter_kind_ == 112) {
            for (DomNode *ch : root->children_)
                if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TR" && !push_node(out, ch)) return false;
            return true;
        }
        if (filter_kind_ == 108 || filter_kind_ == 111) {
            /* Table rows in HTML order: THEAD rows, then TBODY/direct TR rows, then TFOOT rows */
            std::vector<DomNode *> rows;
            auto gather_section = [&](const char16_t *sec_tag) -> bool {
                for (DomNode *ch : root->children_) {
                    if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == sec_tag) {
                        for (DomNode *r : ch->children_)
                            if (r->type_ == DOM_NODE_ELEMENT && r->name_ == u"TR" && !push_node(rows, r)) return false;
                    }
                }
                return true;
            };
            if (!gather_section(u"THEAD")) return false;
            for (DomNode *ch : root->children_) {
                if (ch->type_ == DOM_NODE_ELEMENT) {
                    if (ch->name_ == u"TR") { if (!push_node(rows, ch)) return false; }
                    else if (ch->name_ == u"TBODY") {
                        for (DomNode *r : ch->children_)
                            if (r->type_ == DOM_NODE_ELEMENT && r->name_ == u"TR" && !push_node(rows, r)) return false;
                    }
                }
            }
            if (!gather_section(u"TFOOT")) return false;
            if (filter_kind_ == 108) { out = std::move(rows); return true; }
            for (DomNode *r : rows) {
                for (DomNode *c : r->children_)
                    if (c->type_ == DOM_NODE_ELEMENT && (c->name_ == u"TD" || c->name_ == u"TH") && !push_node(out, c)) return false;
            }
            return true;
        }

        /* Iterative pre-order traversal of descendants */
        std::vector<DomNode *> stack;
        if (!root->children_.empty() && !tt::try_vec_grow(stack, root->children_.size())) return false;
        for (size_t i = root->children_.size(); i > 0; i--) stack.push_back(root->children_[i - 1]);
        while (!stack.empty()) {
            DomNode *cur = stack.back(); stack.pop_back();
            if (!push_if_match(cur)) return false;
            if (!cur->children_.empty()) {
                if (!tt::try_vec_grow(stack, stack.size() + cur->children_.size())) return false;
                for (size_t i = cur->children_.size(); i > 0; i--) stack.push_back(cur->children_[i - 1]);
            }
        }
        return true;
    }

    bool ensure_cache_locked(const DomTree *tree) const
    {
        if (!tree) { cache_.clear(); cache_tree_ = nullptr; cache_gen_ = 0; return true; }
        if (cache_tree_ == tree && cache_gen_ == tree->dom_gen_) return true;
        cache_.clear();
        cache_tree_ = nullptr;
        cache_gen_ = 0;
        if (!collect_locked(cache_)) {
            cache_.clear();
            return false;
        }
        cache_tree_ = tree;
        cache_gen_ = tree->dom_gen_;
        return true;
    }

    SimpleDispExSub<DomElemCollection> dispex_;
public:
    DomElemCollection(std::shared_ptr<DomTree> tree, DomNode *scope, int kind, std::u16string fstr)
        : tree_(std::move(tree)), scope_(scope), filter_kind_(kind), filter_str_(std::move(fstr)), dispex_(this)
    {
        if (scope_) scope_->AddRef();
    }
    bool init_filter()
    {
        if (filter_kind_ == 104) return split_ws_tokens_try(filter_str_, class_tokens_);
        if (filter_kind_ == 105) return parse_simple_selector_list_try(filter_str_, parsed_selectors_);
        return true;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLElementCollection_d) {
            AddRef(); *ppv = static_cast<IHTMLElementCollection_d *>(this); return S_OK;
        }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(DomElemCollection *p) { delete p; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLElementColl_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)c, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) || !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < c; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_peek_copy(&name0, &names[0], sizeof(name0))) return E_POINTER;
        std::u16string nm;
        bool oom = false;
        if (!name0 || !tt_peek_guest_wstr(name0, nm, false, &oom))
            return oom ? E_OUTOFMEMORY : kDispEUnknown;
        if (eq_ci_u16(nm, u"length")) { DISPID did = 1500; return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        if (eq_ci_u16(nm, u"item"))   { DISPID did = 0;    return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        if (eq_ci_u16(nm, u"tags"))   { DISPID did = 1502; return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        return kDispEUnknown;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 1500 && (flags & 2) && res) {
            LONG len = 0; get_length(&len);
            res->vt = VT_I4; res->lVal = len; return S_OK;
        }
        DISPPARAMS ldp{};
        bool has_dp = false;
        if (dp) {
            if (!tt_probe_peek_copy(&ldp, dp, sizeof(ldp))) return E_POINTER;
            has_dp = true;
        }
        if (id == 0 && (flags & 2) && (!has_dp || ldp.cArgs == 0) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        if (id == 0 && has_dp && ldp.cArgs >= 1) {
            size_t arg_bytes = 0;
            uintptr_t end_addr = 0;
            if (!ldp.rgvarg || !tt::checked_mul((size_t)ldp.cArgs, sizeof(VARIANT), &arg_bytes) ||
                !tt::checked_add((uintptr_t)ldp.rgvarg, arg_bytes, &end_addr))
                return E_INVALIDARG;
            VARIANT vname{}, vidx{};
            if (!tt_probe_peek_copy(&vname, &ldp.rgvarg[ldp.cArgs - 1], sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(&vidx);
            if (ldp.cArgs >= 2 && !tt_probe_peek_copy(&vidx, &ldp.rgvarg[ldp.cArgs - 2], sizeof(VARIANT))) return E_POINTER;
            IDispatch *it = nullptr;
            HRESULT hr = item(vname, vidx, &it);
            if (hr >= 0 && res) {
                VARIANT out_v{};
                tt_VariantInit(&out_v);
                if (it) { out_v.vt = VT_DISPATCH; out_v.pdispVal = it; } else out_v.vt = VT_NULL;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) {
                    if (it) it->Release();
                    return E_POINTER;
                }
            } else if (it) {
                it->Release();
            }
            return hr;
        }
        return kDispEMember;
    }
    HRESULT WINAPI toString(BSTR *p) override { return mshtml_alloc_bstr(u"[object]", p); }
    HRESULT WINAPI put_length(LONG) override { return E_NOTIMPL; }
    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        DomTreeLock _tlk;
        _tlk.lock_or(scope_, tree_);
        if (!ensure_cache_locked(_tlk.ptr().get())) { _tlk.unlock(); return E_OUTOFMEMORY; }
        LONG n = (LONG)cache_.size();
        _tlk.unlock();
        *p = n;
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::vector<IDispatch *> snap;
        DomTreeLock _tlk;
        _tlk.lock_or(scope_, tree_);
        if (!ensure_cache_locked(_tlk.ptr().get()) || !tt::try_vec_grow(snap, cache_.size())) {
            _tlk.unlock();
            return E_OUTOFMEMORY;
        }
        for (DomNode *el : cache_) { el->add_ref(); snap.push_back(static_cast<IHTMLElement_d *>(&el->elem_)); }
        _tlk.unlock();
        auto *e = new (std::nothrow) DomEnumVariant(std::move(snap));
        if (!e) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
        *p = e;
        return S_OK;
    }
    HRESULT WINAPI item(VARIANT name, VARIANT index, IDispatch **pdisp) override
    {
        if (!pdisp || !dom_poke(pdisp, (IDispatch *)nullptr)) return E_POINTER;
        DomSelfPin<DomElemCollection> self_pin(this);
        LONG num_idx = -1;
        if (variant_to_long(name, num_idx)) {
            if (num_idx < 0) return E_INVALIDARG;
            DomNode *el = nullptr;
            DomTreeLock _tlk;
            _tlk.lock_or(scope_, tree_);
            if (!ensure_cache_locked(_tlk.ptr().get())) { _tlk.unlock(); return E_OUTOFMEMORY; }
            if ((size_t)num_idx < cache_.size()) {
                el = cache_[(size_t)num_idx];
                el->add_ref();
            }
            _tlk.unlock();
            if (el && !dom_poke(pdisp, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&el->elem_)))) {
                el->Release();
                return E_POINTER;
            }
            return S_OK;
        }
        std::u16string key;
        if (variant_to_u16(name, key) && !key.empty()) {
            LONG sub_idx = -1;
            bool has_sub = variant_to_long(index, sub_idx);
            if (has_sub && sub_idx < 0) return E_INVALIDARG;
            DomNode *got_el = nullptr;
            bool want_sub = false;
            std::shared_ptr<DomTree> cur_tree;
            DomTreeLock _tlk;
            _tlk.lock_or(scope_, tree_);
            cur_tree = _tlk.ptr();
            if (!ensure_cache_locked(cur_tree.get())) { _tlk.unlock(); return E_OUTOFMEMORY; }
            std::vector<DomNode *> matched;
            for (DomNode *el : cache_) {
                DomAttr *ia = el->find_attr_locked(u"id");
                DomAttr *na = el->find_attr_locked(u"name");
                if ((ia && eq_ci_u16(ia->value_locked(), key)) ||
                    (na && eq_ci_u16(na->value_locked(), key))) {
                    if (!tt::try_vec_grow(matched, matched.size() + 1)) { _tlk.unlock(); return E_OUTOFMEMORY; }
                    matched.push_back(el);
                }
            }
            if (matched.size() == 1 && (!has_sub || sub_idx == 0)) {
                matched[0]->add_ref();
                got_el = matched[0];
            } else if (matched.size() > 1) {
                if (has_sub) {
                    if (sub_idx >= 0 && (size_t)sub_idx < matched.size()) {
                        matched[(size_t)sub_idx]->add_ref();
                        got_el = matched[(size_t)sub_idx];
                    }
                } else {
                    want_sub = true;
                }
            }
            _tlk.unlock();
            if (got_el) {
                if (!dom_poke(pdisp, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&got_el->elem_)))) {
                    got_el->Release();
                    return E_POINTER;
                }
            } else if (want_sub) {
                auto *sub = new (std::nothrow) DomElemCollection(cur_tree ? cur_tree : tree_, scope_, 103, key);
                if (!sub) return E_OUTOFMEMORY;
                if (!sub->init_filter()) { sub->Release(); return E_OUTOFMEMORY; }
                if (!dom_poke(pdisp, static_cast<IDispatch *>(sub))) {
                    sub->Release();
                    return E_POINTER;
                }
            }
            return S_OK;
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI tags(VARIANT tagName, IDispatch **pdisp) override
    {
        if (!pdisp || !dom_poke(pdisp, (IDispatch *)nullptr)) return E_POINTER;
        DomSelfPin<DomElemCollection> self_pin(this);
        std::u16string t;
        if (!variant_to_u16(tagName, t)) return E_INVALIDARG;
        return create_elem_collection(tree_, scope_, 102, to_upper_u16(t), reinterpret_cast<void **>(pdisp));
    }
};

static HRESULT create_elem_collection(const std::shared_ptr<DomTree> &tree, DomNode *scope,
                                      int filter_kind, const std::u16string &filter_str, void **ppv)
{
    if (!ppv || !dom_poke(ppv, (void *)nullptr)) return E_POINTER;
    auto *c = new (std::nothrow) DomElemCollection(tree, scope, filter_kind, filter_str);
    if (!c) return E_OUTOFMEMORY;
    if (!c->init_filter()) { c->Release(); return E_OUTOFMEMORY; }
    if (!dom_poke(ppv, static_cast<void *>(c))) { c->Release(); return E_POINTER; }
    return S_OK;
}

class DomAttrCollection final : public IHTMLAttributeCollection_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    DomNode *owner_; /* AddRef'd */

    struct Col2Sub final : public IHTMLAttributeCollection2_d {
        DomAttrCollection *c_;
        explicit Col2Sub(DomAttrCollection *c) : c_(c) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return c_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return c_->AddRef(); }
        ULONG WINAPI Release() override { return c_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return c_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return c_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT n, LCID l, DISPID *d) override { return c_->GetIDsOfNames(r, nm, n, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return c_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI getNamedItem(BSTR name, IHTMLDOMAttribute_d **out) override { return c_->owner_->get_attr_node(name, out); }
        HRESULT WINAPI setNamedItem(IHTMLDOMAttribute_d *n, IHTMLDOMAttribute_d **out) override { return c_->owner_->set_attr_node(n, out); }
        HRESULT WINAPI removeNamedItem(BSTR name, IHTMLDOMAttribute_d **out) override
        {
            if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
            std::u16string nm;
            if (!read_bstr_d(name, nm) || nm.empty()) return E_INVALIDARG;
            DomTreeLock _tlk(c_->owner_);
            DomAttr *removed = c_->owner_->remove_attr_locked(nm);
            _tlk.unlock();
            if (!removed) return S_OK;
            if (out) *out = removed;
            else removed->Release();
            return S_OK;
        }
    };

    struct Col3Sub final : public IHTMLAttributeCollection3_d {
        DomAttrCollection *c_;
        explicit Col3Sub(DomAttrCollection *c) : c_(c) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return c_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return c_->AddRef(); }
        ULONG WINAPI Release() override { return c_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return c_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return c_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT n, LCID l, DISPID *d) override { return c_->GetIDsOfNames(r, nm, n, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return c_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI getNamedItem(BSTR name, IHTMLDOMAttribute_d **out) override { return c_->col2_.getNamedItem(name, out); }
        HRESULT WINAPI setNamedItem(IHTMLDOMAttribute_d *n, IHTMLDOMAttribute_d **out) override { return c_->col2_.setNamedItem(n, out); }
        HRESULT WINAPI removeNamedItem(BSTR name, IHTMLDOMAttribute_d **out) override { return c_->col2_.removeNamedItem(name, out); }
        HRESULT WINAPI item(LONG index, IHTMLDOMAttribute_d **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            if (index < 0) return E_INVALIDARG;
            DomAttr *a = nullptr;
            DomTreeLock _tlk(c_->owner_);
            if ((size_t)index < c_->owner_->attrs_.size()) {
                a = c_->owner_->attrs_[(size_t)index];
                a->add_ref();
            }
            _tlk.unlock();
            if (a && !dom_poke(out, static_cast<IHTMLDOMAttribute_d *>(a))) { a->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI get_length(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            DomTreeLock _tlk(c_->owner_);
            LONG n = (LONG)c_->owner_->attrs_.size();
            _tlk.unlock();
            *p = n;
            return S_OK;
        }
    };

    struct Col4Sub final : public IHTMLAttributeCollection4_d {
        DomAttrCollection *c_;
        explicit Col4Sub(DomAttrCollection *c) : c_(c) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return c_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return c_->AddRef(); }
        ULONG WINAPI Release() override { return c_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return c_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return c_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT n, LCID l, DISPID *d) override { return c_->GetIDsOfNames(r, nm, n, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return c_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI getNamedItemNS(VARIANT *, BSTR name, IHTMLDOMAttribute2_d **out) override { return getNamedItem(name, out); }
        HRESULT WINAPI setNamedItemNS(IHTMLDOMAttribute2_d *n, IHTMLDOMAttribute2_d **out) override { return setNamedItem(n, out); }
        HRESULT WINAPI removeNamedItemNS(VARIANT *, BSTR name, IHTMLDOMAttribute2_d **out) override { return removeNamedItem(name, out); }
        HRESULT WINAPI getNamedItem(BSTR name, IHTMLDOMAttribute2_d **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            IHTMLDOMAttribute_d *a = nullptr;
            HRESULT hr = c_->owner_->get_attr_node(name, &a, /*specified_only=*/true);
            if (hr < 0 || !a) return hr;
            hr = a->QueryInterface(IID_IHTMLDOMAttribute2_d, reinterpret_cast<void **>(out));
            a->Release();
            return hr;
        }
        HRESULT WINAPI setNamedItem(IHTMLDOMAttribute2_d *n, IHTMLDOMAttribute2_d **out) override
        {
            if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
            DomSelfPin<DomAttrCollection> self_pin(c_);
            DomAttr *a = DomNode::downcast_attr(n);
            if (!a) return E_INVALIDARG;
            IHTMLDOMAttribute_d *prev = nullptr;
            HRESULT hr = c_->owner_->set_attr_node(a, out ? &prev : nullptr);
            a->Release();
            if (hr >= 0 && prev && out) {
                IHTMLDOMAttribute2_d *a2 = nullptr;
                HRESULT qhr = prev->QueryInterface(IID_IHTMLDOMAttribute2_d, reinterpret_cast<void **>(&a2));
                prev->Release();
                if (qhr < 0) return qhr;
                if (!dom_poke(out, a2)) { a2->Release(); return E_POINTER; }
            }
            return hr;
        }
        HRESULT WINAPI removeNamedItem(BSTR name, IHTMLDOMAttribute2_d **out) override
        {
            if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = nullptr; }
            IHTMLDOMAttribute_d *prev = nullptr;
            HRESULT hr = c_->col2_.removeNamedItem(name, out ? &prev : nullptr);
            if (hr >= 0 && prev && out) {
                prev->QueryInterface(IID_IHTMLDOMAttribute2_d, reinterpret_cast<void **>(out));
                prev->Release();
            }
            return hr;
        }
        HRESULT WINAPI item(LONG index, IHTMLDOMAttribute2_d **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            IHTMLDOMAttribute_d *a = nullptr;
            HRESULT hr = c_->col3_.item(index, &a);
            if (hr < 0 || !a) return hr;
            hr = a->QueryInterface(IID_IHTMLDOMAttribute2_d, reinterpret_cast<void **>(out));
            a->Release();
            return hr;
        }
        HRESULT WINAPI get_length(LONG *p) override { return c_->col3_.get_length(p); }
    };

    struct AttrDispExSub final : public IDispatchEx_d {
        DomAttrCollection *c_;
        explicit AttrDispExSub(DomAttrCollection *c) : c_(c) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return c_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return c_->AddRef(); }
        ULONG WINAPI Release() override { return c_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return c_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return c_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT n, LCID l, DISPID *d) override { return c_->GetIDsOfNames(r, nm, n, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return c_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR nm, DWORD, DISPID *pid) override
        {
            if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
            *pid = -1;
            if (!nm) return kDispEUnknown;
            WCHAR *w = nm;
            static const GUID kN = {};
            return c_->GetIDsOfNames(kN, &w, 1, 0, pid);
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, void *) override
        {
            static const GUID kN = {};
            return c_->Invoke(id, kN, l, f, dp, vr, ei, nullptr);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(DWORD))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID id, BSTR *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
            *p = nullptr;
            std::u16string out;
            bool ok = false;
            DomTreeLock _tlk(c_->owner_);
            if (id >= 0x200000) {
                size_t slot = (size_t)(id - 0x200000);
                if (slot < c_->disp_names_.size()) {
                    const std::u16string &nm = c_->disp_names_[slot];
                    if ((_tlk && _tlk->document_mode_ >= 9.0f) || c_->owner_->find_attr_locked(nm) != nullptr || DomNode::is_std_attr_name(nm))
                        out = nm;
                    ok = true;
                }
            } else if (id >= 0x100000) {
                size_t idx = (size_t)(id - 0x100000);
                if (idx < c_->owner_->attrs_.size()) {
                    out = c_->owner_->attrs_[idx]->name_locked();
                    ok = true;
                }
            }
            _tlk.unlock();
            if (!ok) return kDispEMember;
            return mshtml_alloc_bstr(out, p);
        }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (!p || !tt_mem_writable(p, sizeof(DISPID))) return E_POINTER; *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    };

    Col2Sub col2_;
    Col3Sub col3_;
    Col4Sub col4_;
    AttrDispExSub dispex_;
    std::vector<std::u16string> disp_names_;
    ~DomAttrCollection() { if (owner_) owner_->Release(); }

public:
    DomAttrCollection(std::shared_ptr<DomTree> tree, DomNode *owner)
        : tree_(std::move(tree)), owner_(owner), col2_(this), col3_(this), col4_(this), dispex_(this)
    {
        if (owner_) owner_->AddRef();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLAttributeCollection_d) {
            AddRef(); *ppv = static_cast<IHTMLAttributeCollection_d *>(this); return S_OK;
        }
        if (giid == IID_IHTMLAttributeCollection2_d) { AddRef(); *ppv = static_cast<IHTMLAttributeCollection2_d *>(&col2_); return S_OK; }
        if (giid == IID_IHTMLAttributeCollection3_d) { AddRef(); *ppv = static_cast<IHTMLAttributeCollection3_d *>(&col3_); return S_OK; }
        if (giid == IID_IHTMLAttributeCollection4_d) { AddRef(); *ppv = static_cast<IHTMLAttributeCollection4_d *>(&col4_); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(DomAttrCollection *p) { delete p; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLAttributeColl_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)c, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) || !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < c; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_peek_copy(&name0, &names[0], sizeof(name0))) return E_POINTER;
        std::u16string nm;
        bool oom = false;
        if (!name0 || !tt_peek_guest_wstr(name0, nm, false, &oom))
            return oom ? E_OUTOFMEMORY : kDispEUnknown;
        if (eq_ci_u16(nm, u"length")) { DISPID did = 1500; return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        if (eq_ci_u16(nm, u"item"))   { DISPID did = 0;    return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        /* Numeric index lookup for IDispatchEx */
        if (!nm.empty() && nm.size() <= 9) {
            bool all_dig = true;
            LONG idx = 0;
            for (char16_t ch : nm) {
                if (ch < u'0' || ch > u'9') { all_dig = false; break; }
                idx = idx * 10 + (LONG)(ch - u'0');
            }
            if (all_dig) {
                LONG len = 0; get_length(&len);
                if (idx >= 0 && idx < len) {
                    DISPID did = 0x100000 + idx;
                    return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER;
                }
            }
        }
        /* Named attribute lookup for IDispatchEx (returns IHTMLDOMAttribute via Invoke) */
        std::u16string low;
        if (!try_lower_u16(nm, low)) return E_OUTOFMEMORY;
        DISPID found_id = -1;
        HRESULT hr = S_OK;
        DomTreeLock _tlk(owner_);
        bool exists = (owner_->find_attr_locked(nm) != nullptr) || DomNode::is_std_attr_name(nm);
        if (exists) {
            size_t slot = disp_names_.size();
            for (size_t i = 0; i < disp_names_.size(); i++) {
                if (disp_names_[i] == low) { slot = i; break; }
            }
            if (slot == disp_names_.size()) {
                if (!tt::try_vec_grow(disp_names_, disp_names_.size() + 1u)) hr = E_OUTOFMEMORY;
                else disp_names_.push_back(std::move(low));
            }
            if (hr >= 0) found_id = (DISPID)(0x200000 + slot);
        }
        _tlk.unlock();
        if (hr < 0) return hr;
        if (found_id != -1) return tt_poke_copy(&ids[0], &found_id, sizeof(found_id)) ? S_OK : E_POINTER;
        return kDispEUnknown;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id >= 0x200000 && (flags & 2)) {
            size_t slot = (size_t)(id - 0x200000);
            std::u16string nm;
            bool ok = true;
            DomTreeLock _tlk(owner_);
            if (slot < disp_names_.size()) ok = try_assign_u16(nm, disp_names_[slot]);
            _tlk.unlock();
            if (!ok) return E_OUTOFMEMORY;
            if (nm.empty()) return kDispEMember;
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            IHTMLDOMAttribute_d *a = nullptr;
            HRESULT hr = owner_->get_attr_node(bnm, &a);
            tt_SysFreeString(bnm);
            if (hr >= 0 && res) {
                if (a) { res->vt = VT_DISPATCH; res->pdispVal = a; }
                else res->vt = VT_NULL;
            } else if (a) {
                a->Release();
            }
            return hr;
        }
        if (id >= 0x100000 && (flags & 2)) {
            VARIANT v{}; tt_VariantInit(&v); v.vt = VT_I4; v.lVal = id - 0x100000;
            IDispatch *it = nullptr;
            HRESULT hr = item(&v, &it);
            if (hr >= 0 && res) { if (it) { res->vt = VT_DISPATCH; res->pdispVal = it; } else res->vt = VT_NULL; }
            else if (it) it->Release();
            return hr;
        }
        if (id == 1500 && (flags & 2) && res) {
            LONG len = 0; get_length(&len);
            res->vt = VT_I4; res->lVal = len; return S_OK;
        }
        DISPPARAMS ldp{};
        bool has_dp = false;
        if (dp) {
            if (!tt_probe_peek_copy(&ldp, dp, sizeof(ldp))) return E_POINTER;
            has_dp = true;
        }
        if (id == 0 && (flags & 2) && (!has_dp || ldp.cArgs == 0) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; }
            return hr;
        }
        if (id == 0 && has_dp && ldp.cArgs >= 1) {
            VARIANT arg{};
            if (!ldp.rgvarg || !tt_probe_peek_copy(&arg, ldp.rgvarg, sizeof(VARIANT))) return E_POINTER;
            IDispatch *d = nullptr;
            HRESULT hr = item(&arg, &d);
            if (hr >= 0 && res) {
                VARIANT out_v{};
                tt_VariantInit(&out_v);
                if (d) { out_v.vt = VT_DISPATCH; out_v.pdispVal = d; } else out_v.vt = VT_NULL;
                if (!tt_probe_poke_copy(res, &out_v, sizeof(out_v))) {
                    if (d) d->Release();
                    return E_POINTER;
                }
            } else if (d) {
                d->Release();
            }
            return hr;
        }
        return kDispEMember;
    }
    static const char16_t *const *builtin_attrs_table(size_t &cnt) noexcept
    {
        static const char16_t *const kBuiltins[] = {
            u"accessKey", u"aria-activedescendant", u"aria-atomic", u"aria-autocomplete", u"aria-busy", u"aria-checked", u"aria-controls", u"aria-describedby",
            u"aria-disabled", u"aria-dropeffect", u"aria-expanded", u"aria-flowto", u"aria-grabbed", u"aria-haspopup", u"aria-hidden", u"aria-invalid", u"aria-label",
            u"aria-labelledby", u"aria-level", u"aria-live", u"aria-multiline", u"aria-multiselectable", u"aria-orientation", u"aria-owns", u"aria-posinset",
            u"aria-pressed", u"aria-readonly", u"aria-relevant", u"aria-required", u"aria-secret", u"aria-selected", u"aria-setsize", u"aria-sort", u"aria-valuemax",
            u"aria-valuemin", u"aria-valuenow", u"aria-valuetext", u"class", u"contentEditable", u"dataFld", u"dataFormatAs", u"dataSrc", u"dir", u"disabled",
            u"hideFocus", u"id", u"implementation", u"lang", u"language", u"onactivate", u"onafterupdate", u"onbeforeactivate", u"onbeforecopy", u"onbeforecut",
            u"onbeforedeactivate", u"onbeforeeditfocus", u"onbeforepaste", u"onbeforeupdate", u"onblur", u"oncellchange", u"onclick", u"oncontextmenu", u"oncontrolselect",
            u"oncopy", u"oncuechange", u"oncut", u"ondataavailable", u"ondatasetchanged", u"ondatasetcomplete", u"ondblclick", u"ondeactivate", u"ondrag", u"ondragend",
            u"ondragenter", u"ondragleave", u"ondragover", u"ondragstart", u"ondrop", u"onerrorupdate", u"onfilterchange", u"onfocus", u"onfocusin", u"onfocusout",
            u"onhelp", u"oninvalid", u"onkeydown", u"onkeypress", u"onkeyup", u"onlayoutcomplete", u"onlosecapture", u"onmousedown", u"onmouseenter", u"onmouseleave",
            u"onmousemove", u"onmouseout", u"onmouseover", u"onmouseup", u"onmousewheel", u"onmove", u"onmoveend", u"onmovestart", u"onmsanimationend",
            u"onmsanimationiteration", u"onmsanimationstart", u"onmsmanipulationstatechanged", u"onmstransitionend", u"onmstransitionstart", u"onpage", u"onpaste",
            u"onpropertychange", u"onreadystatechange", u"onresize", u"onresizeend", u"onresizestart", u"onrowenter", u"onrowexit", u"onrowsdelete", u"onrowsinserted",
            u"onscroll", u"onselectstart", u"role", u"spellcheck", u"style", u"tabIndex", u"title", u"x-ms-acceleratorkey", u"x-ms-aria-flowfrom"
        };
        cnt = sizeof(kBuiltins) / sizeof(kBuiltins[0]);
        return kBuiltins;
    }
    bool has_attr_ci_locked(const char16_t *bn) const noexcept
    {
        std::u16string_view sv(bn);
        for (DomAttr *a : owner_->attrs_)
            if (eq_ci_u16_sv(a->name_locked(), sv)) return true;
        return false;
    }
    bool collect_unspecified_builtins_locked(std::vector<const char16_t *> &extra) const
    {
        size_t n = 0;
        const char16_t *const *tbl = builtin_attrs_table(n);
        if (!tt::try_vec_grow(extra, extra.size() + n)) return false;
        for (size_t i = 0; i < n; i++) {
            if (!has_attr_ci_locked(tbl[i])) extra.push_back(tbl[i]);
        }
        return true;
    }

    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        DomTreeLock _tlk(owner_);
        size_t n = 0, extra = 0;
        const char16_t *const *tbl = builtin_attrs_table(n);
        for (size_t i = 0; i < n; i++) if (!has_attr_ci_locked(tbl[i])) extra++;
        LONG total = (LONG)(owner_->attrs_.size() + extra);
        _tlk.unlock();
        *p = total;
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::vector<IDispatch *> snap;
        std::vector<const char16_t *> extra;
        std::shared_ptr<DomTree> cur_tree;
        DomTreeLock _tlk(owner_);
        if (!tt::try_vec_grow(snap, owner_->attrs_.size()) ||
            !collect_unspecified_builtins_locked(extra)) {
            _tlk.unlock();
            return E_OUTOFMEMORY;
        }
        for (DomAttr *a : owner_->attrs_) { a->add_ref(); snap.push_back(a); }
        cur_tree = _tlk.ptr() ? _tlk.ptr() : tree_;
        _tlk.unlock();
        size_t total = 0;
        if (__builtin_add_overflow(snap.size(), extra.size(), &total) || !tt::try_vec_grow(snap, total)) {
            for (IDispatch *d : snap) d->Release();
            return E_OUTOFMEMORY;
        }
        for (const char16_t *bn : extra) {
            std::u16string bns;
            if (!try_assign_u16(bns, bn)) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
            auto *na = new (std::nothrow) DomAttr(cur_tree, std::move(bns), {}, false, false);
            if (!na) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
            snap.push_back(na);
        }
        auto *e = new (std::nothrow) DomEnumVariant(std::move(snap));
        if (!e) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
        *p = e;
        return S_OK;
    }
    HRESULT WINAPI item(VARIANT *name, IDispatch **pdisp) override
    {
        if (!pdisp || !dom_poke(pdisp, (IDispatch *)nullptr)) return E_POINTER;
        VARIANT v{};
        if (!name || !tt_probe_peek_copy(&v, name, sizeof(v))) return E_INVALIDARG;
        DomSelfPin<DomAttrCollection> self_pin(this);
        LONG idx = -1;
        if (variant_to_long(v, idx)) {
            if (idx < 0) return E_INVALIDARG;
            DomAttr *got = nullptr;
            const char16_t *builtin_nm = nullptr;
            std::shared_ptr<DomTree> cur_tree;
            bool out_of_range = false;
            DomTreeLock _tlk(owner_);
            if ((size_t)idx < owner_->attrs_.size()) {
                got = owner_->attrs_[(size_t)idx];
                got->add_ref();
            } else {
                size_t bi = (size_t)idx - owner_->attrs_.size();
                size_t n = 0, seen = 0;
                const char16_t *const *tbl = builtin_attrs_table(n);
                for (size_t i = 0; i < n; i++) {
                    if (!has_attr_ci_locked(tbl[i])) {
                        if (seen == bi) { builtin_nm = tbl[i]; break; }
                        seen++;
                    }
                }
                if (builtin_nm) cur_tree = _tlk.ptr() ? _tlk.ptr() : tree_;
                else out_of_range = true;
            }
            _tlk.unlock();
            if (out_of_range) return E_INVALIDARG;
            if (!got && builtin_nm) {
                std::u16string bns;
                if (!try_assign_u16(bns, builtin_nm)) return E_OUTOFMEMORY;
                got = new (std::nothrow) DomAttr(std::move(cur_tree), std::move(bns), {}, false, false);
            }
            if (!got) return E_OUTOFMEMORY;
            if (!dom_poke(pdisp, static_cast<IDispatch *>(got))) { got->Release(); return E_POINTER; }
            return S_OK;
        }
        std::u16string nm;
        if (variant_to_u16(v, nm)) {
            BSTR bnm = tt_alloc_bstr(nm);
            if (!bnm) return E_OUTOFMEMORY;
            IHTMLDOMAttribute_d *a = nullptr;
            HRESULT hr = owner_->get_attr_node(bnm, &a);
            tt_SysFreeString(bnm);
            if (hr >= 0 && a) {
                if (!dom_poke(pdisp, static_cast<IDispatch *>(a))) { a->Release(); return E_POINTER; }
                return S_OK;
            }
            return E_INVALIDARG;
        }
        return E_INVALIDARG;
    }
};

static HRESULT create_attr_collection(const std::shared_ptr<DomTree> &tree, DomNode *owner, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    auto *c = new (std::nothrow) DomAttrCollection(tree, owner);
    if (!c) return E_OUTOFMEMORY;
    *ppv = c;
    return S_OK;
}

/* ================================================================== Rect, Implementation, Range, TxtRange */

class HtmlRectObj final : public IHTMLRect_d {
    LONG refs_ = 1;
    LONG left_ = 0, top_ = 0, right_ = 0, bottom_ = 0;
    SimpleDispExSub<HtmlRectObj> dispex_;
public:
    HtmlRectObj(LONG l = 0, LONG t = 0, LONG r = 0, LONG b = 0) : left_(l), top_(t), right_(r), bottom_(b), dispex_(this) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLRect_d) { AddRef(); *ppv = static_cast<IHTMLRect_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLRect_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI put_left(LONG v) override { left_ = v; return S_OK; }
    HRESULT WINAPI get_left(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = left_; return S_OK; }
    HRESULT WINAPI put_top(LONG v) override { top_ = v; return S_OK; }
    HRESULT WINAPI get_top(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = top_; return S_OK; }
    HRESULT WINAPI put_right(LONG v) override { right_ = v; return S_OK; }
    HRESULT WINAPI get_right(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = right_; return S_OK; }
    HRESULT WINAPI put_bottom(LONG v) override { bottom_ = v; return S_OK; }
    HRESULT WINAPI get_bottom(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = bottom_; return S_OK; }
};

class HtmlRectCollectionObj final : public IHTMLRectCollection_d {
    LONG refs_ = 1;
    SimpleDispExSub<HtmlRectCollectionObj> dispex_;
public:
    HtmlRectCollectionObj() : dispex_(this) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLRectCollection_d) { AddRef(); *ppv = static_cast<IHTMLRectCollection_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLRectCollection_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI get_length(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = 1; return S_OK; }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        auto *r = new (std::nothrow) HtmlRectObj();
        if (!r) return E_OUTOFMEMORY;
        std::vector<IDispatch *> items;
        items.push_back(r);
        auto *e = new (std::nothrow) DomEnumVariant(std::move(items));
        if (!e) { r->Release(); return E_OUTOFMEMORY; }
        *p = e;
        return S_OK;
    }
    HRESULT WINAPI item(VARIANT *idx, VARIANT *res) override
    {
        if (!res || !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(res);
        if (!idx || !tt_mem_readable(idx, sizeof(VARIANT))) return E_INVALIDARG;
        LONG i = -1;
        if (!variant_to_long(*idx, i) || i != 0) return E_INVALIDARG;
        auto *r = new (std::nothrow) HtmlRectObj();
        if (!r) return E_OUTOFMEMORY;
        res->vt = VT_DISPATCH; res->pdispVal = r;
        return S_OK;
    }
};

HRESULT WINAPI DomNode::Elem2Sub::getClientRects(IHTMLRectCollection_d **pRectCol)
{
    if (!pRectCol || !tt_mem_writable(pRectCol, sizeof(void *))) return E_POINTER;
    auto *obj = new (std::nothrow) HtmlRectCollectionObj();
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(pRectCol, static_cast<IHTMLRectCollection_d *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT WINAPI DomNode::Elem2Sub::getBoundingClientRect(IHTMLRect_d **pRect)
{
    if (!pRect || !tt_mem_writable(pRect, sizeof(void *))) return E_POINTER;
    auto *obj = new (std::nothrow) HtmlRectObj();
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(pRect, static_cast<IHTMLRect_d *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

class DomImplementationObj final : public IHTMLDOMImplementation_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;

    static bool supports_feature(const std::u16string &feat, const std::u16string &ver)
    {
        std::u16string f = to_lower_u16(feat);
        bool any_ver = ver.empty();
        if (f == u"html" || f == u"core") return any_ver || ver == u"1.0" || ver == u"2.0" || ver == u"3.0";
        if (f == u"xml" || f == u"views" || f == u"events" || f == u"uievents" || f == u"mouseevents" ||
            f == u"htmlevents" || f == u"mutationevents" || f == u"range" || f == u"traversal" ||
            f == u"stylesheets" || f == u"css" || f == u"css2")
            return any_ver || ver == u"1.0" || ver == u"2.0";
        if (f == u"http://www.w3.org/tr/svg11/feature#basicstructure") return any_ver || ver == u"1.1";
        return false;
    }

    struct Impl2Sub final : public IHTMLDOMImplementation2_d {
        DomImplementationObj *o_;
        explicit Impl2Sub(DomImplementationObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT n, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, nm, n, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI createDocumentType(BSTR qname, VARIANT *pub, VARIANT *sys, void **out) override
        {
            if (!out || !dom_poke(out, (void *)nullptr)) return E_POINTER;
            DomSelfPin<DomImplementationObj> self_pin(o_);
            VARIANT vpub{}, vsys{};
            bool has_pub = pub && tt_probe_peek_copy(&vpub, pub, sizeof(VARIANT));
            bool has_sys = sys && tt_probe_peek_copy(&vsys, sys, sizeof(VARIANT));
            struct DtStrings { std::u16string qn, pid, sid; };
            auto *ds = new (std::nothrow) DtStrings();
            if (!ds) return E_OUTOFMEMORY;
            tt::UnwindUndo ds_u(ds, [](void *p) { delete static_cast<DtStrings *>(p); });
            if (!read_bstr_d(qname, ds->qn) || ds->qn.empty()) {
                ds_u.end();
                delete ds;
                return E_INVALIDARG;
            }
            if (has_pub) variant_to_u16(vpub, ds->pid);
            if (has_sys) variant_to_u16(vsys, ds->sid);
            pthread_mutex_lock(&o_->tree_->mu_);
            DomNode *dt = create_node_locked(o_->tree_, DOM_NODE_DOCUMENT_TYPE, ds->qn);
            if (dt) { dt->public_id_ = std::move(ds->pid); dt->system_id_ = std::move(ds->sid); }
            pthread_mutex_unlock(&o_->tree_->mu_);
            ds_u.end();
            delete ds;
            if (!dt) return E_OUTOFMEMORY;
            void *res = nullptr;
            HRESULT hr = dt->QueryInterface(IID_IDOMDocumentType_d, &res);
            dt->Release();
            if (hr < 0) return hr;
            if (!dom_poke(out, res)) {
                if (res) static_cast<tt::IUnknown *>(res)->Release();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI createDocument(VARIANT *, VARIANT *, void *, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            pthread_mutex_lock(&o_->tree_->mu_);
            IMshtmlDocumentHost *h = o_->tree_->try_lock_host_locked();
            pthread_mutex_unlock(&o_->tree_->mu_);
            if (!h) return E_FAIL;
            HRESULT hr = h->host_create_subdoc(out);
            h->host_release_inner();
            return hr;
        }
        HRESULT WINAPI createHTMLDocument(BSTR title, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            std::u16string t;
            if (!read_bstr_d(title, t)) return E_INVALIDARG;
            pthread_mutex_lock(&o_->tree_->mu_);
            IMshtmlDocumentHost *h = o_->tree_->try_lock_host_locked();
            pthread_mutex_unlock(&o_->tree_->mu_);
            if (!h) return E_FAIL;
            HRESULT hr = h->host_create_html_doc(t, out);
            h->host_release_inner();
            return hr;
        }
        HRESULT WINAPI hasFeature(BSTR f, VARIANT v, VARIANT_BOOL *p) override { return o_->hasFeature(f, v, p); }
    };

    Impl2Sub impl2_;
    SimpleDispExSub<DomImplementationObj> dispex_;
public:
    explicit DomImplementationObj(std::shared_ptr<DomTree> tree) : tree_(std::move(tree)), impl2_(this), dispex_(this) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLDOMImplementation_d) {
            AddRef(); *ppv = static_cast<IHTMLDOMImplementation_d *>(this); return S_OK;
        }
        if (giid == IID_IHTMLDOMImplementation2_d) {
            AddRef(); *ppv = static_cast<IHTMLDOMImplementation2_d *>(&impl2_); return S_OK;
        }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLDOMImpl_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD f, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (id == 0 && (f & 2 /* DISPATCH_PROPERTYGET */)) {
            if (!res || !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(res);
            BSTR b = tt_alloc_bstr(u"[object]");
            if (!b) return E_OUTOFMEMORY;
            res->vt = VT_BSTR;
            res->bstrVal = b;
            return S_OK;
        }
        return kDispEMember;
    }
    HRESULT WINAPI hasFeature(BSTR feat, VARIANT version, VARIANT_BOOL *pf) override
    {
        if (!pf || !dom_poke(pf, (VARIANT_BOOL)VARIANT_FALSE)) return E_POINTER;
        struct HfStrings { std::u16string f, v; };
        auto *hs = new (std::nothrow) HfStrings();
        if (!hs) return E_OUTOFMEMORY;
        tt::UnwindUndo hs_u(hs, [](void *p) { delete static_cast<HfStrings *>(p); });
        if (!read_bstr_d(feat, hs->f) || hs->f.empty()) { hs_u.end(); delete hs; return S_OK; }
        bool is_null = false;
        if (variant_to_u16(version, hs->v, &is_null) && is_null) hs->v.clear();
        VARIANT_BOOL ok = supports_feature(hs->f, hs->v) ? VARIANT_TRUE : VARIANT_FALSE;
        hs_u.end();
        delete hs;
        return dom_poke(pf, ok) ? S_OK : E_POINTER;
    }
};

class DomRangeObj final : public IHTMLDOMRange_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DomNode *start_node_ = nullptr; /* AddRef'd */
    LONG start_off_ = 0;
    DomNode *end_node_ = nullptr;   /* AddRef'd */
    LONG end_off_ = 0;
    bool detached_ = false;

    ~DomRangeObj()
    {
        if (start_node_) start_node_->Release();
        if (end_node_) end_node_->Release();
        pthread_mutex_destroy(&mu_);
    }

    static LONG max_offset_locked(DomNode *n)
    {
        if (!n) return 0;
        if (n->type_ == DOM_NODE_TEXT || n->type_ == DOM_NODE_COMMENT || n->type_ == DOM_NODE_CDATA_SECTION)
            return (LONG)n->data_.size();
        return (LONG)n->children_.size();
    }

    static HRESULT node_to_doc_or_self(DomNode *n, IHTMLDOMNode_d **out)
    {
        if (!n) {
            *out = nullptr;
            return S_OK;
        }
        if (n->type_ == DOM_NODE_DOCUMENT) {
            DomTreeLock _tlk(n);
            IMshtmlDocumentHost *h = _tlk ? _tlk->try_lock_host_locked() : nullptr;
            _tlk.unlock();
            n->Release();
            if (!h) return S_OK;
            HRESULT hr = h->host_qi_doc(IID_IHTMLDOMNode_d, reinterpret_cast<void **>(out));
            h->host_release_inner();
            return hr;
        }
        if (!dom_poke(out, static_cast<IHTMLDOMNode_d *>(n))) { n->Release(); return E_POINTER; }
        return S_OK;
    }

    SimpleDispExSub<DomRangeObj> dispex_;
public:
    explicit DomRangeObj(std::shared_ptr<DomTree> tree) : tree_(std::move(tree)), dispex_(this)
    {
        pthread_mutex_lock(&tree_->mu_);
        if (tree_->root_) {
            start_node_ = tree_->root_; start_node_->add_ref();
            end_node_ = tree_->root_;   end_node_->add_ref();
        }
        pthread_mutex_unlock(&tree_->mu_);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLDOMRange_d) {
            AddRef(); *ppv = static_cast<IHTMLDOMRange_d *>(this); return S_OK;
        }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(DomRangeObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLDOMRange_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD f, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (id == 0 && (f & 2 /* DISPATCH_PROPERTYGET */)) {
            if (!res || !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(res);
            BSTR b = tt_alloc_bstr(u"[object]");
            if (!b) return E_OUTOFMEMORY;
            res->vt = VT_BSTR;
            res->bstrVal = b;
            return S_OK;
        }
        return kDispEMember;
    }

    HRESULT WINAPI get_startContainer(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *sn = nullptr;
        pthread_mutex_lock(&mu_);
        sn = start_node_; if (sn) sn->add_ref();
        pthread_mutex_unlock(&mu_);
        return node_to_doc_or_self(sn, p);
    }
    HRESULT WINAPI get_startOffset(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = tt::locked_copy(mu_, start_off_);
        return S_OK;
    }
    HRESULT WINAPI get_endContainer(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *en = nullptr;
        pthread_mutex_lock(&mu_);
        en = end_node_; if (en) en->add_ref();
        pthread_mutex_unlock(&mu_);
        return node_to_doc_or_self(en, p);
    }
    HRESULT WINAPI get_endOffset(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = tt::locked_copy(mu_, end_off_);
        return S_OK;
    }
    HRESULT WINAPI get_collapsed(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        bool c = (start_node_ == end_node_ && start_off_ == end_off_);
        pthread_mutex_unlock(&mu_);
        *p = c ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_commonAncestorContainer(IHTMLDOMNode_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        DomNode *sn = nullptr, *en = nullptr;
        pthread_mutex_lock(&mu_);
        sn = start_node_; if (sn) sn->add_ref();
        en = end_node_;   if (en) en->add_ref();
        pthread_mutex_unlock(&mu_);
        DomNode *lca = nullptr;
        if (sn == en) {
            lca = sn;
            if (lca) lca->add_ref();
        } else if (sn && en) {
            DualDomTreeLock _tlk(sn, en);
            if (_tlk.tree_a() == _tlk.tree_b()) {
                std::vector<DomNode *> ca, cb;
                bool oom = false;
                for (DomNode *x = sn; x; x = x->parent_) {
                    if (!tt::try_vec_grow(ca, ca.size() + 1)) { oom = true; break; }
                    ca.push_back(x);
                }
                for (DomNode *x = en; x && !oom; x = x->parent_) {
                    if (!tt::try_vec_grow(cb, cb.size() + 1)) { oom = true; break; }
                    cb.push_back(x);
                }
                if (oom) {
                    _tlk.unlock();
                    sn->Release();
                    en->Release();
                    return E_OUTOFMEMORY;
                }
                size_t ia = ca.size(), ib = cb.size();
                while (ia > 0 && ib > 0 && ca[ia - 1] == cb[ib - 1]) { lca = ca[ia - 1]; ia--; ib--; }
                if (lca) lca->add_ref();
            }
            _tlk.unlock();
        }
        if (sn) sn->Release();
        if (en) en->Release();
        return node_to_doc_or_self(lca, p);
    }
    HRESULT WINAPI setStart(IDispatch *refNode, LONG offset) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(refNode);
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        LONG max_off = max_offset_locked(n);
        _tlk.unlock();
        if (offset < 0 || offset > max_off) { n->Release(); return E_INVALIDARG; }
        DomNode *old_s = nullptr;
        pthread_mutex_lock(&mu_);
        old_s = start_node_;
        start_node_ = n; /* transfer downcast ref */
        start_off_ = offset;
        pthread_mutex_unlock(&mu_);
        if (old_s) old_s->Release();
        return S_OK;
    }
    HRESULT WINAPI setEnd(IDispatch *refNode, LONG offset) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(refNode);
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        LONG max_off = max_offset_locked(n);
        _tlk.unlock();
        if (offset < 0 || offset > max_off) { n->Release(); return E_INVALIDARG; }
        DomNode *old_e = nullptr;
        pthread_mutex_lock(&mu_);
        old_e = end_node_;
        end_node_ = n;
        end_off_ = offset;
        pthread_mutex_unlock(&mu_);
        if (old_e) old_e->Release();
        return S_OK;
    }
    HRESULT WINAPI setStartBefore(IDispatch *refNode) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(refNode);
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        if (_tlk.ptr() != tree_) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        DomNode *par = n->parent_;
        if (!par || !par->try_addref()) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        auto &sibs = par->children_;
        auto it = std::find(sibs.begin(), sibs.end(), n);
        LONG idx = (it != sibs.end()) ? (LONG)(it - sibs.begin()) : 0;
        _tlk.unlock();
        DomNode *old_s = nullptr;
        pthread_mutex_lock(&mu_);
        old_s = start_node_;
        start_node_ = par;
        start_off_ = idx;
        pthread_mutex_unlock(&mu_);
        if (old_s) old_s->Release();
        n->Release();
        return S_OK;
    }
    HRESULT WINAPI setStartAfter(IDispatch *refNode) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(refNode);
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        if (_tlk.ptr() != tree_) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        DomNode *par = n->parent_;
        if (!par || !par->try_addref()) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        auto &sibs = par->children_;
        auto it = std::find(sibs.begin(), sibs.end(), n);
        LONG idx = (it != sibs.end()) ? (LONG)(it - sibs.begin()) + 1 : 0;
        _tlk.unlock();
        DomNode *old_s = nullptr;
        pthread_mutex_lock(&mu_);
        old_s = start_node_;
        start_node_ = par;
        start_off_ = idx;
        pthread_mutex_unlock(&mu_);
        if (old_s) old_s->Release();
        n->Release();
        return S_OK;
    }
    HRESULT WINAPI setEndBefore(IDispatch *refNode) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(refNode);
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        if (_tlk.ptr() != tree_) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        DomNode *par = n->parent_;
        if (!par || !par->try_addref()) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        auto &sibs = par->children_;
        auto it = std::find(sibs.begin(), sibs.end(), n);
        LONG idx = (it != sibs.end()) ? (LONG)(it - sibs.begin()) : 0;
        _tlk.unlock();
        DomNode *old_e = nullptr;
        pthread_mutex_lock(&mu_);
        old_e = end_node_;
        end_node_ = par;
        end_off_ = idx;
        pthread_mutex_unlock(&mu_);
        if (old_e) old_e->Release();
        n->Release();
        return S_OK;
    }
    HRESULT WINAPI setEndAfter(IDispatch *refNode) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(refNode);
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        if (_tlk.ptr() != tree_) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        DomNode *par = n->parent_;
        if (!par || !par->try_addref()) { _tlk.unlock(); n->Release(); return E_INVALIDARG; }
        auto &sibs = par->children_;
        auto it = std::find(sibs.begin(), sibs.end(), n);
        LONG idx = (it != sibs.end()) ? (LONG)(it - sibs.begin()) + 1 : 0;
        _tlk.unlock();
        DomNode *old_e = nullptr;
        pthread_mutex_lock(&mu_);
        old_e = end_node_;
        end_node_ = par;
        end_off_ = idx;
        pthread_mutex_unlock(&mu_);
        if (old_e) old_e->Release();
        n->Release();
        return S_OK;
    }
    HRESULT WINAPI collapse(VARIANT_BOOL toStart) override
    {
        DomNode *drop = nullptr;
        pthread_mutex_lock(&mu_);
        if (toStart != VARIANT_FALSE) {
            drop = end_node_;
            end_node_ = start_node_; if (end_node_) end_node_->add_ref();
            end_off_ = start_off_;
        } else {
            drop = start_node_;
            start_node_ = end_node_; if (start_node_) start_node_->add_ref();
            start_off_ = end_off_;
        }
        pthread_mutex_unlock(&mu_);
        if (drop) drop->Release();
        return S_OK;
    }
    HRESULT WINAPI selectNode(IDispatch *refNode) override
    {
        HRESULT hr = setStartBefore(refNode);
        if (hr < 0) return hr;
        return setEndAfter(refNode);
    }
    HRESULT WINAPI selectNodeContents(IDispatch *refNode) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(refNode);
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        LONG max_off = max_offset_locked(n);
        _tlk.unlock();
        DomNode *os = nullptr, *oe = nullptr;
        pthread_mutex_lock(&mu_);
        os = start_node_; oe = end_node_;
        start_node_ = n; start_node_->add_ref();
        end_node_ = n;   end_node_->add_ref();
        start_off_ = 0;
        end_off_ = max_off;
        pthread_mutex_unlock(&mu_);
        if (os) os->Release();
        if (oe) oe->Release();
        n->Release();
        return S_OK;
    }
    HRESULT WINAPI compareBoundaryPoints(short, IDispatch *src, LONG *res) override
    {
        if (!res || !tt_mem_writable(res, sizeof(LONG))) return E_POINTER;
        *res = 0;
        if (!src || !tt_probe_com_slots(src, {})) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI deleteContents() override { return collapse(VARIANT_TRUE); }
    HRESULT WINAPI extractContents(IDispatch **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        pthread_mutex_lock(&tree_->mu_);
        DomNode *frag = create_node_locked(tree_, DOM_NODE_DOCUMENT_FRAGMENT, u"#document-fragment");
        pthread_mutex_unlock(&tree_->mu_);
        if (!frag) return E_OUTOFMEMORY;
        *out = frag;
        return S_OK;
    }
    HRESULT WINAPI cloneContents(IDispatch **out) override { return extractContents(out); }
    HRESULT WINAPI insertNode(IDispatch *newNode) override
    {
        DomSelfPin<DomRangeObj> self_pin(this);
        DomNode *nc = DomNode::downcast_node(newNode);
        if (!nc) return E_INVALIDARG;
        tt::UnwindUndo nc_u(nc, [](void *p) { static_cast<DomNode *>(p)->Release(); });
        pthread_mutex_lock(&mu_);
        DomNode *target = start_node_;
        if (target) target->add_ref();
        pthread_mutex_unlock(&mu_);
        if (!target) { nc_u.end(); nc->Release(); return E_FAIL; }
        tt::UnwindUndo t_u(target, [](void *p) { static_cast<DomNode *>(p)->Release(); });
        HRESULT hr = target->appendChild(nc, nullptr);
        t_u.end();
        target->Release();
        nc_u.end();
        nc->Release();
        return hr;
    }
    HRESULT WINAPI surroundContents(IDispatch *newParent) override { return insertNode(newParent); }
    HRESULT WINAPI cloneRange(IHTMLDOMRange_d **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        auto *r = new (std::nothrow) DomRangeObj(tree_);
        if (!r) return E_OUTOFMEMORY;
        DomNode *sn = nullptr, *en = nullptr;
        LONG so = 0, eo = 0;
        pthread_mutex_lock(&mu_);
        sn = start_node_; if (sn) sn->add_ref();
        en = end_node_;   if (en) en->add_ref();
        so = start_off_;
        eo = end_off_;
        pthread_mutex_unlock(&mu_);
        DomNode *os = r->start_node_, *oe = r->end_node_;
        r->start_node_ = sn;
        r->end_node_ = en;
        r->start_off_ = so;
        r->end_off_ = eo;
        if (os) os->Release();
        if (oe) oe->Release();
        *out = r;
        return S_OK;
    }
    HRESULT WINAPI toString(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        DomNode *sn = nullptr, *en = nullptr;
        LONG so = 0, eo = 0;
        pthread_mutex_lock(&mu_);
        sn = start_node_; if (sn) sn->add_ref();
        en = end_node_;   if (en) en->add_ref();
        so = start_off_;
        eo = end_off_;
        pthread_mutex_unlock(&mu_);
        std::u16string s;
        bool ok = true;
        if (sn && sn == en) {
            DomTreeLock _tlk(sn);
            if (sn->type_ == DOM_NODE_TEXT) {
                size_t a = (size_t)std::max<LONG>(0, std::min<LONG>(so, (LONG)sn->data_.size()));
                size_t b = (size_t)std::max<LONG>(0, std::min<LONG>(eo, (LONG)sn->data_.size()));
                if (b > a) ok = try_assign_u16(s, sn->data_.data() + a, b - a);
            } else {
                for (LONG i = so; i < eo && i < (LONG)sn->children_.size(); i++) {
                    if (!collect_text_locked_try(sn->children_[(size_t)i], s)) { ok = false; break; }
                }
            }
            _tlk.unlock();
        }
        if (sn) sn->Release();
        if (en) en->Release();
        if (!ok) return E_OUTOFMEMORY;
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI detach() override
    {
        DomNode *os = nullptr, *oe = nullptr;
        pthread_mutex_lock(&mu_);
        detached_ = true;
        os = start_node_; start_node_ = nullptr;
        oe = end_node_;   end_node_ = nullptr;
        pthread_mutex_unlock(&mu_);
        if (os) os->Release();
        if (oe) oe->Release();
        return S_OK;
    }
    HRESULT WINAPI getClientRects(IHTMLRectCollection_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        IHTMLRectCollection_d *obj = new (std::nothrow) HtmlRectCollectionObj();
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_poke_copy(p, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI getBoundingClientRect(IHTMLRect_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        IHTMLRect_d *obj = new (std::nothrow) HtmlRectObj();
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_poke_copy(p, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
};

struct TxtUnit {
    std::u16string text;
    bool is_break = false;
    bool is_space = false;
};

static bool extract_txt_units_locked(DomNode *node, std::vector<TxtUnit> &out, bool &pending_space, bool &at_line_start)
{
    if (!node) return true;
    struct Frame { DomNode *n; size_t idx; };
    std::vector<Frame> st;
    if (!tt::try_vec_grow(st, 1u)) return false;
    st.push_back({ node, 0 });
    while (!st.empty()) {
        Frame &f = st.back();
        DomNode *cur = f.n;
        if (f.idx == 0) {
            if (cur->type_ == DOM_NODE_TEXT || cur->type_ == DOM_NODE_CDATA_SECTION) {
                for (char16_t c : cur->data_) {
                    if (c == u' ' || c == u'\t' || c == u'\r' || c == u'\n') {
                        if (!at_line_start) pending_space = true;
                    } else {
                        if (pending_space) {
                            if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
                            out.push_back({ u" ", false, true });
                            pending_space = false;
                        }
                        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
                        out.push_back({ std::u16string(1, c), false, false });
                        at_line_start = false;
                    }
                }
                st.pop_back();
                continue;
            }
            if (cur->type_ == DOM_NODE_ELEMENT && cur != node) {
                if (cur->name_ == u"BR") {
                    if (pending_space) {
                        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
                        out.push_back({ u" ", false, true });
                        pending_space = false;
                    }
                    if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
                    out.push_back({ u"\r\n", true, true });
                    at_line_start = true;
                    st.pop_back();
                    continue;
                }
                if (cur->name_ == u"HR") {
                    pending_space = false;
                    if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
                    out.push_back({ u"\r\n\r\n", true, true });
                    at_line_start = true;
                    st.pop_back();
                    continue;
                }
                if (cur->name_ == u"SCRIPT" || cur->name_ == u"STYLE" || cur->name_ == u"TITLE") {
                    st.pop_back();
                    continue;
                }
            }
        }
        if (f.idx < cur->children_.size()) {
            DomNode *ch = cur->children_[f.idx++];
            if (!tt::try_vec_grow(st, st.size() + 1u)) return false;
            st.push_back({ ch, 0 });
        } else {
            st.pop_back();
        }
    }
    return true;
}

static bool get_scope_units_locked_try(DomNode *scope, std::vector<TxtUnit> &out)
{
    bool pending_space = false;
    bool at_line_start = true;
    return extract_txt_units_locked(scope, out, pending_space, at_line_start);
}

static std::vector<TxtUnit> get_scope_units_locked(DomNode *scope)
{
    std::vector<TxtUnit> out;
    get_scope_units_locked_try(scope, out);
    return out;
}

static bool write_units_back_to_scope_locked(const std::shared_ptr<DomTree> &tree, DomNode *scope,
                                             const std::vector<TxtUnit> &units, std::vector<DomNode *> &drop)
{
    if (!scope) return true;
    std::vector<DomNode *> next_ch;
    std::u16string buf;
    bool ok = true;
    auto flush_text = [&]() -> bool {
        if (!buf.empty()) {
            if (!tt::try_vec_grow(next_ch, next_ch.size() + 1u)) return false;
            DomNode *tn = create_node_locked(tree, DOM_NODE_TEXT, u"#text", buf);
            if (!tn) return false;
            tn->parent_ = scope;
            next_ch.push_back(tn);
            buf.clear();
        }
        return true;
    };
    for (const auto &u : units) {
        if (u.is_break) {
            if (!flush_text()) { ok = false; break; }
            if (!tt::try_vec_grow(next_ch, next_ch.size() + 1u)) { ok = false; break; }
            DomNode *el = create_node_locked(tree, DOM_NODE_ELEMENT, (u.text.size() >= 4) ? u"HR" : u"BR");
            if (!el) { ok = false; break; }
            el->parent_ = scope;
            next_ch.push_back(el);
        } else {
            if (!append_u16_try(buf, u.text)) { ok = false; break; }
        }
    }
    if (ok && !flush_text()) ok = false;
    if (!ok) {
        for (DomNode *ch : next_ch) ch->parent_ = nullptr;
        drop.swap(next_ch);
        return false;
    }
    drop.swap(scope->children_);
    for (DomNode *ch : drop) ch->parent_ = nullptr;
    scope->children_.swap(next_ch);
    if (tree) tree->dom_gen_++;
    return true;
}

static std::u16string units_slice_to_text(const std::vector<TxtUnit> &units, size_t s, size_t e)
{
    if (s >= e || s >= units.size()) return {};
    if (e > units.size()) e = units.size();
    /* Trident omits trailing break units at the end of a range slice */
    while (e > s && units[e - 1].is_break) e--;
    std::u16string out;
    for (size_t i = s; i < e; i++) out += units[i].text;
    return out;
}

static bool is_word_char(const TxtUnit &u)
{
    if (u.is_break || u.is_space || u.text.empty()) return false;
    char16_t c = u.text[0];
    return (c >= u'0' && c <= u'9') || (c >= u'A' && c <= u'Z') ||
           (c >= u'a' && c <= u'z') || c == u'\'' || c == u'_';
}

static std::vector<size_t> compute_word_starts(const std::vector<TxtUnit> &units)
{
    std::vector<size_t> ws;
    size_t n = units.size();
    size_t i = 0;
    while (i < n) {
        if (units[i].is_break) {
            ws.push_back(i);
            i++;
            continue;
        }
        if (units[i].is_space) {
            i++;
            continue;
        }
        ws.push_back(i);
        bool wc = is_word_char(units[i]);
        i++;
        while (i < n && !units[i].is_break && !units[i].is_space && is_word_char(units[i]) == wc) i++;
    }
    return ws;
}

struct IHTMLSelectionObject2_d : IDispatch {
    virtual HRESULT WINAPI createRangeCollection(IDispatch **rangeCollection) = 0;
    virtual HRESULT WINAPI get_typeDetail(BSTR *p) = 0;
};

struct IOleCommandTarget_dom : tt::IUnknown {
    virtual HRESULT WINAPI QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, void *prgCmds, void *pCmdText) = 0;
    virtual HRESULT WINAPI Exec(const GUID *pguidCmdGroup, DWORD nCmdID, DWORD nCmdexecopt, VARIANT *pvaIn, VARIANT *pvaOut) = 0;
};
static constexpr GUID IID_IOleCommandTarget_dom = { 0xB722BCCB, 0x4E68, 0x101B, { 0xA2,0xBC,0x00,0xAA,0x00,0x40,0x47,0x70 } };

class HtmlTxtRangeObj final : public IHTMLTxtRange_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DomNode *scope_ = nullptr;
    size_t start_ = 0;
    size_t end_ = 0;
    bool full_end_ = false; /* tracks end of scope across external edits */
    SimpleDispExSub<HtmlTxtRangeObj> dispex_;
    struct CmdTargetSub final : IOleCommandTarget_dom {
        HtmlTxtRangeObj *r_;
        explicit CmdTargetSub(HtmlTxtRangeObj *r) : r_(r) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return r_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return r_->AddRef(); }
        ULONG WINAPI Release() override { return r_->Release(); }
        HRESULT WINAPI QueryStatus(const GUID *, ULONG cCmds, void *prgCmds, void *) override
        {
            if (cCmds) {
                if (!prgCmds || !tt_probe_write_array(prgCmds, cCmds, 8)) return E_POINTER;
                uint8_t *base = static_cast<uint8_t *>(prgCmds);
                uint32_t zero = 0;
                for (ULONG i = 0; i < cCmds; i++) memcpy(base + (size_t)i * 8 + 4, &zero, sizeof(zero));
            }
            return S_OK;
        }
        HRESULT WINAPI Exec(const GUID *, DWORD, DWORD, VARIANT *, VARIANT *pvaOut) override
        {
            if (pvaOut) { if (!tt_mem_writable(pvaOut, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(pvaOut); }
            return S_OK;
        }
    };
    CmdTargetSub cmd_target_{ this };

    struct Snap {
        DomNode *sc = nullptr;
        size_t s = 0, e = 0;
        bool fe = false;
        size_t cur_start(size_t n) const { return s > n ? n : s; }
        size_t cur_end(size_t n) const { return fe ? n : (e > n ? n : e); }
    };
    Snap snapshot_self()
    {
        Snap r;
        pthread_mutex_lock(&mu_);
        r.sc = scope_; if (r.sc) r.sc->add_ref();
        r.s = start_; r.e = end_; r.fe = full_end_;
        pthread_mutex_unlock(&mu_);
        return r;
    }
    void snapshot_pair(HtmlTxtRangeObj *o, Snap &a, Snap &b)
    {
        if (o == this) {
            a = snapshot_self();
            b = a;
            if (b.sc) b.sc->add_ref();
            return;
        }
        pthread_mutex_t *m1 = &mu_, *m2 = &o->mu_;
        if (m1 > m2) std::swap(m1, m2);
        pthread_mutex_lock(m1);
        pthread_mutex_lock(m2);
        a.sc = scope_; if (a.sc) a.sc->add_ref();
        a.s = start_; a.e = end_; a.fe = full_end_;
        b.sc = o->scope_; if (b.sc) b.sc->add_ref();
        b.s = o->start_; b.e = o->end_; b.fe = o->full_end_;
        pthread_mutex_unlock(m2);
        pthread_mutex_unlock(m1);
    }

    ~HtmlTxtRangeObj() { if (scope_) scope_->Release(); pthread_mutex_destroy(&mu_); }

public:
    HtmlTxtRangeObj(std::shared_ptr<DomTree> tree, DomNode *scope, bool collapsed_at_start = false)
        : tree_(std::move(tree)), scope_(scope), dispex_(this)
    {
        __atomic_store_n(&g_txt_range_vtbl, *(void *const *)this, __ATOMIC_RELAXED);
        if (scope_) scope_->AddRef();
        if (collapsed_at_start) {
            start_ = 0; end_ = 0; full_end_ = false;
        } else if (scope_) {
            DomTreeLock _tlk(scope_);
            auto u = get_scope_units_locked(scope_);
            start_ = 0;
            end_ = u.size();
            full_end_ = true;
            _tlk.unlock();
        }
    }
    HtmlTxtRangeObj(std::shared_ptr<DomTree> tree, DomNode *scope, size_t s, size_t e, bool fe)
        : tree_(std::move(tree)), scope_(scope), start_(s), end_(e), full_end_(fe), dispex_(this)
    {
        __atomic_store_n(&g_txt_range_vtbl, *(void *const *)this, __ATOMIC_RELAXED);
        if (scope_) scope_->AddRef();
    }

    static HtmlTxtRangeObj *downcast(IHTMLTxtRange_d *r)
    {
        return static_cast<HtmlTxtRangeObj *>(dom_downcast_qi(static_cast<tt::IUnknown *>(r), IID_TitaniaTxtRange_priv,
            __atomic_load_n(&g_txt_range_vtbl, __ATOMIC_RELAXED)));
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLTxtRange_d) { AddRef(); *ppv = static_cast<IHTMLTxtRange_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        if (giid == IID_IOleCommandTarget_dom) { AddRef(); *ppv = static_cast<IOleCommandTarget_dom *>(&cmd_target_); return S_OK; }
        if (giid == IID_TitaniaTxtRange_priv) { AddRef(); *ppv = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlTxtRangeObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLTxtRange_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI get_htmlText(BSTR *p) override
    {
        Snap sn = snapshot_self();
        std::u16string s;
        bool ok = true;
        if (sn.sc) {
            DomTreeLock _tlk(sn.sc);
            ok = serialize_children_locked(sn.sc, _tlk ? _tlk->standards_mode_ : false, s);
            _tlk.unlock();
            sn.sc->Release();
        }
        if (!ok) return E_OUTOFMEMORY;
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI put_text(BSTR v) override
    {
        std::u16string repl;
        if (!read_bstr_d(v, repl)) return E_INVALIDARG;
        Snap sn = snapshot_self();
        if (!sn.sc) return S_OK;
        std::vector<TxtUnit> ins;
        if (!tt::try_vec_grow(ins, repl.size())) { sn.sc->Release(); return E_OUTOFMEMORY; }
        for (char16_t c : repl) ins.push_back({ std::u16string(1, c), false, c == u' ' });
        std::vector<DomNode *> drop;
        size_t s = 0, ins_n = ins.size();
        bool ok = true;
        DomTreeLock _tlk(sn.sc);
        std::vector<TxtUnit> units;
        ok = get_scope_units_locked_try(sn.sc, units);
        if (ok) {
            s = sn.cur_start(units.size());
            size_t e = sn.cur_end(units.size());
            if (e < s) e = s;
            size_t next_n = 0;
            std::vector<TxtUnit> next;
            if (__builtin_add_overflow(units.size() - (e - s), ins.size(), &next_n) ||
                !tt::try_vec_grow(next, next_n)) {
                ok = false;
            } else {
                next.insert(next.end(), std::make_move_iterator(units.begin()), std::make_move_iterator(units.begin() + (ptrdiff_t)s));
                next.insert(next.end(), std::make_move_iterator(ins.begin()), std::make_move_iterator(ins.end()));
                next.insert(next.end(), std::make_move_iterator(units.begin() + (ptrdiff_t)e), std::make_move_iterator(units.end()));
                ok = write_units_back_to_scope_locked(_tlk.ptr(), sn.sc, next, drop);
            }
        }
        _tlk.unlock();
        if (ok) {
            pthread_mutex_lock(&mu_);
            if (scope_ == sn.sc) {
                start_ = s + ins_n;
                end_ = start_;
                full_end_ = false;
            }
            pthread_mutex_unlock(&mu_);
        }
        sn.sc->Release();
        for (DomNode *d : drop) d->Release();
        return ok ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_text(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        Snap sn = snapshot_self();
        if (!sn.sc) return S_OK;
        DomTreeLock _tlk(sn.sc);
        auto units = get_scope_units_locked(sn.sc);
        size_t s = sn.cur_start(units.size());
        size_t e = sn.cur_end(units.size());
        std::u16string out = units_slice_to_text(units, s, e);
        _tlk.unlock();
        sn.sc->Release();
        return mshtml_alloc_bstr_opt(out, !out.empty(), p);
    }
    HRESULT WINAPI parentElement(void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        Snap sn = snapshot_self();
        if (sn.sc) {
            if (sn.sc->type_ == DOM_NODE_ELEMENT) *p = static_cast<IHTMLElement_d *>(&sn.sc->elem_);
            else sn.sc->Release();
        }
        return S_OK;
    }
    HRESULT WINAPI duplicate(IHTMLTxtRange_d **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        Snap sn = snapshot_self();
        auto t = sn.sc ? sn.sc->load_tree() : tree_;
        IHTMLTxtRange_d *r = new (std::nothrow) HtmlTxtRangeObj(t ? t : tree_, sn.sc, sn.s, sn.e, sn.fe);
        if (sn.sc) sn.sc->Release();
        if (!r) return E_OUTOFMEMORY;
        if (!tt_poke_copy(out, &r, sizeof(r))) { r->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI inRange(IHTMLTxtRange_d *other, VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        *p = VARIANT_FALSE;
        DomSelfPin<HtmlTxtRangeObj> self_pin(this);
        HtmlTxtRangeObj *o = downcast(other);
        if (!o) return E_INVALIDARG;
        Snap a, b;
        snapshot_pair(o, a, b);
        size_t n = 0;
        if (a.sc) {
            DomTreeLock _tlk(a.sc);
            n = get_scope_units_locked(a.sc).size();
            _tlk.unlock();
        }
        size_t s1 = a.cur_start(n), e1 = a.cur_end(n);
        size_t s2 = b.cur_start(n), e2 = b.cur_end(n);
        bool in = (a.sc == b.sc && s1 <= s2 && e2 <= e1);
        if (a.sc) a.sc->Release();
        if (b.sc) b.sc->Release();
        o->Release();
        VARIANT_BOOL vb = in ? VARIANT_TRUE : VARIANT_FALSE;
        return tt_probe_poke_copy(p, &vb, sizeof(vb)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI isEqual(IHTMLTxtRange_d *other, VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        *p = VARIANT_FALSE;
        DomSelfPin<HtmlTxtRangeObj> self_pin(this);
        HtmlTxtRangeObj *o = downcast(other);
        if (!o) return E_INVALIDARG;
        Snap a, b;
        snapshot_pair(o, a, b);
        size_t n = 0;
        if (a.sc) {
            DomTreeLock _tlk(a.sc);
            n = get_scope_units_locked(a.sc).size();
            _tlk.unlock();
        }
        bool eq = (a.sc == b.sc && a.cur_start(n) == b.cur_start(n) && a.cur_end(n) == b.cur_end(n));
        if (a.sc) a.sc->Release();
        if (b.sc) b.sc->Release();
        o->Release();
        VARIANT_BOOL vb = eq ? VARIANT_TRUE : VARIANT_FALSE;
        return tt_probe_poke_copy(p, &vb, sizeof(vb)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI scrollIntoView(VARIANT_BOOL) override { return S_OK; }
    HRESULT WINAPI collapse(VARIANT_BOOL start_flag) override
    {
        Snap sn = snapshot_self();
        size_t n = 0;
        if (sn.sc) {
            DomTreeLock _tlk(sn.sc);
            n = get_scope_units_locked(sn.sc).size();
            _tlk.unlock();
            sn.sc->Release();
        }
        size_t s = sn.cur_start(n), e = sn.cur_end(n);
        pthread_mutex_lock(&mu_);
        if (start_flag) { end_ = s; } else { start_ = e; end_ = e; }
        full_end_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI expand(BSTR unit_bstr, VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        *p = VARIANT_FALSE;
        std::u16string unit;
        if (!read_bstr_d(unit_bstr, unit)) return E_INVALIDARG;
        Snap sn = snapshot_self();
        std::vector<TxtUnit> units;
        if (sn.sc) {
            DomTreeLock _tlk(sn.sc);
            units = get_scope_units_locked(sn.sc);
            _tlk.unlock();
            sn.sc->Release();
        }
        size_t n = units.size();
        size_t old_s = sn.cur_start(n), old_e = sn.cur_end(n);
        size_t ns = old_s, ne = old_e;
        bool nfe = sn.fe;
        bool changed = false;
        if (tt_u16_ascii_ieq(unit, "textedit")) {
            ns = 0; ne = n;
            nfe = true;
            changed = true;
        } else if (tt_u16_ascii_ieq(unit, "character")) {
            if (ns < n) { ne = ns + 1; changed = (ns != old_s || ne != old_e); nfe = false; }
        } else if (tt_u16_ascii_ieq(unit, "word")) {
            nfe = false;
            size_t pos = old_s;
            if (pos < n) {
                /* Find word containing pos (including trailing spaces up to next word/break) */
                size_t ws = pos;
                if (units[pos].is_break) {
                    ns = pos; ne = pos + 1;
                } else if (units[pos].is_space) {
                    while (ws > 0 && !units[ws - 1].is_break && !units[ws - 1].is_space) ws--;
                    size_t we = pos;
                    while (we < n && units[we].is_space && !units[we].is_break) we++;
                    ns = ws; ne = we;
                } else {
                    bool wc = is_word_char(units[pos]);
                    while (ws > 0 && !units[ws - 1].is_break && !units[ws - 1].is_space && is_word_char(units[ws - 1]) == wc) ws--;
                    size_t we = pos;
                    while (we < n && !units[we].is_break && !units[we].is_space && is_word_char(units[we]) == wc) we++;
                    while (we < n && units[we].is_space && !units[we].is_break) we++;
                    ns = ws; ne = we;
                }
                changed = (ns != old_s || ne != old_e);
            }
        } else {
            return E_INVALIDARG;
        }
        pthread_mutex_lock(&mu_);
        start_ = ns; end_ = ne; full_end_ = nfe;
        pthread_mutex_unlock(&mu_);
        *p = changed ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }

    static LONG step_pos(const std::vector<TxtUnit> &units, size_t &pos, const std::u16string &unit, LONG count)
    {
        size_t n = units.size();
        if (tt_u16_ascii_ieq(unit, "character")) {
            int64_t cur = (int64_t)pos;
            int64_t target = cur + (int64_t)count;
            if (target < 0) target = 0;
            if (target > (int64_t)n) target = (int64_t)n;
            int64_t diff = target - cur;
            if (diff > INT32_MAX) diff = INT32_MAX;
            if (diff < INT32_MIN) diff = INT32_MIN;
            pos = (size_t)target;
            return (LONG)diff;
        }
        if (tt_u16_ascii_ieq(unit, "word")) {
            auto ws = compute_word_starts(units);
            if (ws.empty() || count == 0) return 0;
            LONG moved = 0;
            if (count > 0) {
                for (int64_t k = 0; k < (int64_t)count; k++) {
                    bool found = false;
                    for (size_t w : ws) {
                        if (w > pos) { pos = w; moved++; found = true; break; }
                    }
                    if (!found) break;
                }
            } else {
                int64_t steps = -(int64_t)count;
                for (int64_t k = 0; k < steps; k++) {
                    bool found = false;
                    for (size_t idx = ws.size(); idx > 0; idx--) {
                        if (ws[idx - 1] < pos) { pos = ws[idx - 1]; moved--; found = true; break; }
                    }
                    if (!found) break;
                }
            }
            return moved;
        }
        return 0;
    }

    HRESULT WINAPI move(BSTR unit_bstr, LONG count, LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 0;
        std::u16string unit;
        if (!read_bstr_d(unit_bstr, unit)) return E_INVALIDARG;
        Snap sn = snapshot_self();
        std::vector<TxtUnit> units;
        if (sn.sc) {
            DomTreeLock _tlk(sn.sc);
            units = get_scope_units_locked(sn.sc);
            _tlk.unlock();
            sn.sc->Release();
        }
        size_t pos = sn.cur_start(units.size());
        LONG moved = step_pos(units, pos, unit, count);
        pthread_mutex_lock(&mu_);
        start_ = pos; end_ = pos; full_end_ = false;
        pthread_mutex_unlock(&mu_);
        *p = moved;
        return S_OK;
    }
    HRESULT WINAPI moveStart(BSTR unit_bstr, LONG count, LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 0;
        std::u16string unit;
        if (!read_bstr_d(unit_bstr, unit)) return E_INVALIDARG;
        Snap sn = snapshot_self();
        std::vector<TxtUnit> units;
        if (sn.sc) {
            DomTreeLock _tlk(sn.sc);
            units = get_scope_units_locked(sn.sc);
            _tlk.unlock();
            sn.sc->Release();
        }
        size_t s = sn.cur_start(units.size());
        size_t e = sn.cur_end(units.size());
        bool nfe = sn.fe;
        LONG moved = step_pos(units, s, unit, count);
        if (s > e) { e = s; nfe = false; }
        pthread_mutex_lock(&mu_);
        start_ = s; end_ = e; full_end_ = nfe;
        pthread_mutex_unlock(&mu_);
        *p = moved;
        return S_OK;
    }
    HRESULT WINAPI moveEnd(BSTR unit_bstr, LONG count, LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 0;
        std::u16string unit;
        if (!read_bstr_d(unit_bstr, unit)) return E_INVALIDARG;
        Snap sn = snapshot_self();
        std::vector<TxtUnit> units;
        if (sn.sc) {
            DomTreeLock _tlk(sn.sc);
            units = get_scope_units_locked(sn.sc);
            _tlk.unlock();
            sn.sc->Release();
        }
        size_t s = sn.cur_start(units.size());
        size_t e = sn.cur_end(units.size());
        LONG moved = step_pos(units, e, unit, count);
        if (e < s) s = e;
        pthread_mutex_lock(&mu_);
        start_ = s; end_ = e; full_end_ = false;
        pthread_mutex_unlock(&mu_);
        *p = moved;
        return S_OK;
    }
    HRESULT WINAPI select() override
    {
        Snap sn = snapshot_self();
        DomTreeLock _tlk;
        _tlk.lock_or(sn.sc, tree_);
        size_t n = sn.sc ? get_scope_units_locked(sn.sc).size() : 0;
        size_t s = sn.cur_start(n), e = sn.cur_end(n);
        if (_tlk) _tlk->selection_type_ = (e > s) ? u"Text" : u"None";
        _tlk.unlock();
        if (sn.sc) sn.sc->Release();
        return S_OK;
    }
    HRESULT WINAPI pasteHTML(BSTR html_bstr) override
    {
        std::u16string html;
        if (!read_bstr_d(html_bstr, html)) return E_INVALIDARG;
        Snap sn = snapshot_self();
        if (!sn.sc) return S_OK;
        std::vector<DomNode *> drop;
        DomNode *tmp = nullptr;
        size_t s = 0, ins_n = 0;
        bool ok = true;
        DomTreeLock _tlk(sn.sc);
        std::vector<TxtUnit> units;
        ok = get_scope_units_locked_try(sn.sc, units);
        if (ok) {
            s = sn.cur_start(units.size());
            size_t e = sn.cur_end(units.size());
            if (e < s) e = s;
            tmp = create_node_locked(_tlk.ptr(), DOM_NODE_DOCUMENT_FRAGMENT, u"#document-fragment");
            std::vector<TxtUnit> ins;
            if (!tmp) {
                ok = false;
            } else {
                parse_html_into_parent_locked(_tlk.ptr(), tmp, html, false);
                ok = get_scope_units_locked_try(tmp, ins);
            }
            if (ok) {
                ins_n = ins.size();
                size_t next_n = 0;
                std::vector<TxtUnit> next;
                if (__builtin_add_overflow(units.size() - (e - s), ins.size(), &next_n) ||
                    !tt::try_vec_grow(next, next_n)) {
                    ok = false;
                } else {
                    next.insert(next.end(), std::make_move_iterator(units.begin()), std::make_move_iterator(units.begin() + (ptrdiff_t)s));
                    next.insert(next.end(), std::make_move_iterator(ins.begin()), std::make_move_iterator(ins.end()));
                    next.insert(next.end(), std::make_move_iterator(units.begin() + (ptrdiff_t)e), std::make_move_iterator(units.end()));
                    ok = write_units_back_to_scope_locked(_tlk.ptr(), sn.sc, next, drop);
                }
            }
        }
        _tlk.unlock();
        if (ok) {
            pthread_mutex_lock(&mu_);
            if (scope_ == sn.sc) {
                start_ = s + ins_n;
                end_ = start_;
                full_end_ = false;
            }
            pthread_mutex_unlock(&mu_);
        }
        if (tmp) tmp->Release();
        sn.sc->Release();
        for (DomNode *d : drop) d->Release();
        return ok ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI moveToElementText(void *el) override
    {
        DomSelfPin<HtmlTxtRangeObj> self_pin(this);
        DomNode *n = DomNode::downcast_node(static_cast<tt::IUnknown *>(el));
        if (!n) return E_INVALIDARG;
        DomTreeLock _tlk(n);
        size_t len = get_scope_units_locked(n).size();
        _tlk.unlock();
        pthread_mutex_lock(&mu_);
        DomNode *old = scope_;
        scope_ = n;
        start_ = 0; end_ = len; full_end_ = true;
        pthread_mutex_unlock(&mu_);
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI setEndPoint(BSTR how_bstr, IHTMLTxtRange_d *other) override
    {
        int mode = 0;
        {
            std::u16string how;
            if (!read_bstr_d(how_bstr, how)) return E_INVALIDARG;
            if (tt_u16_ascii_ieq(how, "StartToStart")) mode = 1;
            else if (tt_u16_ascii_ieq(how, "StartToEnd")) mode = 2;
            else if (tt_u16_ascii_ieq(how, "EndToStart")) mode = 3;
            else if (tt_u16_ascii_ieq(how, "EndToEnd")) mode = 4;
            else return E_INVALIDARG;
        }
        DomSelfPin<HtmlTxtRangeObj> self_pin(this);
        HtmlTxtRangeObj *o = downcast(other);
        if (!o) return E_INVALIDARG;
        Snap a, b;
        snapshot_pair(o, a, b);
        size_t n = 0;
        if (a.sc) {
            DomTreeLock _tlk(a.sc);
            n = get_scope_units_locked(a.sc).size();
            _tlk.unlock();
        }
        size_t s1 = a.cur_start(n), e1 = a.cur_end(n);
        size_t s2 = b.cur_start(n), e2 = b.cur_end(n);
        if (mode == 1) { s1 = s2; if (s1 > e1) std::swap(s1, e1); }
        else if (mode == 2) { s1 = e2; if (s1 > e1) std::swap(s1, e1); }
        else if (mode == 3) { e1 = s2; if (e1 < s1) std::swap(s1, e1); }
        else if (mode == 4) { e1 = e2; if (e1 < s1) std::swap(s1, e1); }
        pthread_mutex_lock(&mu_);
        start_ = s1; end_ = e1; full_end_ = false;
        pthread_mutex_unlock(&mu_);
        if (a.sc) a.sc->Release();
        if (b.sc) b.sc->Release();
        o->Release();
        return S_OK;
    }
    HRESULT WINAPI compareEndPoints(BSTR how_bstr, IHTMLTxtRange_d *other, LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 0;
        int mode = 0;
        {
            std::u16string how;
            if (!read_bstr_d(how_bstr, how)) return E_INVALIDARG;
            if (tt_u16_ascii_ieq(how, "StartToStart")) mode = 1;
            else if (tt_u16_ascii_ieq(how, "StartToEnd")) mode = 2;
            else if (tt_u16_ascii_ieq(how, "EndToStart")) mode = 3;
            else if (tt_u16_ascii_ieq(how, "EndToEnd")) mode = 4;
            else return E_INVALIDARG;
        }
        DomSelfPin<HtmlTxtRangeObj> self_pin(this);
        HtmlTxtRangeObj *o = downcast(other);
        if (!o) return E_INVALIDARG;
        Snap a_sn, b_sn;
        snapshot_pair(o, a_sn, b_sn);
        size_t n = 0;
        if (a_sn.sc) {
            DomTreeLock _tlk(a_sn.sc);
            n = get_scope_units_locked(a_sn.sc).size();
            _tlk.unlock();
        }
        size_t a = (mode <= 2) ? a_sn.cur_start(n) : a_sn.cur_end(n);
        size_t b = (mode == 1 || mode == 3) ? b_sn.cur_start(n) : b_sn.cur_end(n);
        if (a_sn.sc) a_sn.sc->Release();
        if (b_sn.sc) b_sn.sc->Release();
        o->Release();
        LONG cmp = (a < b) ? -1 : ((a > b) ? 1 : 0);
        return tt_probe_poke_copy(p, &cmp, sizeof(cmp)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI findText(BSTR, LONG, LONG, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI moveToPoint(LONG, LONG) override { return S_OK; }
    HRESULT WINAPI getBookmark(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI moveToBookmark(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI queryCommandSupported(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI queryCommandEnabled(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI queryCommandState(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI queryCommandIndeterm(BSTR, VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI queryCommandText(BSTR, BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI queryCommandValue(BSTR, VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI execCommand(BSTR, VARIANT_BOOL, VARIANT, VARIANT_BOOL *p) override { if (p && tt_mem_writable(p, sizeof(VARIANT_BOOL))) *p = VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI execCommandShowHelp(BSTR, VARIANT_BOOL *p) override { if (p && tt_mem_writable(p, sizeof(VARIANT_BOOL))) *p = VARIANT_FALSE; return S_OK; }
};

static HRESULT create_txt_range(const std::shared_ptr<DomTree> &tree, DomNode *scope, IHTMLTxtRange_d **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    auto *r = new (std::nothrow) HtmlTxtRangeObj(tree, scope, false);
    if (!r) return E_OUTOFMEMORY;
    if (!tt_poke(out, static_cast<IHTMLTxtRange_d *>(r))) { r->Release(); return E_POINTER; }
    return S_OK;
}

class HtmlSelectionObj final : public IHTMLSelectionObject_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    SimpleDispExSub<HtmlSelectionObj> dispex_;

    struct Sel2Sub final : public IHTMLSelectionObject2_d {
        HtmlSelectionObj *o_;
        explicit Sel2Sub(HtmlSelectionObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI createRangeCollection(IDispatch **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI get_typeDetail(BSTR *p) override { return mshtml_alloc_bstr(u"undefined", p); }
    };
    Sel2Sub sel2_;

public:
    explicit HtmlSelectionObj(std::shared_ptr<DomTree> tree) : tree_(std::move(tree)), dispex_(this), sel2_(this) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLSelectionObject_d) { AddRef(); *ppv = static_cast<IHTMLSelectionObject_d *>(this); return S_OK; }
        if (giid == IID_IHTMLSelectionObject2_d) { AddRef(); *ppv = static_cast<IHTMLSelectionObject2_d *>(&sel2_); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLSelectionObject_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI createRange(IDispatch **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        DomSelfPin<HtmlSelectionObj> self_pin(this);
        void *body = nullptr;
        tt_mshtml_dom_get_body(tree_, &body);
        DomNode *bn = DomNode::downcast_node(static_cast<tt::IUnknown *>(body));
        if (body) static_cast<tt::IUnknown *>(body)->Release();
        auto *tr = new (std::nothrow) HtmlTxtRangeObj(tree_, bn, true /* collapsed */);
        if (bn) bn->Release();
        if (!tr) return E_OUTOFMEMORY;
        if (!dom_poke(out, static_cast<IDispatch *>(tr))) { tr->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI empty() override
    {
        pthread_mutex_lock(&tree_->mu_); tree_->selection_type_ = u"None"; pthread_mutex_unlock(&tree_->mu_);
        return S_OK;
    }
    HRESULT WINAPI clear() override
    {
        pthread_mutex_lock(&tree_->mu_); tree_->selection_type_ = u"None"; pthread_mutex_unlock(&tree_->mu_);
        return S_OK;
    }
    HRESULT WINAPI get_type(BSTR *p) override
    {
        pthread_mutex_lock(&tree_->mu_);
        std::u16string t = tree_->selection_type_;
        pthread_mutex_unlock(&tree_->mu_);
        return mshtml_alloc_bstr(t, p);
    }
};

/* ================================================================== Typed HTML Elements */

#define TYPED_DISPATCH_DELEGATE(node_ptr) \
    HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return (node_ptr)->QueryInterface(r, p); } \
    ULONG WINAPI AddRef() override { return (node_ptr)->AddRef(); } \
    ULONG WINAPI Release() override { return (node_ptr)->Release(); } \
    HRESULT WINAPI GetTypeInfoCount(UINT *c) override { return (node_ptr)->GetTypeInfoCount(c); } \
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return (node_ptr)->GetTypeInfo(i, l, t); } \
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return (node_ptr)->GetIDsOfNames(r, nm, c, l, d); } \
    HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return (node_ptr)->Invoke(id, r, l, f, dp, vr, ei, ae); }

struct HtmlHtmlSub final : ITypedElemSub, IHTMLHtmlElement_d {
    DomNode *n_; explicit HtmlHtmlSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLHtmlElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLHtmlElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_version(BSTR v) override { return n_->set_attr_bstr(u"version", v); }
    HRESULT WINAPI get_version(BSTR *p) override { return n_->get_attr_bstr_opt(u"version", p); }
};

struct HtmlHeadSub final : ITypedElemSub, IHTMLHeadElement_d {
    DomNode *n_; explicit HtmlHeadSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLHeadElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLHeadElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_profile(BSTR v) override { return n_->set_attr_bstr(u"profile", v); }
    HRESULT WINAPI get_profile(BSTR *p) override { return n_->get_attr_bstr_opt(u"profile", p); }
};

struct HtmlTitleSub final : ITypedElemSub, IHTMLTitleElement_d {
    DomNode *n_; explicit HtmlTitleSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLTitleElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLTitleElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_text(BSTR v) override { return n_->elem_put_inner_text(v); }
    HRESULT WINAPI get_text(BSTR *p) override { return n_->elem_get_inner_text(p); }
};

struct HtmlBodySub final : ITypedElemSub {
    DomNode *n_;
    struct BodyIf final : IHTMLBodyElement_d {
        DomNode *n_; explicit BodyIf(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI put_background(BSTR v) override { return n_->set_attr_bstr(u"background", v); }
        HRESULT WINAPI get_background(BSTR *p) override { return n_->get_attr_bstr_opt(u"background", p); }
        HRESULT WINAPI put_bgProperties(BSTR v) override { return n_->set_attr_bstr(u"bgproperties", v); }
        HRESULT WINAPI get_bgProperties(BSTR *p) override { return n_->get_attr_bstr_opt(u"bgproperties", p); }
        HRESULT WINAPI put_leftMargin(VARIANT v) override { return n_->set_var_attr(u"leftmargin", v); }
        HRESULT WINAPI get_leftMargin(VARIANT *p) override { return n_->get_var_attr(u"leftmargin", p); }
        HRESULT WINAPI put_topMargin(VARIANT v) override { return n_->set_var_attr(u"topmargin", v); }
        HRESULT WINAPI get_topMargin(VARIANT *p) override { return n_->get_var_attr(u"topmargin", p); }
        HRESULT WINAPI put_rightMargin(VARIANT v) override { return n_->set_var_attr(u"rightmargin", v); }
        HRESULT WINAPI get_rightMargin(VARIANT *p) override { return n_->get_var_attr(u"rightmargin", p); }
        HRESULT WINAPI put_bottomMargin(VARIANT v) override { return n_->set_var_attr(u"bottommargin", v); }
        HRESULT WINAPI get_bottomMargin(VARIANT *p) override { return n_->get_var_attr(u"bottommargin", p); }
        HRESULT WINAPI put_noWrap(VARIANT_BOOL v) override { return n_->set_bool_attr(u"nowrap", v != VARIANT_FALSE); }
        HRESULT WINAPI get_noWrap(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"nowrap", p); }
        HRESULT WINAPI put_bgColor(VARIANT v) override { return n_->set_var_attr(u"bgcolor", v); }
        HRESULT WINAPI get_bgColor(VARIANT *p) override { return n_->get_var_attr(u"bgcolor", p); }
        HRESULT WINAPI put_text(VARIANT v) override { return n_->set_var_attr(u"text", v); }
        HRESULT WINAPI get_text(VARIANT *p) override { return n_->get_var_attr(u"text", p); }
        HRESULT WINAPI put_link(VARIANT v) override { return n_->set_var_attr(u"link", v); }
        HRESULT WINAPI get_link(VARIANT *p) override { return n_->get_var_attr(u"link", p); }
        HRESULT WINAPI put_vLink(VARIANT v) override { return n_->set_var_attr(u"vlink", v); }
        HRESULT WINAPI get_vLink(VARIANT *p) override { return n_->get_var_attr(u"vlink", p); }
        HRESULT WINAPI put_aLink(VARIANT v) override { return n_->set_var_attr(u"alink", v); }
        HRESULT WINAPI get_aLink(VARIANT *p) override { return n_->get_var_attr(u"alink", p); }
        HRESULT WINAPI put_onload(VARIANT v) override { return n_->put_ev_on(u"load", v); }
        HRESULT WINAPI get_onload(VARIANT *p) override { return n_->get_ev_on(u"load", p); }
        HRESULT WINAPI put_onunload(VARIANT v) override { return n_->put_ev_on(u"unload", v); }
        HRESULT WINAPI get_onunload(VARIANT *p) override { return n_->get_ev_on(u"unload", p); }
        HRESULT WINAPI put_scroll(BSTR v) override { return n_->set_attr_bstr(u"scroll", v); }
        HRESULT WINAPI get_scroll(BSTR *p) override { return n_->get_attr_bstr_opt(u"scroll", p); }
        HRESULT WINAPI put_onselect(VARIANT v) override { return n_->put_ev_on(u"select", v); }
        HRESULT WINAPI get_onselect(VARIANT *p) override { return n_->get_ev_on(u"select", p); }
        HRESULT WINAPI put_onbeforeunload(VARIANT v) override { return n_->put_ev_on(u"beforeunload", v); }
        HRESULT WINAPI get_onbeforeunload(VARIANT *p) override { return n_->get_ev_on(u"beforeunload", p); }
        HRESULT WINAPI createTextRange(IHTMLTxtRange_d **range) override { return create_txt_range(n_->load_tree(), n_, range); }
    };
    struct TextContIf final : IHTMLTextContainer_d {
        DomNode *n_; explicit TextContIf(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI createControlRange(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_scrollHeight(LONG *p) override { return n_->elem2_.get_scrollHeight(p); }
        HRESULT WINAPI get_scrollWidth(LONG *p) override  { return n_->elem2_.get_scrollWidth(p); }
        HRESULT WINAPI put_scrollTop(LONG v) override     { return n_->elem2_.put_scrollTop(v); }
        HRESULT WINAPI get_scrollTop(LONG *p) override    { return n_->elem2_.get_scrollTop(p); }
        HRESULT WINAPI put_scrollLeft(LONG v) override    { return n_->elem2_.put_scrollLeft(v); }
        HRESULT WINAPI get_scrollLeft(LONG *p) override   { return n_->elem2_.get_scrollLeft(p); }
        HRESULT WINAPI put_onscroll(VARIANT v) override   { return n_->elem2_.put_onscroll(v); }
        HRESULT WINAPI get_onscroll(VARIANT *p) override  { return n_->elem2_.get_onscroll(p); }
    };
    BodyIf body_; TextContIf tc_;
    explicit HtmlBodySub(DomNode *n) : n_(n), body_(n), tc_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLBodyElement_d)   { n_->AddRef(); *ppv = static_cast<IHTMLBodyElement_d *>(&body_); return S_OK; }
        if (iid == IID_IHTMLTextContainer_d) { n_->AddRef(); *ppv = static_cast<IHTMLTextContainer_d *>(&tc_); return S_OK; }
        return E_NOINTERFACE;
    }
};

static MshtmlParsedUrl parse_elem_href(DomNode *n)
{
    DomTreeLock _tlk(n);
    std::u16string raw;
    n->get_attr_locked(u"href", raw);
    IMshtmlDocumentHost *h = _tlk->try_lock_host_locked();
    _tlk.unlock();
    std::u16string base;
    if (h) { base = h->host_get_url(); h->host_release_inner(); }
    if (raw.empty()) return MshtmlParsedUrl{};
    if (raw.find(u':') == std::u16string::npos && !base.empty()) {
        size_t sl = base.rfind(u'/');
        if (sl != std::u16string::npos && sl > 6) {
            if (raw[0] == u'#') raw = base + raw;
            else if (raw[0] == u'/') {
                size_t scheme_end = base.find(u"://");
                size_t host_end = (scheme_end != std::u16string::npos) ? base.find(u'/', scheme_end + 3) : std::u16string::npos;
                raw = (host_end != std::u16string::npos ? base.substr(0, host_end) : base) + raw;
            } else raw = base.substr(0, sl + 1) + raw;
        }
    }
    return tt_mshtml_parse_url(raw);
}

static std::u16string rebuild_elem_href(const MshtmlParsedUrl &p)
{
    if (p.hierarchical) {
        std::u16string scheme = p.protocol;
        if (!scheme.empty() && scheme.back() == u':') scheme.pop_back();
        const char16_t *def_port = (scheme == u"http") ? u"80" : (scheme == u"https") ? u"443" : (scheme == u"ftp") ? u"21" : nullptr;
        std::u16string u = p.protocol + u"//";
        if (p.has_host) {
            u += p.hostname;
            if (p.has_port && !p.port.empty() && (!def_port || p.port != def_port))
                u += u":" + p.port;
        }
        u += u"/";
        if (!p.pathname.empty() && p.pathname[0] == u'/') u += p.pathname.substr(1);
        else u += p.pathname;
        if (p.has_search) u += p.search;
        if (p.has_hash) u += p.hash;
        return u;
    }
    std::u16string u = p.protocol + p.pathname;
    if (p.has_search) u += p.search;
    if (p.has_hash) u += p.hash;
    return u;
}

static bool valid_href_port(const std::u16string &s)
{
    if (s.empty() || s.size() > 5) return false;
    unsigned v = 0;
    for (char16_t c : s) { if (c < u'0' || c > u'9') return false; v = v * 10u + (unsigned)(c - u'0'); }
    return v <= 65535u;
}

enum HrefPart { HP_HOST, HP_HOSTNAME, HP_PATHNAME, HP_PORT, HP_PROTOCOL, HP_SEARCH, HP_HASH };

static HRESULT set_elem_href_part(DomNode *n, HrefPart part, BSTR v)
{
    std::u16string s;
    if (v && !read_bstr_d(v, s)) return E_INVALIDARG;
    MshtmlParsedUrl u = parse_elem_href(n);
    if (u.href.empty() && part != HP_PROTOCOL) return S_OK;
    switch (part) {
    case HP_PROTOCOL:
        if (s.empty()) return E_INVALIDARG;
        s = tt_u16_ascii_lower(s);
        if (s.back() != u':') s.push_back(u':');
        u.protocol = std::move(s);
        break;
    case HP_HOST: {
        if (!u.has_host) return S_OK;
        size_t col = s.rfind(u':');
        if (col != std::u16string::npos && (s.empty() || s[0] != u'[' || s.find(u']') < col)) {
            std::u16string pp = s.substr(col + 1);
            if (!pp.empty() && !valid_href_port(pp)) return E_INVALIDARG;
            u.hostname = tt_u16_ascii_lower(s.substr(0, col));
            u.port = std::move(pp);
            u.has_port = !u.port.empty();
        } else {
            u.hostname = tt_u16_ascii_lower(s);
            u.port.clear();
            u.has_port = false;
        }
        break;
    }
    case HP_HOSTNAME:
        if (!u.has_host) return S_OK;
        u.hostname = tt_u16_ascii_lower(s);
        break;
    case HP_PORT:
        if (!s.empty() && !valid_href_port(s)) return E_INVALIDARG;
        if (!u.has_host) return S_OK;
        u.port = std::move(s);
        u.has_port = !u.port.empty();
        break;
    case HP_PATHNAME:
        u.pathname = (!s.empty() && s[0] == u'/' && u.hierarchical) ? s.substr(1) : s;
        break;
    case HP_SEARCH:
        if (s.empty()) { u.search.clear(); u.has_search = false; }
        else { u.search = (s[0] == u'?') ? s : (std::u16string(u"?") + s); u.has_search = true; }
        break;
    case HP_HASH:
        if (s.empty()) { u.hash.clear(); u.has_hash = false; }
        else { u.hash = (s[0] == u'#') ? s : (std::u16string(u"#") + s); u.has_hash = true; }
        break;
    }
    std::u16string rebuilt = rebuild_elem_href(u);
    BSTR b = tt_alloc_bstr(rebuilt);
    if (!b) return E_OUTOFMEMORY;
    HRESULT hr = n->set_attr_bstr(u"href", b);
    tt_SysFreeString(b);
    return hr;
}

struct HtmlAnchorSub final : ITypedElemSub, IHTMLAnchorElement_d {
    DomNode *n_; explicit HtmlAnchorSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLAnchorElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLAnchorElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_href(BSTR v) override { return n_->set_attr_bstr(u"href", v); }
    HRESULT WINAPI get_href(BSTR *p) override
    {
        auto u = parse_elem_href(n_);
        return mshtml_alloc_bstr_opt(u.href, !u.href.empty(), p);
    }
    HRESULT WINAPI put_target(BSTR v) override { return n_->set_attr_bstr(u"target", v); }
    HRESULT WINAPI get_target(BSTR *p) override { return n_->get_attr_bstr_opt(u"target", p); }
    HRESULT WINAPI put_rel(BSTR v) override { return n_->set_attr_bstr(u"rel", v); }
    HRESULT WINAPI get_rel(BSTR *p) override { return n_->get_attr_bstr_opt(u"rel", p); }
    HRESULT WINAPI put_rev(BSTR v) override { return n_->set_attr_bstr(u"rev", v); }
    HRESULT WINAPI get_rev(BSTR *p) override { return n_->get_attr_bstr_opt(u"rev", p); }
    HRESULT WINAPI put_urn(BSTR v) override { return n_->set_attr_bstr(u"urn", v); }
    HRESULT WINAPI get_urn(BSTR *p) override { return n_->get_attr_bstr_opt(u"urn", p); }
    HRESULT WINAPI put_Methods(BSTR v) override { return n_->set_attr_bstr(u"methods", v); }
    HRESULT WINAPI get_Methods(BSTR *p) override { return n_->get_attr_bstr_opt(u"methods", p); }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI put_host(BSTR v) override { return set_elem_href_part(n_, HP_HOST, v); }
    HRESULT WINAPI get_host(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.host, u.has_host, p); }
    HRESULT WINAPI put_hostname(BSTR v) override { return set_elem_href_part(n_, HP_HOSTNAME, v); }
    HRESULT WINAPI get_hostname(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.hostname, u.has_host, p); }
    HRESULT WINAPI put_pathname(BSTR v) override { return set_elem_href_part(n_, HP_PATHNAME, v); }
    HRESULT WINAPI get_pathname(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.pathname, !u.pathname.empty(), p); }
    HRESULT WINAPI put_port(BSTR v) override { return set_elem_href_part(n_, HP_PORT, v); }
    HRESULT WINAPI get_port(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.port, u.has_port, p); }
    HRESULT WINAPI put_protocol(BSTR v) override { return set_elem_href_part(n_, HP_PROTOCOL, v); }
    HRESULT WINAPI get_protocol(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.protocol, !u.protocol.empty(), p); }
    HRESULT WINAPI put_search(BSTR v) override { return set_elem_href_part(n_, HP_SEARCH, v); }
    HRESULT WINAPI get_search(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.search, u.has_search, p); }
    HRESULT WINAPI put_hash(BSTR v) override { return set_elem_href_part(n_, HP_HASH, v); }
    HRESULT WINAPI get_hash(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.hash, u.has_hash, p); }
    HRESULT WINAPI put_onblur(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onblur(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_onfocus(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onfocus(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_accessKey(BSTR v) override { return n_->set_attr_bstr(u"accesskey", v); }
    HRESULT WINAPI get_accessKey(BSTR *p) override { return n_->get_attr_bstr_opt(u"accesskey", p); }
    HRESULT WINAPI get_protocolLong(BSTR *p) override { return mshtml_alloc_bstr(u"Unknown Protocol", p); }
    HRESULT WINAPI get_mimeType(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI get_nameProp(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI put_tabIndex(short v) override { return n_->elem2_.put_tabIndex(v); }
    HRESULT WINAPI get_tabIndex(short *p) override { return n_->elem2_.get_tabIndex(p); }
    HRESULT WINAPI focus() override { return S_OK; }
    HRESULT WINAPI blur() override { return S_OK; }
};

struct HtmlAreaSub final : ITypedElemSub, IHTMLAreaElement_d {
    DomNode *n_; explicit HtmlAreaSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLAreaElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLAreaElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_shape(BSTR v) override { return n_->set_attr_bstr(u"shape", v); }
    HRESULT WINAPI get_shape(BSTR *p) override { return n_->get_attr_bstr_opt(u"shape", p); }
    HRESULT WINAPI put_coords(BSTR v) override { return n_->set_attr_bstr(u"coords", v); }
    HRESULT WINAPI get_coords(BSTR *p) override { return n_->get_attr_bstr_opt(u"coords", p); }
    HRESULT WINAPI put_href(BSTR v) override { return n_->set_attr_bstr(u"href", v); }
    HRESULT WINAPI get_href(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.href, !u.href.empty(), p); }
    HRESULT WINAPI put_target(BSTR v) override { return n_->set_attr_bstr(u"target", v); }
    HRESULT WINAPI get_target(BSTR *p) override { return n_->get_attr_bstr_opt(u"target", p); }
    HRESULT WINAPI put_alt(BSTR v) override { return n_->set_attr_bstr(u"alt", v); }
    HRESULT WINAPI get_alt(BSTR *p) override { return n_->get_attr_bstr_opt(u"alt", p); }
    HRESULT WINAPI put_noHref(VARIANT_BOOL v) override { return n_->set_bool_attr(u"nohref", v != VARIANT_FALSE); }
    HRESULT WINAPI get_noHref(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"nohref", p); }
    HRESULT WINAPI put_host(BSTR v) override { return set_elem_href_part(n_, HP_HOST, v); }
    HRESULT WINAPI get_host(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.host, u.has_host, p); }
    HRESULT WINAPI put_hostname(BSTR v) override { return set_elem_href_part(n_, HP_HOSTNAME, v); }
    HRESULT WINAPI get_hostname(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.hostname, u.has_host, p); }
    HRESULT WINAPI put_pathname(BSTR v) override { return set_elem_href_part(n_, HP_PATHNAME, v); }
    HRESULT WINAPI get_pathname(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.pathname, !u.pathname.empty(), p); }
    HRESULT WINAPI put_port(BSTR v) override { return set_elem_href_part(n_, HP_PORT, v); }
    HRESULT WINAPI get_port(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.port, u.has_port, p); }
    HRESULT WINAPI put_protocol(BSTR v) override { return set_elem_href_part(n_, HP_PROTOCOL, v); }
    HRESULT WINAPI get_protocol(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.protocol, !u.protocol.empty(), p); }
    HRESULT WINAPI put_search(BSTR v) override { return set_elem_href_part(n_, HP_SEARCH, v); }
    HRESULT WINAPI get_search(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.search, u.has_search, p); }
    HRESULT WINAPI put_hash(BSTR v) override { return set_elem_href_part(n_, HP_HASH, v); }
    HRESULT WINAPI get_hash(BSTR *p) override { auto u = parse_elem_href(n_); return mshtml_alloc_bstr_opt(u.hash, u.has_hash, p); }
    HRESULT WINAPI put_onblur(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onblur(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_onfocus(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onfocus(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_tabIndex(short v) override { return n_->elem2_.put_tabIndex(v); }
    HRESULT WINAPI get_tabIndex(short *p) override { return n_->elem2_.get_tabIndex(p); }
    HRESULT WINAPI focus() override { return S_OK; }
    HRESULT WINAPI blur() override { return S_OK; }
};

static HRESULT get_ancestor_form(DomNode *n, IHTMLFormElement_d **p)
{
    if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
    *p = nullptr;
    DomTreeLock _tlk(n);
    DomNode *f = n->find_ancestor_tag_locked(u"FORM");
    if (f && !f->try_addref()) f = nullptr;
    _tlk.unlock();
    if (!f) return S_OK;
    HRESULT hr = f->QueryInterface(IID_IHTMLFormElement_d, reinterpret_cast<void **>(p));
    f->Release();
    return hr;
}

struct HtmlButtonSub final : ITypedElemSub, IHTMLButtonElement_d {
    DomNode *n_; explicit HtmlButtonSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLButtonElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLButtonElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI get_type(BSTR *p) override
    {
        DomTreeLock _tlk(n_);
        std::u16string t;
        bool has = n_->get_attr_locked(u"type", t);
        std::u16string lo = to_lower_u16(t);
        if (!has || (lo != u"button" && lo != u"reset" && lo != u"submit"))
            lo = (_tlk->document_mode_ >= 8.0f) ? u"submit" : u"button";
        _tlk.unlock();
        return mshtml_alloc_bstr(lo, p);
    }
    HRESULT WINAPI put_value(BSTR v) override { return n_->set_attr_bstr(u"value", v); }
    HRESULT WINAPI get_value(BSTR *p) override { return n_->get_attr_bstr_opt(u"value", p); }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI put_status(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_status(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_disabled(VARIANT_BOOL v) override { return n_->elem3_.put_disabled(v); }
    HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override { return n_->elem3_.get_disabled(p); }
    HRESULT WINAPI get_form(IHTMLFormElement_d **p) override { return get_ancestor_form(n_, p); }
    HRESULT WINAPI createTextRange(IHTMLTxtRange_d **r) override { return create_txt_range(n_->load_tree(), n_, r); }
};

struct HtmlFormSub final : ITypedElemSub, IHTMLFormElement_d {
    DomNode *n_; explicit HtmlFormSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLFormElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLFormElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_action(BSTR v) override { return n_->set_attr_bstr(u"action", v); }
    HRESULT WINAPI get_action(BSTR *p) override { return n_->get_attr_bstr_opt(u"action", p); }
    HRESULT WINAPI put_dir(BSTR v) override { return n_->set_attr_bstr(u"dir", v); }
    HRESULT WINAPI get_dir(BSTR *p) override { return n_->get_attr_bstr_opt(u"dir", p); }
    HRESULT WINAPI put_encoding(BSTR v) override { return n_->set_attr_bstr(u"enctype", v); }
    HRESULT WINAPI get_encoding(BSTR *p) override { return n_->get_attr_bstr_def(u"enctype", u"application/x-www-form-urlencoded", p); }
    HRESULT WINAPI put_method(BSTR v) override { return n_->set_attr_bstr(u"method", v); }
    HRESULT WINAPI get_method(BSTR *p) override { return n_->get_attr_bstr_def(u"method", u"get", p); }
    HRESULT WINAPI get_elements(IDispatch **p) override { return create_elem_collection(n_->load_tree(), n_, 106, {}, reinterpret_cast<void **>(p)); }
    HRESULT WINAPI put_target(BSTR v) override { return n_->set_attr_bstr(u"target", v); }
    HRESULT WINAPI get_target(BSTR *p) override { return n_->get_attr_bstr_opt(u"target", p); }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI put_onsubmit(VARIANT v) override { return n_->put_ev_on(u"submit", v); }
    HRESULT WINAPI get_onsubmit(VARIANT *p) override { return n_->get_ev_on(u"submit", p); }
    HRESULT WINAPI put_onreset(VARIANT v) override { return n_->put_ev_on(u"reset", v); }
    HRESULT WINAPI get_onreset(VARIANT *p) override { return n_->get_ev_on(u"reset", p); }
    HRESULT WINAPI submit() override
    {
        std::u16string action, method, query;
        struct FormPair { std::u16string nm, val; };
        std::vector<FormPair> fields;
        IMshtmlDocumentHost *h = nullptr;
        bool ok = true;
        {
            DomTreeLock _tlk(n_);
            n_->get_attr_locked(u"action", action);
            n_->get_attr_locked(u"method", method);
            h = _tlk->try_lock_host_locked();
            std::vector<DomNode *> st;
            if (!tt::try_vec_grow(st, n_->children_.size())) {
                ok = false;
            } else {
                for (size_t i = n_->children_.size(); i > 0; i--) st.push_back(n_->children_[i - 1]);
            }
            while (ok && !st.empty()) {
                DomNode *cur = st.back(); st.pop_back();
                if (cur->type_ == DOM_NODE_ELEMENT && !cur->has_attr_locked(u"disabled")) {
                    DomAttr *nm_a = cur->find_attr_locked(u"name");
                    if (nm_a && !nm_a->value_locked().empty()) {
                        std::u16string val;
                        bool include = false;
                        if (cur->name_ == u"INPUT") {
                            DomAttr *ty_a = cur->find_attr_locked(u"type");
                            std::u16string_view ty = ty_a ? std::u16string_view(ty_a->value_locked()) : std::u16string_view();
                            if (eq_ci_u16_sv(ty, u"checkbox") || eq_ci_u16_sv(ty, u"radio")) {
                                bool ck = cur->checked_dirty_ ? cur->cur_checked_ : cur->has_attr_locked(u"checked");
                                if (ck) {
                                    include = true;
                                    if (cur->value_dirty_) ok = try_assign_u16(val, cur->cur_value_);
                                    else if (DomAttr *va = cur->find_attr_locked(u"value")) ok = try_assign_u16(val, va->value_locked());
                                    else val = u"on";
                                }
                            } else if (!eq_ci_u16_sv(ty, u"submit") && !eq_ci_u16_sv(ty, u"reset") && !eq_ci_u16_sv(ty, u"button")) {
                                include = true;
                                if (cur->value_dirty_) ok = try_assign_u16(val, cur->cur_value_);
                                else if (DomAttr *va = cur->find_attr_locked(u"value")) ok = try_assign_u16(val, va->value_locked());
                            }
                        } else if (cur->name_ == u"TEXTAREA") {
                            include = true;
                            ok = cur->value_dirty_ ? try_assign_u16(val, cur->cur_value_) : collect_text_locked_try(cur, val);
                        } else if (cur->name_ == u"SELECT") {
                            for (DomNode *ch : cur->children_) {
                                if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"OPTION") {
                                    bool sel = ch->selected_dirty_ ? ch->cur_selected_ : ch->has_attr_locked(u"selected");
                                    if (sel) {
                                        include = true;
                                        if (DomAttr *va = ch->find_attr_locked(u"value")) ok = try_assign_u16(val, va->value_locked());
                                        else ok = collect_text_locked_try(ch, val);
                                        break;
                                    }
                                }
                            }
                        }
                        if (ok && include) {
                            std::u16string nm;
                            if (!try_assign_u16(nm, nm_a->value_locked()) ||
                                !tt::try_vec_grow(fields, fields.size() + 1u)) {
                                ok = false;
                            } else {
                                fields.push_back({ std::move(nm), std::move(val) });
                            }
                        }
                    }
                }
                if (!ok) break;
                size_t need = 0;
                if (__builtin_add_overflow(st.size(), cur->children_.size(), &need) || !tt::try_vec_grow(st, need)) {
                    ok = false;
                    break;
                }
                for (size_t i = cur->children_.size(); i > 0; i--) st.push_back(cur->children_[i - 1]);
            }
        }
        if (!ok) {
            if (h) h->host_release_inner();
            return E_OUTOFMEMORY;
        }
        auto url_enc = [](const std::u16string &s) -> std::u16string {
            std::string u8 = tt_u16_to_utf8(s.c_str(), s.size());
            std::string enc;
            for (unsigned char c : u8) {
                if (c == ' ') enc.push_back('+');
                else if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                         c == '-' || c == '_' || c == '.' || c == '*') enc.push_back((char)c);
                else tt_pct_append_byte(enc, c);
            }
            return tt_utf8_to_u16(enc.data(), enc.size());
        };
        for (const auto &fp : fields) {
            if (!query.empty()) query.push_back(u'&');
            query += url_enc(fp.nm) + u"=" + url_enc(fp.val);
        }
        if (h) {
            std::u16string base = h->host_get_url();
            std::u16string target = action.empty() ? base : action;
            if (!target.empty() && to_lower_u16(method) != u"post" && !query.empty()) {
                size_t hash_pos = target.find(u'#');
                std::u16string frag;
                if (hash_pos != std::u16string::npos) { frag = target.substr(hash_pos); target.erase(hash_pos); }
                target += (target.find(u'?') != std::u16string::npos ? u"&" : u"?") + query + frag;
            }
            if (!target.empty()) {
                h->host_set_url(tt_mshtml_parse_url(target).href);
                h->host_post_nav_ready(false, false);
            }
            h->host_release_inner();
        }
        return S_OK;
    }
    HRESULT WINAPI reset() override
    {
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> st;
        if (!tt::try_vec_grow(st, n_->children_.size())) { _tlk.unlock(); return E_OUTOFMEMORY; }
        for (size_t i = n_->children_.size(); i > 0; i--) st.push_back(n_->children_[i - 1]);
        while (!st.empty()) {
            DomNode *cur = st.back(); st.pop_back();
            if (cur->type_ == DOM_NODE_ELEMENT) {
                if (cur->name_ == u"INPUT") {
                    cur->value_dirty_ = false;
                    cur->cur_value_.clear();
                    cur->checked_dirty_ = false;
                    cur->cur_checked_ = false;
                    cur->indeterminate_ = false;
                } else if (cur->name_ == u"TEXTAREA") {
                    cur->value_dirty_ = false;
                    cur->cur_value_.clear();
                } else if (cur->name_ == u"OPTION") {
                    cur->selected_dirty_ = false;
                    cur->cur_selected_ = false;
                }
            }
            size_t need = 0;
            if (__builtin_add_overflow(st.size(), cur->children_.size(), &need) || !tt::try_vec_grow(st, need)) {
                _tlk.unlock();
                return E_OUTOFMEMORY;
            }
            for (size_t i = cur->children_.size(); i > 0; i--) st.push_back(cur->children_[i - 1]);
        }
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI put_length(LONG) override { return E_NOTIMPL; }
    HRESULT WINAPI get_length(LONG *p) override
    {
        IHTMLElementCollection_d *col = nullptr;
        HRESULT hr = create_elem_collection(n_->load_tree(), n_, 106, {}, reinterpret_cast<void **>(&col));
        if (hr < 0) return hr;
        hr = col->get_length(p);
        col->Release();
        return hr;
    }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        IHTMLElementCollection_d *col = nullptr;
        HRESULT hr = create_elem_collection(n_->load_tree(), n_, 106, {}, reinterpret_cast<void **>(&col));
        if (hr < 0) return hr;
        hr = col->get__newEnum(p);
        col->Release();
        return hr;
    }
    HRESULT WINAPI item(VARIANT name, VARIANT index, IDispatch **pdisp) override
    {
        IHTMLElementCollection_d *col = nullptr;
        HRESULT hr = create_elem_collection(n_->load_tree(), n_, 106, {}, reinterpret_cast<void **>(&col));
        if (hr < 0) return hr;
        hr = col->item(name, index, pdisp);
        col->Release();
        return hr;
    }
    HRESULT WINAPI tags(VARIANT tagName, IDispatch **pdisp) override
    {
        IHTMLElementCollection_d *col = nullptr;
        HRESULT hr = create_elem_collection(n_->load_tree(), n_, 106, {}, reinterpret_cast<void **>(&col));
        if (hr < 0) return hr;
        hr = col->tags(tagName, pdisp);
        col->Release();
        return hr;
    }
};

struct HtmlInputSub final : ITypedElemSub, IHTMLInputElement_d {
    DomNode *n_; explicit HtmlInputSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLInputElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLInputElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_type(BSTR v) override { return n_->set_attr_bstr(u"type", v); }
    HRESULT WINAPI get_type(BSTR *p) override
    {
        DomTreeLock _tlk(n_);
        std::u16string t;
        bool has = n_->get_attr_locked(u"type", t);
        std::u16string lo = to_lower_u16(t);
        if (!has || lo.empty()) lo = u"text";
        _tlk.unlock();
        return mshtml_alloc_bstr(lo, p);
    }
    HRESULT WINAPI put_value(BSTR v) override
    {
        std::u16string s;
        if (!read_bstr_d(v, s)) return E_INVALIDARG;
        DomTreeLock _tlk(n_);
        n_->cur_value_ = std::move(s);
        n_->value_dirty_ = true;
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_value(BSTR *p) override
    {
        DomTreeLock _tlk(n_);
        std::u16string s;
        bool present = false;
        if (n_->value_dirty_) { s = n_->cur_value_; present = !s.empty(); }
        else if (n_->get_attr_locked(u"value", s)) { present = !s.empty(); }
        else {
            std::u16string ty;
            n_->get_attr_locked(u"type", ty);
            std::u16string lo = to_lower_u16(ty);
            if (lo == u"checkbox" || lo == u"radio") { s = u"on"; present = true; }
        }
        _tlk.unlock();
        return mshtml_alloc_bstr_opt(s, present, p);
    }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI put_status(VARIANT_BOOL v) override { return put_checked(v); }
    HRESULT WINAPI get_status(VARIANT_BOOL *p) override { return get_checked(p); }
    HRESULT WINAPI put_disabled(VARIANT_BOOL v) override { return n_->elem3_.put_disabled(v); }
    HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override { return n_->elem3_.get_disabled(p); }
    HRESULT WINAPI get_form(IHTMLFormElement_d **p) override { return get_ancestor_form(n_, p); }
    HRESULT WINAPI put_size(LONG v) override { return v <= 0 ? E_INVALIDARG : n_->set_long_attr(u"size", v); }
    HRESULT WINAPI get_size(LONG *p) override { return n_->get_long_attr(u"size", 20, p); }
    HRESULT WINAPI put_maxLength(LONG v) override { return n_->set_long_attr(u"maxlength", v); }
    HRESULT WINAPI get_maxLength(LONG *p) override { return n_->get_long_attr(u"maxlength", 0x7FFFFFFF, p); }
    HRESULT WINAPI select() override { return S_OK; }
    HRESULT WINAPI put_onchange(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onchange(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_onselect(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onselect(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_defaultValue(BSTR v) override { return n_->set_attr_bstr(u"value", v); }
    HRESULT WINAPI get_defaultValue(BSTR *p) override { return n_->get_attr_bstr_opt(u"value", p); }
    HRESULT WINAPI put_readOnly(VARIANT_BOOL v) override { return n_->set_bool_attr(u"readonly", v != VARIANT_FALSE); }
    HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"readonly", p); }
    HRESULT WINAPI createTextRange(IHTMLTxtRange_d **r) override { return create_txt_range(n_->load_tree(), n_, r); }
    HRESULT WINAPI put_indeterminate(VARIANT_BOOL v) override { { DomTreeLock _tlk(n_); n_->indeterminate_ = (v != VARIANT_FALSE); } return S_OK; }
    HRESULT WINAPI get_indeterminate(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; bool v; { DomTreeLock _tlk(n_); v = n_->indeterminate_; } *p = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_defaultChecked(VARIANT_BOOL v) override { return n_->set_bool_attr(u"checked", v != VARIANT_FALSE); }
    HRESULT WINAPI get_defaultChecked(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"checked", p); }
    HRESULT WINAPI put_checked(VARIANT_BOOL v) override
    {
        DomTreeLock _tlk(n_);
        n_->cur_checked_ = (v != VARIANT_FALSE);
        n_->checked_dirty_ = true;
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_checked(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        DomTreeLock _tlk(n_);
        bool c = n_->checked_dirty_ ? n_->cur_checked_ : n_->has_attr_locked(u"checked");
        _tlk.unlock();
        *p = c ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI put_border(VARIANT v) override { return n_->set_var_attr(u"border", v); }
    HRESULT WINAPI get_border(VARIANT *p) override { return n_->get_var_attr(u"border", p); }
    HRESULT WINAPI put_vspace(LONG v) override { return n_->set_long_attr(u"vspace", v); }
    HRESULT WINAPI get_vspace(LONG *p) override { return n_->get_long_attr(u"vspace", 0, p); }
    HRESULT WINAPI put_hspace(LONG v) override { return n_->set_long_attr(u"hspace", v); }
    HRESULT WINAPI get_hspace(LONG *p) override { return n_->get_long_attr(u"hspace", 0, p); }
    HRESULT WINAPI put_alt(BSTR v) override { return n_->set_attr_bstr(u"alt", v); }
    HRESULT WINAPI get_alt(BSTR *p) override { return n_->get_attr_bstr_opt(u"alt", p); }
    HRESULT WINAPI put_src(BSTR v) override
    {
        HRESULT hr = n_->set_attr_bstr(u"src", v);
        if (hr >= 0) { std::u16string s; if (read_bstr_d(v, s)) n_->trigger_img_load(s); }
        return hr;
    }
    HRESULT WINAPI get_src(BSTR *p) override { return n_->get_attr_bstr_opt(u"src", p); }
    HRESULT WINAPI put_lowsrc(BSTR v) override { return n_->set_attr_bstr(u"lowsrc", v); }
    HRESULT WINAPI get_lowsrc(BSTR *p) override { return n_->get_attr_bstr_opt(u"lowsrc", p); }
    HRESULT WINAPI put_vrml(BSTR v) override { return n_->set_attr_bstr(u"vrml", v); }
    HRESULT WINAPI get_vrml(BSTR *p) override { return n_->get_attr_bstr_opt(u"vrml", p); }
    HRESULT WINAPI put_dynsrc(BSTR v) override { return n_->set_attr_bstr(u"dynsrc", v); }
    HRESULT WINAPI get_dynsrc(BSTR *p) override { return n_->get_attr_bstr_opt(u"dynsrc", p); }
    HRESULT WINAPI get_readyState(BSTR *p) override
    {
        DomTreeLock _tlk(n_);
        const bool failed = n_->img_failed_;
        _tlk.unlock();
        return mshtml_alloc_bstr(failed ? u"uninitialized" : u"complete", p);
    }
    HRESULT WINAPI get_complete(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        bool v; { DomTreeLock _tlk(n_); v = n_->img_complete_; } *p = v ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI put_loop(VARIANT v) override { return n_->set_var_attr(u"loop", v); }
    HRESULT WINAPI get_loop(VARIANT *p) override { return n_->get_var_attr(u"loop", p); }
    HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
    HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    HRESULT WINAPI put_onload(VARIANT v) override { return n_->put_ev_on(u"load", v); }
    HRESULT WINAPI get_onload(VARIANT *p) override { return n_->get_ev_on(u"load", p); }
    HRESULT WINAPI put_onerror(VARIANT v) override { return n_->put_ev_on(u"error", v); }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return n_->get_ev_on(u"error", p); }
    HRESULT WINAPI put_onabort(VARIANT v) override { return n_->put_ev_on(u"abort", v); }
    HRESULT WINAPI get_onabort(VARIANT *p) override { return n_->get_ev_on(u"abort", p); }
    HRESULT WINAPI put_width(LONG v) override { return n_->set_long_attr(u"width", v); }
    HRESULT WINAPI get_width(LONG *p) override { return n_->get_long_attr(u"width", 0, p); }
    HRESULT WINAPI put_height(LONG v) override { return n_->set_long_attr(u"height", v); }
    HRESULT WINAPI get_height(LONG *p) override { return n_->get_long_attr(u"height", 0, p); }
    HRESULT WINAPI put_start(BSTR v) override { return n_->set_attr_bstr(u"start", v); }
    HRESULT WINAPI get_start(BSTR *p) override { return n_->get_attr_bstr_opt(u"start", p); }
};

struct HtmlSelectSub final : ITypedElemSub, IHTMLSelectElement_d {
    DomNode *n_; explicit HtmlSelectSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLSelectElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLSelectElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    bool collect_options_locked(std::vector<DomNode *> &opts) const
    {
        std::vector<DomNode *> stack;
        if (!tt::try_vec_grow(stack, n_->children_.size())) return false;
        for (size_t i = n_->children_.size(); i > 0; i--) stack.push_back(n_->children_[i - 1]);
        while (!stack.empty()) {
            DomNode *cur = stack.back(); stack.pop_back();
            if (cur->type_ == DOM_NODE_ELEMENT && cur->name_ == u"OPTION") {
                if (!tt::try_vec_grow(opts, opts.size() + 1u)) return false;
                opts.push_back(cur);
            }
            size_t need = 0;
            if (__builtin_add_overflow(stack.size(), cur->children_.size(), &need) || !tt::try_vec_grow(stack, need))
                return false;
            for (size_t i = cur->children_.size(); i > 0; i--) stack.push_back(cur->children_[i - 1]);
        }
        return true;
    }
    static bool option_is_selected_locked(DomNode *opt)
    {
        return opt->selected_dirty_ ? opt->cur_selected_ : opt->has_attr_locked(u"selected");
    }
    HRESULT WINAPI put_size(LONG v) override { return v < 0 ? (HRESULT)0x800A017Cu : n_->set_long_attr(u"size", v); }
    HRESULT WINAPI get_size(LONG *p) override { return n_->get_long_attr(u"size", 0, p); }
    HRESULT WINAPI put_multiple(VARIANT_BOOL v) override { return n_->set_bool_attr(u"multiple", v != VARIANT_FALSE); }
    HRESULT WINAPI get_multiple(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"multiple", p); }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return !p ? E_INVALIDARG : n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI get_options(IDispatch **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        n_->AddRef();
        *p = static_cast<IHTMLSelectElement_d *>(this);
        return S_OK;
    }
    HRESULT WINAPI put_onchange(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onchange(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_selectedIndex(LONG v) override
    {
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> opts;
        collect_options_locked(opts);
        for (size_t i = 0; i < opts.size(); i++) {
            opts[i]->selected_dirty_ = true;
            opts[i]->cur_selected_ = ((LONG)i == v);
        }
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_selectedIndex(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> opts;
        collect_options_locked(opts);
        LONG idx = -1;
        for (size_t i = 0; i < opts.size(); i++) {
            if (option_is_selected_locked(opts[i])) { idx = (LONG)i; break; }
        }
        if (idx < 0 && !opts.empty() && !n_->has_attr_locked(u"multiple")) idx = 0;
        _tlk.unlock();
        *p = idx;
        return S_OK;
    }
    HRESULT WINAPI get_type(BSTR *p) override
    {
        DomTreeLock _tlk(n_);
        bool mult = n_->has_attr_locked(u"multiple");
        _tlk.unlock();
        return mshtml_alloc_bstr(mult ? u"select-multiple" : u"select-one", p);
    }
    HRESULT WINAPI put_value(BSTR v) override
    {
        std::u16string target;
        if (!read_bstr_d(v, target)) return E_INVALIDARG;
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> opts;
        collect_options_locked(opts);
        for (DomNode *opt : opts) {
            std::u16string ov;
            if (!opt->get_attr_locked(u"value", ov)) ov = collect_text_locked(opt);
            opt->selected_dirty_ = true;
            opt->cur_selected_ = (ov == target);
        }
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_value(BSTR *p) override
    {
        LONG idx = -1;
        get_selectedIndex(&idx);
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> opts;
        collect_options_locked(opts);
        std::u16string res;
        if (idx >= 0 && (size_t)idx < opts.size()) {
            if (!opts[(size_t)idx]->get_attr_locked(u"value", res))
                res = collect_text_locked(opts[(size_t)idx]);
        }
        _tlk.unlock();
        return mshtml_alloc_bstr(res, p);
    }
    HRESULT WINAPI put_disabled(VARIANT_BOOL v) override { return n_->elem3_.put_disabled(v); }
    HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override { return n_->elem3_.get_disabled(p); }
    HRESULT WINAPI get_form(IHTMLFormElement_d **p) override { return get_ancestor_form(n_, p); }
    HRESULT WINAPI add(IHTMLElement_d *element, VARIANT before) override
    {
        DomSelfPin<DomNode> self_pin(n_);
        DomNode *el = DomNode::downcast_node(element);
        if (!el) return E_INVALIDARG;
        tt::UnwindUndo el_u(el, [](void *p) { static_cast<DomNode *>(p)->Release(); });
        LONG bidx = -1;
        VARIANT ref; tt_VariantInit(&ref);
        DomNode *ref_node = nullptr;
        if (variant_to_long(before, bidx)) {
            DomTreeLock _tlk(n_);
            std::vector<DomNode *> opts;
            collect_options_locked(opts);
            if (bidx >= 0 && (size_t)bidx < opts.size()) {
                opts[(size_t)bidx]->add_ref();
                ref_node = opts[(size_t)bidx];
                ref.vt = VT_DISPATCH;
                ref.pdispVal = ref_node;
            }
            _tlk.unlock();
        }
        tt::UnwindUndo ref_u(ref_node, [](void *p) { if (p) static_cast<DomNode *>(p)->Release(); });
        HRESULT hr = n_->insertBefore(el, ref, nullptr);
        ref_u.end();
        tt_VariantClear(&ref);
        el_u.end();
        el->Release();
        return hr;
    }
    HRESULT WINAPI remove(LONG index) override
    {
        if (index < 0) return E_INVALIDARG;
        DomNode *rem = nullptr;
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> opts;
        collect_options_locked(opts);
        if (index >= 0 && (size_t)index < opts.size()) {
            DomNode *opt = opts[(size_t)index];
            if (opt->parent_) {
                auto &sibs = opt->parent_->children_;
                auto it = std::find(sibs.begin(), sibs.end(), opt);
                if (it != sibs.end()) { sibs.erase(it); opt->parent_ = nullptr; rem = opt; _tlk->dom_gen_++; }
            }
        }
        _tlk.unlock();
        if (rem) rem->Release();
        return S_OK;
    }
    HRESULT WINAPI put_length(LONG v) override
    {
        if (v < 0) return E_INVALIDARG;
        std::vector<DomNode *> drop;
        HRESULT hr = S_OK;
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> opts;
        if (!collect_options_locked(opts)) { _tlk.unlock(); return E_OUTOFMEMORY; }
        if ((LONG)opts.size() > v && !tt::try_vec_grow(drop, (size_t)((LONG)opts.size() - v))) {
            _tlk.unlock();
            return E_OUTOFMEMORY;
        }
        while ((LONG)opts.size() > v) {
            DomNode *opt = opts.back(); opts.pop_back();
            if (opt->parent_) {
                auto &sibs = opt->parent_->children_;
                auto it = std::find(sibs.begin(), sibs.end(), opt);
                if (it != sibs.end()) { sibs.erase(it); opt->parent_ = nullptr; drop.push_back(opt); _tlk->dom_gen_++; }
            }
        }
        if ((LONG)opts.size() < v) {
            size_t add = (size_t)v - opts.size();
            size_t ch_need = 0;
            if (__builtin_add_overflow(n_->children_.size(), add, &ch_need) ||
                !tt::try_vec_grow(n_->children_, ch_need) ||
                !tt::try_vec_grow(opts, (size_t)v)) {
                hr = E_OUTOFMEMORY;
            } else {
                while ((LONG)opts.size() < v) {
                    DomNode *opt = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"OPTION");
                    if (!opt) { hr = E_OUTOFMEMORY; break; }
                    opt->parent_ = n_;
                    n_->children_.push_back(opt);
                    opts.push_back(opt);
                    _tlk->dom_gen_++;
                }
            }
        }
        _tlk.unlock();
        for (DomNode *d : drop) d->Release();
        return hr;
    }
    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        DomTreeLock _tlk(n_);
        std::vector<DomNode *> opts;
        collect_options_locked(opts);
        LONG n = (LONG)opts.size();
        _tlk.unlock();
        *p = n;
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        IHTMLElementCollection_d *col = nullptr;
        HRESULT hr = create_elem_collection(n_->load_tree(), n_, 107, {}, reinterpret_cast<void **>(&col));
        if (hr < 0) return hr;
        hr = col->get__newEnum(p);
        col->Release();
        return hr;
    }
    HRESULT WINAPI item(VARIANT name, VARIANT index, IDispatch **pdisp) override
    {
        IHTMLElementCollection_d *col = nullptr;
        HRESULT hr = create_elem_collection(n_->load_tree(), n_, 107, {}, reinterpret_cast<void **>(&col));
        if (hr < 0) return hr;
        hr = col->item(name, index, pdisp);
        col->Release();
        return hr;
    }
    HRESULT WINAPI tags(VARIANT tagName, IDispatch **pdisp) override
    {
        IHTMLElementCollection_d *col = nullptr;
        HRESULT hr = create_elem_collection(n_->load_tree(), n_, 107, {}, reinterpret_cast<void **>(&col));
        if (hr < 0) return hr;
        hr = col->tags(tagName, pdisp);
        col->Release();
        return hr;
    }
};

struct HtmlOptionSub final : ITypedElemSub, IHTMLOptionElement_d {
    DomNode *n_; explicit HtmlOptionSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLOptionElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLOptionElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_selected(VARIANT_BOOL v) override
    {
        DomTreeLock _tlk(n_);
        n_->selected_dirty_ = true;
        n_->cur_selected_ = (v != VARIANT_FALSE);
        _tlk.unlock();
        return S_OK;
    }
    HRESULT WINAPI get_selected(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        DomTreeLock _tlk(n_);
        bool sel = n_->selected_dirty_ ? n_->cur_selected_ : n_->has_attr_locked(u"selected");
        _tlk.unlock();
        *p = sel ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI put_value(BSTR v) override { return n_->set_attr_bstr(u"value", v); }
    HRESULT WINAPI get_value(BSTR *p) override { return n_->get_attr_bstr_opt(u"value", p); }
    HRESULT WINAPI put_defaultSelected(VARIANT_BOOL v) override { return n_->set_bool_attr(u"selected", v != VARIANT_FALSE); }
    HRESULT WINAPI get_defaultSelected(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"selected", p); }
    HRESULT WINAPI put_index(LONG) override { return S_OK; }
    HRESULT WINAPI get_index(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        LONG idx = 0;
        DomTreeLock _tlk(n_);
        if (DomNode *sel = n_->find_ancestor_tag_locked(u"SELECT")) {
            LONG cur = 0;
            std::vector<DomNode *> stack;
            if (!tt::try_vec_grow(stack, sel->children_.size())) { _tlk.unlock(); return E_OUTOFMEMORY; }
            for (size_t i = sel->children_.size(); i > 0; i--) stack.push_back(sel->children_[i - 1]);
            while (!stack.empty()) {
                DomNode *x = stack.back(); stack.pop_back();
                if (x == n_) { idx = cur; break; }
                if (x->type_ == DOM_NODE_ELEMENT && x->name_ == u"OPTION") cur++;
                size_t need = 0;
                if (__builtin_add_overflow(stack.size(), x->children_.size(), &need) || !tt::try_vec_grow(stack, need)) {
                    _tlk.unlock();
                    return E_OUTOFMEMORY;
                }
                for (size_t i = x->children_.size(); i > 0; i--) stack.push_back(x->children_[i - 1]);
            }
        }
        _tlk.unlock();
        *p = idx;
        return S_OK;
    }
    HRESULT WINAPI put_text(BSTR v) override { return n_->elem_put_inner_text(v); }
    HRESULT WINAPI get_text(BSTR *p) override { return n_->elem_get_inner_text(p); }
    HRESULT WINAPI get_form(IHTMLFormElement_d **p) override { return get_ancestor_form(n_, p); }
};

struct HtmlTextAreaSub final : ITypedElemSub {
    DomNode *n_;
    struct TaIf final : IHTMLTextAreaElement_d {
        DomNode *n_; explicit TaIf(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI get_type(BSTR *p) override { return mshtml_alloc_bstr(u"textarea", p); }
        HRESULT WINAPI put_value(BSTR v) override
        {
            std::u16string s; if (!read_bstr_d(v, s)) return E_INVALIDARG;
            { DomTreeLock _tlk(n_); n_->cur_value_ = std::move(s); n_->value_dirty_ = true; }
            return S_OK;
        }
        HRESULT WINAPI get_value(BSTR *p) override
        {
            DomTreeLock _tlk(n_);
            std::u16string s = n_->value_dirty_ ? n_->cur_value_ : collect_text_locked(n_);
            _tlk.unlock();
            return mshtml_alloc_bstr_opt(s, !s.empty(), p);
        }
        HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
        HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
        HRESULT WINAPI put_status(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_status(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_disabled(VARIANT_BOOL v) override { return n_->elem3_.put_disabled(v); }
        HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override { return n_->elem3_.get_disabled(p); }
        HRESULT WINAPI get_form(IHTMLFormElement_d **p) override { return get_ancestor_form(n_, p); }
        HRESULT WINAPI put_defaultValue(BSTR v) override { return n_->elem_put_inner_text(v); }
        HRESULT WINAPI get_defaultValue(BSTR *p) override { return n_->elem_get_inner_text(p); }
        HRESULT WINAPI select() override { return S_OK; }
        HRESULT WINAPI put_onchange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onchange(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_onselect(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onselect(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
        HRESULT WINAPI put_readOnly(VARIANT_BOOL v) override { return n_->set_bool_attr(u"readonly", v != VARIANT_FALSE); }
        HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"readonly", p); }
        HRESULT WINAPI put_rows(LONG v) override { return v <= 0 ? E_INVALIDARG : n_->set_long_attr(u"rows", v); }
        HRESULT WINAPI get_rows(LONG *p) override { return n_->get_long_attr(u"rows", 2, p); }
        HRESULT WINAPI put_cols(LONG v) override { return v <= 0 ? E_INVALIDARG : n_->set_long_attr(u"cols", v); }
        HRESULT WINAPI get_cols(LONG *p) override { return n_->get_long_attr(u"cols", 20, p); }
        HRESULT WINAPI put_wrap(BSTR v) override { return n_->set_attr_bstr(u"wrap", v); }
        HRESULT WINAPI get_wrap(BSTR *p) override { return n_->get_attr_bstr_def(u"wrap", u"soft", p); }
        HRESULT WINAPI createTextRange(IHTMLTxtRange_d **r) override { return create_txt_range(n_->load_tree(), n_, r); }
    };
    struct TcIf final : IHTMLTextContainer_d {
        DomNode *n_; explicit TcIf(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI createControlRange(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_scrollHeight(LONG *p) override { return n_->elem2_.get_scrollHeight(p); }
        HRESULT WINAPI get_scrollWidth(LONG *p) override  { return n_->elem2_.get_scrollWidth(p); }
        HRESULT WINAPI put_scrollTop(LONG v) override     { return n_->elem2_.put_scrollTop(v); }
        HRESULT WINAPI get_scrollTop(LONG *p) override    { return n_->elem2_.get_scrollTop(p); }
        HRESULT WINAPI put_scrollLeft(LONG v) override    { return n_->elem2_.put_scrollLeft(v); }
        HRESULT WINAPI get_scrollLeft(LONG *p) override   { return n_->elem2_.get_scrollLeft(p); }
        HRESULT WINAPI put_onscroll(VARIANT v) override   { return n_->elem2_.put_onscroll(v); }
        HRESULT WINAPI get_onscroll(VARIANT *p) override  { return n_->elem2_.get_onscroll(p); }
    };
    TaIf ta_; TcIf tc_;
    explicit HtmlTextAreaSub(DomNode *n) : n_(n), ta_(n), tc_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLTextAreaElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLTextAreaElement_d *>(&ta_); return S_OK; }
        if (iid == IID_IHTMLTextContainer_d)   { n_->AddRef(); *ppv = static_cast<IHTMLTextContainer_d *>(&tc_); return S_OK; }
        return E_NOINTERFACE;
    }
};

struct HtmlImgSub final : ITypedElemSub, IHTMLImgElement_d {
    DomNode *n_; explicit HtmlImgSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLImgElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLImgElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_isMap(VARIANT_BOOL v) override { return n_->set_bool_attr(u"ismap", v != VARIANT_FALSE); }
    HRESULT WINAPI get_isMap(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"ismap", p); }
    HRESULT WINAPI put_useMap(BSTR v) override { return n_->set_attr_bstr(u"usemap", v); }
    HRESULT WINAPI get_useMap(BSTR *p) override { return n_->get_attr_bstr_opt(u"usemap", p); }
    HRESULT WINAPI get_mimeType(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI get_fileSize(BSTR *p) override { return mshtml_alloc_bstr(u"-1", p); }
    HRESULT WINAPI get_fileCreatedDate(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI get_fileModifiedDate(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI get_fileUpdatedDate(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI get_protocol(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI get_href(BSTR *p) override { return get_src(p); }
    HRESULT WINAPI get_nameProp(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI put_border(VARIANT v) override { return n_->set_var_attr(u"border", v); }
    HRESULT WINAPI get_border(VARIANT *p) override { return n_->get_var_attr(u"border", p); }
    HRESULT WINAPI put_vspace(LONG v) override { return n_->set_long_attr(u"vspace", v); }
    HRESULT WINAPI get_vspace(LONG *p) override { return n_->get_long_attr(u"vspace", 0, p); }
    HRESULT WINAPI put_hspace(LONG v) override { return n_->set_long_attr(u"hspace", v); }
    HRESULT WINAPI get_hspace(LONG *p) override { return n_->get_long_attr(u"hspace", 0, p); }
    HRESULT WINAPI put_alt(BSTR v) override { return n_->set_attr_bstr(u"alt", v); }
    HRESULT WINAPI get_alt(BSTR *p) override { return n_->get_attr_bstr_opt(u"alt", p); }
    HRESULT WINAPI put_src(BSTR v) override
    {
        HRESULT hr = n_->set_attr_bstr(u"src", v);
        if (hr >= 0) { std::u16string s; if (read_bstr_d(v, s)) n_->trigger_img_load(s); }
        return hr;
    }
    HRESULT WINAPI get_src(BSTR *p) override { return n_->get_attr_bstr_opt(u"src", p); }
    HRESULT WINAPI put_lowsrc(BSTR v) override { return n_->set_attr_bstr(u"lowsrc", v); }
    HRESULT WINAPI get_lowsrc(BSTR *p) override { return n_->get_attr_bstr_opt(u"lowsrc", p); }
    HRESULT WINAPI put_vrml(BSTR v) override { return n_->set_attr_bstr(u"vrml", v); }
    HRESULT WINAPI get_vrml(BSTR *p) override { return n_->get_attr_bstr_opt(u"vrml", p); }
    HRESULT WINAPI put_dynsrc(BSTR v) override { return n_->set_attr_bstr(u"dynsrc", v); }
    HRESULT WINAPI get_dynsrc(BSTR *p) override { return n_->get_attr_bstr_opt(u"dynsrc", p); }
    HRESULT WINAPI get_readyState(BSTR *p) override
    {
        DomTreeLock _tlk(n_);
        const bool failed = n_->img_failed_;
        _tlk.unlock();
        return mshtml_alloc_bstr(failed ? u"uninitialized" : u"complete", p);
    }
    HRESULT WINAPI get_complete(VARIANT_BOOL *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER;
        bool v; { DomTreeLock _tlk(n_); v = n_->img_complete_; } *p = v ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI put_loop(VARIANT v) override { return n_->set_var_attr(u"loop", v); }
    HRESULT WINAPI get_loop(VARIANT *p) override { return n_->get_var_attr(u"loop", p); }
    HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
    HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    HRESULT WINAPI put_onload(VARIANT v) override { return n_->put_ev_on(u"load", v); }
    HRESULT WINAPI get_onload(VARIANT *p) override { return n_->get_ev_on(u"load", p); }
    HRESULT WINAPI put_onerror(VARIANT v) override { return n_->put_ev_on(u"error", v); }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return n_->get_ev_on(u"error", p); }
    HRESULT WINAPI put_onabort(VARIANT v) override { return n_->put_ev_on(u"abort", v); }
    HRESULT WINAPI get_onabort(VARIANT *p) override { return n_->get_ev_on(u"abort", p); }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI put_width(LONG v) override { return n_->set_long_attr(u"width", v); }
    HRESULT WINAPI get_width(LONG *p) override { return n_->get_long_attr(u"width", 0, p); }
    HRESULT WINAPI put_height(LONG v) override { return n_->set_long_attr(u"height", v); }
    HRESULT WINAPI get_height(LONG *p) override { return n_->get_long_attr(u"height", 0, p); }
    HRESULT WINAPI put_start(BSTR v) override { return n_->set_attr_bstr(u"start", v); }
    HRESULT WINAPI get_start(BSTR *p) override { return n_->get_attr_bstr_opt(u"start", p); }
};

struct HtmlLabelSub final : ITypedElemSub, IHTMLLabelElement_d {
    DomNode *n_; explicit HtmlLabelSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLLabelElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLLabelElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_htmlFor(BSTR v) override { return n_->set_attr_bstr(u"for", v); }
    HRESULT WINAPI get_htmlFor(BSTR *p) override { return n_->get_attr_bstr_opt(u"for", p); }
    HRESULT WINAPI put_accessKey(BSTR v) override { return n_->set_attr_bstr(u"accesskey", v); }
    HRESULT WINAPI get_accessKey(BSTR *p) override { return n_->get_attr_bstr_opt(u"accesskey", p); }
};

struct HtmlTableSectionSub final : ITypedElemSub, IHTMLTableSection_d {
    DomNode *n_; explicit HtmlTableSectionSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLTableSection_d) { n_->AddRef(); *ppv = static_cast<IHTMLTableSection_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
    HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    HRESULT WINAPI put_vAlign(BSTR v) override { return n_->set_attr_bstr(u"valign", v); }
    HRESULT WINAPI get_vAlign(BSTR *p) override { return n_->get_attr_bstr_opt(u"valign", p); }
    HRESULT WINAPI put_bgColor(VARIANT v) override { return n_->set_var_attr(u"bgcolor", v); }
    HRESULT WINAPI get_bgColor(VARIANT *p) override { return n_->get_var_attr(u"bgcolor", p); }
    HRESULT WINAPI get_rows(IHTMLElementCollection_d **p) override { return create_elem_collection(n_->load_tree(), n_, 112, {}, reinterpret_cast<void **>(p)); }
    HRESULT WINAPI insertRow(LONG index, IDispatch **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        DomTreeLock _tlk(n_);
        size_t row_cnt = 0, ins = n_->children_.size();
        for (size_t i = 0; i < n_->children_.size(); i++) {
            if (n_->children_[i]->type_ == DOM_NODE_ELEMENT && n_->children_[i]->name_ == u"TR") {
                if (index >= 0 && row_cnt == (size_t)index) ins = i;
                row_cnt++;
            }
        }
        if (index < -1 || index > (LONG)row_cnt) { _tlk.unlock(); return E_INVALIDARG; }
        if (!tt::try_vec_grow(n_->children_, n_->children_.size() + 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
        DomNode *tr = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"TR");
        if (!tr) { _tlk.unlock(); return E_OUTOFMEMORY; }
        tr->parent_ = n_;
        if (index == -1 || (size_t)index == row_cnt) ins = n_->children_.size();
        n_->children_.insert(n_->children_.begin() + (ptrdiff_t)ins, tr);
        _tlk->dom_gen_++;
        tr->add_ref();
        _tlk.unlock();
        if (!dom_poke(out, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&tr->elem_)))) { tr->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI deleteRow(LONG index) override
    {
        DomNode *drop = nullptr;
        DomTreeLock _tlk(n_);
        size_t row_cnt = 0, last_pos = 0, target_pos = SIZE_MAX;
        for (size_t i = 0; i < n_->children_.size(); i++) {
            if (n_->children_[i]->type_ == DOM_NODE_ELEMENT && n_->children_[i]->name_ == u"TR") {
                if (index >= 0 && row_cnt == (size_t)index) target_pos = i;
                last_pos = i;
                row_cnt++;
            }
        }
        if (index == -1 && row_cnt > 0) target_pos = last_pos;
        if (target_pos == SIZE_MAX) { _tlk.unlock(); return E_INVALIDARG; }
        drop = n_->children_[target_pos];
        drop->parent_ = nullptr;
        n_->children_.erase(n_->children_.begin() + (ptrdiff_t)target_pos);
        _tlk->dom_gen_++;
        _tlk.unlock();
        if (drop) drop->Release();
        return S_OK;
    }
};

struct HtmlTableSub final : ITypedElemSub {
    DomNode *n_;
    struct T1 final : IHTMLTable_d {
        DomNode *n_; explicit T1(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        DomNode *find_child_tag_locked(const char16_t *t) const
        {
            for (DomNode *ch : n_->children_) if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == t) return ch;
            return nullptr;
        }
        bool gather_rows_locked(std::vector<DomNode *> &rows) const
        {
            auto add_sec = [&](const char16_t *t) -> bool {
                for (DomNode *ch : n_->children_)
                    if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == t)
                        for (DomNode *r : ch->children_)
                            if (r->type_ == DOM_NODE_ELEMENT && r->name_ == u"TR") {
                                if (!tt::try_vec_grow(rows, rows.size() + 1u)) return false;
                                rows.push_back(r);
                            }
                return true;
            };
            if (!add_sec(u"THEAD")) return false;
            for (DomNode *ch : n_->children_) {
                if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TR") {
                    if (!tt::try_vec_grow(rows, rows.size() + 1u)) return false;
                    rows.push_back(ch);
                } else if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TBODY") {
                    for (DomNode *r : ch->children_)
                        if (r->type_ == DOM_NODE_ELEMENT && r->name_ == u"TR") {
                            if (!tt::try_vec_grow(rows, rows.size() + 1u)) return false;
                            rows.push_back(r);
                        }
                }
            }
            return add_sec(u"TFOOT");
        }
        HRESULT WINAPI put_cols(LONG v) override { return n_->set_long_attr(u"cols", v); }
        HRESULT WINAPI get_cols(LONG *p) override { return n_->get_long_attr(u"cols", 0, p); }
        HRESULT WINAPI put_border(VARIANT v) override { return n_->set_var_attr(u"border", v); }
        HRESULT WINAPI get_border(VARIANT *p) override { return n_->get_var_attr(u"border", p); }
        HRESULT WINAPI put_frame(BSTR v) override { return n_->set_attr_bstr(u"frame", v); }
        HRESULT WINAPI get_frame(BSTR *p) override { return n_->get_attr_bstr_opt(u"frame", p); }
        HRESULT WINAPI put_rules(BSTR v) override { return n_->set_attr_bstr(u"rules", v); }
        HRESULT WINAPI get_rules(BSTR *p) override { return n_->get_attr_bstr_opt(u"rules", p); }
        HRESULT WINAPI put_cellSpacing(VARIANT v) override { return n_->set_var_attr(u"cellspacing", v); }
        HRESULT WINAPI get_cellSpacing(VARIANT *p) override { return n_->get_var_attr(u"cellspacing", p); }
        HRESULT WINAPI put_cellPadding(VARIANT v) override { return n_->set_var_attr(u"cellpadding", v); }
        HRESULT WINAPI get_cellPadding(VARIANT *p) override { return n_->get_var_attr(u"cellpadding", p); }
        HRESULT WINAPI put_background(BSTR v) override { return n_->set_attr_bstr(u"background", v); }
        HRESULT WINAPI get_background(BSTR *p) override { return n_->get_attr_bstr_opt(u"background", p); }
        HRESULT WINAPI put_bgColor(VARIANT v) override { return n_->set_var_attr(u"bgcolor", v); }
        HRESULT WINAPI get_bgColor(VARIANT *p) override { return n_->get_var_attr(u"bgcolor", p); }
        HRESULT WINAPI put_borderColor(VARIANT v) override { return n_->set_var_attr(u"bordercolor", v); }
        HRESULT WINAPI get_borderColor(VARIANT *p) override { return n_->get_var_attr(u"bordercolor", p); }
        HRESULT WINAPI put_borderColorLight(VARIANT v) override { return n_->set_var_attr(u"bordercolorlight", v); }
        HRESULT WINAPI get_borderColorLight(VARIANT *p) override { return n_->get_var_attr(u"bordercolorlight", p); }
        HRESULT WINAPI put_borderColorDark(VARIANT v) override { return n_->set_var_attr(u"bordercolordark", v); }
        HRESULT WINAPI get_borderColorDark(VARIANT *p) override { return n_->get_var_attr(u"bordercolordark", p); }
        HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
        HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
        HRESULT WINAPI refresh() override { return S_OK; }
        HRESULT WINAPI get_rows(IHTMLElementCollection_d **p) override { return create_elem_collection(n_->load_tree(), n_, 108, {}, reinterpret_cast<void **>(p)); }
        HRESULT WINAPI put_width(VARIANT v) override { return n_->set_var_attr(u"width", v); }
        HRESULT WINAPI get_width(VARIANT *p) override { return n_->get_var_attr(u"width", p); }
        HRESULT WINAPI put_height(VARIANT v) override { return n_->set_var_attr(u"height", v); }
        HRESULT WINAPI get_height(VARIANT *p) override { return n_->get_var_attr(u"height", p); }
        HRESULT WINAPI put_dataPageSize(LONG v) override { return n_->set_long_attr(u"datapagesize", v); }
        HRESULT WINAPI get_dataPageSize(LONG *p) override { return n_->get_long_attr(u"datapagesize", 0, p); }
        HRESULT WINAPI nextPage() override { return S_OK; }
        HRESULT WINAPI previousPage() override { return S_OK; }
        HRESULT WINAPI get_tHead(IHTMLTableSection_d **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            DomTreeLock _tlk(n_);
            DomNode *h = find_child_tag_locked(u"THEAD");
            if (h) h->add_ref();
            _tlk.unlock();
            if (!h) return S_OK;
            HRESULT hr = h->QueryInterface(IID_IHTMLTableSection_d, reinterpret_cast<void **>(p));
            h->Release();
            return hr;
        }
        HRESULT WINAPI get_tFoot(IHTMLTableSection_d **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            DomTreeLock _tlk(n_);
            DomNode *f = find_child_tag_locked(u"TFOOT");
            if (f) f->add_ref();
            _tlk.unlock();
            if (!f) return S_OK;
            HRESULT hr = f->QueryInterface(IID_IHTMLTableSection_d, reinterpret_cast<void **>(p));
            f->Release();
            return hr;
        }
        HRESULT WINAPI get_tBodies(IHTMLElementCollection_d **p) override { return create_elem_collection(n_->load_tree(), n_, 109, {}, reinterpret_cast<void **>(p)); }
        HRESULT WINAPI get_caption(void **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            DomTreeLock _tlk(n_);
            DomNode *c = find_child_tag_locked(u"CAPTION");
            if (c) c->add_ref();
            _tlk.unlock();
            if (c && !dom_poke(p, static_cast<void *>(static_cast<IHTMLElement_d *>(&c->elem_)))) { c->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI createTHead(IDispatch **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            DomTreeLock _tlk(n_);
            DomNode *h = find_child_tag_locked(u"THEAD");
            if (!h) {
                if (!tt::try_vec_grow(n_->children_, n_->children_.size() + 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
                h = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"THEAD");
                if (!h) { _tlk.unlock(); return E_OUTOFMEMORY; }
                h->parent_ = n_;
                n_->children_.insert(n_->children_.begin(), h);
                _tlk->dom_gen_++;
            }
            h->add_ref();
            _tlk.unlock();
            if (!dom_poke(out, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&h->elem_)))) { h->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI deleteTHead() override
        {
            DomNode *drop = nullptr;
            DomTreeLock _tlk(n_);
            if (DomNode *h = find_child_tag_locked(u"THEAD")) {
                auto it = std::find(n_->children_.begin(), n_->children_.end(), h);
                if (it != n_->children_.end()) { n_->children_.erase(it); h->parent_ = nullptr; drop = h; _tlk->dom_gen_++; }
            }
            _tlk.unlock();
            if (drop) drop->Release();
            return S_OK;
        }
        HRESULT WINAPI createTFoot(IDispatch **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            DomTreeLock _tlk(n_);
            DomNode *f = find_child_tag_locked(u"TFOOT");
            if (!f) {
                if (!tt::try_vec_grow(n_->children_, n_->children_.size() + 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
                f = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"TFOOT");
                if (!f) { _tlk.unlock(); return E_OUTOFMEMORY; }
                f->parent_ = n_;
                n_->children_.push_back(f);
                _tlk->dom_gen_++;
            }
            f->add_ref();
            _tlk.unlock();
            if (!dom_poke(out, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&f->elem_)))) { f->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI deleteTFoot() override
        {
            DomNode *drop = nullptr;
            DomTreeLock _tlk(n_);
            if (DomNode *f = find_child_tag_locked(u"TFOOT")) {
                auto it = std::find(n_->children_.begin(), n_->children_.end(), f);
                if (it != n_->children_.end()) { n_->children_.erase(it); f->parent_ = nullptr; drop = f; _tlk->dom_gen_++; }
            }
            _tlk.unlock();
            if (drop) drop->Release();
            return S_OK;
        }
        HRESULT WINAPI createCaption(void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            DomTreeLock _tlk(n_);
            DomNode *c = find_child_tag_locked(u"CAPTION");
            if (!c) {
                if (!tt::try_vec_grow(n_->children_, n_->children_.size() + 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
                c = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"CAPTION");
                if (!c) { _tlk.unlock(); return E_OUTOFMEMORY; }
                c->parent_ = n_;
                n_->children_.insert(n_->children_.begin(), c);
                _tlk->dom_gen_++;
            }
            c->add_ref();
            _tlk.unlock();
            if (!dom_poke(out, static_cast<void *>(static_cast<IHTMLElement_d *>(&c->elem_)))) { c->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI deleteCaption() override
        {
            DomNode *drop = nullptr;
            DomTreeLock _tlk(n_);
            if (DomNode *c = find_child_tag_locked(u"CAPTION")) {
                auto it = std::find(n_->children_.begin(), n_->children_.end(), c);
                if (it != n_->children_.end()) { n_->children_.erase(it); c->parent_ = nullptr; drop = c; _tlk->dom_gen_++; }
            }
            _tlk.unlock();
            if (drop) drop->Release();
            return S_OK;
        }
        HRESULT WINAPI insertRow(LONG index, IDispatch **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            DomTreeLock _tlk(n_);
            std::vector<DomNode *> rows;
            if (!gather_rows_locked(rows)) { _tlk.unlock(); return E_OUTOFMEMORY; }
            if (index < -1 || index > (LONG)rows.size()) { _tlk.unlock(); return E_INVALIDARG; }
            if (index == -1 || (size_t)index == rows.size()) {
                DomNode *tb = nullptr;
                for (DomNode *ch : n_->children_) if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TBODY") tb = ch;
                if (!tb && !tt::try_vec_grow(n_->children_, n_->children_.size() + 1u)) {
                    _tlk.unlock();
                    return E_OUTOFMEMORY;
                }
                if (tb && !tt::try_vec_grow(tb->children_, tb->children_.size() + 1u)) {
                    _tlk.unlock();
                    return E_OUTOFMEMORY;
                }
                DomNode *tr = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"TR");
                if (!tr) { _tlk.unlock(); return E_OUTOFMEMORY; }
                if (!tb) {
                    tb = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"TBODY");
                    if (!tb || !tt::try_vec_grow(tb->children_, tb->children_.size() + 1u)) {
                        _tlk.unlock();
                        if (tb) tb->Release();
                        tr->Release();
                        return E_OUTOFMEMORY;
                    }
                    tb->parent_ = n_;
                    n_->children_.push_back(tb);
                }
                tr->parent_ = tb;
                tb->children_.push_back(tr);
                _tlk->dom_gen_++;
                tr->add_ref();
                _tlk.unlock();
                if (!dom_poke(out, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&tr->elem_)))) { tr->Release(); return E_POINTER; }
                return S_OK;
            }
            DomNode *ref = rows[(size_t)index];
            DomNode *par = ref->parent_ ? ref->parent_ : n_;
            if (!tt::try_vec_grow(par->children_, par->children_.size() + 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
            DomNode *tr = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"TR");
            if (!tr) { _tlk.unlock(); return E_OUTOFMEMORY; }
            auto it = std::find(par->children_.begin(), par->children_.end(), ref);
            tr->parent_ = par;
            par->children_.insert(it, tr);
            _tlk->dom_gen_++;
            tr->add_ref();
            _tlk.unlock();
            if (!dom_poke(out, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&tr->elem_)))) { tr->Release(); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI deleteRow(LONG index) override
        {
            DomNode *drop = nullptr;
            DomTreeLock _tlk(n_);
            std::vector<DomNode *> rows;
            if (!gather_rows_locked(rows)) { _tlk.unlock(); return E_OUTOFMEMORY; }
            if (index == -1 && !rows.empty()) index = (LONG)rows.size() - 1;
            if (index < 0 || (size_t)index >= rows.size()) { _tlk.unlock(); return E_INVALIDARG; }
            DomNode *r = rows[(size_t)index];
            if (r->parent_) {
                auto &sibs = r->parent_->children_;
                auto it = std::find(sibs.begin(), sibs.end(), r);
                if (it != sibs.end()) { sibs.erase(it); r->parent_ = nullptr; drop = r; _tlk->dom_gen_++; }
            }
            _tlk.unlock();
            if (drop) drop->Release();
            return S_OK;
        }
        HRESULT WINAPI get_readyState(BSTR *p) override { return mshtml_alloc_bstr(u"complete", p); }
        HRESULT WINAPI put_onreadystatechange(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    };
    struct T2 final : IHTMLTable2_d {
        DomNode *n_; explicit T2(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI firstPage() override { return S_OK; }
        HRESULT WINAPI lastPage() override { return S_OK; }
        HRESULT WINAPI get_cells(IHTMLElementCollection_d **p) override { return create_elem_collection(n_->load_tree(), n_, 111, {}, reinterpret_cast<void **>(p)); }
        HRESULT WINAPI moveRow(LONG indexFrom, LONG indexTo, IDispatch **p) override
        {
            if (p) { if (!tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; }
            DomTreeLock _tlk(n_);
            std::vector<DomNode *> rows;
            auto gather = [&](DomNode *cur, auto &self) -> bool {
                for (DomNode *ch : cur->children_) {
                    if (ch->type_ != DOM_NODE_ELEMENT) continue;
                    if (ch->name_ == u"TR") {
                        if (!tt::try_vec_grow(rows, rows.size() + 1u)) return false;
                        rows.push_back(ch);
                    } else if (ch->name_ == u"TBODY" || ch->name_ == u"THEAD" || ch->name_ == u"TFOOT") {
                        if (!self(ch, self)) return false;
                    }
                }
                return true;
            };
            if (!gather(n_, gather)) { _tlk.unlock(); return E_OUTOFMEMORY; }
            if (rows.empty()) { _tlk.unlock(); return E_INVALIDARG; }
            if (indexFrom == -1) indexFrom = (LONG)rows.size() - 1;
            if (indexTo == -1) indexTo = (LONG)rows.size() - 1;
            if (indexFrom < 0 || (size_t)indexFrom >= rows.size() || indexTo < 0 || (size_t)indexTo >= rows.size()) {
                _tlk.unlock();
                return E_INVALIDARG;
            }
            DomNode *src = rows[(size_t)indexFrom];
            DomNode *dst = rows[(size_t)indexTo];
            if (indexFrom != indexTo && src->parent_ && dst->parent_) {
                DomNode *dpar = dst->parent_;
                auto &ds = dpar->children_;
                if (dpar != src->parent_ && !tt::try_vec_grow(ds, ds.size() + 1u)) {
                    _tlk.unlock();
                    return E_OUTOFMEMORY;
                }
                auto &ss = src->parent_->children_;
                auto sit = std::find(ss.begin(), ss.end(), src);
                if (sit != ss.end()) {
                    ss.erase(sit);
                    auto dit = std::find(ds.begin(), ds.end(), dst);
                    if (indexFrom < indexTo && dit != ds.end()) ++dit;
                    src->parent_ = dpar;
                    ds.insert(dit, src);
                    _tlk->dom_gen_++;
                }
            }
            if (p) src->add_ref();
            _tlk.unlock();
            if (p && !dom_poke(p, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&src->elem_)))) {
                src->Release();
                return E_POINTER;
            }
            return S_OK;
        }
    };
    struct T3 final : IHTMLTable3_d {
        DomNode *n_; explicit T3(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI put_summary(BSTR v) override { return n_->set_attr_bstr(u"summary", v); }
        HRESULT WINAPI get_summary(BSTR *p) override { return n_->get_attr_bstr_opt(u"summary", p); }
    };
    T1 t1_; T2 t2_; T3 t3_;
    explicit HtmlTableSub(DomNode *n) : n_(n), t1_(n), t2_(n), t3_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLTable_d)  { n_->AddRef(); *ppv = static_cast<IHTMLTable_d *>(&t1_); return S_OK; }
        if (iid == IID_IHTMLTable2_d) { n_->AddRef(); *ppv = static_cast<IHTMLTable2_d *>(&t2_); return S_OK; }
        if (iid == IID_IHTMLTable3_d) { n_->AddRef(); *ppv = static_cast<IHTMLTable3_d *>(&t3_); return S_OK; }
        return E_NOINTERFACE;
    }
};

struct HtmlTableRowSub final : ITypedElemSub, IHTMLTableRow_d {
    DomNode *n_; explicit HtmlTableRowSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLTableRow_d) { n_->AddRef(); *ppv = static_cast<IHTMLTableRow_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
    HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    HRESULT WINAPI put_vAlign(BSTR v) override { return n_->set_attr_bstr(u"valign", v); }
    HRESULT WINAPI get_vAlign(BSTR *p) override { return n_->get_attr_bstr_opt(u"valign", p); }
    HRESULT WINAPI put_bgColor(VARIANT v) override { return n_->set_var_attr(u"bgcolor", v); }
    HRESULT WINAPI get_bgColor(VARIANT *p) override { return n_->get_var_attr(u"bgcolor", p); }
    HRESULT WINAPI put_borderColor(VARIANT v) override { return n_->set_var_attr(u"bordercolor", v); }
    HRESULT WINAPI get_borderColor(VARIANT *p) override { return n_->get_var_attr(u"bordercolor", p); }
    HRESULT WINAPI put_borderColorLight(VARIANT v) override { return n_->set_var_attr(u"bordercolorlight", v); }
    HRESULT WINAPI get_borderColorLight(VARIANT *p) override { return n_->get_var_attr(u"bordercolorlight", p); }
    HRESULT WINAPI put_borderColorDark(VARIANT v) override { return n_->set_var_attr(u"bordercolordark", v); }
    HRESULT WINAPI get_borderColorDark(VARIANT *p) override { return n_->get_var_attr(u"bordercolordark", p); }
    HRESULT WINAPI get_rowIndex(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        LONG idx = -1;
        DomTreeLock _tlk(n_);
        if (DomNode *tbl = n_->find_ancestor_tag_locked(u"TABLE")) {
            LONG cur = 0;
            auto scan_sec = [&](const char16_t *t) {
                for (DomNode *ch : tbl->children_)
                    if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == t)
                        for (DomNode *r : ch->children_)
                            if (r->type_ == DOM_NODE_ELEMENT && r->name_ == u"TR") { if (r == n_) idx = cur; cur++; }
            };
            scan_sec(u"THEAD");
            for (DomNode *ch : tbl->children_) {
                if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TR") { if (ch == n_) idx = cur; cur++; }
                else if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TBODY")
                    for (DomNode *r : ch->children_)
                        if (r->type_ == DOM_NODE_ELEMENT && r->name_ == u"TR") { if (r == n_) idx = cur; cur++; }
            }
            scan_sec(u"TFOOT");
        }
        _tlk.unlock();
        *p = idx;
        return S_OK;
    }
    HRESULT WINAPI get_sectionRowIndex(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        LONG idx = -1;
        DomTreeLock _tlk(n_);
        if (n_->parent_) {
            LONG cur = 0;
            for (DomNode *ch : n_->parent_->children_) {
                if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"TR") {
                    if (ch == n_) { idx = cur; break; }
                    cur++;
                }
            }
        }
        _tlk.unlock();
        *p = idx;
        return S_OK;
    }
    HRESULT WINAPI get_cells(IHTMLElementCollection_d **p) override { return create_elem_collection(n_->load_tree(), n_, 110, {}, reinterpret_cast<void **>(p)); }
    HRESULT WINAPI insertCell(LONG index, IDispatch **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        DomTreeLock _tlk(n_);
        size_t ccnt = 0, ins = n_->children_.size();
        for (size_t i = 0; i < n_->children_.size(); i++) {
            if (n_->children_[i]->type_ == DOM_NODE_ELEMENT && (n_->children_[i]->name_ == u"TD" || n_->children_[i]->name_ == u"TH")) {
                if (index >= 0 && ccnt == (size_t)index) ins = i;
                ccnt++;
            }
        }
        if (index < -1 || index > (LONG)ccnt) { _tlk.unlock(); return E_INVALIDARG; }
        if (!tt::try_vec_grow(n_->children_, n_->children_.size() + 1u)) { _tlk.unlock(); return E_OUTOFMEMORY; }
        DomNode *td = create_node_locked(_tlk.ptr(), DOM_NODE_ELEMENT, u"TD");
        if (!td) { _tlk.unlock(); return E_OUTOFMEMORY; }
        td->parent_ = n_;
        if (index == -1 || (size_t)index == ccnt) ins = n_->children_.size();
        n_->children_.insert(n_->children_.begin() + (ptrdiff_t)ins, td);
        _tlk->dom_gen_++;
        td->add_ref();
        _tlk.unlock();
        if (!dom_poke(out, static_cast<IDispatch *>(static_cast<IHTMLElement_d *>(&td->elem_)))) { td->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI deleteCell(LONG index) override
    {
        DomNode *drop = nullptr;
        DomTreeLock _tlk(n_);
        size_t ccnt = 0, last_pos = 0, target_pos = SIZE_MAX;
        for (size_t i = 0; i < n_->children_.size(); i++) {
            if (n_->children_[i]->type_ == DOM_NODE_ELEMENT && (n_->children_[i]->name_ == u"TD" || n_->children_[i]->name_ == u"TH")) {
                if (index >= 0 && ccnt == (size_t)index) target_pos = i;
                last_pos = i;
                ccnt++;
            }
        }
        if (index == -1 && ccnt > 0) target_pos = last_pos;
        if (target_pos == SIZE_MAX) { _tlk.unlock(); return E_INVALIDARG; }
        drop = n_->children_[target_pos];
        drop->parent_ = nullptr;
        n_->children_.erase(n_->children_.begin() + (ptrdiff_t)target_pos);
        _tlk->dom_gen_++;
        _tlk.unlock();
        if (drop) drop->Release();
        return S_OK;
    }
};

struct HtmlTableCellSub final : ITypedElemSub, IHTMLTableCell_d {
    DomNode *n_; explicit HtmlTableCellSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLTableCell_d) { n_->AddRef(); *ppv = static_cast<IHTMLTableCell_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_rowSpan(LONG v) override { return v < 0 ? E_INVALIDARG : n_->set_long_attr(u"rowspan", v); }
    HRESULT WINAPI get_rowSpan(LONG *p) override { return n_->get_long_attr(u"rowspan", 1, p); }
    HRESULT WINAPI put_colSpan(LONG v) override { return v <= 0 ? E_INVALIDARG : n_->set_long_attr(u"colspan", v); }
    HRESULT WINAPI get_colSpan(LONG *p) override { return n_->get_long_attr(u"colspan", 1, p); }
    HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
    HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    HRESULT WINAPI put_vAlign(BSTR v) override { return n_->set_attr_bstr(u"valign", v); }
    HRESULT WINAPI get_vAlign(BSTR *p) override { return n_->get_attr_bstr_opt(u"valign", p); }
    HRESULT WINAPI put_bgColor(VARIANT v) override { return n_->set_var_attr(u"bgcolor", v); }
    HRESULT WINAPI get_bgColor(VARIANT *p) override { return n_->get_var_attr(u"bgcolor", p); }
    HRESULT WINAPI put_noWrap(VARIANT_BOOL v) override { return n_->set_bool_attr(u"nowrap", v != VARIANT_FALSE); }
    HRESULT WINAPI get_noWrap(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"nowrap", p); }
    HRESULT WINAPI put_background(BSTR v) override { return n_->set_attr_bstr(u"background", v); }
    HRESULT WINAPI get_background(BSTR *p) override { return n_->get_attr_bstr_opt(u"background", p); }
    HRESULT WINAPI put_borderColor(VARIANT v) override { return n_->set_var_attr(u"bordercolor", v); }
    HRESULT WINAPI get_borderColor(VARIANT *p) override { return n_->get_var_attr(u"bordercolor", p); }
    HRESULT WINAPI put_borderColorLight(VARIANT v) override { return n_->set_var_attr(u"bordercolorlight", v); }
    HRESULT WINAPI get_borderColorLight(VARIANT *p) override { return n_->get_var_attr(u"bordercolorlight", p); }
    HRESULT WINAPI put_borderColorDark(VARIANT v) override { return n_->set_var_attr(u"bordercolordark", v); }
    HRESULT WINAPI get_borderColorDark(VARIANT *p) override { return n_->get_var_attr(u"bordercolordark", p); }
    HRESULT WINAPI put_width(VARIANT v) override { return n_->set_var_attr(u"width", v); }
    HRESULT WINAPI get_width(VARIANT *p) override { return n_->get_var_attr(u"width", p); }
    HRESULT WINAPI put_height(VARIANT v) override { return n_->set_var_attr(u"height", v); }
    HRESULT WINAPI get_height(VARIANT *p) override { return n_->get_var_attr(u"height", p); }
    HRESULT WINAPI get_cellIndex(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        LONG idx = -1;
        DomTreeLock _tlk(n_);
        if (n_->parent_ && n_->parent_->name_ == u"TR") {
            LONG cur = 0;
            for (DomNode *ch : n_->parent_->children_) {
                if (ch->type_ == DOM_NODE_ELEMENT && (ch->name_ == u"TD" || ch->name_ == u"TH")) {
                    if (ch == n_) { idx = cur; break; }
                    cur++;
                }
            }
        }
        _tlk.unlock();
        *p = idx;
        return S_OK;
    }
};

struct HtmlScriptSub final : ITypedElemSub, IHTMLScriptElement_d {
    DomNode *n_; explicit HtmlScriptSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLScriptElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLScriptElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_src(BSTR v) override { return n_->set_attr_bstr(u"src", v); }
    HRESULT WINAPI get_src(BSTR *p) override { return n_->get_attr_bstr_opt(u"src", p); }
    HRESULT WINAPI put_htmlFor(BSTR v) override { return n_->set_attr_bstr(u"for", v); }
    HRESULT WINAPI get_htmlFor(BSTR *p) override { return n_->get_attr_bstr_opt(u"for", p); }
    HRESULT WINAPI put_event(BSTR v) override { return n_->set_attr_bstr(u"event", v); }
    HRESULT WINAPI get_event(BSTR *p) override { return n_->get_attr_bstr_opt(u"event", p); }
    HRESULT WINAPI put_text(BSTR v) override
    {
        HRESULT hr = n_->elem_put_inner_text(v);
        if (hr >= 0) {
            bool attached = false;
            DomTreeLock _tlk(n_);
            attached = n_->is_attached_to_root_locked();
            _tlk.unlock();
            if (attached) n_->run_script_element();
        }
        return hr;
    }
    HRESULT WINAPI get_text(BSTR *p) override { return n_->elem_get_inner_text(p); }
    HRESULT WINAPI put_defer(VARIANT_BOOL v) override { return n_->set_bool_attr(u"defer", v != VARIANT_FALSE); }
    HRESULT WINAPI get_defer(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"defer", p); }
    HRESULT WINAPI get_readyState(BSTR *p) override { return mshtml_alloc_bstr(u"complete", p); }
    HRESULT WINAPI put_onerror(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_type(BSTR v) override { return n_->set_attr_bstr(u"type", v); }
    HRESULT WINAPI get_type(BSTR *p) override { return n_->get_attr_bstr_opt(u"type", p); }
};

DOM_GUID(IID_IHTMLStyleElement2_d,         0x3051072A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

struct IHTMLStyleElement2_d : IDispatch {
    virtual HRESULT WINAPI get_sheet(void **p) = 0;
};

static HRESULT get_or_create_stylesheet_for_node(const std::shared_ptr<DomTree> &tree, DomNode *owner, void **ppv);

struct HtmlStyleSub final : ITypedElemSub, IHTMLStyleElement_d {
    DomNode *n_;
    struct Style2Sub final : IHTMLStyleElement2_d {
        HtmlStyleSub *s_; explicit Style2Sub(HtmlStyleSub *s) : s_(s) {}
        TYPED_DISPATCH_DELEGATE(s_->n_)
        HRESULT WINAPI get_sheet(void **p) override { return s_->get_styleSheet(p); }
    };
    Style2Sub s2_{ this };
    explicit HtmlStyleSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLStyleElement_d)  { n_->AddRef(); *ppv = static_cast<IHTMLStyleElement_d *>(this); return S_OK; }
        if (iid == IID_IHTMLStyleElement2_d) { n_->AddRef(); *ppv = static_cast<IHTMLStyleElement2_d *>(&s2_); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_type(BSTR v) override { return n_->set_attr_bstr(u"type", v); }
    HRESULT WINAPI get_type(BSTR *p) override { return n_->get_attr_bstr_opt(u"type", p); }
    HRESULT WINAPI get_readyState(BSTR *p) override { return mshtml_alloc_bstr(u"complete", p); }
    HRESULT WINAPI put_onreadystatechange(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_onload(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onload(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI put_onerror(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return variant_set_bstr_opt(u"", false, p); }
    HRESULT WINAPI get_styleSheet(void **p) override { return get_or_create_stylesheet_for_node(n_->load_tree(), n_, p); }
    HRESULT WINAPI put_disabled(VARIANT_BOOL v) override { return n_->elem3_.put_disabled(v); }
    HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override { return n_->elem3_.get_disabled(p); }
    HRESULT WINAPI put_media(BSTR v) override { return n_->set_attr_bstr(u"media", v); }
    HRESULT WINAPI get_media(BSTR *p) override { return n_->get_attr_bstr_opt(u"media", p); }
};

struct HtmlMetaSub final : ITypedElemSub, IHTMLMetaElement_d {
    DomNode *n_; explicit HtmlMetaSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLMetaElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLMetaElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_httpEquiv(BSTR v) override { return n_->set_attr_bstr(u"http-equiv", v); }
    HRESULT WINAPI get_httpEquiv(BSTR *p) override { return n_->get_attr_bstr_opt(u"http-equiv", p); }
    HRESULT WINAPI put_content(BSTR v) override { return n_->set_attr_bstr(u"content", v); }
    HRESULT WINAPI get_content(BSTR *p) override { return n_->get_attr_bstr_opt(u"content", p); }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI put_url(BSTR v) override { return n_->set_attr_bstr(u"url", v); }
    HRESULT WINAPI get_url(BSTR *p) override { return n_->get_attr_bstr_opt(u"url", p); }
    HRESULT WINAPI put_charset(BSTR v) override { return n_->set_attr_bstr(u"charset", v); }
    HRESULT WINAPI get_charset(BSTR *p) override { return n_->get_attr_bstr_opt(u"charset", p); }
};

struct HtmlLinkSub final : ITypedElemSub, IHTMLLinkElement_d {
    DomNode *n_; explicit HtmlLinkSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLLinkElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLLinkElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_href(BSTR v) override
    {
        HRESULT hr = n_->set_attr_bstr(u"href", v);
        if (hr >= 0) { std::u16string s; if (read_bstr_d(v, s)) n_->trigger_link_load(s); }
        return hr;
    }
    HRESULT WINAPI get_href(BSTR *p) override { return n_->get_attr_bstr_opt(u"href", p); }
    HRESULT WINAPI put_rel(BSTR v) override { return n_->set_attr_bstr(u"rel", v); }
    HRESULT WINAPI get_rel(BSTR *p) override { return n_->get_attr_bstr_opt(u"rel", p); }
    HRESULT WINAPI put_rev(BSTR v) override { return n_->set_attr_bstr(u"rev", v); }
    HRESULT WINAPI get_rev(BSTR *p) override { return n_->get_attr_bstr_opt(u"rev", p); }
    HRESULT WINAPI put_type(BSTR v) override { return n_->set_attr_bstr(u"type", v); }
    HRESULT WINAPI get_type(BSTR *p) override { return n_->get_attr_bstr_opt(u"type", p); }
    HRESULT WINAPI get_readyState(BSTR *p) override { return mshtml_alloc_bstr(u"complete", p); }
    HRESULT WINAPI put_onreadystatechange(VARIANT v) override { return n_->put_ev_on(u"readystatechange", v); }
    HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return n_->get_ev_on(u"readystatechange", p); }
    HRESULT WINAPI put_onload(VARIANT v) override { return n_->put_ev_on(u"load", v); }
    HRESULT WINAPI get_onload(VARIANT *p) override { return n_->get_ev_on(u"load", p); }
    HRESULT WINAPI put_onerror(VARIANT v) override { return n_->put_ev_on(u"error", v); }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return n_->get_ev_on(u"error", p); }
    HRESULT WINAPI get_styleSheet(void **p) override { return get_or_create_stylesheet_for_node(n_->load_tree(), n_, p); }
    HRESULT WINAPI put_disabled(VARIANT_BOOL v) override { return n_->elem3_.put_disabled(v); }
    HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override { return n_->elem3_.get_disabled(p); }
    HRESULT WINAPI put_media(BSTR v) override { return n_->set_attr_bstr(u"media", v); }
    HRESULT WINAPI get_media(BSTR *p) override { return n_->get_attr_bstr_opt(u"media", p); }
};

struct IServiceProvider_dom : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) = 0;
};

struct HtmlFrameSub final : ITypedElemSub {
    DomNode *n_;
    bool is_iframe_;
    static void frame_nav_on_load(void *nd)
    {
        auto *el = static_cast<DomNode *>(nd);
        if (el) el->post_simple_event(u"load");
    }
    static void *frame_lock_node(void *nd)
    {
        auto *el = static_cast<DomNode *>(nd);
        return (el && el->try_addref()) ? el : nullptr;
    }
    static void frame_unlock_node(void *nd)
    {
        auto *el = static_cast<DomNode *>(nd);
        if (el) el->Release();
    }
    static HRESULT frame_qi_elem(void *nd, void **out)
    {
        auto *el = static_cast<DomNode *>(nd);
        if (!el) return E_FAIL;
        return el->QueryInterface(IID_IHTMLFrameBase_d, out);
    }
    static HRESULT frame_get_parent_win(void *nd, void **out)
    {
        auto *el = static_cast<DomNode *>(nd);
        if (!el) return S_FALSE;
        DomTreeLock _tlk(el);
        IMshtmlDocumentHost *h = _tlk->try_lock_host_locked();
        _tlk.unlock();
        if (!h) return S_FALSE;
        HRESULT hr = h->host_get_parent_window(out);
        h->host_release_inner();
        return hr;
    }

    WINAPI HRESULT ensure_content_doc(IDispatch **out)
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        DomTreeLock _tlk(n_);
        auto keep = n_->content_doc_;
        IMshtmlDocumentHost *h = keep ? nullptr : _tlk->try_lock_host_locked();
        _tlk.unlock();
        if (!keep && h) {
            void *sub = nullptr;
            if (h->host_create_subdoc(&sub) >= 0 && sub) {
                auto *u = static_cast<tt::IUnknown *>(sub);
                void *sp_cb = malloc(64);
                if (!sp_cb) { u->Release(); h->host_release_inner(); return E_OUTOFMEMORY; }
                auto sp = std::shared_ptr<tt::IUnknown>(u, [](tt::IUnknown *p){ if (p) p->Release(); }, DomPreallocAlloc<char>(sp_cb));
                std::shared_ptr<FrameNavHook> hook;
                bool hook_oom = false;
                DomTreeLock _tlk(n_);
                if (!n_->content_doc_) {
                    if (!n_->frame_nav_hook_) {
                        auto nh = dom_make_shared_nothrow<FrameNavHook>();
                        if (!nh) {
                            hook_oom = true;
                        } else {
                            nh->node = n_;
                            nh->on_nav = &HtmlFrameSub::frame_nav_on_load;
                            nh->lock_node = &HtmlFrameSub::frame_lock_node;
                            nh->unlock_node = &HtmlFrameSub::frame_unlock_node;
                            nh->qi_frame_elem = &HtmlFrameSub::frame_qi_elem;
                            nh->get_parent_win = &HtmlFrameSub::frame_get_parent_win;
                            n_->frame_nav_hook_ = std::move(nh);
                        }
                    }
                    if (!hook_oom) {
                        n_->content_doc_ = sp;
                        hook = n_->frame_nav_hook_;
                    }
                }
                keep = n_->content_doc_;
                _tlk.unlock();
                if (hook_oom) { h->host_release_inner(); return E_OUTOFMEMORY; }
                if (hook && keep) tt_mshtml_doc_set_frame_hook(keep.get(), hook);
            }
            h->host_release_inner();
        }
        if (!keep) return S_OK;
        return keep->QueryInterface(IID_IDispatch_d, reinterpret_cast<void **>(out));
    }
    struct FB final : IHTMLFrameBase_d {
        DomNode *n_; explicit FB(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI put_src(BSTR v) override
        {
            HRESULT hr = n_->set_attr_bstr(u"src", v);
            if (hr >= 0) n_->trigger_iframe_load();
            return hr;
        }
        HRESULT WINAPI get_src(BSTR *p) override { return n_->get_attr_bstr_opt(u"src", p); }
        HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
        HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
        HRESULT WINAPI put_border(VARIANT v) override { return n_->set_var_attr(u"border", v); }
        HRESULT WINAPI get_border(VARIANT *p) override { return n_->get_var_attr(u"border", p); }
        HRESULT WINAPI put_frameBorder(BSTR v) override { return n_->set_attr_bstr(u"frameborder", v); }
        HRESULT WINAPI get_frameBorder(BSTR *p) override { return n_->get_attr_bstr_opt(u"frameborder", p); }
        HRESULT WINAPI put_frameSpacing(VARIANT v) override { return n_->set_var_attr(u"framespacing", v); }
        HRESULT WINAPI get_frameSpacing(VARIANT *p) override { return n_->get_var_attr(u"framespacing", p); }
        HRESULT WINAPI put_marginWidth(VARIANT v) override { return n_->set_var_attr(u"marginwidth", v); }
        HRESULT WINAPI get_marginWidth(VARIANT *p) override { return n_->get_var_attr(u"marginwidth", p); }
        HRESULT WINAPI put_marginHeight(VARIANT v) override { return n_->set_var_attr(u"marginheight", v); }
        HRESULT WINAPI get_marginHeight(VARIANT *p) override { return n_->get_var_attr(u"marginheight", p); }
        HRESULT WINAPI put_noResize(VARIANT_BOOL v) override { return n_->set_bool_attr(u"noresize", v != VARIANT_FALSE); }
        HRESULT WINAPI get_noResize(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"noresize", p); }
        HRESULT WINAPI put_scrolling(BSTR v) override
        {
            std::u16string s;
            if (!read_bstr_d(v, s)) return E_INVALIDARG;
            if (!tt_u16_ascii_ieq(s, "yes") && !tt_u16_ascii_ieq(s, "no") && !tt_u16_ascii_ieq(s, "auto"))
                return E_INVALIDARG;
            return n_->set_attr_bstr(u"scrolling", v);
        }
        HRESULT WINAPI get_scrolling(BSTR *p) override { return n_->get_attr_bstr_def(u"scrolling", u"auto", p); }
    };
    struct FB2 final : IHTMLFrameBase2_d {
        HtmlFrameSub *s_; explicit FB2(HtmlFrameSub *s) : s_(s) {}
        TYPED_DISPATCH_DELEGATE(s_->n_)
        HRESULT WINAPI get_contentWindow(void **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            IDispatch *d = nullptr;
            HRESULT hr = s_->ensure_content_doc(&d);
            if (hr < 0 || !d) return hr;
            static constexpr GUID IID_IServiceProvider_l = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA } };
            IServiceProvider_dom *sp = nullptr;
            if (d->QueryInterface(IID_IServiceProvider_l, reinterpret_cast<void **>(&sp)) >= 0 && sp) {
                hr = sp->QueryService(IID_IHTMLWindow2_d, IID_IHTMLWindow2_d, p);
                sp->Release();
            }
            d->Release();
            return hr;
        }
        HRESULT WINAPI put_onload(VARIANT v) override { return s_->n_->put_ev_on(u"load", v); }
        HRESULT WINAPI get_onload(VARIANT *p) override { return s_->n_->get_ev_on(u"load", p); }
        HRESULT WINAPI put_onreadystatechange(VARIANT v) override { return s_->n_->put_ev_on(u"readystatechange", v); }
        HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return s_->n_->get_ev_on(u"readystatechange", p); }
        HRESULT WINAPI get_readyState(BSTR *p) override
        {
            DomTreeLock _tlk(s_->n_);
            std::u16string rs = s_->n_->ready_state_;
            _tlk.unlock();
            return mshtml_alloc_bstr(rs, p);
        }
        HRESULT WINAPI put_allowTransparency(VARIANT_BOOL v) override { return s_->n_->set_bool_attr(u"allowtransparency", v != VARIANT_FALSE); }
        HRESULT WINAPI get_allowTransparency(VARIANT_BOOL *p) override { return s_->n_->get_bool_attr(u"allowtransparency", p); }
    };
    struct IF1 final : IHTMLIFrameElement_d {
        DomNode *n_; explicit IF1(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI put_vspace(LONG v) override { return n_->set_long_attr(u"vspace", v); }
        HRESULT WINAPI get_vspace(LONG *p) override { return n_->get_long_attr(u"vspace", 0, p); }
        HRESULT WINAPI put_hspace(LONG v) override { return n_->set_long_attr(u"hspace", v); }
        HRESULT WINAPI get_hspace(LONG *p) override { return n_->get_long_attr(u"hspace", 0, p); }
        HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
        HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    };
    struct IF2 final : IHTMLIFrameElement2_d {
        DomNode *n_; explicit IF2(DomNode *n) : n_(n) {}
        TYPED_DISPATCH_DELEGATE(n_)
        HRESULT WINAPI put_height(VARIANT v) override { return n_->set_var_attr(u"height", v); }
        HRESULT WINAPI get_height(VARIANT *p) override { return n_->get_var_attr(u"height", p); }
        HRESULT WINAPI put_width(VARIANT v) override { return n_->set_var_attr(u"width", v); }
        HRESULT WINAPI get_width(VARIANT *p) override { return n_->get_var_attr(u"width", p); }
    };
    struct IF3 final : IHTMLIFrameElement3_d {
        HtmlFrameSub *s_; explicit IF3(HtmlFrameSub *s) : s_(s) {}
        TYPED_DISPATCH_DELEGATE(s_->n_)
        HRESULT WINAPI get_contentDocument(IDispatch **p) override { return s_->ensure_content_doc(p); }
        HRESULT WINAPI put_src(BSTR v) override { return s_->n_->set_attr_bstr(u"src", v); }
        HRESULT WINAPI get_src(BSTR *p) override { return s_->n_->get_attr_bstr_opt(u"src", p); }
        HRESULT WINAPI put_longDesc(BSTR v) override { return s_->n_->set_attr_bstr(u"longdesc", v); }
        HRESULT WINAPI get_longDesc(BSTR *p) override { return s_->n_->get_attr_bstr_opt(u"longdesc", p); }
        HRESULT WINAPI put_frameBorder(BSTR v) override { return s_->n_->set_attr_bstr(u"frameborder", v); }
        HRESULT WINAPI get_frameBorder(BSTR *p) override { return s_->n_->get_attr_bstr_opt(u"frameborder", p); }
    };
    struct F3 final : IHTMLFrameElement3_d {
        HtmlFrameSub *s_; explicit F3(HtmlFrameSub *s) : s_(s) {}
        TYPED_DISPATCH_DELEGATE(s_->n_)
        HRESULT WINAPI get_contentDocument(IDispatch **p) override { return s_->ensure_content_doc(p); }
        HRESULT WINAPI put_src(BSTR v) override { return s_->n_->set_attr_bstr(u"src", v); }
        HRESULT WINAPI get_src(BSTR *p) override { return s_->n_->get_attr_bstr_opt(u"src", p); }
        HRESULT WINAPI put_longDesc(BSTR v) override { return s_->n_->set_attr_bstr(u"longdesc", v); }
        HRESULT WINAPI get_longDesc(BSTR *p) override { return s_->n_->get_attr_bstr_opt(u"longdesc", p); }
        HRESULT WINAPI put_frameBorder(BSTR v) override { return s_->n_->set_attr_bstr(u"frameborder", v); }
        HRESULT WINAPI get_frameBorder(BSTR *p) override { return s_->n_->get_attr_bstr_opt(u"frameborder", p); }
    };
    FB fb_; FB2 fb2_; IF1 if1_; IF2 if2_; IF3 if3_; F3 f3_;
    HtmlFrameSub(DomNode *n, bool is_iframe) : n_(n), is_iframe_(is_iframe), fb_(n), fb2_(this), if1_(n), if2_(n), if3_(this), f3_(this) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLFrameBase_d)  { n_->AddRef(); *ppv = static_cast<IHTMLFrameBase_d *>(&fb_); return S_OK; }
        if (iid == IID_IHTMLFrameBase2_d) { n_->AddRef(); *ppv = static_cast<IHTMLFrameBase2_d *>(&fb2_); return S_OK; }
        if (is_iframe_) {
            if (iid == IID_IHTMLIFrameElement_d)  { n_->AddRef(); *ppv = static_cast<IHTMLIFrameElement_d *>(&if1_); return S_OK; }
            if (iid == IID_IHTMLIFrameElement2_d) { n_->AddRef(); *ppv = static_cast<IHTMLIFrameElement2_d *>(&if2_); return S_OK; }
            if (iid == IID_IHTMLIFrameElement3_d) { n_->AddRef(); *ppv = static_cast<IHTMLIFrameElement3_d *>(&if3_); return S_OK; }
        } else {
            if (iid == IID_IHTMLFrameElement3_d)  { n_->AddRef(); *ppv = static_cast<IHTMLFrameElement3_d *>(&f3_); return S_OK; }
        }
        return E_NOINTERFACE;
    }
};

struct HtmlObjectSub final : ITypedElemSub, IHTMLObjectElement_d {
    DomNode *n_;
    struct Obj2Sub final : IHTMLObjectElement2_d {
        HtmlObjectSub *o_; explicit Obj2Sub(HtmlObjectSub *o) : o_(o) {}
        TYPED_DISPATCH_DELEGATE(o_->n_)
        HRESULT WINAPI namedRecordset(BSTR, VARIANT *, IDispatch **p) override
        {
            if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI put_classid(BSTR v) override
        {
            HRESULT hr = o_->n_->set_attr_bstr(u"classid", v);
            if (hr >= 0) o_->n_->ensure_object_activex(true);
            return hr;
        }
        HRESULT WINAPI get_classid(BSTR *p) override { return o_->n_->get_attr_bstr_opt(u"classid", p); }
        HRESULT WINAPI put_data(BSTR v) override { return o_->n_->set_attr_bstr(u"data", v); }
        HRESULT WINAPI get_data(BSTR *p) override { return o_->n_->get_attr_bstr_opt(u"data", p); }
    } obj2_{ this };

    explicit HtmlObjectSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLObjectElement_d)  { n_->AddRef(); *ppv = static_cast<IHTMLObjectElement_d *>(this); return S_OK; }
        if (iid == IID_IHTMLObjectElement2_d) { n_->AddRef(); *ppv = static_cast<IHTMLObjectElement2_d *>(&obj2_); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI get_object(IDispatch **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::shared_ptr<IActiveXObjectHost> ax;
        { DomTreeLock _tlk(n_); ax = n_->ax_host_; }
        if (!ax) {
            n_->ensure_object_activex(false);
            { DomTreeLock _tlk(n_); ax = n_->ax_host_; }
        }
        return ax ? ax->get_object(p) : E_FAIL;
    }
    HRESULT WINAPI get_classid(BSTR *p) override { return n_->get_attr_bstr_opt(u"classid", p); }
    HRESULT WINAPI get_data(BSTR *p) override { return n_->get_attr_bstr_opt(u"data", p); }
    HRESULT WINAPI putref_recordset(IDispatch *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_recordset(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
    HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    HRESULT WINAPI put_name(BSTR v) override { return n_->set_attr_bstr(u"name", v); }
    HRESULT WINAPI get_name(BSTR *p) override { return n_->get_attr_bstr_opt(u"name", p); }
    HRESULT WINAPI put_codeBase(BSTR v) override { return n_->set_attr_bstr(u"codebase", v); }
    HRESULT WINAPI get_codeBase(BSTR *p) override { return n_->get_attr_bstr_opt(u"codebase", p); }
    HRESULT WINAPI put_codeType(BSTR v) override { return n_->set_attr_bstr(u"codetype", v); }
    HRESULT WINAPI get_codeType(BSTR *p) override { return n_->get_attr_bstr_opt(u"codetype", p); }
    HRESULT WINAPI put_code(BSTR v) override { return n_->set_attr_bstr(u"code", v); }
    HRESULT WINAPI get_code(BSTR *p) override { return n_->get_attr_bstr_opt(u"code", p); }
    HRESULT WINAPI get_BaseHref(BSTR *p) override { return mshtml_alloc_bstr(u"", p); }
    HRESULT WINAPI put_type(BSTR v) override { return n_->set_attr_bstr(u"type", v); }
    HRESULT WINAPI get_type(BSTR *p) override { return n_->get_attr_bstr_opt(u"type", p); }
    HRESULT WINAPI get_form(IHTMLFormElement_d **p) override { return get_ancestor_form(n_, p); }
    HRESULT WINAPI put_width(VARIANT v) override
    {
        HRESULT hr = n_->set_var_attr(u"width", v);
        if (hr >= 0) {
            std::shared_ptr<IActiveXObjectHost> ax;
            LONG w = 0, h = 0;
            DomTreeLock _tlk(n_);
            ax = n_->ax_host_;
            std::u16string ws, hs;
            if (n_->get_attr_locked(u"width", ws)) { long tv = 0; for (char16_t c : ws) { if (c >= u'0' && c <= u'9') tv = tv * 10 + (c - u'0'); else break; } w = (LONG)tv; }
            if (n_->get_attr_locked(u"height", hs)) { long tv = 0; for (char16_t c : hs) { if (c >= u'0' && c <= u'9') tv = tv * 10 + (c - u'0'); else break; } h = (LONG)tv; }
            _tlk.unlock();
            if (ax) ax->on_size_changed(w, h);
        }
        return hr;
    }
    HRESULT WINAPI get_width(VARIANT *p) override { return n_->get_var_attr(u"width", p); }
    HRESULT WINAPI put_height(VARIANT v) override
    {
        HRESULT hr = n_->set_var_attr(u"height", v);
        if (hr >= 0) {
            std::shared_ptr<IActiveXObjectHost> ax;
            LONG w = 0, h = 0;
            DomTreeLock _tlk(n_);
            ax = n_->ax_host_;
            std::u16string ws, hs;
            if (n_->get_attr_locked(u"width", ws)) { long tv = 0; for (char16_t c : ws) { if (c >= u'0' && c <= u'9') tv = tv * 10 + (c - u'0'); else break; } w = (LONG)tv; }
            if (n_->get_attr_locked(u"height", hs)) { long tv = 0; for (char16_t c : hs) { if (c >= u'0' && c <= u'9') tv = tv * 10 + (c - u'0'); else break; } h = (LONG)tv; }
            _tlk.unlock();
            if (ax) ax->on_size_changed(w, h);
        }
        return hr;
    }
    HRESULT WINAPI get_height(VARIANT *p) override { return n_->get_var_attr(u"height", p); }
    HRESULT WINAPI get_readyState(LONG *p) override
    {
        std::shared_ptr<IActiveXObjectHost> ax;
        { DomTreeLock _tlk(n_); ax = n_->ax_host_; }
        if (ax) return ax->get_ready_state(p);
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 4; return S_OK;
    }
    HRESULT WINAPI put_onreadystatechange(VARIANT v) override { return n_->put_ev_on(u"readystatechange", v); }
    HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return n_->get_ev_on(u"readystatechange", p); }
    HRESULT WINAPI put_onerror(VARIANT v) override { return n_->put_ev_on(u"error", v); }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return n_->get_ev_on(u"error", p); }
    HRESULT WINAPI put_altHtml(BSTR v) override { return n_->set_attr_bstr(u"althtml", v); }
    HRESULT WINAPI get_altHtml(BSTR *p) override { return n_->get_attr_bstr_opt(u"althtml", p); }
    HRESULT WINAPI put_vspace(LONG v) override { return n_->set_long_attr(u"vspace", v); }
    HRESULT WINAPI get_vspace(LONG *p) override { return n_->get_long_attr(u"vspace", 0, p); }
    HRESULT WINAPI put_hspace(LONG v) override { return n_->set_long_attr(u"hspace", v); }
    HRESULT WINAPI get_hspace(LONG *p) override { return n_->get_long_attr(u"hspace", 0, p); }
};

struct HtmlDivSub final : ITypedElemSub, IHTMLDivElement_d {
    DomNode *n_; explicit HtmlDivSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLDivElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLDivElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI put_align(BSTR v) override { return n_->set_attr_bstr(u"align", v); }
    HRESULT WINAPI get_align(BSTR *p) override { return n_->get_attr_bstr_opt(u"align", p); }
    HRESULT WINAPI put_noWrap(VARIANT_BOOL v) override { return n_->set_bool_attr(u"nowrap", v != VARIANT_FALSE); }
    HRESULT WINAPI get_noWrap(VARIANT_BOOL *p) override { return n_->get_bool_attr(u"nowrap", p); }
};

struct HtmlSpanSub final : ITypedElemSub, IHTMLSpanElement_d {
    DomNode *n_; explicit HtmlSpanSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLSpanElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLSpanElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
};

struct HtmlGenericSub final : ITypedElemSub, IHTMLGenericElement_d {
    DomNode *n_; explicit HtmlGenericSub(DomNode *n) : n_(n) {}
    HRESULT qi(const GUID &iid, void **ppv) override {
        if (iid == IID_IHTMLGenericElement_d) { n_->AddRef(); *ppv = static_cast<IHTMLGenericElement_d *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    TYPED_DISPATCH_DELEGATE(n_)
    HRESULT WINAPI get_recordset(IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI namedRecordset(BSTR, VARIANT *, IDispatch **p) override { if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER; *p = nullptr; return E_NOTIMPL; }
};

static std::unique_ptr<ITypedElemSub> create_typed_elem_sub(DomNode *node, const std::u16string &t)
{
    if (t == u"HTML")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlHtmlSub(node));
    if (t == u"HEAD")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlHeadSub(node));
    if (t == u"TITLE")    return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlTitleSub(node));
    if (t == u"BODY")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlBodySub(node));
    if (t == u"A")        return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlAnchorSub(node));
    if (t == u"AREA")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlAreaSub(node));
    if (t == u"BUTTON")   return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlButtonSub(node));
    if (t == u"FORM")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlFormSub(node));
    if (t == u"INPUT")    return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlInputSub(node));
    if (t == u"SELECT")   return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlSelectSub(node));
    if (t == u"OPTION")   return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlOptionSub(node));
    if (t == u"TEXTAREA") return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlTextAreaSub(node));
    if (t == u"IMG")      return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlImgSub(node));
    if (t == u"LABEL")    return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlLabelSub(node));
    if (t == u"TABLE")    return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlTableSub(node));
    if (t == u"TBODY" || t == u"THEAD" || t == u"TFOOT")
        return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlTableSectionSub(node));
    if (t == u"TR")       return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlTableRowSub(node));
    if (t == u"TD" || t == u"TH")
        return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlTableCellSub(node));
    if (t == u"SCRIPT")   return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlScriptSub(node));
    if (t == u"STYLE")    return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlStyleSub(node));
    if (t == u"META")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlMetaSub(node));
    if (t == u"LINK")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlLinkSub(node));
    if (t == u"IFRAME")   return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlFrameSub(node, true));
    if (t == u"FRAME")    return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlFrameSub(node, false));
    if (t == u"OBJECT")   return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlObjectSub(node));
    if (t == u"DIV")      return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlDivSub(node));
    if (t == u"SPAN")     return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlSpanSub(node));
    /* Standard known HTML tags that don't expose IHTMLGenericElement */
    static const char16_t *const kKnown[] = {
        u"P", u"BR", u"HR", u"H1", u"H2", u"H3", u"H4", u"H5", u"H6", u"B", u"I", u"U", u"EM",
        u"STRONG", u"SMALL", u"BIG", u"CODE", u"PRE", u"BLOCKQUOTE", u"UL", u"OL", u"LI", u"DL",
        u"DT", u"DD", u"FONT", u"CENTER", u"NOBR", u"WBR", u"BASE", u"PARAM", u"MAP", u"EMBED",
        u"APPLET", u"FRAMESET", u"NOFRAMES", u"NOSCRIPT", u"FIELDSET", u"LEGEND", u"OPTGROUP",
        u"CAPTION", u"COL", u"COLGROUP", u"SUB", u"SUP", u"S", u"STRIKE", u"TT", u"KBD", u"SAMP",
        u"VAR", u"CITE", u"DFN", u"ABBR", u"ACRONYM", u"ADDRESS", u"INS", u"DEL", u"Q", u"BDO",
        u"SECTION", u"ARTICLE", u"NAV", u"ASIDE", u"HEADER", u"FOOTER", u"MAIN", u"CANVAS", u"AUDIO", u"VIDEO",
    };
    for (const char16_t *kn : kKnown) if (t == kn) return nullptr;
    return std::unique_ptr<ITypedElemSub>(new (std::nothrow) HtmlGenericSub(node));
}

/* ================================================================== HTML5/Trident Parser & Serializer */

static void parse_x_ua_compatible(std::u16string_view content, float &out_mode, bool &found)
{
    /* Parse IE=... directives from <meta http-equiv="X-UA-Compatible" content="..."> (Win11 Trident rules) */
    size_t pos = std::u16string_view::npos;
    for (size_t k = 0; k + 3 <= content.size(); k++) {
        if ((content[k] == u'i' || content[k] == u'I') &&
            (content[k + 1] == u'e' || content[k + 1] == u'E') &&
            content[k + 2] == u'=') {
            pos = k + 3;
            break;
        }
    }
    if (pos == std::u16string_view::npos) return;
    /* Stop at ';' if present */
    size_t semi = content.find(u';', pos);
    std::u16string_view vals = (semi == std::u16string_view::npos)
        ? content.substr(pos) : content.substr(pos, semi - pos);
    float best = 0.0f;
    size_t i = 0;
    while (i <= vals.size()) {
        size_t comma = vals.find(u',', i);
        std::u16string_view tok = (comma == std::u16string_view::npos)
            ? vals.substr(i) : vals.substr(i, comma - i);
        while (!tok.empty() && is_html_space(tok.front())) tok.remove_prefix(1);
        while (!tok.empty() && is_html_space(tok.back())) tok.remove_suffix(1);
        float m = 0.0f;
        if (eq_ci_u16_sv(tok, u"edge")) m = 11.0f;
        else if (eq_ci_u16_sv(tok, u"emulateie11") || tok == u"11") m = 11.0f;
        else if (eq_ci_u16_sv(tok, u"emulateie10") || tok == u"10") m = 10.0f;
        else if (eq_ci_u16_sv(tok, u"emulateie9")  || tok == u"9")  m = 9.0f;
        else if (eq_ci_u16_sv(tok, u"emulateie8")  || tok == u"8")  m = 8.0f;
        else if (eq_ci_u16_sv(tok, u"emulateie7")  || tok == u"7")  m = 7.0f;
        else if (tok == u"5") m = 5.0f;
        else {
            /* Invalid/empty token stops scanning in Trident (e.g. "5, foo, 8" -> 5; "5, ,,7" -> 5) */
            break;
        }
        if (m > best) best = m;
        if (comma == std::u16string_view::npos) break;
        i = comma + 1;
    }
    if (best > 0.0f) {
        out_mode = best;
        found = true;
    }
}

static bool is_head_only_tag(const std::u16string &t)
{
    return t == u"TITLE" || t == u"META" || t == u"LINK" || t == u"BASE" || t == u"STYLE" || t == u"BGSOUND";
}

static void parse_html_into_parent_locked(const std::shared_ptr<DomTree> &tree, DomNode *root_parent,
                                          const std::u16string &html, bool full_document,
                                          std::vector<DomNode *> *deferred_drop)
{
    if (tree) tree->dom_gen_++;
    DomNode *html_el = nullptr;
    DomNode *head_el = nullptr;
    DomNode *body_el = nullptr;
    bool seen_doctype = false;
    bool seen_non_ws_before_doctype = false;
    bool doctype_is_standards = false;

    std::vector<DomNode *> open_stack;
    if (!tt::try_vec_grow(open_stack, 2u)) return;
    if (full_document) {
        if (tt::try_vec_grow(root_parent->children_, root_parent->children_.size() + 1u)) {
            html_el = create_node_locked(tree, DOM_NODE_ELEMENT, u"HTML");
            if (html_el) {
                html_el->parent_ = root_parent;
                root_parent->children_.push_back(html_el);
                if (tt::try_vec_grow(html_el->children_, html_el->children_.size() + 2u)) {
                    head_el = create_node_locked(tree, DOM_NODE_ELEMENT, u"HEAD");
                    body_el = create_node_locked(tree, DOM_NODE_ELEMENT, u"BODY");
                    if (head_el) { head_el->parent_ = html_el; html_el->children_.push_back(head_el); }
                    if (body_el) { body_el->parent_ = html_el; html_el->children_.push_back(body_el); }
                }
            }
        }
        open_stack.push_back(body_el ? body_el : root_parent);
    } else {
        open_stack.push_back(root_parent);
    }

    bool in_head = false;
    bool explicit_body = false;
    bool explicit_frameset = false;

    auto cur_parent = [&]() -> DomNode * {
        return open_stack.empty() ? root_parent : open_stack.back();
    };

    auto push_text = [&](std::u16string_view raw, bool decode) {
        if (raw.empty()) return;
        std::u16string txt;
        if (decode ? !try_decode_html_entities(raw, txt) : !try_assign_u16(txt, raw)) return;
        if (txt.empty()) return;
        DomNode *par = cur_parent();
        /* Merge adjacent text nodes */
        if (!par->children_.empty() && par->children_.back()->type_ == DOM_NODE_TEXT) {
            append_u16_try(par->children_.back()->data_, txt);
            return;
        }
        if (!tt::try_vec_grow(par->children_, par->children_.size() + 1u)) return;
        DomNode *tn = create_node_locked(tree, DOM_NODE_TEXT, u"#text", txt);
        if (tn) { tn->parent_ = par; par->children_.push_back(tn); }
    };

    const std::u16string_view hv(html);
    size_t i = 0, n = hv.size();
    while (i < n) {
        size_t lt = html.find(u'<', i);
        if (lt == std::u16string::npos) {
            std::u16string_view tail = hv.substr(i);
            bool all_ws = true;
            for (char16_t c : tail) if (!is_html_space(c)) { all_ws = false; break; }
            if (!(full_document && !explicit_body && all_ws && body_el && !body_el->children_.empty()))
                push_text(tail, true);
            break;
        }
        if (lt > i) {
            std::u16string_view seg = hv.substr(i, lt - i);
            bool all_ws = true;
            for (char16_t c : seg) if (!is_html_space(c)) { all_ws = false; break; }
            if (!all_ws) seen_non_ws_before_doctype = true;
            if (!full_document || !all_ws || explicit_body || (cur_parent() != body_el))
                push_text(seg, true);
            i = lt;
        }

        /* Comment <!-- ... --> */
        if (i + 3 < n && html.compare(i, 4, u"<!--") == 0) {
            if (!seen_doctype) seen_non_ws_before_doctype = true;
            size_t end = html.find(u"-->", i + 4);
            std::u16string_view cdata_v;
            if (end == std::u16string::npos) { cdata_v = hv.substr(i + 4); i = n; }
            else { cdata_v = hv.substr(i + 4, end - (i + 4)); i = end + 3; }
            DomNode *par = cur_parent();
            std::u16string cdata;
            if (tt::try_vec_grow(par->children_, par->children_.size() + 1u) && try_assign_u16(cdata, cdata_v)) {
                DomNode *cn = create_node_locked(tree, DOM_NODE_COMMENT, u"#comment", cdata);
                if (cn) { cn->parent_ = par; par->children_.push_back(cn); }
            }
            continue;
        }

        /* DOCTYPE <!DOCTYPE ...> */
        if (i + 9 <= n && eq_ci_u16_sv(hv.substr(i, 9), u"<!doctype")) {
            size_t gt = html.find(u'>', i + 9);
            std::u16string_view dt_body = (gt == std::u16string::npos) ? hv.substr(i + 9) : hv.substr(i + 9, gt - (i + 9));
            i = (gt == std::u16string::npos) ? n : gt + 1;
            if (full_document && !seen_doctype) {
                seen_doctype = true;
                size_t da = 0, db = dt_body.size();
                while (da < db && is_html_space(dt_body[da])) da++;
                while (db > da && is_html_space(dt_body[db - 1])) db--;
                std::u16string_view dt_trim = dt_body.substr(da, db - da);
                std::u16string dt_lo;
                if (try_lower_u16(dt_trim, dt_lo)) {
                    /* Parse doctype name */
                    size_t sp = 0;
                    while (sp < dt_trim.size() && !is_html_space(dt_trim[sp])) sp++;
                    std::u16string_view dt_name_v = dt_trim.substr(0, sp);
                    if (!seen_non_ws_before_doctype && !dt_name_v.empty()) {
                        /* Standards mode for HTML5 <!DOCTYPE html> or HTML4/XHTML strict/transitional with URI */
                        if (dt_lo == u"html" || dt_lo.find(u"strict") != std::u16string::npos ||
                            dt_lo.find(u"xhtml") != std::u16string::npos || dt_lo.find(u"http://") != std::u16string::npos)
                            doctype_is_standards = true;
                    }
                    std::u16string dt_name;
                    if (tt::try_vec_grow(root_parent->children_, root_parent->children_.size() + 1u) &&
                        try_assign_u16(dt_name, dt_name_v.empty() ? std::u16string_view(u"html") : dt_name_v)) {
                        DomNode *dt = create_node_locked(tree, DOM_NODE_DOCUMENT_TYPE, dt_name);
                        if (dt) {
                            dt->parent_ = root_parent;
                            root_parent->children_.insert(root_parent->children_.begin(), dt);
                        }
                    }
                }
            }
            continue;
        }

        /* Other <! ... > or <? ... > declarations */
        if (i + 1 < n && (html[i + 1] == u'!' || html[i + 1] == u'?')) {
            size_t gt = html.find(u'>', i + 2);
            i = (gt == std::u16string::npos) ? n : gt + 1;
            continue;
        }

        /* End tag </tag> */
        if (i + 1 < n && html[i + 1] == u'/') {
            size_t j = i + 2;
            while (j < n && is_html_space(html[j])) j++;
            size_t st = j;
            while (j < n && !is_html_space(html[j]) && html[j] != u'>') j++;
            std::u16string tname;
            bool ok_tn = try_upper_u16(hv.substr(st, j - st), tname);
            size_t gt = html.find(u'>', j);
            i = (gt == std::u16string::npos) ? n : gt + 1;
            if (!ok_tn) continue;
            if (tname == u"HEAD") {
                in_head = false;
                if (open_stack.size() > 1 && open_stack.back() == head_el) open_stack.pop_back();
                continue;
            }
            if (tname == u"HTML" || tname == u"BODY") continue;
            /* Pop up to matching open tag (without popping root_parent / body_el) */
            for (size_t k = open_stack.size(); k > 1; k--) {
                if (open_stack[k - 1]->name_ == tname) {
                    open_stack.resize(k - 1);
                    break;
                }
            }
            continue;
        }

        /* Start tag <tag attr="val" ...> */
        size_t j = i + 1;
        if (j >= n || !((html[j] >= u'A' && html[j] <= u'Z') || (html[j] >= u'a' && html[j] <= u'z'))) {
            push_text(u"<", false);
            i++;
            continue;
        }
        seen_non_ws_before_doctype = true;
        size_t st = j;
        while (j < n && !is_html_space(html[j]) && html[j] != u'>' && html[j] != u'/') j++;
        std::u16string tname;
        if (!try_upper_u16(hv.substr(st, j - st), tname)) break;

        std::vector<std::pair<std::u16string, std::u16string>> attrs;
        std::unordered_set<std::u16string> seen_attrs;
        auto set_attrs = [&](DomNode *to) {
            for (const auto &kv : attrs) if (to->attrs_.size() < tree->max_attrs_) to->set_attr_locked(kv.first, kv.second);
        };
        bool self_close = false;
        while (j < n) {
            while (j < n && is_html_space(html[j])) j++;
            if (j >= n) break;
            if (html[j] == u'>') { j++; break; }
            if (html[j] == u'/') {
                self_close = true;
                j++;
                if (j < n && html[j] == u'>') { j++; break; }
                continue;
            }
            size_t ast = j;
            while (j < n && !is_html_space(html[j]) && html[j] != u'=' && html[j] != u'>' && html[j] != u'/') j++;
            size_t alen = j - ast;
            /* Cap parsed attrs at max_attrs_ and keep the first occurrence of duplicate names (HTML5). */
            bool keep = alen > 0 && attrs.size() < tree->max_attrs_;
            std::u16string aname;
            if (keep) {
                if (!try_lower_u16(hv.substr(ast, alen), aname)) {
                    keep = false;
                } else if (seen_attrs.find(aname) != seen_attrs.end()) {
                    keep = false;
                } else {
                    std::u16string aname_key;
                    if (!try_assign_u16(aname_key, aname) || !tt::try_hash_insert_probe(seen_attrs)) {
                        keep = false;
                    } else {
                        seen_attrs.insert(std::move(aname_key));
                    }
                }
            }
            std::u16string aval;
            while (j < n && is_html_space(html[j])) j++;
            if (j < n && html[j] == u'=') {
                j++;
                while (j < n && is_html_space(html[j])) j++;
                if (j < n && (html[j] == u'"' || html[j] == u'\'')) {
                    char16_t q = html[j++];
                    size_t vst = j;
                    while (j < n && html[j] != q) j++;
                    if (keep && !try_decode_html_entities(hv.substr(vst, j - vst), aval)) keep = false;
                    if (j < n && html[j] == q) j++;
                } else {
                    size_t vst = j;
                    while (j < n && !is_html_space(html[j]) && html[j] != u'>') j++;
                    if (keep && !try_decode_html_entities(hv.substr(vst, j - vst), aval)) keep = false;
                }
            }
            if (keep && tt::try_vec_grow(attrs, attrs.size() + 1u))
                attrs.emplace_back(std::move(aname), std::move(aval));
        }
        i = j;

        if (full_document) {
            if (tname == u"HTML" && html_el) {
                set_attrs(html_el);
                continue;
            }
            if (tname == u"HEAD" && head_el) {
                set_attrs(head_el);
                in_head = true;
                open_stack.clear();
                if (tt::try_vec_grow(open_stack, 2u)) {
                    open_stack.push_back(body_el ? body_el : html_el);   /* a FRAMESET has replaced BODY */
                    open_stack.push_back(head_el);
                }
                continue;
            }
            if (tname == u"BODY" && body_el) {
                in_head = false;
                explicit_body = true;
                set_attrs(body_el);
                open_stack.clear();
                if (tt::try_vec_grow(open_stack, 1u)) open_stack.push_back(body_el);
                continue;
            }
            if (tname == u"FRAMESET" && html_el && !explicit_body && !explicit_frameset) {
                in_head = false;
                explicit_frameset = true;
                /* Replace default BODY with FRAMESET */
                if (body_el) {
                    auto it = std::find(html_el->children_.begin(), html_el->children_.end(), body_el);
                    if (it != html_el->children_.end() &&
                        (!deferred_drop || tt::try_vec_grow(*deferred_drop, deferred_drop->size() + 1u))) {
                        html_el->children_.erase(it);
                        body_el->parent_ = nullptr;
                        if (deferred_drop) deferred_drop->push_back(body_el);
                        body_el = nullptr;
                    }
                }
                DomNode *fs = nullptr;
                if (tt::try_vec_grow(html_el->children_, html_el->children_.size() + 1u)) {
                    fs = create_node_locked(tree, DOM_NODE_ELEMENT, u"FRAMESET");
                    if (fs) {
                        set_attrs(fs);
                        fs->parent_ = html_el;
                        html_el->children_.push_back(fs);
                    }
                }
                open_stack.clear();
                if (tt::try_vec_grow(open_stack, 1u)) open_stack.push_back(fs ? fs : html_el);   /* never the dropped BODY */
                continue;
            }
        }

        /* Auto-insert TBODY when TR is placed directly inside TABLE */
        DomNode *par = cur_parent();
        if (full_document && !explicit_body && is_head_only_tag(tname) && head_el && par == body_el)
            par = head_el;

        if (tname == u"TR" && par->name_ == u"TABLE") {
            DomNode *tb = (!par->children_.empty() && par->children_.back()->name_ == u"TBODY")
                        ? par->children_.back() : nullptr;
            if (!tb && tt::try_vec_grow(par->children_, par->children_.size() + 1u)) {
                tb = create_node_locked(tree, DOM_NODE_ELEMENT, u"TBODY");
                if (tb) { tb->parent_ = par; par->children_.push_back(tb); }
            }
            if (tb) {
                if (tt::try_vec_grow(open_stack, open_stack.size() + 1u)) open_stack.push_back(tb);
                par = tb;
            }
        }
        /* Implicit close of sibling <LI>, <P>, <OPTION>, <TR>, <TD>, <TH> */
        if ((tname == u"TD" || tname == u"TH") && (par->name_ == u"TD" || par->name_ == u"TH") && open_stack.size() > 1) {
            open_stack.pop_back(); par = cur_parent();
        } else if (tname == u"TR" && (par->name_ == u"TR" || par->name_ == u"TD" || par->name_ == u"TH")) {
            while (open_stack.size() > 1 && (open_stack.back()->name_ == u"TD" || open_stack.back()->name_ == u"TH" || open_stack.back()->name_ == u"TR"))
                open_stack.pop_back();
            par = cur_parent();
        } else if (tname == u"OPTION" && par->name_ == u"OPTION" && open_stack.size() > 1) {
            open_stack.pop_back(); par = cur_parent();
        } else if (tname == u"LI" && par->name_ == u"LI" && open_stack.size() > 1) {
            open_stack.pop_back(); par = cur_parent();
        }

        if (!tt::try_vec_grow(par->children_, par->children_.size() + 1u)) break;
        DomNode *el = create_node_locked(tree, DOM_NODE_ELEMENT, tname);
        if (!el) break;
        set_attrs(el);
        el->parent_ = par;
        par->children_.push_back(el);

        /* Check <meta http-equiv="X-UA-Compatible" content="..."> */
        if (full_document && tname == u"META" && !tree->mode_locked_) {
            DomAttr *he_a = el->find_attr_locked(u"http-equiv");
            DomAttr *co_a = el->find_attr_locked(u"content");
            if (he_a && co_a) {
                std::u16string_view hev(he_a->value_locked());
                size_t ha = 0, hb = hev.size();
                while (ha < hb && is_html_space(hev[ha])) ha++;
                while (hb > ha && is_html_space(hev[hb - 1])) hb--;
                if (eq_ci_u16_sv(hev.substr(ha, hb - ha), u"x-ua-compatible")) {
                    float parsed_m = 0.0f;
                    bool ok_m = false;
                    parse_x_ua_compatible(co_a->value_locked(), parsed_m, ok_m);
                    if (ok_m) {
                        tree->document_mode_ = parsed_m;
                        tree->standards_mode_ = (parsed_m >= 7.0f);
                        tree->has_explicit_mode_ = true;
                    }
                }
            }
        }

        bool is_void = self_close || is_void_tag_upper(tname);
        if (!is_void && is_raw_text_tag_upper(tname)) {
            /* Consume raw text up to </TAGNAME> */
            size_t pat_len = 2u + tname.size();
            size_t close_pos = std::u16string::npos;
            for (size_t k = i; k + pat_len <= n; k++) {
                if (html[k] == u'<' && html[k + 1] == u'/' &&
                    eq_ci_u16_sv(hv.substr(k + 2, tname.size()), tname)) {
                    size_t after = k + pat_len;
                    if (after < n && (html[after] == u'>' || is_html_space(html[after]))) {
                        close_pos = k;
                        break;
                    }
                }
            }
            std::u16string_view raw = (close_pos == std::u16string::npos) ? hv.substr(i) : hv.substr(i, close_pos - i);
            if (!raw.empty() && tt::try_vec_grow(el->children_, el->children_.size() + 1u)) {
                std::u16string content;
                bool ok_c = (tname == u"TITLE" || tname == u"TEXTAREA")
                          ? try_decode_html_entities(raw, content)
                          : try_assign_u16(content, raw);
                if (ok_c) {
                    DomNode *tn = create_node_locked(tree, DOM_NODE_TEXT, u"#text", content);
                    if (tn) { tn->parent_ = el; el->children_.push_back(tn); }
                }
            }
            if (close_pos == std::u16string::npos) { i = n; }
            else {
                size_t gt = html.find(u'>', close_pos + pat_len);
                i = (gt == std::u16string::npos) ? n : gt + 1;
            }
            continue;
        }

        if (!is_void && (!in_head || par == head_el) && tt::try_vec_grow(open_stack, open_stack.size() + 1)) {
            open_stack.push_back(el);
        }
    }

    if (full_document && !tree->mode_locked_ && !tree->has_explicit_mode_) {
        if (doctype_is_standards) {
            tree->standards_mode_ = true;
            tree->document_mode_ = 11.0f;
        } else {
            tree->standards_mode_ = false;
            tree->document_mode_ = 5.0f;
        }
    }
}

static bool serialize_node_locked(DomNode *node, bool standards_mode, std::u16string &out)
{
    if (!node) return true;
    struct Frame { DomNode *n; bool closing; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1u)) return false;
    stack.push_back({ node, false });
    while (!stack.empty()) {
        Frame f = stack.back(); stack.pop_back();
        DomNode *cur = f.n;
        if (cur->type_ == DOM_NODE_TEXT) {
            bool raw = (cur->parent_ && is_raw_text_tag_upper(cur->parent_->name_));
            if (raw ? !append_u16_try(out, cur->data_)
                    : !tt_xml_escape_append_u16(out, cur->data_, TT_XML_ESC_TEXT))
                return false;
        } else if (cur->type_ == DOM_NODE_COMMENT) {
            if (!append_u16_try(out, u"<!--", 4) || !append_u16_try(out, cur->data_) || !append_u16_try(out, u"-->", 3))
                return false;
        } else if (cur->type_ == DOM_NODE_DOCUMENT_TYPE) {
            if (!append_u16_try(out, u"<!DOCTYPE ", 10) || !append_u16_try(out, cur->name_) || !append_u16_try(out, u">", 1))
                return false;
        } else if (cur->type_ == DOM_NODE_ELEMENT) {
            auto append_tag_try = [&](const std::u16string &nm) -> bool {
                if (!standards_mode) return append_u16_try(out, nm);
                if (nm.empty()) return true;
                size_t need = 0;
                if (__builtin_add_overflow(out.size(), nm.size(), &need) || !tt::try_str_reserve(out, need))
                    return false;
                for (char16_t c : nm)
                    out.push_back((c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c);
                return true;
            };
            if (f.closing) {
                if (!append_u16_try(out, u"</", 2) || !append_tag_try(cur->name_) || !append_u16_try(out, u">", 1))
                    return false;
            } else {
                if (!append_u16_try(out, u"<", 1) || !append_tag_try(cur->name_)) return false;
                for (DomAttr *a : cur->attrs_) {
                    if (!append_u16_try(out, u" ", 1) || !append_u16_try(out, a->name_locked()) ||
                        !append_u16_try(out, u"=\"", 2) ||
                        !tt_xml_escape_append_u16(out, a->value_locked(), TT_XML_ESC_QUOT | TT_XML_ESC_KEEP_LT | TT_XML_ESC_KEEP_GT) ||
                        !append_u16_try(out, u"\"", 1))
                        return false;
                }
                if (!append_u16_try(out, u">", 1)) return false;
                if (!is_void_tag_upper(cur->name_)) {
                    size_t need = 0;
                    if (__builtin_add_overflow(stack.size(), cur->children_.size() + 1u, &need) ||
                        !tt::try_vec_grow(stack, need))
                        return false;
                    stack.push_back({ cur, true });
                    for (size_t i = cur->children_.size(); i > 0; i--)
                        stack.push_back({ cur->children_[i - 1], false });
                }
            }
        } else if (cur->type_ == DOM_NODE_DOCUMENT || cur->type_ == DOM_NODE_DOCUMENT_FRAGMENT) {
            size_t need = 0;
            if (__builtin_add_overflow(stack.size(), cur->children_.size(), &need) ||
                !tt::try_vec_grow(stack, need))
                return false;
            for (size_t i = cur->children_.size(); i > 0; i--)
                stack.push_back({ cur->children_[i - 1], false });
        }
    }
    return true;
}

static bool serialize_children_locked(DomNode *node, bool standards_mode, std::u16string &out)
{
    if (!node) return true;
    for (DomNode *ch : node->children_) {
        if (!serialize_node_locked(ch, standards_mode, out)) return false;
    }
    return true;
}

static bool collect_text_locked_try(DomNode *node, std::u16string &out)
{
    if (!node) return true;
    if (node->type_ == DOM_NODE_TEXT || node->type_ == DOM_NODE_CDATA_SECTION || node->type_ == DOM_NODE_COMMENT)
        return append_u16_try(out, node->data_);
    std::vector<DomNode *> stack;
    if (!tt::try_vec_grow(stack, node->children_.size())) return false;
    for (size_t i = node->children_.size(); i > 0; i--) stack.push_back(node->children_[i - 1]);
    while (!stack.empty()) {
        DomNode *cur = stack.back(); stack.pop_back();
        if (cur->type_ == DOM_NODE_TEXT || cur->type_ == DOM_NODE_CDATA_SECTION) {
            if (!append_u16_try(out, cur->data_)) return false;
        } else if (cur->type_ == DOM_NODE_ELEMENT && cur->name_ == u"BR") {
            if (!append_u16_try(out, u"\r\n", 2)) return false;
        } else if (cur->type_ == DOM_NODE_ELEMENT && cur->name_ != u"SCRIPT" && cur->name_ != u"STYLE") {
            size_t need = 0;
            if (__builtin_add_overflow(stack.size(), cur->children_.size(), &need) || !tt::try_vec_grow(stack, need))
                return false;
            for (size_t i = cur->children_.size(); i > 0; i--) stack.push_back(cur->children_[i - 1]);
        }
    }
    return true;
}

static std::u16string collect_text_locked(DomNode *node)
{
    std::u16string out;
    if (!collect_text_locked_try(node, out)) out.clear();
    return out;
}

/* ================================================================== Public Tree Helpers */

static DomNode *find_first_tag_locked(DomNode *root, const std::u16string &tag_upper)
{
    if (!root) return nullptr;
    std::vector<DomNode *> stack;
    if (!tt::try_vec_grow(stack, 1u)) return nullptr;
    stack.push_back(root);
    while (!stack.empty()) {
        DomNode *cur = stack.back(); stack.pop_back();
        if (cur->type_ == DOM_NODE_ELEMENT && cur->name_ == tag_upper) return cur;
        size_t need = 0;
        if (__builtin_add_overflow(stack.size(), cur->children_.size(), &need) || !tt::try_vec_grow(stack, need))
            return nullptr;
        for (size_t i = cur->children_.size(); i > 0; i--) stack.push_back(cur->children_[i - 1]);
    }
    return nullptr;
}

static void init_default_structure_locked(const std::shared_ptr<DomTree> &tree)
{
    if (!tree->root_) tree->root_ = create_node_locked(tree, DOM_NODE_DOCUMENT, u"#document");
    if (!tree->root_) return;
    if (tt::try_vec_grow(tree->root_->children_, tree->root_->children_.size() + 1u)) {
        DomNode *html = create_node_locked(tree, DOM_NODE_ELEMENT, u"HTML");
        if (html) {
            html->parent_ = tree->root_;
            tree->root_->children_.push_back(html);
            if (tt::try_vec_grow(html->children_, html->children_.size() + 2u)) {
                DomNode *head = create_node_locked(tree, DOM_NODE_ELEMENT, u"HEAD");
                DomNode *body = create_node_locked(tree, DOM_NODE_ELEMENT, u"BODY");
                if (head) { head->parent_ = html; html->children_.push_back(head); }
                if (body) { body->parent_ = html; html->children_.push_back(body); }
            }
        }
    }
    tree->dom_gen_++;
}

std::shared_ptr<DomTree> tt_mshtml_create_dom_tree(IMshtmlDocumentHost *host, bool is_xmlview)
{
    auto tree = dom_make_shared_nothrow<DomTree>(host, is_xmlview);
    if (!tree) return nullptr;
    pthread_mutex_lock(&tree->mu_);
    init_default_structure_locked(tree);
    pthread_mutex_unlock(&tree->mu_);
    return tree;
}

std::shared_ptr<DomTree> tt_mshtml_create_dom_fragment_tree(IMshtmlDocumentHost *host, float doc_mode, bool std_mode)
{
    auto tree = dom_make_shared_nothrow<DomTree>(host, false);
    if (!tree) return nullptr;
    pthread_mutex_lock(&tree->mu_);
    tree->document_mode_ = doc_mode;
    tree->standards_mode_ = std_mode;
    tree->root_ = create_node_locked(tree, DOM_NODE_DOCUMENT_FRAGMENT, u"#document-fragment");
    pthread_mutex_unlock(&tree->mu_);
    return tree;
}

void tt_mshtml_dom_detach_host(const std::shared_ptr<DomTree> &tree)
{
    if (tree) tree->detach_host_and_teardown();
}

void tt_mshtml_dom_reset(const std::shared_ptr<DomTree> &tree, bool create_default_html)
{
    if (!tree) return;
    std::vector<DomNode *> drop;
    pthread_mutex_lock(&tree->mu_);
    tree->raw_xmlview_body_.clear();
    if (!tree->mode_locked_) {
        tree->has_explicit_mode_ = false;
        tree->standards_mode_ = true;
        tree->document_mode_ = 11.0f;
    }
    tree->selection_type_ = u"None";
    if (tree->root_) {
        drop.swap(tree->root_->children_);
        for (DomNode *ch : drop) ch->parent_ = nullptr;
    } else {
        tree->root_ = create_node_locked(tree, DOM_NODE_DOCUMENT, u"#document");
    }
    tree->dom_gen_++;
    if (create_default_html) init_default_structure_locked(tree);
    pthread_mutex_unlock(&tree->mu_);
    for (DomNode *d : drop) d->Release();
}

void tt_mshtml_dom_ingest_html(const std::shared_ptr<DomTree> &tree, const std::u16string &html, bool append)
{
    if (!tree) return;
    std::vector<DomNode *> drop;
    pthread_mutex_lock(&tree->mu_);
    if (!tree->root_) tree->root_ = create_node_locked(tree, DOM_NODE_DOCUMENT, u"#document");
    if (tree->is_xmlview_) {
        if (append) append_u16_try(tree->raw_xmlview_body_, html);
        else try_assign_u16(tree->raw_xmlview_body_, html);
    }
    if (!append) {
        if (!tree->mode_locked_) {
            tree->has_explicit_mode_ = false;
            tree->standards_mode_ = false;
            tree->document_mode_ = 5.0f;
        }
        if (tree->root_) {
            drop.swap(tree->root_->children_);
            for (DomNode *ch : drop) ch->parent_ = nullptr;
            parse_html_into_parent_locked(tree, tree->root_, html, true, &drop);
        }
    } else {
        DomNode *body = find_first_tag_locked(tree->root_, u"BODY");
        if (!body) {
            init_default_structure_locked(tree);
            body = find_first_tag_locked(tree->root_, u"BODY");
        }
        if (body) parse_html_into_parent_locked(tree, body, html, false);
    }
    pthread_mutex_unlock(&tree->mu_);
    for (DomNode *d : drop) d->Release();
}

/* the page as text for the painter: what a reader needs of an agreement, without CSS, images or scripts */
HtmlText tt_mshtml_dom_to_text(const std::shared_ptr<DomTree> &tree, size_t max_chars)
{
    HtmlText out;
    if (!tree || max_chars == 0) return out;
    enum Kind { INLINE, SKIP, BLOCK, PARA /* a blank line around it */, LIST, ITEM, CELL };
    static constexpr struct { const char16_t *tag; Kind kind; } kTags[] = {
        { u"SCRIPT", SKIP }, { u"STYLE", SKIP }, { u"TITLE", SKIP }, { u"TEMPLATE", SKIP },
        { u"NOFRAMES", SKIP }, { u"NOEMBED", SKIP },
        { u"P", PARA }, { u"H1", PARA }, { u"H2", PARA }, { u"H3", PARA }, { u"H4", PARA }, { u"H5", PARA }, { u"H6", PARA },
        { u"PRE", PARA }, { u"XMP", PARA }, { u"PLAINTEXT", PARA }, { u"BLOCKQUOTE", PARA }, { u"DL", PARA }, { u"HR", PARA },
        { u"UL", LIST }, { u"OL", LIST }, { u"LI", ITEM }, { u"TD", CELL }, { u"TH", CELL },
        { u"DIV", BLOCK }, { u"TR", BLOCK }, { u"TABLE", BLOCK }, { u"DT", BLOCK }, { u"DD", BLOCK }, { u"CENTER", BLOCK },
        { u"ADDRESS", BLOCK }, { u"FORM", BLOCK }, { u"FIELDSET", BLOCK }, { u"LEGEND", BLOCK }, { u"CAPTION", BLOCK },
        { u"TEXTAREA", BLOCK }, { u"OPTION", BLOCK }, { u"BODY", BLOCK }, { u"SECTION", BLOCK }, { u"ARTICLE", BLOCK },
        { u"HEADER", BLOCK }, { u"FOOTER", BLOCK }, { u"MAIN", BLOCK }, { u"NAV", BLOCK }, { u"ASIDE", BLOCK }, { u"FIGURE", BLOCK },
    };
    struct Frame { DomNode *node; size_t next; Kind kind; uint8_t style; bool pre; };
    std::vector<Frame> stack;
    std::vector<int> lists;        /* open lists: an ordered one's last number, -1 for bullets */
    int newlines = 2;              /* at the end of the text; the start counts as after a blank line */
    bool space = false;            /* white space seen, not written yet */
    bool marker = false;           /* a list item's marker was written last: its text goes beside it */
    uint8_t style = 0;
    bool oom = false;
    auto put = [&](char16_t c) {
        if (!oom && out.text.size() < max_chars) {
            if (!tt::try_str_reserve(out.text, out.text.size() + 1u) ||
                !tt::try_vec_grow(out.style, out.style.size() + 1u)) {
                oom = true;
                return;
            }
            out.text.push_back(c);
            out.style.push_back(style);
        }
    };
    auto end_line = [&](int want) {
        space = false;
        if (marker) return;
        style = 0;   /* an empty line is a normal one high, also after a heading */
        for (; newlines < want && !oom && out.text.size() < max_chars; newlines++) put(u'\n');
    };

    pthread_mutex_lock(&tree->mu_);
    if (tree->root_ && tt::try_vec_grow(stack, 1u)) stack.push_back({ tree->root_, 0, INLINE, 0, false });
    while (!stack.empty() && !oom && out.text.size() < max_chars) {
        Frame &f = stack.back();
        style = f.style;
        if (f.next < f.node->children_.size()) {
            DomNode *n = f.node->children_[f.next++];
            if (n->type_ == DOM_NODE_TEXT) {
                for (char16_t c : n->data_) {
                    if (oom || out.text.size() >= max_chars) break;
                    if (f.pre && c == u'\n') { put(c); newlines++; marker = false; continue; }
                    if (f.pre && c == u'\t') c = u' ';
                    if (c < 0x20 || (c == u' ' && !f.pre)) { if (!f.pre) space = true; continue; }
                    if (space && !newlines && !marker) put(u' ');
                    put(c);
                    space = marker = false;
                    newlines = 0;
                }
                continue;
            }
            if (n->type_ != DOM_NODE_ELEMENT) continue;
            const std::u16string &tag = n->name_;
            if (tag == u"BR") { put(u'\n'); newlines++; space = marker = false; continue; }
            Frame c{ n, 0, INLINE, f.style, f.pre };
            for (const auto &k : kTags) if (tag == k.tag) { c.kind = k.kind; break; }
            if (c.kind == SKIP) continue;
            if (tag == u"PRE" || tag == u"XMP" || tag == u"PLAINTEXT" || tag == u"TEXTAREA") c.pre = true;
            if (tag.size() == 2 && tag[0] == u'H' && tag[1] >= u'1' && tag[1] <= u'6') c.style = (uint8_t)((c.style & 0xF0) | (tag[1] - u'0'));
            else if ((tag == u"B" || tag == u"STRONG" || tag == u"TH") && !(c.style & 0xF)) c.style |= kHtmlBold;
            if ((c.kind == LIST || tag == u"BLOCKQUOTE") && c.style < 0xF0) c.style = (uint8_t)(c.style + 0x10);
            if (!tt::try_vec_grow(stack, stack.size() + 1u) ||
                (c.kind == LIST && !tt::try_vec_grow(lists, lists.size() + 1u))) {
                oom = true;
                break;
            }
            if (c.kind == PARA) end_line(2);
            else if (c.kind == LIST) { end_line(lists.empty() ? 2 : 1); lists.push_back(tag == u"OL" ? 0 : -1); }
            else if (c.kind == BLOCK || c.kind == ITEM) end_line(1);
            else if (c.kind == CELL) space = true;
            if (c.kind == ITEM) {
                style = c.style;
                if (!lists.empty() && lists.back() >= 0) {
                    char nb[24];
                    int nl = snprintf(nb, sizeof(nb), "%d. ", ++lists.back());
                    for (int k = 0; k < nl; k++) put((char16_t)(unsigned char)nb[k]);
                } else {
                    put(u'\u2022'); put(u' ');
                }
                marker = true;
                newlines = 0;
            }
            stack.push_back(c);
        } else {
            Kind kind = f.kind;
            stack.pop_back();   /* f is gone */
            if (kind == ITEM) marker = false;
            if (kind == LIST) lists.pop_back();
            if (kind == PARA || (kind == LIST && lists.empty())) end_line(2);
            else if (kind == BLOCK || kind == ITEM || kind == LIST) end_line(1);
        }
    }
    pthread_mutex_unlock(&tree->mu_);
    while (!out.text.empty() && out.text.back() == u'\n') { out.text.pop_back(); out.style.pop_back(); }
    return out;
}

HtmlText tt_mshtml_html_to_text(const std::u16string &html)
{
    auto tree = tt_mshtml_create_dom_tree(nullptr, false);
    if (!tree) return {};
    tree->max_attrs_ = 0;       /* none is read here */
    tt_mshtml_dom_ingest_html(tree, html, false);
    HtmlText out = tt_mshtml_dom_to_text(tree);
    tt_mshtml_dom_detach_host(tree);   /* the nodes hold the tree: this ends the cycle */
    return out;
}

std::u16string tt_mshtml_dom_serialize_html(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return {};
    pthread_mutex_lock(&tree->mu_);
    std::u16string s;
    if (!serialize_node_locked(tree->root_, tree->standards_mode_, s)) s.clear();
    pthread_mutex_unlock(&tree->mu_);
    return s;
}

std::u16string tt_mshtml_dom_get_title(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return {};
    pthread_mutex_lock(&tree->mu_);
    DomNode *t = find_first_tag_locked(tree->root_, u"TITLE");
    std::u16string s = t ? collect_text_locked(t) : std::u16string();
    pthread_mutex_unlock(&tree->mu_);
    return s;
}

void tt_mshtml_dom_set_title(const std::shared_ptr<DomTree> &tree, const std::u16string &title)
{
    if (!tree) return;
    std::vector<DomNode *> drop;
    pthread_mutex_lock(&tree->mu_);
    DomNode *t = find_first_tag_locked(tree->root_, u"TITLE");
    if (!t) {
        DomNode *head = find_first_tag_locked(tree->root_, u"HEAD");
        if (!head) {
            init_default_structure_locked(tree);
            head = find_first_tag_locked(tree->root_, u"HEAD");
        }
        if (head && tt::try_vec_grow(head->children_, head->children_.size() + 1u)) {
            t = create_node_locked(tree, DOM_NODE_ELEMENT, u"TITLE");
            if (t) { t->parent_ = head; head->children_.push_back(t); }
        }
    }
    if (t) {
        std::vector<DomNode *> next;
        bool ok = true;
        if (!title.empty()) {
            if (!tt::try_vec_grow(next, 1u)) ok = false;
            else {
                DomNode *tn = create_node_locked(tree, DOM_NODE_TEXT, u"#text", title);
                if (!tn) ok = false;
                else { tn->parent_ = t; next.push_back(tn); }
            }
        }
        if (ok) {
            drop.swap(t->children_);
            for (DomNode *ch : drop) ch->parent_ = nullptr;
            t->children_.swap(next);
            tree->dom_gen_++;
        }
    }
    pthread_mutex_unlock(&tree->mu_);
    for (DomNode *d : drop) d->Release();
}

WINAPI float tt_mshtml_dom_get_document_mode(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return 11.0f;
    pthread_mutex_lock(&tree->mu_);
    float m = tree->document_mode_;
    tree->mode_locked_ = true; /* Reading documentMode locks it in Trident */
    pthread_mutex_unlock(&tree->mu_);
    return m;
}

void tt_mshtml_dom_set_document_mode(const std::shared_ptr<DomTree> &tree, float mode, bool locked)
{
    if (!tree) return;
    pthread_mutex_lock(&tree->mu_);
    tree->document_mode_ = mode;
    tree->standards_mode_ = (mode >= 7.0f);
    tree->mode_locked_ = locked;
    tree->has_explicit_mode_ = true;
    pthread_mutex_unlock(&tree->mu_);
}

bool tt_mshtml_dom_is_standards_mode(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return true;
    pthread_mutex_lock(&tree->mu_);
    bool s = tree->standards_mode_;
    pthread_mutex_unlock(&tree->mu_);
    return s;
}

bool tt_mshtml_dom_has_explicit_mode(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return false;
    pthread_mutex_lock(&tree->mu_);
    bool e = tree->has_explicit_mode_;
    pthread_mutex_unlock(&tree->mu_);
    return e;
}

std::u16string tt_mshtml_dom_next_unique_id(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return u"ms__id1";
    pthread_mutex_lock(&tree->mu_);
    LONG n = tree->next_unique_num_++;
    pthread_mutex_unlock(&tree->mu_);
    return u"ms__id" + long_to_u16(n);
}

HRESULT tt_mshtml_dom_get_document_element(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return S_OK;
    pthread_mutex_lock(&tree->mu_);
    DomNode *el = nullptr;
    if (tree->root_) {
        for (DomNode *ch : tree->root_->children_) {
            if (ch->type_ == DOM_NODE_ELEMENT) { el = ch; break; }
        }
    }
    if (el) el->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (el && !dom_poke(ppv, static_cast<void *>(static_cast<IHTMLElement_d *>(&el->elem_)))) { el->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT tt_mshtml_dom_get_body(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return S_OK;
    pthread_mutex_lock(&tree->mu_);
    DomNode *b = find_first_tag_locked(tree->root_, u"BODY");
    if (!b) b = find_first_tag_locked(tree->root_, u"FRAMESET");
    if (b) b->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (b && !dom_poke(ppv, static_cast<void *>(static_cast<IHTMLElement_d *>(&b->elem_)))) { b->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT tt_mshtml_dom_get_head(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return S_OK;
    pthread_mutex_lock(&tree->mu_);
    DomNode *h = find_first_tag_locked(tree->root_, u"HEAD");
    if (h) h->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (h && !dom_poke(ppv, static_cast<void *>(static_cast<IHTMLElement_d *>(&h->elem_)))) { h->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT tt_mshtml_dom_get_doctype(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return S_OK;
    pthread_mutex_lock(&tree->mu_);
    DomNode *dt = nullptr;
    if (tree->root_) {
        for (DomNode *ch : tree->root_->children_) {
            if (ch->type_ == DOM_NODE_DOCUMENT_TYPE) { dt = ch; break; }
        }
    }
    if (dt) dt->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (dt && !dom_poke(ppv, static_cast<void *>(static_cast<IHTMLDOMNode_d *>(dt)))) { dt->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT tt_mshtml_dom_get_doc_node(const std::shared_ptr<DomTree> &tree, const GUID &iid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_FAIL;
    pthread_mutex_lock(&tree->mu_);
    DomNode *r = tree->root_;
    if (r) r->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (!r) return E_FAIL;
    HRESULT hr = r->QueryInterface(iid, ppv);
    r->Release();
    return hr;
}

HRESULT tt_mshtml_dom_create_element(const std::shared_ptr<DomTree> &tree, const std::u16string &raw_tag,
                                     void **ppv, bool ns_mode, const std::u16string &ns_uri)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree || raw_tag.empty()) return E_INVALIDARG;
    /* IE allows createElement("<div id='x'>") syntax in quirks/IE<9! */
    std::u16string t = trim_u16(raw_tag);
    if (!ns_mode && t.size() >= 3 && t.front() == u'<' && t.back() == u'>') {
        DomNode *frag = nullptr;
        pthread_mutex_lock(&tree->mu_);
        frag = create_node_locked(tree, DOM_NODE_DOCUMENT_FRAGMENT, u"#document-fragment");
        if (frag) parse_html_into_parent_locked(tree, frag, t, false);
        DomNode *first_el = nullptr;
        if (frag) {
            for (size_t i = 0; i < frag->children_.size(); i++) {
                if (frag->children_[i]->type_ == DOM_NODE_ELEMENT) {
                    first_el = frag->children_[i];
                    first_el->parent_ = nullptr;
                    frag->children_.erase(frag->children_.begin() + (ptrdiff_t)i);
                    tree->dom_gen_++;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&tree->mu_);
        if (frag) frag->Release();
        if (!first_el) return E_INVALIDARG;
        *ppv = static_cast<IHTMLElement_d *>(&first_el->elem_);
        return S_OK;
    }
    std::u16string up = ns_mode ? t : to_upper_u16(t);
    pthread_mutex_lock(&tree->mu_);
    DomNode *el = create_node_locked(tree, DOM_NODE_ELEMENT, up);
    if (el && !ns_uri.empty()) el->ns_uri_ = ns_uri;
    pthread_mutex_unlock(&tree->mu_);
    if (!el) return E_OUTOFMEMORY;
    *ppv = static_cast<IHTMLElement_d *>(&el->elem_);
    return S_OK;
}

HRESULT tt_mshtml_dom_create_text(const std::shared_ptr<DomTree> &tree, const std::u16string &data, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_FAIL;
    pthread_mutex_lock(&tree->mu_);
    DomNode *tn = create_node_locked(tree, DOM_NODE_TEXT, u"#text", data);
    pthread_mutex_unlock(&tree->mu_);
    if (!tn) return E_OUTOFMEMORY;
    *ppv = static_cast<IHTMLDOMNode_d *>(tn);
    return S_OK;
}

HRESULT tt_mshtml_dom_create_comment(const std::shared_ptr<DomTree> &tree, const std::u16string &data, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_FAIL;
    pthread_mutex_lock(&tree->mu_);
    DomNode *cn = create_node_locked(tree, DOM_NODE_COMMENT, u"#comment", data);
    pthread_mutex_unlock(&tree->mu_);
    if (!cn) return E_OUTOFMEMORY;
    *ppv = static_cast<IHTMLDOMNode_d *>(cn);
    return S_OK;
}

HRESULT tt_mshtml_dom_create_cdata(const std::shared_ptr<DomTree> &tree, const std::u16string &data, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_FAIL;
    pthread_mutex_lock(&tree->mu_);
    DomNode *cn = create_node_locked(tree, DOM_NODE_CDATA_SECTION, u"#cdata-section", data);
    pthread_mutex_unlock(&tree->mu_);
    if (!cn) return E_OUTOFMEMORY;
    *ppv = static_cast<IHTMLDOMNode_d *>(cn);
    return S_OK;
}

HRESULT tt_mshtml_dom_create_fragment(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_FAIL;
    pthread_mutex_lock(&tree->mu_);
    DomNode *fn = create_node_locked(tree, DOM_NODE_DOCUMENT_FRAGMENT, u"#document-fragment");
    pthread_mutex_unlock(&tree->mu_);
    if (!fn) return E_OUTOFMEMORY;
    *ppv = static_cast<IHTMLDOMNode_d *>(fn);
    return S_OK;
}

HRESULT tt_mshtml_dom_create_attribute(const std::shared_ptr<DomTree> &tree, const std::u16string &name,
                                       void **ppv, bool ns_mode, const std::u16string &ns_uri)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree || name.empty()) return E_INVALIDARG;
    std::u16string nm = ns_mode ? name : to_lower_u16(name);
    auto *a = new (std::nothrow) DomAttr(tree, nm, u"", true, true, ns_uri);
    if (!a) return E_OUTOFMEMORY;
    *ppv = static_cast<IHTMLDOMAttribute_d *>(a);
    return S_OK;
}

HRESULT tt_mshtml_dom_get_element_by_id(const std::shared_ptr<DomTree> &tree, const std::u16string &id,
                                        const GUID &iid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree || id.empty()) return S_OK;
    DomNode *found = nullptr;
    pthread_mutex_lock(&tree->mu_);
    if (tree->root_) {
        bool quirks = (tree->document_mode_ < 8.0f);
        std::vector<DomNode *> stack;
        if (tt::try_vec_grow(stack, 1u)) stack.push_back(tree->root_);
        while (!stack.empty()) {
            DomNode *cur = stack.back(); stack.pop_back();
            if (cur->type_ == DOM_NODE_ELEMENT) {
                if (DomAttr *ia = cur->find_attr_locked(u"id")) {
                    const std::u16string &v = ia->value_locked();
                    if (quirks ? eq_ci_u16(v, id) : (v == id)) { found = cur; found->add_ref(); break; }
                }
                if (quirks) {
                    if (DomAttr *na = cur->find_attr_locked(u"name")) {
                        if (eq_ci_u16(na->value_locked(), id)) { found = cur; found->add_ref(); break; }
                    }
                }
            }
            size_t need = 0;
            if (__builtin_add_overflow(stack.size(), cur->children_.size(), &need) || !tt::try_vec_grow(stack, need))
                break;
            for (size_t i = cur->children_.size(); i > 0; i--) stack.push_back(cur->children_[i - 1]);
        }
    }
    pthread_mutex_unlock(&tree->mu_);
    if (!found) return S_OK;
    HRESULT hr = found->QueryInterface(iid, ppv);
    found->Release();
    return hr;
}

HRESULT tt_mshtml_dom_get_elements_by_tag(const std::shared_ptr<DomTree> &tree, const std::u16string &tag, void **ppv)
{
    return create_elem_collection(tree, nullptr, 102, to_upper_u16(tag), ppv);
}

HRESULT tt_mshtml_dom_get_elements_by_name(const std::shared_ptr<DomTree> &tree, const std::u16string &name, void **ppv)
{
    return create_elem_collection(tree, nullptr, 103, name, ppv);
}

HRESULT tt_mshtml_dom_get_elements_by_class(const std::shared_ptr<DomTree> &tree, const std::u16string &cls, void **ppv)
{
    return create_elem_collection(tree, nullptr, 104, cls, ppv);
}

WINAPI HRESULT tt_mshtml_dom_get_collection(const std::shared_ptr<DomTree> &tree, DomCollectionKind kind, void **ppv)
{
    return create_elem_collection(tree, nullptr, (int)kind, {}, ppv);
}

HRESULT tt_mshtml_dom_get_doc_child_nodes(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_FAIL;
    pthread_mutex_lock(&tree->mu_);
    DomNode *r = tree->root_;
    if (r) r->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (!r) return E_FAIL;
    HRESULT hr = create_children_collection(tree, r, ppv);
    r->Release();
    return hr;
}

HRESULT tt_mshtml_dom_get_implementation(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    auto *obj = new (std::nothrow) DomImplementationObj(tree);
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(ppv, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT tt_mshtml_dom_create_range(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    auto *obj = new (std::nothrow) DomRangeObj(tree);
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(ppv, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT tt_mshtml_dom_create_selection(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    auto *obj = new (std::nothrow) HtmlSelectionObj(tree);
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(ppv, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

class StaticNodeListObj final : public IHTMLDOMChildrenCollection_d {
    LONG refs_ = 1;
    std::vector<DomNode *> items_;
    SimpleDispExSub<StaticNodeListObj> dispex_{ this };
    ~StaticNodeListObj() { for (DomNode *n : items_) if (n) n->Release(); }
public:
    explicit StaticNodeListObj(std::vector<DomNode *> items) : items_(std::move(items)) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLDOMChildrenCollection_d) { AddRef(); *ppv = static_cast<IHTMLDOMChildrenCollection_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(StaticNodeListObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispDOMChildrenColl_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT c, LCID, DISPID *ids) override
    {
        if (!ids || !names || c == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)c, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)c, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) || !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < c; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_peek_copy(&name0, &names[0], sizeof(name0))) return E_POINTER;
        std::u16string nm;
        bool oom = false;
        if (!name0 || !tt_peek_guest_wstr(name0, nm, false, &oom))
            return oom ? E_OUTOFMEMORY : kDispEUnknown;
        if (eq_ci_u16(nm, u"length")) { DISPID did = 1500; return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        if (eq_ci_u16(nm, u"item"))   { DISPID did = 0;    return tt_poke_copy(&ids[0], &did, sizeof(did)) ? S_OK : E_POINTER; }
        return kDispEUnknown;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 1500 && (flags & 2) && res) { res->vt = VT_I4; res->lVal = (LONG)items_.size(); return S_OK; }
        DISPPARAMS ldp{};
        bool has_dp = false;
        if (dp) {
            if (!tt_probe_peek_copy(&ldp, dp, sizeof(ldp))) return E_POINTER;
            has_dp = true;
        }
        if (id == 0 && (flags & 2) && (!has_dp || ldp.cArgs == 0) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI get_length(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = (LONG)items_.size(); return S_OK; }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::vector<IDispatch *> snap;
        for (DomNode *n : items_) { n->AddRef(); snap.push_back(static_cast<IHTMLElement_d *>(&n->elem_)); }
        auto *e = new (std::nothrow) DomEnumVariant(std::move(snap));
        if (!e) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
        *p = e;
        return S_OK;
    }
    HRESULT WINAPI item(LONG index, IDispatch **ppItem) override
    {
        if (!ppItem || !tt_mem_writable(ppItem, sizeof(void *))) return E_POINTER;
        *ppItem = nullptr;
        if (index < 0 || (size_t)index >= items_.size()) return E_INVALIDARG;
        items_[(size_t)index]->AddRef();
        *ppItem = static_cast<IHTMLElement_d *>(&items_[(size_t)index]->elem_);
        return S_OK;
    }
};

static HRESULT query_selector_on_scope(const std::shared_ptr<DomTree> &tree, DomNode *scope,
                                       const std::u16string &sel, bool all, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree || trim_u16(sel).empty()) return E_INVALIDARG;
    auto parsed = parse_simple_selector_list(sel);
    std::vector<DomNode *> matches;
    bool oom = false;
    if (!parsed.empty()) {
        DomTreeLock _tlk;
        _tlk.lock_or(scope, tree);
        DomNode *root = scope ? scope : (_tlk ? _tlk->root_ : nullptr);
        if (root) {
            std::vector<DomNode *> stack;
            if (!tt::try_vec_grow(stack, root->children_.size())) {
                oom = true;
            } else {
                for (size_t i = root->children_.size(); i > 0; i--) stack.push_back(root->children_[i - 1]);
            }
            while (!oom && !stack.empty()) {
                DomNode *cur = stack.back(); stack.pop_back();
                if (cur->type_ == DOM_NODE_ELEMENT && element_matches_parsed_selector_locked(cur, parsed)) {
                    if (!tt::try_vec_grow(matches, matches.size() + 1u)) { oom = true; break; }
                    cur->add_ref();
                    matches.push_back(cur);
                    if (!all) break;
                }
                size_t need = 0;
                if (__builtin_add_overflow(stack.size(), cur->children_.size(), &need) || !tt::try_vec_grow(stack, need)) {
                    oom = true;
                    break;
                }
                for (size_t i = cur->children_.size(); i > 0; i--) stack.push_back(cur->children_[i - 1]);
            }
        }
        _tlk.unlock();
    }
    if (oom) { for (DomNode *n : matches) n->Release(); return E_OUTOFMEMORY; }
    if (!all) {
        if (!matches.empty()) *ppv = static_cast<IHTMLElement_d *>(&matches[0]->elem_);
        return S_OK;
    }
    auto *list = new (std::nothrow) StaticNodeListObj(std::move(matches));
    if (!list) { for (DomNode *n : matches) n->Release(); return E_OUTOFMEMORY; }
    *ppv = static_cast<IHTMLDOMChildrenCollection_d *>(list);
    return S_OK;
}

HRESULT tt_mshtml_dom_query_selector(const std::shared_ptr<DomTree> &tree, const std::u16string &sel,
                                     bool all, void **ppv)
{
    return query_selector_on_scope(tree, nullptr, sel, all, ppv);
}

HRESULT tt_mshtml_dom_adopt_node(const std::shared_ptr<DomTree> &tree, void *src_node, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_INVALIDARG;
    DomNode *n = DomNode::downcast_node(static_cast<tt::IUnknown *>(src_node));
    if (!n) return E_INVALIDARG;
    if (n->type_ == DOM_NODE_DOCUMENT) { n->Release(); return E_INVALIDARG; }

    DomNode *old_par_drop = nullptr;
    for (;;) {
        std::shared_ptr<DomTree> old_tree = n->load_tree();
        if (old_tree == tree) {
            pthread_mutex_lock(&tree->mu_);
            if (n->load_tree() != old_tree) { pthread_mutex_unlock(&tree->mu_); continue; }
            if (n->parent_) {
                auto &sibs = n->parent_->children_;
                auto it = std::find(sibs.begin(), sibs.end(), n);
                if (it != sibs.end()) { sibs.erase(it); old_par_drop = n; tree->dom_gen_++; }
                n->parent_ = nullptr;
            }
            pthread_mutex_unlock(&tree->mu_);
            break;
        }
        DomTree *t1 = old_tree.get();
        DomTree *t2 = tree.get();
        if (t1 > t2) std::swap(t1, t2);
        pthread_mutex_lock(&t1->mu_);
        pthread_mutex_lock(&t2->mu_);
        if (n->load_tree() != old_tree) {
            pthread_mutex_unlock(&t2->mu_);
            pthread_mutex_unlock(&t1->mu_);
            continue;
        }
        size_t moved_nodes = 0;
        std::vector<DomNode *> walk;
        bool walk_ok = tt::try_vec_grow(walk, 1u);
        if (walk_ok) walk.push_back(n);
        while (walk_ok && !walk.empty()) {
            DomNode *cur = walk.back(); walk.pop_back();
            moved_nodes++;
            size_t need = 0;
            if (__builtin_add_overflow(walk.size(), cur->children_.size(), &need) || !tt::try_vec_grow(walk, need)) {
                walk_ok = false;
                break;
            }
            for (DomNode *ch : cur->children_) walk.push_back(ch);
        }
        if (!walk_ok) {
            pthread_mutex_unlock(&t2->mu_);
            pthread_mutex_unlock(&t1->mu_);
            n->Release();
            return E_OUTOFMEMORY;
        }
        if (n->parent_) {
            auto &sibs = n->parent_->children_;
            auto it = std::find(sibs.begin(), sibs.end(), n);
            if (it != sibs.end()) { sibs.erase(it); old_par_drop = n; }
            n->parent_ = nullptr;
        }
        /* Pass 1 already grew walk's capacity to peak stack depth for this identical subtree. */
        walk.push_back(n);
        while (!walk.empty()) {
            DomNode *cur = walk.back(); walk.pop_back();
            cur->store_tree_locked(tree);
            for (DomAttr *a : cur->attrs_) a->set_tree_locked(tree);
            for (DomNode *ch : cur->children_) walk.push_back(ch);
        }
        old_tree->node_count_ = (old_tree->node_count_ >= moved_nodes) ? (old_tree->node_count_ - moved_nodes) : 0;
        tree->node_count_ += moved_nodes;
        old_tree->dom_gen_++;
        tree->dom_gen_++;
        pthread_mutex_unlock(&t2->mu_);
        pthread_mutex_unlock(&t1->mu_);
        break;
    }
    if (old_par_drop) old_par_drop->Release();
    void *res = nullptr;
    HRESULT hr = n->QueryInterface(IID_IHTMLDOMNode3_d, &res);
    n->Release();
    if (hr >= 0 && !dom_poke(ppv, res)) {
        if (res) static_cast<tt::IUnknown *>(res)->Release();
        return E_POINTER;
    }
    return hr;
}

HRESULT tt_mshtml_dom_element_from_point(const std::shared_ptr<DomTree> &tree, LONG x, LONG y, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree || x < 0 || y < 0) return S_OK;
    DomNode *hit = nullptr;
    pthread_mutex_lock(&tree->mu_);
    DomNode *body = find_first_tag_locked(tree->root_, u"BODY");
    if (body) {
        hit = body;
        for (DomNode *ch : body->children_) {
            if (ch->type_ == DOM_NODE_ELEMENT) { hit = ch; break; }
        }
        hit->add_ref();
    }
    pthread_mutex_unlock(&tree->mu_);
    if (hit) *ppv = static_cast<IHTMLElement_d *>(&hit->elem_);
    return S_OK;
}

HRESULT tt_mshtml_dom_elements_from_point(const std::shared_ptr<DomTree> &tree, float x, float y, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree || x < 0.0f || y < 0.0f) return create_children_collection(tree, nullptr, ppv);
    return tt_mshtml_dom_get_doc_child_nodes(tree, ppv);
}

/* ================================================================== StyleSheets (minimal DOM collection) */

DOM_GUID(IID_IHTMLStyleSheetsCol_d,       0x3050F37E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLStyleSheetsCol_d,   0x3050F547, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLStyleSheet_d,           0x3050F2E3, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLStyleSheet_d,       0x3050F58D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLStyleSheetRulesCol_d,   0x3050F2E5, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLStyleSheetRules_d,  0x3050F52F, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(IID_IHTMLStyleSheetRule_d,       0x3050F357, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DOM_GUID(DIID_DispHTMLStyleSheetRule_d,   0x3050F50E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);

struct IHTMLStyleSheetRule_d : IDispatch {
    virtual HRESULT WINAPI put_selectorText(BSTR v) = 0;
    virtual HRESULT WINAPI get_selectorText(BSTR *p) = 0;
    virtual HRESULT WINAPI get_style(void **p) = 0;
    virtual HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) = 0;
};

struct IHTMLStyleSheetRulesCol_d : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI item(LONG index, IHTMLStyleSheetRule_d **ppRule) = 0;
};

struct IHTMLStyleSheetsCol_d : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI item(VARIANT *pvarIndex, VARIANT *pvarResult) = 0;
};

struct IHTMLStyleSheet_d : IDispatch {
    virtual HRESULT WINAPI put_title(BSTR v) = 0;
    virtual HRESULT WINAPI get_title(BSTR *p) = 0;
    virtual HRESULT WINAPI get_parentStyleSheet(IHTMLStyleSheet_d **p) = 0;
    virtual HRESULT WINAPI get_owningElement(IHTMLElement_d **p) = 0;
    virtual HRESULT WINAPI put_disabled(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_disabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_imports(IHTMLStyleSheetsCol_d **p) = 0;
    virtual HRESULT WINAPI put_href(BSTR v) = 0;
    virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI get_type(BSTR *p) = 0;
    virtual HRESULT WINAPI get_id(BSTR *p) = 0;
    virtual HRESULT WINAPI addImport(BSTR bstrURL, LONG lIndex, LONG *plIndex) = 0;
    virtual HRESULT WINAPI addRule(BSTR bstrSelector, BSTR bstrStyle, LONG lIndex, LONG *plNewIndex) = 0;
    virtual HRESULT WINAPI removeImport(LONG lIndex) = 0;
    virtual HRESULT WINAPI removeRule(LONG lIndex) = 0;
    virtual HRESULT WINAPI put_media(BSTR v) = 0;
    virtual HRESULT WINAPI get_media(BSTR *p) = 0;
    virtual HRESULT WINAPI put_cssText(BSTR v) = 0;
    virtual HRESULT WINAPI get_cssText(BSTR *p) = 0;
    virtual HRESULT WINAPI get_rules(IHTMLStyleSheetRulesCol_d **p) = 0;
};

class HtmlStyleSheetRuleObj final : public IHTMLStyleSheetRule_d {
    LONG refs_ = 1;
    std::u16string selector_;
    std::shared_ptr<CssStyleStore> style_store_;
    bool ie9_ = false;
    SimpleDispExSub<HtmlStyleSheetRuleObj> dispex_{ this };
public:
    HtmlStyleSheetRuleObj(std::u16string sel, const std::u16string &body, bool ie9)
        : selector_(std::move(sel)), style_store_(tt_mshtml_create_style_store()), ie9_(ie9)
    {
        tt_mshtml_style_store_sync_from_attr(style_store_, body, ie9_);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLStyleSheetRule_d) { AddRef(); *ppv = static_cast<IHTMLStyleSheetRule_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLStyleSheetRule_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI put_selectorText(BSTR v) override { std::u16string s; if (!read_bstr_d(v, s)) return E_INVALIDARG; selector_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_selectorText(BSTR *p) override { return mshtml_alloc_bstr(selector_, p); }
    HRESULT WINAPI get_style(void **p) override { return tt_mshtml_create_rule_style(style_store_, ie9_, p); }
    HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
};

class HtmlStyleSheetRulesColObj final : public IHTMLStyleSheetRulesCol_d {
    LONG refs_ = 1;
    std::vector<std::pair<std::u16string, std::u16string>> rules_;
    bool ie9_ = false;
    SimpleDispExSub<HtmlStyleSheetRulesColObj> dispex_{ this };
public:
    HtmlStyleSheetRulesColObj(std::vector<std::pair<std::u16string, std::u16string>> rules, bool ie9)
        : rules_(std::move(rules)), ie9_(ie9) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLStyleSheetRulesCol_d) { AddRef(); *ppv = static_cast<IHTMLStyleSheetRulesCol_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLStyleSheetRules_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI get_length(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER; *p = (LONG)rules_.size(); return S_OK; }
    HRESULT WINAPI item(LONG index, IHTMLStyleSheetRule_d **ppRule) override
    {
        if (!ppRule || !tt_mem_writable(ppRule, sizeof(void *))) return E_POINTER;
        *ppRule = nullptr;
        if (index < 0 || (size_t)index >= rules_.size()) return E_INVALIDARG;
        IHTMLStyleSheetRule_d *obj = new (std::nothrow) HtmlStyleSheetRuleObj(rules_[(size_t)index].first, rules_[(size_t)index].second, ie9_);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_poke_copy(ppRule, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
};

class HtmlStyleSheetObj;
static pthread_mutex_t g_ss_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DomNode *, HtmlStyleSheetObj *> g_ss_cache;

class HtmlStyleSheetObj final : public IHTMLStyleSheet_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    DomNode *owner_;
    std::u16string standalone_href_;
    std::vector<std::u16string> imports_;
    SimpleDispExSub<HtmlStyleSheetObj> dispex_{ this };
    ~HtmlStyleSheetObj()
    {
        if (owner_) {
            pthread_mutex_lock(&g_ss_cache_mu);
            auto it = g_ss_cache.find(owner_);
            if (it != g_ss_cache.end() && it->second == this) g_ss_cache.erase(it);
            pthread_mutex_unlock(&g_ss_cache_mu);
            owner_->Release();
        }
        if (parent_sheet_) {
            parent_sheet_->Release();
            parent_sheet_ = nullptr;
        }
    }
public:
    HtmlStyleSheetObj *parent_sheet_ = nullptr;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_RELAXED);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return true;
        }
        return false;
    }
    HtmlStyleSheetObj(std::shared_ptr<DomTree> tree, DomNode *owner, std::u16string href = {}, HtmlStyleSheetObj *parent = nullptr)
        : tree_(std::move(tree)), owner_(owner), standalone_href_(std::move(href)), parent_sheet_(parent)
    {
        if (owner_) owner_->AddRef();
        if (parent_sheet_) parent_sheet_->AddRef();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLStyleSheet_d) { AddRef(); *ppv = static_cast<IHTMLStyleSheet_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlStyleSheetObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLStyleSheet_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI put_title(BSTR v) override { return owner_ ? owner_->set_attr_bstr(u"title", v) : S_OK; }
    HRESULT WINAPI get_title(BSTR *p) override { return owner_ ? owner_->get_attr_bstr_opt(u"title", p) : mshtml_alloc_bstr_opt(u"", false, p); }
    HRESULT WINAPI get_parentStyleSheet(IHTMLStyleSheet_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        if (parent_sheet_) { parent_sheet_->AddRef(); *p = parent_sheet_; }
        return S_OK;
    }
    HRESULT WINAPI get_owningElement(IHTMLElement_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        if (owner_) { owner_->AddRef(); *p = static_cast<IHTMLElement_d *>(&owner_->elem_); }
        return S_OK;
    }
    HRESULT WINAPI put_disabled(VARIANT_BOOL v) override { return owner_ ? owner_->set_bool_attr(u"disabled", v != VARIANT_FALSE) : S_OK; }
    HRESULT WINAPI get_disabled(VARIANT_BOOL *p) override { return owner_ ? owner_->get_bool_attr(u"disabled", p) : E_FAIL; }
    HRESULT WINAPI get_readOnly(VARIANT_BOOL *p) override { if (!p || !tt_mem_writable(p, sizeof(VARIANT_BOOL))) return E_POINTER; *p = VARIANT_FALSE; return S_OK; }
    class ImportColObj final : public IHTMLStyleSheetsCol_d {
        LONG refs_ = 1;
        HtmlStyleSheetObj *parent_;
        SimpleDispExSub<ImportColObj> dispex_{ this };
        ~ImportColObj() { if (parent_) parent_->Release(); }
    public:
        explicit ImportColObj(HtmlStyleSheetObj *p) : parent_(p) { if (parent_) parent_->AddRef(); }
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE; GUID giid{};
            if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLStyleSheetsCol_d) { AddRef(); *ppv = static_cast<IHTMLStyleSheetsCol_d *>(this); return S_OK; }
            if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(ImportColObj *p) { delete p; }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLStyleSheetsCol_d, t) : (HRESULT)0x8002000Bu; }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
        HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
        {
            if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
            if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
            return kDispEMember;
        }
        HRESULT WINAPI get_length(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            pthread_mutex_lock(&parent_->tree_->mu_);
            LONG n = (LONG)parent_->imports_.size();
            pthread_mutex_unlock(&parent_->tree_->mu_);
            *p = n;
            return S_OK;
        }
        HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
            *p = nullptr;
            std::vector<std::u16string> urls;
            bool ok = true;
            pthread_mutex_lock(&parent_->tree_->mu_);
            if (!tt::try_vec_grow(urls, parent_->imports_.size())) {
                ok = false;
            } else {
                for (const auto &imp : parent_->imports_) {
                    std::u16string uc;
                    if (!try_assign_u16(uc, imp)) { ok = false; break; }
                    urls.push_back(std::move(uc));
                }
            }
            pthread_mutex_unlock(&parent_->tree_->mu_);
            if (!ok) return E_OUTOFMEMORY;
            std::vector<IDispatch *> snap;
            if (!tt::try_vec_grow(snap, urls.size())) return E_OUTOFMEMORY;
            for (const auto &u : urls) {
                auto *ss = new (std::nothrow) HtmlStyleSheetObj(parent_->tree_, nullptr, u, parent_);
                if (!ss) {
                    for (IDispatch *d : snap) d->Release();
                    return E_OUTOFMEMORY;
                }
                snap.push_back(ss);
            }
            auto *e = new (std::nothrow) DomEnumVariant(std::move(snap));
            if (!e) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
            *p = e;
            return S_OK;
        }
        HRESULT WINAPI item(VARIANT *pvarIndex, VARIANT *pvarResult) override
        {
            if (!pvarResult || !tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
            tt::DispResult result(pvarResult);
            if (!pvarIndex || !tt_mem_readable(pvarIndex, sizeof(VARIANT))) return E_INVALIDARG;
            LONG idx = -1;
            if (!variant_to_long(*pvarIndex, idx) || idx < 0) return E_INVALIDARG;
            std::u16string u;
            bool found = false, oom = false;
            pthread_mutex_lock(&parent_->tree_->mu_);
            if ((size_t)idx < parent_->imports_.size()) {
                found = true;
                if (!try_assign_u16(u, parent_->imports_[(size_t)idx])) oom = true;
            }
            pthread_mutex_unlock(&parent_->tree_->mu_);
            if (oom) return E_OUTOFMEMORY;
            if (!found) return E_INVALIDARG;
            auto *ss = new (std::nothrow) HtmlStyleSheetObj(parent_->tree_, nullptr, u, parent_);
            if (!ss) return E_OUTOFMEMORY;
            pvarResult->vt = VT_DISPATCH;
            pvarResult->pdispVal = ss;
            return S_OK;
        }
    };
    HRESULT WINAPI get_imports(IHTMLStyleSheetsCol_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        auto *col = new (std::nothrow) ImportColObj(this);
        if (!col) return E_OUTOFMEMORY;
        *p = col;
        return S_OK;
    }
    HRESULT WINAPI put_href(BSTR v) override
    {
        if (owner_) return owner_->set_attr_bstr(u"href", v);
        std::u16string s;
        if (v && !read_bstr_d(v, s)) return E_INVALIDARG;
        pthread_mutex_lock(&tree_->mu_);
        standalone_href_ = std::move(s);
        pthread_mutex_unlock(&tree_->mu_);
        return S_OK;
    }
    HRESULT WINAPI get_href(BSTR *p) override
    {
        if (owner_) return owner_->get_attr_bstr_opt(u"href", p);
        std::u16string s;
        bool ok = false;
        pthread_mutex_lock(&tree_->mu_);
        ok = try_assign_u16(s, standalone_href_);
        pthread_mutex_unlock(&tree_->mu_);
        if (!ok) return E_OUTOFMEMORY;
        return mshtml_alloc_bstr_opt(s, !s.empty(), p);
    }
    HRESULT WINAPI get_type(BSTR *p) override { return owner_ ? owner_->get_attr_bstr_def(u"type", u"text/css", p) : mshtml_alloc_bstr(u"text/css", p); }
    HRESULT WINAPI get_id(BSTR *p) override { return owner_ ? owner_->get_attr_bstr_opt(u"id", p) : mshtml_alloc_bstr_opt(u"", false, p); }
    HRESULT WINAPI addImport(BSTR bstrURL, LONG lIndex, LONG *pl) override
    {
        if (pl && !tt_mem_writable(pl, sizeof(LONG))) return E_POINTER;
        std::u16string u;
        if (!read_bstr_d(bstrURL, u) || u.empty()) return E_INVALIDARG;
        LONG inserted = 0;
        pthread_mutex_lock(&tree_->mu_);
        if (!tt::try_vec_grow(imports_, imports_.size() + 1u)) {
            pthread_mutex_unlock(&tree_->mu_);
            return E_OUTOFMEMORY;
        }
        size_t pos = (lIndex < 0 || (size_t)lIndex > imports_.size()) ? imports_.size() : (size_t)lIndex;
        imports_.insert(imports_.begin() + (ptrdiff_t)pos, std::move(u));
        inserted = (LONG)pos;
        pthread_mutex_unlock(&tree_->mu_);
        if (pl) *pl = inserted;
        return S_OK;
    }
    HRESULT WINAPI addRule(BSTR bstrSelector, BSTR bstrStyle, LONG lIndex, LONG *plNewIndex) override
    {
        if (plNewIndex) {
            if (!tt_mem_writable(plNewIndex, sizeof(LONG))) return E_POINTER;
            *plNewIndex = -1;
        }
        std::u16string sel, sty;
        if (!read_bstr_d(bstrSelector, sel) || !read_bstr_d(bstrStyle, sty)) return E_INVALIDARG;
        sel = trim_u16(sel);
        if (sel.empty()) return E_INVALIDARG;
        std::vector<std::pair<std::u16string, std::u16string>> rules;
        if (owner_) {
            DomTreeLock _tlk(owner_);
            std::u16string css = collect_text_locked(owner_);
            _tlk.unlock();
            size_t pos = 0;
            while (pos < css.size()) {
                size_t lb = css.find(u'{', pos);
                if (lb == std::u16string::npos) break;
                size_t rb = css.find(u'}', lb + 1);
                if (rb == std::u16string::npos) break;
                std::u16string s = trim_u16(css.substr(pos, lb - pos));
                if (!s.empty()) rules.emplace_back(std::move(s), trim_u16(css.substr(lb + 1, rb - lb - 1)));
                pos = rb + 1;
            }
            size_t ins = (lIndex < 0 || (size_t)lIndex > rules.size()) ? rules.size() : (size_t)lIndex;
            rules.insert(rules.begin() + (ptrdiff_t)ins, { sel, trim_u16(sty) });
            std::u16string rebuilt;
            for (const auto &r : rules) {
                if (!rebuilt.empty()) rebuilt.push_back(u'\n');
                rebuilt += r.first + u" { " + r.second + u" }";
            }
            BSTR b = tt_alloc_bstr(rebuilt);
            if (!b) return E_OUTOFMEMORY;
            owner_->elem_put_inner_text(b);
            tt_SysFreeString(b);
            if (plNewIndex) *plNewIndex = (LONG)ins;
        }
        return S_OK;
    }
    HRESULT WINAPI removeImport(LONG lIndex) override
    {
        if (lIndex < 0) return E_INVALIDARG;
        pthread_mutex_lock(&tree_->mu_);
        if ((size_t)lIndex >= imports_.size()) { pthread_mutex_unlock(&tree_->mu_); return E_INVALIDARG; }
        imports_.erase(imports_.begin() + (ptrdiff_t)lIndex);
        pthread_mutex_unlock(&tree_->mu_);
        return S_OK;
    }
    HRESULT WINAPI removeRule(LONG lIndex) override
    {
        if (!owner_ || lIndex < 0) return E_INVALIDARG;
        DomTreeLock _tlk(owner_);
        std::u16string css = collect_text_locked(owner_);
        _tlk.unlock();
        std::vector<std::pair<std::u16string, std::u16string>> rules;
        size_t pos = 0;
        while (pos < css.size()) {
            size_t lb = css.find(u'{', pos);
            if (lb == std::u16string::npos) break;
            size_t rb = css.find(u'}', lb + 1);
            if (rb == std::u16string::npos) break;
            std::u16string s = trim_u16(css.substr(pos, lb - pos));
            if (!s.empty()) rules.emplace_back(std::move(s), trim_u16(css.substr(lb + 1, rb - lb - 1)));
            pos = rb + 1;
        }
        if ((size_t)lIndex >= rules.size()) return E_INVALIDARG;
        rules.erase(rules.begin() + (ptrdiff_t)lIndex);
        std::u16string rebuilt;
        for (const auto &r : rules) {
            if (!rebuilt.empty()) rebuilt.push_back(u'\n');
            rebuilt += r.first + u" { " + r.second + u" }";
        }
        BSTR b = tt_alloc_bstr(rebuilt);
        if (!b) return E_OUTOFMEMORY;
        owner_->elem_put_inner_text(b);
        tt_SysFreeString(b);
        return S_OK;
    }
    HRESULT WINAPI put_media(BSTR v) override { return owner_ ? owner_->set_attr_bstr(u"media", v) : S_OK; }
    HRESULT WINAPI get_media(BSTR *p) override { return owner_ ? owner_->get_attr_bstr_def(u"media", u"all", p) : mshtml_alloc_bstr(u"all", p); }
    HRESULT WINAPI put_cssText(BSTR v) override
    {
        if (!owner_) return S_OK;
        return owner_->elem_put_inner_text(v);
    }
    HRESULT WINAPI get_cssText(BSTR *p) override
    {
        if (!owner_) return mshtml_alloc_bstr_opt(u"", false, p);
        DomTreeLock _tlk(owner_);
        std::u16string s = collect_text_locked(owner_);
        _tlk.unlock();
        return mshtml_alloc_bstr_opt(s, !s.empty(), p);
    }
    HRESULT WINAPI get_rules(IHTMLStyleSheetRulesCol_d **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::vector<std::pair<std::u16string, std::u16string>> rules;
        bool ie9 = false;
        if (owner_) {
            DomTreeLock _tlk(owner_);
            std::u16string css = collect_text_locked(owner_);
            ie9 = _tlk && (_tlk->document_mode_ >= 9.0f);
            _tlk.unlock();
            size_t pos = 0;
            while (pos < css.size()) {
                size_t lb = css.find(u'{', pos);
                if (lb == std::u16string::npos) break;
                size_t rb = css.find(u'}', lb + 1);
                if (rb == std::u16string::npos) break;
                std::u16string sel = trim_u16(css.substr(pos, lb - pos));
                if (!sel.empty()) rules.emplace_back(std::move(sel), trim_u16(css.substr(lb + 1, rb - lb - 1)));
                pos = rb + 1;
            }
        } else {
            ie9 = tree_ && tt_mshtml_dom_get_document_mode(tree_) >= 9.0f;
        }
        IHTMLStyleSheetRulesCol_d *obj = new (std::nothrow) HtmlStyleSheetRulesColObj(std::move(rules), ie9);
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_poke_copy(p, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
        return S_OK;
    }
};

class HtmlStyleSheetsColObj final : public IHTMLStyleSheetsCol_d {
    LONG refs_ = 1;
    std::shared_ptr<DomTree> tree_;
    SimpleDispExSub<HtmlStyleSheetsColObj> dispex_{ this };

    bool collect_locked(std::vector<DomNode *> &out) const
    {
        if (!tree_ || !tree_->root_) return true;
        std::vector<DomNode *> st;
        if (!tt::try_vec_grow(st, tree_->root_->children_.size())) return false;
        for (size_t i = tree_->root_->children_.size(); i > 0; i--) st.push_back(tree_->root_->children_[i - 1]);
        while (!st.empty()) {
            DomNode *cur = st.back(); st.pop_back();
            if (cur->type_ == DOM_NODE_ELEMENT) {
                bool match = (cur->name_ == u"STYLE");
                if (!match && cur->name_ == u"LINK") {
                    if (DomAttr *ra = cur->find_attr_locked(u"rel"))
                        match = eq_ci_u16_sv(ra->value_locked(), u"stylesheet");
                }
                if (match) {
                    if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
                    out.push_back(cur);
                }
            }
            size_t need = 0;
            if (__builtin_add_overflow(st.size(), cur->children_.size(), &need) || !tt::try_vec_grow(st, need))
                return false;
            for (size_t i = cur->children_.size(); i > 0; i--) st.push_back(cur->children_[i - 1]);
        }
        return true;
    }
public:
    explicit HtmlStyleSheetsColObj(std::shared_ptr<DomTree> tree) : tree_(std::move(tree)) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_d || giid == IID_IHTMLStyleSheetsCol_d) { AddRef(); *ppv = static_cast<IHTMLStyleSheetsCol_d *>(this); return S_OK; }
        if (giid == IID_IDispatchEx_d) { AddRef(); *ppv = static_cast<IDispatchEx_d *>(&dispex_); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { if (!t || !tt_mem_writable(t, sizeof(void *))) return E_POINTER; *t = nullptr; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLStyleSheetsCol_d, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) { if (!tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER; tt_VariantInit(res); }
        if (id == 0 && (flags & 2) && res) { BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b); if (hr >= 0) { res->vt = VT_BSTR; res->bstrVal = b; } return hr; }
        return kDispEMember;
    }
    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&tree_->mu_);
        std::vector<DomNode *> items;
        collect_locked(items);
        LONG n = (LONG)items.size();
        pthread_mutex_unlock(&tree_->mu_);
        *p = n;
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::vector<IDispatch *> snap;
        bool ok = true;
        pthread_mutex_lock(&tree_->mu_);
        std::vector<DomNode *> items;
        if (!collect_locked(items) || !tt::try_vec_grow(snap, items.size())) {
            ok = false;
        } else {
            for (DomNode *el : items) {
                auto *ss = new (std::nothrow) HtmlStyleSheetObj(tree_, el);
                if (!ss) { ok = false; break; }
                snap.push_back(ss);
            }
        }
        pthread_mutex_unlock(&tree_->mu_);
        if (!ok) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
        auto *e = new (std::nothrow) DomEnumVariant(std::move(snap));
        if (!e) { for (IDispatch *d : snap) d->Release(); return E_OUTOFMEMORY; }
        *p = e;
        return S_OK;
    }
    HRESULT WINAPI item(VARIANT *pvarIndex, VARIANT *pvarResult) override
    {
        if (!pvarResult || !tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
        tt::DispResult result(pvarResult);
        if (!pvarIndex || !tt_mem_readable(pvarIndex, sizeof(VARIANT))) return E_INVALIDARG;
        LONG idx = -1;
        if (!variant_to_long(*pvarIndex, idx) || idx < 0) return E_INVALIDARG;
        DomNode *el = nullptr;
        pthread_mutex_lock(&tree_->mu_);
        std::vector<DomNode *> items;
        collect_locked(items);
        if ((size_t)idx < items.size()) { el = items[(size_t)idx]; el->add_ref(); }
        pthread_mutex_unlock(&tree_->mu_);
        if (!el) return E_INVALIDARG;
        auto *ss = new (std::nothrow) HtmlStyleSheetObj(tree_, el);
        el->Release();
        if (!ss) return E_OUTOFMEMORY;
        pvarResult->vt = VT_DISPATCH;
        pvarResult->pdispVal = ss;
        return S_OK;
    }
};

HRESULT tt_mshtml_dom_get_computed_style(tt::IUnknown *elem_unk, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!elem_unk || !tt_probe_com_slots(elem_unk, {})) return E_INVALIDARG;
    DomNode *n = DomNode::downcast_node(elem_unk);
    void *cs = nullptr;
    HRESULT hr = tt_mshtml_create_computed_style(n ? &n->style_bridge_ : nullptr, &cs);
    if (n) n->Release();
    if (hr >= 0 && !dom_poke(ppv, cs)) {
        if (cs) static_cast<tt::IUnknown *>(cs)->Release();
        return E_POINTER;
    }
    return hr;
}

static HRESULT get_or_create_stylesheet_for_node(const std::shared_ptr<DomTree> &tree, DomNode *owner, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree || !owner) return E_INVALIDARG;
    HtmlStyleSheetObj *ss = nullptr;
    HtmlStyleSheetObj *drop_ss = nullptr;
    pthread_mutex_lock(&g_ss_cache_mu);
    auto it = g_ss_cache.find(owner);
    if (it != g_ss_cache.end() && it->second->try_addref()) {
        ss = it->second;
    } else {
        ss = new (std::nothrow) HtmlStyleSheetObj(tree, owner);
        if (ss) {
            if (it != g_ss_cache.end()) {
                it->second = ss;
            } else if (tt::try_hash_insert_probe(g_ss_cache)) {
                g_ss_cache.emplace(owner, ss);
            } else {
                drop_ss = ss;
                ss = nullptr;
            }
        }
    }
    pthread_mutex_unlock(&g_ss_cache_mu);
    if (drop_ss) drop_ss->Release();
    if (!ss) return E_OUTOFMEMORY;
    if (!dom_poke(ppv, static_cast<void *>(ss))) { ss->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT tt_mshtml_dom_create_stylesheet(const std::shared_ptr<DomTree> &tree, const std::u16string &href, LONG, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_INVALIDARG;
    DomNode *el = nullptr;
    pthread_mutex_lock(&tree->mu_);
    DomNode *html = tree->root_ ? find_first_tag_locked(tree->root_, u"HTML") : nullptr;
    DomNode *head = html ? find_first_tag_locked(html, u"HEAD") : nullptr;
    if (!head && html && tt::try_vec_grow(html->children_, html->children_.size() + 1u)) {
        head = create_node_locked(tree, DOM_NODE_ELEMENT, u"HEAD");
        if (head) {
            head->parent_ = html;
            html->children_.insert(html->children_.begin(), head);
            tree->dom_gen_++;
        }
    }
    DomNode *par = head ? head : (html ? html : tree->root_);
    if (par && tt::try_vec_grow(par->children_, par->children_.size() + 1u)) {
        if (href.empty()) {
            el = create_node_locked(tree, DOM_NODE_ELEMENT, u"STYLE");
        } else {
            el = create_node_locked(tree, DOM_NODE_ELEMENT, u"LINK");
            if (el) {
                el->set_attr_locked(u"rel", u"stylesheet");
                el->set_attr_locked(u"href", href);
            }
        }
        if (el) {
            el->parent_ = par;
            par->children_.push_back(el);
            tree->dom_gen_++;
            el->add_ref(); /* caller ref until stylesheet created */
        }
    }
    pthread_mutex_unlock(&tree->mu_);
    if (!el) return E_OUTOFMEMORY;
    HRESULT hr = get_or_create_stylesheet_for_node(tree, el, ppv);
    el->Release();
    return hr;
}

size_t tt_mshtml_dom_count_tag(const std::shared_ptr<DomTree> &tree, const std::u16string &tag_upper)
{
    if (!tree) return 0;
    pthread_mutex_lock(&tree->mu_);
    size_t count = 0;
    if (tree->root_) {
        std::vector<DomNode *> st;
        if (tt::try_vec_grow(st, 1u)) st.push_back(tree->root_);
        while (!st.empty()) {
            DomNode *cur = st.back();
            st.pop_back();
            if (cur->type_ == DOM_NODE_ELEMENT && cur->name_ == tag_upper) count++;
            size_t need = 0;
            if (__builtin_add_overflow(st.size(), cur->children_.size(), &need) || !tt::try_vec_grow(st, need))
                break;
            for (DomNode *ch : cur->children_) st.push_back(ch);
        }
    }
    pthread_mutex_unlock(&tree->mu_);
    return count;
}

static bool collect_frames_locked(DomNode *root, std::vector<DomNode *> &out)
{
    if (!root) return true;
    std::vector<DomNode *> st;
    if (!tt::try_vec_grow(st, 1u)) return false;
    st.push_back(root);
    while (!st.empty()) {
        DomNode *cur = st.back(); st.pop_back();
        if (cur->type_ == DOM_NODE_ELEMENT && (cur->name_ == u"IFRAME" || cur->name_ == u"FRAME")) {
            if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
            out.push_back(cur);
        }
        size_t need = 0;
        if (__builtin_add_overflow(st.size(), cur->children_.size(), &need) || !tt::try_vec_grow(st, need))
            return false;
        for (size_t i = cur->children_.size(); i > 0; i--) st.push_back(cur->children_[i - 1]);
    }
    return true;
}

LONG tt_mshtml_dom_frame_count(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return 0;
    pthread_mutex_lock(&tree->mu_);
    std::vector<DomNode *> frames;
    collect_frames_locked(tree->root_, frames);
    LONG cnt = (LONG)frames.size();
    pthread_mutex_unlock(&tree->mu_);
    return cnt;
}

HRESULT tt_mshtml_dom_frame_item(const std::shared_ptr<DomTree> &tree, VARIANT *idx, VARIANT *out)
{
    if (!out || !tt_mem_writable(out, sizeof(VARIANT))) return E_POINTER;
    tt_VariantInit(out);
    if (!tree || !idx) return E_INVALIDARG;
    VARIANT raw{}, v;
    if (!tt_probe_peek_copy(&raw, idx, sizeof(raw)) || !dom_unwrap_byref(raw, &v)) return E_INVALIDARG;
    bool by_name = false;
    std::u16string nm;
    LONG want_idx = -1;
    if (v.vt == VT_BSTR && v.bstrVal) {
        if (read_bstr_d(v.bstrVal, nm)) by_name = true;
    } else {
        variant_to_long(v, want_idx);
    }
    DomNode *found = nullptr;
    pthread_mutex_lock(&tree->mu_);
    std::vector<DomNode *> frames;
    collect_frames_locked(tree->root_, frames);
    if (by_name) {
        for (DomNode *f : frames) {
            std::u16string a;
            if ((f->get_attr_locked(u"name", a) && a == nm) ||
                (f->get_attr_locked(u"id", a) && a == nm)) {
                found = f;
                break;
            }
        }
    } else if (want_idx >= 0 && (size_t)want_idx < frames.size()) {
        found = frames[(size_t)want_idx];
    }
    if (found) found->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (!found) return kDispEMember;
    void *win = nullptr;
    IHTMLFrameBase2_d *fb2 = nullptr;
    HRESULT hr = found->QueryInterface(IID_IHTMLFrameBase2_d, reinterpret_cast<void **>(&fb2));
    if (hr >= 0 && fb2) {
        hr = fb2->get_contentWindow(&win);
        fb2->Release();
    }
    found->Release();
    if (hr < 0 || !win) return E_FAIL;
    out->vt = VT_DISPATCH;
    out->pdispVal = static_cast<IDispatch *>(win);
    return S_OK;
}

HRESULT tt_mshtml_dom_get_stylesheets(const std::shared_ptr<DomTree> &tree, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!tree) return E_INVALIDARG;
    auto *obj = new (std::nothrow) HtmlStyleSheetsColObj(tree);
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke(ppv, static_cast<void *>(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== Wave 4: Script & ActiveX DOM Integration */

static LONG parse_px_u16(const std::u16string &s, LONG def_val)
{
    int64_t v = 0;
    bool any = false;
    for (char16_t c : s) {
        if (c >= u'0' && c <= u'9') {
            any = true;
            if (v < INT32_MAX) {
                v = v * 10 + (c - u'0');
                if (v > INT32_MAX) v = INT32_MAX;
            }
        } else if (any) break;
    }
    return any ? (LONG)v : def_val;
}

void DomNode::ensure_object_activex(bool force_reinit)
{
    if (type_ != DOM_NODE_ELEMENT || name_ != u"OBJECT") return;
    std::u16string clsid;
    std::vector<ActiveXParam> params;
    bool has_params = false;
    bool attached = false;
    LONG w_px = 300, h_px = 200;
    std::shared_ptr<IActiveXObjectHost> existing, old_ax;
    IMshtmlDocumentHost *host = nullptr;

    DomTreeLock _tlk(this);
    if (!_tlk) return;
    if (!force_reinit && (ax_host_ || ax_attempted_)) {
        existing = ax_host_;
        attached = is_attached_to_root_locked();
        _tlk.unlock();
        if (existing && attached) existing->on_attached_to_doc();
        return;
    }
    if (!get_attr_locked(u"classid", clsid) || clsid.empty()) return;
    ax_attempted_ = true;
    old_ax = std::move(ax_host_);
    attached = is_attached_to_root_locked();
    std::u16string ws, hs;
    if (get_attr_locked(u"width", ws)) w_px = parse_px_u16(ws, 300);
    if (get_attr_locked(u"height", hs)) h_px = parse_px_u16(hs, 200);
    for (DomNode *ch : children_) {
        if (ch->type_ == DOM_NODE_ELEMENT && ch->name_ == u"PARAM") {
            std::u16string pn, pv;
            if (ch->get_attr_locked(u"name", pn) && !pn.empty()) {
                ch->get_attr_locked(u"value", pv);
                if (!tt::try_vec_grow(params, params.size() + 1u)) break;
                params.push_back(ActiveXParam{ std::move(pn), std::move(pv) });
                has_params = true;
            }
        }
    }
    host = _tlk->try_lock_host_locked();
    _tlk.unlock();

    if (old_ax) old_ax->close();
    if (!host) return;
    tt::UnwindUndo host_u(host, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
    auto ax = tt_mshtml_create_activex_host(host, clsid, params, has_params, attached, w_px, h_px);
    if (ax) {
        std::shared_ptr<IActiveXObjectHost> extra_ax;
        {
            DomTreeLock _tlk2(this);
            if (!ax_host_) ax_host_ = ax;
            else extra_ax = std::move(ax);
        }
        if (extra_ax) extra_ax->close();
    }
    host_u.end();
    host->host_release_inner();
}

void DomNode::run_script_element()
{
    if (type_ != DOM_NODE_ELEMENT || name_ != u"SCRIPT") return;
    std::u16string code, lang, type_attr, src, for_id, ev_attr;
    IMshtmlDocumentHost *host = nullptr;
    {
        DomTreeLock _tlk(this);
        if (!_tlk || script_executed_) return;
        get_attr_locked(u"language", lang);
        get_attr_locked(u"type", type_attr);
        get_attr_locked(u"src", src);
        get_attr_locked(u"for", for_id);
        get_attr_locked(u"event", ev_attr);
        code = collect_text_locked(this);
        if (code.empty() && src.empty()) return;
        script_executed_ = true;
        host = _tlk->try_lock_host_locked();
    }

    if (!host) return;
    tt::UnwindUndo host_u(host, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
    if (lang.empty() && !type_attr.empty()) lang = type_attr;

    if (!for_id.empty() && !ev_attr.empty()) {
        host->host_bind_activex_event(for_id, ev_attr, code, lang);
        host_u.end();
        host->host_release_inner();
        return;
    }
    if (!src.empty()) {
        std::u16string fetched;
        if (host->host_fetch_resource_text(src, fetched) && !fetched.empty()) {
            host->host_exec_script(fetched, lang, nullptr, true);
        }
        host_u.end();
        host->host_release_inner();
        return;
    }
    host->host_exec_script(code, lang, nullptr, true);
    host_u.end();
    host->host_release_inner();
}

static void collect_objects_and_scripts_locked(DomNode *root, std::vector<DomNode *> &out)
{
    if (!root) return;
    std::vector<DomNode *> st;
    if (!tt::try_vec_grow(st, 1u)) return;
    st.push_back(root);
    while (!st.empty()) {
        DomNode *cur = st.back(); st.pop_back();
        if (cur->type_ == DOM_NODE_ELEMENT && (cur->name_ == u"OBJECT" || cur->name_ == u"SCRIPT")) {
            if (tt::try_vec_grow(out, out.size() + 1)) {
                cur->add_ref();
                out.push_back(cur);
            }
        }
        size_t need = 0;
        if (!cur->children_.empty() && tt::checked_add(st.size(), cur->children_.size(), &need) &&
            tt::try_vec_grow(st, need)) {
            for (size_t i = cur->children_.size(); i > 0; i--) st.push_back(cur->children_[i - 1]);
        }
    }
}

static void run_collected_nodes(std::vector<DomNode *> &nodes)
{
    if (nodes.empty()) return;
    auto *list = new (std::nothrow) std::vector<DomNode *>(std::move(nodes));
    if (!list) {
        for (DomNode *n : nodes) n->Release();
        return;
    }
    tt::UnwindUndo list_u(list, DomNode::drop_node_vec);
    for (size_t i = 0; i < list->size(); i++) {
        DomNode *n = (*list)[i];
        (*list)[i] = nullptr;
        tt::UnwindUndo cur_u(n, [](void *p) { if (p && !tt_unwind_ending) static_cast<DomNode *>(p)->Release(); });
        if (n->name_ == u"OBJECT") n->ensure_object_activex(false);
        else if (n->name_ == u"SCRIPT") n->run_script_element();
        cur_u.end();
        n->Release();
    }
    list_u.end();
    delete list;
}

void DomNode::activate_subtree_objects_and_scripts()
{
    std::vector<DomNode *> nodes;
    DomTreeLock _tlk(this);
    if (_tlk) collect_objects_and_scripts_locked(this, nodes);
    _tlk.unlock();
    run_collected_nodes(nodes);
}

void tt_mshtml_dom_run_pending_scripts(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return;
    std::vector<DomNode *> nodes;
    pthread_mutex_lock(&tree->mu_);
    if (tree->root_) collect_objects_and_scripts_locked(tree->root_, nodes);
    pthread_mutex_unlock(&tree->mu_);
    run_collected_nodes(nodes);
}

void tt_mshtml_dom_fire_body_onload(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return;
    DomNode *body = nullptr;
    IMshtmlDocumentHost *host = nullptr;
    pthread_mutex_lock(&tree->mu_);
    if (tree->root_) {
        body = find_first_tag_locked(tree->root_, u"BODY");
        if (!body) body = find_first_tag_locked(tree->root_, u"FRAMESET");
        if (body) body->add_ref();
    }
    host = tree->try_lock_host_locked();
    pthread_mutex_unlock(&tree->mu_);

    if (!host) {
        if (body) body->Release();
        return;
    }
    tt::CallRefs refs;
    refs.hold(host, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
    if (body) refs.hold(body);
    bool ie9 = tt_mshtml_dom_get_document_mode(tree) >= 9.0f;
    void *win = nullptr;
    std::vector<EventChainNode> chain;
    if (body) {
        chain.push_back(EventChainNode{ body->ev_store_, static_cast<IDispatch *>(&body->elem_), false,
                                        &DomNode::node_get_inline_event_attr, body });
    }
    if (host->host_get_parent_window(&win) >= 0 && win) {
        refs.hold(static_cast<tt::IUnknown *>(win));
        chain.push_back(EventChainNode{ tt_mshtml_window_event_store(win), tt_mshtml_window_raw_dispatch(win), false });
    }
    if (!chain.empty()) {
        auto *evp = new (std::nothrow) std::shared_ptr<EventData>(tt_mshtml_make_event_data(u"load", EventKind::Event, false, false, true));
        if (evp) {
            refs.hold(evp, dom_drop_sp_box<EventData>);
            if (*evp) {
                tt::IUnknown *tgt = body ? static_cast<tt::IUnknown *>(&body->elem_) : static_cast<tt::IUnknown *>(win);
                tt_mshtml_event_set_src_and_target(*evp, tgt, tgt);
                tt_mshtml_dispatch_event(*evp, chain, host, false, ie9);
            }
        }
    }
}

static bool is_same_tree_dom_node(tt::IUnknown *u, const std::shared_ptr<DomTree> &tree)
{
    DomNode *dn = DomNode::downcast_node(u);
    if (!dn) return false;
    bool same = (dn->load_tree().get() == tree.get());
    dn->Release();
    return same;
}

struct ExpandoCand {
    DomNode *node;
    std::u16string key;
    std::shared_ptr<VariantBox> box;
};

static void collect_teardown_locked(DomNode *root,
                                    std::vector<std::shared_ptr<IActiveXObjectHost>> &hosts,
                                    std::vector<std::shared_ptr<EventTargetStore>> &stores,
                                    std::vector<ExpandoCand> &cands)
{
    if (!root) return;
    std::vector<DomNode *> st;
    if (!tt::try_vec_grow(st, 1u)) return;
    st.push_back(root);
    while (!st.empty()) {
        DomNode *cur = st.back(); st.pop_back();
        if (cur->ax_host_ && tt::try_vec_grow(hosts, hosts.size() + 1))
            hosts.push_back(std::move(cur->ax_host_));
        if (cur->ev_store_ && tt::try_vec_grow(stores, stores.size() + 1))
            stores.push_back(cur->ev_store_);
        for (const auto &e : cur->expandos_) {
            if (!e.second.live || !e.second.val || (e.second.val->v.vt != VT_DISPATCH && e.second.val->v.vt != VT_UNKNOWN)) continue;
            tt::IUnknown *u = (e.second.val->v.vt == VT_DISPATCH) ? static_cast<tt::IUnknown *>(e.second.val->v.pdispVal) : e.second.val->v.punkVal;
            if (!u) continue;
            std::u16string k;
            if (!tt::try_str_reserve(k, e.first.size())) continue;
            k = e.first;
            if (!tt::try_vec_grow(cands, cands.size() + 1)) continue;
            cur->add_ref();
            cands.push_back(ExpandoCand{ cur, std::move(k), e.second.val });
        }
        size_t need = 0;
        if (!cur->children_.empty() && tt::checked_add(st.size(), cur->children_.size(), &need) &&
            tt::try_vec_grow(st, need)) {
            for (size_t i = cur->children_.size(); i > 0; i--) st.push_back(cur->children_[i - 1]);
        }
    }
}

void tt_mshtml_dom_close_activex(const std::shared_ptr<DomTree> &tree)
{
    if (!tree) return;
    std::vector<std::shared_ptr<IActiveXObjectHost>> hosts;
    std::vector<std::shared_ptr<EventTargetStore>> stores;
    std::vector<ExpandoCand> cands;
    pthread_mutex_lock(&tree->mu_);
    if (tree->root_) collect_teardown_locked(tree->root_, hosts, stores, cands);
    pthread_mutex_unlock(&tree->mu_);

    for (const auto &ax : hosts) {
        if (ax) ax->close();
    }
    for (const auto &st : stores) {
        tt_mshtml_ev_drop_script_handlers(st);
    }

    /* Classify expandos off-lock: drop only script-engine objects and same-tree DOM nodes. */
    std::vector<ExpandoCand> to_drop;
    for (auto &c : cands) {
        tt::IUnknown *u = (c.box->v.vt == VT_DISPATCH) ? static_cast<tt::IUnknown *>(c.box->v.pdispVal) : c.box->v.punkVal;
        if (is_same_tree_dom_node(u, tree) || ::tt_is_script_dispatch(u)) {
            to_drop.push_back(c);
        } else {
            c.node->Release();
        }
    }
    cands.clear();

    std::vector<std::shared_ptr<VariantBox>> dropped_boxes;
    if (!to_drop.empty()) {
        size_t want_boxes = 0;
        if (!__builtin_mul_overflow(to_drop.size(), (size_t)2u, &want_boxes))
            (void)tt::try_vec_grow(dropped_boxes, want_boxes);
        pthread_mutex_lock(&tree->mu_);
        for (auto &c : to_drop) {
            auto it = c.node->expandos_.find(c.key);
            if (it != c.node->expandos_.end() && it->second.live && it->second.val == c.box) {
                DomAttr *a = c.node->find_attr_locked(c.key);
                size_t add = a ? 2u : 1u;
                size_t need = 0;
                if (__builtin_add_overflow(dropped_boxes.size(), add, &need) ||
                    !tt::try_vec_grow(dropped_boxes, need))
                    continue;
                if (a) dropped_boxes.push_back(a->set_value_locked(a->value_locked()));
                dropped_boxes.push_back(std::move(it->second.val));
                it->second.live = false;
            }
        }
        pthread_mutex_unlock(&tree->mu_);
        for (auto &c : to_drop) c.node->Release();
        to_drop.clear();
    }
    dropped_boxes.clear();
}

static DomNode *find_node_by_id_or_name_locked(DomNode *root, const std::u16string &nm)
{
    if (!root) return nullptr;
    std::vector<DomNode *> st;
    if (!tt::try_vec_grow(st, 1u)) return nullptr;
    st.push_back(root);
    while (!st.empty()) {
        DomNode *cur = st.back(); st.pop_back();
        if (cur->type_ == DOM_NODE_ELEMENT) {
            std::u16string a;
            if ((cur->get_attr_locked(u"id", a) && a == nm) ||
                (cur->get_attr_locked(u"name", a) && a == nm))
                return cur;
        }
        size_t need = 0;
        if (!cur->children_.empty() && tt::checked_add(st.size(), cur->children_.size(), &need) &&
            tt::try_vec_grow(st, need)) {
            for (size_t i = cur->children_.size(); i > 0; i--) st.push_back(cur->children_[i - 1]);
        }
    }
    return nullptr;
}

HRESULT tt_mshtml_dom_bind_activex_event(const std::shared_ptr<DomTree> &tree, const std::u16string &target_id,
                                         const std::u16string &event_name, IDispatch *handler)
{
    if (!tree || target_id.empty() || event_name.empty() || !handler) return E_INVALIDARG;
    DomNode *n = nullptr;
    std::shared_ptr<IActiveXObjectHost> ax;
    pthread_mutex_lock(&tree->mu_);
    if (tree->root_) n = find_node_by_id_or_name_locked(tree->root_, target_id);
    if (n) {
        n->add_ref();
        ax = n->ax_host_;
    }
    pthread_mutex_unlock(&tree->mu_);
    if (!n) return E_FAIL;
    tt::UnwindUndo n_u(n, [](void *p) { static_cast<DomNode *>(p)->Release(); });
    if (!ax && n->name_ == u"OBJECT") {
        n->ensure_object_activex(false);
        DomTreeLock _tlk(n);
        ax = n->ax_host_;
        _tlk.unlock();
    }
    HRESULT hr = E_NOINTERFACE;
    if (ax) {
        auto *axh = new (std::nothrow) std::shared_ptr<IActiveXObjectHost>(std::move(ax));
        if (!axh) { n_u.end(); n->Release(); return E_OUTOFMEMORY; }
        tt::UnwindUndo ax_u(axh, dom_drop_sp_box<IActiveXObjectHost>);
        hr = (*axh)->bind_event(event_name, handler);
        ax_u.end();
        dom_drop_sp_box<IActiveXObjectHost>(axh);
    }
    n_u.end();
    n->Release();
    return hr;
}

HRESULT tt_mshtml_dom_get_named_element(const std::shared_ptr<DomTree> &tree, const std::u16string &name,
                                        IDispatch **out_disp)
{
    if (!out_disp || !tt_mem_writable(out_disp, sizeof(void *))) return E_POINTER;
    *out_disp = nullptr;
    if (!tree || name.empty()) return kDispEUnknown;
    DomNode *n = nullptr;
    pthread_mutex_lock(&tree->mu_);
    if (tree->root_) n = find_node_by_id_or_name_locked(tree->root_, name);
    if (n) n->add_ref();
    pthread_mutex_unlock(&tree->mu_);
    if (!n) return kDispEUnknown;
    *out_disp = static_cast<IDispatch *>(n);
    return S_OK;
}

} // namespace tt_mshtml
