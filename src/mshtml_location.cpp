/*
 * MSHTML IHTMLLocation, IHTMLWindow2/5/6, and IHTMLStorage (localStorage / sessionStorage).
 * Modular counterpart to src/p2_web_mshtml_classes.cpp.
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"   /* GCC 16 i386 IPA-devirt false positive in VariantBox::copy_from */
#include "mshtml_internal.h"
#pragma GCC diagnostic pop
#include "util/ascii.h"
#include "util/str_conv.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/disp_result.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/sysv_lock.h"

#include <cmath>
#include <cstring>
#include <ctime>
#include <new>
#include <pthread.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

template <class T>
[[gnu::noinline, gnu::cold]] static void WINAPI tt_com_delete_ms(T *p) { delete p; }

extern HRESULT tt_VariantChangeType(VARIANT *dst, const VARIANT *src, USHORT flags, VARTYPE vt);

namespace tt_mshtml {

__attribute__((always_inline)) static inline bool loc_poke_u16(void *dst, uint16_t v) noexcept
{
    uintptr_t a = reinterpret_cast<uintptr_t>(dst);
    return a != 0u && a + sizeof(v) - 1u >= a && tt_probe_poke_u16(dst, v);
}

__attribute__((always_inline)) static inline bool loc_poke_u32(void *dst, uint32_t v) noexcept
{
    return tt::com_poke_u32_ms(static_cast<uint32_t *>(dst), v);
}

__attribute__((always_inline)) static inline bool loc_poke_u64(void *dst, uint64_t v) noexcept
{
    uintptr_t a = reinterpret_cast<uintptr_t>(dst);
    return a != 0u && a + sizeof(v) - 1u >= a && tt_probe_poke_u64(dst, v);
}

__attribute__((always_inline)) static inline bool loc_poke_var_empty(VARIANT *dst) noexcept
{
    return dst && tt_poke_zero(dst, sizeof(*dst));
}

static bool peek_first_disp_arg(const DISPPARAMS *pdp, VARIANT *out)
{
    DISPPARAMS dsnap{};
    if (!pdp || !tt_probe_peek_copy(&dsnap, pdp, sizeof(dsnap)) || dsnap.cArgs < 1 || !dsnap.rgvarg)
        return false;
    return tt_probe_peek_copy(out, dsnap.rgvarg, sizeof(*out));
}

#define MSHTML_GUID(name, l, w1, w2, b0,b1,b2,b3,b4,b5,b6,b7) \
    static constexpr GUID name = { l, w1, w2, { b0,b1,b2,b3,b4,b5,b6,b7 } }

MSHTML_GUID(IID_IDispatch_loc,            0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
MSHTML_GUID(IID_IDispatchEx_loc,          0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
MSHTML_GUID(IID_IProvideClassInfo_loc,    0xB196B283, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA,0x00,0x34,0x1D,0x07);
MSHTML_GUID(IID_IProvideClassInfo2_loc,   0xA6BC3AC0, 0xDBAA, 0x11CE, 0x9D,0xE3, 0x00,0xAA,0x00,0x4B,0xB8,0x51);
MSHTML_GUID(IID_IProvideMultipleClassInfo_loc, 0xA7ABA9C1, 0x8983, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
MSHTML_GUID(IID_IDocHostUIHandler_loc,    0xBD3F23C0, 0xD43E, 0x11CF, 0x89,0x3B, 0x00,0xAA,0x00,0xBD,0xCE,0x1A);
MSHTML_GUID(IID_IHTMLDocument2_loc,       0x332C4425, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
MSHTML_GUID(IID_IHTMLLocation_m,          0x163BB1E0, 0x6E00, 0x11CF, 0x83,0x7A, 0x48,0xDC,0x04,0xC1,0x00,0x00);
MSHTML_GUID(DIID_DispHTMLLocation_m,      0x3050F54E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLFramesCollection2_m, 0x332C4426, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
MSHTML_GUID(IID_IHTMLWindow2_m,           0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0,0x4F,0xD9,0x01,0x19);
MSHTML_GUID(IID_IHTMLWindow3_m,           0x3050F4AE, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLWindow4_m,           0x3050F6CF, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLWindow5_m,           0x3051040E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLWindow6_m,           0x30510453, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLWindow7_m,           0x305104B7, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(DIID_DispHTMLWindow2_m,       0x3050F55D, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(CLSID_HTMLWindow2_m,          0xD48A6EC6, 0x6A4A, 0x11CF, 0x94,0xA7, 0x44,0x45,0x53,0x54,0x00,0x00);
MSHTML_GUID(IID_IHTMLStorage_m,           0x30510474, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IOmNavigator_m,           0xFECEAAA5, 0x8405, 0x11CF, 0x8B,0xA1, 0x00,0xAA,0x00,0x47,0x6D,0xA6);
MSHTML_GUID(DIID_DispHTMLNavigator_m,     0x3050F54C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLPluginsCollection_m, 0x3050F3FD, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(DIID_DispCPlugins_m,          0x3050F54A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLMimeTypesCol_m,      0x3050F3FC, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLScreen_m,            0x3050F35C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(DIID_DispHTMLScreen_m,        0x3050F591, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IOmHistory_m,             0xFECEAAA2, 0x8405, 0x11CF, 0x8B,0xA1, 0x00,0xAA,0x00,0x47,0x6D,0xA6);
MSHTML_GUID(DIID_DispHTMLHistory_m,       0x3050F549, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLPerformance_m,       0x3051074E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLPerformanceTiming_m, 0x30510752, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLPerformanceNav_m,    0x30510750, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLOptionFactory_m,     0x3050F38C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLImageFactory_m,      0x3050F38E, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLOptionElement_m,     0x3050F211, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IHTMLImgElement_m,        0x3050F240, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IEventTarget_loc,         0x305104B9, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
MSHTML_GUID(IID_IServiceProvider_loc,     0x6D5140C1, 0x7436, 0x11CE, 0x80,0x34, 0x00,0xAA,0x00,0x60,0x09,0xFA);

struct IDispatchEx_loc : IDispatch {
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

struct IProvideMultipleClassInfo_loc : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(::ITypeInfo **ppTI) = 0;
    virtual HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) = 0;
    virtual HRESULT WINAPI GetMultiTypeInfoCount(ULONG *pcti) = 0;
    virtual HRESULT WINAPI GetInfoOfIndex(ULONG iti, DWORD dwFlags, ::ITypeInfo **pptiCoClass,
                                          DWORD *pdwTIFlags, ULONG *pcdispidReserved,
                                          GUID *piidPrimary, GUID *piidSource) = 0;
};

struct IDocHostUIHandler_loc : tt::IUnknown {
    virtual HRESULT WINAPI ShowContextMenu(DWORD, void *, tt::IUnknown *, IDispatch *) = 0;
    virtual HRESULT WINAPI GetHostInfo(void *) = 0;
    virtual HRESULT WINAPI ShowUI(DWORD, void *, void *, void *, void *) = 0;
    virtual HRESULT WINAPI HideUI() = 0;
    virtual HRESULT WINAPI UpdateUI() = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL) = 0;
    virtual HRESULT WINAPI OnDocWindowActivate(BOOL) = 0;
    virtual HRESULT WINAPI OnFrameWindowActivate(BOOL) = 0;
    virtual HRESULT WINAPI ResizeBorder(const void *, void *, BOOL) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(void *, const GUID *, DWORD) = 0;
    virtual HRESULT WINAPI GetOptionKeyPath(WCHAR **, DWORD) = 0;
    virtual HRESULT WINAPI GetDropTarget(void *, void **) = 0;
    virtual HRESULT WINAPI GetExternal(IDispatch **ppDispatch) = 0;
    virtual HRESULT WINAPI TranslateUrl(DWORD, WCHAR *, WCHAR **) = 0;
    virtual HRESULT WINAPI FilterDataObject(void *, void **) = 0;
};

template <typename Owner>
struct LocDispExSub final : public IDispatchEx_loc {
    Owner *o_;
    explicit LocDispExSub(Owner *o) : o_(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
    ULONG WINAPI AddRef() override { return o_->AddRef(); }
    ULONG WINAPI Release() override { return o_->Release(); }
    HRESULT WINAPI TT_NOSP GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
    HRESULT WINAPI TT_NOSP GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, nm, c, l, d); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
    HRESULT WINAPI GetDispID(BSTR bstrName, DWORD, DISPID *pid) override
    {
        if (!loc_poke_u32(pid, (uint32_t)(DISPID)-1)) return E_POINTER;
        WCHAR *nm = reinterpret_cast<WCHAR *>(bstrName);
        return o_->GetIDsOfNames(GUID{}, &nm, 1, 0, pid);
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, void *) override
    {
        return o_->Invoke(id, GUID{}, lcid, wFlags, pdp, pvarRes, pei, nullptr);
    }
    HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
    HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
    HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override
    {
        if (!loc_poke_u32(p, 0u)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override
    {
        if (!loc_poke_u32(p, (uint32_t)(DISPID)-1)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        return E_NOTIMPL;
    }
};

/* ================================================================== URL Parsing */

static const char16_t *default_port_for_scheme(const std::u16string &scheme_lo)
{
    if (scheme_lo == u"http" || scheme_lo == u"ws")   return u"80";
    if (scheme_lo == u"https" || scheme_lo == u"wss") return u"443";
    if (scheme_lo == u"ftp")                          return u"21";
    if (scheme_lo == u"gopher")                       return u"70";
    return nullptr;
}

static bool is_hierarchical_scheme(const std::u16string &scheme_lo)
{
    return scheme_lo == u"http" || scheme_lo == u"https" || scheme_lo == u"ftp" ||
           scheme_lo == u"ws" || scheme_lo == u"wss" || scheme_lo == u"gopher" ||
           scheme_lo == u"file";
}

MshtmlParsedUrl tt_mshtml_parse_url(const std::u16string &raw_url)
{
    MshtmlParsedUrl r;
    if (raw_url.empty()) {
        r.href     = u"about:blank";
        r.protocol = u"about:";
        r.pathname = u"blank";
        return r;
    }

    size_t colon = raw_url.find(u':');
    if (colon == std::u16string::npos || colon == 0) {
        r.href = raw_url;
        r.pathname = raw_url;
        return r;
    }

    std::u16string scheme = tt_u16_ascii_lower(raw_url.substr(0, colon));
    r.protocol = scheme + u":";
    std::u16string rest = raw_url.substr(colon + 1);

    /* Extract #hash and ?search first (hash always comes after search) */
    size_t hash_pos = rest.find(u'#');
    if (hash_pos != std::u16string::npos) {
        r.hash = rest.substr(hash_pos);
        r.has_hash = true;
        rest.resize(hash_pos);
    }
    size_t query_pos = rest.find(u'?');
    if (query_pos != std::u16string::npos) {
        r.search = rest.substr(query_pos);
        r.has_search = true;
        rest.resize(query_pos);
    }

    if (is_hierarchical_scheme(scheme) && rest.size() >= 2 && rest[0] == u'/' && rest[1] == u'/') {
        r.hierarchical = true;
        std::u16string after_slashes = rest.substr(2);
        std::u16string authority, path;
        if (scheme == u"file" && after_slashes.size() >= 2 &&
            ((after_slashes[0] >= u'A' && after_slashes[0] <= u'Z') ||
             (after_slashes[0] >= u'a' && after_slashes[0] <= u'z')) &&
            (after_slashes[1] == u':' || after_slashes[1] == u'|')) {
            /* Windows URLMoniker canonicalizes file:///C:/... to file://c:\... */
            path = u"/" + after_slashes;
            for (char16_t &ch : path) if (ch == u'\\') ch = u'/';
        } else {
            size_t path_pos = after_slashes.find(u'/');
            authority = (path_pos == std::u16string::npos) ? after_slashes : after_slashes.substr(0, path_pos);
            path = (path_pos == std::u16string::npos) ? std::u16string(u"/") : after_slashes.substr(path_pos);
        }

        /* Strip userinfo@ if present */
        size_t at_pos = authority.rfind(u'@');
        std::u16string hostport = (at_pos == std::u16string::npos) ? authority : authority.substr(at_pos + 1);

        std::u16string hostname, explicit_port;
        if (!hostport.empty() && hostport[0] == u'[') {
            size_t rb = hostport.find(u']');
            if (rb != std::u16string::npos) {
                hostname = hostport.substr(0, rb + 1);
                if (rb + 1 < hostport.size() && hostport[rb + 1] == u':')
                    explicit_port = hostport.substr(rb + 2);
            } else {
                hostname = hostport;
            }
        } else {
            size_t pcol = hostport.rfind(u':');
            if (pcol != std::u16string::npos) {
                hostname = hostport.substr(0, pcol);
                explicit_port = hostport.substr(pcol + 1);
            } else {
                hostname = hostport;
            }
        }
        hostname = tt_u16_ascii_lower(hostname);

        const char16_t *def_port = default_port_for_scheme(scheme);
        std::u16string eff_port = !explicit_port.empty() ? explicit_port : (def_port ? std::u16string(def_port) : std::u16string());

        if (!hostname.empty()) {
            r.has_host = true;
            r.hostname = hostname;
            if (!eff_port.empty()) {
                r.has_port = true;
                r.port = eff_port;
                r.host = hostname + u":" + eff_port;
            } else {
                r.host = hostname;
            }
        }

        /* IE11/Win11 IHTMLLocation::get_pathname strips the single leading '/' on hierarchical URLs */
        r.pathname = (!path.empty() && path[0] == u'/') ? path.substr(1) : path;

        /* Reconstruct canonical href (omitting default port unless explicitly non-default) */
        std::u16string href_auth = authority;
        if (at_pos != std::u16string::npos) {
            href_auth = authority.substr(0, at_pos + 1) + hostname;
        } else {
            href_auth = hostname;
        }
        if (!explicit_port.empty() && (!def_port || explicit_port != def_port)) {
            href_auth += u":" + explicit_port;
        }
        r.href = r.protocol + u"//" + href_auth + path;
        if (r.has_search) r.href += r.search;
        if (r.has_hash)   r.href += r.hash;
        return r;
    }

    /* Non-hierarchical URL (about:, javascript:, etc.) */
    r.pathname = rest;
    r.href = r.protocol + rest;
    if (r.has_search) r.href += r.search;
    if (r.has_hash)   r.href += r.hash;
    return r;
}

std::u16string tt_mshtml_storage_origin_key(const std::u16string &raw_url)
{
    MshtmlParsedUrl p = tt_mshtml_parse_url(raw_url);
    std::u16string scheme = p.protocol;
    if (!scheme.empty() && scheme.back() == u':') scheme.pop_back();
    /* IE/Win11 shares WebStorage between http and https on the same domain */
    if (scheme == u"https") scheme = u"http";
    return scheme + u"://" + p.hostname;
}

static bool is_valid_port_str(const std::u16string &s)
{
    if (s.empty() || s.size() > 5) return false;
    uint32_t v = 0;
    for (char16_t c : s) {
        if (c < u'0' || c > u'9') return false;
        v = v * 10u + (uint32_t)(c - u'0');
        if (v > 65535u) return false;
    }
    return true;
}

static std::u16string rebuild_url(const MshtmlParsedUrl &p)
{
    if (p.hierarchical) {
        std::u16string scheme = p.protocol;
        if (!scheme.empty() && scheme.back() == u':') scheme.pop_back();
        const char16_t *def_port = default_port_for_scheme(scheme);
        std::u16string u = p.protocol + u"//";
        if (p.has_host) {
            u += p.hostname;
            if (p.has_port && !p.port.empty() && (!def_port || p.port != def_port))
                u += u":" + p.port;
        }
        u += u"/";
        if (!p.pathname.empty() && p.pathname[0] == u'/')
            u += p.pathname.substr(1);
        else
            u += p.pathname;
        if (p.has_search) u += p.search;
        if (p.has_hash)   u += p.hash;
        return u;
    }
    std::u16string u = p.protocol + p.pathname;
    if (p.has_search) u += p.search;
    if (p.has_hash)   u += p.hash;
    return u;
}

static bool read_guest_wstr_loc(const WCHAR *w, std::u16string &out)
{
    std::u16string().swap(out);
    if (!w) return false;
    size_t len = 0;
    if (!tt_peek_len(w, &len)) return false;
    if (!len) return true;
    size_t bytes = 0, chars = 0, probe_bytes = 0;
    if (len > out.max_size() || !tt::checked_mul(len, sizeof(WCHAR), &bytes) ||
        !tt::checked_add(len, (size_t)1, &chars) || !tt::checked_mul(chars, sizeof(char16_t), &probe_bytes))
        return false;
    if (len > 7 && !tt::try_alloc_probe(probe_bytes)) return false;
    std::u16string tmp(len, u'\0');
    if (!tt_peek_copy(&tmp[0], w, bytes)) return false;
    size_t nul = tmp.find(char16_t(0));
    if (nul != std::u16string::npos) tmp.resize(nul);
    out.swap(tmp);
    return true;
}

static bool read_bstr_safe(BSTR b, std::u16string &out)
{
    out.clear();
    if (!b) return true;
    return read_guest_wstr_loc(reinterpret_cast<const WCHAR *>(b), out);
}

/* ================================================================== IHTMLLocation */

struct IHTMLLocation_m : IDispatch {
    virtual HRESULT WINAPI put_href(BSTR v) = 0;
    virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI put_protocol(BSTR v) = 0;
    virtual HRESULT WINAPI get_protocol(BSTR *p) = 0;
    virtual HRESULT WINAPI put_host(BSTR v) = 0;
    virtual HRESULT WINAPI get_host(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hostname(BSTR v) = 0;
    virtual HRESULT WINAPI get_hostname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_port(BSTR v) = 0;
    virtual HRESULT WINAPI get_port(BSTR *p) = 0;
    virtual HRESULT WINAPI put_pathname(BSTR v) = 0;
    virtual HRESULT WINAPI get_pathname(BSTR *p) = 0;
    virtual HRESULT WINAPI put_search(BSTR v) = 0;
    virtual HRESULT WINAPI get_search(BSTR *p) = 0;
    virtual HRESULT WINAPI put_hash(BSTR v) = 0;
    virtual HRESULT WINAPI get_hash(BSTR *p) = 0;
    virtual HRESULT WINAPI reload(VARIANT_BOOL flag) = 0;
    virtual HRESULT WINAPI replace(BSTR bstr) = 0;
    virtual HRESULT WINAPI assign(BSTR bstr) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
};

class HtmlLocationObj;
static pthread_mutex_t g_loc_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<IMshtmlDocumentHost *, HtmlLocationObj *> g_loc_cache;
static pthread_mutex_t g_hist_mu = PTHREAD_MUTEX_INITIALIZER;
struct HostHistoryState {
    std::vector<std::u16string> urls;
    int idx = -1;
};
static std::unordered_map<IMshtmlDocumentHost *, HostHistoryState> g_host_hist;

static void record_host_history(IMshtmlDocumentHost *host, const std::u16string &url, bool replace_cur = false)
{
    if (!host || url.empty()) return;
    std::u16string ucopy;
    if (!tt::try_str_reserve(ucopy, url.size())) return;
    ucopy = url;
    tt::SysvScopedLock l(g_hist_mu);
    auto it = g_host_hist.find(host);
    if (it == g_host_hist.end()) {
        if (!tt::try_hash_insert_probe(g_host_hist)) return;
        it = g_host_hist.emplace(host, HostHistoryState{}).first;
    }
    auto &st = it->second;
    if (replace_cur && st.idx >= 0 && (size_t)st.idx < st.urls.size()) {
        st.urls[(size_t)st.idx] = std::move(ucopy);
        return;
    }
    if (st.idx >= 0 && (size_t)st.idx + 1 < st.urls.size())
        st.urls.resize((size_t)st.idx + 1);
    if (st.urls.empty() || st.urls.back() != ucopy) {
        if (!tt::try_vec_grow(st.urls, st.urls.size() + 1)) return;
        st.urls.push_back(std::move(ucopy));
        st.idx = (int)st.urls.size() - 1;
    }
}

static void erase_host_history(IMshtmlDocumentHost *host)
{
    if (!host) return;
    tt::SysvScopedLock l(g_hist_mu);
    g_host_hist.erase(host);
}

class HtmlLocationObj final : public IHTMLLocation_m {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;
    LocDispExSub<HtmlLocationObj> dispex_{ this };

    MshtmlParsedUrl current() const { return tt_mshtml_parse_url(host_ ? host_->host_get_url() : u"about:blank"); }

    ~HtmlLocationObj()
    {
        if (host_) {
            tt::SysvScopedLock l(g_loc_cache_mu);
            auto it = g_loc_cache.find(host_);
            if (it != g_loc_cache.end() && it->second == this) g_loc_cache.erase(it);
        }
        if (host_) host_->host_release();
    }

public:
    explicit HtmlLocationObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLLocation_m)
            return tt::com_publish(ppv, static_cast<IHTMLLocation_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlLocationObj *p) { delete p; }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        return loc_poke_u32(n, 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **ti) override
    {
        if (!tt::com_clear(ti)) return E_POINTER;
        return (i == 0) ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLLocation_m, ti) : (HRESULT)0x8002000Bu;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, cNames, sizeof(WCHAR *)) ||
            !tt_probe_write_array(ids, cNames, sizeof(DISPID))) return E_POINTER;
        for (UINT i = 0; i < cNames; i++) {
            if (!loc_poke_u32(&ids[i], (uint32_t)(DISPID)-1)) return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
        std::u16string nm;
        if (!read_guest_wstr_loc(name0, nm)) return DISP_E_UNKNOWNNAME;
        struct Entry { const char *k; DISPID id; };
        static const Entry kMap[] = {
            { "href", 0 }, { "protocol", 1 }, { "host", 2 }, { "hostname", 3 },
            { "port", 4 }, { "pathname", 5 }, { "search", 6 }, { "hash", 7 },
            { "reload", 8 }, { "replace", 9 }, { "assign", 10 }, { "toString", 11 },
        };
        for (const auto &e : kMap) {
            if (tt_u16_ascii_ieq(nm, e.k)) {
                if (!loc_poke_u32(&ids[0], (uint32_t)e.id)) return E_POINTER;
                return (cNames == 1) ? S_OK : DISP_E_UNKNOWNNAME;
            }
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp,
                          VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if ((flags & (1 /* DISPATCH_METHOD */ | 2 /* DISPATCH_PROPERTYGET */)) && id >= 0 && id <= 11 && id != 8 && id != 9 && id != 10) {
            BSTR b = nullptr;
            HRESULT hr = DISP_E_MEMBERNOTFOUND;
            switch (id) {
            case 0:  hr = get_href(&b); break;
            case 1:  hr = get_protocol(&b); break;
            case 2:  hr = get_host(&b); break;
            case 3:  hr = get_hostname(&b); break;
            case 4:  hr = get_port(&b); break;
            case 5:  hr = get_pathname(&b); break;
            case 6:  hr = get_search(&b); break;
            case 7:  hr = get_hash(&b); break;
            case 11: hr = toString(&b); break;
            default: break;
            }
            if (hr >= 0 && res) {
                VARIANT rv{}; tt_VariantInit(&rv);
                rv.vt = VT_BSTR;
                rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) {
                    if (b) tt_SysFreeString(b);
                    return E_POINTER;
                }
            } else if (b) {
                tt_SysFreeString(b);
            }
            return hr;
        }
        if (flags & 4 /* DISPATCH_PROPERTYPUT */) {
            DISPPARAMS dp_snap{};
            if (dp && tt_peek_copy(&dp_snap, dp, sizeof(dp_snap)) && dp_snap.cArgs >= 1) {
                VARIANT raw{}, v;
                if (!dp_snap.rgvarg || !tt_peek_copy(&raw, dp_snap.rgvarg, sizeof(raw))) return E_POINTER;
                if (!mshtml_unwrap_byref(raw, &v)) return E_INVALIDARG;
                BSTR b = (v.vt == VT_BSTR) ? v.bstrVal : nullptr;
                switch (id) {
                case 0: return put_href(b);
                case 1: return put_protocol(b);
                case 2: return put_host(b);
                case 3: return put_hostname(b);
                case 4: return put_port(b);
                case 5: return put_pathname(b);
                case 6: return put_search(b);
                case 7: return put_hash(b);
                default: break;
                }
            }
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    /* IHTMLLocation */
static bool url_has_external_ext(const std::u16string &s)
{
    /* Only consider http/https URLs with an explicit unknown file extension */
    if (!(s.size() >= 7 && (tt_u16_ascii_ieq(s.substr(0, 7), "http://") ||
                            (s.size() >= 8 && tt_u16_ascii_ieq(s.substr(0, 8), "https://")))))
        return false;
    size_t p = s.find(u"://");
    size_t slash = s.find(u'/', p + 3);
    if (slash == std::u16string::npos) return false;
    size_t end = s.find_first_of(u"?#", slash);
    std::u16string path = (end == std::u16string::npos) ? s.substr(slash) : s.substr(slash, end - slash);
    size_t last_sl = path.rfind(u'/');
    std::u16string leaf = (last_sl == std::u16string::npos) ? path : path.substr(last_sl + 1);
    size_t dot = leaf.rfind(u'.');
    if (dot == std::u16string::npos || dot + 1 >= leaf.size()) return false;
    std::u16string ext = tt_u16_ascii_lower(leaf.substr(dot + 1));
    static const char *kHtmlExts[] = { "htm", "html", "xhtml", "xml", "txt", "css", "js", "php", "asp", "aspx", "jsp", "svg", "mht", "mhtml" };
    for (const char *he : kHtmlExts) {
        if (tt_u16_ascii_ieq(ext, he)) return false;
    }
    return true;
}

    HRESULT put_href_impl(BSTR v, bool replace_cur)
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        if (s.empty()) return S_OK;
        if (s[0] == u'#') return put_hash(v);
        if (s.size() >= 11 && tt_u16_ascii_ieq(s.substr(0, 11), "javascript:")) {
            std::u16string js_code = s.substr(11);
            if (!js_code.empty()) host_->host_exec_script(js_code, u"javascript", nullptr, false);
            host_->host_post_nav_ready(true, false);
            return S_OK;
        }
        bool ext = url_has_external_ext(s);
        MshtmlParsedUrl p = tt_mshtml_parse_url(s);
        record_host_history(host_, p.href, replace_cur);
        host_->host_set_url(p.href);
        host_->host_post_nav_ready(false, ext);
        return S_OK;
    }
    HRESULT WINAPI put_href(BSTR v) override { return put_href_impl(v, false); }
    HRESULT WINAPI get_href(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr(u.href, p);
    }
    HRESULT WINAPI put_protocol(BSTR v) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        if (s.empty()) return E_INVALIDARG;
        s = tt_u16_ascii_lower(s);
        if (s.back() != u':') s.push_back(u':');
        MshtmlParsedUrl u = current();
        u.protocol = s;
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_protocol(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr(u.protocol, p);
    }
    HRESULT WINAPI put_host(BSTR v) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (!u.has_host) return E_FAIL;
        size_t col = s.rfind(u':');
        if (col != std::u16string::npos && (s.empty() || s[0] != u'[' || s.find(u']') < col)) {
            std::u16string port_part = s.substr(col + 1);
            if (!port_part.empty() && !is_valid_port_str(port_part)) return E_INVALIDARG;
            u.hostname = tt_u16_ascii_lower(s.substr(0, col));
            u.port = std::move(port_part);
            u.has_port = !u.port.empty();
        } else {
            u.hostname = tt_u16_ascii_lower(s);
            u.port.clear();
            u.has_port = false;
        }
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_host(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.host, u.has_host, p);
    }
    HRESULT WINAPI put_hostname(BSTR v) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (!u.has_host) return E_FAIL;
        u.hostname = tt_u16_ascii_lower(s);
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_hostname(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.hostname, u.has_host, p);
    }
    HRESULT WINAPI put_port(BSTR v) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        if (!s.empty() && !is_valid_port_str(s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (!u.has_host) return E_FAIL;
        u.port = s;
        u.has_port = !s.empty();
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_port(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.port, u.has_port, p);
    }
    HRESULT WINAPI put_pathname(BSTR v) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        u.pathname = (!s.empty() && s[0] == u'/' && u.hierarchical) ? s.substr(1) : s;
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_pathname(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr(u.pathname, p);
    }
    HRESULT WINAPI put_search(BSTR v) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (s.empty()) {
            u.search.clear();
            u.has_search = false;
        } else {
            u.search = (s[0] == u'?') ? s : (std::u16string(u"?") + s);
            u.has_search = true;
        }
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_search(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.search, u.has_search, p);
    }
    HRESULT WINAPI put_hash(BSTR v) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        std::u16string s;
        if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        MshtmlParsedUrl u = current();
        if (s.empty()) {
            u.hash.clear();
            u.has_hash = false;
        } else {
            u.hash = (s[0] == u'#') ? s : (std::u16string(u"#") + s);
            u.has_hash = true;
        }
        host_->host_set_url(rebuild_url(u));
        return S_OK;
    }
    HRESULT WINAPI get_hash(BSTR *p) override
    {
        MshtmlParsedUrl u = current();
        return mshtml_alloc_bstr_opt(u.hash, u.has_hash, p);
    }
    HRESULT WINAPI reload(VARIANT_BOOL) override
    {
        if (!host_) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        host_->host_fire_readystate_notify();
        return S_OK;
    }
    HRESULT WINAPI replace(BSTR bstr) override { return put_href_impl(bstr, true); }
    HRESULT WINAPI assign(BSTR bstr) override  { return put_href_impl(bstr, false); }
    HRESULT WINAPI toString(BSTR *String) override { return get_href(String); }
};

HRESULT tt_mshtml_create_location(IMshtmlDocumentHost *host, const GUID &iid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!host) {
        auto *obj = new (std::nothrow) HtmlLocationObj(nullptr);
        if (!obj) return E_OUTOFMEMORY;
        HRESULT hr = obj->QueryInterface(iid, ppv);
        obj->Release();
        return hr;
    }
    HtmlLocationObj *obj = nullptr;
    {
        tt::SysvScopedLock l(g_loc_cache_mu);
        auto it = g_loc_cache.find(host);
        if (it != g_loc_cache.end() && it->second->try_addref())
            obj = it->second;
    }
    if (!obj) {
        obj = new (std::nothrow) HtmlLocationObj(host);
        if (!obj) return E_OUTOFMEMORY;
        HtmlLocationObj *dup = nullptr;
        {
            tt::SysvScopedLock l(g_loc_cache_mu);
            auto it = g_loc_cache.find(host);
            if (it != g_loc_cache.end() && it->second->try_addref()) {
                dup = obj;
                obj = it->second;
            } else if (it != g_loc_cache.end()) {
                it->second = obj;
            } else if (tt::try_hash_insert_probe(g_loc_cache)) {
                g_loc_cache.emplace(host, obj);
            }
        }
        if (dup) dup->Release();
    }
    HRESULT hr = obj->QueryInterface(iid, ppv);
    obj->Release();
    return hr;
}

/* ================================================================== IHTMLStorage (localStorage / sessionStorage) */

struct IHTMLStorage_m : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get_remainingSpace(LONG *p) = 0;
    virtual HRESULT WINAPI key(LONG lIndex, BSTR *pbstr) = 0;
    virtual HRESULT WINAPI getItem(BSTR bstrKey, VARIANT *pvar) = 0;
    virtual HRESULT WINAPI setItem(BSTR bstrKey, BSTR bstrValue) = 0;
    virtual HRESULT WINAPI removeItem(BSTR bstrKey) = 0;
    virtual HRESULT WINAPI clear() = 0;
};

struct StorageBucket {
    std::vector<std::pair<std::u16string, std::u16string>> entries;
};

static constexpr LONG kMaxStorageSpace = 5000000;
static pthread_mutex_t g_storage_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::u16string, StorageBucket> g_local_storage;
static std::unordered_map<std::u16string, StorageBucket> g_session_storage;

class HtmlStorageObj final : public IHTMLStorage_m {
    LONG refs_ = 1;
    std::u16string origin_;
    std::u16string doc_url_;
    uintptr_t doc_token_ = 0;
    bool is_local_;

    std::unordered_map<std::u16string, StorageBucket> &store_map() const
    {
        return is_local_ ? g_local_storage : g_session_storage;
    }

    ~HtmlStorageObj() = default;

public:
    HtmlStorageObj(std::u16string origin, bool is_local, uintptr_t doc_token = 0, std::u16string doc_url = {})
        : origin_(std::move(origin)), doc_url_(std::move(doc_url)), doc_token_(doc_token), is_local_(is_local) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLStorage_m)
            return tt::com_publish(ppv, static_cast<IHTMLStorage_m *>(this), this);
        return E_NOINTERFACE;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlStorageObj *p) { delete p; }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        return loc_poke_u32(n, 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **ti) override
    {
        if (ti) tt::com_clear(ti);
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) ||
            !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        for (UINT i = 0; i < cNames; i++) {
            if (!loc_poke_u32(&ids[i], (uint32_t)(DISPID)-1)) return E_POINTER;
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res) loc_poke_var_empty(res);
        return DISP_E_MEMBERNOTFOUND;
    }

    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        LONG n = 0;
        {
            tt::SysvScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it != m.end()) n = (LONG)it->second.entries.size();
        }
        return loc_poke_u32(p, (uint32_t)n) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI get_remainingSpace(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        LONG rem = kMaxStorageSpace;
        {
            tt::SysvScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it != m.end()) {
                size_t used = 0;
                for (const auto &kv : it->second.entries) used += kv.first.size() + kv.second.size();
                rem = (used >= (size_t)kMaxStorageSpace) ? 0 : (LONG)(kMaxStorageSpace - used);
            }
        }
        return loc_poke_u32(p, (uint32_t)rem) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI key(LONG lIndex, BSTR *pbstr) override
    {
        if (!tt::com_clear(pbstr)) return E_POINTER;
        if (lIndex < 0) return E_INVALIDARG;
        std::u16string out;
        {
            tt::SysvScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it == m.end() || (size_t)lIndex >= it->second.entries.size())
                return E_INVALIDARG;
            out = it->second.entries[(size_t)lIndex].first;
        }
        return mshtml_alloc_bstr(out, pbstr);
    }

    HRESULT WINAPI getItem(BSTR bstrKey, VARIANT *pvar) override
    {
        if (!loc_poke_var_empty(pvar)) return E_POINTER;
        std::u16string k;
        if (!read_bstr_safe(bstrKey, k)) return E_INVALIDARG;
        std::u16string val;
        bool found = false;
        {
            tt::SysvScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it != m.end()) {
                for (const auto &kv : it->second.entries) {
                    if (kv.first == k) { val = kv.second; found = true; break; }
                }
            }
        }
        VARIANT rv{}; tt_VariantInit(&rv);
        if (!found) {
            rv.vt = VT_NULL;
            return tt_probe_poke_copy(pvar, &rv, sizeof rv) ? S_OK : E_POINTER;
        }
        BSTR b = tt_alloc_bstr(val);
        if (!b) return E_OUTOFMEMORY;
        rv.vt = VT_BSTR;
        rv.bstrVal = b;
        if (!tt_probe_poke_copy(pvar, &rv, sizeof rv)) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI setItem(BSTR bstrKey, BSTR bstrValue) override
    {
        std::u16string k, v;
        if (!read_bstr_safe(bstrKey, k) || !read_bstr_safe(bstrValue, v)) return E_INVALIDARG;
        std::u16string k_store, v_store, orig_key;
        if (!tt::try_str_reserve(k_store, k.size()) ||
            !tt::try_str_reserve(v_store, v.size()) ||
            !tt::try_str_reserve(orig_key, origin_.size()))
            return E_OUTOFMEMORY;
        k_store = k;
        v_store = v;
        orig_key = origin_;
        bool had_old = false;
        std::u16string old_val;
        bool changed = false;
        {
            tt::SysvScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            size_t used = 0;
            bool found = false;
            if (it != m.end()) {
                for (const auto &kv : it->second.entries) used += kv.first.size() + kv.second.size();
                for (auto &kv : it->second.entries) {
                    if (kv.first == k) {
                        if (v.size() > (size_t)kMaxStorageSpace || used - kv.second.size() > (size_t)kMaxStorageSpace - v.size())
                            return E_OUTOFMEMORY;
                        if (!tt::try_str_reserve(old_val, kv.second.size())) return E_OUTOFMEMORY;
                        had_old = true;
                        old_val = kv.second;
                        if (kv.second != v_store) { kv.second = std::move(v_store); changed = true; }
                        found = true;
                        break;
                    }
                }
            }
            if (!found) {
                if (k.size() > (size_t)kMaxStorageSpace || v.size() > (size_t)kMaxStorageSpace - k.size() ||
                    used > (size_t)kMaxStorageSpace - k.size() - v.size())
                    return E_OUTOFMEMORY;
                if (it != m.end()) {
                    if (!tt::try_vec_grow(it->second.entries, it->second.entries.size() + 1))
                        return E_OUTOFMEMORY;
                    it->second.entries.emplace_back(std::move(k_store), std::move(v_store));
                } else {
                    std::remove_reference_t<decltype(m.begin()->second)> fresh;
                    if (!tt::try_vec_grow(fresh.entries, fresh.entries.size() + 1) || !tt::try_hash_insert_probe(m))
                        return E_OUTOFMEMORY;
                    fresh.entries.emplace_back(std::move(k_store), std::move(v_store));
                    m.emplace(std::move(orig_key), std::move(fresh));
                }
                changed = true;
            }
        }
        if (changed && doc_token_) {
            tt_mshtml_window_post_storage(doc_token_, is_local_, true, k, had_old, old_val, true, v,
                                          doc_url_, static_cast<IDispatch *>(this));
        }
        return S_OK;
    }

    HRESULT WINAPI removeItem(BSTR bstrKey) override
    {
        std::u16string k;
        if (!read_bstr_safe(bstrKey, k)) return E_INVALIDARG;
        bool removed = false;
        std::u16string old_val;
        {
            tt::SysvScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it != m.end()) {
                auto &vec = it->second.entries;
                for (size_t i = 0; i < vec.size(); i++) {
                    if (vec[i].first == k) {
                        old_val = vec[i].second;
                        vec.erase(vec.begin() + (long)i);
                        removed = true;
                        break;
                    }
                }
                if (vec.empty()) m.erase(it);
            }
        }
        if (removed && doc_token_) {
            tt_mshtml_window_post_storage(doc_token_, is_local_, true, k, true, old_val, false, u"",
                                          doc_url_, static_cast<IDispatch *>(this));
        }
        return S_OK;
    }

    HRESULT WINAPI clear() override
    {
        bool cleared = false;
        {
            tt::SysvScopedLock l(g_storage_mu);
            auto &m = store_map();
            auto it = m.find(origin_);
            if (it != m.end()) {
                cleared = !it->second.entries.empty();
                m.erase(it);
            }
        }
        if (cleared && doc_token_) {
            tt_mshtml_window_post_storage(doc_token_, is_local_, false, u"", false, u"", false, u"",
                                          doc_url_, static_cast<IDispatch *>(this));
        }
        return S_OK;
    }
};

/* ================================================================== Navigator / Screen / History / Performance / Factories */

struct IOmNavigator_m : IDispatch {
    virtual HRESULT WINAPI get_appCodeName(BSTR *p) = 0;
    virtual HRESULT WINAPI get_appName(BSTR *p) = 0;
    virtual HRESULT WINAPI get_appVersion(BSTR *p) = 0;
    virtual HRESULT WINAPI get_userAgent(BSTR *p) = 0;
    virtual HRESULT WINAPI javaEnabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI taintEnabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI get_mimeTypes(void **p) = 0;
    virtual HRESULT WINAPI get_plugins(void **p) = 0;
    virtual HRESULT WINAPI get_cookieEnabled(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_opsProfile(void **p) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI get_cpuClass(BSTR *p) = 0;
    virtual HRESULT WINAPI get_systemLanguage(BSTR *p) = 0;
    virtual HRESULT WINAPI get_browserLanguage(BSTR *p) = 0;
    virtual HRESULT WINAPI get_userLanguage(BSTR *p) = 0;
    virtual HRESULT WINAPI get_platform(BSTR *p) = 0;
    virtual HRESULT WINAPI get_appMinorVersion(BSTR *p) = 0;
    virtual HRESULT WINAPI get_connectionSpeed(LONG *p) = 0;
    virtual HRESULT WINAPI get_onLine(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI get_userProfile(void **p) = 0;
};

static std::u16string query_locale_lang_str(LCID lcid)
{
    using get_loc_t = int (WINAPI *)(LCID, DWORD, WCHAR *, int);
    auto fn = reinterpret_cast<get_loc_t>(TT_CACHED_BUILTIN("kernel32", "GetLocaleInfoW"));
    if (!fn) return u"en-us";
    WCHAR lang[32]{}, ctry[32]{};
    int nl = fn(lcid, 0x59 /* LOCALE_SISO639LANGNAME */, lang, 32);
    int nc = fn(lcid, 0x5A /* LOCALE_SISO3166CTRYNAME */, ctry, 32);
    if (nl <= 1) return u"en-us";
    std::u16string s(reinterpret_cast<const char16_t *>(lang), (size_t)(nl - 1));
    if (nc > 1) {
        s.push_back(u'-');
        s.append(reinterpret_cast<const char16_t *>(ctry), (size_t)(nc - 1));
    }
    return tt_u16_ascii_lower(s);
}

struct IHTMLPluginsCollection_m : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI refresh(VARIANT_BOOL reload) = 0;
};

struct IHTMLMimeTypesCol_m : IDispatch {
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
};

class HtmlNavigatorObj;

class HtmlPluginsColObj final : public IHTMLPluginsCollection_m {
    LONG refs_ = 1;
    LocDispExSub<HtmlPluginsColObj> dispex_{ this };
public:
    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLPluginsCollection_m)
            return tt::com_publish(ppv, static_cast<IHTMLPluginsCollection_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispCPlugins_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_length(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI refresh(VARIANT_BOOL) override { return S_OK; }
};

class HtmlMimeTypesColObj final : public IHTMLMimeTypesCol_m {
    LONG refs_ = 1;
    LocDispExSub<HtmlMimeTypesColObj> dispex_{ this };
public:
    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLMimeTypesCol_m)
            return tt::com_publish(ppv, static_cast<IHTMLMimeTypesCol_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLMimeTypesCol_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_length(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
};

class HtmlNavigatorObj final : public IOmNavigator_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    HtmlPluginsColObj *plugins_ = nullptr;
    HtmlMimeTypesColObj *mimetypes_ = nullptr;
    LocDispExSub<HtmlNavigatorObj> dispex_{ this };
    ~HtmlNavigatorObj()
    {
        if (plugins_) plugins_->Release();
        if (mimetypes_) mimetypes_->Release();
        pthread_mutex_destroy(&mu_);
    }
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IOmNavigator_m)
            return tt::com_publish(ppv, static_cast<IOmNavigator_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlNavigatorObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLNavigator_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, cNames, sizeof(WCHAR *)) ||
            !tt_probe_write_array(ids, cNames, sizeof(DISPID))) return E_POINTER;
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
        std::u16string nm;
        if (name0 && read_guest_wstr_loc(name0, nm)) {
            DISPID hit = -1;
            if (tt_u16_ascii_ieq(nm, "toString")) hit = 11 /* DISPID_IOMNAVIGATOR_TOSTRING */;
            else if (tt_u16_ascii_ieq(nm, "userAgent")) hit = 4;
            else if (tt_u16_ascii_ieq(nm, "appName")) hit = 2;
            else if (tt_u16_ascii_ieq(nm, "appVersion")) hit = 3;
            else if (tt_u16_ascii_ieq(nm, "appCodeName")) hit = 1;
            if (hit != -1) return loc_poke_u32(&ids[0], (uint32_t)hit) ? S_OK : E_POINTER;
        }
        for (UINT i = 0; i < cNames; i++) {
            if (!loc_poke_u32(&ids[i], (uint32_t)(DISPID)-1)) return E_POINTER;
        }
        return DISP_E_UNKNOWNNAME;
    }
    struct NavToStringFn final : public IDispatchEx_loc {
        LONG refs_ = 1;
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE; GUID giid{};
            if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IDispatchEx_loc)
                return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(this), this);
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **t) override { if (t) tt::com_clear(t); return E_NOTIMPL; }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
        HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
        {
            if (res && !loc_poke_var_empty(res)) return E_POINTER;
            if (id == 0 && (flags & (1 | 2)) && res) {
                BSTR b = nullptr;
                HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
                if (hr >= 0) {
                    VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
                }
                return hr;
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        HRESULT WINAPI GetDispID(BSTR, DWORD, DISPID *p) override { if (p) loc_poke_u32(p, (uint32_t)(DISPID)-1); return DISP_E_UNKNOWNNAME; }
        HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, void *) override
        {
            return Invoke(id, GUID{}, lcid, wFlags, pdp, pvarRes, pei, nullptr);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return S_OK; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p) loc_poke_u32(p, 0u); return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (p) tt::com_clear(p); return DISP_E_MEMBERNOTFOUND; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (p) loc_poke_u32(p, (uint32_t)(DISPID)-1); return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (!tt::com_clear(p)) return E_POINTER; return E_NOTIMPL; }
    };
    [[gnu::noinline]] HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 11) {
            if ((flags & 1 /* DISPATCH_METHOD */) && res) {
                BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
                if (hr >= 0) {
                    VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
                }
                return hr;
            }
            if ((flags & 2 /* DISPATCH_PROPERTYGET */) && res) {
                auto *fn = new (std::nothrow) NavToStringFn();
                if (!fn) return E_OUTOFMEMORY;
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_DISPATCH; rv.pdispVal = fn;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { fn->Release(); return E_POINTER; }
                return S_OK;
            }
        }
        if ((flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = DISP_E_MEMBERNOTFOUND;
            if (id == 0) hr = mshtml_alloc_bstr(u"[object]", &b);
            else if (id == 1) hr = get_appCodeName(&b);
            else if (id == 2) hr = get_appName(&b);
            else if (id == 3) hr = get_appVersion(&b);
            else if (id == 4) hr = get_userAgent(&b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (b) tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_appCodeName(BSTR *p) override { return mshtml_alloc_bstr(u"Mozilla", p); }
    HRESULT WINAPI get_appName(BSTR *p) override { return mshtml_alloc_bstr(u"Microsoft Internet Explorer", p); }
    HRESULT WINAPI get_appVersion(BSTR *p) override { return mshtml_alloc_bstr(u"4.0 (compatible; MSIE 7.0; Windows NT 10.0; Trident/7.0)", p); }
    HRESULT WINAPI get_userAgent(BSTR *p) override
    {
        using oua_t = HRESULT (WINAPI *)(DWORD, char *, DWORD *);
        auto fn = reinterpret_cast<oua_t>(TT_CACHED_BUILTIN("urlmon", "ObtainUserAgentString"));
        char buf[512]{};
        DWORD sz = sizeof(buf);
        if (fn && fn(0, buf, &sz) >= 0 && sz > 0) {
            buf[sizeof(buf) - 1] = 0;
            return mshtml_alloc_bstr(tt_ascii_to_u16(buf), p);
        }
        return mshtml_alloc_bstr(u"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Trident/7.0)", p);
    }
    HRESULT WINAPI javaEnabled(VARIANT_BOOL *enabled) override { return loc_poke_u16(enabled, (uint16_t)VARIANT_FALSE) ? S_OK : E_POINTER; }
    HRESULT WINAPI taintEnabled(VARIANT_BOOL *enabled) override { return loc_poke_u16(enabled, (uint16_t)VARIANT_FALSE) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_mimeTypes(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        HtmlMimeTypesColObj *mt = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            if (!mimetypes_) mimetypes_ = new (std::nothrow) HtmlMimeTypesColObj();
            if (!mimetypes_) return E_OUTOFMEMORY;
            mimetypes_->add_ref();
            mt = mimetypes_;
        }
        return tt::com_publish_owned(p, mt);
    }
    HRESULT WINAPI get_plugins(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        HtmlPluginsColObj *pl = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            if (!plugins_) plugins_ = new (std::nothrow) HtmlPluginsColObj();
            if (!plugins_) return E_OUTOFMEMORY;
            plugins_->add_ref();
            pl = plugins_;
        }
        return tt::com_publish_owned(p, pl);
    }
    HRESULT WINAPI get_cookieEnabled(VARIANT_BOOL *p) override { return loc_poke_u16(p, (uint16_t)VARIANT_TRUE) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_opsProfile(void **p) override { if (!tt::com_clear(p)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI toString(BSTR *String) override
    {
        if (!String) return E_INVALIDARG;
        if (!tt::com_clear(String)) return E_POINTER;
        return mshtml_alloc_bstr(u"[object]", String);
    }
    HRESULT WINAPI get_cpuClass(BSTR *p) override { return mshtml_alloc_bstr(TT_64 ? u"x64" : u"x86", p); }
    HRESULT WINAPI get_systemLanguage(BSTR *p) override { return mshtml_alloc_bstr(query_locale_lang_str(0x0800 /* LOCALE_SYSTEM_DEFAULT */), p); }
    HRESULT WINAPI get_browserLanguage(BSTR *p) override
    {
        using uil_t = WORD (WINAPI *)();
        auto fn = reinterpret_cast<uil_t>(TT_CACHED_BUILTIN("kernel32", "GetUserDefaultUILanguage"));
        LCID lcid = fn ? (LCID)fn() : (LCID)0x0400;
        return mshtml_alloc_bstr(query_locale_lang_str(lcid), p);
    }
    HRESULT WINAPI get_userLanguage(BSTR *p) override { return mshtml_alloc_bstr(query_locale_lang_str(0x0400 /* LOCALE_USER_DEFAULT */), p); }
    HRESULT WINAPI get_platform(BSTR *p) override { return mshtml_alloc_bstr(TT_64 ? u"Win64" : u"Win32", p); }
    HRESULT WINAPI get_appMinorVersion(BSTR *p) override { return mshtml_alloc_bstr(u"0", p); }
    HRESULT WINAPI get_connectionSpeed(LONG *p) override { if (!loc_poke_u32(p, 0u)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI get_onLine(VARIANT_BOOL *p) override { return loc_poke_u16(p, (uint16_t)VARIANT_TRUE) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_userProfile(void **p) override { if (!tt::com_clear(p)) return E_POINTER; return E_NOTIMPL; }
};

struct IHTMLScreen_m : IDispatch {
    virtual HRESULT WINAPI get_colorDepth(LONG *p) = 0;
    virtual HRESULT WINAPI put_bufferDepth(LONG v) = 0;
    virtual HRESULT WINAPI get_bufferDepth(LONG *p) = 0;
    virtual HRESULT WINAPI get_width(LONG *p) = 0;
    virtual HRESULT WINAPI get_height(LONG *p) = 0;
    virtual HRESULT WINAPI put_updateInterval(LONG v) = 0;
    virtual HRESULT WINAPI get_updateInterval(LONG *p) = 0;
    virtual HRESULT WINAPI get_availHeight(LONG *p) = 0;
    virtual HRESULT WINAPI get_availWidth(LONG *p) = 0;
    virtual HRESULT WINAPI get_fontSmoothingEnabled(VARIANT_BOOL *p) = 0;
};

class HtmlScreenObj final : public IHTMLScreen_m {
    LONG refs_ = 1;
    LONG buf_depth_ = 0;
    LONG upd_interval_ = 0;
    LocDispExSub<HtmlScreenObj> dispex_{ this };

    static LONG query_devcaps(int idx, LONG fallback)
    {
        using cica_t = HDC (WINAPI *)(const char *, const char *, const char *, const void *);
        using gdc_t = int (WINAPI *)(HDC, int);
        using ddc_t = BOOL (WINAPI *)(HDC);
        auto cica = reinterpret_cast<cica_t>(TT_CACHED_BUILTIN("gdi32", "CreateICA"));
        auto gdc = reinterpret_cast<gdc_t>(TT_CACHED_BUILTIN("gdi32", "GetDeviceCaps"));
        auto ddc = reinterpret_cast<ddc_t>(TT_CACHED_BUILTIN("gdi32", "DeleteDC"));
        if (!cica || !gdc || !ddc) return fallback;
        HDC hdc = cica("DISPLAY", nullptr, nullptr, nullptr);
        if (!hdc) return fallback;
        LONG v = (LONG)gdc(hdc, idx);
        ddc(hdc);
        return v;
    }
    struct Rect_m { LONG left, top, right, bottom; };
    static Rect_m query_workarea()
    {
        Rect_m rc{ 0, 0, 1920, 1040 };
        using spi_t = BOOL (WINAPI *)(UINT, UINT, void *, UINT);
        auto spi = reinterpret_cast<spi_t>(TT_CACHED_BUILTIN("user32", "SystemParametersInfoW"));
        if (spi) spi(0x0030 /* SPI_GETWORKAREA */, 0, &rc, 0);
        return rc;
    }

public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLScreen_m)
            return tt::com_publish(ppv, static_cast<IHTMLScreen_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLScreen_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_colorDepth(LONG *p) override { return loc_poke_u32(p, (uint32_t)query_devcaps(12 /* BITSPIXEL */, 32)) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_bufferDepth(LONG v) override { buf_depth_ = v; return S_OK; }
    HRESULT WINAPI get_bufferDepth(LONG *p) override { return loc_poke_u32(p, (uint32_t)buf_depth_) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_width(LONG *p) override { return loc_poke_u32(p, (uint32_t)query_devcaps(8 /* HORZRES */, 1920)) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_height(LONG *p) override { return loc_poke_u32(p, (uint32_t)query_devcaps(10 /* VERTRES */, 1080)) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_updateInterval(LONG v) override { upd_interval_ = v; return S_OK; }
    HRESULT WINAPI get_updateInterval(LONG *p) override { return loc_poke_u32(p, (uint32_t)upd_interval_) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_availHeight(LONG *p) override { Rect_m rc = query_workarea(); return loc_poke_u32(p, (uint32_t)(rc.bottom - rc.top)) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_availWidth(LONG *p) override { Rect_m rc = query_workarea(); return loc_poke_u32(p, (uint32_t)(rc.right - rc.left)) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_fontSmoothingEnabled(VARIANT_BOOL *p) override { return loc_poke_u16(p, (uint16_t)VARIANT_TRUE) ? S_OK : E_POINTER; }
};

struct IOmHistory_m : IDispatch {
    virtual HRESULT WINAPI get_length(short *p) = 0;
    virtual HRESULT WINAPI back(VARIANT *pvargdistance) = 0;
    virtual HRESULT WINAPI forward(VARIANT *pvargdistance) = 0;
    virtual HRESULT WINAPI go(VARIANT *pvargdistance) = 0;
};

class HtmlHistoryObj final : public IOmHistory_m {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_ = nullptr;
    LocDispExSub<HtmlHistoryObj> dispex_{ this };
    ~HtmlHistoryObj() { if (host_) host_->host_release(); }
    HRESULT navigate_delta(int64_t delta)
    {
        if (!host_) return S_OK;
        std::u16string target;
        {
            tt::SysvScopedLock l(g_hist_mu);
            auto it = g_host_hist.find(host_);
            if (it == g_host_hist.end() || it->second.urls.empty()) return S_OK;
            auto &st = it->second;
            int64_t nidx = (int64_t)st.idx + delta;
            if (nidx < 0 || nidx >= (int64_t)st.urls.size()) return S_OK;
            st.idx = (int)nidx;
            target = st.urls[(size_t)nidx];
        }
        if (!target.empty()) {
            host_->host_set_url(target);
            host_->host_post_nav_ready(false, false);
        }
        return S_OK;
    }
public:
    explicit HtmlHistoryObj(IMshtmlDocumentHost *host = nullptr) : host_(host)
    {
        if (host_) host_->host_addref();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IOmHistory_m)
            return tt::com_publish(ppv, static_cast<IOmHistory_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_RELAXED); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlHistoryObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLHistory_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_length(short *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(short))) return E_POINTER;
        short n = 0;
        if (host_) {
            tt::ScopedLock l(g_hist_mu);
            auto it = g_host_hist.find(host_);
            if (it != g_host_hist.end()) n = (short)std::min<size_t>(it->second.urls.size(), 32767u);
        }
        return loc_poke_u16(p, (uint16_t)n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI back(VARIANT *) override { return navigate_delta(-1); }
    HRESULT WINAPI forward(VARIANT *) override { return navigate_delta(1); }
    HRESULT WINAPI go(VARIANT *v) override
    {
        if (!v) return S_OK;
        if (!tt_mem_readable(v, sizeof(VARIANT))) return E_INVALIDARG;
        VARIANT uv{};
        if (!mshtml_unwrap_byref(*v, &uv)) return E_INVALIDARG;
        if (uv.vt == VT_EMPTY || uv.vt == VT_ERROR || uv.vt == VT_NULL) return S_OK;
        if (uv.vt == VT_I4 || uv.vt == VT_INT) return navigate_delta((int64_t)uv.lVal);
        if (uv.vt == VT_I2) return navigate_delta((int64_t)uv.iVal);
        if (uv.vt == VT_R8) {
            if (!std::isfinite(uv.dblVal) || uv.dblVal < -2147483648.0 || uv.dblVal > 2147483647.0)
                return S_OK;
            return navigate_delta((int64_t)uv.dblVal);
        }
        if (uv.vt == VT_BSTR && uv.bstrVal && host_) {
            std::u16string needle;
            if (!read_bstr_safe(uv.bstrVal, needle)) return E_INVALIDARG;
            std::u16string target;
            {
                tt::SysvScopedLock l(g_hist_mu);
                auto it = g_host_hist.find(host_);
                if (it != g_host_hist.end()) {
                    for (size_t i = 0; i < it->second.urls.size(); i++) {
                        if (it->second.urls[i].find(needle) != std::u16string::npos) {
                            it->second.idx = (int)i;
                            target = it->second.urls[i];
                            break;
                        }
                    }
                }
            }
            if (!target.empty()) {
                host_->host_set_url(target);
                host_->host_post_nav_ready(false, false);
            }
        }
        return S_OK;
    }
};

struct IHTMLDataTransfer_m : IDispatch {
    virtual HRESULT WINAPI setData(BSTR format, VARIANT *data, VARIANT_BOOL *pret) = 0;
    virtual HRESULT WINAPI getData(BSTR format, VARIANT *pvarRet) = 0;
    virtual HRESULT WINAPI clearData(BSTR format, VARIANT_BOOL *pret) = 0;
    virtual HRESULT WINAPI put_dropEffect(BSTR v) = 0;
    virtual HRESULT WINAPI get_dropEffect(BSTR *p) = 0;
    virtual HRESULT WINAPI put_effectAllowed(BSTR v) = 0;
    virtual HRESULT WINAPI get_effectAllowed(BSTR *p) = 0;
};

struct U16Box {
    std::u16string *s = nullptr;
    tt::UnwindUndo u_;
    static void drop(void *p) { if (p) delete static_cast<std::u16string *>(p); }
    __attribute__((always_inline)) U16Box() : u_(nullptr, drop)
    {
        s = new (std::nothrow) std::u16string;
        if (s) u_.held(s);
    }
    __attribute__((always_inline)) ~U16Box() { u_.end(); delete s; }
    U16Box(const U16Box &) = delete;
    U16Box &operator=(const U16Box &) = delete;
};

class HtmlDataTransferObj final : public IHTMLDataTransfer_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool clipboard_backed_ = false;
    std::u16string drop_effect_ = u"none";
    std::u16string effect_allowed_ = u"uninitialized";
    std::unordered_map<std::u16string, std::u16string> store_;
    LocDispExSub<HtmlDataTransferObj> dispex_{ this };
    static std::u16string norm_fmt(const std::u16string &f)
    {
        std::u16string lo = tt_u16_ascii_lower(f);
        if (lo == u"text/plain" || lo == u"text") return u"text";
        if (lo == u"text/uri-list" || lo == u"url") return u"url";
        return lo;
    }
    ~HtmlDataTransferObj() { pthread_mutex_destroy(&mu_); }
public:
    explicit HtmlDataTransferObj(bool cb) : clipboard_backed_(cb) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        static constexpr GUID kIID_DT = { 0x3050F4B3, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == kIID_DT)
            return tt::com_publish(ppv, static_cast<IHTMLDataTransfer_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlDataTransferObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI TT_NOSP GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetTypeInfo(UINT, LCID, ::ITypeInfo **t) override { if (t) tt::com_clear(t); return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI TT_NOSP Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI setData(BSTR format, VARIANT *data, VARIANT_BOOL *pret) override
    {
        tt::SelfPin<HtmlDataTransferObj> self_pin(this);
        if (pret) {
            VARIANT_BOOL vf = VARIANT_FALSE;
            if (!tt_probe_poke_copy(pret, &vf, sizeof vf)) return E_POINTER;
        }
        U16Box fmt_box;
        if (!fmt_box.s) return E_OUTOFMEMORY;
        if (!read_bstr_safe(format, *fmt_box.s) || fmt_box.s->empty()) return E_INVALIDARG;
        VARIANT dv{};
        if (!data || !tt_probe_peek_copy(&dv, data, sizeof dv)) return E_INVALIDARG;
        VARIANT uv{};
        if (!mshtml_unwrap_byref(dv, &uv)) return E_INVALIDARG;
        U16Box val_box;
        if (!val_box.s) return E_OUTOFMEMORY;
        if (uv.vt == VT_BSTR && uv.bstrVal) {
            if (!read_bstr_safe(uv.bstrVal, *val_box.s)) return E_INVALIDARG;
        } else if (uv.vt != VT_EMPTY && uv.vt != VT_NULL) {
            VARIANT bv{}; tt_VariantInit(&bv);
            using fn_vct = HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE);
            auto vct = (fn_vct)TT_CACHED_BUILTIN("oleaut32", "VariantChangeType");
            if (!vct || vct(&bv, &uv, 0, VT_BSTR) < 0) { tt_VariantClear(&bv); return E_INVALIDARG; }
            if (bv.bstrVal) read_bstr_safe(bv.bstrVal, *val_box.s);
            tt_VariantClear(&bv);
        }
        std::u16string key = norm_fmt(*fmt_box.s);
        if (clipboard_backed_ && (key == u"text" || key == u"url")) {
            auto open_cb = (BOOL (WINAPI *)(HWND))TT_CACHED_BUILTIN("user32", "OpenClipboard");
            auto empty_cb = (BOOL (WINAPI *)(void))TT_CACHED_BUILTIN("user32", "EmptyClipboard");
            auto set_cb = (HANDLE (WINAPI *)(UINT, HANDLE))TT_CACHED_BUILTIN("user32", "SetClipboardData");
            auto close_cb = (BOOL (WINAPI *)(void))TT_CACHED_BUILTIN("user32", "CloseClipboard");
            auto galloc = (HANDLE (WINAPI *)(UINT, SIZE_T))TT_CACHED_BUILTIN("kernel32", "GlobalAlloc");
            auto glock = (void *(WINAPI *)(HANDLE))TT_CACHED_BUILTIN("kernel32", "GlobalLock");
            auto gunlock = (BOOL (WINAPI *)(HANDLE))TT_CACHED_BUILTIN("kernel32", "GlobalUnlock");
            auto gfree = (HANDLE (WINAPI *)(HANDLE))TT_CACHED_BUILTIN("kernel32", "GlobalFree");
            if (open_cb && empty_cb && set_cb && close_cb && galloc && glock && gunlock) {
                if (open_cb(nullptr)) {
                    empty_cb();
                    size_t bytes = (val_box.s->size() + 1) * sizeof(WCHAR);
                    HANDLE hg = galloc(0x0002u /* GMEM_MOVEABLE */, bytes);
                    if (hg) {
                        void *p = glock(hg);
                        if (p) {
                            memcpy(p, val_box.s->c_str(), bytes);
                            gunlock(hg);
                            if (!set_cb(13u /* CF_UNICODETEXT */, hg) && gfree) gfree(hg);
                        } else if (gfree) {
                            gfree(hg);
                        }
                    }
                    close_cb();
                }
            }
        }
        {
            tt::SysvScopedLock l(mu_);
            auto it = store_.find(key);
            if (it != store_.end()) {
                it->second = std::move(*val_box.s);
            } else {
                if (!tt::try_hash_insert_probe(store_))
                    return E_OUTOFMEMORY;
                store_.emplace(std::move(key), std::move(*val_box.s));
            }
        }
        if (pret) {
            VARIANT_BOOL vt = VARIANT_TRUE;
            if (!tt_probe_poke_copy(pret, &vt, sizeof vt)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI getData(BSTR format, VARIANT *pvarRet) override
    {
        VARIANT z{}; tt_VariantInit(&z);
        if (!pvarRet || !tt_probe_poke_copy(pvarRet, &z, sizeof z)) return E_POINTER;
        std::u16string fmt;
        if (!read_bstr_safe(format, fmt) || fmt.empty()) return E_INVALIDARG;
        std::u16string key = norm_fmt(fmt);
        if (clipboard_backed_ && (key == u"text" || key == u"url")) {
            auto open_cb = (BOOL (WINAPI *)(HWND))TT_CACHED_BUILTIN("user32", "OpenClipboard");
            auto get_cb = (HANDLE (WINAPI *)(UINT))TT_CACHED_BUILTIN("user32", "GetClipboardData");
            auto close_cb = (BOOL (WINAPI *)(void))TT_CACHED_BUILTIN("user32", "CloseClipboard");
            auto glock = (void *(WINAPI *)(HANDLE))TT_CACHED_BUILTIN("kernel32", "GlobalLock");
            auto gsize = (SIZE_T (WINAPI *)(HANDLE))TT_CACHED_BUILTIN("kernel32", "GlobalSize");
            auto gunlock = (BOOL (WINAPI *)(HANDLE))TT_CACHED_BUILTIN("kernel32", "GlobalUnlock");
            if (open_cb && get_cb && close_cb && glock && gsize && gunlock && open_cb(nullptr)) {
                HANDLE h = get_cb(13u /* CF_UNICODETEXT */);
                std::u16string out;
                bool found = false;
                if (h) {
                    SIZE_T sz = gsize(h);
                    const WCHAR *ptr = (const WCHAR *)glock(h);
                    if (ptr && sz >= sizeof(WCHAR)) {
                        size_t maxw = sz / sizeof(WCHAR);
                        size_t len = 0;
                        while (len < maxw && ptr[len] != 0) len++;
                        if (tt::try_str_reserve(out, len)) {
                            out.assign(reinterpret_cast<const char16_t *>(ptr), len);
                            found = true;
                        }
                    }
                    if (ptr) gunlock(h);
                }
                close_cb();
                if (found) {
                    BSTR b = tt_alloc_bstr(out);
                    if (!b) return E_OUTOFMEMORY;
                    VARIANT rv{}; tt_VariantInit(&rv);
                    rv.vt = VT_BSTR;
                    rv.bstrVal = b;
                    if (!tt_probe_poke_copy(pvarRet, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
                    return S_OK;
                }
                VARIANT rv{}; tt_VariantInit(&rv);
                rv.vt = VT_NULL;
                return tt_probe_poke_copy(pvarRet, &rv, sizeof rv) ? S_OK : E_POINTER;
            }
        }
        std::u16string val;
        bool found = false;
        {
            tt::SysvScopedLock l(mu_);
            auto it = store_.find(key);
            if (it != store_.end()) {
                if (!tt::try_str_reserve(val, it->second.size())) return E_OUTOFMEMORY;
                val = it->second;
                found = true;
            }
        }
        if (!found) {
            VARIANT rv{}; tt_VariantInit(&rv);
            rv.vt = VT_NULL;
            return tt_probe_poke_copy(pvarRet, &rv, sizeof rv) ? S_OK : E_POINTER;
        }
        BSTR b = tt_alloc_bstr(val);
        if (!b) return E_OUTOFMEMORY;
        VARIANT rv{}; tt_VariantInit(&rv);
        rv.vt = VT_BSTR;
        rv.bstrVal = b;
        if (!tt_probe_poke_copy(pvarRet, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI clearData(BSTR format, VARIANT_BOOL *pret) override
    {
        if (pret) {
            VARIANT_BOOL vf = VARIANT_FALSE;
            if (!tt_probe_poke_copy(pret, &vf, sizeof vf)) return E_POINTER;
        }
        std::u16string fmt;
        if (format && !read_bstr_safe(format, fmt)) return E_INVALIDARG;
        std::u16string key = fmt.empty() ? std::u16string() : norm_fmt(fmt);
        if (clipboard_backed_ && (key.empty() || key == u"text" || key == u"url")) {
            auto open_cb = (BOOL (WINAPI *)(HWND))TT_CACHED_BUILTIN("user32", "OpenClipboard");
            auto empty_cb = (BOOL (WINAPI *)(void))TT_CACHED_BUILTIN("user32", "EmptyClipboard");
            auto close_cb = (BOOL (WINAPI *)(void))TT_CACHED_BUILTIN("user32", "CloseClipboard");
            if (open_cb && empty_cb && close_cb && open_cb(nullptr)) {
                empty_cb();
                close_cb();
            }
        }
        {
            tt::SysvScopedLock l(mu_);
            if (key.empty()) store_.clear();
            else store_.erase(key);
        }
        if (pret) {
            VARIANT_BOOL vt = VARIANT_TRUE;
            if (!tt_probe_poke_copy(pret, &vt, sizeof vt)) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI put_dropEffect(BSTR v) override { std::u16string s; if (v && !read_bstr_safe(v, s)) return E_INVALIDARG; tt::SysvScopedLock l(mu_); drop_effect_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_dropEffect(BSTR *p) override
    {
        std::u16string s;
        { tt::SysvScopedLock l(mu_); if (!tt::try_str_reserve(s, drop_effect_.size())) return E_OUTOFMEMORY; s = drop_effect_; }
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI put_effectAllowed(BSTR v) override { std::u16string s; if (v && !read_bstr_safe(v, s)) return E_INVALIDARG; tt::SysvScopedLock l(mu_); effect_allowed_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_effectAllowed(BSTR *p) override
    {
        std::u16string s;
        { tt::SysvScopedLock l(mu_); if (!tt::try_str_reserve(s, effect_allowed_.size())) return E_OUTOFMEMORY; s = effect_allowed_; }
        return mshtml_alloc_bstr(s, p);
    }
};

HRESULT tt_mshtml_create_data_transfer(bool clipboard_backed, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    auto *dt = new (std::nothrow) HtmlDataTransferObj(clipboard_backed);
    return tt::com_publish_owned(ppv, static_cast<IHTMLDataTransfer_m *>(dt), dt);
}

struct IHTMLPerformanceNavigation_m : IDispatch {
    virtual HRESULT WINAPI get_type(ULONG *p) = 0;
    virtual HRESULT WINAPI get_redirectCount(ULONG *p) = 0;
    virtual HRESULT WINAPI toString(BSTR *string) = 0;
    virtual HRESULT WINAPI toJSON(VARIANT *pVar) = 0;
};

struct IHTMLPerformanceTiming_m : IDispatch {
    virtual HRESULT WINAPI get_navigationStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_unloadEventStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_unloadEventEnd(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_redirectStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_redirectEnd(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_fetchStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_domainLookupStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_domainLookupEnd(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_connectStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_connectEnd(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_requestStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_responseStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_responseEnd(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_domLoading(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_domInteractive(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_domContentLoadedEventStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_domContentLoadedEventEnd(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_domComplete(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_loadEventStart(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_loadEventEnd(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI get_msFirstPaint(ULONGLONG *p) = 0;
    virtual HRESULT WINAPI toString(BSTR *string) = 0;
    virtual HRESULT WINAPI toJSON(VARIANT *pVar) = 0;
};

struct IHTMLPerformance_m : IDispatch {
    virtual HRESULT WINAPI get_navigation(IHTMLPerformanceNavigation_m **p) = 0;
    virtual HRESULT WINAPI get_timing(IHTMLPerformanceTiming_m **p) = 0;
    virtual HRESULT WINAPI toString(BSTR *string) = 0;
    virtual HRESULT WINAPI toJSON(VARIANT *pVar) = 0;
};

static ULONGLONG current_epoch_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return (ULONGLONG)ts.tv_sec * 1000ull + (ULONGLONG)(ts.tv_nsec / 1000000l);
}

class HtmlPerformanceNavObj final : public IHTMLPerformanceNavigation_m {
    LONG refs_ = 1;
    LocDispExSub<HtmlPerformanceNavObj> dispex_{ this };
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLPerformanceNav_m)
            return tt::com_publish(ppv, static_cast<IHTMLPerformanceNavigation_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) tt_com_delete_ms(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLPerformanceNav_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, cNames, sizeof(WCHAR *)) || !tt_probe_write_array(ids, cNames, sizeof(DISPID))) return E_POINTER;
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
        std::u16string nm;
        if (!read_guest_wstr_loc(name0, nm)) { return loc_poke_u32(&ids[0], (uint32_t)(DISPID)-1) ? DISP_E_UNKNOWNNAME : E_POINTER; }
        DISPID hit = -1;
        if (tt_u16_ascii_ieq(nm, "type"))               hit = 1;
        else if (tt_u16_ascii_ieq(nm, "redirectCount")) hit = 2;
        else if (tt_u16_ascii_ieq(nm, "toString"))      hit = 3;
        else if (tt_u16_ascii_ieq(nm, "toJSON"))        hit = 4;
        if (!loc_poke_u32(&ids[0], (uint32_t)hit)) return E_POINTER;
        return hit != -1 ? S_OK : DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object PerformanceNavigation]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        if ((id == 1 || id == 2) && (flags & 2) && res) {
            VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_UI4; rv.ulVal = 0;
            return tt_probe_poke_copy(res, &rv, sizeof rv) ? S_OK : E_POINTER;
        }
        if (id == 3 && res) {
            BSTR b = nullptr; HRESULT hr = toString(&b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (b) tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        if (id == 4 && res) return toJSON(res);
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_type(ULONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_redirectCount(ULONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI toString(BSTR *s) override { return mshtml_alloc_bstr(u"[object PerformanceNavigation]", s); }
    HRESULT WINAPI toJSON(VARIANT *pVar) override
    {
        if (!loc_poke_var_empty(pVar)) return E_POINTER;
        return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
    }
};

class HtmlPerformanceTimingObj final : public IHTMLPerformanceTiming_m {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;
    ULONGLONG start_ms_;
    LocDispExSub<HtmlPerformanceTimingObj> dispex_{ this };
    ~HtmlPerformanceTimingObj() { if (host_) host_->host_release(); }

    bool is_interactive() const
    {
        std::u16string rs = host_ ? host_->host_get_ready_state() : std::u16string();
        return tt_u16_ascii_ieq(rs, "interactive") || tt_u16_ascii_ieq(rs, "complete");
    }
    bool is_complete() const
    {
        std::u16string rs = host_ ? host_->host_get_ready_state() : std::u16string();
        return tt_u16_ascii_ieq(rs, "complete");
    }
public:
    explicit HtmlPerformanceTimingObj(IMshtmlDocumentHost *host) : host_(host), start_ms_(current_epoch_ms())
    {
        if (host_) host_->host_addref();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLPerformanceTiming_m)
            return tt::com_publish(ppv, static_cast<IHTMLPerformanceTiming_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlPerformanceTimingObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLPerformanceTiming_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, cNames, sizeof(WCHAR *)) || !tt_probe_write_array(ids, cNames, sizeof(DISPID))) return E_POINTER;
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
        std::u16string nm;
        if (!read_guest_wstr_loc(name0, nm)) return loc_poke_u32(&ids[0], (uint32_t)(DISPID)-1) ? DISP_E_UNKNOWNNAME : E_POINTER;
        struct E { const char *k; DISPID id; };
        static const E kMap[] = {
            { "navigationStart", 1 }, { "fetchStart", 2 }, { "domLoading", 3 },
            { "domInteractive", 4 }, { "domContentLoadedEventStart", 5 }, { "domContentLoadedEventEnd", 6 },
            { "domComplete", 7 }, { "loadEventStart", 8 }, { "loadEventEnd", 9 },
            { "msFirstPaint", 10 }, { "responseStart", 11 }, { "responseEnd", 12 },
            { "toString", 20 }, { "toJSON", 21 }
        };
        for (const auto &e : kMap) {
            if (tt_u16_ascii_ieq(nm, e.k)) return loc_poke_u32(&ids[0], (uint32_t)e.id) ? S_OK : E_POINTER;
        }
        return loc_poke_u32(&ids[0], (uint32_t)(DISPID)-1) ? DISP_E_UNKNOWNNAME : E_POINTER;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object PerformanceTiming]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        if ((flags & 2) && id >= 1 && id <= 12 && res) {
            ULONGLONG v = 0;
            switch (id) {
            case 1: get_navigationStart(&v); break;
            case 2: get_fetchStart(&v); break;
            case 3: get_domLoading(&v); break;
            case 4: get_domInteractive(&v); break;
            case 5: get_domContentLoadedEventStart(&v); break;
            case 6: get_domContentLoadedEventEnd(&v); break;
            case 7: get_domComplete(&v); break;
            case 8: get_loadEventStart(&v); break;
            case 9: get_loadEventEnd(&v); break;
            case 10: get_msFirstPaint(&v); break;
            case 11: get_responseStart(&v); break;
            case 12: get_responseEnd(&v); break;
            default: break;
            }
            VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_UI8; rv.ullVal = v;
            return tt_probe_poke_copy(res, &rv, sizeof rv) ? S_OK : E_POINTER;
        }
        if (id == 20 && res) {
            BSTR b = nullptr; HRESULT hr = toString(&b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (b) tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        if (id == 21 && res) return toJSON(res);
        return DISP_E_MEMBERNOTFOUND;
    }
    #define PT_RET(val) { return loc_poke_u64(p, (uint64_t)(val)) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_navigationStart(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_unloadEventStart(ULONGLONG *p) override PT_RET(0)
    HRESULT WINAPI get_unloadEventEnd(ULONGLONG *p) override PT_RET(0)
    HRESULT WINAPI get_redirectStart(ULONGLONG *p) override PT_RET(0)
    HRESULT WINAPI get_redirectEnd(ULONGLONG *p) override PT_RET(0)
    HRESULT WINAPI get_fetchStart(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_domainLookupStart(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_domainLookupEnd(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_connectStart(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_connectEnd(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_requestStart(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_responseStart(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_responseEnd(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_domLoading(ULONGLONG *p) override PT_RET(start_ms_)
    HRESULT WINAPI get_domInteractive(ULONGLONG *p) override PT_RET(is_interactive() ? start_ms_ : 0ull)
    HRESULT WINAPI get_domContentLoadedEventStart(ULONGLONG *p) override PT_RET(is_interactive() ? start_ms_ : 0ull)
    HRESULT WINAPI get_domContentLoadedEventEnd(ULONGLONG *p) override PT_RET(is_interactive() ? start_ms_ : 0ull)
    HRESULT WINAPI get_domComplete(ULONGLONG *p) override PT_RET(is_complete() ? start_ms_ : 0ull)
    HRESULT WINAPI get_loadEventStart(ULONGLONG *p) override PT_RET(is_complete() ? start_ms_ : 0ull)
    HRESULT WINAPI get_loadEventEnd(ULONGLONG *p) override PT_RET(is_complete() ? start_ms_ : 0ull)
    HRESULT WINAPI get_msFirstPaint(ULONGLONG *p) override PT_RET(is_complete() ? start_ms_ : 0ull)
    #undef PT_RET
    HRESULT WINAPI toString(BSTR *s) override { return mshtml_alloc_bstr(u"[object PerformanceTiming]", s); }
    HRESULT WINAPI toJSON(VARIANT *pVar) override
    {
        if (!loc_poke_var_empty(pVar)) return E_POINTER;
        return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
    }
};

class HtmlPerformanceObj final : public IHTMLPerformance_m {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;
    HtmlPerformanceNavObj *nav_ = nullptr;
    HtmlPerformanceTimingObj *timing_ = nullptr;
    LocDispExSub<HtmlPerformanceObj> dispex_{ this };
    ~HtmlPerformanceObj()
    {
        if (nav_) nav_->Release();
        if (timing_) timing_->Release();
        if (host_) host_->host_release();
    }
public:
    explicit HtmlPerformanceObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
        nav_ = new (std::nothrow) HtmlPerformanceNavObj();
        timing_ = new (std::nothrow) HtmlPerformanceTimingObj(host_);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLPerformance_m)
            return tt::com_publish(ppv, static_cast<IHTMLPerformance_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlPerformanceObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLPerformance_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, cNames, sizeof(WCHAR *)) || !tt_probe_write_array(ids, cNames, sizeof(DISPID))) return E_POINTER;
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
        std::u16string nm;
        if (!read_guest_wstr_loc(name0, nm)) return loc_poke_u32(&ids[0], (uint32_t)(DISPID)-1) ? DISP_E_UNKNOWNNAME : E_POINTER;
        DISPID hit = -1;
        if (tt_u16_ascii_ieq(nm, "navigation"))    hit = 1;
        else if (tt_u16_ascii_ieq(nm, "timing"))   hit = 2;
        else if (tt_u16_ascii_ieq(nm, "toString")) hit = 3;
        else if (tt_u16_ascii_ieq(nm, "toJSON"))   hit = 4;
        if (!loc_poke_u32(&ids[0], (uint32_t)hit)) return E_POINTER;
        return hit != -1 ? S_OK : DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object Performance]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        if (id == 1 && (flags & 2) && res) {
            IHTMLPerformanceNavigation_m *n = nullptr;
            HRESULT hr = get_navigation(&n);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_DISPATCH; rv.pdispVal = n;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (n) n->Release(); return E_POINTER; }
            }
            return hr;
        }
        if (id == 2 && (flags & 2) && res) {
            IHTMLPerformanceTiming_m *t = nullptr;
            HRESULT hr = get_timing(&t);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_DISPATCH; rv.pdispVal = t;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (t) t->Release(); return E_POINTER; }
            }
            return hr;
        }
        if (id == 3 && res) {
            BSTR b = nullptr; HRESULT hr = toString(&b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (b) tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        if (id == 4 && res) return toJSON(res);
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI get_navigation(IHTMLPerformanceNavigation_m **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        if (!nav_) return E_OUTOFMEMORY;
        return tt::com_publish(p, nav_);
    }
    HRESULT WINAPI get_timing(IHTMLPerformanceTiming_m **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        if (!timing_) return E_OUTOFMEMORY;
        return tt::com_publish(p, timing_);
    }
    HRESULT WINAPI toString(BSTR *s) override { return mshtml_alloc_bstr(u"[object Performance]", s); }
    HRESULT WINAPI toJSON(VARIANT *pVar) override
    {
        if (!loc_poke_var_empty(pVar)) return E_POINTER;
        return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
    }
};

struct IHTMLOptionElement_min : IDispatch {
    virtual HRESULT WINAPI put_selected(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_selected(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_value(BSTR v) = 0;
    virtual HRESULT WINAPI get_value(BSTR *p) = 0;
    virtual HRESULT WINAPI put_defaultSelected(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_defaultSelected(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_index(LONG v) = 0;
    virtual HRESULT WINAPI get_index(LONG *p) = 0;
    virtual HRESULT WINAPI put_text(BSTR v) = 0;
    virtual HRESULT WINAPI get_text(BSTR *p) = 0;
    virtual HRESULT WINAPI get_form(void **p) = 0;
};

struct IHTMLImgElement_min : IDispatch {
    virtual HRESULT WINAPI put_isMap(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_isMap(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_useMap(BSTR v) = 0;
    virtual HRESULT WINAPI get_useMap(BSTR *p) = 0;
    virtual HRESULT WINAPI get_mimeType(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileSize(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileCreatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileModifiedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_fileUpdatedDate(BSTR *p) = 0;
    virtual HRESULT WINAPI get_protocol(BSTR *p) = 0;
    virtual HRESULT WINAPI get_href(BSTR *p) = 0;
    virtual HRESULT WINAPI get_nameProp(BSTR *p) = 0;
    virtual HRESULT WINAPI put_border(VARIANT v) = 0;
    virtual HRESULT WINAPI get_border(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_vspace(LONG v) = 0;
    virtual HRESULT WINAPI get_vspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_hspace(LONG v) = 0;
    virtual HRESULT WINAPI get_hspace(LONG *p) = 0;
    virtual HRESULT WINAPI put_alt(BSTR v) = 0;
    virtual HRESULT WINAPI get_alt(BSTR *p) = 0;
    virtual HRESULT WINAPI put_src(BSTR v) = 0;
    virtual HRESULT WINAPI get_src(BSTR *p) = 0;
    virtual HRESULT WINAPI put_lowsrc(BSTR v) = 0;
    virtual HRESULT WINAPI get_lowsrc(BSTR *p) = 0;
    virtual HRESULT WINAPI put_vrml(BSTR v) = 0;
    virtual HRESULT WINAPI get_vrml(BSTR *p) = 0;
    virtual HRESULT WINAPI put_dynsrc(BSTR v) = 0;
    virtual HRESULT WINAPI get_dynsrc(BSTR *p) = 0;
    virtual HRESULT WINAPI get_readyState(BSTR *p) = 0;
    virtual HRESULT WINAPI get_complete(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI put_loop(VARIANT v) = 0;
    virtual HRESULT WINAPI get_loop(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_align(BSTR v) = 0;
    virtual HRESULT WINAPI get_align(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onabort(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onabort(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;
    virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI put_width(LONG v) = 0;
    virtual HRESULT WINAPI get_width(LONG *p) = 0;
    virtual HRESULT WINAPI put_height(LONG v) = 0;
    virtual HRESULT WINAPI get_height(LONG *p) = 0;
};

struct IHTMLOptionFactory_m : IDispatch {
    virtual HRESULT WINAPI create(VARIANT text, VARIANT value, VARIANT defaultselected, VARIANT selected, void **optelem) = 0;
};

struct IHTMLImageFactory_m : IDispatch {
    virtual HRESULT WINAPI create(VARIANT width, VARIANT height, void **elem) = 0;
};

class HtmlOptionFactoryObj final : public IHTMLOptionFactory_m {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;
    LocDispExSub<HtmlOptionFactoryObj> dispex_{ this };
    ~HtmlOptionFactoryObj() { if (host_) host_->host_release(); }
public:
    explicit HtmlOptionFactoryObj(IMshtmlDocumentHost *host) : host_(host) { if (host_) host_->host_addref(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLOptionFactory_m)
            return tt::com_publish(ppv, static_cast<IHTMLOptionFactory_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlOptionFactoryObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLOptionFactory_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        tt::SelfPin<HtmlOptionFactoryObj> self_pin(this);
        if (res) {
            VARIANT z{}; tt_VariantInit(&z);
            if (!tt_probe_poke_copy(res, &z, sizeof z)) return E_POINTER;
        }
        if (id == 0 && (flags & (1 | 0x4000))) {
            VARIANT a[4]; for (int i = 0; i < 4; i++) tt_VariantInit(&a[i]);
            if (dp) {
                DISPPARAMS ldp{};
                if (!tt_probe_peek_copy(&ldp, dp, sizeof ldp)) return E_POINTER;
                if (ldp.cArgs > 0) {
                    size_t arg_bytes = 0;
                    if (!ldp.rgvarg || !tt::checked_mul((size_t)ldp.cArgs, sizeof(VARIANT), &arg_bytes))
                        return E_INVALIDARG;
                    if (!tt_mem_readable(ldp.rgvarg, arg_bytes)) return E_POINTER;
                    UINT n = ldp.cArgs > 4 ? 4 : ldp.cArgs;
                    for (UINT i = 0; i < n; i++) {
                        if (!tt_probe_peek_copy(&a[i], &ldp.rgvarg[ldp.cArgs - 1 - i], sizeof(VARIANT)))
                            return E_POINTER;
                    }
                }
            }
            void *opt = nullptr;
            HRESULT hr = create(a[0], a[1], a[2], a[3], &opt);
            if (hr >= 0 && res) {
                VARIANT rv{}; tt_VariantInit(&rv);
                rv.vt = VT_DISPATCH;
                rv.pdispVal = static_cast<IDispatch *>(opt);
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) {
                    if (opt) static_cast<tt::IUnknown *>(opt)->Release();
                    return E_POINTER;
                }
            } else if (opt) {
                static_cast<tt::IUnknown *>(opt)->Release();
            }
            return hr;
        }
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr;
            HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv);
                rv.vt = VT_BSTR;
                rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI create(VARIANT text, VARIANT value, VARIANT defaultselected, VARIANT selected, void **optelem) override
    {
        tt::SelfPin<HtmlOptionFactoryObj> self_pin(this);
        void *z = nullptr;
        if (!optelem || !tt_probe_poke_copy(optelem, &z, sizeof z)) return E_POINTER;
        void *raw = nullptr;
        HRESULT hr = host_->host_create_element(u"OPTION", &raw);
        if (hr < 0 || !raw) return hr < 0 ? hr : E_FAIL;
        IHTMLOptionElement_min *opt = nullptr;
        hr = static_cast<tt::IUnknown *>(raw)->QueryInterface(IID_IHTMLOptionElement_m, reinterpret_cast<void **>(&opt));
        static_cast<tt::IUnknown *>(raw)->Release();
        if (hr < 0 || !opt) return hr < 0 ? hr : E_NOINTERFACE;
        tt::UnwindUndo opt_u(opt, [](void *p) { if (p && !tt_unwind_ending) static_cast<IHTMLOptionElement_min *>(p)->Release(); });
        if (text.vt != VT_EMPTY && text.vt != VT_ERROR) {
            VARIANT s{}; tt_VariantInit(&s);
            if (tt_VariantChangeType(&s, &text, 0, VT_BSTR) >= 0) { opt->put_text(s.bstrVal); tt_VariantClear(&s); }
        }
        if (value.vt != VT_EMPTY && value.vt != VT_ERROR) {
            VARIANT s{}; tt_VariantInit(&s);
            if (tt_VariantChangeType(&s, &value, 0, VT_BSTR) >= 0) { opt->put_value(s.bstrVal); tt_VariantClear(&s); }
        }
        if (defaultselected.vt != VT_EMPTY && defaultselected.vt != VT_ERROR) {
            VARIANT b{}; tt_VariantInit(&b);
            if (tt_VariantChangeType(&b, &defaultselected, 0, VT_BOOL) >= 0) { opt->put_defaultSelected(b.boolVal); tt_VariantClear(&b); }
        }
        if (selected.vt != VT_EMPTY && selected.vt != VT_ERROR) {
            VARIANT b{}; tt_VariantInit(&b);
            if (tt_VariantChangeType(&b, &selected, 0, VT_BOOL) >= 0) { opt->put_selected(b.boolVal); tt_VariantClear(&b); }
        }
        opt_u.end();
        void *out_p = opt;
        if (!tt_probe_poke_copy(optelem, &out_p, sizeof out_p)) { opt->Release(); return E_POINTER; }
        return S_OK;
    }
};

class HtmlImageFactoryObj final : public IHTMLImageFactory_m {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;
    LocDispExSub<HtmlImageFactoryObj> dispex_{ this };
    ~HtmlImageFactoryObj() { if (host_) host_->host_release(); }
public:
    explicit HtmlImageFactoryObj(IMshtmlDocumentHost *host) : host_(host) { if (host_) host_->host_addref(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE; GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc || giid == IID_IHTMLImageFactory_m)
            return tt::com_publish(ppv, static_cast<IHTMLImageFactory_m *>(this), this);
        if (giid == IID_IDispatchEx_loc)
            return tt::com_publish(ppv, static_cast<IDispatchEx_loc *>(&dispex_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlImageFactoryObj *p) { delete p; }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) destroy_cold(this); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **t) override { if (!tt::com_clear(t)) return E_POINTER; return i == 0 ? tt_mshtml_create_disp_typeinfo(IID_IHTMLImageFactory_m, t) : (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        tt::SelfPin<HtmlImageFactoryObj> self_pin(this);
        if (res) {
            VARIANT z{}; tt_VariantInit(&z);
            if (!tt_probe_poke_copy(res, &z, sizeof z)) return E_POINTER;
        }
        if (id == 0 && (flags & (1 | 0x4000))) {
            VARIANT a[2]; for (int i = 0; i < 2; i++) tt_VariantInit(&a[i]);
            if (dp) {
                DISPPARAMS ldp{};
                if (!tt_probe_peek_copy(&ldp, dp, sizeof ldp)) return E_POINTER;
                if (ldp.cArgs > 0) {
                    size_t arg_bytes = 0;
                    if (!ldp.rgvarg || !tt::checked_mul((size_t)ldp.cArgs, sizeof(VARIANT), &arg_bytes))
                        return E_INVALIDARG;
                    if (!tt_mem_readable(ldp.rgvarg, arg_bytes)) return E_POINTER;
                    UINT n = ldp.cArgs > 2 ? 2 : ldp.cArgs;
                    for (UINT i = 0; i < n; i++) {
                        if (!tt_probe_peek_copy(&a[i], &ldp.rgvarg[ldp.cArgs - 1 - i], sizeof(VARIANT)))
                            return E_POINTER;
                    }
                }
            }
            void *img = nullptr;
            HRESULT hr = create(a[0], a[1], &img);
            if (hr >= 0 && res) {
                VARIANT rv{}; tt_VariantInit(&rv);
                rv.vt = VT_DISPATCH;
                rv.pdispVal = static_cast<IDispatch *>(img);
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) {
                    if (img) static_cast<tt::IUnknown *>(img)->Release();
                    return E_POINTER;
                }
            } else if (img) {
                static_cast<tt::IUnknown *>(img)->Release();
            }
            return hr;
        }
        if (id == 0 && (flags & 2) && res) {
            BSTR b = nullptr;
            HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv);
                rv.vt = VT_BSTR;
                rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI create(VARIANT width, VARIANT height, void **elem) override
    {
        tt::SelfPin<HtmlImageFactoryObj> self_pin(this);
        void *z = nullptr;
        if (!elem || !tt_probe_poke_copy(elem, &z, sizeof z)) return E_POINTER;
        void *raw = nullptr;
        HRESULT hr = host_->host_create_element(u"IMG", &raw);
        if (hr < 0 || !raw) return hr < 0 ? hr : E_FAIL;
        IHTMLImgElement_min *img = nullptr;
        hr = static_cast<tt::IUnknown *>(raw)->QueryInterface(IID_IHTMLImgElement_m, reinterpret_cast<void **>(&img));
        static_cast<tt::IUnknown *>(raw)->Release();
        if (hr < 0 || !img) return hr < 0 ? hr : E_NOINTERFACE;
        tt::UnwindUndo img_u(img, [](void *p) { if (p && !tt_unwind_ending) static_cast<IHTMLImgElement_min *>(p)->Release(); });
        if (width.vt != VT_EMPTY && width.vt != VT_ERROR) {
            VARIANT iv{}; tt_VariantInit(&iv);
            if (tt_VariantChangeType(&iv, &width, 0, VT_I4) >= 0) { img->put_width(iv.lVal); tt_VariantClear(&iv); }
        }
        if (height.vt != VT_EMPTY && height.vt != VT_ERROR) {
            VARIANT iv{}; tt_VariantInit(&iv);
            if (tt_VariantChangeType(&iv, &height, 0, VT_I4) >= 0) { img->put_height(iv.lVal); tt_VariantClear(&iv); }
        }
        img_u.end();
        void *out_p = img;
        if (!tt_probe_poke_copy(elem, &out_p, sizeof out_p)) { img->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ================================================================== IHTMLWindow2 / 3 / 4 / 5 / 6 / 7 */

struct IHTMLFramesCollection2_m : IDispatch {
    virtual HRESULT WINAPI item(VARIANT *pvarIndex, VARIANT *pvarResult) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
};

struct IHTMLWindow2_m : IHTMLFramesCollection2_m {
    virtual HRESULT WINAPI get_frames(IHTMLFramesCollection2_m **p) = 0;
    virtual HRESULT WINAPI put_defaultStatus(BSTR v) = 0;
    virtual HRESULT WINAPI get_defaultStatus(BSTR *p) = 0;
    virtual HRESULT WINAPI put_status(BSTR v) = 0;
    virtual HRESULT WINAPI get_status(BSTR *p) = 0;
    virtual HRESULT WINAPI setTimeout(BSTR expression, LONG msec, VARIANT *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI clearTimeout(LONG timerID) = 0;
    virtual HRESULT WINAPI alert(BSTR message) = 0;
    virtual HRESULT WINAPI confirm(BSTR message, VARIANT_BOOL *confirmed) = 0;
    virtual HRESULT WINAPI prompt(BSTR message, BSTR defstr, VARIANT *textdata) = 0;
    virtual HRESULT WINAPI get_Image(void **p) = 0;
    virtual HRESULT WINAPI get_location(void **p) = 0;
    virtual HRESULT WINAPI get_history(void **p) = 0;
    virtual HRESULT WINAPI close() = 0;
    virtual HRESULT WINAPI put_opener(VARIANT v) = 0;
    virtual HRESULT WINAPI get_opener(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_navigator(void **p) = 0;
    virtual HRESULT WINAPI put_name(BSTR v) = 0;
    virtual HRESULT WINAPI get_name(BSTR *p) = 0;
    virtual HRESULT WINAPI get_parent(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI open(BSTR url, BSTR name, BSTR features, VARIANT_BOOL replace, IHTMLWindow2_m **pomWindowResult) = 0;
    virtual HRESULT WINAPI get_self(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI get_top(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI get_window(IHTMLWindow2_m **p) = 0;
    virtual HRESULT WINAPI navigate(BSTR url) = 0;
    virtual HRESULT WINAPI put_onfocus(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onfocus(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onblur(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onblur(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onbeforeunload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeunload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onunload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onunload(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onhelp(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onhelp(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onresize(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onresize(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onscroll(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onscroll(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_document(void **p) = 0;
    virtual HRESULT WINAPI get_event(void **p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI showModalDialog(BSTR dialog, VARIANT *varArgIn, VARIANT *varOptions, VARIANT *varArgOut) = 0;
    virtual HRESULT WINAPI showHelp(BSTR helpURL, VARIANT helpArg, BSTR features) = 0;
    virtual HRESULT WINAPI get_screen(void **p) = 0;
    virtual HRESULT WINAPI get_Option(void **p) = 0;
    virtual HRESULT WINAPI focus() = 0;
    virtual HRESULT WINAPI get_closed(VARIANT_BOOL *p) = 0;
    virtual HRESULT WINAPI blur() = 0;
    virtual HRESULT WINAPI scroll(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI get_clientInformation(void **p) = 0;
    virtual HRESULT WINAPI setInterval(BSTR expression, LONG msec, VARIANT *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI clearInterval(LONG timerID) = 0;
    virtual HRESULT WINAPI put_offscreenBuffering(VARIANT v) = 0;
    virtual HRESULT WINAPI get_offscreenBuffering(VARIANT *p) = 0;
    virtual HRESULT WINAPI execScript(BSTR scode, BSTR language, VARIANT *pvarRet) = 0;
    virtual HRESULT WINAPI toString(BSTR *String) = 0;
    virtual HRESULT WINAPI scrollBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI scrollTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI moveTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI moveBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI resizeTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI resizeBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI get_external(IDispatch **p) = 0;
};

struct IHTMLWindow5_m : IDispatch {
    virtual HRESULT WINAPI put_XMLHttpRequest(VARIANT v) = 0;
    virtual HRESULT WINAPI get_XMLHttpRequest(VARIANT *p) = 0;
};

struct IHTMLWindow6_m : IDispatch {
    virtual HRESULT WINAPI put_XDomainRequest(VARIANT v) = 0;
    virtual HRESULT WINAPI get_XDomainRequest(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_sessionStorage(IHTMLStorage_m **p) = 0;
    virtual HRESULT WINAPI get_localStorage(IHTMLStorage_m **p) = 0;
    virtual HRESULT WINAPI put_onhashchange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onhashchange(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_maxConnectionsPerServer(LONG *p) = 0;
    virtual HRESULT WINAPI postMessage(BSTR msg, VARIANT targetOrigin) = 0;
    virtual HRESULT WINAPI toStaticHTML(BSTR bstrHTML, BSTR *pbstrStaticHTML) = 0;
    virtual HRESULT WINAPI put_onmessage(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onmessage(VARIANT *p) = 0;
    virtual HRESULT WINAPI msWriteProfilerMark(BSTR bstrProfilerMarkName) = 0;
};

struct IHTMLWindow3_m : IDispatch {
    virtual HRESULT WINAPI get_screenLeft(LONG *p) = 0;
    virtual HRESULT WINAPI get_screenTop(LONG *p) = 0;
    virtual HRESULT WINAPI attachEvent(BSTR event, IDispatch *pDisp, VARIANT_BOOL *pfResult) = 0;
    virtual HRESULT WINAPI detachEvent(BSTR event, IDispatch *pDisp) = 0;
    virtual HRESULT WINAPI setTimeout(VARIANT *expression, LONG msec, VARIANT *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI setInterval(VARIANT *expression, LONG msec, VARIANT *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI print() = 0;
    virtual HRESULT WINAPI put_onbeforeprint(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onbeforeprint(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onafterprint(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onafterprint(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_clipboardData(void **p) = 0;
    virtual HRESULT WINAPI showModelessDialog(BSTR url, VARIANT *varArgIn, VARIANT *options, void **pDialog) = 0;
};

struct IHTMLWindow4_m : IDispatch {
    virtual HRESULT WINAPI createPopup(VARIANT *varArgIn, IDispatch **ppPopup) = 0;
    virtual HRESULT WINAPI get_frameElement(void **p) = 0;
};

static constexpr GUID IID_IObjectIdentity_loc = { 0xCA04B7E6, 0x0D21, 0x11D1, { 0x8C,0xC5,0x00,0xC0,0x4F,0xC2,0xB0,0x85 } };
struct IObjectIdentity_loc : tt::IUnknown {
    virtual HRESULT WINAPI IsEqualObject(tt::IUnknown *punk) = 0;
};

#define TT_WIN7_EVENTS(EV) \
    EV(onabort) EV(oncanplay) EV(oncanplaythrough) EV(onchange) EV(onclick) EV(oncontextmenu) \
    EV(ondblclick) EV(ondrag) EV(ondragend) EV(ondragenter) EV(ondragleave) EV(ondragover) \
    EV(ondragstart) EV(ondrop) EV(ondurationchange) EV(onfocusin) EV(onfocusout) EV(oninput) \
    EV(onemptied) EV(onended) EV(onkeydown) EV(onkeypress) EV(onkeyup) EV(onloadeddata) \
    EV(onloadedmetadata) EV(onloadstart) EV(onmousedown) EV(onmouseenter) EV(onmouseleave) EV(onmousemove) \
    EV(onmouseout) EV(onmouseover) EV(onmouseup) EV(onmousewheel) EV(onoffline) EV(ononline) \
    EV(onprogress) EV(onratechange) EV(onreadystatechange) EV(onreset) EV(onseeked) EV(onseeking) \
    EV(onselect) EV(onstalled) EV(onstorage) EV(onsubmit) EV(onsuspend) EV(ontimeupdate) \
    EV(onpause) EV(onplay) EV(onplaying) EV(onvolumechange) EV(onwaiting)

struct IHTMLWindow7_m : IDispatch {
    virtual HRESULT WINAPI getSelection(void **p) = 0;
    virtual HRESULT WINAPI getComputedStyle(void *elt, BSTR pseudoElt, void **p) = 0;
    virtual HRESULT WINAPI get_styleMedia(void **p) = 0;
    virtual HRESULT WINAPI put_performance(VARIANT v) = 0;
    virtual HRESULT WINAPI get_performance(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_innerWidth(LONG *p) = 0;
    virtual HRESULT WINAPI get_innerHeight(LONG *p) = 0;
    virtual HRESULT WINAPI get_pageXOffset(LONG *p) = 0;
    virtual HRESULT WINAPI get_pageYOffset(LONG *p) = 0;
    virtual HRESULT WINAPI get_screenX(LONG *p) = 0;
    virtual HRESULT WINAPI get_screenY(LONG *p) = 0;
    virtual HRESULT WINAPI get_outerWidth(LONG *p) = 0;
    virtual HRESULT WINAPI get_outerHeight(LONG *p) = 0;
    #define W7_DECL(nm) virtual HRESULT WINAPI put_##nm(VARIANT v) = 0; virtual HRESULT WINAPI get_##nm(VARIANT *p) = 0;
    TT_WIN7_EVENTS(W7_DECL)
    #undef W7_DECL
};

struct IEventTarget_loc : IDispatch {
    virtual HRESULT WINAPI addEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) = 0;
    virtual HRESULT WINAPI removeEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) = 0;
    virtual HRESULT WINAPI dispatchEvent(void *evt, VARIANT_BOOL *pfResult) = 0;
};

struct IServiceProvider_loc : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) = 0;
};

/* Computed style is now provided by the real Trident CSS engine (tt_mshtml_dom_get_computed_style). */

struct IHTMLPrivateWindow_m : tt::IUnknown {
    virtual HRESULT WINAPI SuperNavigate(BSTR url, BSTR arg2, BSTR arg3, BSTR arg4, VARIANT *post_data, VARIANT *headers, ULONG flags) = 0;
    virtual HRESULT WINAPI GetPendingUrl(BSTR *url) = 0;
    virtual HRESULT WINAPI SetPICSTarget(void *cmdtrg) = 0;
    virtual HRESULT WINAPI PICSComplete(int arg) = 0;
    virtual HRESULT WINAPI FindWindowByName(const WCHAR *name, IHTMLWindow2_m **ret) = 0;
    virtual HRESULT WINAPI GetAddressBarUrl(BSTR *url) = 0;
};
static constexpr GUID IID_IHTMLPrivateWindow_m = { 0x3050F6DC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

class HtmlWindowObj final : public IHTMLWindow2_m {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *host_;
    bool weak_host_ = false;
    std::u16string name_;
    std::u16string status_;
    std::u16string default_status_;
    LONG scroll_x_ = 0;
    LONG scroll_y_ = 0;
    LONG win_x_ = 0;
    LONG win_y_ = 0;
    LONG win_w_ = 800;
    LONG win_h_ = 600;
    bool closed_ = false;
    HtmlNavigatorObj *nav_ = nullptr;
    HtmlScreenObj *screen_ = nullptr;
    HtmlPerformanceObj *perf_ = nullptr;
    std::shared_ptr<VariantBox> custom_perf_;
    tt::IUnknown *frame_element_ = nullptr;
    std::shared_ptr<EventTargetStore> ev_store_ = tt_mshtml_create_event_store();
    template <typename T>
    static void drop_sp_box(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *sp = static_cast<std::shared_ptr<T> *>(p);
        std::shared_ptr<T> local(std::move(*sp));
        delete sp;
    }
    template <typename T>
    static void drop_vec_box(void *p)
    {
        auto *v = static_cast<std::vector<T> *>(p);
        if (!v || tt_unwind_ending) return;
        if (!v->empty()) {
            tt::UnwindUndo retry(v, drop_vec_box<T>, false, true);
            while (!v->empty()) {
                T cur(std::move(v->back()));
                v->pop_back();
            }
            retry.end();
        }
        delete v;
    }

    struct WinExpando {
        DISPID id = 0;
        std::u16string name;
        std::u16string lower_name;
        std::shared_ptr<VariantBox> val;
        bool deleted = false;
    };
    std::vector<WinExpando> expandos_;
    std::unordered_map<std::u16string, size_t> expando_idx_;
    std::unordered_map<std::u16string, size_t> expando_ci_idx_;
    DISPID next_expando_id_ = kWinExpandoBase;
    size_t expando_deleted_ = 0;
    size_t expando_ci_dups_ = 0;
    bool expandos_compacted_ = false;
    std::vector<std::u16string> named_elems_; /* DISPID 0x30000000 + idx -> DOM element id/name */
    std::unordered_map<std::u16string, size_t> named_elem_idx_;

    static constexpr DISPID kWinExpandoBase = 0x10000;
    static constexpr DISPID kWinScriptBase  = 0x20000000;
    static constexpr DISPID kWinScriptMax   = 0x2FFFFFFF;
    static constexpr DISPID kWinNamedBase   = 0x30000000;
    static constexpr DISPID kWinNamedMax    = 0x3FFFFFFF;

    static bool win_u16_key_bytes(const std::u16string &s, size_t *out) noexcept
    {
        size_t chars = 0;
        return tt::checked_add(s.size(), (size_t)1u, &chars) &&
               tt::checked_mul(chars, sizeof(char16_t), out);
    }

    int find_expando_id_locked(DISPID id) const
    {
        if (id < kWinExpandoBase || id >= kWinScriptBase || expandos_.empty()) return -1;
        if (!expandos_compacted_) {
            size_t idx = (size_t)(id - kWinExpandoBase);
            if (idx < expandos_.size() && !expandos_[idx].deleted && expandos_[idx].id == id)
                return (int)idx;
            return -1;
        }
        size_t lo = 0, hi = expandos_.size();
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (expandos_[mid].id < id) lo = mid + 1;
            else hi = mid;
        }
        if (lo < expandos_.size() && !expandos_[lo].deleted && expandos_[lo].id == id)
            return (int)lo;
        return -1;
    }

    size_t next_expando_idx_locked(DISPID id) const
    {
        if (!expandos_compacted_) {
            size_t idx = (size_t)(id - kWinExpandoBase) + 1;
            return idx < expandos_.size() ? idx : expandos_.size();
        }
        size_t lo = 0, hi = expandos_.size();
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (expandos_[mid].id <= id) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }

    int find_expando_name_locked(const std::u16string &nm, const std::u16string &lower, bool ci) const
    {
        if (!ci) {
            auto it = expando_idx_.find(nm);
            if (it != expando_idx_.end() && it->second < expandos_.size() && !expandos_[it->second].deleted)
                return (int)it->second;
            return -1;
        }
        auto cit = expando_ci_idx_.find(lower);
        if (cit != expando_ci_idx_.end() && cit->second < expandos_.size() && !expandos_[cit->second].deleted)
            return (int)cit->second;
        return -1;
    }

    void maybe_compact_expandos_locked()
    {
        if (expando_deleted_ < 32 || expando_deleted_ * 2 < expandos_.size()) return;
        size_t w = 0;
        for (size_t i = 0; i < expandos_.size(); i++) {
            if (expandos_[i].deleted) continue;
            if (w != i) {
                expandos_[w] = std::move(expandos_[i]);
                auto it = expando_idx_.find(expandos_[w].name);
                if (it != expando_idx_.end()) it->second = w;
                auto cit = expando_ci_idx_.find(expandos_[w].lower_name);
                if (cit != expando_ci_idx_.end() && cit->second == i) cit->second = w;
            }
            w++;
        }
        if (w == 0) {
            std::vector<WinExpando>().swap(expandos_);
        } else {
            expandos_.resize(w);
            size_t shrink_bytes = 0;
            if (expandos_.capacity() > 64 && expandos_.capacity() > w * 4 &&
                tt::checked_mul(w, sizeof(WinExpando), &shrink_bytes) && tt::try_alloc_probe(shrink_bytes))
                expandos_.shrink_to_fit();
        }
        expando_deleted_ = 0;
        expandos_compacted_ = true;
    }

    void delete_expando_at_locked(size_t idx, std::shared_ptr<VariantBox> &dropped)
    {
        if (idx >= expandos_.size() || expandos_[idx].deleted) return;
        dropped = std::move(expandos_[idx].val);
        expandos_[idx].deleted = true;
        expando_deleted_++;
        expando_idx_.erase(expandos_[idx].name);
        auto cit = expando_ci_idx_.find(expandos_[idx].lower_name);
        if (cit != expando_ci_idx_.end()) {
            if (cit->second == idx) {
                if (expando_ci_dups_ == 0) {
                    expando_ci_idx_.erase(cit);
                } else {
                    size_t repl = SIZE_MAX;
                    for (size_t j = idx + 1; j < expandos_.size(); j++) {
                        if (!expandos_[j].deleted && expandos_[j].lower_name == expandos_[idx].lower_name) {
                            repl = j;
                            break;
                        }
                    }
                    if (repl != SIZE_MAX) {
                        cit->second = repl;
                        expando_ci_dups_--;
                    } else {
                        expando_ci_idx_.erase(cit);
                    }
                }
            } else if (expando_ci_dups_ > 0) {
                expando_ci_dups_--;
            }
        }
        maybe_compact_expandos_locked();
    }

    HRESULT ensure_expando_locked(const std::u16string &nm, const std::u16string &lower,
                                  std::shared_ptr<VariantBox> *put_val, std::shared_ptr<VariantBox> *old_val,
                                  DISPID *out_id)
    {
        auto it = expando_idx_.find(nm);
        if (it != expando_idx_.end() && it->second < expandos_.size() && !expandos_[it->second].deleted) {
            if (put_val) {
                if (old_val) *old_val = std::move(expandos_[it->second].val);
                expandos_[it->second].val = std::move(*put_val);
            }
            if (out_id) *out_id = expandos_[it->second].id;
            return S_OK;
        }
        if (next_expando_id_ >= kWinScriptBase) return E_OUTOFMEMORY;
        size_t kb = 0;
        if (!win_u16_key_bytes(nm, &kb)) return E_OUTOFMEMORY;
        bool need_ci = (expando_ci_idx_.find(lower) == expando_ci_idx_.end());
        size_t b1 = 0, b2 = 0, str_b = 0, total = 0;
        if (!tt::try_vec_grow(expandos_, expandos_.size() + 1) ||
            !tt::hash_insert_probe_bytes(expando_idx_, &b1, kb) ||
            (need_ci && !tt::hash_insert_probe_bytes(expando_ci_idx_, &b2, kb)) ||
            !tt::checked_mul(kb, (size_t)2u, &str_b) ||
            !tt::checked_add(b1, b2, &total) ||
            !tt::checked_add(total, str_b, &total) ||
            !tt::try_alloc_probe(total))
            return E_OUTOFMEMORY;
        DISPID eid = next_expando_id_++;
        size_t idx = expandos_.size();
        expandos_.push_back(WinExpando{ eid, nm, lower, put_val ? std::move(*put_val) : nullptr, false });
        expando_idx_.emplace(nm, idx);
        if (need_ci) expando_ci_idx_.emplace(lower, idx);
        else expando_ci_dups_++;
        if (out_id) *out_id = eid;
        return S_OK;
    }

    static bool u16_eq_ci_win(const std::u16string &a, const std::u16string &b)
    {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); i++) {
            char16_t ca = a[i], cb = b[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
            if (ca != cb) return false;
        }
        return true;
    }

    static bool variant_to_u16_win(const VARIANT &v, std::u16string &out)
    {
        if (v.vt == VT_BSTR) return read_bstr_safe(v.bstrVal, out);
        if (v.vt == VT_I4) {
            std::string s = std::to_string(v.lVal);
            out.assign(s.begin(), s.end());
            return true;
        }
        if (v.vt == VT_EMPTY || v.vt == VT_NULL) { out.clear(); return true; }
        VARIANT dst{};
        tt_VariantInit(&dst);
        using vct_fn = HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE);
        static void *vct_slot_ = nullptr;
        auto vct = reinterpret_cast<vct_fn>(tt_cached_builtin(&vct_slot_, "oleaut32", "VariantChangeType"));
        if (vct && vct(&dst, &v, 0, VT_BSTR) >= 0) {
            bool ok = read_bstr_safe(dst.bstrVal, out);
            tt_VariantClear(&dst);
            return ok;
        }
        tt_VariantClear(&dst);
        return false;
    }

    static LONG variant_to_i4_win(const VARIANT &v, LONG def_val = 0)
    {
        if (v.vt == VT_I4) return v.lVal;
        if (v.vt == VT_I2) return v.iVal;
        if (v.vt == VT_R8) return (LONG)v.dblVal;
        if (v.vt == VT_R4) return (LONG)v.fltVal;
        VARIANT dst{};
        tt_VariantInit(&dst);
        using vct_fn = HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE);
        static void *vct_slot_ = nullptr;
        auto vct = reinterpret_cast<vct_fn>(tt_cached_builtin(&vct_slot_, "oleaut32", "VariantChangeType"));
        if (vct && vct(&dst, &v, 0, VT_I4) >= 0) return dst.lVal;
        return def_val;
    }

    HRESULT lookup_builtin_dispid(const std::u16string &nm, bool ci, DISPID *out_id)
    {
        struct E { const char16_t *k; DISPID id; };
        static const E kMap[] = {
            { u"showHelp", 1155 }, { u"performance", 1156 }, { u"location", 1157 },
            { u"document", 1158 }, { u"navigator", 1159 }, { u"screen", 1160 },
            { u"history", 1161 }, { u"Option", 1162 }, { u"Image", 1163 },
            { u"XMLHttpRequest", 1164 }, { u"XDomainRequest", 1165 },
            { u"self", 1166 }, { u"window", 1167 }, { u"top", 1168 }, { u"parent", 1169 },
            { u"postMessage", 1170 }, { u"CollectGarbage", 1171 },
            { u"external", 1172 }, { u"event", 1173 }, { u"frames", 1174 },
            { u"name", 1175 }, { u"status", 1176 }, { u"defaultStatus", 1177 },
            { u"closed", 1178 }, { u"clientInformation", 1179 },
            { u"execScript", 1180 }, { u"setTimeout", 1181 }, { u"clearTimeout", 1182 },
            { u"setInterval", 1183 }, { u"clearInterval", 1184 },
            { u"alert", 1185 }, { u"confirm", 1186 }, { u"prompt", 1187 },
            { u"focus", 1188 }, { u"blur", 1189 }, { u"close", 1190 }, { u"navigate", 1191 },
            { u"toString", 1192 }, { u"getComputedStyle", 1193 },
            { u"addEventListener", 1194 }, { u"removeEventListener", 1195 },
            { u"dispatchEvent", 1196 }, { u"attachEvent", 1197 }, { u"detachEvent", 1198 },
            { u"onload", 1199 }, { u"onunload", 1200 }, { u"onerror", 1201 },
            { u"onmessage", 1202 }, { u"onhashchange", 1203 }, { u"onfocus", 1204 },
            { u"onblur", 1205 }, { u"onresize", 1206 }, { u"onscroll", 1207 },
            { u"onstorage", 1208 }, { u"opener", 1209 }, { u"frameElement", 1210 },
            { u"innerWidth", 1211 }, { u"innerHeight", 1212 },
        };
        for (const auto &e : kMap) {
            if (ci ? u16_eq_ci_win(nm, e.k) : (nm == e.k)) {
                *out_id = e.id;
                return S_OK;
            }
        }
        return DISP_E_UNKNOWNNAME;
    }

    HRESULT window_get_dispid(const std::u16string &nm, DWORD grfdex, DISPID *pid)
    {
        bool ci = (grfdex & 0x8u /* fdexNameCaseInsensitive */) != 0;
        bool ensure = (grfdex & 0x2u /* fdexNameEnsure */) != 0;
        /* 1. Built-in window properties/methods (IE treats case-insensitive unless strictly sensitive? Actually IE checks built-ins) */
        if (lookup_builtin_dispid(nm, ci, pid) == S_OK) return S_OK;
        std::u16string lower = tt_u16_ascii_lower(nm);
        if (!nm.empty() && lower.empty()) return E_OUTOFMEMORY;
        /* 2. Window expandos */
        {
            DISPID found_id = -1;
            {
                tt::SysvScopedLock l(mu_);
                int idx = find_expando_name_locked(nm, lower, ci);
                if (idx >= 0) found_id = expandos_[(size_t)idx].id;
            }
            if (found_id != -1) { *pid = found_id; return S_OK; }
        }
        /* 3. Script engine global namespace (e.g. functions/vars declared in <script>) */
        if (auto *h = lock_host()) {
            tt::UnwindUndo h_u(h, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
            DISPID sid = -1;
            HRESULT shr = h->host_script_get_dispid(nm, grfdex, &sid);
            if (shr >= 0 && sid >= kWinScriptBase && sid <= kWinScriptMax) {
                h_u.end();
                h->host_release_inner();
                *pid = sid;
                return S_OK;
            }
            /* 4. Named DOM element (e.g. <object id="objid"> or <div id="divid">) */
            if (!ensure) {
                IDispatch *el = nullptr;
                HRESULT ehr = h->host_get_named_element(nm, &el);
                h_u.end();
                h->host_release_inner();
                if (ehr >= 0 && el) {
                    el->Release();
                    DISPID nid = -1;
                    size_t kb = 0;
                    if (win_u16_key_bytes(lower, &kb)) {
                        tt::SysvScopedLock l(mu_);
                        auto nit = named_elem_idx_.find(lower);
                        if (nit != named_elem_idx_.end()) {
                            nid = kWinNamedBase + (DISPID)nit->second;
                        } else if (named_elems_.size() <= (size_t)(kWinNamedMax - kWinNamedBase) &&
                                   tt::try_vec_grow(named_elems_, named_elems_.size() + 1) &&
                                   tt::try_hash_insert_probe(named_elem_idx_, kb)) {
                            size_t nidx = named_elems_.size();
                            named_elems_.push_back(nm);
                            named_elem_idx_.emplace(lower, nidx);
                            nid = kWinNamedBase + (DISPID)nidx;
                        }
                    }
                    if (nid != -1) { *pid = nid; return S_OK; }
                }
            } else {
                h_u.end();
                h->host_release_inner();
            }
        }
        /* 5. Ensure new expando on window */
        if (ensure) {
            DISPID eid = -1;
            HRESULT ehr = S_OK;
            {
                tt::SysvScopedLock l(mu_);
                ehr = ensure_expando_locked(nm, lower, nullptr, nullptr, &eid);
            }
            if (ehr < 0) return ehr;
            *pid = eid;
            return S_OK;
        }
        /* Retry builtins case-insensitively for legacy IDispatch compatibility when grfdex==0 */
        if (!ci && lookup_builtin_dispid(nm, true, pid) == S_OK) return S_OK;
        return DISP_E_UNKNOWNNAME;
    }

    HRESULT window_invoke_ex(DISPID id, LCID lcid, WORD flags, DISPPARAMS *pdp, VARIANT *res, EXCEPINFO *pei, void *pspCaller)
    {
        tt::SelfPin<HtmlWindowObj> self_pin(this);
        if (res && !loc_poke_var_empty(res)) return E_POINTER;
        const bool is_get = (flags & 2 /* DISPATCH_PROPERTYGET */) != 0;
        const bool is_put = (flags & 4 /* DISPATCH_PROPERTYPUT */) != 0 || (flags & 8 /* DISPATCH_PROPERTYPUTREF */) != 0;
        const bool is_call = (flags & 1 /* DISPATCH_METHOD */) != 0;

        /* Script engine global member */
        if (id >= kWinScriptBase && id <= kWinScriptMax) {
            auto *h = lock_host();
            if (!h) return DISP_E_MEMBERNOTFOUND;
            tt::UnwindUndo h_u(h, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
            HRESULT hr = h->host_script_invoke(id, lcid, flags, pdp, res, pei, pspCaller);
            h_u.end();
            h->host_release_inner();
            return hr;
        }
        /* Named DOM element lookup */
        if (id >= kWinNamedBase && id <= kWinNamedMax) {
            size_t idx = (size_t)(id - kWinNamedBase);
            std::u16string nm;
            {
                tt::SysvScopedLock l(mu_);
                if (idx >= named_elems_.size()) return DISP_E_MEMBERNOTFOUND;
                nm = named_elems_[idx];
            }
            if (is_put) {
                VARIANT arg0{};
                if (!peek_first_disp_arg(pdp, &arg0)) return E_INVALIDARG;
                HRESULT hr = S_OK;
                auto box = VariantBox::copy_from(arg0, &hr);
                if (!box) return hr;
                std::u16string lower = tt_u16_ascii_lower(nm);
                if (!nm.empty() && lower.empty()) return E_OUTOFMEMORY;
                std::shared_ptr<VariantBox> old;
                tt::SysvScopedLock l(mu_);
                return ensure_expando_locked(nm, lower, &box, &old, nullptr);
            }
            if ((is_get || is_call) && res) {
                auto *h = lock_host();
                if (!h) return DISP_E_MEMBERNOTFOUND;
                IDispatch *el = nullptr;
                HRESULT hr = h->host_get_named_element(nm, &el);
                h->host_release_inner();
                if (hr >= 0 && el) {
                    VARIANT rv{}; tt_VariantInit(&rv);
                    rv.vt = VT_DISPATCH;
                    rv.pdispVal = el;
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) {
                        tt::com_release_safe(el);
                        return E_POINTER;
                    }
                    return S_OK;
                }
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        /* Window expando property */
        if (id >= kWinExpandoBase && id < kWinScriptBase) {
            if (is_put) {
                VARIANT arg0{};
                if (!peek_first_disp_arg(pdp, &arg0)) return E_INVALIDARG;
                HRESULT hr = S_OK;
                auto box = VariantBox::copy_from(arg0, &hr);
                if (!box) return hr;
                std::shared_ptr<VariantBox> old;
                {
                    tt::SysvScopedLock l(mu_);
                    int idx = find_expando_id_locked(id);
                    if (idx < 0) return DISP_E_MEMBERNOTFOUND;
                    old = std::move(expandos_[(size_t)idx].val);
                    expandos_[(size_t)idx].val = std::move(box);
                }
                return S_OK;
            }
            std::shared_ptr<VariantBox> box;
            bool ok = false;
            {
                tt::SysvScopedLock l(mu_);
                int idx = find_expando_id_locked(id);
                if (idx >= 0) {
                    ok = true;
                    box = expandos_[(size_t)idx].val;
                }
            }
            if (!ok) return DISP_E_MEMBERNOTFOUND;
            if (is_call && !is_get && box && box->v.vt == VT_DISPATCH && box->v.pdispVal &&
                tt_probe_com_iface(box->v.pdispVal, 7, true)) {
                auto *bh = new (std::nothrow) std::shared_ptr<VariantBox>(std::move(box));
                if (!bh) return E_OUTOFMEMORY;
                tt::UnwindUndo bh_u(bh, drop_sp_box<VariantBox>);
                DISPPARAMS empty{};
                DISPPARAMS *use_dp = (pdp && tt_mem_readable(pdp, sizeof(DISPPARAMS))) ? pdp : &empty;
                GUID kNull{};
                HRESULT hr;
                { tt::AppCall app; hr = (*bh)->v.pdispVal->Invoke(0, kNull, lcid, 1 /* DISPATCH_METHOD */, use_dp, res, pei, nullptr); }
                bh_u.end();
                drop_sp_box<VariantBox>(bh);
                return hr;
            }
            if (res) {
                if (!box) return loc_poke_var_empty(res) ? S_OK : E_POINTER;
                auto *bh = new (std::nothrow) std::shared_ptr<VariantBox>(std::move(box));
                if (!bh) return E_OUTOFMEMORY;
                tt::UnwindUndo bh_u(bh, drop_sp_box<VariantBox>);
                VARIANT rv{}; tt_VariantInit(&rv);
                HRESULT hr = tt_VariantCopy(&rv, &(*bh)->v);
                bh_u.end();
                drop_sp_box<VariantBox>(bh);
                if (hr >= 0 && !tt_probe_poke_copy(res, &rv, sizeof rv)) {
                    tt_VariantClear(&rv);
                    return E_POINTER;
                }
                return hr;
            }
            return S_OK;
        }

        /* Built-in window methods */
        if (id == 1170 && is_call) return invoke_post_message(pdp, pspCaller);
        if (id == 1171 && (is_call || is_get)) {
            if (is_call) {
                if (auto *h = lock_host()) {
                    tt::UnwindUndo h_u(h, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
                    h->host_script_collect_garbage();
                    h_u.end();
                    h->host_release_inner();
                }
                return S_OK;
            }
        }
        if (id == 1180 && is_call) { /* execScript(code[, lang]) */
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(pdp, 1, &sdp, args)) return E_INVALIDARG;
            std::u16string code, lang;
            if (!variant_to_u16_win(args[sdp.cArgs - 1], code)) return E_INVALIDARG;
            if (sdp.cArgs >= 2) variant_to_u16_win(args[sdp.cArgs - 2], lang);
            BSTR bc = tt_alloc_bstr(code);
            if (!bc) return E_OUTOFMEMORY;
            tt::UnwindUndo bc_u(bc, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
            BSTR bl = lang.empty() ? nullptr : tt_alloc_bstr(lang);
            if (!lang.empty() && !bl) { bc_u.end(); tt_SysFreeString(bc); return E_OUTOFMEMORY; }
            tt::UnwindUndo bl_u(bl, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = execScript(bc, bl, res);
            bl_u.end(); if (bl) tt_SysFreeString(bl);
            bc_u.end(); if (bc) tt_SysFreeString(bc);
            return hr;
        }
        if ((id == 1181 || id == 1183) && is_call) { /* setTimeout / setInterval */
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(pdp, 1, &sdp, args)) return E_INVALIDARG;
            VARIANT expr = args[sdp.cArgs - 1];
            LONG msec = (sdp.cArgs >= 2) ? variant_to_i4_win(args[sdp.cArgs - 2], 0) : 0;
            VARIANT lang_v{};
            tt_VariantInit(&lang_v);
            if (sdp.cArgs >= 3) lang_v = args[sdp.cArgs - 3];
            LONG tid = 0;
            HRESULT hr = schedule_timer_var(&expr, msec, (id == 1183), &tid, (sdp.cArgs >= 3) ? &lang_v : nullptr);
            if (hr >= 0 && res) {
                VARIANT v{}; tt_VariantInit(&v); v.vt = VT_I4; v.lVal = tid;
                if (!tt_probe_poke_copy(res, &v, sizeof(v))) {
                    tt_mshtml_window_clear_timer(tid);
                    return E_POINTER;
                }
            }
            return hr;
        }
        if ((id == 1182 || id == 1184) && is_call) { /* clearTimeout / clearInterval */
            LONG tid = 0;
            DISPPARAMS sdp{}; VARIANT args[64];
            if (mshtml_snapshot_dispparams(pdp, 1, &sdp, args)) {
                tid = variant_to_i4_win(args[sdp.cArgs - 1], 0);
            }
            return tt_mshtml_window_clear_timer(tid);
        }
        if (id == 1185 && is_call) return S_OK; /* alert */
        if (id == 1186 && is_call) {
            if (res) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BOOL; rv.boolVal = VARIANT_FALSE;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) return E_POINTER;
            }
            return S_OK;
        }
        if (id == 1187 && is_call) {
            if (res) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_NULL;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) return E_POINTER;
            }
            return S_OK;
        }
        if (id == 1188 && is_call) return focus();
        if (id == 1189 && is_call) return blur();
        if (id == 1190 && is_call) return close();
        if (id == 1191 && is_call) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (mshtml_snapshot_dispparams(pdp, 1, &sdp, args)) {
                std::u16string u;
                if (variant_to_u16_win(args[sdp.cArgs - 1], u)) {
                    BSTR bu = tt_alloc_bstr(u);
                    if (!bu) return E_OUTOFMEMORY;
                    tt::UnwindUndo bu_u(bu, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
                    HRESULT hr = navigate(bu);
                    bu_u.end();
                    if (bu) tt_SysFreeString(bu);
                    return hr;
                }
            }
            return S_OK;
        }
        if (id == 1192 && is_call && res) {
            BSTR b = nullptr; HRESULT hr = toString(&b);
            if (hr >= 0) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (b) tt_SysFreeString(b); return E_POINTER; }
            }
            return hr;
        }
        if ((id == 1194 || id == 1195) && is_call) { /* addEventListener / removeEventListener */
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(pdp, 2, &sdp, args)) return E_INVALIDARG;
            std::u16string type;
            if (!variant_to_u16_win(args[sdp.cArgs - 1], type)) return E_INVALIDARG;
            IDispatch *cb = (args[sdp.cArgs - 2].vt == VT_DISPATCH) ? args[sdp.cArgs - 2].pdispVal : nullptr;
            VARIANT_BOOL cap = (sdp.cArgs >= 3 && args[sdp.cArgs - 3].vt == VT_BOOL) ? args[sdp.cArgs - 3].boolVal : VARIANT_FALSE;
            BSTR bt = tt_alloc_bstr(type);
            if (!bt) return E_OUTOFMEMORY;
            tt::UnwindUndo bt_u(bt, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr = (id == 1194) ? event_target_.addEventListener(bt, cb, cap)
                                      : event_target_.removeEventListener(bt, cb, cap);
            bt_u.end();
            if (bt) tt_SysFreeString(bt);
            return hr;
        }
        if ((id == 1197 || id == 1198) && is_call) { /* attachEvent / detachEvent */
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(pdp, 2, &sdp, args)) return E_INVALIDARG;
            std::u16string ev;
            if (!variant_to_u16_win(args[sdp.cArgs - 1], ev)) return E_INVALIDARG;
            IDispatch *cb = (args[sdp.cArgs - 2].vt == VT_DISPATCH) ? args[sdp.cArgs - 2].pdispVal : nullptr;
            BSTR be = tt_alloc_bstr(ev);
            if (!be) return E_OUTOFMEMORY;
            tt::UnwindUndo be_u(be, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
            VARIANT_BOOL ok_vb = VARIANT_FALSE;
            HRESULT hr = (id == 1197) ? win3_.attachEvent(be, cb, &ok_vb) : win3_.detachEvent(be, cb);
            be_u.end();
            if (be) tt_SysFreeString(be);
            if (id == 1197 && hr >= 0 && res) {
                VARIANT v{}; tt_VariantInit(&v); v.vt = VT_BOOL; v.boolVal = ok_vb;
                if (!tt_probe_poke_copy(res, &v, sizeof(v))) return E_POINTER;
            }
            return hr;
        }
        if (id == 1193 && is_call) { /* getComputedStyle(elt[, pseudo]) */
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(pdp, 1, &sdp, args)) return E_INVALIDARG;
            const VARIANT &velt = args[sdp.cArgs - 1];
            void *elt = (velt.vt == VT_DISPATCH) ? static_cast<void *>(velt.pdispVal)
                      : ((velt.vt == VT_UNKNOWN) ? static_cast<void *>(velt.punkVal) : nullptr);
            void *st = nullptr;
            HRESULT hr = win7_.getComputedStyle(elt, nullptr, &st);
            if (hr >= 0 && st && res) {
                VARIANT v{}; tt_VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = static_cast<IDispatch *>(st);
                if (!tt_probe_poke_copy(res, &v, sizeof(v))) {
                    static_cast<tt::IUnknown *>(st)->Release();
                    return E_POINTER;
                }
            } else if (st) static_cast<tt::IUnknown *>(st)->Release();
            return hr;
        }

        /* Built-in window properties (PUT) */
        if (is_put) {
            DISPPARAMS sdp{}; VARIANT args[64];
            if (!mshtml_snapshot_dispparams(pdp, 1, &sdp, args)) return E_INVALIDARG;
            const VARIANT &v = args[0];
            if (id == 1157) { /* location = url */
                std::u16string u;
                if (variant_to_u16_win(v, u)) {
                    void *loc = nullptr;
                    if (get_location(&loc) >= 0 && loc) {
                        tt::UnwindUndo loc_u(loc, [](void *p) { static_cast<IHTMLLocation_m *>(p)->Release(); });
                        BSTR bu = tt_alloc_bstr(u);
                        if (!bu) { loc_u.end(); static_cast<IHTMLLocation_m *>(loc)->Release(); return E_OUTOFMEMORY; }
                        tt::UnwindUndo bu_u(bu, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
                        static_cast<IHTMLLocation_m *>(loc)->put_href(bu);
                        bu_u.end();
                        if (bu) tt_SysFreeString(bu);
                        loc_u.end();
                        static_cast<IHTMLLocation_m *>(loc)->Release();
                    }
                    return S_OK;
                }
            }
            if (id == 1175) { std::u16string s; if (variant_to_u16_win(v, s)) { tt::SysvScopedLock l(mu_); name_ = std::move(s); } return S_OK; }
            if (id == 1176) { std::u16string s; if (variant_to_u16_win(v, s)) { tt::SysvScopedLock l(mu_); status_ = std::move(s); } return S_OK; }
            if (id == 1177) { std::u16string s; if (variant_to_u16_win(v, s)) { tt::SysvScopedLock l(mu_); default_status_ = std::move(s); } return S_OK; }
            if (id == 1156) return win7_.put_performance(v);
            if (id == 1199) return put_onload(v);
            if (id == 1200) return put_onunload(v);
            if (id == 1201) return put_onerror(v);
            if (id == 1202) return win6_.put_onmessage(v);
            if (id == 1203) return win6_.put_onhashchange(v);
            if (id == 1204) return put_onfocus(v);
            if (id == 1205) return put_onblur(v);
            if (id == 1206) return put_onresize(v);
            if (id == 1207) return put_onscroll(v);
            if (id == 1208) return put_on_ev(u"storage", v);
        }

        /* Built-in window properties (GET) */
        if (is_get && res) {
            if (id == 0) {
                BSTR b = nullptr; HRESULT hr = mshtml_alloc_bstr(u"[object]", &b);
                if (hr >= 0) {
                    VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (b) tt_SysFreeString(b); return E_POINTER; }
                }
                return hr;
            }
            if (id == 1156) return win7_.get_performance(res);
            if (id == 1164) return win5_.get_XMLHttpRequest(res);
            if (id == 1165) return win6_.get_XDomainRequest(res);
            if (id == 1172) {
                IDispatch *ext = nullptr;
                HRESULT hr = get_external(&ext);
                if (hr >= 0) {
                    VARIANT v{}; tt_VariantInit(&v);
                    if (ext) { v.vt = VT_DISPATCH; v.pdispVal = ext; }
                    else v.vt = VT_NULL;
                    if (!tt_probe_poke_copy(res, &v, sizeof(v))) {
                        if (ext) tt::com_release_safe(ext);
                        return E_POINTER;
                    }
                }
                return hr;
            }
            if (id == 1173) {
                void *ev = nullptr;
                HRESULT hr = get_event(&ev);
                if (hr >= 0) {
                    VARIANT rv{}; tt_VariantInit(&rv);
                    if (ev) { rv.vt = VT_DISPATCH; rv.pdispVal = static_cast<IDispatch *>(ev); }
                    else rv.vt = VT_NULL;
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) {
                        if (ev) static_cast<tt::IUnknown *>(ev)->Release();
                        return E_POINTER;
                    }
                }
                return hr;
            }
            if (id == 1174) {
                AddRef();
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_DISPATCH; rv.pdispVal = static_cast<IHTMLWindow2_m *>(this);
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { Release(); return E_POINTER; }
                return S_OK;
            }
            if (id == 1175 || id == 1176 || id == 1177) {
                BSTR b = nullptr;
                HRESULT hr = (id == 1175) ? get_name(&b) : ((id == 1176) ? get_status(&b) : get_defaultStatus(&b));
                if (hr >= 0) {
                    VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BSTR; rv.bstrVal = b;
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { if (b) tt_SysFreeString(b); return E_POINTER; }
                }
                return hr;
            }
            if (id == 1178) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_BOOL; rv.boolVal = VARIANT_FALSE;
                return tt_probe_poke_copy(res, &rv, sizeof rv) ? S_OK : E_POINTER;
            }
            if (id == 1179) {
                void *n = nullptr; HRESULT hr = get_navigator(&n);
                if (hr >= 0 && n) {
                    VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_DISPATCH; rv.pdispVal = static_cast<IDispatch *>(n);
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) { static_cast<tt::IUnknown *>(n)->Release(); return E_POINTER; }
                }
                return hr;
            }
            if (id == 1199) return get_onload(res);
            if (id == 1200) return get_onunload(res);
            if (id == 1201) return get_onerror(res);
            if (id == 1202) return win6_.get_onmessage(res);
            if (id == 1203) return win6_.get_onhashchange(res);
            if (id == 1204) return get_onfocus(res);
            if (id == 1205) return get_onblur(res);
            if (id == 1206) return get_onresize(res);
            if (id == 1207) return get_onscroll(res);
            if (id == 1208) return get_on_ev(u"storage", res);
            if (id == 1209) return get_opener(res);
            if (id == 1210) {
                void *fe = nullptr;
                HRESULT hr = win4_.get_frameElement(&fe);
                if (hr >= 0) {
                    VARIANT rv{}; tt_VariantInit(&rv);
                    if (fe) { rv.vt = VT_DISPATCH; rv.pdispVal = static_cast<IDispatch *>(fe); }
                    else rv.vt = VT_NULL;
                    if (!tt_probe_poke_copy(res, &rv, sizeof rv)) {
                        if (fe) tt::com_release_safe(static_cast<tt::IUnknown *>(fe));
                        return E_POINTER;
                    }
                }
                return hr;
            }
            if (id == 1211 || id == 1212) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_I4; rv.lVal = 0;
                return tt_probe_poke_copy(res, &rv, sizeof rv) ? S_OK : E_POINTER;
            }
            void *obj = nullptr;
            HRESULT hr = DISP_E_MEMBERNOTFOUND;
            if (id == 1157) hr = get_location(&obj);
            else if (id == 1158) hr = get_document(&obj);
            else if (id == 1159) hr = get_navigator(&obj);
            else if (id == 1160) hr = get_screen(&obj);
            else if (id == 1161) hr = get_history(&obj);
            else if (id == 1162) hr = get_Option(&obj);
            else if (id == 1163) hr = get_Image(&obj);
            else if (id == 1166 || id == 1167) { AddRef(); obj = static_cast<IHTMLWindow2_m *>(this); hr = S_OK; }
            else if (id == 1168) { IHTMLWindow2_m *w = nullptr; hr = get_top(&w); obj = w; }
            else if (id == 1169) { IHTMLWindow2_m *w = nullptr; hr = get_parent(&w); obj = w; }
            if (hr >= 0 && obj) {
                VARIANT rv{}; tt_VariantInit(&rv); rv.vt = VT_DISPATCH; rv.pdispVal = static_cast<IDispatch *>(obj);
                if (!tt_probe_poke_copy(res, &rv, sizeof rv)) {
                    tt::com_release_safe(static_cast<tt::IUnknown *>(obj));
                    return E_POINTER;
                }
                return S_OK;
            }
            if (hr != DISP_E_MEMBERNOTFOUND) return hr;
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    struct WinDispExSub final : public IDispatchEx_loc {
        HtmlWindowObj *o_;
        explicit WinDispExSub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) override
        {
            if (!loc_poke_u32(pid, (uint32_t)(DISPID)-1)) return E_POINTER;
            std::u16string nm;
            if (!bstrName || !read_guest_wstr_loc(reinterpret_cast<const WCHAR *>(bstrName), nm))
                return DISP_E_UNKNOWNNAME;
            DISPID local_id = -1;
            HRESULT hr = o_->window_get_dispid(nm, grfdex, &local_id);
            if (hr >= 0 && !loc_poke_u32(pid, (uint32_t)local_id)) return E_POINTER;
            return hr;
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, void *pspCaller) override
        {
            return o_->window_invoke_ex(id, lcid, wFlags, pdp, pvarRes, pei, pspCaller);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) override
        {
            std::u16string nm;
            if (!bstrName || !read_guest_wstr_loc(reinterpret_cast<const WCHAR *>(bstrName), nm)) return S_OK;
            bool ci = (grfdex & 0x8u /* fdexNameCaseInsensitive */) != 0;
            std::u16string lower = ci ? tt_u16_ascii_lower(nm) : std::u16string{};
            if (ci && !nm.empty() && lower.empty()) return E_OUTOFMEMORY;
            std::shared_ptr<VariantBox> dropped;
            {
                tt::SysvScopedLock l(o_->mu_);
                int idx = o_->find_expando_name_locked(nm, lower, ci);
                if (idx >= 0) o_->delete_expando_at_locked((size_t)idx, dropped);
            }
            return S_OK;
        }
        HRESULT WINAPI DeleteMemberByDispID(DISPID id) override
        {
            if (id >= kWinExpandoBase && id < kWinScriptBase) {
                std::shared_ptr<VariantBox> dropped;
                tt::SysvScopedLock l(o_->mu_);
                int idx = o_->find_expando_id_locked(id);
                if (idx >= 0) o_->delete_expando_at_locked((size_t)idx, dropped);
            }
            return S_OK;
        }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p) loc_poke_u32(p, 0u); return S_OK; }
        HRESULT WINAPI GetMemberName(DISPID id, BSTR *p) override
        {
            if (!tt::com_clear(p)) return E_POINTER;
            if (id >= kWinExpandoBase && id < kWinScriptBase) {
                std::u16string nm;
                {
                    tt::SysvScopedLock l(o_->mu_);
                    int idx = o_->find_expando_id_locked(id);
                    if (idx < 0) return DISP_E_MEMBERNOTFOUND;
                    nm = o_->expandos_[(size_t)idx].name;
                }
                return mshtml_alloc_bstr(nm, p);
            }
            if (id >= kWinScriptBase && id <= kWinScriptMax) {
                auto *h = o_->lock_host();
                if (!h) return DISP_E_MEMBERNOTFOUND;
                tt::UnwindUndo h_u(h, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
                HRESULT hr = h->host_script_get_member_name(id, p);
                h_u.end();
                h->host_release_inner();
                return hr;
            }
            if (id >= kWinNamedBase && id <= kWinNamedMax) {
                size_t idx = (size_t)(id - kWinNamedBase);
                std::u16string nm;
                {
                    tt::SysvScopedLock l(o_->mu_);
                    if (idx >= o_->named_elems_.size()) return DISP_E_MEMBERNOTFOUND;
                    nm = o_->named_elems_[idx];
                }
                return mshtml_alloc_bstr(nm, p);
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID id, DISPID *p) override
        {
            if (!p || !loc_poke_u32(p, (uint32_t)(DISPID)-1)) return E_POINTER;
            DISPID next_id = -1;
            {
                tt::SysvScopedLock l(o_->mu_);
                size_t start = (id == -1) ? 0
                    : ((id >= kWinExpandoBase && id < kWinScriptBase) ? o_->next_expando_idx_locked(id)
                                                                       : o_->expandos_.size());
                for (size_t i = start; i < o_->expandos_.size(); i++) {
                    if (!o_->expandos_[i].deleted) {
                        next_id = o_->expandos_[i].id;
                        break;
                    }
                }
            }
            if (next_id != -1) return loc_poke_u32(p, (uint32_t)next_id) ? S_OK : E_POINTER;
            return S_FALSE;
        }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override
        {
            if (!tt::com_clear(p)) return E_POINTER;
            tt::IUnknown *fe = nullptr;
            { tt::ScopedLock l(o_->mu_); fe = o_->frame_element_; }
            if (fe) return tt::com_publish(p, fe);
            return S_OK;
        }
    } dispex_{ this };

    HRESULT invoke_post_message(DISPPARAMS *pdp, void *pspCaller)
    {
        DISPPARAMS dp{};
        if (!pdp || !tt_probe_peek_copy(&dp, pdp, sizeof(DISPPARAMS))) return E_INVALIDARG;
        size_t arg_bytes = 0;
        uintptr_t end_addr = 0;
        if (dp.cArgs < 1 || !dp.rgvarg ||
            !tt::checked_mul((size_t)dp.cArgs, sizeof(VARIANT), &arg_bytes) ||
            !tt::checked_add((uintptr_t)dp.rgvarg, arg_bytes, &end_addr))
            return E_INVALIDARG;
        bool ie9 = is_ie9_mode();
        if (!ie9 && !pspCaller) return (HRESULT)0x80004004u /* E_ABORT */;
        /* DISPPARAMS args are in reverse order: rgvarg[cArgs-1] = msg, rgvarg[0] = targetOrigin */
        VARIANT raw_msg{}, vmsg;
        if (!tt_probe_peek_copy(&raw_msg, &dp.rgvarg[dp.cArgs - 1], sizeof(VARIANT)))
            return E_INVALIDARG;
        if (!mshtml_unwrap_byref(raw_msg, &vmsg)) return E_INVALIDARG;
        std::u16string data, target_orig;
        if (vmsg.vt == VT_BSTR) {
            if (!read_bstr_safe(vmsg.bstrVal, data)) return E_INVALIDARG;
        }
        if (dp.cArgs >= 2) {
            VARIANT raw_orig{}, vorig;
            if (!tt_probe_peek_copy(&raw_orig, &dp.rgvarg[0], sizeof(VARIANT)))
                return E_INVALIDARG;
            if (!mshtml_unwrap_byref(raw_orig, &vorig)) return E_INVALIDARG;
            if (vorig.vt == VT_BSTR && vorig.bstrVal) {
                if (!read_bstr_safe(vorig.bstrVal, target_orig)) return E_INVALIDARG;
            }
        }
        auto *h = lock_host();
        if (!h) return E_FAIL;
        std::u16string cur_url = h->host_get_url();
        auto parsed_cur = tt_mshtml_parse_url(cur_url);
        std::u16string cur_orig = parsed_cur.hierarchical
            ? (parsed_cur.protocol + u"//" + parsed_cur.host)
            : parsed_cur.protocol;
        if (!target_orig.empty() && target_orig != u"*") {
            std::u16string want_orig = tt_mshtml_storage_origin_key(target_orig);
            if (!want_orig.empty() && !cur_orig.empty() && !tt_u16_ieq(want_orig, cur_orig)) {
                h->host_release_inner();
                return S_OK;
            }
        }
        uintptr_t tok = h->host_get_doc_token();
        tt_mshtml_window_post_message(tok, data, cur_orig, static_cast<IDispatch *>(this));
        h->host_release_inner();
        return S_OK;
    }

    bool is_ie9_mode()
    {
        auto *h = lock_host();
        if (!h) return false;
        bool ie9 = h->host_get_document_mode() >= 9.0f;
        h->host_release_inner();
        return ie9;
    }

    HRESULT put_on_ev(const char16_t *nm, const VARIANT &v)
    {
        return tt_mshtml_ev_put_on(ev_store_, nm, v, is_ie9_mode());
    }

    HRESULT get_on_ev(const char16_t *nm, VARIANT *p)
    {
        return tt_mshtml_ev_get_on(ev_store_, nm, p);
    }

    HRESULT schedule_timer_var(VARIANT *expr, LONG msec, bool is_interval, LONG *out_id, VARIANT *lang_v = nullptr)
    {
        if (out_id && !loc_poke_u32(out_id, 0u)) return E_POINTER;
        VARIANT lexpr{};
        if (!expr || !tt_probe_peek_copy(&lexpr, expr, sizeof(VARIANT))) return E_INVALIDARG;
        auto *h = lock_host();
        if (!h) return E_FAIL;
        uintptr_t tok = h->host_get_doc_token();
        h->host_release_inner();
        LONG tid = 0;
        HRESULT hr = E_INVALIDARG;
        if (lexpr.vt == VT_DISPATCH && lexpr.pdispVal) {
            hr = tt_mshtml_window_set_timer(tok, lexpr.pdispVal, msec, is_interval, &tid);
        } else if (lexpr.vt == VT_BSTR) {
            std::u16string code, lang;
            if (read_bstr_safe(lexpr.bstrVal, code)) {
                VARIANT llang{};
                if (lang_v && tt_probe_peek_copy(&llang, lang_v, sizeof(VARIANT)) && llang.vt == VT_BSTR)
                    read_bstr_safe(llang.bstrVal, lang);
                hr = tt_mshtml_window_set_code_timer(tok, code, lang, msec, is_interval, &tid);
            }
        }
        if (hr >= 0 && out_id && !loc_poke_u32(out_id, (uint32_t)tid)) {
            tt_mshtml_window_clear_timer(tid);
            return E_POINTER;
        }
        return hr;
    }

    IMshtmlDocumentHost *lock_host()
    {
        tt::SysvScopedLock l(mu_);
        if (!host_ || !host_->host_try_addref()) return nullptr;
        return host_;
    }

    struct ServiceProvSub final : public IServiceProvider_loc {
        HtmlWindowObj *o_;
        explicit ServiceProvSub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI TT_NOSP QueryService(const GUID &svc, const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE; GUID giid{}, gsvc{};
            if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (!tt_probe_read_guid(tt_refiid_ptr(svc), &gsvc)) return E_POINTER;
            if (gsvc == IID_IHTMLWindow2_m) return o_->QueryInterface(giid, ppv);
            static constexpr GUID IID_IActiveScriptSite_l = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
            if (gsvc == IID_IActiveScriptSite_l) return E_NOINTERFACE;
            auto *h = o_->lock_host();
            if (!h) return E_NOINTERFACE;
            tt::UnwindUndo h_u(h, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
            HRESULT hr = h->host_query_service(gsvc, giid, ppv);
            h_u.end();
            h->host_release_inner();
            return hr;
        }
    };

    struct ProvideClassSub final : public IProvideMultipleClassInfo_loc {
        HtmlWindowObj *o_;
        explicit ProvideClassSub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassInfo(::ITypeInfo **ppTI) override
        {
            if (!tt::com_clear(ppTI)) return E_POINTER;
            return tt_mshtml_create_disp_typeinfo(CLSID_HTMLWindow2_m, ppTI, true);
        }
        HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) override
        {
            if (!pGUID || !tt_poke_zero(pGUID, sizeof(GUID))) return E_POINTER;
            if (dwGuidKind != 1) return E_INVALIDARG;
            return tt_probe_poke_copy(pGUID, &DIID_DispHTMLWindow2_m, sizeof(GUID)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetMultiTypeInfoCount(ULONG *pcti) override
        {
            return loc_poke_u32(pcti, 1u) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI __attribute__((no_stack_protector)) GetInfoOfIndex(ULONG iti, DWORD, ::ITypeInfo **pptiCoClass,
                                      DWORD *pdwTIFlags, ULONG *pcdispidReserved,
                                      GUID *piidPrimary, GUID *piidSource) override
        {
            if (iti != 0) return E_INVALIDARG;
            if ((pptiCoClass && !tt_mem_writable(pptiCoClass, sizeof(*pptiCoClass))) ||
                (pdwTIFlags && !tt_mem_writable(pdwTIFlags, sizeof(*pdwTIFlags))) ||
                (pcdispidReserved && !tt_mem_writable(pcdispidReserved, sizeof(*pcdispidReserved))) ||
                (piidPrimary && !tt_mem_writable(piidPrimary, sizeof(GUID))) ||
                (piidSource && !tt_mem_writable(piidSource, sizeof(GUID))))
                return E_POINTER;
            if (pptiCoClass && !tt_poke_zero(pptiCoClass, sizeof(*pptiCoClass))) return E_POINTER;
            ::ITypeInfo *ti = nullptr;
            if (pptiCoClass) {
                HRESULT hr = tt_mshtml_create_disp_typeinfo(CLSID_HTMLWindow2_m, &ti, true);
                if (hr < 0) return hr;
            }
            if ((pdwTIFlags && !loc_poke_u32(pdwTIFlags, 0u)) ||
                (pcdispidReserved && !loc_poke_u32(pcdispidReserved, 0u)) ||
                (piidPrimary && !tt_probe_poke_copy(piidPrimary, &DIID_DispHTMLWindow2_m, sizeof(GUID))) ||
                (piidSource && !tt_probe_poke_copy(piidSource, &DIID_DispHTMLWindow2_m, sizeof(GUID)))) {
                if (ti) ti->Release();
                return E_POINTER;
            }
            if (pptiCoClass) return tt::com_publish_owned(pptiCoClass, ti);
            return S_OK;
        }
    };

    struct Win3Sub final : public IHTMLWindow3_m {
        HtmlWindowObj *o_;
        explicit Win3Sub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI get_screenLeft(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_screenTop(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI attachEvent(BSTR ev, IDispatch *disp, VARIANT_BOOL *pfResult) override
        {
            return tt_mshtml_ev_attach(o_->ev_store_, ev, disp, pfResult);
        }
        HRESULT WINAPI detachEvent(BSTR ev, IDispatch *disp) override
        {
            return tt_mshtml_ev_detach(o_->ev_store_, ev, disp);
        }
        HRESULT WINAPI setTimeout(VARIANT *expr, LONG msec, VARIANT *lang, LONG *t) override
        {
            return o_->schedule_timer_var(expr, msec, false, t, lang);
        }
        HRESULT WINAPI setInterval(VARIANT *expr, LONG msec, VARIANT *lang, LONG *t) override
        {
            return o_->schedule_timer_var(expr, msec, true, t, lang);
        }
        HRESULT WINAPI print() override { return S_OK; }
        HRESULT WINAPI put_onbeforeprint(VARIANT v) override { return o_->put_on_ev(u"beforeprint", v); }
        HRESULT WINAPI get_onbeforeprint(VARIANT *p) override { return o_->get_on_ev(u"beforeprint", p); }
        HRESULT WINAPI put_onafterprint(VARIANT v) override { return o_->put_on_ev(u"afterprint", v); }
        HRESULT WINAPI get_onafterprint(VARIANT *p) override { return o_->get_on_ev(u"afterprint", p); }
        HRESULT WINAPI get_clipboardData(void **p) override
        {
            return tt_mshtml_create_data_transfer(true, p);
        }
        HRESULT WINAPI showModelessDialog(BSTR, VARIANT *, VARIANT *, void **p) override { if (p) tt::com_clear(p); return E_NOTIMPL; }
    };

    struct Win4Sub final : public IHTMLWindow4_m {
        HtmlWindowObj *o_;
        explicit Win4Sub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI createPopup(VARIANT *, IDispatch **pp) override { if (pp) tt::com_clear(pp); return E_NOTIMPL; }
        HRESULT WINAPI __attribute__((no_stack_protector)) get_frameElement(void **p) override
        {
            if (!p || !tt::com_clear(p)) return E_POINTER;
            auto *h = o_->lock_host();
            if (h) {
                void *fe_out = nullptr;
                HRESULT hr = h->host_get_frame_elem(&fe_out);
                h->host_release_inner();
                if (hr >= 0 && fe_out)
                    return tt::com_publish_guest_owned(p, static_cast<tt::IUnknown *>(fe_out));
            }
            tt::IUnknown *fe = nullptr;
            { tt::SysvScopedLock l(o_->mu_); fe = o_->frame_element_; }
            if (fe) return tt::com_publish(p, fe);
            return S_OK;
        }
    };

    struct Win7Sub final : public IHTMLWindow7_m {
        HtmlWindowObj *o_;
        explicit Win7Sub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI getSelection(void **p) override
        {
            if (!tt::com_clear(p)) return E_POINTER;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            static constexpr GUID kIID_Doc7 = { 0x305104B8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
            tt::IUnknown *doc7 = nullptr;
            HRESULT hr = h->host_qi_doc(kIID_Doc7, reinterpret_cast<void **>(&doc7));
            h->host_release_inner();
            if (hr < 0 || !doc7) return hr < 0 ? hr : E_FAIL;
            tt::CallRefs refs;
            refs.hold(doc7, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            void *fn_gs = nullptr;
            if (!tt_peek_com_slot(doc7, 9, &fn_gs)) return E_FAIL;
            using fn_gs_t = HRESULT (WINAPI *)(tt::IUnknown *, void **);
            { tt::AppCall app; hr = reinterpret_cast<fn_gs_t>(fn_gs)(doc7, p); }
            return hr;
        }
        HRESULT WINAPI getComputedStyle(void *elt, BSTR, void **p) override
        {
            return tt_mshtml_dom_get_computed_style(static_cast<tt::IUnknown *>(elt), p);
        }
        HRESULT WINAPI get_styleMedia(void **p) override { if (!tt::com_clear(p)) return E_POINTER; return E_NOTIMPL; }
        HRESULT WINAPI put_performance(VARIANT v) override
        {
            tt::SelfPin<HtmlWindowObj> self_pin(o_);
            HRESULT hr = S_OK;
            auto box = VariantBox::copy_from(v, &hr);
            if (!box) return hr;
            std::shared_ptr<VariantBox> old;
            {
                tt::SysvScopedLock l(o_->mu_);
                old = std::move(o_->custom_perf_);
                o_->custom_perf_ = std::move(box);
            }
            return S_OK;
        }
        HRESULT WINAPI get_performance(VARIANT *p) override
        {
            if (!loc_poke_var_empty(p)) return E_POINTER;
            std::shared_ptr<VariantBox> box;
            {
                tt::SysvScopedLock l(o_->mu_);
                box = o_->custom_perf_;
            }
            if (box) {
                auto *bh = new (std::nothrow) std::shared_ptr<VariantBox>(std::move(box));
                if (!bh) return E_OUTOFMEMORY;
                tt::UnwindUndo bh_u(bh, drop_sp_box<VariantBox>);
                VARIANT rv{}; tt_VariantInit(&rv);
                HRESULT hr = tt_VariantCopy(&rv, &(*bh)->v);
                bh_u.end();
                drop_sp_box<VariantBox>(bh);
                if (hr >= 0 && !tt_probe_poke_copy(p, &rv, sizeof rv)) {
                    tt_VariantClear(&rv);
                    return E_POINTER;
                }
                return hr;
            }
            HtmlPerformanceObj *perf = o_->ensure_performance();
            if (!perf) return E_OUTOFMEMORY;
            VARIANT rv{}; tt_VariantInit(&rv);
            rv.vt = VT_DISPATCH;
            rv.pdispVal = perf;
            if (!tt_probe_poke_copy(p, &rv, sizeof rv)) {
                perf->Release();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI get_innerWidth(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_innerHeight(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_pageXOffset(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_pageYOffset(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_screenX(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_screenY(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_outerWidth(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_outerHeight(LONG *p) override { return loc_poke_u32(p, 0u) ? S_OK : E_POINTER; }
        #define W7_IMP(nm) \
            HRESULT WINAPI put_##nm(VARIANT v) override { return tt_mshtml_ev_put_on(o_->ev_store_, u"" #nm + 2, v, true); } \
            HRESULT WINAPI get_##nm(VARIANT *p) override { return o_->get_on_ev(u"" #nm + 2, p); }
        TT_WIN7_EVENTS(W7_IMP)
        #undef W7_IMP
    };
    #undef TT_WIN7_EVENTS

    struct EventTargetSub final : public IEventTarget_loc {
        HtmlWindowObj *o_;
        explicit EventTargetSub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return o_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **nm, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, nm, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI addEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) override
        {
            return tt_mshtml_ev_add_listener(o_->ev_store_, type, listener, useCapture);
        }
        HRESULT WINAPI removeEventListener(BSTR type, IDispatch *listener, VARIANT_BOOL useCapture) override
        {
            return tt_mshtml_ev_remove_listener(o_->ev_store_, type, listener, useCapture);
        }
        HRESULT WINAPI dispatchEvent(void *evt, VARIANT_BOOL *pfResult) override
        {
            tt::SelfPin<HtmlWindowObj> self_pin(o_);
            auto *h = o_->lock_host();
            if (!h) {
                if (pfResult) loc_poke_u16(pfResult, (uint16_t)VARIANT_TRUE);
                return E_FAIL;
            }
            tt::UnwindUndo h_u(h, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
            bool ie9 = h->host_get_document_mode() >= 9.0f;
            tt::BoxVec<EventChainNode> chain;
            HRESULT hr = E_OUTOFMEMORY;
            if (chain.v && tt::try_vec_grow(*chain.v, 1u)) {
                chain.v->push_back(EventChainNode{ o_->ev_store_, static_cast<IDispatch *>(o_), false });
                hr = tt_mshtml_dispatch_dom_event_on_chain(*chain.v, evt, h, ie9, pfResult);
            }
            h_u.end();
            h->host_release_inner();
            return hr;
        }
    };

    struct Win5Sub final : public IHTMLWindow5_m {
        HtmlWindowObj *o_;
        explicit Win5Sub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_XMLHttpRequest(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_XMLHttpRequest(VARIANT *p) override
        {
            if (!loc_poke_var_empty(p)) return E_POINTER;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            void *disp = nullptr;
            HRESULT hr = tt_mshtml_create_xhr_factory(h, &disp);
            h->host_release_inner();
            if (hr < 0) return hr;
            VARIANT rv{}; tt_VariantInit(&rv);
            rv.vt = VT_DISPATCH;
            rv.pdispVal = static_cast<IDispatch *>(disp);
            if (!tt_probe_poke_copy(p, &rv, sizeof rv)) {
                if (disp) static_cast<tt::IUnknown *>(disp)->Release();
                return E_POINTER;
            }
            return S_OK;
        }
    };

    struct Win6Sub final : public IHTMLWindow6_m {
        HtmlWindowObj *o_;
        explicit Win6Sub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_XDomainRequest(VARIANT) override { return S_OK; }
        HRESULT WINAPI get_XDomainRequest(VARIANT *p) override
        {
            if (!loc_poke_var_empty(p)) return E_POINTER;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            void *disp = nullptr;
            HRESULT hr = tt_mshtml_create_xdr_factory(h, &disp);
            h->host_release_inner();
            if (hr < 0) return hr;
            VARIANT rv{}; tt_VariantInit(&rv);
            rv.vt = VT_DISPATCH;
            rv.pdispVal = static_cast<IDispatch *>(disp);
            if (!tt_probe_poke_copy(p, &rv, sizeof rv)) {
                if (disp) static_cast<tt::IUnknown *>(disp)->Release();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI get_sessionStorage(IHTMLStorage_m **p) override
        {
            if (!tt::com_clear(p)) return E_POINTER;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            std::u16string url = tt_mshtml_parse_url(h->host_get_url()).href;
            std::u16string orig = tt_mshtml_storage_origin_key(url);
            uintptr_t tok = h->host_get_doc_token();
            h->host_release_inner();
            auto *st = new (std::nothrow) HtmlStorageObj(std::move(orig), false, tok, std::move(url));
            return tt::com_publish_owned(p, static_cast<IHTMLStorage_m *>(st), st);
        }
        HRESULT WINAPI get_localStorage(IHTMLStorage_m **p) override
        {
            if (!tt::com_clear(p)) return E_POINTER;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            std::u16string url = tt_mshtml_parse_url(h->host_get_url()).href;
            std::u16string orig = tt_mshtml_storage_origin_key(url);
            uintptr_t tok = h->host_get_doc_token();
            h->host_release_inner();
            auto *st = new (std::nothrow) HtmlStorageObj(std::move(orig), true, tok, std::move(url));
            return tt::com_publish_owned(p, static_cast<IHTMLStorage_m *>(st), st);
        }
        HRESULT WINAPI put_onhashchange(VARIANT v) override { return o_->put_on_ev(u"hashchange", v); }
        HRESULT WINAPI get_onhashchange(VARIANT *p) override { return o_->get_on_ev(u"hashchange", p); }
        HRESULT WINAPI get_maxConnectionsPerServer(LONG *p) override { return loc_poke_u32(p, 6u) ? S_OK : E_POINTER; }
        HRESULT WINAPI postMessage(BSTR, VARIANT) override
        {
            /* Direct vtable postMessage without caller script site returns E_ABORT on IE/Win11 (events.c:3258) */
            return (HRESULT)0x80004004u /* E_ABORT */;
        }
        HRESULT WINAPI toStaticHTML(BSTR bstrHTML, BSTR *pbstrStaticHTML) override
        {
            std::u16string s;
            if (!read_bstr_safe(bstrHTML, s)) return E_INVALIDARG;
            return mshtml_alloc_bstr(s, pbstrStaticHTML);
        }
        HRESULT WINAPI put_onmessage(VARIANT v) override { return o_->put_on_ev(u"message", v); }
        HRESULT WINAPI get_onmessage(VARIANT *p) override { return o_->get_on_ev(u"message", p); }
        HRESULT WINAPI msWriteProfilerMark(BSTR) override { return S_OK; }
    };

    struct ObjIdentSub final : public IObjectIdentity_loc {
        HtmlWindowObj *o_;
        explicit ObjIdentSub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI IsEqualObject(tt::IUnknown *punk) override
        {
            if (!punk || !tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
            tt::SelfPin<HtmlWindowObj> self_pin(o_);
            tt::IUnknown *other_sp = nullptr;
            GUID g_sp = IID_IServiceProvider_loc;
            HRESULT hr = E_NOINTERFACE;
            { tt::AppCall app; hr = punk->QueryInterface(g_sp, reinterpret_cast<void **>(&other_sp)); }
            if (hr < 0 || !other_sp) return E_NOINTERFACE;
            bool eq = (other_sp == static_cast<tt::IUnknown *>(&o_->service_prov_));
            if (tt_probe_com_iface(other_sp, 3, true)) { tt::AppCall app; other_sp->Release(); }
            return eq ? S_OK : S_FALSE;
        }
    } obj_ident_{ this };

    ProvideClassSub provide_cls_{ this };
    ServiceProvSub service_prov_{ this };
    Win3Sub win3_{ this };
    struct PrivWinSub final : public IHTMLPrivateWindow_m {
        HtmlWindowObj *o_;
        explicit PrivWinSub(HtmlWindowObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI SuperNavigate(BSTR url, BSTR, BSTR, BSTR, VARIANT *, VARIANT *, ULONG) override
        {
            std::u16string u;
            if (url && !read_guest_wstr_loc(reinterpret_cast<const WCHAR *>(url), u)) return E_INVALIDARG;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            tt::UnwindUndo h_u(h, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
            bool is_js = (u.size() >= 11 && tt_u16_ascii_ieq(u.substr(0, 11), "javascript:"));
            if (is_js) {
                std::u16string js_code = u.substr(11);
                if (!js_code.empty()) h->host_exec_script(js_code, u"javascript", nullptr, false);
            } else if (!u.empty()) {
                h->host_set_url(u);
            }
            h->host_post_nav_ready(is_js);
            h_u.end();
            h->host_release_inner();
            return S_OK;
        }
        HRESULT WINAPI GetPendingUrl(BSTR *url) override
        {
            if (!tt::com_clear(url)) return E_POINTER;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            std::u16string u = h->host_get_url();
            h->host_release_inner();
            return mshtml_alloc_bstr(u, url);
        }
        HRESULT WINAPI SetPICSTarget(void *) override { return E_NOTIMPL; }
        HRESULT WINAPI PICSComplete(int) override { return E_NOTIMPL; }
        HRESULT WINAPI FindWindowByName(const WCHAR *name, IHTMLWindow2_m **ret) override
        {
            if (!tt::com_clear(ret)) return E_POINTER;
            if (!name) return S_OK;
            std::u16string target;
            if (!read_guest_wstr_loc(name, target) || target.empty()) return S_OK;
            bool own_match = false;
            { tt::SysvScopedLock l(o_->mu_); own_match = !o_->name_.empty() && target == o_->name_; }
            if (target == u"_self" || target == u"_top" || target == u"_parent" || own_match)
                return tt::com_publish(ret, static_cast<IHTMLWindow2_m *>(o_), o_);
            return S_OK;
        }
        HRESULT WINAPI GetAddressBarUrl(BSTR *url) override
        {
            if (!tt::com_clear(url)) return E_POINTER;
            auto *h = o_->lock_host();
            if (!h) return E_FAIL;
            std::u16string u = h->host_get_url();
            h->host_release_inner();
            return mshtml_alloc_bstr(u, url);
        }
    };

    Win4Sub win4_{ this };
    Win5Sub win5_{ this };
    Win6Sub win6_{ this };
    Win7Sub win7_{ this };
    PrivWinSub priv_win_{ this };
    EventTargetSub event_target_{ this };

    HtmlNavigatorObj *ensure_navigator()
    {
        tt::SysvScopedLock l(mu_);
        if (!nav_) nav_ = new (std::nothrow) HtmlNavigatorObj();
        if (nav_) nav_->add_ref();
        return nav_;
    }
    HtmlScreenObj *ensure_screen()
    {
        tt::SysvScopedLock l(mu_);
        if (!screen_) screen_ = new (std::nothrow) HtmlScreenObj();
        if (screen_) screen_->add_ref();
        return screen_;
    }
    HtmlHistoryObj *ensure_history()
    {
        auto *h = lock_host();
        auto *r = new (std::nothrow) HtmlHistoryObj(h);
        if (h) h->host_release_inner();
        return r;
    }
    HtmlPerformanceObj *ensure_performance()
    {
        auto *h = lock_host();
        if (!h) return nullptr;
        auto *p = new (std::nothrow) HtmlPerformanceObj(h);
        h->host_release_inner();
        return p;
    }

    ~HtmlWindowObj()
    {
        pthread_mutex_destroy(&mu_);
    }

public:
    explicit HtmlWindowObj(IMshtmlDocumentHost *host, bool weak_host = false) : host_(host), weak_host_(weak_host)
    {
        if (host_ && !weak_host_) host_->host_addref();
    }

    void detach_host()
    {
        tt::CallRefs refs;
        IMshtmlDocumentHost *dead = nullptr;
        IMshtmlDocumentHost *rel = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            dead = host_;
            if (host_ && !weak_host_) rel = host_;
            host_ = nullptr;
        }
        if (rel) refs.hold(rel, [](void *p) { if (!tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release(); });
        erase_host_history(dead);
        clear_expandos();
    }

    void clear_expandos()
    {
        tt::CallRefs refs;
        auto *dropped = new (std::nothrow) std::vector<WinExpando>();
        auto *dropped_perf = new (std::nothrow) std::shared_ptr<VariantBox>();
        if (dropped) refs.hold(dropped, drop_vec_box<WinExpando>);
        if (dropped_perf) refs.hold(dropped_perf, drop_sp_box<VariantBox>);
        std::vector<WinExpando> fb;
        std::shared_ptr<VariantBox> fb_perf;
        {
            tt::SysvScopedLock l(mu_);
            if (dropped) dropped->swap(expandos_); else fb.swap(expandos_);
            expando_idx_.clear();
            expando_ci_idx_.clear();
            expando_deleted_ = 0;
            expando_ci_dups_ = 0;
            expandos_compacted_ = false;
            next_expando_id_ = kWinExpandoBase;
            named_elems_.clear();
            named_elem_idx_.clear();
            if (dropped_perf) *dropped_perf = std::move(custom_perf_); else fb_perf = std::move(custom_perf_);
        }
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        void *iface = nullptr;
        if (giid == IID_IUnknown || giid == IID_IDispatch_loc ||
            giid == IID_IHTMLFramesCollection2_m || giid == IID_IHTMLWindow2_m)
            iface = static_cast<IHTMLWindow2_m *>(this);
        else if (giid == IID_IDispatchEx_loc)
            iface = static_cast<IDispatchEx_loc *>(&dispex_);
        else if (giid == IID_IProvideClassInfo_loc || giid == IID_IProvideClassInfo2_loc || giid == IID_IProvideMultipleClassInfo_loc)
            iface = static_cast<IProvideMultipleClassInfo_loc *>(&provide_cls_);
        else if (giid == IID_IServiceProvider_loc)
            iface = static_cast<IServiceProvider_loc *>(&service_prov_);
        else if (giid == IID_IHTMLWindow3_m)
            iface = static_cast<IHTMLWindow3_m *>(&win3_);
        else if (giid == IID_IHTMLWindow4_m)
            iface = static_cast<IHTMLWindow4_m *>(&win4_);
        else if (giid == IID_IHTMLWindow5_m)
            iface = static_cast<IHTMLWindow5_m *>(&win5_);
        else if (giid == IID_IHTMLWindow6_m)
            iface = static_cast<IHTMLWindow6_m *>(&win6_);
        else if (giid == IID_IHTMLWindow7_m)
            iface = static_cast<IHTMLWindow7_m *>(&win7_);
        else if (giid == IID_IHTMLPrivateWindow_m)
            iface = static_cast<IHTMLPrivateWindow_m *>(&priv_win_);
        else if (giid == IID_IObjectIdentity_loc)
            iface = static_cast<IObjectIdentity_loc *>(&obj_ident_);
        else if (giid == IID_IEventTarget_loc) {
            auto *h = lock_host();
            bool ie9 = h && h->host_get_document_mode() >= 9.0f;
            if (h) h->host_release_inner();
            if (ie9) iface = static_cast<IEventTarget_loc *>(&event_target_);
        }
        if (iface) return tt::com_publish(ppv, iface, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    static void destroy(void *raw)
    {
        auto *self = static_cast<HtmlWindowObj *>(raw);
        if (!self) return;
        if (!tt_unwind_ending &&
            (self->nav_ || self->screen_ || self->perf_ || self->custom_perf_ ||
             self->ev_store_ || !self->expandos_.empty() || (self->host_ && !self->weak_host_))) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (HtmlNavigatorObj *n = self->nav_) {
                self->nav_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->Release();
            }
            if (HtmlScreenObj *s = self->screen_) {
                self->screen_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                s->Release();
            }
            if (HtmlPerformanceObj *pf = self->perf_) {
                self->perf_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                pf->Release();
            }
            if (self->custom_perf_) {
                std::shared_ptr<VariantBox> cp;
                cp.swap(self->custom_perf_);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cp.reset();
            }
            if (self->ev_store_) {
                std::shared_ptr<EventTargetStore> es;
                es.swap(self->ev_store_);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                es.reset();
            }
            while (!self->expandos_.empty()) {
                WinExpando ex = std::move(self->expandos_.back());
                self->expandos_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                ex.val.reset();
            }
            if (self->host_ && !self->weak_host_) {
                IMshtmlDocumentHost *h = self->host_;
                self->host_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                h->host_release();
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(HtmlWindowObj *p) { destroy(p); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_cold(this);
        return (ULONG)r;
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return loc_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ::ITypeInfo **ti) override
    {
        if (!tt::com_clear(ti)) return E_POINTER;
        return (i == 0) ? tt_mshtml_create_disp_typeinfo(DIID_DispHTMLWindow2_m, ti) : (HRESULT)0x8002000Bu;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        if (!tt_probe_read_array(names, cNames, sizeof(WCHAR *)) ||
            !tt_probe_write_array(ids, cNames, sizeof(DISPID))) return E_POINTER;
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
        std::u16string nm;
        if (!read_guest_wstr_loc(name0, nm)) return loc_poke_u32(&ids[0], (uint32_t)(DISPID)-1) ? DISP_E_UNKNOWNNAME : E_POINTER;
        DISPID local_id = -1;
        HRESULT hr = window_get_dispid(nm, 0x8u /* fdexNameCaseInsensitive */, &local_id);
        if (hr >= 0) return loc_poke_u32(&ids[0], (uint32_t)local_id) ? S_OK : E_POINTER;
        for (UINT i = 0; i < cNames; i++) {
            if (!loc_poke_u32(&ids[i], (uint32_t)(DISPID)-1)) return E_POINTER;
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID lcid, WORD flags, DISPPARAMS *pdp, VARIANT *res, EXCEPINFO *pei, UINT *) override
    {
        return window_invoke_ex(id, lcid, flags, pdp, res, pei, nullptr);
    }

    /* IHTMLFramesCollection2 */
    HRESULT WINAPI item(VARIANT *pvarIndex, VARIANT *pvarResult) override
    {
        if (!pvarResult || !tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
        tt::DispResult result(pvarResult);
        auto *h = lock_host();
        if (!h) return E_INVALIDARG;
        HRESULT hr = h->host_frame_item(pvarIndex, pvarResult);
        h->host_release_inner();
        return hr;
    }
    HRESULT WINAPI get_length(LONG *p) override
    {
        if (!p || !loc_poke_u32(p, 0u)) return E_POINTER;
        auto *h = lock_host();
        if (!h) return S_OK;
        LONG cnt = h->host_frame_count();
        h->host_release_inner();
        return loc_poke_u32(p, (uint32_t)cnt) ? S_OK : E_POINTER;
    }

    /* IHTMLWindow2 */
    HRESULT WINAPI get_frames(IHTMLFramesCollection2_m **p) override
    {
        return tt::com_publish(p, static_cast<IHTMLFramesCollection2_m *>(this), this);
    }
    HRESULT WINAPI put_defaultStatus(BSTR v) override
    {
        std::u16string s; if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        tt::SysvScopedLock l(mu_); default_status_ = std::move(s); return S_OK;
    }
    HRESULT WINAPI get_defaultStatus(BSTR *p) override
    {
        std::u16string s; { tt::SysvScopedLock l(mu_); s = default_status_; }
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI put_status(BSTR v) override
    {
        std::u16string s; if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        tt::SysvScopedLock l(mu_); status_ = std::move(s); return S_OK;
    }
    HRESULT WINAPI get_status(BSTR *p) override
    {
        std::u16string s; { tt::SysvScopedLock l(mu_); s = status_; }
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI setTimeout(BSTR expression, LONG msec, VARIANT *language, LONG *timerID) override
    {
        if (!loc_poke_u32(timerID, 0u)) return E_POINTER;
        std::u16string code, lang;
        if (!read_bstr_safe(expression, code)) return E_INVALIDARG;
        VARIANT llang{};
        if (language && tt_probe_peek_copy(&llang, language, sizeof(VARIANT)) && llang.vt == VT_BSTR)
            read_bstr_safe(llang.bstrVal, lang);
        auto *h = lock_host();
        if (!h) return E_FAIL;
        uintptr_t tok = h->host_get_doc_token();
        LONG tid = 0;
        HRESULT hr = tt_mshtml_window_set_code_timer(tok, code, lang, msec, false, &tid);
        h->host_release_inner();
        if (hr >= 0 && !loc_poke_u32(timerID, (uint32_t)tid)) {
            tt_mshtml_window_clear_timer(tid);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI clearTimeout(LONG id) override { return tt_mshtml_window_clear_timer(id); }
    HRESULT WINAPI alert(BSTR) override { return S_OK; }
    HRESULT WINAPI confirm(BSTR, VARIANT_BOOL *confirmed) override
    {
        return loc_poke_u16(confirmed, (uint16_t)VARIANT_FALSE) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI prompt(BSTR, BSTR, VARIANT *textdata) override
    {
        if (!textdata || !tt_poke_zero(textdata, sizeof(*textdata))) return E_POINTER;
        return loc_poke_u16(&textdata->vt, (uint16_t)VT_NULL) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Image(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        auto *h = lock_host();
        if (!h) return E_FAIL;
        auto *obj = new (std::nothrow) HtmlImageFactoryObj(h);
        h->host_release_inner();
        return tt::com_publish_owned(p, obj);
    }
    HRESULT WINAPI get_location(void **p) override
    {
        auto *h = lock_host();
        if (!h) return tt_mshtml_create_location(nullptr, IID_IHTMLLocation_m, p);
        HRESULT hr = tt_mshtml_create_location(h, IID_IHTMLLocation_m, p);
        h->host_release_inner();
        return hr;
    }
    HRESULT WINAPI get_history(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        return tt::com_publish_owned(p, ensure_history());
    }
    HRESULT WINAPI close() override
    {
        { tt::SysvScopedLock l(mu_); closed_ = true; }
        auto *h = lock_host();
        if (h) {
            HWND hw = h->host_get_doc_hwnd();
            h->host_release_inner();
            if (hw) {
                auto pm = (BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))TT_CACHED_BUILTIN("user32", "PostMessageW");
                if (pm) pm(hw, 0x0010u /* WM_CLOSE */, 0, 0);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI put_opener(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_opener(VARIANT *p) override { return loc_poke_var_empty(p) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_navigator(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        return tt::com_publish_owned(p, ensure_navigator());
    }
    HRESULT WINAPI put_name(BSTR v) override
    {
        std::u16string s; if (!read_bstr_safe(v, s)) return E_INVALIDARG;
        tt::SysvScopedLock l(mu_); name_ = std::move(s); return S_OK;
    }
    HRESULT WINAPI get_name(BSTR *p) override
    {
        std::u16string s; { tt::SysvScopedLock l(mu_); s = name_; }
        return mshtml_alloc_bstr(s, p);
    }
    HRESULT WINAPI get_parent(IHTMLWindow2_m **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        auto *h = lock_host();
        if (h) {
            void *pw = nullptr;
            HRESULT hr = h->host_get_parent_frame_win(&pw);
            h->host_release_inner();
            if (hr == S_OK && pw)
                return tt::com_publish_owned(p, static_cast<IHTMLWindow2_m *>(pw));
        }
        return tt::com_publish(p, static_cast<IHTMLWindow2_m *>(this), this);
    }
    HRESULT WINAPI open(BSTR, BSTR, BSTR, VARIANT_BOOL, IHTMLWindow2_m **pomWindowResult) override
    {
        if (pomWindowResult && !tt::com_clear(pomWindowResult)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI TT_NOSP get_self(IHTMLWindow2_m **p) override
    {
        return tt::com_publish(p, static_cast<IHTMLWindow2_m *>(this), this);
    }
    HRESULT WINAPI get_top(IHTMLWindow2_m **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        IHTMLWindow2_m *cur = this;
        cur->AddRef();
        std::unordered_set<IHTMLWindow2_m *> seen;
        if (!tt::try_hash_insert_probe(seen)) { cur->Release(); return E_OUTOFMEMORY; }
        seen.insert(cur);
        for (;;) {
            IHTMLWindow2_m *par = nullptr;
            if (cur->get_parent(&par) < 0 || !par || par == cur) {
                if (par) par->Release();
                break;
            }
            if (seen.count(par)) {
                par->Release();
                break;
            }
            if (!tt::try_hash_insert_probe(seen)) {
                par->Release();
                cur->Release();
                return E_OUTOFMEMORY;
            }
            seen.insert(par);
            cur->Release();
            cur = par;
        }
        return tt::com_publish_owned(p, cur);
    }
    HRESULT WINAPI TT_NOSP get_window(IHTMLWindow2_m **p) override
    {
        return tt::com_publish(p, static_cast<IHTMLWindow2_m *>(this), this);
    }
    HRESULT WINAPI navigate(BSTR url) override
    {
        std::u16string s; if (!read_bstr_safe(url, s)) return E_INVALIDARG;
        if (!s.empty()) {
            auto *h = lock_host();
            if (h) {
                tt::UnwindUndo h_u(h, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
                if (s.size() >= 11 && tt_u16_ascii_ieq(s.substr(0, 11), "javascript:")) {
                    std::u16string js_code = s.substr(11);
                    if (!js_code.empty()) h->host_exec_script(js_code, u"javascript", nullptr, false);
                } else {
                    h->host_set_url(tt_mshtml_parse_url(s).href);
                }
                h_u.end();
                h->host_release_inner();
            }
        }
        return S_OK;
    }
    HRESULT WINAPI put_onfocus(VARIANT v) override { return put_on_ev(u"focus", v); }
    HRESULT WINAPI get_onfocus(VARIANT *p) override { return get_on_ev(u"focus", p); }
    HRESULT WINAPI put_onblur(VARIANT v) override { return put_on_ev(u"blur", v); }
    HRESULT WINAPI get_onblur(VARIANT *p) override { return get_on_ev(u"blur", p); }
    HRESULT WINAPI put_onload(VARIANT v) override { return put_on_ev(u"load", v); }
    HRESULT WINAPI get_onload(VARIANT *p) override { return get_on_ev(u"load", p); }
    HRESULT WINAPI put_onbeforeunload(VARIANT v) override { return put_on_ev(u"beforeunload", v); }
    HRESULT WINAPI get_onbeforeunload(VARIANT *p) override { return get_on_ev(u"beforeunload", p); }
    HRESULT WINAPI put_onunload(VARIANT v) override { return put_on_ev(u"unload", v); }
    HRESULT WINAPI get_onunload(VARIANT *p) override { return get_on_ev(u"unload", p); }
    HRESULT WINAPI put_onhelp(VARIANT v) override { return put_on_ev(u"help", v); }
    HRESULT WINAPI get_onhelp(VARIANT *p) override { return get_on_ev(u"help", p); }
    HRESULT WINAPI put_onerror(VARIANT v) override { return put_on_ev(u"error", v); }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return get_on_ev(u"error", p); }
    HRESULT WINAPI put_onresize(VARIANT v) override { return put_on_ev(u"resize", v); }
    HRESULT WINAPI get_onresize(VARIANT *p) override { return get_on_ev(u"resize", p); }
    HRESULT WINAPI put_onscroll(VARIANT v) override { return put_on_ev(u"scroll", v); }
    HRESULT WINAPI get_onscroll(VARIANT *p) override { return get_on_ev(u"scroll", p); }
    HRESULT WINAPI get_document(void **p) override
    {
        auto *h = lock_host();
        if (!h) { if (p) tt::com_clear(p); return E_FAIL; }
        HRESULT hr = h->host_qi_doc(IID_IHTMLDocument2_loc, p);
        h->host_release_inner();
        return hr;
    }
    HRESULT WINAPI get_event(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        auto *h = lock_host();
        if (!h) return S_OK;
        auto cur = h->host_current_event();
        h->host_release_inner();
        if (!cur) return S_OK;
        return tt_mshtml_wrap_html_event_obj(cur, p);
    }
    HRESULT WINAPI get__newEnum(tt::IUnknown **p) override { if (!tt::com_clear(p)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI showModalDialog(BSTR, VARIANT *, VARIANT *, VARIANT *varArgOut) override
    {
        if (varArgOut) loc_poke_var_empty(varArgOut);
        return E_NOTIMPL;
    }
    HRESULT WINAPI showHelp(BSTR, VARIANT, BSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI get_screen(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        return tt::com_publish_owned(p, ensure_screen());
    }
    HRESULT WINAPI get_Option(void **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        auto *h = lock_host();
        if (!h) return E_FAIL;
        auto *obj = new (std::nothrow) HtmlOptionFactoryObj(h);
        h->host_release_inner();
        return tt::com_publish_owned(p, obj);
    }
    HRESULT WINAPI focus() override
    {
        auto *h = lock_host();
        if (h) { h->host_focus_window(); h->host_release_inner(); }
        return S_OK;
    }
    HRESULT WINAPI get_closed(VARIANT_BOOL *p) override
    {
        if (!p) return E_POINTER;
        bool c = false;
        { tt::ScopedLock l(mu_); c = closed_; }
        return loc_poke_u16(p, (uint16_t)(c ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI blur() override { return S_OK; }
    HRESULT WINAPI scroll(LONG x, LONG y) override { return scrollTo(x, y); }
    HRESULT WINAPI get_clientInformation(void **p) override { return get_navigator(p); }
    HRESULT WINAPI setInterval(BSTR expression, LONG msec, VARIANT *language, LONG *timerID) override
    {
        if (!loc_poke_u32(timerID, 0u)) return E_POINTER;
        std::u16string code, lang;
        if (!read_bstr_safe(expression, code)) return E_INVALIDARG;
        VARIANT llang{};
        if (language && tt_probe_peek_copy(&llang, language, sizeof(VARIANT)) && llang.vt == VT_BSTR)
            read_bstr_safe(llang.bstrVal, lang);
        auto *h = lock_host();
        if (!h) return E_FAIL;
        uintptr_t tok = h->host_get_doc_token();
        LONG tid = 0;
        HRESULT hr = tt_mshtml_window_set_code_timer(tok, code, lang, msec, true, &tid);
        h->host_release_inner();
        if (hr >= 0 && !loc_poke_u32(timerID, (uint32_t)tid)) {
            tt_mshtml_window_clear_timer(tid);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI clearInterval(LONG id) override { return tt_mshtml_window_clear_timer(id); }
    HRESULT WINAPI put_offscreenBuffering(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_offscreenBuffering(VARIANT *p) override { return loc_poke_var_empty(p) ? S_OK : E_POINTER; }
    HRESULT WINAPI execScript(BSTR scode, BSTR language, VARIANT *pvarRet) override
    {
        if (pvarRet && !tt_mem_writable(pvarRet, sizeof(VARIANT))) return E_POINTER;
        std::u16string code, lang;
        if (!read_bstr_safe(scode, code)) return E_INVALIDARG;
        if (language && !read_bstr_safe(language, lang)) return E_INVALIDARG;
        auto *h = lock_host();
        if (!h) return E_FAIL;
        tt::UnwindUndo h_u(h, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
        HRESULT hr = h->host_exec_script(code, lang, pvarRet, false);
        h_u.end();
        h->host_release_inner();
        return hr;
    }
    HRESULT WINAPI toString(BSTR *String) override { return mshtml_alloc_bstr(u"[object Window]", String); }
    bool apply_win_rect(LONG x, LONG y, LONG w, LONG h, UINT flags)
    {
        auto *host = lock_host();
        if (!host) return false;
        HWND hw = host->host_get_doc_hwnd();
        host->host_release_inner();
        if (!hw) return false;
        auto swp = (BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT))TT_CACHED_BUILTIN("user32", "SetWindowPos");
        if (swp) swp(hw, nullptr, (int)x, (int)y, (int)w, (int)h, flags | 0x0014u /* SWP_NOZORDER | SWP_NOACTIVATE */);
        return true;
    }
    HRESULT WINAPI scrollBy(LONG dx, LONG dy) override
    {
        tt::ScopedLock l(mu_);
        scroll_x_ = std::max<LONG>(0, scroll_x_ + dx);
        scroll_y_ = std::max<LONG>(0, scroll_y_ + dy);
        return S_OK;
    }
    HRESULT WINAPI scrollTo(LONG x, LONG y) override
    {
        tt::ScopedLock l(mu_);
        scroll_x_ = std::max<LONG>(0, x);
        scroll_y_ = std::max<LONG>(0, y);
        return S_OK;
    }
    HRESULT WINAPI moveTo(LONG x, LONG y) override
    {
        { tt::SysvScopedLock l(mu_); win_x_ = x; win_y_ = y; }
        return apply_win_rect(x, y, 0, 0, 0x0001u /* SWP_NOSIZE */) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI moveBy(LONG dx, LONG dy) override
    {
        LONG nx, ny;
        { tt::SysvScopedLock l(mu_); win_x_ += dx; win_y_ += dy; nx = win_x_; ny = win_y_; }
        return apply_win_rect(nx, ny, 0, 0, 0x0001u /* SWP_NOSIZE */) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI resizeTo(LONG w, LONG h) override
    {
        LONG nw = std::max<LONG>(1, w), nh = std::max<LONG>(1, h);
        { tt::SysvScopedLock l(mu_); win_w_ = nw; win_h_ = nh; }
        return apply_win_rect(0, 0, nw, nh, 0x0002u /* SWP_NOMOVE */) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI resizeBy(LONG dw, LONG dh) override
    {
        LONG nw, nh;
        { tt::SysvScopedLock l(mu_); win_w_ = std::max<LONG>(1, win_w_ + dw); win_h_ = std::max<LONG>(1, win_h_ + dh); nw = win_w_; nh = win_h_; }
        return apply_win_rect(0, 0, nw, nh, 0x0002u /* SWP_NOMOVE */) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI get_external(IDispatch **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        tt::SelfPin<HtmlWindowObj> self_pin(this);
        auto *h = lock_host();
        if (!h) return S_OK;
        tt::UnwindUndo h_u(h, [](void *x) { static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
        IDocHostUIHandler_loc *uih = nullptr;
        HRESULT got = h->host_get_client_site(IID_IDocHostUIHandler_loc, reinterpret_cast<void **>(&uih));
        h_u.end();
        h->host_release_inner();
        if (got < 0 || !uih) return S_OK;
        tt::UnwindUndo uih_u(uih, [](void *x) { tt::com_release_safe(static_cast<IDocHostUIHandler_loc *>(x)); });
        IDispatch *ext = nullptr;
        HRESULT hr = E_FAIL;
        if (tt_probe_com_slots(uih, {15})) {
            tt::AppCall app; hr = uih->GetExternal(&ext);
        }
        tt::UnwindUndo ext_u((hr >= 0) ? ext : nullptr, [](void *x) { if (x) tt::com_release_safe(static_cast<IDispatch *>(x)); });
        uih_u.end();
        tt::com_release_safe(uih);
        if (hr == E_NOINTERFACE) {
            ext_u.end();
            return tt::com_clear(p) ? S_OK : E_POINTER;
        }
        if (hr >= 0) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), ext)) {
                ext_u.end();
                if (ext) tt::com_release_safe(ext);
                return E_POINTER;
            }
        }
        ext_u.end();
        return hr;
    }

    std::shared_ptr<EventTargetStore> event_store() const { return ev_store_; }

    void deliver_message(const std::u16string &data, const std::u16string &origin, IDispatch *source_win)
    {
        auto *h = lock_host();
        tt::UnwindUndo h_u(h, [](void *x) { if (x) static_cast<IMshtmlDocumentHost *>(x)->host_release_inner(); });
        bool ie9 = h ? (h->host_get_document_mode() >= 9.0f) : true;
        auto ev = tt_mshtml_make_message_event_data(data, origin, source_win);
        if (ev) {
            struct MsgState {
                std::shared_ptr<EventData> ev;
                std::vector<EventChainNode> chain;
            };
            tt::Box<MsgState> st;
            if (st) {
                st->ev = std::move(ev);
                tt_mshtml_event_set_src_and_target(st->ev, nullptr, static_cast<IDispatch *>(this));
                if (tt::try_vec_grow(st->chain, st->chain.size() + 1u)) {
                    st->chain.push_back(EventChainNode{ ev_store_, static_cast<IDispatch *>(this), false });
                    tt_mshtml_dispatch_event(st->ev, st->chain, h, false, ie9);
                }
            }
        }
        h_u.end();
        if (h) h->host_release_inner();
    }
};

void tt_mshtml_window_deliver_message(void *win, const std::u16string &data,
                                      const std::u16string &origin, IDispatch *source_win)
{
    if (!win) return;
    auto *obj = static_cast<HtmlWindowObj *>(static_cast<IHTMLWindow2_m *>(win));
    tt::SelfPin<HtmlWindowObj> pin(obj);
    obj->deliver_message(data, origin, source_win);
}

std::shared_ptr<EventTargetStore> tt_mshtml_window_event_store(void *win)
{
    if (!win) return nullptr;
    return static_cast<HtmlWindowObj *>(static_cast<IHTMLWindow2_m *>(win))->event_store();
}

IDispatch *tt_mshtml_window_raw_dispatch(void *win)
{
    if (!win) return nullptr;
    return static_cast<IDispatch *>(static_cast<IHTMLWindow2_m *>(win));
}

HRESULT tt_mshtml_create_window(IMshtmlDocumentHost *host, const GUID &iid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!host) return E_INVALIDARG;
    auto *obj = new (std::nothrow) HtmlWindowObj(host, false);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, ppv);
    obj->Release();
    return hr;
}

HRESULT tt_mshtml_create_owned_window(IMshtmlDocumentHost *host, void **out_win)
{
    if (!out_win || !host) return E_INVALIDARG;
    auto *obj = new (std::nothrow) HtmlWindowObj(host, true);
    if (!obj) return E_OUTOFMEMORY;
    *out_win = static_cast<IHTMLWindow2_m *>(obj);
    return S_OK;
}

void tt_mshtml_detach_owned_window(void *win)
{
    if (!win) return;
    auto *obj = static_cast<HtmlWindowObj *>(static_cast<IHTMLWindow2_m *>(win));
    tt::CallRefs refs;
    refs.hold(obj, [](void *p) { if (!tt_unwind_ending) static_cast<HtmlWindowObj *>(p)->Release(); });
    obj->detach_host();
}

void tt_mshtml_window_clear_expandos(void *win)
{
    if (!win) return;
    auto *obj = static_cast<HtmlWindowObj *>(static_cast<IHTMLWindow2_m *>(win));
    obj->clear_expandos();
}

} // namespace tt_mshtml
