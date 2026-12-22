#pragma once

#include "titania.h"
#include "com.h"
#include "oaidl.h"
#include "oleauto.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"

#include <string>

namespace tt_mshtml {

/* Internal C++ host bridge implemented by HtmlDocumentObj (never exposed to guest code). */
struct IMshtmlDocumentHost {
    virtual ~IMshtmlDocumentHost() = default;
    virtual void host_addref() = 0;
    virtual void host_release() = 0;
    virtual std::u16string host_get_url() = 0;
    virtual void host_set_url(const std::u16string &url) = 0;
    virtual HRESULT host_qi_doc(const GUID &iid, void **ppv) = 0;
    virtual void host_fire_readystate_notify() = 0;
};

struct MshtmlParsedUrl {
    std::u16string href;
    std::u16string protocol;
    std::u16string host;
    std::u16string hostname;
    std::u16string port;
    std::u16string pathname; /* IE/Win11 IHTMLLocation pathname (leading '/' stripped for hierarchical URLs) */
    std::u16string search;
    std::u16string hash;
    bool hierarchical = false;
    bool has_host = false;
    bool has_port = false;
    bool has_search = false;
    bool has_hash = false;
};

/* URL canonicalization & component parsing (src/mshtml_location.cpp) */
MshtmlParsedUrl tt_mshtml_parse_url(const std::u16string &raw_url);
std::u16string tt_mshtml_storage_origin_key(const std::u16string &raw_url);

/* Modular factories (src/mshtml_location.cpp & src/mshtml_xhr.cpp) */
HRESULT tt_mshtml_create_location(IMshtmlDocumentHost *host, const GUID &iid, void **ppv);
HRESULT tt_mshtml_create_window(IMshtmlDocumentHost *host, const GUID &iid, void **ppv);
HRESULT tt_mshtml_create_xhr_factory(IMshtmlDocumentHost *host, void **ppv);
HRESULT tt_mshtml_create_xdr_factory(IMshtmlDocumentHost *host, void **ppv);

/* Shared message-window helper for apartment-thread delivery (src/mshtml_xhr.cpp) */
void tt_mshtml_post_doc_ready(IMshtmlDocumentHost *host);

/* Shared minimal ITypeInfo returning a dispinterface GUID (src/mshtml_xhr.cpp) */
HRESULT tt_mshtml_create_disp_typeinfo(const GUID &diid, ::ITypeInfo **out);

/* Shared QI & BSTR helpers */
static inline bool mshtml_probe_qi(const GUID *piid, void **ppv, GUID *out_iid, HRESULT *err)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) { *err = E_POINTER; return false; }
    *ppv = nullptr;
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *err = E_POINTER; return false; }
    memcpy(out_iid, piid, sizeof(GUID));
    return true;
}

static inline HRESULT mshtml_alloc_bstr(const std::u16string &s, BSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
    *out = nullptr;
    BSTR b = tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(s.c_str()), (UINT)s.size());
    if (!b) return E_OUTOFMEMORY;
    *out = b;
    return S_OK;
}

static inline HRESULT mshtml_alloc_bstr_opt(const std::u16string &s, bool present, BSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
    *out = nullptr;
    if (!present) return S_OK;
    BSTR b = tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(s.c_str()), (UINT)s.size());
    if (!b) return E_OUTOFMEMORY;
    *out = b;
    return S_OK;
}

} // namespace tt_mshtml
