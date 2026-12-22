#pragma once

#include "titania.h"
#include "com.h"
#include "oaidl.h"
#include "oleauto.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"

#include <memory>
#include <string>

namespace tt_mshtml {

/* Internal C++ host bridge implemented by HtmlDocumentObj (never exposed to guest code). */
struct IMshtmlDocumentHost {
    virtual ~IMshtmlDocumentHost() = default;
    virtual ULONG host_addref() = 0;
    virtual ULONG host_release() = 0;
    virtual bool host_try_addref() = 0;
    virtual void host_addref_inner() = 0;
    virtual void host_release_inner() = 0;
    virtual std::u16string host_get_url() = 0;
    virtual void host_set_url(const std::u16string &url) = 0;
    virtual HRESULT host_qi_doc(const GUID &iid, void **ppv) = 0;
    virtual ::IDispatch *host_raw_dispatch() = 0;
    virtual HRESULT host_query_service(const GUID &svc, const GUID &iid, void **ppv) = 0;
    virtual void host_fire_readystate_notify() = 0;
    virtual const GUID &host_clsid() = 0;
    virtual std::u16string host_get_charset() = 0;
    virtual void host_set_charset(const std::u16string &cs) = 0;
    virtual std::u16string host_get_ready_state() = 0;
    virtual void host_set_ready_state(const std::u16string &rs) = 0;
    virtual void host_post_doc_ready() = 0;
    virtual void host_post_nav_ready(bool is_js, bool is_external = false) { (void)is_js; (void)is_external; host_post_doc_ready(); }
    virtual void host_mark_dirty() = 0;
    virtual HRESULT host_get_parent_window(void **ppv) = 0;
    virtual HRESULT host_get_client_site(const GUID &iid, void **ppv) = 0;
    virtual HRESULT host_get_site(const GUID &iid, void **ppv) = 0;
    virtual void host_get_extent(LONG *cx, LONG *cy) = 0;
    virtual void host_set_extent(LONG cx, LONG cy) = 0;
    virtual HRESULT host_create_subdoc(void **ppv) = 0;
    virtual HRESULT host_create_element(const std::u16string &tag, void **ppv) = 0;
    virtual float host_get_document_mode() = 0;
    virtual bool host_is_design_mode() = 0;
    virtual uintptr_t host_get_doc_token() = 0;
    virtual void host_fire_update_ui(WPARAM kind) = 0;
};

struct DomTree;

struct IDocExtensions {
    virtual ~IDocExtensions() = default;
    virtual HRESULT qi(const GUID &iid, void **ppv) = 0;
    virtual HRESULT query_service(const GUID &svc, const GUID &iid, void **ppv) = 0;
    virtual HRESULT get_ui_handler(void **ppv) = 0;
    virtual HRESULT activate_me() = 0;
    virtual void post_set_title() = 0;
    virtual void post_update_ui() = 0;
};

enum DomCollectionKind {
    DOM_COL_ALL = 0,
    DOM_COL_FORMS,
    DOM_COL_LINKS,
    DOM_COL_ANCHORS,
    DOM_COL_IMAGES,
    DOM_COL_SCRIPTS,
    DOM_COL_APPLETS,
    DOM_COL_EMBEDS,
    DOM_COL_PLUGINS,
    DOM_COL_FRAMES,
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
HRESULT tt_mshtml_create_owned_window(IMshtmlDocumentHost *host, void **out_win);
void tt_mshtml_detach_owned_window(void *win);
HRESULT tt_mshtml_create_xhr_factory(IMshtmlDocumentHost *host, void **ppv);
HRESULT tt_mshtml_create_xdr_factory(IMshtmlDocumentHost *host, void **ppv);

/* Shared message-window helper for apartment-thread delivery (src/mshtml_xhr.cpp) */
uintptr_t tt_mshtml_register_doc_host(IMshtmlDocumentHost *host);
void tt_mshtml_unregister_doc_host(uintptr_t token);
void tt_mshtml_post_doc_ready(uintptr_t token);
HWND tt_mshtml_create_server_hwnd(HWND parent);
void tt_mshtml_destroy_server_hwnd(HWND hwnd);
void tt_mshtml_post_update_ui(HWND hwnd, uintptr_t token, WPARAM kind = 0);

/* Shared minimal ITypeInfo returning a dispinterface or coclass GUID (src/mshtml_xhr.cpp) */
HRESULT tt_mshtml_create_disp_typeinfo(const GUID &diid, ::ITypeInfo **out, bool coclass = false);

/* Trident Core DOM Engine (src/mshtml_dom.cpp) */
std::shared_ptr<DomTree> tt_mshtml_create_dom_tree(IMshtmlDocumentHost *host, bool is_xmlview);
void tt_mshtml_dom_detach_host(const std::shared_ptr<DomTree> &tree);
void tt_mshtml_dom_reset(const std::shared_ptr<DomTree> &tree, bool create_default_html);
void tt_mshtml_dom_ingest_html(const std::shared_ptr<DomTree> &tree, const std::u16string &html, bool append);
std::u16string tt_mshtml_dom_serialize_html(const std::shared_ptr<DomTree> &tree);
std::u16string tt_mshtml_dom_get_title(const std::shared_ptr<DomTree> &tree);
void tt_mshtml_dom_set_title(const std::shared_ptr<DomTree> &tree, const std::u16string &title);
float tt_mshtml_dom_get_document_mode(const std::shared_ptr<DomTree> &tree);
void tt_mshtml_dom_set_document_mode(const std::shared_ptr<DomTree> &tree, float mode, bool locked);
bool tt_mshtml_dom_is_standards_mode(const std::shared_ptr<DomTree> &tree);
bool tt_mshtml_dom_has_explicit_mode(const std::shared_ptr<DomTree> &tree);
std::u16string tt_mshtml_dom_next_unique_id(const std::shared_ptr<DomTree> &tree);
HRESULT tt_mshtml_dom_get_document_element(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_body(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_head(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_doctype(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_doc_node(const std::shared_ptr<DomTree> &tree, const GUID &iid, void **ppv);
HRESULT tt_mshtml_dom_create_element(const std::shared_ptr<DomTree> &tree, const std::u16string &tag,
                                     void **ppv, bool ns_mode = false, const std::u16string &ns_uri = {});
HRESULT tt_mshtml_dom_create_text(const std::shared_ptr<DomTree> &tree, const std::u16string &data, void **ppv);
HRESULT tt_mshtml_dom_create_comment(const std::shared_ptr<DomTree> &tree, const std::u16string &data, void **ppv);
HRESULT tt_mshtml_dom_create_cdata(const std::shared_ptr<DomTree> &tree, const std::u16string &data, void **ppv);
HRESULT tt_mshtml_dom_create_fragment(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_create_attribute(const std::shared_ptr<DomTree> &tree, const std::u16string &name,
                                       void **ppv, bool ns_mode = false, const std::u16string &ns_uri = {});
HRESULT tt_mshtml_dom_get_element_by_id(const std::shared_ptr<DomTree> &tree, const std::u16string &id,
                                        const GUID &iid, void **ppv);
HRESULT tt_mshtml_dom_get_elements_by_tag(const std::shared_ptr<DomTree> &tree, const std::u16string &tag, void **ppv);
HRESULT tt_mshtml_dom_get_elements_by_name(const std::shared_ptr<DomTree> &tree, const std::u16string &name, void **ppv);
HRESULT tt_mshtml_dom_get_elements_by_class(const std::shared_ptr<DomTree> &tree, const std::u16string &cls, void **ppv);
HRESULT tt_mshtml_dom_get_collection(const std::shared_ptr<DomTree> &tree, DomCollectionKind kind, void **ppv);
HRESULT tt_mshtml_dom_get_doc_child_nodes(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_implementation(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_create_range(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_create_selection(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_stylesheets(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_create_stylesheet(const std::shared_ptr<DomTree> &tree, const std::u16string &href, LONG index, void **ppv);
size_t tt_mshtml_dom_count_tag(const std::shared_ptr<DomTree> &tree, const std::u16string &tag_upper);
HRESULT tt_mshtml_dom_query_selector(const std::shared_ptr<DomTree> &tree, const std::u16string &sel,
                                     bool all, void **ppv);
HRESULT tt_mshtml_dom_adopt_node(const std::shared_ptr<DomTree> &tree, void *src_node, void **ppv);
HRESULT tt_mshtml_dom_element_from_point(const std::shared_ptr<DomTree> &tree, LONG x, LONG y, void **ppv);
HRESULT tt_mshtml_dom_elements_from_point(const std::shared_ptr<DomTree> &tree, float x, float y, void **ppv);

/* Document Extensions: IHTMLDocument4/5/7/8, IHTMLDOMNode1..3, OLE/Site/Hlink/Range/Selector (src/mshtml_doc.cpp) */
std::unique_ptr<IDocExtensions> tt_mshtml_create_doc_extensions(IMshtmlDocumentHost *host,
                                                                std::shared_ptr<DomTree> tree);
HRESULT tt_mshtml_create_markup_pointer(IMshtmlDocumentHost *host, void **ppv);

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

/* Refcounted VARIANT box so VariantCopy/VariantClear always run off-lock (never invoking guest COM under mutex). */
struct VariantBox {
    VARIANT v{};
    VariantBox() { tt_VariantInit(&v); }
    ~VariantBox() { tt_VariantClear(&v); }
    static std::shared_ptr<VariantBox> copy_from(const VARIANT &src, HRESULT *out_hr = nullptr)
    {
        auto b = std::shared_ptr<VariantBox>(new (std::nothrow) VariantBox());
        if (!b) { if (out_hr) *out_hr = E_OUTOFMEMORY; return nullptr; }
        HRESULT hr = tt_VariantCopy(&b->v, &src);
        if (out_hr) *out_hr = hr;
        if (hr < 0) return nullptr;
        return b;
    }
};

/* RAII inner-ref pin for IMshtmlDocumentHost across guest COM callbacks (immune to outer aggregation). */
struct HostInnerPin {
    IMshtmlDocumentHost *h_ = nullptr;
    explicit HostInnerPin(IMshtmlDocumentHost *h) : h_(h) { if (h_) h_->host_addref_inner(); }
    ~HostInnerPin() { if (h_) h_->host_release_inner(); }
    HostInnerPin(const HostInnerPin &) = delete;
    HostInnerPin &operator=(const HostInnerPin &) = delete;
};

} // namespace tt_mshtml
