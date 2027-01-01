#pragma once

#include "titania.h"
#include "com.h"
#include "oaidl.h"
#include "oleauto.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include "util/try_alloc.h"

#include <cstddef>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

extern __thread bool tt_unwind_ending;

namespace tt_mshtml {

struct EventData;
struct EventTargetStore;

struct FrameNavHook {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    void (*on_nav)(void *node) = nullptr;
    void *(*lock_node)(void *node) = nullptr;
    void (*unlock_node)(void *node) = nullptr;
    HRESULT (*qi_frame_elem)(void *node, void **out) = nullptr;
    HRESULT (*get_parent_win)(void *node, void **out) = nullptr;
    void *node = nullptr;
};

/* Internal C++ host bridge implemented by HtmlDocumentObj (never exposed to guest code). */
struct IMshtmlDocumentHost {
    virtual ~IMshtmlDocumentHost() = default;
    virtual ULONG WINAPI host_addref() = 0;
    virtual ULONG WINAPI host_release() = 0;
    virtual bool host_try_addref() = 0;
    virtual void host_addref_inner() = 0;
    virtual void host_release_inner() = 0;
    virtual std::u16string host_get_url() = 0;
    virtual void host_set_url(const std::u16string &url) = 0;
    virtual HRESULT WINAPI host_qi_doc(const GUID &iid, void **ppv) = 0;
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
    virtual HRESULT host_create_html_doc(const std::u16string &title, void **ppv) { (void)title; return host_create_subdoc(ppv); }
    virtual bool host_is_detached() { return false; }
    virtual HRESULT host_create_element(const std::u16string &tag, void **ppv) = 0;
    virtual float host_get_document_mode() = 0;
    virtual bool host_is_design_mode() = 0;
    virtual uintptr_t host_get_doc_token() = 0;
    virtual void host_fire_update_ui(WPARAM kind) = 0;
    virtual bool host_push_event(const std::shared_ptr<EventData> &ev) { (void)ev; return false; }
    virtual void host_pop_event() {}
    virtual std::shared_ptr<EventData> host_current_event() { return nullptr; }
    virtual std::shared_ptr<EventTargetStore> host_doc_event_store() { return nullptr; }
    virtual std::shared_ptr<EventTargetStore> host_win_event_store() { return nullptr; }
    virtual bool host_fire_doc_cp_event(DISPID dispid, IDispatch *ev_obj) { (void)dispid; (void)ev_obj; return false; }
    virtual void host_focus_window() {}
    virtual void host_set_frame_owner(tt::IUnknown *elem) { (void)elem; }
    virtual HRESULT host_get_frame_elem(void **ppv) { if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr; return S_OK; }
    virtual HRESULT host_get_parent_frame_win(void **ppv) { if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr; return S_FALSE; }
    virtual void host_fire_doc_readystatechange() {}
    virtual void host_set_frame_nav_hook(const std::shared_ptr<FrameNavHook> &hook) { (void)hook; }
    virtual LONG host_frame_count() { return 0; }
    virtual HRESULT host_frame_item(VARIANT *idx, VARIANT *out)
    {
        (void)idx;
        if (out && tt_mem_writable(out, sizeof(VARIANT))) tt_VariantInit(out);
        return E_INVALIDARG;
    }
    virtual void host_set_active_elem(tt::IUnknown *elem) { (void)elem; }
    virtual HRESULT host_get_active_elem(void **ppv) { if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr; return S_OK; }
    virtual void host_dispatch_window_message(const std::u16string &data, const std::u16string &origin, IDispatch *source_win)
    {
        (void)data; (void)origin; (void)source_win;
    }
    virtual void host_dispatch_storage_event(bool is_local, bool has_key, const std::u16string &key,
                                             bool has_old, const std::u16string &old_val,
                                             bool has_new, const std::u16string &new_val,
                                             const std::u16string &url, IDispatch *storage_area)
    {
        (void)is_local; (void)has_key; (void)key; (void)has_old; (void)old_val;
        (void)has_new; (void)new_val; (void)url; (void)storage_area;
    }
    /* ActiveScript & ActiveX host hooks (Wave 4) */
    virtual HRESULT host_exec_script(const std::u16string &code, const std::u16string &lang, VARIANT *ret, bool is_script_tag = false)
    {
        (void)code; (void)lang; (void)is_script_tag;
        if (ret && tt_mem_writable(ret, sizeof(VARIANT))) tt_VariantInit(ret);
        return E_NOTIMPL;
    }
    virtual HRESULT host_compile_event_handler(const std::u16string &code, const std::u16string &formal_params,
                                               const std::u16string &lang, IDispatch **out_disp)
    {
        (void)code; (void)formal_params; (void)lang;
        if (out_disp && tt_mem_writable(out_disp, sizeof(void *))) *out_disp = nullptr;
        return E_NOTIMPL;
    }
    virtual HRESULT host_script_get_dispid(const std::u16string &name, DWORD grfdex, DISPID *out_id)
    {
        (void)name; (void)grfdex;
        if (out_id && tt_mem_writable(out_id, sizeof(DISPID))) *out_id = -1;
        return (HRESULT)0x80020006u /* DISP_E_UNKNOWNNAME */;
    }
    virtual HRESULT host_script_invoke(DISPID id, LCID lcid, WORD flags, DISPPARAMS *dp,
                                       VARIANT *res, EXCEPINFO *ei, void *sp_caller)
    {
        (void)id; (void)lcid; (void)flags; (void)dp; (void)res; (void)ei; (void)sp_caller;
        return (HRESULT)0x80020003u /* DISP_E_MEMBERNOTFOUND */;
    }
    virtual HRESULT host_script_get_member_name(DISPID id, BSTR *out_name)
    {
        (void)id;
        if (out_name && tt_mem_writable(out_name, sizeof(BSTR))) *out_name = nullptr;
        return (HRESULT)0x80020003u /* DISP_E_MEMBERNOTFOUND */;
    }
    virtual HRESULT host_script_collect_garbage() { return S_OK; }
    virtual HRESULT host_get_named_element(const std::u16string &name, IDispatch **out_disp)
    {
        (void)name;
        if (out_disp && tt_mem_writable(out_disp, sizeof(void *))) *out_disp = nullptr;
        return (HRESULT)0x80020006u;
    }
    virtual HWND host_get_doc_hwnd() { return nullptr; }
    virtual HRESULT host_get_cur_moniker(void **ppv)
    {
        if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr;
        return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
    }
    virtual HRESULT host_get_ole_container(void **ppv)
    {
        if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr;
        return E_NOINTERFACE;
    }
    virtual HRESULT host_get_security_manager(void **ppv)
    {
        if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr;
        return E_NOINTERFACE;
    }
    virtual bool host_fetch_resource_text(const std::u16string &src_url, std::u16string &out_text)
    {
        (void)src_url; (void)out_text;
        return false;
    }
    virtual HRESULT host_bind_activex_event(const std::u16string &target_id, const std::u16string &event_expr,
                                            const std::u16string &code, const std::u16string &lang)
    {
        (void)target_id; (void)event_expr; (void)code; (void)lang;
        return S_FALSE;
    }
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
    virtual HWND get_doc_hwnd() { return nullptr; }
    virtual void fire_view_change() {}
    virtual void clear_expandos() {}
    virtual void pre_destroy() {}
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
void tt_mshtml_window_clear_expandos(void *win);
HRESULT tt_mshtml_create_xhr_factory(IMshtmlDocumentHost *host, void **ppv);
HRESULT tt_mshtml_create_xdr_factory(IMshtmlDocumentHost *host, void **ppv);

/* Shared message-window helper for apartment-thread delivery (src/mshtml_xhr.cpp) */
uintptr_t tt_mshtml_register_doc_host(IMshtmlDocumentHost *host);
void tt_mshtml_unregister_doc_host(uintptr_t token);
void tt_mshtml_post_doc_ready(uintptr_t token);
HWND tt_mshtml_create_server_hwnd(HWND parent);
void tt_mshtml_destroy_server_hwnd(HWND hwnd);
void tt_mshtml_post_update_ui(HWND hwnd, uintptr_t token, WPARAM kind = 0);
HRESULT tt_mshtml_window_set_timer(uintptr_t doc_token, IDispatch *cb, LONG msec, bool is_interval, LONG *out_id);
HRESULT tt_mshtml_window_set_code_timer(uintptr_t doc_token, const std::u16string &code, const std::u16string &lang,
                                        LONG msec, bool is_interval, LONG *out_id);
HRESULT tt_mshtml_window_clear_timer(LONG timer_id);
void tt_mshtml_window_clear_timers_for_token(uintptr_t doc_token);
void tt_mshtml_window_post_message(uintptr_t doc_token, const std::u16string &data,
                                   const std::u16string &origin, IDispatch *source_win);
void tt_mshtml_window_post_storage(uintptr_t doc_token, bool is_local,
                                   bool has_key, const std::u16string &key,
                                   bool has_old, const std::u16string &old_val,
                                   bool has_new, const std::u16string &new_val,
                                   const std::u16string &url, IDispatch *storage_area);
void tt_mshtml_post_task(void (*fn)(void *), void *ctx, void (*cancel)(void *) = nullptr);
/* ok: the server answered, with whatever status; for a picture not when the server forbids to take it for one */
void tt_mshtml_fetch_url_async(const std::u16string &url, bool picture,
                               void (*cb)(bool ok, tt::TryBuf body, void *ctx), void *ctx,
                               void (*cancel)(void *) = nullptr);
void tt_mshtml_doc_set_readystate(tt::IUnknown *doc, const std::u16string &rs, bool fire_event);
void tt_mshtml_doc_set_frame_hook(tt::IUnknown *doc, const std::shared_ptr<FrameNavHook> &hook);

/* Shared minimal ITypeInfo returning a dispinterface or coclass GUID (src/mshtml_xhr.cpp) */
WINAPI HRESULT tt_mshtml_create_disp_typeinfo(const GUID &diid, ::ITypeInfo **out, bool coclass = false);

/* Trident Core DOM Engine (src/mshtml_dom.cpp) */
std::shared_ptr<DomTree> tt_mshtml_create_dom_tree(IMshtmlDocumentHost *host, bool is_xmlview);
std::shared_ptr<DomTree> tt_mshtml_create_dom_fragment_tree(IMshtmlDocumentHost *host, float doc_mode, bool std_mode);
void tt_mshtml_dom_detach_host(const std::shared_ptr<DomTree> &tree);
void tt_mshtml_dom_reset(const std::shared_ptr<DomTree> &tree, bool create_default_html);
void tt_mshtml_dom_ingest_html(const std::shared_ptr<DomTree> &tree, const std::u16string &html, bool append);
std::u16string tt_mshtml_dom_serialize_html(const std::shared_ptr<DomTree> &tree);
std::u16string tt_mshtml_dom_get_title(const std::shared_ptr<DomTree> &tree);
void tt_mshtml_dom_set_title(const std::shared_ptr<DomTree> &tree, const std::u16string &title);
WINAPI float tt_mshtml_dom_get_document_mode(const std::shared_ptr<DomTree> &tree);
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
WINAPI HRESULT tt_mshtml_dom_get_collection(const std::shared_ptr<DomTree> &tree, DomCollectionKind kind, void **ppv);
HRESULT tt_mshtml_dom_get_doc_child_nodes(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_implementation(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_create_range(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_create_selection(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_get_stylesheets(const std::shared_ptr<DomTree> &tree, void **ppv);
HRESULT tt_mshtml_dom_create_stylesheet(const std::shared_ptr<DomTree> &tree, const std::u16string &href, LONG index, void **ppv);
size_t tt_mshtml_dom_count_tag(const std::shared_ptr<DomTree> &tree, const std::u16string &tag_upper);
LONG tt_mshtml_dom_frame_count(const std::shared_ptr<DomTree> &tree);
HRESULT tt_mshtml_dom_frame_item(const std::shared_ptr<DomTree> &tree, VARIANT *idx, VARIANT *out);
HRESULT tt_mshtml_dom_query_selector(const std::shared_ptr<DomTree> &tree, const std::u16string &sel,
                                     bool all, void **ppv);
HRESULT tt_mshtml_dom_adopt_node(const std::shared_ptr<DomTree> &tree, void *src_node, void **ppv);
HRESULT tt_mshtml_dom_element_from_point(const std::shared_ptr<DomTree> &tree, LONG x, LONG y, void **ppv);
HRESULT tt_mshtml_dom_elements_from_point(const std::shared_ptr<DomTree> &tree, float x, float y, void **ppv);
void tt_mshtml_dom_run_pending_scripts(const std::shared_ptr<DomTree> &tree);
void tt_mshtml_dom_fire_body_onload(const std::shared_ptr<DomTree> &tree);
void tt_mshtml_dom_close_activex(const std::shared_ptr<DomTree> &tree);
HRESULT tt_mshtml_dom_bind_activex_event(const std::shared_ptr<DomTree> &tree, const std::u16string &target_id,
                                         const std::u16string &event_name, IDispatch *handler);
HRESULT tt_mshtml_dom_get_named_element(const std::shared_ptr<DomTree> &tree, const std::u16string &name,
                                        IDispatch **out_disp);

/* ActiveScript Hosting Engine (src/mshtml_script.cpp) */
struct IScriptHost {
    virtual ~IScriptHost() = default;
    virtual HRESULT exec_script(const std::u16string &code, const std::u16string &lang, VARIANT *ret, bool is_script_tag) = 0;
    virtual HRESULT compile_procedure(const std::u16string &code, const std::u16string &formal_params,
                                      const std::u16string &lang, IDispatch **out_disp) = 0;
    virtual void connect_scripts() = 0;
    virtual void close_all() = 0;
    virtual HRESULT get_script_dispid(const std::u16string &name, DWORD grfdex, DISPID *out_id) = 0;
    virtual HRESULT invoke_script_dispid(DISPID id, LCID lcid, WORD flags, DISPPARAMS *dp,
                                         VARIANT *res, EXCEPINFO *ei, void *sp_caller) = 0;
    virtual HRESULT get_script_member_name(DISPID id, BSTR *out_name) = 0;
    virtual HRESULT collect_garbage() = 0;
};
std::shared_ptr<IScriptHost> tt_mshtml_create_script_host(IMshtmlDocumentHost *host);

/* ActiveX / <object> Hosting Engine (src/mshtml_activex.cpp) */
static constexpr DISPID kAxDispidBase = 0x40000000;
static constexpr DISPID kAxDispidMax  = 0x4FFFFFFF;
struct ActiveXParam {
    std::u16string name;
    std::u16string value;
};
struct IActiveXObjectHost {
    virtual ~IActiveXObjectHost() = default;
    virtual HRESULT get_object(IDispatch **p) = 0;
    virtual HRESULT get_ready_state(LONG *p) = 0;
    virtual HRESULT query_wrapped_iface(const GUID &iid, void **ppv, tt::IUnknown *outer_elem) = 0;
    virtual HRESULT forward_get_dispid(const std::u16string &name, DWORD grfdex, DISPID *out_id) = 0;
    virtual HRESULT forward_invoke(DISPID id, LCID lcid, WORD flags, DISPPARAMS *dp,
                                   VARIANT *res, EXCEPINFO *ei, void *sp_caller) = 0;
    virtual void on_size_changed(LONG w_px, LONG h_px) = 0;
    virtual void on_attached_to_doc() = 0;
    virtual HRESULT bind_event(const std::u16string &event_name, IDispatch *handler) = 0;
    virtual void close() = 0;
};
std::shared_ptr<IActiveXObjectHost> tt_mshtml_create_activex_host(
    IMshtmlDocumentHost *doc_host,
    const std::u16string &classid_str,
    const std::vector<ActiveXParam> &params,
    bool has_params_section,
    bool is_attached,
    LONG width_px,
    LONG height_px);

/* Document Extensions: IHTMLDocument4/5/7/8, IHTMLDOMNode1..3, OLE/Site/Hlink/Range/Selector (src/mshtml_doc.cpp) */
std::unique_ptr<IDocExtensions> tt_mshtml_create_doc_extensions(IMshtmlDocumentHost *host,
                                                                std::shared_ptr<DomTree> tree);
HRESULT tt_mshtml_create_markup_pointer(IMshtmlDocumentHost *host, void **ppv);

/* Trident CSS Style Engine (src/mshtml_style.cpp) */
struct CssStyleStore;

struct IStyleNodeBridge {
    virtual ~IStyleNodeBridge() = default;
    virtual void style_addref() = 0;
    virtual void style_release() = 0;
    virtual bool style_is_ie9() = 0;
    virtual std::u16string style_get_tag_upper() = 0;
    virtual std::u16string style_get_inline_attr() = 0;
    virtual void style_set_inline_attr(const std::u16string &css) = 0;
    virtual std::shared_ptr<CssStyleStore> style_get_inline_store() = 0;
    virtual std::shared_ptr<CssStyleStore> style_get_runtime_store() = 0;
    virtual bool style_get_pres_attr(const std::u16string &name, std::u16string &out) = 0;
    virtual IStyleNodeBridge *style_get_parent() = 0; /* returns addref'd parent or nullptr */
    virtual void style_collect_matching_rules(std::vector<std::u16string> &decls_out) = 0;
};

std::shared_ptr<CssStyleStore> tt_mshtml_create_style_store();
void tt_mshtml_style_store_sync_from_attr(const std::shared_ptr<CssStyleStore> &store,
                                          const std::u16string &css, bool ie9);
std::u16string tt_mshtml_style_store_serialize(const std::shared_ptr<CssStyleStore> &store, bool ie9);
HRESULT tt_mshtml_create_elem_style(IStyleNodeBridge *bridge, bool is_runtime, void **ppv);
HRESULT tt_mshtml_create_current_style(IStyleNodeBridge *bridge, void **ppv);
HRESULT tt_mshtml_create_computed_style(IStyleNodeBridge *bridge, void **ppv);
HRESULT tt_mshtml_create_rule_style(const std::shared_ptr<CssStyleStore> &store, bool ie9, void **ppv);
HRESULT tt_mshtml_dom_get_computed_style(tt::IUnknown *elem_unk, void **ppv);

/* Trident & DOM Level 2/3 Event Engine (src/mshtml_events.cpp) */
enum class EventKind { Event = 0, UIEvent, MouseEvent, KeyboardEvent, CustomEvent, MessageEvent, StorageEvent };

struct EventChainNode {
    std::shared_ptr<EventTargetStore> store;
    IDispatch *this_disp = nullptr; /* borrowed for duration of dispatch call (caller holds ref) */
    bool is_document = false;
    bool (*get_inline_attr)(void *ctx, const std::u16string &ev_name, std::u16string &out_code) = nullptr;
    void *inline_attr_ctx = nullptr;
};

std::shared_ptr<EventTargetStore> tt_mshtml_create_event_store();
HRESULT WINAPI tt_mshtml_ev_put_on(const std::shared_ptr<EventTargetStore> &st, const char16_t *ev_name,
                                   const VARIANT &v, bool ie9);
HRESULT WINAPI tt_mshtml_ev_get_on(const std::shared_ptr<EventTargetStore> &st, const char16_t *ev_name,
                                   VARIANT *out);
HRESULT WINAPI tt_mshtml_ev_attach(const std::shared_ptr<EventTargetStore> &st, BSTR ev_name,
                                   IDispatch *disp, VARIANT_BOOL *pfResult);
HRESULT WINAPI tt_mshtml_ev_detach(const std::shared_ptr<EventTargetStore> &st, BSTR ev_name, IDispatch *disp);
HRESULT WINAPI tt_mshtml_ev_add_listener(const std::shared_ptr<EventTargetStore> &st, BSTR type,
                                         IDispatch *listener, VARIANT_BOOL useCapture);
HRESULT WINAPI tt_mshtml_ev_remove_listener(const std::shared_ptr<EventTargetStore> &st, BSTR type,
                                            IDispatch *listener, VARIANT_BOOL useCapture);
HRESULT tt_mshtml_ev_cp_advise(const std::shared_ptr<EventTargetStore> &st, const GUID &diid,
                               bool takes_event_arg, tt::IUnknown *sink, DWORD *cookie);
HRESULT tt_mshtml_ev_cp_unadvise(const std::shared_ptr<EventTargetStore> &st, DWORD cookie);
HRESULT tt_mshtml_ev_create_cp(const std::shared_ptr<EventTargetStore> &st, tt::IUnknown *owner,
                               const GUID &diid, bool takes_event_arg, void **ppv);

HRESULT tt_mshtml_create_dom_event(const std::u16string &iface_name, void **ppv);
HRESULT tt_mshtml_create_event_object(VARIANT *pvarTemplate, void **ppv);
std::shared_ptr<EventData> tt_mshtml_make_event_data(const std::u16string &type, EventKind kind,
                                                     bool bubbles, bool cancelable, bool trusted);
std::shared_ptr<EventData> tt_mshtml_make_message_event_data(const std::u16string &data,
                                                             const std::u16string &origin,
                                                             IDispatch *source_win);
std::shared_ptr<EventData> tt_mshtml_make_storage_event_data(const std::u16string &key,
                                                             const std::u16string &old_v,
                                                             const std::u16string &new_v,
                                                             const std::u16string &url,
                                                             IDispatch *storage_area);
std::shared_ptr<EventData> tt_mshtml_extract_event_data(tt::IUnknown *evt_unk);
void tt_mshtml_event_set_src_and_target(const std::shared_ptr<EventData> &ev,
                                        tt::IUnknown *src_elem, tt::IUnknown *target);
void tt_mshtml_event_set_storage(const std::shared_ptr<EventData> &ev,
                                 bool has_key, const std::u16string &key,
                                 bool has_old, const std::u16string &old_val,
                                 bool has_new, const std::u16string &new_val,
                                 const std::u16string &url, tt::IUnknown *storage_area);
HRESULT tt_mshtml_wrap_html_event_obj(const std::shared_ptr<EventData> &ev, void **ppv);
HRESULT tt_mshtml_wrap_dom_event_obj(const std::shared_ptr<EventData> &ev, void **ppv);
DISPID tt_mshtml_event_dispid(const std::u16string &ev_name_lower);
[[gnu::noinline]] bool tt_mshtml_dispatch_event(const std::shared_ptr<EventData> &ev,
                              const std::vector<EventChainNode> &chain,
                              IMshtmlDocumentHost *host,
                              bool is_fire_event,
                              bool ie9);
[[gnu::noinline]] HRESULT tt_mshtml_fire_event_on_chain(const std::vector<EventChainNode> &chain,
                                      BSTR bstrEventName, VARIANT *pvarEventObject,
                                      IMshtmlDocumentHost *host, bool ie9,
                                      VARIANT_BOOL *pfCancelled);
[[gnu::noinline]] HRESULT tt_mshtml_dispatch_dom_event_on_chain(const std::vector<EventChainNode> &chain,
                                              void *evt_unk, IMshtmlDocumentHost *host,
                                              bool ie9, VARIANT_BOOL *pfResult);
void tt_mshtml_window_deliver_message(void *win, const std::u16string &data,
                                      const std::u16string &origin, IDispatch *source_win);
std::shared_ptr<EventTargetStore> tt_mshtml_window_event_store(void *win);
IDispatch *tt_mshtml_window_raw_dispatch(void *win);

/* Shared QI & BSTR helpers */
static inline bool mshtml_probe_qi(const GUID *piid, void **ppv, GUID *out_iid, HRESULT *err)
{
    void *nul = nullptr;
    if (!ppv || !tt_probe_poke_copy(ppv, &nul, sizeof(nul))) { *err = E_POINTER; return false; }
    if (!piid || !tt_probe_peek_copy(out_iid, piid, sizeof(GUID))) { *err = E_POINTER; return false; }
    return true;
}

static inline HRESULT mshtml_alloc_bstr(const std::u16string &s, BSTR *out)
{
    BSTR nul = nullptr;
    if (!out || !tt_probe_poke_copy(out, &nul, sizeof(nul))) return E_POINTER;
    BSTR b = tt_alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}

static inline HRESULT mshtml_alloc_bstr_opt(const std::u16string &s, bool present, BSTR *out)
{
    BSTR nul = nullptr;
    if (!out || !tt_probe_poke_copy(out, &nul, sizeof(nul))) return E_POINTER;
    if (!present) return S_OK;
    BSTR b = tt_alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}

/* Preallocated control-block allocator so std::allocate_shared never calls throwing ::operator new on OOM. */
template <class T, size_t Cap>
struct VariantBoxAlloc {
    using value_type = T;
    template <class U> struct rebind { using other = VariantBoxAlloc<U, Cap>; };
    void *pre = nullptr;
    explicit VariantBoxAlloc(void *p) noexcept : pre(p) {}
    template <class U> VariantBoxAlloc(const VariantBoxAlloc<U, Cap> &o) noexcept : pre(o.pre) {}
    T *allocate(size_t n) noexcept
    {
        static_assert(sizeof(T) <= Cap && alignof(T) <= alignof(std::max_align_t), "VariantBoxAlloc block too small");
        if (n == 1 && pre) { void *p = pre; pre = nullptr; return static_cast<T *>(p); }
        return static_cast<T *>(malloc(n * sizeof(T)));
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const VariantBoxAlloc<U, Cap> &) const noexcept { return true; }
    template <class U> bool operator!=(const VariantBoxAlloc<U, Cap> &) const noexcept { return false; }
};

/* Refcounted VARIANT box so VariantCopy/VariantClear always run off-lock (never invoking guest COM under mutex). */
struct VariantBox {
    VARIANT v{};
    VariantBox() { tt_VariantInit(&v); }
    ~VariantBox() { if (!tt_unwind_ending) tt_VariantClear(&v); }
    static std::shared_ptr<VariantBox> copy_from(const VARIANT &src, HRESULT *out_hr = nullptr)
    {
        static constexpr size_t kBlk = sizeof(VariantBox) + 64;
        void *mem = malloc(kBlk);
        if (!mem) { if (out_hr) *out_hr = E_OUTOFMEMORY; return nullptr; }
        auto b = std::allocate_shared<VariantBox>(VariantBoxAlloc<VariantBox, kBlk>(mem));
        HRESULT hr = tt_VariantCopyInd(&b->v, &src);
        if (out_hr) *out_hr = hr;
        if (hr < 0) return nullptr;
        return b;
    }
};

/* Non-owning single-hop VT_BYREF unwrapper for MSHTML/XHR argument readers.
 * Unwraps at most 1 level of VT_BYREF|VT_VARIANT (exact match so VT_BYREF|VT_ARRAY|VT_VARIANT is preserved),
 * then scalar/pointer/SAFEARRAY VT_BYREF via tt_peek_copy. */
static inline bool mshtml_unwrap_byref(const VARIANT &in, VARIANT *out)
{
    VARIANT v = in;
    if (v.vt == (VT_BYREF | VT_VARIANT)) {
        if (!v.pvarVal || !tt_peek_copy(&v, v.pvarVal, sizeof(VARIANT))) return false;
        if (v.vt == (VT_BYREF | VT_VARIANT)) return false;
    }
    if (!(v.vt & VT_BYREF)) {
        *out = v;
        return true;
    }
    if (!v.byref) return false;
    const VARTYPE base = (VARTYPE)(v.vt & ~VT_BYREF);
    if (base & (VT_VECTOR | VT_RESERVED)) return false;
    VARIANT dst{};
    tt_VariantInit(&dst);
    dst.vt = base;
    if (base & VT_ARRAY) {
        if (!tt_peek_copy(&dst.parray, v.byref, sizeof(SAFEARRAY *))) return false;
        *out = dst;
        return true;
    }
    switch (base) {
    case VT_I1: case VT_UI1:
        if (!tt_peek_copy(&dst.bVal, v.byref, 1)) return false;
        break;
    case VT_I2: case VT_UI2: case VT_BOOL:
        if (!tt_peek_copy(&dst.iVal, v.byref, 2)) return false;
        break;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR:
        if (!tt_peek_copy(&dst.lVal, v.byref, 4)) return false;
        break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE:
        if (!tt_peek_copy(&dst.llVal, v.byref, 8)) return false;
        break;
    case VT_BSTR: case VT_DISPATCH: case VT_UNKNOWN:
        if (!tt_peek_copy(&dst.byref, v.byref, sizeof(void *))) return false;
        break;
    case VT_DECIMAL:
        if (!tt_peek_copy(&dst.decVal, v.byref, sizeof(dst.decVal))) return false;
        dst.vt = VT_DECIMAL;
        break;
    default:
        return false;
    }
    *out = dst;
    return true;
}

/* Safe single-snapshot DISPPARAMS reader: probes full rgvarg array (no TOCTOU, no arbitrary cArgs cap). */
static inline bool mshtml_snapshot_dispparams(const DISPPARAMS *pdp, UINT min_args,
                                              DISPPARAMS *out_dp, VARIANT (&out_args)[64])
{
    if (!pdp || !tt_probe_peek_copy(out_dp, pdp, sizeof(DISPPARAMS))) return false;
    if (out_dp->cArgs < min_args) return false;
    if (out_dp->cArgs > 0) {
        size_t bytes = 0;
        if (!out_dp->rgvarg || !tt::checked_mul((size_t)out_dp->cArgs, sizeof(VARIANT), &bytes) ||
            !tt_mem_readable(out_dp->rgvarg, bytes))
            return false;
        if (out_dp->cArgs <= 64) {
            if (!tt_probe_peek_copy(out_args, out_dp->rgvarg, bytes)) return false;
        } else {
            /* Callers inspect at most the first arg (index 0) and trailing positional args (rgvarg[cArgs-1..cArgs-3]).
             * Preserve both by mapping [0] -> out_args[0] and the top 63 entries -> out_args[1..63] with cArgs = 64. */
            if (!tt_probe_peek_copy(&out_args[0], out_dp->rgvarg, sizeof(VARIANT)) ||
                !tt_probe_peek_copy(out_args + 1, out_dp->rgvarg + (out_dp->cArgs - 63), 63 * sizeof(VARIANT)))
                return false;
            out_dp->cArgs = 64;
        }
    }
    return true;
}

/* RAII inner-ref pin for IMshtmlDocumentHost across guest COM callbacks (immune to outer aggregation). */
struct HostInnerPin {
    IMshtmlDocumentHost *h_ = nullptr;
    explicit HostInnerPin(IMshtmlDocumentHost *h) : h_(h) { if (h_) h_->host_addref_inner(); }
    ~HostInnerPin() { if (h_) h_->host_release_inner(); }
    HostInnerPin(const HostInnerPin &) = delete;
    HostInnerPin &operator=(const HostInnerPin &) = delete;
};

} // namespace tt_mshtml
