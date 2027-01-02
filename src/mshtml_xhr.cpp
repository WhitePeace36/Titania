/*
 * MSHTML IHTMLXMLHttpRequest / IHTMLXMLHttpRequest2 / IHTMLXMLHttpRequestFactory
 * and IHTMLXDomainRequest / IHTMLXDomainRequestFactory, backed by Titania's native
 * HTTP engine (src/http.cpp) with apartment-thread HWND_MESSAGE event dispatch.
 */
#include "mshtml_internal.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include "util/peek_len.h"
#include "util/take_msg.h"
#include "http.h"
void tt_http_cancel_plain(tt_http_req *r); /* http.cpp: plain-lock cancel for at_end=true unwinds */
#include "util/ascii.h"
#include "util/host_worker_pool.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/locked_copy.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"

#include <climits>
#include <cstdlib>
#include <cstring>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <deque>
#include <memory>
#include <new>
#include <pthread.h>
#include <strings.h>
#include <unordered_map>
#include <utility>
#include <vector>

extern HRESULT tt_VariantChangeType(VARIANT *dst, const VARIANT *src, USHORT flags, VARTYPE vt);
extern bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp);

namespace tt_mshtml {

static constexpr WORD kDispMethod = 1; /* DISPATCH_METHOD */
static constexpr HRESULT kEAbort = (HRESULT)0x80004004u; /* E_ABORT */

static inline void free_excepinfo_x(EXCEPINFO &ei)
{
    if (ei.bstrSource) { tt_SysFreeString(ei.bstrSource); ei.bstrSource = nullptr; }
    if (ei.bstrDescription) { tt_SysFreeString(ei.bstrDescription); ei.bstrDescription = nullptr; }
    if (ei.bstrHelpFile) { tt_SysFreeString(ei.bstrHelpFile); ei.bstrHelpFile = nullptr; }
}

#define XHR_GUID(name, l, w1, w2, b0,b1,b2,b3,b4,b5,b6,b7) \
    static constexpr GUID name = { l, w1, w2, { b0,b1,b2,b3,b4,b5,b6,b7 } }

XHR_GUID(IID_IDispatch_x,                  0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
XHR_GUID(IID_ITypeInfo_x,                  0x00020401, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
XHR_GUID(IID_IDispatchEx_x,                0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
XHR_GUID(IID_IHTMLXMLHttpRequest_x,        0x3051040A, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
XHR_GUID(IID_IHTMLXMLHttpRequest2_x,       0x30510482, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
XHR_GUID(IID_IHTMLXMLHttpRequestFactory_x, 0x3051040C, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
XHR_GUID(DIID_DispHTMLXMLHttpRequest_x,    0x3050F596, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
XHR_GUID(IID_IHTMLXDomainRequest_x,        0x30510454, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
XHR_GUID(IID_IHTMLXDomainRequestFactory_x, 0x30510456, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
XHR_GUID(DIID_DispXDomainRequest_x,        0x3050F599, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
XHR_GUID(CLSID_DOMDocument_x,              0x2933BF90, 0x7B36, 0x11D2, 0xB2,0x0E, 0x00,0xC0,0x4F,0x98,0x3E,0x60);
XHR_GUID(IID_IXMLDOMDocument_x,            0x2933BF81, 0x7B36, 0x11D2, 0xB2,0x0E, 0x00,0xC0,0x4F,0x98,0x3E,0x60);
XHR_GUID(IID_IObjectSafety_x,              0xCB5BDC81, 0x93C1, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);

/* Exact DISPIDs from mshtmdid.h */
static constexpr DISPID kDispidThis = -613;
static constexpr DISPID kDispidNormalFirst = 1000;
static constexpr DISPID kDispidEvents = -2147412080; /* DISPID_EVENTS = DISPID_XOBJ_BASE(0x80010000) + 0x1770 = 0x80011770 */

/* Interfaces (named namespace -> immune to GCC anonymous-namespace IPA devirtualization) */

struct IDispatchEx_x : IDispatch {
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

struct IObjectSafety_x : tt::IUnknown {
    virtual HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *pdwSupported, DWORD *pdwEnabled) = 0;
    virtual HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD dwOptionSetMask, DWORD dwEnabledOptions) = 0;
};

struct IHTMLXMLHttpRequest_x : IDispatch {
    virtual HRESULT WINAPI get_readyState(LONG *p) = 0;
    virtual HRESULT WINAPI get_responseBody(VARIANT *p) = 0;
    virtual HRESULT WINAPI get_responseText(BSTR *p) = 0;
    virtual HRESULT WINAPI get_responseXML(IDispatch **p) = 0;
    virtual HRESULT WINAPI get_status(LONG *p) = 0;
    virtual HRESULT WINAPI get_statusText(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onreadystatechange(VARIANT *p) = 0;
    virtual HRESULT WINAPI abort() = 0;
    virtual HRESULT WINAPI open(BSTR bstrMethod, BSTR bstrUrl, VARIANT varAsync, VARIANT varUser, VARIANT varPassword) = 0;
    virtual HRESULT WINAPI send(VARIANT varBody) = 0;
    virtual HRESULT WINAPI getAllResponseHeaders(BSTR *p) = 0;
    virtual HRESULT WINAPI getResponseHeader(BSTR bstrHeader, BSTR *p) = 0;
    virtual HRESULT WINAPI setRequestHeader(BSTR bstrHeader, BSTR bstrValue) = 0;
};

struct IHTMLXMLHttpRequest2_x : IDispatch {
    virtual HRESULT WINAPI put_timeout(LONG v) = 0;
    virtual HRESULT WINAPI get_timeout(LONG *p) = 0;
    virtual HRESULT WINAPI put_ontimeout(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ontimeout(VARIANT *p) = 0;
};

struct IHTMLXMLHttpRequestFactory_x : IDispatch {
    virtual HRESULT WINAPI create(IHTMLXMLHttpRequest_x **p) = 0;
};

struct IHTMLXDomainRequest_x : IDispatch {
    virtual HRESULT WINAPI get_responseText(BSTR *p) = 0;
    virtual HRESULT WINAPI put_timeout(LONG v) = 0;
    virtual HRESULT WINAPI get_timeout(LONG *p) = 0;
    virtual HRESULT WINAPI get_contentType(BSTR *p) = 0;
    virtual HRESULT WINAPI put_onprogress(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onprogress(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onerror(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onerror(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_ontimeout(VARIANT v) = 0;
    virtual HRESULT WINAPI get_ontimeout(VARIANT *p) = 0;
    virtual HRESULT WINAPI put_onload(VARIANT v) = 0;
    virtual HRESULT WINAPI get_onload(VARIANT *p) = 0;
    virtual HRESULT WINAPI abort() = 0;
    virtual HRESULT WINAPI open(BSTR bstrMethod, BSTR bstrUrl) = 0;
    virtual HRESULT WINAPI send(VARIANT varBody) = 0;
};

struct IHTMLXDomainRequestFactory_x : IDispatch {
    virtual HRESULT WINAPI create(IHTMLXDomainRequest_x **p) = 0;
};

/* ================================================================== Minimal ITypeInfo */

class SimpleDispTypeInfo final : public ::ITypeInfo {
    LONG refs_ = 1;
    GUID diid_;
    bool coclass_ = false;
    ~SimpleDispTypeInfo() = default;
public:
    SimpleDispTypeInfo(const GUID &diid, bool coclass) : diid_(diid), coclass_(coclass) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_ITypeInfo_x) {
            ::ITypeInfo *self = static_cast<::ITypeInfo *>(this);
            AddRef();
            if (!tt_probe_poke_copy(ppv, &self, sizeof(self))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **pp) override
    {
        if (!tt_probe_out_ptr(reinterpret_cast<void **>(pp))) return E_POINTER;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = diid_;
        ta->typekind = coclass_ ? 5 : 4; /* TKIND_COCLASS vs TKIND_DISPATCH */
        if (!tt_probe_poke_copy(pp, &ta, sizeof(ta))) { tt_heap_free(ta); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **p) override { if (p) (void)tt_probe_out_ptr(reinterpret_cast<void **>(p)); return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT, FUNCDESC **p) override { if (p) (void)tt_probe_out_ptr(reinterpret_cast<void **>(p)); return E_NOTIMPL; }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **p) override { if (p) (void)tt_probe_out_ptr(reinterpret_cast<void **>(p)); return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetNames(MEMBERID, BSTR *, UINT, UINT *pc) override { if (pc) { UINT z = 0; (void)tt_probe_poke_copy(pc, &z, sizeof(z)); } return E_NOTIMPL; }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT, MEMBERID *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDocumentation(MEMBERID, BSTR *, BSTR *, DWORD *, BSTR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *, BSTR *, WORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ::ITypeInfo **p) override { if (p) (void)tt_probe_out_ptr(reinterpret_cast<void **>(p)); return E_NOTIMPL; }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **p) override { if (p) (void)tt_probe_out_ptr(p); return E_NOTIMPL; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **p) override { if (p) (void)tt_probe_out_ptr(p); return E_NOTIMPL; }
    HRESULT WINAPI GetMops(MEMBERID, BSTR *p) override { if (p) (void)tt_probe_out_ptr(reinterpret_cast<void **>(p)); return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetContainingTypeLib(ITypeLib **p, UINT *i) override
    {
        if (p) (void)tt_probe_out_ptr(reinterpret_cast<void **>(p));
        if (i) { UINT z = 0; (void)tt_probe_poke_copy(i, &z, sizeof(z)); }
        return E_NOTIMPL;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *) override {}
    void WINAPI ReleaseVarDesc(VARDESC *) override {}
};

WINAPI HRESULT tt_mshtml_create_disp_typeinfo(const GUID &diid, ::ITypeInfo **out, bool coclass)
{
    if (!tt_probe_out_ptr(reinterpret_cast<void **>(out))) return E_POINTER;
    ::ITypeInfo *ti = new (std::nothrow) SimpleDispTypeInfo(diid, coclass);
    if (!ti) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &ti, sizeof(ti))) { ti->Release(); return E_POINTER; }
    return S_OK;
}

/* ================================================================== Apartment-thread HWND_MESSAGE dispatch */

enum : UINT {
    WM_MSHTML_DOC_READY = 0x0400 + 0x61,
    WM_MSHTML_XHR_STATE = 0x0400 + 0x62,
    WM_MSHTML_XDR_DONE  = 0x0400 + 0x63,
    WM_MSHTML_UPDATE_UI = 0x0400 + 0x64,
    WM_MSHTML_POST_MSG  = 0x0400 + 0x65,
    WM_MSHTML_TASK      = 0x0400 + 0x66,
    WM_MSHTML_TIMER     = 0x0113, /* WM_TIMER */
};

struct MSG_x {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    LONG pt_x;
    LONG pt_y;
};
static_assert(sizeof(MSG_x) == (TT_64 ? 48 : 28), "MSG_x");

class HtmlXhrObj;
class HtmlXdrObj;
static void deliver_xhr_msg(HtmlXhrObj *x, WPARAM wp);
static void deliver_xdr_msg(HtmlXdrObj *x, WPARAM wp);
static void release_xhr_obj(HtmlXhrObj *x);
static void release_xdr_obj(HtmlXdrObj *x);
static void detach_xhr_req_locked(void *p, unsigned gen);
static void detach_xdr_req_locked(void *p, unsigned gen);
static void release_xhr_obj_void(void *p) { if (p) release_xhr_obj(static_cast<HtmlXhrObj *>(p)); }
static void release_xdr_obj_void(void *p) { if (p) release_xdr_obj(static_cast<HtmlXdrObj *>(p)); }

/* Track in-flight TEB-less background workers per apartment HWND so apartment
 * teardown cancels HTTP requests and releases COM/DOM objects on the apartment
 * thread (never calling COM Release() on a TEB-less host pthread or leaking). */
struct AptWorkerSlot {
    LONG refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    void *obj = nullptr;
    unsigned gen = 0;
    void (*detach_locked)(void *obj, unsigned gen) = nullptr;
    void (*release_on_apt)(void *obj) = nullptr;
    tt_http_req *req = nullptr;
    bool claimed = false;

    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            pthread_mutex_destroy(&mu);
            delete this;
        }
    }
};

static pthread_mutex_t g_apt_jobs_mu = PTHREAD_MUTEX_INITIALIZER;
using AptWorkerMap = std::unordered_map<HWND, std::vector<AptWorkerSlot *>>;
static AptWorkerMap *g_apt_worker_map = nullptr;
static WINAPI __attribute__((noinline, cold)) AptWorkerMap *apt_worker_map_init_slow()
{
    alignas(AptWorkerMap) static unsigned char buf[sizeof(AptWorkerMap)];
    static AptWorkerMap *m = new (buf) AptWorkerMap();
    __atomic_store_n(&g_apt_worker_map, m, __ATOMIC_RELEASE);
    return m;
}
static AptWorkerMap &apt_worker_map()
{
    AptWorkerMap *p = __atomic_load_n(&g_apt_worker_map, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *apt_worker_map_init_slow();
}

static bool apt_worker_register(HWND h, AptWorkerSlot *s)
{
    tt::SysvScopedLock gl(g_apt_jobs_mu);
    auto &mp = apt_worker_map();
    auto it = mp.find(h);
    if (it == mp.end()) {
        std::vector<AptWorkerSlot *> v;
        if (!tt::try_vec_grow(v, 1) || !tt::try_hash_insert_probe(mp))
            return false;
        v.push_back(s);
        mp.emplace(h, std::move(v));
    } else {
        if (!tt::try_vec_grow(it->second, it->second.size() + 1))
            return false;
        it->second.push_back(s);
    }
    s->addref();
    return true;
}

static void apt_worker_unregister(HWND h, AptWorkerSlot *s)
{
    bool removed = false;
    {
        tt::SysvScopedLock gl(g_apt_jobs_mu);
        auto &mp = apt_worker_map();
        auto it = mp.find(h);
        if (it != mp.end()) {
            auto &v = it->second;
            for (size_t i = 0; i < v.size(); i++) {
                if (v[i] == s) {
                    v[i] = v.back();
                    v.pop_back();
                    removed = true;
                    break;
                }
            }
            if (v.empty()) mp.erase(it);
        }
    }
    if (removed) s->release();
}

static void apt_workers_destroy(HWND h)
{
    std::vector<AptWorkerSlot *> slots;
    {
        tt::SysvScopedLock gl(g_apt_jobs_mu);
        auto &mp = apt_worker_map();
        auto it = mp.find(h);
        if (it != mp.end()) {
            slots.swap(it->second);
            mp.erase(it);
        }
    }
    for (AptWorkerSlot *s : slots) {
        void *drop_obj = nullptr;
        void (*drop_fn)(void *) = nullptr;
        {
            tt::SysvScopedLock sl(s->mu);
            if (!s->claimed) {
                s->claimed = true;
                drop_obj = s->obj;
                drop_fn = s->release_on_apt;
                s->obj = nullptr;
                if (s->detach_locked && drop_obj) s->detach_locked(drop_obj, s->gen);
                if (s->req) tt_http_cancel(s->req);
            }
        }
        if (drop_fn) drop_fn(drop_obj);
        s->release();
    }
}

struct MshtmlTimerEntry {
    LONG id = 0;
    uintptr_t doc_token = 0;
    HWND hwnd = nullptr;
    bool is_interval = false;
    tt::ComBox<IDispatch> cb;
    std::u16string code;
    std::u16string lang;
};

struct MshtmlPostedMsg {
    uintptr_t doc_token = 0;
    std::u16string data;
    std::u16string origin;
    tt::ComBox<IDispatch> source;
    static void drop(void *p)
    {
        auto *m = static_cast<MshtmlPostedMsg *>(p);
        if (!m || tt_unwind_ending) return;
        tt::ComBox<IDispatch> src(std::move(m->source));
        delete m;
    }
};

struct MshtmlPostedTask {
    void (*fn)(void *) = nullptr;
    void *ctx = nullptr;
    void (*cancel)(void *) = nullptr;
};

static pthread_mutex_t g_mshtml_timer_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<MshtmlTimerEntry> g_mshtml_timers;
static LONG g_next_mshtml_timer_id = 0;

static void kill_win_timer(HWND hwnd, LONG id)
{
    typedef BOOL (WINAPI *kill_fn)(HWND, UINT_PTR);
    static void *kill_slot_;
    kill_fn const fn = (kill_fn)tt_cached_builtin(&kill_slot_, "user32", "KillTimer");
    if (fn && hwnd && id) fn(hwnd, (UINT_PTR)id);
}

static void deliver_mshtml_timer(HWND hwnd, LONG id);
static void deliver_mshtml_post_msg(MshtmlPostedMsg *m);

static pthread_once_t g_mshtml_wnd_once = PTHREAD_ONCE_INIT;
static pthread_key_t  g_mshtml_wnd_key;
static bool           g_mshtml_wnd_key_ok = false;

/* Weak-token registry for WM_MSHTML_DOC_READY so queued async notifications never pin HtmlDocumentObj alive. */
static pthread_mutex_t g_doc_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_doc_next_token = 1;
using DocHostRegMap = std::unordered_map<uintptr_t, IMshtmlDocumentHost *>;
static DocHostRegMap *g_doc_host_registry = nullptr;
static WINAPI __attribute__((noinline, cold)) DocHostRegMap *doc_host_registry_init_slow()
{
    alignas(DocHostRegMap) static unsigned char buf[sizeof(DocHostRegMap)];
    static DocHostRegMap *m = new (buf) DocHostRegMap();
    __atomic_store_n(&g_doc_host_registry, m, __ATOMIC_RELEASE);
    return m;
}
static DocHostRegMap &doc_host_registry()
{
    DocHostRegMap *p = __atomic_load_n(&g_doc_host_registry, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *doc_host_registry_init_slow();
}

uintptr_t tt_mshtml_register_doc_host(IMshtmlDocumentHost *host)
{
    if (!host) return 0;
    pthread_mutex_lock(&g_doc_reg_mu);
    uintptr_t tok = g_doc_next_token++;
    if (tok == 0) tok = g_doc_next_token++;
    doc_host_registry()[tok] = host;
    pthread_mutex_unlock(&g_doc_reg_mu);
    return tok;
}

void tt_mshtml_unregister_doc_host(uintptr_t token)
{
    if (!token) return;
    pthread_mutex_lock(&g_doc_reg_mu);
    doc_host_registry().erase(token);
    pthread_mutex_unlock(&g_doc_reg_mu);
}

static IMshtmlDocumentHost *acquire_live_doc_host(uintptr_t token)
{
    if (!token) return nullptr;
    IMshtmlDocumentHost *host = nullptr;
    pthread_mutex_lock(&g_doc_reg_mu);
    auto &reg = doc_host_registry();
    auto it = reg.find(token);
    if (it != reg.end() && it->second && it->second->host_try_addref())
        host = it->second;
    pthread_mutex_unlock(&g_doc_reg_mu);
    return host;
}

static void init_mshtml_wnd_key()
{
    g_mshtml_wnd_key_ok = (pthread_key_create(&g_mshtml_wnd_key, nullptr) == 0);
}

static HWND get_thread_mshtml_wnd()
{
    pthread_once(&g_mshtml_wnd_once, init_mshtml_wnd_key);
    return g_mshtml_wnd_key_ok ? (HWND)pthread_getspecific(g_mshtml_wnd_key) : nullptr;
}

static void set_thread_mshtml_wnd(HWND h)
{
    pthread_once(&g_mshtml_wnd_once, init_mshtml_wnd_key);
    if (g_mshtml_wnd_key_ok) pthread_setspecific(g_mshtml_wnd_key, (void *)h);
}

/* Thread-exit FLS hook: user32 destroys thread windows with DESTROY_THREAD_END
 * (skipping WM_DESTROY), so destroying TTMSHTMLASYNC from FLS ensures WM_DESTROY
 * runs synchronously on the exiting apartment thread while TEB & COM are live. */
static pthread_once_t g_mshtml_fls_once = PTHREAD_ONCE_INIT;
static DWORD g_mshtml_fls_idx = 0xFFFFFFFFu;
static constexpr size_t TEB_FlsData_off = TT_64 ? 0x17C8 : 0xFB4;   /* TEB->FlsData: the running fiber's FLS values */
static __thread void *t_mshtml_fls_owner;   /* the FLS values (fiber) that hold this thread's window */
static void set_thread_mshtml_fls(HWND h);

static WINAPI void mshtml_apt_fls_cb(void *val)
{
    HWND h = (HWND)val;
    if (!h || get_thread_mshtml_wnd() != h) return;
    /* DeleteFiber of the fiber that held it, from another fiber of this thread: the thread goes on, its running fiber holds it now */
    if (t_mshtml_fls_owner != TEB_FIELD(void *, TEB_FlsData_off)) { set_thread_mshtml_fls(h); return; }
    typedef BOOL (WINAPI *destroy_fn)(HWND);
    static void *destroy_slot_;
    destroy_fn const destroy_w = (destroy_fn)tt_cached_builtin(&destroy_slot_, "user32", "DestroyWindow");
    if (destroy_w) destroy_w(h);
}

static void init_mshtml_fls_idx()
{
    typedef DWORD (WINAPI *fls_alloc_fn)(void *);
    static void *slot_;
    fls_alloc_fn const fn = (fls_alloc_fn)tt_cached_builtin(&slot_, "kernel32", "FlsAlloc");
    if (fn) g_mshtml_fls_idx = fn((void *)mshtml_apt_fls_cb);
}

static void set_thread_mshtml_fls(HWND h)
{
    pthread_once(&g_mshtml_fls_once, init_mshtml_fls_idx);
    if (g_mshtml_fls_idx == 0xFFFFFFFFu) return;
    typedef BOOL (WINAPI *fls_set_fn)(DWORD, void *);
    static void *slot_;
    fls_set_fn const fn = (fls_set_fn)tt_cached_builtin(&slot_, "kernel32", "FlsSetValue");
    if (fn && fn(g_mshtml_fls_idx, (void *)h)) t_mshtml_fls_owner = TEB_FIELD(void *, TEB_FlsData_off);   /* (after: the set may make them) */
}

static void clear_thread_mshtml_fls(HWND h)
{
    if (g_mshtml_fls_idx == 0xFFFFFFFFu) return;
    typedef void *(WINAPI *fls_get_fn)(DWORD);
    typedef BOOL (WINAPI *fls_set_fn)(DWORD, void *);
    static void *gslot_;
    static void *sslot_;
    fls_get_fn const gfn = (fls_get_fn)tt_cached_builtin(&gslot_, "kernel32", "FlsGetValue");
    fls_set_fn const sfn = (fls_set_fn)tt_cached_builtin(&sslot_, "kernel32", "FlsSetValue");
    if (gfn && sfn && gfn(g_mshtml_fls_idx) == (void *)h) sfn(g_mshtml_fls_idx, nullptr);
}

static LRESULT WINAPI mshtml_msg_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0002u /* WM_DESTROY */) {
        if (get_thread_mshtml_wnd() == h) {
            set_thread_mshtml_wnd(nullptr);
            clear_thread_mshtml_fls(h);
        }
        /* Tear down tracked background workers BEFORE draining the queue so any
         * message posted just before slot->claimed=true is caught below. */
        apt_workers_destroy(h);
        MSG_x m{};
        while (tt_user_take_msg(&m, h, WM_MSHTML_DOC_READY, WM_MSHTML_TASK)) {
            if (!m.lParam) continue;
            if (m.message == WM_MSHTML_DOC_READY || m.message == WM_MSHTML_UPDATE_UI)
                continue; /* weak token, no COM ref held */
            else if (m.message == WM_MSHTML_XHR_STATE)
                release_xhr_obj(reinterpret_cast<HtmlXhrObj *>(m.lParam));
            else if (m.message == WM_MSHTML_XDR_DONE)
                release_xdr_obj(reinterpret_cast<HtmlXdrObj *>(m.lParam));
            else if (m.message == WM_MSHTML_POST_MSG)
                MshtmlPostedMsg::drop(reinterpret_cast<MshtmlPostedMsg *>(m.lParam));
            else if (m.message == WM_MSHTML_TASK) {
                auto *t = reinterpret_cast<MshtmlPostedTask *>(m.lParam);
                if (t->cancel) t->cancel(t->ctx);
                delete t;
            }
        }
        return 0;
    }
    if (msg == WM_MSHTML_TIMER && wp) {
        deliver_mshtml_timer(h, (LONG)wp);
        return 0;
    }
    if (msg == WM_MSHTML_POST_MSG && lp) {
        deliver_mshtml_post_msg(reinterpret_cast<MshtmlPostedMsg *>(lp));
        return 0;
    }
    if (msg == WM_MSHTML_TASK && lp) {
        auto *t = reinterpret_cast<MshtmlPostedTask *>(lp);
        auto fn = t->fn;
        void *ctx = t->ctx;
        delete t;
        if (fn) fn(ctx);
        return 0;
    }
    if (msg == WM_MSHTML_DOC_READY && lp) {
        if (auto *host = acquire_live_doc_host((uintptr_t)lp)) {
            tt::UnwindUndo h_u(host, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
            host->host_fire_readystate_notify();
            h_u.end();
            host->host_release_inner();
        }
        return 0;
    }
    if (msg == WM_MSHTML_UPDATE_UI && lp) {
        if (auto *host = acquire_live_doc_host((uintptr_t)lp)) {
            tt::UnwindUndo h_u(host, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
            host->host_fire_update_ui(wp);
            h_u.end();
            host->host_release_inner();
        }
        return 0;
    }
    if (msg == WM_MSHTML_XHR_STATE && lp) {
        deliver_xhr_msg(reinterpret_cast<HtmlXhrObj *>(lp), wp);
        return 0;
    }
    if (msg == WM_MSHTML_XDR_DONE && lp) {
        deliver_xdr_msg(reinterpret_cast<HtmlXdrObj *>(lp), wp);
        return 0;
    }
    typedef LRESULT (WINAPI *def_fn)(HWND, UINT, WPARAM, LPARAM);
    static void *def_slot_;
    def_fn const def = (def_fn)tt_cached_builtin(&def_slot_, "user32", "DefWindowProcW");
    return def ? def(h, msg, wp, lp) : 0;
}

TT_IMAGE_PROCS("mshtml", wndproc_mshtml_async, (void *)mshtml_msg_wndproc)

static void mshtml_ensure_loaded()
{
    static bool mod_loaded = false;
    if (!__atomic_load_n(&mod_loaded, __ATOMIC_ACQUIRE)) {
        if (tt_load_library("mshtml.dll", nullptr))
            __atomic_store_n(&mod_loaded, true, __ATOMIC_RELEASE);
    }
}

static HWND mshtml_thread_window()
{
    typedef BOOL (WINAPI *is_window_fn)(HWND);
    static void *is_window_slot_;
    is_window_fn const is_window = (is_window_fn)tt_cached_builtin(&is_window_slot_, "user32", "IsWindow");
    HWND cur = get_thread_mshtml_wnd();
    if (cur && is_window && is_window(cur)) return cur;

    static const WCHAR kCls[] = { 'T','T','M','S','H','T','M','L','A','S','Y','N','C', 0 };
    static const WCHAR kHiddenCls[] = { 'I','n','t','e','r','n','e','t',' ','E','x','p','l','o','r','e','r','_','H','i','d','d','e','n', 0 };
    struct WNDCLASSW_x { UINT style; void *proc; int ce, we; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef WORD (WINAPI *reg_fn)(const WNDCLASSW_x *);
    typedef HWND (WINAPI *create_fn)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
    typedef HWND (WINAPI *find_fn)(const WCHAR *, const WCHAR *);
    static void *reg_slot_;
    static void *create_slot_;
    static void *find_slot_;
    reg_fn const reg = (reg_fn)tt_cached_builtin(&reg_slot_, "user32", "RegisterClassW");
    create_fn const create = (create_fn)tt_cached_builtin(&create_slot_, "user32", "CreateWindowExW");
    find_fn const find = (find_fn)tt_cached_builtin(&find_slot_, "user32", "FindWindowW");
    if (!reg || !create) return nullptr;

    mshtml_ensure_loaded();
    WNDCLASSW_x wc = {};
    wc.proc = (void *)mshtml_msg_wndproc;
    wc.name = kCls;
    reg(&wc);
    /* Also ensure Win11 Trident's top-level "Internet Explorer_Hidden" window exists (htmldoc:6025) */
    if (!find || !find(kHiddenCls, nullptr)) {
        WNDCLASSW_x hwc = {};
        hwc.proc = (void *)mshtml_msg_wndproc;
        hwc.name = kHiddenCls;
        reg(&hwc);
        create(0, kHiddenCls, kHiddenCls, 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
    }
    HWND w = create(0, kCls, kCls, 0, 0, 0, 0, 0, (HWND)(intptr_t)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr);
    set_thread_mshtml_wnd(w);
    if (w) set_thread_mshtml_fls(w);
    return w;
}

void tt_mshtml_post_doc_ready(uintptr_t token)
{
    if (!token) return;
    HWND w = mshtml_thread_window();
    if (!w) return;
    tt_post_native(w, WM_MSHTML_DOC_READY, 0, (LPARAM)token);
}

HWND tt_mshtml_create_server_hwnd(HWND parent)
{
    static const WCHAR kSrvCls[] = { 'I','n','t','e','r','n','e','t',' ','E','x','p','l','o','r','e','r','_','S','e','r','v','e','r', 0 };
    struct WNDCLASSW_x { UINT style; void *proc; int ce, we; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef WORD (WINAPI *reg_fn)(const WNDCLASSW_x *);
    typedef HWND (WINAPI *create_fn)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
    static void *reg_slot_;
    static void *create_slot_;
    reg_fn const reg = (reg_fn)tt_cached_builtin(&reg_slot_, "user32", "RegisterClassW");
    create_fn const create = (create_fn)tt_cached_builtin(&create_slot_, "user32", "CreateWindowExW");
    if (!reg || !create) return nullptr;
    mshtml_ensure_loaded();
    WNDCLASSW_x wc = {};
    wc.proc = (void *)mshtml_msg_wndproc;
    wc.name = kSrvCls;
    reg(&wc);
    DWORD style = parent ? 0x40000000u /* WS_CHILD */ : 0u;
    return create(0, kSrvCls, kSrvCls, style, 0, 0, 100, 100, parent, nullptr, nullptr, nullptr);
}

void tt_mshtml_destroy_server_hwnd(HWND hwnd)
{
    if (!hwnd) return;
    typedef BOOL (WINAPI *destroy_fn)(HWND);
    static void *destroy_slot_;
    destroy_fn const fn = (destroy_fn)tt_cached_builtin(&destroy_slot_, "user32", "DestroyWindow");
    if (fn) fn(hwnd);
}

void tt_mshtml_post_update_ui(HWND hwnd, uintptr_t token, WPARAM kind)
{
    if (!hwnd || !token) return;
    tt_post_native(hwnd, WM_MSHTML_UPDATE_UI, kind, (LPARAM)token);
}

static void deliver_mshtml_timer(HWND hwnd, LONG id)
{
    tt::ComBox<IDispatch> cb;
    std::u16string code, lang;
    uintptr_t token = 0;
    bool is_interval = false;
    bool found = false;
    pthread_mutex_lock(&g_mshtml_timer_mu);
    for (size_t i = 0; i < g_mshtml_timers.size(); i++) {
        if (g_mshtml_timers[i].id == id && g_mshtml_timers[i].hwnd == hwnd) {
            cb = g_mshtml_timers[i].cb;
            code = g_mshtml_timers[i].code;
            lang = g_mshtml_timers[i].lang;
            token = g_mshtml_timers[i].doc_token;
            is_interval = g_mshtml_timers[i].is_interval;
            found = true;
            if (!is_interval) g_mshtml_timers.erase(g_mshtml_timers.begin() + (ptrdiff_t)i);
            break;
        }
    }
    pthread_mutex_unlock(&g_mshtml_timer_mu);
    if (!found) { kill_win_timer(hwnd, id); return; }
    if (!is_interval) kill_win_timer(hwnd, id);

    IMshtmlDocumentHost *host = acquire_live_doc_host(token);
    if (!host) {
        if (is_interval) tt_mshtml_window_clear_timer(id);
        return;
    }
    tt::UnwindUndo host_u(host, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
    tt::ComBoxPin<IDispatch> cb_pin(std::move(cb));
    IDispatch *d = cb_pin.get();
    if (d && tt_probe_com_slots(d, {6})) {
        DISPPARAMS dp{};
        VARIANT res{};
        tt_VariantInit(&res);
        EXCEPINFO ei{};
        GUID iid_null{};
        { tt::AppCall app; d->Invoke(0, iid_null, 0, 1 /* DISPATCH_METHOD */, &dp, &res, &ei, nullptr); }
        free_excepinfo_x(ei);
        tt_VariantClear(&res);
    } else if (!code.empty()) {
        host->host_exec_script(code, lang, nullptr, false);
    }
    cb_pin.reset();
    host_u.end();
    host->host_release_inner();
}

static void deliver_mshtml_post_msg(MshtmlPostedMsg *m)
{
    if (!m) return;
    tt::UnwindUndo m_u(m, MshtmlPostedMsg::drop);
    if (auto *host = acquire_live_doc_host(m->doc_token)) {
        tt::UnwindUndo h_u(host, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
        host->host_dispatch_window_message(m->data, m->origin, m->source.get());
        h_u.end();
        host->host_release_inner();
    }
    m_u.end();
    MshtmlPostedMsg::drop(m);
}

HRESULT tt_mshtml_window_set_timer(uintptr_t doc_token, IDispatch *cb, LONG msec, bool is_interval, LONG *out_id)
{
    if (out_id) {
        LONG zero = 0;
        if (!tt_mem_writable(out_id, sizeof(LONG)) || !tt_poke_copy(out_id, &zero, sizeof(zero))) return E_POINTER;
    }
    if (!doc_token || !cb || !tt_probe_com_slots(cb, {6})) return E_INVALIDARG;
    HWND w = mshtml_thread_window();
    if (!w) return E_FAIL;
    typedef UINT_PTR (WINAPI *set_timer_fn)(HWND, UINT_PTR, UINT, void *);
    static void *set_timer_slot_;
    set_timer_fn const set_timer = (set_timer_fn)tt_cached_builtin(&set_timer_slot_, "user32", "SetTimer");
    if (!set_timer) return E_FAIL;

    auto box = tt::ComBox<IDispatch>::retain(cb);
    if (!box) return E_OUTOFMEMORY;
    LONG id = 0;
    bool pushed = false;
    pthread_mutex_lock(&g_mshtml_timer_mu);
    if (tt::try_vec_grow(g_mshtml_timers, g_mshtml_timers.size() + 1u)) {
        id = ++g_next_mshtml_timer_id;
        if (id <= 0) id = g_next_mshtml_timer_id = 1;
        g_mshtml_timers.push_back(MshtmlTimerEntry{ id, doc_token, w, is_interval, std::move(box), {}, {} });
        pushed = true;
    }
    pthread_mutex_unlock(&g_mshtml_timer_mu);
    if (!pushed) return E_OUTOFMEMORY;

    UINT delay = (msec < 1) ? 1u : (UINT)msec;
    if (!set_timer(w, (UINT_PTR)id, delay, nullptr)) {
        tt_mshtml_window_clear_timer(id);
        return E_FAIL;
    }
    if (out_id && !tt_poke_copy(out_id, &id, sizeof(id))) {
        tt_mshtml_window_clear_timer(id);
        return E_POINTER;
    }
    return S_OK;
}

HRESULT tt_mshtml_window_set_code_timer(uintptr_t doc_token, const std::u16string &code, const std::u16string &lang,
                                        LONG msec, bool is_interval, LONG *out_id)
{
    if (out_id) {
        LONG zero = 0;
        if (!tt_mem_writable(out_id, sizeof(LONG)) || !tt_poke_copy(out_id, &zero, sizeof(zero))) return E_POINTER;
    }
    if (!doc_token) return E_INVALIDARG;
    HWND w = mshtml_thread_window();
    if (!w) return E_FAIL;
    typedef UINT_PTR (WINAPI *set_timer_fn)(HWND, UINT_PTR, UINT, void *);
    static void *set_timer_slot_;
    set_timer_fn const set_timer = (set_timer_fn)tt_cached_builtin(&set_timer_slot_, "user32", "SetTimer");
    if (!set_timer) return E_FAIL;

    std::u16string code_copy, lang_copy;
    if (!tt::try_str_reserve(code_copy, code.size()) || !tt::try_str_reserve(lang_copy, lang.size()))
        return E_OUTOFMEMORY;
    code_copy = code;
    lang_copy = lang;
    LONG id = 0;
    bool pushed = false;
    pthread_mutex_lock(&g_mshtml_timer_mu);
    if (tt::try_vec_grow(g_mshtml_timers, g_mshtml_timers.size() + 1u)) {
        id = ++g_next_mshtml_timer_id;
        if (id <= 0) id = g_next_mshtml_timer_id = 1;
        g_mshtml_timers.push_back(MshtmlTimerEntry{ id, doc_token, w, is_interval, {}, std::move(code_copy), std::move(lang_copy) });
        pushed = true;
    }
    pthread_mutex_unlock(&g_mshtml_timer_mu);
    if (!pushed) return E_OUTOFMEMORY;

    UINT delay = (msec < 1) ? 1u : (UINT)msec;
    if (!set_timer(w, (UINT_PTR)id, delay, nullptr)) {
        tt_mshtml_window_clear_timer(id);
        return E_FAIL;
    }
    if (out_id && !tt_poke_copy(out_id, &id, sizeof(id))) {
        tt_mshtml_window_clear_timer(id);
        return E_POINTER;
    }
    return S_OK;
}

HRESULT tt_mshtml_window_clear_timer(LONG timer_id)
{
    if (timer_id == 0) return S_OK;
    HWND hwnd = nullptr;
    MshtmlTimerEntry dropped{};
    pthread_mutex_lock(&g_mshtml_timer_mu);
    for (size_t i = 0; i < g_mshtml_timers.size(); i++) {
        if (g_mshtml_timers[i].id == timer_id) {
            hwnd = g_mshtml_timers[i].hwnd;
            dropped = std::move(g_mshtml_timers[i]);
            g_mshtml_timers.erase(g_mshtml_timers.begin() + (ptrdiff_t)i);
            break;
        }
    }
    pthread_mutex_unlock(&g_mshtml_timer_mu);
    if (hwnd) kill_win_timer(hwnd, timer_id);
    return S_OK;
}

void tt_mshtml_window_clear_timers_for_token(uintptr_t doc_token)
{
    if (!doc_token) return;
    std::vector<MshtmlTimerEntry> drop;
    bool drained_all = false;
    while (!drained_all) {
        MshtmlTimerEntry one{};
        bool have_one = false;
        pthread_mutex_lock(&g_mshtml_timer_mu);
        size_t match_n = 0;
        for (const auto &e : g_mshtml_timers) if (e.doc_token == doc_token) match_n++;
        if (match_n == 0) {
            drained_all = true;
        } else if (tt::try_vec_grow(drop, drop.size() + match_n)) {
            for (auto it = g_mshtml_timers.begin(); it != g_mshtml_timers.end(); ) {
                if (it->doc_token == doc_token) {
                    drop.push_back(std::move(*it));
                    it = g_mshtml_timers.erase(it);
                } else {
                    ++it;
                }
            }
            drained_all = true;
        } else {
            for (auto it = g_mshtml_timers.begin(); it != g_mshtml_timers.end(); ++it) {
                if (it->doc_token == doc_token) {
                    one = std::move(*it);
                    g_mshtml_timers.erase(it);
                    have_one = true;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&g_mshtml_timer_mu);
        if (have_one) kill_win_timer(one.hwnd, one.id);
    }
    for (const auto &e : drop) kill_win_timer(e.hwnd, e.id);
}

void tt_mshtml_window_post_message(uintptr_t doc_token, const std::u16string &data,
                                   const std::u16string &origin, IDispatch *source_win)
{
    if (!doc_token) return;
    HWND w = mshtml_thread_window();
    if (!w) return;
    auto *m = new (std::nothrow) MshtmlPostedMsg();
    if (!m) return;
    m->doc_token = doc_token;
    m->data = data;
    m->origin = origin;
    if (source_win && tt_probe_com_slots(source_win, {6}))
        m->source = tt::ComBox<IDispatch>::retain(source_win);
    if (!tt_post_native(w, WM_MSHTML_POST_MSG, 0, (LPARAM)m)) MshtmlPostedMsg::drop(m);
}

void tt_mshtml_post_task(void (*fn)(void *), void *ctx, void (*cancel)(void *))
{
    if (!fn) { if (cancel) cancel(ctx); return; }
    HWND w = mshtml_thread_window();
    if (!w) { if (cancel) cancel(ctx); return; }
    auto *t = new (std::nothrow) MshtmlPostedTask{ fn, ctx, cancel };
    if (!t) { if (cancel) cancel(ctx); return; }
    if (!tt_post_native(w, WM_MSHTML_TASK, 0, (LPARAM)t)) {
        if (cancel) cancel(ctx);
        delete t;
    }
}

void tt_mshtml_window_post_storage(uintptr_t doc_token, bool is_local,
                                   bool has_key, const std::u16string &key,
                                   bool has_old, const std::u16string &old_val,
                                   bool has_new, const std::u16string &new_val,
                                   const std::u16string &url, IDispatch *storage_area)
{
    if (!doc_token) return;
    struct StorageJob {
        uintptr_t tok;
        bool is_local;
        bool has_key, has_old, has_new;
        std::u16string key, old_val, new_val, url;
        tt::ComBox<IDispatch> area;
        static void drop(void *q)
        {
            auto *s = static_cast<StorageJob *>(q);
            if (!s || tt_unwind_ending) return;
            tt::ComBox<IDispatch> a(std::move(s->area));
            delete s;
        }
    };
    auto *j = new (std::nothrow) StorageJob();
    if (!j) return;
    j->tok = doc_token;
    j->is_local = is_local;
    j->has_key = has_key; j->key = key;
    j->has_old = has_old; j->old_val = old_val;
    j->has_new = has_new; j->new_val = new_val;
    j->url = url;
    if (storage_area && tt_probe_com_slots(storage_area, {6}))
        j->area = tt::ComBox<IDispatch>::retain(storage_area);
    tt_mshtml_post_task([](void *p) {
        auto *s = static_cast<StorageJob *>(p);
        if (!s) return;
        tt::UnwindUndo s_u(s, StorageJob::drop);
        if (auto *h = acquire_live_doc_host(s->tok)) {
            tt::UnwindUndo h_u(h, [](void *q) { if (q && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(q)->host_release_inner(); });
            h->host_dispatch_storage_event(s->is_local, s->has_key, s->key,
                                           s->has_old, s->old_val, s->has_new, s->new_val,
                                           s->url, s->area.get());
            h_u.end();
            h->host_release_inner();
        }
        s_u.end();
        StorageJob::drop(s);
    }, j, StorageJob::drop);
}

struct AsyncFetchDelivery {
    void (*cb)(bool ok, tt::TryBuf body, void *ctx) = nullptr;
    void (*cancel)(void *ctx) = nullptr;
    void *ctx = nullptr;
    bool ok = false;
    tt::TryBuf body;
};

struct AsyncFetchWorkerArg {
    AptWorkerSlot *slot = nullptr;
    HWND hwnd = nullptr;
    tt_http_req *req = nullptr;
    bool started = false;
    void (*cb)(bool ok, tt::TryBuf body, void *ctx) = nullptr;
    void (*cancel)(void *ctx) = nullptr;
    bool picture = false;
};

static void async_fetch_deliver(void *p)
{
    auto *d = static_cast<AsyncFetchDelivery *>(p);
    if (!d) return;
    auto cb = d->cb;
    bool ok = d->ok;
    tt::TryBuf body = std::move(d->body);
    void *ctx = d->ctx;
    delete d;
    if (cb) cb(ok, std::move(body), ctx);
}

static void async_fetch_cancel(void *p)
{
    auto *d = static_cast<AsyncFetchDelivery *>(p);
    if (!d) return;
    auto cancel = d->cancel;
    void *ctx = d->ctx;
    delete d;
    if (cancel) cancel(ctx);
}

static HRESULT read_http_body_all(tt_http_req *r, tt::TryBuf &out);

static void async_fetch_worker(void *arg)
{
    auto *warg = static_cast<AsyncFetchWorkerArg *>(arg);
    if (!warg) return;
    AptWorkerSlot *slot = warg->slot;
    HWND hwnd = warg->hwnd;
    tt_http_req *req = warg->req;
    bool started = warg->started;
    auto cb = warg->cb;
    auto cancel = warg->cancel;
    bool picture = warg->picture;
    delete warg;

    bool ok = false;
    tt::TryBuf body;
    /* (an apartment teardown meanwhile cancelled it: slot->req) */
    if (started && tt_http_wait_headers(req)) {
        std::string sniff, type;
        const bool forbidden = picture && !tt_http_query(req, 65535 /* HTTP_QUERY_CUSTOM */, "X-Content-Type-Options", nullptr, sniff) &&
            tt_ascii_ieq(sniff, "nosniff") && (tt_http_query(req, 1 /* HTTP_QUERY_CONTENT_TYPE */, nullptr, nullptr, type) || strncasecmp(type.c_str(), "image/", 6));
        if (!forbidden) {
            if (!picture) {
                ok = true;
            } else {
                ok = read_http_body_all(req, body) >= 0;
                if (!ok) body = tt::TryBuf();
            }
        }
    }

    bool unreg = false;
    {
        tt::SysvScopedLock sl(slot->mu);
        slot->req = nullptr;
        if (!slot->claimed) {
            auto *d = new (std::nothrow) AsyncFetchDelivery();
            auto *t = d ? new (std::nothrow) MshtmlPostedTask{ async_fetch_deliver, d, async_fetch_cancel } : nullptr;
            if (d && t) {
                d->cb = cb;
                d->cancel = cancel;
                d->ctx = slot->obj;
                d->ok = ok;
                d->body = std::move(body);
                if (tt_post_native(hwnd, WM_MSHTML_TASK, 0, (LPARAM)t)) {
                    slot->claimed = true;
                    slot->obj = nullptr;
                    unreg = true;
                } else {
                    /* Leave slot->claimed false so apartment WM_DESTROY runs cancel(ctx);
                     * never invoke COM Release() on this TEB-less host pthread. */
                    delete t;
                    delete d;
                }
            } else {
                delete t;
                delete d;
            }
        }
    }
    if (unreg) apt_worker_unregister(hwnd, slot);
    slot->release();
    if (started) tt_http_stop(req);
    delete req;
}

void tt_mshtml_fetch_url_async(const std::u16string &url, bool picture,
                               void (*cb)(bool ok, tt::TryBuf body, void *ctx), void *ctx,
                               void (*cancel)(void *))
{
    if (!cb) { if (cancel) cancel(ctx); return; }
    HWND w = mshtml_thread_window();
    if (!w) { cb(false, {}, ctx); return; }
    auto *slot = new (std::nothrow) AptWorkerSlot();
    auto *warg = slot ? new (std::nothrow) AsyncFetchWorkerArg() : nullptr;
    tt_http_req *req = warg ? new (std::nothrow) tt_http_req() : nullptr;
    if (!req) {
        if (slot) slot->release();
        delete warg;
        cb(false, {}, ctx);
        return;
    }
    req->url = tt_u16_to_utf8(url);
    req->method = "GET";
    req->share = tt_http_share_global();
    req->connect_ms = 10000;
    req->recv_ms = 10000;
    req->follow = true;
    /* here, not on the worker: tt_http_start needs a Windows thread (ossl_sync_trust); a failure is delivered as before */
    warg->started = tt_http_start(req);
    slot->obj = ctx;
    slot->release_on_apt = cancel;
    if (warg->started) slot->req = req;
    warg->slot = slot;
    warg->hwnd = w;
    warg->req = req;
    warg->cb = cb;
    warg->cancel = cancel;
    warg->picture = picture;
    bool reg_ok = apt_worker_register(w, slot);
    if (!reg_ok || !tt::http_reader_pool_submit(async_fetch_worker, warg)) {
        if (reg_ok) apt_worker_unregister(w, slot);
        slot->release();
        if (warg->started) tt_http_stop(req);
        delete req;
        delete warg;
        cb(false, {}, ctx);
    }
}

/* ================================================================== Helpers */

static bool try_assign_str_x(std::string &dst, const char *p, size_t n)
{
    dst.clear();
    if (!n) return true;
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(p, n);
    return true;
}

static HRESULT read_bstr_u16_x(BSTR b, tt::TryBuf &out, size_t *out_len)
{
    out = tt::TryBuf();
    if (out_len) *out_len = 0;
    if (!b) return S_OK;
    size_t len = 0;
    if (!tt_peek_len(reinterpret_cast<const WCHAR *>(b), &len)) return E_INVALIDARG;
    size_t off = 0;
    while (off < len) {
        size_t take = len - off;
        if (take > 1024) take = 1024;
        WCHAR wbuf[1024];
        if (!tt_peek_copy(wbuf, b + off, take * sizeof(WCHAR))) { out = tt::TryBuf(); return E_INVALIDARG; }
        if (!out.append(wbuf, take * sizeof(WCHAR))) { out = tt::TryBuf(); return E_OUTOFMEMORY; }
        off += take;
    }
    WCHAR nul = 0;
    if (!out.append(&nul, sizeof(WCHAR))) { out = tt::TryBuf(); return E_OUTOFMEMORY; }
    if (out_len) *out_len = len;
    return S_OK;
}

static bool append_u16_utf8_x(const WCHAR *s, size_t len, tt::TryBuf &out)
{
    size_t off = 0;
    while (off < len) {
        size_t take = len - off;
        if (take > 512) take = 512;
        if (take > 1 && off + take < len && s[off + take - 1] >= 0xD800 && s[off + take - 1] <= 0xDBFF)
            take--;
        char u8[512 * 3 + 4];
        int n = tt_utf16_to_utf8(s + off, (int)take, u8, (int)sizeof(u8));
        if (n < 0) return false;
        if (n > 0 && !out.append(u8, (size_t)n)) return false;
        off += take;
    }
    return true;
}

static BSTR utf8_to_bstr(const std::string &s)
{
    return tt_alloc_bstr_utf8_len(s.data(), s.size());
}

static BSTR utf8_response_to_bstr(const char *s, size_t len)
{
    /* Strip UTF-8 BOM if present, then convert straight into the BSTR without throwing STL copies */
    if (len >= 3 && (uint8_t)s[0] == 0xEF && (uint8_t)s[1] == 0xBB && (uint8_t)s[2] == 0xBF) {
        s += 3;
        len -= 3;
    }
    return tt_alloc_bstr_utf8_len(s, len);
}

static bool resolve_xhr_url(const std::u16string &base_u16, const WCHAR *req, size_t req_len, tt::TryBuf &out_u8)
{
    out_u8 = tt::TryBuf();
    bool has_scheme = false;
    for (size_t i = 0; i + 2 < req_len; i++) {
        if (req[i] == ':' && req[i + 1] == '/' && req[i + 2] == '/') { has_scheme = true; break; }
    }
    if (has_scheme || base_u16.empty())
        return append_u16_utf8_x(req, req_len, out_u8);
    typedef HRESULT (WINAPI *comb_fn)(const WCHAR *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD *, DWORD);
    static void *comb_slot_;
    comb_fn const comb = (comb_fn)tt_cached_builtin(&comb_slot_, "urlmon", "CoInternetCombineUrl");
    if (comb) {
        WCHAR sbuf[512] = {};
        DWORD cch = 0;
        HRESULT hr = comb(reinterpret_cast<const WCHAR *>(base_u16.c_str()), req, 0, sbuf, 512, &cch, 0);
        if (hr >= 0 && sbuf[0])
            return append_u16_utf8_x(sbuf, tt_wcslen(sbuf), out_u8);
        if (hr == E_POINTER && cch > 0 && cch < UINT32_MAX) {
            std::unique_ptr<WCHAR[]> dbuf(new (std::nothrow) WCHAR[(size_t)cch + 1]);
            if (!dbuf) return false;
            DWORD cch2 = 0;
            if (comb(reinterpret_cast<const WCHAR *>(base_u16.c_str()), req, 0, dbuf.get(), cch + 1, &cch2, 0) >= 0 && dbuf[0])
                return append_u16_utf8_x(dbuf.get(), tt_wcslen(dbuf.get()), out_u8);
        }
    }
    return append_u16_utf8_x(req, req_len, out_u8);
}

static HRESULT append_bstr_utf8_x(BSTR b, tt::TryBuf &out)
{
    if (!b) return S_OK;
    size_t len = 0;
    if (!tt_peek_len(reinterpret_cast<const WCHAR *>(b), &len)) return E_INVALIDARG;
    size_t off = 0;
    while (off < len) {
        size_t take = len - off;
        if (take > 512) take = 512;
        WCHAR wbuf[512];
        if (!tt_peek_copy(wbuf, b + off, take * sizeof(WCHAR))) return E_INVALIDARG;
        /* Keep surrogate pairs intact across chunk boundaries */
        if (take > 1 && off + take < len && wbuf[take - 1] >= 0xD800 && wbuf[take - 1] <= 0xDBFF)
            take--;
        char u8[512 * 3 + 4];
        int n = tt_utf16_to_utf8(wbuf, (int)take, u8, (int)sizeof(u8));
        if (n < 0) return E_FAIL;
        if (n > 0 && !out.append(u8, (size_t)n)) return E_OUTOFMEMORY;
        off += take;
    }
    return S_OK;
}

static HRESULT extract_body_bytes(const VARIANT &in, tt::TryBuf &out, bool *is_text)
{
    if (is_text) *is_text = false;
    VARIANT v;
    if (!mshtml_unwrap_byref(in, &v)) return E_INVALIDARG;
    switch (v.vt) {
    case VT_EMPTY:
    case VT_NULL:
    case VT_ERROR:
        return S_OK;
    case VT_BSTR: {
        HRESULT hr = append_bstr_utf8_x(v.bstrVal, out);
        if (hr < 0) return hr;
        if (is_text) *is_text = true;
        return S_OK;
    }
    case VT_ARRAY | VT_UI1:
    case VT_ARRAY | VT_I1:
        if (v.parray) {
            if (!tt_mem_readable(v.parray, sizeof(SAFEARRAY))) return E_INVALIDARG;
            SAFEARRAY sa{};
            memcpy(&sa, v.parray, sizeof(sa));
            if (sa.cDims < 1) return E_INVALIDARG;
            ULONG n = sa.rgsabound[0].cElements;
            if (n > 0) {
                if (!sa.pvData || !tt_mem_readable(sa.pvData, n)) return E_INVALIDARG;
                if (!out.append(sa.pvData, n)) return E_OUTOFMEMORY;
            }
        }
        return S_OK;
    default: {
        VARIANT c;
        tt_VariantInit(&c);
        if (tt_VariantChangeType(&c, &v, 0, VT_BSTR) < 0) return E_INVALIDARG;
        HRESULT hr = append_bstr_utf8_x(c.bstrVal, out);
        tt_VariantClear(&c);
        if (hr < 0) return hr;
        if (is_text) *is_text = true;
        return S_OK;
    }
    }
}

/* Invoke an MSHTML event handler (onreadystatechange / onload / onerror / ontimeout / onprogress)
 * using IE/Win11's exact IDispatchEx::InvokeEx(DISPID_VALUE, DISPATCH_METHOD, DISPID_THIS=self) convention,
 * falling back to IDispatch::Invoke when the handler does not implement IDispatchEx.
 * MUST be called off-lock. */
static void invoke_mshtml_event_handler(IDispatch *handler, IDispatch *self_disp)
{
    if (!handler || !tt_probe_com_slots(handler, {6})) return;

    void *dispex_raw = nullptr;
    GUID g_dex = IID_IDispatchEx_x;
    HRESULT qhr = E_NOINTERFACE;
    { tt::AppCall ac; qhr = handler->QueryInterface(g_dex, &dispex_raw); }
    if (qhr >= 0 && dispex_raw && tt_probe_com_slots(dispex_raw, {8})) {
        auto *dispex = static_cast<IDispatchEx_x *>(dispex_raw);
        tt::UnwindUndo dispex_u(dispex, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IDispatchEx_x *>(p)); });
        VARIANT vthis;
        tt_VariantInit(&vthis);
        vthis.vt = VT_DISPATCH;
        vthis.pdispVal = self_disp;
        DISPID named = kDispidThis;
        DISPPARAMS dp{};
        dp.rgvarg = &vthis;
        dp.rgdispidNamedArgs = &named;
        dp.cArgs = 1;
        dp.cNamedArgs = 1;
        VARIANT vres;
        tt_VariantInit(&vres);
        EXCEPINFO ei{};
        { tt::AppCall ac; dispex->InvokeEx(0 /* DISPID_VALUE */, 0, kDispMethod, &dp, &vres, &ei, nullptr); }
        free_excepinfo_x(ei);
        tt_VariantClear(&vres);
        dispex_u.end();
        tt::com_release_safe(dispex);
        return;
    }
    if (dispex_raw) tt::com_release_safe(static_cast<tt::IUnknown *>(dispex_raw));

    GUID null_guid{};
    DISPPARAMS dp{};
    VARIANT vres;
    tt_VariantInit(&vres);
    EXCEPINFO ei{};
    { tt::AppCall ac; handler->Invoke(0, null_guid, 0, kDispMethod, &dp, &vres, &ei, nullptr); }
    free_excepinfo_x(ei);
    tt_VariantClear(&vres);
}

static HRESULT set_handler_var(pthread_mutex_t &mu, tt::ComBox<IDispatch> &slot, const VARIANT &v)
{
    VARIANT src;
    if (!mshtml_unwrap_byref(v, &src)) return E_INVALIDARG;
    tt::ComBox<IDispatch> next;
    if (src.vt == VT_DISPATCH && src.pdispVal) {
        if (!tt_probe_com_slots(src.pdispVal, {6})) return E_INVALIDARG;
        auto *node = tt::ComBoxNode<IDispatch>::retain(src.pdispVal);
        if (!node) return E_OUTOFMEMORY;
        next = tt::ComBox<IDispatch>(node);
    } else if (src.vt != VT_NULL && src.vt != VT_EMPTY && src.vt != VT_DISPATCH) {
        return E_INVALIDARG;
    }
    tt::ComBox<IDispatch> old;
    {
        tt::SysvScopedLock l(mu);
        old = std::move(slot);
        slot = std::move(next);
    }
    return S_OK;
}

static HRESULT get_handler_var(pthread_mutex_t &mu, const tt::ComBox<IDispatch> &slot, VARIANT *p)
{
    if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
    tt_VariantInit(p);
    tt::ComBox<IDispatch> tmp;
    { tt::SysvScopedLock l(mu); tmp = slot; }
    tt::ComBoxPin<IDispatch> sh(std::move(tmp));
    IDispatch *d = sh.get();
    if (!d) {
        p->vt = VT_NULL;
        return S_OK;
    }
    if (!tt::com_addref_safe(d)) {
        VARIANT out{};
        tt_VariantInit(&out);
        out.vt = VT_NULL;
        return tt_poke_copy(p, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
    VARIANT out{};
    tt_VariantInit(&out);
    out.vt = VT_DISPATCH;
    out.pdispVal = d;
    if (!tt_poke_copy(p, &out, sizeof(out))) {
        tt::com_release_safe(d);
        return E_POINTER;
    }
    return S_OK;
}

static size_t g_xhr_max_body = 0;
static WINAPI __attribute__((noinline, cold)) size_t mshtml_xhr_max_body_init_slow()
{
    size_t cap = SIZE_MAX;
    if (getenv("TITANIA_TEST_HOOKS")) {
        if (const char *s = getenv("TITANIA_TEST_XHR_MAX_BODY")) {
            unsigned long long v = strtoull(s, nullptr, 10);
            if (v > 0 && v < (unsigned long long)SIZE_MAX) cap = (size_t)v;
        }
    }
    __atomic_store_n(&g_xhr_max_body, cap, __ATOMIC_RELAXED);
    return cap;
}
static size_t mshtml_xhr_max_body()
{
    size_t cap = __atomic_load_n(&g_xhr_max_body, __ATOMIC_RELAXED);
    return __builtin_expect(cap != 0, 1) ? cap : mshtml_xhr_max_body_init_slow();
}

static HRESULT read_http_body_all(tt_http_req *r, tt::TryBuf &out)
{
    std::unique_ptr<char[]> buf(new (std::nothrow) char[65536]);
    if (!buf) return E_OUTOFMEMORY;
    const size_t cap = mshtml_xhr_max_body();
    for (;;) {
        long n = tt_http_read(r, buf.get(), 65536, true);
        if (n < 0) return (HRESULT)0x800C0005u /* INET_E_RESOURCE_NOT_FOUND */;
        if (n == 0) return S_OK;
        if ((size_t)n > cap || out.size() > cap - (size_t)n) return E_OUTOFMEMORY;
        if (!out.append(buf.get(), (size_t)n)) return E_OUTOFMEMORY;
    }
}

static bool is_valid_http_method(const char *s, size_t n)
{
    if (!n) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20u || c >= 0x7Fu) return false;
        if (c == '(' || c == ')' || c == '<' || c == '>' || c == '@' ||
            c == ',' || c == ';' || c == ':' || c == '\\' || c == '"' ||
            c == '/' || c == '[' || c == ']' || c == '?' || c == '=' ||
            c == '{' || c == '}')
            return false;
    }
    return true;
}

struct HttpHeaderSnap {
    LONG status = 0;
    std::string status_text;
    std::vector<std::pair<std::string, std::string>> resp;
    std::string raw_headers;
};

static void snapshot_http_headers(tt_http_req *r, HttpHeaderSnap &out)
{
    std::string raw;
    {
        tt::SysvScopedLock rl(r->mu);
        out.status = (LONG)r->status;
        out.status_text = r->status_text;
        out.resp = r->resp;
        raw = r->raw;
    }
    size_t eol = raw.find("\r\n");
    out.raw_headers = (eol == std::string::npos) ? std::string() : raw.substr(eol + 2);
    while (out.raw_headers.size() >= 4 && out.raw_headers.compare(out.raw_headers.size() - 4, 4, "\r\n\r\n") == 0)
        out.raw_headers.resize(out.raw_headers.size() - 2);
}

/* ================================================================== HtmlXhrObj */

struct MshtmlSendGuard {
    pthread_mutex_t *mu = nullptr;
    unsigned *gen_ptr = nullptr;
    bool *in_flight_ptr = nullptr;
    tt_http_req **cur_req_ptr = nullptr;
    int *ready_state_ptr = nullptr;
    unsigned gen = 0;
    tt_http_req *req = nullptr;
    tt::TryBuf *body = nullptr;
    void *owner = nullptr;
    void (*release_owner)(void *) = nullptr;
    bool cleared = false;
    MshtmlSendGuard *next_retired = nullptr;
};

static void mshtml_send_guard_free(MshtmlSendGuard *sg)
{
    if (!sg) return;
    void *ow = sg->owner;
    auto rel = sg->release_owner;
    sg->owner = nullptr;
    delete sg;
    if (ow && rel) rel(ow);
}

static MshtmlSendGuard *g_mshtml_retired_send_guards = nullptr;
static WINAPI __attribute__((noinline, cold)) void mshtml_drain_retired_send_guards_slow(void);
static inline void mshtml_drain_retired_send_guards(void)
{
    if (__builtin_expect(__atomic_load_n(&g_mshtml_retired_send_guards, __ATOMIC_ACQUIRE) != nullptr, 0))
        mshtml_drain_retired_send_guards_slow();
}

static WINAPI __attribute__((noinline, cold)) void mshtml_drain_retired_send_guards_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_mshtml_retired_send_guards, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<MshtmlSendGuard *>(p);
        if (!rem) return;
        MshtmlSendGuard *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        MshtmlSendGuard *h = __atomic_load_n(&g_mshtml_retired_send_guards, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_mshtml_retired_send_guards, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    MshtmlSendGuard *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_mshtml_retired_send_guards, (MshtmlSendGuard *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        MshtmlSendGuard *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        if (cur->req) {
            tt_http_stop(cur->req);
            delete cur->req;
            cur->req = nullptr;
        }
        delete cur->body;
        cur->body = nullptr;
        mshtml_send_guard_free(cur);
    }
    repush.end();
}

static void mshtml_send_guard_unwind(void *p)
{
    auto *s = static_cast<MshtmlSendGuard *>(p);
    if (!s) return;
    if (!s->cleared) {
        tt::PlainLock l(*s->mu);
        if (*s->gen_ptr == s->gen) {
            *s->cur_req_ptr = nullptr;
            *s->in_flight_ptr = false;
            if (s->ready_state_ptr) *s->ready_state_ptr = 0;
        }
        s->cleared = true;
    }
    if (s->req) tt_http_cancel_plain(s->req);
    MshtmlSendGuard *h = __atomic_load_n(&g_mshtml_retired_send_guards, __ATOMIC_RELAXED);
    do { s->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_mshtml_retired_send_guards, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

class HtmlXhrObj final : public IHTMLXMLHttpRequest_x {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *host_;

    /* State */
    LONG ready_state_ = 0;
    bool async_mode_ = true;
    bool in_flight_ = false;
    bool pending_timeout_ = false;
    LONG timeout_ms_ = 0;
    unsigned gen_ = 0;
    tt_http_req *cur_req_ = nullptr;
    std::deque<LONG> pending_states_;

    /* Request */
    std::string method_;
    std::string url_;
    std::string user_;
    std::string pass_;
    std::vector<std::pair<std::string, std::string>> req_headers_;

    /* Response */
    LONG status_ = 0;
    std::string status_text_;
    std::vector<std::pair<std::string, std::string>> resp_headers_;
    std::string raw_headers_;
    tt::TryBuf resp_body_;

    /* Handlers */
    tt::ComBox<IDispatch> onreadystatechange_;
    tt::ComBox<IDispatch> ontimeout_;

    struct Xhr2Sub final : public IHTMLXMLHttpRequest2_x {
        HtmlXhrObj *o_;
        explicit Xhr2Sub(HtmlXhrObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI put_timeout(LONG v) override
        {
            if (v < 0) return E_INVALIDARG;
            tt::ScopedLock l(o_->mu_);
            o_->timeout_ms_ = v;
            return S_OK;
        }
        HRESULT WINAPI get_timeout(LONG *p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
            *p = tt::locked_copy(o_->mu_, o_->timeout_ms_);
            return S_OK;
        }
        HRESULT WINAPI put_ontimeout(VARIANT v) override { tt::SelfPin<HtmlXhrObj> pin(o_); return set_handler_var(o_->mu_, o_->ontimeout_, v); }
        HRESULT WINAPI get_ontimeout(VARIANT *p) override { return get_handler_var(o_->mu_, o_->ontimeout_, p); }
    };

    struct DispExSub final : public IDispatchEx_x {
        HtmlXhrObj *o_;
        explicit DispExSub(HtmlXhrObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR bstrName, DWORD, DISPID *pid) override
        {
            if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
            *pid = -1;
            WCHAR *nm = reinterpret_cast<WCHAR *>(bstrName);
            return o_->GetIDsOfNames(IID_IUnknown, &nm, 1, 0, pid);
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                VARIANT *pvarRes, EXCEPINFO *pei, void *) override
        {
            return o_->Invoke(id, IID_IUnknown, lcid, wFlags, pdp, pvarRes, pei, nullptr);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return E_NOTIMPL; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (p && tt_mem_writable(p, sizeof(BSTR))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (p && tt_mem_writable(p, sizeof(DISPID))) *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr; return E_NOTIMPL; }
    };

    Xhr2Sub xhr2_{ this };
    DispExSub dispex_{ this };

    struct Job {
        AptWorkerSlot *slot;
        tt_http_req *req;
        unsigned gen;
        HWND wnd;
    };

    void fire_readystatechange_now()
    {
        tt::ComBox<IDispatch> tmp;
        { tt::SysvScopedLock l(mu_); tmp = onreadystatechange_; }
        tt::ComBoxPin<IDispatch> hb(std::move(tmp));
        if (hb.get()) invoke_mshtml_event_handler(hb.get(), static_cast<IDispatch *>(this));
    }

    void apply_headers_locked(HttpHeaderSnap &snap)
    {
        status_ = snap.status;
        status_text_ = std::move(snap.status_text);
        resp_headers_ = std::move(snap.resp);
        raw_headers_ = std::move(snap.raw_headers);
    }

    bool post_states_locked(HWND wnd, unsigned my_gen, std::initializer_list<LONG> states)
    {
        if (my_gen != gen_) return false;
        if (tt::try_deque_push_n_ok(pending_states_, states.size())) {
            for (LONG s : states) pending_states_.push_back(s);
        } else if (states.size() > 0 && !pending_states_.empty()) {
            pending_states_.back() = *(states.end() - 1);
        } else {
            return false;
        }
        __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!tt_post_native(wnd, WM_MSHTML_XHR_STATE, 0, (LPARAM)this))
            __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        return true;
    }

    static void worker_proc(void *arg)
    {
        Job *j = static_cast<Job *>(arg);
        AptWorkerSlot *slot = j->slot;
        tt_http_req *r = j->req;
        HWND wnd = j->wnd;
        unsigned my_gen = j->gen;
        delete j;
        bool ok = false;
        bool timed_out = false;
        if (tt_http_wait_headers(r)) {
            HttpHeaderSnap hsnap;
            snapshot_http_headers(r, hsnap);
            bool live = false;
            {
                tt::SysvScopedLock sl(slot->mu);
                if (!slot->claimed) {
                    auto *x = static_cast<HtmlXhrObj *>(slot->obj);
                    tt::SysvScopedLock l(x->mu_);
                    live = (my_gen == x->gen_);
                    if (live) {
                        x->apply_headers_locked(hsnap);
                        live = x->post_states_locked(wnd, my_gen, { 2, 3 });
                    }
                }
            }
            tt::TryBuf body;
            if (live && read_http_body_all(r, body) >= 0) {
                tt::SysvScopedLock sl(slot->mu);
                if (!slot->claimed) {
                    auto *x = static_cast<HtmlXhrObj *>(slot->obj);
                    tt::SysvScopedLock l(x->mu_);
                    if (my_gen == x->gen_) {
                        x->resp_body_.swap(body);
                        ok = true;
                    }
                }
            } else if (tt_http_get_err(r) == TT_HTTP_TIMEOUT) {
                timed_out = true;
            }
        } else if (tt_http_get_err(r) == TT_HTTP_TIMEOUT) {
            timed_out = true;
        }
        bool unreg = false;
        {
            tt::SysvScopedLock sl(slot->mu);
            slot->req = nullptr;
            if (!slot->claimed) {
                auto *x = static_cast<HtmlXhrObj *>(slot->obj);
                {
                    tt::SysvScopedLock l(x->mu_);
                    if (my_gen == x->gen_) {
                        if (!ok) {
                            x->status_ = 0;
                            x->status_text_.clear();
                            x->resp_headers_.clear();
                            x->raw_headers_.clear();
                            x->resp_body_ = tt::TryBuf();
                        }
                        x->cur_req_ = nullptr;
                        x->in_flight_ = false;
                        x->post_states_locked(wnd, my_gen, { 4 });
                        if (timed_out) {
                            x->pending_timeout_ = true;
                            __atomic_add_fetch(&x->refs_, 1, __ATOMIC_ACQ_REL);
                            if (!tt_post_native(wnd, WM_MSHTML_XHR_STATE, 2, (LPARAM)x)) {
                                x->pending_timeout_ = false;
                                __atomic_sub_fetch(&x->refs_, 1, __ATOMIC_ACQ_REL);
                            }
                        }
                    }
                }
                /* Post worker's own final Release strictly AFTER unlocking x->mu_ so
                 * apartment-thread delete cannot destroy x->mu_ while we unlock it,
                 * while still under slot->mu so WM_DESTROY cannot race claiming x. */
                if (tt_post_native(wnd, WM_MSHTML_XHR_STATE, 1, (LPARAM)x)) {
                    slot->claimed = true;
                    slot->obj = nullptr;
                    unreg = true;
                }
            }
        }
        if (unreg) apt_worker_unregister(wnd, slot);
        slot->release();
        tt_http_stop(r);
        delete r;
    }

    ~HtmlXhrObj()
    {
        pthread_mutex_destroy(&mu_);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<HtmlXhrObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->onreadystatechange_ || self->ontimeout_ || self->host_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->onreadystatechange_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (auto *n = self->ontimeout_.detach()) {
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
        mshtml_drain_retired_send_guards();
    }

public:
    explicit HtmlXhrObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
    }

    void detach_req_for_teardown(unsigned my_gen)
    {
        tt::SysvScopedLock l(mu_);
        if (gen_ == my_gen) {
            cur_req_ = nullptr;
            in_flight_ = false;
        }
    }

    void on_async_msg(WPARAM wp)
    {
        tt::SelfPin<HtmlXhrObj> self_pin(this);
        Release(); /* adopt message ref into self_pin (refs_ >= 2 here) */
        if (wp == 1) return;
        if (wp == 2) {
            tt::ComBox<IDispatch> tmp;
            bool fire = false;
            {
                tt::SysvScopedLock l(mu_);
                if (pending_timeout_) {
                    pending_timeout_ = false;
                    tmp = ontimeout_;
                    fire = true;
                }
            }
            tt::ComBoxPin<IDispatch> hh(std::move(tmp));
            if (fire && hh.get()) invoke_mshtml_event_handler(hh.get(), static_cast<IDispatch *>(this));
            return;
        }
        for (;;) {
            LONG next_state = -1;
            {
                tt::SysvScopedLock l(mu_);
                if (pending_states_.empty()) break;
                next_state = pending_states_.front();
                pending_states_.pop_front();
                ready_state_ = next_state;
            }
            fire_readystatechange_now();
        }
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_x || giid == IID_IHTMLXMLHttpRequest_x) {
            AddRef(); *ppv = static_cast<IHTMLXMLHttpRequest_x *>(this); return S_OK;
        }
        if (giid == IID_IHTMLXMLHttpRequest2_x) {
            AddRef(); *ppv = static_cast<IHTMLXMLHttpRequest2_x *>(&xhr2_); return S_OK;
        }
        if (giid == IID_IDispatchEx_x) {
            AddRef(); *ppv = static_cast<IDispatchEx_x *>(&dispex_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        mshtml_drain_retired_send_guards();
        return (ULONG)r;
    }

    /* IDispatch */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT iTInfo, LCID, ::ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (iTInfo != 0) return DISP_E_BADINDEX;
        return tt_mshtml_create_disp_typeinfo(DIID_DispHTMLXMLHttpRequest_x, ti);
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
        WCHAR *name0 = nullptr;
        if (!tt_peek_copy(&name0, names, sizeof(name0))) return E_POINTER;
        std::u16string nm;
        bool oom = false;
        DISPID neg = -1;
        if (!tt_peek_guest_wstr(name0, nm, false, &oom)) {
            if (!oom) (void)tt_poke_copy(&ids[0], &neg, sizeof(neg));
            return oom ? E_OUTOFMEMORY : DISP_E_UNKNOWNNAME;
        }
        struct Entry { const char *k; DISPID id; };
        static const Entry kMap[] = {
            { "readyState",            kDispidNormalFirst + 2 },
            { "responseBody",          kDispidNormalFirst + 3 },
            { "responseText",          kDispidNormalFirst + 4 },
            { "responseXML",           kDispidNormalFirst + 5 },
            { "status",                kDispidNormalFirst + 6 },
            { "statusText",            kDispidNormalFirst + 7 },
            { "onreadystatechange",    kDispidEvents + 25 },
            { "abort",                 kDispidNormalFirst + 9 },
            { "open",                  kDispidNormalFirst + 10 },
            { "send",                  kDispidNormalFirst + 11 },
            { "getAllResponseHeaders", kDispidNormalFirst + 12 },
            { "getResponseHeader",     kDispidNormalFirst + 13 },
            { "setRequestHeader",      kDispidNormalFirst + 14 },
            { "timeout",               kDispidNormalFirst + 15 },
            { "ontimeout",             kDispidEvents + 112 },
        };
        /* Win11 mshtml XHR GetIDsOfNames fills ids[0] and leaves ids[1..cNames-1] untouched on match */
        for (const auto &e : kMap) {
            if (tt_u16_ascii_ieq(nm, e.k)) {
                DISPID id = e.id;
                return tt_poke_copy(&ids[0], &id, sizeof(id)) ? S_OK : E_POINTER;
            }
        }
        return tt_poke_copy(&ids[0], &neg, sizeof(neg)) ? DISP_E_UNKNOWNNAME : E_POINTER;
    }
    [[gnu::noinline]] HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (res) tt_VariantInit(res);
        if (flags & 2 /* DISPATCH_PROPERTYGET */) {
            if (id == kDispidNormalFirst + 2) {
                LONG v = 0;
                { tt::SysvScopedLock l(mu_); v = ready_state_; }
                if (res) { res->vt = VT_I4; res->lVal = v; }
                return S_OK;
            }
            if (id == kDispidNormalFirst + 4) {
                BSTR b = nullptr; HRESULT hr = get_responseText(&b);
                if (hr >= 0 && res) { res->vt = VT_BSTR; res->bstrVal = b; } else if (b) tt_SysFreeString(b);
                return hr;
            }
            if (id == kDispidNormalFirst + 6) {
                LONG v = 0;
                {
                    tt::SysvScopedLock l(mu_);
                    if (ready_state_ < 2) return E_FAIL;
                    v = status_;
                }
                if (res) { res->vt = VT_I4; res->lVal = v; }
                return S_OK;
            }
            if (id == kDispidNormalFirst + 7) {
                BSTR b = nullptr; HRESULT hr = get_statusText(&b);
                if (hr >= 0 && res) { res->vt = VT_BSTR; res->bstrVal = b; } else if (b) tt_SysFreeString(b);
                return hr;
            }
            if (id == kDispidNormalFirst + 15) {
                LONG v = 0;
                { tt::SysvScopedLock l(mu_); v = timeout_ms_; }
                if (res) { res->vt = VT_I4; res->lVal = v; }
                return S_OK;
            }
        }
        return DISP_E_MEMBERNOTFOUND;
    }

    /* IHTMLXMLHttpRequest */
    HRESULT WINAPI get_readyState(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = tt::locked_copy(mu_, ready_state_);
        return S_OK;
    }

    HRESULT WINAPI get_responseBody(VARIANT *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(p);
        tt::TryBuf snap;
        {
            tt::SysvScopedLock l(mu_);
            if (ready_state_ < 3) return E_FAIL;
            if (!snap.append(resp_body_.data(), resp_body_.size())) return E_OUTOFMEMORY;
        }
        typedef SAFEARRAY *(WINAPI *sacv_fn)(VARTYPE, LONG, ULONG);
        static void *sacv_slot_;
        sacv_fn const sacv = (sacv_fn)tt_cached_builtin(&sacv_slot_, "oleaut32", "SafeArrayCreateVector");
        SAFEARRAY *sa = sacv ? sacv(VT_UI1, 0, (ULONG)snap.size()) : nullptr;
        if (!sa) return E_OUTOFMEMORY;
        if (snap.size() && sa->pvData) memcpy(sa->pvData, snap.data(), snap.size());
        p->vt = VT_ARRAY | VT_UI1;
        p->parray = sa;
        return S_OK;
    }

    HRESULT WINAPI get_responseText(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        tt::TryBuf snap;
        {
            tt::SysvScopedLock l(mu_);
            if (ready_state_ < 3) return S_OK;
            if (!snap.append(resp_body_.data(), resp_body_.size())) return E_OUTOFMEMORY;
        }
        BSTR b = utf8_response_to_bstr(snap.data() ? snap.data() : "", snap.size());
        if (!b) return E_OUTOFMEMORY;
        *p = b;
        return S_OK;
    }

    HRESULT WINAPI get_responseXML(IDispatch **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        std::unique_ptr<tt::TryBuf> snap(new (std::nothrow) tt::TryBuf());
        if (!snap) return E_OUTOFMEMORY;
        tt::UnwindUndo snap_u(snap.get(), [](void *x) { if (x && !tt_unwind_ending) delete static_cast<tt::TryBuf *>(x); });
        {
            tt::SysvScopedLock l(mu_);
            if (ready_state_ < 4) return S_OK;
            if (!snap->append(resp_body_.data(), resp_body_.size())) return E_OUTOFMEMORY;
        }
        typedef HRESULT (WINAPI *cci_fn)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
        static void *cci_slot_;
        cci_fn const cci = (cci_fn)tt_cached_builtin(&cci_slot_, "ole32", "CoCreateInstance");
        if (!cci) return E_FAIL;

        IDispatch *xml_disp = nullptr;
        HRESULT hr = E_FAIL;
        GUID clsid_dom = CLSID_DOMDocument_x;
        GUID iid_xml = IID_IXMLDOMDocument_x;
        { tt::AppCall ac; hr = cci(&clsid_dom, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &iid_xml, (void **)&xml_disp); }
        if (hr < 0 || !xml_disp) return hr < 0 ? hr : E_FAIL;
        tt::UnwindUndo xml_u(xml_disp, [](void *x) { if (x && !tt_unwind_ending) tt::com_release_safe(static_cast<IDispatch *>(x)); });
        if (!tt_probe_com_slots(xml_disp, {5, 6})) {
            xml_u.end();
            tt::com_release_safe(xml_disp);
            return E_FAIL;
        }

        /* Match IE/Win11: enable full IObjectSafety options on responseXML document */
        IObjectSafety_x *safety = nullptr;
        HRESULT sqhr = E_NOINTERFACE;
        GUID iid_os = IID_IObjectSafety_x;
        { tt::AppCall ac; sqhr = xml_disp->QueryInterface(iid_os, (void **)&safety); }
        if (sqhr >= 0 && safety) {
            tt::UnwindUndo saf_u(safety, [](void *x) { if (x && !tt_unwind_ending) tt::com_release_safe(static_cast<IObjectSafety_x *>(x)); });
            if (tt_probe_com_slots(safety, {4})) {
                constexpr DWORD kAllSafe = 0x0bu; /* UNTRUSTED_CALLER | UNTRUSTED_DATA | USES_SECURITY_MANAGER */
                GUID iid_disp = IID_IDispatch_x;
                { tt::AppCall ac; safety->SetInterfaceSafetyOptions(iid_disp, kAllSafe, kAllSafe); }
            }
            saf_u.end();
            tt::com_release_safe(safety);
        }

        /* Load response body via IXMLDOMDocument::loadXML */
        const size_t snap_sz = snap->size();
        BSTR xml_bstr = utf8_response_to_bstr(snap->data() ? snap->data() : "", snap_sz);
        snap_u.end();
        snap.reset();
        if (!xml_bstr && snap_sz) {
            xml_u.end();
            tt::com_release_safe(xml_disp);
            return E_OUTOFMEMORY;
        }
        if (xml_bstr) {
            tt::UnwindUndo bstr_u(xml_bstr, [](void *x) { if (x && !tt_unwind_ending) tt_SysFreeString(static_cast<BSTR>(x)); });
            struct LoadXmlStage {
                GUID null_g;
                WCHAR name[8];
                WCHAR *nm;
            };
            auto *stage = static_cast<LoadXmlStage *>(tt_heap_alloc(sizeof(LoadXmlStage), true));
            if (!stage) {
                bstr_u.end();
                tt_SysFreeString(xml_bstr);
                xml_u.end();
                tt::com_release_safe(xml_disp);
                return E_OUTOFMEMORY;
            }
            static constexpr WCHAR kLoadXml[8] = { 'l','o','a','d','X','M','L', 0 };
            memcpy(stage->name, kLoadXml, sizeof(kLoadXml));
            stage->nm = stage->name;
            tt::UnwindUndo stage_u(stage, [](void *x) { if (x && !tt_unwind_ending) tt_heap_free(x); });
            DISPID did = -1;
            HRESULT ghr = DISP_E_UNKNOWNNAME;
            { tt::AppCall ac; ghr = xml_disp->GetIDsOfNames(stage->null_g, &stage->nm, 1, 0, &did); }
            if (ghr >= 0) {
                VARIANT arg;
                tt_VariantInit(&arg);
                arg.vt = VT_BSTR;
                arg.bstrVal = xml_bstr;
                DISPPARAMS dp{};
                dp.rgvarg = &arg;
                dp.cArgs = 1;
                VARIANT vres;
                tt_VariantInit(&vres);
                { tt::AppCall ac; xml_disp->Invoke(did, stage->null_g, 0, kDispMethod, &dp, &vres, nullptr, nullptr); }
                tt_VariantClear(&vres);
            }
            stage_u.end();
            tt_heap_free(stage);
            bstr_u.end();
            tt_SysFreeString(xml_bstr);
        }
        if (!tt_probe_poke_copy(p, &xml_disp, sizeof(xml_disp))) {
            xml_u.end();
            tt::com_release_safe(xml_disp);
            return E_POINTER;
        }
        xml_u.end();
        return S_OK;
    }

    HRESULT WINAPI get_status(LONG *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_POINTER;
        *p = 0;
        LONG st = 0;
        {
            tt::ScopedLock l(mu_);
            if (ready_state_ < 2) return E_FAIL;
            st = status_;
        }
        *p = st;
        return S_OK;
    }

    HRESULT WINAPI get_statusText(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        std::string st;
        {
            tt::SysvScopedLock l(mu_);
            if (ready_state_ < 2) return E_FAIL;
            st = status_text_;
        }
        BSTR b = utf8_to_bstr(st);
        if (!b) return E_OUTOFMEMORY;
        *p = b;
        return S_OK;
    }

    HRESULT WINAPI put_onreadystatechange(VARIANT v) override { tt::SelfPin<HtmlXhrObj> pin(this); return set_handler_var(mu_, onreadystatechange_, v); }
    HRESULT WINAPI get_onreadystatechange(VARIANT *p) override { return get_handler_var(mu_, onreadystatechange_, p); }

    HRESULT WINAPI abort() override
    {
        tt::SelfPin<HtmlXhrObj> pin(this);
        bool fire_done = false;
        {
            tt::SysvScopedLock l(mu_);
            gen_++;
            pending_states_.clear();
            pending_timeout_ = false;
            if (cur_req_) {
                tt_http_cancel(cur_req_);
                cur_req_ = nullptr;
            }
            if (in_flight_ || ready_state_ == 2 || ready_state_ == 3) {
                in_flight_ = false;
                ready_state_ = 4;
                fire_done = true;
            } else {
                ready_state_ = 0;
            }
            status_ = 0;
            status_text_.clear();
            resp_headers_.clear();
            raw_headers_.clear();
            resp_body_ = tt::TryBuf();
        }
        if (fire_done) {
            fire_readystatechange_now();
            tt::SysvScopedLock l(mu_);
            if (ready_state_ == 4) ready_state_ = 0;
        }
        return S_OK;
    }

    HRESULT WINAPI open(BSTR bstrMethod, BSTR bstrUrl, VARIANT varAsync, VARIANT varUser, VARIANT varPassword) override
    {
        mshtml_drain_retired_send_guards();
        tt::SelfPin<HtmlXhrObj> pin(this);
        if (!bstrMethod || !bstrUrl) return E_INVALIDARG;
        tt::TryBuf m8, u16_buf;
        HRESULT mhr = append_bstr_utf8_x(bstrMethod, m8);
        if (mhr < 0) return mhr;
        if (!m8.size() || !is_valid_http_method(m8.data(), m8.size())) return E_INVALIDARG;
        size_t u16_len = 0;
        HRESULT uhr = read_bstr_u16_x(bstrUrl, u16_buf, &u16_len);
        if (uhr < 0) return uhr;
        if (!u16_len) return E_INVALIDARG;

        std::string method;
        if (!try_assign_str_x(method, m8.data(), m8.size())) return E_OUTOFMEMORY;
        m8 = tt::TryBuf();
        for (char &ch : method) ch = (char)tt_ascii_toupper((unsigned char)ch);

        bool async_flag = true;
        VARIANT va;
        if (!mshtml_unwrap_byref(varAsync, &va)) return E_INVALIDARG;
        if (va.vt != VT_EMPTY && va.vt != VT_ERROR && va.vt != VT_NULL) {
            VARIANT conv;
            tt_VariantInit(&conv);
            if (tt_VariantChangeType(&conv, &va, 0, VT_BOOL) >= 0) {
                async_flag = (conv.boolVal != VARIANT_FALSE);
                tt_VariantClear(&conv);
            }
        }

        auto read_opt_cred = [](const VARIANT &v, std::string &dst) -> HRESULT {
            if (v.vt == VT_EMPTY || v.vt == VT_ERROR || v.vt == VT_NULL) return S_OK;
            BSTR src = nullptr;
            VARIANT c; tt_VariantInit(&c);
            bool own = false;
            if (v.vt == VT_BSTR) {
                src = v.bstrVal;
            } else {
                HRESULT chr = tt_VariantChangeType(&c, &v, 0, VT_BSTR);
                if (chr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                if (chr < 0) return S_OK;
                src = c.bstrVal;
                own = true;
            }
            HRESULT hr = S_OK;
            if (src) {
                tt::TryBuf tmp;
                hr = append_bstr_utf8_x(src, tmp);
                if (hr >= 0 && !try_assign_str_x(dst, tmp.data(), tmp.size())) hr = E_OUTOFMEMORY;
                else if (hr != E_OUTOFMEMORY) hr = S_OK;
            }
            if (own) tt_VariantClear(&c);
            return hr;
        };
        std::string user, pass;
        if (read_opt_cred(varUser, user) == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (read_opt_cred(varPassword, pass) == E_OUTOFMEMORY) return E_OUTOFMEMORY;

        std::u16string base = host_ ? host_->host_get_url() : std::u16string();
        tt::TryBuf res_u8;
        if (!resolve_xhr_url(base, reinterpret_cast<const WCHAR *>(u16_buf.data()), u16_len, res_u8))
            return E_OUTOFMEMORY;
        u16_buf = tt::TryBuf();
        std::string resolved;
        if (!try_assign_str_x(resolved, res_u8.data(), res_u8.size())) return E_OUTOFMEMORY;
        res_u8 = tt::TryBuf();

        {
            tt::SysvScopedLock l(mu_);
            gen_++;
            pending_states_.clear();
            pending_timeout_ = false;
            if (cur_req_) { tt_http_cancel(cur_req_); cur_req_ = nullptr; }
            in_flight_ = false;
            method_ = std::move(method);
            url_ = std::move(resolved);
            user_ = std::move(user);
            pass_ = std::move(pass);
            async_mode_ = async_flag;
            req_headers_.clear();
            resp_headers_.clear();
            raw_headers_.clear();
            resp_body_ = tt::TryBuf();
            status_ = 0;
            status_text_.clear();
            ready_state_ = 1;
        }
        fire_readystatechange_now();
        return S_OK;
    }

    HRESULT WINAPI send(VARIANT varBody) override
    {
        tt::SelfPin<HtmlXhrObj> pin(this);
        mshtml_drain_retired_send_guards();
        bool as = false;
        {
            tt::SysvScopedLock l(mu_);
            if (ready_state_ != 1 || in_flight_) return E_FAIL;
            as = async_mode_;
        }

        auto *body_data = new (std::nothrow) tt::TryBuf();
        if (!body_data) return E_OUTOFMEMORY;
        tt::UnwindUndo body_u(body_data, [](void *p) { if (p && !tt_unwind_ending) delete static_cast<tt::TryBuf *>(p); });
        bool body_is_text = false;
        HRESULT bhr = extract_body_bytes(varBody, *body_data, &body_is_text);
        if (bhr < 0) { body_u.end(); delete body_data; return bhr; }

        /* Win11/IE11 fires onreadystatechange(OPENED=1) at start of send() */
        fire_readystatechange_now();

        HWND w = as ? mshtml_thread_window() : nullptr;
        if (as && !w) { body_u.end(); delete body_data; return E_OUTOFMEMORY; }

        tt_http_req *r = new (std::nothrow) tt_http_req();
        if (!r) { body_u.end(); delete body_data; return E_OUTOFMEMORY; }

        auto *sg = new (std::nothrow) MshtmlSendGuard();
        if (!sg) { delete r; body_u.end(); delete body_data; return E_OUTOFMEMORY; }
        sg->mu = &mu_;
        sg->gen_ptr = &gen_;
        sg->in_flight_ptr = &in_flight_;
        sg->cur_req_ptr = &cur_req_;
        sg->ready_state_ptr = &ready_state_;
        sg->req = r;
        sg->body = body_data;
        tt::UnwindUndo send_end_undo(nullptr, mshtml_send_guard_unwind, /*at_end=*/true);

        /* Snapshot request config & claim in_flight_ under mu_, then start HTTP off-lock. */
        unsigned my_gen = 0;
        for (;;) {
            bool need_wnd = false;
            {
                tt::SysvScopedLock l(mu_);
                if (ready_state_ != 1 || in_flight_) { delete sg; delete r; body_u.end(); delete body_data; return E_FAIL; }
                as = async_mode_;
                if (as && !w) {
                    need_wnd = true;
                } else {
                    r->method = method_;
                    r->url = url_;
                    r->user = user_;
                    r->pass = pass_;
                    r->headers = req_headers_;
                    if (timeout_ms_ > 0) {
                        r->connect_ms = timeout_ms_;
                        r->recv_ms = timeout_ms_;
                        r->total_ms = timeout_ms_;
                    }
                    in_flight_ = true;
                    my_gen = gen_;
                    sg->gen = my_gen;
                    AddRef();
                    sg->owner = this;
                    sg->release_owner = release_xhr_obj_void;
                    send_end_undo.held(sg);
                    body_u.end();
                    break;
                }
            }
            if (need_wnd) {
                w = mshtml_thread_window();
                if (!w) { delete sg; delete r; body_u.end(); delete body_data; return E_OUTOFMEMORY; }
            }
        }

        auto has_hdr = [&](const char *nm) {
            for (const auto &p : r->headers) if (!strcasecmp(p.first.c_str(), nm)) return true;
            return false;
        };
        if (body_is_text && body_data->size() > 0 && !has_hdr("Content-Type"))
            r->headers.push_back({ "Content-Type", "text/plain;charset=UTF-8" });
        r->agent = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 10.0)";
        r->decompress = true;
        if (body_data->size() > 0 || r->method == "POST" || r->method == "PUT") {
            r->upload_total = body_data->size();
            if (!r->upload_total) r->headers.push_back({ "Content-Length", "0" });
        }

        if (!tt_http_start(r)) {
            {
                tt::SysvScopedLock l(mu_);
                if (gen_ == my_gen) in_flight_ = false;
                sg->cleared = true;
                send_end_undo.end();
            }
            mshtml_send_guard_free(sg);
            delete r;
            delete body_data;
            return (HRESULT)0x800C0005u /* INET_E_RESOURCE_NOT_FOUND */;
        }
        if (body_data->size() > 0) tt_http_write(r, body_data->data(), body_data->size());
        {
            tt::NoStop ns;
            sg->body = nullptr;
        }
        delete body_data;
        body_data = nullptr;

        {
            tt::SysvScopedLock l(mu_);
            if (gen_ != my_gen) {
                sg->cleared = true;
                send_end_undo.end();
                l.unlock();
                mshtml_send_guard_free(sg);
                tt_http_stop(r);
                delete r;
                return kEAbort;
            }
            cur_req_ = r;
            if (as) {
                AptWorkerSlot *slot = new (std::nothrow) AptWorkerSlot();
                Job *j = slot ? new (std::nothrow) Job{ slot, r, my_gen, w } : nullptr;
                if (slot && j) {
                    slot->obj = this;
                    slot->gen = my_gen;
                    slot->detach_locked = detach_xhr_req_locked;
                    slot->release_on_apt = release_xhr_obj_void;
                    slot->req = r;
                    __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
                    bool reg_ok = apt_worker_register(w, slot);
                    if (reg_ok && tt::http_reader_pool_submit(worker_proc, j)) {
                        sg->cleared = true;
                        sg->req = nullptr;
                        send_end_undo.end();
                        l.unlock();
                        mshtml_send_guard_free(sg);
                        return S_OK;
                    }
                    __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
                    cur_req_ = nullptr;
                    in_flight_ = false;
                    sg->cleared = true;
                    send_end_undo.end();
                    l.unlock();
                    mshtml_send_guard_free(sg);
                    if (reg_ok) apt_worker_unregister(w, slot);
                    slot->release();
                    delete j;
                    tt_http_stop(r);
                    delete r;
                    return E_OUTOFMEMORY;
                }
                cur_req_ = nullptr;
                in_flight_ = false;
                sg->cleared = true;
                send_end_undo.end();
                l.unlock();
                mshtml_send_guard_free(sg);
                if (slot) slot->release();
                delete j;
                tt_http_stop(r);
                delete r;
                return E_OUTOFMEMORY;
            }
        }

        HRESULT hr = S_OK;
        if (!tt_http_wait_headers(r)) {
            hr = (HRESULT)0x800C0005u;
        } else {
            HttpHeaderSnap hsnap;
            snapshot_http_headers(r, hsnap);
            bool live = false;
            {
                tt::SysvScopedLock l(mu_);
                live = (gen_ == my_gen);
                if (live) { apply_headers_locked(hsnap); ready_state_ = 2; }
            }
            if (live) fire_readystatechange_now();
            {
                tt::SysvScopedLock l(mu_);
                live = (gen_ == my_gen);
                if (live) ready_state_ = 3;
            }
            if (live) fire_readystatechange_now();
            tt::TryBuf body;
            { tt::SysvScopedLock l(mu_); live = (gen_ == my_gen); }
            if (live) hr = read_http_body_all(r, body);
            tt::SysvScopedLock l(mu_);
            if (gen_ == my_gen && hr >= 0) resp_body_.swap(body);
        }
        bool live = false;
        {
            tt::SysvScopedLock l(mu_);
            live = (gen_ == my_gen);
            if (live) {
                cur_req_ = nullptr;
                in_flight_ = false;
                ready_state_ = (hr >= 0) ? 4 : 0;
            }
            sg->cleared = true;
            send_end_undo.end();
        }
        mshtml_send_guard_free(sg);
        tt_http_stop(r);
        delete r;
        if (!live) return kEAbort;
        if (hr < 0) return hr;
        fire_readystatechange_now();
        return S_OK;
    }

    HRESULT WINAPI getAllResponseHeaders(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        std::string raw;
        {
            tt::SysvScopedLock l(mu_);
            if (ready_state_ < 2) return E_FAIL;
            raw = raw_headers_;
        }
        BSTR b = utf8_to_bstr(raw);
        if (!b) return E_OUTOFMEMORY;
        *p = b;
        return S_OK;
    }

    HRESULT WINAPI getResponseHeader(BSTR bstrHeader, BSTR *p) override
    {
        /* Win11 checks out-pointer BEFORE bstrHeader (NULL, NULL -> E_POINTER) */
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        if (!bstrHeader) return E_INVALIDARG;
        tt::TryBuf h8;
        HRESULT hhr = append_bstr_utf8_x(bstrHeader, h8);
        if (hhr < 0) return hhr;
        if (!h8.size()) return E_INVALIDARG;
        std::string out;
        bool found = false;
        {
            tt::SysvScopedLock l(mu_);
            if (ready_state_ < 2) return E_FAIL;
            for (const auto &kv : resp_headers_) {
                if (kv.first.size() == h8.size() &&
                    tt_ascii_strncasecmp(kv.first.data(), h8.data(), h8.size()) == 0) {
                    if (found) out += ", ";
                    out += kv.second;
                    found = true;
                }
            }
        }
        if (!found) {
            *p = tt_SysAllocStringLen(nullptr, 0);
            return *p ? S_OK : E_OUTOFMEMORY;
        }
        BSTR b = utf8_to_bstr(out);
        if (!b) return E_OUTOFMEMORY;
        *p = b;
        return S_OK;
    }

    HRESULT WINAPI setRequestHeader(BSTR bstrHeader, BSTR bstrValue) override
    {
        if (!bstrHeader) return E_INVALIDARG;
        tt::TryBuf h8, v8;
        HRESULT hhr = append_bstr_utf8_x(bstrHeader, h8);
        if (hhr < 0) return hhr;
        if (!h8.size()) return E_INVALIDARG;
        HRESULT vhr = append_bstr_utf8_x(bstrValue, v8);
        if (vhr < 0) return vhr;
        if (memchr(h8.data(), ':', h8.size()) || memchr(h8.data(), '\r', h8.size()) || memchr(h8.data(), '\n', h8.size()) ||
            (v8.size() && (memchr(v8.data(), '\r', v8.size()) || memchr(v8.data(), '\n', v8.size()))))
            return E_INVALIDARG;
        std::string hh, vv;
        if (!try_assign_str_x(hh, h8.data(), h8.size())) return E_OUTOFMEMORY;
        h8 = tt::TryBuf();
        if (!try_assign_str_x(vv, v8.data(), v8.size())) return E_OUTOFMEMORY;
        v8 = tt::TryBuf();
        tt::SysvScopedLock l(mu_);
        if (ready_state_ != 1 || in_flight_) return E_FAIL;
        for (auto &kv : req_headers_) {
            if (!strcasecmp(kv.first.c_str(), hh.c_str())) {
                kv.second += ", " + vv;
                return S_OK;
            }
        }
        req_headers_.push_back({ std::move(hh), std::move(vv) });
        return S_OK;
    }
};

static void deliver_xhr_msg(HtmlXhrObj *x, WPARAM wp) { x->on_async_msg(wp); }
static void release_xhr_obj(HtmlXhrObj *x) { x->Release(); }
static void detach_xhr_req_locked(void *p, unsigned gen) { static_cast<HtmlXhrObj *>(p)->detach_req_for_teardown(gen); }

class HtmlXhrFactoryObj final : public IHTMLXMLHttpRequestFactory_x {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;
    ~HtmlXhrFactoryObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<HtmlXhrFactoryObj *>(p);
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
    explicit HtmlXhrFactoryObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_x || giid == IID_IHTMLXMLHttpRequestFactory_x) {
            AddRef(); *ppv = static_cast<IHTMLXMLHttpRequestFactory_x *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        mshtml_drain_retired_send_guards();
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **ti) override { if (ti && tt_mem_writable(ti, sizeof(void *))) *ti = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) ||
            !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < cNames; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && tt_mem_writable(res, sizeof(VARIANT))) tt_VariantInit(res);
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI create(IHTMLXMLHttpRequest_x **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        mshtml_drain_retired_send_guards();
        *p = nullptr;
        constexpr size_t xhr_probe = sizeof(HtmlXhrObj) + 512u + 32u * sizeof(void *);
        auto *obj = tt::try_alloc_probe(xhr_probe) ? new (std::nothrow) HtmlXhrObj(host_) : nullptr;
        if (!obj) return E_OUTOFMEMORY;
        *p = obj;
        return S_OK;
    }
};

HRESULT tt_mshtml_create_xhr_factory(IMshtmlDocumentHost *host, void **ppv)
{
    mshtml_drain_retired_send_guards();
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    auto *f = new (std::nothrow) HtmlXhrFactoryObj(host);
    if (!f) return E_OUTOFMEMORY;
    *ppv = static_cast<IDispatch *>(f);
    return S_OK;
}

/* ================================================================== HtmlXdrObj (IHTMLXDomainRequest) */

class HtmlXdrObj final : public IHTMLXDomainRequest_x {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *host_;

    LONG timeout_ms_ = -1; /* IE11 default for XDomainRequest */
    unsigned gen_ = 0;
    tt_http_req *cur_req_ = nullptr;
    bool opened_ = false;
    bool in_flight_ = false;

    std::string method_;
    std::string url_;
    tt::TryBuf resp_body_;
    std::string content_type_;
    bool has_content_type_ = false;
    bool nosniff_ = false;
    std::deque<std::pair<unsigned, WPARAM>> pending_events_;

    tt::ComBox<IDispatch> onprogress_;
    tt::ComBox<IDispatch> onerror_;
    tt::ComBox<IDispatch> ontimeout_;
    tt::ComBox<IDispatch> onload_;

    struct DispExSub final : public IDispatchEx_x {
        HtmlXdrObj *o_;
        explicit DispExSub(HtmlXdrObj *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override { return o_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ::ITypeInfo **t) override { return o_->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *d) override { return o_->GetIDsOfNames(r, n, c, l, d); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae) override { return o_->Invoke(id, r, l, f, dp, vr, ei, ae); }
        HRESULT WINAPI GetDispID(BSTR, DWORD, DISPID *pid) override { if (pid && tt_mem_writable(pid, sizeof(DISPID))) *pid = -1; return DISP_E_UNKNOWNNAME; }
        HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, void *) override { return o_->Invoke(id, IID_IUnknown, lcid, wFlags, pdp, pvarRes, pei, nullptr); }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return E_NOTIMPL; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *p) override { if (p && tt_mem_writable(p, sizeof(BSTR))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *p) override { if (p && tt_mem_writable(p, sizeof(DISPID))) *p = -1; return S_FALSE; }
        HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **p) override { if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr; return E_NOTIMPL; }
    };

    DispExSub dispex_{ this };

    enum : WPARAM { XDR_MSG_LOAD = 0, XDR_MSG_ERROR = 1, XDR_MSG_TIMEOUT = 2, XDR_MSG_RELEASE = 3 };

    struct Job {
        AptWorkerSlot *slot;
        tt_http_req *req;
        unsigned gen;
        HWND wnd;
    };

    static void worker_proc(void *arg)
    {
        Job *j = static_cast<Job *>(arg);
        AptWorkerSlot *slot = j->slot;
        tt_http_req *r = j->req;
        HWND wnd = j->wnd;
        unsigned my_gen = j->gen;
        delete j;
        WPARAM outcome = XDR_MSG_ERROR;
        tt::TryBuf body;
        std::string ct;
        bool nosniff = false;
        if (tt_http_wait_headers(r)) {
            HttpHeaderSnap hsnap;
            snapshot_http_headers(r, hsnap);
            for (const auto &kv : hsnap.resp) {
                if (!strcasecmp(kv.first.c_str(), "Content-Type")) {
                    ct = kv.second;
                    size_t sc = ct.find(';');
                    if (sc != std::string::npos) ct.resize(sc);
                    while (!ct.empty() && (ct.back() == ' ' || ct.back() == '\t')) ct.pop_back();
                } else if (!strcasecmp(kv.first.c_str(), "X-Content-Type-Options")) {
                    if (tt_ascii_ieq(kv.second, "nosniff")) nosniff = true;
                }
            }
            if (read_http_body_all(r, body) >= 0) outcome = XDR_MSG_LOAD;
            else if (tt_http_get_err(r) == TT_HTTP_TIMEOUT) outcome = XDR_MSG_TIMEOUT;
        } else if (tt_http_get_err(r) == TT_HTTP_TIMEOUT) {
            outcome = XDR_MSG_TIMEOUT;
        }
        bool unreg = false;
        {
            tt::SysvScopedLock sl(slot->mu);
            slot->req = nullptr;
            if (!slot->claimed) {
                auto *x = static_cast<HtmlXdrObj *>(slot->obj);
                {
                    tt::SysvScopedLock l(x->mu_);
                    if (my_gen == x->gen_) {
                        x->cur_req_ = nullptr;
                        x->in_flight_ = false;
                        if (outcome == XDR_MSG_LOAD) {
                            x->resp_body_.swap(body);
                            x->content_type_.swap(ct);
                            x->nosniff_ = nosniff;
                            x->has_content_type_ = !x->content_type_.empty();
                        }
                        bool pushed_ev = false;
                        if (tt::try_deque_push_ok(x->pending_events_)) {
                            x->pending_events_.push_back({ my_gen, outcome });
                            pushed_ev = true;
                        } else if (!x->pending_events_.empty()) {
                            x->pending_events_.back() = { my_gen, outcome };
                        }
                        if (pushed_ev || !x->pending_events_.empty()) {
                            __atomic_add_fetch(&x->refs_, 1, __ATOMIC_ACQ_REL);
                            if (!tt_post_native(wnd, WM_MSHTML_XDR_DONE, outcome, (LPARAM)x)) {
                                if (pushed_ev) x->pending_events_.pop_back();
                                __atomic_sub_fetch(&x->refs_, 1, __ATOMIC_ACQ_REL);
                            }
                        }
                    }
                }
                /* Post worker's own final Release strictly AFTER unlocking x->mu_,
                 * while still under slot->mu so WM_DESTROY cannot race claiming x. */
                if (tt_post_native(wnd, WM_MSHTML_XDR_DONE, XDR_MSG_RELEASE, (LPARAM)x)) {
                    slot->claimed = true;
                    slot->obj = nullptr;
                    unreg = true;
                }
            }
        }
        if (unreg) apt_worker_unregister(wnd, slot);
        slot->release();
        tt_http_stop(r);
        delete r;
    }

    ~HtmlXdrObj()
    {
        pthread_mutex_destroy(&mu_);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<HtmlXdrObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->onprogress_ || self->onerror_ || self->ontimeout_ || self->onload_ || self->host_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->onprogress_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (auto *n = self->onerror_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (auto *n = self->ontimeout_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (auto *n = self->onload_.detach()) {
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
        mshtml_drain_retired_send_guards();
    }

public:
    explicit HtmlXdrObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
    }

    void detach_req_for_teardown(unsigned my_gen)
    {
        tt::SysvScopedLock l(mu_);
        if (gen_ == my_gen) {
            cur_req_ = nullptr;
            in_flight_ = false;
        }
    }

    void on_async_msg(WPARAM wp)
    {
        if (wp == XDR_MSG_RELEASE) {
            Release();
            return;
        }
        unsigned ev_gen = 0;
        WPARAM ev_outcome = XDR_MSG_ERROR;
        std::string url_snap, ct_snap, sample;
        bool nosniff = false;
        bool valid = false;
        {
            tt::SysvScopedLock l(mu_);
            while (!pending_events_.empty()) {
                auto ev = pending_events_.front();
                pending_events_.pop_front();
                if (ev.first == gen_) {
                    ev_gen = ev.first;
                    ev_outcome = ev.second;
                    valid = true;
                    if (ev_outcome == XDR_MSG_LOAD) {
                        size_t n = resp_body_.size() < 256u ? resp_body_.size() : 256u;
                        nosniff = nosniff_;
                        if (!nosniff) {
                            if (tt::try_str_reserve(url_snap, url_.size()) &&
                                tt::try_str_reserve(ct_snap, content_type_.size()) &&
                                tt::try_str_reserve(sample, n)) {
                                url_snap = url_;
                                ct_snap = content_type_;
                                sample.assign(resp_body_.data() ? resp_body_.data() : "", n);
                            } else {
                                nosniff = true;
                            }
                        }
                    }
                    break;
                }
            }
        }
        if (!valid) {
            Release();
            return;
        }
        if (ev_outcome == XDR_MSG_LOAD && !nosniff) {
            /* IE11/Win11 XDomainRequest runs urlmon MIME sniffing (unless X-Content-Type-Options: nosniff)
             * on the apartment thread before firing onload. */
            typedef HRESULT (WINAPI *fmd_fn)(void *, const WCHAR *, const void *, DWORD, const WCHAR *, DWORD, WCHAR **, DWORD);
            typedef void (WINAPI *ctmf_fn)(void *);
            static void *fmd_slot_;
            static void *ctmf_slot_;
            fmd_fn const fmd = (fmd_fn)tt_cached_builtin(&fmd_slot_, "urlmon", "FindMimeFromData");
            ctmf_fn const ctmf = (ctmf_fn)tt_cached_builtin(&ctmf_slot_, "ole32", "CoTaskMemFree");
            if (fmd) {
                std::u16string u16_url = tt_utf8_to_u16(url_snap);
                std::u16string u16_ct = tt_utf8_to_u16(ct_snap);
                WCHAR *sniffed = nullptr;
                HRESULT shr = fmd(nullptr,
                                  u16_url.empty() ? nullptr : reinterpret_cast<const WCHAR *>(u16_url.c_str()),
                                  sample.empty() ? nullptr : sample.data(),
                                  (DWORD)sample.size(),
                                  u16_ct.empty() ? nullptr : reinterpret_cast<const WCHAR *>(u16_ct.c_str()),
                                  0, &sniffed, 0);
                if (shr >= 0 && sniffed && *sniffed) {
                    std::string final_ct = tt_u16_to_utf8(reinterpret_cast<const char16_t *>(sniffed), tt_wcslen(sniffed));
                    tt::SysvScopedLock l(mu_);
                    if (gen_ == ev_gen) {
                        content_type_ = std::move(final_ct);
                        has_content_type_ = !content_type_.empty();
                    }
                }
                if (sniffed && ctmf) ctmf(sniffed);
            }
        }
        tt::SelfPin<HtmlXdrObj> self_pin(this);
        Release(); /* adopt message ref into self_pin (refs_ >= 2 here) */
        {
            tt::ComBox<IDispatch> tmp;
            bool still_live = false;
            {
                tt::SysvScopedLock l(mu_);
                still_live = (gen_ == ev_gen);
                if (still_live) {
                    if (ev_outcome == XDR_MSG_LOAD) tmp = onload_;
                    else if (ev_outcome == XDR_MSG_TIMEOUT) tmp = ontimeout_;
                    else tmp = onerror_;
                }
            }
            tt::ComBoxPin<IDispatch> hh(std::move(tmp));
            if (still_live && hh.get()) invoke_mshtml_event_handler(hh.get(), static_cast<IDispatch *>(this));
        }
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_x || giid == IID_IHTMLXDomainRequest_x) {
            AddRef(); *ppv = static_cast<IHTMLXDomainRequest_x *>(this); return S_OK;
        }
        if (giid == IID_IDispatchEx_x) {
            AddRef(); *ppv = static_cast<IDispatchEx_x *>(&dispex_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        mshtml_drain_retired_send_guards();
        return (ULONG)r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT iTInfo, LCID, ::ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (iTInfo != 0) return DISP_E_BADINDEX;
        return tt_mshtml_create_disp_typeinfo(DIID_DispXDomainRequest_x, ti);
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
        DISPID neg = -1;
        for (UINT i = 0; i < cNames; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && tt_mem_writable(res, sizeof(VARIANT))) tt_VariantInit(res);
        return DISP_E_MEMBERNOTFOUND;
    }

    HRESULT WINAPI get_responseText(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        tt::TryBuf snap;
        {
            tt::SysvScopedLock l(mu_);
            if (!snap.append(resp_body_.data(), resp_body_.size())) return E_OUTOFMEMORY;
        }
        BSTR b = utf8_response_to_bstr(snap.data() ? snap.data() : "", snap.size());
        if (!b) return E_OUTOFMEMORY;
        *p = b;
        return S_OK;
    }
    HRESULT WINAPI put_timeout(LONG v) override
    {
        if (v < 0) return E_INVALIDARG;
        tt::ScopedLock l(mu_);
        timeout_ms_ = v;
        return S_OK;
    }
    HRESULT WINAPI get_timeout(LONG *p) override
    {
        /* Win11 IHTMLXDomainRequest::get_timeout(NULL) returns E_INVALIDARG */
        if (!p || !tt_mem_writable(p, sizeof(LONG))) return E_INVALIDARG;
        *p = tt::locked_copy(mu_, timeout_ms_);
        return S_OK;
    }
    HRESULT WINAPI get_contentType(BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        std::string ct;
        bool has = false;
        {
            tt::SysvScopedLock l(mu_);
            if (has_content_type_) {
                if (!tt::try_str_reserve(ct, content_type_.size())) return E_OUTOFMEMORY;
                ct = content_type_;
                has = true;
            }
        }
        if (!has) return S_OK;
        BSTR b = utf8_to_bstr(ct);
        if (!b) return E_OUTOFMEMORY;
        *p = b;
        return S_OK;
    }
    HRESULT WINAPI put_onprogress(VARIANT v) override { tt::SelfPin<HtmlXdrObj> pin(this); return set_handler_var(mu_, onprogress_, v); }
    HRESULT WINAPI get_onprogress(VARIANT *p) override { return get_handler_var(mu_, onprogress_, p); }
    HRESULT WINAPI put_onerror(VARIANT v) override { tt::SelfPin<HtmlXdrObj> pin(this); return set_handler_var(mu_, onerror_, v); }
    HRESULT WINAPI get_onerror(VARIANT *p) override { return get_handler_var(mu_, onerror_, p); }
    HRESULT WINAPI put_ontimeout(VARIANT v) override { tt::SelfPin<HtmlXdrObj> pin(this); return set_handler_var(mu_, ontimeout_, v); }
    HRESULT WINAPI get_ontimeout(VARIANT *p) override { return get_handler_var(mu_, ontimeout_, p); }
    HRESULT WINAPI put_onload(VARIANT v) override { tt::SelfPin<HtmlXdrObj> pin(this); return set_handler_var(mu_, onload_, v); }
    HRESULT WINAPI get_onload(VARIANT *p) override { return get_handler_var(mu_, onload_, p); }

    HRESULT WINAPI abort() override
    {
        tt::SysvScopedLock l(mu_);
        gen_++;
        pending_events_.clear();
        if (cur_req_) { tt_http_cancel(cur_req_); cur_req_ = nullptr; }
        in_flight_ = false;
        return S_OK;
    }

    HRESULT WINAPI open(BSTR bstrMethod, BSTR bstrUrl) override
    {
        mshtml_drain_retired_send_guards();
        if (!bstrMethod || !bstrUrl) return E_INVALIDARG;
        tt::TryBuf m8, u16_buf;
        HRESULT mhr = append_bstr_utf8_x(bstrMethod, m8);
        if (mhr < 0) return mhr;
        if (!m8.size() || !is_valid_http_method(m8.data(), m8.size())) return E_INVALIDARG;
        size_t u16_len = 0;
        HRESULT uhr = read_bstr_u16_x(bstrUrl, u16_buf, &u16_len);
        if (uhr < 0) return uhr;
        if (!u16_len) return E_INVALIDARG;
        std::string method;
        if (!try_assign_str_x(method, m8.data(), m8.size())) return E_OUTOFMEMORY;
        m8 = tt::TryBuf();
        for (char &ch : method) ch = (char)tt_ascii_toupper((unsigned char)ch);
        std::u16string base = host_ ? host_->host_get_url() : std::u16string();
        tt::TryBuf res_u8;
        if (!resolve_xhr_url(base, reinterpret_cast<const WCHAR *>(u16_buf.data()), u16_len, res_u8))
            return E_OUTOFMEMORY;
        u16_buf = tt::TryBuf();
        std::string resolved;
        if (!try_assign_str_x(resolved, res_u8.data(), res_u8.size())) return E_OUTOFMEMORY;
        res_u8 = tt::TryBuf();
        tt::SysvScopedLock l(mu_);
        gen_++;
        pending_events_.clear();
        if (cur_req_) { tt_http_cancel(cur_req_); cur_req_ = nullptr; }
        in_flight_ = false;
        opened_ = true;
        method_ = std::move(method);
        url_ = std::move(resolved);
        resp_body_ = tt::TryBuf();
        content_type_.clear();
        has_content_type_ = false;
        nosniff_ = false;
        return S_OK;
    }

    HRESULT WINAPI send(VARIANT varBody) override
    {
        tt::SelfPin<HtmlXdrObj> pin(this);
        mshtml_drain_retired_send_guards();
        auto *body_data = new (std::nothrow) tt::TryBuf();
        if (!body_data) return E_OUTOFMEMORY;
        tt::UnwindUndo body_u(body_data, [](void *p) { if (p && !tt_unwind_ending) delete static_cast<tt::TryBuf *>(p); });
        bool body_is_text = false;
        HRESULT bhr = extract_body_bytes(varBody, *body_data, &body_is_text);
        if (bhr < 0) { body_u.end(); delete body_data; return bhr; }

        HWND w = mshtml_thread_window();
        if (!w) { body_u.end(); delete body_data; return E_OUTOFMEMORY; }

        std::string origin_hdr;
        if (host_) {
            MshtmlParsedUrl orig = tt_mshtml_parse_url(host_->host_get_url());
            if (orig.has_host)
                origin_hdr = tt_u16_to_utf8(orig.protocol + u"//" + orig.hostname);
        }

        tt_http_req *r = new (std::nothrow) tt_http_req();
        if (!r) { body_u.end(); delete body_data; return E_OUTOFMEMORY; }
        auto *sg = new (std::nothrow) MshtmlSendGuard();
        if (!sg) { delete r; body_u.end(); delete body_data; return E_OUTOFMEMORY; }
        sg->mu = &mu_;
        sg->gen_ptr = &gen_;
        sg->in_flight_ptr = &in_flight_;
        sg->cur_req_ptr = &cur_req_;
        sg->ready_state_ptr = nullptr;
        sg->req = r;
        sg->body = body_data;
        tt::UnwindUndo send_end_undo(nullptr, mshtml_send_guard_unwind, /*at_end=*/true);

        unsigned my_gen = 0;
        {
            tt::SysvScopedLock l(mu_);
            if (!opened_ || in_flight_) { delete sg; delete r; body_u.end(); delete body_data; return E_FAIL; }
            r->method = method_;
            r->url = url_;
            if (timeout_ms_ > 0) {
                r->connect_ms = timeout_ms_;
                r->recv_ms = timeout_ms_;
                r->total_ms = timeout_ms_;
            }
            in_flight_ = true;
            my_gen = gen_;
            sg->gen = my_gen;
            AddRef();
            sg->owner = this;
            sg->release_owner = release_xdr_obj_void;
            send_end_undo.held(sg);
            body_u.end();
        }

        r->agent = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 10.0)";
        if (!origin_hdr.empty()) r->headers.push_back({ "Origin", std::move(origin_hdr) });
        r->decompress = true;
        if (body_data->size() > 0 && r->method == "POST") {
            r->headers.push_back({ "Content-Type", "text/plain;charset=UTF-8" });
            r->upload_total = body_data->size();
        }
        if (!tt_http_start(r)) {
            {
                tt::SysvScopedLock l(mu_);
                if (gen_ == my_gen) in_flight_ = false;
                sg->cleared = true;
                send_end_undo.end();
            }
            mshtml_send_guard_free(sg);
            delete r;
            delete body_data;
            return (HRESULT)0x800C0005u;
        }
        if (body_data->size() > 0 && r->method == "POST") tt_http_write(r, body_data->data(), body_data->size());
        {
            tt::NoStop ns;
            sg->body = nullptr;
        }
        delete body_data;
        body_data = nullptr;

        tt::SysvScopedLock l(mu_);
        if (gen_ != my_gen) {
            sg->cleared = true;
            send_end_undo.end();
            l.unlock();
            mshtml_send_guard_free(sg);
            tt_http_stop(r);
            delete r;
            return kEAbort;
        }
        cur_req_ = r;
        AptWorkerSlot *slot = new (std::nothrow) AptWorkerSlot();
        Job *j = slot ? new (std::nothrow) Job{ slot, r, my_gen, w } : nullptr;
        if (slot && j) {
            slot->obj = this;
            slot->gen = my_gen;
            slot->detach_locked = detach_xdr_req_locked;
            slot->release_on_apt = release_xdr_obj_void;
            slot->req = r;
            __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            bool reg_ok = apt_worker_register(w, slot);
            if (reg_ok && tt::http_reader_pool_submit(worker_proc, j)) {
                sg->cleared = true;
                sg->req = nullptr;
                send_end_undo.end();
                l.unlock();
                mshtml_send_guard_free(sg);
                return S_OK;
            }
            __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
            cur_req_ = nullptr;
            in_flight_ = false;
            sg->cleared = true;
            send_end_undo.end();
            l.unlock();
            mshtml_send_guard_free(sg);
            if (reg_ok) apt_worker_unregister(w, slot);
            slot->release();
            delete j;
            tt_http_stop(r);
            delete r;
            return E_OUTOFMEMORY;
        }
        cur_req_ = nullptr;
        in_flight_ = false;
        sg->cleared = true;
        send_end_undo.end();
        l.unlock();
        mshtml_send_guard_free(sg);
        if (slot) slot->release();
        delete j;
        tt_http_stop(r);
        delete r;
        return E_OUTOFMEMORY;
    }
};

static void deliver_xdr_msg(HtmlXdrObj *x, WPARAM wp) { x->on_async_msg(wp); }
static void release_xdr_obj(HtmlXdrObj *x) { x->Release(); }
static void detach_xdr_req_locked(void *p, unsigned gen) { static_cast<HtmlXdrObj *>(p)->detach_req_for_teardown(gen); }

class HtmlXdrFactoryObj final : public IHTMLXDomainRequestFactory_x {
    LONG refs_ = 1;
    IMshtmlDocumentHost *host_;
    ~HtmlXdrFactoryObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<HtmlXdrFactoryObj *>(p);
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
    explicit HtmlXdrFactoryObj(IMshtmlDocumentHost *host) : host_(host)
    {
        if (host_) host_->host_addref();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_x || giid == IID_IHTMLXDomainRequestFactory_x) {
            AddRef(); *ppv = static_cast<IHTMLXDomainRequestFactory_x *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        mshtml_drain_retired_send_guards();
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **ti) override { if (ti && tt_mem_writable(ti, sizeof(void *))) *ti = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override
    {
        if (!names || !ids || cNames == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &names_bytes) ||
            !tt::checked_mul((size_t)cNames, sizeof(DISPID), &ids_bytes) ||
            !tt_mem_readable(names, names_bytes) ||
            !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        DISPID neg = -1;
        for (UINT i = 0; i < cNames; i++) {
            if (!tt_poke_copy(&ids[i], &neg, sizeof(neg))) return E_POINTER;
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (res && tt_mem_writable(res, sizeof(VARIANT))) tt_VariantInit(res);
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI create(IHTMLXDomainRequest_x **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        mshtml_drain_retired_send_guards();
        *p = nullptr;
        constexpr size_t xdr_probe = sizeof(HtmlXdrObj) + 512u + 32u * sizeof(void *);
        auto *obj = tt::try_alloc_probe(xdr_probe) ? new (std::nothrow) HtmlXdrObj(host_) : nullptr;
        if (!obj) return E_OUTOFMEMORY;
        *p = obj;
        return S_OK;
    }
};

HRESULT tt_mshtml_create_xdr_factory(IMshtmlDocumentHost *host, void **ppv)
{
    mshtml_drain_retired_send_guards();
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    auto *f = new (std::nothrow) HtmlXdrFactoryObj(host);
    if (!f) return E_OUTOFMEMORY;
    *ppv = static_cast<IDispatch *>(f);
    return S_OK;
}

} // namespace tt_mshtml
