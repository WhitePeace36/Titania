/*
 * msxml3/msxml6: XMLHTTP and ServerXMLHTTP (IXMLHTTPRequest, IServerXMLHTTPRequest2) on the shared
 * HTTP engine (src/http.cpp, libcurl), for installers, launchers and scripts that fetch over HTTP.
 *
 * Synchronous requests (open(..., async=false)) run the transfer to the end inside send(). Asynchronous
 * ones return from send() at once: a worker runs the transfer and posts each readyState change (2, 3, 4)
 * to a hidden window of the thread that called send(), so the new state and onreadystatechange arrive on
 * that thread from its message loop, as with MSXML in an apartment. A thread that polls readyState or
 * waitForResponse without a message loop gets the pending changes (and their callbacks) from those calls.
 * abort() and a new open() cancel the transfer; changes of an earlier request are dropped.
 */
#include "oleauto.h"
#include "util/oleaut_decl.h"
#include "util/disp_table.h"
#include "util/fiber_tls.h"
#include "http.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/io_threads.h"
#include "util/take_msg.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/wipe.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/call_refs.h"
#include "util/istream_read.h"
#include "util/plain_lock.h"
#include "util/nosuspend.h"
#include "util/host_worker_pool.h"
#include "util/sysv_lock.h"
#include <limits.h>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include <deque>
#include <limits>
#include <new>
#include <iconv.h>
#include <errno.h>
#include <time.h>

using tt::IUnknown;

bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp);   /* user32.cpp: safe on native threads */
void tt_http_cancel_plain(tt_http_req *r);  /* http.cpp: plain-lock cancel for at_end=true unwinds */

/* msxml.cpp: a DOMDocument (IDispatch) of msxml version 3, 4 or 6 loaded from response bytes; S_FALSE when they do not parse */
HRESULT tt_msxml_doc_from_bytes(const std::string &bytes, int version, IDispatch **out);
/* msxml.cpp: one of our DOM documents saved as bytes (its declaration's encoding), or false */
bool tt_msxml_doc_bytes(IUnknown *u, std::string *out);
/* msxml.cpp: a program's IStream/ISequentialStream read to its end, never at it when its length is known */
HRESULT tt_msxml_read_stream(IUnknown *u, std::string *out);

namespace msxh {

#define XH_GUID(name, a, b, c, ...) static const GUID name = { a, b, c, { __VA_ARGS__ } }
XH_GUID(IID_IUnknown_, 0x00000000, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
XH_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
XH_GUID(IID_IStream_, 0x0000000c, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
XH_GUID(IID_ISequentialStream_, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
XH_GUID(IID_XMLHTTPRequest, 0xed8c108d, 0x4349, 0x11d2, 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8);
XH_GUID(IID_ServerXMLHTTPRequest, 0x2e9196bf, 0x13ba, 0x4dd4, 0x91, 0xca, 0x6c, 0x57, 0x1f, 0x28, 0x14, 0x95);
XH_GUID(IID_ServerXMLHTTPRequest2, 0x2e01311b, 0xc322, 0x4b0a, 0xbd, 0x77, 0xb9, 0x0c, 0xfd, 0xc8, 0xdc, 0xe7);
XH_GUID(IID_IObjectSafety_, 0xcb5bdc81, 0x93c1, 0x11cf, 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64);
XH_GUID(IID_IObjectWithSite_, 0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
XH_GUID(IID_ISupportErrorInfo_, 0xdf0b3d60, 0x548f, 0x101b, 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19);
XH_GUID(IID_IDispatchEx_, 0xa6ef9860, 0xc720, 0x11d0, 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9);
XH_GUID(IID_IServiceProvider_, 0x6d5140c1, 0x7436, 0x11ce, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa);
XH_GUID(SID_SBindHost_, 0xfc4801a1, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
XH_GUID(SID_SContainerDispatch_, 0xb722be00, 0x4e68, 0x101b, 0xa2, 0xbc, 0x00, 0xaa, 0x00, 0x40, 0x47, 0x70);
XH_GUID(SID_SInternetHostSecurityManager_, 0x3af280b6, 0xcb3f, 0x11d0, 0x89, 0x1e, 0x00, 0xc0, 0x4f, 0xb6, 0xbf, 0xc4);
XH_GUID(IID_IHTMLDocument2_, 0x332c4425, 0x26cb, 0x11d0, 0xb4, 0x83, 0x00, 0xc0, 0x4f, 0xd9, 0x01, 0x19);
XH_GUID(IID_IXMLDOMDocument_, 0x2933bf81, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
XH_GUID(IID_IOleClientSite_, 0x00000118, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
static const GUID GUID_NULL_ = {};

#define M virtual HRESULT WINAPI
struct IDispatchEx_ : IDispatch {
    M GetDispID(BSTR, DWORD, DISPID *) = 0;
    M InvokeEx(DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IUnknown *) = 0;
    M DeleteMemberByName(BSTR, DWORD) = 0;
    M DeleteMemberByDispID(DISPID) = 0;
    M GetMemberProperties(DISPID, DWORD, DWORD *) = 0;
    M GetMemberName(DISPID, BSTR *) = 0;
    M GetNextDispID(DWORD, DISPID, DISPID *) = 0;
    M GetNameSpaceParent(IUnknown **) = 0;
};
struct IXMLHTTPRequest : IDispatch {
    M open(BSTR, BSTR, VARIANT, VARIANT, VARIANT) = 0; M setRequestHeader(BSTR, BSTR) = 0; M getResponseHeader(BSTR, BSTR *) = 0;
    M getAllResponseHeaders(BSTR *) = 0; M send(VARIANT) = 0; M abort() = 0; M get_status(LONG *) = 0; M get_statusText(BSTR *) = 0;
    M get_responseXML(IDispatch **) = 0; M get_responseText(BSTR *) = 0; M get_responseBody(VARIANT *) = 0;
    M get_responseStream(VARIANT *) = 0; M get_readyState(LONG *) = 0; M put_onreadystatechange(IDispatch *) = 0;
};
struct IServerXMLHTTPRequest2 : IXMLHTTPRequest {
    M setTimeouts(LONG, LONG, LONG, LONG) = 0; M waitForResponse(VARIANT, VARIANT_BOOL *) = 0;
    M getOption(int, VARIANT *) = 0; M setOption(int, VARIANT) = 0;
    M setProxy(int, VARIANT, VARIANT) = 0; M setProxyCredentials(BSTR, BSTR) = 0;
};
struct ISequentialStream_ : IUnknown { M Read(void *, ULONG, ULONG *) = 0; M Write(const void *, ULONG, ULONG *) = 0; };
struct IStream_ : ISequentialStream_ { M Seek(int64_t, DWORD, uint64_t *) = 0; };
struct IObjectSafety_ : IUnknown {
    M GetInterfaceSafetyOptions(const GUID &, DWORD *, DWORD *) = 0;
    M SetInterfaceSafetyOptions(const GUID &, DWORD, DWORD) = 0;
};
struct IObjectWithSite_ : IUnknown {
    M SetSite(IUnknown *) = 0;
    M GetSite(const GUID &, void **) = 0;
};
struct ISupportErrorInfo_ : IUnknown {
    M InterfaceSupportsErrorInfo(const GUID &) = 0;
};
struct IServiceProvider_ : IUnknown {
    M QueryService(const GUID &, const GUID &, void **) = 0;
};
#undef M

static constexpr tt::DispMember kIXMLHTTPRequest[] = {
    TT_DISP_METHOD(IXMLHTTPRequest, open, " bstrMethod bstrUrl varAsync? bstrUser? bstrPassword?", 1),
    TT_DISP_METHOD(IXMLHTTPRequest, setRequestHeader, " bstrHeader bstrValue", 2),
    TT_DISP_METHOD(IXMLHTTPRequest, getResponseHeader, " bstrHeader", 3),
    TT_DISP_METHOD(IXMLHTTPRequest, getAllResponseHeaders, "", 4), TT_DISP_METHOD(IXMLHTTPRequest, send, " varBody?", 5),
    TT_DISP_METHOD(IXMLHTTPRequest, abort, "", 6), TT_DISP_GET(IXMLHTTPRequest, status, 7),
    TT_DISP_GET(IXMLHTTPRequest, statusText, 8), TT_DISP_GET(IXMLHTTPRequest, responseXML, 9),
    TT_DISP_GET(IXMLHTTPRequest, responseText, 10), TT_DISP_GET(IXMLHTTPRequest, responseBody, 11),
    TT_DISP_GET(IXMLHTTPRequest, responseStream, 12), TT_DISP_GET(IXMLHTTPRequest, readyState, 13),
    tt::disp_put<&IXMLHTTPRequest::put_onreadystatechange>("onreadystatechange", 14),
};
static constexpr tt::DispMember kIServerXMLHTTPRequest2[] = {
    TT_DISP_METHOD(IServerXMLHTTPRequest2, setTimeouts, " resolveTimeout connectTimeout sendTimeout receiveTimeout", 15),
    TT_DISP_METHOD(IServerXMLHTTPRequest2, waitForResponse, " timeoutInSeconds?", 16),
    TT_DISP_METHOD(IServerXMLHTTPRequest2, getOption, " option", 17), TT_DISP_METHOD(IServerXMLHTTPRequest2, setOption, " option value", 18),
    TT_DISP_METHOD(IServerXMLHTTPRequest2, setProxy, " proxySetting varProxyServer? varBypassList?", 19),
    TT_DISP_METHOD(IServerXMLHTTPRequest2, setProxyCredentials, " bstrUserName bstrPassword", 20),
};
static constexpr tt::DispTable kRequest = { kIXMLHTTPRequest, std::size(kIXMLHTTPRequest), nullptr, true };
static constexpr tt::DispTable kServerRequest = { kIServerXMLHTTPRequest2, std::size(kIServerXMLHTTPRequest2), &kRequest, true };

static bool url_origin_mismatch(const std::string &site, const std::string &req)
{
    size_t sc = site.find("://");
    if (sc == std::string::npos || sc == 0) return false;
    size_t rc = req.find("://");
    if (rc == std::string::npos || rc != sc || strncasecmp(site.data(), req.data(), sc) != 0) return true;
    size_t sh0 = sc + 3, sh1 = site.find_first_of("/?#", sh0);
    size_t slen = (sh1 == std::string::npos ? site.size() : sh1) - sh0;
    size_t rh0 = rc + 3, rh1 = req.find_first_of("/?#", rh0);
    size_t rlen = (rh1 == std::string::npos ? req.size() : rh1) - rh0;
    return slen != rlen || (slen && strncasecmp(site.data() + sh0, req.data() + rh0, slen) != 0);
}

bool same(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }
std::string utf8(const WCHAR *w) { if (!w) return ""; char *u = tt_w2u(w, -1); if (!u) return ""; std::string s(u); free(u); return s; }
bool try_utf8(const WCHAR *w, std::string &out)
{
    if (!w) { out.clear(); return true; }
    char *u = tt_w2u(w, -1);
    if (!u) return false;
    size_t len = strlen(u);
    bool ok = tt::try_str_reset_resize(out, len);
    if (ok && len) memcpy(out.data(), u, len);
    free(u);
    return ok;
}
HRESULT peek_bstr_utf8(BSTR s, std::string &out, bool allow_null = false, bool wipe_tmp = false)
{
    out.clear();
    if (!s) return allow_null ? S_OK : E_INVALIDARG;
    std::u16string tmp;
    bool oom = false;
    bool ok = tt_peek_guest_wstr(s, tmp, false, &oom);
    if (!ok) {
        if (wipe_tmp && !tmp.empty()) tt_wipe(tmp);
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    }
    bool cok = tt_u16_to_utf8(tmp, out);
    if (wipe_tmp && !tmp.empty()) tt_wipe(tmp);
    return cok ? S_OK : E_OUTOFMEMORY;
}
BSTR bstr_n(const char *s, size_t n)
{
    if (n > (size_t)INT_MAX) return NULL;
    WCHAR *w = tt_a2w(s ? s : "", (int)n, 65001);
    if (!w) return NULL;
    BSTR b = tt_alloc_bstr(w, tt_wcslen(w));
    free(w);
    return b;
}
BSTR bstr(const std::string &s) { return bstr_n(s.c_str(), s.size()); }
size_t xhr_max_body()
{
    static const size_t cap = []() -> size_t {
        if (getenv("TITANIA_TEST_HOOKS")) {
            if (const char *s = getenv("TITANIA_TEST_XHR_MAX_BODY")) {
                unsigned long long v = strtoull(s, nullptr, 10);
                if (v > 0) return (size_t)std::min<unsigned long long>(v, std::numeric_limits<size_t>::max());
            }
        }
        return std::numeric_limits<size_t>::max();
    }();
    return cap;
}
HRESULT from_win32(DWORD e) { return (HRESULT)(0x80070000 | (e & 0xffff)); }

/* the hidden message window of a thread that sent an asynchronous request: readyState changes are
 * posted to it from the worker (tt_post_native) and delivered by the thread's message loop */
enum { WM_XHR_STATE = 0x0400 + 0x58 };   /* WM_USER + n: a private message of our window class */
struct HttpRequest;
struct SyncSendGuard {
    HttpRequest *self;
    tt_http_req *req;
    unsigned gen;
    bool cleared;
    SyncSendGuard *next_retired = nullptr;
};
static SyncSendGuard *retired_send_guards = nullptr;
static void drain_retired_send_guards(void);
TT_RETIRE_DRAIN_HOOK(g_msxml_http_send_drain_hook, drain_retired_send_guards)
static void repush_retired_send_guards(void *p)
{
    auto *list = static_cast<SyncSendGuard *>(p);
    if (!list) return;
    SyncSendGuard *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    SyncSendGuard *head = __atomic_load_n(&retired_send_guards, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&retired_send_guards, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_msxml_http_send_drain_hook);
}
static void drain_retired_send_guards(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_send_guards, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_msxml_http_send_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_send_guards, /*at_end=*/true);
    SyncSendGuard *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_send_guards, (SyncSendGuard *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        SyncSendGuard *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}
static pthread_mutex_t xhr_msg_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<LPARAM, HttpRequest *> *xhr_msgs = nullptr;
static uintptr_t xhr_next_tok = 1;
static inline bool msxml_copy_str(std::string &dst, const std::string &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst.assign(src);
    return true;
}

template <typename T>
static inline bool msxml_deque_probe(const std::deque<T> &dq, size_t add = 1u) noexcept
{
    if (!add) return true;
    constexpr size_t chunk = sizeof(T) < 512u ? 512u : sizeof(T);
    constexpr size_t per_chunk = chunk / sizeof(T) ? chunk / sizeof(T) : 1u;
    size_t add_chunks = 0, bytes = 0, total_chunks = 0, map_slots = 0, map_bytes = 0, total = 0;
    if (__builtin_add_overflow((add - 1u) / per_chunk, (size_t)2u, &add_chunks) ||
        __builtin_mul_overflow(add_chunks, chunk, &bytes) ||
        __builtin_add_overflow(dq.size() / per_chunk + 1u, add_chunks, &total_chunks) ||
        __builtin_add_overflow(total_chunks, (size_t)8u, &total_chunks) ||
        __builtin_mul_overflow(total_chunks, (size_t)4u, &map_slots) ||
        __builtin_add_overflow(map_slots, (size_t)2u, &map_slots) ||
        __builtin_mul_overflow(map_slots, sizeof(void *), &map_bytes) ||
        __builtin_add_overflow(bytes, map_bytes, &total) ||
        __builtin_add_overflow(total, (size_t)128u, &total))
        return false;
    return tt::try_alloc_probe(total);
}

static bool xhr_post_state(HWND wnd, WPARAM wp, HttpRequest *x)
{
    LPARAM tok = 0;
    {
        tt::SysvScopedLock l(xhr_msg_mu);
        if (!xhr_msgs) xhr_msgs = new (std::nothrow) std::unordered_map<LPARAM, HttpRequest *>();
        if (!xhr_msgs) return false;
        if (!tt::try_hash_insert_probe(*xhr_msgs)) return false;
        do {
            tok = (LPARAM)(xhr_next_tok++);
            if (!tok) tok = (LPARAM)(xhr_next_tok++);
        } while (xhr_msgs->count(tok));
        (*xhr_msgs)[tok] = x;
    }
    if (!tt_post_native(wnd, WM_XHR_STATE, wp, tok)) {
        tt::SysvScopedLock l(xhr_msg_mu);
        if (xhr_msgs) xhr_msgs->erase(tok);
        return false;
    }
    return true;
}
static HttpRequest *xhr_take_msg(LPARAM tok)
{
    if (!tok) return nullptr;
    tt::SysvScopedLock l(xhr_msg_mu);
    if (!xhr_msgs) return nullptr;
    auto it = xhr_msgs->find(tok);
    if (it == xhr_msgs->end()) return nullptr;
    HttpRequest *x = it->second;
    xhr_msgs->erase(it);
    return x;
}
LRESULT WINAPI xhr_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp);
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("msxml3", wndproc_xhr3, (void *)xhr_wndproc)
TT_IMAGE_PROCS("msxml6", wndproc_xhr6, (void *)xhr_wndproc)
TT_IMAGE_PROCS("msxml", wndproc_xhr, (void *)xhr_wndproc)
static __thread HWND xhr_wnd;
HWND thread_window()
{
    typedef BOOL (WINAPI *is_window_fn)(HWND);
    static void *is_window_slot_; is_window_fn const is_window = (is_window_fn)tt_cached_builtin(&is_window_slot_, "user32", "IsWindow");
    if (xhr_wnd && is_window && is_window(xhr_wnd)) return xhr_wnd;
    static const WCHAR cls[] = { 'T', 'T', 'X', 'M', 'L', 'H', 'T', 'T', 'P', 0 };
    struct WNDCLASSW_ { UINT style; void *proc; int ce, we; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef WORD (WINAPI *reg_fn)(const WNDCLASSW_ *);
    typedef HWND (WINAPI *create_fn)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
    static void *reg_slot_; reg_fn const reg = (reg_fn)tt_cached_builtin(&reg_slot_, "user32", "RegisterClassW");
    static void *create_slot_; create_fn const create = (create_fn)tt_cached_builtin(&create_slot_, "user32", "CreateWindowExW");
    if (!reg || !create) return NULL;
    static bool xhr_mod_loaded;
    if (!__atomic_load_n(&xhr_mod_loaded, __ATOMIC_ACQUIRE)) {
        if (tt_load_library("msxml6.dll", nullptr))
            __atomic_store_n(&xhr_mod_loaded, true, __ATOMIC_RELEASE);
    }
    WNDCLASSW_ wc = {}; wc.proc = (void *)xhr_wndproc; wc.name = cls;
    reg(&wc);   /* fails harmlessly once the class exists */
    xhr_wnd = create(0, cls, cls, 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */, NULL, NULL, NULL);
    return xhr_wnd;
}
LRESULT WINAPI def_window_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *def_fn)(HWND, UINT, WPARAM, LPARAM);
    static void *def_slot_; def_fn const def = (def_fn)tt_cached_builtin(&def_slot_, "user32", "DefWindowProcW");
    return def ? def(h, msg, wp, lp) : 0;
}

/* WinHTTP errors for a failed transfer, as HRESULTs (what ServerXMLHTTP's send returns) */
HRESULT transfer_error(tt_http_err e)
{
    switch (e) {
    case TT_HTTP_URL: return from_win32(12005);
    case TT_HTTP_SCHEME: return from_win32(12006);
    case TT_HTTP_RESOLVE: return from_win32(12007);
    case TT_HTTP_CONNECT: return from_win32(12029);
    case TT_HTTP_TIMEOUT: return from_win32(12002);
    case TT_HTTP_TLS: case TT_HTTP_CERT: return from_win32(12175);
    case TT_HTTP_RESET: return from_win32(12030);
    case TT_HTTP_PROTOCOL: return from_win32(12152);
    case TT_HTTP_REDIRECT:
    case TT_HTTP_HTTPS_TO_HTTP: return from_win32(12156);
    case TT_HTTP_CANCELLED: return from_win32(12017);
    default: return from_win32(12004);
    }
}

enum { UNINITIALIZED, LOADING, LOADED, INTERACTIVE, COMPLETE };   /* readyState (msxml's names: open = 1) */

struct HttpRequest final : IServerXMLHTTPRequest2 {
    LONG refs = 1;
    bool server;                       /* ServerXMLHTTP: IServerXMLHTTPRequest(2) */
    int version;                       /* msxml version of the class (responseXML's defaults) */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t done_cv = PTHREAD_COND_INITIALIZER;
    pthread_cond_t sink_cv = PTHREAD_COND_INITIALIZER;
    struct SinkPinRec { HttpRequest *req; IDispatch *disp; uint64_t fid; SinkPinRec *next_retired = nullptr; };
    std::vector<SinkPinRec *> sink_pinners;
    SinkPinRec *retired_sink_pins = nullptr;
    LONG state = UNINITIALIZED;        /* what the caller sees; async changes arrive through `pending` */
    bool async_mode = false;
    unsigned gen = 0;                  /* bumped by open() and abort(): a worker of an older request changes nothing */
    tt_http_req *cur = NULL;           /* the asynchronous transfer in flight (owned by its worker) */
    bool xfer_done = true;             /* no transfer of this generation is running */
    bool completed = false;            /* this generation's transfer reached readyState 4 (maybe not yet delivered) */
    std::deque<LONG> pending;          /* readyState changes posted by the worker, not yet delivered */
    int delivering = 0;                /* inside deliver() on this object (a callback is running) */
    pthread_t sender = {};             /* the thread that sent the asynchronous request: changes arrive there */
    std::string method, url, user, pass;
    std::vector<std::pair<std::string, std::string>> headers;
    IDispatch *sink = NULL;
    long status = 0; std::string status_text, raw_headers;
    tt::TryBuf body;
    std::vector<std::pair<std::string, std::string>> resp;
    long timeout_connect = 60000, timeout_send = 30000, timeout_recv = 30000;
    LONG cert_flags = 0;               /* SXH_OPTION_IGNORE_SERVER_SSL_CERT_ERROR_FLAGS */
    LONG url_codepage = 65001;         /* SXH_OPTION_URL_CODEPAGE */
    bool escape_percent = false;       /* SXH_OPTION_ESCAPE_PERCENT_IN_URL */
    std::string proxy;                 /* "": environment/system, "-": direct */
    std::string proxy_user, proxy_pass; /* sent only to a proxy that asked (407) */
    DWORD safety_opts = 0;
    std::string site_url;
    struct SiteBox {
        LONG refs;
        IUnknown *p;
        void add() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                IUnknown *u = p;
                delete this;
                if (u) { tt::AppCall app; u->Release(); }
            }
        }
    };
    SiteBox *site = NULL;

    struct SafetyTearOff final : IObjectSafety_ {
        HttpRequest *owner;
        explicit SafetyTearOff(HttpRequest *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *supported, DWORD *enabled) override
        {
            if (!supported || !enabled || !tt_mem_writable(supported, sizeof(DWORD)) || !tt_mem_writable(enabled, sizeof(DWORD)))
                return E_POINTER;
            const GUID *priid = tt_refiid_ptr(riid);
            if (priid) {
                GUID g{};
                if (!tt_probe_read_guid(priid, &g)) return E_POINTER;
                if (!same(g, IID_IDispatch_) && !same(g, IID_IDispatchEx_) && !same(g, IID_XMLHTTPRequest)) {
                    if (!tt::com_poke_u32_ms(supported, 0) || !tt::com_poke_u32_ms(enabled, 0))
                        return E_POINTER;
                    return E_NOINTERFACE;
                }
            }
            DWORD en = 0;
            { tt::SysvScopedLock l(owner->mu); en = owner->safety_opts; }
            if (!tt::com_poke_u32_ms(supported, 0x0bu /* INTERFACESAFE_FOR_UNTRUSTED_CALLER | INTERFACESAFE_FOR_UNTRUSTED_DATA | INTERFACE_USES_SECURITY_MANAGER */) ||
                !tt::com_poke_u32_ms(enabled, en))
                return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD mask, DWORD enabled) override
        {
            const GUID *priid = tt_refiid_ptr(riid);
            if (priid) {
                GUID g{};
                if (!tt_probe_read_guid(priid, &g)) return E_POINTER;
                if (!same(g, IID_IDispatch_) && !same(g, IID_IDispatchEx_) && !same(g, IID_XMLHTTPRequest))
                    return E_NOINTERFACE;
            }
            if (mask & ~0x0bu) return E_FAIL;
            tt::SysvScopedLock l(owner->mu);
            owner->safety_opts = (owner->safety_opts & ~mask) | (enabled & mask);
            return S_OK;
        }
    } safety_to{ this };

    struct SiteTearOff final : IObjectWithSite_ {
        HttpRequest *owner;
        explicit SiteTearOff(HttpRequest *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI SetSite(IUnknown *s) override
        {
            if (s && !tt_probe_com_iface(s, 3, true)) return E_INVALIDARG;
            tt::SelfPin<HttpRequest> pin(owner);
            tt::CallRefs refs;
            auto safe_rel = [](void *p) {
                if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IUnknown *>(p)->Release(); }
            };
            SiteBox *next = NULL;
            SiteBox *probe = NULL;
            if (s) {
                { tt::AppCall app; s->AddRef(); }
                refs.hold(s, safe_rel);
                next = new (std::nothrow) SiteBox{ 2, s };
                if (!next) return E_OUTOFMEMORY;   /* CallRefs releases s */
                probe = next;
            }
            SiteBox *old = NULL;
            { tt::SysvScopedLock l(owner->mu); old = owner->site; owner->site = next; owner->site_url.clear(); }
            if (s) refs.give(s);
            if (probe) refs.hold(probe, [](void *p) { static_cast<SiteBox *>(p)->drop(); });
            if (old) old->drop();
            if (probe) {
                IUnknown *su = probe->p;
                IServiceProvider_ *sp = NULL;
                HRESULT qi_sp;
                { GUID g_sp = IID_IServiceProvider_; asm volatile("" : "+m"(g_sp)); tt::AppCall app; qi_sp = su->QueryInterface(g_sp, (void **)&sp); }
                if (qi_sp >= 0 && sp) refs.hold(sp, safe_rel);
                if (qi_sp >= 0 && sp && tt_probe_com_iface(sp, 4, true)) {
                    void *p = NULL;
                    HRESULT qs_hr;
                    { GUID g_bh = SID_SBindHost_; asm volatile("" : "+m"(g_bh)); tt::AppCall app; qs_hr = sp->QueryService(g_bh, g_bh, &p); }
                    if (qs_hr >= 0 && p) safe_rel(p);
                    IUnknown *doc2 = NULL;
                    {
                        GUID g_cd = SID_SContainerDispatch_, g_d2 = IID_IHTMLDocument2_;
                        asm volatile("" : "+m"(g_cd), "+m"(g_d2));
                        tt::AppCall app;
                        qs_hr = sp->QueryService(g_cd, g_d2, (void **)&doc2);
                    }
                    if (qs_hr < 0 || !doc2) {
                        doc2 = NULL;
                        {
                            GUID g_sm = SID_SInternetHostSecurityManager_, g_d2 = IID_IHTMLDocument2_;
                            asm volatile("" : "+m"(g_sm), "+m"(g_d2));
                            tt::AppCall app;
                            qs_hr = sp->QueryService(g_sm, g_d2, (void **)&doc2);
                        }
                        if (qs_hr >= 0 && doc2) refs.hold(doc2, safe_rel);
                        else doc2 = NULL;
                    } else {
                        refs.hold(doc2, safe_rel);
                        void *p2 = NULL;
                        {
                            GUID g_sm = SID_SInternetHostSecurityManager_, g_d2 = IID_IHTMLDocument2_;
                            asm volatile("" : "+m"(g_sm), "+m"(g_d2));
                            tt::AppCall app;
                            qs_hr = sp->QueryService(g_sm, g_d2, &p2);
                        }
                        if (qs_hr >= 0 && p2) safe_rel(p2);
                    }
                    if (owner->version >= 6) {
                        static const GUID kIID_IInternetHostSecurityManager = { 0x3af280b6, 0xcb3f, 0x11d0, { 0x89, 0x1e, 0x00, 0xc0, 0x4f, 0xb6, 0xbf, 0xc4 } };
                        IUnknown *sm = NULL;
                        {
                            GUID g_sid = SID_SInternetHostSecurityManager_, g_iid = kIID_IInternetHostSecurityManager;
                            asm volatile("" : "+m"(g_sid), "+m"(g_iid));
                            tt::AppCall app;
                            qs_hr = sp->QueryService(g_sid, g_iid, (void **)&sm);
                        }
                        if (qs_hr >= 0 && sm) {
                            refs.hold(sm, safe_rel);
                            void *sid_fn = nullptr;
                            if (tt_peek_com_slot(sm, 3, &sid_fn)) {
                                typedef HRESULT (WINAPI *get_sid_t)(IUnknown *, BYTE *, DWORD *, DWORD_PTR);
                                BYTE sid[512]; DWORD cb = sizeof(sid);
                                HRESULT sid_hr = E_FAIL;
                                { tt::AppCall app; sid_hr = ((get_sid_t)sid_fn)(sm, sid, &cb, 0); }
                                if (sid_hr >= 0 && cb > 4 && cb <= sizeof(sid)) {
                                    /* SecurityId format: "<scheme>:<host>" + 4-byte zone DWORD */
                                    std::string raw((const char *)sid, cb - 4);
                                    size_t col = raw.find(':');
                                    if (col != std::string::npos && col > 0 && col + 1 < raw.size()) {
                                        std::string du = raw.substr(0, col) + "://" + raw.substr(col + 1) + "/";
                                        tt::SysvScopedLock l(owner->mu);
                                        if (owner->site == probe) owner->site_url = std::move(du);
                                    }
                                }
                            }
                            refs.undo(sm);
                        }
                    } else if (doc2) {
                        void *all_fn = nullptr;
                        if (tt_peek_com_slot(doc2, 8, &all_fn)) {
                            typedef HRESULT (WINAPI *get_all_t)(IUnknown *, IUnknown **);
                            typedef HRESULT (WINAPI *get_len_t)(IUnknown *, LONG *);
                            IUnknown *all = NULL;
                            HRESULT all_hr = E_FAIL;
                            { tt::AppCall app; all_hr = ((get_all_t)all_fn)(doc2, &all); }
                            if (all_hr >= 0 && all) {
                                refs.hold(all, safe_rel);
                                void *len_fn = nullptr;
                                if (tt_peek_com_slot(all, 9, &len_fn)) {
                                    LONG len = 0;
                                    { tt::AppCall app; ((get_len_t)len_fn)(all, &len); }
                                }
                                refs.undo(all);
                            }
                        }
                        void *url_fn = nullptr;
                        if (tt_peek_com_slot(doc2, 40, &url_fn)) {
                            typedef HRESULT (WINAPI *get_url_t)(IUnknown *, BSTR *);
                            BSTR u = NULL;
                            HRESULT url_hr = E_FAIL;
                            { tt::AppCall app; url_hr = ((get_url_t)url_fn)(doc2, &u); }
                            if (url_hr >= 0 && u) {
                                std::u16string us;
                                if (tt_peek_guest_wstr(u, us) && !us.empty()) {
                                    std::string du = utf8((const WCHAR *)us.c_str());
                                    if (!du.empty()) {
                                        tt::SysvScopedLock l(owner->mu);
                                        if (owner->site == probe) owner->site_url = std::move(du);
                                    }
                                }
                                tt_SysFreeString(u);
                            }
                        }
                    }
                    if (doc2) refs.undo(doc2);
                    p = NULL;
                    {
                        GUID g_sm = SID_SInternetHostSecurityManager_, g_xd = IID_IXMLDOMDocument_;
                        asm volatile("" : "+m"(g_sm), "+m"(g_xd));
                        tt::AppCall app;
                        qs_hr = sp->QueryService(g_sm, g_xd, &p);
                    }
                    if (qs_hr >= 0 && p) safe_rel(p);
                    refs.undo(sp);
                } else if (sp) {
                    refs.undo(sp);
                }
                void *p = NULL;
                HRESULT qi_p;
                { GUID g_xd = IID_IXMLDOMDocument_; asm volatile("" : "+m"(g_xd)); tt::AppCall app; qi_p = su->QueryInterface(g_xd, &p); }
                if (qi_p >= 0 && p) safe_rel(p);
                p = NULL;
                { GUID g_cs = IID_IOleClientSite_; asm volatile("" : "+m"(g_cs)); tt::AppCall app; qi_p = su->QueryInterface(g_cs, &p); }
                if (qi_p >= 0 && p) safe_rel(p);
                refs.undo(probe);
            }
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_read_guid(tt_refiid_ptr(riid), &g)) return E_INVALIDARG;
            SiteBox *s = NULL;
            { tt::SysvScopedLock l(owner->mu); s = owner->site; if (s) s->add(); }
            if (!s) return E_FAIL;
            tt::UnwindUndo s_u(s, [](void *p) { static_cast<SiteBox *>(p)->drop(); });
            tt::UnwindUndo tmp_u(nullptr, [](void *p) { if (p && !tt_unwind_ending) tt_com_release_safe_ms(p); });
            void *tmp = NULL;
            HRESULT hr;
            { tt::AppCall app; hr = s->p->QueryInterface(g, &tmp); }
            if (hr >= 0 && tmp) tmp_u.held(tmp);
            s_u.end();
            s->drop();
            tmp_u.end();
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(out, tmp);
        }
    } site_to{ this };

    struct ErrorInfoTearOff final : ISupportErrorInfo_ {
        HttpRequest *owner;
        explicit ErrorInfoTearOff(HttpRequest *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI InterfaceSupportsErrorInfo(const GUID &riid) override
        {
            GUID g{};
            if (!tt_probe_read_guid(tt_refiid_ptr(riid), &g)) return S_FALSE;
            if (same(g, IID_XMLHTTPRequest) ||
                (owner->server && (same(g, IID_ServerXMLHTTPRequest) || same(g, IID_ServerXMLHTTPRequest2))))
                return S_OK;
            return S_FALSE;
        }
    } err_to{ this };

    struct DispExTearOff final : IDispatchEx_ {
        HttpRequest *owner;
        explicit DispExTearOff(HttpRequest *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return tt::com_poke_u32_ms(n, 1u) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return owner->GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override { return owner->GetIDsOfNames(r, n, c, l, id); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override { return owner->Invoke(id, r, l, f, p, res, e, ae); }
        HRESULT WINAPI GetDispID(BSTR name, DWORD, DISPID *pid) override
        {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pid), (uint32_t)-1)) return E_POINTER;
            if (!name) return E_INVALIDARG;
            WCHAR *nm = name;
            DISPID id = -1;
            HRESULT hr = owner->GetIDsOfNames(GUID_NULL_, &nm, 1, 0, &id);
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pid), (uint32_t)id)) return E_POINTER;
            return hr;
        }
        HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, IUnknown *) override
        {
            return owner->Invoke(id, GUID_NULL_, l, f, p, res, e, nullptr);
        }
        HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
        HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetMemberName(DISPID, BSTR *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetNameSpaceParent(IUnknown **) override { return E_NOTIMPL; }
    } dispex_to{ this };

    HttpRequest(bool srv, int ver) : server(srv), version(ver) {}
    ~HttpRequest()
    {
        while (SinkPinRec *r = retired_sink_pins) { retired_sink_pins = r->next_retired; delete r; }
        if (site) { site->drop(); site = NULL; }
        tt_wipe(pass);
        tt_wipe(proxy_pass);
        pthread_cond_destroy(&sink_cv);
        pthread_cond_destroy(&done_cv);
        pthread_mutex_destroy(&mu);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_XMLHTTPRequest) ||
            (server && (same(g, IID_ServerXMLHTTPRequest) || same(g, IID_ServerXMLHTTPRequest2))))
            iface = static_cast<IServerXMLHTTPRequest2 *>(this);
        else if (!server && same(g, IID_IObjectSafety_)) iface = static_cast<IObjectSafety_ *>(&safety_to);
        else if (same(g, IID_IObjectWithSite_)) iface = static_cast<IObjectWithSite_ *>(&site_to);
        else if (same(g, IID_ISupportErrorInfo_)) iface = static_cast<ISupportErrorInfo_ *>(&err_to);
        else if (server && same(g, IID_IDispatchEx_)) iface = static_cast<IDispatchEx_ *>(&dispex_to);
        else return E_NOINTERFACE;
        return tt::com_publish(out, iface, this);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            IDispatch *s = sink;
            SiteBox *sb = site;
            sink = NULL;
            site = NULL;
            tt::CallRefs refs;
            if (s) refs.hold(s, [](void *p) { tt::AppCall app; static_cast<IDispatch *>(p)->Release(); });
            if (sb) refs.hold(sb, [](void *p) { static_cast<SiteBox *>(p)->drop(); });
            delete this;
        }
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (n && !tt::com_poke_u32_ms(n, 0u)) return E_POINTER; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override { if (t && !tt::com_clear(t)) return E_POINTER; return E_NOTIMPL; }
    TT_DISPATCH_BY_NAME(IServerXMLHTTPRequest2, server ? kServerRequest : kRequest)

    /* onreadystatechange: DISPID 0 as a method, no arguments, no result, LOCALE_SYSTEM_DEFAULT (as MSXML,
     * checked by Wine's tests on Windows) */
    static void fire(IDispatch *d)
    {
        DISPPARAMS p = {};
        GUID g_null = GUID_NULL_;
        asm volatile("" : "+m"(g_null));
        tt::AppCall app;
        d->Invoke(0, g_null, 0x0800 /* LOCALE_SYSTEM_DEFAULT */, 1 /* DISPATCH_METHOD */, &p, NULL, NULL, NULL);
    }
    void unpin_sink_rec_locked(SinkPinRec *rec)
    {
        for (size_t i = 0; i < sink_pinners.size(); i++) {
            if (sink_pinners[i] == rec) {
                sink_pinners.erase(sink_pinners.begin() + (long)i);
                break;
            }
        }
        pthread_cond_broadcast(&sink_cv);
    }
    static void sink_pin_repush(void *p)
    {
        auto *list = static_cast<SinkPinRec *>(p);
        if (!list) return;
        HttpRequest *req = list->req;
        SinkPinRec *tail = list;
        while (tail->next_retired) tail = tail->next_retired;
        tt::PlainLock l(req->mu);
        tail->next_retired = req->retired_sink_pins;
        __atomic_store_n(&req->retired_sink_pins, list, __ATOMIC_RELEASE);
    }
    void drain_retired_sink_pins()
    {
        if (__builtin_expect(!__atomic_load_n(&retired_sink_pins, __ATOMIC_ACQUIRE), 1)) return;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
        tt::UnwindUndo repush(nullptr, sink_pin_repush, /*at_end=*/true);
        SinkPinRec *list = nullptr;
        {
            tt::SysvScopedLock l(mu);
            list = retired_sink_pins;
            __atomic_store_n(&retired_sink_pins, nullptr, __ATOMIC_RELAXED);
            repush.held(list);
        }
        while (list) {
            SinkPinRec *cur = list;
            {
                tt::NoStop ns;
                list = cur->next_retired;
                cur->next_retired = nullptr;
                repush.held(list);
            }
            delete cur;
        }
        repush.end();
    }
    static void sink_pin_undo(void *p)
    {
        if (!p) return;
        auto *rec = static_cast<SinkPinRec *>(p);
        tt::PlainLock l(rec->req->mu);
        rec->req->unpin_sink_rec_locked(rec);
        rec->next_retired = rec->req->retired_sink_pins;
        __atomic_store_n(&rec->req->retired_sink_pins, rec, __ATOMIC_RELEASE);
    }
    /* a new readyState; the sink is AddRef'd and called without the lock (it may call back into us) */
    void set_state(LONG s)
    {
        tt::SelfPin<HttpRequest> pin(this);
        drain_retired_sink_pins();
        IDispatch *d = NULL;
        SinkPinRec *rec = NULL;
        uint64_t self = tt_fiber_id();
        tt::UnwindUndo pin_unwind(nullptr, sink_pin_undo, true);
        {
            tt::SysvScopedLock l(mu);
            state = s;
            d = sink;
            if (d) {
                rec = new (std::nothrow) SinkPinRec{ this, d, self };
                if (rec && tt::try_vec_grow(sink_pinners, sink_pinners.size() + 1u)) {
                    sink_pinners.push_back(rec);
                    pin_unwind.held(rec);
                } else {
                    delete rec;
                    rec = NULL;
                    d = NULL;
                }
            }
        }
        if (!d) return;
        tt::UnwindUndo d_unwind(nullptr, [](void *p) {
            if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IDispatch *>(p)->Release(); }
        });
        { tt::AppCall app; d->AddRef(); }
        d_unwind.held(d);
        {
            tt::SysvScopedLock l(mu);
            unpin_sink_rec_locked(rec);
            pin_unwind.end();
        }
        delete rec;
        fire(d);
        d_unwind.end();
        { tt::AppCall app; d->Release(); }
    }

    HRESULT WINAPI open(BSTR m, BSTR u, VARIANT async, VARIANT usr, VARIANT pwd) override
    {
        tt::SelfPin<HttpRequest> pin(this);
        std::string mm, uu;
        HRESULT hr = peek_bstr_utf8(m, mm);
        if (hr < 0) return hr;
        hr = peek_bstr_utf8(u, uu);
        if (hr < 0) return hr;
        if (mm.empty() || uu.empty() || mm.find_first_of(" \t\r\n") != std::string::npos) return E_INVALIDARG;
        std::string base;
        bool oom = false;
        { tt::SysvScopedLock l(mu); oom = !msxml_copy_str(base, site_url); }
        if (oom) return E_OUTOFMEMORY;
        size_t colon = uu.find("://");
        bool has_scheme = false;
        if (!uu.empty() && isalpha((unsigned char)uu[0])) {
            size_t sc = 1;
            while (sc < uu.size() && (isalnum((unsigned char)uu[sc]) || uu[sc] == '+' || uu[sc] == '-' || uu[sc] == '.')) sc++;
            has_scheme = (sc < uu.size() && uu[sc] == ':');
        }
        if (colon == std::string::npos && !has_scheme && !base.empty()) {
            size_t bcol = base.find("://");
            if (bcol != std::string::npos) {
                size_t bq = base.find_first_of("?#");
                size_t bplen = (bq == std::string::npos) ? base.size() : bq;
                size_t pfx_len = 0;
                bool add_slash = false;
                if (uu.size() >= 2 && uu[0] == '/' && uu[1] == '/') {
                    pfx_len = bcol + 1;
                } else if (!uu.empty() && uu[0] == '/') {
                    size_t sl = base.find('/', bcol + 3);
                    pfx_len = (sl == std::string::npos || sl >= bplen) ? bplen : sl;
                } else {
                    size_t sl = base.rfind('/', bplen ? bplen - 1 : 0);
                    if (sl != std::string::npos && sl >= bcol + 3 && sl < bplen) pfx_len = sl + 1;
                    else { pfx_len = bplen; add_slash = true; }
                }
                size_t total = 0;
                if (!tt::checked_add(pfx_len, add_slash ? (size_t)1u : (size_t)0u, &total) ||
                    !tt::checked_add(total, uu.size(), &total))
                    return E_OUTOFMEMORY;
                std::string joined;
                if (!tt::try_str_reserve(joined, total)) return E_OUTOFMEMORY;
                joined.append(base.data(), pfx_len);
                if (add_slash) joined.push_back('/');
                joined.append(uu);
                uu.swap(joined);
                colon = uu.find("://");
            }
        }
        if (colon == std::string::npos || colon == 0) {
            if (has_scheme) return from_win32(12006);   /* ERROR_WINHTTP_UNRECOGNIZED_SCHEME */
            return from_win32(12005);                   /* ERROR_WINHTTP_INVALID_URL */
        }
        const bool is_http = (colon == 4 && strncasecmp(uu.data(), "http", 4) == 0) ||
                             (colon == 5 && strncasecmp(uu.data(), "https", 5) == 0);
        if (!is_http) return from_win32(12006);         /* ERROR_WINHTTP_UNRECOGNIZED_SCHEME */
        bool check_origin = false, deny_no_site = false;
        std::string cur_site;
        {
            tt::SysvScopedLock l(mu);
            if (!server && (safety_opts & 0x02u /* INTERFACESAFE_FOR_UNTRUSTED_DATA */)) {
                if (!site_url.empty()) {
                    if (!msxml_copy_str(cur_site, site_url)) oom = true;
                    else check_origin = true;
                } else if (version >= 6 && site) {
                    deny_no_site = true;
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (deny_no_site) return (HRESULT)0x80070005u; /* E_ACCESSDENIED: untrusted data with unverified site origin */
        if (check_origin && url_origin_mismatch(cur_site, uu))
            return (HRESULT)0x80070005u; /* E_ACCESSDENIED */
        VARIANT c; tt_VariantInit(&c);
        std::string un, pw;
        tt_wipe_on_exit<std::string> wipe_pw{ pw };
        if (usr.vt != VT_ERROR && usr.vt != VT_EMPTY && usr.vt != VT_NULL && tt_VariantChangeType(&c, &usr, 0, VT_BSTR) >= 0) { un = utf8(c.bstrVal); tt_VariantClear(&c); }
        if (pwd.vt != VT_ERROR && pwd.vt != VT_EMPTY && pwd.vt != VT_NULL && tt_VariantChangeType(&c, &pwd, 0, VT_BSTR) >= 0) { pw = utf8(c.bstrVal); tt_VariantClear(&c); }
        /* varAsync: a missing or unconvertible value is synchronous (as Wine, whose tests ran on Windows) */
        bool as = tt_VariantChangeType(&c, &async, 0, VT_BOOL) >= 0 && c.boolVal != VARIANT_FALSE;
        {
            tt::SysvScopedLock l(mu);
            cancel_locked();   /* a request still running is abandoned */
            async_mode = as;
            for (char &ch : mm) ch = (char)toupper((unsigned char)ch);   /* "get" is sent as GET */
            method.swap(mm); url.swap(uu); user.swap(un); tt_wipe(pass); pass.swap(pw);
            headers.clear(); resp.clear(); body = tt::TryBuf(); raw_headers.clear(); status = 0; status_text.clear();
        }
        set_state(LOADING);
        return S_OK;
    }
    HRESULT WINAPI setRequestHeader(BSTR h, BSTR v) override
    {
        std::string hh, vv;
        HRESULT hr = peek_bstr_utf8(h, hh);
        if (hr < 0) return hr;
        if (hh.empty()) return E_INVALIDARG;
        if (v) {
            hr = peek_bstr_utf8(v, vv);
            if (hr < 0) return hr;
        }
        tt::SysvScopedLock l(mu);
        if (state != LOADING) return version >= 6 ? (HRESULT)0xc00c023e : E_FAIL;
        if (!v) return E_INVALIDARG;
        if (hh.find_first_of(":\r\n") != std::string::npos || vv.find_first_of("\r\n") != std::string::npos) return E_INVALIDARG;
        for (auto &p : headers)   /* a header set twice is sent once with both values */
            if (!strcasecmp(p.first.c_str(), hh.c_str())) {
                size_t need = 0;
                if (__builtin_add_overflow(p.second.size(), (size_t)2u, &need) ||
                    __builtin_add_overflow(need, vv.size(), &need) ||
                    !tt::try_str_reserve(p.second, need))
                    return E_OUTOFMEMORY;
                p.second.append(", ", 2);
                p.second.append(vv);
                return S_OK;
            }
        if (!tt::try_vec_grow(headers, headers.size() + 1u)) return E_OUTOFMEMORY;
        headers.push_back({ std::move(hh), std::move(vv) });
        return S_OK;
    }
    HRESULT WINAPI getResponseHeader(BSTR h, BSTR *v) override
    {
        std::string hh, all;
        HRESULT hr = peek_bstr_utf8(h, hh);
        if (hr < 0) return hr;
        BSTR null_b = NULL;
        if (!v || !tt_mem_writable(v, sizeof *v) || !tt_probe_poke_copy(v, &null_b, sizeof null_b)) return E_POINTER;
        bool found = false;
        {
            tt::SysvScopedLock l(mu);
            if (state < LOADED) return version >= 6 ? (HRESULT)0xc00c023f : E_FAIL;
            for (auto &p : resp)
                if (!strcasecmp(p.first.c_str(), hh.c_str())) {
                    size_t need = 0;
                    if (__builtin_add_overflow(all.size(), found ? (size_t)2u : (size_t)0u, &need) ||
                        __builtin_add_overflow(need, p.second.size(), &need) ||
                        !tt::try_str_reserve(all, need))
                        return E_OUTOFMEMORY;
                    if (found) all.append(", ", 2);
                    all.append(p.second);
                    found = true;
                }
        }
        if (!found) {
            BSTR empty = tt_alloc_bstr(nullptr, 0);
            if (!empty) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(v, &empty, sizeof empty)) { tt_SysFreeString(empty); return E_POINTER; }
            return S_FALSE;
        }
        BSTR res = bstr(all);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(v, &res, sizeof res)) { tt_SysFreeString(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI getAllResponseHeaders(BSTR *v) override
    {
        BSTR null_b = NULL;
        if (!v || !tt_mem_writable(v, sizeof *v) || !tt_probe_poke_copy(v, &null_b, sizeof null_b)) return E_POINTER;
        std::string raw;
        {
            tt::SysvScopedLock l(mu);
            if (state < LOADED) return version >= 6 ? (HRESULT)0xc00c023f : E_FAIL;
            if (!msxml_copy_str(raw, raw_headers)) return E_OUTOFMEMORY;
        }
        BSTR res = bstr(raw);
        if (!res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(v, &res, sizeof res)) { tt_SysFreeString(res); return E_POINTER; }
        return S_OK;
    }
    struct BodySource {
        enum Kind { EMPTY, BYTES, SAFEARRAY_VIEW, STREAM } kind = EMPTY;
        std::string bytes;                  /* BYTES: full text/xml body; STREAM (chunked): initial <=64 KiB chunk */
        const char *sa_ptr = nullptr;       /* SAFEARRAY_VIEW: guest pvData */
        size_t sa_len = 0;                  /* SAFEARRAY_VIEW: total length */
        ISequentialStream_ *stm = nullptr;  /* STREAM: AddRef'd stream (released via CallRefs) */
        uint64_t stm_left = ~0ull;          /* STREAM: exact remaining bytes if stm_exact */
        bool stm_exact = false;
        bool is_text = false;
        bool chunked = false;
        uint64_t known_size() const
        {
            if (kind == BYTES) return bytes.size();
            if (kind == SAFEARRAY_VIEW) return sa_len;
            if (kind == STREAM && stm_exact) return stm_left;
            return 0;
        }
        bool has_body() const
        {
            return kind == BYTES ? !bytes.empty()
                 : kind == SAFEARRAY_VIEW ? sa_len > 0
                 : kind == STREAM ? (stm_exact ? stm_left > 0 : (!bytes.empty() || stm != nullptr))
                 : false;
        }
        bool needs_streaming() const
        {
            return kind == STREAM || (kind == SAFEARRAY_VIEW && sa_len > 65536u) || (kind == BYTES && bytes.size() > 65536u);
        }
    };
    /* Prepare request body without buffering large SAFEARRAY/IStream uploads into RAM.
     * Any acquired COM stream is pinned onto `refs` so guest SEH unwind releases it cleanly. */
    static HRESULT prepare_body(const VARIANT &in, BodySource &src, tt::CallRefs &refs)
    {
        src = BodySource{};
        VARIANT v = in;
        if (v.vt == (VT_VARIANT | VT_BYREF)) {
            if (!v.pvarVal || !tt_probe_peek_copy(&v, v.pvarVal, sizeof(v))) return E_INVALIDARG;
            if (v.vt == (VT_VARIANT | VT_BYREF)) return E_INVALIDARG;
        }
        if (v.vt == (VT_BYREF | VT_ARRAY | VT_UI1) || v.vt == (VT_BYREF | VT_ARRAY | VT_I1)) {
            if (!v.byref || !tt_probe_peek_copy(&v.parray, v.byref, sizeof(SAFEARRAY *))) return E_INVALIDARG;
            v.vt &= (VARTYPE)~VT_BYREF;
        } else if (v.vt == (VT_BYREF | VT_DISPATCH) || v.vt == (VT_BYREF | VT_UNKNOWN)) {
            if (!v.byref || !tt_probe_peek_copy(&v.punkVal, v.byref, sizeof(void *))) return E_INVALIDARG;
            v.vt &= (VARTYPE)~VT_BYREF;
        } else if (v.vt == (VT_BYREF | VT_BSTR)) {
            if (!v.byref || !tt_probe_peek_copy(&v.bstrVal, v.byref, sizeof(BSTR))) return E_INVALIDARG;
            v.vt = VT_BSTR;
        }
        switch (v.vt) {
        case VT_EMPTY: case VT_NULL: case VT_ERROR: return S_OK;
        case VT_BSTR: {
            HRESULT phr = peek_bstr_utf8(v.bstrVal, src.bytes, true);
            if (phr < 0) return phr;
            src.is_text = true;
            if (!src.bytes.empty()) src.kind = BodySource::BYTES;
            return S_OK;
        }
        case VT_ARRAY | VT_UI1: case VT_ARRAY | VT_I1:
            if (v.parray) {
                SAFEARRAY sa{};
                if (!tt_probe_peek_copy(&sa, v.parray, sizeof(sa))) return E_INVALIDARG;
                if (sa.cDims < 1) return E_INVALIDARG;
                ULONG n = sa.rgsabound[0].cElements;
                const void *pv = sa.pvData;
                if (n && (!pv || !tt_mem_readable(pv, n))) return E_INVALIDARG;
                if (n && n <= 65536u) {
                    if (!tt::try_str_reset_resize(src.bytes, n)) return E_OUTOFMEMORY;
                    if (!tt_probe_peek_copy(src.bytes.data(), pv, n)) { src.bytes.clear(); return E_INVALIDARG; }
                    src.kind = BodySource::BYTES;
                } else if (n) {
                    src.kind = BodySource::SAFEARRAY_VIEW;
                    src.sa_ptr = (const char *)pv;
                    src.sa_len = n;
                }
            }
            return S_OK;
        case VT_UNKNOWN: case VT_DISPATCH: {
            if (!v.punkVal) return S_OK;
            if (tt_msxml_doc_bytes(v.punkVal, &src.bytes)) {
                if (!src.bytes.empty()) src.kind = BodySource::BYTES;
                return S_OK;
            }
            if (!tt_probe_com_iface(v.punkVal, 3, true)) return E_INVALIDARG;
            auto safe_rel = [](void *p) {
                if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IUnknown *>(p)->Release(); }
            };
            IStream_ *is = nullptr;
            ISequentialStream_ *st = nullptr;
            HRESULT qhr;
            { GUID g = IID_IStream_; asm volatile("" : "+m"(g)); tt::AppCall app; qhr = v.punkVal->QueryInterface(g, (void **)&is); }
            if (qhr >= 0 && is) {
                st = is;
            } else {
                { GUID g = IID_ISequentialStream_; asm volatile("" : "+m"(g)); tt::AppCall app; qhr = v.punkVal->QueryInterface(g, (void **)&st); }
                if (qhr < 0 || !st) return E_INVALIDARG;
            }
            refs.hold(st, safe_rel);
            if (!tt_probe_com_iface(st, 4, true)) return E_INVALIDARG;
            /* Check if seekable so we know exact Content-Length without reading past EOF */
            if (is && tt_probe_com_iface(is, 6, true)) {
                uint64_t pos = 0, end = 0, np = 0;
                if (tt_istream_seek(is, 0, 1 /* STREAM_SEEK_CUR */, &pos) >= 0 &&
                    tt_istream_seek(is, 0, 2 /* STREAM_SEEK_END */, &end) >= 0) {
                    HRESULT hr = tt_istream_seek(is, (int64_t)pos, 0 /* STREAM_SEEK_SET */, &np);
                    if (hr < 0 && end >= pos)
                        hr = tt_istream_seek(is, -(int64_t)(end - pos), 1 /* STREAM_SEEK_CUR */, &np);
                    if (hr < 0) return hr;
                    uint64_t rem = end > pos ? end - pos : 0;
                    if (rem == 0) return S_OK;
                    src.kind = BodySource::STREAM;
                    src.stm = st;
                    src.stm_left = rem;
                    src.stm_exact = true;
                    src.chunked = false;
                    return S_OK;
                }
            }
            /* Forward-only stream: read up to 64 KiB first so small streams still send exact Content-Length,
             * while larger streams switch to Transfer-Encoding: chunked without buffering the whole body. */
            tt::Box<tt::TryBuf> sniff;
            if (!sniff || !sniff->resize(65536u)) return E_OUTOFMEMORY;
            size_t filled = 0;
            HRESULT rhr = tt_istream_read_exact(st, sniff->data(), 65536u, &filled, S_FALSE);
            if (rhr == E_OUTOFMEMORY && filled == 0) return E_OUTOFMEMORY;
            bool eof = (rhr != S_OK);
            if (filled > 0) {
                if (!tt::try_str_reset_resize(src.bytes, filled)) return E_OUTOFMEMORY;
                memcpy(src.bytes.data(), sniff->data(), filled);
            }
            sniff->reset();
            if (eof) {
                if (!src.bytes.empty()) src.kind = BodySource::BYTES;
            } else {
                src.kind = BodySource::STREAM;
                src.stm = st;
                src.stm_exact = false;
                src.chunked = true;
            }
            return S_OK;
        }
        default: {
            VARIANT c; tt_VariantInit(&c);
            if (tt_VariantChangeType(&c, &v, 0, VT_BSTR) < 0) return E_INVALIDARG;
            bool ok = try_utf8(c.bstrVal, src.bytes);
            tt_VariantClear(&c);
            if (!ok) return E_OUTOFMEMORY;
            src.is_text = true;
            if (!src.bytes.empty()) src.kind = BodySource::BYTES;
            return S_OK;
        }
        }
    }
    /* Stream request body in 64 KiB chunks into a running tt_http_req with backpressure. */
    HRESULT stream_body(tt_http_req *r, const BodySource &src, long send_ms)
    {
        constexpr size_t CHUNK = 65536u;
        auto write_piece = [&](const void *p, size_t n) -> HRESULT {
            tt_http_err why = TT_HTTP_OK;
            if (!tt_http_write(r, p, n, send_ms, &why))
                return why != TT_HTTP_OK ? send_error(why) : E_OUTOFMEMORY;
            return S_OK;
        };
        if (src.kind == BodySource::BYTES) {
            for (size_t off = 0; off < src.bytes.size(); off += CHUNK) {
                size_t n = std::min(CHUNK, src.bytes.size() - off);
                HRESULT hr = write_piece(src.bytes.data() + off, n);
                if (hr < 0) return hr;
            }
            tt_http_end_upload(r);
            return S_OK;
        }
        if (src.kind == BodySource::SAFEARRAY_VIEW) {
            tt::Box<tt::TryBuf> chunk;
            if (!chunk || !chunk->resize(CHUNK)) { tt_http_end_upload(r); return E_OUTOFMEMORY; }
            for (size_t off = 0; off < src.sa_len; off += CHUNK) {
                size_t n = std::min(CHUNK, src.sa_len - off);
                if (!tt_probe_peek_copy(chunk->data(), src.sa_ptr + off, n)) {
                    tt_http_end_upload(r);
                    return E_INVALIDARG;
                }
                HRESULT hr = write_piece(chunk->data(), n);
                if (hr < 0) return hr;
            }
            tt_http_end_upload(r);
            return S_OK;
        }
        if (src.kind == BodySource::STREAM) {
            if (!src.bytes.empty()) {
                HRESULT hr = write_piece(src.bytes.data(), src.bytes.size());
                if (hr < 0) return hr;
            }
            tt::Box<tt::TryBuf> chunk;
            if (!chunk || !chunk->resize(CHUNK)) { tt_http_end_upload(r); return E_OUTOFMEMORY; }
            uint64_t left = src.stm_exact ? src.stm_left : ~0ull;
            while (left) {
                size_t want = left < CHUNK ? (size_t)left : CHUNK, got = 0;
                HRESULT rhr = tt_istream_read_exact(src.stm, chunk->data(), want, &got, S_FALSE);
                if (rhr == E_OUTOFMEMORY && got == 0) { tt_http_end_upload(r); return E_OUTOFMEMORY; }
                if (got) {
                    HRESULT whr = write_piece(chunk->data(), got);
                    if (whr < 0) { tt_http_end_upload(r); return whr; }
                    if (src.stm_exact) left -= got;
                }
                if (rhr != S_OK) break;
            }
            tt_http_end_upload(r);
            return S_OK;
        }
        return S_OK;
    }
    /* stop the asynchronous transfer of this request (its worker finishes on its own) and drop its
     * undelivered changes; mu held */
    void cancel_locked()
    {
        gen++;
        pending.clear();
        if (cur) tt_http_cancel(cur);
        cur = NULL;
        xfer_done = true; completed = false;
        pthread_cond_broadcast(&done_cv);
    }
    /* the transfer for the request set up by open(); mu held */
    HRESULT start_locked(const BodySource &src, tt_http_req **out)
    {
        *out = NULL;
        if (state != LOADING || !xfer_done) return E_FAIL;
        tt_http_req *r = new (std::nothrow) tt_http_req();
        if (!r) return E_OUTOFMEMORY;
        auto copy_s = [](std::string &dst, const std::string &src) -> bool {
            if (!tt::try_str_reserve(dst, src.size())) return false;
            dst.assign(src);
            return true;
        };
        if (!copy_s(r->method, method) || !copy_s(r->url, url) || !copy_s(r->user, user) ||
            !copy_s(r->pass, pass) || !copy_s(r->proxy, proxy) || !copy_s(r->proxy_user, proxy_user) ||
            !copy_s(r->proxy_pass, proxy_pass) || !tt::try_vec_grow(r->headers, headers.size() + 3u)) {
            delete r;
            return E_OUTOFMEMORY;
        }
        for (const auto &hp : headers) {
            std::string k, v;
            if (!copy_s(k, hp.first) || !copy_s(v, hp.second)) { delete r; return E_OUTOFMEMORY; }
            r->headers.push_back({ std::move(k), std::move(v) });
        }
        auto has_hdr = [&](const char *nm) {
            for (const auto &p : r->headers) if (!strcasecmp(p.first.c_str(), nm)) return true;
            return false;
        };
        if (!site_url.empty() && site_url.find_first_of("\r\n") == std::string::npos && !has_hdr("Referer")) {
            std::string sv;
            if (!copy_s(sv, site_url)) { delete r; return E_OUTOFMEMORY; }
            r->headers.push_back({ "Referer", std::move(sv) });
        }
        if (src.is_text && src.has_body() && !has_hdr("Content-Type")) {
            std::string ct;
            if (!tt::try_str_reserve(ct, 24u)) { delete r; return E_OUTOFMEMORY; }
            ct.assign("text/plain;charset=UTF-8");
            r->headers.push_back({ "Content-Type", std::move(ct) });
        }
        if (!tt::try_str_reserve(r->agent, 60u)) { delete r; return E_OUTOFMEMORY; }
        r->agent = "Mozilla/4.0 (compatible; Win32; WinHttp.WinHttpRequest.5)";
        r->connect_ms = timeout_connect; r->send_ms = timeout_send; r->recv_ms = timeout_recv;
        /* SXH_SERVER_CERT_IGNORE_*: each flag drops one check, the default verifies everything */
        tt_http_apply_sec_flags(r, cert_flags);
        r->decompress = true;
        /* Drop caller-supplied Content-Length so wire framing matches actual body and never conflicts with TE (SIB-H14C-2). */
        for (auto it = r->headers.begin(); it != r->headers.end(); ) {
            if (!strcasecmp(it->first.c_str(), "Content-Length")) it = r->headers.erase(it);
            else ++it;
        }
        if (src.chunked) {
            tt_http_set_upload_size(r, 0, true);
        } else if (src.has_body() || method == "POST" || method == "PUT") {
            uint64_t total = src.known_size();
            tt_http_set_upload_size(r, total, false);
            if (!total && !has_hdr("Transfer-Encoding")) r->headers.push_back({ "Content-Length", "0" });
        }
        if (!src.needs_streaming()) {
            if (src.kind == BodySource::BYTES && !src.bytes.empty()) {
                if (!tt_http_write(r, src.bytes.data(), src.bytes.size())) { delete r; return E_OUTOFMEMORY; }
            }
        }
        if (!tt_http_start(r)) { HRESULT hr = send_error(tt_http_get_err(r)); delete r; return hr; }
        *out = r;
        return S_OK;
    }
    struct HeaderSnap {
        long status = 0;
        std::string status_text, raw_headers;
        std::vector<std::pair<std::string, std::string>> resp;
    };
    /* snapshot status and headers under r->mu (never nested with mu) */
    static bool snapshot_headers(tt_http_req *r, HeaderSnap &h)
    {
        std::string raw;
        {
            tt::SysvScopedLock rl(r->mu);
            h.status = r->status;
            if (!msxml_copy_str(h.status_text, r->status_text) ||
                !msxml_copy_str(raw, r->raw) ||
                (!r->resp.empty() && !tt::try_vec_grow(h.resp, r->resp.size())))
                return false;
            for (const auto &hp : r->resp) {
                std::string k, v;
                if (!msxml_copy_str(k, hp.first) || !msxml_copy_str(v, hp.second)) return false;
                h.resp.push_back({ std::move(k), std::move(v) });
            }
        }
        /* getAllResponseHeaders: the header lines without the status line, each ending in CRLF */
        size_t eol = raw.find("\r\n");
        if (eol != std::string::npos) {
            size_t start = eol + 2u, len = raw.size() - start;
            if (!tt::try_str_reserve(h.raw_headers, len)) return false;
            h.raw_headers.assign(raw, start, len);
        }
        while (h.raw_headers.size() >= 4 && !h.raw_headers.compare(h.raw_headers.size() - 4, 4, "\r\n\r\n")) h.raw_headers.resize(h.raw_headers.size() - 2);
        return true;
    }
    void apply_headers_locked(HeaderSnap &h)
    {
        status = h.status;
        status_text.swap(h.status_text);
        resp.swap(h.resp);
        raw_headers.swap(h.raw_headers);
    }
    /* the body to the end into a fallible TryBuf; S_OK, E_OUTOFMEMORY, or the transfer's error */
    HRESULT read_body(tt_http_req *r, tt::TryBuf &data)
    {
        std::unique_ptr<char[]> buf(new (std::nothrow) char[65536]);
        if (!buf) return E_OUTOFMEMORY;
        const size_t cap = xhr_max_body();
        for (;;) {
            long n = tt_http_read(r, buf.get(), 65536, true);
            if (n < 0) return send_error(tt_http_get_err(r));
            if (!n) return S_OK;
            size_t got = (size_t)n;
            if (got > cap || data.size() > cap - got || !data.append(buf.get(), got))
                return E_OUTOFMEMORY;
        }
    }
    HRESULT WINAPI send(VARIANT b) override
    {
        tt::SelfPin<HttpRequest> pin(this);
        bool as = false;
        {
            tt::SysvScopedLock l(mu);
            if (state != LOADING || !xfer_done) return version >= 6 ? (HRESULT)0xc00c023e : E_FAIL;
            as = async_mode;
        }
        /* prepare the request body and ensure the message window outside mu: prepare_body may invoke
         * guest IStream/IDispatch/MSXML methods and thread_window calls CreateWindowExW */
        tt::CallRefs body_refs;
        BodySource src;
        HRESULT hr_body = prepare_body(b, src, body_refs);
        if (hr_body < 0) return hr_body;
        HWND w = as ? thread_window() : NULL;
        tt_http_req *r = NULL;
        unsigned g = 0;
        long send_tmo = 0;
        /* guard cur/xfer_done/r against guest SEH unwind in IStream::Read or onreadystatechange. Armed under mu with
         * xfer_done = false and ended under mu with xfer_done = true: a TerminateThread between the two left
         * xfer_done false for good (H48-TER-07) */
        drain_retired_send_guards();
        SyncSendGuard *sg = nullptr;
        tt::UnwindUndo send_end_undo(nullptr, [](void *p) {
            auto *s = static_cast<SyncSendGuard *>(p);
            if (!s) return;
            if (!s->cleared) {
                tt::PlainLock l(s->self->mu);
                if (s->self->gen == s->gen) {
                    s->self->cur = NULL;
                    s->self->xfer_done = true;
                    s->self->completed = false;
                    s->self->state = UNINITIALIZED;
                    s->self->body.drop_front(s->self->body.size());
                    pthread_cond_broadcast(&s->self->done_cv);
                }
            }
            if (tt_unwind_ending && s->req) tt_http_cancel_plain(s->req);
            SyncSendGuard *h = __atomic_load_n(&retired_send_guards, __ATOMIC_RELAXED);
            do { s->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_send_guards, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_msxml_http_send_drain_hook);
        }, /*at_end=*/true);
        for (;;) {
            bool need_wnd = false;
            {
                tt::SysvScopedLock l(mu);
                if (state != LOADING || !xfer_done) return version >= 6 ? (HRESULT)0xc00c023e : E_FAIL;
                if (async_mode && !w) {
                    need_wnd = true;
                } else {
                    HRESULT hr = start_locked(src, &r);
                    if (hr < 0) return hr;
                    as = async_mode;
                    send_tmo = timeout_send;
                    if (as && !src.needs_streaming()) {
                        Job *j = w ? new (std::nothrow) Job{ this, r, gen, w } : NULL;
                        AddRef();   /* the worker's reference, handed back to this thread with its last change */
                        if (j && tt::http_reader_pool_submit(worker, j)) {
                            cur = r; xfer_done = false; sender = pthread_self();
                            return S_OK;
                        }
                        __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);   /* we hold another: not the last */
                        l.unlock();
                        delete j;
                        tt_http_stop(r); delete r;
                        return E_OUTOFMEMORY;
                    }
                    /* sync or async-with-streaming: register cur/xfer_done/g atomically under the same lock as start_locked() */
                    sg = new (std::nothrow) SyncSendGuard{ this, r, gen, false };
                    if (!sg) {
                        state = UNINITIALIZED;
                        pthread_cond_broadcast(&done_cv);
                        l.unlock();
                        tt_http_stop(r);
                        delete r;
                        return E_OUTOFMEMORY;
                    }
                    cur = r; xfer_done = false; g = gen;
                    send_end_undo.held(sg);
                    if (as) sender = pthread_self();
                    break;
                }
            }
            if (need_wnd) {
                w = thread_window();
                if (!w) return E_OUTOFMEMORY;
            }
        }
        tt::UnwindUndo send_stop_undo(sg, [](void *p) {
            auto *s = static_cast<SyncSendGuard *>(p);
            {
                tt::SysvScopedLock l(s->self->mu);
                if (s->self->gen == s->gen) {
                    s->self->cur = NULL;
                    s->self->xfer_done = true;
                    s->self->completed = false;
                    s->self->state = UNINITIALIZED;
                    s->self->body = tt::TryBuf();
                    pthread_cond_broadcast(&s->self->done_cv);
                }
                s->cleared = true;
            }
            if (s->req) {
                tt_http_stop(s->req);
                tt_http_req *req = nullptr;
                {
                    tt::NoSuspend ns;
                    req = s->req;
                    s->req = nullptr;
                }
                delete req;
            }
        }, /*at_end=*/false);

        auto live = [&] { return gen == g; };   /* mu held */
        HRESULT hr = S_OK;
        if (src.needs_streaming())
            hr = stream_body(r, src, send_tmo);

        if (as) {
            /* Async streaming upload finished on the caller's thread: hand off response waiting to worker */
            if (hr >= 0) {
                tt::SysvScopedLock l(mu);
                if (!live()) {
                    hr = transfer_error(TT_HTTP_CANCELLED);
                } else {
                    Job *j = w ? new (std::nothrow) Job{ this, r, g, w } : NULL;
                    AddRef();
                    if (j && tt::http_reader_pool_submit(worker, j)) {
                        sg->cleared = true;
                        sg->req = nullptr;
                        send_stop_undo.end();
                        send_end_undo.end();
                        delete sg;
                        l.unlock();
                        return S_OK;
                    }
                    __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
                    delete j;
                    hr = E_OUTOFMEMORY;
                }
            }
            {
                tt::SysvScopedLock l(mu);
                if (live()) { cur = NULL; xfer_done = true; completed = false; state = UNINITIALIZED; body = tt::TryBuf(); pthread_cond_broadcast(&done_cv); }
                send_stop_undo.end();
                send_end_undo.end();
                delete sg;
            }
            tt_http_stop(r);
            delete r;
            return hr;
        }

        /* synchronous: abort() or open() from another thread (or a callback) cancels the transfer through
         * `cur` and bumps the generation; nothing of this request is stored after that */
        if (hr >= 0) {
            if (!tt_http_wait_headers(r)) hr = send_error(tt_http_get_err(r));
            else {
                HeaderSnap hs;
                if (!snapshot_headers(r, hs)) {
                    hr = E_OUTOFMEMORY;
                } else {
                    bool go;
                    { tt::SysvScopedLock l(mu); go = live(); if (go) apply_headers_locked(hs); }
                    if (go) set_state(LOADED);
                    { tt::SysvScopedLock l(mu); go = live(); }
                    if (go) set_state(INTERACTIVE);
                    tt::TryBuf rdata;
                    { tt::SysvScopedLock l(mu); go = live(); }
                    if (go) hr = read_body(r, rdata);
                    tt::SysvScopedLock l(mu);
                    if (live() && hr >= 0) body.swap(rdata);
                }
            }
        }
        bool mine;
        {
            tt::SysvScopedLock l(mu);
            mine = live();
            if (mine) { cur = NULL; xfer_done = true; completed = hr >= 0; pthread_cond_broadcast(&done_cv); }
            if (mine && hr < 0) { state = UNINITIALIZED; body = tt::TryBuf(); }
            send_stop_undo.end();
            send_end_undo.end();
            delete sg;
        }
        tt_http_stop(r);
        delete r;
        if (!mine) return hr < 0 ? hr : transfer_error(TT_HTTP_CANCELLED);   /* aborted */
        if (hr < 0) return hr;
        set_state(COMPLETE);
        return S_OK;
    }
    /* ---- asynchronous requests ---- */
    struct Job { HttpRequest *self; tt_http_req *r; unsigned gen; HWND wnd; };
    /* the worker: a native thread, it touches no Windows state and calls no application code */
    static void worker(void *arg)
    {
        Job *j = (Job *)arg;
        HttpRequest *x = j->self;
        tt_http_req *r = j->r;
        HWND wnd = j->wnd;
        HRESULT hr = S_OK;
        if (!tt_http_wait_headers(r)) hr = transfer_error(tt_http_get_err(r));
        else {
            HeaderSnap hs;
            bool live = false;
            if (!snapshot_headers(r, hs)) {
                hr = E_OUTOFMEMORY;
            } else {
                {
                    tt::SysvScopedLock l(x->mu);
                    live = j->gen == x->gen;
                    if (live) {
                        x->apply_headers_locked(hs);
                        if (msxml_deque_probe(x->pending, 2u)) {
                            x->pending.push_back(LOADED);
                            x->pending.push_back(INTERACTIVE);
                        } else if (msxml_deque_probe(x->pending, 1u)) {
                            x->pending.push_back(INTERACTIVE);
                        }
                    }
                }
                if (live) {
                    x->AddRef();   /* released by the window procedure on the sending thread */
                    if (!xhr_post_state(wnd, 0, x))
                        __atomic_sub_fetch(&x->refs, 1, __ATOMIC_ACQ_REL);
                }
                tt::TryBuf rdata;
                if (live) {
                    HRESULT rhr = x->read_body(r, rdata);
                    if (rhr < 0) hr = rhr;
                }
                if (live) {
                    tt::SysvScopedLock l(x->mu);
                    if (j->gen == x->gen && hr >= 0) x->body.swap(rdata);
                }
            }
        }
        {
            tt::SysvScopedLock l(x->mu);
            if (j->gen == x->gen) {
                /* a failed transfer completes too: status is the WinINet/WinHTTP error number (12029, 12007, ...) */
                if (hr < 0) { x->status = hr & 0xffff; x->status_text.clear(); x->resp.clear(); x->raw_headers.clear(); x->body = tt::TryBuf(); }
                if (msxml_deque_probe(x->pending, 1u))
                    x->pending.push_back(COMPLETE);
                else if (!x->pending.empty())
                    x->pending.back() = COMPLETE;
                x->cur = NULL; x->xfer_done = true; x->completed = true;
                pthread_cond_broadcast(&x->done_cv);
            }
        }
        tt_http_stop(r);
        delete r;
        delete j;
        /* the worker's own reference goes back to the sending thread strictly after unlocking x->mu
         * (a final Release may destroy x and call the application's sink); when the window is gone it
         * is leaked rather than released on this native thread */
        xhr_post_state(wnd, 1, x);
    }
    /* the queued changes, in order, each with its callback; on the sending thread */
    void deliver()
    {
        tt::SelfPin<HttpRequest> pin(this);
        drain_retired_sink_pins();
        for (;;) {
            IDispatch *d = NULL;
            SinkPinRec *rec = NULL;
            uint64_t self = tt_fiber_id();
            tt::UnwindUndo deliv_unwind(nullptr, [](void *p) {
                if (!p) return;
                auto *x = static_cast<HttpRequest *>(p);
                tt_mutex_lock_plain(&x->mu);
                x->delivering--;
                tt_mutex_unlock_plain(&x->mu);
            }, true);
            tt::UnwindUndo pin_unwind(nullptr, sink_pin_undo, true);
            {
                tt::SysvScopedLock l(mu);
                if (pending.empty()) return;
                state = pending.front(); pending.pop_front();
                d = sink;
                if (d) {
                    rec = new (std::nothrow) SinkPinRec{ this, d, self };
                    if (rec && tt::try_vec_grow(sink_pinners, sink_pinners.size() + 1u)) {
                        sink_pinners.push_back(rec);
                        pin_unwind.held(rec);
                    } else {
                        delete rec;
                        rec = NULL;
                        d = NULL;
                    }
                }
                delivering++;
                deliv_unwind.held(this);
            }
            if (d) {
                tt::UnwindUndo d_unwind(nullptr, [](void *p) {
                    if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IDispatch *>(p)->Release(); }
                });
                { tt::AppCall app; d->AddRef(); }
                d_unwind.held(d);
                {
                    tt::SysvScopedLock l(mu);
                    unpin_sink_rec_locked(rec);
                    pin_unwind.end();
                }
                delete rec;
                fire(d);
                d_unwind.end();
                { tt::AppCall app; d->Release(); }
            }
            tt::SysvScopedLock l(mu);
            delivering--;
            deliv_unwind.end();
        }
    }
    /* a poller without a message loop: deliver what is pending now (on the sending thread, not from
     * inside a callback) */
    void deliver_if_polled()
    {
        tt_undo_left_below();
        { tt::SysvScopedLock l(mu); if (pending.empty() || delivering || !pthread_equal(sender, pthread_self())) return; }
        deliver();
    }
    /* ServerXMLHTTP reports WinHTTP's errors; XMLHTTP (WinINet/urlmon on Windows) a host it cannot
     * reach as INET_E_RESOURCE_NOT_FOUND ("The system cannot locate the resource specified") */
    HRESULT send_error(tt_http_err e)
    {
        if (!server && (e == TT_HTTP_RESOLVE || e == TT_HTTP_CONNECT)) return (HRESULT)0x800C0005;
        return transfer_error(e);
    }
    HRESULT WINAPI abort() override
    {
        tt::SysvScopedLock l(mu);
        cancel_locked();   /* an asynchronous transfer stops; its pending changes are dropped */
        state = UNINITIALIZED;
        body = tt::TryBuf(); resp.clear(); raw_headers.clear(); status = 0; status_text.clear();
        return S_OK;
    }
    HRESULT WINAPI get_status(LONG *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER;
        LONG st = 0;
        HRESULT hr;
        {
            tt::ScopedLock l(mu);
            st = status;
            hr = state == COMPLETE ? S_OK : (version >= 6 ? (HRESULT)0xc00c023f : E_FAIL);
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(s), (uint32_t)st)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI get_statusText(BSTR *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER;
        std::string txt;
        {
            tt::SysvScopedLock l(mu);
            if (state != COMPLETE) return version >= 6 ? (HRESULT)0xc00c023f : E_FAIL;
            if (!msxml_copy_str(txt, status_text)) return E_OUTOFMEMORY;
        }
        BSTR res = bstr(txt);
        if (!res) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(s), res)) { tt_SysFreeString(res); return E_POINTER; }
        return S_OK;
    }
    /* the charset of the Content-Type header, or "" (mu held, fallible under -fno-exceptions) */
    bool charset_locked(std::string &out) noexcept
    {
        out.clear();
        for (auto &p : resp) {
            if (strcasecmp(p.first.c_str(), "Content-Type")) continue;
            const char *c = strcasestr(p.second.c_str(), "charset=");
            if (!c) return true;
            const char *s = c + 8;
            if (*s == '"' || *s == '\'') s++;
            const char *e = s;
            while (*e && *e != '"' && *e != '\'' && *e != ';' && *e != ' ' && *e != '\t') e++;
            size_t len = (size_t)(e - s);
            if (!len) return true;
            if (!tt::try_str_reserve(out, len)) return false;
            out.assign(s, len);
            return true;
        }
        return true;
    }
    HRESULT WINAPI get_responseText(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        tt::TryBuf b;
        std::string cs;
        {
            tt::SysvScopedLock l(mu);
            if (state != COMPLETE) return version >= 6 ? (HRESULT)0xc00c023f : E_FAIL;
            if (!b.append(body.data(), body.size())) return E_OUTOFMEMORY;
            if (!charset_locked(cs)) return E_OUTOFMEMORY;
        }
        const char *bd = b.data() ? b.data() : "";
        size_t bn = b.size();
        auto put = [&](BSTR r) -> HRESULT {
            if (!r) return E_OUTOFMEMORY;
            if (!tt_poke_copy(out, &r, sizeof r)) { tt_SysFreeString(r); return E_POINTER; }
            return S_OK;
        };
        /* a byte order mark wins, then the Content-Type charset; UTF-8 otherwise */
        if (bn >= 2 && (unsigned char)bd[0] == 0xFF && (unsigned char)bd[1] == 0xFE)
            return put(tt_alloc_bstr((const WCHAR *)(bd + 2), (bn - 2) / 2));
        if (bn >= 3 && !memcmp(bd, "\xEF\xBB\xBF", 3))
            return put(bstr_n(bd + 3, bn - 3));
        if (!strcasecmp(cs.c_str(), "utf-16") || !strcasecmp(cs.c_str(), "utf-16le"))
            return put(tt_alloc_bstr((const WCHAR *)bd, bn / 2));
        if (!cs.empty() && strcasecmp(cs.c_str(), "utf-8") && strcasecmp(cs.c_str(), "us-ascii")) {
            iconv_t ic = iconv_open("UTF-8", cs.c_str());
            if (ic != (iconv_t)-1) {   /* an unknown charset falls back to UTF-8 */
                if (bn > (SIZE_MAX - 16) / 4) { iconv_close(ic); return E_OUTOFMEMORY; }
                size_t ucap = bn * 4 + 16;
                std::unique_ptr<char[]> u(new (std::nothrow) char[ucap]);
                if (!u) { iconv_close(ic); return E_OUTOFMEMORY; }
                char *in = (char *)bd, *o = u.get(); size_t il = bn, ol = ucap;
                while (il && iconv(ic, &in, &il, &o, &ol) == (size_t)-1) {
                    if (errno != EILSEQ && errno != EINVAL) break;
                    in++; il--; if (ol >= 3) { memcpy(o, "\xEF\xBF\xBD", 3); o += 3; ol -= 3; }   /* U+FFFD */
                }
                iconv_close(ic);
                return put(bstr_n(u.get(), ucap - ol));
            }
        }
        return put(bstr_n(bd, bn));
    }
    HRESULT WINAPI get_responseXML(IDispatch **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        tt::TryBuf b;
        {
            tt::SysvScopedLock l(mu);
            if (state != COMPLETE) return E_FAIL;
            if (!b.append(body.data(), body.size())) return E_OUTOFMEMORY;
        }
        /* shortcut: tt_msxml_doc_from_bytes takes std::string (msxml.cpp); pre-probe alloc and release b before libxml2 */
        std::string s;
        if (b.size()) {
            if (b.size() > s.max_size()) return E_OUTOFMEMORY;
            if (b.size() > 15 && !tt::try_alloc_probe(b.size() + 1)) return E_OUTOFMEMORY;
            std::string(b.data(), b.size()).swap(s);
            b = tt::TryBuf();
        }
        IDispatch *doc = NULL;
        HRESULT hr = tt_msxml_doc_from_bytes(s, version, &doc);
        if (hr < 0) {
            if (doc) doc->Release();
            return hr;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), doc)) {
            if (doc) doc->Release();
            return E_INVALIDARG;
        }
        return S_OK;   /* a body that is no XML gives an empty document */
    }
    HRESULT WINAPI get_responseBody(VARIANT *v) override
    {
        if (!v || !tt_poke_zero(v, sizeof(*v))) return E_INVALIDARG;
        tt::TryBuf b;
        {
            tt::SysvScopedLock l(mu);
            if (state != COMPLETE) return version >= 6 ? (HRESULT)0xc00c023f : (HRESULT)0x8000000A;   /* E_PENDING */
            if (!b.append(body.data(), body.size())) return E_OUTOFMEMORY;
        }
        if (b.size() > (size_t)UINT32_MAX) return E_OUTOFMEMORY;
        typedef SAFEARRAY *(WINAPI *vec_fn)(VARTYPE, LONG, ULONG);
        static void *vec_slot_; vec_fn const vec = (vec_fn)tt_cached_builtin(&vec_slot_, "oleaut32", "SafeArrayCreateVector");
        SAFEARRAY *sa = vec ? vec(VT_UI1, 0, (ULONG)b.size()) : NULL;
        if (!sa) return E_OUTOFMEMORY;
        if (b.size()) memcpy(sa->pvData, b.data(), b.size());
        VARIANT res{};
        res.vt = VT_ARRAY | VT_UI1; res.parray = sa;
        if (!tt_probe_poke_copy(v, &res, sizeof(res))) { tt_VariantClear(&res); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI get_responseStream(VARIANT *v) override
    {
        if (!v || !tt_poke_zero(v, sizeof(*v))) return E_INVALIDARG;
        tt::TryBuf b;
        {
            tt::SysvScopedLock l(mu);
            if (state != COMPLETE) return version >= 6 ? (HRESULT)0xc00c023f : (HRESULT)0x8000000A;   /* E_PENDING */
            if (!b.append(body.data(), body.size())) return E_OUTOFMEMORY;
        }
        typedef HRESULT (WINAPI *create_fn)(void *, BOOL, IUnknown **);
        static void *create_slot_; create_fn const create = (create_fn)tt_cached_builtin(&create_slot_, "ole32", "CreateStreamOnHGlobal");
        IUnknown *u = NULL;
        HRESULT hr = create ? create(NULL, TRUE, &u) : E_NOTIMPL;
        if (hr < 0) return hr;
        HRESULT whr = b.size() ? tt_istream_write_all(u, b.data(), b.size()) : S_OK;
        if (whr < 0) { u->Release(); return whr; }
        /* positioned at the start */
        (void)tt_istream_seek(u, 0, 0, nullptr);
        VARIANT res{};
        res.vt = VT_UNKNOWN; res.punkVal = u;
        if (!tt_probe_poke_copy(v, &res, sizeof(res))) { u->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI get_readyState(LONG *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(LONG))) return E_POINTER;
        tt::SelfPin<HttpRequest> pin(this);
        deliver_if_polled();
        LONG st = 0;
        {
            tt::SysvScopedLock l(mu);
            st = state;
        }
        if (!tt_probe_poke_copy(s, &st, sizeof(st))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI put_onreadystatechange(IDispatch *d) override
    {
        tt::SelfPin<HttpRequest> pin(this);
        if (d) {
            if (!tt_probe_com_iface(d, 7, true)) return E_INVALIDARG;
            tt::AppCall app;
            d->AddRef();
        }
        IDispatch *old = NULL;
        uint64_t self = tt_fiber_id();
        tt_undo_left_below();
        {
            tt::SysvScopedLock l(mu);
            old = sink;
            sink = d;
            if (old) {
                for (;;) {
                    if (tt_process_only_exiter()) break;
                    bool busy = false;
                    for (const SinkPinRec *p : sink_pinners) {
                        if (p->disp == old && p->fid != self) { busy = true; break; }
                    }
                    if (!busy) break;
                    tt_cond_wait_look(&sink_cv, &mu);
                }
            }
        }
        if (old) { tt::AppCall app; old->Release(); }
        return S_OK;
    }
    /* IServerXMLHTTPRequest */
    HRESULT WINAPI setTimeouts(LONG resolve, LONG connect, LONG send_ms, LONG recv) override
    {
        if (resolve < -1 || connect < -1 || send_ms < -1 || recv < -1) return E_INVALIDARG;
        tt::ScopedLock l(mu);
        int64_t c = (resolve > 0 && connect > 0) ? (int64_t)resolve + (int64_t)connect : (int64_t)connect;   /* curl's connect time includes the lookup */
        timeout_connect = c <= 0 ? 0 : (c > (int64_t)INT32_MAX ? (long)INT32_MAX : (long)c);
        timeout_send = send_ms <= 0 ? 0 : send_ms;
        timeout_recv = recv <= 0 ? 0 : recv;
        return S_OK;
    }
    /* waits up to `timeout` seconds (missing or -1: no limit) for the asynchronous transfer */
    HRESULT WINAPI waitForResponse(VARIANT timeout, VARIANT_BOOL *ok) override
    {
        if (ok) {
            VARIANT_BOOL vf = VARIANT_FALSE;
            if (!tt_probe_poke_copy(ok, &vf, sizeof(vf))) return E_POINTER;
        }
        tt::SelfPin<HttpRequest> pin(this);
        LONG secs = -1;
        VARIANT c; tt_VariantInit(&c);
        if (timeout.vt != VT_ERROR && timeout.vt != VT_EMPTY && timeout.vt != VT_NULL) {
            if (tt_VariantChangeType(&c, &timeout, 0, VT_I4) < 0) return E_INVALIDARG;
            secs = c.lVal;
        }
        bool done = false;
        {
            tt::SysvScopedLock l(mu);
            if (state == UNINITIALIZED) return E_FAIL;
            if (state == LOADING && xfer_done && !completed) return S_OK;   /* not sent */
            int64_t deadline_ns = -1;
            if (secs >= 0) {
                struct timespec now_ts;
                clock_gettime(CLOCK_MONOTONIC, &now_ts);
                int64_t now_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec;
                if ((int64_t)secs <= (INT64_MAX - now_ns) / 1000000000LL)
                    deadline_ns = now_ns + (int64_t)secs * 1000000000LL;
            }
            while (!xfer_done && !tt_process_only_exiter()) {
                if (!tt_cond_wait_look(&done_cv, &mu, deadline_ns)) break;
            }
            done = xfer_done;
        }
        if (done) deliver_if_polled();   /* the changes on their way to this thread arrive now */
        bool ready = false;
        {
            tt::SysvScopedLock l(mu);
            /* another thread than the sender sees the transfer done before the change is delivered */
            ready = done && (state == COMPLETE || completed);
        }
        VARIANT_BOOL vb = ready ? VARIANT_TRUE : VARIANT_FALSE;
        if (ok && !tt_probe_poke_copy(ok, &vb, sizeof vb)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI getOption(int opt, VARIANT *v) override
    {
        if (!v || !tt_poke_zero(v, sizeof(*v))) return E_INVALIDARG;
        std::string url_copy;
        LONG cp = 0, cf = 0;
        bool esc = false;
        {
            tt::SysvScopedLock l(mu);
            switch (opt) {
            case -1: if (!msxml_copy_str(url_copy, url)) return E_OUTOFMEMORY; break;
            case 0: cp = url_codepage; break;
            case 1: esc = escape_percent; break;
            case 2: cf = cert_flags; break;
            default: return E_INVALIDARG;
            }
        }
        VARIANT res{};
        switch (opt) {
        case -1: { BSTR bs = bstr(url_copy); if (!bs) return E_OUTOFMEMORY; res.vt = VT_BSTR; res.bstrVal = bs; break; } /* SXH_OPTION_URL */
        case 0: res.vt = VT_I4; res.lVal = cp; break;                                   /* SXH_OPTION_URL_CODEPAGE */
        case 1: res.vt = VT_BOOL; res.boolVal = esc ? VARIANT_TRUE : VARIANT_FALSE; break;   /* ESCAPE_PERCENT_IN_URL */
        case 2: res.vt = VT_I4; res.lVal = cf; break;                                   /* IGNORE_SERVER_SSL_CERT_ERROR_FLAGS */
        default: return E_INVALIDARG;
        }
        if (!tt_probe_poke_copy(v, &res, sizeof(res))) {
            if (res.vt == VT_BSTR) tt_SysFreeString(res.bstrVal);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI setOption(int opt, VARIANT v) override
    {
        tt::SelfPin<HttpRequest> pin(this);
        VARIANT c; tt_VariantInit(&c);
        switch (opt) {
        case 0: {
            if (tt_VariantChangeType(&c, &v, 0, VT_I4) < 0) return E_INVALIDARG;
            tt::SysvScopedLock l(mu);
            url_codepage = c.lVal;
            return S_OK;
        }
        case 1: {
            if (tt_VariantChangeType(&c, &v, 0, VT_BOOL) < 0) return E_INVALIDARG;
            tt::SysvScopedLock l(mu);
            escape_percent = c.boolVal != VARIANT_FALSE;
            return S_OK;
        }
        case 2: {
            if (tt_VariantChangeType(&c, &v, 0, VT_I4) < 0) return E_INVALIDARG;
            tt::SysvScopedLock l(mu);
            cert_flags = c.lVal & 0x3300;
            return S_OK;
        }
        case 3: return S_OK;   /* SXH_OPTION_SELECT_CLIENT_SSL_CERT: no client certificates */
        default: return E_INVALIDARG;   /* SXH_OPTION_URL is read-only */
        }
    }
    HRESULT WINAPI setProxy(int setting, VARIANT server_v, VARIANT bypass) override
    {
        tt::SelfPin<HttpRequest> pin(this);
        switch (setting) {
        case 0: { tt::SysvScopedLock l(mu); proxy = ""; return S_OK; }    /* SXH_PROXY_SET_PRECONFIG: the system's */
        case 1: { tt::SysvScopedLock l(mu); proxy = "-"; return S_OK; }   /* SXH_PROXY_SET_DIRECT */
        case 2: {                                                     /* SXH_PROXY_SET_PROXY */
            VARIANT c; tt_VariantInit(&c);
            if (tt_VariantChangeType(&c, &server_v, 0, VT_BSTR) < 0) return E_INVALIDARG;
            std::string p = utf8(c.bstrVal); tt_VariantClear(&c);
            if (p.empty()) p = "-";
            (void)bypass;
            tt::SysvScopedLock l(mu);
            proxy.swap(p);
            return S_OK;
        }
        default: return E_INVALIDARG;
        }
    }
    HRESULT WINAPI setProxyCredentials(BSTR user_name, BSTR password) override
    {
        std::string u, p;
        tt_wipe_on_exit<std::string> wipe_p{ p };
        HRESULT hr = peek_bstr_utf8(user_name, u, true);
        if (hr < 0) return hr;
        hr = peek_bstr_utf8(password, p, true, true);
        if (hr < 0) return hr;
        tt::SysvScopedLock l(mu);
        proxy_user.swap(u);
        proxy_pass.swap(p);
        return S_OK;
    }
};

LRESULT WINAPI xhr_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0002 /* WM_DESTROY */) {
        struct MSG_ { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; LONG pt_x, pt_y; };
        static_assert(sizeof(MSG_) == (TT_64 ? 48 : 28), "MSG ABI");
        MSG_ m{};
        while (tt_user_take_msg(&m, h, WM_XHR_STATE, WM_XHR_STATE)) {
            if (HttpRequest *x = xhr_take_msg(m.lParam)) x->Release();
        }
        return def_window_proc(h, msg, wp, lp);
    }
    if (msg != WM_XHR_STATE) return def_window_proc(h, msg, wp, lp);
    HttpRequest *x = xhr_take_msg(lp);
    if (!x) return 0;
    tt::UnwindUndo rel_u(x, [](void *p) { static_cast<HttpRequest *>(p)->Release(); });
    x->deliver();
    rel_u.end();
    x->Release();   /* the reference the posting worker took (wp 1: its own) */
    return 0;
}

template <bool SERVER, int VER> HRESULT create(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    constexpr size_t hr_probe = sizeof(HttpRequest) + 512u + 32u * sizeof(void *);
    HttpRequest *r = tt::try_alloc_probe(hr_probe) ? new (std::nothrow) HttpRequest(SERVER, VER) : nullptr;
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = r->QueryInterface(g, out);
    r->Release();
    return hr;
}

} // namespace msxh

#define HTTP_CLSID(tag, srv, ver, a, b, c, ...) static const GUID CLSID_##tag = { a, b, c, { __VA_ARGS__ } }; TT_COM_CLASS(msxml_##tag, CLSID_##tag, (msxh::create<srv, ver>))
HTTP_CLSID(XMLHTTPRequest, false, 3, 0xed8c108e, 0x4349, 0x11d2, 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8);   /* Microsoft.XMLHTTP */
HTTP_CLSID(XMLHTTP, false, 3, 0xf6d90f16, 0x9c73, 0x11d3, 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4);
HTTP_CLSID(XMLHTTP26, false, 3, 0xf5078f1e, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
HTTP_CLSID(XMLHTTP30, false, 3, 0xf5078f35, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
HTTP_CLSID(XMLHTTP60, false, 6, 0x88d96a0a, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
HTTP_CLSID(ServerXMLHTTP, true, 3, 0xafba6b42, 0x5692, 0x48ea, 0x81, 0x41, 0xdc, 0x51, 0x7d, 0xcf, 0x0e, 0xf1);
HTTP_CLSID(ServerXMLHTTP30, true, 3, 0xafb40ffd, 0xb609, 0x40a3, 0x98, 0x28, 0xf8, 0x8b, 0xbe, 0x11, 0xe4, 0xe3);
HTTP_CLSID(ServerXMLHTTP60, true, 6, 0x88d96a0b, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void msxml_http_progids(void)
{
    tt_com_register_progid("Microsoft.XMLHTTP", &CLSID_XMLHTTPRequest);
    tt_com_register_progid("Msxml2.XMLHTTP", &CLSID_XMLHTTP);
    tt_com_register_progid("Msxml2.XMLHTTP.2.6", &CLSID_XMLHTTP26);
    tt_com_register_progid("Msxml2.XMLHTTP.3.0", &CLSID_XMLHTTP30);
    tt_com_register_progid("Msxml2.XMLHTTP.6.0", &CLSID_XMLHTTP60);
    tt_com_register_progid("Msxml2.ServerXMLHTTP", &CLSID_ServerXMLHTTP);
    tt_com_register_progid("Msxml2.ServerXMLHTTP.3.0", &CLSID_ServerXMLHTTP30);
    tt_com_register_progid("Msxml2.ServerXMLHTTP.6.0", &CLSID_ServerXMLHTTP60);
}
