/*
 * msxml3/msxml6: XMLHTTP and ServerXMLHTTP (IXMLHTTPRequest, IServerXMLHTTPRequest2) on the shared
 * HTTP engine (src/http.cpp, libcurl), for installers, launchers and scripts that fetch over HTTP.
 *
 * send() runs the transfer to the end before it returns, also for async requests: readyState goes
 * 1 -> 2 -> 3 -> 4 inside send() and onreadystatechange is called on the caller's thread for each
 * step, so polling (readyState, waitForResponse) and callback users both see a completed request.
 * IDispatch is present for layout; late binding is not supported (as for the DOM objects).
 */
#include "oleauto.h"
#include "http.h"
#include <string>
#include <vector>
#include <iconv.h>
#include <errno.h>

using tt::IUnknown;

/* msxml.cpp: a DOMDocument (IDispatch) loaded from response bytes; S_FALSE when they do not parse */
HRESULT tt_msxml_doc_from_bytes(const std::string &bytes, IDispatch **out);
/* msxml.cpp: one of our DOM documents saved as bytes (its declaration's encoding), or false */
bool tt_msxml_doc_bytes(IUnknown *u, std::string *out);

namespace msxh {

#define XH_GUID(name, a, b, c, ...) static const GUID name = { a, b, c, { __VA_ARGS__ } }
XH_GUID(IID_IUnknown_, 0x00000000, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
XH_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
XH_GUID(IID_IStream_, 0x0000000c, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
XH_GUID(IID_ISequentialStream_, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
XH_GUID(IID_XMLHTTPRequest, 0xed8c108d, 0x4349, 0x11d2, 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8);
XH_GUID(IID_ServerXMLHTTPRequest, 0x2e9196bf, 0x13ba, 0x4dd4, 0x91, 0xca, 0x6c, 0x57, 0x1f, 0x28, 0x14, 0x95);
XH_GUID(IID_ServerXMLHTTPRequest2, 0x2e01311b, 0xc322, 0x4b0a, 0xbd, 0x77, 0xb9, 0x0c, 0xfd, 0xc8, 0xdc, 0xe7);
static const GUID GUID_NULL_ = {};

#define M virtual HRESULT WINAPI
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
#undef M

bool same(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }
std::string utf8(const WCHAR *w) { if (!w) return ""; char *u = tt_w2u(w, -1); std::string s(u); free(u); return s; }
BSTR bstr(const std::string &s) { WCHAR *w = tt_u2w(s.c_str(), (int)s.size()); BSTR b = tt_SysAllocStringLen(w, (UINT)tt_wcslen(w)); free(w); return b; }
HRESULT from_win32(DWORD e) { return (HRESULT)(0x80070000 | (e & 0xffff)); }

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
    case TT_HTTP_REDIRECT: return from_win32(12156);
    case TT_HTTP_CANCELLED: return from_win32(12017);
    default: return from_win32(12004);
    }
}

enum { UNINITIALIZED, LOADING, LOADED, INTERACTIVE, COMPLETE };   /* readyState (msxml's names: open = 1) */

struct HttpRequest final : IServerXMLHTTPRequest2 {
    LONG refs = 1;
    bool server;                       /* ServerXMLHTTP: IServerXMLHTTPRequest(2) */
    pthread_mutex_t mu = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    LONG state = UNINITIALIZED;
    std::string method, url, user, pass;
    std::vector<std::pair<std::string, std::string>> headers;
    IDispatch *sink = NULL;
    long status = 0; std::string status_text, raw_headers, body;
    std::vector<std::pair<std::string, std::string>> resp;
    long timeout_connect = 60000, timeout_recv = 30000;
    LONG cert_flags = 0;               /* SXH_OPTION_IGNORE_SERVER_SSL_CERT_ERROR_FLAGS */
    LONG url_codepage = 65001;         /* SXH_OPTION_URL_CODEPAGE */
    bool escape_percent = false;       /* SXH_OPTION_ESCAPE_PERCENT_IN_URL */
    std::string proxy;                 /* "": environment/system, "-": direct */
    explicit HttpRequest(bool srv) : server(srv) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (same(iid, IID_IUnknown_) || same(iid, IID_IDispatch_) || same(iid, IID_XMLHTTPRequest) ||
            (server && (same(iid, IID_ServerXMLHTTPRequest) || same(iid, IID_ServerXMLHTTPRequest2)))) { AddRef(); *out = this; return S_OK; }
        *out = NULL;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) { if (sink) sink->Release(); delete this; }
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (n) *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override { if (t) *t = NULL; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

    /* a new readyState; the sink is called without the lock (it may call back into us) */
    void set_state(LONG s)
    {
        IDispatch *d;
        { tt::ScopedLock l(mu); state = s; d = sink; if (d) d->AddRef(); }
        if (!d) return;
        DISPPARAMS p = {};
        VARIANT res; tt_VariantInit(&res);
        d->Invoke(0, GUID_NULL_, 0, 1 /* DISPATCH_METHOD */, &p, &res, NULL, NULL);
        tt_VariantClear(&res);
        d->Release();
    }

    HRESULT WINAPI open(BSTR m, BSTR u, VARIANT async, VARIANT usr, VARIANT pwd) override
    {
        if (!m || !u) return E_INVALIDARG;
        std::string mm = utf8(m), uu = utf8(u);
        if (mm.empty() || mm.find_first_of(" \t\r\n") != std::string::npos) return E_INVALIDARG;
        size_t colon = uu.find("://");
        std::string scheme = colon == std::string::npos ? "" : uu.substr(0, colon);
        for (char &c : scheme) c = (char)tolower((unsigned char)c);
        if (colon == std::string::npos || colon == 0) return from_win32(12005);   /* ERROR_WINHTTP_INVALID_URL */
        if (scheme != "http" && scheme != "https") return from_win32(12006);      /* ERROR_WINHTTP_UNRECOGNIZED_SCHEME */
        VARIANT c; tt_VariantInit(&c);
        std::string un, pw;
        if (usr.vt != VT_ERROR && usr.vt != VT_EMPTY && usr.vt != VT_NULL && tt_VariantChangeType(&c, &usr, 0, VT_BSTR) >= 0) { un = utf8(c.bstrVal); tt_VariantClear(&c); }
        if (pwd.vt != VT_ERROR && pwd.vt != VT_EMPTY && pwd.vt != VT_NULL && tt_VariantChangeType(&c, &pwd, 0, VT_BSTR) >= 0) { pw = utf8(c.bstrVal); tt_VariantClear(&c); }
        {
            tt::ScopedLock l(mu);
            for (char &ch : mm) ch = (char)toupper((unsigned char)ch);   /* "get" is sent as GET */
            method = mm; url = uu; user = un; pass = pw;
            headers.clear(); resp.clear(); body.clear(); raw_headers.clear(); status = 0; status_text.clear();
        }
        (void)async;   /* see the file comment: transfers complete inside send() */
        set_state(LOADING);
        return S_OK;
    }
    HRESULT WINAPI setRequestHeader(BSTR h, BSTR v) override
    {
        if (!h || !*h) return E_INVALIDARG;
        tt::ScopedLock l(mu);
        if (state != LOADING) return E_FAIL;
        if (!v) return E_INVALIDARG;
        std::string hh = utf8(h), vv = utf8(v);
        if (hh.find_first_of(":\r\n") != std::string::npos || vv.find_first_of("\r\n") != std::string::npos) return E_INVALIDARG;
        for (auto &p : headers)   /* a header set twice is sent once with both values */
            if (!strcasecmp(p.first.c_str(), hh.c_str())) { p.second += ", " + vv; return S_OK; }
        headers.push_back({ hh, vv });
        return S_OK;
    }
    HRESULT WINAPI getResponseHeader(BSTR h, BSTR *v) override
    {
        if (!h) return E_INVALIDARG;
        if (!v) return E_POINTER;
        tt::ScopedLock l(mu);
        *v = NULL;
        if (state < LOADED) return E_FAIL;
        std::string hh = utf8(h), all;
        bool found = false;
        for (auto &p : resp)
            if (!strcasecmp(p.first.c_str(), hh.c_str())) { if (found) all += ", "; all += p.second; found = true; }
        if (!found) { *v = tt_SysAllocStringLen(NULL, 0); return S_FALSE; }
        *v = bstr(all);
        return S_OK;
    }
    HRESULT WINAPI getAllResponseHeaders(BSTR *v) override
    {
        if (!v) return E_POINTER;
        tt::ScopedLock l(mu);
        *v = NULL;
        if (state < LOADED) return E_FAIL;
        *v = bstr(raw_headers);
        return S_OK;
    }
    /* the request body: text (UTF-8), bytes, one of our documents, or a stream */
    static HRESULT body_bytes(const VARIANT &in, std::string &out)
    {
        VARIANT v = in;
        if (v.vt == (VT_VARIANT | VT_BYREF) && v.pvarVal) v = *v.pvarVal;
        switch (v.vt) {
        case VT_EMPTY: case VT_NULL: case VT_ERROR: return S_OK;
        case VT_BSTR: out = utf8(v.bstrVal); return S_OK;
        case VT_ARRAY | VT_UI1: case VT_ARRAY | VT_I1:
            if (v.parray) out.assign((const char *)v.parray->pvData, v.parray->rgsabound[0].cElements);
            return S_OK;
        case VT_UNKNOWN: case VT_DISPATCH: {
            if (!v.punkVal) return S_OK;
            if (tt_msxml_doc_bytes(v.punkVal, &out)) return S_OK;
            ISequentialStream_ *st = NULL;
            if (v.punkVal->QueryInterface(IID_IStream_, (void **)&st) < 0 && v.punkVal->QueryInterface(IID_ISequentialStream_, (void **)&st) < 0) return E_INVALIDARG;
            char buf[65536]; ULONG got = 0;
            while (st->Read(buf, sizeof buf, &got) >= 0 && got) { out.append(buf, got); got = 0; }
            st->Release();
            return S_OK;
        }
        default: {
            VARIANT c; tt_VariantInit(&c);
            if (tt_VariantChangeType(&c, &v, 0, VT_BSTR) < 0) return E_INVALIDARG;
            out = utf8(c.bstrVal); tt_VariantClear(&c);
            return S_OK;
        }
        }
    }
    HRESULT WINAPI send(VARIANT b) override
    {
        tt_http_req *r = new tt_http_req();
        {
            tt::ScopedLock l(mu);
            if (state != LOADING) { delete r; return E_FAIL; }
            std::string data;
            HRESULT hr = body_bytes(b, data);
            if (hr < 0) { delete r; return hr; }
            r->method = method; r->url = url; r->user = user; r->pass = pass;
            r->headers = headers;
            r->agent = "Mozilla/4.0 (compatible; Win32; WinHttp.WinHttpRequest.5)";
            r->connect_ms = timeout_connect; r->recv_ms = timeout_recv;
            r->verify = (cert_flags & 0x3300) != 0x3300;   /* SXH_SERVER_CERT_IGNORE_ALL_SERVER_ERRORS */
            r->proxy = proxy;
            r->decompress = true;
            if (!data.empty() || method == "POST" || method == "PUT") {
                r->upload_total = data.size();
                if (!r->upload_total) r->headers.push_back({ "Content-Length", "0" });
            }
            if (!tt_http_start(r)) { HRESULT e = send_error(r->err); delete r; return e; }
            if (!data.empty()) tt_http_write(r, data.data(), data.size());
        }
        HRESULT hr = S_OK;
        if (!tt_http_wait_headers(r)) hr = send_error(r->err);
        else {
            {
                tt::ScopedLock l(mu);
                status = r->status; status_text = r->status_text; resp = r->resp;
                /* getAllResponseHeaders: the header lines without the status line, each ending in CRLF */
                size_t eol = r->raw.find("\r\n");
                raw_headers = eol == std::string::npos ? std::string() : r->raw.substr(eol + 2);
                while (raw_headers.size() >= 4 && !raw_headers.compare(raw_headers.size() - 4, 4, "\r\n\r\n")) raw_headers.resize(raw_headers.size() - 2);
            }
            set_state(LOADED);
            set_state(INTERACTIVE);
            std::string data; char buf[65536];
            for (;;) {
                long n = tt_http_read(r, buf, sizeof buf, true);
                if (n < 0) { hr = send_error(r->err); break; }
                if (!n) break;
                data.append(buf, (size_t)n);
            }
            tt::ScopedLock l(mu);
            body.swap(data);
        }
        tt_http_stop(r);
        delete r;
        if (hr < 0) { tt::ScopedLock l(mu); state = UNINITIALIZED; return hr; }
        set_state(COMPLETE);
        return S_OK;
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
        tt::ScopedLock l(mu);
        state = UNINITIALIZED;   /* transfers finish inside send(): nothing runs in the background */
        body.clear(); resp.clear(); raw_headers.clear(); status = 0; status_text.clear();
        return S_OK;
    }
    HRESULT WINAPI get_status(LONG *s) override
    {
        if (!s) return E_POINTER;
        tt::ScopedLock l(mu);
        *s = status;
        return state == COMPLETE ? S_OK : E_FAIL;
    }
    HRESULT WINAPI get_statusText(BSTR *s) override
    {
        if (!s) return E_POINTER;
        tt::ScopedLock l(mu);
        if (state != COMPLETE) return E_FAIL;
        *s = bstr(status_text);
        return S_OK;
    }
    /* the charset of the Content-Type header, or "" */
    std::string charset()
    {
        for (auto &p : resp) {
            if (strcasecmp(p.first.c_str(), "Content-Type")) continue;
            const char *c = strcasestr(p.second.c_str(), "charset=");
            if (!c) return "";
            std::string cs = c + 8;
            if (!cs.empty() && (cs[0] == '"' || cs[0] == '\'')) cs = cs.substr(1);
            size_t e = cs.find_first_of("\"'; \t");
            return e == std::string::npos ? cs : cs.substr(0, e);
        }
        return "";
    }
    HRESULT WINAPI get_responseText(BSTR *out) override
    {
        if (!out) return E_POINTER;
        tt::ScopedLock l(mu);
        if (state != COMPLETE) return E_FAIL;
        const std::string &b = body;
        /* a byte order mark wins, then the Content-Type charset; UTF-8 otherwise */
        if (b.size() >= 2 && (unsigned char)b[0] == 0xFF && (unsigned char)b[1] == 0xFE) { *out = tt_SysAllocStringLen((const WCHAR *)(b.data() + 2), (UINT)((b.size() - 2) / 2)); return S_OK; }
        if (b.size() >= 3 && !b.compare(0, 3, "\xEF\xBB\xBF")) { *out = bstr(b.substr(3)); return S_OK; }
        std::string cs = charset();
        if (!strcasecmp(cs.c_str(), "utf-16") || !strcasecmp(cs.c_str(), "utf-16le")) { *out = tt_SysAllocStringLen((const WCHAR *)b.data(), (UINT)(b.size() / 2)); return S_OK; }
        if (!cs.empty() && strcasecmp(cs.c_str(), "utf-8") && strcasecmp(cs.c_str(), "us-ascii")) {
            iconv_t ic = iconv_open("UTF-8", cs.c_str());
            if (ic != (iconv_t)-1) {   /* an unknown charset falls back to UTF-8 */
                std::string u(b.size() * 4 + 16, '\0');
                char *in = (char *)b.data(), *o = &u[0]; size_t il = b.size(), ol = u.size();
                while (il && iconv(ic, &in, &il, &o, &ol) == (size_t)-1) {
                    if (errno != EILSEQ && errno != EINVAL) break;
                    in++; il--; if (ol >= 3) { memcpy(o, "\xEF\xBF\xBD", 3); o += 3; ol -= 3; }   /* U+FFFD */
                }
                iconv_close(ic);
                u.resize(u.size() - ol);
                *out = bstr(u);
                return S_OK;
            }
        }
        *out = bstr(b);
        return S_OK;
    }
    HRESULT WINAPI get_responseXML(IDispatch **out) override
    {
        if (!out) return E_INVALIDARG;
        std::string b;
        { tt::ScopedLock l(mu); if (state != COMPLETE) return E_FAIL; b = body; }
        HRESULT hr = tt_msxml_doc_from_bytes(b, out);
        return hr < 0 ? hr : S_OK;   /* a body that is no XML gives an empty document */
    }
    HRESULT WINAPI get_responseBody(VARIANT *v) override
    {
        if (!v) return E_INVALIDARG;
        tt_VariantInit(v);
        tt::ScopedLock l(mu);
        if (state != COMPLETE) return (HRESULT)0x8000000A;   /* E_PENDING */
        typedef SAFEARRAY *(WINAPI *vec_fn)(VARTYPE, LONG, ULONG);
        static vec_fn vec = (vec_fn)tt_builtin_lookup("oleaut32", "SafeArrayCreateVector");
        SAFEARRAY *sa = vec ? vec(VT_UI1, 0, (ULONG)body.size()) : NULL;
        if (!sa) return E_OUTOFMEMORY;
        if (!body.empty()) memcpy(sa->pvData, body.data(), body.size());
        v->vt = VT_ARRAY | VT_UI1; v->parray = sa;
        return S_OK;
    }
    HRESULT WINAPI get_responseStream(VARIANT *v) override
    {
        if (!v) return E_INVALIDARG;
        tt_VariantInit(v);
        tt::ScopedLock l(mu);
        if (state != COMPLETE) return (HRESULT)0x8000000A;   /* E_PENDING */
        typedef HRESULT (WINAPI *create_fn)(void *, BOOL, IUnknown **);
        static create_fn create = (create_fn)tt_builtin_lookup("ole32", "CreateStreamOnHGlobal");
        IUnknown *u = NULL;
        HRESULT hr = create ? create(NULL, TRUE, &u) : E_NOTIMPL;
        if (hr < 0) return hr;
        ISequentialStream_ *st = NULL;
        u->QueryInterface(IID_ISequentialStream_, (void **)&st);
        ULONG w = 0;
        if (st && !body.empty()) st->Write(body.data(), (ULONG)body.size(), &w);
        if (st) st->Release();
        /* positioned at the start */
        typedef HRESULT (WINAPI *seek_fn)(IUnknown *, int64_t, DWORD, void *);
        int64_t zero = 0;
        ((seek_fn)(*(void ***)u)[5])(u, zero, 0, NULL);   /* IStream::Seek(0, STREAM_SEEK_SET) */
        v->vt = VT_UNKNOWN; v->punkVal = u;
        return S_OK;
    }
    HRESULT WINAPI get_readyState(LONG *s) override { if (!s) return E_POINTER; tt::ScopedLock l(mu); *s = state; return S_OK; }
    HRESULT WINAPI put_onreadystatechange(IDispatch *d) override
    {
        if (d) d->AddRef();
        tt::ScopedLock l(mu);
        if (sink) sink->Release();
        sink = d;
        return S_OK;
    }
    /* IServerXMLHTTPRequest */
    HRESULT WINAPI setTimeouts(LONG resolve, LONG connect, LONG send_ms, LONG recv) override
    {
        if (resolve < -1 || connect < -1 || send_ms < -1 || recv < -1) return E_INVALIDARG;
        tt::ScopedLock l(mu);
        long c = resolve > 0 && connect > 0 ? resolve + connect : connect;   /* curl's connect time includes the lookup */
        timeout_connect = c <= 0 ? 0 : c;
        timeout_recv = recv <= 0 ? 0 : recv;
        return S_OK;
    }
    HRESULT WINAPI waitForResponse(VARIANT, VARIANT_BOOL *ok) override
    {
        tt::ScopedLock l(mu);
        if (state == UNINITIALIZED || state == LOADING) { if (ok) *ok = VARIANT_FALSE; return state == LOADING ? S_OK : E_FAIL; }
        if (ok) *ok = VARIANT_TRUE;   /* send() has completed the transfer */
        return S_OK;
    }
    HRESULT WINAPI getOption(int opt, VARIANT *v) override
    {
        if (!v) return E_INVALIDARG;
        tt_VariantInit(v);
        tt::ScopedLock l(mu);
        switch (opt) {
        case -1: v->vt = VT_BSTR; v->bstrVal = bstr(url); return S_OK;                         /* SXH_OPTION_URL */
        case 0: v->vt = VT_I4; v->lVal = url_codepage; return S_OK;                            /* SXH_OPTION_URL_CODEPAGE */
        case 1: v->vt = VT_BOOL; v->boolVal = escape_percent ? VARIANT_TRUE : VARIANT_FALSE; return S_OK;   /* ESCAPE_PERCENT_IN_URL */
        case 2: v->vt = VT_I4; v->lVal = cert_flags; return S_OK;                              /* IGNORE_SERVER_SSL_CERT_ERROR_FLAGS */
        default: return E_INVALIDARG;
        }
    }
    HRESULT WINAPI setOption(int opt, VARIANT v) override
    {
        VARIANT c; tt_VariantInit(&c);
        tt::ScopedLock l(mu);
        switch (opt) {
        case 0: if (tt_VariantChangeType(&c, &v, 0, VT_I4) < 0) return E_INVALIDARG; url_codepage = c.lVal; return S_OK;
        case 1: if (tt_VariantChangeType(&c, &v, 0, VT_BOOL) < 0) return E_INVALIDARG; escape_percent = c.boolVal != VARIANT_FALSE; return S_OK;
        case 2: if (tt_VariantChangeType(&c, &v, 0, VT_I4) < 0) return E_INVALIDARG; cert_flags = c.lVal & 0x3300; return S_OK;
        case 3: return S_OK;   /* SXH_OPTION_SELECT_CLIENT_SSL_CERT: no client certificates */
        default: return E_INVALIDARG;   /* SXH_OPTION_URL is read-only */
        }
    }
    HRESULT WINAPI setProxy(int setting, VARIANT server_v, VARIANT bypass) override
    {
        tt::ScopedLock l(mu);
        switch (setting) {
        case 0: proxy = ""; return S_OK;    /* SXH_PROXY_SET_PRECONFIG: the system's */
        case 1: proxy = "-"; return S_OK;   /* SXH_PROXY_SET_DIRECT */
        case 2: {                           /* SXH_PROXY_SET_PROXY */
            VARIANT c; tt_VariantInit(&c);
            if (tt_VariantChangeType(&c, &server_v, 0, VT_BSTR) < 0) return E_INVALIDARG;
            proxy = utf8(c.bstrVal); tt_VariantClear(&c);
            if (proxy.empty()) proxy = "-";
            (void)bypass;
            return S_OK;
        }
        default: return E_INVALIDARG;
        }
    }
    HRESULT WINAPI setProxyCredentials(BSTR, BSTR) override { return S_OK; }
};

template <bool SERVER> HRESULT create(const GUID &iid, void **out)
{
    HttpRequest *r = new HttpRequest(SERVER);
    HRESULT hr = r->QueryInterface(iid, out);
    r->Release();
    return hr;
}

} // namespace msxh

#define HTTP_CLSID(tag, srv, a, b, c, ...) static const GUID CLSID_##tag = { a, b, c, { __VA_ARGS__ } }; TT_COM_CLASS(msxml_##tag, CLSID_##tag, msxh::create<srv>)
HTTP_CLSID(XMLHTTPRequest, false, 0xed8c108e, 0x4349, 0x11d2, 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8);   /* Microsoft.XMLHTTP */
HTTP_CLSID(XMLHTTP, false, 0xf6d90f16, 0x9c73, 0x11d3, 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4);
HTTP_CLSID(XMLHTTP26, false, 0xf5078f1e, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
HTTP_CLSID(XMLHTTP30, false, 0xf5078f35, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
HTTP_CLSID(XMLHTTP40, false, 0x88d969c5, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
HTTP_CLSID(XMLHTTP60, false, 0x88d96a0a, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
HTTP_CLSID(ServerXMLHTTP, true, 0xafba6b42, 0x5692, 0x48ea, 0x81, 0x41, 0xdc, 0x51, 0x7d, 0xcf, 0x0e, 0xf1);
HTTP_CLSID(ServerXMLHTTP30, true, 0xafb40ffd, 0xb609, 0x40a3, 0x98, 0x28, 0xf8, 0x8b, 0xbe, 0x11, 0xe4, 0xe3);
HTTP_CLSID(ServerXMLHTTP40, true, 0x88d969c6, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
HTTP_CLSID(ServerXMLHTTP60, true, 0x88d96a0b, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void msxml_http_progids(void)
{
    tt_com_register_progid("Microsoft.XMLHTTP", &CLSID_XMLHTTPRequest);
    tt_com_register_progid("Msxml2.XMLHTTP", &CLSID_XMLHTTP);
    tt_com_register_progid("Msxml2.XMLHTTP.2.6", &CLSID_XMLHTTP26);
    tt_com_register_progid("Msxml2.XMLHTTP.3.0", &CLSID_XMLHTTP30);
    tt_com_register_progid("Msxml2.XMLHTTP.4.0", &CLSID_XMLHTTP40);
    tt_com_register_progid("Msxml2.XMLHTTP.6.0", &CLSID_XMLHTTP60);
    tt_com_register_progid("Msxml2.ServerXMLHTTP", &CLSID_ServerXMLHTTP);
    tt_com_register_progid("Msxml2.ServerXMLHTTP.3.0", &CLSID_ServerXMLHTTP30);
    tt_com_register_progid("Msxml2.ServerXMLHTTP.4.0", &CLSID_ServerXMLHTTP40);
    tt_com_register_progid("Msxml2.ServerXMLHTTP.6.0", &CLSID_ServerXMLHTTP60);
}
