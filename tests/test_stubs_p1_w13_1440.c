/*
 * P1 Unimplemented Stubs Wave 13 — THE FINAL P1 STUB WAVE (S34 P1 #37, #39, #41-#46 + S142-OPEN-7/8)
 *
 * Covers:
 *  1. webservices_channel.cpp (#37): WS_NAMEDPIPE_CHANNEL_BINDING, net.tcp SSPI upgrade, WsRequestSecurityToken
 *  2. p4_com_classes.cpp (#39 + S142-OPEN-7/8): ADODB 6.0 IIDs & closed BOF/EOF/RecordCount (0x800A0E78),
 *     Field::AppendChunk/GetChunk, Recordset::Delete/GetRows/Requery/_xResync/UpdateBatch/CancelBatch,
 *     Record::DeleteRecord, GenericDmoMftObj::MftTearOff (GetAttributes/ProcessInput/ProcessOutput),
 *     SAPI SpEventQueue (SpVoice/SpMMAudio/SpRecoContext), SpVoice::Pause/Resume, SpStream::CopyTo/Clone
 *  3. mshtml_dom.cpp (#41): Form reset/submit, Anchor/Area URL setters, moveRow, applyElement,
 *     replaceAdjacentText, stylesheet get_imports/addImport/removeImport
 *  4. mshtml_doc.cpp (#42): createProcessingInstruction, IMarkupContainer2::GetMasterElement,
 *     IOleInPlaceObjectWindowless::GetDropTarget, IHTMLEditServices::GetSelectionServices
 *  5. mshtml_location.cpp (#43): HtmlHistoryObj back/forward/go, window scroll/move/resize,
 *     get_clipboardData (Win32 clipboard), getSelection
 *  6. mshtml_events.cpp (#44): IHTMLEventObj2::get_dataTransfer
 *  7. p2_web_mshtml_classes.cpp (#45): IImgCtx::Load + StretchBlt pixel blit, IMarkupServices DOM ops
 *  8. p2_web_ext.cpp (#46): ShowHTMLDialog (parent HWND + dialogArguments/returnValue), RunHTMLApplication,
 *     iertutil GetPropertyName/GetPropertyFromName/PrivateCoInternetCanonicalizeIUri/UriFromHostAndScheme/
 *     IUriBuilderInternalCreateDomain/FastMimeLookupKnownType/FastMimeGetFileExtension
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define VSLOT(obj, idx, fn_t) ((fn_t)(*(void ***)(obj))[(idx)])
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

#define DEF_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static const GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

/* =========================================================================
 * 1. webservices_channel.cpp (#37): Named pipe, net.tcp SSPI, WsRequestSecurityToken
 * ========================================================================= */

static WS_XML_STRING g_ws_act = WS_XML_STRING_VALUE("urn:w13:Echo");
static WS_XML_STRING g_ws_loc = WS_XML_STRING_VALUE("Echo");
static WS_XML_STRING g_ws_ns  = WS_XML_STRING_VALUE("urn:w13:ns");
static WS_ELEMENT_DESCRIPTION g_ws_elem = { &g_ws_loc, &g_ws_ns, WS_WSZ_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION g_ws_desc = { &g_ws_act, &g_ws_elem };

typedef struct {
    WCHAR url[128];
    const WS_SECURITY_DESCRIPTION *sd;
    WS_CHANNEL_BINDING binding;
    const WS_ENDPOINT_IDENTITY *ident;
    HRESULT hr;
} WsClientArgs;

static DWORD WINAPI ws_client_thread(void *arg)
{
    WsClientArgs *a = (WsClientArgs *)arg;
    WS_CHANNEL *ch = NULL;
    WS_MESSAGE *msg = NULL;
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, a->binding, NULL, 0, a->sd, &ch, NULL);
    if (hr == S_OK) {
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(a->url), a->url }, NULL, NULL, (WS_ENDPOINT_IDENTITY *)a->ident };
        hr = WsOpenChannel(ch, &ep, NULL, NULL);
    }
    if (hr == S_OK) hr = WsCreateMessageForChannel(ch, NULL, 0, &msg, NULL);
    if (hr == S_OK) {
        WCHAR *txt = (WCHAR *)L"HelloWave13";
        hr = WsSendMessage(ch, msg, &g_ws_desc, WS_WRITE_REQUIRED_POINTER, &txt, sizeof(txt), NULL, NULL);
    }
    if (hr == S_OK) WsShutdownSessionChannel(ch, NULL, NULL);
    if (msg) WsFreeMessage(msg);
    if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }
    a->hr = hr;
    return 0;
}

static USHORT ws_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int al = (int)sizeof(a);
    bind(s, (struct sockaddr *)&a, sizeof(a));
    getsockname(s, (struct sockaddr *)&a, &al);
    USHORT p = ntohs(a.sin_port);
    closesocket(s);
    return p;
}

typedef struct {
    SOCKET ls;
    int good_rstr;
    int saw_rst;
} StsServerCtx;

static DWORD WINAPI sts_server_thread(void *arg)
{
    StsServerCtx *ctx = (StsServerCtx *)arg;
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(ctx->ls, &rfds);
    struct timeval tv = { 1, 0 };
    if (select(0, &rfds, NULL, NULL, &tv) <= 0) return 0;
    SOCKET c = accept(ctx->ls, NULL, NULL);
    if (c == INVALID_SOCKET) return 0;
    char buf[8192];
    int tot = 0, n;
    while (tot < (int)sizeof(buf) - 1 && (n = recv(c, buf + tot, (int)sizeof(buf) - 1 - tot, 0)) > 0) {
        tot += n;
        buf[tot] = 0;
        if (strstr(buf, "Envelope>") != NULL) break;
    }
    if (tot > 0) {
        if (strstr(buf, "RequestSecurityToken") != NULL) ctx->saw_rst = 1;
        if (ctx->good_rstr) {
            static const char body[] =
                "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\""
                " xmlns:t=\"http://docs.oasis-open.org/ws-sx/ws-trust/200512\""
                " xmlns:u=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">"
                "<s:Body><t:RequestSecurityTokenResponseCollection>"
                "<t:RequestSecurityTokenResponse>"
                "<t:TokenType>urn:oasis:names:tc:SAML:1.0:assertion</t:TokenType>"
                "<t:Lifetime><u:Created>2026-01-01T00:00:00Z</u:Created>"
                "<u:Expires>2045-06-15T12:30:00Z</u:Expires></t:Lifetime>"
                "<t:RequestedSecurityToken><Assertion Id=\"w13tok\">ok</Assertion></t:RequestedSecurityToken>"
                "</t:RequestSecurityTokenResponse>"
                "</t:RequestSecurityTokenResponseCollection></s:Body></s:Envelope>";
            char hdr[256];
            int hl = sprintf(hdr,
                "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\n"
                "Content-Length: %u\r\nConnection: close\r\n\r\n", (unsigned)(sizeof(body) - 1));
            send(c, hdr, hl, 0);
            send(c, body, (int)(sizeof(body) - 1), 0);
        } else {
            static const char bad[] = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, bad, (int)(sizeof(bad) - 1), 0);
        }
    }
    closesocket(c);
    return 0;
}

static void test_webservices_w13(void)
{
    /* S143-OPEN-8: WsCreateListener on WS_NAMEDPIPE_CHANNEL_BINDING rejects DUPLEX/REPLY with E_INVALIDARG */
    {
        WS_LISTENER *bad = NULL;
        CHECK(WsCreateListener(WS_CHANNEL_TYPE_DUPLEX, WS_NAMEDPIPE_CHANNEL_BINDING, NULL, 0, NULL, &bad, NULL) == E_INVALIDARG && !bad,
              "WsCreateListener(NAMEDPIPE, DUPLEX) -> E_INVALIDARG");
        CHECK(WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_NAMEDPIPE_CHANNEL_BINDING, NULL, 0, NULL, &bad, NULL) == E_INVALIDARG && !bad,
              "WsCreateListener(NAMEDPIPE, REPLY) -> E_INVALIDARG");
    }

    /* 1a. WS_NAMEDPIPE_CHANNEL_BINDING client <-> listener */
    {
        WS_LISTENER *lst = NULL;
        WS_CHANNEL *srv = NULL;
        WS_MESSAGE *msg = NULL;
        WS_HEAP *heap = NULL;
        WCHAR url[128];
        swprintf(url, 128, L"net.pipe://localhost/w13pipe_%lu", (unsigned long)GetCurrentProcessId());
        WS_STRING ustr = { (ULONG)wcslen(url), url };

        HRESULT hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_NAMEDPIPE_CHANNEL_BINDING, NULL, 0, NULL, &lst, NULL);
        CHECK(hr == S_OK && lst != NULL, "np WsCreateListener hr=0x%08lx", (unsigned long)hr);
        if (lst) {
            hr = WsOpenListener(lst, &ustr, NULL, NULL);
            CHECK(hr == S_OK, "np WsOpenListener hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                WsClientArgs ca;
                memset(&ca, 0, sizeof(ca));
                wcscpy(ca.url, url);
                ca.binding = WS_NAMEDPIPE_CHANNEL_BINDING;
                ca.hr = E_FAIL;
                HANDLE th = CreateThread(NULL, 0, ws_client_thread, &ca, 0, NULL);
                hr = WsCreateChannelForListener(lst, NULL, 0, &srv, NULL);
                if (hr == S_OK) hr = WsAcceptChannel(lst, srv, NULL, NULL);
                CHECK(hr == S_OK, "np WsAcceptChannel hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) {
                    WsCreateMessageForChannel(srv, NULL, 0, &msg, NULL);
                    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
                    const WS_MESSAGE_DESCRIPTION *descs[1] = { &g_ws_desc };
                    WCHAR *got = NULL;
                    hr = WsReceiveMessage(srv, msg, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE,
                                          WS_READ_REQUIRED_POINTER, heap, &got, sizeof(got), NULL, NULL, NULL);
                    CHECK(hr == S_OK && got && wcscmp(got, L"HelloWave13") == 0,
                          "np WsReceiveMessage hr=0x%08lx got=%ls", (unsigned long)hr, got ? got : L"(null)");
                }
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                CHECK(ca.hr == S_OK, "np client hr=0x%08lx", (unsigned long)ca.hr);
                if (msg) WsFreeMessage(msg);
                if (srv) { WsCloseChannel(srv, NULL, NULL); WsFreeChannel(srv); }
                if (heap) WsFreeHeap(heap);
            }
            WsCloseListener(lst, NULL, NULL);
            WsFreeListener(lst);
        }
    }

    /* 1b. net.tcp SSPI upgrade client <-> listener */
    {
        typedef struct { ULONG type; WS_STRING user, pass, domain; } WIN_CRED;
        typedef struct { WS_SECURITY_BINDING binding; void *credential; } SSPI_BIND;
        WIN_CRED cred = { 1, WS_STRING_VALUE(L"w13user"), WS_STRING_VALUE(L"w13pass"), WS_STRING_VALUE(L"") };
        SSPI_BIND cli_b = { { (WS_SECURITY_BINDING_TYPE)2 /* WS_TCP_SSPI */, NULL, 0 }, &cred };
        SSPI_BIND srv_b = { { (WS_SECURITY_BINDING_TYPE)2 /* WS_TCP_SSPI */, NULL, 0 }, NULL };
        WS_SECURITY_BINDING *cli_list[1] = { &cli_b.binding };
        WS_SECURITY_BINDING *srv_list[1] = { &srv_b.binding };
        WS_SECURITY_DESCRIPTION cli_sd = { cli_list, 1, NULL, 0 };
        WS_SECURITY_DESCRIPTION srv_sd = { srv_list, 1, NULL, 0 };

        USHORT port = ws_free_port();
        WCHAR url[128];
        swprintf(url, 128, L"net.tcp://127.0.0.1:%u/sspi", (unsigned)port);
        WS_STRING ustr = { (ULONG)wcslen(url), url };

        WS_LISTENER *lst = NULL;
        HRESULT hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, &srv_sd, &lst, NULL);
        CHECK(hr == S_OK && lst != NULL, "sspi WsCreateListener hr=0x%08lx", (unsigned long)hr);
        if (lst) {
            hr = WsOpenListener(lst, &ustr, NULL, NULL);
            CHECK(hr == S_OK, "sspi WsOpenListener hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                struct { WS_ENDPOINT_IDENTITY id; WS_STRING spn; } spn = { { WS_SPN_ENDPOINT_IDENTITY_TYPE }, WS_STRING_VALUE(L"host/127.0.0.1") };
                WsClientArgs ca;
                memset(&ca, 0, sizeof(ca));
                wcscpy(ca.url, url);
                ca.sd = &cli_sd;
                ca.binding = WS_TCP_CHANNEL_BINDING;
                ca.ident = &spn.id;
                ca.hr = E_FAIL;
                HANDLE th = CreateThread(NULL, 0, ws_client_thread, &ca, 0, NULL);
                WS_CHANNEL *srv = NULL;
                WS_MESSAGE *msg = NULL;
                WS_HEAP *heap = NULL;
                hr = WsCreateChannelForListener(lst, NULL, 0, &srv, NULL);
                if (hr == S_OK) hr = WsAcceptChannel(lst, srv, NULL, NULL);
                CHECK(hr == S_OK, "sspi WsAcceptChannel hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) {
                    WsCreateMessageForChannel(srv, NULL, 0, &msg, NULL);
                    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
                    const WS_MESSAGE_DESCRIPTION *descs[1] = { &g_ws_desc };
                    WCHAR *got = NULL;
                    hr = WsReceiveMessage(srv, msg, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE,
                                          WS_READ_REQUIRED_POINTER, heap, &got, sizeof(got), NULL, NULL, NULL);
                    CHECK(hr == S_OK && got && wcscmp(got, L"HelloWave13") == 0,
                          "sspi WsReceiveMessage hr=0x%08lx got=%ls", (unsigned long)hr, got ? got : L"(null)");
                }
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                CHECK(ca.hr == S_OK, "sspi client hr=0x%08lx", (unsigned long)ca.hr);
                if (msg) WsFreeMessage(msg);
                if (srv) { WsCloseChannel(srv, NULL, NULL); WsFreeChannel(srv); }
                if (heap) WsFreeHeap(heap);
            }
            WsCloseListener(lst, NULL, NULL);
            WsFreeListener(lst);
        }
    }

    /* 1c. WsRequestSecurityToken WS-Trust RST/RSTR exchange over HTTP */
    {
        typedef HRESULT (WINAPI *fn_rst)(WS_CHANNEL *, const void *, ULONG, void **, const WS_ASYNC_CONTEXT *, WS_ERROR *);
        typedef HRESULT (WINAPI *fn_gtp)(void *, ULONG, void *, ULONG, WS_HEAP *, WS_ERROR *);
        typedef void (WINAPI *fn_fst)(void *);
        HMODULE hws = GetModuleHandleA("webservices");
        fn_rst pRst = (fn_rst)(void *)GetProcAddress(hws, "WsRequestSecurityToken");
        fn_gtp pGtp = (fn_gtp)(void *)GetProcAddress(hws, "WsGetSecurityTokenProperty");
        fn_fst pFst = (fn_fst)(void *)GetProcAddress(hws, "WsFreeSecurityToken");
        CHECK(pRst && pGtp && pFst, "WsRequestSecurityToken exports");

        SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sal = (int)sizeof(sa);
        bind(ls, (struct sockaddr *)&sa, sizeof(sa));
        listen(ls, 4);
        getsockname(ls, (struct sockaddr *)&sa, &sal);
        USHORT port = ntohs(sa.sin_port);

        StsServerCtx sctx = { ls, 1, 0 };
        HANDLE th = CreateThread(NULL, 0, sts_server_thread, &sctx, 0, NULL);

        WS_CHANNEL *ch = NULL;
        HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &ch, NULL);
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%u/sts", (unsigned)port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(url), url }, NULL, NULL, NULL };
        if (hr == S_OK) hr = WsOpenChannel(ch, &ep, NULL, NULL);

        struct { ULONG id; void *val; ULONG sz; } props[2];
        WS_ENDPOINT_ADDRESS applies = { WS_STRING_VALUE(L"http://service.local/ep"), NULL, NULL, NULL };
        ULONG trustVer = 2; /* WS_TRUST_VERSION_1_3 */
        props[0].id = 1; props[0].val = &applies; props[0].sz = sizeof(applies);
        props[1].id = 2; props[1].val = &trustVer; props[1].sz = sizeof(trustVer);
        void *tok = NULL;
        if (hr == S_OK && pRst) hr = pRst(ch, props, 2, &tok, NULL, NULL);
        WaitForSingleObject(th, 5000);
        CHECK(hr == S_OK && tok != NULL && sctx.saw_rst == 1,
              "WsRequestSecurityToken good hr=0x%08lx tok=%p saw=%d", (unsigned long)hr, tok, sctx.saw_rst);
        if (tok && pGtp) {
            WS_XML_BUFFER *xbuf = NULL;
            HRESULT ghr = pGtp(tok, 4 /* SERIALIZED_XML */, &xbuf, sizeof(xbuf), NULL, NULL);
            CHECK(ghr == S_OK && xbuf != NULL, "WsGetSecurityTokenProperty(SERIALIZED_XML) hr=0x%08lx buf=%p", (unsigned long)ghr, xbuf);
            /* R1 #7 regression: post-2038 UTC lifetime ticks must succeed on BOTH x64 & i386 */
            WS_DATETIME vf = { 0, 0 }, vt = { 0, 0 };
            CHECK(pGtp(tok, 2 /* VALID_FROM_TIME */, &vf, sizeof(vf), NULL, NULL) == S_OK && vf.ticks > 639000000000000000ULL,
                  "WsRequestSecurityToken validFrom ticks=%llu", (unsigned long long)vf.ticks);
            CHECK(pGtp(tok, 3 /* VALID_TILL_TIME */, &vt, sizeof(vt), NULL, NULL) == S_OK && vt.ticks > vf.ticks && vt.ticks > 645000000000000000ULL,
                  "WsRequestSecurityToken post-2038 validTill ticks=%llu", (unsigned long long)vt.ticks);
            pFst(tok);
        }
        CloseHandle(th);
        if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }

        /* Error path: HTTP 500 -> fails with tok == NULL */
        StsServerCtx bctx = { ls, 0, 0 };
        th = CreateThread(NULL, 0, sts_server_thread, &bctx, 0, NULL);
        ch = NULL;
        WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &ch, NULL);
        WsOpenChannel(ch, &ep, NULL, NULL);
        tok = (void *)(uintptr_t)1;
        hr = pRst(ch, props, 2, &tok, NULL, NULL);
        WaitForSingleObject(th, 5000);
        CHECK(FAILED(hr) && tok == NULL, "WsRequestSecurityToken 500 hr=0x%08lx tok=%p", (unsigned long)hr, tok);
        CloseHandle(th);
        if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }
        closesocket(ls);
    }
}

/* =========================================================================
 * 2. p4_com_classes.cpp (#39 + S142-OPEN-7/8): ADODB, DMO/MFT, SAPI
 * ========================================================================= */

DEF_GUID(CLSID_ADODBConnection, 0x00000514, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(CLSID_ADODBRecordset,  0x00000535, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(CLSID_ADODBRecord,     0x00000560, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(IID__Connection_60,    0x00001550, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(IID__Recordset_60,     0x00001556, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(IID__Record_28,        0x00000562, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(IID_ADOFields_28,      0x00000564, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);
DEF_GUID(IID_ADOField_28,       0x00000569, 0x0000, 0x0010, 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4);

typedef LONG_PTR ADO_LONGPTR;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Properties)(void *, IUnknown **);
    HRESULT (WINAPI *get_ActualSize)(void *, ADO_LONGPTR *);
    HRESULT (WINAPI *get_Attributes)(void *, LONG *);
    HRESULT (WINAPI *get_DefinedSize)(void *, ADO_LONGPTR *);
    HRESULT (WINAPI *get_Name)(void *, BSTR *);
    HRESULT (WINAPI *get_Type)(void *, LONG *);
    HRESULT (WINAPI *get_Value)(void *, VARIANT *);
    HRESULT (WINAPI *put_Value)(void *, VARIANT);
    HRESULT (WINAPI *get_Precision)(void *, BYTE *);
    HRESULT (WINAPI *get_NumericScale)(void *, BYTE *);
    HRESULT (WINAPI *AppendChunk)(void *, VARIANT);
    HRESULT (WINAPI *GetChunk)(void *, LONG, VARIANT *);
} AdoFieldVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *_NewEnum)(void *, IUnknown **);
    HRESULT (WINAPI *Refresh)(void *);
    HRESULT (WINAPI *get_Item)(void *, VARIANT, void **);
    HRESULT (WINAPI *_Append)(void *, BSTR, LONG, ADO_LONGPTR, LONG);
    HRESULT (WINAPI *Delete)(void *, VARIANT);
    HRESULT (WINAPI *Append)(void *, BSTR, LONG, ADO_LONGPTR, LONG, VARIANT);
} AdoFieldsVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    HRESULT (WINAPI *get_Properties)(void *, IUnknown **);
    HRESULT (WINAPI *get_AbsolutePosition)(void *, ADO_LONGPTR *);
    HRESULT (WINAPI *put_AbsolutePosition)(void *, ADO_LONGPTR);
    HRESULT (WINAPI *putref_ActiveConnection)(void *, IDispatch *);
    HRESULT (WINAPI *put_ActiveConnection)(void *, VARIANT);
    HRESULT (WINAPI *get_ActiveConnection)(void *, VARIANT *);
    HRESULT (WINAPI *get_BOF)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Bookmark)(void *, VARIANT *);
    HRESULT (WINAPI *put_Bookmark)(void *, VARIANT);
    HRESULT (WINAPI *get_CacheSize)(void *, LONG *);
    HRESULT (WINAPI *put_CacheSize)(void *, LONG);
    HRESULT (WINAPI *get_CursorType)(void *, LONG *);
    HRESULT (WINAPI *put_CursorType)(void *, LONG);
    HRESULT (WINAPI *get_EOF)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Fields)(void *, void **);
    HRESULT (WINAPI *get_LockType)(void *, LONG *);
    HRESULT (WINAPI *put_LockType)(void *, LONG);
    HRESULT (WINAPI *get_MaxRecords)(void *, ADO_LONGPTR *);
    HRESULT (WINAPI *put_MaxRecords)(void *, ADO_LONGPTR);
    HRESULT (WINAPI *get_RecordCount)(void *, ADO_LONGPTR *);
    HRESULT (WINAPI *putref_Source)(void *, IDispatch *);
    HRESULT (WINAPI *put_Source)(void *, BSTR);
    HRESULT (WINAPI *get_Source)(void *, VARIANT *);
    HRESULT (WINAPI *AddNew)(void *, VARIANT, VARIANT);
    HRESULT (WINAPI *CancelUpdate)(void *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *Delete)(void *, LONG);
    HRESULT (WINAPI *GetRows)(void *, LONG, VARIANT, VARIANT, VARIANT *);
    HRESULT (WINAPI *Move)(void *, ADO_LONGPTR, VARIANT);
    HRESULT (WINAPI *MoveNext)(void *);
    HRESULT (WINAPI *MovePrevious)(void *);
    HRESULT (WINAPI *MoveFirst)(void *);
    HRESULT (WINAPI *MoveLast)(void *);
    HRESULT (WINAPI *Open)(void *, VARIANT, VARIANT, LONG, LONG, LONG);
    HRESULT (WINAPI *Requery)(void *, LONG);
    HRESULT (WINAPI *_xResync)(void *, LONG);
    HRESULT (WINAPI *Update)(void *, VARIANT, VARIANT);
    void   *pad1[13];
    HRESULT (WINAPI *UpdateBatch)(void *, LONG);
    HRESULT (WINAPI *CancelBatch)(void *, LONG);
} AdoRsVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *disp[4];
    void   *pad[13];
    HRESULT (WINAPI *DeleteRecord)(void *, BSTR, VARIANT_BOOL);
} AdoRecVt;

static void test_adodb_w13(void)
{
    /* S142-OPEN-7 & S143-OPEN-3: ADODB.Connection 6.0 IID (00001550) + empty/bad-provider Open */
    void *conn = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADODBConnection, NULL, CLSCTX_INPROC_SERVER, &IID__Connection_60, &conn);
    CHECK(hr == S_OK && conn != NULL, "S142-OPEN-7 Connection 6.0 QI hr=0x%08lx", (unsigned long)hr);
    if (conn) {
        /* _Connection::Open is slot 20 */
        BSTR empty_cs = SysAllocString(L"");
        hr = VSLOT(conn, 20, HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR, LONG))(conn, empty_cs, NULL, NULL, -1);
        CHECK(hr == E_FAIL, "S143-OPEN-3 Connection Open(\"\") hr=0x%08lx", (unsigned long)hr);
        SysFreeString(empty_cs);
        BSTR bad_prov = SysAllocString(L"Provider=NoSuchWave13Provider;");
        hr = VSLOT(conn, 20, HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR, LONG))(conn, bad_prov, NULL, NULL, -1);
        CHECK(hr == (HRESULT)0x800A0E7A, "S143-OPEN-3 Connection bad provider hr=0x%08lx", (unsigned long)hr);
        SysFreeString(bad_prov);
        ((IUnknown *)conn)->lpVtbl->Release((IUnknown *)conn);
    }

    /* S142-OPEN-8 & S143-OPEN-2: ADODB.Recordset 6.0 IIDs (00001556, 0000150E) + closed BOF/EOF/RecordCount + Open(EMPTY) */
    void *rs = NULL;
    hr = CoCreateInstance(&CLSID_ADODBRecordset, NULL, CLSCTX_INPROC_SERVER, &IID__Recordset_60, &rs);
    CHECK(hr == S_OK && rs != NULL, "S142-OPEN-8 Recordset 6.0 QI hr=0x%08lx", (unsigned long)hr);
    if (!rs) return;
    {
        static const GUID kIID_Rs15_60 = {0x0000150E,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4}};
        void *rs15 = NULL;
        CHECK(((IUnknown *)rs)->lpVtbl->QueryInterface((IUnknown *)rs, &kIID_Rs15_60, &rs15) == S_OK && rs15 != NULL,
              "S143-OPEN-2 Recordset QI 0000150E");
        if (rs15) ((IUnknown *)rs15)->lpVtbl->Release((IUnknown *)rs15);
    }
    const AdoRsVt *rsv = *(const AdoRsVt **)rs;
    VARIANT_BOOL vb = VARIANT_FALSE;
    ADO_LONGPTR rc = 0;
    CHECK(rsv->get_BOF(rs, &vb) == (HRESULT)0x800A0E78, "S142-OPEN-8 closed get_BOF");
    CHECK(rsv->get_EOF(rs, &vb) == (HRESULT)0x800A0E78, "S142-OPEN-8 closed get_EOF");
    CHECK(rsv->get_RecordCount(rs, &rc) == (HRESULT)0x800A0E78, "S142-OPEN-8 closed get_RecordCount");
    {
        VARIANT emp; VariantInit(&emp);
        CHECK(rsv->Open(rs, emp, emp, 0, 1, -1) == (HRESULT)0x800A0BB9, "S143-OPEN-2 Recordset Open(EMPTY) -> 0x800A0BB9");
    }

    /* Build disconnected in-memory Recordset with 2 fields */
    void *flds = NULL;
    CHECK(rsv->get_Fields(rs, &flds) == S_OK && flds != NULL, "get_Fields");
    const AdoFieldsVt *fv = *(const AdoFieldsVt **)flds;
    BSTR fn0 = SysAllocString(L"Name"), fn1 = SysAllocString(L"Blob");
    VARIANT opt; VariantInit(&opt); opt.vt = VT_ERROR; opt.scode = DISP_E_PARAMNOTFOUND;
    CHECK(fv->Append(flds, fn0, 200 /* adVarChar */, 64, 0, opt) == S_OK, "Append Name");
    CHECK(fv->Append(flds, fn1, 204 /* adVarBinary */, 256, 0x80 /* adFldLong */, opt) == S_OK, "Append Blob");
    SysFreeString(fn0); SysFreeString(fn1);

    CHECK(rsv->Open(rs, opt, opt, 3 /* adOpenStatic */, 4 /* adLockBatchOptimistic */, 0) == S_OK, "Open disconnected");
    CHECK(rsv->get_RecordCount(rs, &rc) == S_OK && rc == 0, "open empty rc=%ld", (long)rc);

    /* Add 3 rows */
    VARIANT v0; VariantInit(&v0); v0.vt = VT_I4; v0.lVal = 0;
    VARIANT v1; VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 1;
    void *f0 = NULL, *f1 = NULL;
    CHECK(fv->get_Item(flds, v0, &f0) == S_OK && f0, "field 0");
    CHECK(fv->get_Item(flds, v1, &f1) == S_OK && f1, "field 1");
    const AdoFieldVt *f0v = *(const AdoFieldVt **)f0;
    const AdoFieldVt *f1v = *(const AdoFieldVt **)f1;

    const WCHAR *names[3] = { L"Alice", L"Bob", L"Carol" };
    for (int i = 0; i < 3; i++) {
        CHECK(rsv->AddNew(rs, opt, opt) == S_OK, "AddNew %d", i);
        VARIANT nv; VariantInit(&nv); nv.vt = VT_BSTR; nv.bstrVal = SysAllocString(names[i]);
        CHECK(f0v->put_Value(f0, nv) == S_OK, "put_Value %d", i);
        VariantClear(&nv);
        if (i == 0) {
            /* Test Field::AppendChunk + GetChunk (BSTR chunks) */
            VARIANT c1, c2;
            VariantInit(&c1); c1.vt = VT_BSTR; c1.bstrVal = SysAllocString(L"Hello");
            VariantInit(&c2); c2.vt = VT_BSTR; c2.bstrVal = SysAllocString(L"World");
            CHECK(f1v->AppendChunk(f1, c1) == S_OK, "AppendChunk 1");
            CHECK(f1v->AppendChunk(f1, c2) == S_OK, "AppendChunk 2");
            VariantClear(&c1); VariantClear(&c2);
            /* Win11 26100 (S149-RP-03): adVarBinary Field::GetChunk returns VT_ARRAY|VT_UI1 */
            VARIANT g1, g2, g3;
            VariantInit(&g1); VariantInit(&g2); VariantInit(&g3);
            CHECK(f1v->GetChunk(f1, 10, &g1) == S_OK && g1.vt == (VT_ARRAY | VT_UI1) && g1.parray != NULL,
                  "GetChunk 1 vt=0x%x", g1.vt);
            CHECK(f1v->GetChunk(f1, 10, &g2) == S_OK && g2.vt == (VT_ARRAY | VT_UI1) && g2.parray != NULL,
                  "GetChunk 2 vt=0x%x", g2.vt);
            CHECK(f1v->GetChunk(f1, 10, &g3) == S_OK && g3.vt == VT_NULL, "GetChunk EOF vt=0x%x", g3.vt);
            VariantClear(&g1); VariantClear(&g2); VariantClear(&g3);
        }
    }
    CHECK(rsv->UpdateBatch(rs, 3 /* adAffectAll */) == S_OK, "UpdateBatch");
    CHECK(rsv->get_RecordCount(rs, &rc) == S_OK && rc == 3, "rc after 3 AddNew=%ld", (long)rc);

    /* Delete middle row ("Bob"), then CancelBatch restores it, then Delete + UpdateBatch commits it */
    CHECK(rsv->MoveFirst(rs) == S_OK && rsv->MoveNext(rs) == S_OK, "Move to Bob");
    CHECK(rsv->Delete(rs, 1 /* adAffectCurrent */) == S_OK, "Delete Bob");
    CHECK(rsv->get_RecordCount(rs, &rc) == S_OK && rc == 2, "rc after Delete=%ld", (long)rc);
    CHECK(rsv->CancelBatch(rs, 3) == S_OK, "CancelBatch");
    CHECK(rsv->get_RecordCount(rs, &rc) == S_OK && rc == 3, "rc after CancelBatch=%ld", (long)rc);

    CHECK(rsv->MoveFirst(rs) == S_OK && rsv->MoveNext(rs) == S_OK, "Move to Bob 2");
    CHECK(rsv->Delete(rs, 1) == S_OK && rsv->UpdateBatch(rs, 3) == S_OK, "Delete+UpdateBatch");
    CHECK(rsv->get_RecordCount(rs, &rc) == S_OK && rc == 2, "rc after commit=%ld", (long)rc);

    /* Requery resets cursor to first row; GetRows packs 2-D SAFEARRAY(VT_VARIANT) [col][row] */
    CHECK(rsv->Requery(rs, 0) == S_OK, "Requery");
    CHECK(rsv->_xResync(rs, 3) == S_OK, "_xResync");
    VARIANT rows_v; VariantInit(&rows_v);
    /* Win11 26100 (S149-RP-03): GetRows(0, ...) -> adErrIllegalOperation (0x800A0C93) */
    CHECK(rsv->GetRows(rs, 0, opt, opt, &rows_v) == (HRESULT)0x800A0C93, "GetRows(0) -> 0x800A0C93");
    CHECK(rsv->GetRows(rs, -1, opt, opt, &rows_v) == S_OK && rows_v.vt == (VT_ARRAY | VT_VARIANT) && rows_v.parray != NULL,
          "GetRows vt=0x%x", rows_v.vt);
    if (rows_v.vt == (VT_ARRAY | VT_VARIANT) && rows_v.parray) {
        SAFEARRAY *sa = rows_v.parray;
        CHECK(SafeArrayGetDim(sa) == 2, "GetRows dim=%u", SafeArrayGetDim(sa));
        LONG ub0 = -1, ub1 = -1;
        SafeArrayGetUBound(sa, 1, &ub0);
        SafeArrayGetUBound(sa, 2, &ub1);
        CHECK(ub0 == 1 && ub1 == 1, "GetRows ubounds %ld x %ld", (long)ub0, (long)ub1);
        VARIANT cell; VariantInit(&cell);
        LONG idx[2] = { 0, 0 };
        CHECK(SafeArrayGetElement(sa, idx, &cell) == S_OK && cell.vt == VT_BSTR && wcscmp(cell.bstrVal, L"Alice") == 0,
              "GetRows[0,0]");
        VariantClear(&cell);
        idx[0] = 0; idx[1] = 1;
        CHECK(SafeArrayGetElement(sa, idx, &cell) == S_OK && cell.vt == VT_BSTR && wcscmp(cell.bstrVal, L"Carol") == 0,
              "GetRows[0,1]");
        VariantClear(&cell);
    }
    VariantClear(&rows_v);

    /* Record::DeleteRecord on a temp file */
    void *rec = NULL;
    hr = CoCreateInstance(&CLSID_ADODBRecord, NULL, CLSCTX_INPROC_SERVER, &IID__Record_28, &rec);
    CHECK(hr == S_OK && rec != NULL, "CoCreate ADODB.Record");
    if (rec) {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"w13", 0, tmpfile);
        BSTR bsrc = SysAllocString(tmpfile);
        const AdoRecVt *rv = *(const AdoRecVt **)rec;
        /* Win11 26100 (S149-RP-03): closed Record::DeleteRecord returns adErrObjectClosed (0x800A0E78) */
        CHECK(rv->DeleteRecord(rec, bsrc, VARIANT_FALSE) == (HRESULT)0x800A0E78, "closed DeleteRecord -> 0x800A0E78");
        CHECK(VSLOT(rec, 21, HRESULT (WINAPI *)(void *, VARIANT, VARIANT, LONG, LONG, LONG, BSTR, BSTR))(rec, opt, opt, 0, 0, 0, NULL, NULL) == S_OK, "Record::Open");
        CHECK(rv->DeleteRecord(rec, bsrc, VARIANT_FALSE) == S_OK, "open DeleteRecord");
        CHECK(GetFileAttributesW(tmpfile) == INVALID_FILE_ATTRIBUTES, "DeleteRecord removed file");
        SysFreeString(bsrc);
        /* Open again to verify failing DeleteRecord (non-empty dir) returns Win32 HRESULT */
        CHECK(VSLOT(rec, 21, HRESULT (WINAPI *)(void *, VARIANT, VARIANT, LONG, LONG, LONG, BSTR, BSTR))(rec, opt, opt, 0, 0, 0, NULL, NULL) == S_OK, "Record::Open 2");
        WCHAR ndir[MAX_PATH], nchild[MAX_PATH];
        swprintf(ndir, MAX_PATH, L"%ls\\w13_ne_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        swprintf(nchild, MAX_PATH, L"%ls\\f.txt", ndir);
        CreateDirectoryW(ndir, NULL);
        HANDLE ch = CreateFileW(nchild, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ch != INVALID_HANDLE_VALUE) CloseHandle(ch);
        BSTR bndir = SysAllocString(ndir);
        HRESULT dhr = rv->DeleteRecord(rec, bndir, VARIANT_FALSE);
        CHECK(FAILED(dhr) && dhr != (HRESULT)0x800A0E78, "DeleteRecord non-empty dir hr=0x%08lx", (unsigned long)dhr);
        SysFreeString(bndir);
        DeleteFileW(nchild);
        RemoveDirectoryW(ndir);
        ((IUnknown *)rec)->lpVtbl->Release((IUnknown *)rec);
    }

    ((IUnknown *)f0)->lpVtbl->Release((IUnknown *)f0);
    ((IUnknown *)f1)->lpVtbl->Release((IUnknown *)f1);
    ((IUnknown *)flds)->lpVtbl->Release((IUnknown *)flds);
    rsv->Close(rs);
    ((IUnknown *)rs)->lpVtbl->Release((IUnknown *)rs);
}

/* DMO/MFT test: GenericDmoMftObj::MftTearOff */
DEF_GUID(CLSID_CColorControlDmo, 0x798059F0, 0x89CA, 0x4160, 0xB3,0x25,0xAE,0xB4,0x8E,0xFE,0x4F,0x9A);
DEF_GUID(IID_IMFTransform_t,     0xBF94C121, 0x5B05, 0x4E6F, 0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D);
DEF_GUID(TEST_ATTR_KEY,          0x11223344, 0x5566, 0x7788, 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01);

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock)(void *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(void *);
    HRESULT (WINAPI *GetCurrentLength)(void *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
} MfBufVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *attr_pad[30];
    HRESULT (WINAPI *GetSampleFlags)(void *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(void *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(void *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(void *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(void *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(void *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(void *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(void *, DWORD, void **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(void *, void **);
    HRESULT (WINAPI *AddBuffer)(void *, void *);
} MfSampleVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad0[4];
    HRESULT (WINAPI *GetUINT32)(void *, const GUID *, UINT32 *);
    void   *pad1[13];
    HRESULT (WINAPI *SetUINT32)(void *, const GUID *, UINT32);
} MfAttrVt;

typedef struct { DWORD id; void *pSample; DWORD dwStatus; void *pEvents; } MFT_OUT_BUF;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad0[5];
    HRESULT (WINAPI *GetAttributes)(void *, void **);
    void   *pad1[6];
    HRESULT (WINAPI *SetInputType)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(void *, DWORD, void *, DWORD);
    void   *pad2[7];
    HRESULT (WINAPI *ProcessInput)(void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, MFT_OUT_BUF *, DWORD *);
} MftVt;

static void test_dmo_mft_w13(void)
{
    void *mft = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CColorControlDmo, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_t, &mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreate CColorControlDmo IMFTransform hr=0x%08lx", (unsigned long)hr);
    if (!mft) return;
    const MftVt *mv = *(const MftVt **)mft;

    /* Win11 26100 (S149-RP-32): CColorControlDmo::GetAttributes returns E_NOTIMPL */
    void *attrs = (void *)(uintptr_t)1;
    hr = mv->GetAttributes(mft, &attrs);
    CHECK(hr == E_NOTIMPL && attrs == NULL, "MftTearOff::GetAttributes Win11 E_NOTIMPL hr=0x%08lx attrs=%p", (unsigned long)hr, attrs);
    (void)TEST_ATTR_KEY;

    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *fn_cs)(void **);
    typedef HRESULT (WINAPI *fn_cmb)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_cmt)(void **);
    fn_cs pCS = hmf ? (fn_cs)(void *)GetProcAddress(hmf, "MFCreateSample") : NULL;
    fn_cmb pCMB = hmf ? (fn_cmb)(void *)GetProcAddress(hmf, "MFCreateMemoryBuffer") : NULL;
    fn_cmt pCMT = hmf ? (fn_cmt)(void *)GetProcAddress(hmf, "MFCreateMediaType") : NULL;
    CHECK(pCS && pCMB && pCMT, "mfplat sample helpers");
    if (pCS && pCMB && pCMT) {
        void *in_s = NULL, *in_b = NULL, *out_s = NULL, *out_b = NULL, *mt = NULL;
        pCS(&in_s); pCMB(64, &in_b);
        pCS(&out_s); pCMB(64, &out_b);
        pCMT(&mt);
        const MfBufVt *ibv = *(const MfBufVt **)in_b;
        const MfSampleVt *isv = *(const MfSampleVt **)in_s;
        BYTE *ptr = NULL;
        ibv->Lock(in_b, &ptr, NULL, NULL);
        memcpy(ptr, "DMO_MFT_W13!", 12);
        ibv->Unlock(in_b);
        ibv->SetCurrentLength(in_b, 12);
        isv->AddBuffer(in_s, in_b);
        isv->SetSampleTime(in_s, 123456);
        isv->SetSampleDuration(in_s, 33333);

        const MfSampleVt *osv = *(const MfSampleVt **)out_s;
        osv->AddBuffer(out_s, out_b);

        /* Win11 26100 (Wave F9 #40c): unset input/output media types return MF_E_TRANSFORM_TYPE_NOT_SET */
        MFT_OUT_BUF odb = { 0, out_s, 0, NULL };
        DWORD st = 0;
        CHECK(mv->ProcessInput(mft, 0, in_s, 0) == (HRESULT)0xC00D6D60, "Mft ProcessInput unset type");
        CHECK(mv->ProcessOutput(mft, 0, 1, &odb, &st) == (HRESULT)0xC00D6D60, "Mft ProcessOutput unset type");

        CHECK(mt != NULL && mv->SetInputType(mft, 0, mt, 0) == S_OK, "Mft SetInputType");
        CHECK(mt != NULL && mv->SetOutputType(mft, 0, mt, 0) == S_OK, "Mft SetOutputType");

        CHECK(mv->ProcessInput(mft, 0, in_s, 0) == S_OK, "Mft ProcessInput");
        st = 0;
        hr = mv->ProcessOutput(mft, 0, 1, &odb, &st);
        CHECK(hr == S_OK, "Mft ProcessOutput hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            const MfBufVt *obv = *(const MfBufVt **)out_b;
            BYTE *optr = NULL; DWORD olen = 0;
            obv->Lock(out_b, &optr, NULL, &olen);
            CHECK(olen == 12 && memcmp(optr, "DMO_MFT_W13!", 12) == 0, "Mft output bytes len=%lu", (unsigned long)olen);
            obv->Unlock(out_b);
            LONGLONG ots = 0, odur = 0;
            CHECK(osv->GetSampleTime(out_s, &ots) == S_OK && ots == 123456, "Mft output ts=%lld", (long long)ots);
            CHECK(osv->GetSampleDuration(out_s, &odur) == S_OK && odur == 33333, "Mft output dur=%lld", (long long)odur);
        }
        if (mt) ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
        ((IUnknown *)in_b)->lpVtbl->Release((IUnknown *)in_b);
        ((IUnknown *)in_s)->lpVtbl->Release((IUnknown *)in_s);
        ((IUnknown *)out_b)->lpVtbl->Release((IUnknown *)out_b);
        ((IUnknown *)out_s)->lpVtbl->Release((IUnknown *)out_s);
    }
    if (hmf) FreeLibrary(hmf);
    ((IUnknown *)mft)->lpVtbl->Release((IUnknown *)mft);
}

/* SAPI test: SpEventQueue, SpVoice::Pause/Resume, SpStream::Clone */
DEF_GUID(CLSID_SpVoice_t,  0x96749377, 0x3391, 0x11D2, 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96);
DEF_GUID(IID_ISpVoice_t,   0x6C44DF74, 0x72B9, 0x4992, 0xA1,0xEC,0xEF,0x99,0x6E,0x04,0x22,0xD4);
DEF_GUID(CLSID_SpStream_t, 0x715D9C59, 0x4442, 0x11D2, 0x96,0x05,0x00,0xC0,0x4F,0x8E,0xE6,0x28);
DEF_GUID(IID_ISpStream_t,  0x12E3CCA9, 0x7518, 0x44C5, 0xA5,0xE7,0xBA,0x5A,0x79,0xCB,0x92,0x9E);
DEF_GUID(SPDFID_Wfx_t,     0xC31ADBAE, 0x527F, 0x4FF5, 0xA2,0x30,0xF6,0x2B,0xB6,0x1F,0xF7,0x0C);

typedef struct {
    WORD eEventId;
    WORD elParamType;
    ULONG ulStreamNum;
    ULONGLONG ullAudioStreamOffset;
    WPARAM wParam;
    LPARAM lParam;
} SPEVENT_T;

typedef struct {
    ULONGLONG ullEventInterest;
    ULONGLONG ullQueuedInterest;
    ULONG ulCount;
} SPEVENTSOURCEINFO_T;

typedef struct {
    ULONG ulCurrentStream, ulLastStreamQueued;
    HRESULT hrLastResult;
    DWORD dwRunningState;
    ULONG a, b, c, d;
    LONG bm;
    USHORT ph;
    DWORD vis, r1, r2;
} SPVOICESTATUS_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetNotifySink)(void *, IUnknown *);
    HRESULT (WINAPI *SetNotifyWindowMessage)(void *, HWND, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackFunction)(void *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackInterface)(void *, IUnknown *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyWin32Event)(void *);
    HRESULT (WINAPI *WaitForNotifyEvent)(void *, DWORD);
    HANDLE  (WINAPI *GetNotifyEventHandle)(void *);
    HRESULT (WINAPI *SetInterest)(void *, ULONGLONG, ULONGLONG);
    HRESULT (WINAPI *GetEvents)(void *, ULONG, SPEVENT_T *, ULONG *);
    HRESULT (WINAPI *GetInfo)(void *, SPEVENTSOURCEINFO_T *);
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(void *, void **);
    HRESULT (WINAPI *GetOutputStream)(void *, void **);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *SetVoice)(void *, void *);
    HRESULT (WINAPI *GetVoice)(void *, void **);
    HRESULT (WINAPI *Speak)(void *, const WCHAR *, DWORD, ULONG *);
    HRESULT (WINAPI *SpeakStream)(void *, void *, DWORD, ULONG *);
    HRESULT (WINAPI *GetStatus)(void *, SPVOICESTATUS_T *, WCHAR **);
} SpVoiceVt;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(void *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetFormat)(void *, GUID *, void **);
    HRESULT (WINAPI *SetBaseStream)(void *, void *, const GUID *, const void *);
    HRESULT (WINAPI *GetBaseStream)(void *, void **);
    HRESULT (WINAPI *BindToFile)(void *, const WCHAR *, DWORD, const GUID *, const void *, ULONGLONG);
} SpStreamVt;

static volatile LONG g_sapi_cb_hits = 0;
static void WINAPI sapi_notify_cb(WPARAM wp, LPARAM lp)
{
    if (wp == 0x13 && lp == 0x42) InterlockedIncrement(&g_sapi_cb_hits);
}

static void test_sapi_w13(void)
{
    /* SpVoice event queue + Win32Event + Callback + Pause/Resume */
    void *voice = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SpVoice_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpVoice_t, &voice);
    CHECK(hr == S_OK && voice != NULL, "CoCreate SpVoice hr=0x%08lx", (unsigned long)hr);
    if (voice) {
        const SpVoiceVt *vv = *(const SpVoiceVt **)voice;
        CHECK(vv->SetNotifyWin32Event(voice) == S_OK, "SetNotifyWin32Event");
        HANDLE ev = vv->GetNotifyEventHandle(voice);
        CHECK(ev != NULL, "GetNotifyEventHandle != NULL");
        ULONGLONG mask = (1ULL << 1) | (1ULL << 2) | (1ULL << 30) | (1ULL << 33); /* SPFEI(START|END) */
        CHECK(vv->SetInterest(voice, mask, mask) == S_OK, "SetInterest");

        /* Route output to an in-memory SpStream so Speak doesn't need audio device */
        void *stm = NULL;
        CoCreateInstance(&CLSID_SpStream_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_t, &stm);
        if (stm) {
            IStream *mem = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &mem);
            const SpStreamVt *sv = *(const SpStreamVt **)stm;
            sv->SetBaseStream(stm, mem, &SPDFID_Wfx_t, NULL);
            vv->SetOutput(voice, (IUnknown *)stm, FALSE);
            mem->lpVtbl->Release(mem);
            ((IUnknown *)stm)->lpVtbl->Release((IUnknown *)stm);
        }

        CHECK(vv->Speak(voice, L"Hi", 0, NULL) == S_OK, "SpVoice::Speak");
        CHECK(vv->WaitForNotifyEvent(voice, 1000) == S_OK, "WaitForNotifyEvent signaled");
        SPEVENTSOURCEINFO_T info;
        memset(&info, 0, sizeof(info));
        CHECK(vv->GetInfo(voice, &info) == S_OK && info.ulCount >= 2, "GetInfo ulCount=%lu", (unsigned long)info.ulCount);
        SPEVENT_T evs[4];
        ULONG got = 0;
        hr = vv->GetEvents(voice, 4, evs, &got);
        CHECK((hr == S_OK || hr == S_FALSE) && got >= 2 && evs[0].eEventId == 1 && evs[got - 1].eEventId == 2,
              "GetEvents hr=0x%08lx got=%lu e0=%u elast=%u", (unsigned long)hr, (unsigned long)got, got ? evs[0].eEventId : 0, got ? evs[got - 1].eEventId : 0);

        /* Win11 26100 (S149-RP-04): GetEvents(0, ...) -> S_OK; non-Win32Ev mode -> NULL / SPERR_ALREADY_INITIALIZED */
        got = 99;
        CHECK(vv->GetEvents(voice, 0, NULL, &got) == S_OK && got == 0, "GetEvents(0) -> S_OK got=%lu", (unsigned long)got);

        /* Callback notification */
        g_sapi_cb_hits = 0;
        CHECK(vv->SetNotifyCallbackFunction(voice, (void *)sapi_notify_cb, 0x13, 0x42) == S_OK, "SetNotifyCallbackFunction");
        CHECK(vv->GetNotifyEventHandle(voice) == NULL, "GetNotifyEventHandle after CbFn == NULL");
        CHECK(vv->WaitForNotifyEvent(voice, 0) == (HRESULT)0x80045002, "WaitForNotifyEvent after CbFn == 0x80045002");
        CHECK(vv->Speak(voice, L"Cb", 0, NULL) == S_OK, "Speak for callback");
        CHECK(g_sapi_cb_hits > 0, "SAPI notify callback fired (%ld)", (long)g_sapi_cb_hits);

        /* Pause / Resume tracking */
        SPVOICESTATUS_T st;
        memset(&st, 0, sizeof(st));
        CHECK(vv->Pause(voice) == S_OK, "Pause 1");
        CHECK(vv->Pause(voice) == S_OK, "Pause 2");
        CHECK(vv->GetStatus(voice, &st, NULL) == S_OK && st.dwRunningState == 0, "paused runningState=%lu", (unsigned long)st.dwRunningState);
        CHECK(vv->Resume(voice) == S_OK, "Resume 1");
        CHECK(vv->GetStatus(voice, &st, NULL) == S_OK && st.dwRunningState == 0, "still paused after 1 Resume=%lu", (unsigned long)st.dwRunningState);
        CHECK(vv->Resume(voice) == S_OK, "Resume 2");
        CHECK(vv->GetStatus(voice, &st, NULL) == S_OK && st.dwRunningState == 1, "done after 2 Resumes=%lu", (unsigned long)st.dwRunningState);
        ((IUnknown *)voice)->lpVtbl->Release((IUnknown *)voice);
    }

    /* SpStream::Clone */
    {
        void *stm = NULL;
        CoCreateInstance(&CLSID_SpStream_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_t, &stm);
        CHECK(stm != NULL, "CoCreate SpStream");
        if (stm) {
            const SpStreamVt *sv = *(const SpStreamVt **)stm;
            WCHAR td[MAX_PATH], tf[MAX_PATH];
            GetTempPathW(MAX_PATH, td);
            GetTempFileNameW(td, L"sps", 0, tf);
            CHECK(sv->BindToFile(stm, tf, 3 /* SPFM_CREATE_ALWAYS */, &SPDFID_Wfx_t, NULL, 0) == S_OK, "BindToFile");
            ULONG wr = 0;
            CHECK(sv->Write(stm, "SAPIW13!", 8, &wr) == S_OK && wr == 8, "SpStream Write");
            LARGE_INTEGER z; z.QuadPart = 0;
            sv->Seek(stm, z, STREAM_SEEK_SET, NULL);
            void *cloned = (void *)(uintptr_t)1;
            hr = sv->Clone(stm, &cloned);
            /* Win11 26100 (S149-RP-04): ISpStream::Clone returns E_NOTIMPL */
            CHECK(hr == E_NOTIMPL && cloned == NULL, "SpStream::Clone Win11 E_NOTIMPL hr=0x%08lx cloned=%p", (unsigned long)hr, cloned);
            char buf[16] = { 0 };
            ULONG rd = 0;
            CHECK(sv->Read(stm, buf, 8, &rd) == S_OK && rd == 8 && memcmp(buf, "SAPIW13!", 8) == 0,
                  "SpStream Read rd=%lu buf=%s", (unsigned long)rd, buf);
            ((IUnknown *)stm)->lpVtbl->Release((IUnknown *)stm);
            DeleteFileW(tf);
        }
    }
}

/* =========================================================================
 * 3-7. MSHTML DOM / Doc / Location / Events / ImgCtx & MarkupServices (#41-#45)
 * ========================================================================= */

DEF_GUID(CLSID_HTMLDocument_t, 0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13);
DEF_GUID(IID_IHTMLDocument2_t, 0x332C4425, 0x26CB, 0x11D0, 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19);
DEF_GUID(IID_IHTMLDocument3_t, 0x3050F485, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLDocument4_t, 0x3050F69A, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLDocument7_t, 0x305104B8, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLWindow2_t,   0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19);
DEF_GUID(IID_IHTMLWindow3_t,   0x3050F4AE, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLWindow7_t,   0x305104B5, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IOmHistory_t,     0xFECEAAA2, 0x8405, 0x11CF, 0x8B,0xA1,0x00,0xAA,0x00,0x47,0x6D,0xA6);
DEF_GUID(IID_IHTMLLocation_t,  0x163BB1E0, 0x6E00, 0x11CF, 0x83,0x7A,0x48,0xDC,0x04,0xC1,0x00,0x00);
DEF_GUID(IID_IHTMLDataTransfer_t, 0x3050F4B3, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLEventObj2_t, 0x3050F48B, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLDOMNode_t,   0x3050F5DA, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLElement_t,   0x3050F1FF, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLElement2_t,  0x3050F434, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLFormElement_t, 0x3050F1F7, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLInputElement_t, 0x3050F5D2, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLAnchorElement_t, 0x3050F1DA, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLAreaElement_t, 0x3050F265, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLTable_t,     0x3050F21E, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLTable2_t,    0x3050F4AD, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLStyleSheet_t, 0x3050F2E3, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IMarkupContainer2_t, 0x3050F648, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IOleInPlaceObjectWindowless_t, 0x1C2056CC, 0x5EF4, 0x101B, 0x8B,0xC8,0x00,0xAA,0x00,0x3E,0x3B,0x29);
DEF_GUID(IID_IServiceProvider_t, 0x6D5140C1, 0x7436, 0x11CE, 0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA);
DEF_GUID(SID_SHTMLEditServices_t, 0x3050F7F9, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IHTMLEditServices_t, 0x3050F663, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IMarkupServices_t, 0x3050F4A0, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(CLSID_IImgCtx_t,      0x3050F3D6, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IImgCtx_t,        0x3050F3D7, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(IID_IPersistStreamInit_t, 0x7FD52380, 0x4E07, 0x101B, 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13);

/* Helpers to call COM vtable slots cleanly */

static void doc_write_html(void *doc2, const WCHAR *html)
{
    SAFEARRAYBOUND b = { 1, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_VARIANT, 1, &b);
    VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(html);
    LONG idx = 0;
    SafeArrayPutElement(sa, &idx, &v);
    VariantClear(&v);
    /* IHTMLDocument2: write=59, close=62 */
    VSLOT(doc2, 59, HRESULT (WINAPI *)(void *, SAFEARRAY *))(doc2, sa);
    VSLOT(doc2, 62, HRESULT (WINAPI *)(void *))(doc2);
    SafeArrayDestroy(sa);
}

static void test_mshtml_w13(void)
{
    void *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2_t, &doc2);
    CHECK(hr == S_OK && doc2 != NULL, "CoCreate HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc2) return;

    void *psi = NULL;
    if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IPersistStreamInit_t, &psi) == S_OK && psi) {
        VSLOT(psi, 8, HRESULT (WINAPI *)(void *))(psi); /* InitNew */
        ((IUnknown *)psi)->lpVtbl->Release((IUnknown *)psi);
    }

    doc_write_html(doc2,
        L"<html><head><style id='s1'></style></head><body>"
        L"<form id='f1' action='http://example.local/go' method='get'>"
        L"<input id='i1' name='q' value='orig'/><input id='c1' type='checkbox' name='ok' checked/>"
        L"</form>"
        L"<a id='a1' href='http://old.example:8080/p1?a=1#h1'>link</a>"
        L"<area id='ar1' href='http://area.example/x'/>"
        L"<table id='t1'><tr id='r0'><td>R0</td></tr><tr id='r1'><td>R1</td></tr><tr id='r2'><td>R2</td></tr></table>"
        L"<div id='wrap'>before<span id='mid'>inner</span>after</div>"
        L"</body></html>");

    void *doc3 = NULL;
    CHECK(((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IHTMLDocument3_t, &doc3) == S_OK && doc3, "QI doc3");
    if (doc3) {
        /* 3a. Form reset & submit */
        BSTR bf1 = SysAllocString(L"f1"), bi1 = SysAllocString(L"i1"), bc1 = SysAllocString(L"c1");
        void *e_f1 = NULL, *e_i1 = NULL, *e_c1 = NULL;
        /* IHTMLDocument3::getElementById is slot 46 */
        VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bf1, &e_f1);
        VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bi1, &e_i1);
        VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bc1, &e_c1);
        SysFreeString(bf1); SysFreeString(bi1); SysFreeString(bc1);

        if (e_f1 && e_i1 && e_c1) {
            void *form = NULL, *in1 = NULL, *ck1 = NULL;
            ((IUnknown *)e_f1)->lpVtbl->QueryInterface((IUnknown *)e_f1, &IID_IHTMLFormElement_t, &form);
            ((IUnknown *)e_i1)->lpVtbl->QueryInterface((IUnknown *)e_i1, &IID_IHTMLInputElement_t, &in1);
            ((IUnknown *)e_c1)->lpVtbl->QueryInterface((IUnknown *)e_c1, &IID_IHTMLInputElement_t, &ck1);
            if (form && in1 && ck1) {
                /* IHTMLInputElement: put_value=9, get_value=10, put_checked=36, get_checked=37 */
                BSTR mod = SysAllocString(L"changed");
                VSLOT(in1, 9, HRESULT (WINAPI *)(void *, BSTR))(in1, mod);
                SysFreeString(mod);
                VSLOT(ck1, 36, HRESULT (WINAPI *)(void *, VARIANT_BOOL))(ck1, VARIANT_FALSE);

                /* IHTMLFormElement: submit=24, reset=25 */
                CHECK(VSLOT(form, 25, HRESULT (WINAPI *)(void *))(form) == S_OK, "form.reset()");
                BSTR gotv = NULL;
                VSLOT(in1, 10, HRESULT (WINAPI *)(void *, BSTR *))(in1, &gotv);
                VARIANT_BOOL gotc = VARIANT_FALSE;
                VSLOT(ck1, 37, HRESULT (WINAPI *)(void *, VARIANT_BOOL *))(ck1, &gotc);
                CHECK(gotv && wcscmp(gotv, L"orig") == 0 && gotc == VARIANT_TRUE,
                      "form.reset restored value=%ls checked=%d", gotv ? gotv : L"(null)", (int)gotc);
                if (gotv) SysFreeString(gotv);

                CHECK(VSLOT(form, 24, HRESULT (WINAPI *)(void *))(form) == S_OK, "form.submit()");
                BSTR url = NULL;
                /* IHTMLDocument2::get_URL is slot 40 */
                VSLOT(doc2, 40, HRESULT (WINAPI *)(void *, BSTR *))(doc2, &url);
                CHECK(url && wcsstr(url, L"example.local/go") != NULL && wcsstr(url, L"q=orig") != NULL,
                      "form.submit navigated URL=%ls", url ? url : L"(null)");
                if (url) SysFreeString(url);
            }
            if (form) ((IUnknown *)form)->lpVtbl->Release((IUnknown *)form);
            if (in1) ((IUnknown *)in1)->lpVtbl->Release((IUnknown *)in1);
            if (ck1) ((IUnknown *)ck1)->lpVtbl->Release((IUnknown *)ck1);
        }
        if (e_f1) ((IUnknown *)e_f1)->lpVtbl->Release((IUnknown *)e_f1);
        if (e_i1) ((IUnknown *)e_i1)->lpVtbl->Release((IUnknown *)e_i1);
        if (e_c1) ((IUnknown *)e_c1)->lpVtbl->Release((IUnknown *)e_c1);

        /* 3b. Anchor & Area URL setters */
        BSTR ba1 = SysAllocString(L"a1"), bar1 = SysAllocString(L"ar1");
        void *ea = NULL, *ear = NULL;
        VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, ba1, &ea);
        VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bar1, &ear);
        SysFreeString(ba1); SysFreeString(bar1);
        if (ea) {
            void *anc = NULL;
            ((IUnknown *)ea)->lpVtbl->QueryInterface((IUnknown *)ea, &IID_IHTMLAnchorElement_t, &anc);
            if (anc) {
                /* IHTMLAnchorElement: get_href=8, put_host=21, put_hostname=23, put_pathname=25, put_port=27, put_protocol=29, put_search=31, put_hash=33 */
                BSTR bprot = SysAllocString(L"https:"), bhn = SysAllocString(L"new.example"), bport = SysAllocString(L"9443");
                BSTR bpath = SysAllocString(L"/v2/path"), bq = SysAllocString(L"?k=v"), bh = SysAllocString(L"#sec");
                CHECK(VSLOT(anc, 29, HRESULT (WINAPI *)(void *, BSTR))(anc, bprot) == S_OK, "a.put_protocol");
                CHECK(VSLOT(anc, 23, HRESULT (WINAPI *)(void *, BSTR))(anc, bhn) == S_OK, "a.put_hostname");
                CHECK(VSLOT(anc, 27, HRESULT (WINAPI *)(void *, BSTR))(anc, bport) == S_OK, "a.put_port");
                CHECK(VSLOT(anc, 25, HRESULT (WINAPI *)(void *, BSTR))(anc, bpath) == S_OK, "a.put_pathname");
                CHECK(VSLOT(anc, 31, HRESULT (WINAPI *)(void *, BSTR))(anc, bq) == S_OK, "a.put_search");
                CHECK(VSLOT(anc, 33, HRESULT (WINAPI *)(void *, BSTR))(anc, bh) == S_OK, "a.put_hash");
                BSTR href = NULL;
                VSLOT(anc, 8, HRESULT (WINAPI *)(void *, BSTR *))(anc, &href);
                CHECK(href && wcscmp(href, L"https://new.example:9443/v2/path?k=v#sec") == 0,
                      "a.href after setters=%ls", href ? href : L"(null)");
                if (href) SysFreeString(href);
                SysFreeString(bprot); SysFreeString(bhn); SysFreeString(bport);
                SysFreeString(bpath); SysFreeString(bq); SysFreeString(bh);
                ((IUnknown *)anc)->lpVtbl->Release((IUnknown *)anc);
            }
            ((IUnknown *)ea)->lpVtbl->Release((IUnknown *)ea);
        }
        if (ear) {
            void *area = NULL;
            ((IUnknown *)ear)->lpVtbl->QueryInterface((IUnknown *)ear, &IID_IHTMLAreaElement_t, &area);
            if (area) {
                /* IHTMLAreaElement: get_href=12, put_host=19, put_pathname=23, put_hash=31 */
                BSTR bhost = SysAllocString(L"moved.test:77"), bhash = SysAllocString(L"#top");
                CHECK(VSLOT(area, 19, HRESULT (WINAPI *)(void *, BSTR))(area, bhost) == S_OK, "area.put_host");
                CHECK(VSLOT(area, 31, HRESULT (WINAPI *)(void *, BSTR))(area, bhash) == S_OK, "area.put_hash");
                BSTR href = NULL;
                VSLOT(area, 12, HRESULT (WINAPI *)(void *, BSTR *))(area, &href);
                CHECK(href && wcsstr(href, L"moved.test:77") != NULL && wcsstr(href, L"#top") != NULL,
                      "area.href=%ls", href ? href : L"(null)");
                if (href) SysFreeString(href);
                SysFreeString(bhost); SysFreeString(bhash);
                ((IUnknown *)area)->lpVtbl->Release((IUnknown *)area);
            }
            ((IUnknown *)ear)->lpVtbl->Release((IUnknown *)ear);
        }

        /* 3c. Table::moveRow */
        BSTR bt1 = SysAllocString(L"t1");
        void *et1 = NULL;
        VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bt1, &et1);
        SysFreeString(bt1);
        if (et1) {
            void *tbl2 = NULL;
            ((IUnknown *)et1)->lpVtbl->QueryInterface((IUnknown *)et1, &IID_IHTMLTable2_t, &tbl2);
            if (tbl2) {
                /* IHTMLTable2: firstPage=7, lastPage=8, get_cells=9, moveRow=10 */
                IDispatch *moved = NULL;
                hr = VSLOT(tbl2, 10, HRESULT (WINAPI *)(void *, LONG, LONG, IDispatch **))(tbl2, 0, 2, &moved);
                CHECK(hr == S_OK && moved != NULL, "table.moveRow(0,2) hr=0x%08lx moved=%p", (unsigned long)hr, moved);
                if (moved) {
                    void *el = NULL;
                    moved->lpVtbl->QueryInterface(moved, &IID_IHTMLElement_t, &el);
                    if (el) {
                        BSTR id = NULL;
                        /* IHTMLElement::get_id is slot 13 */
                        VSLOT(el, 13, HRESULT (WINAPI *)(void *, BSTR *))(el, &id);
                        CHECK(id && wcscmp(id, L"r0") == 0, "moved row id=%ls", id ? id : L"(null)");
                        if (id) SysFreeString(id);
                        ((IUnknown *)el)->lpVtbl->Release((IUnknown *)el);
                    }
                    moved->lpVtbl->Release(moved);
                }
                ((IUnknown *)tbl2)->lpVtbl->Release((IUnknown *)tbl2);
            }
            ((IUnknown *)et1)->lpVtbl->Release((IUnknown *)et1);
        }

        /* 3d. applyElement & replaceAdjacentText */
        BSTR bmid = SysAllocString(L"mid");
        void *emid = NULL;
        VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bmid, &emid);
        SysFreeString(bmid);
        if (emid) {
            void *el2 = NULL;
            ((IUnknown *)emid)->lpVtbl->QueryInterface((IUnknown *)emid, &IID_IHTMLElement2_t, &el2);
            if (el2) {
                /* IHTMLElement2: applyElement=91, getAdjacentText=92, replaceAdjacentText=93 */
                BSTR w_bb = SysAllocString(L"beforeBegin"), repl = SysAllocString(L"NEWPRE");
                BSTR oldt = NULL;
                hr = VSLOT(el2, 93, HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR *))(el2, w_bb, repl, &oldt);
                CHECK(hr == S_OK && oldt && wcscmp(oldt, L"before") == 0,
                      "replaceAdjacentText hr=0x%08lx old=%ls", (unsigned long)hr, oldt ? oldt : L"(null)");
                if (oldt) SysFreeString(oldt);
                BSTR checkt = NULL;
                VSLOT(el2, 92, HRESULT (WINAPI *)(void *, BSTR, BSTR *))(el2, w_bb, &checkt);
                CHECK(checkt && wcscmp(checkt, L"NEWPRE") == 0, "getAdjacentText after replace=%ls", checkt ? checkt : L"(null)");
                if (checkt) SysFreeString(checkt);
                SysFreeString(w_bb); SysFreeString(repl);

                /* applyElement("outside") */
                BSTR btag = SysAllocString(L"b"), w_out = SysAllocString(L"outside");
                void *new_b = NULL, *applied = NULL;
                /* IHTMLDocument2::createElement is slot 72 */
                VSLOT(doc2, 72, HRESULT (WINAPI *)(void *, BSTR, void **))(doc2, btag, &new_b);
                if (new_b) {
                    hr = VSLOT(el2, 91, HRESULT (WINAPI *)(void *, void *, BSTR, void **))(el2, new_b, w_out, &applied);
                    CHECK(hr == S_OK && applied != NULL, "applyElement(outside) hr=0x%08lx", (unsigned long)hr);
                    if (applied) ((IUnknown *)applied)->lpVtbl->Release((IUnknown *)applied);
                    void *par = NULL;
                    /* IHTMLElement::get_parentElement is slot 15 */
                    VSLOT(emid, 15, HRESULT (WINAPI *)(void *, void **))(emid, &par);
                    if (par) {
                        BSTR ptag = NULL;
                        /* IHTMLElement::get_tagName is slot 14 */
                        VSLOT(par, 14, HRESULT (WINAPI *)(void *, BSTR *))(par, &ptag);
                        CHECK(ptag && _wcsicmp(ptag, L"B") == 0, "applyElement new parent=%ls", ptag ? ptag : L"(null)");
                        if (ptag) SysFreeString(ptag);
                        ((IUnknown *)par)->lpVtbl->Release((IUnknown *)par);
                    }
                    ((IUnknown *)new_b)->lpVtbl->Release((IUnknown *)new_b);
                }
                SysFreeString(btag); SysFreeString(w_out);
                ((IUnknown *)el2)->lpVtbl->Release((IUnknown *)el2);
            }
            ((IUnknown *)emid)->lpVtbl->Release((IUnknown *)emid);
        }

        /* 3e. StyleSheet get_imports / addImport / removeImport */
        void *ss = NULL;
        /* IHTMLDocument2::createStyleSheet is slot 115 */
        BSTR empty_b = SysAllocString(L"");
        VSLOT(doc2, 115, HRESULT (WINAPI *)(void *, BSTR, LONG, void **))(doc2, empty_b, -1, &ss);
        SysFreeString(empty_b);
        if (ss) {
            /* IHTMLStyleSheet: get_imports=14, addImport=19, removeImport=21 */
            BSTR imp1 = SysAllocString(L"a.css"), imp2 = SysAllocString(L"b.css");
            LONG idx1 = -1, idx2 = -1;
            CHECK(VSLOT(ss, 19, HRESULT (WINAPI *)(void *, BSTR, LONG, LONG *))(ss, imp1, -1, &idx1) == S_OK && idx1 == 0, "addImport 0");
            CHECK(VSLOT(ss, 19, HRESULT (WINAPI *)(void *, BSTR, LONG, LONG *))(ss, imp2, -1, &idx2) == S_OK && idx2 == 1, "addImport 1");
            void *imps = NULL;
            hr = VSLOT(ss, 14, HRESULT (WINAPI *)(void *, void **))(ss, &imps);
            CHECK(hr == S_OK && imps != NULL, "get_imports hr=0x%08lx", (unsigned long)hr);
            if (imps) {
                LONG len = -1;
                /* IHTMLStyleSheetsCollection::get_length is slot 7 */
                VSLOT(imps, 7, HRESULT (WINAPI *)(void *, LONG *))(imps, &len);
                CHECK(len == 2, "imports.length=%ld", (long)len);
                ((IUnknown *)imps)->lpVtbl->Release((IUnknown *)imps);
            }
            CHECK(VSLOT(ss, 21, HRESULT (WINAPI *)(void *, LONG))(ss, 0) == S_OK, "removeImport(0)");
            imps = NULL;
            if (VSLOT(ss, 14, HRESULT (WINAPI *)(void *, void **))(ss, &imps) == S_OK && imps) {
                LONG len = -1;
                VSLOT(imps, 7, HRESULT (WINAPI *)(void *, LONG *))(imps, &len);
                CHECK(len == 1, "imports.length after remove=%ld", (long)len);
                ((IUnknown *)imps)->lpVtbl->Release((IUnknown *)imps);
            }
            SysFreeString(imp1); SysFreeString(imp2);
            ((IUnknown *)ss)->lpVtbl->Release((IUnknown *)ss);
        }
        ((IUnknown *)doc3)->lpVtbl->Release((IUnknown *)doc3);
    }

    /* 4. mshtml_doc.cpp (#42): createProcessingInstruction, GetMasterElement, GetDropTarget, GetSelectionServices */
    {
        void *doc7 = NULL;
        if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IHTMLDocument7_t, &doc7) == S_OK && doc7) {
            /* IHTMLDocument7::createProcessingInstruction is slot 19 (Win11 26100 S143-RP-04 -> 0x80700009 on HTML doc) */
            BSTR tgt = SysAllocString(L"xml-stylesheet"), dat = SysAllocString(L"type=\"text/css\"");
            void *pi = (void *)0x1;
            hr = VSLOT(doc7, 19, HRESULT (WINAPI *)(void *, BSTR, BSTR, void **))(doc7, tgt, dat, &pi);
            CHECK(hr == (HRESULT)0x80700009 && pi == NULL, "S143-OPEN-4 createProcessingInstruction hr=0x%08lx pi=%p", (unsigned long)hr, pi);
            SysFreeString(tgt); SysFreeString(dat);
            ((IUnknown *)doc7)->lpVtbl->Release((IUnknown *)doc7);
        }

        void *mc2 = NULL;
        if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IMarkupContainer2_t, &mc2) == S_OK && mc2) {
            /* Win11 26100 (S149-RP-35): top-level HTMLDocument GetMasterElement -> S_OK, NULL */
            void *master = (void *)(uintptr_t)1;
            hr = VSLOT(mc2, 9, HRESULT (WINAPI *)(void *, void **))(mc2, &master);
            CHECK(hr == S_OK && master == NULL, "IMarkupContainer2::GetMasterElement hr=0x%08lx m=%p", (unsigned long)hr, master);
            ((IUnknown *)mc2)->lpVtbl->Release((IUnknown *)mc2);
        }

        void *ipow = NULL;
        if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IOleInPlaceObjectWindowless_t, &ipow) == S_OK && ipow) {
            /* IOleInPlaceObjectWindowless::GetDropTarget is slot 10 */
            void *dt = NULL;
            hr = VSLOT(ipow, 10, HRESULT (WINAPI *)(void *, void **))(ipow, &dt);
            CHECK(hr == S_OK && dt != NULL, "GetDropTarget hr=0x%08lx dt=%p", (unsigned long)hr, dt);
            if (dt) {
                /* R1 #8 regression: COM identity — IDropTarget::QI(IID_IDropTarget) must succeed */
                static const GUID kIID_IDropTarget = { 0x00000122, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
                void *dt2 = NULL;
                HRESULT qhr = ((IUnknown *)dt)->lpVtbl->QueryInterface((IUnknown *)dt, &kIID_IDropTarget, &dt2);
                CHECK(qhr == S_OK && dt2 == dt, "IDropTarget QI identity hr=0x%08lx same=%d", (unsigned long)qhr, dt2 == dt);
                if (dt2) ((IUnknown *)dt2)->lpVtbl->Release((IUnknown *)dt2);
                ((IUnknown *)dt)->lpVtbl->Release((IUnknown *)dt);
            }
            ((IUnknown *)ipow)->lpVtbl->Release((IUnknown *)ipow);
        }

        void *sp = NULL;
        if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IServiceProvider_t, &sp) == S_OK && sp) {
            void *es = NULL;
            hr = VSLOT(sp, 3, HRESULT (WINAPI *)(void *, const GUID *, const GUID *, void **))(sp, &SID_SHTMLEditServices_t, &IID_IHTMLEditServices_t, &es);
            CHECK(hr == S_OK && es != NULL, "QueryService SHTMLEditServices hr=0x%08lx", (unsigned long)hr);
            if (es) {
                /* IHTMLEditServices::GetSelectionServices is slot 5 */
                void *ssvc = NULL;
                hr = VSLOT(es, 5, HRESULT (WINAPI *)(void *, void *, void **))(es, NULL, &ssvc);
                CHECK(hr == S_OK && ssvc != NULL, "GetSelectionServices hr=0x%08lx ssvc=%p", (unsigned long)hr, ssvc);
                if (ssvc) ((IUnknown *)ssvc)->lpVtbl->Release((IUnknown *)ssvc);
                ((IUnknown *)es)->lpVtbl->Release((IUnknown *)es);
            }
            ((IUnknown *)sp)->lpVtbl->Release((IUnknown *)sp);
        }
    }

    /* 5. mshtml_location.cpp (#43): history, scroll/move/resize, clipboardData, getSelection */
    {
        void *win2 = NULL;
        /* IHTMLDocument2::get_parentWindow is slot 108 */
        VSLOT(doc2, 108, HRESULT (WINAPI *)(void *, void **))(doc2, &win2);
        CHECK(win2 != NULL, "get_parentWindow");
        if (win2) {
            /* History back/forward/go via location navigations */
            void *loc = NULL, *hist = NULL;
            /* IHTMLWindow2: get_location=20, get_history=21 */
            VSLOT(win2, 20, HRESULT (WINAPI *)(void *, void **))(win2, &loc);
            VSLOT(win2, 21, HRESULT (WINAPI *)(void *, void **))(win2, &hist);
            if (loc && hist) {
                BSTR u1 = SysAllocString(L"http://h.local/one"), u2 = SysAllocString(L"http://h.local/two");
                /* IHTMLLocation: put_href=7, get_href=8 */
                VSLOT(loc, 7, HRESULT (WINAPI *)(void *, BSTR))(loc, u1);
                VSLOT(loc, 7, HRESULT (WINAPI *)(void *, BSTR))(loc, u2);
                SysFreeString(u1); SysFreeString(u2);
                /* IOmHistory: get_length=7, back=8, forward=9, go=10 */
                short hlen = 0;
                VSLOT(hist, 7, HRESULT (WINAPI *)(void *, short *))(hist, &hlen);
                CHECK(hlen >= 2, "history.length=%d", (int)hlen);
                CHECK(VSLOT(hist, 8, HRESULT (WINAPI *)(void *, VARIANT *))(hist, NULL) == S_OK, "history.back");
                BSTR cur = NULL;
                VSLOT(loc, 8, HRESULT (WINAPI *)(void *, BSTR *))(loc, &cur);
                CHECK(cur && wcscmp(cur, L"http://h.local/one") == 0, "after back url=%ls", cur ? cur : L"(null)");
                if (cur) SysFreeString(cur);
                CHECK(VSLOT(hist, 9, HRESULT (WINAPI *)(void *, VARIANT *))(hist, NULL) == S_OK, "history.forward");
                cur = NULL;
                VSLOT(loc, 8, HRESULT (WINAPI *)(void *, BSTR *))(loc, &cur);
                CHECK(cur && wcscmp(cur, L"http://h.local/two") == 0, "after forward url=%ls", cur ? cur : L"(null)");
                if (cur) SysFreeString(cur);
                VARIANT d; VariantInit(&d); d.vt = VT_I4; d.lVal = -1;
                CHECK(VSLOT(hist, 10, HRESULT (WINAPI *)(void *, VARIANT *))(hist, &d) == S_OK, "history.go(-1)");
                cur = NULL;
                VSLOT(loc, 8, HRESULT (WINAPI *)(void *, BSTR *))(loc, &cur);
                CHECK(cur && wcscmp(cur, L"http://h.local/one") == 0, "after go(-1) url=%ls", cur ? cur : L"(null)");
                if (cur) SysFreeString(cur);

                /* R1 #12 regression: location.replace() replaces current history entry without growing length */
                short len_before = 0, len_after = 0;
                VSLOT(hist, 7, HRESULT (WINAPI *)(void *, short *))(hist, &len_before);
                BSTR urep = SysAllocString(L"http://h.local/replaced");
                /* IHTMLLocation::replace is slot 24 */
                CHECK(VSLOT(loc, 24, HRESULT (WINAPI *)(void *, BSTR))(loc, urep) == S_OK, "location.replace");
                SysFreeString(urep);
                VSLOT(hist, 7, HRESULT (WINAPI *)(void *, short *))(hist, &len_after);
                CHECK(len_after == len_before, "location.replace kept history.length=%d (was %d)", (int)len_after, (int)len_before);
                /* R1 #1 regression: history.go with non-finite / huge VT_R8 doesn't UB */
                VARIANT dv; VariantInit(&dv); dv.vt = VT_R8; dv.dblVal = 1e30;
                CHECK(VSLOT(hist, 10, HRESULT (WINAPI *)(void *, VARIANT *))(hist, &dv) == S_OK, "history.go(1e30)");
                dv.dblVal = 0.0 / 0.0;
                CHECK(VSLOT(hist, 10, HRESULT (WINAPI *)(void *, VARIANT *))(hist, &dv) == S_OK, "history.go(NaN)");
            }
            if (loc) ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
            if (hist) ((IUnknown *)hist)->lpVtbl->Release((IUnknown *)hist);

            /* R1 #1 regression: window.history must NOT create a refcount cycle leaking HTMLDocument */
            {
                void *cdoc = NULL;
                if (CoCreateInstance(&CLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2_t, &cdoc) == S_OK && cdoc) {
                    void *cwin = NULL, *chist = NULL;
                    VSLOT(cdoc, 108, HRESULT (WINAPI *)(void *, void **))(cdoc, &cwin);
                    if (cwin) {
                        VSLOT(cwin, 21, HRESULT (WINAPI *)(void *, void **))(cwin, &chist);
                        if (chist) ((IUnknown *)chist)->lpVtbl->Release((IUnknown *)chist);
                        ((IUnknown *)cwin)->lpVtbl->Release((IUnknown *)cwin);
                    }
                    ULONG final_refs = ((IUnknown *)cdoc)->lpVtbl->Release((IUnknown *)cdoc);
                    CHECK(final_refs == 0, "window.history no refcount cycle final_refs=%lu", (unsigned long)final_refs);
                }
            }

            /* scroll/scrollBy/scrollTo/moveTo/moveBy/resizeTo/resizeBy */
            /* IHTMLWindow2: scroll=62, scrollBy=70, scrollTo=71, moveTo=72, moveBy=73, resizeTo=74, resizeBy=75 */
            CHECK(VSLOT(win2, 62, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 10, 20) == S_OK, "window.scroll");
            CHECK(VSLOT(win2, 70, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 5, 15) == S_OK, "window.scrollBy");
            CHECK(VSLOT(win2, 71, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 100, 200) == S_OK, "window.scrollTo");
            /* Win11 26100 (S149-RP-06): unhosted window moveTo/moveBy/resizeTo/resizeBy -> S_FALSE */
            CHECK(VSLOT(win2, 72, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 10, 10) == S_FALSE, "window.moveTo");
            CHECK(VSLOT(win2, 73, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 5, 5) == S_FALSE, "window.moveBy");
            CHECK(VSLOT(win2, 74, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 320, 240) == S_FALSE, "window.resizeTo");
            CHECK(VSLOT(win2, 75, HRESULT (WINAPI *)(void *, LONG, LONG))(win2, 10, 10) == S_FALSE, "window.resizeBy");

            /* IHTMLWindow3::get_clipboardData (slot 18) backed by Win32 clipboard */
            void *win3 = NULL;
            if (((IUnknown *)win2)->lpVtbl->QueryInterface((IUnknown *)win2, &IID_IHTMLWindow3_t, &win3) == S_OK && win3) {
                void *cb = NULL;
                hr = VSLOT(win3, 18, HRESULT (WINAPI *)(void *, void **))(win3, &cb);
                CHECK(hr == S_OK && cb != NULL, "get_clipboardData hr=0x%08lx cb=%p", (unsigned long)hr, cb);
                if (cb) {
                    /* IHTMLDataTransfer: setData=7, getData=8, clearData=9 */
                    BSTR fmt = SysAllocString(L"Text");
                    VARIANT vset; VariantInit(&vset); vset.vt = VT_BSTR; vset.bstrVal = SysAllocString(L"ClipWave13");
                    VARIANT_BOOL ok = VARIANT_FALSE;
                    CHECK(VSLOT(cb, 7, HRESULT (WINAPI *)(void *, BSTR, VARIANT *, VARIANT_BOOL *))(cb, fmt, &vset, &ok) == S_OK && ok == VARIANT_TRUE,
                          "clipboardData.setData");
                    VariantClear(&vset);
                    VARIANT vgot; VariantInit(&vgot);
                    CHECK(VSLOT(cb, 8, HRESULT (WINAPI *)(void *, BSTR, VARIANT *))(cb, fmt, &vgot) == S_OK &&
                          vgot.vt == VT_BSTR && wcscmp(vgot.bstrVal, L"ClipWave13") == 0,
                          "clipboardData.getData vt=%u", vgot.vt);
                    VariantClear(&vgot);
                    /* Verify Win32 clipboard has it too */
                    if (OpenClipboard(NULL)) {
                        HANDLE h = GetClipboardData(CF_UNICODETEXT);
                        const WCHAR *p = h ? (const WCHAR *)GlobalLock(h) : NULL;
                        CHECK(p && wcscmp(p, L"ClipWave13") == 0, "Win32 clipboard text=%ls", p ? p : L"(null)");
                        if (p) GlobalUnlock(h);
                        CloseClipboard();
                    }
                    ok = VARIANT_FALSE;
                    CHECK(VSLOT(cb, 9, HRESULT (WINAPI *)(void *, BSTR, VARIANT_BOOL *))(cb, fmt, &ok) == S_OK, "clipboardData.clearData");
                    SysFreeString(fmt);
                    ((IUnknown *)cb)->lpVtbl->Release((IUnknown *)cb);
                }
                ((IUnknown *)win3)->lpVtbl->Release((IUnknown *)win3);
            }

            /* IHTMLWindow7::getSelection (slot 7) */
            void *win7 = NULL;
            if (((IUnknown *)win2)->lpVtbl->QueryInterface((IUnknown *)win2, &IID_IHTMLWindow7_t, &win7) == S_OK && win7) {
                void *sel = NULL;
                hr = VSLOT(win7, 7, HRESULT (WINAPI *)(void *, void **))(win7, &sel);
                CHECK(hr == S_OK && sel != NULL, "window.getSelection hr=0x%08lx sel=%p", (unsigned long)hr, sel);
                if (sel) ((IUnknown *)sel)->lpVtbl->Release((IUnknown *)sel);
                ((IUnknown *)win7)->lpVtbl->Release((IUnknown *)win7);
            }
            ((IUnknown *)win2)->lpVtbl->Release((IUnknown *)win2);
        }
    }

    /* 6. mshtml_events.cpp (#44): IHTMLEventObj2::get_dataTransfer */
    {
        void *doc4 = NULL;
        if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IHTMLDocument4_t, &doc4) == S_OK && doc4) {
            /* IHTMLDocument4::createEventObject is slot 15 */
            void *ev = NULL;
            hr = VSLOT(doc4, 15, HRESULT (WINAPI *)(void *, VARIANT *, void **))(doc4, NULL, &ev);
            if (hr == S_OK && ev) {
                void *ev2 = NULL;
                if (((IUnknown *)ev)->lpVtbl->QueryInterface((IUnknown *)ev, &IID_IHTMLEventObj2_t, &ev2) == S_OK && ev2) {
                    /* IHTMLEventObj2: put_type=38, get_dataTransfer=62 */
                    BSTR tclick = SysAllocString(L"click"), tdrop = SysAllocString(L"drop");
                    VSLOT(ev2, 38, HRESULT (WINAPI *)(void *, BSTR))(ev2, tclick);
                    void *dt = (void *)(uintptr_t)1;
                    hr = VSLOT(ev2, 62, HRESULT (WINAPI *)(void *, void **))(ev2, &dt);
                    CHECK(hr == S_OK && dt == NULL, "click get_dataTransfer hr=0x%08lx dt=%p", (unsigned long)hr, dt);

                    /* Win11 26100 (S149-RP-06): synthetic createEventObject() "drop" get_dataTransfer -> S_OK, NULL */
                    VSLOT(ev2, 38, HRESULT (WINAPI *)(void *, BSTR))(ev2, tdrop);
                    dt = (void *)(uintptr_t)1;
                    hr = VSLOT(ev2, 62, HRESULT (WINAPI *)(void *, void **))(ev2, &dt);
                    CHECK(hr == S_OK && dt == NULL, "drop get_dataTransfer hr=0x%08lx dt=%p", (unsigned long)hr, dt);
                    SysFreeString(tclick); SysFreeString(tdrop);
                    ((IUnknown *)ev2)->lpVtbl->Release((IUnknown *)ev2);
                }
                ((IUnknown *)ev)->lpVtbl->Release((IUnknown *)ev);
            }
            ((IUnknown *)doc4)->lpVtbl->Release((IUnknown *)doc4);
        }
    }

    /* 7. p2_web_mshtml_classes.cpp (#45): IMarkupServices & IImgCtx::StretchBlt */
    {
        void *ms = NULL;
        if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IMarkupServices_t, &ms) == S_OK && ms) {
            /* IMarkupServices: CreateMarkupPointer=3, CreateMarkupContainer=4, CreateElement=5, CloneElement=6,
             * InsertElement=7, RemoveElement=8, InsertText=12 */
            void *mc = NULL;
            CHECK(VSLOT(ms, 4, HRESULT (WINAPI *)(void *, void **))(ms, NULL) == E_INVALIDARG,
                  "S143-OPEN-6 CreateMarkupContainer(NULL) -> E_INVALIDARG");
            hr = VSLOT(ms, 4, HRESULT (WINAPI *)(void *, void **))(ms, &mc);
            CHECK(hr == S_OK && mc != NULL, "IMarkupServices::CreateMarkupContainer hr=0x%08lx", (unsigned long)hr);

            void *el = NULL, *cl = NULL, *mp1 = NULL, *mp2 = NULL;
            VSLOT(ms, 3, HRESULT (WINAPI *)(void *, void **))(ms, &mp1);
            VSLOT(ms, 3, HRESULT (WINAPI *)(void *, void **))(ms, &mp2);
            /* Win11 26100 (p8s6 markup_imgctx): IMarkupPointer must be positioned before InsertElement/InsertText */
            if (mc && mp1) VSLOT(mp1, 13, HRESULT (WINAPI *)(void *, void *, BOOL))(mp1, mc, TRUE);
            if (mc && mp2) VSLOT(mp2, 13, HRESULT (WINAPI *)(void *, void *, BOOL))(mp2, mc, FALSE);
            if (mc) ((IUnknown *)mc)->lpVtbl->Release((IUnknown *)mc);
            hr = VSLOT(ms, 5, HRESULT (WINAPI *)(void *, DWORD, WCHAR *, void **))(ms, 86 /* TAGID_SPAN */, NULL, &el);
            CHECK(hr == S_OK && el != NULL, "CreateElement(SPAN)");
            if (el) {
                hr = VSLOT(ms, 6, HRESULT (WINAPI *)(void *, void *, void **))(ms, el, &cl);
                CHECK(hr == S_OK && cl != NULL && cl != el, "CloneElement hr=0x%08lx cl=%p", (unsigned long)hr, cl);
                CHECK(VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, mp1, mp2) == S_OK, "InsertElement");
                WCHAR ins[] = L"MK_W13";
                CHECK(VSLOT(ms, 12, HRESULT (WINAPI *)(void *, WCHAR *, LONG, void *))(ms, ins, 6, mp1) == S_OK, "InsertText");
                void *body = NULL;
                /* IHTMLDocument2::get_body is slot 9 */
                VSLOT(doc2, 9, HRESULT (WINAPI *)(void *, void **))(doc2, &body);
                if (body) {
                    BSTR it = NULL;
                    /* IHTMLElement::get_innerText is slot 60 */
                    VSLOT(body, 60, HRESULT (WINAPI *)(void *, BSTR *))(body, &it);
                    CHECK(it && wcsstr(it, L"MK_W13") != NULL, "InsertText reflected in body=%ls", it ? it : L"(null)");
                    if (it) SysFreeString(it);
                    ((IUnknown *)body)->lpVtbl->Release((IUnknown *)body);
                }
                CHECK(VSLOT(ms, 8, HRESULT (WINAPI *)(void *, void *))(ms, el) == S_OK, "RemoveElement");
                void *par = NULL;
                VSLOT(el, 15, HRESULT (WINAPI *)(void *, void **))(el, &par);
                CHECK(par == NULL, "RemoveElement cleared parent");
                if (par) ((IUnknown *)par)->lpVtbl->Release((IUnknown *)par);
                if (cl) ((IUnknown *)cl)->lpVtbl->Release((IUnknown *)cl);
                ((IUnknown *)el)->lpVtbl->Release((IUnknown *)el);
            }
            if (mp1) ((IUnknown *)mp1)->lpVtbl->Release((IUnknown *)mp1);
            if (mp2) ((IUnknown *)mp2)->lpVtbl->Release((IUnknown *)mp2);
            /* R1 #3 regression: ParseGlobal with UTF-16LE FF FE BOM does not truncate at NUL byte */
            {
                static const WCHAR u16_html[] = L"<html><body><p>UTF16W13</p></body></html>";
                SIZE_T cb = 2 + sizeof(u16_html);
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, cb);
                if (hg) {
                    BYTE *p = (BYTE *)GlobalLock(hg);
                    p[0] = 0xFF; p[1] = 0xFE;
                    memcpy(p + 2, u16_html, sizeof(u16_html));
                    GlobalUnlock(hg);
                    void *mc2 = NULL;
                    /* IMarkupServices::ParseGlobal is slot 14 */
                    HRESULT phr = VSLOT(ms, 14, HRESULT (WINAPI *)(void *, HGLOBAL, DWORD, void **, void *, void *))(ms, hg, 0, &mc2, NULL, NULL);
                    CHECK(phr == S_OK && mc2 != NULL, "ParseGlobal UTF-16LE BOM hr=0x%08lx", (unsigned long)phr);
                    if (mc2) ((IUnknown *)mc2)->lpVtbl->Release((IUnknown *)mc2);
                    void *body2 = NULL;
                    VSLOT(doc2, 9, HRESULT (WINAPI *)(void *, void **))(doc2, &body2);
                    if (body2) {
                        BSTR it2 = NULL;
                        VSLOT(body2, 60, HRESULT (WINAPI *)(void *, BSTR *))(body2, &it2);
                        CHECK(it2 && wcsstr(it2, L"UTF16W13") != NULL, "ParseGlobal UTF-16LE body=%ls", it2 ? it2 : L"(null)");
                        if (it2) SysFreeString(it2);
                        ((IUnknown *)body2)->lpVtbl->Release((IUnknown *)body2);
                    }
                    GlobalFree(hg);
                }
            }
            ((IUnknown *)ms)->lpVtbl->Release((IUnknown *)ms);
        }

        /* IImgCtx::Load + StretchBlt with real 2x2 red BMP */
        void *img = NULL;
        hr = CoCreateInstance(&CLSID_IImgCtx_t, NULL, CLSCTX_INPROC_SERVER, &IID_IImgCtx_t, &img);
        CHECK(hr == S_OK && img != NULL, "CoCreate IImgCtx hr=0x%08lx", (unsigned long)hr);
        if (img) {
            WCHAR td[MAX_PATH], tf[MAX_PATH];
            GetTempPathW(MAX_PATH, td);
            GetTempFileNameW(td, L"img", 0, tf);
            /* Write a valid 2x2 24-bit solid red (BGR=0,0,255) BMP */
            BYTE bmp[70];
            memset(bmp, 0, sizeof(bmp));
            bmp[0] = 'B'; bmp[1] = 'M';
            *(DWORD *)(bmp + 2) = 70;
            *(DWORD *)(bmp + 10) = 54;
            *(DWORD *)(bmp + 14) = 40;
            *(LONG *)(bmp + 18) = 2;
            *(LONG *)(bmp + 22) = 2;
            *(WORD *)(bmp + 26) = 1;
            *(WORD *)(bmp + 28) = 24;
            /* Row 0 (6 bytes + 2 pad) & Row 1 (6 bytes + 2 pad): B=0, G=0, R=255 */
            for (int row = 0; row < 2; row++) {
                BYTE *rp = bmp + 54 + row * 8;
                rp[0] = 0; rp[1] = 0; rp[2] = 255;
                rp[3] = 0; rp[4] = 0; rp[5] = 255;
            }
            HANDLE hf = CreateFileW(tf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD wr = 0;
            WriteFile(hf, bmp, sizeof(bmp), &wr, NULL);
            CloseHandle(hf);

            /* IImgCtx: Load=3, GetStateInfo=8, StretchBlt=12 */
            CHECK(VSLOT(img, 3, HRESULT (WINAPI *)(void *, const WCHAR *, DWORD))(img, tf, 0) == S_OK, "IImgCtx::Load");
            ULONG st = 0; SIZE sz = { 0, 0 };
            CHECK(VSLOT(img, 8, HRESULT (WINAPI *)(void *, ULONG *, SIZE *, BOOL))(img, &st, &sz, FALSE) == S_OK &&
                  sz.cx == 2 && sz.cy == 2, "IImgCtx size=%ldx%ld", (long)sz.cx, (long)sz.cy);

            HDC hdc = CreateCompatibleDC(NULL);
            BITMAPINFO bmi;
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = 4;
            bmi.bmiHeader.biHeight = -4;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            void *bits = NULL;
            HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
            HGDIOBJ old = SelectObject(hdc, hbm);
            CHECK(VSLOT(img, 12, HRESULT (WINAPI *)(void *, HDC, INT, INT, INT, INT, INT, INT, INT, INT, DWORD))(
                      img, hdc, 0, 0, 4, 4, 0, 0, 2, 2, SRCCOPY) == S_OK, "IImgCtx::StretchBlt");
            COLORREF px = GetPixel(hdc, 2, 2);
            CHECK(GetRValue(px) == 255 && GetGValue(px) == 0 && GetBValue(px) == 0,
                  "IImgCtx::StretchBlt pixel=0x%06lx", (unsigned long)px);
            SelectObject(hdc, old);
            DeleteObject(hbm);
            DeleteDC(hdc);
            DeleteFileW(tf);
            ((IUnknown *)img)->lpVtbl->Release((IUnknown *)img);
        }
    }

    ((IUnknown *)doc2)->lpVtbl->Release((IUnknown *)doc2);
}

/* =========================================================================
 * 8. p2_web_ext.cpp (#46): ShowHTMLDialog, RunHTMLApplication, iertutil helpers
 * ========================================================================= */

static void test_web_ext_w13(void)
{
    /* 8a. iertutil URI & MIME helpers */
    HMODULE hiert = LoadLibraryA("iertutil.dll");
    CHECK(hiert != NULL, "LoadLibraryA(iertutil.dll)");
    if (hiert) {
        typedef const WCHAR *(WINAPI *fn_gpn)(DWORD);
        typedef BOOL (WINAPI *fn_gpfn)(const WCHAR *, DWORD *);
        typedef HRESULT (WINAPI *fn_canon)(void *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_uhs)(const WCHAR *, DWORD, DWORD, DWORD, const WCHAR *, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *fn_ubd)(void *, DWORD, WCHAR **);
        typedef const WCHAR *(WINAPI *fn_fml)(const WCHAR *);
        typedef BOOL (WINAPI *fn_fme)(const char *, DWORD, char *, DWORD, DWORD *);

        fn_gpn pGpn = (fn_gpn)(void *)GetProcAddress(hiert, "GetPropertyName");
        fn_gpfn pGpfn = (fn_gpfn)(void *)GetProcAddress(hiert, "GetPropertyFromName");
        fn_canon pCanon = (fn_canon)(void *)GetProcAddress(hiert, "PrivateCoInternetCanonicalizeIUri");
        fn_uhs pUhs = (fn_uhs)(void *)GetProcAddress(hiert, "UriFromHostAndScheme");
        fn_ubd pUbd = (fn_ubd)(void *)GetProcAddress(hiert, "IUriBuilderInternalCreateDomain");
        fn_fml pFml = (fn_fml)(void *)GetProcAddress(hiert, "FastMimeLookupKnownType");
        fn_fme pFme = (fn_fme)(void *)GetProcAddress(hiert, "FastMimeGetFileExtension");
        CHECK(pGpn && pGpfn && pCanon && pUhs && pUbd && pFml && pFme, "iertutil exports present");

        if (pGpn && pGpfn) {
            const WCHAR *nm = pGpn(6 /* Uri_PROPERTY_HOST */);
            DWORD pid = 999;
            CHECK(nm != NULL && nm[0] != 0, "GetPropertyName(HOST)");
            if (nm) CHECK(pGpfn(nm, &pid) == TRUE && pid == 6, "GetPropertyFromName(%ls)=%lu", nm, (unsigned long)pid);
            CHECK(pGpn(99) == NULL, "GetPropertyName(99)==NULL");
            CHECK(pGpfn(L"NoSuchProp", &pid) == FALSE, "GetPropertyFromName(bad)");
        }

        if (pUhs && pCanon) {
            void *u = NULL;
            HRESULT hr = pUhs(L"sub.example.com:8080", 20, 0, 2 /* URL_SCHEME_HTTP */, L"http", 4, 0, &u);
            CHECK(hr == S_OK && u != NULL, "UriFromHostAndScheme hr=0x%08lx u=%p", (unsigned long)hr, u);
            if (u) {
                BSTR abs = NULL;
                /* IUri::GetAbsoluteUri is slot 7 */
                VSLOT(u, 7, HRESULT (WINAPI *)(void *, BSTR *))(u, &abs);
                CHECK(abs && wcsstr(abs, L"http://sub.example.com:8080") != NULL, "UriFromHostAndScheme abs=%ls", abs ? abs : L"(null)");
                if (abs) SysFreeString(abs);

                void *cu = NULL;
                hr = pCanon(u, 0, &cu);
                CHECK(hr == S_OK && cu != NULL, "PrivateCoInternetCanonicalizeIUri hr=0x%08lx", (unsigned long)hr);
                if (cu) ((IUnknown *)cu)->lpVtbl->Release((IUnknown *)cu);

                HMODULE hurl = LoadLibraryA("urlmon.dll");
                typedef HRESULT (WINAPI *fn_cub)(void *, DWORD, ULONG_PTR, void **);
                fn_cub pCub = hurl ? (fn_cub)(void *)GetProcAddress(hurl, "CreateIUriBuilder") : NULL;
                if (pCub && pUbd) {
                    void *ub = NULL;
                    if (pCub(u, 0, 0, &ub) == S_OK && ub) {
                        WCHAR *dom = NULL;
                        hr = pUbd(ub, 0, &dom);
                        CHECK(hr == S_OK && dom && wcscmp(dom, L"example.com") == 0,
                              "IUriBuilderInternalCreateDomain hr=0x%08lx dom=%ls", (unsigned long)hr, dom ? dom : L"(null)");
                        if (dom) CoTaskMemFree(dom);
                        ((IUnknown *)ub)->lpVtbl->Release((IUnknown *)ub);
                    }
                }
                if (hurl) FreeLibrary(hurl);
                ((IUnknown *)u)->lpVtbl->Release((IUnknown *)u);
            }
        }

        if (pFml && pFme) {
            const WCHAR *m1 = pFml(L"text/html");
            const WCHAR *m2 = pFml(L"image/png");
            CHECK(m1 != NULL && wcscmp(m1, L"text/html") == 0, "FastMimeLookupKnownType(text/html)");
            CHECK(m2 != NULL && wcscmp(m2, L"image/png") == 0, "FastMimeLookupKnownType(image/png)");
            CHECK(pFml(L"application/x-not-a-known-w13-mime") == NULL, "FastMimeLookupKnownType(unknown)");
            char ext[32] = { 0 };
            DWORD ext_len = 0;
            CHECK(pFme("image/png", 9, ext, sizeof(ext), &ext_len) == TRUE && ext_len == 4 && strcmp(ext, ".png") == 0,
                  "FastMimeGetFileExtension(png)=%s len=%lu", ext, (unsigned long)ext_len);
            ext_len = 0;
            CHECK(pFme("text/html", 9, ext, sizeof(ext), &ext_len) == TRUE && ext_len == 4 && strcmp(ext, ".htm") == 0,
                  "FastMimeGetFileExtension(html)=%s len=%lu", ext, (unsigned long)ext_len);
        }
        FreeLibrary(hiert);
    }

    /* 8b. ShowHTMLDialog (with parent HWND + script setting returnValue & closing) + RunHTMLApplication */
    HMODULE hms = LoadLibraryA("mshtml.dll");
    CHECK(hms != NULL, "LoadLibraryA(mshtml.dll)");
    if (hms) {
        typedef HRESULT (WINAPI *fn_show)(HWND, IMoniker *, VARIANT *, WCHAR *, VARIANT *);
        typedef HRESULT (WINAPI *fn_hta)(HINSTANCE, HINSTANCE, LPSTR, INT);
        fn_show pShow = (fn_show)(void *)GetProcAddress(hms, "ShowHTMLDialog");
        fn_hta pHta = (fn_hta)(void *)GetProcAddress(hms, "RunHTMLApplication");
        CHECK(pShow && pHta, "mshtml ShowHTMLDialog/RunHTMLApplication");

        WCHAR td[MAX_PATH], tf[MAX_PATH];
        GetTempPathW(MAX_PATH, td);
        GetTempFileNameW(td, L"dlg", 0, tf);
        static const char dlg_html[] =
            "<html><head><title>W13Dlg</title></head><body>"
            "<script>window.returnValue = 'W13:' + window.dialogArguments; window.close();</script>"
            "</body></html>";
        HANDLE hf = CreateFileW(tf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        WriteFile(hf, dlg_html, (DWORD)(sizeof(dlg_html) - 1), &wr, NULL);
        CloseHandle(hf);

        HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        IMoniker *mk = NULL;
        HRESULT hr = CreateFileMoniker(tf, &mk);
        CHECK(hr == S_OK && mk != NULL && parent != NULL, "CreateFileMoniker + parent HWND");
        if (mk && parent) {
            VARIANT vin, vout;
            VariantInit(&vin); VariantInit(&vout);
            vin.vt = VT_BSTR; vin.bstrVal = SysAllocString(L"ArgIn");
            hr = pShow(parent, mk, &vin, (WCHAR *)L"dialogWidth:300px;dialogHeight:200px", &vout);
            CHECK(hr == S_OK && vout.vt == VT_BSTR && wcscmp(vout.bstrVal, L"W13:ArgIn") == 0,
                  "ShowHTMLDialog hr=0x%08lx vt=%u val=%ls", (unsigned long)hr, vout.vt,
                  (vout.vt == VT_BSTR && vout.bstrVal) ? vout.bstrVal : L"(none)");
            VariantClear(&vin);
            VariantClear(&vout);

            /* R1 #9 regression: unreadable non-NULL pvarArgIn -> E_INVALIDARG; WM_QUIT preserved */
            CHECK(pShow(parent, mk, (VARIANT *)(uintptr_t)0x1000, NULL, NULL) == E_INVALIDARG,
                  "ShowHTMLDialog bad pvarArgIn -> E_INVALIDARG");
            PostQuitMessage(77);
            CHECK(pShow(parent, mk, NULL, NULL, NULL) == S_OK, "ShowHTMLDialog with queued WM_QUIT");
            MSG qm;
            memset(&qm, 0, sizeof(qm));
            CHECK(PeekMessageW(&qm, NULL, 0, 0, PM_REMOVE) && qm.message == WM_QUIT && qm.wParam == 77,
                  "ShowHTMLDialog reposted WM_QUIT msg=0x%x wp=%lu", qm.message, (unsigned long)qm.wParam);
        }
        if (mk) mk->lpVtbl->Release(mk);
        if (parent) DestroyWindow(parent);

        /* RunHTMLApplication on existing .hta file */
        char hta_path[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, tf, -1, hta_path, MAX_PATH, NULL, NULL);
        hr = pHta(GetModuleHandleA(NULL), NULL, hta_path, SW_HIDE);
        CHECK(hr == S_OK, "RunHTMLApplication hr=0x%08lx", (unsigned long)hr);

        DeleteFileW(tf);
        FreeLibrary(hms);
    }
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_webservices_w13();
    test_adodb_w13();
    test_dmo_mft_w13();
    test_sapi_w13();
    test_mshtml_w13();
    test_web_ext_w13();

    CoUninitialize();
    WSACleanup();

    if (g_fails == 0) {
        printf("TEST_STUBS_P1_W13_1440 OK\n");
        return 0;
    }
    printf("TEST_STUBS_P1_W13_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
