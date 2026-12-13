/* Wave 846: Concurrency Hardening — Domain B multithreaded stress tests:
 *  - WinHTTP concurrent USER_AGENT + SetStatusCallback(NULL) + ctx + request open/send/close
 *  - WinINet concurrent USER_AGENT + SetStatusCallback(NULL) + ctx + request open/send/close
 *  - Media Foundation concurrent IMFAttributes::CopyAllItems (A->B vs B->A),
 *    IMFTopologyNode::CloneFrom (with concurrent SetInputPrefType/SetOutputPrefType),
 *    and IMFTopology::CloneFrom (proving zero AB-BA deadlock and zero unlocked vector UAF)
 *  - Schannel concurrent DeleteSecurityContext / FreeCredentialsHandle vs IO & double-delete */
#define COBJMACROS
#define INITGUID
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); InterlockedIncrement(&fails); } } while (0)

/* ---- 1. WinHTTP stress ---- */
static volatile LONG g_wh_cb_calls;
static void CALLBACK wh_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)status; (void)info; (void)len;
    InterlockedIncrement(&g_wh_cb_calls);
}

struct wh_ctx {
    HINTERNET sess;
    HINTERNET conn;
    HINTERNET req;
    volatile LONG stop;
};

static DWORD WINAPI wh_agent_thread(LPVOID arg)
{
    struct wh_ctx *c = (struct wh_ctx *)arg;
    static const WCHAR short_ua[] = L"UA/1";
    static const WCHAR long_ua[] = L"Titania-Wave846-VeryLongUserAgentString-ToForceStdStringHeapReallocation-0123456789abcdef";
    WCHAR buf[256];
    for (int i = 0; i < 300; i++) {
        const WCHAR *ua = (i & 1) ? long_ua : short_ua;
        DWORD len = (DWORD)wcslen(ua);
        WinHttpSetOption(c->sess, WINHTTP_OPTION_USER_AGENT, (LPVOID)ua, len);
        DWORD qlen = sizeof buf;
        WinHttpQueryOption(c->sess, WINHTTP_OPTION_USER_AGENT, buf, &qlen);
    }
    return 0;
}

static DWORD WINAPI wh_cb_thread(LPVOID arg)
{
    struct wh_ctx *c = (struct wh_ctx *)arg;
    for (int i = 0; i < 400; i++) {
        if (i & 1) {
            WinHttpSetStatusCallback(c->sess, wh_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
            WinHttpSetStatusCallback(c->req, wh_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        } else {
            WinHttpSetStatusCallback(c->sess, NULL, 0, 0);
            WinHttpSetStatusCallback(c->req, NULL, 0, 0);
        }
        DWORD_PTR cv = (DWORD_PTR)(0x1000u + (unsigned)i);
        WinHttpSetOption(c->req, WINHTTP_OPTION_CONTEXT_VALUE, &cv, sizeof cv);
        DWORD qlen = sizeof cv;
        WinHttpQueryOption(c->req, WINHTTP_OPTION_CONTEXT_VALUE, &cv, &qlen);
    }
    return 0;
}

static DWORD WINAPI wh_req_thread(LPVOID arg)
{
    struct wh_ctx *c = (struct wh_ctx *)arg;
    for (int i = 0; i < 150; i++) {
        HINTERNET r = WinHttpOpenRequest(c->conn, L"GET", L"/wave846", NULL, NULL, NULL, 0);
        if (!r) continue;
        WinHttpSetStatusCallback(r, wh_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        if ((i & 3) == 0)
            WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, (DWORD_PTR)(i + 1));
        WinHttpSetStatusCallback(r, NULL, 0, 0);
        WinHttpCloseHandle(r);
    }
    return 0;
}

static void test_winhttp_race(void)
{
    HINTERNET sess = WinHttpOpen(L"Wave846/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    CHECK(sess != NULL);
    if (!sess) return;
    HINTERNET conn = WinHttpConnect(sess, L"127.0.0.1", 1, 0);
    CHECK(conn != NULL);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
    CHECK(req != NULL);
    if (!req) {
        if (conn) WinHttpCloseHandle(conn);
        WinHttpCloseHandle(sess);
        return;
    }
    struct wh_ctx c = { sess, conn, req, 0 };
    HANDLE th[4];
    th[0] = CreateThread(NULL, 0, wh_agent_thread, &c, 0, NULL);
    th[1] = CreateThread(NULL, 0, wh_cb_thread, &c, 0, NULL);
    th[2] = CreateThread(NULL, 0, wh_req_thread, &c, 0, NULL);
    th[3] = CreateThread(NULL, 0, wh_req_thread, &c, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 15000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    WinHttpSetStatusCallback(req, NULL, 0, 0);
    WinHttpSetStatusCallback(sess, NULL, 0, 0);
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(sess);
}

/* ---- 2. WinINet stress (loaded dynamically to avoid winhttp.h/wininet.h header conflicts) ---- */
typedef void (CALLBACK *inet_cb_t)(HANDLE, DWORD_PTR, DWORD, LPVOID, DWORD);
typedef HANDLE (WINAPI *pfn_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *pfn_InternetConnectW)(HANDLE, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HANDLE (WINAPI *pfn_HttpOpenRequestW)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfn_HttpSendRequestW)(HANDLE, LPCWSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *pfn_InternetSetOptionW)(HANDLE, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *pfn_InternetQueryOptionW)(HANDLE, DWORD, LPVOID, LPDWORD);
typedef inet_cb_t (WINAPI *pfn_InternetSetStatusCallbackW)(HANDLE, inet_cb_t);
typedef BOOL (WINAPI *pfn_InternetCloseHandle)(HANDLE);

static struct {
    pfn_InternetOpenW OpenW;
    pfn_InternetConnectW ConnectW;
    pfn_HttpOpenRequestW OpenReqW;
    pfn_HttpSendRequestW SendReqW;
    pfn_InternetSetOptionW SetOptW;
    pfn_InternetQueryOptionW QueryOptW;
    pfn_InternetSetStatusCallbackW SetCbW;
    pfn_InternetCloseHandle CloseH;
} g_inet;

static volatile LONG g_inet_cb_calls;
static void CALLBACK inet_cb(HANDLE h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)status; (void)info; (void)len;
    InterlockedIncrement(&g_inet_cb_calls);
}

struct inet_ctx {
    HANDLE sess;
    HANDLE conn;
};

static DWORD WINAPI inet_agent_thread(LPVOID arg)
{
    struct inet_ctx *c = (struct inet_ctx *)arg;
    static const WCHAR short_ua[] = L"IUA/1";
    static const WCHAR long_ua[] = L"Titania-Wave846-WinINet-VeryLongUserAgentString-ReallocationStress-0123456789abcdef";
    WCHAR buf[256];
    for (int i = 0; i < 300; i++) {
        const WCHAR *ua = (i & 1) ? long_ua : short_ua;
        DWORD len = (DWORD)((wcslen(ua) + 1) * sizeof(WCHAR));
        g_inet.SetOptW(c->sess, 41 /* INTERNET_OPTION_USER_AGENT */, (LPVOID)ua, len);
        DWORD qlen = sizeof buf;
        g_inet.QueryOptW(c->sess, 41, buf, &qlen);
    }
    return 0;
}

static DWORD WINAPI inet_cb_thread(LPVOID arg)
{
    struct inet_ctx *c = (struct inet_ctx *)arg;
    for (int i = 0; i < 400; i++) {
        g_inet.SetCbW(c->sess, (i & 1) ? inet_cb : NULL);
        g_inet.SetCbW(c->conn, (i & 1) ? inet_cb : NULL);
        DWORD_PTR cv = (DWORD_PTR)(0x2000u + (unsigned)i);
        g_inet.SetOptW(c->conn, 45 /* INTERNET_OPTION_CONTEXT_VALUE */, &cv, sizeof cv);
        DWORD qlen = sizeof cv;
        g_inet.QueryOptW(c->conn, 45, &cv, &qlen);
    }
    return 0;
}

static DWORD WINAPI inet_req_thread(LPVOID arg)
{
    struct inet_ctx *c = (struct inet_ctx *)arg;
    for (int i = 0; i < 150; i++) {
        HANDLE r = g_inet.OpenReqW(c->conn, L"GET", L"/wave846", NULL, NULL, NULL, 0, (DWORD_PTR)(i + 1));
        if (!r) continue;
        g_inet.SetCbW(r, inet_cb);
        if ((i & 3) == 0)
            g_inet.SendReqW(r, NULL, 0, NULL, 0);
        g_inet.SetCbW(r, NULL);
        g_inet.CloseH(r);
    }
    return 0;
}

static void test_wininet_race(void)
{
    HMODULE m = LoadLibraryA("wininet.dll");
    CHECK(m != NULL);
    if (!m) return;
    g_inet.OpenW = (pfn_InternetOpenW)GetProcAddress(m, "InternetOpenW");
    g_inet.ConnectW = (pfn_InternetConnectW)GetProcAddress(m, "InternetConnectW");
    g_inet.OpenReqW = (pfn_HttpOpenRequestW)GetProcAddress(m, "HttpOpenRequestW");
    g_inet.SendReqW = (pfn_HttpSendRequestW)GetProcAddress(m, "HttpSendRequestW");
    g_inet.SetOptW = (pfn_InternetSetOptionW)GetProcAddress(m, "InternetSetOptionW");
    g_inet.QueryOptW = (pfn_InternetQueryOptionW)GetProcAddress(m, "InternetQueryOptionW");
    g_inet.SetCbW = (pfn_InternetSetStatusCallbackW)GetProcAddress(m, "InternetSetStatusCallbackW");
    g_inet.CloseH = (pfn_InternetCloseHandle)GetProcAddress(m, "InternetCloseHandle");
    CHECK(g_inet.OpenW && g_inet.ConnectW && g_inet.OpenReqW && g_inet.SendReqW &&
          g_inet.SetOptW && g_inet.QueryOptW && g_inet.SetCbW && g_inet.CloseH);
    if (!g_inet.OpenW) return;

    HANDLE sess = g_inet.OpenW(L"Wave846Inet/1.0", 1 /* DIRECT */, NULL, NULL, 0x10000000u /* ASYNC */);
    CHECK(sess != NULL);
    HANDLE conn = sess ? g_inet.ConnectW(sess, L"127.0.0.1", 1, NULL, NULL, 3 /* HTTP */, 0, 1) : NULL;
    CHECK(conn != NULL);
    if (!conn) {
        if (sess) g_inet.CloseH(sess);
        return;
    }
    struct inet_ctx c = { sess, conn };
    HANDLE th[4];
    th[0] = CreateThread(NULL, 0, inet_agent_thread, &c, 0, NULL);
    th[1] = CreateThread(NULL, 0, inet_cb_thread, &c, 0, NULL);
    th[2] = CreateThread(NULL, 0, inet_req_thread, &c, 0, NULL);
    th[3] = CreateThread(NULL, 0, inet_req_thread, &c, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 15000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    g_inet.SetCbW(conn, NULL);
    g_inet.SetCbW(sess, NULL);
    g_inet.CloseH(conn);
    g_inet.CloseH(sess);
}

/* ---- 3. Media Foundation AB-BA deadlock & unlocked vector read stress ---- */
DEFINE_GUID(K_U32, 0x84600001, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x01);
DEFINE_GUID(K_STR, 0x84600002, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x02);
DEFINE_GUID(K_UNK, 0x84600003, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x03);

struct mf_attr_pair {
    IMFAttributes *src;
    IMFAttributes *dst;
    IUnknown *payload;
};

static DWORD WINAPI mf_attr_copy_thread(LPVOID arg)
{
    struct mf_attr_pair *p = (struct mf_attr_pair *)arg;
    for (int i = 0; i < 500; i++) {
        IMFAttributes_SetUINT32(p->src, &K_U32, (UINT32)i);
        IMFAttributes_SetString(p->src, &K_STR, (i & 1) ? L"alpha-wave846" : L"beta-wave846-longer");
        IMFAttributes_SetUnknown(p->src, &K_UNK, p->payload);
        HRESULT hr = IMFAttributes_CopyAllItems(p->src, p->dst);
        CHECK(SUCCEEDED(hr));
    }
    return 0;
}

struct mf_node_pair {
    IMFTopologyNode *a;
    IMFTopologyNode *b;
    IMFMediaType *mt1;
    IMFMediaType *mt2;
};

static DWORD WINAPI mf_node_clone_ab(LPVOID arg)
{
    struct mf_node_pair *p = (struct mf_node_pair *)arg;
    for (int i = 0; i < 400; i++) {
        HRESULT hr = IMFTopologyNode_CloneFrom(p->a, p->b);
        CHECK(SUCCEEDED(hr));
    }
    return 0;
}

static DWORD WINAPI mf_node_clone_ba(LPVOID arg)
{
    struct mf_node_pair *p = (struct mf_node_pair *)arg;
    for (int i = 0; i < 400; i++) {
        HRESULT hr = IMFTopologyNode_CloneFrom(p->b, p->a);
        CHECK(SUCCEEDED(hr));
    }
    return 0;
}

static DWORD WINAPI mf_node_mutate(LPVOID arg)
{
    struct mf_node_pair *p = (struct mf_node_pair *)arg;
    for (int i = 0; i < 400; i++) {
        DWORD idx = (DWORD)(i & 3);
        IMFMediaType *mt = (i & 1) ? p->mt1 : p->mt2;
        IMFTopologyNode_SetInputPrefType(p->a, idx, mt);
        IMFTopologyNode_SetOutputPrefType(p->a, idx, mt);
        IMFTopologyNode_SetInputPrefType(p->b, idx, mt);
        IMFTopologyNode_SetOutputPrefType(p->b, idx, mt);
        IMFTopologyNode_SetObject(p->a, (IUnknown *)mt);
        IMFTopologyNode_SetObject(p->b, (IUnknown *)mt);
    }
    return 0;
}

struct mf_topo_pair {
    IMFTopology *src;
    IMFTopology *dst;
};

static DWORD WINAPI mf_topo_clone_thread(LPVOID arg)
{
    struct mf_topo_pair *p = (struct mf_topo_pair *)arg;
    for (int i = 0; i < 200; i++) {
        HRESULT hr = IMFTopology_CloneFrom(p->dst, p->src);
        CHECK(SUCCEEDED(hr));
    }
    return 0;
}

static void test_mf_race(void)
{
    CHECK(SUCCEEDED(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET)));

    /* Part A: IMFAttributes::CopyAllItems self-copy + AB-BA deadlock stress */
    IMFAttributes *a = NULL, *b = NULL, *payload = NULL;
    CHECK(SUCCEEDED(MFCreateAttributes(&a, 4)));
    CHECK(SUCCEEDED(MFCreateAttributes(&b, 4)));
    CHECK(SUCCEEDED(MFCreateAttributes(&payload, 1)));
    if (a && b && payload) {
        IMFAttributes_SetUINT32(a, &K_U32, 42);
        IMFAttributes_SetUnknown(a, &K_UNK, (IUnknown *)payload);
        CHECK(SUCCEEDED(IMFAttributes_CopyAllItems(a, a)));
        UINT32 v = 0;
        CHECK(SUCCEEDED(IMFAttributes_GetUINT32(a, &K_U32, &v)) && v == 42);

        struct mf_attr_pair p1 = { a, b, (IUnknown *)payload };
        struct mf_attr_pair p2 = { b, a, (IUnknown *)payload };
        HANDLE th[2] = {
            CreateThread(NULL, 0, mf_attr_copy_thread, &p1, 0, NULL),
            CreateThread(NULL, 0, mf_attr_copy_thread, &p2, 0, NULL),
        };
        CHECK(WaitForMultipleObjects(2, th, TRUE, 10000) == WAIT_OBJECT_0);
        CloseHandle(th[0]);
        CloseHandle(th[1]);
    }
    if (a) IMFAttributes_Release(a);
    if (b) IMFAttributes_Release(b);
    if (payload) IMFAttributes_Release(payload);

    /* Part B: IMFTopologyNode::CloneFrom self-clone + concurrent AB-BA & vector mutation */
    IMFTopologyNode *n1 = NULL, *n2 = NULL;
    IMFMediaType *mt1 = NULL, *mt2 = NULL;
    CHECK(SUCCEEDED(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &n1)));
    CHECK(SUCCEEDED(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &n2)));
    CHECK(SUCCEEDED(MFCreateMediaType(&mt1)));
    CHECK(SUCCEEDED(MFCreateMediaType(&mt2)));
    if (n1 && n2 && mt1 && mt2) {
        IMFTopologyNode_SetUINT32(n1, &K_U32, 77);
        IMFTopologyNode_SetInputPrefType(n1, 0, mt1);
        IMFTopologyNode_SetOutputPrefType(n1, 0, mt2);
        CHECK(SUCCEEDED(IMFTopologyNode_CloneFrom(n1, n1)));
        UINT32 v = 0;
        CHECK(SUCCEEDED(IMFTopologyNode_GetUINT32(n1, &K_U32, &v)) && v == 77);

        struct mf_node_pair np = { n1, n2, mt1, mt2 };
        HANDLE th[3] = {
            CreateThread(NULL, 0, mf_node_clone_ab, &np, 0, NULL),
            CreateThread(NULL, 0, mf_node_clone_ba, &np, 0, NULL),
            CreateThread(NULL, 0, mf_node_mutate, &np, 0, NULL),
        };
        CHECK(WaitForMultipleObjects(3, th, TRUE, 10000) == WAIT_OBJECT_0);
        for (int i = 0; i < 3; i++) CloseHandle(th[i]);
    }

    /* Part C: IMFTopology::CloneFrom AB-BA stress */
    IMFTopology *t1 = NULL, *t2 = NULL;
    CHECK(SUCCEEDED(MFCreateTopology(&t1)));
    CHECK(SUCCEEDED(MFCreateTopology(&t2)));
    if (t1 && t2 && n1 && n2) {
        IMFTopology_AddNode(t1, n1);
        IMFTopology_AddNode(t2, n2);
        IMFTopology_SetUINT32(t1, &K_U32, 100);
        CHECK(SUCCEEDED(IMFTopology_CloneFrom(t1, t1)));
        UINT32 v = 0;
        CHECK(SUCCEEDED(IMFTopology_GetUINT32(t1, &K_U32, &v)) && v == 100);

        struct mf_topo_pair tp1 = { t1, t2 };
        struct mf_topo_pair tp2 = { t2, t1 };
        HANDLE th[2] = {
            CreateThread(NULL, 0, mf_topo_clone_thread, &tp1, 0, NULL),
            CreateThread(NULL, 0, mf_topo_clone_thread, &tp2, 0, NULL),
        };
        CHECK(WaitForMultipleObjects(2, th, TRUE, 10000) == WAIT_OBJECT_0);
        CloseHandle(th[0]);
        CloseHandle(th[1]);
    }
    if (t1) IMFTopology_Release(t1);
    if (t2) IMFTopology_Release(t2);
    if (n1) IMFTopologyNode_Release(n1);
    if (n2) IMFTopologyNode_Release(n2);
    if (mt1) IMFMediaType_Release(mt1);
    if (mt2) IMFMediaType_Release(mt2);
    MFShutdown();
}

/* ---- 4. Schannel DeleteSecurityContext / FreeCredentialsHandle close-vs-IO stress ---- */
#define SCH_WORKERS 4
struct sch_race_state {
    HANDLE go_ev[SCH_WORKERS];
    HANDLE done_ev[SCH_WORKERS];
    volatile LONG quit;
    int mode; /* 0 = ctx race, 1 = cred race */
    CtxtHandle ctx_a, ctx_b;
    CredHandle cred_a, cred_b;
    volatile LONG del_ok;
};

static DWORD WINAPI sch_worker(LPVOID arg)
{
    struct { struct sch_race_state *s; int id; } *w = arg;
    struct sch_race_state *s = w->s;
    int id = w->id;
    for (;;) {
        WaitForSingleObject(s->go_ev[id], INFINITE);
        if (InterlockedCompareExchange(&s->quit, 0, 0)) break;
        if (s->mode == 0) {
            if (id == 0) {
                if (DeleteSecurityContext(&s->ctx_a) == SEC_E_OK)
                    InterlockedIncrement(&s->del_ok);
            } else if (id == 1) {
                if (DeleteSecurityContext(&s->ctx_b) == SEC_E_OK)
                    InterlockedIncrement(&s->del_ok);
            } else if (id == 2) {
                char data[16] = "wave846-payload";
                unsigned char sig[64];
                SecBuffer sb[2] = { { sizeof data, SECBUFFER_DATA, data }, { sizeof sig, SECBUFFER_TOKEN, sig } };
                SecBufferDesc sd = { SECBUFFER_VERSION, 2, sb };
                if (MakeSignature(&s->ctx_b, 0, &sd, 1) == SEC_E_OK) {
                    ULONG qop = 0;
                    VerifySignature(&s->ctx_b, &sd, 1, &qop);
                }
            } else {
                SecBuffer packed = { 0, SECBUFFER_EMPTY, NULL };
                if (ExportSecurityContext(&s->ctx_b, 0, &packed, NULL) == SEC_E_OK && packed.pvBuffer)
                    FreeContextBuffer(packed.pvBuffer);
                SecPkgContext_Sizes sz;
                QueryContextAttributesA(&s->ctx_b, SECPKG_ATTR_SIZES, &sz);
                DWORD tok = 1; /* SCHANNEL_SHUTDOWN */
                SecBuffer tb = { sizeof tok, SECBUFFER_TOKEN, &tok };
                SecBufferDesc td = { SECBUFFER_VERSION, 1, &tb };
                ApplyControlToken(&s->ctx_b, &td);
            }
        } else {
            if (id == 0) {
                if (FreeCredentialsHandle(&s->cred_a) == SEC_E_OK)
                    InterlockedIncrement(&s->del_ok);
            } else if (id == 1) {
                if (FreeCredentialsHandle(&s->cred_b) == SEC_E_OK)
                    InterlockedIncrement(&s->del_ok);
            } else if (id == 2) {
                DWORD protos = 0;
                QueryCredentialsAttributesA(&s->cred_b, 0x58 /* SECPKG_ATTR_SUPPORTED_PROTOCOLS */, &protos);
            } else {
                CtxtHandle tmp = { 0, 0 };
                SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
                SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
                ULONG attr = 0;
                SECURITY_STATUS st = InitializeSecurityContextA(&s->cred_b, NULL, (SEC_CHAR *)"localhost",
                    ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
                    0, 0, NULL, 0, &tmp, &od, &attr, NULL);
                if (ob.pvBuffer) FreeContextBuffer(ob.pvBuffer);
                if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK)
                    DeleteSecurityContext(&tmp);
            }
        }
        SetEvent(s->done_ev[id]);
    }
    return 0;
}

static void test_schannel_race(void)
{
    struct sch_race_state st;
    memset(&st, 0, sizeof st);
    struct { struct sch_race_state *s; int id; } wargs[SCH_WORKERS];
    HANDLE th[SCH_WORKERS];
    for (int i = 0; i < SCH_WORKERS; i++) {
        st.go_ev[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        st.done_ev[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        wargs[i].s = &st;
        wargs[i].id = i;
        th[i] = CreateThread(NULL, 0, sch_worker, &wargs[i], 0, NULL);
    }

    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_DISABLE_RECONNECTS;
    CredHandle base_cred = { 0, 0 };
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &base_cred, NULL) == SEC_E_OK);

    /* Part A: concurrent DeleteSecurityContext vs MakeSignature/ExportSecurityContext/Query/Apply + double-delete */
    st.mode = 0;
    for (int r = 0; r < 150; r++) {
        CtxtHandle ctx = { 0, 0 };
        SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        ULONG attr = 0;
        SECURITY_STATUS ss = InitializeSecurityContextA(&base_cred, NULL, (SEC_CHAR *)"localhost",
            ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
            0, 0, NULL, 0, &ctx, &od, &attr, NULL);
        if (ob.pvBuffer) FreeContextBuffer(ob.pvBuffer);
        CHECK(ss == SEC_I_CONTINUE_NEEDED);
        if (ss != SEC_I_CONTINUE_NEEDED) break;
        st.ctx_a = ctx;
        st.ctx_b = ctx;
        st.del_ok = 0;
        for (int i = 0; i < SCH_WORKERS; i++) SetEvent(st.go_ev[i]);
        CHECK(WaitForMultipleObjects(SCH_WORKERS, st.done_ev, TRUE, 10000) == WAIT_OBJECT_0);
        CHECK(st.del_ok == 1);
    }
    CHECK(FreeCredentialsHandle(&base_cred) == SEC_E_OK);

    /* Part B: concurrent FreeCredentialsHandle vs QueryCredentialsAttributes/InitializeSecurityContext + double-free */
    st.mode = 1;
    for (int r = 0; r < 150; r++) {
        CredHandle cred = { 0, 0 };
        SECURITY_STATUS ss = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL);
        CHECK(ss == SEC_E_OK);
        if (ss != SEC_E_OK) break;
        st.cred_a = cred;
        st.cred_b = cred;
        st.del_ok = 0;
        for (int i = 0; i < SCH_WORKERS; i++) SetEvent(st.go_ev[i]);
        CHECK(WaitForMultipleObjects(SCH_WORKERS, st.done_ev, TRUE, 10000) == WAIT_OBJECT_0);
        CHECK(st.del_ok == 1);
    }

    InterlockedExchange(&st.quit, 1);
    for (int i = 0; i < SCH_WORKERS; i++) SetEvent(st.go_ev[i]);
    CHECK(WaitForMultipleObjects(SCH_WORKERS, th, TRUE, 10000) == WAIT_OBJECT_0);
    for (int i = 0; i < SCH_WORKERS; i++) {
        CloseHandle(th[i]);
        CloseHandle(st.go_ev[i]);
        CloseHandle(st.done_ev[i]);
    }
}

/* ---- 5. HTTP download backpressure: pause > recv_ms at BODY_MAX (16 MiB), resume without timeout or 1s stall ---- */
#define BP_TOTAL (20u * 1024u * 1024u)
struct bp_srv {
    SOCKET lsock;
    volatile LONG ok;
};

static DWORD WINAPI bp_server_thread(LPVOID arg)
{
    struct bp_srv *s = (struct bp_srv *)arg;
    SOCKET c = accept(s->lsock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    char req[2048];
    int got = 0;
    while (got < (int)sizeof req - 1) {
        int r = recv(c, req + got, (int)sizeof req - 1 - got, 0);
        if (r <= 0) break;
        got += r;
        req[got] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    char hdr[160];
    int hlen = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n", BP_TOTAL);
    int sent = 0;
    while (sent < hlen) {
        int w = send(c, hdr + sent, hlen - sent, 0);
        if (w <= 0) { closesocket(c); return 1; }
        sent += w;
    }
    unsigned char *chunk = (unsigned char *)malloc(65536);
    if (!chunk) { closesocket(c); return 1; }
    unsigned total = 0;
    while (total < BP_TOTAL) {
        unsigned n = BP_TOTAL - total;
        if (n > 65536u) n = 65536u;
        memset(chunk, (int)(((total >> 16) ^ 0xA5u) & 0xFFu), n);
        unsigned off = 0;
        while (off < n) {
            int w = send(c, (const char *)chunk + off, (int)(n - off), 0);
            if (w <= 0) { free(chunk); closesocket(c); return 1; }
            off += (unsigned)w;
        }
        total += n;
    }
    free(chunk);
    closesocket(c);
    InterlockedExchange(&s->ok, 1);
    return 0;
}

static void test_http_backpressure(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET);
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&addr, sizeof addr) == 0);
    CHECK(listen(ls, 4) == 0);
    int alen = (int)sizeof addr;
    CHECK(getsockname(ls, (struct sockaddr *)&addr, &alen) == 0);
    WORD port = ntohs(addr.sin_port);

    struct bp_srv srv = { ls, 0 };
    HANDLE sth = CreateThread(NULL, 0, bp_server_thread, &srv, 0, NULL);
    CHECK(sth != NULL);

    HINTERNET sess = WinHttpOpen(L"Wave846BP/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET conn = sess ? WinHttpConnect(sess, L"127.0.0.1", port, 0) : NULL;
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", L"/big", NULL, NULL, NULL, 0) : NULL;
    CHECK(sess && conn && req);
    if (req) {
        DWORD tmo = 400;
        CHECK(WinHttpSetOption(req, WINHTTP_OPTION_RECEIVE_TIMEOUT, &tmo, sizeof tmo));
        CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0));
        CHECK(WinHttpReceiveResponse(req, NULL));

        /* Pause longer than recv_ms (400 ms) while libcurl hits BODY_MAX (16 MiB) and pauses */
        Sleep(650);

        unsigned char *buf = (unsigned char *)malloc(65536);
        CHECK(buf != NULL);
        ULONGLONG t0 = GetTickCount64();
        unsigned total = 0;
        unsigned char last_byte = 0;
        if (buf) {
            for (;;) {
                DWORD got = 0;
                BOOL ok = WinHttpReadData(req, buf, 65536, &got);
                if (!ok) { CHECK(ok); break; }
                if (got == 0) break;
                last_byte = buf[got - 1];
                total += got;
            }
            free(buf);
        }
        ULONGLONG elapsed = GetTickCount64() - t0;
        unsigned char expect_last = (unsigned char)((((BP_TOTAL - 1u) >> 16) ^ 0xA5u) & 0xFFu);
        CHECK(total == BP_TOTAL);
        CHECK(last_byte == expect_last);
        /* Must resume immediately via multi_wakeup + easy_pause, not stall for 1000ms multi_poll */
        CHECK(elapsed < 900);
    }
    if (req) WinHttpCloseHandle(req);
    if (conn) WinHttpCloseHandle(conn);
    if (sess) WinHttpCloseHandle(sess);
    if (sth) {
        CHECK(WaitForSingleObject(sth, 10000) == WAIT_OBJECT_0);
        CloseHandle(sth);
    }
    closesocket(ls);
    CHECK(srv.ok == 1);
    WSACleanup();
}

/* ---- 6. Vulkan remote swapchain destroy-vs-wait & double-destroy TOCTOU (headless via TitaniaXpTest(NULL, 7)) ---- */
static void test_rswap_destroy_race(void)
{
    typedef int (WINAPI *xp_fn)(HWND, int);
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL);
    xp_fn xp = u32 ? (xp_fn)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(xp != NULL);
    if (xp) CHECK(xp(NULL, 7) == 1);
}

int main(void)
{
    test_winhttp_race();
    test_wininet_race();
    test_mf_race();
    test_schannel_race();
    test_http_backpressure();
    test_rswap_destroy_race();
    if (fails) {
        fprintf(stderr, "WAVE_846 FAILED (%ld failures)\n", fails);
        return 1;
    }
    printf("WAVE_846 OK\n");
    return 0;
}
