/* Small objects, one part per bug:
 *  (none)  LHashValOfNameSys against the recorded values of Windows 11 10.0.26100 (win-26100-q1440 run16, sweep166);
 *          event and property change objects that call back into the list that holds them; a thread that ends inside
 *          IInternetProtocol::Read; the time limits of the HTTP server API
 *  dialog  names that the host's file dialog returns and Windows cannot say plainly (tests/fake_portal.py)
 * The part "clone" of tests/run_tests.sh needs no program. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <commdlg.h>
#include <http.h>
#include <mshtml.h>
#include <oleauto.h>
#include <propsys.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---------------------------------------------------------------- LHashValOfNameSys */

static void test_hash(void)
{
    static const WCHAR *const t[] = { L"Name1_x", L"\x0416\x0437", L"\xE4\xDF\xE9" };
    /* the W form of each name; the A form of the names' bytes in code page 1251 ("a?e" for the last one) */
    static const struct { LCID lcid; ULONG w[3], a[3]; } rows[] = {
        { 0x419, { 0x00305561, 0x00305C2F, 0x0030895F }, { 0x00305561, 0x00306FB6, 0x0030723F } },
        { 0x409, { 0x00105561, 0x00105C2F, 0x0010895F }, { 0x00105561, 0x00105C7D, 0x0010723F } },
        { 0x407, { 0x00105561, 0x00105C2F, 0x0010895F }, { 0x00105561, 0x00105C7D, 0x0010723F } },
        { 0x408, { 0x00805561, 0x00805C2F, 0x00804049 }, { 0x00805561, 0x0080702C, 0x0080723F } },
        { 0x411, { 0x00405561, 0x00405C2F, 0x00405D19 }, { 0x00405561, 0x00401058, 0x0040723F } },
        { 0x412, { 0x00505561, 0x00505C2F, 0x00505D19 }, { 0x00505561, 0x00505C7D, 0x0050723F } },
        { 0x804, { 0x00605561, 0x00605C2F, 0x00605D19 }, { 0x00605561, 0x00605C7D, 0x0060723F } },
        { 0x404, { 0x00705561, 0x00705C2F, 0x00705D19 }, { 0x00705561, 0x00705C7D, 0x0070723F } },
        { 0x41F, { 0x00A05561, 0x00A05C2F, 0x00A0895F }, { 0x00A05561, 0x00A0703A, 0x00A0723F } },
        { 0x405, { 0x00205561, 0x00205C2F, 0x0020895F }, { 0x00205561, 0x00205CC7, 0x0020723F } },
        { 0x40D, { 0x00E05561, 0x00E05C2F, 0x00E0F0F1 }, { 0x00E05561, 0x00E0705A, 0x00E0723F } },
        { 0x401, { 0x00D05561, 0x00D05C2F, 0x00D0F04D }, { 0x00D05561, 0x00D06EFD, 0x00D0723F } },
        { 0x41E, { 0x00105561, 0x00105C2F, 0x0010895F }, { 0x00105561, 0x00105C7D, 0x0010723F } },
    };
    CHECK(GetACP() == 1252);   /* as on the recorded computer */
    for (size_t i = 0; i < ARRAYSIZE(rows); i++)
        for (int k = 0; k < 3; k++) {
            char a[30];
            WideCharToMultiByte(1251, 0, t[k], -1, a, sizeof a, NULL, NULL);
            ULONG w = LHashValOfNameSys(SYS_WIN32, rows[i].lcid, t[k]), w64 = LHashValOfNameSys(SYS_WIN64, rows[i].lcid, t[k]);
            ULONG h = LHashValOfNameSysA(SYS_WIN64, rows[i].lcid, a);
            if (w != rows[i].w[k] || w64 != w || h != rows[i].a[k]) {
                printf("FAIL hash %lx name %d: W %08lx %08lx, want %08lx; A %08lx, want %08lx\n", rows[i].lcid, k, w, w64, rows[i].w[k], h, rows[i].a[k]);
                fails++;
            }
        }
}

/* ---------------------------------------------------------------- IFileDialog::Unadvise */

typedef struct { IFileDialogEvents iface; LONG refs; IFileDialog *fd; DWORD other; FDE_OVERWRITE_RESPONSE over; int overs; } Events;
static HRESULT WINAPI ev_qi(IFileDialogEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IFileDialogEvents)) { *out = t; IFileDialogEvents_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ev_addref(IFileDialogEvents *t) { return (ULONG)InterlockedIncrement(&((Events *)t)->refs); }
static ULONG WINAPI ev_release(IFileDialogEvents *t)
{
    Events *e = (Events *)t;
    ULONG r = (ULONG)InterlockedDecrement(&e->refs);
    if (e->fd) { IFileDialog *fd = e->fd; e->fd = NULL; CHECK(IFileDialog_Unadvise(fd, e->other) == S_OK); }
    return r;
}
static HRESULT WINAPI ev_simple(IFileDialogEvents *t, IFileDialog *fd) { (void)t; (void)fd; return S_OK; }
static HRESULT WINAPI ev_changing(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si) { (void)t; (void)fd; (void)si; return S_OK; }
static HRESULT WINAPI ev_share(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si, FDE_SHAREVIOLATION_RESPONSE *r) { (void)t; (void)fd; (void)si; (void)r; return S_OK; }
static HRESULT WINAPI ev_over(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si, FDE_OVERWRITE_RESPONSE *r) { (void)fd; (void)si; ((Events *)t)->overs++; *r = ((Events *)t)->over; return S_OK; }
static IFileDialogEventsVtbl ev_vtbl = { ev_qi, ev_addref, ev_release, ev_simple, ev_changing, ev_simple, ev_simple, ev_share, ev_simple, ev_over };

static void test_unadvise(void)
{
    IFileDialog *fd = NULL;
    Events e[3];
    DWORD c[3];
    CHECK(CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&fd) == S_OK && fd);
    if (!fd) return;
    for (int i = 0; i < 3; i++) {
        e[i] = (Events){ { &ev_vtbl }, 1, NULL, 0, FDEOR_DEFAULT, 0 };
        CHECK(IFileDialog_Advise(fd, &e[i].iface, &c[i]) == S_OK && e[i].refs == 2);
    }
    e[1].fd = fd; e[1].other = c[0];   /* the Release of the second one takes the first one out */
    CHECK(IFileDialog_Unadvise(fd, c[1]) == S_OK);
    CHECK(e[0].refs == 1 && e[1].refs == 1 && e[2].refs == 2);
    CHECK(IFileDialog_Unadvise(fd, c[1]) == E_INVALIDARG);
    CHECK(IFileDialog_Unadvise(fd, c[2]) == S_OK);
    CHECK(e[0].refs == 1 && e[1].refs == 1 && e[2].refs == 1);
    IFileDialog_Release(fd);
}

/* ---------------------------------------------------------------- IPropertyChangeArray */

enum { ON_NOTHING, ON_ADDREF, ON_RELEASE, ON_QI, ON_KEY };
typedef struct { IPropertyChange iface; LONG refs; DWORD pid; int on; IPropertyChangeArray *arr; UINT take; LONG refs_inside; } Change;
static void change_call(Change *c, int what)   /* the armed call takes the entry `take` out of the array */
{
    if (c->on != what) return;
    c->on = ON_NOTHING;
    CHECK(IPropertyChangeArray_RemoveAt(c->arr, c->take) == S_OK);
    c->refs_inside = c->refs;
}
static HRESULT WINAPI ch_qi(IPropertyChange *t, REFIID iid, void **out)
{
    change_call((Change *)t, ON_QI);
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IObjectWithPropertyKey) || IsEqualIID(iid, &IID_IPropertyChange)) {
        *out = t; IPropertyChange_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ch_addref(IPropertyChange *t) { ULONG r = (ULONG)InterlockedIncrement(&((Change *)t)->refs); change_call((Change *)t, ON_ADDREF); return r; }
static ULONG WINAPI ch_release(IPropertyChange *t) { ULONG r = (ULONG)InterlockedDecrement(&((Change *)t)->refs); change_call((Change *)t, ON_RELEASE); return r; }
static HRESULT WINAPI ch_setkey(IPropertyChange *t, REFPROPERTYKEY k) { (void)t; (void)k; return E_NOTIMPL; }
static HRESULT WINAPI ch_getkey(IPropertyChange *t, PROPERTYKEY *k)
{
    memset(k, 0, sizeof *k);
    k->pid = ((Change *)t)->pid;
    change_call((Change *)t, ON_KEY);
    return S_OK;
}
static HRESULT WINAPI ch_apply(IPropertyChange *t, REFPROPVARIANT in, PROPVARIANT *out) { (void)t; (void)in; (void)out; return E_NOTIMPL; }
static IPropertyChangeVtbl ch_vtbl = { ch_qi, ch_addref, ch_release, ch_setkey, ch_getkey, ch_apply };

static IPropertyChangeArray *change_array(Change *c, UINT n)
{
    IPropertyChangeArray *arr = NULL;
    HRESULT (WINAPI *create)(const PROPERTYKEY *, const int *, PROPVARIANT *, UINT, REFIID, void **) =
        (void *)GetProcAddress(LoadLibraryW(L"propsys.dll"), "PSCreatePropertyChangeArray");
    CHECK(create && create(NULL, NULL, NULL, 0, &IID_IPropertyChangeArray, (void **)&arr) == S_OK && arr);
    if (!arr) ExitProcess(1);
    for (UINT i = 0; i < 4; i++) {
        c[i] = (Change){ { &ch_vtbl }, 1, i + 1, ON_NOTHING, arr, 0, -1 };
        if (i < n) CHECK(IPropertyChangeArray_Append(arr, &c[i].iface) == S_OK && c[i].refs == 2);
    }
    return arr;
}
static int holds(IPropertyChangeArray *arr, UINT n, const Change *first)   /* n entries, the first one is this */
{
    UINT count = 99;
    IUnknown *u = NULL;
    if (IPropertyChangeArray_GetCount(arr, &count) != S_OK || count != n) return 0;
    if (!n) return 1;
    if (IPropertyChangeArray_GetAt(arr, 0, &IID_IUnknown, (void **)&u) != S_OK) return 0;
    IUnknown_Release(u);
    return u == (IUnknown *)first;
}
static void test_changes(void)
{
    static const PROPERTYKEY key1 = { { 0 }, 1 };
    Change c[4];
    IUnknown *u = NULL;

    IPropertyChangeArray *arr = change_array(c, 3);   /* RemoveAt: the Release removes another entry */
    c[1].on = ON_RELEASE;
    CHECK(IPropertyChangeArray_RemoveAt(arr, 1) == S_OK);
    CHECK(holds(arr, 1, &c[2]) && c[0].refs == 1 && c[1].refs == 1 && c[2].refs == 2);
    CHECK(IPropertyChangeArray_Release(arr) == 0 && c[2].refs == 1);

    arr = change_array(c, 3);   /* InsertAt at the end: the AddRef makes the array shorter than the index */
    c[3].on = ON_ADDREF;
    CHECK(IPropertyChangeArray_InsertAt(arr, 3, &c[3].iface) == E_INVALIDARG);
    CHECK(holds(arr, 2, &c[1]) && c[3].refs == 1);
    CHECK(IPropertyChangeArray_Release(arr) == 0);

    arr = change_array(c, 1);   /* AppendOrReplace: the entry to replace is gone when it has told its key */
    c[3].pid = 1;
    c[0].on = ON_KEY;
    CHECK(IPropertyChangeArray_AppendOrReplace(arr, &c[3].iface) == S_OK);
    CHECK(holds(arr, 1, &c[3]) && c[0].refs == 1 && c[3].refs == 2);
    CHECK(IPropertyChangeArray_Release(arr) == 0 && c[3].refs == 1);

    arr = change_array(c, 1);   /* an entry is held while it is called (the array has the only reference) */
    c[0].on = ON_KEY; c[0].refs--;
    CHECK(IPropertyChangeArray_IsKeyInArray(arr, &key1) == S_OK);
    CHECK(c[0].refs_inside == 1 && c[0].refs == 0 && holds(arr, 0, NULL));
    CHECK(IPropertyChangeArray_Release(arr) == 0);

    arr = change_array(c, 1);
    c[0].on = ON_QI; c[0].refs--;
    CHECK(IPropertyChangeArray_GetAt(arr, 0, &IID_IUnknown, (void **)&u) == S_OK && u == (IUnknown *)&c[0]);
    CHECK(c[0].refs_inside == 1 && c[0].refs == 1 && holds(arr, 0, NULL));
    CHECK(IPropertyChangeArray_Release(arr) == 0);
}

/* ---------------------------------------------------------------- a thread that ends in IInternetProtocol::Read */

static HANDLE in_read, load_done;
static IInternetProtocolSink *proto_sink;
static HRESULT WINAPI pr_qi(IInternetProtocol *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInternetProtocolRoot) || IsEqualIID(iid, &IID_IInternetProtocol)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pr_addref(IInternetProtocol *t) { (void)t; return 2; }
static ULONG WINAPI pr_release(IInternetProtocol *t) { (void)t; return 1; }
static DWORD WINAPI reader(void *arg)
{
    (void)arg;
    IInternetProtocolSink_ReportData(proto_sink, BSCF_FIRSTDATANOTIFICATION, 1, 1);
    return 0;
}
static HRESULT WINAPI pr_start(IInternetProtocol *t, LPCWSTR url, IInternetProtocolSink *sink, IInternetBindInfo *bi, DWORD pi, HANDLE_PTR res)
{
    (void)t; (void)url; (void)bi; (void)pi; (void)res;
    proto_sink = sink;
    HANDLE th = CreateThread(NULL, 0, reader, NULL, 0, NULL);
    CHECK(WaitForSingleObject(in_read, 3000) == WAIT_OBJECT_0);
    CHECK(TerminateThread(th, 7) && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
    CloseHandle(th);
    IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI pr_continue(IInternetProtocol *t, PROTOCOLDATA *p) { (void)t; (void)p; return S_OK; }
static HRESULT WINAPI pr_abort(IInternetProtocol *t, HRESULT hr, DWORD o) { (void)t; (void)hr; (void)o; return S_OK; }
static HRESULT WINAPI pr_opt(IInternetProtocol *t, DWORD o) { (void)t; (void)o; return S_OK; }
static HRESULT WINAPI pr_none(IInternetProtocol *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI pr_read(IInternetProtocol *t, void *p, ULONG n, ULONG *got)
{
    (void)t; (void)p; (void)n;
    *got = 0;
    SetEvent(in_read);
    Sleep(INFINITE);
    return S_FALSE;
}
static HRESULT WINAPI pr_seek(IInternetProtocol *t, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *p) { (void)t; (void)d; (void)o; (void)p; return E_NOTIMPL; }
static IInternetProtocolVtbl pr_vtbl = { pr_qi, pr_addref, pr_release, pr_start, pr_continue, pr_abort, pr_opt, pr_none, pr_none, pr_read, pr_seek, pr_opt, pr_none };
static IInternetProtocol proto = { &pr_vtbl };

static HRESULT WINAPI cf_qi(IClassFactory *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *t) { (void)t; return 2; }
static ULONG WINAPI cf_release(IClassFactory *t) { (void)t; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *t, IUnknown *outer, REFIID iid, void **out)
{
    (void)t;
    *out = NULL;
    return outer ? CLASS_E_NOAGGREGATION : IInternetProtocol_QueryInterface(&proto, iid, out);
}
static HRESULT WINAPI cf_lock(IClassFactory *t, BOOL l) { (void)t; (void)l; return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory factory = { &cf_vtbl };

static DWORD WINAPI load_document(void *arg)
{
    static const CLSID html = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    IPersistMoniker *pm = NULL;
    IMoniker *mk = NULL;
    (void)arg;
    CoInitialize(NULL);
    CHECK(CoCreateInstance(&html, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistMoniker, (void **)&pm) == S_OK && pm);
    CHECK(CreateURLMoniker(NULL, L"http://small-objects.invalid/page", &mk) == S_OK && mk);
    if (pm && mk) IPersistMoniker_Load(pm, FALSE, mk, NULL, 0);
    SetEvent(load_done);
    if (mk) IMoniker_Release(mk);
    if (pm) IPersistMoniker_Release(pm);
    CoUninitialize();
    return 0;
}
static void test_read(void)
{
    IInternetSession *session = NULL;
    in_read = CreateEventW(NULL, FALSE, FALSE, NULL);
    load_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(CoInternetGetSession(0, &session, 0) == S_OK && session);
    CHECK(IInternetSession_RegisterNameSpace(session, &factory, &IID_NULL, L"http", 0, NULL, 0) == S_OK);
    HANDLE th = CreateThread(NULL, 0, load_document, NULL, 0, NULL);
    CHECK(WaitForSingleObject(load_done, 4000) == WAIT_OBJECT_0);   /* the binding ends although its reader never came back */
    CHECK(proto_sink != NULL);
    CloseHandle(th);
    IInternetSession_UnregisterNameSpace(session, &factory, L"http");
    IInternetSession_Release(session);
}

/* ---------------------------------------------------------------- the time limits of the HTTP server API */

static unsigned short add_url(HTTP_URL_GROUP_ID g)
{
    for (unsigned port = 21440; port < 21540; port++) {
        WCHAR url[64];
        swprintf(url, 64, L"http://127.0.0.1:%u/", port);
        if (HttpAddUrlToUrlGroup(g, url, 0, 0) == NO_ERROR) return (unsigned short)port;
    }
    return 0;
}
static SOCKET dial(unsigned short port)
{
    struct sockaddr_in sa = { 0 };
    DWORD ms = 1500;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    sa.sin_family = AF_INET; sa.sin_port = htons(port); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(s, (struct sockaddr *)&sa, sizeof sa) == 0);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    return s;
}
static void put(SOCKET s, const char *t) { CHECK(send(s, t, (int)strlen(t), 0) == (int)strlen(t)); }
static ULONGLONG reqbuf[1024];
static HTTP_REQUEST_ID take(HANDLE q)
{
    ULONG got = 0;
    memset(reqbuf, 0, sizeof reqbuf);
    CHECK(HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (HTTP_REQUEST *)reqbuf, sizeof reqbuf, &got, NULL) == NO_ERROR);
    return ((HTTP_REQUEST *)reqbuf)->RequestId;
}
static void answer(HANDLE q, HTTP_REQUEST_ID id, SOCKET s)   /* 200, and the client reads it */
{
    HTTP_RESPONSE r;
    char b[512];
    memset(&r, 0, sizeof r);
    r.StatusCode = 200; r.pReason = "OK"; r.ReasonLength = 2;
    CHECK(HttpSendHttpResponse(q, id, 0, &r, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    int n = recv(s, b, sizeof b, 0);
    CHECK(n > 12 && !memcmp(b, "HTTP/1.1 200", 12));
}
static int hung_up(SOCKET s) { char b[8]; int n = recv(s, b, sizeof b, 0); return n == 0 || (n < 0 && WSAGetLastError() == WSAECONNRESET); }
static int still_open(SOCKET s)
{
    char b[8];
    u_long on = 1, off = 0;
    ioctlsocket(s, FIONBIO, &on);
    int n = recv(s, b, sizeof b, 0), e = WSAGetLastError();
    ioctlsocket(s, FIONBIO, &off);
    return n < 0 && e == WSAEWOULDBLOCK;
}

static void test_limits(void)
{
    WSADATA wd;
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    HTTP_SERVER_SESSION_ID session = 0;
    HTTP_URL_GROUP_ID g[2] = { 0, 0 };
    HANDLE q = NULL;
    HTTP_BINDING_INFO bind;
    HTTP_TIMEOUT_LIMIT_INFO ti;
    unsigned short port[2];
    static const char get[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", post[] = "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 6\r\n\r\nabc";
    WSAStartup(MAKEWORD(2, 2), &wd);
    CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
    CHECK(HttpCreateServerSession(v2, &session, 0) == NO_ERROR && HttpCreateRequestQueue(v2, NULL, NULL, 0, &q) == NO_ERROR);
    /* EntityBody and HeaderWait come from the group, IdleConnection from the session; the second group has long ones */
    memset(&ti, 0, sizeof ti);
    ti.Flags.Present = 1; ti.IdleConnection = 1;
    CHECK(HttpSetServerSessionProperty(session, HttpServerTimeoutsProperty, &ti, sizeof ti) == NO_ERROR);
    for (int i = 0; i < 2; i++) {
        CHECK(HttpCreateUrlGroup(session, &g[i], 0) == NO_ERROR);
        bind.Flags.Present = 1; bind.RequestQueueHandle = q;
        CHECK(HttpSetUrlGroupProperty(g[i], HttpServerBindingProperty, &bind, sizeof bind) == NO_ERROR);
        ti.IdleConnection = i ? 60 : 0; ti.EntityBody = ti.HeaderWait = i ? 60 : 1;
        CHECK(HttpSetUrlGroupProperty(g[i], HttpServerTimeoutsProperty, &ti, sizeof ti) == NO_ERROR);
        port[i] = add_url(g[i]);
        CHECK(port[i] != 0);
    }
    SOCKET idle[2], head[2], body[2], slow;
    HTTP_REQUEST_ID bid[2], sid;
    for (int i = 0; i < 2; i++) {
        idle[i] = dial(port[i]); put(idle[i], get); answer(q, take(q), idle[i]);
        head[i] = dial(port[i]); put(head[i], get); answer(q, take(q), head[i]); put(head[i], "GET / HTTP/1.1\r\nHo");
        body[i] = dial(port[i]); put(body[i], post); bid[i] = take(q);
    }
    slow = dial(port[0]); put(slow, post); sid = take(q);   /* its body comes in time, byte by byte */
    char b[16];
    ULONG n = 0;
    CHECK(HttpReceiveRequestEntityBody(q, bid[0], 0, b, sizeof b, &n, NULL) == NO_ERROR && n == 3);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(HttpReceiveRequestEntityBody(q, bid[0], 0, b, sizeof b, NULL, &ov) == ERROR_IO_PENDING);
    for (int i = 0; i < 3; i++) { Sleep(550); put(slow, i == 0 ? "d" : i == 1 ? "e" : "f"); }
    answer(q, sid, slow);
    CHECK(hung_up(idle[0]));
    CHECK(hung_up(head[0]));
    CHECK(hung_up(body[0]));
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(q, &ov, &n, FALSE) && GetLastError() == ERROR_NETNAME_DELETED);
    CHECK(still_open(idle[1]) && still_open(head[1]) && still_open(body[1]));
    put(idle[1], get); answer(q, take(q), idle[1]);
    put(head[1], "st: 127.0.0.1\r\n\r\n"); answer(q, take(q), head[1]);
    put(body[1], "def"); answer(q, bid[1], body[1]);
    for (int i = 0; i < 2; i++) { closesocket(idle[i]); closesocket(head[i]); closesocket(body[i]); CHECK(HttpCloseUrlGroup(g[i]) == NO_ERROR); }
    closesocket(slow);
    HttpCloseRequestQueue(q);
    HttpCloseServerSession(session);
    CloseHandle(ov.hEvent);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
}

/* ---------------------------------------------------------------- names out of the host's dialog */

static void init_ofn(OPENFILENAMEW *o, WCHAR *file, const WCHAR *dir, const WCHAR *title)
{
    memset(o, 0, sizeof *o);
    o->lStructSize = sizeof *o;
    o->lpstrFile = file; o->nMaxFile = MAX_PATH;
    o->lpstrInitialDir = dir; o->lpstrTitle = title;
    o->Flags = OFN_NOCHANGEDIR;
}
static void write_text(const WCHAR *path, const char *text)
{
    DWORD n;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(h, text, (DWORD)strlen(text), &n, NULL));
    CloseHandle(h);
}
static int has_text(const WCHAR *dir, const WCHAR *name, const char *text)
{
    WCHAR path[MAX_PATH];
    char b[32] = "";
    DWORD n = 0;
    swprintf(path, MAX_PATH, L"%ls\\%ls", dir, name);
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, b, sizeof b - 1, &n, NULL)) n = 0;
    CloseHandle(h);
    return n == strlen(text) && !memcmp(b, text, n);
}
/* answers the boxes that ask whether a file is replaced; how many came up: boxes */
static struct { int button; volatile LONG stop; int boxes; WCHAR text[200]; } asker;
static DWORD WINAPI ask_thread(void *arg)
{
    (void)arg;
    while (!asker.stop) {
        HWND d = FindWindowW(L"#32770", L"Confirm Save As"), b = d ? GetDlgItem(d, asker.button) : NULL;
        if (b && IsWindowVisible(d)) {
            asker.boxes++;
            GetDlgItemTextW(d, 0xFFFF, asker.text, 200);
            PostMessageW(b, BM_CLICK, 0, 0);
            for (int i = 0; i < 200 && IsWindow(d); i++) Sleep(10);
        }
        Sleep(10);
    }
    return 0;
}
static HANDLE ask_begin(int button) { memset(&asker, 0, sizeof asker); asker.button = button; return CreateThread(NULL, 0, ask_thread, NULL, 0, NULL); }
static int ask_end(HANDLE th) { asker.stop = 1; CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0); CloseHandle(th); return asker.boxes; }
static const WCHAR *show_title;
static const WCHAR *show_ext;
static Events *show_events;
static HRESULT show(REFCLSID cls, IShellItem *folder, FILEOPENDIALOGOPTIONS fos, const WCHAR *name, WCHAR **path)
{
    IFileDialog *fd = NULL;
    IShellItem *si = NULL;
    *path = NULL;
    CHECK(CoCreateInstance(cls, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&fd) == S_OK && fd);
    IFileDialog_SetFolder(fd, folder);
    if (fos) IFileDialog_SetOptions(fd, fos);
    if (name) IFileDialog_SetFileName(fd, name);
    if (show_title) IFileDialog_SetTitle(fd, show_title);
    if (show_ext) IFileDialog_SetDefaultExtension(fd, show_ext);
    DWORD cookie = 0;
    if (show_events) IFileDialog_Advise(fd, &show_events->iface, &cookie);
    HRESULT hr = IFileDialog_Show(fd, NULL);
    if (hr == S_OK) {
        CHECK(IFileDialog_GetResult(fd, &si) == S_OK && IShellItem_GetDisplayName(si, SIGDN_FILESYSPATH, path) == S_OK);
        if (si) IShellItem_Release(si);
    } else CHECK(IFileDialog_GetResult(fd, &si) == E_UNEXPECTED);
    IFileDialog_Release(fd);
    return hr;
}
/* a host folder whose name has a colon, as the network folders of the desktop have (tests/run_tests.sh makes it) */
static void test_colon_folder(void)
{
    WCHAR dir[MAX_PATH], file[MAX_PATH], want[MAX_PATH], *path = NULL;
    OPENFILENAMEW o;
    IShellItem *folder = NULL;
    GetCurrentDirectoryW(MAX_PATH, dir);
    wcscat(dir, L"\\so:share=docs");
    file[0] = 0; init_ofn(&o, file, dir, L"open");
    swprintf(want, MAX_PATH, L"%ls\\open-f0-cnone.txt", dir);
    CHECK(GetOpenFileNameW(&o) && !_wcsicmp(file, want));
    wcscpy(file, L"note.txt"); init_ofn(&o, file, dir, L"save");
    CHECK(GetSaveFileNameW(&o));
    write_text(file, "saved");
    CHECK(has_text(dir, L"note.txt", "saved"));
    CHECK(SHCreateItemFromParsingName(dir, NULL, &IID_IShellItem, (void **)&folder) == S_OK && folder);
    if (!folder) return;
    CHECK(show(&CLSID_FileOpenDialog, folder, 0, NULL, &path) == S_OK && path && !_wcsicmp(path, want));
    CoTaskMemFree(path);
    CHECK(show(&CLSID_FileOpenDialog, folder, FOS_PICKFOLDERS, NULL, &path) == S_OK && path && !_wcsicmp(path, dir));
    CoTaskMemFree(path);
    IShellItem_Release(folder);
}
/* names that differ from an existing one in case only, or become an existing one with the default extension */
static const struct { const WCHAR *name, *ext; } names[] = { { L"readme.txt", NULL }, { L"readme", L"txt" } };
static IShellItem *case_folder(WCHAR *dir, WCHAR *want)   /* a folder with README.txt */
{
    IShellItem *folder = NULL;
    GetCurrentDirectoryW(MAX_PATH, dir);
    wcscat(dir, L"\\socase");
    CHECK(CreateDirectoryW(dir, NULL));
    swprintf(want, MAX_PATH, L"%ls\\README.txt", dir); write_text(want, "old");
    CHECK(SHCreateItemFromParsingName(dir, NULL, &IID_IShellItem, (void **)&folder) == S_OK && folder);
    if (!folder) ExitProcess(1);
    return folder;
}
static void test_other_case(void)
{
    WCHAR dir[MAX_PATH], file[MAX_PATH], want[MAX_PATH], *path = NULL;
    OPENFILENAMEW o;
    IShellItem *folder = case_folder(dir, want);
    for (int i = 0; i < 2; i++) {
        wcscpy(file, names[i].name); init_ofn(&o, file, dir, L"save"); o.lpstrDefExt = names[i].ext;
        CHECK(GetSaveFileNameW(&o) && !_wcsicmp(file, want));
        show_ext = names[i].ext;
        CHECK(show(&CLSID_FileSaveDialog, folder, FOS_NOCHANGEDIR, names[i].name, &path) == S_OK && path && !_wcsicmp(path, want));
        CoTaskMemFree(path);
    }
    show_ext = NULL;
    IShellItem_Release(folder);
    CHECK(has_text(dir, L"README.txt", "old") && DeleteFileW(want) && RemoveDirectoryW(dir));
}
/* an existing file that the host's dialog has not asked about */
static void test_replace_question(void)
{
    WCHAR dir[MAX_PATH], file[MAX_PATH], want[MAX_PATH], *path = NULL;
    OPENFILENAMEW o;
    IShellItem *folder = case_folder(dir, want);
    HANDLE th;
    for (int i = 0; i < 2; i++) {
        /* No: the dialog comes again (and is cancelled then) */
        th = ask_begin(IDNO);
        wcscpy(file, names[i].name); init_ofn(&o, file, dir, L"then cancel"); o.lpstrDefExt = names[i].ext; o.Flags |= OFN_OVERWRITEPROMPT;
        CHECK(!GetSaveFileNameW(&o) && CommDlgExtendedError() == 0 && !wcscmp(file, names[i].name));
        CHECK(asker.boxes == 1 && !_wcsnicmp(asker.text, L"readme.txt already exists.", 26));
        show_title = L"then cancel"; show_ext = names[i].ext;
        CHECK(show(&CLSID_FileSaveDialog, folder, 0, names[i].name, &path) == HRESULT_FROM_WIN32(ERROR_CANCELLED));
        CHECK(ask_end(th) == 2);
        CHECK(has_text(dir, L"README.txt", "old"));
        /* Yes */
        th = ask_begin(IDYES);
        init_ofn(&o, file, dir, L"save"); o.lpstrDefExt = names[i].ext; o.Flags |= OFN_OVERWRITEPROMPT;
        CHECK(GetSaveFileNameW(&o) && !_wcsicmp(file, want));
        show_title = NULL;
        CHECK(show(&CLSID_FileSaveDialog, folder, 0, names[i].name, &path) == S_OK && path && !_wcsicmp(path, want));
        CoTaskMemFree(path);
        CHECK(ask_end(th) == 2);
    }
    show_ext = NULL;
    /* the program answers for itself */
    Events e = { { &ev_vtbl }, 1, NULL, 0, FDEOR_ACCEPT, 0 };
    show_events = &e;
    th = ask_begin(IDNO);
    CHECK(show(&CLSID_FileSaveDialog, folder, 0, L"readme.txt", &path) == S_OK && e.overs == 1);
    CoTaskMemFree(path);
    e.over = FDEOR_REFUSE; show_title = L"then cancel";
    CHECK(show(&CLSID_FileSaveDialog, folder, 0, L"readme.txt", &path) == HRESULT_FROM_WIN32(ERROR_CANCELLED) && e.overs == 2);
    show_events = NULL; show_title = NULL;
    CHECK(ask_end(th) == 0 && e.refs == 1);
    /* the exact name: the host's dialog has asked already */
    th = ask_begin(IDNO);
    wcscpy(file, L"README.txt"); init_ofn(&o, file, dir, L"save"); o.Flags |= OFN_OVERWRITEPROMPT;
    CHECK(GetSaveFileNameW(&o) && !_wcsicmp(file, want));
    /* and a program that does not want the question gets the name */
    wcscpy(file, L"readme.txt"); init_ofn(&o, file, dir, L"save");
    CHECK(GetSaveFileNameW(&o) && !_wcsicmp(file, want));
    CHECK(show(&CLSID_FileSaveDialog, folder, FOS_NOCHANGEDIR, L"readme.txt", &path) == S_OK);
    CoTaskMemFree(path);
    CHECK(ask_end(th) == 0);
    IShellItem_Release(folder);
    CHECK(has_text(dir, L"README.txt", "old") && DeleteFileW(want) && RemoveDirectoryW(dir));
}
static void test_dialog(void)
{
    WCHAR top[MAX_PATH], plain[MAX_PATH], odd[MAX_PATH], file[MAX_PATH], want[MAX_PATH];
    char odda[MAX_PATH], filea[MAX_PATH] = "note.txt";
    OPENFILENAMEW o;
    GetCurrentDirectoryW(MAX_PATH, top);
    swprintf(want, MAX_PATH, L"\\\\?\\%ls\\sodlg", top);
    wcscpy(top, want);
    swprintf(plain, MAX_PATH, L"%ls\\R.E.M", top);
    swprintf(odd, MAX_PATH, L"%ls\\R.E.M.", top);
    CHECK(CreateDirectoryW(top, NULL) && CreateDirectoryW(plain, NULL) && CreateDirectoryW(odd, NULL));

    /* "foo." beside "foo" */
    swprintf(want, MAX_PATH, L"%ls\\foo", top); write_text(want, "neighbour");
    wcscpy(file, L"foo."); init_ofn(&o, file, top, L"save");
    CHECK(GetSaveFileNameW(&o));
    write_text(file, "saved");
    CHECK(has_text(top, L"foo", "neighbour") && has_text(top, L"foo.", "saved"));
    CHECK(!wcscmp(file + o.nFileOffset, L"foo."));
    /* with the default extension it is an ordinary name again */
    wcscpy(file, L"foo."); init_ofn(&o, file, top, L"save"); o.lpstrDefExt = L"txt";
    CHECK(GetSaveFileNameW(&o));
    swprintf(want, MAX_PATH, L"%ls\\foo..txt", top + 4);
    CHECK(!_wcsicmp(file, want));

    /* in "R.E.M." beside "R.E.M" */
    swprintf(want, MAX_PATH, L"%ls\\note.txt", plain); write_text(want, "neighbour");
    wcscpy(file, L"note.txt"); init_ofn(&o, file, odd, L"save");
    CHECK(GetSaveFileNameW(&o));
    write_text(file, "saved");
    CHECK(has_text(plain, L"note.txt", "neighbour") && has_text(odd, L"note.txt", "saved"));
    swprintf(want, MAX_PATH, L"%ls\\open-f0-cnone.txt", odd); write_text(want, "picked");
    file[0] = 0; init_ofn(&o, file, odd, L"open");
    CHECK(GetOpenFileNameW(&o));
    CHECK(!wcscmp(file, want));
    /* several: the folder, then the names */
    file[0] = 0; init_ofn(&o, file, odd, L"several"); o.Flags |= OFN_ALLOWMULTISELECT | OFN_EXPLORER;
    CHECK(GetOpenFileNameW(&o));
    CHECK(!wcscmp(file, odd) && !wcscmp(file + wcslen(file) + 1, L"one.txt"));
    /* the A function */
    WideCharToMultiByte(CP_ACP, 0, odd, -1, odda, MAX_PATH, NULL, NULL);
    OPENFILENAMEA oa = { sizeof oa };
    oa.lpstrFile = filea; oa.nMaxFile = MAX_PATH; oa.lpstrInitialDir = odda; oa.Flags = OFN_NOCHANGEDIR;
    CHECK(GetSaveFileNameA(&oa) && !strncmp(filea, odda, strlen(odda)) && !strcmp(filea + strlen(odda), "\\note.txt"));

    /* no Windows name at all: "a:b" would be the stream b of a, and ? is no letter of a name */
    wcscpy(file, L"a:b"); init_ofn(&o, file, top, L"save");
    CHECK(!GetSaveFileNameW(&o) && CommDlgExtendedError() == FNERR_INVALIDFILENAME && !wcscmp(file, L"a:b"));
    wcscpy(file, L"what?"); init_ofn(&o, file, top, L"save");
    CHECK(!GetSaveFileNameW(&o) && CommDlgExtendedError() == FNERR_INVALIDFILENAME);
    /* an ordinary name stays as it was */
    wcscpy(file, L"plain.txt"); init_ofn(&o, file, top, L"save");
    swprintf(want, MAX_PATH, L"%ls\\plain.txt", top + 4);
    CHECK(GetSaveFileNameW(&o) && !_wcsicmp(file, want));

    /* a shell item has no \\?\ form: such a choice is refused there, an ordinary one is not */
    IShellItem *folder = NULL;
    WCHAR *path = NULL;
    CHECK(SHCreateItemFromParsingName(top + 4, NULL, &IID_IShellItem, (void **)&folder) == S_OK && folder);
    if (folder) {
        CHECK(show(&CLSID_FileSaveDialog, folder, 0, L"foo.", &path) == HRESULT_FROM_WIN32(ERROR_INVALID_NAME));
        CHECK(show(&CLSID_FileSaveDialog, folder, 0, L"plain.txt", &path) == S_OK && path && !_wcsicmp(path, want));
        CoTaskMemFree(path);
        CHECK(show(&CLSID_FileOpenDialog, folder, FOS_PICKFOLDERS, NULL, &path) == S_OK && path && !_wcsicmp(path, top + 4));
        CoTaskMemFree(path);
        IShellItem_Release(folder);
    }

    static const WCHAR *const files[] = { L"foo", L"foo.", L"R.E.M\\note.txt", L"R.E.M.\\note.txt", L"R.E.M.\\open-f0-cnone.txt" };
    for (size_t i = 0; i < ARRAYSIZE(files); i++) { swprintf(want, MAX_PATH, L"%ls\\%ls", top, files[i]); DeleteFileW(want); }
    CHECK(RemoveDirectoryW(plain) && RemoveDirectoryW(odd) && RemoveDirectoryW(top));
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitialize(NULL);
    if (argc > 1 && !strcmp(argv[1], "dialog")) { test_dialog(); test_colon_folder(); test_other_case(); test_replace_question(); }
    else {
        test_hash();
        test_unadvise();
        test_changes();
        test_limits();
        test_read();   /* the last one: before the repair its thread hangs */
    }
    if (!fails) printf("TEST_SMALL_OBJECTS_1440 OK\n");
    ExitProcess(fails != 0);
}
