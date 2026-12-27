/*
 * Regression test for Sweep-119 Wave 3 Win11 26100 parity fixes:
 *   S119-OPEN-3:  WinHTTP WINHTTP_OPTION_DECOMPRESSION bitmask validation, Accept-Encoding
 *                 injection/appending, mask-gated gzip/deflate decoding & header stripping;
 *                 WinINet INTERNET_OPTION_HTTP_DECODING no-inject, AE-gated decoding &
 *                 Content-Encoding/Content-Length/RAW_HEADERS stripping.
 *   S119-OPEN-5:  Rtwq / MF work queues explicit MTA (CoGetApartmentType qual=0) on
 *                 STANDARD, MULTITHREADED (gui=0) and MF_WINDOW_WORKQUEUE (gui=1), with
 *                 clean CoUninitialize on threadpool exit.
 *   S119-OPEN-10: MFCreateMediaSession returns MF_E_SHUTDOWN (0xC00D3E85) before MFStartup
 *                 and after MFShutdown.
 *   S119-OPEN-11: riched20.dll / msftedit.dll / riched32.dll class registration on load,
 *                 unregistration on final FreeLibrary, clean reload, and no 1410 LastError leak.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. S119-OPEN-10: MFCreateMediaSession before MFStartup / after MFShutdown
 * ========================================================================= */
#ifndef MF_E_SHUTDOWN
#define MF_E_SHUTDOWN ((HRESULT)0xC00D3E85L)
#endif

static void test_s119_open10_mfsession(void)
{
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    CHECK(mfp && mf, "load mfplat/mf");
    if (!mfp || !mf) return;

    typedef HRESULT (WINAPI *fn_up_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_dn_t)(void);
    typedef HRESULT (WINAPI *fn_ses_t)(void *, void **);
    fn_up_t fn_up = (fn_up_t)(void *)GetProcAddress(mfp, "MFStartup");
    fn_dn_t fn_dn = (fn_dn_t)(void *)GetProcAddress(mfp, "MFShutdown");
    fn_ses_t fn_ses = (fn_ses_t)(void *)GetProcAddress(mf, "MFCreateMediaSession");
    CHECK(fn_up && fn_dn && fn_ses, "mf exports");
    if (!fn_up || !fn_dn || !fn_ses) return;

    /* Before MFStartup: E_POINTER on NULL out, MF_E_SHUTDOWN otherwise */
    void *sess = (void *)(ULONG_PTR)0x1234;
    CHECK(fn_ses(NULL, NULL) == E_POINTER, "before startup NULL out");
    HRESULT hr = fn_ses(NULL, &sess);
    CHECK(hr == MF_E_SHUTDOWN && sess == NULL, "before startup hr=0x%08lx sess=%p", (unsigned long)hr, sess);

    /* After MFStartup: S_OK */
    CHECK(fn_up(0x00020070u, 0) == S_OK, "MFStartup");
    hr = fn_ses(NULL, &sess);
    CHECK(hr == S_OK && sess != NULL, "after startup hr=0x%08lx sess=%p", (unsigned long)hr, sess);
    if (sess) {
        typedef ULONG (WINAPI *rel_t)(void *);
        void **vt = *(void ***)sess;
        ((rel_t)vt[2])(sess);
        sess = NULL;
    }
    CHECK(fn_dn() == S_OK, "MFShutdown");

    /* After MFShutdown: MF_E_SHUTDOWN again */
    sess = (void *)(ULONG_PTR)0x5678;
    hr = fn_ses(NULL, &sess);
    CHECK(hr == MF_E_SHUTDOWN && sess == NULL, "after shutdown hr=0x%08lx sess=%p", (unsigned long)hr, sess);
}

/* =========================================================================
 * 2. S119-OPEN-5: MF/Rtwq work queues explicit MTA (qual=0) & window_wq gui=1
 * ========================================================================= */
typedef HRESULT (WINAPI *fn_CoGetApartmentType_t)(int *, int *);
static fn_CoGetApartmentType_t pCoGetApartmentType;

typedef struct {
    void **vtbl;
    HANDLE done;
    DWORD queue_id;
    HRESULT apt_hr;
    int apt_type;
    int apt_qual;
    int is_gui;
} MfCb;

static HRESULT WINAPI mfcb_qi(void *self, const GUID *riid, void **out)
{
    (void)riid;
    *out = self;
    return S_OK;
}
static ULONG WINAPI mfcb_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI mfcb_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI mfcb_getparams(void *self, DWORD *flags, DWORD *queue)
{
    MfCb *c = (MfCb *)self;
    *flags = 0;
    *queue = c->queue_id;
    return S_OK;
}
static HRESULT WINAPI mfcb_invoke(void *self, void *res)
{
    MfCb *c = (MfCb *)self;
    (void)res;
    c->apt_type = -1;
    c->apt_qual = -1;
    c->apt_hr = pCoGetApartmentType ? pCoGetApartmentType(&c->apt_type, &c->apt_qual) : E_NOTIMPL;
    c->is_gui = IsGUIThread(FALSE) != 0;
    SetEvent(c->done);
    return S_OK;
}
static void *g_mfcb_vtbl[5] = {
    (void *)mfcb_qi, (void *)mfcb_addref, (void *)mfcb_release,
    (void *)mfcb_getparams, (void *)mfcb_invoke
};

typedef struct {
    HANDLE done;
    HRESULT apt_hr;
    int apt_type;
    int apt_qual;
} TpSnap;

static DWORD WINAPI tp_check_cb(void *arg)
{
    TpSnap *s = (TpSnap *)arg;
    s->apt_type = -1;
    s->apt_qual = -1;
    s->apt_hr = pCoGetApartmentType ? pCoGetApartmentType(&s->apt_type, &s->apt_qual) : E_NOTIMPL;
    SetEvent(s->done);
    return 0;
}

static void test_s119_open5_rtwq_mta(void)
{
    HMODULE ole = LoadLibraryW(L"ole32.dll");
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    pCoGetApartmentType = ole ? (fn_CoGetApartmentType_t)(void *)GetProcAddress(ole, "CoGetApartmentType") : NULL;
    CHECK(pCoGetApartmentType && mfp, "ole32/mfplat loaded");
    if (!pCoGetApartmentType || !mfp) return;

    typedef HRESULT (WINAPI *fn_up_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_dn_t)(void);
    typedef HRESULT (WINAPI *fn_put_t)(DWORD, void *, void *);
    typedef HRESULT (WINAPI *fn_alloc_t)(int, DWORD *);
    typedef HRESULT (WINAPI *fn_unlock_t)(DWORD);
    fn_up_t fn_up = (fn_up_t)(void *)GetProcAddress(mfp, "MFStartup");
    fn_dn_t fn_dn = (fn_dn_t)(void *)GetProcAddress(mfp, "MFShutdown");
    fn_put_t fn_put = (fn_put_t)(void *)GetProcAddress(mfp, "MFPutWorkItem");
    fn_alloc_t fn_alloc = (fn_alloc_t)(void *)GetProcAddress(mfp, "MFAllocateWorkQueueEx");
    fn_unlock_t fn_unlock = (fn_unlock_t)(void *)GetProcAddress(mfp, "MFUnlockWorkQueue");
    CHECK(fn_up && fn_dn && fn_put && fn_alloc && fn_unlock, "mfplat workqueue exports");
    if (!fn_up || !fn_dn || !fn_put || !fn_alloc || !fn_unlock) return;

    CHECK(fn_up(0x00020070u, 0) == S_OK, "MFStartup for rtwq");

    static const struct { const char *name; DWORD q; int alloc_win; int want_gui; } cases[] = {
        { "standard",      0x0001u, 0, 0 },
        { "multithreaded", 0x0005u, 0, 0 },
        { "window_wq",     0u,      1, 1 },
    };
    for (int i = 0; i < 3; i++) {
        DWORD qid = cases[i].q;
        if (cases[i].alloc_win)
            CHECK(fn_alloc(1 /* MF_WINDOW_WORKQUEUE */, &qid) == S_OK, "MFAllocateWorkQueueEx(WINDOW)");
        MfCb cb;
        memset(&cb, 0, sizeof cb);
        cb.vtbl = g_mfcb_vtbl;
        cb.queue_id = qid;
        cb.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(fn_put(qid, &cb, NULL) == S_OK, "%s MFPutWorkItem", cases[i].name);
        CHECK(WaitForSingleObject(cb.done, 5000) == WAIT_OBJECT_0, "%s wait", cases[i].name);
        CHECK(cb.apt_hr == S_OK && cb.apt_type == 1 /* APTTYPE_MTA */ && cb.apt_qual == 0 /* APTTYPEQUALIFIER_NONE */,
              "%s explicit MTA got hr=0x%08lx type=%d qual=%d", cases[i].name, (unsigned long)cb.apt_hr, cb.apt_type, cb.apt_qual);
        CHECK(cb.is_gui == cases[i].want_gui, "%s gui=%d want %d", cases[i].name, cb.is_gui, cases[i].want_gui);
        CloseHandle(cb.done);
        if (cases[i].alloc_win)
            CHECK(fn_unlock(qid) == S_OK, "MFUnlockWorkQueue(WINDOW)");
    }

    CHECK(fn_dn() == S_OK, "MFShutdown after rtwq");

    /* Verify threadpool workers did NOT leak explicit COM init (qual==0) after work_thunk
     * returned, and that once the async window_wq thread finishes exiting, the process MTA
     * also drops cleanly back to CO_E_NOTINITIALIZED. */
    int saw_uninit = 0;
    for (int attempt = 0; attempt < 50; attempt++) {
        TpSnap s;
        memset(&s, 0, sizeof s);
        s.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(QueueUserWorkItem(tp_check_cb, &s, 0), "QueueUserWorkItem #%d", attempt);
        CHECK(WaitForSingleObject(s.done, 5000) == WAIT_OBJECT_0, "tp wait #%d", attempt);
        CloseHandle(s.done);
        CHECK(!(s.apt_hr == S_OK && s.apt_qual == 0),
              "tp worker #%d leaked explicit COM apt: hr=0x%08lx type=%d qual=%d",
              attempt, (unsigned long)s.apt_hr, s.apt_type, s.apt_qual);
        if (s.apt_hr == (HRESULT)0x800401F0L /* CO_E_NOTINITIALIZED */) {
            saw_uninit = 1;
            break;
        }
        Sleep(20);
    }
    CHECK(saw_uninit, "process MTA remained alive after MFShutdown + window_wq exit");
}

/* =========================================================================
 * 3. S119-OPEN-11: riched20 / msftedit / riched32 class lifetime & LastError
 * ========================================================================= */
static int cls_exists(const WCHAR *name)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    return GetClassInfoExW(NULL, name, &wc) != 0;
}

static void test_s119_open11_richedit_classes(void)
{
    /* Before any LoadLibrary: none of the RichEdit classes exist */
    CHECK(!cls_exists(L"RichEdit20W"), "RichEdit20W must not exist before riched20 load");
    CHECK(!cls_exists(L"RichEdit20A"), "RichEdit20A must not exist before riched20 load");
    CHECK(!cls_exists(L"RICHEDIT50W"), "RICHEDIT50W must not exist before msftedit load");
    CHECK(!cls_exists(L"RichEdit"), "RichEdit must not exist before riched32 load");

    /* riched20.dll: load, no 1410 LastError leak, double-refcount, unload, reload */
    SetLastError(0x13572468u);
    HMODULE h1 = LoadLibraryW(L"riched20.dll");
    DWORD e1 = GetLastError();
    CHECK(h1 != NULL && e1 != 1410u /* ERROR_CLASS_ALREADY_EXISTS */,
          "LoadLibrary(riched20) h=%p gle=%lu", (void *)h1, (unsigned long)e1);
    CHECK(cls_exists(L"RichEdit20W") && cls_exists(L"RichEdit20A"), "RichEdit20W/A after load");

    HMODULE h2 = LoadLibraryW(L"riched20.dll");
    CHECK(h2 == h1, "second LoadLibrary(riched20)");
    CHECK(FreeLibrary(h1), "first FreeLibrary(riched20)");
    CHECK(cls_exists(L"RichEdit20W") && cls_exists(L"RichEdit20A"), "RichEdit20W/A still registered at refcount=1");

    SetLastError(0x13572468u);
    CHECK(FreeLibrary(h2), "final FreeLibrary(riched20)");
    CHECK(GetLastError() == 0x13572468u, "FreeLibrary(riched20) LastError=%lu", (unsigned long)GetLastError());
    CHECK(!cls_exists(L"RichEdit20W") && !cls_exists(L"RichEdit20A"), "RichEdit20W/A unregistered after unload");

    /* Reload riched20.dll and create both ANSI/Unicode windows, plus open-window FreeLibrary edge case */
    SetLastError(0x13572468u);
    HMODULE h3 = LoadLibraryW(L"riched20.dll");
    CHECK(h3 != NULL && GetLastError() != 1410u, "reload riched20 gle=%lu", (unsigned long)GetLastError());
    CHECK(cls_exists(L"RichEdit20W") && cls_exists(L"RichEdit20A"), "RichEdit20W/A after reload");
    HWND rw = CreateWindowExA(0, "RichEdit20W", "", WS_POPUP, 0, 0, 40, 20, NULL, NULL, NULL, NULL);
    HWND ra = CreateWindowExW(0, L"RichEdit20A", L"", WS_POPUP, 0, 0, 40, 20, NULL, NULL, NULL, NULL);
    CHECK(rw && IsWindowUnicode(rw), "RichEdit20W Unicode window");
    CHECK(ra && !IsWindowUnicode(ra), "RichEdit20A ANSI window");
    /* Unload while rw is still open: must not crash or leak 1412, and subsequent reload+unload cleans up */
    DestroyWindow(ra);
    SetLastError(0x13572468u);
    CHECK(FreeLibrary(h3), "FreeLibrary(riched20) with open window");
    CHECK(GetLastError() == 0x13572468u, "FreeLibrary(riched20) open-window LastError=%lu", (unsigned long)GetLastError());
    DestroyWindow(rw);
    HMODULE h4 = LoadLibraryW(L"riched20.dll");
    CHECK(h4 != NULL && cls_exists(L"RichEdit20W") && cls_exists(L"RichEdit20A"), "reload after open-window unload");
    CHECK(FreeLibrary(h4), "final cleanup FreeLibrary(riched20)");
    CHECK(!cls_exists(L"RichEdit20W") && !cls_exists(L"RichEdit20A"), "unregistered after cleanup");

    /* msftedit.dll: before=0, load without 1410 leak, after=1, unload=0, reload=1, unload=0 */
    SetLastError(0x13572468u);
    HMODULE m1 = LoadLibraryW(L"msftedit.dll");
    CHECK(m1 != NULL && GetLastError() != 1410u, "LoadLibrary(msftedit) gle=%lu", (unsigned long)GetLastError());
    CHECK(cls_exists(L"RICHEDIT50W"), "RICHEDIT50W after load");
    CHECK(FreeLibrary(m1), "FreeLibrary(msftedit)");
    CHECK(!cls_exists(L"RICHEDIT50W"), "RICHEDIT50W unregistered after unload");
    HMODULE m2 = LoadLibraryW(L"msftedit.dll");
    CHECK(m2 != NULL && cls_exists(L"RICHEDIT50W"), "RICHEDIT50W after reload");
    CHECK(FreeLibrary(m2) && !cls_exists(L"RICHEDIT50W"), "RICHEDIT50W after second unload");

    /* riched32.dll: before=0, load without 1410 leak, after=1, unload=0, reload=1, unload=0 */
    SetLastError(0x13572468u);
    HMODULE r1 = LoadLibraryW(L"riched32.dll");
    CHECK(r1 != NULL && GetLastError() != 1410u, "LoadLibrary(riched32) gle=%lu", (unsigned long)GetLastError());
    CHECK(cls_exists(L"RichEdit"), "RichEdit after load");
    CHECK(FreeLibrary(r1) && !cls_exists(L"RichEdit"), "RichEdit unregistered after unload");
    HMODULE r2 = LoadLibraryW(L"riched32.dll");
    CHECK(r2 != NULL && cls_exists(L"RichEdit"), "RichEdit after reload");
    CHECK(FreeLibrary(r2) && !cls_exists(L"RichEdit"), "RichEdit after second unload");
}

/* =========================================================================
 * 4. S119-OPEN-3: WinHTTP & WinINet decompression parity
 * ========================================================================= */
/* "hello-sweep119" compressed as gzip (34 bytes), RFC 1950 zlib deflate (22 bytes), RFC 1951 raw deflate (16 bytes) */
static const BYTE g_gz_hello[34] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7,
    0x2d, 0x2e, 0x4f, 0x4d, 0x2d, 0x30, 0x34, 0xb4, 0x04, 0x00, 0x69, 0x20, 0x12, 0x8c, 0x0e, 0x00, 0x00, 0x00
};
static const BYTE g_df_zlib[22] = {
    0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x2d, 0x2e, 0x4f, 0x4d, 0x2d, 0x30, 0x34, 0xb4,
    0x04, 0x00, 0x28, 0x9c, 0x05, 0x01
};
static const BYTE g_df_raw[16] = {
    0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x2d, 0x2e, 0x4f, 0x4d, 0x2d, 0x30, 0x34, 0xb4, 0x04, 0x00
};
static const BYTE g_gz_bad[16] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
};

static SOCKET g_srv = INVALID_SOCKET;
static WORD g_port = 0;
static char g_last_ae[128];

static void extract_ae(const char *req)
{
    const char *p = req;
    strcpy(g_last_ae, "<none>");
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol == p) break;
        if (_strnicmp(p, "Accept-Encoding:", 16) == 0) {
            const char *v = p + 16;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            size_t len = (size_t)(eol - v);
            if (len >= sizeof g_last_ae) len = sizeof g_last_ae - 1;
            memcpy(g_last_ae, v, len);
            g_last_ae[len] = 0;
            return;
        }
        p = eol + 2;
    }
}

static DWORD WINAPI srv_conn(void *arg)
{
    SOCKET s = (SOCKET)(ULONG_PTR)arg;
    char req[2048], hdr[256];
    int n = 0, r;
    while (n < (int)sizeof req - 1 && (r = recv(s, req + n, (int)sizeof req - 1 - n, 0)) > 0) {
        n += r; req[n] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    req[n] = 0;
    extract_ae(req);

    const char *ce = "gzip";
    const BYTE *body = g_gz_hello;
    int blen = (int)sizeof g_gz_hello;
    if (strstr(req, "GET /df_zlib ")) { ce = "deflate"; body = g_df_zlib; blen = (int)sizeof g_df_zlib; }
    else if (strstr(req, "GET /df_raw ")) { ce = "deflate"; body = g_df_raw; blen = (int)sizeof g_df_raw; }
    else if (strstr(req, "GET /id ")) { ce = "identity"; body = (const BYTE *)"HELLO"; blen = 5; }
    else if (strstr(req, "GET /gz_bad ")) { ce = "gzip"; body = g_gz_bad; blen = (int)sizeof g_gz_bad; }

    int hn = snprintf(hdr, sizeof hdr,
                      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Keep: yes\r\nContent-Encoding: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
                      ce, blen);
    send(s, hdr, hn, 0);
    send(s, (const char *)body, blen, 0);
    shutdown(s, SD_SEND);
    recv(s, req, sizeof req, 0);
    closesocket(s);
    return 0;
}

static DWORD WINAPI srv_accept(void *arg)
{
    (void)arg;
    SOCKET s;
    while ((s = accept(g_srv, NULL, NULL)) != INVALID_SOCKET)
        CloseHandle(CreateThread(NULL, 0, srv_conn, (void *)(ULONG_PTR)s, 0, NULL));
    return 0;
}

static int start_srv(void)
{
    WSADATA wd;
    struct sockaddr_in a;
    int len = sizeof a;
    WSAStartup(MAKEWORD(2, 2), &wd);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_srv = socket(AF_INET, SOCK_STREAM, 0);
    if (g_srv == INVALID_SOCKET) return 0;
    if (bind(g_srv, (struct sockaddr *)&a, sizeof a) != 0 || listen(g_srv, 16) != 0) return 0;
    getsockname(g_srv, (struct sockaddr *)&a, &len);
    g_port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, srv_accept, NULL, 0, NULL));
    return 1;
}

static int wcs_contains_ci(const WCHAR *buf, size_t n, const char *needle)
{
    size_t nl = strlen(needle);
    if (!nl || n < nl) return 0;
    for (size_t i = 0; i + nl <= n; i++) {
        size_t j = 0;
        for (; j < nl; j++) {
            WCHAR c = buf[i + j];
            if (c >= 'A' && c <= 'Z') c += 32;
            char nc = needle[j];
            if (nc >= 'A' && nc <= 'Z') nc += 32;
            if (c != (WCHAR)(unsigned char)nc) break;
        }
        if (j == nl) return 1;
    }
    return 0;
}

static void test_s119_open3_http_decomp(void)
{
    CHECK(start_srv(), "start loopback HTTP server");
    if (!g_port) return;

    /* ---- WinHTTP (via GetProcAddress since winhttp.h conflicts with wininet.h) ---- */
    HMODULE wh = LoadLibraryW(L"winhttp.dll");
    typedef void *(WINAPI *wh_open_t)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
    typedef void *(WINAPI *wh_conn_t)(void *, const WCHAR *, WORD, DWORD);
    typedef void *(WINAPI *wh_req_t)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
    typedef BOOL (WINAPI *wh_set_t)(void *, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *wh_send_t)(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *wh_recv_t)(void *, void *);
    typedef BOOL (WINAPI *wh_hdr_t)(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *wh_read_t)(void *, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *wh_close_t)(void *);
    wh_open_t  pWhOpen  = wh ? (wh_open_t)(void *)GetProcAddress(wh, "WinHttpOpen") : NULL;
    wh_conn_t  pWhConn  = wh ? (wh_conn_t)(void *)GetProcAddress(wh, "WinHttpConnect") : NULL;
    wh_req_t   pWhReq   = wh ? (wh_req_t)(void *)GetProcAddress(wh, "WinHttpOpenRequest") : NULL;
    wh_set_t   pWhSet   = wh ? (wh_set_t)(void *)GetProcAddress(wh, "WinHttpSetOption") : NULL;
    wh_send_t  pWhSend  = wh ? (wh_send_t)(void *)GetProcAddress(wh, "WinHttpSendRequest") : NULL;
    wh_recv_t  pWhRecv  = wh ? (wh_recv_t)(void *)GetProcAddress(wh, "WinHttpReceiveResponse") : NULL;
    wh_hdr_t   pWhHdr   = wh ? (wh_hdr_t)(void *)GetProcAddress(wh, "WinHttpQueryHeaders") : NULL;
    wh_read_t  pWhRead  = wh ? (wh_read_t)(void *)GetProcAddress(wh, "WinHttpReadData") : NULL;
    wh_close_t pWhClose = wh ? (wh_close_t)(void *)GetProcAddress(wh, "WinHttpCloseHandle") : NULL;
    CHECK(pWhOpen && pWhConn && pWhReq && pWhSet && pWhSend && pWhRecv && pWhHdr && pWhRead && pWhClose, "winhttp exports");

    void *ws = pWhOpen ? pWhOpen(L"s119w3", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0) : NULL;
    void *wc = (ws && pWhConn) ? pWhConn(ws, L"127.0.0.1", g_port, 0) : NULL;
    CHECK(ws && wc, "WinHttpOpen/Connect");
    if (wc) {
        /* 1. Invalid flags must fail with ERROR_INVALID_PARAMETER (87) */
        DWORD bad = 0x4u;
        SetLastError(0);
        CHECK(!pWhSet(ws, 118 /* WINHTTP_OPTION_DECOMPRESSION */, &bad, sizeof bad) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "WinHTTP invalid flag 0x4 gle=%lu", (unsigned long)GetLastError());
        bad = 0x80000000u;
        SetLastError(0);
        CHECK(!pWhSet(ws, 118, &bad, sizeof bad) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "WinHTTP invalid flag 0x80000000 gle=%lu", (unsigned long)GetLastError());

        /* 2. WinHTTP matrix: gzip_only, deflate_only (zlib + raw), both, override_manual_ae,
         *    duplicate manual ae, mask mismatch (gzip-only vs deflate), identity */
        static const struct {
            const char *name;
            DWORD mask;
            const WCHAR *path;
            const WCHAR *extra;
            const char *want_ae;
            int want_decoded;
            int want_stripped;
            const char *want_body;
            int want_len;
        } cases[] = {
            { "gzip_only",     1u, L"/gz",      NULL,                                "gzip",               1, 1, "hello-sweep119", 14 },
            { "gzip_vs_df",    1u, L"/df_zlib", NULL,                                "gzip",               0, 0, NULL,             22 },
            { "df_zlib",       2u, L"/df_zlib", NULL,                                "deflate",            1, 1, "hello-sweep119", 14 },
            { "df_raw",        2u, L"/df_raw",  NULL,                                "deflate",            1, 1, "hello-sweep119", 14 },
            { "both",          3u, L"/gz",      NULL,                                "gzip, deflate",      1, 1, "hello-sweep119", 14 },
            { "append_ae",     1u, L"/gz",      L"Accept-Encoding: br, identity\r\n","br, identity, gzip", 1, 1, "hello-sweep119", 14 },
            { "dedup_ae",      1u, L"/gz",      L"Accept-Encoding: gzip, br\r\n",    "gzip, br",           1, 1, "hello-sweep119", 14 },
            { "identity",      3u, L"/id",      NULL,                                "gzip, deflate",      0, 0, "HELLO",          5  },
        };
        for (int i = 0; i < (int)(sizeof cases / sizeof *cases); i++) {
            void *r = pWhReq(wc, L"GET", cases[i].path, NULL, NULL, NULL, 0);
            DWORD mask = cases[i].mask;
            g_last_ae[0] = 0;
            CHECK(r && pWhSet(r, 118, &mask, sizeof mask), "%s set opt", cases[i].name);
            CHECK(pWhSend(r, cases[i].extra, cases[i].extra ? (DWORD)-1L : 0, NULL, 0, 0, 0) &&
                  pWhRecv(r, NULL), "%s send/recv", cases[i].name);
            CHECK(strcmp(g_last_ae, cases[i].want_ae) == 0,
                  "%s ae='%s' want '%s'", cases[i].name, g_last_ae, cases[i].want_ae);

            WCHAR hdr[64] = L"", raw[1024] = L"";
            DWORD hsz = sizeof hdr, rsz = sizeof raw;
            BOOL ok_ce = pWhHdr(r, 29 /* CONTENT_ENCODING */, NULL, hdr, &hsz, NULL);
            DWORD e_ce = GetLastError();
            hsz = sizeof hdr;
            BOOL ok_cl = pWhHdr(r, 5 /* CONTENT_LENGTH */, NULL, hdr, &hsz, NULL);
            DWORD e_cl = GetLastError();
            if (cases[i].want_stripped) {
                CHECK(!ok_ce && e_ce == 12150u /* ERROR_WINHTTP_HEADER_NOT_FOUND */, "%s CE hidden (%d/%lu)", cases[i].name, ok_ce, (unsigned long)e_ce);
                CHECK(!ok_cl && e_cl == 12150u, "%s CL hidden (%d/%lu)", cases[i].name, ok_cl, (unsigned long)e_cl);
            } else {
                CHECK(ok_ce && ok_cl, "%s CE/CL preserved (%d/%d)", cases[i].name, ok_ce, ok_cl);
            }
            CHECK(pWhHdr(r, 22 /* RAW_HEADERS_CRLF */, NULL, raw, &rsz, NULL), "%s raw hdrs", cases[i].name);
            int has_ce = wcs_contains_ci(raw, rsz / sizeof(WCHAR), "content-encoding:");
            CHECK(has_ce == !cases[i].want_stripped, "%s raw has_ce=%d want %d", cases[i].name, has_ce, !cases[i].want_stripped);

            char body[128] = "";
            DWORD total = 0, got = 0;
            while (pWhRead(r, body + total, sizeof body - 1 - total, &got) && got) total += got;
            body[total] = 0;
            CHECK((int)total == cases[i].want_len, "%s len=%lu want %d", cases[i].name, (unsigned long)total, cases[i].want_len);
            if (cases[i].want_body)
                CHECK(strcmp(body, cases[i].want_body) == 0, "%s body='%s' want '%s'", cases[i].name, body, cases[i].want_body);
            pWhClose(r);
        }

        /* 3. Corrupt gzip stream must fail cleanly on read (no crash/hang) */
        {
            void *r = pWhReq(wc, L"GET", L"/gz_bad", NULL, NULL, NULL, 0);
            DWORD mask = 1u;
            CHECK(r && pWhSet(r, 118, &mask, sizeof mask) &&
                  pWhSend(r, NULL, 0, NULL, 0, 0, 0) && pWhRecv(r, NULL),
                  "gz_bad send/recv");
            char b[64];
            DWORD got = 0;
            BOOL ok = pWhRead(r, b, sizeof b, &got);
            CHECK(!ok || got == 0, "gz_bad must not return bogus data (ok=%d got=%lu)", ok, (unsigned long)got);
            pWhClose(r);
        }
    }
    if (wc) pWhClose(wc);
    if (ws) pWhClose(ws);

    /* ---- WinINet ---- */
    static const struct {
        const char *name;
        const WCHAR *path;
        const WCHAR *ae_hdr;
        const char *want_ae;
        int want_decoded;
        int want_stripped;
        int want_len;
    } icases[] = {
        { "wi_no_ae",     L"/gz",     NULL,                            "<none>",  0, 0, 34 },
        { "wi_gzip",      L"/gz",     L"Accept-Encoding: gzip\r\n",    "gzip",    1, 1, 14 },
        { "wi_gzip_q0",   L"/gz",     L"Accept-Encoding: gzip;q=0\r\n","gzip;q=0",0, 0, 34 },
        { "wi_br_vs_gz",  L"/gz",     L"Accept-Encoding: br\r\n",      "br",      0, 0, 34 },
        { "wi_df_raw",    L"/df_raw", L"Accept-Encoding: deflate\r\n", "deflate", 1, 1, 14 },
    };
    for (int i = 0; i < (int)(sizeof icases / sizeof *icases); i++) {
        HINTERNET is = InternetOpenW(L"s119w3", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        HINTERNET ic = InternetConnectW(is, L"127.0.0.1", g_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        HINTERNET ir = HttpOpenRequestW(ic, L"GET", icases[i].path, NULL, NULL, NULL,
                                        INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        BOOL one = TRUE;
        g_last_ae[0] = 0;
        CHECK(ir && InternetSetOptionW(ir, 65 /* INTERNET_OPTION_HTTP_DECODING */, &one, sizeof one),
              "%s set decoding", icases[i].name);
        CHECK(HttpSendRequestW(ir, icases[i].ae_hdr, icases[i].ae_hdr ? (DWORD)-1L : 0, NULL, 0),
              "%s send", icases[i].name);
        CHECK(strcmp(g_last_ae, icases[i].want_ae) == 0,
              "%s ae='%s' want '%s'", icases[i].name, g_last_ae, icases[i].want_ae);

        WCHAR hdr[64] = L"", raw[1024] = L"";
        DWORD hsz = sizeof hdr, rsz = sizeof raw;
        BOOL ok_ce = HttpQueryInfoW(ir, HTTP_QUERY_CONTENT_ENCODING, hdr, &hsz, NULL);
        DWORD e_ce = GetLastError();
        hsz = sizeof hdr;
        BOOL ok_cl = HttpQueryInfoW(ir, HTTP_QUERY_CONTENT_LENGTH, hdr, &hsz, NULL);
        DWORD e_cl = GetLastError();
        WCHAR cust[64] = L"Content-Encoding";
        DWORD csz = sizeof cust;
        BOOL ok_cce = HttpQueryInfoW(ir, HTTP_QUERY_CUSTOM, cust, &csz, NULL);
        DWORD e_cce = GetLastError();
        if (icases[i].want_stripped) {
            CHECK(!ok_ce && e_ce == ERROR_HTTP_HEADER_NOT_FOUND, "%s CE hidden (%d/%lu)", icases[i].name, ok_ce, (unsigned long)e_ce);
            CHECK(!ok_cl && e_cl == ERROR_HTTP_HEADER_NOT_FOUND, "%s CL hidden (%d/%lu)", icases[i].name, ok_cl, (unsigned long)e_cl);
            CHECK(!ok_cce && e_cce == ERROR_HTTP_HEADER_NOT_FOUND, "%s CUSTOM CE hidden (%d/%lu)", icases[i].name, ok_cce, (unsigned long)e_cce);
        } else {
            CHECK(ok_ce && ok_cl && ok_cce, "%s CE/CL/CUSTOM preserved (%d/%d/%d)", icases[i].name, ok_ce, ok_cl, ok_cce);
        }

        CHECK(HttpQueryInfoW(ir, HTTP_QUERY_RAW_HEADERS_CRLF, raw, &rsz, NULL), "%s RAW_CRLF", icases[i].name);
        int raw_ce = wcs_contains_ci(raw, rsz / sizeof(WCHAR), "content-encoding:");
        int raw_cl = wcs_contains_ci(raw, rsz / sizeof(WCHAR), "content-length:");
        CHECK(raw_ce == !icases[i].want_stripped && raw_cl == !icases[i].want_stripped,
              "%s RAW_CRLF ce=%d cl=%d want %d", icases[i].name, raw_ce, raw_cl, !icases[i].want_stripped);
        CHECK(wcs_contains_ci(raw, rsz / sizeof(WCHAR), "x-keep: yes"), "%s RAW_CRLF kept X-Keep", icases[i].name);

        rsz = sizeof raw;
        CHECK(HttpQueryInfoW(ir, HTTP_QUERY_RAW_HEADERS, raw, &rsz, NULL), "%s RAW_NUL", icases[i].name);
        int nul_ce = wcs_contains_ci(raw, rsz / sizeof(WCHAR), "content-encoding:");
        int nul_cl = wcs_contains_ci(raw, rsz / sizeof(WCHAR), "content-length:");
        CHECK(nul_ce == !icases[i].want_stripped && nul_cl == !icases[i].want_stripped,
              "%s RAW_NUL ce=%d cl=%d want %d", icases[i].name, nul_ce, nul_cl, !icases[i].want_stripped);

        char body[128] = "";
        DWORD total = 0, got = 0;
        while (InternetReadFile(ir, body + total, sizeof body - 1 - total, &got) && got) total += got;
        body[total] = 0;
        CHECK((int)total == icases[i].want_len, "%s len=%lu want %d", icases[i].name, (unsigned long)total, icases[i].want_len);
        if (icases[i].want_decoded)
            CHECK(strcmp(body, "hello-sweep119") == 0, "%s body='%s'", icases[i].name, body);

        InternetCloseHandle(ir);
        InternetCloseHandle(ic);
        InternetCloseHandle(is);
    }

    closesocket(g_srv);
    WSACleanup();
}

int main(void)
{
    test_s119_open10_mfsession();
    test_s119_open5_rtwq_mta();
    test_s119_open11_richedit_classes();
    test_s119_open3_http_decomp();

    if (fails) {
        printf("TEST_S119_WAVE3_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_S119_WAVE3_1440 OK\n");
    return 0;
}
