/*
 * BITS (Background Intelligent Transfer Service) jobs against a web server inside this program. Expectations are Microsoft's
 * documentation of the methods named. Bugs, all in src/qmgr.cpp:
 *   download     a job with http URLs always ended in BG_JOB_STATE_ERROR; nothing was downloaded, no error told, no callback
 *   full         (run on a "full disk", TITANIA_IO_URING=wfail) the job says so and leaves no file
 *   ranges       AddFileWithRanges ignored the ranges and fetched the whole file, with success
 *   cmdline      the program of SetNotifyCmdLine was never started
 *   limits       SetProxySettings, SetMinimumRetryDelay, SetNoProgressTimeout, SetMaximumDownloadTime were only given back
 *   credentials  SetCredentials took anything and used nothing
 * and in the first version of the repair: a callback that ended its thread stopped the job for ever; a job in BG_JOB_STATE_ERROR
 * was BG_JOB_STATE_TRANSFERRED after a Complete that failed (download); a server that never asked got the password, when it led
 * to another one that did (credentials)
 */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <windows.h>
#include <bits.h>
#include <bits1_5.h>
#include <bits2_0.h>
#include <bits3_0.h>
#include <bits5_0.h>
#include <bitsmsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef BG_E_MAXDOWNLOAD_TIMEOUT
#define BG_E_MAXDOWNLOAD_TIMEOUT 0x80200054
#endif
static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); InterlockedIncrement(&fails); } } while (0)

/* ---- server: a thread and one request per connection; what a path does is in answer() ---- */
#define SIZE 300000
static char data[2][SIZE];                  /* the file /f, and its second version */
static USHORT port, port2;                  /* the same server under two ports: two origins */
static volatile LONG asked_cut, asked_flaky, asked_auth, leaked, hop_auth, auth_first, proxied, ranged_from = -1;
static const struct { const char *text, *header; } in_address[] = { { "x:y", "Basic eDp5" }, { "x", "Basic eDo=" }, { ":y", "Basic Onk=" } };
static char looked[64];   /* what the server at such an address got */
static HANDLE slow_waits, slow_go;

static void put(SOCKET s, const char *p, int n) { for (int k; n > 0 && (k = send(s, p, n, 0)) > 0; n -= k) p += k; }
static void reply(SOCKET s, const char *status, const char *headers, const char *body, int announced, int sent)
{
    char h[1024];
    int n = sprintf(h, "HTTP/1.1 %s\r\nConnection: close\r\n%s", status, headers);
    if (announced >= 0) n += sprintf(h + n, "Content-Length: %d\r\n", announced);
    n += sprintf(h + n, "\r\n");
    put(s, h, n); put(s, body, sent);
}
/* the file with ranges, as version v (0 or 1) of it */
static void serve_file(SOCKET s, const char *req, int v)
{
    char h[256], want[32];
    unsigned long long a = 0, b = SIZE - 1;
    const char *r = strstr(req, "\r\nRange: bytes="), *c = strstr(req, "\r\nIf-Range: ");
    sprintf(want, "\"v%d\"", v);
    sprintf(h, "ETag: %s\r\nLast-Modified: Wed, 0%d Jan 2025 00:00:00 GMT\r\nAccept-Ranges: bytes\r\n", want, v + 1);
    if (r && (!c || !strncmp(c + 12, want, strlen(want)))) {
        int k = sscanf(r + 15, "%llu-%llu", &a, &b);
        if (k < 2 || b > SIZE - 1) b = SIZE - 1;
        if (a >= SIZE) { reply(s, "416 Range Not Satisfiable", h, "", 0, 0); return; }
        InterlockedExchange(&ranged_from, (LONG)a);
        sprintf(h + strlen(h), "Content-Range: bytes %llu-%llu/%d\r\n", a, b, SIZE);
        reply(s, "206 Partial Content", h, data[v] + a, (int)(b - a + 1), (int)(b - a + 1));
    } else reply(s, "200 OK", h, data[v], SIZE, SIZE);
}
static void answer(SOCKET s, const char *req)
{
    char h[256];
    const char *path = strchr(req, ' ') + 1, *auth = strstr(req, "\r\nAuthorization: "), *pauth = strstr(req, "\r\nProxy-Authorization: ");
    if (!strncmp(path, "http://", 7)) {     /* for a proxy */
        InterlockedIncrement(&proxied);
        path = strchr(path + 7, '/');
        if (!strncmp(path, "/pauth ", 7) && (!pauth || strncmp(pauth + 23, "Basic cDpx\r\n", 12)))   /* p:q */
            { reply(s, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"x\"\r\n", "", 0, 0); return; }
        serve_file(s, req, 0);
        return;
    }
    if (!strncmp(path, "/f ", 3)) serve_file(s, req, 0);
    else if (!strncmp(path, "/new ", 5)) serve_file(s, req, 1);
    else if (!strncmp(path, "/norange ", 9)) reply(s, "200 OK", "", data[0], SIZE, SIZE);
    else if (!strncmp(path, "/empty ", 7)) reply(s, "200 OK", "", "", 0, 0);
    else if (!strncmp(path, "/nolength ", 10)) reply(s, "200 OK", "", data[0], -1, 1000);
    else if (!strncmp(path, "/missing ", 9)) reply(s, "404 Not Found", "", "none", 4, 4);
    else if (!strncmp(path, "/broken ", 8)) reply(s, "500 Internal Server Error", "", "none", 4, 4);
    else if (!strncmp(path, "/flaky ", 7)) {
        if (InterlockedIncrement(&asked_flaky) == 1) reply(s, "503 Service Unavailable", "", "", 0, 0); else serve_file(s, req, 0);
    } else if (!strncmp(path, "/cut", 4)) { /* ends in the middle once; then /cut goes on with the same file, /cutnew has a new one */
        if (InterlockedIncrement(&asked_cut) == 1) reply(s, "200 OK", "ETag: \"v0\"\r\nLast-Modified: Wed, 01 Jan 2025 00:00:00 GMT\r\n", data[0], SIZE, SIZE / 2);
        else serve_file(s, req, !strncmp(path, "/cutnew ", 8));
    } else if (!strncmp(path, "/slow ", 6)) {
        reply(s, "200 OK", "ETag: \"v0\"\r\nLast-Modified: Wed, 01 Jan 2025 00:00:00 GMT\r\n", data[0], SIZE, 100000);
        SetEvent(slow_waits);
        WaitForSingleObject(slow_go, 10000);
        put(s, data[0] + 100000, SIZE - 100000);
    } else if (!strncmp(path, "/auth ", 6)) {   /* u:p */
        if (InterlockedIncrement(&asked_auth) == 1 && auth) auth_first = 1;
        if (auth && !strncmp(auth + 17, "Basic dTpw\r\n", 12)) serve_file(s, req, 0);
        else reply(s, "401 Unauthorized", "WWW-Authenticate: Basic realm=\"x\"\r\n", "", 0, 0);
    } else if (!strncmp(path, "/authhop ", 9)) {
        if (!auth) { reply(s, "401 Unauthorized", "WWW-Authenticate: Basic realm=\"x\"\r\n", "", 0, 0); return; }
        sprintf(h, "Location: http://localhost:%d/leak\r\n", port2);
        reply(s, "302 Found", h, "", 0, 0);
    } else if (!strncmp(path, "/askhop ", 8)) {   /* leads, without asking, to a server that asks */
        if (auth) hop_auth = 1;
        sprintf(h, "Location: http://127.0.0.1:%d/auth\r\n", port2);
        reply(s, "302 Found", h, "", 0, 0);
    } else if (!strncmp(path, "/lead", 5)) {     /* asks, then leads to an address with a name and password of its own */
        if (!auth) { reply(s, "401 Unauthorized", "WWW-Authenticate: Basic realm=\"x\"\r\n", "", 0, 0); return; }
        sprintf(h, "Location: http://%s@127.0.0.1:%d/look\r\n", in_address[path[5] - '0'].text, port2);
        reply(s, "302 Found", h, "", 0, 0);
    } else if (!strncmp(path, "/look ", 6)) {
        sprintf(looked, "%.*s", auth ? (int)min(strcspn(auth + 17, "\r\n"), sizeof looked - 1) : 0, auth ? auth + 17 : "");
        serve_file(s, req, 0);
    } else if (!strncmp(path, "/leak ", 6)) { if (auth) leaked = 1; serve_file(s, req, 0); }
    else reply(s, "400 Bad Request", "", "", 0, 0);
}
static DWORD WINAPI connection(void *p)
{
    SOCKET s = (SOCKET)(UINT_PTR)p;
    char req[8192];
    int have = 0, r;
    while (have < (int)sizeof req - 1 && (r = recv(s, req + have, sizeof req - 1 - have, 0)) > 0) {
        have += r; req[have] = 0;
        if (strstr(req, "\r\n\r\n")) { answer(s, req); break; }
    }
    shutdown(s, SD_SEND);
    while (recv(s, req, sizeof req, 0) > 0) { }
    closesocket(s);
    return 0;
}
static DWORD WINAPI server(void *p)
{
    for (SOCKET s; (s = accept((SOCKET)(UINT_PTR)p, NULL, NULL)) != INVALID_SOCKET;)
        CloseHandle(CreateThread(NULL, 0, connection, (void *)(UINT_PTR)s, 0, NULL));
    return 0;
}
static USHORT listen_on(void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int n = sizeof a;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 16) && !getsockname(l, (struct sockaddr *)&a, &n), "listen %d", WSAGetLastError());
    CloseHandle(CreateThread(NULL, 0, server, (void *)(UINT_PTR)l, 0, NULL));
    return ntohs(a.sin_port);
}

/* ---- jobs ---- */
static IBackgroundCopyManager *mgr;
static WCHAR dir[MAX_PATH], dst[MAX_PATH];  /* an empty directory; the file most cases load */

static const WCHAR *url(const char *path)
{
    static WCHAR w[256];
    swprintf(w, 256, L"http://127.0.0.1:%d%hs", port, path);
    return w;
}
static IBackgroundCopyJob3 *new_job(void)
{
    GUID id;
    IBackgroundCopyJob *j = NULL;
    IBackgroundCopyJob3 *j3 = NULL;
    CHECK(IBackgroundCopyManager_CreateJob(mgr, L"test", BG_JOB_TYPE_DOWNLOAD, &id, &j) == S_OK, "CreateJob");
    IBackgroundCopyJob_QueryInterface(j, &IID_IBackgroundCopyJob3, (void **)&j3);
    IBackgroundCopyJob_Release(j);
    return j3;
}
static IBackgroundCopyJob3 *file_job(const char *path)
{
    IBackgroundCopyJob3 *j = new_job();
    HRESULT hr = IBackgroundCopyJob3_AddFile(j, url(path), dst);
    CHECK(hr == S_OK, "AddFile %s: %#lx", path, hr);
    return j;
}
static BG_JOB_STATE state_of(IBackgroundCopyJob3 *j) { BG_JOB_STATE st = 99; IBackgroundCopyJob3_GetState(j, &st); return st; }
#define wait_for(j, st) wait_for_(__LINE__, j, st)
static BOOL wait_for_(int line, IBackgroundCopyJob3 *j, BG_JOB_STATE want)
{
    BG_JOB_STATE st = 99;
    for (int i = 0; i < 300 && (st = state_of(j)) != want; i++) {
        if (st == BG_JOB_STATE_ERROR || st == BG_JOB_STATE_TRANSFERRED) break;
        Sleep(10);
    }
    CHECK(st == want, "(line %d) state %d, not %d", line, st, want);
    return st == want;
}
static HRESULT error_of(IBackgroundCopyJob3 *j, BG_ERROR_CONTEXT *ctx)
{
    IBackgroundCopyError *e = NULL;
    HRESULT code = 0, hr = IBackgroundCopyJob3_GetError(j, &e);
    *ctx = 0;
    if (hr != S_OK) return hr;
    CHECK(IBackgroundCopyError_GetError(e, ctx, &code) == S_OK, "GetError");
    IBackgroundCopyError_Release(e);
    return code;
}
static int files_in_dir(void)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    int n = 0;
    swprintf(pat, MAX_PATH, L"%ls\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) { do n += !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY); while (FindNextFileW(h, &fd)); FindClose(h); }
    return n;
}
static BOOL holds(const WCHAR *name, const char *want, DWORD len)
{
    char *buf = malloc(SIZE + 1);
    DWORD n = 0, attr = GetFileAttributesW(name);
    HANDLE h = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && ReadFile(h, buf, SIZE + 1, &n, NULL) && n == len && !memcmp(buf, want, len) && !(attr & FILE_ATTRIBUTE_HIDDEN);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (!ok) fprintf(stderr, "%ls: %lu bytes, attributes %#lx\n", name, n, attr);
    free(buf);
    return ok;
}
/* Complete, the file is there with data[v], and nothing else */
#define complete(j, v) complete_(__LINE__, j, v)
static void complete_(int line, IBackgroundCopyJob3 *j, int v)
{
    CHECK(GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES, "(line %d) the file is there before Complete", line);
    HRESULT hr = IBackgroundCopyJob3_Complete(j);
    CHECK(hr == S_OK, "(line %d) Complete %#lx", line, hr);
    CHECK(holds(dst, data[v], SIZE), "(line %d) contents", line);
    CHECK(files_in_dir() == 1, "(line %d) %d files", line, files_in_dir());
    CHECK(state_of(j) == BG_JOB_STATE_ACKNOWLEDGED, "(line %d) state", line);
    DeleteFileW(dst);
    IBackgroundCopyJob3_Release(j);
}
#define cancel(j) cancel_(__LINE__, j)
static void cancel_(int line, IBackgroundCopyJob3 *j)
{
    HRESULT hr = IBackgroundCopyJob3_Cancel(j);
    CHECK(hr == S_OK && files_in_dir() == 0, "(line %d) Cancel %#lx leaves %d files", line, hr, files_in_dir());
    IBackgroundCopyJob3_Release(j);
}
/* the job fails for good with code, and says so */
#define fails_with(j, code, ctx) fails_with_(__LINE__, j, code, ctx)
static void fails_with_(int line, IBackgroundCopyJob3 *j, HRESULT code, BG_ERROR_CONTEXT ctx)
{
    BG_ERROR_CONTEXT c;
    CHECK(IBackgroundCopyJob3_Resume(j) == S_OK, "(line %d) Resume", line);
    wait_for_(line, j, BG_JOB_STATE_ERROR);
    HRESULT e = error_of(j, &c);
    CHECK(e == code && c == ctx, "(line %d) error %#lx in context %d", line, e, c);
    cancel_(line, j);
}

/* ---- the program's callback ---- */
typedef struct { IBackgroundCopyCallback iface; LONG ref; HRESULT ret; int transferred, error; DWORD tid; HRESULT code; HANDLE called; BOOL complete, end_thread; } Callback;
static HRESULT WINAPI cb_qi(IBackgroundCopyCallback *i, REFIID iid, void **out)
{
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IBackgroundCopyCallback)) { *out = NULL; return E_NOINTERFACE; }
    *out = i;
    IBackgroundCopyCallback_AddRef(i);
    return S_OK;
}
static ULONG WINAPI cb_addref(IBackgroundCopyCallback *i) { return InterlockedIncrement(&((Callback *)i)->ref); }
static ULONG WINAPI cb_release(IBackgroundCopyCallback *i) { return InterlockedDecrement(&((Callback *)i)->ref); }
static HRESULT WINAPI cb_transferred(IBackgroundCopyCallback *i, IBackgroundCopyJob *job)
{
    Callback *c = (Callback *)i;
    BG_JOB_STATE st = 99;
    c->transferred++;
    c->tid = GetCurrentThreadId();
    CHECK(IBackgroundCopyJob_GetState(job, &st) == S_OK && st == BG_JOB_STATE_TRANSFERRED, "state in JobTransferred %d", st);
    if (c->complete) CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "Complete in JobTransferred");
    SetEvent(c->called);
    if (c->end_thread) ExitThread(0);
    return c->ret;
}
static HRESULT WINAPI cb_error(IBackgroundCopyCallback *i, IBackgroundCopyJob *job, IBackgroundCopyError *err)
{
    Callback *c = (Callback *)i;
    BG_ERROR_CONTEXT ctx;
    BG_JOB_STATE st = 99;
    c->error++;
    c->tid = GetCurrentThreadId();
    CHECK(IBackgroundCopyJob_GetState(job, &st) == S_OK && st == BG_JOB_STATE_ERROR, "state in JobError %d", st);
    IBackgroundCopyError_GetError(err, &ctx, &c->code);
    SetEvent(c->called);
    return c->ret;
}
static HRESULT WINAPI cb_modified(IBackgroundCopyCallback *i, IBackgroundCopyJob *job, DWORD r) { (void)i; (void)job; (void)r; return S_OK; }
static IBackgroundCopyCallbackVtbl cb_vtbl = { cb_qi, cb_addref, cb_release, cb_transferred, cb_error, cb_modified };
static Callback callback(void) { return (Callback){ { &cb_vtbl }, 1, .called = CreateEventW(NULL, FALSE, FALSE, NULL) }; }
/* this thread is an STA: the call arrives while it dispatches messages */
static BOOL pump_until(HANDLE h, DWORD ms)
{
    DWORD i = 0;
    return CoWaitForMultipleHandles(0, ms, 1, &h, &i) == S_OK;
}

/* a callback that ends the thread it comes on: the job still takes files and goes on */
static DWORD WINAPI ended_callback(void *p)
{
    static Callback c;      /* (the ended thread keeps its reference) */
    WCHAR second[MAX_PATH];
    HRESULT hr;
    (void)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    c = callback();
    c.end_thread = TRUE;
    swprintf(second, MAX_PATH, L"%ls\\second", dir);
    IBackgroundCopyJob3 *j = file_job("/f");
    IBackgroundCopyJob3_SetNotifyInterface(j, (IUnknown *)&c.iface);
    IBackgroundCopyJob3_Resume(j);
    CHECK(WaitForSingleObject(c.called, 3000) == WAIT_OBJECT_0, "JobTransferred");
    hr = IBackgroundCopyJob3_AddFile(j, url("/f"), second);
    CHECK(hr == S_OK, "AddFile to a finished job %#lx", hr);
    hr = IBackgroundCopyJob3_Resume(j);
    CHECK(hr == S_OK, "Resume of it %#lx", hr);
    CHECK(WaitForSingleObject(c.called, 3000) == WAIT_OBJECT_0 && c.transferred == 2, "JobTransferred the second time, state %d", state_of(j));
    hr = IBackgroundCopyJob3_Complete(j);
    CHECK(hr == S_OK && holds(dst, data[0], SIZE) && holds(second, data[0], SIZE), "Complete %#lx", hr);
    DeleteFileW(dst);
    DeleteFileW(second);
    IBackgroundCopyJob3_Release(j);
    CoUninitialize();
    return 0;
}

static void test_download(void)
{
    BG_JOB_PROGRESS pr;
    BG_ERROR_CONTEXT ctx;
    WCHAR second[MAX_PATH];
    HRESULT hr;
    IBackgroundCopyJob3 *j = file_job("/f");
    CHECK(IBackgroundCopyJob3_Resume(j) == S_OK, "Resume");
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(IBackgroundCopyJob3_GetProgress(j, &pr) == S_OK && pr.BytesTotal == SIZE && pr.BytesTransferred == SIZE && pr.FilesTransferred == 1, "progress");
    CHECK(IBackgroundCopyJob3_Resume(j) == S_OK && state_of(j) == BG_JOB_STATE_TRANSFERRED, "Resume of a finished job");
    complete(j, 0);

    j = file_job("/f");     /* loaded, then cancelled */
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    cancel(j);

    j = file_job("/empty");
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(IBackgroundCopyJob3_Complete(j) == S_OK && holds(dst, "", 0), "an empty file");
    DeleteFileW(dst);
    IBackgroundCopyJob3_Release(j);

    fails_with(file_job("/missing"), BG_E_HTTP_ERROR_404, BG_ERROR_CONTEXT_REMOTE_FILE);
    fails_with(file_job("/nolength"), BG_E_MISSING_FILE_SIZE, BG_ERROR_CONTEXT_REMOTE_FILE);
    j = new_job();
    swprintf(second, MAX_PATH, L"%ls\\none\\f", dir);
    IBackgroundCopyJob3_AddFile(j, url("/f"), second);
    fails_with(j, HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND), BG_ERROR_CONTEXT_LOCAL_FILE);

    /* one of two files: BG_S_PARTIAL_COMPLETE, the good one is kept */
    j = file_job("/f");
    swprintf(second, MAX_PATH, L"%ls\\second", dir);
    IBackgroundCopyJob3_AddFile(j, url("/missing"), second);
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_ERROR);
    hr = IBackgroundCopyJob3_Complete(j);
    CHECK(hr == BG_S_PARTIAL_COMPLETE && holds(dst, data[0], SIZE) && files_in_dir() == 1, "partial Complete %#lx, %d files", hr, files_in_dir());
    DeleteFileW(dst);
    IBackgroundCopyJob3_Release(j);

    /* the target is open: Complete fails, the job stays as it was, and a later Complete works */
    for (int bad = 0; bad < 2; bad++) {
        BG_JOB_STATE st = bad ? BG_JOB_STATE_ERROR : BG_JOB_STATE_TRANSFERRED;
        j = file_job("/f");
        if (bad) IBackgroundCopyJob3_AddFile(j, url("/missing"), second);
        IBackgroundCopyJob3_Resume(j);
        wait_for(j, st);
        HANDLE open = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        hr = IBackgroundCopyJob3_Complete(j);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) && state_of(j) == st, "Complete with an open target %#lx, state %d, not %d", hr, state_of(j), st);
        CloseHandle(open);
        hr = IBackgroundCopyJob3_Complete(j);
        CHECK(hr == (bad ? BG_S_PARTIAL_COMPLETE : S_OK) && holds(dst, data[0], SIZE) && files_in_dir() == 1, "Complete again %#lx", hr);
        DeleteFileW(dst);
        IBackgroundCopyJob3_Release(j);
    }

    /* a server error and a lost connection pass: BG_JOB_STATE_TRANSIENT_ERROR; Resume tries again at once */
    j = file_job("/broken");
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSIENT_ERROR);
    hr = error_of(j, &ctx);
    CHECK(hr == BG_E_HTTP_ERROR_500 && ctx == BG_ERROR_CONTEXT_REMOTE_FILE, "500: %#lx", hr);
    cancel(j);
    for (int v = 0; v < 2; v++) {   /* goes on in the middle when it is the same file, begins again when it is another one */
        ULONG n = 0;
        asked_cut = 0; ranged_from = -1;
        j = file_job(v ? "/cutnew" : "/cut");
        IBackgroundCopyJob3_Resume(j);
        wait_for(j, BG_JOB_STATE_TRANSIENT_ERROR);
        hr = error_of(j, &ctx);
        CHECK(hr == HRESULT_FROM_WIN32(12030), "a lost connection: %#lx", hr);
        CHECK(IBackgroundCopyJob3_GetErrorCount(j, &n) == S_OK && n == 1, "GetErrorCount %lu", n);
        IBackgroundCopyJob3_Resume(j);
        wait_for(j, BG_JOB_STATE_TRANSFERRED);
        CHECK(ranged_from == (v ? -1 : SIZE / 2), "version %d went on at %ld", v, ranged_from);
        complete(j, v);
    }

    /* Suspend in the middle, and Resume; Cancel in the middle */
    j = file_job("/slow");
    IBackgroundCopyJob3_Resume(j);
    CHECK(WaitForSingleObject(slow_waits, 3000) == WAIT_OBJECT_0, "/slow");
    wait_for(j, BG_JOB_STATE_TRANSFERRING);
    CHECK(IBackgroundCopyJob3_Suspend(j) == S_OK && state_of(j) == BG_JOB_STATE_SUSPENDED, "Suspend");
    SetEvent(slow_go);
    IBackgroundCopyJob3_Resume(j);
    CHECK(WaitForSingleObject(slow_waits, 3000) == WAIT_OBJECT_0, "/slow again");
    SetEvent(slow_go);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    complete(j, 0);
    j = file_job("/slow");
    IBackgroundCopyJob3_Resume(j);
    CHECK(WaitForSingleObject(slow_waits, 3000) == WAIT_OBJECT_0, "/slow third");
    cancel(j);
    SetEvent(slow_go);

    /* the callback comes once, on the thread that set it, without a lock of the job */
    Callback c = callback();
    c.complete = TRUE;
    j = file_job("/f");
    CHECK(IBackgroundCopyJob3_SetNotifyInterface(j, (IUnknown *)&c.iface) == S_OK, "SetNotifyInterface");
    IBackgroundCopyJob3_Resume(j);
    CHECK(pump_until(c.called, 3000) && c.transferred == 1 && !c.error && c.tid == GetCurrentThreadId(), "JobTransferred %d", c.transferred);
    CHECK(holds(dst, data[0], SIZE), "Complete in the callback");
    DeleteFileW(dst);
    IBackgroundCopyJob3_Release(j);
    c.complete = FALSE;
    j = file_job("/missing");
    IBackgroundCopyJob3_SetNotifyInterface(j, (IUnknown *)&c.iface);
    IBackgroundCopyJob3_Resume(j);
    CHECK(pump_until(c.called, 3000) && c.transferred == 1 && c.error == 1 && c.code == BG_E_HTTP_ERROR_404, "JobError %d %#lx", c.error, c.code);
    cancel(j);
    j = file_job("/f");
    IBackgroundCopyJob3_SetNotifyInterface(j, (IUnknown *)&c.iface);
    IBackgroundCopyJob3_SetNotifyFlags(j, BG_NOTIFY_JOB_ERROR);
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(!pump_until(c.called, 100) && c.transferred == 1, "JobTransferred was not asked for");
    cancel(j);

    /* a local file: the same order; the callback does not come inside Resume */
    WCHAR src[MAX_PATH], file_url[MAX_PATH + 8];
    DWORD n = 0;
    swprintf(src, MAX_PATH, L"%ls.src", dir);
    HANDLE h = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(h, data[0], SIZE, &n, NULL) && n == SIZE, "source");
    CloseHandle(h);
    swprintf(file_url, MAX_PATH + 8, L"file://%ls", src);
    for (int i = 0; i < 2; i++) {
        c.transferred = 0;
        j = new_job();
        CHECK(IBackgroundCopyJob3_AddFile(j, file_url, dst) == S_OK, "AddFile file://");
        IBackgroundCopyJob3_SetNotifyInterface(j, (IUnknown *)&c.iface);
        IBackgroundCopyJob3_Resume(j);
        CHECK(!c.transferred, "JobTransferred inside Resume");
        CHECK(pump_until(c.called, 3000) && c.transferred == 1, "JobTransferred of a local file %d", c.transferred);
        if (i) cancel(j); else complete(j, 0);
    }
    DeleteFileW(src);
    CHECK(c.ref == 1, "%ld references left", c.ref);

    HANDLE mta = CreateThread(NULL, 0, ended_callback, NULL, 0, NULL);
    CHECK(pump_until(mta, 8000), "the thread of ended_callback");
    CloseHandle(mta);

    /* the program may end in the middle of a download */
    j = file_job("/slow");
    IBackgroundCopyJob3_Resume(j);
    CHECK(WaitForSingleObject(slow_waits, 3000) == WAIT_OBJECT_0, "/slow last");
}

static void test_ranges(void)
{
    IBackgroundCopyJob3 *j = new_job();
    BG_FILE_RANGE r[3] = { { 1000, 100 }, { 299900, BG_LENGTH_TO_EOF }, { 500, 7 } };
    char want[207];
    WCHAR src[MAX_PATH], file_url[MAX_PATH + 8];
    BG_JOB_PROGRESS pr;
    HRESULT hr;
    memcpy(want, data[0] + 1000, 100); memcpy(want + 100, data[0] + 299900, 100); memcpy(want + 200, data[0] + 500, 7);

    /* a local file has no ranges since BITS 3.0; it was copied whole, with success */
    swprintf(src, MAX_PATH, L"%ls\\src", dir);
    CloseHandle(CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    swprintf(file_url, MAX_PATH + 8, L"file://%ls", src);
    hr = IBackgroundCopyJob3_AddFileWithRanges(j, file_url, dst, 1, r);
    CHECK(hr == E_INVALIDARG, "ranges of a local file %#lx", hr);
    DeleteFileW(src);

    static const struct { BG_FILE_RANGE r[2]; DWORD n; HRESULT hr; } bad[] = {
        { { { 0, 0 } }, 0, E_INVALIDARG }, { { { 5, 0 } }, 1, BG_E_INVALID_RANGE }, { { { BG_LENGTH_TO_EOF, 1 } }, 1, BG_E_INVALID_RANGE },
        { { { BG_LENGTH_TO_EOF - 5, 10 } }, 1, BG_E_INVALID_RANGE }, { { { 10, 5 }, { 0, 11 } }, 2, BG_E_OVERLAPPING_RANGES },
        { { { 10, 5 }, { 10, 5 } }, 2, BG_E_OVERLAPPING_RANGES }, { { { 0, BG_LENGTH_TO_EOF }, { 10, 5 } }, 2, BG_E_OVERLAPPING_RANGES } };
    for (int i = 0; i < (int)ARRAYSIZE(bad); i++) {
        hr = IBackgroundCopyJob3_AddFileWithRanges(j, url("/f"), dst, bad[i].n, (BG_FILE_RANGE *)bad[i].r);
        CHECK(hr == bad[i].hr, "bad ranges %d: %#lx", i, hr);
    }

    hr = IBackgroundCopyJob3_AddFileWithRanges(j, url("/f"), dst, 3, r);
    CHECK(hr == S_OK, "AddFileWithRanges %#lx", hr);
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    IBackgroundCopyJob3_GetProgress(j, &pr);
    CHECK(pr.BytesTotal == 207 && pr.BytesTransferred == 207, "progress %llu", pr.BytesTotal);
    CHECK(IBackgroundCopyJob3_Complete(j) == S_OK && holds(dst, want, 207), "the ranges one after the other");
    DeleteFileW(dst);
    IBackgroundCopyJob3_Release(j);

    j = new_job();
    IBackgroundCopyJob3_AddFileWithRanges(j, url("/norange"), dst, 3, r);
    fails_with(j, BG_E_INSUFFICIENT_RANGE_SUPPORT, BG_ERROR_CONTEXT_REMOTE_FILE);
    BG_FILE_RANGE out[2] = { { SIZE - 5, 10 }, { SIZE, 1 } };
    for (int i = 0; i < 2; i++) {
        j = new_job();
        IBackgroundCopyJob3_AddFileWithRanges(j, url("/f"), dst, 1, out + i);
        fails_with(j, BG_E_INVALID_RANGE, BG_ERROR_CONTEXT_REMOTE_FILE);
    }
}

static void test_cmdline(void)
{
    WCHAR self[MAX_PATH], line[600], sem_name[2][64];
    HANDLE sem[2];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    for (int i = 0; i < 2; i++) {
        swprintf(sem_name[i], 64, L"bits1440_%lu_%d", GetCurrentProcessId(), i);
        sem[i] = CreateSemaphoreW(NULL, 0, 100, sem_name[i]);
    }
    IBackgroundCopyJob3 *j = file_job("/f");
    WCHAR big[300];
    for (int i = 0; i < 299; i++) big[i] = 'x';
    big[299] = 0;
    CHECK(IBackgroundCopyJob3_SetNotifyCmdLine(j, NULL, L"x") == E_INVALIDARG, "parameters without a program");
    CHECK(IBackgroundCopyJob3_SetNotifyCmdLine(j, big, NULL) == BG_E_STRING_TOO_LONG, "a long program name");
    /* 0: transferred, 1: error, 2: error not asked for, 3: disabled, 4: the interface failed, 5: the interface worked */
    static const struct { const char *path; ULONG flags; HRESULT cb; BOOL runs; } row[] = {
        { "/f", 3, 1, TRUE }, { "/missing", 3, 1, TRUE }, { "/missing", 1, 1, FALSE }, { "/f", 7, 1, FALSE }, { "/f", 3, E_FAIL, TRUE }, { "/f", 3, S_OK, FALSE } };
    IBackgroundCopyJob3_Cancel(j);
    IBackgroundCopyJob3_Release(j);
    for (int i = 0; i < (int)ARRAYSIZE(row); i++) {
        BOOL bad = !strcmp(row[i].path, "/missing");
        Callback c = callback();
        c.ret = row[i].cb;
        j = file_job(row[i].path);
        swprintf(line, 600, L"\"%ls\" child %ls \"two words\"", self, sem_name[bad]);
        HRESULT hr = IBackgroundCopyJob3_SetNotifyCmdLine(j, self, line);
        CHECK(hr == S_OK, "SetNotifyCmdLine %#lx", hr);
        IBackgroundCopyJob3_SetNotifyFlags(j, row[i].flags);
        if (row[i].cb != 1) IBackgroundCopyJob3_SetNotifyInterface(j, (IUnknown *)&c.iface);
        IBackgroundCopyJob3_Resume(j);
        wait_for(j, bad ? BG_JOB_STATE_ERROR : BG_JOB_STATE_TRANSFERRED);
        if (row[i].cb != 1) CHECK(pump_until(c.called, 3000), "row %d: the interface", i);
        if (row[i].runs) CHECK(WaitForSingleObject(sem[bad], 5000) == WAIT_OBJECT_0, "row %d: the program was not started", i);
        cancel(j);
    }
    CHECK(WaitForSingleObject(sem[0], 300) == WAIT_TIMEOUT && WaitForSingleObject(sem[1], 0) == WAIT_TIMEOUT, "started once too often");
}

static void test_limits(void)
{
    WCHAR proxy[64];
    BG_ERROR_CONTEXT ctx;
    ULONG n = 0;
    HRESULT hr;
    IBackgroundCopyJob3 *j = new_job();
    swprintf(proxy, 64, L"http=http://127.0.0.1:%d", port);
    CHECK(IBackgroundCopyJob3_SetProxySettings(j, BG_JOB_PROXY_USAGE_OVERRIDE, NULL, NULL) == E_INVALIDARG, "no proxy list");
    CHECK(IBackgroundCopyJob3_SetProxySettings(j, BG_JOB_PROXY_USAGE_NO_PROXY, proxy, NULL) == E_INVALIDARG, "a list for no proxy");
    CHECK(IBackgroundCopyJob3_SetProxySettings(j, 9, NULL, NULL) == E_NOTIMPL, "unknown usage");
    /* the server has no such name: only the proxy can answer */
    IBackgroundCopyJob3_AddFile(j, L"http://bits.invalid/f", dst);
    hr = IBackgroundCopyJob3_SetProxySettings(j, BG_JOB_PROXY_USAGE_OVERRIDE, proxy, L"127.0.0.1");
    CHECK(hr == S_OK, "SetProxySettings %#lx", hr);
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(proxied == 1, "%ld requests through the proxy", proxied);
    complete(j, 0);
    j = file_job("/f");     /* on the bypass list */
    IBackgroundCopyJob3_SetProxySettings(j, BG_JOB_PROXY_USAGE_OVERRIDE, proxy, L"127.0.0.1");
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(proxied == 1, "the bypass list");
    cancel(j);

    /* a "second" is 20 ms here (TITANIA_TEST_BITS_SECOND_MS). The least retry delay is 5; no retry at 0, or when the delay is longer */
    j = file_job("/flaky");
    IBackgroundCopyJob3_SetMinimumRetryDelay(j, 1);
    CHECK(IBackgroundCopyJob3_GetMinimumRetryDelay(j, &n) == S_OK && n == 5, "GetMinimumRetryDelay %lu", n);
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(asked_flaky == 2 && IBackgroundCopyJob3_GetErrorCount(j, &n) == S_OK && n == 1, "asked %ld times, %lu errors", asked_flaky, n);
    complete(j, 0);
    j = file_job("/broken");
    IBackgroundCopyJob3_SetNoProgressTimeout(j, 0);
    fails_with(j, BG_E_HTTP_ERROR_500, BG_ERROR_CONTEXT_REMOTE_FILE);
    j = file_job("/broken");
    IBackgroundCopyJob3_SetMinimumRetryDelay(j, 5);
    IBackgroundCopyJob3_SetNoProgressTimeout(j, 40);
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_ERROR);
    IBackgroundCopyJob3_GetErrorCount(j, &n);
    CHECK(n >= 3 && n <= 9, "%lu tries in 40 seconds, 5 apart", n);
    hr = error_of(j, &ctx);
    CHECK(hr == BG_E_HTTP_ERROR_500, "after the last try %#lx", hr);
    cancel(j);

    IBackgroundCopyJob4 *j4 = NULL;
    j = file_job("/slow");
    IBackgroundCopyJob3_QueryInterface(j, &IID_IBackgroundCopyJob4, (void **)&j4);
    CHECK(IBackgroundCopyJob4_SetMaximumDownloadTime(j4, 10) == S_OK, "SetMaximumDownloadTime");
    IBackgroundCopyJob4_Release(j4);
    fails_with(j, BG_E_MAXDOWNLOAD_TIMEOUT, BG_ERROR_CONTEXT_REMOTE_FILE);
    SetEvent(slow_go);
}

static HRESULT set_creds(IBackgroundCopyJob3 *j, int target, int scheme, const WCHAR *user, const WCHAR *pass)
{
    BG_AUTH_CREDENTIALS c = { target, scheme, { { (WCHAR *)user, (WCHAR *)pass } } };
    return IBackgroundCopyJob3_SetCredentials(j, &c);
}
static void test_credentials(void)
{
    WCHAR proxy[64], big[302];
    IBackgroundCopyJob3 *j = file_job("/auth");
    for (int i = 0; i < 301; i++) big[i] = 'x';
    big[301] = 0;
    CHECK(set_creds(j, 3, 1, L"u", L"p") == BG_E_INVALID_AUTH_TARGET, "target 3");
    CHECK(set_creds(j, 1, 6, L"u", L"p") == BG_E_INVALID_AUTH_SCHEME, "scheme 6");
    CHECK(set_creds(j, 1, 1, NULL, NULL) == E_INVALIDARG, "Basic without a name");
    CHECK(set_creds(j, 1, 1, big, L"p") == BG_E_USERNAME_TOO_LARGE, "a long name");
    CHECK(IBackgroundCopyJob3_RemoveCredentials(j, 1, 1) == S_FALSE, "nothing to remove");
    CHECK(set_creds(j, 1, 1, L"u", L"wrong") == S_OK && set_creds(j, 1, 1, L"u", L"p") == S_OK, "SetCredentials");
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(!auth_first && asked_auth == 2, "asked %ld times, sent before the server asked: %ld", asked_auth, auth_first);
    complete(j, 0);

    fails_with(file_job("/auth"), BG_E_HTTP_ERROR_401, BG_ERROR_CONTEXT_REMOTE_FILE);
    j = file_job("/auth");
    set_creds(j, 1, 1, L"u", L"wrong");
    fails_with(j, BG_E_HTTP_ERROR_401, BG_ERROR_CONTEXT_REMOTE_FILE);
    j = file_job("/auth");
    set_creds(j, 1, 1, L"u", L"p");
    CHECK(IBackgroundCopyJob3_RemoveCredentials(j, 1, 1) == S_OK, "RemoveCredentials");
    fails_with(j, BG_E_HTTP_ERROR_401, BG_ERROR_CONTEXT_REMOTE_FILE);
    j = file_job("/auth");
    set_creds(j, 2, 1, L"u", L"p");     /* the proxy's are not for the server */
    fails_with(j, BG_E_HTTP_ERROR_401, BG_ERROR_CONTEXT_REMOTE_FILE);

    j = file_job("/authhop");
    set_creds(j, 1, 1, L"u", L"p");
    IBackgroundCopyJob3_Resume(j);
    wait_for(j, BG_JOB_STATE_TRANSFERRED);
    CHECK(!leaked, "the credentials went to another server");
    complete(j, 0);

    j = file_job("/askhop");
    set_creds(j, 1, 1, L"u", L"p");
    fails_with(j, BG_E_HTTP_ERROR_401, BG_ERROR_CONTEXT_REMOTE_FILE);
    CHECK(!hop_auth, "the credentials went to a server that did not ask");

    /* the job's u:p is not for the server at an address with a name of its own, not one half of it either */
    for (int i = 0; i < 3; i++) {
        char lead[8];
        sprintf(lead, "/lead%d", i);
        strcpy(looked, "not reached");
        j = file_job(lead);
        set_creds(j, 1, 1, L"u", L"p");
        IBackgroundCopyJob3_Resume(j);
        wait_for(j, BG_JOB_STATE_TRANSFERRED);
        printf("%s@: the other server got \"%s\"\n", in_address[i].text, looked);
        CHECK(!looked[0] || !strcmp(looked, in_address[i].header), "%s@: the other server got \"%s\"", in_address[i].text, looked);
        complete(j, 0);
    }

    swprintf(proxy, 64, L"127.0.0.1:%d", port);
    for (int ok = 0; ok < 2; ok++) {
        j = new_job();
        IBackgroundCopyJob3_AddFile(j, L"http://bits.invalid/pauth", dst);
        IBackgroundCopyJob3_SetProxySettings(j, BG_JOB_PROXY_USAGE_OVERRIDE, proxy, NULL);
        set_creds(j, 1, 1, L"u", L"p");
        if (ok) set_creds(j, 2, 1, L"p", L"q");
        if (!ok) { fails_with(j, BG_E_HTTP_ERROR_407, BG_ERROR_CONTEXT_REMOTE_FILE); continue; }
        IBackgroundCopyJob3_Resume(j);
        wait_for(j, BG_JOB_STATE_TRANSFERRED);
        complete(j, 0);
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    WCHAR tmp[MAX_PATH];
    WSADATA wsa;
    if (!strcmp(what, "child")) {   /* the program of SetNotifyCmdLine */
        HANDLE s = argc == 4 && !strcmp(argv[3], "two words") ? OpenSemaphoreA(SEMAPHORE_MODIFY_STATE, FALSE, argv[2]) : NULL;
        return s && ReleaseSemaphore(s, 1, NULL) ? 0 : 1;
    }
    WSAStartup(0x202, &wsa);
    for (int i = 0; i < SIZE; i++) { data[0][i] = (char)(i * 7 + i / 251); data[1][i] = (char)(i * 5 + i / 253 + 1); }
    slow_waits = CreateEventW(NULL, FALSE, FALSE, NULL);
    slow_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    port = listen_on();
    port2 = listen_on();
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsbits1440_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(dst, MAX_PATH, L"%ls\\file", dir);
    CoInitialize(NULL);
    HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER, &IID_IBackgroundCopyManager, (void **)&mgr);
    CHECK(hr == S_OK, "CoCreateInstance %#lx", hr);
    if (hr == S_OK) {
        if (!strcmp(what, "download")) test_download();
        else if (!strcmp(what, "full")) fails_with(file_job("/f"), HRESULT_FROM_WIN32(ERROR_DISK_FULL), BG_ERROR_CONTEXT_LOCAL_FILE);
        else if (!strcmp(what, "ranges")) test_ranges();
        else if (!strcmp(what, "cmdline")) test_cmdline();
        else if (!strcmp(what, "limits")) test_limits();
        else if (!strcmp(what, "credentials")) test_credentials();
        else CHECK(0, "which test?");
        IBackgroundCopyManager_Release(mgr);
    }
    CoUninitialize();
    RemoveDirectoryW(dir);
    if (fails) { printf("TEST_BITS_1440 FAIL (%ld)\n", fails); return 1; }
    printf("TEST_BITS_1440 OK\n");
    return 0;
}
