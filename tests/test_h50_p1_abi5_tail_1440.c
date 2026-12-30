/* Regression test for Hunt 50 P0/P1 tail items across 14 files:
 *  - H50-ABI-05: NtCreateJobObject OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD
 *  - H50-ABI-01: setupapi ReadAsciiOrUnicodeTextFile + SetupOpenInfFileW host-IO on i386/x64
 *  - H48-PRF-07: WSAEventSelect / WSAAsyncSelect / WSAEnumNetworkEvents 0-spill fast-path parity
 *  - H50-UNI-04: dsound BufferConfig, dmusic Segment, p2_web_script_classes (SAXXMLReader,
 *                ScriptControl, MSITStore) partial-read/write IStream + non-DoS truncated lengths
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <ocidl.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef NTSTATUS (WINAPI *pNtCreateJobObject)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (WINAPI *pNtClose)(HANDLE);

typedef struct {
    const WCHAR *TextBuffer;
    DWORD TextBufferSize;
    HANDLE FileHandle;
} TEXTFILE_READ_BUFFER_;

typedef DWORD (WINAPI *pReadAsciiOrUnicodeTextFile)(HANDLE, TEXTFILE_READ_BUFFER_ *);
typedef BOOL (WINAPI *pDestroyTextFileReadBuffer)(TEXTFILE_READ_BUFFER_ *);
typedef PVOID (WINAPI *pSetupOpenInfFileW)(LPCWSTR, LPCWSTR, DWORD, PUINT);
typedef void (WINAPI *pSetupCloseInfFile)(PVOID);

/* ------------------------------------------------------------------ Guest partial IStream */
typedef struct PartialStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    uint8_t *buf;
    size_t len;
    size_t cap;
    size_t pos;
    ULONG max_step;
    int bad_ptr_seen;
    int read_calls;
    int write_calls;
    int seek_calls;
} PartialStream;

static void check_guest_ptr(PartialStream *s, const void *p)
{
#if !defined(__x86_64__)
    if (p && (uintptr_t)p >= 0x80000000u) s->bad_ptr_seen++;
#else
    (void)s; (void)p;
#endif
}

static HRESULT STDMETHODCALLTYPE ps_QI(IStream *iface, REFIID riid, void **ppv)
{
    PartialStream *s = (PartialStream *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&s->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ps_AddRef(IStream *iface)
{
    PartialStream *s = (PartialStream *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG STDMETHODCALLTYPE ps_Release(IStream *iface)
{
    PartialStream *s = (PartialStream *)iface;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT STDMETHODCALLTYPE ps_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    PartialStream *s = (PartialStream *)iface;
    s->read_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbRead);
    if (!pv && cb) return STG_E_INVALIDPOINTER;
    ULONG rem = (s->pos < s->len) ? (ULONG)(s->len - s->pos) : 0;
    ULONG take = cb < rem ? cb : rem;
    if (s->max_step && take > s->max_step) take = s->max_step;
    if (take) {
        memcpy(pv, s->buf + s->pos, take);
        s->pos += take;
    }
    if (pcbRead) *pcbRead = take;
    return (take < cb && rem <= take) ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_Write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialStream *s = (PartialStream *)iface;
    s->write_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbWritten);
    if (!pv && cb) return STG_E_INVALIDPOINTER;
    ULONG take = cb;
    if (s->max_step && take > s->max_step) take = s->max_step;
    if (s->pos + take > s->cap) {
        if (pcbWritten) *pcbWritten = 0;
        return STG_E_MEDIUMFULL;
    }
    if (take) {
        memcpy(s->buf + s->pos, pv, take);
        s->pos += take;
        if (s->pos > s->len) s->len = s->pos;
    }
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_Seek(IStream *iface, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    PartialStream *s = (PartialStream *)iface;
    s->seek_calls++;
    check_guest_ptr(s, plibNewPosition);
    int64_t base = 0;
    if (dwOrigin == STREAM_SEEK_SET) base = 0;
    else if (dwOrigin == STREAM_SEEK_CUR) base = (int64_t)s->pos;
    else if (dwOrigin == STREAM_SEEK_END) base = (int64_t)s->len;
    else return STG_E_INVALIDFUNCTION;
    int64_t np = base + dlibMove.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (size_t)np;
    if (plibNewPosition) plibNewPosition->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_SetSize(IStream *iface, ULARGE_INTEGER sz) { (void)iface; (void)sz; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_CopyTo(IStream *iface, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)iface; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_Commit(IStream *iface, DWORD f) { (void)iface; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_Revert(IStream *iface) { (void)iface; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_LockRegion(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c)
{ (void)iface; (void)a; (void)b; (void)c; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE ps_UnlockRegion(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c)
{ (void)iface; (void)a; (void)b; (void)c; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE ps_Stat(IStream *iface, STATSTG *pstat, DWORD grf)
{
    PartialStream *s = (PartialStream *)iface;
    check_guest_ptr(s, pstat);
    (void)grf;
    if (!pstat) return STG_E_INVALIDPOINTER;
    memset(pstat, 0, sizeof(*pstat));
    pstat->type = STGTY_STREAM;
    pstat->cbSize.QuadPart = (ULONGLONG)s->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ps_Clone(IStream *iface, IStream **pp) { (void)iface; (void)pp; return E_NOTIMPL; }

static const IStreamVtbl g_ps_vtbl = {
    ps_QI, ps_AddRef, ps_Release, ps_Read, ps_Write, ps_Seek, ps_SetSize,
    ps_CopyTo, ps_Commit, ps_Revert, ps_LockRegion, ps_UnlockRegion, ps_Stat, ps_Clone
};

static void ps_init(PartialStream *s, uint8_t *buf, size_t cap, size_t len, ULONG step)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = &g_ps_vtbl;
    s->refs = 1;
    s->buf = buf;
    s->cap = cap;
    s->len = len;
    s->max_step = step;
}

/* ------------------------------------------------------------------ Tests */
static void test_job_obj_permanent(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtCreateJobObject fn = (pNtCreateJobObject)GetProcAddress(ntdll, "NtCreateJobObject");
    pNtClose fn_close = (pNtClose)GetProcAddress(ntdll, "NtClose");
    CHECK(fn && fn_close, "NtCreateJobObject/NtClose missing");
    if (!fn || !fn_close) return;

    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.Attributes = 0x10u; /* OBJ_PERMANENT */
    HANDLE h = (HANDLE)(uintptr_t)0x1234;
    NTSTATUS st = fn(&h, JOB_OBJECT_ALL_ACCESS, &oa);
    CHECK(st == (NTSTATUS)0xC0000061, "NtCreateJobObject(OBJ_PERMANENT) expected STATUS_PRIVILEGE_NOT_HELD, got 0x%08lx", (unsigned long)st);

    oa.Attributes = 0;
    h = NULL;
    st = fn(&h, JOB_OBJECT_ALL_ACCESS, &oa);
    CHECK(st == 0 && h != NULL, "NtCreateJobObject(normal) failed: 0x%08lx", (unsigned long)st);
    if (h) fn_close(h);
}

static void test_setupapi_host_io(void)
{
    HMODULE mod = LoadLibraryA("setupapi.dll");
    CHECK(mod != NULL, "LoadLibrary setupapi.dll failed");
    if (!mod) return;
    pReadAsciiOrUnicodeTextFile fn_read = (pReadAsciiOrUnicodeTextFile)GetProcAddress(mod, "ReadAsciiOrUnicodeTextFile");
    pDestroyTextFileReadBuffer fn_free = (pDestroyTextFileReadBuffer)GetProcAddress(mod, "DestroyTextFileReadBuffer");
    pSetupOpenInfFileW fn_open = (pSetupOpenInfFileW)GetProcAddress(mod, "SetupOpenInfFileW");
    pSetupCloseInfFile fn_close = (pSetupCloseInfFile)GetProcAddress(mod, "SetupCloseInfFile");
    CHECK(fn_read && fn_free && fn_open && fn_close, "setupapi exports missing");
    if (!fn_read || !fn_free || !fn_open || !fn_close) return;

    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"h50", 0, path);

    const char *inf_txt = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[Strings]\r\nKey=\"Val1440\"\r\n";
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp inf failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, inf_txt, (DWORD)strlen(inf_txt), &wr, NULL);
        CloseHandle(hf);
    }

    hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "reopen temp inf failed");
    if (hf != INVALID_HANDLE_VALUE) {
        TEXTFILE_READ_BUFFER_ rb;
        memset(&rb, 0, sizeof(rb));
        DWORD rc = fn_read(hf, &rb);
        CHECK(rc == 0 && rb.TextBuffer != NULL && rb.TextBufferSize > 10,
              "ReadAsciiOrUnicodeTextFile failed rc=%lu sz=%lu", (unsigned long)rc, (unsigned long)rb.TextBufferSize);
        if (rc == 0 && rb.TextBuffer) {
            CHECK(wcsstr(rb.TextBuffer, L"Val1440") != NULL, "ReadAsciiOrUnicodeTextFile content mismatch");
            fn_free(&rb);
        }
        CloseHandle(hf);
    }

    PVOID hinf = fn_open(path, NULL, 2 /* INF_STYLE_WIN4 */, NULL);
    CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW failed err=%lu", (unsigned long)GetLastError());
    if (hinf != INVALID_HANDLE_VALUE) fn_close(hinf);
    DeleteFileW(path);
}

static void test_ws2_select_fast_paths(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibrary ws2_32 failed");
    if (!ws2) return;
    typedef int (WSAAPI *pWSAStartup)(WORD, LPWSADATA);
    typedef int (WSAAPI *pWSACleanup)(void);
    typedef int (WSAAPI *pWSAGetLastError)(void);
    typedef SOCKET (WSAAPI *pSocket)(int, int, int);
    typedef int (WSAAPI *pClosesocket)(SOCKET);
    typedef int (WSAAPI *pBind)(SOCKET, const struct sockaddr *, int);
    typedef int (WSAAPI *pListen)(SOCKET, int);
    typedef int (WSAAPI *pConnect)(SOCKET, const struct sockaddr *, int);
    typedef SOCKET (WSAAPI *pAccept)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *pGetsockname)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *pSend)(SOCKET, const char *, int, int);
    typedef int (WSAAPI *pRecv)(SOCKET, char *, int, int);
    typedef int (WSAAPI *pSelect)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
    typedef int (WSAAPI *pGetsockopt)(SOCKET, int, int, char *, int *);
    typedef WSAEVENT (WSAAPI *pWSACreateEvent)(void);
    typedef BOOL (WSAAPI *pWSACloseEvent)(WSAEVENT);
    typedef int (WSAAPI *pWSAEventSelect)(SOCKET, WSAEVENT, long);
    typedef int (WSAAPI *pWSAAsyncSelect)(SOCKET, HWND, u_int, long);
    typedef int (WSAAPI *pWSAEnumNetworkEvents)(SOCKET, WSAEVENT, LPWSANETWORKEVENTS);

    pWSAStartup fn_startup = (pWSAStartup)GetProcAddress(ws2, "WSAStartup");
    pWSACleanup fn_cleanup = (pWSACleanup)GetProcAddress(ws2, "WSACleanup");
    pWSAGetLastError fn_err = (pWSAGetLastError)GetProcAddress(ws2, "WSAGetLastError");
    pSocket fn_socket = (pSocket)GetProcAddress(ws2, "socket");
    pClosesocket fn_close = (pClosesocket)GetProcAddress(ws2, "closesocket");
    pBind fn_bind = (pBind)GetProcAddress(ws2, "bind");
    pListen fn_listen = (pListen)GetProcAddress(ws2, "listen");
    pConnect fn_connect = (pConnect)GetProcAddress(ws2, "connect");
    pAccept fn_accept = (pAccept)GetProcAddress(ws2, "accept");
    pGetsockname fn_gsn = (pGetsockname)GetProcAddress(ws2, "getsockname");
    pSend fn_send = (pSend)GetProcAddress(ws2, "send");
    pRecv fn_recv = (pRecv)GetProcAddress(ws2, "recv");
    pSelect fn_select = (pSelect)GetProcAddress(ws2, "select");
    pGetsockopt fn_gso = (pGetsockopt)GetProcAddress(ws2, "getsockopt");
    pWSACreateEvent fn_ev_create = (pWSACreateEvent)GetProcAddress(ws2, "WSACreateEvent");
    pWSACloseEvent fn_ev_close = (pWSACloseEvent)GetProcAddress(ws2, "WSACloseEvent");
    pWSAEventSelect fn_ev_sel = (pWSAEventSelect)GetProcAddress(ws2, "WSAEventSelect");
    pWSAAsyncSelect fn_async_sel = (pWSAAsyncSelect)GetProcAddress(ws2, "WSAAsyncSelect");
    pWSAEnumNetworkEvents fn_enum_ne = (pWSAEnumNetworkEvents)GetProcAddress(ws2, "WSAEnumNetworkEvents");

    WSADATA wsa;
    CHECK(fn_startup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");

    SOCKET ls = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET cs = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET && cs != INVALID_SOCKET, "socket failed");

    WSAEVENT ev = fn_ev_create();
    CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent failed");

    /* Invalid event / invalid ne / invalid hwnd fast paths */
    WSANETWORKEVENTS ne;
    memset(&ne, 0x5A, sizeof(ne));
    CHECK(fn_ev_sel(ls, (WSAEVENT)(uintptr_t)0xDEAD, FD_ACCEPT) == SOCKET_ERROR && fn_err() == WSAEINVAL,
          "WSAEventSelect bad ev err=%d", fn_err());
    CHECK(fn_enum_ne(ls, NULL, NULL) == SOCKET_ERROR && fn_err() == WSAEINVAL,
          "WSAEnumNetworkEvents NULL ne err=%d", fn_err());
    CHECK(fn_enum_ne(ls, (WSAEVENT)(uintptr_t)0xDEAD, &ne) == SOCKET_ERROR && fn_err() == WSAEINVAL,
          "WSAEnumNetworkEvents bad ev err=%d", fn_err());
    CHECK(fn_async_sel(ls, (HWND)(uintptr_t)0xDEAD, WM_USER + 1, FD_READ) == SOCKET_ERROR && fn_err() == WSAEINVAL,
          "WSAAsyncSelect bad hwnd err=%d", fn_err());
    CHECK(fn_async_sel(ls, NULL, 0, 0) == 0 && fn_async_sel(ls, NULL, 0, 0) == 0,
          "WSAAsyncSelect cancel idempotent failed");

    /* Bind, listen, connect loopback */
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(fn_bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind failed");
    int slen = sizeof(sa);
    CHECK(fn_gsn(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname failed");
    CHECK(fn_listen(ls, 4) == 0, "listen failed");
    CHECK(fn_connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect failed");
    SOCKET as = fn_accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "accept failed");

    /* Select + idempotent re-select + empty poll fast paths */
    CHECK(fn_ev_sel(as, ev, FD_READ | FD_CLOSE) == 0, "WSAEventSelect failed");
    CHECK(fn_ev_sel(as, ev, FD_READ | FD_CLOSE) == 0, "WSAEventSelect idempotent re-select failed");
    ne.lNetworkEvents = 0x1234;
    CHECK(fn_enum_ne(as, NULL, &ne) == 0 && ne.lNetworkEvents == 0, "empty enum(NULL) got 0x%lx", (unsigned long)ne.lNetworkEvents);
    ne.lNetworkEvents = 0x1234;
    CHECK(fn_enum_ne(as, ev, &ne) == 0 && ne.lNetworkEvents == 0, "empty enum(ev) got 0x%lx", (unsigned long)ne.lNetworkEvents);

    /* Send data -> slow path sees FD_READ, second enum hits empty fast path */
    const char msg[] = "ping";
    CHECK(fn_send(cs, msg, 4, 0) == 4, "send failed");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "wait FD_READ timed out");
    memset(&ne, 0, sizeof(ne));
    CHECK(fn_enum_ne(as, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ),
          "enum FD_READ failed events=0x%lx", (unsigned long)ne.lNetworkEvents);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "ev should be reset after enum");
    char rbuf[8] = {0};
    CHECK(fn_recv(as, rbuf, sizeof(rbuf), 0) == 4 && memcmp(rbuf, "ping", 4) == 0, "recv mismatch");
    ne.lNetworkEvents = 0x1234;
    CHECK(fn_enum_ne(as, ev, &ne) == 0 && ne.lNetworkEvents == 0, "post-recv enum expected 0");

    /* Review #3590 fix 1: partial recv() defers FD_READ re-arm; re-calling WSAEventSelect(as, ev, FD_READ|FD_CLOSE)
     * must flush deferred_reenable, poll unread bytes, and re-signal ev with FD_READ. */
    const char msg8[] = "abcdefgh";
    CHECK(fn_send(cs, msg8, 8, 0) == 8, "send 8 bytes failed");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "wait FD_READ (8B) timed out");
    memset(&ne, 0, sizeof(ne));
    CHECK(fn_enum_ne(as, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "enum FD_READ (8B) failed");
    memset(rbuf, 0, sizeof(rbuf));
    CHECK(fn_recv(as, rbuf, 4, 0) == 4 && memcmp(rbuf, "abcd", 4) == 0, "partial recv 4B mismatch");
    CHECK(fn_ev_sel(as, ev, FD_READ | FD_CLOSE) == 0, "re-select after partial recv failed");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "ev not re-signaled after partial recv + WSAEventSelect");
    memset(&ne, 0, sizeof(ne));
    CHECK(fn_enum_ne(as, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ),
          "FD_READ not re-reported for unread bytes after WSAEventSelect (events=0x%lx)", (unsigned long)ne.lNetworkEvents);
    memset(rbuf, 0, sizeof(rbuf));
    CHECK(fn_recv(as, rbuf, 4, 0) == 4 && memcmp(rbuf, "efgh", 4) == 0, "drain remaining 4B mismatch");

    /* Cancel twice (second hits cancel fast path) */
    CHECK(fn_ev_sel(as, NULL, 0) == 0 && fn_ev_sel(as, NULL, 0) == 0, "WSAEventSelect cancel twice failed");

    /* Review #3590 fix 2: WSAAsyncSelect(fs, NULL, 0, 0) after failed non-blocking connect() must clear errs[4] / SO_ERROR */
    {
        SOCKET tmp_l = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in dead_sa;
        memset(&dead_sa, 0, sizeof(dead_sa));
        dead_sa.sin_family = AF_INET;
        dead_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int dlen = sizeof(dead_sa);
        CHECK(tmp_l != INVALID_SOCKET && fn_bind(tmp_l, (struct sockaddr *)&dead_sa, sizeof(dead_sa)) == 0 &&
              fn_gsn(tmp_l, (struct sockaddr *)&dead_sa, &dlen) == 0, "bind temp port for connect-refused failed");
        fn_close(tmp_l);

        SOCKET fs = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(fs != INVALID_SOCKET, "socket fs failed");
        /* Pre-arm non-blocking cancelled state (wmsg=0, wparam=fs, mask=0, ST_FRESH) so cancel fast-path preconditions match */
        CHECK(fn_async_sel(fs, NULL, 0, 0) == 0, "pre-cancel WSAAsyncSelect(fs, 0) failed");
        int crc = fn_connect(fs, (struct sockaddr *)&dead_sa, sizeof(dead_sa));
        int cerr = (crc == SOCKET_ERROR) ? fn_err() : 0;
        CHECK(crc == SOCKET_ERROR, "connect to closed port unexpectedly succeeded");
        if (cerr == WSAEWOULDBLOCK) {
            fd_set efds;
            FD_ZERO(&efds);
            FD_SET(fs, &efds);
            struct timeval tv = { 2, 0 };
            CHECK(fn_select(0, NULL, NULL, &efds, &tv) == 1, "select waiting for refused connect failed");
        }
        /* Verify failed connect error is pending before cancel */
        {
            fd_set efds;
            FD_ZERO(&efds);
            FD_SET(fs, &efds);
            struct timeval tv0 = { 0, 0 };
            CHECK(fn_select(0, NULL, NULL, &efds, &tv0) == 1, "expected pending connect error in exceptfds before WSAAsyncSelect(0)");
        }
        /* Re-calling WSAAsyncSelect(fs, NULL, 0, 0) must NOT take fast path and MUST clear errs[4] / SO_ERROR */
        CHECK(fn_async_sel(fs, NULL, 0, 0) == 0, "WSAAsyncSelect(fs, 0) after failed connect failed");
        {
            fd_set efds;
            FD_ZERO(&efds);
            FD_SET(fs, &efds);
            struct timeval tv0 = { 0, 0 };
            CHECK(fn_select(0, NULL, NULL, &efds, &tv0) == 0, "exceptfds still set after WSAAsyncSelect(fs, 0)");
            int so_err = -1, optlen = sizeof(so_err);
            CHECK(fn_gso(fs, SOL_SOCKET, SO_ERROR, (char *)&so_err, &optlen) == 0 && so_err == 0,
                  "SO_ERROR not cleared after WSAAsyncSelect(fs, 0): %d", so_err);
        }
        fn_close(fs);
    }

    fn_close(as);
    fn_close(cs);
    fn_close(ls);
    fn_ev_close(ev);
    fn_cleanup();
}

static HRESULT create_from_dll(const char *dll, const CLSID *clsid, REFIID iid, void **out)
{
    HMODULE m = LoadLibraryA(dll);
    if (!m) return HRESULT_FROM_WIN32(GetLastError());
    typedef HRESULT (WINAPI *pDGCO)(REFCLSID, REFIID, void **);
    pDGCO dgco = (pDGCO)GetProcAddress(m, "DllGetClassObject");
    if (!dgco) return E_FAIL;
    IClassFactory *cf = NULL;
    HRESULT hr = dgco(clsid, &IID_IClassFactory, (void **)&cf);
    if (FAILED(hr) || !cf) return hr;
    hr = IClassFactory_CreateInstance(cf, NULL, iid, out);
    IClassFactory_Release(cf);
    return hr;
}

static void test_istream_partial_and_truncated(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed 0x%08lx", (unsigned long)hr);

    static const CLSID CLSID_DSBufCfg = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2 } };
    static const CLSID CLSID_DMColl   = { 0x480ff4b0, 0x28b2, 0x11d1, { 0xbe, 0xf7, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef } };
    static const CLSID CLSID_DMSeg    = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
    static const CLSID CLSID_ScriptC  = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
    static const CLSID CLSID_SAX      = { 0x079AA557, 0x4A18, 0x424A, { 0x8E, 0xEE, 0xE3, 0x9F, 0x0A, 0x8D, 0x41, 0xB9 } };
    static const CLSID CLSID_MSIT     = { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6 } };
    static const IID   IID_ISAXXMLReader_ = { 0xa4f96ed0, 0xf829, 0x476e, { 0x81, 0xc0, 0xcd, 0xc7, 0xbd, 0x2a, 0x08, 0x02 } };

    uint8_t sbuf[512];
    PartialStream ps;

    /* 1. dsound BufferConfig IPersistStream Load/Save with 3-byte partial stream */
    {
        IPersistStream *p = NULL;
        hr = CoCreateInstance(&CLSID_DSBufCfg, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&p);
        CHECK(SUCCEEDED(hr) && p, "CoCreateInstance DSBufCfg failed 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && p) {
            const char payload[] = "DSOUND_PARTIAL_STREAM_PAYLOAD_1440";
            memcpy(sbuf, payload, sizeof(payload));
            ps_init(&ps, sbuf, sizeof(sbuf), sizeof(payload), 3);
            hr = IPersistStream_Load(p, (IStream *)&ps);
            CHECK(hr == S_OK && ps.bad_ptr_seen == 0 && ps.read_calls > 3,
                  "DSBufCfg Load hr=0x%08lx bad_ptr=%d calls=%d", (unsigned long)hr, ps.bad_ptr_seen, ps.read_calls);

            uint8_t outb[512];
            memset(outb, 0, sizeof(outb));
            ps_init(&ps, outb, sizeof(outb), 0, 3);
            hr = IPersistStream_Save(p, (IStream *)&ps, TRUE);
            CHECK(hr == S_OK && ps.bad_ptr_seen == 0 && ps.write_calls > 3 &&
                  ps.len == sizeof(payload) && memcmp(outb, payload, sizeof(payload)) == 0,
                  "DSBufCfg Save hr=0x%08lx bad_ptr=%d len=%zu", (unsigned long)hr, ps.bad_ptr_seen, ps.len);
            IPersistStream_Release(p);
        }
    }

    /* 2. dmusic DirectMusicCollection IPersistStream Load with partial stream (both x64 and i386) */
    {
        IPersistStream *p = NULL;
        hr = create_from_dll("dmusic.dll", &CLSID_DMColl, &IID_IPersistStream, (void **)&p);
        CHECK(SUCCEEDED(hr) && p, "create DMColl failed 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && p) {
            static const uint8_t dls[] = { 'R','I','F','F', 4,0,0,0, 'D','L','S',' ' };
            memcpy(sbuf, dls, sizeof(dls));
            ps_init(&ps, sbuf, sizeof(sbuf), sizeof(dls), 3);
            hr = IPersistStream_Load(p, (IStream *)&ps);
            CHECK(ps.bad_ptr_seen == 0 && ps.read_calls >= 3,
                  "DMColl Load hr=0x%08lx bad_ptr=%d calls=%d", (unsigned long)hr, ps.bad_ptr_seen, ps.read_calls);
            IPersistStream_Release(p);
        }
    }

#if !defined(__x86_64__)
    /* 2b. dmusic DirectMusicSegment IPersistStream Load with partial stream + Seek (dmime.dll is 32-bit only on Win11) */
    {
        IPersistStream *p = NULL;
        hr = create_from_dll("dmime.dll", &CLSID_DMSeg, &IID_IPersistStream, (void **)&p);
        CHECK(SUCCEEDED(hr) && p, "create DMSeg failed 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && p) {
            static const uint8_t smf[] = {
                'M','T','h','d', 0,0,0,6, 0,0, 0,1, 0,96,
                'M','T','r','k', 0,0,0,4, 0x00,0xFF,0x2F,0x00
            };
            memcpy(sbuf, smf, sizeof(smf));
            ps_init(&ps, sbuf, sizeof(sbuf), sizeof(smf), 3);
            hr = IPersistStream_Load(p, (IStream *)&ps);
            CHECK(SUCCEEDED(hr) && ps.bad_ptr_seen == 0 && ps.read_calls > 3 && ps.seek_calls >= 1,
                  "DMSeg Load hr=0x%08lx bad_ptr=%d r=%d s=%d", (unsigned long)hr, ps.bad_ptr_seen, ps.read_calls, ps.seek_calls);
            IPersistStream_Release(p);
        }
    }

    /* 3. p2_web_script_classes ScriptControl IPersistStreamInit partial Save/Load + truncated 0x7FFFFFFF (32-bit only on Win11) */
    {
        IPersistStreamInit *p = NULL;
        hr = create_from_dll("msscript.ocx", &CLSID_ScriptC, &IID_IPersistStreamInit, (void **)&p);
        CHECK(SUCCEEDED(hr) && p, "create ScriptControl failed 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && p) {
            memset(sbuf, 0, sizeof(sbuf));
            ps_init(&ps, sbuf, sizeof(sbuf), 0, 3);
            hr = IPersistStreamInit_Save(p, (IStream *)&ps, TRUE);
            CHECK(hr == S_OK && ps.bad_ptr_seen == 0 && ps.write_calls > 2 && ps.len >= 20,
                  "ScriptControl Save hr=0x%08lx bad_ptr=%d len=%zu", (unsigned long)hr, ps.bad_ptr_seen, ps.len);
            ps.pos = 0; ps.read_calls = 0;
            hr = IPersistStreamInit_Load(p, (IStream *)&ps);
            CHECK(hr == S_OK && ps.bad_ptr_seen == 0 && ps.read_calls > 2,
                  "ScriptControl Load hr=0x%08lx bad_ptr=%d calls=%d", (unsigned long)hr, ps.bad_ptr_seen, ps.read_calls);

            /* Truncated header claiming 0x7FFFFFFF lang_chars must NOT allocate 4 GiB */
            uint32_t bad_hdr[5];
            memcpy(bad_hdr, sbuf, sizeof(bad_hdr));
            bad_hdr[4] = 0x7FFFFFFFu;
            memcpy(sbuf, bad_hdr, sizeof(bad_hdr));
            ps_init(&ps, sbuf, sizeof(sbuf), sizeof(bad_hdr), 3);
            hr = IPersistStreamInit_Load(p, (IStream *)&ps);
            CHECK(hr == STG_E_READFAULT && ps.bad_ptr_seen == 0,
                  "ScriptControl truncated lang_chars expected STG_E_READFAULT, got 0x%08lx", (unsigned long)hr);
            IPersistStreamInit_Release(p);
        }
    }
#else
    (void)CLSID_DMSeg;
    (void)CLSID_ScriptC;
#endif

    /* 4. p2_web_script_classes SAXXMLReader parse(IStream) partial read */
    {
        typedef struct ISAXXMLReader_t ISAXXMLReader_t;
        typedef struct {
            HRESULT (STDMETHODCALLTYPE *QueryInterface)(ISAXXMLReader_t *, REFIID, void **);
            ULONG   (STDMETHODCALLTYPE *AddRef)(ISAXXMLReader_t *);
            ULONG   (STDMETHODCALLTYPE *Release)(ISAXXMLReader_t *);
            HRESULT (STDMETHODCALLTYPE *getFeature)(ISAXXMLReader_t *, const WCHAR *, VARIANT_BOOL *);
            HRESULT (STDMETHODCALLTYPE *putFeature)(ISAXXMLReader_t *, const WCHAR *, VARIANT_BOOL);
            HRESULT (STDMETHODCALLTYPE *getProperty)(ISAXXMLReader_t *, const WCHAR *, VARIANT *);
            HRESULT (STDMETHODCALLTYPE *putProperty)(ISAXXMLReader_t *, const WCHAR *, VARIANT);
            HRESULT (STDMETHODCALLTYPE *getEntityResolver)(ISAXXMLReader_t *, void **);
            HRESULT (STDMETHODCALLTYPE *putEntityResolver)(ISAXXMLReader_t *, void *);
            HRESULT (STDMETHODCALLTYPE *getContentHandler)(ISAXXMLReader_t *, void **);
            HRESULT (STDMETHODCALLTYPE *putContentHandler)(ISAXXMLReader_t *, void *);
            HRESULT (STDMETHODCALLTYPE *getDTDHandler)(ISAXXMLReader_t *, void **);
            HRESULT (STDMETHODCALLTYPE *putDTDHandler)(ISAXXMLReader_t *, void *);
            HRESULT (STDMETHODCALLTYPE *getErrorHandler)(ISAXXMLReader_t *, void **);
            HRESULT (STDMETHODCALLTYPE *putErrorHandler)(ISAXXMLReader_t *, void *);
            HRESULT (STDMETHODCALLTYPE *getBaseURL)(ISAXXMLReader_t *, const WCHAR **);
            HRESULT (STDMETHODCALLTYPE *putBaseURL)(ISAXXMLReader_t *, const WCHAR *);
            HRESULT (STDMETHODCALLTYPE *getSecureBaseURL)(ISAXXMLReader_t *, const WCHAR **);
            HRESULT (STDMETHODCALLTYPE *putSecureBaseURL)(ISAXXMLReader_t *, const WCHAR *);
            HRESULT (STDMETHODCALLTYPE *parse)(ISAXXMLReader_t *, VARIANT);
        } ISAXXMLReaderVtbl_t;
        struct ISAXXMLReader_t { const ISAXXMLReaderVtbl_t *lpVtbl; };

        ISAXXMLReader_t *sax = NULL;
        hr = CoCreateInstance(&CLSID_SAX, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader_, (void **)&sax);
        CHECK(SUCCEEDED(hr) && sax, "CoCreateInstance SAXXMLReader failed 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sax) {
            const char xml[] = "<root attr=\"ok\">hello</root>";
            memcpy(sbuf, xml, sizeof(xml) - 1);
            ps_init(&ps, sbuf, sizeof(sbuf), sizeof(xml) - 1, 3);
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_UNKNOWN;
            v.punkVal = (IUnknown *)&ps;
            hr = sax->lpVtbl->parse(sax, v);
            CHECK(hr == S_OK && ps.bad_ptr_seen == 0 && ps.read_calls > 3,
                  "SAX parse(PartialStream) hr=0x%08lx bad_ptr=%d calls=%d", (unsigned long)hr, ps.bad_ptr_seen, ps.read_calls);
            sax->lpVtbl->Release(sax);
        }
    }

    /* 5. p2_web_script_classes MSITStore moniker truncated 0x7FFFFFFF chars -> E_FAIL (no 4 GiB alloc) */
    {
        IMoniker *mk = NULL;
        IBindCtx *bc = NULL;
        ULONG eaten = 0;
        if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
            hr = MkParseDisplayName(bc, L"its:dummy.chm::/index.htm", &eaten, &mk);
            if (SUCCEEDED(hr) && mk) {
                IPersistStream *ps_mk = NULL;
                if (SUCCEEDED(IMoniker_QueryInterface(mk, &IID_IPersistStream, (void **)&ps_mk)) && ps_mk) {
                    /* Partial Save + Load round-trip */
                    memset(sbuf, 0, sizeof(sbuf));
                    ps_init(&ps, sbuf, sizeof(sbuf), 0, 3);
                    hr = IPersistStream_Save(ps_mk, (IStream *)&ps, TRUE);
                    CHECK(hr == S_OK && ps.bad_ptr_seen == 0 && ps.write_calls > 3,
                          "MSITStore Save hr=0x%08lx bad_ptr=%d", (unsigned long)hr, ps.bad_ptr_seen);
                    ps.pos = 0; ps.read_calls = 0;
                    hr = IPersistStream_Load(ps_mk, (IStream *)&ps);
                    CHECK(hr == S_OK && ps.bad_ptr_seen == 0 && ps.read_calls > 3,
                          "MSITStore Load hr=0x%08lx bad_ptr=%d", (unsigned long)hr, ps.bad_ptr_seen);

                    /* Truncated 0x7FFFFFFF header must return E_FAIL without 4 GiB alloc */
                    ULONG big_chars = 0x7FFFFFFFu;
                    memcpy(sbuf, &big_chars, sizeof(big_chars));
                    ps_init(&ps, sbuf, sizeof(sbuf), sizeof(big_chars), 3);
                    hr = IPersistStream_Load(ps_mk, (IStream *)&ps);
                    CHECK(hr == E_FAIL && ps.bad_ptr_seen == 0,
                          "MSITStore truncated Load expected E_FAIL, got 0x%08lx", (unsigned long)hr);
                    IPersistStream_Release(ps_mk);
                }
                IMoniker_Release(mk);
            }
            IBindCtx_Release(bc);
        }
        (void)CLSID_MSIT;
    }

    CoUninitialize();
}

int main(void)
{
    test_job_obj_permanent();
    test_setupapi_host_io();
    test_ws2_select_fast_paths();
    test_istream_partial_and_truncated();
    if (g_fails == 0) {
        printf("TEST_H50_P1_ABI5_TAIL_1440 OK\n");
        return 0;
    }
    printf("TEST_H50_P1_ABI5_TAIL_1440 FAILED (%d)\n", g_fails);
    return 1;
}
