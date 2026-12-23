/* Wave 1011: Go 1.27.5 stdlib test suite parity (Blueprint #6, live Win11 26100):
 *   CancelIoEx(h, NULL) ends another thread's synchronous ReadFile/WriteFile on a pipe (os.File.Close of a pipe,
 *     os/exec WaitDelay), WSASend/WSARecv with 1025 buffers on a stream socket (net.Buffers.WriteTo),
 *   NtSetInformationFile FileLinkInformation(Ex) (os.Root.Link) and FileReplaceCompletionInformation (net.Conn.File),
 *   OBJ_DONT_REPARSE (os.Root, RemoveAll: never through a directory or file link), a symbolic link to "\" (the current
 *   drive's root, also for a verbatim link name; never the host's /), drive-relative "C:name", cmd.exe mklink (/J /D /H and file links).
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US;
typedef struct { ULONG Length; HANDLE Root; US *Name; ULONG Attr; void *Sd, *Qos; } OA;
typedef struct { union { NTS Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
typedef NTS (NTAPI *NtCreateFile_t)(HANDLE *, ACCESS_MASK, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTS (NTAPI *NtSetInformationFile_t)(HANDLE, IOSB *, void *, ULONG, ULONG);
static NtCreateFile_t pNtCreateFile;
static NtSetInformationFile_t pNtSetInformationFile;

#define ST_OBJECT_NAME_COLLISION   ((NTS)0xC0000035)
#define ST_INFO_LENGTH_MISMATCH    ((NTS)0xC0000004)
#define ST_FILE_IS_A_DIRECTORY     ((NTS)0xC00000BA)
#define ST_REPARSE_ENCOUNTERED     ((NTS)0xC000050B)
#define ST_STOPPED_ON_SYMLINK      ((NTS)0x8000002D)
#define OBJ_DONT_REPARSE_          0x1000
#define FILE_OPEN_REPARSE_POINT_   0x00200000
#define FILE_SYNC_NONALERT         0x00000020
#define FILE_OPEN_BACKUP           0x00004000

static WCHAR g_dir[MAX_PATH];   /* the test's own directory under %TEMP% */

static void path(WCHAR *out, const WCHAR *name) { swprintf(out, MAX_PATH, L"%ls\\%ls", g_dir, name); }
static void put_file(const WCHAR *name, const char *data)
{
    WCHAR p[MAX_PATH]; path(p, name);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, data, (DWORD)strlen(data), &n, NULL); CloseHandle(h); }
}
static HANDLE open_dir(const WCHAR *p)
{
    return CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS, NULL);
}

/* ------------------------------------------------------------------ CancelIoEx ends synchronous pipe I/O */
struct xfer { HANDLE h; BOOL write; BOOL ok; DWORD err, n; };
static DWORD WINAPI xfer_thread(void *arg)
{
    struct xfer *x = (struct xfer *)arg;
    static char buf[1 << 20];
    x->ok = x->write ? WriteFile(x->h, buf, sizeof buf, &x->n, NULL) : ReadFile(x->h, buf, 16, &x->n, NULL);
    x->err = x->ok ? 0 : GetLastError();
    return 0;
}
/* starts a transfer on h in another thread, gives it time to block, then cancels it from here */
static void cancel_blocked(HANDLE h, BOOL write, const char *what)
{
    struct xfer x = { h, write, TRUE, 0, 0 };
    HANDLE t = CreateThread(NULL, 0, xfer_thread, &x, 0, NULL);
    CHECK(t != NULL, "%s: CreateThread %lu", what, GetLastError());
    if (!t) return;
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT, "%s: the transfer did not block", what);
    BOOL c = CancelIoEx(h, NULL);
    DWORD ce = GetLastError();
    CHECK(c, "%s: CancelIoEx(h, NULL) failed %lu", what, ce);
    DWORD w = WaitForSingleObject(t, 5000);
    CHECK(w == WAIT_OBJECT_0, "%s: the blocked transfer was not woken by CancelIoEx (wait %lu)", what, w);
    if (w != WAIT_OBJECT_0) { TerminateThread(t, 1); WaitForSingleObject(t, 5000); }
    else CHECK(!x.ok && x.err == ERROR_OPERATION_ABORTED, "%s: ok %d err %lu, want ERROR_OPERATION_ABORTED", what, x.ok, x.err);
    CloseHandle(t);
}
static void test_pipe_cancel(void)
{
    HANDLE r, w;
    CHECK(CreatePipe(&r, &w, NULL, 0), "CreatePipe %lu", GetLastError());
    SetLastError(0);   /* a fresh handle, nothing ever pending: ERROR_NOT_FOUND */
    CHECK(!CancelIoEx(r, NULL) && GetLastError() == ERROR_NOT_FOUND, "CancelIoEx on a fresh pipe: err %lu", GetLastError());
    cancel_blocked(r, FALSE, "anonymous pipe ReadFile");
    /* nothing pending now: ERROR_NOT_FOUND */
    SetLastError(0);
    CHECK(!CancelIoEx(r, NULL) && GetLastError() == ERROR_NOT_FOUND, "CancelIoEx with nothing pending: err %lu", GetLastError());
    /* the handle still works after the cancel */
    DWORD n = 0; char c = 0;
    CHECK(WriteFile(w, "x", 1, &n, NULL) && n == 1, "WriteFile after cancel %lu", GetLastError());
    CHECK(ReadFile(r, &c, 1, &n, NULL) && n == 1 && c == 'x', "ReadFile after cancel %lu", GetLastError());
    cancel_blocked(w, TRUE, "anonymous pipe WriteFile (full)");
    CloseHandle(r); CloseHandle(w);

    /* misuse */
    SetLastError(0);
    CHECK(!CancelIoEx((HANDLE)(ULONG_PTR)0x7ffc, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "CancelIoEx(bad): %lu", GetLastError());

    /* a named pipe's synchronous client */
    WCHAR name[64];
    swprintf(name, 64, L"\\\\.\\pipe\\tt_wave1011_%lu", GetCurrentProcessId());
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "CreateNamedPipe %lu", GetLastError());
    HANDLE cl = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cl != INVALID_HANDLE_VALUE, "pipe client %lu", GetLastError());
    if (s != INVALID_HANDLE_VALUE && cl != INVALID_HANDLE_VALUE) {
        ConnectNamedPipe(s, NULL);
        cancel_blocked(cl, FALSE, "named pipe client ReadFile");
        cancel_blocked(s, FALSE, "named pipe server ReadFile");
    }
    if (cl != INVALID_HANDLE_VALUE) CloseHandle(cl);
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
}

/* ------------------------------------------------------------------ WSASend/WSARecv with 1025 buffers */
#define NBUF 1025
static void tcp_pair(SOCKET *a, SOCKET *b, DWORD flags)
{
    *a = *b = INVALID_SOCKET;
    SOCKET l = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa;
    if (l == INVALID_SOCKET || bind(l, (struct sockaddr *)&sa, sizeof sa) || listen(l, 1) || getsockname(l, (struct sockaddr *)&sa, &sl)) {
        CHECK(0, "listen socket %d", WSAGetLastError());
        if (l != INVALID_SOCKET) closesocket(l);
        return;
    }
    *a = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags);
    CHECK(*a != INVALID_SOCKET && !connect(*a, (struct sockaddr *)&sa, sizeof sa), "connect %d", WSAGetLastError());
    *b = accept(l, NULL, NULL);
    CHECK(*b != INVALID_SOCKET, "accept %d", WSAGetLastError());
    closesocket(l);
}
static void test_wsasend_many(void)
{
    static WSABUF bufs[NBUF];
    static char data[NBUF * 2], got[NBUF * 2 + 16];
    for (int i = 0; i < NBUF * 2; i++) data[i] = (char)(i * 7 + 1);
    for (int i = 0; i < NBUF; i++) { bufs[i].buf = data + i * 2; bufs[i].len = 2; }
    for (int ov = 0; ov < 2; ov++) {
        SOCKET a, b;
        tcp_pair(&a, &b, ov ? WSA_FLAG_OVERLAPPED : 0);
        if (a == INVALID_SOCKET || b == INVALID_SOCKET) { if (a != INVALID_SOCKET) closesocket(a); if (b != INVALID_SOCKET) closesocket(b); continue; }
        DWORD sent = 0;
        if (ov) {
            WSAOVERLAPPED o = { 0 };
            o.hEvent = WSACreateEvent();
            int r = WSASend(a, bufs, NBUF, NULL, 0, &o, NULL);
            int e = r ? WSAGetLastError() : 0;
            CHECK(!r || e == WSA_IO_PENDING, "overlapped WSASend(%d bufs) -> %d (%d)", NBUF, r, e);
            DWORD fl = 0;
            CHECK(WSAGetOverlappedResult(a, &o, &sent, TRUE, &fl), "WSAGetOverlappedResult %d", WSAGetLastError());
            WSACloseEvent(o.hEvent);
        } else {
            int r = WSASend(a, bufs, NBUF, &sent, 0, NULL, NULL);
            CHECK(r == 0, "WSASend(%d bufs) -> %d (%d), want 0 (Win11 has no IOV_MAX)", NBUF, r, WSAGetLastError());
        }
        CHECK(sent == NBUF * 2, "%s WSASend sent %lu of %d", ov ? "overlapped" : "blocking", sent, NBUF * 2);
        /* the receiver reads it back, also into 1025 buffers */
        static WSABUF rb[NBUF];
        size_t have = 0;
        while (have < sizeof data) {
            for (int i = 0; i < NBUF; i++) { rb[i].buf = got + have + i * 2; rb[i].len = 2; }
            DWORD n = 0, fl = 0;
            int r = WSARecv(b, rb, NBUF, &n, &fl, NULL, NULL);
            if (r || !n) { CHECK(0, "WSARecv(%d bufs) -> %d (%d), n %lu", NBUF, r, WSAGetLastError(), n); break; }
            have += n;
        }
        CHECK(have == sizeof data && !memcmp(got, data, sizeof data), "received %zu bytes, content %s", have,
              have == sizeof data && !memcmp(got, data, sizeof data) ? "ok" : "differs");
        closesocket(a); closesocket(b);
    }
    /* misuse: no buffer array, on an unconnected socket: that is checked first (Win11 26100, wave_1011:186) */
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    DWORD n = 0;
    CHECK(WSASend(s, NULL, NBUF, &n, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "WSASend(NULL, %d): %d", NBUF, WSAGetLastError());
    closesocket(s);
}

/* ------------------------------------------------------------------ FileReplaceCompletionInformation (61) */
static void test_replace_completion(void)
{
    SOCKET a, b;
    tcp_pair(&a, &b, WSA_FLAG_OVERLAPPED);
    if (a == INVALID_SOCKET || b == INVALID_SOCKET) { if (a != INVALID_SOCKET) closesocket(a); if (b != INVALID_SOCKET) closesocket(b); return; }
    HANDLE p1 = CreateIoCompletionPort((HANDLE)a, NULL, 1, 0);
    CHECK(p1 != NULL, "CreateIoCompletionPort %lu", GetLastError());
    struct { HANDLE port; ULONG_PTR key; } ci = { NULL, 0 };
    IOSB io; memset(&io, 0x55, sizeof io);
    NTS st = pNtSetInformationFile((HANDLE)a, &io, &ci, sizeof ci - 1, 61);
    CHECK(st == ST_INFO_LENGTH_MISMATCH, "FileReplaceCompletionInformation(len %u) -> %#lx", (unsigned)(sizeof ci - 1), (unsigned long)st);
    st = pNtSetInformationFile((HANDLE)a, &io, &ci, sizeof ci, 61);
    CHECK(st == 0 && io.Status == 0, "FileReplaceCompletionInformation(NULL port) -> %#lx", (unsigned long)st);
    /* not bound any more: a new port takes it, and its completions go there */
    HANDLE p2 = CreateIoCompletionPort((HANDLE)a, NULL, 2, 0);
    CHECK(p2 != NULL, "CreateIoCompletionPort after removal %lu", GetLastError());
    char c = 'z'; WSABUF wb = { 1, &c }; WSAOVERLAPPED o = { 0 }; DWORD n = 0;
    int r = WSASend(a, &wb, 1, NULL, 0, &o, NULL);
    CHECK(!r || WSAGetLastError() == WSA_IO_PENDING, "WSASend %d", WSAGetLastError());
    ULONG_PTR key = 0; OVERLAPPED *po = NULL;
    CHECK(GetQueuedCompletionStatus(p2, &n, &key, &po, 2000) && key == 2 && po == (OVERLAPPED *)&o, "packet on the new port: key %lu", (unsigned long)key);
    CHECK(!GetQueuedCompletionStatus(p1, &n, &key, &po, 0) && GetLastError() == WAIT_TIMEOUT, "a packet on the old port");
    /* replace with p1 again (a port handle) */
    ci.port = p1; ci.key = 7;
    st = pNtSetInformationFile((HANDLE)a, &io, &ci, sizeof ci, 61);
    CHECK(st == 0, "FileReplaceCompletionInformation(p1) -> %#lx", (unsigned long)st);
    r = WSASend(a, &wb, 1, NULL, 0, &o, NULL);
    CHECK(GetQueuedCompletionStatus(p1, &n, &key, &po, 2000) && key == 7, "packet on the replacing port: key %lu", (unsigned long)key);
    /* the same port again: only the key changes */
    ci.key = 8;
    st = pNtSetInformationFile((HANDLE)a, &io, &ci, sizeof ci, 61);
    CHECK(st == 0, "FileReplaceCompletionInformation(p1 again) -> %#lx", (unsigned long)st);
    r = WSASend(a, &wb, 1, NULL, 0, &o, NULL);
    CHECK(GetQueuedCompletionStatus(p1, &n, &key, &po, 2000) && key == 8, "packet on the same port: key %lu", (unsigned long)key);
    /* back and forth: p1 -> p2 -> p1 -> p2 retires (a, p1) and (a, p2) a second time (one reference each, freed with a) */
    for (int i = 0; i < 3; i++) {
        ci.port = i & 1 ? p1 : p2; ci.key = 10 + i;
        st = pNtSetInformationFile((HANDLE)a, &io, &ci, sizeof ci, 61);
        CHECK(st == 0, "FileReplaceCompletionInformation(cycle %d) -> %#lx", i, (unsigned long)st);
    }
    r = WSASend(a, &wb, 1, NULL, 0, &o, NULL);
    CHECK(GetQueuedCompletionStatus(p2, &n, &key, &po, 2000) && key == 12, "packet after the cycle: key %lu", (unsigned long)key);
    CHECK(!GetQueuedCompletionStatus(p1, &n, &key, &po, 0) && GetLastError() == WAIT_TIMEOUT, "a packet on the retired port");
    /* misuse: a port that is not one */
    ci.port = (HANDLE)a;
    st = pNtSetInformationFile((HANDLE)a, &io, &ci, sizeof ci, 61);
    CHECK(st < 0, "FileReplaceCompletionInformation(socket as port) -> %#lx", (unsigned long)st);
    closesocket(a); closesocket(b);
    CloseHandle(p1); CloseHandle(p2);
}

/* ------------------------------------------------------------------ FileLinkInformation(Ex) */
typedef struct { ULONG Flags; HANDLE Root; ULONG Len; WCHAR Name[64]; } LINKI;
static NTS set_link(HANDLE h, HANDLE root, const WCHAR *name, ULONG flags, ULONG cls)
{
    LINKI li; memset(&li, 0, sizeof li);
    li.Flags = flags; li.Root = root; li.Len = (ULONG)(wcslen(name) * sizeof(WCHAR));
    memcpy(li.Name, name, li.Len);
    IOSB io; memset(&io, 0, sizeof io);
    return pNtSetInformationFile(h, &io, &li, (ULONG)offsetof(LINKI, Name) + li.Len, cls);
}
static void test_link_info(void)
{
    WCHAR p[MAX_PATH], q[MAX_PATH];
    put_file(L"lnk_src.txt", "hello");
    put_file(L"lnk_other.txt", "other");
    path(p, L"lnk_src.txt");
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE dir = open_dir(g_dir);
    CHECK(h != INVALID_HANDLE_VALUE && dir != INVALID_HANDLE_VALUE, "open %lu", GetLastError());
    /* relative to RootDirectory (os.Root.Link) */
    NTS st = set_link(h, dir, L"lnk_new.txt", 0, 11);
    CHECK(st == 0, "FileLinkInformation -> %#lx", (unsigned long)st);
    BY_HANDLE_FILE_INFORMATION bi;
    CHECK(GetFileInformationByHandle(h, &bi) && bi.nNumberOfLinks == 2, "links %lu", bi.nNumberOfLinks);
    path(q, L"lnk_new.txt");
    char buf[8] = { 0 }; DWORD n = 0;
    HANDLE r = CreateFileW(q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(r != INVALID_HANDLE_VALUE && ReadFile(r, buf, 5, &n, NULL) && !memcmp(buf, "hello", 5), "read through the link");
    if (r != INVALID_HANDLE_VALUE) CloseHandle(r);
    /* the name exists: a collision unless replacing */
    st = set_link(h, dir, L"lnk_other.txt", 0, 11);
    CHECK(st == ST_OBJECT_NAME_COLLISION, "FileLinkInformation onto a name -> %#lx", (unsigned long)st);
    st = set_link(h, dir, L"lnk_other.txt", 1 /* ReplaceIfExists */, 11);
    CHECK(st == 0, "FileLinkInformation(ReplaceIfExists) -> %#lx", (unsigned long)st);
    path(q, L"lnk_other.txt");
    r = CreateFileW(q, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    memset(buf, 0, sizeof buf);
    CHECK(r != INVALID_HANDLE_VALUE && ReadFile(r, buf, 5, &n, NULL) && !memcmp(buf, "hello", 5), "replaced name reads the file");
    if (r != INVALID_HANDLE_VALUE) CloseHandle(r);
    /* FileLinkInformationEx (72): FILE_LINK_REPLACE_IF_EXISTS | FILE_LINK_POSIX_SEMANTICS */
    st = set_link(h, dir, L"lnk_ex.txt", 0, 72);
    CHECK(st == 0, "FileLinkInformationEx -> %#lx", (unsigned long)st);
    st = set_link(h, dir, L"lnk_ex.txt", 0, 72);
    CHECK(st == ST_OBJECT_NAME_COLLISION, "FileLinkInformationEx onto a name -> %#lx", (unsigned long)st);
    st = set_link(h, dir, L"lnk_ex.txt", 3, 72);
    CHECK(st == 0, "FileLinkInformationEx(replace|posix) -> %#lx", (unsigned long)st);
    /* misuse: short buffer, a directory */
    IOSB io; LINKI li = { 0 };
    st = pNtSetInformationFile(h, &io, &li, (ULONG)offsetof(LINKI, Len), 11);
    CHECK(st == ST_INFO_LENGTH_MISMATCH, "FileLinkInformation(short) -> %#lx", (unsigned long)st);
    st = set_link(dir, NULL, L"lnk_dir", 0, 11);
    CHECK(st == ST_FILE_IS_A_DIRECTORY, "FileLinkInformation on a directory -> %#lx", (unsigned long)st);
    CloseHandle(h); CloseHandle(dir);
    /* CreateHardLinkW still works */
    path(q, L"lnk_hard.txt");
    CHECK(CreateHardLinkW(q, p, NULL), "CreateHardLinkW %lu", GetLastError());
    SetLastError(0);
    CHECK(!CreateHardLinkW(q, p, NULL) && GetLastError() == ERROR_ALREADY_EXISTS, "CreateHardLinkW onto a name: %lu", GetLastError());
    static const WCHAR *const files[] = { L"lnk_src.txt", L"lnk_new.txt", L"lnk_other.txt", L"lnk_ex.txt", L"lnk_hard.txt" };
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) { path(q, files[i]); DeleteFileW(q); }
}

/* ------------------------------------------------------------------ OBJ_DONT_REPARSE */
static NTS nt_open(HANDLE root, const WCHAR *name, ULONG attr, ULONG opts, HANDLE *out)
{
    US us = { (USHORT)(wcslen(name) * 2), (USHORT)(wcslen(name) * 2), (WCHAR *)name };
    OA oa = { sizeof oa, root, &us, attr, NULL, NULL };
    IOSB io;
    *out = NULL;
    return pNtCreateFile(out, SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 7, 1 /* FILE_OPEN */,
                         FILE_SYNC_NONALERT | FILE_OPEN_BACKUP | opts, NULL, 0);
}
static void test_dont_reparse(void)
{
    WCHAR d[MAX_PATH], l[MAX_PATH];
    path(d, L"dr_dir");
    path(l, L"dr_link");
    CHECK(CreateDirectoryW(d, NULL), "CreateDirectory %lu", GetLastError());
    put_file(L"dr_dir\\f.txt", "f");
    if (!CreateSymbolicLinkW(l, L"dr_dir", SYMBOLIC_LINK_FLAG_DIRECTORY | 2 /* ALLOW_UNPRIVILEGED_CREATE */)) {
        printf("skip OBJ_DONT_REPARSE: CreateSymbolicLinkW %lu\n", GetLastError());
        RemoveDirectoryW(d);
        return;
    }
    HANDLE root = open_dir(g_dir), h;
    NTS st = nt_open(root, L"dr_dir\\f.txt", OBJ_DONT_REPARSE_, 0, &h);
    CHECK(st == 0, "no link on the path -> %#lx", (unsigned long)st);
    if (!st) CloseHandle(h);
    st = nt_open(root, L"dr_link\\f.txt", OBJ_DONT_REPARSE_, 0, &h);
    CHECK(st == ST_REPARSE_ENCOUNTERED, "a link inside the path -> %#lx", (unsigned long)st);
    if (!st) CloseHandle(h);
    st = nt_open(root, L"dr_link", OBJ_DONT_REPARSE_, 0, &h);
    CHECK(st == ST_REPARSE_ENCOUNTERED, "the link itself, followed -> %#lx", (unsigned long)st);
    if (!st) CloseHandle(h);
    st = nt_open(root, L"dr_link", OBJ_DONT_REPARSE_, FILE_OPEN_REPARSE_POINT_, &h);
    CHECK(st == 0, "the link itself, FILE_OPEN_REPARSE_POINT -> %#lx", (unsigned long)st);
    if (!st) CloseHandle(h);
    st = nt_open(root, L"dr_link\\f.txt", 0, 0, &h);   /* without the flag the link is followed */
    CHECK(st == 0, "through the link without OBJ_DONT_REPARSE -> %#lx", (unsigned long)st);
    if (!st) CloseHandle(h);
    /* a file link stops it too (bug: only directory links did, so os.Root read a file outside its root) */
    WCHAR fl[MAX_PATH];
    path(fl, L"dr_flink");
    if (CreateSymbolicLinkW(fl, L"dr_dir\\f.txt", 2)) {
        st = nt_open(root, L"dr_flink", OBJ_DONT_REPARSE_, 0, &h);
        CHECK(st == ST_REPARSE_ENCOUNTERED || st == ST_STOPPED_ON_SYMLINK, "a file link, followed -> %#lx", (unsigned long)st);
        if (st >= 0) CloseHandle(h);
        st = nt_open(root, L"dr_flink", OBJ_DONT_REPARSE_, FILE_OPEN_REPARSE_POINT_, &h);
        CHECK(st == 0, "a file link itself, FILE_OPEN_REPARSE_POINT -> %#lx", (unsigned long)st);
        BY_HANDLE_FILE_INFORMATION bi;
        if (!st) {
            CHECK(GetFileInformationByHandle(h, &bi) && (bi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT), "the file link's handle: attrs %#lx", bi.dwFileAttributes);
            CloseHandle(h);
        }
        st = nt_open(root, L"dr_flink", 0, 0, &h);
        CHECK(st == 0, "a file link without OBJ_DONT_REPARSE -> %#lx", (unsigned long)st);
        if (!st) CloseHandle(h);
        CHECK(DeleteFileW(fl), "remove the file link %lu", GetLastError());
    } else printf("skip file link: CreateSymbolicLinkW %lu\n", GetLastError());
    CloseHandle(root);
    CHECK(RemoveDirectoryW(l), "remove the link %lu", GetLastError());
    path(l, L"dr_dir\\f.txt"); DeleteFileW(l);
    RemoveDirectoryW(d);
}

/* ------------------------------------------------------------------ a link to "\": the root of the link's own drive */
/* l, created as a link to "\", opens drv (the drive root): same volume and file index */
static void check_root_link(const WCHAR *l, const WCHAR *drv)
{
    if (!CreateSymbolicLinkW(l, L"\\", SYMBOLIC_LINK_FLAG_DIRECTORY | 2)) { printf("skip rooted link %ls: %lu\n", l, GetLastError()); return; }
    HANDLE hl = open_dir(l), hd = open_dir(drv);
    BY_HANDLE_FILE_INFORMATION il, id;
    CHECK(hl != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE && GetFileInformationByHandle(hl, &il) && GetFileInformationByHandle(hd, &id) &&
          il.dwVolumeSerialNumber == id.dwVolumeSerialNumber && il.nFileIndexHigh == id.nFileIndexHigh && il.nFileIndexLow == id.nFileIndexLow,
          "%ls -> not %ls (err %lu)", l, drv, GetLastError());
    if (hl != INVALID_HANDLE_VALUE) CloseHandle(hl);
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
    DWORD a = GetFileAttributesW(l);
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) && (a & FILE_ATTRIBUTE_DIRECTORY), "%ls attrs %#lx", l, a);
    CHECK(RemoveDirectoryW(l), "remove the rooted link %ls: %lu", l, GetLastError());
}
static void test_rooted_symlink(void)
{
    WCHAR l[MAX_PATH], old[MAX_PATH], other[4] = L"?:\\", drv[4] = L"?:\\";
    if (g_dir[1] != L':' || !GetCurrentDirectoryW(MAX_PATH, old)) return;
    drv[0] = g_dir[0];
    path(l, L"root_link");
    check_root_link(l, drv);
    /* a verbatim link name (Go's fixLongPath): still its drive's root (bug: the host's /) */
    swprintf(l, MAX_PATH, L"\\\\?\\%ls\\root_link_v", g_dir);
    check_root_link(l, drv);
    /* a link on a D:..Y: drive: that drive's root (bug: Z:\, the host's /: the drive came from the link's host path,
     * which named only C: and Z:). Windows: DefineDosDevice; Titania: the prefix's dosdevices link. */
    WCHAR dev[3] = L"?:", root[4] = L"?:\\", pfx[MAX_PATH], dl[MAX_PATH + 32] = L"";
    DWORD m = GetLogicalDrives();
    for (WCHAR c = L'T'; c <= L'Y' && dev[0] == L'?'; c++) if (!(m >> (c - L'A') & 1)) dev[0] = c;
    if (dev[0] != L'?') {
        root[0] = dev[0];
        BOOL defined = DefineDosDeviceW(0, dev, g_dir);
        if (GetFileAttributesW(root) == INVALID_FILE_ATTRIBUTES && GetEnvironmentVariableW(L"TITANIA_PREFIX", pfx, MAX_PATH)) {
            for (WCHAR *c = pfx; *c; c++) if (*c == L'/') *c = L'\\';
            swprintf(dl, MAX_PATH + 32, L"Z:%ls\\dosdevices\\%lc:", pfx, dev[0] | 0x20);
            if (!CreateSymbolicLinkW(dl, g_dir, SYMBOLIC_LINK_FLAG_DIRECTORY)) dl[0] = 0;
        }
        if (GetFileAttributesW(root) != INVALID_FILE_ATTRIBUTES) {
            swprintf(l, MAX_PATH, L"%ls\\root_link_d", dev);
            check_root_link(l, root);
        } else printf("skip rooted link on %ls: no such drive\n", dev);
        if (dl[0]) CHECK(RemoveDirectoryW(dl), "remove the drive link %lu", GetLastError());
        if (defined) CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL), "remove %ls %lu", dev, GetLastError());
    } else printf("skip rooted link on another drive: no free letter\n");
    /* the current directory on another drive (a program started from a host directory: Z:): the link's drive, not
     * the current one (bug: Z:\, the host's /) */
    m = GetLogicalDrives();
    for (int i = 0; i < 26 && other[0] == L'?'; i++)
        if ((m >> i & 1) && (L'A' + i) != (g_dir[0] & ~0x20) && SetCurrentDirectoryW((WCHAR[]){ (WCHAR)(L'A' + i), L':', L'\\', 0 })) other[0] = (WCHAR)(L'A' + i);
    if (other[0] == L'?') { printf("skip rooted link from another drive: none\n"); return; }
    path(l, L"root_link_o");
    check_root_link(l, drv);
    CHECK(SetCurrentDirectoryW(old), "restore the current directory %lu", GetLastError());
}

/* ------------------------------------------------------------------ "C:name": the drive's current directory */
static void test_drive_relative(void)
{
    WCHAR old[MAX_PATH], rel[16];
    if (g_dir[1] != L':') return;
    GetCurrentDirectoryW(MAX_PATH, old);
    CHECK(SetCurrentDirectoryW(g_dir), "SetCurrentDirectory %lu", GetLastError());
    put_file(L"drv_a", "a");
    swprintf(rel, 16, L"%lc:drv_a", g_dir[0]);
    WIN32_FILE_ATTRIBUTE_DATA fa;
    CHECK(GetFileAttributesExW(rel, GetFileExInfoStandard, &fa) && fa.nFileSizeLow == 1, "GetFileAttributesEx(%ls) %lu", rel, GetLastError());
    HANDLE h = CreateFileW(rel, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(%ls) %lu", rel, GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    swprintf(rel, 16, L"%lc:drv_missing", g_dir[0]);
    SetLastError(0);
    CHECK(GetFileAttributesW(rel) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, "missing drive-relative: %lu", GetLastError());
    SetCurrentDirectoryW(old);
    WCHAR p[MAX_PATH]; path(p, L"drv_a"); DeleteFileW(p);
}

/* ------------------------------------------------------------------ cmd.exe mklink */
static DWORD run_cmd(const WCHAR *args)
{
    WCHAR cmd[1024], sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    swprintf(cmd, 1024, L"\"%ls\\cmd.exe\" /c %ls", sys, args);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, g_dir, &si, &pi)) return 0xFFFFFFFF;
    DWORD code = 0xFFFFFFFE;
    if (WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
static void test_mklink(void)
{
    WCHAR p[MAX_PATH];
    path(p, L"mk_target"); CreateDirectoryW(p, NULL);
    put_file(L"mk_target\\in.txt", "in");
    put_file(L"mk_file.txt", "file");
    DWORD c = run_cmd(L"mklink /J mk_junction mk_target");
    CHECK(c == 0, "mklink /J -> %lu", c);
    path(p, L"mk_junction");
    DWORD a = GetFileAttributesW(p);
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) && (a & FILE_ATTRIBUTE_REPARSE_POINT), "junction attrs %#lx", a);
    path(p, L"mk_junction\\in.txt");
    CHECK(GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES, "a file through the junction %lu", GetLastError());
    c = run_cmd(L"mklink /J mk_junction mk_target");
    CHECK(c == 1, "mklink /J onto a name -> %lu, want 1", c);
    c = run_cmd(L"mklink /D mk_dirlink mk_target");
    CHECK(c == 0, "mklink /D -> %lu", c);
    path(p, L"mk_dirlink\\in.txt");
    CHECK(GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES, "a file through the /D link %lu", GetLastError());
    c = run_cmd(L"mklink /H mk_hard.txt mk_file.txt");
    CHECK(c == 0, "mklink /H -> %lu", c);
    path(p, L"mk_hard.txt");
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    BY_HANDLE_FILE_INFORMATION bi = { 0 };
    CHECK(h != INVALID_HANDLE_VALUE && GetFileInformationByHandle(h, &bi) && bi.nNumberOfLinks == 2, "hard link count %lu", bi.nNumberOfLinks);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    c = run_cmd(L"mklink mk_flink.txt mk_file.txt");
    CHECK(c == 0, "mklink (file) -> %lu", c);
    path(p, L"mk_flink.txt");
    CHECK(GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES, "file symlink %lu", GetLastError());
    c = run_cmd(L"mklink");
    CHECK(c == 1, "mklink without operands -> %lu, want 1", c);
    c = run_cmd(L"mklink /X a b");
    CHECK(c == 1, "mklink /X -> %lu, want 1", c);
    /* links go before the target: never a recursive delete */
    path(p, L"mk_junction"); RemoveDirectoryW(p);
    path(p, L"mk_dirlink"); RemoveDirectoryW(p);
    static const WCHAR *const files[] = { L"mk_flink.txt", L"mk_hard.txt", L"mk_file.txt", L"mk_target\\in.txt" };
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) { path(p, files[i]); DeleteFileW(p); }
    path(p, L"mk_target"); RemoveDirectoryW(p);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtCreateFile = (NtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    pNtSetInformationFile = (NtSetInformationFile_t)(void *)GetProcAddress(nt, "NtSetInformationFile");
    if (!pNtCreateFile || !pNtSetInformationFile) { printf("FAIL: ntdll exports\n"); return 1; }
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(g_dir, MAX_PATH, L"%lstt_wave1011_%lu", tmp, GetCurrentProcessId());
    if (!CreateDirectoryW(g_dir, NULL)) { printf("FAIL: CreateDirectory %lu\n", GetLastError()); return 1; }

    test_pipe_cancel();
    test_wsasend_many();
    test_replace_completion();
    test_link_info();
    test_dont_reparse();
    test_rooted_symlink();
    test_drive_relative();
    test_mklink();

    RemoveDirectoryW(g_dir);
    WSACleanup();
    if (g_fail) { printf("WAVE_1011 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1011 OK\n");
    return 0;
}
