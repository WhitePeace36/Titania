/*
 * Named pipes on Unix-domain sockets.
 *
 * \\.\pipe\<name> is a socket in $XDG_RUNTIME_DIR/titania-pipes/ (names compare case-insensitively,
 * as on Windows). Message-type pipes are SOCK_SEQPACKET, so message boundaries survive; byte pipes
 * are SOCK_STREAM. A client tries both. All server instances of a name in this process share one
 * listening socket; ConnectNamedPipe accepts a client into the instance, DisconnectNamedPipe drops
 * it. Overlapped server/client handles pend through iocp.cpp (completion ports, events, cancel).
 *
 * Not done: instances of one name created by different processes (the second gets
 * ERROR_ACCESS_DENIED), and message-mode reads into a buffer smaller than the message (the
 * remainder is lost instead of returned with ERROR_MORE_DATA).
 */
#include "titania.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <string>
#include <vector>

extern bool tt_async_accept(HANDLE h, tt_object *o, void *ov, int listen_fd);
extern void tt_async_cancel_all(HANDLE h, tt_object *o);

namespace {
struct listener { std::string path; int fd; int refs; bool message; DWORD max_inst; };
pthread_mutex_t pipes_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<listener *> listeners;
}
struct tt_pipe { listener *l; bool server; bool message; DWORD read_mode; DWORD out_size, in_size, max_inst; std::string name; /* as given after \\.\pipe\ */ };

namespace {
constexpr DWORD ERROR_PIPE_BUSY_ = 231, ERROR_PIPE_CONNECTED_ = 535, ERROR_PIPE_LISTENING_ = 536, ERROR_BROKEN_PIPE_ = 109;

std::string pipe_dir(void)
{
    const char *rt = getenv("XDG_RUNTIME_DIR");
    std::string d = rt && *rt ? std::string(rt) + "/titania-pipes" : "/tmp/titania-pipes-" + std::to_string(getuid());
    mkdir(d.c_str(), 0700);
    return d;
}
/* the socket path of a pipe name (the part after \\.\pipe\); long names are hashed to fit sun_path */
std::string pipe_path(const char *name)
{
    std::string n;
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        n += c == '/' || c == '\\' ? '%' : (char)tolower(c);
    }
    std::string d = pipe_dir();
    if (d.size() + 1 + n.size() >= sizeof(((sockaddr_un *)0)->sun_path)) {
        uint64_t h = 1469598103934665603ull; for (unsigned char c : n) { h ^= c; h *= 1099511628211ull; }
        char b[32]; snprintf(b, sizeof b, "#%016llx", (unsigned long long)h); n = b;
    }
    return d + "/" + n;
}
bool fill_addr(sockaddr_un &a, const std::string &path)
{
    memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
    if (path.size() >= sizeof a.sun_path) return false;
    memcpy(a.sun_path, path.c_str(), path.size() + 1);
    return true;
}
/* is someone listening on this path? (a leftover socket file from a dead process is not) */
bool alive(const std::string &path, bool message)
{
    sockaddr_un a; if (!fill_addr(a, path)) return false;
    int s = socket(AF_UNIX, (message ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (s < 0) return false;
    int r = connect(s, (sockaddr *)&a, sizeof a), e = errno;
    close(s);
    return r == 0 || e == EAGAIN || e == EPROTOTYPE || e == EINPROGRESS;
}
tt_pipe *pipe_of(HANDLE h, tt::Ref &ref)
{
    ref = tt::handle(h, TT_OBJ_FILE);
    return ref ? ref->u.file.pipe : NULL;
}
const char *strip_prefix(const char *n)
{
    if ((!strncmp(n, "\\\\.\\", 4) || !strncmp(n, "\\\\?\\", 4)) && !strncasecmp(n + 4, "pipe\\", 5)) return n + 9;
    return NULL;
}
}

void tt_pipe_release(tt_object *o)
{
    tt_pipe *p = o->u.file.pipe;
    o->u.file.pipe = NULL;
    if (!p) return;
    if (p->l) {
        tt::ScopedLock l(pipes_lock);
        if (!--p->l->refs) {
            close(p->l->fd);   /* the socket file stays: an inheriting process may still listen (stale files are detected at creation) */
            for (size_t i = 0; i < listeners.size(); i++) if (listeners[i] == p->l) { listeners[i] = listeners.back(); listeners.pop_back(); break; }
            delete p->l;
        }
    }
    delete p;
}

/* ================================================================== server */

static WINAPI HANDLE tt_CreateNamedPipeW(const WCHAR *wname, DWORD open_mode, DWORD pipe_mode, DWORD max_inst, DWORD out_size, DWORD in_size, DWORD timeout, void *sa)
{
    (void)timeout;
    char *u = wname ? tt_w2u(wname, -1) : NULL;
    const char *name = u ? strip_prefix(u) : NULL;
    if (!name || !*name) { free(u); tt_set_last_error(123 /* ERROR_INVALID_NAME */); return (HANDLE)(LONG_PTR)-1; }
    std::string path = pipe_path(name), pname = name;
    free(u);
    bool message = pipe_mode & 0x4;   /* PIPE_TYPE_MESSAGE */
    listener *l = NULL;
    {
        tt::ScopedLock lk(pipes_lock);
        for (listener *x : listeners) if (x->path == path) l = x;
        if (l) {
            if (open_mode & 0x00080000 /* FILE_FLAG_FIRST_PIPE_INSTANCE */) { tt_set_last_error(ERROR_ACCESS_DENIED); return (HANDLE)(LONG_PTR)-1; }
            if (l->max_inst != 255 && (DWORD)l->refs >= l->max_inst) { tt_set_last_error(ERROR_PIPE_BUSY_); return (HANDLE)(LONG_PTR)-1; }
            l->refs++;
        } else {
            if (alive(path, message) || alive(path, !message)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (HANDLE)(LONG_PTR)-1; }   /* another process owns it */
            unlink(path.c_str());
            int s = socket(AF_UNIX, (message ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            sockaddr_un a;
            if (s < 0 || !fill_addr(a, path) || bind(s, (sockaddr *)&a, sizeof a) || listen(s, 64)) {
                DWORD e = errno == EACCES ? ERROR_ACCESS_DENIED : 1450 /* ERROR_NO_SYSTEM_RESOURCES */;
                if (s >= 0) close(s);
                tt_set_last_error(e); return (HANDLE)(LONG_PTR)-1;
            }
            l = new listener{ path, s, 1, message, max_inst ? max_inst : 1 };
            listeners.push_back(l);
        }
    }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    o->u.file.fd = -1;
    o->u.file.overlapped = (open_mode & 0x40000000) != 0;
    o->u.file.pipe = new tt_pipe{ l, true, message, pipe_mode & 0x2 /* PIPE_READMODE_MESSAGE */, out_size, in_size, max_inst, pname };
    tt_set_last_error(0);
    return tt_handle_alloc_sa(o, sa);
}
static WINAPI HANDLE tt_CreateNamedPipeA(const char *name, DWORD om, DWORD pm, DWORD mi, DWORD os, DWORD is, DWORD to, void *sa)
{
    WCHAR *w = name ? tt_u2w(name, -1) : NULL;
    HANDLE h = tt_CreateNamedPipeW(w, om, pm, mi, os, is, to, sa);
    free(w);
    return h;
}
/* a waiting client: ERROR_PIPE_CONNECTED (Windows' answer when the client came first);
 * otherwise wait (synchronous handle) or pend (overlapped handle) */
static WINAPI BOOL tt_ConnectNamedPipe(HANDLE h, void *ov)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    if (!p || !p->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* the client came first: ERROR_PIPE_CONNECTED, or ERROR_NO_DATA when it has gone again (the
     * server must DisconnectNamedPipe; what it wrote can still be read) */
    auto came_first = [](int fd) {
        struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
        bool gone = poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP));
        tt_set_last_error(gone ? 232 /* ERROR_NO_DATA */ : ERROR_PIPE_CONNECTED_);
        return FALSE;
    };
    if (ref->u.file.fd >= 0) return came_first(ref->u.file.fd);
    if (ov) tt_overlapped_start(ov);
    int c = accept4(p->l->fd, NULL, NULL, SOCK_CLOEXEC);
    if (c >= 0) { ref->u.file.fd = c; return came_first(c); }
    if (ref->u.file.overlapped && ov) {
        if (!tt_async_accept(h, ref.get(), ov, p->l->fd)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt_set_last_error(997 /* ERROR_IO_PENDING */);
        return FALSE;
    }
    for (;;) {
        struct pollfd pf = { p->l->fd, POLLIN, 0 };
        if (poll(&pf, 1, -1) < 0 && errno != EINTR) { tt_set_last_error(ERROR_BROKEN_PIPE_); return FALSE; }
        c = accept4(p->l->fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) { ref->u.file.fd = c; break; }
        if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) { tt_set_last_error(ERROR_BROKEN_PIPE_); return FALSE; }
    }
    if (ov) tt_overlapped_complete(ref.get(), ov, 0, 0, true);
    return TRUE;
}
static WINAPI BOOL tt_DisconnectNamedPipe(HANDLE h)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    if (!p || !p->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_async_cancel_all(h, ref.get());
    int fd = ref->u.file.fd;
    if (fd < 0) { tt_set_last_error(ERROR_PIPE_LISTENING_); return FALSE; }
    ref->u.file.fd = -1;
    shutdown(fd, SHUT_RDWR);
    close(fd);
    return TRUE;
}

/* ================================================================== client */

HANDLE tt_pipe_open_client(const char *name, DWORD flags)
{
    std::string path = pipe_path(name);
    sockaddr_un a;
    if (!fill_addr(a, path)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return (HANDLE)(LONG_PTR)-1; }
    bool message = false;
    int s = -1, e = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        message = attempt == 1;
        s = socket(AF_UNIX, (message ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC, 0);
        if (s < 0) { e = errno; break; }
        if (!connect(s, (sockaddr *)&a, sizeof a)) { e = 0; break; }
        e = errno; close(s); s = -1;
        if (e != EPROTOTYPE) break;
    }
    if (s < 0) {
        tt_set_last_error(e == EAGAIN ? ERROR_PIPE_BUSY_ : e == EACCES ? ERROR_ACCESS_DENIED : ERROR_FILE_NOT_FOUND);
        return (HANDLE)(LONG_PTR)-1;
    }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    o->u.file.fd = s;
    o->u.file.overlapped = (flags & 0x40000000) != 0;
    o->u.file.pipe = new tt_pipe{ NULL, false, message, 0 /* byte read mode until SetNamedPipeHandleState */, 0, 0, 0, name };
    tt_set_last_error(0);
    return tt_handle_alloc(o);
}
static WINAPI BOOL tt_WaitNamedPipeW(const WCHAR *wname, DWORD timeout)
{
    char *u = wname ? tt_w2u(wname, -1) : NULL;
    const char *name = u ? strip_prefix(u) : NULL;
    std::string path = name ? pipe_path(name) : std::string();
    free(u);
    if (path.empty()) { tt_set_last_error(123); return FALSE; }
    /* an instance exists when the socket is alive; a listener with a backlog is always available.
     * No pipe of that name fails at once whatever the timeout, as on Windows (the timeout is for
     * busy instances). */
    (void)timeout;
    struct stat st;
    if (!stat(path.c_str(), &st) && S_ISSOCK(st.st_mode) && (alive(path, false) || alive(path, true))) return TRUE;
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}
static WINAPI BOOL tt_WaitNamedPipeA(const char *name, DWORD timeout) { WCHAR *w = name ? tt_u2w(name, -1) : NULL; BOOL r = tt_WaitNamedPipeW(w, timeout); free(w); return r; }

/* ================================================================== state and queries */

static WINAPI BOOL tt_SetNamedPipeHandleState(HANDLE h, DWORD *mode, DWORD *max_coll, DWORD *timeout)
{
    (void)max_coll; (void)timeout;
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_pipe *p = ref->u.file.pipe;
    if (mode && p) {
        if ((*mode & 0x2) && !p->message) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* message reads need a message pipe */
        p->read_mode = *mode & 0x2;
    }
    return TRUE;   /* anonymous pipes accept the call too */
}
static WINAPI BOOL tt_GetNamedPipeInfo(HANDLE h, DWORD *flags, DWORD *out_size, DWORD *in_size, DWORD *max_inst)
{
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_pipe *p = ref->u.file.pipe;
    if (flags) *flags = (p && p->server ? 1 /* PIPE_SERVER_END */ : 0) | (p && p->message ? 4 /* PIPE_TYPE_MESSAGE */ : 0);
    if (out_size) *out_size = p ? p->out_size : 4096;
    if (in_size) *in_size = p ? p->in_size : 4096;
    if (max_inst) *max_inst = p ? p->max_inst : 1;
    return TRUE;
}
static WINAPI BOOL tt_GetNamedPipeHandleStateW(HANDLE h, DWORD *state, DWORD *cur, DWORD *max_coll, DWORD *timeout, WCHAR *user, DWORD user_len)
{
    (void)user_len;
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_pipe *p = ref->u.file.pipe;
    if (state) *state = p ? p->read_mode : 0;
    if (cur) { tt::ScopedLock l(pipes_lock); *cur = p && p->l ? (DWORD)p->l->refs : 1; }
    if (max_coll) *max_coll = 0;
    if (timeout) *timeout = 0;
    if (user) user[0] = 0;
    return TRUE;
}
static DWORD peer_pid(HANDLE h, bool *ok)
{
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    struct ucred cr = {}; socklen_t l = sizeof cr;
    *ok = ref && ref->u.file.fd >= 0 && !getsockopt(ref->u.file.fd, SOL_SOCKET, SO_PEERCRED, &cr, &l);
    return (DWORD)cr.pid;
}
static WINAPI BOOL tt_GetNamedPipeClientProcessId(HANDLE h, ULONG *pid)
{
    bool ok; DWORD p = peer_pid(h, &ok);
    if (!ok || !pid) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *pid = p;
    return TRUE;
}
static WINAPI BOOL tt_GetNamedPipeServerProcessId(HANDLE h, ULONG *pid) { return tt_GetNamedPipeClientProcessId(h, pid); }
/* bytes available (and peeked) without consuming them; a closed writer is ERROR_BROKEN_PIPE */
static WINAPI BOOL tt_PeekNamedPipe(HANDLE h, void *buf, DWORD n, DWORD *read, DWORD *avail, DWORD *left)
{
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref || ref->u.file.fd < 0) { tt_set_last_error(ref ? ERROR_PIPE_LISTENING_ : ERROR_INVALID_HANDLE); return FALSE; }
    int fd = ref->u.file.fd, a = 0;
    if (ioctl(fd, FIONREAD, &a) < 0) a = 0;
    struct stat st; bool sock = !fstat(fd, &st) && S_ISSOCK(st.st_mode);
    if (!a) {
        struct pollfd pf = { fd, POLLIN, 0 };
        if (poll(&pf, 1, 0) == 1 && (pf.revents & POLLHUP)) { tt_set_last_error(ERROR_BROKEN_PIPE_); return FALSE; }
    }
    DWORD got = 0, msg_left = 0;
    if (buf && n && a && !sock && S_ISFIFO(st.st_mode)) {   /* an anonymous pipe: tee() copies without consuming */
        int t[2];
        if (!pipe2(t, O_CLOEXEC | O_NONBLOCK)) {
            DWORD want = n < (DWORD)a ? n : (DWORD)a;
            fcntl(t[1], F_SETPIPE_SZ, (int)(want < (1u << 20) ? want : (1u << 20)));   /* best effort: room for all of it */
            ssize_t c = tee(fd, t[1], want, SPLICE_F_NONBLOCK);
            if (c > 0) { ssize_t k = ::read(t[0], buf, (size_t)c); got = k > 0 ? (DWORD)k : 0; }
            close(t[0]); close(t[1]);
        }
    }
    if (buf && n && a && sock) {
        ssize_t r = recv(fd, buf, n, MSG_PEEK | MSG_DONTWAIT);
        got = r > 0 ? (DWORD)r : 0;
        if (ref->u.file.pipe && ref->u.file.pipe->message) {
            char c; ssize_t full = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT | MSG_TRUNC);
            if (full > (ssize_t)got) msg_left = (DWORD)(full - got);
        }
    }
    if (read) *read = got;
    if (avail) *avail = (DWORD)a;
    if (left) *left = msg_left;
    return TRUE;
}
typedef BOOL (WINAPI *rw_t)(HANDLE, void *, DWORD, DWORD *, void *);
static WINAPI BOOL tt_TransactNamedPipe(HANDLE h, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, void *ov)
{
    static rw_t wf = (rw_t)tt_builtin_lookup("kernel32", "WriteFile"), rf = (rw_t)tt_builtin_lookup("kernel32", "ReadFile");
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!p->read_mode) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* needs PIPE_READMODE_MESSAGE */
    DWORD w = 0, r = 0;
    if (!wf(h, in, in_len, &w, NULL)) return FALSE;
    BOOL ok = rf(h, out, out_len, &r, NULL);
    if (read) *read = r;
    if (ov) tt_overlapped_complete(ref.get(), ov, ok ? 0 : 0xC0000001, r, true);
    return ok;
}
static WINAPI BOOL tt_CallNamedPipeW(const WCHAR *name, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, DWORD timeout)
{
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static cf_t cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
    static ch_t ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!tt_WaitNamedPipeW(name, timeout)) return FALSE;
    HANDLE h = cf(name, 0xC0000000, 0, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
    if (h == (HANDLE)(LONG_PTR)-1) return FALSE;
    DWORD mode = 0x2;
    BOOL ok = tt_SetNamedPipeHandleState(h, &mode, NULL, NULL) && tt_TransactNamedPipe(h, in, in_len, out, out_len, read, NULL);
    DWORD e = tt_get_last_error();
    ch(h);
    tt_set_last_error(e);
    return ok;
}

/* CreateProcess inheritance of named pipe ends: a server instance travels as its listening
 * socket (flags 4), a client or connected end as its socket; flags 8: message pipe */
bool tt_pipe_inherit_info(tt_object *o, int *fd, std::string *path, uint32_t *flags)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p) return false;
    *flags = 16 | (p->message ? 8 : 0);   /* 16: a pipe end */
    if (p->server && o->u.file.fd < 0) { *fd = p->l->fd; *path = p->l->path; *flags |= 4; }
    else { *fd = o->u.file.fd; path->clear(); }
    *path += '\n'; *path += p->name;   /* "<socket path>\n<pipe name>" */
    return *fd >= 0;
}
tt_object *tt_pipe_inherited(int fd, const char *packed, uint32_t flags, bool overlapped)
{
    std::string sock = packed ? packed : "", pname;
    size_t nl = sock.find('\n');
    if (nl != std::string::npos) { pname = sock.substr(nl + 1); sock.resize(nl); }
    const char *path = sock.c_str();
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    o->u.file.overlapped = overlapped;
    bool message = flags & 8;
    if (flags & 4) {
        listener *l = new listener{ path ? path : "", fd, 1, message, 255 };
        { tt::ScopedLock lk(pipes_lock); listeners.push_back(l); }
        o->u.file.fd = -1;
        o->u.file.pipe = new tt_pipe{ l, true, message, message ? 2u : 0u, 4096, 4096, 255, pname };
    } else {
        o->u.file.fd = fd;
        o->u.file.pipe = new tt_pipe{ NULL, false, message, 0, 0, 0, 0, pname };
    }
    return o;
}

/* GetFileInformationByHandleEx on a pipe end (a waiting server instance has no fd):
 * FileBasicInfo (0), FileStandardInfo (1), FileNameInfo (2, "\<pipe name>" as NPFS reports it) */
bool tt_pipe_file_info(tt_object *o, int cls, void *buf, DWORD size, BOOL *ok)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p) return false;
    *ok = TRUE;
    uint8_t *b = (uint8_t *)buf;
    if (cls == 0 && size >= 40) { memset(b, 0, 40); *(DWORD *)(b + 32) = 0x80; /* FILE_ATTRIBUTE_NORMAL */ }
    else if (cls == 1 && size >= 24) { memset(b, 0, 24); *(LONGLONG *)b = p->in_size; *(DWORD *)(b + 16) = 1; }
    else if (cls == 2 && size >= 4) {
        std::string n = "\\" + p->name;
        WCHAR *w = tt_u2w(n.c_str(), -1); DWORD l = (DWORD)tt_wcslen(w) * 2;
        *(DWORD *)b = l;
        if (size < 4 + l) { *ok = FALSE; tt_set_last_error(ERROR_MORE_DATA); }
        else memcpy(b + 4, w, l);
        free(w);
    } else { *ok = FALSE; tt_set_last_error(ERROR_INVALID_PARAMETER); }
    return true;
}

TT_EXPORTS("kernel32", pipes,
    TT_X(CreateNamedPipeW), TT_X(CreateNamedPipeA), TT_X(ConnectNamedPipe), TT_X(DisconnectNamedPipe), TT_X(WaitNamedPipeW),
    TT_X(WaitNamedPipeA), TT_X(SetNamedPipeHandleState), TT_X(GetNamedPipeInfo), TT_X(GetNamedPipeHandleStateW),
    TT_X(GetNamedPipeClientProcessId), TT_X(GetNamedPipeServerProcessId), TT_X(PeekNamedPipe), TT_X(TransactNamedPipe),
    TT_X(CallNamedPipeW))
