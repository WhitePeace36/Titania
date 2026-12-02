/*
 * The handle broker: DuplicateHandle into and out of other Titania processes.
 *
 * Every process listens on an abstract Unix socket named after its pid ("titania-hb-<pid>",
 * same-user peers only). A request carries an object the way handle inheritance does (a record
 * plus an fd, SCM_RIGHTS): PUT installs it as a new handle in the receiving process and returns
 * the value, GET exports one of the receiver's handles (optionally closing it), CLOSE closes one.
 * The listener is a native thread: it allocates handles and objects, which touch no TEB.
 */
#include "titania.h"
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <signal.h>
#include <unistd.h>
#include <string>

extern bool tt_object_export(HANDLE h, tt_inherit_entry *e, int *fd, std::string *path);
extern tt_object *tt_object_import(const tt_inherit_entry *e, int fd, const char *path);
extern bool tt_xwin_serve_info(uint32_t hwnd, void *out, size_t n);   /* xwindow.cpp */
extern bool tt_xwin_serve_present(int sock, uint32_t hwnd);
extern bool tt_xwin_serve_messages(int sock);

namespace {
enum { HB_PUT = 1, HB_GET = 2, HB_CLOSE = 3, HB_WININFO = 4, HB_WINPRESENT = 5, HB_WINMSG = 6 };
struct hb_msg {
    uint32_t op, handle, flags, access;   /* flags: 1 inheritable, 2 close the source (GET) */
    int32_t status;                       /* reply: 0 or a Win32 error */
    tt_inherit_entry e;
    char path[1024];
};

socklen_t addr_of(pid_t pid, sockaddr_un *a)
{
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    int n = snprintf(a->sun_path + 1, sizeof a->sun_path - 1, "titania-hb-%d", (int)pid);   /* abstract: no file */
    return (socklen_t)(offsetof(sockaddr_un, sun_path) + 1 + n);
}
bool send_msg(int s, const hb_msg &m, int fd)
{
    iovec v = { (void *)&m, sizeof m };
    msghdr h = {}; h.msg_iov = &v; h.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))] = {};
    if (fd >= 0) {
        h.msg_control = ctl; h.msg_controllen = sizeof ctl;
        cmsghdr *c = CMSG_FIRSTHDR(&h);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    ssize_t r;
    do r = sendmsg(s, &h, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof m;
}
bool recv_msg(int s, hb_msg *m, int *fd)
{
    *fd = -1;
    iovec v = { m, sizeof *m };
    msghdr h = {}; h.msg_iov = &v; h.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))];
    h.msg_control = ctl; h.msg_controllen = sizeof ctl;
    ssize_t r;
    do r = recvmsg(s, &h, MSG_CMSG_CLOEXEC); while (r < 0 && errno == EINTR);
    for (cmsghdr *c = CMSG_FIRSTHDR(&h); c; c = CMSG_NXTHDR(&h, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) memcpy(fd, CMSG_DATA(c), sizeof(int));
    if (r != (ssize_t)sizeof *m) { if (*fd >= 0) close(*fd); *fd = -1; return false; }
    m->path[sizeof m->path - 1] = 0;
    return true;
}

/* true: the connection was handed over (HB_WINPRESENT) and must stay open */
bool serve(int c)
{
    ucred cr; socklen_t cl = sizeof cr;
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || cr.uid != getuid()) return false;
    hb_msg m; int fd;
    if (!recv_msg(c, &m, &fd)) return false;
    hb_msg r = {}; r.op = m.op;
    int out_fd = -1;
    switch (m.op) {
    case HB_PUT: {
        tt_object *o = tt_object_import(&m.e, fd, m.path[0] ? m.path : NULL);
        fd = -1;
        HANDLE h = o ? tt_handle_alloc(o) : NULL;
        if (!h) { if (o) tt_object_release(o); r.status = ERROR_NOT_ENOUGH_MEMORY; break; }
        if (m.flags & 1) tt_handle_set_flags(h, 1, 1);
        if (m.access) tt_handle_set_access(h, m.access);
        r.handle = (uint32_t)(uintptr_t)h;
        break;
    }
    case HB_GET: {
        std::string path;
        /* pseudo handles never come here (DuplicateHandle resolves them in the caller): this native thread
         * has no TEB to resolve "current thread" against */
        if (m.handle >= 0xFFFFFFFAu) { r.status = ERROR_INVALID_HANDLE; break; }
        if (!tt_object_export((HANDLE)(uintptr_t)m.handle, &r.e, &out_fd, &path)) { r.status = ERROR_INVALID_HANDLE; break; }
        snprintf(r.path, sizeof r.path, "%s", path.c_str());
        if (m.flags & 2) tt_handle_close((HANDLE)(uintptr_t)m.handle);
        break;
    }
    case HB_CLOSE:
        r.status = m.handle >= 0xFFFFFFFAu ? ERROR_INVALID_HANDLE : tt_handle_close((HANDLE)(uintptr_t)m.handle) ? 0 : ERROR_INVALID_HANDLE;
        break;
    case HB_WININFO:   /* one of our windows, for another process (xwindow.cpp) */
        r.status = tt_xwin_serve_info(m.handle, r.path, sizeof r.path) ? 0 : 1400 /* ERROR_INVALID_WINDOW_HANDLE */;
        break;
    case HB_WINPRESENT:   /* another process presents into one of our windows: the connection becomes its channel */
        if (fd >= 0) close(fd);
        if (!tt_xwin_serve_info(m.handle, r.path, sizeof r.path)) { r.status = 1400; send_msg(c, r, -1); return false; }
        if (!send_msg(c, r, -1)) return false;
        return tt_xwin_serve_present(c, m.handle);
    case HB_WINMSG:   /* another process talks to our windows (messages, queries): the connection gets a thread of its own */
        if (fd >= 0) close(fd);
        if (!send_msg(c, r, -1)) return false;
        return tt_xwin_serve_messages(c);
    default: r.status = ERROR_INVALID_PARAMETER;
    }
    if (fd >= 0) close(fd);
    send_msg(c, r, out_fd);
    if (out_fd >= 0) close(out_fd);
    return false;
}
void *listener(void *arg)
{
    int s = (int)(intptr_t)arg;
    pthread_setname_np(pthread_self(), "tt-hbroker");
    for (;;) {
        int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; return NULL; }
        if (!serve(c)) close(c);
    }
}
int call(pid_t pid, const hb_msg &m, int fd, hb_msg *reply, int *reply_fd, int *keep = NULL)
{
    *reply_fd = -1;   /* callers close it on every path, also when no reply came */
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return ERROR_NOT_ENOUGH_MEMORY;
    sockaddr_un a; socklen_t al = addr_of(pid, &a);
    /* a process we just created may not listen yet: retry while it exists */
    int tries = 0;
    while (connect(s, (sockaddr *)&a, al)) {
        if (errno != ECONNREFUSED || kill(pid, 0) || ++tries > 500) { close(s); return ERROR_INVALID_HANDLE; }   /* not a Titania process (or gone) */
        usleep(10000);
    }
    bool ok = send_msg(s, m, fd) && recv_msg(s, reply, reply_fd);
    if (keep && ok && !reply->status) *keep = s; else close(s);
    return ok ? reply->status : 109 /* ERROR_BROKEN_PIPE */;
}
}

/* started early in every process, before the parent can duplicate anything into it */
void tt_hbroker_start(void)
{
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return;
    sockaddr_un a; socklen_t al = addr_of(getpid(), &a);
    if (bind(s, (sockaddr *)&a, al) || listen(s, 16)) { close(s); return; }
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 << 10);
    if (pthread_create(&t, &at, listener, (void *)(intptr_t)s)) close(s);
    pthread_attr_destroy(&at);
}

/* one of our handles into another process; the new value there, or 0 with *err */
uint32_t tt_hbroker_put(pid_t pid, HANDLE h, DWORD access, bool inherit, DWORD *err)
{
    hb_msg m = {}; int fd; std::string path;
    if (!tt_object_export(h, &m.e, &fd, &path)) { *err = ERROR_INVALID_HANDLE; return 0; }
    m.op = HB_PUT; m.flags = inherit ? 1 : 0; m.access = access ? access : m.e.pad;
    snprintf(m.path, sizeof m.path, "%s", path.c_str());
    hb_msg r; int rfd;
    *err = (DWORD)call(pid, m, fd, &r, &rfd);
    if (fd >= 0) close(fd);
    if (rfd >= 0) close(rfd);
    return *err ? 0 : r.handle;
}
/* another process's handle as a new object here (with its granted access), or NULL with *err */
tt_object *tt_hbroker_get(pid_t pid, uint32_t handle, bool close_source, DWORD *access, DWORD *err)
{
    hb_msg m = {}; m.op = HB_GET; m.handle = handle; m.flags = close_source ? 2 : 0;
    hb_msg r; int fd;
    *err = (DWORD)call(pid, m, -1, &r, &fd);
    if (*err) { if (fd >= 0) close(fd); return NULL; }
    *access = r.e.pad;
    tt_object *o = tt_object_import(&r.e, fd, r.path[0] ? r.path : NULL);
    if (!o) *err = ERROR_INVALID_HANDLE;
    return o;
}
bool tt_hbroker_close(pid_t pid, uint32_t handle, DWORD *err)
{
    hb_msg m = {}; m.op = HB_CLOSE; m.handle = handle;
    hb_msg r; int fd;
    *err = (DWORD)call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    return !*err;
}

/* windows of other processes (xwindow.cpp): a fixed-size answer about one window, or a channel to
 * present into it (the connected socket, -1 on failure); the answer is copied to out in both cases */
bool tt_hbroker_window_info(pid_t pid, uint32_t hwnd, void *out, size_t n)
{
    hb_msg m = {}; m.op = HB_WININFO; m.handle = hwnd;
    hb_msg r; int fd;
    int err = call(pid, m, -1, &r, &fd);
    if (fd >= 0) close(fd);
    if (err) return false;
    memcpy(out, r.path, n < sizeof r.path ? n : sizeof r.path);
    return true;
}
int tt_hbroker_window_channel(pid_t pid, uint32_t hwnd, void *out, size_t n)
{
    hb_msg m = {}; m.op = HB_WINPRESENT; m.handle = hwnd;
    hb_msg r; int fd, s = -1;
    int err = call(pid, m, -1, &r, &fd, &s);
    if (fd >= 0) close(fd);
    if (err) return -1;
    memcpy(out, r.path, n < sizeof r.path ? n : sizeof r.path);
    return s;
}
/* a connection for messages to another process's windows (xwindow.cpp), -1 on failure */
int tt_hbroker_window_messages(pid_t pid)
{
    hb_msg m = {}; m.op = HB_WINMSG;
    hb_msg r; int fd, s = -1;
    int err = call(pid, m, -1, &r, &fd, &s);
    if (fd >= 0) close(fd);
    return err ? -1 : s;
}
