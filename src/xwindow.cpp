/*
 * Windows of other processes.
 *
 * Windows has one window manager per session, so an HWND means the same window in every process:
 * IsWindow, GetClientRect or GetWindowThreadProcessId work on other processes' windows, and a
 * process may present into another one's window. Multi-process programs depend on it: Chromium's
 * GPU process renders into the browser process's window with a DXGI swap chain (ANGLE on
 * D3D11), and it treats a window it cannot use as a fatal error.
 *
 * Titania keeps window state in the owning process (no server). What is shared:
 *   - the HWND table (/dev/shm/titania-<uid>-hwnd, per pid namespace: tt_session_shm_name): index -> owner pid, thread,
 *     generation. HWND values are allocated from it, so they are unique in the session and
 *     IsWindow/GetWindowThreadProcessId on another process's window need no round trip;
 *   - queries (GetClientRect, styles, visibility, ...): asked from the owner through its handle
 *     broker socket (hbroker.cpp), answered by a native thread from the owner's window table;
 *   - presentation: a channel to the owner over the same socket. The presenter (vulkan.cpp:
 *     swapchains on another process's HWND) renders into dmabufs and passes them over; the owner
 *     wraps them as wl_buffers (zwp_linux_dmabuf_v1) and attaches them to the window's content
 *     subsurface, the one its own swapchains would use: zero copies, as for local swapchains.
 */
#include "xwindow.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <deque>
#include <vector>

extern bool tt_hbroker_window_info(pid_t pid, uint32_t hwnd, void *out, size_t n);
extern int tt_hbroker_window_channel(pid_t pid, uint32_t hwnd, void *out, size_t n);
extern int tt_hbroker_window_messages(pid_t pid);
static_assert(sizeof(tt_xwin_info) <= 1024, "fits the broker's reply");
static_assert(sizeof(tt_xp_msg) == 56 && offsetof(tt_xp_msg, point) == 40, "one layout for 32- and 64-bit processes");
static_assert(sizeof(tt_xwin_info) == 104 && offsetof(tt_xwin_info, id) == 80, "one layout for 32- and 64-bit processes");

/* ------------------------------------------------------------------ the session's HWND table */

namespace {
/* word: pid (bits 0-31) | generation (32-47); generation 0 = never used */
struct xw_slot { uint64_t word; uint32_t tid, pad; };
xw_slot *table;
int table_state;   /* 0 not tried, 1 mapped, -1 unavailable */
pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;

bool table_ready()
{
    int s = __atomic_load_n(&table_state, __ATOMIC_ACQUIRE);
    if (s) return s > 0;
    tt::ScopedLock l(table_lock);
    if (table_state) return table_state > 0;
    char name[96]; tt_session_shm_name(name, sizeof name, "hwnd");
    int fd = shm_open(name, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    size_t size = sizeof(xw_slot) * TT_XWIN_MAX;
    void *p = MAP_FAILED;
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && (size_t)st.st_size < size && ftruncate(fd, (off_t)size)) { close(fd); fd = -1; }
        if (fd >= 0) { p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); close(fd); }
    }
    if (p == MAP_FAILED) { tt_log("windows: no shared HWND table (%s); HWNDs are per process\n", strerror(errno)); __atomic_store_n(&table_state, -1, __ATOMIC_RELEASE); return false; }
    table = (xw_slot *)p;
    __atomic_store_n(&table_state, 1, __ATOMIC_RELEASE);
    return true;
}
bool pid_alive(uint32_t pid) { return pid == (uint32_t)getpid() || kill((pid_t)pid, 0) == 0 || errno != ESRCH; }
const int RESERVED_DESKTOP = 4;   /* GetDesktopWindow() is 0x10010 in every process */
}

/* Tables whose entries name their owner by pid are per pid namespace. A process in another one (a sandbox
 * started with --unshare-pid, a container) sharing /dev/shm sees the others' pids as gone and took their
 * live slots: the HWND table handed the index of a live window out again and the owner's next CreateWindow
 * replaced it (windows vanished: IsWindow false, ERROR_INVALID_WINDOW_HANDLE right after creation), while
 * pid 3 there was a kernel thread here and its slots were never freed. Processes of different pid namespaces
 * cannot signal each other either, so they share no HWNDs. The first namespace keeps the plain name. */
void tt_session_shm_name(char *out, size_t n, const char *what)
{
    static unsigned long my_ns;   /* (written once with the same value by any thread: harmless) */
    if (!my_ns) { struct stat st; my_ns = stat("/proc/self/ns/pid", &st) ? 1 : (unsigned long)st.st_ino; }
    /* the first pid namespace has the fixed inode 0xEFFFFFFC (PROC_PID_INIT_INO); no /proc: the plain name */
    if (my_ns == 0xEFFFFFFCul || my_ns == 1) snprintf(out, n, "/titania-%u-%s", (unsigned)getuid(), what);
    else snprintf(out, n, "/titania-%u-pidns%lu-%s", (unsigned)getuid(), my_ns, what);
}

static int steal_hint;   /* tt_xwin_test_steal */

int tt_xwin_index(HWND h)
{
    uint32_t v = (uint32_t)(uintptr_t)h, gen = v >> 16;
    if (!gen || gen > 0x7FFF || (v & 3)) return -1;
    int i = (int)((v & 0xFFFF) >> 2);
    return i < TT_XWIN_MAX ? i : -1;
}

HWND tt_xwin_alloc(uint32_t tid, int *index)
{
    if (!table_ready()) return NULL;
    uint32_t me = (uint32_t)getpid();
    int hint = __atomic_exchange_n(&steal_hint, 0, __ATOMIC_ACQ_REL);
    for (int i = hint ? hint : 1; i < TT_XWIN_MAX; i = hint ? (hint = 0, 1) : i + 1) {
        if (i == RESERVED_DESKTOP) continue;
        uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
        uint32_t pid = (uint32_t)w;
        if (pid && (pid == me || pid_alive(pid))) continue;
        uint32_t gen = (uint32_t)(w >> 32) & 0xFFFF;
        gen = gen % 0x7FFF + 1;   /* 1..0x7FFF: positive 32-bit values */
        uint64_t n = me | ((uint64_t)gen << 32);
        if (!__atomic_compare_exchange_n(&table[i].word, &w, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { i--; continue; }   /* raced: look again */
        __atomic_store_n(&table[i].tid, tid, __ATOMIC_RELEASE);
        *index = i;
        return (HWND)(uintptr_t)((gen << 16) | ((uint32_t)i << 2));
    }
    return NULL;
}

/* test hook: h's slot is free again (as after another pid namespace's process took it and let it go), and the
 * next allocation looks there first */
bool tt_xwin_test_steal(HWND h)
{
    int i = tt_xwin_index(h);
    if (i <= 0 || !table_ready()) return false;
    uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
    if ((uint32_t)w != (uint32_t)getpid()) return false;
    __atomic_store_n(&table[i].word, w & ~0xFFFFFFFFull, __ATOMIC_RELEASE);
    __atomic_store_n(&steal_hint, i, __ATOMIC_RELEASE);
    return true;
}

void tt_xwin_free(HWND h)
{
    int i = tt_xwin_index(h);
    if (i < 0 || !table_ready()) return;
    uint64_t w = ((uint64_t)((uint32_t)(uintptr_t)h >> 16) << 32) | (uint32_t)getpid();
    __atomic_compare_exchange_n(&table[i].word, &w, w & ~0xFFFFFFFFull, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

pid_t tt_xwin_owner(HWND h, uint32_t *tid)
{
    int i = tt_xwin_index(h);
    if (i < 0 || i == RESERVED_DESKTOP || !table_ready()) return 0;
    uint64_t w = __atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
    uint32_t pid = (uint32_t)w, gen = (uint32_t)(w >> 32) & 0xFFFF;
    if (!pid || pid == (uint32_t)getpid() || gen != ((uint32_t)(uintptr_t)h >> 16) || !pid_alive(pid)) return 0;
    if (tid) *tid = __atomic_load_n(&table[i].tid, __ATOMIC_ACQUIRE);
    return (pid_t)pid;
}

bool tt_xwin_query(HWND h, tt_xwin_info *info)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    if (!pid) return false;
    bool ok = tt_hbroker_window_info(pid, (uint32_t)(uintptr_t)h, info, sizeof *info);
    return ok;
}

/* hbroker.cpp, on its listener thread (native: no TEB) */
bool tt_xwin_serve_info(uint32_t hwnd, void *out, size_t n)
{
    tt_xwin_info i = {};
    if (!tt_xwin_local_info((HWND)(uintptr_t)hwnd, &i)) return false;
    memcpy(out, &i, n < sizeof i ? n : sizeof i);
    return true;
}

/* ------------------------------------------------------------------ messages between processes */

namespace {
/* the calling thread's connections (a thread talks to few processes); busy: a request waits on it */
struct xm_conn { pid_t pid; int fd; bool busy; };
__thread xm_conn xm_conns[8];
__thread unsigned xm_next;
}

int tt_xm_acquire(pid_t pid)
{
    for (xm_conn &c : xm_conns) if (c.pid == pid && c.fd > 0 && !c.busy) { c.busy = true; return c.fd; }
    int fd = tt_hbroker_window_messages(pid);
    if (fd < 0) return -1;
    xm_conn *slot = NULL;
    for (xm_conn &c : xm_conns) if (c.fd <= 0) { slot = &c; break; }
    for (unsigned k = 0; !slot && k < 8; k++) { xm_conn &c = xm_conns[xm_next++ % 8]; if (!c.busy) { close(c.fd); slot = &c; } }   /* an idle one goes */
    if (slot) { slot->pid = pid; slot->fd = fd; slot->busy = true; }
    return fd;   /* all busy (deep nesting): a connection for this request only */
}
void tt_xm_release(int fd, bool ok)
{
    for (xm_conn &c : xm_conns) if (c.fd == fd) {
        c.busy = false;
        if (!ok) { close(fd); c.fd = 0; c.pid = 0; }
        return;
    }
    close(fd);
}
void tt_xm_thread_exit(void)
{
    for (xm_conn &c : xm_conns) if (c.fd > 0) { close(c.fd); c.fd = 0; c.pid = 0; c.busy = false; }
}
void tt_xwin_pids(std::vector<pid_t> *out)
{
    if (!table_ready()) return;
    uint32_t me = (uint32_t)getpid();
    for (int i = 1; i < TT_XWIN_MAX; i++) {
        uint32_t pid = (uint32_t)__atomic_load_n(&table[i].word, __ATOMIC_ACQUIRE);
        if (!pid || pid == me) continue;
        bool seen = false;
        for (pid_t p : *out) if ((uint32_t)p == pid) { seen = true; break; }
        if (!seen && pid_alive(pid)) out->push_back((pid_t)pid);
    }
}

bool tt_xm_write(int fd, const tt_xm_hdr *h, const void *data, size_t n)
{
    tt_xm_hdr x = *h;
    x.len = (uint32_t)n; x.flags &= ~XMF_MEMFD;
    int mfd = -1;
    iovec v[2] = { { &x, sizeof x }, { (void *)data, 0 } };
    if (n > TT_XM_INLINE) {   /* too big for one packet: a memfd */
        mfd = memfd_create("titania-xmsg", MFD_CLOEXEC);
        if (mfd < 0) return false;
        size_t done = 0;
        while (done < n) { ssize_t k = write(mfd, (const char *)data + done, n - done); if (k < 0 && errno == EINTR) continue; if (k <= 0) { close(mfd); return false; } done += (size_t)k; }
        x.flags |= XMF_MEMFD;
    } else v[1].iov_len = n;
    msghdr m = {}; m.msg_iov = v; m.msg_iovlen = 2;
    char ctl[CMSG_SPACE(sizeof(int))] = {};
    if (mfd >= 0) {
        m.msg_control = ctl; m.msg_controllen = sizeof ctl;
        cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &mfd, sizeof mfd);
    }
    ssize_t r;
    do r = sendmsg(fd, &m, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    if (mfd >= 0) close(mfd);
    return r == (ssize_t)(sizeof x + v[1].iov_len);
}

bool tt_xm_read(int fd, tt_xm_hdr *h, std::vector<uint8_t> *out)
{
    out->resize(sizeof *h + TT_XM_INLINE);
    iovec v = { out->data(), out->size() };
    msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))];
    m.msg_control = ctl; m.msg_controllen = sizeof ctl;
    ssize_t r;
    do r = recvmsg(fd, &m, MSG_CMSG_CLOEXEC); while (r < 0 && errno == EINTR);
    int mfd = -1;
    for (cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) { if (mfd >= 0) close(mfd); memcpy(&mfd, CMSG_DATA(c), sizeof mfd); }
    if (r < (ssize_t)sizeof *h || (m.msg_flags & MSG_TRUNC)) { if (mfd >= 0) close(mfd); out->clear(); return false; }
    memcpy(h, out->data(), sizeof *h);
    if (h->flags & XMF_MEMFD) {
        struct stat st;
        if (mfd < 0 || fstat(mfd, &st) || (uint64_t)st.st_size != h->len) { if (mfd >= 0) close(mfd); out->clear(); return false; }
        out->resize(h->len);
        size_t done = 0;
        while (done < h->len) { ssize_t k = pread(mfd, out->data() + done, h->len - done, (off_t)done); if (k < 0 && errno == EINTR) continue; if (k <= 0) break; done += (size_t)k; }
        close(mfd);
        if (done != h->len) { out->clear(); return false; }
        h->flags &= ~XMF_MEMFD;
        return true;
    }
    if (mfd >= 0) close(mfd);
    if ((size_t)r - sizeof *h != h->len) { out->clear(); return false; }
    out->erase(out->begin(), out->begin() + sizeof *h);
    out->resize(h->len);
    return true;
}

/* the owner's side: one native thread per connection, requests answered in order */
static void *xm_thread(void *arg)
{
    int sock = (int)(intptr_t)arg;
    pthread_setname_np(pthread_self(), "tt-xmsg");
    std::vector<uint8_t> in, out;
    tt_xm_hdr h;
    while (tt_xm_read(sock, &h, &in)) {
        tt_xm_hdr r = {}; r.op = h.op; r.hwnd = h.hwnd; r.msg = h.msg;
        out.clear();
        tt_user_xm_serve(&h, in.data(), in.size(), &r, &out, sock);
        if (r.op && !tt_xm_write(sock, &r, out.data(), out.size())) break;   /* op 0: answered already (by the window's thread) */
    }
    close(sock);
    return NULL;
}
bool tt_xwin_serve_messages(int sock)
{
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
    bool ok = pthread_create(&t, &at, xm_thread, (void *)(intptr_t)sock) == 0;
    pthread_attr_destroy(&at);
    return ok;
}

/* ------------------------------------------------------------------ channel messages */

bool tt_xp_send(int sock, const void *msg, size_t n, int fd)
{
    iovec v = { (void *)msg, n };
    msghdr h = {}; h.msg_iov = &v; h.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))] = {};
    if (fd >= 0) {
        h.msg_control = ctl; h.msg_controllen = sizeof ctl;
        cmsghdr *c = CMSG_FIRSTHDR(&h);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    ssize_t r;
    do r = sendmsg(sock, &h, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    return r == (ssize_t)n;
}
ssize_t tt_xp_recv(int sock, void *msg, size_t n, int *fd, int timeout_ms)
{
    if (fd) *fd = -1;
    pollfd p = { sock, POLLIN, 0 };
    int k;
    do k = poll(&p, 1, timeout_ms); while (k < 0 && errno == EINTR);
    if (k == 0) return 0;
    if (k < 0) return -1;
    iovec v = { msg, n };
    msghdr h = {}; h.msg_iov = &v; h.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))];
    h.msg_control = ctl; h.msg_controllen = sizeof ctl;
    ssize_t r;
    do r = recvmsg(sock, &h, MSG_CMSG_CLOEXEC); while (r < 0 && errno == EINTR);
    for (cmsghdr *c = CMSG_FIRSTHDR(&h); c; c = CMSG_NXTHDR(&h, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int f; memcpy(&f, CMSG_DATA(c), sizeof f);
            if (fd) *fd = f; else close(f);
        }
    return r > 0 ? r : -1;
}

uint32_t tt_xp_pick_modifiers(const tt_xp_formats *f, uint32_t format, const uint64_t *ours, uint32_t n, uint64_t *out, uint32_t *nscan)
{
    uint32_t count = f->count < TT_XP_MAX_FORMATS ? f->count : TT_XP_MAX_FORMATS, k = 0, ks = 0;
    if (nscan) *nscan = 0;
    if (!count) { for (uint32_t i = 0; i < n; i++) out[i] = ours[i]; return n; }   /* no dmabuf list: the device's choice */
    /* in the owner's order of preference; the scan-out ones are gathered at the front */
    for (uint32_t i = 0; i < count; i++) {
        if (f->f[i].format != format) continue;
        bool mine = false, dup = false;
        for (uint32_t j = 0; j < n && !mine; j++) mine = ours[j] == f->f[i].modifier;
        for (uint32_t j = 0; j < k && !dup; j++) dup = out[j] == f->f[i].modifier;
        if (!mine || dup || k >= n) continue;
        if (f->f[i].flags & XPF_SCANOUT) { for (uint32_t j = k; j > ks; j--) out[j] = out[j - 1]; out[ks++] = f->f[i].modifier; k++; }
        else out[k++] = f->f[i].modifier;
    }
    if (nscan) *nscan = ks;
    return k;
}

bool tt_xp_suboptimal(const tt_xp_formats *f, uint32_t format, const uint64_t *ours, uint32_t n, uint64_t modifier, bool scanout_refused)
{
    if (!f->count || !n) return false;
    std::vector<uint64_t> m(n);
    uint32_t ks = 0, k = tt_xp_pick_modifiers(f, format, ours, n, m.data(), &ks);
    if (!k) return false;   /* nothing a new swapchain could be made with: this one is the best there is */
    bool listed = false, scan = false;
    for (uint32_t i = 0; i < k && !listed; i++) if (m[i] == modifier) { listed = true; scan = i < ks; }
    if (!listed) return true;                    /* the compositor does not take this modifier any more */
    return ks && !scan && !scanout_refused;      /* it could scan out other modifiers the device has */
}

bool tt_xp_explicit_sync(void)
{
    static int state;   /* 0 not read, 1 on, 2 off */
    int v = __atomic_load_n(&state, __ATOMIC_RELAXED);
    if (!v) { const char *e = getenv("TITANIA_EXPLICIT_SYNC"); v = e && !strcmp(e, "0") ? 2 : 1; __atomic_store_n(&state, v, __ATOMIC_RELAXED); }
    return v == 1;
}

bool tt_xp_stats(void)
{
    static int state;   /* 0 not read, 1 on, 2 off */
    int v = __atomic_load_n(&state, __ATOMIC_RELAXED);
    if (!v) { const char *e = getenv("TITANIA_XP_STATS"); v = e && *e && strcmp(e, "0") ? 1 : 2; __atomic_store_n(&state, v, __ATOMIC_RELAXED); }
    return v == 1;
}

int tt_xwin_channel(HWND h, tt_xwin_info *info)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    if (!pid) return -1;
    tt_xwin_info tmp;
    return tt_hbroker_window_channel(pid, (uint32_t)(uintptr_t)h, info ? info : &tmp, sizeof tmp);
}

/* ------------------------------------------------------------------ the owner's side of a channel */

namespace {
struct channel;
struct remote_buf {
    uint32_t id;
    struct wl_buffer *buf;
    int w, h;
    channel *c;
    bool alive;   /* false once the channel is gone: a late release event sends nothing */
    struct wp_linux_drm_syncobj_timeline_v1 *release;   /* explicit sync: the compositor signals its points, not us */
};
struct frame { uint32_t id; uint64_t point, stamp; };
/* TITANIA_XP_STATS: from vkQueuePresentKHR in the presenter to the commit and to the screen (ns) */
struct latency { uint64_t n, sum, min, max; void add(uint64_t v) { if (!n || v < min) min = v; if (v > max) max = v; sum += v; n++; } };
/* Frames are paced like a swapchain on this window would be: one buffer goes to the compositor
 * per frame callback; FIFO presents queue behind it, MAILBOX keeps only the newest, IMMEDIATE
 * replaces at once. A window that gets no frame callbacks (hidden, occluded) still moves on after
 * a while, so the presenter never blocks for good. State under tt_wl_lock. */
struct channel {
    int sock; HWND hwnd; std::vector<remote_buf *> bufs;
    std::deque<frame> queue;
    bool in_flight, closed;
    uint64_t flight_since, generation;
    struct wp_linux_drm_syncobj_timeline_v1 *acquire;   /* explicit sync: the presenter's rendering */
    uint64_t formats_key, formats_checked;   /* the list XP_FORMATS had; when it was last compared (ms) */
    latency to_commit, to_screen; uint64_t discarded, sync_frames;
    bool offered;                            /* XP_FORMATS offered explicit sync */
    uint64_t modifier; uint32_t resent;      /* the images' modifier; how often the list was sent again */
    /* a frame that cannot be committed while a presenter of this process has the content surface:
     * it goes back when a frame's time has passed, so its presenter is still paced */
    frame parked; bool has_parked;
    /* XP_RELEASE and XP_SUBOPTIMAL the presenter's socket had no room for: it only reads when it
     * acquires, and a release that got lost would lose the image for good */
    std::deque<tt_xp_msg> outq;
    bool broken = false;        /* too much waiting to go out: the channel thread closes it */
    bool had_acquire = false;   /* an acquire timeline arrived: the swapchain is explicitly synchronised */
    bool told = false; uint64_t tell_since = 0;   /* XP_SUBOPTIMAL was said (a swapchain stays suboptimal: once is enough); since when there is a reason to */
    /* for tests (tt_xp_owner_info): frames committed, parked frames sent back and the shortest time
     * one was held (ms), sends that found the socket full */
    uint64_t committed = 0, park_back = 0, park_min = 0, send_full = 0;
};
/* every channel there ever was (they are never freed); under tt_wl_lock */
std::vector<channel *> channels;
uint64_t now_ms() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
/* Messages to the presenter, under tt_wl_lock. They never block (the presenter may not be reading)
 * and are never dropped: what does not fit waits in the channel and goes out in order, tried again
 * with everything the channel thread does. */
void flush_out(channel *c)
{
    while (!c->closed && !c->outq.empty()) {
        if (send(c->sock, &c->outq.front(), sizeof(tt_xp_msg), MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) { c->send_full++; return; }
            if (errno == EPIPE || errno == ECONNRESET || errno == ENOTCONN) c->outq.clear();   /* the presenter is gone */
            return;   /* anything else (no memory for it now): again later, nothing is dropped */
        }
        c->outq.pop_front();
    }
}
/* a presenter that makes us answer and never reads (not ours: it reads with every acquire) must
 * not make the queue grow for good: at this many waiting messages the channel is given up */
enum { OUTQ_MAX = 4096 };
void post(channel *c, const tt_xp_msg &m)
{
    if (c->closed || c->broken) return;
    c->outq.push_back(m);
    flush_out(c);
    if (c->outq.size() > OUTQ_MAX) { c->broken = true; c->outq.clear(); }
}

/* the compositor gave a buffer back (Wayland event thread) */
void buffer_released(void *data)
{
    remote_buf *b = (remote_buf *)data;
    tt_wl_lock();
    /* with explicit sync the release point says it, per commit; wl_buffer.release (if it comes at
     * all) cannot tell which commit it means and would free an image that is on screen again */
    if (b->alive && !b->release) { tt_xp_msg m = {}; m.op = XP_RELEASE; m.id = b->id; post(b->c, m); }
    tt_wl_unlock();
}
/* a frame that was not committed goes straight back */
void release_now(channel *c, const frame &f) { tt_xp_msg m = {}; m.op = XP_RELEASE; m.id = f.id; m.point = f.point; post(c, m); }
remote_buf *find(channel *c, uint32_t id) { for (remote_buf *b : c->bufs) if (b->id == id && b->alive) return b; return NULL; }
void frame_done(void *data);
uint64_t now_ns() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
/* TITANIA_XP_STATS: the compositor showed a frame, or never will (Wayland event thread; the channel is never freed) */
struct shown_frame { struct channel *c; uint64_t stamp; };
void frame_shown(void *data, int64_t ns)
{
    shown_frame *s = (shown_frame *)data;
    tt_wl_lock();
    if (ns > 0 && (uint64_t)ns >= s->stamp) s->c->to_screen.add((uint64_t)ns - s->stamp); else s->c->discarded++;
    tt_wl_unlock();
    delete s;
}
void unpark(channel *c)
{
    if (!c->has_parked) return;
    c->has_parked = false;
    uint64_t held = now_ms() - c->flight_since;
    if (!c->park_back++ || held < c->park_min) c->park_min = held;
    release_now(c, c->parked);
}
/* under tt_wl_lock; true: the frame is in flight (committed, or parked for a frame's time) */
bool show(channel *c, const frame &f)
{
    if (c->closed) return false;
    tt_window *w = tt_window_get(c->hwnd);
    remote_buf *b = find(c, f.id);
    unpark(c);
    c->in_flight = false;
    if (!w || !b || !b->buf) { release_now(c, f); return false; }
    /* A presenter of this process (Vulkan WSI, EGL) has the content surface and, with
     * linux-drm-syncobj-v1, the surface's one syncobj object: a commit of ours without points would be
     * the protocol error no_acquire_point and cost this process its compositor connection, and with
     * points we would need that object. Nothing of another process is committed meanwhile. Sending
     * such frames back at once (as happened to explicitly synchronised ones when a presenter appeared
     * under a running swapchain) left their presenter spinning; they are held for a frame's time. */
    if (tt_wl_remote_blocked(w)) {
        c->parked = f; c->has_parked = true;
        c->in_flight = true; c->flight_since = now_ms();
        return true;
    }
    /* a point goes with the timelines and the timelines with a point: anything else is a presenter's
     * mistake, and committing it would be a protocol error (or a frame shown before it is rendered) */
    bool sync = f.point != 0;
    if (sync != (b->release != NULL) || (sync && !c->acquire)) { release_now(c, f); return false; }
    tt_wl_frame wf = { c->acquire, b->release, f.point, NULL, NULL };
    bool timed = f.stamp != 0;   /* TITANIA_XP_STATS in the presenter */
    shown_frame *sf = timed ? new shown_frame{ c, f.stamp } : NULL;   /* frame_shown's, once the buffer is committed */
    if (timed) { wf.shown = frame_shown; wf.shown_data = sf; }
    c->generation++;
    if (!tt_wl_present_buffer(w, b->buf, b->w, b->h, frame_done, (void *)c, &wf)) { delete sf; release_now(c, f); return false; }   /* not on screen */
    if (timed) { uint64_t t = now_ns(); if (t >= f.stamp) c->to_commit.add(t - f.stamp); if (sync) c->sync_frames++; }
    c->committed++;
    c->in_flight = true; c->flight_since = now_ms();
    tt_milestone(TT_MS_FRAME_REMOTE, "frame (another process)");
    if (sync) tt_milestone(TT_MS_FRAME_REMOTE_SYNC, "frame (another process, explicit sync)");
    return true;
}
void advance(channel *c)
{
    unpark(c);
    c->in_flight = false;
    /* a frame that goes straight back does not leave the ones queued behind it waiting */
    while (!c->closed && !c->queue.empty()) {
        frame f = c->queue.front(); c->queue.pop_front();
        if (show(c, f)) break;
    }
}
/* the compositor wants the next frame (Wayland event thread, under tt_wl_lock); the channel
 * struct is never freed, so a late callback is harmless */
void frame_done(void *data)
{
    channel *c = (channel *)data;
    /* a parked frame was not committed and has no callback: this one is a late one of an earlier
     * commit (given up after 100 ms), and must not send back the frame kept for when the window is
     * free again */
    if (c->has_parked) return;
    advance(c);
}
void present(channel *c, const frame &f, uint32_t mode)
{
    tt_wl_lock();
    if (!c->in_flight || mode == 0 /* IMMEDIATE: replaces what is on screen */) show(c, f);
    else if (mode == 2 || mode == 3) c->queue.push_back(f);   /* FIFO, FIFO_RELAXED */
    else { for (const frame &q : c->queue) release_now(c, q); c->queue.clear(); c->queue.push_back(f); }   /* MAILBOX: the newest */
    tt_wl_unlock();
}
void drop(remote_buf *b)
{
    tt_wl_lock();
    b->alive = false;
    if (b->buf) tt_wl_buffer_destroy(b->buf);
    b->buf = NULL;
    /* points already committed stay valid without the object (the compositor holds the syncobj) */
    tt_wl_syncobj_timeline_destroy(b->release);
    b->release = NULL;
    tt_wl_unlock();
    /* the struct stays: a release event may already be on its way to buffer_released */
}

void *channel_thread(void *arg)
{
    channel *c = (channel *)arg;
    pthread_setname_np(pthread_self(), "tt-xpresent");
    /* The list of formats. The first one may wait for the presenter (it is waiting for it); a later
     * one must not: the presenter only reads when it acquires, and a channel thread that blocked
     * here, under a lock all channels shared, kept every other swapchain on this process's windows
     * from being made until the idle presenter acquired again. Each list is its own buffer now, and
     * one that does not fit is not sent: the caller tries again with the list as it is then. */
    auto send_formats = [&](const std::vector<tt_dmabuf_fmt> &v, bool sync, bool first) {
        tt_xp_formats *f = (tt_xp_formats *)calloc(1, sizeof *f);
        if (!f) return false;
        f->op = XP_FORMATS;
        if (sync) f->flags |= XPF_SYNCOBJ;
        for (auto &p : v) if (f->count < TT_XP_MAX_FORMATS) f->f[f->count++] = p;
        size_t n = offsetof(tt_xp_formats, f) + f->count * sizeof f->f[0];
        bool ok;
        if (first) ok = tt_xp_send(c->sock, f, n, -1);
        else {
            tt_wl_lock();   /* after what is still waiting to go out */
            ok = c->outq.empty() && send(c->sock, f, n, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)n;
            if (!ok) c->send_full++;
            tt_wl_unlock();
        }
        free(f);
        return ok;
    };
    {
        std::vector<tt_dmabuf_fmt> v;   /* the compositor's first answer may take a moment: not under the lock all channels share */
        c->formats_key = tt_wl_dmabuf_window_formats(tt_window_get(c->hwnd), &v, true);
        c->formats_checked = now_ms();
        tt_wl_lock();   /* with the registration: a presenter of our own that appears from now on tells this channel */
        c->offered = tt_xp_explicit_sync() && tt_wl_syncobj_usable(tt_window_get(c->hwnd));
        channels.push_back(c);
        tt_wl_unlock();
        send_formats(v, c->offered, true);
    }
    TT_TRACE("window %p: another process presents into it\n", c->hwnd);
    for (;;) {
        /* another list of formats now (fullscreen, another output, a tranche more or less): the
         * presenter gets it and knows whether a new swapchain would be allocated better */
        if (now_ms() - c->formats_checked >= 250) {
            std::vector<tt_dmabuf_fmt> v;
            c->formats_checked = now_ms();
            uint64_t key = tt_wl_dmabuf_window_formats(tt_window_get(c->hwnd), &v, false);
            if (key && key != c->formats_key && send_formats(v, c->offered, false)) {   /* no room: again at the next check */
                c->formats_key = key;
                tt_wl_lock(); c->resent++; tt_wl_unlock();
                TT_TRACE("window %p: the dmabuf formats for another process's frames changed\n", c->hwnd);
            }
        }
        tt_wl_lock();
        flush_out(c);
        tt_window *cw = tt_window_get(c->hwnd);
        bool blocked = cw && tt_wl_remote_blocked(cw);
        /* the last presenter of our own left the window: the frame held for it is shown (an
         * application that only presents when something changed would otherwise show nothing) */
        if (c->has_parked && !blocked) {
            frame f = c->parked;
            c->has_parked = false; c->in_flight = false;
            if (!show(c, f)) advance(c);
        }
        /* a frame callback that does not come (window hidden), or a parked frame: move on after
         * 100 ms. The newest parked frame stays while nothing is queued behind it: the presenter has
         * its other images, and this is the frame to show once the window is free again. */
        if (c->in_flight && now_ms() - c->flight_since > 100 && !(c->has_parked && c->queue.empty())) advance(c);
        /* A presenter of our own on the window (Vulkan surface, EGL) changes what a swapchain of
         * another process should be: one that was offered explicit sync has frames that cannot be
         * committed now, one that was not offered it because of the presenter could have it once
         * the presenter is gone. It is told to be made anew, once (a swapchain stays suboptimal),
         * and only when the state has lasted a moment: a surface made and destroyed for a
         * capability query costs nobody a swapchain. */
        bool tell = !c->told && cw && (blocked ? c->offered : (!c->offered && tt_xp_explicit_sync() && tt_wl_syncobj_usable(cw)));
        if (!tell) c->tell_since = 0;
        else if (!c->tell_since) c->tell_since = now_ms();
        else if (now_ms() - c->tell_since >= 200) {
            tt_xp_msg sm = {}; sm.op = XP_SUBOPTIMAL;
            post(c, sm);
            c->told = true;
        }
        tt_wl_unlock();
        tt_xp_msg m; int fd;
        ssize_t n = tt_xp_recv(c->sock, &m, sizeof m, &fd, 50);
        if (n == 0) {
            if (!tt_window_get(c->hwnd)) break;
            continue;
        }
        if (n != (ssize_t)sizeof m || c->broken) { if (fd >= 0) close(fd); break; }
        if (!tt_window_get(c->hwnd)) { if (fd >= 0) close(fd); break; }   /* the window is gone: the presenter sees the channel close */
        switch (m.op) {
        case XP_BUFFER: {
            remote_buf *b = new remote_buf{ m.id, NULL, (int)m.w, (int)m.h, c, true, NULL };
            if (fd >= 0) b->buf = tt_wl_dmabuf_create(fd, (int)m.w, (int)m.h, m.format, m.modifier, m.offset, m.stride, buffer_released, b);
            if (fd >= 0) close(fd);
            tt_wl_lock(); c->bufs.push_back(b); c->modifier = m.modifier; tt_wl_unlock();
            break;
        }
        case XP_TIMELINE: {   /* a DRM syncobj: the swapchain's acquire timeline or one image's release timeline */
            struct wp_linux_drm_syncobj_timeline_v1 *t = tt_wl_syncobj_import(fd), *old = NULL;
            if (fd >= 0) close(fd);
            tt_wl_lock();
            remote_buf *b = m.id == XP_TIMELINE_ACQUIRE ? NULL : find(c, m.id);
            if (!t) ;   /* no syncobj (or no protocol): frames with a point go back unshown */
            else if (m.id == XP_TIMELINE_ACQUIRE) { old = c->acquire; c->acquire = t; c->had_acquire = true; }
            else if (b) { old = b->release; b->release = t; }
            else old = t;   /* no such image */
            tt_wl_unlock();
            tt_wl_syncobj_timeline_destroy(old);
            break;
        }
        case XP_PRESENT:
            present(c, frame{ m.id, m.point, m.stamp }, m.flags);
            break;
        case XP_UNPARK:   /* the presenter has waited for an image: it gets the frame kept for it back */
            tt_wl_lock();
            if (c->has_parked) advance(c);
            tt_wl_unlock();
            break;
        case XP_FREE: {
            tt_wl_lock();
            remote_buf *b = find(c, m.id);
            for (size_t i = 0; i < c->queue.size(); i++) if (c->queue[i].id == m.id) { c->queue.erase(c->queue.begin() + (long)i); break; }
            tt_wl_unlock();
            if (b) drop(b);
            break;
        }
        }
    }
    tt_wl_lock();
    if (c->to_commit.n)
        tt_log("xp stats (owner, window %p): %llu frames committed (%llu with explicit sync), present-to-commit avg %.2f ms (min %.2f, max %.2f); "
               "%llu shown, present-to-display avg %.2f ms (min %.2f, max %.2f), %llu discarded\n", c->hwnd,
               (unsigned long long)c->to_commit.n, (unsigned long long)c->sync_frames, c->to_commit.sum / 1e6 / c->to_commit.n, c->to_commit.min / 1e6, c->to_commit.max / 1e6,
               (unsigned long long)c->to_screen.n, c->to_screen.n ? c->to_screen.sum / 1e6 / c->to_screen.n : 0.0, c->to_screen.min / 1e6, c->to_screen.max / 1e6,
               (unsigned long long)c->discarded);
    c->closed = true; c->queue.clear(); c->has_parked = false; c->outq.clear();
    for (remote_buf *b : c->bufs) if (b->alive) drop(b);
    tt_wl_syncobj_timeline_destroy(c->acquire);
    c->acquire = NULL;
    tt_wl_unlock();
    close(c->sock);
    /* c stays allocated: a frame callback may still be on its way (frame_done) */
    return NULL;
}
}

bool tt_xp_owner_info(HWND hwnd, uint64_t out[9])
{
    channel *c = NULL;
    tt_wl_lock();
    for (channel *x : channels) if (x->hwnd == hwnd) c = x;   /* the newest */
    if (c) {
        tt_window *w = tt_window_get(hwnd);
        out[0] = c->modifier; out[1] = c->resent; out[2] = c->had_acquire;
        out[3] = c->committed; out[4] = c->has_parked; out[5] = w && tt_wl_remote_blocked(w);
        out[6] = c->park_back; out[7] = c->park_min; out[8] = c->send_full;
    }
    tt_wl_unlock();
    return c != NULL;
}
bool tt_xp_owner_sndbuf(HWND hwnd, int bytes)
{
    bool ok = false;
    tt_wl_lock();
    for (channel *x : channels) if (x->hwnd == hwnd && !x->closed) ok = setsockopt(x->sock, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof bytes) == 0;
    tt_wl_unlock();
    return ok;
}

bool tt_xwin_serve_present(int sock, uint32_t hwnd)
{
    channel *c = new channel{ sock, (HWND)(uintptr_t)hwnd, {}, {}, false, false, 0, 0, NULL, 0, 0, {}, {}, 0, 0, false, 0, 0, {}, false };
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
    bool ok = pthread_create(&t, &at, channel_thread, c) == 0;
    pthread_attr_destroy(&at);
    if (!ok) delete c;
    return ok;
}
