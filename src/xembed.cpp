/*
 * Child windows of another process's window: the child's side (xwindow.h, "child windows of another
 * process's window").
 *
 * A child window E of ours whose parent belongs to another process has no surface: its process (this
 * one) keeps an embed channel to the parent's process per E. E's place and visibility go over it
 * (XE_GEOM), and E's GDI frames: the window surface gdi.cpp keeps for E is copied into one of three
 * shared-memory buffers (only what changed since that buffer was last used) and presented; the parent's
 * process commits it on E's subsurface and gives the buffer back when the compositor has it no more.
 * The buffers are the parent's process's: it makes and seals the memfds (XP_BUFFER asks, XE_SHMBUF
 * answers with the fd), this process only draws into them. A
 * frame that finds no free buffer is not waited for: its damage stays pending and the buffer that comes
 * back next carries it (the reader thread presents it then), so GDI drawing never blocks on the
 * compositor and the screen shows the newest pixels one frame later at most.
 *
 * Back from the parent's process come the input over E (queued to the window under the pointer, or
 * the capture or focus window under E), the screen origin of the parent's client area (E's screen
 * coordinates) and requests to send the whole frame again (E visible again after a hide or clip).
 */
#include "xwindow.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/try_alloc.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <new>
#include <unordered_map>
#include <vector>
#include <deque>

int tt_xembed_test_delay;   /* test hook (TitaniaXembedTest -8): ms our side waits before it reads an XE_ORIGIN */
extern int tt_hbroker_window_embed(pid_t pid, uint32_t child, uint32_t parent);
extern int tt_hbroker_window_channel(pid_t pid, uint32_t hwnd, void *out, size_t n);
extern bool tt_window_hidden_layer(tt_window *w, bool parent_none, pixman_region32_t *layers);   /* user32_ext.cpp */
extern uint32_t tt_hbroker_window_focus(pid_t pid, uint32_t hwnd);
uint32_t tt_xembed_pointer_in_flag = 0;

namespace {
struct sbuf { int fd; uint32_t *px; int w, h; uint32_t id; bool busy, live; RECT pend; bool pend_on; bool req; bool argb; };   /* req: asked for, no answer yet */
struct client {
    int refs;
    HWND e, parent; pid_t pid; int sock;
    bool parent_shown;           /* the parent is on screen (XE_PARENT) */
    pthread_mutex_t lock;
    sbuf bufs[3];
    uint32_t next_id;
    bool dirty;                  /* a frame found no free buffer: the next one back presents */
    RECT unsent; bool unsent_on; /* damage not presented yet */
    POINT origin; bool has_origin;
    bool closed;
    bool parent_none;            /* the parent has no bitmap (WS_EX_NOREDIRECTIONBITMAP) */
    bool bitmap_there;           /* the window whose bitmap a plain E draws into belongs to the parent's process, which says ... */
    bool lost, regained;         /* ... that nothing drawn there shows; it does again, but E has not drawn since */
    uint64_t drew;               /* when E drew last (tt_monotonic_100ns) */
    bool sent;                   /* a frame with something in it is on screen */
    bool layers_on; pixman_region32_t layers;   /* E itself does not show, only these parts (ARGB buffers) */
    tt_xp_msg geom; bool geom_sent;
    int refused_w, refused_h;    /* the parent's process refused a buffer of this size: not asked again until XE_EXPOSE */
    std::deque<tt_xp_msg> backlog;   /* messages that must not be lost and did not go out yet (send_locked) */
    /* windows of ours under E with children of other processes composed by the host (topic 107): their
     * client areas as told last (XE_SUBCLIENT), keyed by HWND id */
    std::unordered_map<uint32_t, tt_xp_msg> subs;
};
pthread_mutex_t clients_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<client *> clients;   /* live ones; refcounted and freed once closed and unreferenced */
int nclients;
int nsubs;                       /* windows in all clients' subs (read without the lock) */
client *pointer_in;              /* the pointer is over this E (input came, no XE_LEAVE yet) */
inline void set_pointer_in(client *c) { pointer_in = c; __atomic_store_n(&tt_xembed_pointer_in_flag, c != NULL ? 1u : 0u, __ATOMIC_RELEASE); }
void ref_client(client *c) { if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_RELAXED); }
void unref_client(client *c)
{
    if (c && __atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (c->sock >= 0) close(c->sock);
        pixman_region32_fini(&c->layers);
        pthread_mutex_destroy(&c->lock);
        delete c;
    }
}
struct ClientRef {
    client *p = nullptr;
    ClientRef() = default;
    explicit ClientRef(client *c) : p(c) {}
    ClientRef(ClientRef &&o) noexcept : p(o.p) { o.p = nullptr; }
    ClientRef &operator=(ClientRef &&o) noexcept { if (this != &o) { unref_client(p); p = o.p; o.p = nullptr; } return *this; }
    ~ClientRef() { unref_client(p); }
    client *operator->() const { return p; }
    client *get() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    ClientRef(const ClientRef &) = delete;
    ClientRef &operator=(const ClientRef &) = delete;
};

void add_rect(RECT &u, bool &on, const RECT &r)
{
    if (r.right <= r.left || r.bottom <= r.top) return;
    if (!on) { u = r; on = true; return; }
    u.left = std::min(u.left, r.left); u.top = std::min(u.top, r.top); u.right = std::max(u.right, r.right); u.bottom = std::max(u.bottom, r.bottom);
}
client *find_locked(HWND e) { for (client *c : clients) if (c->e == e && !c->closed) return c; return NULL; }
bool xembed_map_probe(const std::unordered_map<uint32_t, tt_xp_msg> &m)
{
    size_t need = sizeof(std::pair<const uint32_t, tt_xp_msg>) + 4u * sizeof(void *);
    const size_t bc = m.bucket_count();
    if (m.size() >= bc || bc - m.size() <= 1u) {
        size_t rb = 0;
        size_t nb = bc > 16u ? bc : 16u;
        if (__builtin_mul_overflow(nb, 3u * sizeof(void *), &rb) || need > SIZE_MAX - rb) return false;
        need += rb;
    }
    return tt::try_alloc_probe(need);
}
ClientRef find(HWND e) { tt::ScopedLock l(clients_lock); client *c = find_locked(e); if (c) ref_client(c); return ClientRef(c); }
bool send_now(client *c, const tt_xp_msg &m)
{
    ssize_t r;
    do r = send(c->sock, &m, sizeof m, MSG_DONTWAIT | MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof m;
}
/* the messages that did not go out yet, in order (under c->lock) */
bool flush_backlog(client *c)
{
    while (!c->closed && !c->backlog.empty() && send_now(c, c->backlog.front())) c->backlog.pop_front();
    return c->backlog.empty();
}
/* Never blocks (review 104b L4: with the parent's process stopped, a full socket blocked GDI with its
 * lock held). What must not be lost (keep: XP_FREE, the geometry, focus, capture and cursor changes)
 * waits in the backlog and goes first with the next send or message from the parent's process (R4:
 * a lost XP_FREE left a buffer live there for good); frames and requests are made again (damage stays
 * pending). Under c->lock; true: sent or queued. */
template <class D>
static inline bool xembed_deque_can_push(const D &d, size_t add = 1u) noexcept
{
    using T = typename D::value_type;
    if (!add) return true;
    const size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    const size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
    const size_t new_chunks = (add - 1u) / per_chunk + 1u;
    size_t chunks = 0, map_slots = 0, chunk_total = 0, map_bytes = 0, need = 0;
    if (!tt::checked_add(d.size() / per_chunk, new_chunks + 1u, &chunks) ||
        !tt::checked_add(chunks, (size_t)8u, &map_slots) ||
        !tt::checked_mul(new_chunks, chunk_bytes, &chunk_total) ||
        !tt::checked_mul(map_slots, (size_t)(4u * sizeof(void *)), &map_bytes) ||
        !tt::checked_add(chunk_total, map_bytes, &need))
        return false;
    return tt::try_alloc_probe(need);
}
bool send_locked(client *c, const tt_xp_msg &m, bool keep = false)
{
    if (c->closed) return false;
    if (flush_backlog(c) && send_now(c, m)) return true;
    if (!keep) return false;
    if (c->backlog.size() >= 4096 || !xembed_deque_can_push(c->backlog)) { c->closed = true; c->backlog.clear(); shutdown(c->sock, SHUT_RDWR); return false; }   /* never read: given up */
    c->backlog.push_back(m);
    return true;
}

void free_buf(client *c, sbuf &b)
{
    if (!b.live && !b.req) return;
    tt_xp_msg m = {}; m.op = XP_FREE; m.id = b.id;
    send_locked(c, m, true);
    if (b.live) { munmap(b.px, (size_t)b.w * b.h * 4); close(b.fd); }
    b = {}; b.fd = -1;
}
/* asks the parent's process for a buffer (the answer, XE_SHMBUF, makes it live) */
bool ask_buf(client *c, sbuf &b, int w, int h, bool argb)
{
    b = {}; b.fd = -1; b.w = w; b.h = h; b.id = c->next_id++; b.req = true; b.argb = argb;
    tt_xp_msg m = {}; m.op = XP_BUFFER; m.id = b.id; m.w = (uint32_t)w; m.h = (uint32_t)h; m.stride = (uint32_t)w * 4;
    m.format = argb ? 0 : 1 /* WL_SHM_FORMAT_ARGB8888, XRGB8888 */; m.flags = XPB_SHM;
    if (send_locked(c, m)) return true;
    b = {}; b.fd = -1;
    return false;
}
/* XE_SHMBUF: the buffer asked for, mapped here (false: refused, or not usable) */
bool got_buf(client *c, const tt_xp_msg &m, int fd)
{
    for (sbuf &b : c->bufs) {
        if (!b.req || b.id != m.id) continue;
        uint64_t n64 = (b.w > 0 && b.h > 0) ? (uint64_t)b.w * (uint64_t)b.h * 4u : 0;
        size_t n = (size_t)n64;
        struct stat st;
        int seals = fd >= 0 ? fcntl(fd, F_GET_SEALS) : -1;
        /* require F_SEAL_SHRINK so a peer cannot truncate the shared buffer into a SIGBUS under c->lock */
        void *p = fd >= 0 && n64 > 0 && n64 <= (uint64_t)INT32_MAX &&
                  seals >= 0 && (seals & F_SEAL_SHRINK) != 0 &&
                  !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 && (uint64_t)st.st_size >= n64
                  ? mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
        if (p == MAP_FAILED) {
            TT_TRACE("window %p: the parent's process gave no buffer of %dx%d\n", c->e, b.w, b.h);
            c->refused_w = b.w; c->refused_h = b.h;
            if (fd >= 0) { tt_xp_msg f = {}; f.op = XP_FREE; f.id = b.id; send_locked(c, f, true); }
            if (fd >= 0) close(fd);
            b = {}; b.fd = -1;
            return false;
        }
        b.fd = fd; b.px = (uint32_t *)p; b.req = false; b.live = true; b.busy = false;
        b.pend = { 0, 0, b.w, b.h }; b.pend_on = true;
        c->unsent = { 0, 0, b.w, b.h }; c->unsent_on = true;
        return true;
    }
    if (fd >= 0) close(fd);   /* freed meanwhile (XP_FREE went out) */
    return false;
}

void close_client(client *c)
{
    pthread_mutex_lock(&c->lock);
    if (!c->closed) { c->closed = true; shutdown(c->sock, SHUT_RDWR); }
    c->backlog.clear();
    __atomic_sub_fetch(&nsubs, (int)c->subs.size(), __ATOMIC_RELAXED);   /* the host drops the nested children with E */
    c->subs.clear();
    pthread_mutex_unlock(&c->lock);
    bool removed = false;
    {
        tt::ScopedLock l(clients_lock);
        for (size_t i = 0; i < clients.size(); i++) {
            if (clients[i] == c) {
                clients[i] = clients.back();
                clients.pop_back();
                __atomic_store_n(&nclients, (int)clients.size(), __ATOMIC_RELEASE);
                removed = true;
                break;
            }
        }
        if (pointer_in == c) set_pointer_in(NULL);
    }
    if (removed) unref_client(c);
}

void *reader(void *arg)
{
    client *c = (client *)arg;
    pthread_setname_np(pthread_self(), "tt-xembed");
    for (;;) {
        tt_xp_msg m; int fd;
        ssize_t n = tt_xp_recv(c->sock, &m, sizeof m, &fd, -1);
        if (n != (ssize_t)sizeof m || m.op != XE_SHMBUF) { if (fd >= 0) close(fd); fd = -1; }
        if (n != (ssize_t)sizeof m) break;
        { tt::ScopedLock l(c->lock); flush_backlog(c); }   /* the parent's process reads again */
        switch (m.op) {
        case XE_SHMBUF: {
            pthread_mutex_lock(&c->lock);
            bool ok = !c->closed && got_buf(c, m, fd);
            if (c->closed && fd >= 0) close(fd);
            if (ok) c->dirty = true;
            pthread_mutex_unlock(&c->lock);
            if (ok) tt_gdi_embed_reflush(c->e);
            break;
        }
        case XE_PARENT:
            if (!__atomic_exchange_n(&c->parent_shown, m.id != 0, __ATOMIC_ACQ_REL) && m.id) tt_user_xembed_parent_shown(c->e);
            break;
        case XE_FOCUSIN:
            tt_user_xembed_focusin(c->e, (HWND)(uintptr_t)(uint32_t)m.modifier);
            break;
        case XP_RELEASE: {
            pthread_mutex_lock(&c->lock);
            for (sbuf &b : c->bufs) if (b.live && b.id == m.id) b.busy = false;
            bool again = c->dirty && !c->closed;
            pthread_mutex_unlock(&c->lock);
            if (again) tt_gdi_embed_reflush(c->e);
            break;
        }
        case XE_ORIGIN: {
            if (int d = __atomic_load_n(&tt_xembed_test_delay, __ATOMIC_RELAXED)) usleep((useconds_t)d * 1000);
            pthread_mutex_lock(&c->lock);
            bool first = !c->has_origin, was = c->lost, lost = m.id && c->bitmap_there;
            c->origin = { (int32_t)m.offset, (int32_t)m.stride }; c->has_origin = true;
            bool regained = was && !lost && c->drew <= m.stamp, ask = regained && !c->regained;   /* (E can draw before this message is read) */
            c->regained = regained;
            c->lost = lost || c->regained;
            bool same = !first && c->lost == was;
            pthread_mutex_unlock(&c->lock);
            if (ask) tt_user_xembed_parent_shown(c->e);   /* what E drew is gone: it paints again */
            if (same) break;
        }
        [[fallthrough]];
        case XE_EXPOSE: {   /* everything again */
            pthread_mutex_lock(&c->lock);
            for (sbuf &b : c->bufs) if (b.live) { b.pend = { 0, 0, b.w, b.h }; b.pend_on = true; }
            c->unsent = { 0, 0, 0x7FFF, 0x7FFF }; c->unsent_on = true; c->dirty = true;
            c->refused_w = c->refused_h = 0;   /* asked again */
            pthread_mutex_unlock(&c->lock);
            tt_gdi_embed_reflush(c->e);
            break;
        }
        case XE_MOUSE: case XE_KEY:
            if (m.op == XE_MOUSE) { tt::ScopedLock l(clients_lock); set_pointer_in(c); }
            tt_user_xembed_input(c->e, &m);
            break;
        case XE_LEAVE:
            { tt::ScopedLock l(clients_lock); if (pointer_in == c) set_pointer_in(NULL); }
            tt_user_xembed_input(c->e, &m);
            break;
        case XE_KILLFOCUS:
            tt_user_xembed_killfocus(c->e, (HWND)(uintptr_t)(uint32_t)m.modifier);
            break;
        }
    }
    /* the parent's process ended or dropped E (its parent was destroyed): E is not embedded any more */
    pthread_mutex_lock(&c->lock);
    c->closed = true;
    c->backlog.clear();
    for (sbuf &b : c->bufs) { if (b.live) { munmap(b.px, (size_t)b.w * b.h * 4); close(b.fd); } b = {}; b.fd = -1; }
    __atomic_sub_fetch(&nsubs, (int)c->subs.size(), __ATOMIC_RELAXED);
    c->subs.clear();
    pthread_mutex_unlock(&c->lock);
    close_client(c);
    unref_client(c);
    return NULL;
}

/* embed channels being asked for right now (review 107 H1): a process composing a nested child asks us
 * (tt_xembed_asked) before it takes a voucher's word for it */
struct asking { HWND e, parent; };
pthread_mutex_t asking_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<asking> askings;
/* the window whose bitmap a child of parent uses; none: it has no bitmap (user32_ext.cpp shows()) */
HWND bitmap_window(HWND parent, bool *none)
{
    *none = false;
    for (int d = 0; parent && d < 64; d++) {
        tt_xwin_info i;
        if (!tt_xwin_local_info(parent, &i) && !tt_xwin_query(parent, &i)) return NULL;
        if (!(i.style & 0x40000000u /* WS_CHILD */) || (i.exstyle & 0x80000u /* WS_EX_LAYERED */)) { *none = (i.exstyle & 0x00200000u) != 0; return parent; }
        parent = (HWND)(uintptr_t)i.parent;
    }
    return NULL;
}
ClientRef open_client(HWND e, HWND parent)
{
    pid_t pid = tt_xwin_owner(parent, NULL);
    if (!pid) return ClientRef();
    {
        tt::ScopedLock l(asking_lock);
        if (!tt::try_vec_grow(askings, askings.size() + 1)) return ClientRef();
        askings.push_back({ e, parent });
    }
    int s = tt_hbroker_window_embed(pid, (uint32_t)(uintptr_t)e, (uint32_t)(uintptr_t)parent);
    {
        tt::ScopedLock l(asking_lock);
        for (size_t i = 0; i < askings.size(); i++) if (askings[i].e == e && askings[i].parent == parent) { askings.erase(askings.begin() + (long)i); break; }
    }
    if (s < 0) { TT_TRACE("window %p: process %d does not take it as an embedded child\n", e, (int)pid); return ClientRef(); }
    /* the process at the other end composes E: the parent's, or (nested, topic 107) the one that composes the
     * parent's window, to which the parent's process redirected us. Asked from the socket, not taken from
     * anyone's word: swapchains on E and the focus calls of that process follow it. */
    struct ucred cr; socklen_t cl = sizeof cr;
    if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || cr.pid <= 0) { close(s); return ClientRef(); }
    if (cr.pid != pid) TT_TRACE("window %p: composed by process %d (the parent's process %d is embedded there)\n", e, (int)cr.pid, (int)pid);
    pid = cr.pid;
    client *c = new (std::nothrow) client();
    if (!c) { close(s); return ClientRef(); }
    /* shortcut: not asked again when a window above parent gets another parent */
    c->bitmap_there = tt_xwin_owner(bitmap_window(parent, &c->parent_none), NULL) == pid;
    pixman_region32_init(&c->layers);
    c->e = e; c->parent = parent; c->pid = pid; c->sock = s; c->next_id = 1;
    tt_xwin_info pi;
    c->parent_shown = !tt_xwin_query(parent, &pi) || pi.visible;   /* until the first XE_PARENT */
    pthread_mutex_init(&c->lock, NULL);
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 << 10);
    bool ok;
    {
        tt::ScopedLock l(clients_lock);
        if (!tt::try_vec_grow(clients, clients.size() + 1)) {
            ok = false;
        } else {
            c->refs = 3;   /* caller + clients vector + reader thread */
            ok = pthread_create(&t, &at, reader, c) == 0;
            if (ok) { clients.push_back(c); __atomic_store_n(&nclients, (int)clients.size(), __ATOMIC_RELEASE); }
        }
    }
    pthread_attr_destroy(&at);
    if (!ok) {
        c->refs = 1;
        unref_client(c);
        return ClientRef();
    }
    return ClientRef(c);
}
}

void tt_xembed_update(HWND e, HWND parent, RECT rel, bool visible, bool accepts_input)
{
    ClientRef c = find(e);
    if (c && c->parent != parent) { close_client(c.get()); c = ClientRef(); }
    if (!parent) return;
    if (!c && !(c = open_client(e, parent))) return;
    tt_xp_msg m = {}; m.op = XE_GEOM; m.id = visible; m.offset = (uint32_t)rel.left; m.stride = (uint32_t)rel.top;
    m.w = (uint32_t)std::max(0L, (long)(rel.right - rel.left)); m.h = (uint32_t)std::max(0L, (long)(rel.bottom - rel.top));
    m.flags = accepts_input ? 0u : (uint32_t)XE_GEOM_NO_INPUT;
    tt::ScopedLock l(c->lock);
    if (c->geom_sent && !memcmp(&c->geom, &m, sizeof m)) return;
    if (send_locked(c.get(), m, true)) { c->geom = m; c->geom_sent = true; }
}

bool tt_xembed_present(HWND e, const uint32_t *px, int w, int h, long pitch, const RECT *damage)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return false;
    ClientRef c = find(e);
    if (!c) return false;
    if (w <= 0 || h <= 0) return true;
    /* (bug: the white class brush of a browser's child covered its content); swapchains on E have channels of their own */
    tt_window *win = tt_window_get(e);
    pthread_mutex_lock(&c->lock);
    if (damage) { c->drew = tt_monotonic_100ns(); if (c->regained) c->lost = c->regained = false; }
    bool lost = c->lost;
    pthread_mutex_unlock(&c->lock);
    bool own = win && (win->exstyle & 0x80000u /* WS_EX_LAYERED */) && __atomic_load_n(&win->lw_state, __ATOMIC_ACQUIRE);   /* E has a bitmap of its own */
    pixman_region32_t layers;
    bool hidden = win && tt_window_hidden_layer(win, c->parent_none || (lost && !own), &layers);
    tt::ScopedLock l(c->lock);
    if (c->closed) { if (hidden) pixman_region32_fini(&layers); return true; }
    if (c->lost != lost) {   /* changed meanwhile */
        l.unlock();
        if (hidden) pixman_region32_fini(&layers);
        return tt_xembed_present(e, px, w, h, pitch, damage);
    }
    /* nothing to show, nor did anything show before; or it is not known yet (the first XE_ORIGIN brings all of it) */
    bool nothing = !c->has_origin || (hidden && !c->sent && !pixman_region32_not_empty(&layers));
    if (!nothing && (hidden != c->layers_on || (hidden && !pixman_region32_equal(&layers, &c->layers)))) {   /* other parts show: all again */
        for (sbuf &b : c->bufs) if (b.live) { b.pend = { 0, 0, b.w, b.h }; b.pend_on = true; }
        c->unsent = { 0, 0, w, h }; c->unsent_on = true;
        c->layers_on = hidden;
        if (hidden) pixman_region32_copy(&c->layers, &layers);
    }
    if (hidden) pixman_region32_fini(&layers);
    RECT d = damage ? *damage : RECT{ 0, 0, 0, 0 };
    d.left = std::max(0L, (long)d.left); d.top = std::max(0L, (long)d.top); d.right = std::min((long)w, (long)d.right); d.bottom = std::min((long)h, (long)d.bottom);
    for (sbuf &b : c->bufs) if (b.live) add_rect(b.pend, b.pend_on, d);
    add_rect(c->unsent, c->unsent_on, d);
    if (nothing) return true;   /* (the damage stays pending for what shows it later) */
    if (!c->unsent_on && !c->dirty) return true;   /* nothing new */
    sbuf *pick = NULL;
    for (sbuf &b : c->bufs) if (b.live && !b.busy && b.w == w && b.h == h && b.argb == hidden) { pick = &b; break; }
    if (!pick) {
        /* another size (resized), or none yet: one is asked for at a time; its answer presents */
        bool asking = false;
        for (sbuf &b : c->bufs) asking |= b.req && b.w == w && b.h == h && b.argb == hidden;
        if (!asking && (w != c->refused_w || h != c->refused_h))
            for (sbuf &b : c->bufs) if (!b.busy && !b.req) { free_buf(c.get(), b); ask_buf(c.get(), b, w, h, hidden); break; }
        c->dirty = true;   /* the buffer coming (back) next presents it */
        return true;
    }
    if (pick->pend_on) {
        RECT r = pick->pend;
        r.left = std::max(0L, (long)r.left); r.top = std::max(0L, (long)r.top); r.right = std::min((long)w, (long)r.right); r.bottom = std::min((long)h, (long)r.bottom);
        for (long y = r.top; y < r.bottom && r.right > r.left; y++) {
            uint32_t *to = pick->px + (size_t)y * w; const uint32_t *from = px + y * pitch;
            if (!hidden) { memcpy(to + r.left, from + r.left, (size_t)(r.right - r.left) * 4); continue; }
            for (long x = r.left; x < r.right; x++) to[x] = 0;
            int n = 0;
            const pixman_box32_t *bx = pixman_region32_rectangles(&c->layers, &n);
            for (int i = 0; i < n; i++)
                if (y >= bx[i].y1 && y < bx[i].y2)
                    for (long x = std::max(r.left, (LONG)bx[i].x1); x < std::min(r.right, (LONG)bx[i].x2); x++) to[x] = from[x] | 0xFF000000u;
        }
        pick->pend_on = false;
    }
    RECT u = c->unsent;
    u.left = std::max(0L, (long)u.left); u.top = std::max(0L, (long)u.top); u.right = std::min((long)w, (long)u.right); u.bottom = std::min((long)h, (long)u.bottom);
    tt_xp_msg m = {}; m.op = XP_PRESENT; m.id = pick->id;
    m.offset = (uint32_t)u.left; m.stride = (uint32_t)u.top; m.w = (uint32_t)std::max(0L, (long)(u.right - u.left)); m.h = (uint32_t)std::max(0L, (long)(u.bottom - u.top));
    if (send_locked(c.get(), m)) { pick->busy = true; c->unsent_on = false; c->dirty = false; c->sent = !hidden || pixman_region32_not_empty(&c->layers); }
    else c->dirty = true;   /* not sent (the socket is full): the damage stays unsent, again with the next flush */
    return true;
}

bool tt_xembed_origin(HWND parent, POINT *origin)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return false;
    tt::ScopedLock l(clients_lock);
    for (client *c : clients) {
        if (c->parent != parent) continue;
        tt::ScopedLock cl(c->lock);
        if (c->has_origin) { *origin = c->origin; return true; }
    }
    return false;
}
/* E's parent is on screen, as its process said last: 1, 0; -1: E is not embedded */
int tt_xembed_parent_shown(HWND e)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return -1;
    ClientRef c = find(e);
    return c ? __atomic_load_n(&c->parent_shown, __ATOMIC_ACQUIRE) : -1;
}
/* hbroker.cpp, listener thread: we are asking for an embed channel for our window child, whose parent is
 * parent (another process's window) */
bool tt_xembed_asked(uint32_t child, uint32_t parent)
{
    HWND e = (HWND)(uintptr_t)child, p = (HWND)(uintptr_t)parent;
    bool asked = false;
    { tt::ScopedLock l(asking_lock); for (asking &a : askings) asked |= a.e == e && a.parent == p; }
    tt_xwin_info i = {};
    return asked && tt_xwin_local_info(e, &i) && i.parent == parent;
}
pid_t tt_xembed_host(HWND e)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return 0;
    ClientRef c = find(e);
    return c ? c->pid : 0;
}
bool tt_xembed_pointer_inside(void) { return __atomic_load_n(&pointer_in, __ATOMIC_RELAXED) != NULL; }

/* ------------------------------------------------------------------ nested children (topic 107), E's process
 * Another process's window under our window h (h under our embedded root E) is composed by E's host: we
 * ask it for that child's channel (vouching for it) and keep the host told where h's client area is. */
static bool sub_msg(HWND h, HWND root, tt_xp_msg *m)
{
    RECT cl, clip; bool vis;
    *m = {}; m->op = XE_SUBCLIENT; m->id = (uint32_t)(uintptr_t)h;
    if (!tt_user_sub_geometry(h, root, &cl, &clip, &vis)) return false;
    m->flags = vis; m->offset = (uint32_t)cl.left; m->stride = (uint32_t)cl.top;
    m->w = (uint32_t)std::max(0L, (long)(cl.right - cl.left)); m->h = (uint32_t)std::max(0L, (long)(cl.bottom - cl.top));
    m->modifier = (uint32_t)clip.left | (uint64_t)(uint32_t)clip.top << 32;
    m->point = (uint32_t)clip.right | (uint64_t)(uint32_t)clip.bottom << 32;
    return true;
}
int tt_xembed_redirect(HWND child, HWND h, HWND root)
{
    ClientRef c = find(root);
    if (!c) return -1;
    {
        tt_xp_msg m;
        bool ok = sub_msg(h, root, &m);
        tt::ScopedLock l(c->lock);
        if (c->closed || !ok) return -1;
        auto it = c->subs.find(m.id);
        if (it != c->subs.end()) {
            if (memcmp(&it->second, &m, sizeof m)) { it->second = m; send_locked(c.get(), m, true); }
        } else {
            if (!xembed_map_probe(c->subs)) return -1;
            c->subs.emplace(m.id, m);
            __atomic_add_fetch(&nsubs, 1, __ATOMIC_RELAXED);
            send_locked(c.get(), m, true);   /* before the request: the host places the child with it */
        }
    }
    /* the host checks that root is embedded there by us; the child's channel is then between it and child's process */
    return tt_hbroker_window_embed_via(c->pid, (uint32_t)(uintptr_t)child, (uint32_t)(uintptr_t)h, (uint32_t)(uintptr_t)root);
}
void tt_xembed_subhosts_sync(void)
{
    if (!__atomic_load_n(&nsubs, __ATOMIC_RELAXED)) return;
    std::vector<ClientRef> v;
    {
        tt::ScopedLock l(clients_lock);
        if (!tt::try_vec_grow(v, clients.size())) return;
        for (client *c : clients) {
            if (c->closed) continue;
            ref_client(c);
            v.emplace_back(c);
        }
    }
    for (ClientRef &c : v) {
        std::vector<uint32_t> sub_ids;
        {
            tt::ScopedLock l(c->lock);
            if (c->closed || c->subs.empty()) continue;
            if (!tt::try_vec_grow(sub_ids, c->subs.size())) continue;
            for (const auto &kv : c->subs) sub_ids.push_back(kv.first);
        }
        struct SubUpd { tt_xp_msg m; bool alive; };
        std::vector<SubUpd> upds;
        if (!tt::try_vec_grow(upds, sub_ids.size())) continue;
        for (uint32_t id : sub_ids) {
            tt_xp_msg m;
            bool alive = sub_msg((HWND)(uintptr_t)id, c->e, &m);   /* window lock: not under c->lock */
            if (!alive) m.flags = 0;
            upds.push_back({ m, alive });
        }
        tt::ScopedLock l(c->lock);
        if (c->closed) continue;
        for (const SubUpd &u : upds) {
            auto it = c->subs.find(u.m.id);
            if (it == c->subs.end()) continue;
            if (memcmp(&it->second, &u.m, sizeof u.m)) { it->second = u.m; send_locked(c.get(), u.m, true); }
            if (!u.alive) { c->subs.erase(it); __atomic_sub_fetch(&nsubs, 1, __ATOMIC_RELAXED); }
        }
    }
}
static void say(client *c, uint32_t op, uint32_t id, uint64_t a = 0)
{
    tt_xp_msg m = {}; m.op = op; m.id = id; m.modifier = a;
    tt::ScopedLock l(c->lock);
    send_locked(c, m, true);
}
void tt_xembed_cursor(int idc)
{
    ClientRef c;
    { tt::ScopedLock l(clients_lock); if (pointer_in) { ref_client(pointer_in); c = ClientRef(pointer_in); } }
    if (!c) return;
    /* sent every time: the parent's process may show one of its own meanwhile, and it drops equal shapes (bug: ours were
     * dropped here). While it does not read, only the last one waits: they must not fill the backlog, which ends the channel */
    tt_xp_msg m = {}; m.op = XE_CURSOR; m.id = (uint32_t)idc;
    tt::ScopedLock l(c->lock);
    if (!flush_backlog(c.get()) && !c->backlog.empty() && c->backlog.back().op == XE_CURSOR) c->backlog.back() = m;
    else send_locked(c.get(), m, true);
}
void tt_xembed_focus(HWND e, HWND focus, bool on)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return;
    if (ClientRef c = find(e)) say(c.get(), XE_FOCUS, on, (uint64_t)(uintptr_t)focus);
}
/* the window of the parent's process that has the focus; e: our embedded window */
HWND tt_xembed_host_focus(HWND e)
{
    ClientRef c = find(e);
    pid_t pid = c ? tt_xwin_owner(c->parent, NULL) : 0;
    HWND f = pid ? (HWND)(uintptr_t)tt_hbroker_window_focus(pid, (uint32_t)(uintptr_t)c->parent) : NULL;
    return tt_window_get(f) ? NULL : f;   /* ours: it has not heard yet that we gave the focus up */
}
void tt_xembed_capture(HWND e, bool on)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return;
    if (ClientRef c = find(e)) say(c.get(), XE_CAPTURE, on);
}

static uint64_t ms_now(void) { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
/* test hook (xwindow.h): what a crafted child's process sends on an embed channel */
int64_t tt_xembed_test_raw(HWND child, HWND parent, int what, uint64_t out[4])
{
    auto drain = [](int s, int ms, uint32_t op, int *fdout) {   /* how many messages op came within ms */
        int n = 0; uint64_t end = ms_now() + (uint64_t)ms;
        for (;;) {
            int64_t left = (int64_t)(end - ms_now());
            if (left <= 0) break;
            tt_xp_msg m; int fd;
            ssize_t r = tt_xp_recv(s, &m, sizeof m, &fd, (int)left);
            if (r < 0) break;
            if (r != (ssize_t)sizeof m) { if (fd >= 0) close(fd); continue; }
            if (m.op == op) { n++; if (fdout && *fdout < 0) { *fdout = fd; fd = -1; } }
            if (fd >= 0) close(fd);
        }
        return n;
    };
    if (what == 14) {   /* H35-SC-06/SC-08: unbounded subhost map, O(S) subhost sync prune, and refcounted client teardown */
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
        client *c = new (std::nothrow) client();
        if (!c) { close(sv[0]); close(sv[1]); return -1; }
        c->refs = 2;   /* local test ref + clients vector */
        c->e = child; c->parent = parent; c->pid = getpid(); c->sock = sv[0];
        pixman_region32_init(&c->layers);
        pthread_mutex_init(&c->lock, NULL);
        bool added_client = false;
        {
            tt::ScopedLock l(clients_lock);
            if (tt::try_vec_grow(clients, clients.size() + 1)) {
                clients.push_back(c);
                __atomic_store_n(&nclients, (int)clients.size(), __ATOMIC_RELEASE);
                added_client = true;
            }
        }
        if (!added_client) {
            c->refs = 1;
            unref_client(c);
            close(sv[1]);
            return -1;
        }
        int64_t mask = 0;
        const int want = XEMBED_MAX_SUBS + 32;   /* 96 > old 64 cap */
        {
            tt::ScopedLock l(c->lock);
            int added = 0;
            for (int i = 0; i < want; i++) {
                if (!xembed_map_probe(c->subs)) break;
                tt_xp_msg m = {};
                m.op = XE_SUBCLIENT;
                m.id = 0x70000000u + (uint32_t)i;   /* bogus HWND ids -> sub_msg returns false on sync */
                m.flags = 1;
                c->subs.emplace(m.id, m);
                added++;
            }
            __atomic_add_fetch(&nsubs, added, __ATOMIC_RELAXED);
        }
        if ((int)c->subs.size() == want) mask |= 1;
        tt_xembed_subhosts_sync();   /* must prune all dead subhosts in O(S) without crashing */
        {
            tt::ScopedLock l(c->lock);
            if (c->subs.empty()) mask |= 2;
        }
        if (__atomic_load_n(&nsubs, __ATOMIC_RELAXED) == 0) mask |= 4;
        close_client(c);
        {
            tt::ScopedLock l(clients_lock);
            if (!find_locked(child)) mask |= 8;
        }
        if (__atomic_load_n(&c->refs, __ATOMIC_ACQUIRE) == 1) mask |= 16;   /* clients ref dropped; only our ref remains */
        unref_client(c);   /* destroys c and closes sv[0] */
        close(sv[1]);
        return mask;
    }
    if (what == 13) {   /* H7P-10: got_buf must require F_SEAL_SHRINK and valid dimensions before mmap */
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
        client c = {};
        c.sock = sv[0];
        pthread_mutex_init(&c.lock, NULL);
        int64_t mask = 0;
        auto try_case = [&](int w, int h, int &fd) {
            c.bufs[0] = {}; c.bufs[0].fd = -1; c.bufs[0].w = w; c.bufs[0].h = h; c.bufs[0].id = 1; c.bufs[0].req = true;
            tt_xp_msg msg = {}; msg.op = XE_SHMBUF; msg.id = 1; msg.w = (uint32_t)w; msg.h = (uint32_t)h;
            int pass = fd; fd = -1;   /* got_buf takes ownership (closes on failure, stores in bufs[0].fd on success) */
            return got_buf(&c, msg, pass);
        };
        /* bit 0: unsealed memfd rejected */
        int fd0 = memfd_create("h7p10-unsealed", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd0 >= 0 && tt_fd_fill(fd0, 16 * 16 * 4) && !try_case(16, 16, fd0)) mask |= 1;
        if (fd0 >= 0) close(fd0);
        if (c.bufs[0].live) free_buf(&c, c.bufs[0]);
        /* bit 1: regular unlinked file rejected */
        char tmp[] = "/tmp/tt-h7p10-XXXXXX";
        int fd1 = mkostemp(tmp, O_CLOEXEC);
        if (fd1 >= 0) unlink(tmp);
        if (fd1 >= 0 && tt_fd_fill(fd1, 16 * 16 * 4) && !try_case(16, 16, fd1)) mask |= 2;
        if (fd1 >= 0) close(fd1);
        if (c.bufs[0].live) free_buf(&c, c.bufs[0]);
        /* bit 2: memfd with F_SEAL_GROW only (no F_SEAL_SHRINK) rejected */
        int fd2 = memfd_create("h7p10-grow", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd2 >= 0 && tt_fd_fill(fd2, 16 * 16 * 4) && fcntl(fd2, F_ADD_SEALS, F_SEAL_GROW) == 0 && !try_case(16, 16, fd2)) mask |= 4;
        if (fd2 >= 0) close(fd2);
        if (c.bufs[0].live) free_buf(&c, c.bufs[0]);
        /* bit 3: properly sealed memfd accepted, writable, and ftruncate(0) refused */
        int fd3 = memfd_create("h7p10-ok", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd3 >= 0 && tt_fd_fill(fd3, 16 * 16 * 4) &&
            fcntl(fd3, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) == 0 && try_case(16, 16, fd3)) {
            c.bufs[0].px[0] = 0x11223344u;
            if (c.bufs[0].live && ftruncate(c.bufs[0].fd, 0) < 0 && errno == EPERM) mask |= 8;
        }
        if (fd3 >= 0) close(fd3);
        if (c.bufs[0].live) free_buf(&c, c.bufs[0]);
        /* bit 4: F_SEAL_SHRINK memfd too small for buffer rejected */
        int fd4 = memfd_create("h7p10-small", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd4 >= 0 && tt_fd_fill(fd4, 64) && fcntl(fd4, F_ADD_SEALS, F_SEAL_SHRINK) == 0 && !try_case(16, 16, fd4)) mask |= 16;
        if (fd4 >= 0) close(fd4);
        if (c.bufs[0].live) free_buf(&c, c.bufs[0]);
        /* bit 5: oversized dimensions (> INT32_MAX bytes) rejected */
        int fd5 = memfd_create("h7p10-ovf", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd5 >= 0 && tt_fd_fill(fd5, 4096) && fcntl(fd5, F_ADD_SEALS, F_SEAL_SHRINK) == 0 && !try_case(65536, 65536, fd5)) mask |= 32;
        if (fd5 >= 0) close(fd5);
        if (c.bufs[0].live) free_buf(&c, c.bufs[0]);
        pthread_mutex_destroy(&c.lock);
        close(sv[0]); close(sv[1]);
        return mask;
    }
    if (what == 10) { close((int)out[2]); return 0; }
    if (what == 9) {   /* the channel of 6/8: XE_MOUSE that came, then closed */
        int s = (int)out[2];
        int n = drain(s, 300, XE_MOUSE, NULL);
        close(s);
        return n;
    }
    if (what == 12) {   /* what a swapchain on child opens first (vulkan.cpp); 10 ends it */
        tt_xwin_info i;
        int s = tt_hbroker_window_channel(tt_xwin_owner(parent, NULL), (uint32_t)(uintptr_t)child, &i, sizeof i);
        out[2] = (uint64_t)s;
        pollfd p = { s, POLLIN, 0 };
        return s >= 0 && tt_poll_eintr(&p, 1, 5000) == 1 ? s : -1;   /* (it knows of us once it sends its formats) */
    }
    if (what == 11) {   /* topic 107: a nested request to process out[3] for child under parent, vouched by our embedded out[2]: 1 taken */
        int s = tt_hbroker_window_embed_via((pid_t)out[3], (uint32_t)(uintptr_t)child, (uint32_t)(uintptr_t)parent, (uint32_t)out[2]);
        if (s < 0) return 0;
        close(s);
        return 1;
    }
    pid_t pid = tt_xwin_owner(parent, NULL);
    if (!pid) return -1;
    int s = tt_hbroker_window_embed(pid, (uint32_t)(uintptr_t)child, (uint32_t)(uintptr_t)parent);
    if (s < 0) return -1;
    tt_xp_msg g = {}; g.op = XE_GEOM; g.id = 1; g.offset = 0; g.stride = 0; g.w = 40; g.h = 30;
    if (what != 5) send(s, &g, sizeof g, MSG_NOSIGNAL);
    int64_t ret = 0;
    if (what >= 1 && what <= 4) {
        int fd = memfd_create("crafted", MFD_CLOEXEC | MFD_ALLOW_SEALING | (what == 4 ? MFD_HUGETLB : 0));
        size_t len = what == 4 ? (2u << 20) : 16 * 16 * 4;
        /* what == 4 tests compositor rejection of MFD_HUGETLB even without pre-reserved host hugepages */
        auto ftruncate_eintr = [](int f, off_t sz) {
            int r;
            do r = ftruncate(f, sz); while (r < 0 && errno == EINTR);
            return r;
        };
        if (fd < 0 || (what == 4 ? ftruncate_eintr(fd, (off_t)len) != 0 : !tt_fd_fill(fd, len))) { if (fd >= 0) close(fd); close(s); return -1; }
        int seals = F_SEAL_SHRINK | (what == 1 ? F_SEAL_WRITE : 0) | (what == 2 ? F_SEAL_FUTURE_WRITE : 0);
        fcntl(fd, F_ADD_SEALS, seals);   /* hugetlbfs may refuse seals: the fd is no less wrong */
        if (what == 3) {
            char path[64]; snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
            int ro = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
            close(fd); fd = ro;
            if (fd < 0) { close(s); return -1; }
        }
        tt_xp_msg m = {}; m.op = XP_BUFFER; m.id = 1; m.w = 16; m.h = 16; m.stride = 64; m.format = 1; m.flags = XPB_SHM;
        bool ok = tt_xp_send(s, &m, sizeof m, fd);
        close(fd);
        tt_xp_msg p = {}; p.op = XP_PRESENT; p.id = 1; p.w = 16; p.h = 16;
        ok = ok && tt_xp_send(s, &p, sizeof p, -1);
        drain(s, 300, 0, NULL);   /* the compositor has seen it by then */
        ret = ok ? 0 : -1;
    } else if (what == 5) {   /* the focus, never placed: refused (XE_KILLFOCUS) */
        tt_xp_msg f = {}; f.op = XE_FOCUS; f.id = 1; f.modifier = (uint32_t)(uintptr_t)child;
        send(s, &f, sizeof f, MSG_NOSIGNAL);
        ret = drain(s, 1000, XE_KILLFOCUS, NULL) > 0;
    } else if (what == 6 || what == 8) {   /* 6: the capture without the pointer; the channel stays (9 ends it) */
        if (what == 6) { tt_xp_msg c = {}; c.op = XE_CAPTURE; c.id = 1; send(s, &c, sizeof c, MSG_NOSIGNAL); }
        drain(s, 100, 0, NULL);
        out[2] = (uint64_t)s;
        return s;
    } else if (what == 7) {   /* a buffer as a well-behaved child asks for it: ours to draw into, sealed by the parent's process */
        tt_xp_msg m = {}; m.op = XP_BUFFER; m.id = 1; m.w = 40; m.h = 30; m.stride = 160; m.format = 1; m.flags = XPB_SHM;
        send(s, &m, sizeof m, MSG_NOSIGNAL);
        int fd = -1;
        drain(s, 1000, XE_SHMBUF, &fd);
        if (fd < 0) ret = 0;
        else {
            ret = 1 | ((int64_t)fcntl(fd, F_GET_SEALS) << 8);
            void *p = mmap(NULL, 40 * 30 * 4, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (p == MAP_FAILED) ret = -1;
            else {
                for (int i = 0; i < 40 * 30; i++) ((uint32_t *)p)[i] = 0x00FF00;
                munmap(p, 40 * 30 * 4);
                tt_xp_msg pr = {}; pr.op = XP_PRESENT; pr.id = 1; pr.w = 40; pr.h = 30;
                send(s, &pr, sizeof pr, MSG_NOSIGNAL);
                if (ftruncate(fd, 0) == 0) ret = -2;   /* sealed against shrinking */
            }
            close(fd);
            drain(s, 300, 0, NULL);
        }
    }
    close(s);
    return ret;
}
