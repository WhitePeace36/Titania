/*
 * Child windows of another process's window: the child's side (xwindow.h, "child windows of another
 * process's window").
 *
 * A child window E of ours whose parent belongs to another process has no surface: its process (this
 * one) keeps an embed channel to the parent's process per E. E's place and visibility go over it
 * (XE_GEOM), and E's GDI frames: the window surface gdi.cpp keeps for E is copied into one of three
 * shared-memory buffers (only what changed since that buffer was last used) and presented; the parent's
 * process commits it on E's subsurface and gives the buffer back when the compositor has it no more. A
 * frame that finds no free buffer is not waited for: its damage stays pending and the buffer that comes
 * back next carries it (the reader thread presents it then), so GDI drawing never blocks on the
 * compositor and the screen shows the newest pixels one frame later at most.
 *
 * Back from the parent's process come the input over E (queued to the window under the pointer, or
 * the capture or focus window under E), the screen origin of the parent's client area (E's screen
 * coordinates) and requests to send the whole frame again (E visible again after a hide or clip).
 */
#include "xwindow.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <vector>

extern int tt_hbroker_window_embed(pid_t pid, uint32_t child, uint32_t parent);

namespace {
struct sbuf { int fd; uint32_t *px; int w, h; uint32_t id; bool busy, live; RECT pend; bool pend_on; };
struct client {
    HWND e, parent; pid_t pid; int sock;
    pthread_mutex_t lock;
    sbuf bufs[3];
    uint32_t next_id;
    bool dirty;                  /* a frame found no free buffer: the next one back presents */
    RECT unsent; bool unsent_on; /* damage not presented yet */
    POINT origin; bool has_origin;
    bool closed;
    tt_xp_msg geom; bool geom_sent;
    int cursor;                  /* the shape sent last (-1: none since the pointer came) */
};
pthread_mutex_t clients_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<client *> clients;   /* live ones; closed clients are leaked (the reader may still run) */
int nclients;
client *pointer_in;              /* the pointer is over this E (input came, no XE_LEAVE yet) */

void add_rect(RECT &u, bool &on, const RECT &r)
{
    if (r.right <= r.left || r.bottom <= r.top) return;
    if (!on) { u = r; on = true; return; }
    u.left = std::min(u.left, r.left); u.top = std::min(u.top, r.top); u.right = std::max(u.right, r.right); u.bottom = std::max(u.bottom, r.bottom);
}
client *find_locked(HWND e) { for (client *c : clients) if (c->e == e && !c->closed) return c; return NULL; }
client *find(HWND e) { tt::ScopedLock l(clients_lock); return find_locked(e); }
bool send_locked(client *c, const tt_xp_msg &m, int fd = -1) { return !c->closed && tt_xp_send(c->sock, &m, sizeof m, fd); }

void free_buf(client *c, sbuf &b)
{
    if (!b.live) return;
    tt_xp_msg m = {}; m.op = XP_FREE; m.id = b.id;
    send_locked(c, m);
    munmap(b.px, (size_t)b.w * b.h * 4);
    close(b.fd);
    b = {};
}
bool make_buf(client *c, sbuf &b, int w, int h)
{
    size_t n = (size_t)w * h * 4;
    int fd = memfd_create("titania-embed", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return false;
    /* sealed against shrinking: the parent's process may read it (a shrunk file would fault there) */
    void *p = ftruncate(fd, (off_t)n) == 0 && fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0 ? mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (p == MAP_FAILED) { close(fd); return false; }
    b = { fd, (uint32_t *)p, w, h, c->next_id++, false, true, { 0, 0, w, h }, true };
    tt_xp_msg m = {}; m.op = XP_BUFFER; m.id = b.id; m.w = (uint32_t)w; m.h = (uint32_t)h; m.stride = (uint32_t)w * 4;
    m.format = 1 /* WL_SHM_FORMAT_XRGB8888 */; m.flags = XPB_SHM;
    return send_locked(c, m, fd);
}

void close_client(client *c)
{
    pthread_mutex_lock(&c->lock);
    if (!c->closed) { c->closed = true; shutdown(c->sock, SHUT_RDWR); }   /* the reader closes it */
    pthread_mutex_unlock(&c->lock);
    tt::ScopedLock l(clients_lock);
    for (size_t i = 0; i < clients.size(); i++) if (clients[i] == c) { clients.erase(clients.begin() + (long)i); nclients = (int)clients.size(); break; }
    if (pointer_in == c) pointer_in = NULL;
}

void *reader(void *arg)
{
    client *c = (client *)arg;
    pthread_setname_np(pthread_self(), "tt-xembed");
    for (;;) {
        tt_xp_msg m; int fd;
        ssize_t n = tt_xp_recv(c->sock, &m, sizeof m, &fd, -1);
        if (fd >= 0) close(fd);
        if (n != (ssize_t)sizeof m) break;
        switch (m.op) {
        case XP_RELEASE: {
            pthread_mutex_lock(&c->lock);
            for (sbuf &b : c->bufs) if (b.live && b.id == m.id) b.busy = false;
            bool again = c->dirty && !c->closed;
            pthread_mutex_unlock(&c->lock);
            if (again) tt_gdi_embed_reflush(c->e);
            break;
        }
        case XE_EXPOSE: {   /* everything again */
            pthread_mutex_lock(&c->lock);
            for (sbuf &b : c->bufs) if (b.live) { b.pend = { 0, 0, b.w, b.h }; b.pend_on = true; }
            c->unsent = { 0, 0, 0x7FFF, 0x7FFF }; c->unsent_on = true; c->dirty = true;
            pthread_mutex_unlock(&c->lock);
            tt_gdi_embed_reflush(c->e);
            break;
        }
        case XE_ORIGIN:
            pthread_mutex_lock(&c->lock);
            c->origin = { (int32_t)m.offset, (int32_t)m.stride }; c->has_origin = true;
            pthread_mutex_unlock(&c->lock);
            break;
        case XE_MOUSE: case XE_KEY:
            if (m.op == XE_MOUSE) { tt::ScopedLock l(clients_lock); pointer_in = c; }
            tt_user_xembed_input(c->e, &m);
            break;
        case XE_LEAVE:
            { tt::ScopedLock l(clients_lock); if (pointer_in == c) pointer_in = NULL; }
            { tt::ScopedLock l(c->lock); c->cursor = -1; }
            tt_user_xembed_input(c->e, &m);
            break;
        case XE_KILLFOCUS:
            tt_user_xembed_killfocus(c->e);
            break;
        }
    }
    /* the parent's process ended or dropped E (its parent was destroyed): E is not embedded any more */
    pthread_mutex_lock(&c->lock);
    bool was = !c->closed;
    c->closed = true;
    for (sbuf &b : c->bufs) if (b.live) { munmap(b.px, (size_t)b.w * b.h * 4); close(b.fd); b = {}; }
    pthread_mutex_unlock(&c->lock);
    if (was) close_client(c);
    close(c->sock);
    return NULL;
}

client *open_client(HWND e, HWND parent)
{
    pid_t pid = tt_xwin_owner(parent, NULL);
    if (!pid) return NULL;
    int s = tt_hbroker_window_embed(pid, (uint32_t)(uintptr_t)e, (uint32_t)(uintptr_t)parent);
    if (s < 0) { TT_TRACE("window %p: process %d does not take it as an embedded child\n", e, (int)pid); return NULL; }
    client *c = new client();
    c->e = e; c->parent = parent; c->pid = pid; c->sock = s; c->next_id = 1; c->cursor = -1;
    pthread_mutex_init(&c->lock, NULL);
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 << 10);
    bool ok = pthread_create(&t, &at, reader, c) == 0;
    pthread_attr_destroy(&at);
    if (!ok) { close(s); delete c; return NULL; }
    tt::ScopedLock l(clients_lock);
    clients.push_back(c); nclients = (int)clients.size();
    return c;
}
}

void tt_xembed_update(HWND e, HWND parent, RECT rel, bool visible)
{
    client *c = find(e);
    if (c && c->parent != parent) { close_client(c); c = NULL; }
    if (!parent) return;
    if (!c && !(c = open_client(e, parent))) return;
    tt_xp_msg m = {}; m.op = XE_GEOM; m.id = visible; m.offset = (uint32_t)rel.left; m.stride = (uint32_t)rel.top;
    m.w = (uint32_t)std::max(0L, (long)(rel.right - rel.left)); m.h = (uint32_t)std::max(0L, (long)(rel.bottom - rel.top));
    tt::ScopedLock l(c->lock);
    if (c->geom_sent && !memcmp(&c->geom, &m, sizeof m)) return;
    if (send_locked(c, m)) { c->geom = m; c->geom_sent = true; }
}

bool tt_xembed_present(HWND e, const uint32_t *px, int w, int h, long pitch, const RECT *damage)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return false;
    client *c = find(e);
    if (!c) return false;
    if (w <= 0 || h <= 0) return true;
    tt::ScopedLock l(c->lock);
    if (c->closed) return true;
    RECT d = damage ? *damage : RECT{ 0, 0, 0, 0 };
    d.left = std::max(0L, (long)d.left); d.top = std::max(0L, (long)d.top); d.right = std::min((long)w, (long)d.right); d.bottom = std::min((long)h, (long)d.bottom);
    for (sbuf &b : c->bufs) if (b.live) add_rect(b.pend, b.pend_on, d);
    add_rect(c->unsent, c->unsent_on, d);
    if (!c->unsent_on && !c->dirty) return true;   /* nothing new */
    sbuf *pick = NULL;
    for (sbuf &b : c->bufs) if (b.live && !b.busy && b.w == w && b.h == h) { pick = &b; break; }
    if (!pick) for (sbuf &b : c->bufs) if (!b.busy) {   /* another size (resized), or not made yet */
        free_buf(c, b);
        if (!make_buf(c, b, w, h)) return true;
        pick = &b;
        c->unsent = { 0, 0, w, h }; c->unsent_on = true;
        break;
    }
    if (!pick) { c->dirty = true; return true; }   /* the buffer coming back next presents it */
    if (pick->pend_on) {
        RECT r = pick->pend;
        r.left = std::max(0L, (long)r.left); r.top = std::max(0L, (long)r.top); r.right = std::min((long)w, (long)r.right); r.bottom = std::min((long)h, (long)r.bottom);
        for (long y = r.top; y < r.bottom; y++) memcpy(pick->px + (size_t)y * w + r.left, px + y * pitch + r.left, (size_t)(r.right - r.left) * 4);
        pick->pend_on = false;
    }
    RECT u = c->unsent;
    u.left = std::max(0L, (long)u.left); u.top = std::max(0L, (long)u.top); u.right = std::min((long)w, (long)u.right); u.bottom = std::min((long)h, (long)u.bottom);
    tt_xp_msg m = {}; m.op = XP_PRESENT; m.id = pick->id;
    m.offset = (uint32_t)u.left; m.stride = (uint32_t)u.top; m.w = (uint32_t)std::max(0L, (long)(u.right - u.left)); m.h = (uint32_t)std::max(0L, (long)(u.bottom - u.top));
    if (send_locked(c, m)) { pick->busy = true; c->unsent_on = false; c->dirty = false; }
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
pid_t tt_xembed_host(HWND e)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return 0;
    client *c = find(e);
    return c ? c->pid : 0;
}
bool tt_xembed_pointer_inside(void) { return __atomic_load_n(&pointer_in, __ATOMIC_RELAXED) != NULL; }
static void say(client *c, uint32_t op, uint32_t id, uint64_t a = 0)
{
    tt_xp_msg m = {}; m.op = op; m.id = id; m.modifier = a;
    tt::ScopedLock l(c->lock);
    send_locked(c, m);
}
void tt_xembed_cursor(int idc)
{
    client *c;
    { tt::ScopedLock l(clients_lock); c = pointer_in; }
    if (!c) return;
    { tt::ScopedLock l(c->lock); if (c->cursor == idc) return; c->cursor = idc; }   /* WM_SETCURSOR sets it on every move */
    say(c, XE_CURSOR, (uint32_t)idc);
}
void tt_xembed_focus(HWND e, HWND focus, bool on)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return;
    if (client *c = find(e)) say(c, XE_FOCUS, on, (uint64_t)(uintptr_t)focus);
}
void tt_xembed_capture(HWND e, bool on)
{
    if (!__atomic_load_n(&nclients, __ATOMIC_RELAXED)) return;
    if (client *c = find(e)) say(c, XE_CAPTURE, on);
}
