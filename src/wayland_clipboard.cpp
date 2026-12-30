/* wayland_clipboard.cpp: the clipboard and drag and drop (wl_data_device) (split from wayland.cpp) */
#include "wayland_internal.h"
#include "util/keep_errno.h"
#include "util/poll_eintr.h"
#include "util/try_alloc.h"
#include <new>

/* ------------------------------------------------------------------ clipboard: wl_data_device
 *
 * The selection is the Windows clipboard shared with every Wayland client. Offers from others
 * (data_device.selection) are kept with their MIME types and read on demand (receive into a pipe);
 * our own selection is a wl_data_source offering the MIME types user32 derived from its formats,
 * and the data is written on the clipboard owner's thread (user32: tt_user_on_clip_send). Our own
 * sources carry a marker type, so a selection event for our own data is not taken for a change by
 * someone else; the marker carries the source's generation, the only sign of which source of ours is the
 * selection: Weston and Mutter ignore a set whose serial is not newer than the selection's (two sets with no
 * input between them) and do not cancel the old source, so the old one stays the selection and serves the
 * current data, and only its cancel means another program took the selection. */
static struct tt_wl_window *surface_window(struct wl_surface *s);
struct clip_offer { struct wl_data_offer *offer; std::vector<std::string> mimes; uint32_t src_actions = 0, action = 0; };
static std::vector<clip_offer *> clip_offers;        /* offers announced, not yet the selection or dropped */
/* dropped offers an IDropTarget is reading (oledrag.cpp), until tt_wl_dnd_finish */
struct dropped_offer { uint64_t id; struct wl_data_offer *offer; clip_offer *rec; };
static std::vector<dropped_offer> dnd_dropped;
static clip_offer *clip_sel;                          /* the current selection (others'), or NULL */
static struct wl_data_source *clip_source;            /* our newest source: the selection, set and unanswered, refused or queued */
char tt_wl::clip_marker[64];                           /* our drags; our selections add ";gen=N" */
/* every source of ours alive: earlier ones stay until the compositor cancels them or confirms a newer one.
 * done: the compositor has processed its set; refused: then, with the focus, no selection event named it */
struct clip_src { struct wl_data_source *s; uint32_t gen; bool done, refused, confirmed; };
static std::vector<clip_src> clip_srcs;
static uint32_t clip_gen, clip_conf_gen;   /* the newest source made; the newest the compositor named the selection */
static bool clip_conf_lost;                /* that one was cancelled while clip_source's set had no answer yet */
static bool clip_lost_due;                 /* clip_settled ran on cb_queue (rare pre-set_queue race): told by clip_cb_after */
static struct wl_data_source *clip_over;                 /* the one that was the selection when a set was queued */
static bool clip_seen_foreign; static std::vector<std::string> clip_seen_mimes;   /* else the foreign one we saw then */
static bool clip_deciding;                               /* queued set waiting on user32 to compare same-MIME foreign text */
static clip_src *src_find(struct wl_data_source *s) { for (clip_src &r : clip_srcs) if (r.s == s) return &r; return NULL; }
static bool has_confirmed_src(void) { for (const clip_src &x : clip_srcs) if (x.confirmed) return true; return false; }
typedef bool (*tt_wl_clip_test_read_fn)(const char *mime, tt::TryBuf &out, int timeout_ms, size_t cap);
static tt_wl_clip_test_read_fn clip_test_read_fn;
static bool clip_test_fail_alloc;
static bool clip_test_fail_stl;
static uint32_t clip_test_last_set_serial;
static int clip_test_drop_fds[2] = { -1, -1 };
template <typename V>
static inline bool clip_try_vec_grow(V &v, size_t total)
{
    if (__builtin_expect(clip_test_fail_stl, 0)) return false;
    return tt::try_vec_grow(v, total);
}
static bool try_copy_mimes(std::vector<std::string> &dst, const std::vector<std::string> &src)
{
    dst.clear();
    if (__builtin_expect(clip_test_fail_stl, 0)) return false;
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const std::string &m : src) {
        std::string s;
        if (!tt::try_str_reserve(s, m.size())) { dst.clear(); return false; }
        s.assign(m.data(), m.size());
        dst.push_back(std::move(s));
    }
    return true;
}
static bool try_push_str(std::vector<std::string> &v, const char *s)
{
    if (__builtin_expect(clip_test_fail_stl, 0)) return false;
    size_t n = strlen(s);
    std::string copy;
    if (!tt::try_str_reserve(copy, n) || !tt::try_vec_grow(v, v.size() + 1)) return false;
    copy.assign(s, n);
    v.push_back(std::move(copy));
    return true;
}
void tt_wl_clip_set_test_reader(tt_wl_clip_test_read_fn fn) { __atomic_store_n(&clip_test_read_fn, fn, __ATOMIC_RELEASE); }
static void src_drop(struct wl_data_source *s)
{
    for (size_t i = 0; i < clip_srcs.size(); i++) if (clip_srcs[i].s == s) { clip_srcs[i] = clip_srcs.back(); clip_srcs.pop_back(); break; }
    wl_data_source_destroy(s);
    wl_mark_flush();
}
static bool is_marker(const char *m) { size_t n = strlen(clip_marker); return n && !strncmp(m, clip_marker, n) && (!m[n] || m[n] == ';'); }
static bool is_ours(const clip_offer *c) { if (c) for (const std::string &m : c->mimes) if (is_marker(m.c_str())) return true; return false; }
static uint32_t offer_gen(const clip_offer *c)
{
    size_t n = strlen(clip_marker);
    if (c) for (const std::string &m : c->mimes) if (is_marker(m.c_str()) && !strncmp(m.c_str() + n, ";gen=", 5)) {
        tt::KeepErrno keep_errno;
        return (uint32_t)strtoul(m.c_str() + n + 5, NULL, 10);
    }
    return 0;
}
static clip_offer *find_offer(struct wl_data_offer *o)
{
    for (clip_offer *c : clip_offers) if (c->offer == o) return c;
    for (const dropped_offer &d : dnd_dropped) if (d.offer == o) return d.rec;
    return clip_sel && clip_sel->offer == o ? clip_sel : NULL;
}
static void offer_free(clip_offer *c)
{
    if (!c) return;
    for (size_t i = 0; i < clip_offers.size(); i++) if (clip_offers[i] == c) { clip_offers[i] = clip_offers.back(); clip_offers.pop_back(); break; }
    if (c->offer) { wl_data_offer_destroy(c->offer); wl_mark_flush(); }
    delete c;
}
static void offer_offer(void *d, struct wl_data_offer *o, const char *mime)
{
    tt_wl_lock();
    clip_offer *c = find_offer(o);
    if (c && mime) (void)try_push_str(c->mimes, mime);
    tt_wl_unlock();
}
static void offer_source_actions(void *d, struct wl_data_offer *o, uint32_t a)
{
    tt_wl_lock();
    clip_offer *c = find_offer(o);
    if (c) c->src_actions = a;
    tt_wl_unlock();
}
static void offer_action(void *d, struct wl_data_offer *o, uint32_t a)
{
    tt_wl_lock();
    clip_offer *c = find_offer(o);
    if (c) c->action = a;
    tt_wl_unlock();
}
static const struct wl_data_offer_listener offer_listener = { offer_offer, offer_source_actions, offer_action };
static void dd_data_offer(void *d, struct wl_data_device *dev, struct wl_data_offer *o)
{
    tt_wl_lock();
    clip_offer *c = __builtin_expect(clip_test_fail_alloc, 0) ? NULL : new (std::nothrow) clip_offer{ o, {} };
    if (!c || !clip_try_vec_grow(clip_offers, clip_offers.size() + 1)) {
        delete c;
        if (o) { wl_data_offer_destroy(o); wl_mark_flush(); }
        tt_wl_unlock();
        return;
    }
    clip_offers.push_back(c);
    wl_data_offer_add_listener(o, &offer_listener, NULL);
    tt_wl_unlock();
}
/* drag and drop from other clients: files (text/uri-list) dropped on a window that accepts them
 * (WS_EX_ACCEPTFILES) arrive as WM_DROPFILES; the data is read on a helper thread, since the drag
 * source may be in this process and its send event needs this thread */
static struct { struct wl_data_offer *offer; uint32_t serial; struct tt_wl_window *ww; bool vk; double x, y; HWND target; HWND ole; uint64_t id; } dnd;   /* x, y: application units */
void tt_wl_map_surface_point(struct tt_wl_window *ww, bool vk, double x, double y, double *ax, double *ay);   /* wayland_input.cpp */
/* under the lock: the drag's position on dnd.ww's surface -> application units (scaled, letterboxed; bug: surface pixels) */
static void dnd_at(wl_fixed_t x, wl_fixed_t y)
{
    dnd.x = wl_fixed_to_double(x); dnd.y = wl_fixed_to_double(y);
    if (dnd.ww) tt_wl_map_surface_point(dnd.ww, dnd.vk, dnd.x, dnd.y, &dnd.x, &dnd.y);
}
static uint64_t dnd_gen;
static bool offer_has(struct wl_data_offer *o, const char *mime)
{
    clip_offer *c = find_offer(o);
    if (c) for (const std::string &m : c->mimes) if (m == mime) return true;
    return false;
}
/* pending OLE notifications collected under tt_wl_lock() and dispatched after unlocking */
struct pending_ole {
    bool send_leave = false; uint64_t leave_id = 0; HWND leave_hwnd = NULL; POINT leave_pt = {};
    bool send_cur = false; int cur_kind = 0; uint64_t cur_id = 0; HWND cur_hwnd = NULL;
    POINT cur_pt = {}; std::vector<std::string> cur_mimes; uint32_t cur_actions = 0;
};
static void dispatch_ole(const pending_ole &po)
{
    if (po.send_leave) tt_ole_on_dnd(2, po.leave_id, po.leave_hwnd, po.leave_pt, std::vector<std::string>(), 0);
    if (po.send_cur) tt_ole_on_dnd(po.cur_kind, po.cur_id, po.cur_hwnd, po.cur_pt, po.cur_mimes, po.cur_actions);
}
/* a registered IDropTarget under the pointer gets the drag (enter / motion; it answers through
 * tt_wl_dnd_feedback); returns false when there is none */
static bool dnd_route_ole(pending_ole &po)
{
    POINT pt = {};
    tt_window *win = dnd.ww ? dnd.ww->win : NULL;
    HWND ole = dnd.offer && win ? tt_ole_drop_target_at(win, dnd.x, dnd.y, &pt) : NULL;
    if (dnd.ole && dnd.ole != ole) { po.send_leave = true; po.leave_id = dnd.id; po.leave_hwnd = dnd.ole; po.leave_pt = pt; }
    if (!ole) {
        if (dnd.ole) { wl_data_offer_accept(dnd.offer, dnd.serial, NULL); dnd.ole = NULL; }
        return false;
    }
    clip_offer *c = find_offer(dnd.offer);
    if (c && !try_copy_mimes(po.cur_mimes, c->mimes)) {
        if (dnd.ole) {
            if (!po.send_leave) { po.send_leave = true; po.leave_id = dnd.id; po.leave_hwnd = dnd.ole; po.leave_pt = pt; }
            wl_data_offer_accept(dnd.offer, dnd.serial, NULL);
            dnd.ole = NULL;
        }
        return false;
    }
    if (!c) po.cur_mimes.clear();
    po.send_cur = true; po.cur_kind = dnd.ole == ole ? 1 : 0; po.cur_id = dnd.id; po.cur_hwnd = ole;
    po.cur_pt = pt; po.cur_actions = c ? c->src_actions : 0;
    dnd.ole = ole; dnd.target = nullptr;
    return true;
}
static void dnd_update(pending_ole &po)
{
    if (!dnd.offer) return;
    dnd.target = nullptr;
    if (dnd_route_ole(po)) return;
    tt_window *win = dnd.ww ? dnd.ww->win : NULL;
    if (win && offer_has(dnd.offer, "text/uri-list")) dnd.target = tt_user_drop_target(win, dnd.x, dnd.y);
    wl_data_offer_accept(dnd.offer, dnd.serial, dnd.target ? "text/uri-list" : NULL);
    if (wl_data_offer_get_version(dnd.offer) >= 3)
        wl_data_offer_set_actions(dnd.offer, dnd.target ? WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE : 0,
                                  dnd.target ? WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY : 0);
}
static void dnd_forget(pending_ole &po)
{
    if (!dnd.offer) return;
    if (dnd.ole) { po.send_leave = true; po.leave_id = dnd.id; po.leave_hwnd = dnd.ole; po.leave_pt = {}; dnd.ole = NULL; }
    clip_offer *c = find_offer(dnd.offer);
    if (c) offer_free(c); else { wl_data_offer_destroy(dnd.offer); wl_mark_flush(); }
    dnd.offer = NULL; dnd.target = nullptr; dnd.ww = NULL;
}
void tt_wl::dnd_forget_window(struct tt_wl_window *ww)
{
    if (dnd.ww == ww) { dnd.ww = NULL; dnd.target = nullptr; }
}
static void dd_enter(void *d, struct wl_data_device *dev, uint32_t serial, struct wl_surface *s, wl_fixed_t x, wl_fixed_t y, struct wl_data_offer *o)
{
    pending_ole prev = {}, cur = {};
    tt_wl_lock();
    if (dnd.offer && dnd.offer != o) dnd_forget(prev);
    dnd.offer = o; dnd.serial = serial; dnd.ww = surface_window(s); dnd.id = ++dnd_gen; dnd.ole = NULL;
    dnd.vk = dnd.ww && s == dnd.ww->vk_surface;
    dnd_at(x, y);
    dnd_update(cur);
    tt_wl_unlock();
    flush();
    dispatch_ole(prev);
    dispatch_ole(cur);
}
static void dd_leave(void *d, struct wl_data_device *dev)
{
    pending_ole po = {};
    tt_wl_lock();
    dnd_forget(po);
    tt_wl_unlock();
    dispatch_ole(po);
}
static void dd_motion(void *d, struct wl_data_device *dev, uint32_t t, wl_fixed_t x, wl_fixed_t y)
{
    pending_ole po = {};
    tt_wl_lock();
    dnd_at(x, y);
    HWND before = dnd.target;
    tt_window *win = dnd.ww ? dnd.ww->win : NULL;
    if (dnd.offer && (dnd.ole || (win && tt_ole_drop_target_at(win, dnd.x, dnd.y, NULL)))) dnd_update(po);
    else if (dnd.offer && win && offer_has(dnd.offer, "text/uri-list")) {
        HWND now = tt_user_drop_target(win, dnd.x, dnd.y);
        if (now != before) dnd_update(po);
    }
    tt_wl_unlock();
    flush();
    dispatch_ole(po);
}
/* the whole answer of a peer within timeout_ms and a size cap: a peer that never stops writing fails the read
 * (GetClipboardData returns NULL) instead of hanging the caller and growing without limit */
static void set_nonblock(int fd)
{
    tt::KeepErrno keep_errno;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}
static bool read_answer(int fd, tt::TryBuf &out, int timeout_ms, size_t cap = 0)
{
    tt::KeepErrno keep_errno;
    const int64_t end = mono_ns() + (int64_t)timeout_ms * 1000000;
    out = tt::TryBuf();
    char *buf = (char *)malloc(65536);
    if (!buf) { close(fd); return false; }
    for (;;) {
        int64_t left_ns = end - mono_ns();
        if (left_ns <= 0) break;
        int64_t left = (left_ns + 999999) / 1000000;
        int poll_ms = left > INT_MAX ? INT_MAX : (int)left;
        int r = tt_poll_fd_eintr(fd, POLLIN, poll_ms);
        if (r <= 0) break;   /* the owner does not answer in time */
        ssize_t n = read(fd, buf, 65536);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n == 0) { free(buf); close(fd); return true; }
        if (n < 0 || (cap && (size_t)n > cap - out.size()) || !out.append(buf, (size_t)n)) break;
    }
    free(buf);
    close(fd);
    out = tt::TryBuf();
    return false;
}
struct drop_job { struct wl_data_offer *offer; int fd; HWND target; POINT pt; clip_offer *rec; };
static void *drop_reader(void *p)
{
    drop_job *j = (drop_job *)p;
    tt::TryBuf data;
    (void)read_answer(j->fd, data, 5000);
    tt_wl_lock();
    if (data.size() > 0 && wl_data_offer_get_version(j->offer) >= 3 && j->rec && j->rec->action)
        wl_data_offer_finish(j->offer);
    if (j->rec) offer_free(j->rec); else wl_data_offer_destroy(j->offer);
    tt_wl_unlock();
    flush();
    if (data.size() > 0) tt_user_on_drop_files(j->target, std::move(data), j->pt);
    delete j;
    return NULL;
}
static void dd_drop(void *d, struct wl_data_device *dev)
{
    tt_wl_lock();
    if (dnd.offer && dnd.ole) {   /* an IDropTarget: it reads what it wants, then tt_wl_dnd_finish */
        POINT pt = {};
        HWND ole = dnd.ww && dnd.ww->win ? tt_ole_drop_target_at(dnd.ww->win, dnd.x, dnd.y, &pt) : NULL;
        clip_offer *c = find_offer(dnd.offer);
        std::vector<std::string> mimes;
        if (!clip_try_vec_grow(dnd_dropped, dnd_dropped.size() + 1) ||
            (c && !try_copy_mimes(mimes, c->mimes))) {
            pending_ole po = {};
            dnd_forget(po);
            tt_wl_unlock();
            { tt::KeepErrno ke; flush(); }
            dispatch_ole(po);
            return;
        }
        if (c) for (size_t i = 0; i < clip_offers.size(); i++) if (clip_offers[i] == c) { clip_offers[i] = clip_offers.back(); clip_offers.pop_back(); break; }
        dnd_dropped.push_back({ dnd.id, dnd.offer, c });
        uint32_t sa = c ? c->src_actions : 0;
        HWND target = ole ? ole : dnd.ole;
        uint64_t id = dnd.id;
        dnd.offer = NULL; dnd.target = nullptr; dnd.ole = NULL;
        tt_wl_unlock();
        tt_ole_on_dnd(3, id, target, pt, mimes, sa);
        return;
    }
    int p[2];
    bool pipe_ok = false;
    if (dnd.offer && dnd.target && dnd.ww && dnd.ww->win) {
        tt::KeepErrno keep_errno;
        pipe_ok = pipe2(p, O_CLOEXEC) >= 0;
    }
    if (!pipe_ok) {
        pending_ole po = {};
        dnd_forget(po);
        tt_wl_unlock();
        dispatch_ole(po);
        return;
    }
    set_nonblock(p[0]);
    RECT sr; tt_window_surface_rect(dnd.ww->win, &sr);
    drop_job *j = __builtin_expect(clip_test_fail_alloc, 0) ? NULL : new (std::nothrow) drop_job{ dnd.offer, p[0], dnd.target, { sr.left + (LONG)dnd.x, sr.top + (LONG)dnd.y }, find_offer(dnd.offer) };
    if (!j) {
        if (__builtin_expect(clip_test_fail_alloc, 0)) { clip_test_drop_fds[0] = p[0]; clip_test_drop_fds[1] = p[1]; }
        { tt::KeepErrno keep_errno; close(p[0]); close(p[1]); }
        pending_ole po = {};
        dnd_forget(po);
        tt_wl_unlock();
        { tt::KeepErrno keep_errno; flush(); }
        dispatch_ole(po);
        return;
    }
    if (j->rec) for (size_t i = 0; i < clip_offers.size(); i++) if (clip_offers[i] == j->rec) { std::swap(clip_offers[i], clip_offers.back()); break; }
    wl_data_offer_receive(dnd.offer, "text/uri-list", p[1]);
    { tt::KeepErrno keep_errno; close(p[1]); }
    dnd.offer = NULL; dnd.target = nullptr;   /* the reader owns the offer now */
    tt_wl_unlock();
    {
        tt::KeepErrno keep_errno;
        flush();
        pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&t, &a, drop_reader, j)) {   /* no reader: the offer goes now (the source sees the drop cancelled) */
            close(j->fd);
            tt_wl_lock();
            if (j->rec) offer_free(j->rec); else wl_data_offer_destroy(j->offer);
            tt_wl_unlock();
            flush();
            delete j;
        }
        pthread_attr_destroy(&a);
    }
}

/* OLE drag and drop (oledrag.cpp): the drop target's answer, reading a (dropped) offer, the end */
static uint32_t preferred_action(uint32_t a) { return a & WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY ? (uint32_t)WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY : (a & WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE); }
void tt_wl_dnd_feedback(uint64_t id, uint32_t actions, const char *mime)
{
    tt::KeepErrno keep_errno;
    tt_wl_lock();
    if (dnd.offer && dnd.id == id) {
        wl_data_offer_accept(dnd.offer, dnd.serial, actions ? mime : NULL);
        if (wl_data_offer_get_version(dnd.offer) >= 3) wl_data_offer_set_actions(dnd.offer, actions, preferred_action(actions));
    }
    tt_wl_unlock();
    flush();
}
bool tt_wl_dnd_read(uint64_t id, const char *mime, tt::TryBuf &out, int timeout_ms)
{
    tt::KeepErrno keep_errno;
    out = tt::TryBuf();
    int p[2];
    tt_wl_lock();
    struct wl_data_offer *o = dnd.offer && dnd.id == id ? dnd.offer : NULL;
    for (dropped_offer &d : dnd_dropped) if (d.id == id) o = d.offer;
    if (!o || pipe2(p, O_CLOEXEC) < 0) { tt_wl_unlock(); return false; }
    set_nonblock(p[0]);
    wl_data_offer_receive(o, mime, p[1]);
    close(p[1]);
    tt_wl_unlock();
    flush();
    return read_answer(p[0], out, timeout_ms) && out.size() > 0;
}
void tt_wl_dnd_finish(uint64_t id, uint32_t action)
{
    tt::KeepErrno keep_errno;
    tt_wl_lock();
    for (size_t i = 0; i < dnd_dropped.size(); i++) {
        if (dnd_dropped[i].id != id) continue;
        dropped_offer d = dnd_dropped[i];
        dnd_dropped[i] = dnd_dropped.back();
        dnd_dropped.pop_back();
        /* finish only for an accepted drop with an action (anything else is a protocol error) */
        if (action && wl_data_offer_get_version(d.offer) >= 3 && d.rec && d.rec->action) wl_data_offer_finish(d.offer);
        wl_data_offer_destroy(d.offer);
        if (d.rec) { d.rec->offer = NULL; delete d.rec; }
        break;
    }
    tt_wl_unlock();
    flush();
}
/* our DoDragDrop: a drag source with the data object's MIME types */
static struct { struct wl_data_source *src; void (*cb)(int ev, const char *mime, int fd, uint32_t action); bool engaged; } drag;
std::string tt_wl::drag_marker;
static bool drag_ignore_test;   /* test hook: start_drag is not sent, as a compositor that ignores it without a cancel */
void tt_wl_test_ignore_drag(bool on) { tt_wl_lock(); drag_ignore_test = on; tt_wl_unlock(); }
const std::string &tt_wl_drag_marker(void) { return drag_marker; }
static void drag_target(void *d, struct wl_data_source *s, const char *mime)
{
    tt_wl_lock();
    if (s == drag.src) drag.engaged = true;
    tt_wl_unlock();
}
/* a button released to us while our drag should hold the pointer: the compositor did not start the drag
 * (a stale serial, the button already up); without this DoDragDrop waited for a drop that never comes */
void tt_wl::drag_refused(void)
{
    tt_wl_lock();
    void (*cb)(int, const char *, int, uint32_t) = drag.src && !drag.engaged ? drag.cb : NULL;
    tt_wl_unlock();
    if (cb) cb(TT_DRAG_CANCELLED, NULL, -1, 0);
}
static void drag_send(void *d, struct wl_data_source *s, const char *mime, int32_t fd)
{
    tt_wl_lock();
    void (*cb)(int, const char *, int, uint32_t) = (s == drag.src && mime && strcmp(mime, clip_marker)) ? drag.cb : NULL;
    tt_wl_unlock();
    if (!cb) { tt::KeepErrno ke; close(fd); return; }
    cb(TT_DRAG_SEND, mime, fd, 0);
}
static void drag_cancelled(void *d, struct wl_data_source *s)
{
    tt_wl_lock();
    void (*cb)(int, const char *, int, uint32_t) = s == drag.src ? drag.cb : NULL;
    tt_wl_unlock();
    if (cb) cb(TT_DRAG_CANCELLED, NULL, -1, 0);
}
static void drag_dropped(void *d, struct wl_data_source *s)
{
    tt_wl_lock();
    void (*cb)(int, const char *, int, uint32_t) = NULL;
    if (s == drag.src) { drag.engaged = true; cb = drag.cb; }
    tt_wl_unlock();
    if (cb) cb(TT_DRAG_DROPPED, NULL, -1, 0);
}
static void drag_finished(void *d, struct wl_data_source *s)
{
    tt_wl_lock();
    void (*cb)(int, const char *, int, uint32_t) = s == drag.src ? drag.cb : NULL;
    tt_wl_unlock();
    if (cb) cb(TT_DRAG_FINISHED, NULL, -1, 0);
}
static void drag_action(void *d, struct wl_data_source *s, uint32_t a)
{
    tt_wl_lock();
    void (*cb)(int, const char *, int, uint32_t) = NULL;
    if (s == drag.src) { drag.engaged = true; cb = drag.cb; }
    tt_wl_unlock();
    if (cb) cb(TT_DRAG_ACTION, NULL, -1, a);
}
static const struct wl_data_source_listener drag_listener = { drag_target, drag_send, drag_cancelled, drag_dropped, drag_finished, drag_action };
/* the drag icon: a surface with the image, the pointer at its hot spot */
static struct { struct wl_surface *surface; struct tt_wl_buf *buf; int last; } drag_icon;
static void drag_icon_free_locked(void)
{
    if (drag_icon.surface) wl_surface_destroy(drag_icon.surface);
    if (drag_icon.buf) buf_retire(drag_icon.buf);
    drag_icon.surface = NULL; drag_icon.buf = NULL;
}
/* Build and premultiply the drag-icon shm memfd off tt_wl_lock() so slow shm I/O never stalls Wayland threads. */
static int drag_icon_prepare_fd(const tt_drag_icon *icon, size_t *out_size)
{
    tt::KeepErrno keep_errno;
    *out_size = 0;
    if (!icon || !icon->px || icon->w <= 0 || icon->h <= 0 || icon->w > INT32_MAX / 4) return -1;
    size_t npix = 0, size = 0;
    if (!tt::checked_mul((size_t)icon->w, (size_t)icon->h, &npix) || !tt::checked_mul(npix, (size_t)4, &size) || size > (size_t)INT32_MAX) return -1;
    int fd = memfd_create("titania-drag-icon", MFD_CLOEXEC);
    if (fd < 0) return -1;
    void *map = tt_fd_fill(fd, size) ? mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (map == MAP_FAILED) { close(fd); return -1; }
    uint32_t *out = (uint32_t *)map;
    for (size_t i = 0; i < npix; i++) {   /* wl_shm ARGB8888 is premultiplied */
        uint32_t p = icon->px[i], a = p >> 24;
        out[i] = a << 24 | (((p >> 16) & 0xFF) * a / 255) << 16 | (((p >> 8) & 0xFF) * a / 255) << 8 | ((p & 0xFF) * a / 255);
    }
    munmap(map, size);
    *out_size = size;
    return fd;
}
static void drag_icon_attach_locked(const tt_drag_icon *icon, int fd, size_t size)
{
    tt::KeepErrno keep_errno;
    drag_icon.last = 0;
    if (fd < 0 || !icon || !size || !wl.shm || !wl.compositor) {
        if (fd >= 0) close(fd);
        return;
    }
    struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)size);
    struct wl_buffer *b = pool ? wl_shm_pool_create_buffer(pool, 0, icon->w, icon->h, icon->w * 4, WL_SHM_FORMAT_ARGB8888) : NULL;
    if (pool) wl_shm_pool_destroy(pool);
    close(fd);
    drag_icon.buf = buf_wrap(b);
    if (!drag_icon.buf) return;
    drag_icon.surface = wl_compositor_create_surface(wl.compositor);
    if (!drag_icon.surface) { buf_retire(drag_icon.buf); drag_icon.buf = NULL; return; }
    if (wl_surface_get_version(drag_icon.surface) >= 5) { wl_surface_attach(drag_icon.surface, drag_icon.buf->b, 0, 0); wl_surface_offset(drag_icon.surface, -icon->hx, -icon->hy); }
    else wl_surface_attach(drag_icon.surface, drag_icon.buf->b, -icon->hx, -icon->hy);
    wl_surface_damage(drag_icon.surface, 0, 0, icon->w, icon->h);   /* committed after start_drag gave it its role */
    drag_icon.last = (int)(((uint32_t)icon->w << 16) | ((uint32_t)icon->h & 0xFFFFu));
}
int tt_wl_test_drag_icon(void) { tt_wl_lock(); int r = drag_icon.last; tt_wl_unlock(); return r; }
bool tt_wl_drag_start(const std::vector<std::string> &mimes, uint32_t actions, void (*cb)(int, const char *, int, uint32_t), const tt_drag_icon *icon)
{
    tt::KeepErrno keep_errno;
    if (!tt_wl_available() || !actions) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = wl.pointer_focus;
    bool can_start = (wl.data_device || drag_ignore_test) && wl.data_device_mgr && ww && ww->surface && wl.buttons_down > 0 && !drag.src;
    bool want_icon = can_start && icon && icon->px && wl.shm && wl.compositor;
    tt_wl_unlock();
    if (!can_start) return false;

    size_t icon_size = 0;
    int icon_fd = want_icon ? drag_icon_prepare_fd(icon, &icon_size) : -1;

    tt_wl_lock();
    ww = wl.pointer_focus;
    if ((!wl.data_device && !drag_ignore_test) || !wl.data_device_mgr || !ww || !ww->surface || wl.buttons_down <= 0 || drag.src) {
        tt_wl_unlock();
        if (icon_fd >= 0) close(icon_fd);
        return false;
    }
    drag.src = wl_data_device_manager_create_data_source(wl.data_device_mgr);
    if (!drag.src) {
        tt_wl_unlock();
        if (icon_fd >= 0) close(icon_fd);
        return false;
    }
    drag.cb = cb; drag.engaged = false;
    wl_data_source_add_listener(drag.src, &drag_listener, NULL);
    for (const std::string &m : mimes) wl_data_source_offer(drag.src, m.c_str());
    wl_data_source_offer(drag.src, clip_marker);
    if (wl_data_source_get_version(drag.src) >= 3) wl_data_source_set_actions(drag.src, actions);
    drag_icon_attach_locked(icon, icon_fd, icon_size);
    if (!drag_ignore_test) wl_data_device_start_drag(wl.data_device, drag.src, ww->surface, drag_icon.surface, wl.button_serial);
    /* the buffer goes in with a commit after start_drag: Weston maps a drag icon only from the commit hook
     * the role installs (a commit before it left the icon unmapped), as GTK does it */
    if (drag_icon.surface) {
        if (drag_icon.buf) drag_icon.buf->busy++;
        wl_surface_commit(drag_icon.surface);
    }
    wl.buttons_down = 0;   /* the compositor has the pointer until the drop */
    tt_wl_unlock();
    flush();
    return true;
}
void tt_wl_drag_cancel(void) { tt_wl_drag_end(); }
void tt_wl_drag_end(void)
{
    tt::KeepErrno keep_errno;
    tt_wl_lock();
    if (drag.src) wl_data_source_destroy(drag.src);
    drag.src = NULL; drag.cb = NULL;
    drag_icon_free_locked();
    tt_wl_unlock();
    flush();
}
static void dd_selection(void *d, struct wl_data_device *dev, struct wl_data_offer *o)
{
    tt_wl_lock();
    clip_offer *c = NULL;
    if (o) {
        for (size_t i = 0; i < clip_offers.size(); i++)
            if (clip_offers[i]->offer == o) { c = clip_offers[i]; clip_offers[i] = clip_offers.back(); clip_offers.pop_back(); break; }
        if (!c && clip_sel && clip_sel->offer == o) c = clip_sel;
    }
    if (clip_sel && clip_sel != c) offer_free(clip_sel);
    clip_sel = c;
    bool ours = is_ours(c), tell = !ours, set = false, decide = false;
    uint32_t decide_gen = 0;
    if (uint32_t gen = ours ? offer_gen(c) : 0) clip_confirm_locked(gen);
    if (clip_pending && !clip_deciding) {
        /* the selection the compositor sends with our focus decides a queued set (whether it arrives before
         * or after wl_keyboard.enter): a foreign one other than the one we saw before queuing was made after
         * our set (last writer wins, as on Windows), so the queued set goes; same MIME types ask user32 to
         * compare the text before pushing or dropping */
        bool was_awaiting = clip_awaiting;
        clip_awaiting = false;
        if (c && !ours && (clip_over || !clip_seen_foreign || c->mimes != clip_seen_mimes)) {
            src_drop(clip_source); clip_source = NULL; clip_pending = false; clip_over = NULL;
            TT_TRACE("clipboard: queued selection dropped, another program set a newer one\n");
        } else if (c && !ours) {
            clip_deciding = true; decide = true; decide_gen = clip_gen; tell = false;
        } else if (was_awaiting) {
            clip_set_locked(clip_await_serial); tell = false; set = true;
        } else {
            tell = false;
        }
    } else if (clip_deciding && clip_pending) {
        /* a second selection event arrived while deciding: a foreign one with focus is newer */
        clip_deciding = false;
        if (c && !ours) {
            src_drop(clip_source); clip_source = NULL; clip_pending = false;
            TT_TRACE("clipboard: queued selection dropped, another program set a newer one\n");
        } else if (wl.keyboard_focus) { clip_set_locked(wl.last_serial); tell = false; set = true; }
        else tell = false;
    } else if (clip_source && !ours) {
        clip_src *r = src_find(clip_source);
        if (!clip_pending && r && r->done && !r->confirmed && (clip_conf_lost || !has_confirmed_src())) {
            /* no confirmed source of ours is alive and clip_source's set was answered without becoming the
             * selection (refused or lost before confirmation): this foreign offer is theirs */
            src_drop(clip_source); clip_source = NULL; clip_conf_lost = false;
        } else tell = false;   /* stale (sent with the focus): only our source's cancel means we lost it */
    }
    std::vector<std::string> mimes;
    if (c && (tell || decide) && !try_copy_mimes(mimes, c->mimes)) {
        if (decide) {
            clip_deciding = false;
            decide = false;
            if (clip_source) { src_drop(clip_source); clip_source = NULL; }
            clip_pending = false; clip_over = NULL;
        }
        tell = false;
    }
    tt_wl_unlock();
    if (set) flush();
    if (tell || decide) tt_user_on_clip_offer(mimes, decide ? decide_gen : 0);
}
const struct wl_data_device_listener tt_wl::data_device_listener = { dd_data_offer, dd_enter, dd_leave, dd_motion, dd_drop, dd_selection };

/* replaced by someone else: the only sign that we lost the selection (foreign offers while our source lives
 * are stale, dd_selection). With the focus, a new offer that came first is theirs; without it we have not
 * seen whose, so the clipboard is empty here until the focus brings it. Called locked, unlocks. */
static void clip_lost_unlock(void)
{
    bool theirs = wl.keyboard_focus && clip_sel && !is_ours(clip_sel);
    std::vector<std::string> mimes;
    if (theirs && !try_copy_mimes(mimes, clip_sel->mimes)) theirs = false;
    tt_wl_unlock();
    if (theirs) tt_user_on_clip_offer(mimes);
    else tt_user_on_clip_lost();
}
/* the compositor named our source gen the selection: the older ones were cancelled or never taken */
void tt_wl::clip_confirm_locked(uint32_t gen)
{
    clip_src *r = NULL;
    for (clip_src &x : clip_srcs) if (x.gen == gen) r = &x;
    if (gen <= clip_conf_gen || !r) return;
    r->confirmed = true; clip_conf_gen = gen; clip_conf_lost = false;
    struct wl_data_source *keep = r->s;
    size_t w = 0;
    for (size_t i = 0; i < clip_srcs.size(); i++) {
        if (clip_srcs[i].gen >= gen) {
            if (w != i) clip_srcs[w] = clip_srcs[i];
            w++;
            continue;
        }
        if (clip_srcs[i].s == clip_over) clip_over = keep;
        wl_data_source_destroy(clip_srcs[i].s);
        wl_mark_flush();
    }
    clip_srcs.resize(w);
}
/* the compositor has processed the set of source gen: with the focus and no selection event naming it, it was
 * refused (a serial not newer than the selection's). A refused one that is superseded goes; one that is still
 * clip_source keeps the data, served through the confirmed one, unless that one was cancelled meanwhile */
static void clip_settled(void *d, struct wl_callback *cb, uint32_t t)
{
    wl_callback_destroy(cb);
    uint32_t gen = (uint32_t)((uintptr_t)d & 0xFFFFFFFFu);
    tt_wl_lock();
    clip_src *r = NULL;
    for (clip_src &x : clip_srcs) if (x.gen == gen) r = &x;
    bool lost = false;
    if (r) r->done = true;
    if (r && !r->confirmed) {
        if (wl.keyboard_focus) {
            r->refused = true;
            if (r->s != clip_source) {
                if (r->s == clip_over) clip_over = NULL;
                src_drop(r->s);
            } else if (clip_conf_lost) {
                src_drop(clip_source); clip_source = NULL; clip_conf_lost = false; lost = true;
            } else if (!has_confirmed_src()) {
                src_drop(clip_source); clip_source = NULL;
                if (clip_sel && !is_ours(clip_sel)) lost = true;
            }
        } else if (r->s == clip_source && !clip_pending && !has_confirmed_src()) {
            src_drop(clip_source); clip_source = NULL;
            if (clip_conf_lost) { clip_conf_lost = false; lost = true; }
        } else if (r->s != clip_source && !has_confirmed_src()) {
            if (r->s == clip_over) clip_over = NULL;
            src_drop(r->s);
        }
    }
    if (lost && in_cb_dispatch) {
        __atomic_store_n(&clip_lost_due, true, __ATOMIC_RELEASE);
        tt_wl_unlock();
    } else if (lost) {
        clip_lost_unlock();
    } else {
        tt_wl_unlock();
    }
}
static const struct wl_callback_listener clip_settled_listener = { clip_settled };
/* event thread, after cb_dispatch released tt_wl_lock: tell a loss clip_settled found if it ran on cb_queue */
void tt_wl::clip_cb_after(void)
{
    if (!__atomic_load_n(&clip_lost_due, __ATOMIC_ACQUIRE)) return;
    tt_wl_lock();
    bool tell = __atomic_exchange_n(&clip_lost_due, false, __ATOMIC_RELAXED);   /* (a set since cleared it) */
    if (tell) clip_lost_unlock(); else tt_wl_unlock();
}
static void source_target(void *d, struct wl_data_source *s, const char *mime) {}
static void source_send(void *d, struct wl_data_source *s, const char *mime, int32_t fd)
{
    /* an earlier selection of ours that is still the selection (a set queued) serves the current data */
    tt_wl_lock();
    bool ok = src_find(s) != NULL && mime && !is_marker(mime);
    tt_wl_unlock();
    if (!ok) { tt::KeepErrno ke; close(fd); return; }
    tt_user_on_clip_send(mime, fd);   /* user32 writes and closes it on the owner's thread */
}
static void source_cancelled(void *d, struct wl_data_source *s)
{
    tt_wl_lock();
    bool cur = s == clip_source;
    clip_src *r = src_find(s), *n = clip_source ? src_find(clip_source) : NULL;
    if (!cur && r && r->gen == clip_conf_gen && n && !clip_pending) {
        /* the selection was this one, the newer set was not taken (yet): refused, we lost it; unanswered, its
         * answer decides (clip_settled) */
        if (n->refused) { src_drop(clip_source); clip_source = NULL; cur = true; }
        else clip_conf_lost = true;
    }
    if (s == clip_over) {
        clip_over = NULL;
        /* the selection we had when a set was queued was replaced: someone copied after that set, theirs wins */
        if (clip_pending) { src_drop(clip_source); clip_source = NULL; cur = true; TT_TRACE("clipboard: queued selection dropped, another program set a newer one\n"); }
    }
    if (cur) { clip_source = NULL; clip_pending = false; clip_awaiting = false; clip_deciding = false; clip_conf_lost = false; }
    src_drop(s);
    if (cur) clip_lost_unlock(); else tt_wl_unlock();
}
static void source_dnd_drop(void *d, struct wl_data_source *s) {}
static void source_dnd_finished(void *d, struct wl_data_source *s) {}
static void source_action(void *d, struct wl_data_source *s, uint32_t a) {}
static const struct wl_data_source_listener source_listener = { source_target, source_send, source_cancelled, source_dnd_drop, source_dnd_finished, source_action };

bool tt_wl_clip_available(void) { return tt_wl_available() && wl.data_device; }
/* become the selection owner with these MIME types (none: give the selection up). Compositors take a
 * selection only from the client with the keyboard focus, with a serial of its input: a program that sets
 * the clipboard in the background (no focus) has it queued until one of its windows gets the focus, as Wine
 * and the X11 bridges do; meanwhile the clipboard is this process's own (docs/arch/window.md). At the focus
 * the compositor's selection event decides (dd_selection; a sync if none comes). An empty clipboard is not
 * queued: a NULL selection at the focus would wipe another program's newer one. */
void tt_wl::clip_set_locked(uint32_t serial)
{
    clip_test_last_set_serial = serial;
    wl_data_device_set_selection(wl.data_device, clip_source, serial);
    if (clip_src *r = clip_source ? src_find(clip_source) : NULL)
        sync_listen_default_locked(&clip_settled_listener, (void *)(uintptr_t)r->gen);
    clip_pending = clip_awaiting = clip_deciding = false;
    clip_over = NULL;
}
static void clip_sync_done(void *d, struct wl_callback *cb, uint32_t t)
{
    wl_callback_destroy(cb);
    tt_wl_lock();
    bool go = clip_awaiting && clip_pending && !clip_deciding && wl.keyboard_focus;   /* no selection event came with the focus */
    clip_awaiting = false;
    if (go) { clip_set_locked(clip_await_serial); wl_mark_flush(); }
    tt_wl_unlock();
}
static const struct wl_callback_listener clip_sync_listener = { clip_sync_done };
extern bool tt_wl_h15a_fail_proxy;
void tt_wl::clip_set_pending(uint32_t serial)
{
    tt_wl_lock();
    bool go = clip_pending && wl.data_device;
    if (go) {
        clip_await_serial = serial;
        if (!clip_awaiting && !clip_deciding) {
            if (struct wl_callback *cb = __builtin_expect(tt_wl_h15a_fail_proxy, 0) ? NULL : wl_display_sync(wl_cb_display())) {
                clip_awaiting = true;
                wl_callback_add_listener(cb, &clip_sync_listener, NULL);
            }
        }
    }
    tt_wl_unlock();
    if (go) { TT_TRACE("clipboard: queued selection, focus (serial %u)\n", serial); flush(); }
}
bool tt_wl_clip_decide_pending(uint32_t gen, bool take_foreign)
{
    tt::KeepErrno keep_errno;
    bool acted = false, set = false;
    tt_wl_lock();
    if (clip_deciding && clip_pending && clip_source && clip_gen == gen) {
        clip_deciding = false;
        acted = true;
        if (take_foreign) {
            src_drop(clip_source); clip_source = NULL; clip_pending = false;
            TT_TRACE("clipboard: queued selection dropped, another program set a newer one\n");
        } else if (wl.keyboard_focus) {
            clip_set_locked(wl.last_serial);
            set = true;
        }
    }
    tt_wl_unlock();
    if (set || (acted && take_foreign)) flush();
    return acted;
}
bool tt_wl_clip_set(const std::vector<std::string> &mimes)
{
    tt::KeepErrno keep_errno;
    if (!tt_wl_clip_available()) return false;
    tt_wl_lock();
    bool queued = !wl.keyboard_focus;
    /* a set one stays until the compositor cancels it: destroyed, compositors with a clipboard manager (Weston,
     * Klipper) put a copy of it up as someone else's selection */
    if (clip_source && !clip_pending) {
        clip_src *r = src_find(clip_source);
        struct wl_data_source *sel = clip_source;
        if (r && (r->refused || (r->done && !r->confirmed && !has_confirmed_src()))) {   /* never the selection: the confirmed one is */
            src_drop(clip_source); sel = NULL;
            for (clip_src &x : clip_srcs) if (x.gen == clip_conf_gen) sel = x.s;
        }
        if (queued) clip_over = sel;
    } else if (clip_source) src_drop(clip_source);
    clip_source = NULL; clip_deciding = false; clip_conf_lost = false; __atomic_store_n(&clip_lost_due, false, __ATOMIC_RELAXED);
    if (queued && mimes.empty()) {   /* emptied without the focus: what we offered goes */
        for (clip_src &x : clip_srcs) wl_data_source_destroy(x.s);
        clip_srcs.clear(); clip_over = NULL;
        wl_mark_flush();
    }
    if (!mimes.empty()) {
        if (!clip_try_vec_grow(clip_srcs, clip_srcs.size() + 1)) {
            clip_pending = clip_awaiting = false;
            clip_over = NULL;
            tt_wl_unlock();
            return false;
        }
        clip_source = (__builtin_expect(tt_wl_h15a_fail_proxy, 0) || !wl.data_device_mgr) ? NULL : wl_data_device_manager_create_data_source(wl.data_device_mgr);
        if (!clip_source) {
            clip_pending = clip_awaiting = false;
            clip_over = NULL;
            tt_wl_unlock();
            return false;
        }
        wl_data_source_add_listener(clip_source, &source_listener, NULL);
        for (const std::string &m : mimes) wl_data_source_offer(clip_source, m.c_str());
        char mark[96];
        snprintf(mark, sizeof mark, "%s;gen=%u", clip_marker, ++clip_gen);
        wl_data_source_offer(clip_source, mark);
        clip_srcs.push_back({ clip_source, clip_gen, false, false, false });
    }
    if (queued) {
        if (!clip_pending && !clip_over) {   /* the selection as we last saw it: a different one at the focus is newer */
            clip_seen_foreign = clip_sel && !is_ours(clip_sel);
            if (clip_seen_foreign) {
                if (!try_copy_mimes(clip_seen_mimes, clip_sel->mimes)) clip_seen_foreign = false;
            } else {
                clip_seen_mimes.clear();
            }
        }
        clip_pending = clip_source != NULL;
        if (!clip_pending) { clip_awaiting = false; clip_deciding = false; }
    } else clip_set_locked(wl.last_serial);
    tt_wl_unlock();
    if (queued) {
        static bool told;
        if (!told) { told = true; tt_log("clipboard: set without the keyboard focus; other programs see it when a window of this process gets the focus\n"); }
    } else flush();
    return true;
}
/* read the current foreign selection in one MIME type */
bool tt_wl_clip_read(const char *mime, tt::TryBuf &out, int timeout_ms, size_t cap)
{
    out = tt::TryBuf();
    if (auto fn = __atomic_load_n(&clip_test_read_fn, __ATOMIC_ACQUIRE); __builtin_expect(fn != NULL, 0))
        return fn(mime, out, timeout_ms, cap);
    tt::KeepErrno keep_errno;
    if (!tt_wl_clip_available()) return false;
    int p[2];
    tt_wl_lock();
    if (!clip_sel || is_ours(clip_sel) || pipe2(p, O_CLOEXEC) < 0) { tt_wl_unlock(); return false; }
    set_nonblock(p[0]);
    wl_data_offer_receive(clip_sel->offer, mime, p[1]);
    close(p[1]);
    tt_wl_unlock();
    flush();
    return read_answer(p[0], out, timeout_ms, cap);
}

/* Test hook (TITANIA_TEST_HOOKS=1): H14A-6 find_offer / offer_action on a dropped OLE offer. */
int tt_wl_h14a_clip_test(void)
{
    auto *fake_offer = (struct wl_data_offer *)(uintptr_t)0x12340;
    clip_offer *rec = __builtin_expect(clip_test_fail_alloc, 0) ? NULL : new (std::nothrow) clip_offer{ fake_offer, {}, 3, 1 };
    if (!rec) return 0;
    tt_wl_lock();
    if (!clip_try_vec_grow(dnd_dropped, dnd_dropped.size() + 1)) {
        tt_wl_unlock();
        delete rec;
        return 0;
    }
    dnd_dropped.push_back({ 999999ull, fake_offer, rec });
    tt_wl_unlock();
    offer_action(NULL, fake_offer, 2);
    uint32_t a1 = rec->action;
    offer_action(NULL, fake_offer, 0);
    uint32_t a2 = rec->action;
    tt_wl_lock();
    for (size_t i = 0; i < dnd_dropped.size(); i++)
        if (dnd_dropped[i].offer == fake_offer) { dnd_dropped[i] = dnd_dropped.back(); dnd_dropped.pop_back(); break; }
    tt_wl_unlock();
    delete rec;
    return (a1 == 2 && a2 == 0) ? 1 : 0;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H15A-7 clipboard/drag & foreign NULL proxy guards. */
int tt_wl_h15a_clip_test(void)
{
    int ok = 1;
    tt_wl_lock();
    tt_wl_h15a_fail_proxy = true;
    /* clip_set_pending: must not wedge clip_awaiting when wl_display_sync returns NULL */
    bool saved_pend = clip_pending, saved_aw = clip_awaiting, saved_dec = clip_deciding;
    struct wl_data_source *saved_over = clip_over;
    struct wl_data_device *saved_dd = wl.data_device;
    clip_pending = true; clip_awaiting = false; clip_deciding = false;
    tt_wl_unlock();
    clip_set_pending(1);
    tt_wl_lock();
    if (clip_awaiting) ok = 0;
    /* H15A-7 review #1: tt_wl_clip_set failing create_data_source must clear stale clip_pending/awaiting/over */
    if (!wl.data_device) wl.data_device = (struct wl_data_device *)(uintptr_t)0x1;
    clip_pending = true; clip_awaiting = true; clip_over = (struct wl_data_source *)(uintptr_t)0x1;
    tt_wl_unlock();
    std::vector<std::string> test_mimes = { "text/plain" };
    if (tt_wl_clip_set(test_mimes)) ok = 0;
    tt_wl_lock();
    if (clip_pending || clip_awaiting || clip_over != NULL) ok = 0;
    wl.data_device = saved_dd;
    clip_pending = saved_pend; clip_awaiting = saved_aw; clip_deciding = saved_dec; clip_over = saved_over;
    /* tt_wl_embed_create with NULL compositor must return NULL */
    struct wl_compositor *saved_comp = wl.compositor;
    wl.compositor = NULL;
    tt_wl_unlock();
    if (tt_wl_embed_create() != NULL) ok = 0;
    tt_wl_lock();
    wl.compositor = saved_comp;
    tt_wl_h15a_fail_proxy = false;
    tt_wl_unlock();
    return ok;
}

/* Test hook (TITANIA_TEST_HOOKS=1): CLIP-PASTE-1, CLIP-PASTE-5c, H19B-5 regression checks. */
int tt_wl_clip_paste_test(int which)
{
    if (which == 1) {
        if (!tt_wl_clip_available() || !wl.data_device_mgr) return 0;
        int mask = 0;
        tt_wl_lock();
        auto saved_srcs = std::move(clip_srcs);
        clip_srcs.clear();
        auto *saved_src = clip_source;
        auto *saved_over = clip_over;
        uint32_t saved_gen = clip_gen, saved_cgen = clip_conf_gen, saved_last_ser = wl.last_serial, saved_aw_ser = clip_await_serial;
        bool saved_clost = clip_conf_lost, saved_pend = clip_pending, saved_aw = clip_awaiting, saved_dec = clip_deciding;
        auto *saved_kf = wl.keyboard_focus;
        struct tt_wl_window fake_kf{};
        struct tt_wl_window *kf_nonnull = saved_kf ? saved_kf : &fake_kf;
        clip_source = NULL; clip_over = NULL; clip_conf_lost = false;
        clip_pending = false; clip_awaiting = false; clip_deciding = false;

        /* bit 0 (CLIP-PASTE-1a): focused refused clip_source with no confirmed source -> dropped */
        struct wl_data_source *s1 = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        struct wl_callback *cb1 = wl_display_sync(wl_cb_display());
        if (s1 && cb1) {
            uint32_t g1 = ++clip_gen;
            clip_source = s1;
            clip_srcs.push_back({ s1, g1, false, false, false });
            wl.keyboard_focus = kf_nonnull;
            tt_wl_unlock();
            clip_settled((void *)(uintptr_t)g1, cb1, 0);
            tt_wl_lock();
            if (clip_source == NULL && clip_srcs.empty()) mask |= 1 << 0;
            else { if (src_find(s1)) src_drop(s1); clip_source = NULL; }
        } else {
            if (cb1) wl_callback_destroy(cb1);
            if (s1) wl_data_source_destroy(s1);
        }

        /* bit 1 (CLIP-PASTE-1b): unfocused settled clip_source with no confirmed source -> dropped */
        struct wl_data_source *s2 = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        struct wl_callback *cb2 = wl_display_sync(wl_cb_display());
        if (s2 && cb2) {
            uint32_t g2 = ++clip_gen;
            clip_source = s2;
            clip_srcs.push_back({ s2, g2, false, false, false });
            wl.keyboard_focus = NULL;
            tt_wl_unlock();
            clip_settled((void *)(uintptr_t)g2, cb2, 0);
            tt_wl_lock();
            if (clip_source == NULL && clip_srcs.empty()) mask |= 1 << 1;
            else { if (src_find(s2)) src_drop(s2); clip_source = NULL; }
        } else {
            if (cb2) wl_callback_destroy(cb2);
            if (s2) wl_data_source_destroy(s2);
        }

        /* bit 2 (CLIP-PASTE-1c): dd_selection with r->done && !r->confirmed && !has_confirmed_src() -> dropped */
        struct wl_data_source *s3 = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        if (s3) {
            uint32_t g3 = ++clip_gen;
            clip_source = s3;
            clip_conf_lost = false;
            clip_srcs.push_back({ s3, g3, true, false, false });
            wl.keyboard_focus = kf_nonnull;
            tt_wl_unlock();
            dd_selection(NULL, wl.data_device, NULL);
            tt_wl_lock();
            if (clip_source == NULL && clip_srcs.empty()) mask |= 1 << 2;
            else { if (src_find(s3)) src_drop(s3); clip_source = NULL; }
        }

        /* bit 3 (CLIP-PASTE-1d): live confirmed source + refused newer source preserves clip_source until cancel */
        struct wl_data_source *sc = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        struct wl_data_source *sr = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        struct wl_callback *cb4 = wl_display_sync(wl_cb_display());
        if (sc && sr && cb4) {
            uint32_t gc = ++clip_gen, gr = ++clip_gen;
            clip_conf_gen = gc;
            clip_source = sr;
            clip_srcs.push_back({ sc, gc, true, false, true });
            clip_srcs.push_back({ sr, gr, false, false, false });
            wl.keyboard_focus = kf_nonnull;
            tt_wl_unlock();
            clip_settled((void *)(uintptr_t)gr, cb4, 0);
            tt_wl_lock();
            bool kept = (clip_source == sr && src_find(sr) && src_find(sr)->refused && has_confirmed_src());
            tt_wl_unlock();
            source_cancelled(NULL, sc);
            tt_wl_lock();
            if (kept && clip_source == NULL && clip_srcs.empty()) mask |= 1 << 3;
            else {
                for (clip_src &x : clip_srcs) wl_data_source_destroy(x.s);
                clip_srcs.clear(); clip_source = NULL;
            }
        } else {
            if (cb4) wl_callback_destroy(cb4);
            if (sc) wl_data_source_destroy(sc);
            if (sr) wl_data_source_destroy(sr);
        }

        /* bit 4 (CLIP-PASTE-1e): unfocused tt_wl_clip_set after done-unconfirmed source drops dead source (clip_over == NULL) */
        struct wl_data_source *s4 = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        if (s4) {
            uint32_t g4 = ++clip_gen;
            clip_source = s4;
            clip_over = NULL;
            clip_srcs.push_back({ s4, g4, true, false, false });
            wl.keyboard_focus = NULL;
            tt_wl_unlock();
            bool set_ok = tt_wl_clip_set({ "text/plain" });
            tt_wl_lock();
            if (set_ok && clip_over == NULL && clip_pending && clip_source != NULL && clip_srcs.size() == 1 && clip_srcs[0].gen == g4 + 1)
                mask |= 1 << 4;
            for (clip_src &x : clip_srcs) wl_data_source_destroy(x.s);
            clip_srcs.clear(); clip_source = NULL; clip_pending = false; clip_over = NULL;
        }

        /* bit 5 (CLIP-PASTE-5c): tt_wl_clip_decide_pending uses fresh wl.last_serial when clip_await_serial is stale */
        struct wl_data_source *s5 = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        if (s5) {
            uint32_t g5 = ++clip_gen;
            clip_source = s5;
            clip_srcs.push_back({ s5, g5, false, false, false });
            clip_pending = true; clip_deciding = true;
            wl.keyboard_focus = kf_nonnull;
            wl.last_serial = 0x12345678u;
            clip_await_serial = 0;
            clip_test_last_set_serial = 0;
            tt_wl_unlock();
            bool acted = tt_wl_clip_decide_pending(g5, false);
            tt_wl_lock();
            if (acted && !clip_pending && !clip_deciding && clip_test_last_set_serial == 0x12345678u)
                mask |= 1 << 5;
            for (clip_src &x : clip_srcs) wl_data_source_destroy(x.s);
            clip_srcs.clear(); clip_source = NULL; clip_pending = false; clip_deciding = false;
        }

        clip_srcs = std::move(saved_srcs);
        clip_source = saved_src; clip_over = saved_over;
        clip_gen = saved_gen; clip_conf_gen = saved_cgen;
        clip_conf_lost = saved_clost; clip_pending = saved_pend; clip_awaiting = saved_aw; clip_deciding = saved_dec;
        wl.keyboard_focus = saved_kf; wl.last_serial = saved_last_ser; clip_await_serial = saved_aw_ser;
        __atomic_store_n(&clip_lost_due, false, __ATOMIC_RELAXED);
        tt_wl_unlock();
        flush();
        return 0x14400000 | mask;
    }

    if (which == 2 || which == 3) {
        int mask = 0;
        std::vector<uint32_t> px(1025u * 2u, 0xFF112233u);
        if (which == 2) {
            if (!wl.shm || !wl.compositor) return 0;
            /* bit 0: >1024px drag icon (1025x2) succeeds on real Weston wl.shm */
            tt_drag_icon big = { 1025, 2, 0, 0, px.data() };
            size_t big_sz = 0;
            int big_fd = drag_icon_prepare_fd(&big, &big_sz);
            tt_wl_lock();
            drag_icon_attach_locked(&big, big_fd, big_sz);
            bool ok_big = (drag_icon.last == (int)((1025u << 16) | 2u) && drag_icon.surface != NULL && drag_icon.buf != NULL);
            drag_icon_free_locked();
            tt_wl_unlock();
            if (ok_big) mask |= 1 << 0;

            /* bit 1: w > INT32_MAX / 4 rejected cleanly */
            tt_drag_icon ov1 = { (INT32_MAX / 4) + 1, 2, 0, 0, px.data() };
            size_t ov1_sz = 0;
            int ov1_fd = drag_icon_prepare_fd(&ov1, &ov1_sz);
            tt_wl_lock();
            drag_icon_attach_locked(&ov1, ov1_fd, ov1_sz);
            bool ok_ov1 = (ov1_fd < 0 && drag_icon.last == 0 && drag_icon.surface == NULL);
            tt_wl_unlock();
            if (ok_ov1) mask |= 1 << 1;

            /* bit 2: w * h * 4 > INT32_MAX rejected cleanly */
            tt_drag_icon ov2 = { 65536, 65536, 0, 0, px.data() };
            size_t ov2_sz = 0;
            int ov2_fd = drag_icon_prepare_fd(&ov2, &ov2_sz);
            tt_wl_lock();
            drag_icon_attach_locked(&ov2, ov2_fd, ov2_sz);
            bool ok_ov2 = (ov2_fd < 0 && drag_icon.last == 0 && drag_icon.surface == NULL);
            tt_wl_unlock();
            if (ok_ov2) mask |= 1 << 2;

            /* bit 3: dd_data_offer & tt_wl_h14a_clip_test new(std::nothrow) OOM rollback (no leaked entry, no abort) */
            tt_wl_lock();
            size_t offers0 = clip_offers.size();
            tt_wl_unlock();
            clip_test_fail_alloc = true;
            dd_data_offer(NULL, NULL, NULL);
            int h14 = tt_wl_h14a_clip_test();
            clip_test_fail_alloc = false;
            tt_wl_lock();
            size_t offers1 = clip_offers.size();
            tt_wl_unlock();
            if (h14 == 0 && offers1 == offers0) mask |= 1 << 3;

            /* bit 4: dd_drop new(std::nothrow) OOM closes both exact pipe FDs & clears dnd.offer */
            auto run_drop_oom = [&]() -> bool {
                tt_wl_lock();
                if (!clip_sel || !clip_sel->offer) { tt_wl_unlock(); return false; }
                auto saved_dnd = dnd;
                struct tt_wl_window dummy_ww{};
                tt_window dummy_win{};
                dummy_ww.win = &dummy_win;
                clip_offer *stolen = clip_sel;
                clip_sel = NULL;
                clip_offers.push_back(stolen);
                dnd = {};
                dnd.offer = stolen->offer;
                dnd.target = (HWND)(uintptr_t)0x1;
                dnd.ww = &dummy_ww;
                clip_test_drop_fds[0] = clip_test_drop_fds[1] = -1;
                clip_test_fail_alloc = true;
                tt_wl_unlock();
                dd_drop(NULL, NULL);
                tt_wl_lock();
                clip_test_fail_alloc = false;
                bool ok_drop = (dnd.offer == NULL && dnd.target == nullptr);
                int f0 = clip_test_drop_fds[0], f1 = clip_test_drop_fds[1];
                dnd = saved_dnd;
                tt_wl_unlock();
                bool closed0 = (f0 >= 0 && fcntl(f0, F_GETFD) < 0 && errno == EBADF);
                bool closed1 = (f1 >= 0 && fcntl(f1, F_GETFD) < 0 && errno == EBADF);
                return ok_drop && closed0 && closed1;
            };
            bool drop_ok = run_drop_oom();
            if (!drop_ok) {
                /* Obtain a real wl_data_offer via Weston selection roundtrip on event_thread (never roundtrip under tt_wl_lock) */
                if (tt_wl_clip_set({ "text/plain" })) {
                    for (int i = 0; i < 100; i++) {
                        tt_wl_lock();
                        bool ready = (clip_sel && clip_sel->offer);
                        tt_wl_unlock();
                        if (ready) break;
                        struct timespec ts = { 0, 2000000 };
                        nanosleep(&ts, NULL);
                    }
                    drop_ok = run_drop_oom();
                    /* Clean up our temporary selection and let Weston settle before returning */
                    tt_wl_clip_set({});
                    struct timespec ts = { 0, 20000000 };
                    nanosleep(&ts, NULL);
                }
            }
            if (drop_ok) mask |= 1 << 4;
            return 0x14400000 | mask;
        }
        /* which == 3: headless-safe H19B-5 checks */
        tt_drag_icon ov1 = { (INT32_MAX / 4) + 1, 2, 0, 0, px.data() };
        tt_drag_icon ov2 = { 65536, 65536, 0, 0, px.data() };
        size_t sz1 = 0, sz2 = 0;
        int fd1 = drag_icon_prepare_fd(&ov1, &sz1);
        int fd2 = drag_icon_prepare_fd(&ov2, &sz2);
        tt_wl_lock();
        drag_icon_attach_locked(&ov1, fd1, sz1);
        bool ok_ov1 = (fd1 < 0 && drag_icon.last == 0 && drag_icon.surface == NULL);
        drag_icon_attach_locked(&ov2, fd2, sz2);
        bool ok_ov2 = (fd2 < 0 && drag_icon.last == 0 && drag_icon.surface == NULL);
        size_t offers0 = clip_offers.size();
        tt_wl_unlock();
        if (ok_ov1 && ok_ov2) mask |= 1 << 0;

        clip_test_fail_alloc = true;
        dd_data_offer(NULL, NULL, NULL);
        int h14 = tt_wl_h14a_clip_test();
        clip_test_fail_alloc = false;
        tt_wl_lock();
        size_t offers1 = clip_offers.size();
        tt_wl_unlock();
        if (h14 == 0 && offers1 == offers0) mask |= 1 << 1;

        /* Verify dd_drop handles missing-offer cleanly without modifying dnd state */
        dd_drop(NULL, NULL);
        tt_wl_lock();
        bool ok_idle = (dnd.offer == NULL);
        tt_wl_unlock();
        if (ok_idle) mask |= 1 << 2;
        return 0x14400000 | mask;
    }
    if (which == 4) {
        if (!wl.ok || !wl.display || !wl.data_device_mgr) return 0;
        int mask = 0;
        /* bit 0: app-thread sync_listen_default_locked emits immediately onto default queue (!in_cb_dispatch) */
        struct default_sync_probe { int done; bool saw_cb; pthread_t tid; };
        static const struct wl_callback_listener probe_listener = {
            [](void *d, struct wl_callback *cb, uint32_t) {
                wl_callback_destroy(cb);
                auto *st = (default_sync_probe *)d;
                st->tid = pthread_self();
                st->saw_cb = in_cb_dispatch;
                __atomic_store_n(&st->done, 1, __ATOMIC_RELEASE);
            }
        };
        default_sync_probe *st = new (std::nothrow) default_sync_probe{ 0, true, 0 };
        if (st) {
            tt_wl_lock();
            bool sent = sync_listen_default_locked(&probe_listener, st);
            tt_wl_unlock();
            if (sent) {
                flush();
                for (int i = 0; i < 250 && !__atomic_load_n(&st->done, __ATOMIC_ACQUIRE); i++) {
                    struct timespec ts = { 0, 2000000 };
                    nanosleep(&ts, NULL);
                }
                if (__atomic_load_n(&st->done, __ATOMIC_ACQUIRE) && !st->saw_cb && pthread_equal(st->tid, wl.thread))
                    mask |= 1 << 0;
            }
            if (__atomic_load_n(&st->done, __ATOMIC_ACQUIRE) || !sent) delete st;
        }

        tt_wl_lock();
        auto saved_srcs = std::move(clip_srcs);
        clip_srcs.clear();
        auto *saved_src = clip_source;
        auto *saved_over = clip_over;
        auto *saved_sel = clip_sel;
        uint32_t saved_gen = clip_gen, saved_cgen = clip_conf_gen;
        bool saved_clost = clip_conf_lost, saved_pend = clip_pending, saved_aw = clip_awaiting, saved_dec = clip_deciding;
        auto *saved_kf = wl.keyboard_focus;
        struct tt_wl_window fake_kf{};
        struct tt_wl_window *kf_nonnull = saved_kf ? saved_kf : &fake_kf;
        clip_source = NULL; clip_over = NULL; clip_conf_lost = false;
        clip_pending = false; clip_awaiting = false; clip_deciding = false;
        __atomic_store_n(&clip_lost_due, false, __ATOMIC_RELAXED);

        /* bit 1: clip_settled under in_cb_dispatch defers clip_lost_unlock via clip_lost_due; clip_cb_after drains it */
        struct wl_data_source *s1 = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        struct wl_callback *cb1 = wl_display_sync(wl_cb_display());
        if (s1 && cb1) {
            uint32_t g1 = ++clip_gen;
            clip_source = s1;
            clip_conf_lost = true;
            clip_srcs.push_back({ s1, g1, false, false, false });
            wl.keyboard_focus = kf_nonnull;
            in_cb_dispatch = true;
            clip_settled((void *)(uintptr_t)g1, cb1, 0);
            in_cb_dispatch = false;
            bool deferred = (clip_source == NULL && !clip_conf_lost && __atomic_load_n(&clip_lost_due, __ATOMIC_ACQUIRE));
            tt_wl_unlock();
            clip_cb_after();
            tt_wl_lock();
            if (deferred && !__atomic_load_n(&clip_lost_due, __ATOMIC_ACQUIRE)) mask |= 1 << 1;
            if (src_find(s1)) src_drop(s1);
            clip_source = NULL; clip_conf_lost = false;
        } else {
            if (cb1) wl_callback_destroy(cb1);
            if (s1) wl_data_source_destroy(s1);
        }

        /* bit 2: clip_settled under in_cb_dispatch with foreign clip_sel sets clip_lost_due; clip_cb_after drains it */
        struct wl_data_source *s2 = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        struct wl_callback *cb2 = wl_display_sync(wl_cb_display());
        clip_offer *foreign_sel = new (std::nothrow) clip_offer{ NULL, { "text/plain" }, 0, 0 };
        if (s2 && cb2 && foreign_sel) {
            uint32_t g2 = ++clip_gen;
            clip_source = s2;
            clip_conf_lost = false;
            clip_sel = foreign_sel;
            clip_srcs.push_back({ s2, g2, false, false, false });
            wl.keyboard_focus = kf_nonnull;
            in_cb_dispatch = true;
            clip_settled((void *)(uintptr_t)g2, cb2, 0);
            in_cb_dispatch = false;
            bool deferred = (clip_source == NULL && __atomic_load_n(&clip_lost_due, __ATOMIC_ACQUIRE));
            tt_wl_unlock();
            clip_cb_after();
            tt_wl_lock();
            if (clip_sel == foreign_sel) { clip_sel = saved_sel; delete foreign_sel; }
            else clip_sel = saved_sel;
            if (deferred && !__atomic_load_n(&clip_lost_due, __ATOMIC_ACQUIRE)) mask |= 1 << 2;
            if (src_find(s2)) src_drop(s2);
            clip_source = NULL;
        } else {
            delete foreign_sel;
            if (cb2) wl_callback_destroy(cb2);
            if (s2) wl_data_source_destroy(s2);
        }

        /* bit 3: tt_wl_clip_set clears stale clip_lost_due */
        struct wl_data_device *saved_dd = wl.data_device;
        if (!wl.data_device) wl.data_device = (struct wl_data_device *)(uintptr_t)0x1;
        __atomic_store_n(&clip_lost_due, true, __ATOMIC_RELEASE);
        wl.keyboard_focus = NULL;
        tt_wl_unlock();
        bool set_ok = tt_wl_clip_set({});
        tt_wl_lock();
        wl.data_device = saved_dd;
        if (set_ok && !__atomic_load_n(&clip_lost_due, __ATOMIC_ACQUIRE)) mask |= 1 << 3;

        clip_srcs = std::move(saved_srcs);
        clip_source = saved_src; clip_over = saved_over; clip_sel = saved_sel;
        clip_gen = saved_gen; clip_conf_gen = saved_cgen;
        clip_conf_lost = saved_clost; clip_pending = saved_pend; clip_awaiting = saved_aw; clip_deciding = saved_dec;
        wl.keyboard_focus = saved_kf;
        __atomic_store_n(&clip_lost_due, false, __ATOMIC_RELAXED);
        tt_wl_unlock();
        flush();
        return 0x14400000 | mask;
    }
    if (which == 5) {
        /* Headless-safe regression checks for H43-GFX-06 (under-lock STL OOM), H43-PLU-10 (off-lock drag icon),
         * and H43-PLU-11 (KeepErrno on internal syscalls). */
        int mask = 0;

        /* bit 0 (H43-PLU-10 + H43-PLU-11): drag_icon_prepare_fd runs off tt_wl_lock, premultiplies ARGB, preserves errno */
        {
            uint32_t px[4] = { 0x80FF8040u, 0xFF112233u, 0x00FFFFFFu, 0x40804020u };
            tt_drag_icon ic = { 2, 2, 1, 1, px };
            size_t sz = 0;
            errno = EEXIST;
            int fd = drag_icon_prepare_fd(&ic, &sz);
            bool errno_ok = (errno == EEXIST);
            bool data_ok = false;
            if (fd >= 0 && sz == 16) {
                uint32_t got[4] = {};
                if (pread(fd, got, sizeof got, 0) == (ssize_t)sizeof got) {
                    uint32_t exp0 = (0x80u << 24) | ((0xFFu * 0x80u / 255u) << 16) | ((0x80u * 0x80u / 255u) << 8) | (0x40u * 0x80u / 255u);
                    data_ok = (got[0] == exp0 && got[1] == 0xFF112233u && got[2] == 0u);
                }
                /* Attach with NULL wl.shm/compositor under lock must close fd cleanly & preserve errno */
                errno = EEXIST;
                tt_wl_lock();
                struct wl_shm *saved_shm = wl.shm;
                wl.shm = NULL;
                drag_icon_attach_locked(&ic, fd, sz);
                wl.shm = saved_shm;
                tt_wl_unlock();
                bool attach_errno_ok = (errno == EEXIST);
                bool fd_closed = (fcntl(fd, F_GETFD) < 0 && errno == EBADF);
                if (errno_ok && data_ok && attach_errno_ok && fd_closed) mask |= 1 << 0;
            } else if (fd >= 0) {
                close(fd);
            }
        }

        /* bit 1 (H43-PLU-11): read_answer, set_nonblock, offer_gen, tt_wl_dnd_read, tt_wl_clip_read preserve errno */
        {
            tt::TryBuf buf;
            errno = ENOENT;
            bool r1 = read_answer(-1, buf, 1);   /* close(-1) -> EBADF internally; must restore ENOENT */
            bool e1 = (!r1 && errno == ENOENT);

            errno = EXDEV;
            set_nonblock(-1);                     /* fcntl(-1) -> EBADF internally; must restore EXDEV */
            bool e2 = (errno == EXDEV);

            errno = ENOSPC;
            bool r3 = tt_wl_dnd_read(0xDEADBEEFull, "text/plain", buf, 1);
            bool e3 = (!r3 && errno == ENOSPC);

            errno = EPERM;
            bool r4 = tt_wl_clip_read("text/plain", buf, 1);
            bool e4 = (!r4 && errno == EPERM);

            char saved_marker[64];
            memcpy(saved_marker, clip_marker, sizeof saved_marker);
            snprintf(clip_marker, sizeof clip_marker, "application/x-titania-test");
            clip_offer ov_offer{ NULL, { "application/x-titania-test;gen=999999999999999999999999999999" }, 0, 0 };
            errno = EAGAIN;
            (void)offer_gen(&ov_offer);           /* strtoul overflow -> ERANGE internally; must restore EAGAIN */
            bool e5 = (errno == EAGAIN);
            memcpy(clip_marker, saved_marker, sizeof saved_marker);

            if (e1 && e2 && e3 && e4 && e5) mask |= 1 << 1;
        }

        /* bit 2 (H43-GFX-06): under-lock STL OOM paths do not abort, leak, or wedge state */
        {
            auto *fake_offer = (struct wl_data_offer *)(uintptr_t)0x54320;
            clip_offer *rec = new (std::nothrow) clip_offer{ fake_offer, {}, 0, 0 };
            if (rec) {
                tt_wl_lock();
                size_t offers0 = clip_offers.size();
                size_t drop0 = dnd_dropped.size();
                bool pushed = tt::try_vec_grow(clip_offers, clip_offers.size() + 1);
                if (pushed) clip_offers.push_back(rec);
                tt_wl_unlock();

                if (pushed) {
                    clip_test_fail_stl = true;
                    /* offer_offer OOM: must not abort or mutate mimes */
                    offer_offer(NULL, fake_offer, "text/plain");
                    /* dd_data_offer OOM on clip_offers growth: must free clip_offer & not push */
                    dd_data_offer(NULL, NULL, NULL);
                    /* tt_wl_h14a_clip_test OOM on dnd_dropped growth: must return 0 cleanly */
                    int h14 = tt_wl_h14a_clip_test();
                    /* tt_wl_clip_set OOM on clip_srcs growth: must fail cleanly & clear clip_pending/awaiting/over */
                    tt_wl_lock();
                    struct wl_data_device *saved_dd = wl.data_device;
                    bool saved_ok = wl.ok;
                    bool saved_pend = clip_pending, saved_aw = clip_awaiting, saved_dec = clip_deciding;
                    struct wl_data_source *saved_over = clip_over;
                    wl.ok = true;
                    if (!wl.data_device) wl.data_device = (struct wl_data_device *)(uintptr_t)0x1;
                    clip_pending = true; clip_awaiting = true; clip_over = (struct wl_data_source *)(uintptr_t)0x1;
                    tt_wl_unlock();
                    bool cs = tt_wl_clip_set({ "text/plain" });
                    tt_wl_lock();
                    bool cs_clean = (!cs && !clip_pending && !clip_awaiting && clip_over == NULL);
                    wl.data_device = saved_dd;
                    wl.ok = saved_ok;
                    clip_pending = saved_pend; clip_awaiting = saved_aw; clip_deciding = saved_dec; clip_over = saved_over;
                    clip_test_fail_stl = false;

                    bool mimes_empty = rec->mimes.empty();
                    bool offers_ok = (clip_offers.size() == offers0 + 1);
                    bool drop_ok = (dnd_dropped.size() == drop0);
                    for (size_t i = 0; i < clip_offers.size(); i++)
                        if (clip_offers[i] == rec) { clip_offers[i] = clip_offers.back(); clip_offers.pop_back(); break; }
                    tt_wl_unlock();
                    delete rec;
                    if (mimes_empty && offers_ok && drop_ok && h14 == 0 && cs_clean) mask |= 1 << 2;
                } else {
                    delete rec;
                }
            }
        }

        return 0x14400000 | mask;
    }
    return 0;
}


