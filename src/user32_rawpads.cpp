/* user32_rawpads.cpp: WM_INPUT and WM_INPUT_DEVICE_CHANGE of game controllers.
 *
 * The devices are the ones of the joystick layer (src/joystick.h: Steam's hidden pads are left out there). A pad whose hidraw node
 * may be read is described and read as its HID device is by hid.dll (src/hid.cpp). Any other pad (Xbox pads with xpad, Steam's
 * virtual ones, a node without permission) gets a report descriptor made of its evdev controls in DirectInput's numbering
 * (tt_joy_layout_of), and a report whenever its state changes.
 *
 * One thread (tt-rawpads) reads the hidraw nodes and tells of new pads. It and the open nodes exist only while a usage of
 * controllers is registered. evdev pads are followed on the input thread, by its listener.
 *
 * Locks: look_lock, then the joystick lock, then pads_lock, then the message queues. look_lock is never taken by the listener,
 * pads_lock never held around tt_joy_* functions; nobody sleeps with one of them. */
#include "user32_rawpads.h"
#include "util/hid_pad_report.h"
#include "util/poll_eintr.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/sysv_lock.h"

uint64_t tt_user32::raw_pad_rt[3] __attribute__((aligned(8)));
static pthread_mutex_t look_lock = PTHREAD_MUTEX_INITIALIZER, pads_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<raw_pad_ref> pads;
static int wake_fd = -1;                     /* wakes the reader; -1: there is none (written under pads_lock) */
static bool wake_pending = false;            /* coalesces wake_fd writes under pads_lock */

raw_pad::~raw_pad() { if (fd >= 0) close(fd); free(made.pp); }

static raw_route route_of(USHORT usage)
{
    for (int i = 0; i < 3; i++) if (raw_pad_usages[i] == usage) return raw_route_get(raw_pad_rt[i]);
    return raw_route{};
}
static bool any_route(void) { return raw_on(raw_pad_rt[0]) || raw_on(raw_pad_rt[1]) || raw_on(raw_pad_rt[2]); }
static void wake_locked(void)
{
    if (wake_pending) return;
    wake_pending = true;
    uint64_t one = 1;
    ssize_t r;
    do r = write(wake_fd, &one, sizeof one); while (r < 0 && errno == EINTR);
    if (r < 0 && errno != EAGAIN) wake_pending = false;
}
static raw_pad *find_locked(uint32_t id) { for (raw_pad_ref &p : pads) if (p->id == id) return p.get(); return nullptr; }
/* WM_INPUT_DEVICE_CHANGE (wp: GIDC_ARRIVAL 1, GIDC_REMOVAL 2) to the target of a registration with RIDEV_DEVNOTIFY */
static void announce(const raw_pad &p, WPARAM wp)
{
    raw_route r = route_of(p.usage);
    tt_window *w = r.on && (r.flags & RIDEV_DEVNOTIFY) && r.target ? tt_window_get(r.target) : NULL;
    if (w) queue_post(w->thread, w->hwnd, 0x00FE /* WM_INPUT_DEVICE_CHANGE */, wp, (LPARAM)(RAW_JOY_BASE + p.id));
}

/* ---- pads without a HID device to read */
static void send_state(raw_pad &p)           /* pads_lock held; the report tt_hid_describe_pad describes */
{
    uint8_t r[TT_HID_PAD_REPORT_MAX];
    tt_pad_layout play;
    tt_pad_layout_of(&p.info, &play, (uint16_t)p.vid);
    size_t n = tt_hid_pad_report(p.info, p.layout, play, p.abs, p.keys, p.coll ? p.coll->len[0] : 0, r, sizeof r);
    if (!n || (p.report.size() == n && !memcmp(p.report.data(), r, n))) return;
    if (!tt::try_vec_grow(p.report, n)) return;
    p.report.assign(r, r + n);
    post_raw_hid(route_of(p.usage), p, r);
}
/* on the input thread, with the joystick lock held */
static void on_joy(void *, uint32_t id, int type, int code, int v)
{
    if (__atomic_load_n(&wake_fd, __ATOMIC_RELAXED) < 0) return;
    tt::SysvScopedLock l(pads_lock);
    if (wake_fd < 0) return;
    if (type == TT_JOY_ADDED) { wake_locked(); return; }   /* (what it is, is asked outside the joystick lock) */
    raw_pad *p = find_locked(id);
    if (type < 0) {
        if (p) { announce(*p, 2); std::erase_if(pads, [&](const raw_pad_ref &q) { return q.get() == p; }); }
        wake_locked();
        return;
    }
    if (!p || !p->live) return;
    if (type == EV_ABS && code >= 0 && code < ABS_CNT) { p->abs[code] = v; p->seen_abs |= 1ull << code; }
    else if (type == EV_KEY && code >= 0 && code < KEY_CNT) {
        uint8_t bit = (uint8_t)(1 << code % 8);
        if (v) p->keys[code / 8] |= bit; else p->keys[code / 8] &= (uint8_t)~bit;
        p->seen_keys[code / 8] |= bit;
    } else if (type == EV_SYN && p->synced) send_state(*p);
}
static_assert(ABS_CNT <= 64, "seen_abs");
/* the state from before the pad was followed; what came since then is newer */
static void follow(raw_pad &p)
{
    int abs[ABS_CNT];
    uint8_t keys[KEY_CNT / 8 + 1];
    {
        tt::SysvScopedLock l(pads_lock);
        if (p.live || wake_fd < 0 || !route_of(p.usage).on) return;
        p.live = true; p.synced = false; p.seen_abs = 0; memset(p.seen_keys, 0, sizeof p.seen_keys);
    }
    if (!tt_joy_state(p.id, abs, keys)) {
        tt::SysvScopedLock l(pads_lock);
        p.live = false;
        return;
    }
    tt::SysvScopedLock l(pads_lock);
    if (!p.live || wake_fd < 0 || !route_of(p.usage).on || find_locked(p.id) != &p) {
        p.live = p.synced = false;
        return;
    }
    bool early = p.seen_abs != 0;
    for (int i = 0; i < ABS_CNT; i++) if (!(p.seen_abs >> i & 1)) p.abs[i] = abs[i];
    for (size_t i = 0; i < sizeof keys; i++) {
        early |= p.seen_keys[i] != 0;
        p.keys[i] = (uint8_t)((p.keys[i] & p.seen_keys[i]) | (keys[i] & ~p.seen_keys[i]));
    }
    p.synced = true;
    if (early) send_state(p);
}

/* ---- the list */
/* udev gives the user the hidraw node of a pad that was just plugged in at about the same time as the evdev node, maybe after it: until
 * half a second after the last change of the node's permissions it is open (-1) whether it can be read, for the description cannot
 * change once a program has it */
static int node_readable(const char *node)
{
    struct stat st;
    struct timespec now;
    if (!access(node, R_OK)) return 1;
    if (stat(node, &st)) return 0;
    clock_gettime(CLOCK_REALTIME, &now);
    int64_t age = ((int64_t)now.tv_sec - st.st_ctim.tv_sec) * 1000 + (now.tv_nsec - st.st_ctim.tv_nsec) / 1000000;
    return age < 0 || age >= 500 ? 0 : -1;
}
/* what RIDI_DEVICEINFO says, the same before and after it is known how the pad is read; its HID device, or null */
static const tt_hid_dev *identify(raw_pad &p, const tt_joy_info &j, int *dev, int *coll)
{
    p.id = j.id;
    bool has_gc = tt_joy_hid_coll(&j, dev, coll);
    const tt_hid_dev *d = *dev >= 0 ? tt_hid_get(*dev) : nullptr;   /* (never freed) */
    uint16_t vid, pid, ver;
    tt_hid_pad_ids(d, j.vendor, j.product, j.version, &vid, &pid, &ver);
    p.vid = vid; p.pid = pid; p.ver = ver;
    if (has_gc && d) {
        p.usage = d->coll[*coll].usage;
        return d;
    }
    p.usage = tt_hid_pad_usage(&j);
    return nullptr;
}
static raw_pad_ref make_pad(const tt_joy_info &j, bool allow_defer = true)   /* null: it is open how the pad is read */
{
    raw_pad_ref p = tt::try_make_shared<raw_pad>();
    if (!p) return nullptr;
    int dev, coll;
    char node[512];
    const tt_hid_dev *d = identify(*p, j, &dev, &coll);
    if (int r = d && tt_hid_copy_node(dev, node, sizeof node) ? node_readable(node) : 0) {
        if (r < 0) {
            if (allow_defer) return nullptr;
        } else {
            p->dev = dev; p->coll = &d->coll[coll];
            return p;
        }
    }
    p->info = j;
    tt_joy_layout_of(&j, &p->layout);
    tt_pad_layout play;
    tt_pad_layout_of(&j, &play, (uint16_t)p->vid);
    if (tt_hid_describe_pad(p->usage, p->layout, play, &p->made)) p->coll = &p->made;
    return p;
}
static bool look_locked(void)                /* look_lock held; true: a pad is left out until it is known how it is read */
{
    bool coming = false;
    tt_joy_list_buf js;
    int n = js.n;
    std::unique_ptr<uint8_t[]> there;
    if (n > 0) {
        there.reset(new (std::nothrow) uint8_t[(size_t)n]{});
        if (!there) return true;
    }
    {
        tt::SysvScopedLock l(pads_lock);
        std::erase_if(pads, [&](const raw_pad_ref &p) {
            for (int i = 0; i < n; i++) if (js[i].id == p->id) return false;
            announce(*p, 2);
            return true;
        });
        for (int i = 0; i < n; i++) there[i] = find_locked(js[i].id) != nullptr;
    }
    for (int i = 0; i < n; i++) {
        if (there[i]) continue;
        raw_pad_ref p = make_pad(js[i]);
        if (!p) { coming = true; continue; }
        bool do_follow = false;
        {
            tt::SysvScopedLock l(pads_lock);
            if (!tt::try_vec_grow(pads, pads.size() + 1)) { coming = true; continue; }
            pads.push_back(p);
            announce(*p, 1);
            if (wake_fd >= 0) {
                wake_locked();
                do_follow = p->dev < 0 && route_of(p->usage).on;
            }
        }
        if (do_follow) follow(*p);
    }
    return coming;
}
std::vector<raw_pad_ref> tt_user32::raw_pads_known(void)
{
    std::vector<raw_pad_ref> out;
    tt::SysvScopedLock l(pads_lock);
    if (tt::try_vec_grow(out, pads.size())) out.assign(pads.begin(), pads.end());
    return out;
}
raw_pad_ref tt_user32::raw_pad_of(const tt_joy_info &j, bool described)
{
    for (const raw_pad_ref &p : raw_pads_known()) if (p->id == j.id) return p;
    if (!described) {
        raw_pad_ref p = tt::try_make_shared<raw_pad>();
        if (!p) return nullptr;
        int dev, coll;
        identify(*p, j, &dev, &coll);
        return p;
    }
    {
        tt::SysvScopedLock s(look_lock);
        look_locked();
    }
    for (const raw_pad_ref &p : raw_pads_known()) if (p->id == j.id) return p;
    /* Do not stall calling thread in nanosleep during udev's transient permission window:
     * synthesize evdev descriptor immediately while tt-rawpads settles the hidraw node off-thread. */
    return make_pad(j, false);
}
void tt_user32::raw_pads_look(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { tt_joy_listen(on_joy, nullptr); });
    tt::SysvScopedLock s(look_lock);
    look_locked();
}

/* ---- the reader */
static void *reader(void *arg)
{
    pthread_setname_np(pthread_self(), "tt-rawpads");
    const int wake = (int)(intptr_t)arg;
    std::vector<uint8_t> buf(TT_HID_REPORT_MAX);
    std::vector<raw_pad_ref> who;
    std::vector<pollfd> pf;
    for (;;) {
        bool coming;
        who.clear();
        pf.assign(1, { wake, POLLIN, 0 });
        std::vector<raw_pad_ref> hid_pads;
        {
            tt::SysvScopedLock s(look_lock);
            {
                tt::SysvScopedLock l(pads_lock);
                if (!any_route()) {              /* nobody asks any more: the next registration starts another reader */
                    for (raw_pad_ref &p : pads) { if (p->fd >= 0) close(p->fd); p->fd = -1; p->dead = p->live = p->synced = false; }
                    __atomic_store_n(&wake_fd, -1, __ATOMIC_RELAXED);
                    wake_pending = false;
                    close(wake);
                    return NULL;
                }
            }
            coming = look_locked();
            for (raw_pad_ref &p : raw_pads_known()) {
                bool on = route_of(p->usage).on;
                if (p->dev < 0) {
                    if (on) follow(*p);
                    else { tt::SysvScopedLock l(pads_lock); p->live = p->synced = false; }
                } else {
                    if (tt::try_vec_grow(hid_pads, hid_pads.size() + 1))
                        hid_pads.push_back(p);
                }
            }
        }
        const uint64_t again = coming ? tt_monotonic_100ns() + 100000 : UINT64_MAX;   /* 10 ms */
        for (raw_pad_ref &p : hid_pads) {
            bool on = route_of(p->usage).on;
            if (!on && p->fd >= 0) { close(p->fd); p->fd = -1; }
            if (on && p->fd < 0 && !p->dead) { p->fd = tt_hid_open_node(p->dev); p->dead = p->fd < 0; }
            if (p->fd >= 0) { who.push_back(p); pf.push_back({ p->fd, POLLIN, 0 }); }
        }
        for (bool same = true; same && tt_poll_eintr(pf.data(), pf.size(), coming ? 10 : -1) > 0; ) {
            if (pf[0].revents) {
                tt::SysvScopedLock l(pads_lock);
                uint64_t v; ssize_t r;
                do { r = read(wake, &v, sizeof v); } while (r < 0 && errno == EINTR);
                (void)r;
                wake_pending = false;
                same = false;
            }
            for (size_t i = 0; i < who.size(); i++) {
                raw_pad &p = *who[i];
                if (!pf[i + 1].revents) continue;
                int r = tt_hid_read_node(p.fd, p.dev, *p.coll, buf.data());
                if (r > 0) post_raw_hid(route_of(p.usage), p, buf.data());
                else if (r < 0) { close(p.fd); p.fd = -1; p.dead = true; same = false; }
            }
            if (coming && tt_monotonic_100ns() >= again) same = false;
        }
    }
}
void tt_user32::raw_pads_changed(void)
{
    tt::SysvScopedLock l(pads_lock);
    if (wake_fd >= 0) { wake_locked(); return; }
    if (!any_route()) return;
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd < 0) return;
    wake_pending = false;
    __atomic_store_n(&wake_fd, fd, __ATOMIC_RELAXED);
    pthread_t th;
    pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);   /* look_locked: 16 tt_joy_info, 32 KB */
    int err = pthread_create(&th, &a, reader, (void *)(intptr_t)fd);
    pthread_attr_destroy(&a);
    if (!err) return;
    __atomic_store_n(&wake_fd, -1, __ATOMIC_RELAXED);
    close(fd);
}
