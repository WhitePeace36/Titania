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
#include "util/poll_eintr.h"

uint64_t tt_user32::raw_pad_rt[3] __attribute__((aligned(8)));
static pthread_mutex_t look_lock = PTHREAD_MUTEX_INITIALIZER, pads_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<raw_pad_ref> pads;
static int wake_fd = -1;                     /* wakes the reader; -1: there is none (written under pads_lock) */

raw_pad::~raw_pad() { if (fd >= 0) close(fd); free(made.pp); }

static raw_route route_of(USHORT usage)
{
    for (int i = 0; i < 3; i++) if (raw_pad_usages[i] == usage) return raw_route_get(raw_pad_rt[i]);
    return raw_route{};
}
static bool any_route(void) { return raw_on(raw_pad_rt[0]) || raw_on(raw_pad_rt[1]) || raw_on(raw_pad_rt[2]); }
static void wake_locked(void)
{
    uint64_t one = 1;
    ssize_t r;
    do r = write(wake_fd, &one, sizeof one); while (r < 0 && errno == EINTR);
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
/* the report: a 0 for the missing report ID, 16 bits per axis (0..65535), the buttons, 4 bits per hat (1..8 clockwise from the
 * top, 0 in the middle). shortcut: a Sony or Nintendo pad whose hidraw node may not be read has this instead of its own reports,
 * until its descriptor is filled from evdev; programs that know those tell them by their length */
static void describe(raw_pad &p)
{
    const tt_joy_layout &l = p.layout;
    std::vector<uint8_t> d = { 0x05, 1, 0x09, (uint8_t)p.usage, 0xA1, 1, 0x15, 0, 0x27, 0xFF, 0xFF, 0, 0 };
    auto put = [&](std::initializer_list<int> v) { for (int b : v) d.push_back((uint8_t)b); };
    for (int i = 0; i < l.naxes; i++)        /* the usages of which the kernel makes these axes (hid-input.c) */
        if (l.axes[i] <= ABS_WHEEL) put({ 0x05, 1, 0x09, 0x30 + l.axes[i] });
        else put({ 0x05, 2, 0x09, 0xC4 + l.axes[i] - ABS_GAS });
    if (l.naxes) put({ 0x75, 16, 0x95, l.naxes, 0x81, 2 });
    if (l.nbuttons) put({ 0x05, 9, 0x19, 1, 0x29, l.nbuttons, 0x25, 1, 0x75, 1, 0x95, l.nbuttons, 0x81, 2 });
    if (l.nbuttons % 8) put({ 0x75, 8 - l.nbuttons % 8, 0x95, 1, 0x81, 1 });
    for (int i = 0; i < l.nhats; i++) put({ 0x05, 1, 0x09, 0x39, 0x15, 1, 0x25, 8, 0x35, 0, 0x46, 0x3B, 1, 0x65, 0x14, 0x75, 4, 0x95, 1, 0x81, 0x42 });
    if (l.nhats % 2) put({ 0x75, 4, 0x95, 1, 0x81, 1 });
    d.push_back(0xC0);
    if (tt_hid_describe(d.data(), d.size(), &p.made)) p.coll = &p.made;
}
static void send_state(raw_pad &p)           /* pads_lock held */
{
    const tt_joy_layout &l = p.layout;
    uint8_t r[1 + 2 * 16 + 128 / 8 + 4 / 2] = {};
    size_t at = 1;
    for (int i = 0; i < l.naxes; i++) {
        const tt_joy_axis &a = p.info.abs[l.axes[i]];
        int64_t span = (int64_t)a.max - a.min, v = span > 0 ? ((int64_t)std::clamp(p.abs[l.axes[i]], a.min, a.max) - a.min) * 65535 / span : 0;
        r[at++] = (uint8_t)v; r[at++] = (uint8_t)(v >> 8);
    }
    for (int i = 0; i < l.nbuttons; i++) if (tt_joy_bit(p.keys, l.buttons[i])) r[at + (size_t)i / 8] |= (uint8_t)(1 << i % 8);
    at += ((size_t)l.nbuttons + 7) / 8;
    for (int i = 0; i < l.nhats; i++) {
        static const uint8_t dir[9] = { 8, 1, 2, 7, 0, 3, 6, 5, 4 };
        int x, y;
        tt_joy_hat_state(&l, i, p.abs, p.keys, &x, &y);
        r[at + (size_t)i / 2] |= (uint8_t)(dir[(y + 1) * 3 + x + 1] << 4 * (i % 2));
    }
    size_t n = p.coll ? p.coll->len[0] : 0;
    if (!n || n > sizeof r || (p.report.size() == n && !memcmp(p.report.data(), r, n))) return;
    p.report.assign(r, r + n);
    post_raw_hid(route_of(p.usage), p, r);
}
/* on the input thread, with the joystick lock held */
static void on_joy(void *, uint32_t id, int type, int code, int v)
{
    if (__atomic_load_n(&wake_fd, __ATOMIC_RELAXED) < 0) return;
    tt::ScopedLock l(pads_lock);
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
        tt::ScopedLock l(pads_lock);
        p.live = true; p.seen_abs = 0; memset(p.seen_keys, 0, sizeof p.seen_keys);
    }
    if (!tt_joy_state(p.id, abs, keys)) return;
    tt::ScopedLock l(pads_lock);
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
    if (tt_joy_hid_coll(&j, dev, coll)) {
        const tt_hid_dev *d = tt_hid_get(*dev);   /* (never freed) */
        p.usage = d->coll[*coll].usage;
        p.vid = d->vid; p.pid = d->pid; p.ver = d->ver;
        return d;
    }
    p.usage = tt_joy_bit(j.keys, BTN_GAMEPAD) ? 5 : 4;
    p.vid = j.vendor; p.pid = j.product; p.ver = j.version;
    return nullptr;
}
static raw_pad_ref make_pad(const tt_joy_info &j)   /* null: it is open how the pad is read */
{
    raw_pad_ref p = std::make_shared<raw_pad>();
    int dev, coll;
    char node[512];
    const tt_hid_dev *d = identify(*p, j, &dev, &coll);
    if (int r = d && tt_hid_copy_node(dev, node, sizeof node) ? node_readable(node) : 0) {
        if (r < 0) return nullptr;
        p->dev = dev; p->coll = &d->coll[coll];
        return p;
    }
    p->info = j;
    tt_joy_layout_of(&j, &p->layout);
    describe(*p);
    return p;
}
static bool look_locked(void)                /* look_lock held; true: a pad is left out until it is known how it is read */
{
    bool coming = false;
    tt_joy_info js[16];
    int n = std::min(tt_joy_list(js, 16), 16);
    bool there[16];
    {
        tt::ScopedLock l(pads_lock);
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
        tt::ScopedLock l(pads_lock);
        pads.push_back(p);
        announce(*p, 1);
    }
    return coming;
}
std::vector<raw_pad_ref> tt_user32::raw_pads_known(void) { tt::ScopedLock l(pads_lock); return pads; }
raw_pad_ref tt_user32::raw_pad_of(const tt_joy_info &j, bool described)
{
    bool coming = true;
    for (int i = 0; ; i++) {
        for (const raw_pad_ref &p : raw_pads_known()) if (p->id == j.id) return p;
        if (!described) {
            raw_pad_ref p = std::make_shared<raw_pad>();
            int dev, coll;
            identify(*p, j, &dev, &coll);
            return p;
        }
        if (!coming || i == 200) return nullptr;
        if (i) usleep(10000);
        tt::ScopedLock s(look_lock);
        coming = look_locked();
    }
}
void tt_user32::raw_pads_look(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { tt_joy_listen(on_joy, nullptr); });
    tt::ScopedLock s(look_lock);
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
        {
            tt::ScopedLock l(pads_lock);
            if (!any_route()) {              /* nobody asks any more: the next registration starts another reader */
                for (raw_pad_ref &p : pads) { if (p->fd >= 0) close(p->fd); p->fd = -1; p->dead = p->live = p->synced = false; }
                __atomic_store_n(&wake_fd, -1, __ATOMIC_RELAXED);
                close(wake);
                return NULL;
            }
        }
        bool coming;
        { tt::ScopedLock s(look_lock); coming = look_locked(); }
        const uint64_t again = coming ? tt_monotonic_100ns() + 100000 : UINT64_MAX;   /* 10 ms */
        who.clear();
        pf.assign(1, { wake, POLLIN, 0 });
        for (raw_pad_ref &p : raw_pads_known()) {
            bool on = route_of(p->usage).on;
            if (p->dev < 0) {
                if (on && !p->live) follow(*p);
                else if (!on) { tt::ScopedLock l(pads_lock); p->live = p->synced = false; }
                continue;
            }
            if (!on && p->fd >= 0) { close(p->fd); p->fd = -1; }
            if (on && p->fd < 0 && !p->dead) { p->fd = tt_hid_open_node(p->dev); p->dead = p->fd < 0; }
            if (p->fd >= 0) { who.push_back(p); pf.push_back({ p->fd, POLLIN, 0 }); }
        }
        for (bool same = true; same && tt_poll_eintr(pf.data(), pf.size(), coming ? 10 : -1) > 0; ) {
            if (pf[0].revents) { uint64_t v; (void)!read(wake, &v, sizeof v); same = false; }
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
    tt::ScopedLock l(pads_lock);
    if (wake_fd >= 0) { wake_locked(); return; }
    if (!any_route()) return;
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd < 0) return;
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
