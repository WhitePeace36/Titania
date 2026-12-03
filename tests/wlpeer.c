/* wlpeer: a small native Wayland client (host C, not a Windows program) that stands in for a native
 * application in the clipboard tests (tests/clipnative.sh): it maps a toplevel to get the keyboard
 * focus, sets a selection from files and reads the selection in a MIME type, all through
 * wl_data_device. Commands come one per line on stdin, each answered by one line on stdout:
 *   map                     map a toplevel, wait for the keyboard focus      -> FOCUS | NOFOCUS
 *   unmap                   destroy it                                       -> UNMAPPED
 *   set MIME=FILE ...       set the selection (needs the focus)              -> SET
 *                           (FILE @drip: a source that writes a byte every 50 ms and never ends)
 *   mimes [N]               wait for selection offer number N (default: any) -> MIMES m1|m2... | NOOFFER
 *   get MIME FILE           receive the selection in MIME into FILE          -> GOT bytes | NOGET
 *   cancelled               has our selection been replaced                  -> CANCELLED yes|no
 *   quit
 * Drags need a pointer button serial, which a headless compositor never gives a client: only the
 * selection is driven from here. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>
#include "xdg-shell-client-protocol.h"

static struct wl_display *dpy;
static struct wl_compositor *comp;
static struct wl_shm *shm;
static struct xdg_wm_base *wm;
static struct wl_seat *seat;
static struct wl_keyboard *kbd;
static struct wl_data_device_manager *ddm;
static struct wl_data_device *dd;
static struct wl_surface *surf;
static struct xdg_surface *xsurf;
static struct xdg_toplevel *top;
static struct wl_buffer *buf;
static uint32_t focus_serial;
static int focused, configured;
#define MAXM 64
struct offer { struct wl_data_offer *o; char *m[MAXM]; int n; };
static struct offer pending, sel;   /* the offer being described, the current selection */
static int sel_count;
static struct wl_data_source *src;
static int src_cancelled;
static char *src_mime[MAXM], *src_file[MAXM]; static int src_n;

static void offer_clear(struct offer *o) { for (int i = 0; i < o->n; i++) free(o->m[i]); if (o->o) wl_data_offer_destroy(o->o); memset(o, 0, sizeof *o); }
static void of_offer(void *d, struct wl_data_offer *o, const char *m) { (void)d; if (o == pending.o && pending.n < MAXM) pending.m[pending.n++] = strdup(m); }
static void of_src_actions(void *d, struct wl_data_offer *o, uint32_t a) { (void)d; (void)o; (void)a; }
static void of_action(void *d, struct wl_data_offer *o, uint32_t a) { (void)d; (void)o; (void)a; }
static const struct wl_data_offer_listener of_l = { of_offer, of_src_actions, of_action };
static void dd_offer(void *d, struct wl_data_device *dev, struct wl_data_offer *o) { (void)d; (void)dev; offer_clear(&pending); pending.o = o; wl_data_offer_add_listener(o, &of_l, NULL); }
static void dd_enter(void *d, struct wl_data_device *dev, uint32_t s, struct wl_surface *sf, wl_fixed_t x, wl_fixed_t y, struct wl_data_offer *o) { (void)d; (void)dev; (void)s; (void)sf; (void)x; (void)y; (void)o; }
static void dd_leave(void *d, struct wl_data_device *dev) { (void)d; (void)dev; }
static void dd_motion(void *d, struct wl_data_device *dev, uint32_t t, wl_fixed_t x, wl_fixed_t y) { (void)d; (void)dev; (void)t; (void)x; (void)y; }
static void dd_drop(void *d, struct wl_data_device *dev) { (void)d; (void)dev; }
static void dd_selection(void *d, struct wl_data_device *dev, struct wl_data_offer *o)
{
    (void)d; (void)dev;
    if (o && o == pending.o) { offer_clear(&sel); sel = pending; memset(&pending, 0, sizeof pending); }
    else if (!o) offer_clear(&sel);
    sel_count++;
}
static const struct wl_data_device_listener dd_l = { dd_offer, dd_enter, dd_leave, dd_motion, dd_drop, dd_selection };

static void src_target(void *d, struct wl_data_source *s, const char *m) { (void)d; (void)s; (void)m; }
static void src_send(void *d, struct wl_data_source *s, const char *m, int32_t fd)
{
    (void)d; (void)s;
    for (int i = 0; i < src_n; i++) {
        if (strcmp(src_mime[i], m)) continue;
        if (!strcmp(src_file[i], "@drip")) {   /* a source that never finishes: a byte every 50 ms for 10 s */
            if (fork() == 0) { for (int k = 0; k < 200 && write(fd, "x", 1) == 1; k++) usleep(50000); _exit(0); }
            break;
        }
        int f = open(src_file[i], O_RDONLY | O_CLOEXEC);
        char b[65536]; ssize_t n;
        while (f >= 0 && (n = read(f, b, sizeof b)) > 0) { ssize_t o = 0; while (o < n) { ssize_t w = write(fd, b + o, (size_t)(n - o)); if (w <= 0) break; o += w; } }
        if (f >= 0) close(f);
        break;
    }
    close(fd);
}
static void src_cancel(void *d, struct wl_data_source *s) { (void)d; if (s == src) { src_cancelled = 1; wl_data_source_destroy(s); src = NULL; } }
static void src_nop(void *d, struct wl_data_source *s) { (void)d; (void)s; }
static void src_action(void *d, struct wl_data_source *s, uint32_t a) { (void)d; (void)s; (void)a; }
static const struct wl_data_source_listener src_l = { src_target, src_send, src_cancel, src_nop, src_nop, src_action };

static void kb_keymap(void *d, struct wl_keyboard *k, uint32_t f, int32_t fd, uint32_t sz) { (void)d; (void)k; (void)f; (void)sz; close(fd); }
static void kb_enter(void *d, struct wl_keyboard *k, uint32_t s, struct wl_surface *sf, struct wl_array *keys) { (void)d; (void)k; (void)keys; if (sf == surf) { focused = 1; focus_serial = s; } }
static void kb_leave(void *d, struct wl_keyboard *k, uint32_t s, struct wl_surface *sf) { (void)d; (void)k; (void)s; if (sf == surf) focused = 0; }
static void kb_key(void *d, struct wl_keyboard *k, uint32_t s, uint32_t t, uint32_t key, uint32_t st) { (void)d; (void)k; (void)s; (void)t; (void)key; (void)st; }
static void kb_mods(void *d, struct wl_keyboard *k, uint32_t s, uint32_t a, uint32_t b, uint32_t c, uint32_t g) { (void)d; (void)k; (void)s; (void)a; (void)b; (void)c; (void)g; }
static void kb_repeat(void *d, struct wl_keyboard *k, int32_t r, int32_t dl) { (void)d; (void)k; (void)r; (void)dl; }
static const struct wl_keyboard_listener kb_l = { kb_keymap, kb_enter, kb_leave, kb_key, kb_mods, kb_repeat };

static void wm_ping(void *d, struct xdg_wm_base *w, uint32_t s) { (void)d; xdg_wm_base_pong(w, s); }
static const struct xdg_wm_base_listener wm_l = { wm_ping };
static void xs_configure(void *d, struct xdg_surface *x, uint32_t s) { (void)d; xdg_surface_ack_configure(x, s); configured = 1; }
static const struct xdg_surface_listener xs_l = { xs_configure };
static void top_configure(void *d, struct xdg_toplevel *t, int32_t w, int32_t h, struct wl_array *s) { (void)d; (void)t; (void)w; (void)h; (void)s; }
static void top_close(void *d, struct xdg_toplevel *t) { (void)d; (void)t; }
static const struct xdg_toplevel_listener top_l = { top_configure, top_close };

static void reg_global(void *d, struct wl_registry *r, uint32_t name, const char *iface, uint32_t v)
{
    (void)d;
    if (!strcmp(iface, "wl_compositor")) comp = wl_registry_bind(r, name, &wl_compositor_interface, 4);
    else if (!strcmp(iface, "wl_shm")) shm = wl_registry_bind(r, name, &wl_shm_interface, 1);
    else if (!strcmp(iface, "xdg_wm_base")) { wm = wl_registry_bind(r, name, &xdg_wm_base_interface, 1); xdg_wm_base_add_listener(wm, &wm_l, NULL); }
    else if (!strcmp(iface, "wl_seat") && !seat) seat = wl_registry_bind(r, name, &wl_seat_interface, v < 5 ? v : 5);
    else if (!strcmp(iface, "wl_data_device_manager")) ddm = wl_registry_bind(r, name, &wl_data_device_manager_interface, v < 3 ? v : 3);
}
static void reg_remove(void *d, struct wl_registry *r, uint32_t n) { (void)d; (void)r; (void)n; }
static const struct wl_registry_listener reg_l = { reg_global, reg_remove };

/* dispatch until cond() or timeout_ms */
static int wait_for(int (*cond)(void), int timeout_ms)
{
    for (int waited = 0; !cond(); waited += 20) {
        if (waited >= timeout_ms) return 0;
        wl_display_flush(dpy);
        struct pollfd p = { wl_display_get_fd(dpy), POLLIN, 0 };
        if (wl_display_prepare_read(dpy) == 0) {
            if (poll(&p, 1, 20) > 0) wl_display_read_events(dpy); else wl_display_cancel_read(dpy);
        }
        if (wl_display_dispatch_pending(dpy) < 0) return 0;
    }
    return 1;
}
static int is_focused(void) { return focused; }
static int is_configured(void) { return configured; }
static int want_count;
static int has_count(void) { return sel_count >= want_count && sel.o; }

static void map(void)
{
    if (!surf) {
        int w = 64, h = 64, fd = memfd_create("wlpeer", MFD_CLOEXEC);
        if (fd < 0 || ftruncate(fd, w * h * 4) < 0) { printf("NOFOCUS\n"); return; }
        void *px = mmap(NULL, (size_t)(w * h * 4), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (px != MAP_FAILED) { memset(px, 0x80, (size_t)(w * h * 4)); munmap(px, (size_t)(w * h * 4)); }
        struct wl_shm_pool *pool = wl_shm_create_pool(shm, fd, w * h * 4);
        buf = wl_shm_pool_create_buffer(pool, 0, w, h, w * 4, WL_SHM_FORMAT_XRGB8888);
        wl_shm_pool_destroy(pool); close(fd);
        surf = wl_compositor_create_surface(comp);
        xsurf = xdg_wm_base_get_xdg_surface(wm, surf); xdg_surface_add_listener(xsurf, &xs_l, NULL);
        top = xdg_surface_get_toplevel(xsurf); xdg_toplevel_add_listener(top, &top_l, NULL);
        xdg_toplevel_set_title(top, "wlpeer");
        configured = 0;
        wl_surface_commit(surf);
        wait_for(is_configured, 3000);
        wl_surface_attach(surf, buf, 0, 0); wl_surface_damage(surf, 0, 0, w, h); wl_surface_commit(surf);
    }
    printf(wait_for(is_focused, 3000) ? "FOCUS\n" : "NOFOCUS\n");
}
static void unmap(void)
{
    if (top) xdg_toplevel_destroy(top);
    if (xsurf) xdg_surface_destroy(xsurf);
    if (surf) wl_surface_destroy(surf);
    if (buf) wl_buffer_destroy(buf);
    top = NULL; xsurf = NULL; surf = NULL; buf = NULL; focused = 0;
    wl_display_roundtrip(dpy);
    printf("UNMAPPED\n");
}
static void set(char *args)
{
    for (int i = 0; i < src_n; i++) { free(src_mime[i]); free(src_file[i]); }
    src_n = 0;
    if (src) wl_data_source_destroy(src);
    src = wl_data_device_manager_create_data_source(ddm);
    wl_data_source_add_listener(src, &src_l, NULL);
    src_cancelled = 0;
    for (char *t = strtok(args, " "); t && src_n < MAXM; t = strtok(NULL, " ")) {
        char *eq = strrchr(t, '=');
        if (!eq) continue;
        *eq = 0;
        src_mime[src_n] = strdup(t); src_file[src_n] = strdup(eq + 1); src_n++;
        wl_data_source_offer(src, t);
    }
    wl_data_device_set_selection(dd, src, focus_serial);
    wl_display_roundtrip(dpy);
    printf("SET\n");
}
static void mimes(int n)
{
    want_count = n;
    if (!wait_for(has_count, 5000)) { printf("NOOFFER\n"); return; }
    printf("MIMES ");
    for (int i = 0; i < sel.n; i++) printf("%s%s", i ? "|" : "", sel.m[i]);
    printf("\n");
}
static void get(const char *mime, const char *file)
{
    int p[2];
    if (!sel.o || pipe2(p, O_CLOEXEC) < 0) { printf("NOGET\n"); return; }
    wl_data_offer_receive(sel.o, mime, p[1]);
    wl_display_flush(dpy);
    close(p[1]);
    FILE *out = fopen(file, "wb");
    size_t total = 0;
    for (;;) {   /* the source may be our own process: keep dispatching while reading */
        struct pollfd pf[2] = { { p[0], POLLIN, 0 }, { wl_display_get_fd(dpy), POLLIN, 0 } };
        wl_display_flush(dpy);
        if (wl_display_prepare_read(dpy) != 0) { wl_display_dispatch_pending(dpy); continue; }
        int r = poll(pf, 2, 5000);
        if (r <= 0) { wl_display_cancel_read(dpy); break; }
        if (pf[1].revents & POLLIN) wl_display_read_events(dpy); else wl_display_cancel_read(dpy);
        wl_display_dispatch_pending(dpy);
        if (!(pf[0].revents & (POLLIN | POLLHUP))) continue;
        char b[65536];
        ssize_t n = read(p[0], b, sizeof b);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        if (out) fwrite(b, 1, (size_t)n, out);
        total += (size_t)n;
    }
    close(p[0]);
    if (out) fclose(out);
    printf("GOT %zu\n", total);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    dpy = wl_display_connect(NULL);
    if (!dpy) { printf("NODISPLAY\n"); return 1; }
    struct wl_registry *reg = wl_display_get_registry(dpy);
    wl_registry_add_listener(reg, &reg_l, NULL);
    wl_display_roundtrip(dpy);
    if (!comp || !shm || !wm || !seat || !ddm) { printf("NOGLOBALS\n"); return 1; }
    kbd = wl_seat_get_keyboard(seat);
    wl_keyboard_add_listener(kbd, &kb_l, NULL);
    dd = wl_data_device_manager_get_data_device(ddm, seat);
    wl_data_device_add_listener(dd, &dd_l, NULL);
    wl_display_roundtrip(dpy);
    printf("READY\n");
    char line[4096];
    for (;;) {
        /* serve the selection and keep the focus state current while waiting for a command */
        struct pollfd p[2] = { { 0, POLLIN, 0 }, { wl_display_get_fd(dpy), POLLIN, 0 } };
        wl_display_flush(dpy);
        if (wl_display_prepare_read(dpy) != 0) { wl_display_dispatch_pending(dpy); continue; }
        if (poll(p, 2, -1) < 0) { wl_display_cancel_read(dpy); continue; }
        if (p[1].revents & POLLIN) wl_display_read_events(dpy); else wl_display_cancel_read(dpy);
        if (wl_display_dispatch_pending(dpy) < 0) return 1;
        if (!(p[0].revents & (POLLIN | POLLHUP))) continue;
        if (!fgets(line, sizeof line, stdin)) break;
        line[strcspn(line, "\r\n")] = 0;
        if (!strcmp(line, "map")) map();
        else if (!strcmp(line, "unmap")) unmap();
        else if (!strncmp(line, "set ", 4)) set(line + 4);
        else if (!strncmp(line, "mimes", 5)) mimes(atoi(line + 5));
        else if (!strncmp(line, "get ", 4)) {
            char *m = line + 4, *f = strrchr(m, ' ');
            if (f) { *f++ = 0; get(m, f); } else printf("NOGET\n");
        } else if (!strcmp(line, "cancelled")) printf("CANCELLED %s\n", src_cancelled ? "yes" : "no");
        else if (!strcmp(line, "quit")) break;
        else printf("UNKNOWN\n");
    }
    return 0;
}
