/* LD_PRELOAD: a compositor without wp_fifo_v1, for every library of the process (Mesa asks the compositor itself, so no hook in
 * Titania can hide it). Says so once on stderr, so that a run shows that it took effect. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct wl_proxy;
struct listener { void (*global)(void *, struct wl_proxy *, uint32_t, const char *, uint32_t); void (*remove)(void *, struct wl_proxy *, uint32_t); };
struct box { const struct listener *l; void *data; };
static void global(void *b, struct wl_proxy *r, uint32_t name, const char *what, uint32_t version)
{
    static int said;
    if (strcmp(what, "wp_fifo_manager_v1")) ((struct box *)b)->l->global(((struct box *)b)->data, r, name, what, version);
    else if (!__atomic_exchange_n(&said, 1, __ATOMIC_RELAXED)) fprintf(stderr, "no_fifo: wp_fifo_manager_v1 is hidden\n");
}
static void removed(void *b, struct wl_proxy *r, uint32_t name) { if (((struct box *)b)->l->remove) ((struct box *)b)->l->remove(((struct box *)b)->data, r, name); }
static void *wl(const char *f) { void *p = dlsym(RTLD_NEXT, f), *h; return p || !(h = dlopen("libwayland-client.so.0", RTLD_NOW)) ? p : dlsym(h, f); }
int wl_proxy_add_listener(struct wl_proxy *p, void (**impl)(void), void *data)
{
    static const struct listener mine = { global, removed };
    int (*add)(struct wl_proxy *, void (**)(void), void *) = (int (*)(struct wl_proxy *, void (**)(void), void *))wl("wl_proxy_add_listener");
    const char *(*class_of)(struct wl_proxy *) = (const char *(*)(struct wl_proxy *))wl("wl_proxy_get_class");
    struct box *b = strcmp(class_of(p), "wl_registry") ? NULL : malloc(sizeof *b);   /* (lives as long as the program) */
    if (!b) return add(p, impl, data);
    *b = (struct box){ (const struct listener *)impl, data };
    return add(p, (void (**)(void))&mine, b);
}
