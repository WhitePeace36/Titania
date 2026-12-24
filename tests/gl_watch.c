/* LD_PRELOAD between Titania and the OpenGL driver (tests/test_gl_current_1440.c): counts what the driver is asked for and
 * holds a thread inside eglCreateContext. The test program asks through glGetIntegerv with names no driver knows. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <time.h>

enum { READS = 0x7E01, BINDS, DESTROYED, HOLD, STANDS, GO };   /* (the counters begin at 0 again when they are read) */
static int reads, binds, destroyed, hold;   /* hold: 0 no, 1 the next creation stops, 2 it stands */
static void *next[5];

static void read_pixels(int x, int y, int w, int h, unsigned fmt, unsigned type, void *p)
{
    __atomic_add_fetch(&reads, 1, __ATOMIC_RELAXED);
    ((void (*)(int, int, int, int, unsigned, unsigned, void *))next[0])(x, y, w, h, fmt, type, p);
}
static void get_int(unsigned name, int *v)
{
    int *n = name == READS ? &reads : name == BINDS ? &binds : name == DESTROYED ? &destroyed : 0;
    if (n) *v = __atomic_exchange_n(n, 0, __ATOMIC_RELAXED);
    else if (name == HOLD) __atomic_store_n(&hold, 1, __ATOMIC_RELEASE);
    else if (name == GO) __atomic_store_n(&hold, 0, __ATOMIC_RELEASE);
    else if (name == STANDS) *v = __atomic_load_n(&hold, __ATOMIC_ACQUIRE) == 2;
    else ((void (*)(unsigned, int *))next[1])(name, v);
}
static unsigned make_current(void *d, void *draw, void *read, void *c)
{
    __atomic_add_fetch(&binds, 1, __ATOMIC_RELAXED);
    return ((unsigned (*)(void *, void *, void *, void *))next[2])(d, draw, read, c);
}
static unsigned destroy(void *d, void *c)
{
    __atomic_add_fetch(&destroyed, 1, __ATOMIC_RELAXED);
    return ((unsigned (*)(void *, void *))next[3])(d, c);
}
static void *create(void *d, void *cfg, void *share, const int *a)
{
    int want = 1;
    if (__atomic_compare_exchange_n(&hold, &want, 2, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        for (int i = 0; i < 10000 && __atomic_load_n(&hold, __ATOMIC_ACQUIRE); i++) nanosleep(&(struct timespec){ 0, 1000000 }, 0);
    return ((void *(*)(void *, void *, void *, const int *))next[4])(d, cfg, share, a);
}

void *dlsym(void *lib, const char *name)
{
    static const struct { const char *name; void *own; } f[] = { { "glReadPixels", (void *)read_pixels }, { "glGetIntegerv", (void *)get_int },
        { "eglMakeCurrent", (void *)make_current }, { "eglDestroyContext", (void *)destroy }, { "eglCreateContext", (void *)create } };
    static void *(*real)(void *, const char *);
    if (!real) real = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.34");
    if (!real) real = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", sizeof(void *) == 8 ? "GLIBC_2.2.5" : "GLIBC_2.0");
    void *p = real(lib, name);
    for (int i = 0; p && i < 5; i++)
        if (!next[i] && !strcmp(name, f[i].name)) { next[i] = p; return f[i].own; }   /* (the first who asks is Titania) */
    return p;
}
