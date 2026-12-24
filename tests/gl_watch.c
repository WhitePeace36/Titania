/* LD_PRELOAD between Titania and the OpenGL driver (tests/test_gl_current_1440.c): counts the contexts destroyed and
 * holds a thread inside eglCreateContext. The test program asks through glGetIntegerv with names no driver knows. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <time.h>

enum { DESTROYED = 0x7E01, HOLD, STANDS, GO };   /* (the counter begins at 0 again when it is read) */
static int destroyed, hold;   /* hold: 0 no, 1 the next creation stops, 2 it stands */
static void *next[3];

static void get_int(unsigned name, int *v)
{
    if (name == DESTROYED) *v = __atomic_exchange_n(&destroyed, 0, __ATOMIC_RELAXED);
    else if (name == HOLD) __atomic_store_n(&hold, 1, __ATOMIC_RELEASE);
    else if (name == GO) __atomic_store_n(&hold, 0, __ATOMIC_RELEASE);
    else if (name == STANDS) *v = __atomic_load_n(&hold, __ATOMIC_ACQUIRE) == 2;
    else ((void (*)(unsigned, int *))next[0])(name, v);
}
static unsigned destroy(void *d, void *c)
{
    __atomic_add_fetch(&destroyed, 1, __ATOMIC_RELAXED);
    return ((unsigned (*)(void *, void *))next[1])(d, c);
}
static void *create(void *d, void *cfg, void *share, const int *a)
{
    int want = 1;
    if (__atomic_compare_exchange_n(&hold, &want, 2, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        for (int i = 0; i < 10000 && __atomic_load_n(&hold, __ATOMIC_ACQUIRE); i++) nanosleep(&(struct timespec){ 0, 1000000 }, 0);
    return ((void *(*)(void *, void *, void *, const int *))next[2])(d, cfg, share, a);
}

void *dlsym(void *lib, const char *name)
{
    static const struct { const char *name; void *own; } f[] = { { "glGetIntegerv", (void *)get_int },
        { "eglDestroyContext", (void *)destroy }, { "eglCreateContext", (void *)create } };
    static void *(*real)(void *, const char *);
    if (!real) real = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.34");
    if (!real) real = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", sizeof(void *) == 8 ? "GLIBC_2.2.5" : "GLIBC_2.0");
    void *p = real(lib, name);
    for (int i = 0; p && i < 3; i++)
        if (!next[i] && !strcmp(name, f[i].name)) { next[i] = p; return f[i].own; }   /* (the first who asks is Titania) */
    return p;
}
