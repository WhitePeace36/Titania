/* LD_PRELOAD for test_folders_1440.exe threads: readdir as POSIX allows it, the entry it returned is overwritten by the next call (glibc overwrites
 * it only when its buffer is empty). */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sched.h>

#define STRICT(type, name) \
struct type *name(DIR *d) \
{ \
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; \
    static struct type one; \
    struct type *(*next)(DIR *) = dlsym(RTLD_NEXT, #name); \
    pthread_mutex_lock(&mu); \
    struct type *e = next(d); \
    if (e) __builtin_memcpy(&one, e, e->d_reclen); \
    pthread_mutex_unlock(&mu); \
    sched_yield(); \
    return e ? &one : 0; \
}
STRICT(dirent, readdir)
STRICT(dirent64, readdir64)
