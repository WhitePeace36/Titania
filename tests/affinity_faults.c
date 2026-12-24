/* LD_PRELOAD for test_affinity_1440.exe refused: a kernel that refuses every processor mask but one with a single processor, as when the
 * cpuset of the control group has shrunk since the start */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sched.h>

int sched_setaffinity(pid_t pid, size_t size, const cpu_set_t *set)
{
    __typeof__(sched_setaffinity) *next = dlsym(RTLD_NEXT, "sched_setaffinity");
    if (CPU_COUNT_S(size, set) != 1) { errno = EINVAL; return -1; }
    return next(pid, size, set);
}
