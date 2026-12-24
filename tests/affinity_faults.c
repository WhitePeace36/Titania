/* LD_PRELOAD for test_affinity_1440.exe refused: a kernel that refuses every processor mask but one with a single processor, as when the
 * cpuset of the control group has shrunk since the start. With AFFINITY_CALLS set it refuses nothing and writes a line for each call of a
 * thread for itself (process id 0). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sched.h>
#include <stdlib.h>
#include <unistd.h>

int sched_setaffinity(pid_t pid, size_t size, const cpu_set_t *set)
{
    __typeof__(sched_setaffinity) *next = dlsym(RTLD_NEXT, "sched_setaffinity");
    if (getenv("AFFINITY_CALLS")) { if (!pid && write(2, "OWN PROCESSORS\n", 15) < 0) {} }
    else if (CPU_COUNT_S(size, set) != 1) { errno = EINVAL; return -1; }
    return next(pid, size, set);
}
