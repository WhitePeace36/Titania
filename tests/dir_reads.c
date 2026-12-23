/* LD_PRELOAD for test_short_names_1440.exe: every reading of a folder with "tt_reads" in its path adds one byte to the file $TT_DIR_READS. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

DIR *opendir(const char *name)
{
    DIR *(*next)(const char *) = dlsym(RTLD_NEXT, "opendir");
    DIR *d = next(name);
    const char *to = getenv("TT_DIR_READS");
    const int e = errno;
    if (to && strstr(name, "tt_reads")) {
        int fd = open(to, O_WRONLY | O_APPEND | O_CLOEXEC);
        if (fd >= 0) { if (write(fd, "r", 1) < 0) abort(); close(fd); }
    }
    errno = e;
    return d;
}
