/* LD_PRELOAD for test_short_names_1440.exe: every reading of a folder with "tt_reads" in its path adds one byte to the file $TT_DIR_READS.
 * A folder with "tt_late" in its path that has a file "arm": that file goes, and Late.txt is made right after the folder was opened, too late
 * for what is read of it (btrfs fixes the end of a folder at opendir; here "." and with it the whole first buffer is read before).
 * "arm_renames" in a folder of the first kind: File_00000.txt is renamed there and back, four events each time, more often than the kernel keeps. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

DIR *opendir(const char *name)
{
    DIR *(*next)(const char *) = dlsym(RTLD_NEXT, "opendir");
    const char *to = getenv("TT_DIR_READS");
    char arm[4096], late[4096];
    snprintf(arm, sizeof arm, "%s/arm", name); snprintf(late, sizeof late, "%s/Late.txt", name);
    if (to && strstr(name, "tt_reads")) {
        char ren[4096], a[4096], b[4096], most[32] = "";
        snprintf(ren, sizeof ren, "%s/arm_renames", name); snprintf(a, sizeof a, "%s/File_00000.txt", name); snprintf(b, sizeof b, "%s/File_x.txt", name);
        if (!unlink(ren)) {
            int fd = open("/proc/sys/fs/inotify/max_queued_events", O_RDONLY | O_CLOEXEC);
            if (fd < 0 || read(fd, most, sizeof most - 1) <= 0) abort();
            close(fd);
            const int m = atoi(most), n = (m < 65536 ? m : 65536) / 4 + 100;
            for (int i = 0; i < n; i++) if (rename(a, b) || rename(b, a)) abort();
        }
    }
    const int armed = strstr(name, "tt_late") && !unlink(arm);
    DIR *d = next(name);
    const int e = errno;
    if (d && armed) {
        const struct dirent *dot = readdir(d);
        int fd = open(late, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (!dot || strcmp(dot->d_name, ".") || fd < 0) abort();
        close(fd);
        usleep(20000);   /* the time stamp of the folder is old enough to be trusted */
    }
    if (to && strstr(name, "tt_reads")) {
        int fd = open(to, O_WRONLY | O_APPEND | O_CLOEXEC);
        if (fd >= 0) { if (write(fd, "r", 1) < 0) abort(); close(fd); }
    }
    errno = e;
    return d;
}
