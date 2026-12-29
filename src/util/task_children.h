/* The child processes of this process, by the thread that started them (/proc/self/task/<tid>/children).
 * The kernel finds its place in both lists again by counting, so a thread or a child that ends while they are read hides
 * another one that lives (measured: 55 of 12,920 listings): a reading counts when the next one is the same. */
#pragma once
#include "keep_errno.h"
#include "open_eintr.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string>
#include <unistd.h>

/* one line per thread, "tid:pid pid ...\n"; false: unread, or one thread has more than fit into 2 KB */
static inline bool tt_task_children_once(std::string &out)
{
    tt::KeepErrno keep_errno;
    out.clear();
    DIR *d = opendir("/proc/self/task");
    if (!d) return false;
    char path[64], buf[2048];
    bool ok = true;
    while (struct dirent *e = ok ? readdir(d) : nullptr) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        snprintf(path, sizeof path, "/proc/self/task/%.20s/children", e->d_name);
        int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n;
        do { n = read(fd, buf, sizeof buf - 1); } while (n < 0 && errno == EINTR);
        close(fd);
        ok = n >= 0 && n < (ssize_t)(sizeof buf - 1);
        if (ok) out.append(e->d_name).append(1, ':').append(buf, (size_t)n).append(1, '\n');
    }
    closedir(d);
    return ok;
}
/* false also when the lists changed meanwhile: ask again later */
static inline bool tt_task_children(std::string &out)
{
    std::string again;
    return tt_task_children_once(out) && tt_task_children_once(again) && out == again;
}
