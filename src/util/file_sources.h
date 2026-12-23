/* The files and folders an answer that is kept was read from. add() each one before it is read; the answer holds while
 * current(): none of them is another now, whoever changed it (one stat each). */
#pragma once
#include <stdint.h>
#include <string.h>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <vector>

namespace tt {

class FileSources {
    struct Source { std::string path; struct stat st; };
    std::vector<Source> all_;
    bool settled_ = true;   /* false: one changed just now, and could again without its times showing it */
    static struct stat look(const std::string &path)   /* all 0: not there */
    {
        struct stat st;
        if (stat(path.c_str(), &st)) memset(&st, 0, sizeof st);
        return st;
    }
    static bool same(const struct timespec &a, const struct timespec &b) { return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec; }
public:
    void add(const std::string &path)
    {
        for (const Source &s : all_) if (s.path == path) return;
        all_.push_back({ path, look(path) });
        const struct timespec &c = all_.back().st.st_ctim;
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        int64_t age = ((int64_t)now.tv_sec - c.tv_sec) * 1000000000 + (now.tv_nsec - c.tv_nsec);
        if (age < (c.tv_nsec ? 50000000 : 3000000000)) settled_ = false;   /* some ticks of the kernel; file systems that count whole seconds, or two */
    }
    bool current() const
    {
        if (!settled_) return false;
        for (const Source &s : all_) {
            const struct stat n = look(s.path);
            if (n.st_dev != s.st.st_dev || n.st_ino != s.st.st_ino || n.st_size != s.st.st_size ||
                !same(n.st_mtim, s.st.st_mtim) || !same(n.st_ctim, s.st.st_ctim)) return false;
        }
        return true;
    }
};

}
