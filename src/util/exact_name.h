/* The Windows name of a host file for a program that opens it: tt_unix_to_win alone can name another file. */
#pragma once
#include "titania.h"
#include <string.h>
#include <sys/stat.h>
#include <string>

/* tt_unix_to_win, but a name Windows' rules change ("foo.", a folder "R.E.M.") gets the \\?\ form, which they leave alone.
 * NULL: every form leads to another file that exists. malloc'd */
static inline char *tt_unix_to_win_exact(const char *path)
{
    char *w = tt_unix_to_win(path);
    auto leads = [path](const char *name) {   /* 1: here, 0: to nothing, -1: to another file */
        struct stat a, b;
        char *back = tt_win_to_unix(name);
        int r = !back ? 0 : !strcmp(back, path) ? 1 : stat(back, &b) ? 0 : !stat(path, &a) && a.st_dev == b.st_dev && a.st_ino == b.st_ino ? 1 : -1;
        free(back);
        return r;
    };
    if (!w || leads(w) == 1) return w;
    std::string x = std::string("\\\\?\\") + w;
    if (w[0] != '\\' && leads(x.c_str()) == 1) { free(w); return strdup(x.c_str()); }
    if (leads(w) == 0) return w;   /* a name Windows does not allow at all: the program's open says so */
    free(w);
    return nullptr;
}
