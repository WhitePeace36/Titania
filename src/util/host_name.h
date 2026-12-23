/*
 * The Windows name of a host path for a program that opens it again. A plain name does not say every host path: Windows
 * drops the dot or space at the end of a part ("R.E.M." is opened as "R.E.M"), so that the program would write another file.
 */
#ifndef TT_HOST_NAME_H
#define TT_HOST_NAME_H

#include "titania.h"
#include <string>
#include <sys/stat.h>

/* both paths name one file, or one that does not exist yet: the same name in one folder */
static inline bool tt_host_same_file(const std::string &a, const std::string &b)
{
    if (a == b) return true;
    struct stat x, y;
    int have = stat(a.c_str(), &x) == 0, other = stat(b.c_str(), &y) == 0;
    if (have != other) return false;
    if (have) return x.st_dev == y.st_dev && x.st_ino == y.st_ino;
    size_t i = a.rfind('/'), j = b.rfind('/');
    return i != a.npos && j != b.npos && !a.compare(i, a.npos, b, j, b.npos) &&
           stat(a.substr(0, i + 1).c_str(), &x) == 0 && stat(b.substr(0, j + 1).c_str(), &y) == 0 && x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}

/* the plain name where it leads back to the host path, else the "\\?\" form where that does; "" = Windows has no name for it */
static inline std::basic_string<WCHAR> tt_win_name_of_host(const std::string &host)
{
    typedef std::basic_string<WCHAR> wstr;
    char *u = tt_unix_to_win(host.c_str());
    WCHAR *w = u ? tt_u2w(u, -1) : nullptr;
    free(u);
    const wstr plain = w ? w : (const WCHAR *)u"";
    free(w);
    /* no file name has these on Windows; a second ':' would name a stream */
    if (plain.size() < 3 || plain.find_first_of((const WCHAR *)u"<>\"|?*") != wstr::npos || plain.find(u':', 2) != wstr::npos) return wstr();
    for (const wstr &name : { plain, (const WCHAR *)u"\\\\?\\" + plain }) {
        char *n = tt_w2u(name.c_str(), -1), *back = n ? tt_win_to_unix(n) : nullptr;
        bool same = back && tt_host_same_file(back, host);
        free(n);
        free(back);
        if (same) return name;
    }
    return wstr();
}

#endif
