/*
 * The Windows name of a host path for a program that opens it again. A plain name does not say every host path: Windows
 * drops the dot or space at the end of a part ("R.E.M." is opened as "R.E.M"), so that the program would write another file.
 */
#ifndef TT_HOST_NAME_H
#define TT_HOST_NAME_H

#include "titania.h"
#include "nls.h"
#include <algorithm>
#include <string>
#include <sys/stat.h>

/* `path`, the host path a program's name leads to, is the file `host`. A new file: the name in the same folder, where one that
 * exists in another case is the same file for a Windows program */
static inline bool tt_host_same_file(const std::string &path, const std::string &host)
{
    if (path == host) return true;
    struct stat x, y;
    if (stat(host.c_str(), &y) == 0) return stat(path.c_str(), &x) == 0 && x.st_dev == y.st_dev && x.st_ino == y.st_ino;
    size_t i = path.rfind('/'), j = host.rfind('/');
    if (i == path.npos || j == host.npos) return false;
    i++, j++;
    return tt_name_eq(path.c_str() + i, path.size() - i, host.c_str() + j, host.size() - j) &&
           stat(path.substr(0, i).c_str(), &x) == 0 && stat(host.substr(0, j).c_str(), &y) == 0 && x.st_dev == y.st_dev && x.st_ino == y.st_ino;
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
    /* no file name has these on Windows */
    if (plain.size() < 3 || plain.find_first_of((const WCHAR *)u"<>\"|?*") != wstr::npos) return wstr();
    /* a ':' in a file's own name would name a stream; folders with one work (network folders of the desktop) */
    struct stat st;
    if (plain.find(u':', std::max<size_t>(2, plain.rfind(u'\\'))) != wstr::npos && !(stat(host.c_str(), &st) == 0 && S_ISDIR(st.st_mode))) return wstr();
    for (const wstr &name : { plain, (const WCHAR *)u"\\\\?\\" + plain }) {
        char *n = tt_w2u(name.c_str(), -1), *back = n ? tt_win_to_unix(n) : nullptr;
        bool same = back && tt_host_same_file(back, host);
        free(n);
        free(back);
        if (same) return name;
    }
    return wstr();
}

/* Host Linux path -> UTF-8 Windows DOS or NT (\??\) path that re-opens the exact same file (implemented in
 * src/proton_ntdll.cpp): uses Sysnative on i386 for 64-bit system32 and \\?\ for trailing dots/spaces. */
std::string tt_host_to_dos_path(const std::string &host);
std::string tt_host_to_nt_path(const std::string &host);

#endif
