/*
 * The user's home folder, and what lies in it. Never a guess when there is none (a prefix in /tmp was gone after a restart, and
 * other users could put DLLs there): main() fills in a missing HOME from the user database before the first thread runs, so that
 * getenv("HOME") is the answer everywhere, for host libraries and child processes too.
 */
#ifndef TT_HOME_DIR_H
#define TT_HOME_DIR_H

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <pwd.h>
#include <string>
#include <unistd.h>
#include <vector>

/* the home folder in the user database, "" if there is none */
static inline std::string tt_passwd_home()
{
    std::vector<char> buf(1024);
    struct passwd pwd, *p = nullptr;
    int rc;
    while ((rc = getpwuid_r(getuid(), &pwd, buf.data(), buf.size(), &p)) == ERANGE && buf.size() < 65536) buf.resize(buf.size() * 2);
    return !rc && p && p->pw_dir && p->pw_dir[0] == '/' ? p->pw_dir : "";
}
/* main() only: setenv */
static inline void tt_home_init()
{
    if (const char *h = getenv("HOME"); h && *h) return;
    if (std::string h = tt_passwd_home(); !h.empty()) setenv("HOME", h.c_str(), 1);
}
/* $var ("XDG_DATA_HOME"), an absolute path, else sub ("/.local/share") in the home folder; "" without one: nothing is to be written */
static inline std::string tt_xdg_dir(const char *var, const char *sub)
{
    const char *x = getenv(var), *h = getenv("HOME");
    if (x && *x == '/') return x;
    return h && *h ? std::string(h) + sub : "";
}
/* the prefix below a home folder when TITANIA_PREFIX names none */
static inline std::string tt_home_prefix(const std::string &home) { return home + "/.local/share/titania/default"; }
/* the prefix as given: TITANIA_PREFIX, unset or empty the one in the home folder; ends the process without either */
static inline std::string tt_default_prefix()
{
    const char *p = getenv("TITANIA_PREFIX"), *h = getenv("HOME");
    if (p && *p) return p;
    if (h && *h) return tt_home_prefix(h);
    fprintf(stderr, "titania: no folder for the prefix: HOME is not set and the user database has no home folder for user %u. Set HOME or TITANIA_PREFIX\n",
            (unsigned)getuid());
    exit(2);
}

#endif
