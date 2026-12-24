#pragma once
/* The extended attribute user.DOSATTRIB: "0x<attributes>", as Wine and Samba keep it, and behind a blank the creation time that a program set, which
 * Linux keeps nowhere: "0x20 1c1330c5e5a4687", a FILETIME in hexadecimal. Together, so that no listing asks for one more; every reader there was
 * has a buffer of 32 bytes and stops at the blank */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include "file_times.h"

#define TT_DOSATTRIB "user.DOSATTRIB"
struct tt_dos_attrib { uint32_t attrs = 0; uint64_t created = 0; /* 0: none was set */ };

/* v, n: what getxattr gave (at most 31 bytes). False: nothing is stored, *d stays */
static inline bool tt_dos_attrib_parse(const char *v, ssize_t n, tt_dos_attrib *d)
{
    char b[32], *end;
    if (n <= 0) return false;
    if ((size_t)n >= sizeof b) n = sizeof b - 1;
    memcpy(b, v, (size_t)n);
    b[n] = 0;
    d->attrs = (uint32_t)strtoul(b, &end, 0);
    d->created = *end == ' ' ? strtoull(end, nullptr, 16) : 0;
    if (d->created > INT64_MAX) d->created = 0;
    return true;
}
/* path or descriptor. False: nothing is stored, *d stays */
static inline bool tt_dos_attrib_get(const char *path, tt_dos_attrib *d) { char v[32]; return tt_dos_attrib_parse(v, getxattr(path, TT_DOSATTRIB, v, sizeof v - 1), d); }
static inline bool tt_dos_attrib_get(int fd, tt_dos_attrib *d) { char v[32]; return tt_dos_attrib_parse(v, fgetxattr(fd, TT_DOSATTRIB, v, sizeof v - 1), d); }
static inline int tt_dos_attrib_text(const tt_dos_attrib &d, char v[32])
{
    return d.created ? snprintf(v, 32, "0x%x %llx", (unsigned)d.attrs, (unsigned long long)d.created) : snprintf(v, 32, "0x%x", (unsigned)d.attrs);
}
/* 0, or -1 with errno */
static inline int tt_dos_attrib_set(const char *path, const tt_dos_attrib &d) { char v[32]; const int n = tt_dos_attrib_text(d, v); return setxattr(path, TT_DOSATTRIB, v, (size_t)n, 0); }
static inline int tt_dos_attrib_set(int fd, const tt_dos_attrib &d) { char v[32]; const int n = tt_dos_attrib_text(d, v); return fsetxattr(fd, TT_DOSATTRIB, v, (size_t)n, 0); }
/* the creation time to show: the stored one, or the one of the file system, which birth has */
static inline void tt_dos_created(const tt_dos_attrib &d, tt_btime *birth)
{
    if (d.created && birth) static_cast<tt_ftime &>(*birth) = tt_ft100_to_ftime(d.created);
}
