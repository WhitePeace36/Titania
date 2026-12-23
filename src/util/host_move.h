#pragma once
/* The one place for host moves under a name a program gives: no other code calls rename(2) or renameat2(2) for one. Until the last step has
 * succeeded every file has a name, and a failure takes the first step back. All return 0, or -1 and errno. */
#include "titania.h"
#include <string>
#include <sys/xattr.h>

/* fd/n to fd2/n2 unless n2 exists (EEXIST, both stay), also on file systems without RENAME_NOREPLACE (process_env.cpp) */
int tt_move_noreplace(int fd, const char *n, int fd2, const char *n2);
/* fd/n and fd2/n2 change places, also without RENAME_EXCHANGE; kept: the name the other file has in fd then (process_env.cpp) */
int tt_exchange(int fd, const std::string &n, int fd2, const char *n2, std::string &kept);
/* src to dst (a host path from tt_new_name_resolve_unix, *name its second result, optional): a new name, another case of the old one, or with
 * replace over a file, also when a folder replaces it or both are one file. *name is the entry's name afterwards. No share checks: tt_share_rename
 * does those (share.cpp) */
int tt_host_move(const char *src, const char *dst, bool replace, std::string *name = nullptr);
/* The host path for a new name of a file, link or folder; *name: the same with the last part as the program wrote it, where a file is there in
 * another case. A Windows error for a name no file can get, a stream above all; from: the host path of what gets the name, where that is known: a
 * stream takes no other name (file_path.cpp) */
DWORD tt_new_name_resolve_unix(const char *wpath, char **out_unix, std::string *name = nullptr, const char *from = nullptr);
/* src (o's file, or a stream of a file) becomes the stream s of the same file: ":x", ":x:$DATA"; "::$DATA" is the main one. A file whose main
 * stream moves away stays as an empty one. *name: the host path of the data afterwards (file_path.cpp) */
NTSTATUS tt_rename_to_stream(const char *src, tt_object *o, const char *s, ULONG flags, std::string *name);
bool tt_same_entry(const char *a, const char *b);                         /* both are there and are one name of one file (share.cpp) */
bool tt_is_stream(const char *path);                                     /* a host file that is a stream of another one */
bool tt_any_stream(const char *base, bool (*fn)(const char *path));      /* fn is true for a stream of base */
void tt_streams_unlink(const char *base);
void tt_streams_move(const char *src, const char *dst, bool replace);    /* the file src has the name dst now: its streams come along */
#define TT_STREAMS_XATTR "user.titania.streams"                          /* on a file: it has or had streams (nobody has to read the folder to know) */
static inline bool tt_has_streams(const char *path) { return lgetxattr(path, TT_STREAMS_XATTR, nullptr, 0) >= 0; }
bool tt_mark_streams(const char *path);                                  /* sets it, on a read-only file too (file_path.cpp) */
int tt_set_mark(int fd, const char *name);                               /* an attribute that says yes; no error on a file system without them (process_env.cpp) */
