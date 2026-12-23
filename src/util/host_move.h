#pragma once
/* The one place for host moves under a name a program gives: no other code calls rename(2) or renameat2(2) for one. Until the last step has
 * succeeded every file has a name, and a failure takes the first step back. All return 0, or -1 and errno. */
#include "titania.h"
#include <string>

/* fd/n to fd2/n2 unless n2 exists (EEXIST, both stay), also on file systems without RENAME_NOREPLACE (process_env.cpp) */
int tt_move_noreplace(int fd, const char *n, int fd2, const char *n2);
/* fd/n and fd2/n2 change places, also without RENAME_EXCHANGE; kept: the name the other file has in fd then (process_env.cpp) */
int tt_exchange(int fd, const std::string &n, int fd2, const char *n2, std::string &kept);
/* src to dst (a host path from tt_new_name_resolve_unix, *name its second result, optional): a new name, another case of the old one, or with
 * replace over a file, also when a folder replaces it or both are one file. *name is the entry's name afterwards. No share checks: tt_share_rename
 * does those (share.cpp) */
int tt_host_move(const char *src, const char *dst, bool replace, std::string *name = nullptr);
/* The host path for a new name of a file, link or folder; *name: the same with the last part as the program wrote it, where a file is there in
 * another case. A Windows error for a name no file can get, a stream above all (file_path.cpp) */
DWORD tt_new_name_resolve_unix(const char *wpath, char **out_unix, std::string *name = nullptr);
