/* file_internal.h: declarations shared by the file.cpp group (file, file_lock, file_path, file_map; see file.cpp) */
#pragma once

#include "titania.h"
#include "fingerprint.h"
#include "codepage.h"
#include "hid.h"
#include "util/file_times.h"
#include <sys/xattr.h>
#include <vector>
#include <ctype.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <dirent.h>
#include <errno.h>
#include <fnmatch.h>
#include <strings.h>
#include <limits.h>
#include <string>
#include <algorithm>
#include <linux/futex.h>
#include <sys/syscall.h>

#define GENERIC_READ    0x80000000u
#define GENERIC_WRITE   0x40000000u
#define GENERIC_ALL     0x10000000u
#define FILE_APPEND_DATA 0x4
#define CREATE_NEW 1
#define CREATE_ALWAYS 2
#define OPEN_EXISTING 3
#define OPEN_ALWAYS 4
#define TRUNCATE_EXISTING 5
#define FILE_FLAG_DELETE_ON_CLOSE 0x04000000
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000
#define FILE_ATTRIBUTE_READONLY 0x1
#define FILE_ATTRIBUTE_HIDDEN 0x2
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define FILE_ATTRIBUTE_ARCHIVE 0x20
#define FILE_ATTRIBUTE_NORMAL 0x80
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef union { struct { DWORD LowPart; LONG HighPart; }; LONGLONG QuadPart; } LARGE_INTEGER_;

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED;
#ifndef ERROR_LOCK_VIOLATION
#define ERROR_LOCK_VIOLATION 33
#endif
struct IO_STATUS_BLOCK_ { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };

/* declared inside functions that are tt_file::name now (a block-scope extern there would name tt_file::x) */
extern HANDLE tt_pipe_open_client(const char *name, DWORD access, DWORD flags);
extern HANDLE tt_comm_open(const char *, DWORD, DWORD);
extern DWORD tt_share_open(tt_object *o, DWORD access, DWORD share, bool delete_on_close);
extern DWORD tt_share_open_st(tt_object *o, DWORD access, DWORD share, bool delete_on_close, const struct stat *st_hint);
extern DWORD tt_ads_resolve_unix_ex(const char *wpath, char *sbo_buf, size_t sbo_cap, char **out_unix, char **out_base_unix, bool *is_ads, struct stat *out_st, int *out_state);
extern bool tt_file_may_have_streams(const char *u);

/* defined in one file of the group, declared nowhere else */
DWORD tt_path_error(const char *unix_path, int e);

namespace tt_file {
/* defined in one file of the file.cpp group and used by the others */
DWORD attrs_from_stat(const struct stat *st, const char *name, const char *full = nullptr, tt_btime *birth = nullptr);   /* birth: takes the creation time a program set */
HANDLE create_file(const char *wpath, DWORD acc, DWORD share, DWORD disp, DWORD flags);
extern const DWORD DOSATTRIB_STORED;
bool drive_present(int i);
tt::Ref file_handle(HANDLE h, DWORD *rights = nullptr);
extern const volatile uint32_t *flocks_any;
extern int flocks_locked_files;
__attribute__((noinline)) bool io_lock_conflict(tt_object *o, int fd, const OVERLAPPED *ov, bool seek, DWORD n, bool write, ULONG key);
DWORD nt_error(NTSTATUS st);
WINAPI HANDLE u8_CreateFileMapping(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name);
WINAPI HANDLE u8_OpenFileMapping(DWORD access, BOOL inherit, LPCSTR name);
void unix_to_ft(const tt_ftime *ts, FILETIME *ft);
} // namespace tt_file
/* stat with the file's creation time (statx btime, else the older of mtime and ctime); defined in file.cpp */
int tt_stat_birth(int dirfd, const char *path, int flags, struct stat *st, tt_btime *birth);
void tt_fd_created_set(int fd, uint64_t ft);      /* file_path.cpp */
void tt_readonly_attr(int fd, bool ro);
void tt_readonly_attr(const char *u, bool ro);
/* Windows-made links (CreateSymbolicLink, FSCTL_SET_REPARSE_POINT): their tag and kind, kept on the parent directory
 * (file_path.cpp, also used by share.cpp, ntdll.cpp, kernel32_ext.cpp, shell_fileop.cpp, which declare them) */
ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *dir);
void tt_link_mark_set(const char *path, ULONG tag, bool dir);
void tt_link_mark_drop(const char *path, const struct stat *ls);
void tt_link_mark_copy(const char *from, const struct stat *ls, const char *to, bool move);
bool tt_link_attrs_get(const char *path, const struct stat *ls, DWORD *out);
bool tt_link_attrs_set(const char *path, const struct stat *ls, DWORD attrs);
void tt_link_mark_refresh_mtime(const char *path, const struct stat *old_ls);
void tt_link_rtarget_set(const char *path, uint32_t flags, const std::string &sub, const std::string &print);
bool tt_link_rtarget_get(const char *path, const struct stat *ls, uint32_t *flags, std::string *sub, std::string *print);
ULONG tt_link_tag(const char *path);
DWORD tt_link_reparse(const char *path, const struct stat *ls, int kind, struct stat *st, ULONG *tag);
ULONG tt_file_link_tag(tt_object *o);   /* file.cpp: a TT_FILE_LINK handle's tag, by the link's name now */
bool tt_handle_name(tt_object *o, std::string *out);   /* share.cpp: the name a handle (its link, if it came through one) has now */
int64_t tt_unix_ft64(const tt_ftime *ts);   /* a Unix time as a FILETIME, clamped to 0..INT64_MAX */
time_t tt_time_sat(int64_t s);   /* seconds in time_t: i386 saturates to 1901..2038, never wraps */
namespace tt_file {
extern const uint32_t flocks_one, flocks_zero;
} // namespace tt_file
using namespace tt_file;
using tt_file::file_handle;   /* hides <fcntl.h>'s struct file_handle, as the global static did */
