#pragma once
/* Saving a whole file a program named, in place through kernel32 as Windows does it: share modes, read-only files and
 * byte-range locks are respected, and the file keeps its identity, links, owner, mode, attributes and open handles (a new
 * file plus rename would lose them; Titania's own files use tt_write_file_atomic). The old content is not cut before the
 * new one is written: a full disk leaves the old file, and a program killed meanwhile never leaves an empty one. */
#include "titania.h"
#include "close_error.h"
#include "flock_ns.h"
#include "try_alloc.h"
#include <algorithm>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <utility>

/* data[at, len) where the handle stands; 0 or the Win32 error */
static inline DWORD tt_save_write(HANDLE h, const char *data, uint64_t len, uint64_t at)
{
    static void *s_write;
    auto write = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *))tt_cached_builtin(&s_write, "kernel32", "WriteFile");
    while (at < len) {
        DWORD n = (DWORD)std::min<uint64_t>(len - at, 1u << 30), put = 0;
        if (!write(h, data + at, n, &put, nullptr)) return tt_get_last_error();
        if (!put) return 112;   /* ERROR_DISK_FULL */
        at += put;
    }
    return 0;
}
/* from at on, all of data[0, len); 0 or the Win32 error */
static inline DWORD tt_save_tail(HANDLE h, const char *data, uint64_t len, uint64_t at)
{
    static void *s_seek;
    auto seek = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_cached_builtin(&s_seek, "kernel32", "SetFilePointerEx");
    return seek(h, (LONGLONG)at, nullptr, 0 /* FILE_BEGIN */) ? tt_save_write(h, data, len, at) : tt_get_last_error();
}
/* h holds old_len bytes, the first min(old_len, len) of them in old (null: h cannot be read): afterwards it holds data.
 * 0, or the Win32 error with the old content put back. Only what differs is written, what is new past the old end first,
 * so a full disk is met before an old byte is touched. */
static inline DWORD tt_save_over(HANDLE h, const char *old, uint64_t old_len, const char *data, uint64_t len)
{
    static void *s_eof;
    auto set_end = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_eof, "kernel32", "SetEndOfFile");
    uint64_t both = std::min(old_len, len);
    uint64_t same = old ? (uint64_t)(std::mismatch(old, old + both, data).first - old) : 0;
    if (same == len && len == old_len) same = 0;   /* nothing new: written all the same, for the write time */
    bool touched = false, cut = true;
    DWORD e = len > old_len ? tt_save_tail(h, data, len, old_len) : 0;
    if (!e && same < both) { touched = true; e = tt_save_tail(h, data, both, same); }
    if (!e && (len < old_len || same < both)) e = tt_save_tail(h, data, len, len);   /* (seeks) */
    if (!e) e = tt_handle_close_error(h);   /* before the end moves: a tail that is cut off is not kept */
    if (!e) {
        if (set_end(h)) return 0;
        e = tt_get_last_error();
        cut = false;
    }
    DWORD r = !touched ? 0 : old ? tt_save_tail(h, old, both, same) : e;
    if (len > old_len) {
        DWORD r2 = tt_save_tail(h, data, old_len, old_len);   /* (seeks) */
        if (!r2 && !set_end(h) && cut) r2 = tt_get_last_error();
        if (!r) r = r2;
    }
    if (r) fprintf(stderr, "[titania:%d] a file could not be saved (error %u), and its old content could not be put back (error %u)\n",
                   (int)getpid(), (unsigned)e, (unsigned)r);
    return e;
}
/* flock op on fd for at most ms: 0 (held or, on a file or file system without flock, not needed; *locked tells) or
 * ERROR_SHARING_VIOLATION. Any program may hold one, so there is no waiting for its end. */
static inline DWORD tt_save_flock(int fd, int op, int ms, bool *locked)
{
    struct stat st;
    *locked = false;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) return 0;
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    const int64_t end = t.tv_sec * 1000000000ll + t.tv_nsec + ms * 1000000ll;
    for (long ns = 50000;; ns = std::min(ns * 2, 1000000l)) {
        if (!tt_flock_lock_ns(fd, op | LOCK_NB)) { *locked = true; return 0; }
        if (errno != EWOULDBLOCK) return 0;
        clock_gettime(CLOCK_MONOTONIC, &t);
        if (t.tv_sec * 1000000000ll + t.tv_nsec >= end) return 32;   /* ERROR_SHARING_VIOLATION (inferred) */
        struct timespec nap = { 0, ns };
        tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        nanosleep(&nap, nullptr);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
    }
}
/* the file of h kept from other savers (tt_save_file and the .ini functions, in any process) from its read to its last
 * write. An flock: the program's own LockFile ranges have nothing to do with it. unlock before h closes */
struct tt_save_lock {
    tt::Ref file;
    bool locked = false;
    int fd() const { return file->u.file.fd; }
    DWORD lock(HANDLE h)
    {
        file = tt::handle(h, TT_OBJ_FILE);
        return !file || fd() < 0 ? ERROR_INVALID_HANDLE : tt_save_flock(fd(), LOCK_EX, 1000, &locked);
    }
    void unlock()
    {
        if (locked) tt_flock_unlock_ns(fd());
        locked = false;
        file = tt::Ref();
    }
    ~tt_save_lock() { unlock(); }
};
/* a descriptor for what writes a file anew: CreateFileW (which has the checks: share modes, kind of link, read-only) opens the
 * program's name and empties the file. name: as the program gave it (a host path turned back into a Windows name can be another
 * file's), unix_path: its tt_win_to_unix. -1 with errno as open() has it and *err as GetLastError, *err 183: OPEN_ALWAYS found the file */
extern HANDLE tt_file_create_sa(const char *n, DWORD a, DWORD s, const void *sa, DWORD d, DWORD f, bool strict_trunc, bool nofollow, const struct stat *made);   /* file.cpp */
static inline int tt_save_open(const char *name, const char *unix_path, DWORD access, DWORD disp, DWORD *err)
{
    struct stat st;
    bool fifo = !stat(unix_path, &st) && S_ISFIFO(st.st_mode);   /* its open waits for a reader */
    HANDLE h = fifo ? INVALID_HANDLE_VALUE : tt_file_create_sa(name, access, 7, nullptr, disp, 0x80 /* FILE_ATTRIBUTE_NORMAL */, true, false, nullptr);
    *err = fifo ? ERROR_ACCESS_DENIED : tt_get_last_error();
    if (h == INVALID_HANDLE_VALUE) {
        bool there = !stat(unix_path, &st);
        if (there || (errno == ENOENT && *err != ERROR_FILE_NOT_FOUND && *err != ERROR_PATH_NOT_FOUND))   /* else stat's, as open()'s */
            errno = there && S_ISDIR(st.st_mode) ? EISDIR : *err == ERROR_ACCESS_DENIED || *err == 32 /* ERROR_SHARING_VIOLATION, as the C runtime */ ? EACCES
                  : *err == 267 /* ERROR_DIRECTORY */ ? ENOTDIR : *err == 112 /* ERROR_DISK_FULL */ ? ENOSPC : EIO;
        return -1;
    }
    tt::Ref f = tt::handle(h, TT_OBJ_FILE);
    if (!f) { *err = ERROR_INVALID_HANDLE; errno = EBADF; return -1; }
    tt_handle_close_if(h, f.get());
    /* the file is cut already, so its descriptor is taken over: a second one may not be had. Not a console's: 0 to 2 are the process',
     * and may be regular files */
    if (f->u.file.fd <= 2 || fstat(f->u.file.fd, &st) || !S_ISREG(st.st_mode)) return fcntl(f->u.file.fd, F_DUPFD_CLOEXEC, 3);
    return std::exchange(f->u.file.fd, -1);
}
/* may a file at a host path be opened for writing now, as another handle's share mode and the kind of link have it? 0 or the
 * error; for savers that open it themselves. shortcut: checked, not kept, use tt_save_open where the race matters */
extern ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *dir);   /* file_path.cpp */
extern DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share);   /* share.cpp */
static inline DWORD tt_save_share_check(const char *unix_path)
{
    struct stat st;
    bool dir = false;
    if (tt_link_mark_get(unix_path, nullptr, &dir) && dir) return 267;   /* ERROR_DIRECTORY */
    return stat(unix_path, &st) ? 0 : tt_share_check(st.st_dev, st.st_ino, 2 /* FILE_WRITE_DATA */, 7);
}
/* the file at a host path becomes a new one with data (0 or the Win32 error): a killed program leaves the whole old or the
 * whole new one, which has none of the old one's links and attributes. Not over one that another handle keeps from writers */
static inline DWORD tt_save_replace(const char *unix_path, const void *data, size_t len)
{
    if (DWORD e = tt_save_share_check(unix_path)) return e;
    return tt_write_file_atomic(unix_path, data, len, 0644, true) ? 0 : tt_errno_to_win(errno);
}
/* the file of h (open for writing; readable: for reading too, not FILE_FLAG_OVERLAPPED) holds data; 0 or the Win32 error */
static inline DWORD tt_save_handle(HANDLE h, bool readable, const void *data, size_t len)
{
    static void *s_type, *s_size, *s_read;
    auto type = (DWORD (WINAPI *)(HANDLE))tt_cached_builtin(&s_type, "kernel32", "GetFileType");
    if (type(h) != 1 /* FILE_TYPE_DISK */) return tt_save_write(h, (const char *)data, len, 0);   /* NUL, CON, a pipe: no old content, no size */
    auto size = (BOOL (WINAPI *)(HANDLE, LONGLONG *))tt_cached_builtin(&s_size, "kernel32", "GetFileSizeEx");
    auto read = (BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))tt_cached_builtin(&s_read, "kernel32", "ReadFile");
    LONGLONG old_len = 0;
    tt_save_lock lk;
    DWORD e = lk.lock(h);
    if (!e && !size(h, &old_len)) e = tt_get_last_error();
    if (!e) e = tt_save_tail(h, nullptr, 0, 0);   /* (seeks) */
    std::string old;
    const uint64_t olen = old_len > 0 ? (uint64_t)old_len : 0;
    if (!e && readable) {
        const size_t keep = (size_t)std::min<uint64_t>(olen, len);
        if (keep > old.capacity()) {
            const size_t cap = old.capacity();
            const size_t alloc_chars = (cap <= old.max_size() / 2 && keep < cap * 2) ? cap * 2 : keep;
            size_t bytes = 0;
            if (keep > old.max_size() || alloc_chars > old.max_size() ||
                __builtin_add_overflow(alloc_chars, (size_t)1, &bytes) ||
                !tt::try_alloc_probe(bytes)) {
                e = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        if (!e && keep) old.resize(keep);
    }
    for (size_t got = 0; !e && got < old.size();) {
        DWORD n = 0;
        if (!read(h, &old[got], (DWORD)std::min<size_t>(old.size() - got, 1u << 30), &n, nullptr)) e = tt_get_last_error();
        else if (!n) { old.resize(got); old_len = (LONGLONG)got; }   /* cut by someone else meanwhile */
        got += n;
    }
    return e ? e : tt_save_over(h, readable ? old.data() : nullptr, old_len > 0 ? (uint64_t)old_len : 0, (const char *)data, len);
}
/* the file path (created if missing) holds data; 0 or the Win32 error. share: what others may do meanwhile; 7 denies them nothing.
 * anew: for a function that Windows gives CREATE_ALWAYS: a hidden, system or mapped file is refused, ARCHIVE is set */
extern DWORD tt_file_anew(HANDLE h, DWORD *attrs);   /* file.cpp */
static inline DWORD tt_save_file(const WCHAR *path, const void *data, size_t len, DWORD share = 7, bool anew = false)
{
    static void *s_open, *s_close;
    auto open = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&s_open, "kernel32", "CreateFileW");
    auto close = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle");
    auto open_with = [&](DWORD access) {
        return open(path, access, share, nullptr, 4 /* OPEN_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    };
    bool readable = true;
    HANDLE h = open_with(0xC0000000u /* GENERIC_READ | GENERIC_WRITE */);
    if (h == INVALID_HANDLE_VALUE) {   /* one that may only be written: by its rights, for another handle's share mode, CON */
        readable = false;
        h = open_with(0x40000000u /* GENERIC_WRITE */);
    }
    if (h == INVALID_HANDLE_VALUE) return tt_get_last_error();
    DWORD attrs = 0, e = anew ? tt_file_anew(h, &attrs) : 0;
    if (!e) e = tt_save_handle(h, readable, data, len);
    if (!e && attrs) tt_file_anew(h, &attrs);
    close(h);
    if (e) tt_set_last_error(e);   /* (183 of the open) */
    return e;
}
static inline DWORD tt_save_file(const char *utf8_path, const void *data, size_t len)
{
    tt::U16 w(utf8_path);
    return w.c_str() ? tt_save_file(w.c_str(), data, len) : ERROR_NOT_ENOUGH_MEMORY;
}
