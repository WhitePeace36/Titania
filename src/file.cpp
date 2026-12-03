/*
 * Files, directories, file mappings, standard handles.
 * Paths are translated by tt_win_to_unix (drive mapping + case-insensitive resolution).
 */
#include "titania.h"
#include "fingerprint.h"
#include "codepage.h"
#include "hid.h"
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
#define FILE_ATTRIBUTE_READONLY 0x1
#define FILE_ATTRIBUTE_HIDDEN 0x2
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define FILE_ATTRIBUTE_ARCHIVE 0x20
#define FILE_ATTRIBUTE_NORMAL 0x80
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef union { struct { DWORD LowPart; LONG HighPart; }; LONGLONG QuadPart; } LARGE_INTEGER_;

static HANDLE std_handles[3];

void tt_file_object_destroy(tt_object *o)
{
    if (o->type == TT_OBJ_FILE) {
        extern void tt_pipe_release(tt_object *o);
        if (o->u.file.watch) tt_dirwatch_destroy(o);
        if (o->u.file.hid) tt_hid_release(o);   /* stops the reader before the fd closes */   /* completes a pending ReadDirectoryChangesW */
        if (o->u.file.xusb) tt_xusb_release(o);   /* unlists the handle, ends its waits */
        if (o->u.file.comm) { extern void tt_comm_release(tt_object *o); tt_comm_release(o); }   /* stops the engine before the fd closes */
        if (o->u.file.pipe) tt_pipe_release(o);
        if (o->u.file.sock) tt_sock_destroy(o);   /* closes the fd */
        extern void tt_share_close(tt_object *o);
        if (!o->u.file.pipe && !o->u.file.sock && !o->u.file.hid && !o->u.file.comm) tt_share_close(o);   /* delete on close; needs the fd */
        if (o->u.file.fd > 2) close(o->u.file.fd);   /* releases its byte-range locks too */
        extern void tt_flocks_release(tt_object *);
        if (o->u.file.locks) tt_flocks_release(o);
        free(o->u.file.path);
    } else if (o->type == TT_OBJ_FIND) {
        if (o->u.find.dir) closedir(((DIR*)o->u.find.dir));
        free(o->u.find.dirpath); free(o->u.find.pattern);
    } else if (o->type == TT_OBJ_MAPPING) {
        extern void tt_named_section_release(int fd, const char *name);
        if (o->u.mapping.fd >= 0 && o->name && !o->name_released) tt_named_section_release(o->u.mapping.fd, o->name);   /* named sections only carry a name */
        if (o->u.mapping.fd >= 0) close(o->u.mapping.fd);
    }
}

static tt_object *file_obj(int fd, const char *path)
{
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    o->u.file.fd = fd;
    o->u.file.path = path ? strdup(path) : NULL;
    return o;
}

HANDLE tt_std_handle(int fd)
{
    if (!std_handles[fd]) std_handles[fd] = tt_handle_alloc(file_obj(fd, NULL));
    return std_handles[fd];
}

static WINAPI HANDLE tt_GetStdHandle(DWORD n)
{
    switch (n) {
    case (DWORD)-10: return tt_std_handle(0);
    case (DWORD)-11: return tt_std_handle(1);
    case (DWORD)-12: return tt_std_handle(2);
    }
    return INVALID_HANDLE_VALUE;
}
static WINAPI BOOL tt_SetStdHandle(DWORD n, HANDLE h)
{
    int i = n == (DWORD)-10 ? 0 : n == (DWORD)-11 ? 1 : n == (DWORD)-12 ? 2 : -1;
    if (i < 0) return FALSE;
    std_handles[i] = h;
    return TRUE;
}

/* the error for a path that could not be used: a missing (or non-directory) parent is
 * ERROR_PATH_NOT_FOUND, a missing last element ERROR_FILE_NOT_FOUND, as Windows tells them apart */
DWORD tt_path_error(const char *unix_path, int e)
{
    if ((e != ENOENT && e != ENOTDIR) || !unix_path) return tt_errno_to_win(e);
    std::string parent(unix_path);
    size_t sl = parent.rfind('/');
    if (sl == std::string::npos) return ERROR_FILE_NOT_FOUND;
    parent.resize(sl ? sl : 1);
    struct stat st;
    return !stat(parent.c_str(), &st) && S_ISDIR(st.st_mode) ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
}

/* ------------------------------------------------------------------ CreateFile */

static HANDLE create_file(const char *wpath, DWORD acc, DWORD share, DWORD disp, DWORD flags)
{
    /* a DOS device name ("NUL", "C:\\dir\\nul", "CON", "COM1:", "CONIN$"; Windows 11 rules, rtl_path.cpp), the same
     * name GetFullPathName gives. (Bug: only bare "NUL" was known, so CreateFile("C:\\dir\\nul"), "CON" or "nul:"
     * made host files while GetFullPathName named the device.) */
    char dev[16] = "\\\\.\\";
    if (int kind = tt_path_device(wpath, dev + 4)) {
        const char *d = dev + 4;
        if (kind == TT_PATH_DEVICE_NODIR) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        if (!strcasecmp(d, "CONOUT$") || (!strcasecmp(d, "CON") && (acc & (GENERIC_WRITE | 2 /* FILE_WRITE_DATA */ | FILE_APPEND_DATA)) && !(acc & (GENERIC_READ | 1 /* FILE_READ_DATA */))))
            return tt_std_handle(1);
        if (!strcasecmp(d, "CONIN$") || !strcasecmp(d, "CON")) return tt_std_handle(0);
        if (!strcasecmp(d, "NUL")) wpath = "\\\\.\\NUL";
        else if (strncasecmp(d, "COM", 3)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }   /* AUX, PRN, LPTn: no such port */
        else wpath = dev;   /* "\\\\.\\COMn" (comm.cpp) */
    }
    if (!strcasecmp(wpath, "\\\\.\\NUL")) {
        int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
        return tt_handle_alloc(file_obj(fd, NULL));
    }
    if ((!strncmp(wpath, "\\\\.\\", 4) || !strncmp(wpath, "\\\\?\\", 4)) && !strncasecmp(wpath + 4, "pipe\\", 5)) {
        extern HANDLE tt_pipe_open_client(const char *name, DWORD access, DWORD flags);
        return tt_pipe_open_client(wpath + 9, acc, flags);
    }
    /* "\\?\...#{ec87f1e3-...}" (xusb.cpp) first: the XUSB side of a HID pad is "\\?\hid#...&ig_00#...#{ec87f1e3-...}" */
    if (HANDLE xusb = tt_xusb_open(wpath, acc, flags)) return xusb;
    if (HANDLE hid = tt_hid_open(wpath, acc, flags)) return hid;   /* "\\?\hid#..." (hid.cpp) */
    { extern HANDLE tt_comm_open(const char *, DWORD, DWORD); if (HANDLE com = tt_comm_open(wpath, acc, flags)) return com; }   /* "COMn" (comm.cpp) */
    if (HANDLE dk = tt_disk_open(wpath, acc)) return dk;   /* \\.\PhysicalDriveN, \\.\C: (diskdev.cpp) */
    if (!strncmp(wpath, "\\\\.\\", 4)) {   /* devices (PhysicalDrive, ...) */
        TT_TRACE("CreateFile on device %s not supported\n", wpath);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    /* the rights the open is granted: generic rights mapped, DELETE_ON_CLOSE asks for DELETE */
    DWORD rights = tt_file_access(acc) & ~0x100000u;
    if (acc & 0x02000000 /* MAXIMUM_ALLOWED */) rights |= 0x1F01FF;
    if (flags & FILE_FLAG_DELETE_ON_CLOSE) rights |= 0x10000 /* DELETE */;
    char *up = tt_win_to_unix(wpath);
    int of = O_CLOEXEC;
    bool rd = acc & (GENERIC_READ | GENERIC_ALL | 1), wr = acc & (GENERIC_WRITE | GENERIC_ALL | 2 | FILE_APPEND_DATA);
    of |= (rd && wr) ? O_RDWR : wr ? O_WRONLY : O_RDONLY;
    struct stat st;
    bool existed = stat(up, &st) == 0;
    /* a trailing backslash names a directory: an existing one opens only as a directory
     * (ERROR_PATH_NOT_FOUND without FILE_FLAG_BACKUP_SEMANTICS), a file is no directory */
    size_t wl = strlen(wpath);
    bool trailing = wl && (wpath[wl - 1] == '\\' || wpath[wl - 1] == '/');
    if (trailing && existed && (!S_ISDIR(st.st_mode) || !(flags & FILE_FLAG_BACKUP_SEMANTICS))) {
        free(up); tt_set_last_error(S_ISDIR(st.st_mode) ? ERROR_PATH_NOT_FOUND : 123 /* ERROR_INVALID_NAME */); return INVALID_HANDLE_VALUE;
    }
    extern DWORD tt_share_open(tt_object *o, DWORD access, DWORD share, bool delete_on_close);
    if (existed && S_ISDIR(st.st_mode)) {
        /* without FILE_FLAG_BACKUP_SEMANTICS CreateFile opens non-directories only (STATUS_FILE_IS_A_DIRECTORY) */
        if (!(flags & FILE_FLAG_BACKUP_SEMANTICS)) { free(up); tt_set_last_error(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
        if (disp == CREATE_NEW) { free(up); tt_set_last_error(ERROR_FILE_EXISTS); return INVALID_HANDLE_VALUE; }
        int fd = open(up, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) { tt_set_last_error(tt_errno_to_win(errno)); free(up); return INVALID_HANDLE_VALUE; }
        tt_object *o = file_obj(fd, up); o->u.file.is_dir = true; free(up);
        o->u.file.access = rights;
        if (DWORD e = tt_share_open(o, rights, share, flags & FILE_FLAG_DELETE_ON_CLOSE)) { tt_object_release(o); tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
        o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
        tt_set_last_error(disp == OPEN_ALWAYS || disp == CREATE_ALWAYS ? ERROR_ALREADY_EXISTS : 0);
        return tt_handle_alloc(o);
    }
    if (trailing && disp != OPEN_EXISTING && disp != TRUNCATE_EXISTING) { free(up); tt_set_last_error(123 /* ERROR_INVALID_NAME */); return INVALID_HANDLE_VALUE; }
    /* the file is truncated only after the share check passed (CREATE_ALWAYS on a file another
     * handle denies writing to must leave it as it is) */
    bool truncate = false;
    switch (disp) {
    case CREATE_NEW: of |= O_CREAT | O_EXCL; break;
    case CREATE_ALWAYS: of |= O_CREAT; truncate = true; break;
    case OPEN_EXISTING: break;
    case OPEN_ALWAYS: of |= O_CREAT; break;
    case TRUNCATE_EXISTING: truncate = true; break;
    default: free(up); tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
    }
    if (truncate && (of & O_ACCMODE) == O_RDONLY) of = (of & ~O_ACCMODE) | O_RDWR;
    /* DELETE_ON_CLOSE on a read-only file: STATUS_CANNOT_DELETE */
    if ((flags & FILE_FLAG_DELETE_ON_CLOSE) && existed && !(st.st_mode & S_IWUSR)) { free(up); tt_set_last_error(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
    int fd = open(up, of, 0644);
    if (fd < 0 && errno == EACCES && !rd && !wr && !truncate && !(of & O_CREAT)) fd = open(up, (of & ~O_ACCMODE) | O_PATH, 0644);   /* attributes-only access to an unreadable file */
    if (fd < 0) {
        DWORD e = errno == EEXIST ? ERROR_FILE_EXISTS : tt_path_error(up, errno);
        TT_TRACE("CreateFile(%s -> %s) failed: %u\n", wpath, up, e);
        free(up);
        tt_set_last_error(e);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = file_obj(fd, up);
    o->u.file.access = rights;
    if (DWORD e = tt_share_open(o, rights, share, flags & FILE_FLAG_DELETE_ON_CLOSE)) {
        TT_TRACE("CreateFile(%s): share conflict %u\n", wpath, e);
        tt_object_release(o); free(up); tt_set_last_error(e); return INVALID_HANDLE_VALUE;
    }
    struct stat now;   /* a file this call created is empty already: no change event for it */
    if (truncate && !fstat(fd, &now) && now.st_size && ftruncate(fd, 0)) { DWORD e = tt_errno_to_win(errno); tt_object_release(o); free(up); tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
    if (wr || truncate) tt_shortcuts_changed_unix(up);
    o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    struct stat rs;   /* the sector rules apply to regular files (unbuffered_misaligned) */
    o->u.file.unbuffered = (flags & 0x20000000 /* FILE_FLAG_NO_BUFFERING */) && !fstat(fd, &rs) && S_ISREG(rs.st_mode);
    o->u.file.append = (acc & FILE_APPEND_DATA) && !(acc & (GENERIC_WRITE | 2));
    free(up);
    tt_set_last_error(existed && (disp == CREATE_ALWAYS || disp == OPEN_ALWAYS) ? ERROR_ALREADY_EXISTS : 0);
    return tt_handle_alloc(o);
}

/* CreateFile with SECURITY_ATTRIBUTES: the inherit flag, and a new file keeps the descriptor (an
 * existing one ignores it, as on Windows); an invalid descriptor fails before anything is made */
static HANDLE create_file_sa(const char *n, DWORD a, DWORD s, const void *sa, DWORD d, DWORD f)
{
    if (sa && *(void *const *)((const BYTE *)sa + sizeof(void *))) {
        if (DWORD e = tt_sa_check(sa)) { tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
    }
    HANDLE h = create_file(n, a, s, d, f);
    if (h == INVALID_HANDLE_VALUE || !sa) return h;
    DWORD e = tt_get_last_error();
    if (tt_sa_inherit(sa)) tt_handle_set_flags(h, 1, 1);
    if (d == CREATE_NEW || ((d == CREATE_ALWAYS || d == OPEN_ALWAYS) && e != ERROR_ALREADY_EXISTS)) tt_file_created(h, sa);
    tt_set_last_error(e);
    return h;
}
static WINAPI HANDLE tt_CreateFileA(LPCSTR n, DWORD a, DWORD s, void *sa, DWORD d, DWORD f, HANDLE t) { (void)t; return create_file_sa(tt::AU(n, tt_file_cp()), a, s, sa, d, f); }
static WINAPI HANDLE tt_CreateFileW(LPCWSTR n, DWORD a, DWORD s, void *sa, DWORD d, DWORD f, HANDLE t) { (void)t; char *p = tt_w2u(n, -1); HANDLE h = create_file_sa(p, a, s, sa, d, f); free(p); return h; }
typedef struct { DWORD dwSize, dwFileAttributes, dwFileFlags, dwSecurityQosFlags; void *lpSecurityAttributes; HANDLE hTemplateFile; } CREATEFILE2_EXTENDED_PARAMETERS;
static WINAPI HANDLE tt_CreateFile2(LPCWSTR n, DWORD a, DWORD s, DWORD d, CREATEFILE2_EXTENDED_PARAMETERS *ep)
{ char *p = tt_w2u(n, -1); HANDLE h = create_file_sa(p, a, s, ep ? ep->lpSecurityAttributes : NULL, d, ep ? ep->dwFileFlags : 0); free(p); return h; }

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED;

/* file object for a handle; sets ERROR_INVALID_HANDLE when there is none */
static tt::Ref file_handle(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o) tt_set_last_error(ERROR_INVALID_HANDLE);
    return o;
}

/* Overlapped I/O (iocp.cpp has the details): seekable files transfer at once at the requested
 * offset and still complete through the OVERLAPPED (event, completion port); pipes, sockets and
 * devices of handles opened with FILE_FLAG_OVERLAPPED go through tt_async_io and may pend. Without
 * FILE_FLAG_OVERLAPPED an OVERLAPPED only carries the offset and event: the call is synchronous. */
/* uring.cpp: seekable files of overlapped handles; -2 when io_uring is unavailable */
typedef void (WINAPI *io_completion_t)(DWORD, DWORD, void *);
extern int tt_async_io(HANDLE h, tt_object *o, void *ov, void *buf, DWORD n, bool write, DWORD *done, io_completion_t apc = nullptr);
extern int tt_uring_file_io(HANDLE h, tt_object *o, void *ov, void *buf, DWORD n, bool write, DWORD *done, io_completion_t apc);
static bool seekable(int fd) { return lseek(fd, 0, SEEK_CUR) >= 0; }
/* The terminal speaks UTF-8, a console program its console code pages (the OEM code page unless it
 * calls SetConsole(Output)CP): bytes written to a terminal std handle are converted from the output
 * code page, bytes read from the terminal to the input one, as conhost shows and delivers them.
 * WriteConsoleW writes UTF-8 itself (tt_console_raw). Redirected handles are left alone. */
__thread bool tt_console_raw;
static bool console_conv(int fd, bool output)
{
    if (fd < 0 || fd > 2 || (output ? fd == 0 : fd != 0) || tt_console_raw) return false;
    if (tt_console_cp(output) == 65001) return false;
    static int tty[3] = { -1, -1, -1 };   /* the std descriptors' terminals do not change (as tt_console_written) */
    if (tty[fd] < 0) tty[fd] = isatty(fd) ? 1 : 0;
    return tty[fd] == 1;
}
/* Writes keep a DBCS lead byte that ends one WriteFile for the next one, per handle, as conhost does, and
 * convert with the length (bugs: an embedded NUL cut the rest of the buffer off while n was reported
 * written; a lead byte and its trail byte in two writes became two default characters) */
static pthread_mutex_t console_wlock = PTHREAD_MUTEX_INITIALIZER, console_rlock = PTHREAD_MUTEX_INITIALIZER;
static unsigned char console_lead[3];
static ssize_t console_write(int fd, const void *buf, DWORD n)
{
    tt::ScopedLock l(console_wlock);   /* the pending byte, and the order of the writes */
    unsigned cp = tt_console_cp(true);
    const cp_table *t = tt_cp_find(cp);
    std::string in;
    if (console_lead[fd]) { in += (char)console_lead[fd]; console_lead[fd] = 0; }
    in.append((const char *)buf, n);
    if (t && t->maxchar == 2) {   /* a lead byte at the very end waits */
        size_t i = 0;
        while (i < in.size()) {
            if (!tt_cp_lead(t, (unsigned char)in[i])) { i++; continue; }
            if (i + 1 == in.size()) { console_lead[fd] = (unsigned char)in[i]; in.pop_back(); break; }
            i += 2;
        }
    }
    std::string u;
    if (!in.empty()) {
        int wn = tt_mb_to_utf16(cp, in.data(), (int)in.size(), nullptr, 0);
        std::vector<WCHAR> w((size_t)(wn > 0 ? wn : 0) + 1);
        if (wn > 0) tt_mb_to_utf16(cp, in.data(), (int)in.size(), w.data(), wn);
        int un = wn > 0 ? tt_utf16_to_utf8(w.data(), wn, nullptr, 0) : 0;
        if (un > 0) { u.resize((size_t)un); tt_utf16_to_utf8(w.data(), wn, &u[0], un); }
    }
    for (size_t off = 0; off < u.size();) {
        ssize_t r = write(fd, u.data() + off, u.size() - off);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        off += (size_t)r;
    }
    return (ssize_t)n;
}
/* Reads: the start of a UTF-8 sequence a read cut off waits, and converted input beyond n is kept for the
 * next read (bugs: unsynchronised state; the rest of a long line was dropped) */
static char console_pending[8];
static size_t console_npending;
static std::string console_out;
static ssize_t console_read(int fd, void *buf, DWORD n)
{
    if (!n) return 0;
    tt::ScopedLock l(console_rlock);
    if (!console_out.empty()) {
        size_t k = std::min<size_t>(n, console_out.size());
        memcpy(buf, console_out.data(), k); console_out.erase(0, k);
        return (ssize_t)k;
    }
    std::vector<char> raw((size_t)n + sizeof console_pending);
    size_t got = console_npending, end = 0;
    memcpy(raw.data(), console_pending, got);
    console_npending = 0;
    tt::SyncIo sio;   /* a terminal read: CancelSynchronousIo ends it */
    uint8_t tty = tt::SyncIo::NO_NOWAIT;   /* (a terminal refuses RWF_NOWAIT) */
    for (;;) {
        ssize_t r = sio.read(fd, raw.data() + got, n, &tty);
        if (r < 0) { int e = errno; memcpy(console_pending, raw.data(), std::min(got, sizeof console_pending)); console_npending = std::min(got, sizeof console_pending); errno = e; return -1; }
        got += (size_t)r;
        end = got;   /* an incomplete last sequence waits for the next read */
        for (size_t k = 1; k <= 3 && k <= got; k++) {
            unsigned char c = (unsigned char)raw[got - k];
            if ((c & 0xC0) == 0x80) continue;
            int len = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1;
            if ((size_t)len > k) end = got - k;
            break;
        }
        if (end || !r) break;   /* something complete, or the end of the input */
        if (got + n > raw.size()) raw.resize(got + n);
    }
    memcpy(console_pending, raw.data() + end, std::min(got - end, sizeof console_pending)); console_npending = std::min(got - end, sizeof console_pending);
    if (!end) return 0;
    unsigned cp = tt_console_cp(false);
    int wn = tt_utf8_to_utf16(raw.data(), (int)end, nullptr, 0);
    std::vector<WCHAR> w((size_t)(wn > 0 ? wn : 0) + 1);
    if (wn > 0) tt_utf8_to_utf16(raw.data(), (int)end, w.data(), wn);
    int k = wn > 0 ? tt_utf16_to_mb(cp, w.data(), wn, nullptr, 0) : 0;
    if (k <= 0) return 0;
    std::string o((size_t)k, '\0');
    tt_utf16_to_mb(cp, w.data(), wn, &o[0], k);
    size_t give = std::min<size_t>(n, o.size());
    memcpy(buf, o.data(), give);
    console_out.assign(o, give, std::string::npos);
    return (ssize_t)give;
}
/* Byte-range locks are mandatory for transfers (rules at the lock code below). Testing costs two loads while no
 * process holds a lock: the number of files this process has locks on, and the session's total from the shared
 * hint page (flocks_any reads 1 until the page is mapped, so the first transfer maps it). */
#ifndef ERROR_LOCK_VIOLATION
#define ERROR_LOCK_VIOLATION 33
#endif
static int flocks_locked_files;
static const uint32_t flocks_one = 1, flocks_zero = 0;
static const volatile uint32_t *flocks_any = &flocks_one;
static bool io_lock_conflict(tt_object *o, int fd, const OVERLAPPED *ov, bool seek, DWORD n, bool write, ULONG key);
static inline bool io_locked(tt_object *o, int fd, const OVERLAPPED *ov, bool seek, DWORD n, bool write, ULONG key)
{
    if (__builtin_expect(!n || !(__atomic_load_n(&flocks_locked_files, __ATOMIC_RELAXED) | *__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE)), 1)) return false;
    return io_lock_conflict(o, fd, ov, seek, n, write, key);
}
/* FILE_FLAG_NO_BUFFERING: transfers on a regular file start at and cover whole sectors (512 bytes, the logical sector
 * size Titania reports) or fail with ERROR_INVALID_PARAMETER, as on Windows; the position is the OVERLAPPED's offset,
 * else the file pointer. (The buffer's own alignment, which Windows checks against the device, is not checked.)
 * u.file.unbuffered is set for regular files only. */
static __attribute__((noinline)) bool unbuffered_misaligned(int fd, const OVERLAPPED *ov, DWORD n)
{
    uint64_t at = ov ? ((uint64_t)ov->OffsetHigh << 32 | ov->Offset) : (uint64_t)lseek(fd, 0, SEEK_CUR);
    return (at | n) & 511;
}
/* A synchronous handle's transfer that can wait (a pipe, FIFO, terminal or device: CreatePipe's ends, a FIFO or /dev
 * path opened with CreateFile) waits in tt::SyncIo, so CancelSynchronousIo ends it with ERROR_OPERATION_ABORTED. Known
 * per object after one fstat. Regular files never wait (and RWF_NOWAIT would cut their reads short). */
static bool sync_waits(tt_object *o, int fd)
{
    if (o->u.file.overlapped) return false;   /* (an overlapped handle's wait is not synchronous I/O) */
    uint8_t w = __atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED);
    if (__builtin_expect(!w, 0)) {
        struct stat st;
        w = !fstat(fd, &st) && (S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode) || S_ISSOCK(st.st_mode)) ? 1 : 2;
        __atomic_store_n(&o->u.file.waits, w, __ATOMIC_RELAXED);
    }
    return (w & 3) == 1;
}
/* key: NtReadFile's Key (0 for ReadFile): the transfer may enter exclusive locks its handle took with that key */
static BOOL file_read(HANDLE h, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov, ULONG key)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (o && o->u.file.hid) return tt_hid_read(o.get(), buf, n, nread, ov);
    if (o && o->u.file.disk) { if (nread) *nread = 0; tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }   /* no data access (diskdev.cpp) */
    extern BOOL tt_comm_read(tt_object *o, void *buf, DWORD n, DWORD *done, void *ov);
    if (o && o->u.file.comm) return tt_comm_read(o.get(), buf, n, nread, ov);   /* serial ports: COMMTIMEOUTS (comm.cpp) */
    extern BOOL tt_pipe_io(HANDLE h, tt_object *o, void *buf, DWORD n, DWORD *done, void *ov, bool write);
    if (o && o->u.file.pipe) return tt_pipe_io(h, o.get(), buf, n, nread, ov, false);   /* named pipe ends (pipe.cpp) */
    if (fd < 0) return FALSE;
    if (ov) tt_overlapped_start(ov);
    if (o->u.file.sock) return tt_sock_file_io(o.get(), buf, n, nread, ov, false) == 1;
    bool seek = ov && seekable(fd);
    if (o->u.file.unbuffered && unbuffered_misaligned(fd, ov, n)) { if (nread) *nread = 0; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (io_locked(o.get(), fd, ov, seek, n, false, key)) { if (nread) *nread = 0; tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE; }
    if (ov && !seek && o->u.file.overlapped) return tt_async_io(h, o.get(), ov, buf, n, false, nread) == 1;
    if (ov && seek && o->u.file.overlapped) { int u = tt_uring_file_io(h, o.get(), ov, buf, n, false, nread, NULL); if (u != -2) return u == 1; }
    ssize_t r;
    off_t at = seek ? ((off_t)ov->OffsetHigh << 32) | ov->Offset : 0;
    if (seek) do r = pread(fd, buf, n, at); while (r < 0 && errno == EINTR);
    else if (!ov && console_conv(fd, false)) r = console_read(fd, buf, n);
    else if (sync_waits(o.get(), fd)) { tt::SyncIo sio; r = sio.read(fd, buf, n, &o->u.file.waits); }
    else do r = read(fd, buf, n); while (r < 0 && errno == EINTR);
    if (r < 0) { DWORD e = errno == EBADF ? ERROR_ACCESS_DENIED /* no read access (bug: ERROR_INVALID_HANDLE) */ : tt_errno_to_win(errno); tt_set_last_error(e); if (nread) *nread = 0; return FALSE; }
    if (seek && !o->u.file.overlapped) lseek(fd, at + r, SEEK_SET);   /* a synchronous handle: the file pointer follows the transfer */
    if (nread) *nread = (DWORD)r;
    bool eof = r == 0 && n;
    if (!seek && eof && !isatty(fd)) {   /* a pipe whose writer closed */
        if (ov) tt_overlapped_complete(o.get(), ov, 0xC000014B /* STATUS_PIPE_BROKEN */, 0, false);
        struct stat st; if (!fstat(fd, &st) && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))) { tt_set_last_error(109 /* ERROR_BROKEN_PIPE */); return FALSE; }
        return TRUE;
    }
    /* an unbuffered overlapped read without io_uring: done, but reported pending with its packet, as there */
    bool pend = ov && seek && o->u.file.overlapped && o->u.file.unbuffered;
    if (ov) tt_overlapped_complete(o.get(), ov, eof ? 0xC0000011 /* STATUS_END_OF_FILE */ : 0, (DWORD)r, !eof && !pend);
    if (pend && !eof) { if (nread) *nread = 0; tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    if (ov && eof) { tt_set_last_error(o->u.file.overlapped ? 997 /* ERROR_IO_PENDING: completes with EOF (Windows 8+) */ : 38 /* ERROR_HANDLE_EOF */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ReadFile(HANDLE h, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov) { return file_read(h, buf, n, nread, ov, 0); }
/* TITANIA_IO_URING=wfail + TITANIA_TEST_HOOKS=1 (as uring.cpp's): a regular file's write stops halfway, its rest fails
 * with ENOSPC */
static bool sync_wfail_hook(void)
{
    static int h = -1;
    if (h < 0) { const char *e = getenv("TITANIA_IO_URING"), *k = getenv("TITANIA_TEST_HOOKS"); h = e && !strcmp(e, "wfail") && k && !strcmp(k, "1"); }
    return h;
}
static bool regular_fd(int fd) { struct stat st; return !fstat(fd, &st) && S_ISREG(st.st_mode); }
/* A regular file's write that came back short (a full disk): the rest, or the write fails as the ring path's does
 * (uring.cpp; NTFS reserves the space first, so Windows fails it with ERROR_DISK_FULL; bug: it succeeded with the
 * short count, which a program takes for the whole write). What went in stays. at < 0: at the file pointer. */
static ssize_t write_rest(int fd, const void *buf, DWORD n, ssize_t r, off_t at)
{
    if (r <= 0 || (DWORD)r >= n || !regular_fd(fd)) return r;
    while ((DWORD)r < n) {
        ssize_t k;
        if (sync_wfail_hook()) { k = -1; errno = ENOSPC; }
        else do k = at >= 0 ? pwrite(fd, (const char *)buf + r, n - (DWORD)r, at + r) : write(fd, (const char *)buf + r, n - (DWORD)r);
             while (k < 0 && errno == EINTR);
        if (k <= 0) { if (k == 0 || errno == EAGAIN) errno = ENOSPC; return -1; }
        r += k;
    }
    return r;
}
static BOOL file_write(HANDLE h, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov, ULONG key)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (!o) {   /* an off-screen console screen buffer (console_output.cpp) */
        extern bool tt_console_buffer_write(HANDLE h, const void *buf, DWORD n, DWORD *written, BOOL *ok);
        BOOL ok; if (tt_console_buffer_write(h, buf, n, written, &ok)) return ok;
        return FALSE;
    }
    if (o->u.file.hid) return tt_hid_write(o.get(), buf, n, written, ov);
    if (o->u.file.disk) { if (written) *written = 0; tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    extern BOOL tt_comm_write(tt_object *o, const void *buf, DWORD n, DWORD *done, void *ov);
    if (o->u.file.comm) return tt_comm_write(o.get(), buf, n, written, ov);
    extern BOOL tt_pipe_io(HANDLE h, tt_object *o, void *buf, DWORD n, DWORD *done, void *ov, bool write);
    if (o->u.file.pipe) return tt_pipe_io(h, o.get(), (void *)buf, n, written, ov, true);   /* named pipe ends (pipe.cpp) */
    if (fd < 0) return FALSE;
    if (ov) tt_overlapped_start(ov);
    if (o->u.file.sock) return tt_sock_file_io(o.get(), (void *)buf, n, written, ov, true) == 1;
    if (fd > 2 && !o->u.file.pipe) {   /* a duplicate made without write rights */
        DWORD a = tt_handle_access(h);
        if (a && !(a & 6 /* FILE_WRITE_DATA | FILE_APPEND_DATA */)) { TT_TRACE("WriteFile(%p): handle without write access (%#x)\n", h, a); if (written) *written = 0; tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    bool seek = ov && fd > 2 && seekable(fd);
    if (o->u.file.unbuffered && unbuffered_misaligned(fd, ov, n)) { if (written) *written = 0; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (io_locked(o.get(), fd, ov, seek, n, true, key)) { if (written) *written = 0; tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE; }
    if (ov && !seek && o->u.file.overlapped) return tt_async_io(h, o.get(), ov, (void *)buf, n, true, written) == 1;
    if (ov && seek && o->u.file.overlapped && !o->u.file.append) { int u = tt_uring_file_io(h, o.get(), ov, (void *)buf, n, true, written, NULL); if (u != -2) return u == 1; }
    ssize_t r;
    DWORD first = n > 1 && fd > 2 && sync_wfail_hook() && regular_fd(fd) ? n / 2 : n;
    if (seek && !o->u.file.append) {
        off_t at = ((off_t)ov->OffsetHigh << 32) | ov->Offset;
        do r = pwrite(fd, buf, first, at); while (r < 0 && errno == EINTR);
        r = write_rest(fd, buf, n, r, at);
        if (r >= 0 && !o->u.file.overlapped) lseek(fd, at + r, SEEK_SET);   /* a synchronous handle: the file pointer follows the transfer */
    }
    else if (!ov && console_conv(fd, true)) r = console_write(fd, buf, n);
    else if (!o->u.file.append && fd > 2 && sync_waits(o.get(), fd)) { tt::SyncIo sio; r = sio.write(fd, buf, n, &o->u.file.waits); }   /* (never a regular file: first == n) */
    else {
        if (o->u.file.append) lseek(fd, 0, SEEK_END);
        do r = write(fd, buf, first); while (r < 0 && errno == EINTR);
        r = write_rest(fd, buf, n, r, -1);
    }
    if (r < 0) { DWORD e = errno == EPIPE ? 232 /* ERROR_NO_DATA */ : errno == EBADF ? ERROR_ACCESS_DENIED /* no write access */ : tt_errno_to_win(errno); TT_TRACE("WriteFile(%p, %u) failed: %s\n", h, n, strerror(errno)); tt_set_last_error(e); if (written) *written = 0; return FALSE; }
    if (written) *written = (DWORD)r;
    if (fd >= 1 && fd <= 2) { extern void tt_console_written(int, const void *, size_t); tt_console_written(fd, buf, (size_t)r); }   /* the screen buffer model */
    bool pend = ov && seek && o->u.file.overlapped && o->u.file.unbuffered;   /* as in file_read */
    if (ov) tt_overlapped_complete(o.get(), ov, 0, (DWORD)r, !pend);
    if (pend) { if (written) *written = 0; tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov) { return file_write(h, buf, n, written, ov, 0); }
/* ReadFileEx/WriteFileEx: the completion routine runs as an APC in the calling thread's next
 * alertable wait (it used to be called before ReadFileEx returned); hEvent is the program's.
 * Files: io_uring when available (uring.cpp), else a positioned transfer now and the APC. A
 * failure at once (a bad handle, a bad parameter) returns FALSE and queues nothing; past the end of
 * the file the routine gets ERROR_HANDLE_EOF. */
struct ex_apc { io_completion_t fn; DWORD err, bytes; void *ov; };
static WINAPI void ex_apc_thunk(ULONG_PTR p) { ex_apc *a = (ex_apc *)p; ex_apc c = *a; free(a); c.fn(c.err, c.bytes, c.ov); }
static void queue_ex_apc(io_completion_t fn, DWORD err, DWORD bytes, void *ov)
{
    ex_apc *a = (ex_apc *)malloc(sizeof *a); a->fn = fn; a->err = err; a->bytes = bytes; a->ov = ov;
    tt_queue_apc(tt_current(), ex_apc_thunk, (ULONG_PTR)a);
}
static BOOL file_io_ex(HANDLE h, void *b, DWORD n, OVERLAPPED *ov, io_completion_t cb, bool write)
{
    if (!ov || !cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::Ref o = file_handle(h);
    if (!o) return FALSE;
    int fd = o->u.file.fd;
    bool file = fd > 2 && !o->u.file.sock && !o->u.file.hid && !o->u.file.comm && !o->u.file.pipe && !o->u.file.append && seekable(fd);
    DWORD last = tt_get_last_error();
    if (!file && !o->u.file.sock && !o->u.file.hid && !o->u.file.comm && fd >= 0) {
        if (o->u.file.overlapped && fd > 2) {   /* pipes, devices: pend without a thread, the routine as an APC */
            int u = tt_async_io(h, o.get(), ov, b, n, write, NULL, cb);
            if (u == 0) return FALSE;
            tt_set_last_error(last);
            return TRUE;
        }
        DWORD r = 0;   /* a synchronous handle: the transfer now, the routine as an APC */
        BOOL ok = write ? tt_WriteFile(h, b, n, &r, NULL) : tt_ReadFile(h, b, n, &r, NULL);
        if (!ok) return FALSE;
        ov->Internal = 0; ov->InternalHigh = r;
        queue_ex_apc(cb, 0, r, ov);
        return TRUE;
    }
    if (!file) {   /* sockets and HID devices: as before */
        DWORD r = 0;
        BOOL ok = write ? tt_WriteFile(h, b, n, &r, ov) : tt_ReadFile(h, b, n, &r, ov);
        cb(ok ? 0 : tt_get_last_error(), r, ov);
        return ok;
    }
    /* sector-aligned as for ReadFile (bug: unchecked, a misaligned ReadFileEx succeeded) */
    if (o->u.file.unbuffered && unbuffered_misaligned(fd, ov, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (io_locked(o.get(), fd, ov, true, n, write, 0)) { tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE; }   /* no routine */
    if (o->u.file.overlapped) {
        int u = tt_uring_file_io(h, o.get(), ov, b, n, write, NULL, (io_completion_t)cb);
        if (u == 1 || u == -1) { tt_set_last_error(last); return TRUE; }
        if (u == 0) return FALSE;
    }
    off_t off = (off_t)((uint64_t)ov->OffsetHigh << 32 | ov->Offset);
    ssize_t r;
    do r = write ? pwrite(fd, b, n, off) : pread(fd, b, n, off); while (r < 0 && errno == EINTR);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    if (!r && n && !write) { ov->Internal = 0xC0000011; ov->InternalHigh = 0; queue_ex_apc(cb, 38 /* ERROR_HANDLE_EOF */, 0, ov); return TRUE; }   /* past the end: the routine reports it */
    ov->Internal = 0; ov->InternalHigh = (ULONG_PTR)r;
    queue_ex_apc(cb, 0, (DWORD)r, ov);
    return TRUE;
}
static WINAPI BOOL tt_ReadFileEx(HANDLE h, void *b, DWORD n, OVERLAPPED *ov, void (WINAPI *cb)(DWORD, DWORD, OVERLAPPED *))
{ return file_io_ex(h, b, n, ov, (io_completion_t)cb, false); }
static WINAPI BOOL tt_WriteFileEx(HANDLE h, const void *b, DWORD n, OVERLAPPED *ov, void (WINAPI *cb)(DWORD, DWORD, OVERLAPPED *))
{ return file_io_ex(h, (void *)b, n, ov, (io_completion_t)cb, true); }
/* NtReadFile/NtWriteFile: Rust's std does all handle I/O through them (stdout, stderr, files,
 * pipes). Synchronous, like ReadFile/WriteFile here; a ByteOffset other than "current position"
 * (-2) or "end of file" (-1) is a positioned transfer. */
struct IO_STATUS_BLOCK_ { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
static NTSTATUS win_error_to_status(DWORD e)
{
    switch (e) {
    case 5: return (NTSTATUS)0xC0000022;      /* ERROR_ACCESS_DENIED -> STATUS_ACCESS_DENIED */
    case 33: return (NTSTATUS)0xC0000054;     /* ERROR_LOCK_VIOLATION -> STATUS_FILE_LOCK_CONFLICT */
    case 6: return (NTSTATUS)0xC0000008;      /* ERROR_INVALID_HANDLE -> STATUS_INVALID_HANDLE */
    case 38: return (NTSTATUS)0xC0000011;     /* ERROR_HANDLE_EOF -> STATUS_END_OF_FILE */
    case 109: return (NTSTATUS)0xC000014B;    /* ERROR_BROKEN_PIPE -> STATUS_PIPE_BROKEN */
    case 112: return (NTSTATUS)0xC000007F;    /* ERROR_DISK_FULL -> STATUS_DISK_FULL */
    case 87: return (NTSTATUS)0xC000000D;     /* ERROR_INVALID_PARAMETER -> STATUS_INVALID_PARAMETER */
    case 231: return (NTSTATUS)0xC00000AE;    /* ERROR_PIPE_BUSY -> STATUS_PIPE_BUSY */
    case 232: return (NTSTATUS)0xC00000B1;    /* ERROR_NO_DATA -> STATUS_PIPE_CLOSING */
    case 233: return (NTSTATUS)0xC00000B0;    /* ERROR_PIPE_NOT_CONNECTED -> STATUS_PIPE_DISCONNECTED */
    case 234: return (NTSTATUS)0x80000005;    /* ERROR_MORE_DATA -> STATUS_BUFFER_OVERFLOW (the data came) */
    case 536: return (NTSTATUS)0xC00000B3;    /* ERROR_PIPE_LISTENING -> STATUS_PIPE_LISTENING */
    case 995: return (NTSTATUS)0xC0000120;    /* ERROR_OPERATION_ABORTED -> STATUS_CANCELLED (CancelSynchronousIo) */
    default: return (NTSTATUS)0xC0000001;     /* STATUS_UNSUCCESSFUL */
    }
}
/* the transfer's OVERLAPPED lives in NtReadFile/NtWriteFile's frame: its hEvent's low bit keeps it off the handle's
 * completion port, and a transfer that went pending (an overlapped handle: io_uring, FILE_FLAG_NO_BUFFERING) is
 * waited for before the frame goes (bug: returned STATUS_UNSUCCESSFUL while io_uring still had the stack
 * OVERLAPPED, and wrote its result into a dead frame later: a crash in host code) */
static OVERLAPPED *nt_offset(const LONGLONG *off, OVERLAPPED *ov)
{
    if (!off || *off == -2 /* FILE_USE_FILE_POINTER_POSITION */ || *off == -1 /* FILE_WRITE_TO_END_OF_FILE */) return NULL;
    memset(ov, 0, sizeof *ov);
    ov->Offset = (DWORD)*off; ov->OffsetHigh = (DWORD)((uint64_t)*off >> 32);
    ov->hEvent = (HANDLE)1;   /* no packet */
    ov->Internal = 0x103;     /* STATUS_PENDING until a completion says otherwise */
    return ov;
}
/* a file_read/file_write that returned FALSE: its status, after waiting for a pending transfer */
static NTSTATUS nt_failed(OVERLAPPED *ov, DWORD *done)
{
    DWORD e = tt_get_last_error();
    if (!ov || e != 997 /* ERROR_IO_PENDING */) return win_error_to_status(e);
    while (__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE) == 0x103 /* STATUS_PENDING */)
        syscall(SYS_futex, (uint32_t *)&ov->Internal, FUTEX_WAIT_PRIVATE, 0x103, NULL, NULL, 0);
    *done = (DWORD)ov->InternalHigh;
    return (NTSTATUS)ov->Internal;
}
static void nt_signal(HANDLE ev)
{
    if (!ev) return;
    tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
    if (e) tt_event_set(e.get());
}
/* a zero-byte transfer on a serial port: succeeds with a byte offset (>= 0, or -1 FILE_WRITE_TO_END_OF_FILE for a
 * write), else STATUS_INVALID_PARAMETER with the IO_STATUS_BLOCK untouched (serial.sys; Wine's comm.c tests) */
static bool nt_comm_zero(HANDLE h, IO_STATUS_BLOCK_ *io, HANDLE ev, const LONGLONG *off, bool write, NTSTATUS *st)
{
    tt::Ref o = file_handle(h);
    if (!o || !o->u.file.comm) return false;
    if (!off || (*off < 0 && !(write && *off == -1))) { *st = (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */; return true; }
    if (io) { io->Status = STATUS_SUCCESS; io->Information = 0; }
    nt_signal(ev);
    *st = STATUS_SUCCESS;
    return true;
}
static WINAPI NTSTATUS tt_NtWriteFile(HANDLE h, HANDLE ev, void *apc, void *apc_ctx, IO_STATUS_BLOCK_ *io, const void *buf,
                                      ULONG len, LONGLONG *off, ULONG *key)
{
    (void)apc; (void)apc_ctx;
    OVERLAPPED ov; DWORD done = 0;
    NTSTATUS zs;
    if (!len && nt_comm_zero(h, io, ev, off, true, &zs)) return zs;
    if (off && *off == -1) { tt::Ref o = file_handle(h); if (o && o->u.file.fd > 2) lseek(o->u.file.fd, 0, SEEK_END); }
    OVERLAPPED *pov = nt_offset(off, &ov);
    tt::SyncIoBlock sb(io);
    NTSTATUS st = file_write(h, buf, len, &done, pov, key ? *key : 0) ? STATUS_SUCCESS : nt_failed(pov, &done);
    if (io) { io->Status = st; io->Information = done; }
    if (st == STATUS_SUCCESS) nt_signal(ev);
    return st;
}
static WINAPI NTSTATUS tt_NtReadFile(HANDLE h, HANDLE ev, void *apc, void *apc_ctx, IO_STATUS_BLOCK_ *io, void *buf,
                                     ULONG len, LONGLONG *off, ULONG *key)
{
    (void)apc; (void)apc_ctx;
    OVERLAPPED ov; DWORD done = 0;
    NTSTATUS zs;
    if (!len && nt_comm_zero(h, io, ev, off, false, &zs)) return zs;
    OVERLAPPED *pov = nt_offset(off, &ov);
    tt::SyncIoBlock sb(io);
    NTSTATUS st = file_read(h, buf, len, &done, pov, key ? *key : 0) ? STATUS_SUCCESS : nt_failed(pov, &done);
    if (st == STATUS_SUCCESS && !done && len) st = (NTSTATUS)0xC0000011;   /* STATUS_END_OF_FILE */
    if (io) { io->Status = st; io->Information = done; }
    if (st == STATUS_SUCCESS) nt_signal(ev);
    return st;
}
TT_EXPORTS("ntdll", file_nt, TT_X(NtWriteFile), TT_X(NtReadFile))


static WINAPI BOOL tt_SetFilePointerEx(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) return FALSE;
    if (method > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    off_t r = lseek(fd, dist, method == 0 ? SEEK_SET : method == 1 ? SEEK_CUR : SEEK_END);
    if (r < 0) { tt_set_last_error(errno == EINVAL ? 131 /* ERROR_NEGATIVE_SEEK */ : tt_errno_to_win(errno)); return FALSE; }
    if (newpos) *newpos = r;
    return TRUE;
}
static WINAPI DWORD tt_SetFilePointer(HANDLE h, LONG lo, LONG *hi, DWORD method)
{
    LONGLONG d = hi ? ((LONGLONG)*hi << 32) | (DWORD)lo : lo, np;
    if (!tt_SetFilePointerEx(h, d, &np, method)) return 0xFFFFFFFF;
    if (hi) *hi = (LONG)(np >> 32);
    tt_set_last_error(0);
    return (DWORD)np;
}
static WINAPI BOOL tt_GetFileSizeEx(HANDLE h, LONGLONG *sz)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) return FALSE;
    struct stat st; int r = fstat(fd, &st);
    if (r) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    *sz = st.st_size;
    return TRUE;
}
/* GetCompressedFileSize: no compression or sparse files to account for: the size on disk is the file size */
static DWORD compressed_size(const char *path, DWORD *hi)
{
    char *u = path ? tt_win_to_unix(path) : nullptr;
    struct stat st;
    bool ok = u && !stat(u, &st);
    free(u);
    if (!ok) { tt_set_last_error(2); if (hi) *hi = 0; return 0xFFFFFFFF; }
    if (hi) *hi = (DWORD)((uint64_t)st.st_size >> 32);
    tt_set_last_error(0);
    return (DWORD)st.st_size;
}
static WINAPI DWORD tt_GetCompressedFileSizeW(const WCHAR *f, DWORD *hi) { char *p = f ? tt_w2u(f, -1) : nullptr; DWORD r = compressed_size(p, hi); free(p); return r; }
static WINAPI DWORD tt_GetCompressedFileSizeA(const char *f, DWORD *hi) { return compressed_size(tt::AU(f, tt_file_cp()), hi); }
/* GetVolumePathName: the drive root ("C:\\") or the UNC share ("\\\\server\\share\\") a path lives on */
template <class C> static BOOL volume_path(const C *p, C *out, DWORD n)
{
    if (!p || !out || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::basic_string<C> r;
    if (p[0] && p[1] == ':') { r += p[0]; r += (C)':'; r += (C)'\\'; }
    else if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) {
        size_t i = 2; int parts = 0;
        r += (C)'\\'; r += (C)'\\';
        for (; p[i] && parts < 2; i++) { if (p[i] == '\\' || p[i] == '/') { parts++; r += (C)'\\'; } else r += p[i]; }
        if (parts < 2) r += (C)'\\';
    } else r = { (C)'C', (C)':', (C)'\\' };   /* relative paths: the current drive */
    if (r.size() + 1 > n) { tt_set_last_error(206 /* ERROR_FILENAME_EXCED_RANGE */); return FALSE; }
    for (size_t i = 0; i <= r.size(); i++) out[i] = i < r.size() ? r[i] : 0;
    return TRUE;
}
/* GetVolumeNameForVolumeMountPoint: "\\\\?\\Volume{GUID}\\", the drive's GUID in HKLM\\SYSTEM\\MountedDevices, random per prefix
 * (src/fingerprint.cpp; bug: Volume{7174616e-6961-40xx-...}, the same on every machine). No such drive: ERROR_FILE_NOT_FOUND. */
static bool drive_present(int i);
static WINAPI BOOL tt_GetVolumeNameForVolumeMountPointW(const WCHAR *mount, WCHAR *out, DWORD n)
{
    if (!mount || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR d = mount[0] >= 'a' && mount[0] <= 'z' ? (WCHAR)(mount[0] - 32) : mount[0];
    if (d < 'A' || d > 'Z' || mount[1] != ':') { tt_set_last_error(4390 /* ERROR_NOT_A_REPARSE_POINT */); return FALSE; }
    std::string g = drive_present(d - 'A') ? tt_fp::volume_guid((char)d) : std::string();
    if (g.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    std::string b = "\\\\?\\Volume" + g + "\\";
    size_t l = b.size();
    if (n < l + 1) { tt_set_last_error(206 /* ERROR_FILENAME_EXCED_RANGE */); return FALSE; }
    for (size_t i = 0; i <= l; i++) out[i] = (WCHAR)(unsigned char)b.c_str()[i];
    return TRUE;
}
/* hard-link enumeration: not offered (programs fall back to the path they have) */
static WINAPI HANDLE tt_FindFirstFileNameW(const WCHAR *f, DWORD flags, DWORD *len, WCHAR *name)
{ (void)f; (void)flags; (void)len; (void)name; tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return (HANDLE)(LONG_PTR)-1; }
static WINAPI BOOL tt_FindNextFileNameW(HANDLE h, DWORD *len, WCHAR *name) { (void)h; (void)len; (void)name; tt_set_last_error(38 /* ERROR_HANDLE_EOF */); return FALSE; }
static WINAPI BOOL tt_GetVolumePathNameW(const WCHAR *p, WCHAR *out, DWORD n) { return volume_path(p, out, n); }
static WINAPI BOOL tt_GetVolumePathNameA(const char *p, char *out, DWORD n) { return volume_path(p, out, n); }
static WINAPI DWORD tt_GetFileSize(HANDLE h, DWORD *hi)
{
    LONGLONG s;
    if (!tt_GetFileSizeEx(h, &s)) return 0xFFFFFFFF;
    if (hi) *hi = (DWORD)(s >> 32);
    return (DWORD)s;
}
static WINAPI DWORD tt_GetFileType(HANDLE h)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (o && o->u.file.pipe) return 3;   /* FILE_TYPE_PIPE, also a server instance without a client */
    if (o && o->u.file.disk) return 1;   /* FILE_TYPE_DISK */
    if (fd < 0) return 0;
    struct stat st; fstat(fd, &st);
    if (S_ISCHR(st.st_mode)) return 2;   /* FILE_TYPE_CHAR */
    if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) return 3;
    return 1;
}
static WINAPI BOOL tt_FlushFileBuffers(HANDLE h)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    extern BOOL tt_pipe_flush(tt_object *o);
    if (o && o->u.file.pipe) return tt_pipe_flush(o.get());   /* waits until the other end has read everything */
    extern BOOL tt_comm_flush(tt_object *o);
    if (o && o->u.file.comm) return tt_comm_flush(o.get());
    if (fd < 0) return FALSE;
    if (fd > 2) fdatasync(fd);
    return TRUE;
}
static WINAPI BOOL tt_SetEndOfFile(HANDLE h)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) return FALSE;
    int r = ftruncate(fd, lseek(fd, 0, SEEK_CUR));
    return r == 0;
}
/* ---- byte-range locks (LockFile/LockFileEx, NtLockFile) with Windows' rules, kept process-wide per file (device
 * and inode) so they hold across every handle of the process:
 *  - ranges [off, off+len) overlap unless one starts at or after the other's end. A zero-length lock
 *    at X is a real lock: it conflicts with a range that strictly contains X (a < X < b), never with
 *    another zero-length lock or with a range that starts or ends at X (Samba's brl_overlap, verified
 *    against Windows by smbtorture; Wine's server does the same).
 *  - a range may end exactly at 2^64 (LockFile(h, ~0, ~0, 1, 0)); beyond that it is ERROR_INVALID_PARAMETER.
 *  - an exclusive request conflicts with any overlapping lock; a shared one only with another owner's
 *    exclusive lock (a handle may stack a shared lock on its own exclusive one). The owner is the file object
 *    (a handle and its duplicates) with the lock's key (NtLockFile's Key; 0 for LockFile/LockFileEx).
 *  - an unlock must name exactly a range the handle locked with that key (ERROR_NOT_LOCKED), zero-length too.
 *  - the handle needs FILE_READ_DATA or FILE_WRITE_DATA access (ERROR_ACCESS_DENIED).
 * The locks are mandatory for ReadFile/WriteFile, ReadFileEx/WriteFileEx and NtReadFile/NtWriteFile: a transfer
 * whose range [offset, offset + n) overlaps (same rule) a lock it may not enter fails with ERROR_LOCK_VIOLATION
 * (STATUS_FILE_LOCK_CONFLICT) before anything moves; the file pointer stays and an overlapped call completes
 * nothing (no event, packet or routine). A read may not enter another owner's exclusive lock; a write may not
 * enter another owner's exclusive lock nor any shared lock, its own included. A transfer's owner is its handle's
 * file object with the call's key (NtReadFile/NtWriteFile's Key, else 0), as FsRtlFastCheckLockForRead/Write
 * test it. Zero-byte transfers are not checked.
 * Other processes: the process holds Linux open-file-description locks on a private descriptor per file,
 * reopened read-write from the handle's (so a GENERIC_READ handle's exclusive lock is a write lock too),
 * covering the union of the process's locks. A transfer asks the kernel (F_OFD_GETLK through that descriptor, so
 * the process's own locks do not count, else through the handle's) for another process's write lock on its range
 * (a read) or any lock (a write). That syscall is only made while a hint says someone may hold locks on the file:
 * the session's page /dev/shm/titania-<uid>-flocks has 1023 counters by hash of device and inode plus their total
 * (word 0); a process counts each file it holds locks on there, before it takes the kernel lock, while it holds a
 * shared OFD lock on the counter's byte of the page. A process that dies leaves its counts behind: they only cost
 * that syscall, and the slow path clears counters whose byte nobody holds (at most once a second). Without the
 * page (no /dev/shm) only this process's locks are enforced on transfers.
 * What the kernel cannot hold is enforced in this process only:
 *  - zero-length locks (l_len 0 means "to the end of the file");
 *  - locks starting at or above 2^63 (beyond off_t; a lock that starts below and reaches past it is held to
 *    the end of off_t's range and beyond), as Wine's server does;
 *  - exclusive locks on files the process may not open for writing (held as shared: other processes can
 *    still take shared locks there and read the range), and files on file systems without locks (ENOLCK, ...). */
struct tt_flock_rec { tt_object *owner; uint64_t off, len; bool excl; ULONG key; };   /* off + len may be 2^64 */
struct tt_flocks { dev_t dev; ino_t ino; int handles; int kfd; std::vector<tt_flock_rec> r; bool hinted; };   /* one per file */
namespace {
/* how a lock request completes: LockFileEx's OVERLAPPED, or NtLockFile's IO_STATUS_BLOCK, event, APC and context */
struct lk_nt { IO_STATUS_BLOCK_ *io; HANDLE ev; void *apc; void *ctx; };
/* a lock request that waits on an overlapped handle: a native thread grants it and completes it */
struct lk_wait { tt_flocks *l; tt_object *o; OVERLAPPED *ov; lk_nt nt; uint64_t off, len; bool excl; ULONG key; tt_thread *issuer;
                 tt_object *issuer_obj /* a reference to the issuer's thread object, for the APC */; bool cancelled; };
volatile uint32_t *hint_page;      /* the session's hint page (see above), NULL without one */
int hint_fd = -1;
bool hint_tried;                   /* under flocks_m */
uint32_t hint_local[1024];         /* this process's locked files per counter (changed under flocks_m, read atomically) */
uint64_t hint_cleaned_ms;          /* the last sweep for counters of dead processes */
}
/* flocks_m is a no-suspend region (as share.cpp's lock): a thread suspended while holding it would stop every
 * transfer of the process that has to look at the locks (bug). Waits for another handle of the process to unlock
 * sleep on a generation word with the mutex released and the region left. */
static pthread_mutex_t flocks_m = PTHREAD_MUTEX_INITIALIZER;
static uint32_t flocks_gen;                                     /* bumped when a lock went away or a wait was cancelled */
static void fl_lock(void) { tt_nosuspend_enter(); pthread_mutex_lock(&flocks_m); }
static void fl_unlock(void) { pthread_mutex_unlock(&flocks_m); tt_nosuspend_leave(); }
namespace { struct FLock { FLock() { fl_lock(); } ~FLock() { fl_unlock(); } }; }
static void fl_wake(void)   /* flocks_m held */
{
    __atomic_add_fetch(&flocks_gen, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &flocks_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
static void fl_wait(void)   /* flocks_m held, and held again on return */
{
    uint32_t g = __atomic_load_n(&flocks_gen, __ATOMIC_SEQ_CST);
    fl_unlock();
    syscall(SYS_futex, &flocks_gen, FUTEX_WAIT_PRIVATE, g, NULL, NULL, 0);
    fl_lock();
}
static void fl_pause(void) { fl_unlock(); usleep(5000); fl_lock(); }   /* another process holds it: poll */
static std::vector<tt_flocks *> flocks_files;                  /* files with a handle that ever locked */
static std::vector<lk_wait *> flocks_waits;
static int flocks_nwaits;                                       /* flocks_waits.size(), read without the lock */
/* s1 at or after the end of [s2, s2 + len2), without forming s2 + len2 (it may be 2^64) */
static bool lk_after(uint64_t s1, uint64_t s2, uint64_t len2) { return s1 >= s2 && s1 - s2 >= len2; }
static bool lk_overlap(uint64_t s1, uint64_t len1, uint64_t s2, uint64_t len2) { return !lk_after(s1, s2, len2) && !lk_after(s2, s1, len1); }
static bool kernel_range(uint64_t off, uint64_t len, struct flock *fl)
{
    const uint64_t max = (uint64_t)INT64_MAX;              /* the last byte off_t can name */
    if (!len || off > max) return false;
    fl->l_whence = SEEK_SET; fl->l_start = (off_t)off; fl->l_pid = 0;
    fl->l_len = len - 1 > max - off ? 0 /* to the end and beyond */ : (off_t)len;
    return true;
}
/* ---- the hint page */
static uint32_t hint_counter(dev_t dev, ino_t ino)
{
    uint64_t x = (uint64_t)dev * 0x9E3779B97F4A7C15ull ^ (uint64_t)ino;
    x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ull; x ^= x >> 32;
    return 1 + (uint32_t)(x % 1023);
}
/* the lock on n bytes of the hint file from b on, without waiting; false: another process holds one there */
static bool hint_byte(short type, uint32_t b, uint32_t n = 1)
{
    struct flock fl = {};
    fl.l_type = type; fl.l_whence = SEEK_SET; fl.l_start = b; fl.l_len = n;
    int r;
    do r = fcntl(hint_fd, F_OFD_SETLK, &fl); while (r < 0 && errno == EINTR);
    return !r;
}
/* a locker's shared lock on its counter's byte. A sweep holds the byte exclusively for a few system calls while
 * it clears the counter (hint_sweep): that is waited out, 50 ms at most (a sweeper stopped right there), so the
 * count that follows is never the one a sweep is about to clear.
 * Known limit: after the 50 ms the locker counts anyway. A sweeper stopped for longer between its three system
 * calls (SIGSTOP, a starved process) that was clearing a dead process's stale count on this very byte then
 * erases the live count with its exchange: until that locker's unlock other processes are not told of its lock
 * on files of this counter (1 of 1023). It needs the stale count, the same counter and the stall at once. The
 * unlock's decrement then wraps counter and total below zero, on purpose not saturating: a wrapped counter
 * reads as "locks exist" (the safe side), and the next sweep that clears it subtracts the same wrapped value
 * from the total, which is exact again. */
static void hint_byte_shared(uint32_t b)
{
    for (int i = 0; i < 500 && !hint_byte(F_RDLCK, b); i++) {
        if (errno != EAGAIN && errno != EACCES) return;   /* no locks on this file system */
        usleep(100);
    }
}
/* a session page in /dev/shm (also user32's input word): ours only (no link, our uid, no group or other bits) and
 * at least one page long, else NULL: another user's file could otherwise be zeroed (no cross-process
 * enforcement), kept raised, or truncated under us (SIGBUS) */
void *tt_session_page(const char *name, int *fd_out)
{
    int fd = shm_open(name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return nullptr;
    struct stat st;
    void *p = MAP_FAILED;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077) &&
        (st.st_size >= 4096 || !ftruncate(fd, 4096)) && !fstat(fd, &st) && st.st_size >= 4096)
        p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) { close(fd); return nullptr; }
    if (fd_out) *fd_out = fd; else close(fd);
    return p;
}
static void hint_init(void)   /* flocks_m held */
{
    if (hint_tried) return;
    hint_tried = true;
    char name[64]; snprintf(name, sizeof name, "/titania-%u-flocks", (unsigned)getuid());
    int fd = -1;
    void *p = tt_session_page(name, &fd);
    if (!p) {
        __atomic_store_n(&flocks_any, &flocks_zero, __ATOMIC_RELEASE);   /* this process's locks only */
        return;
    }
    hint_fd = fd;
    __atomic_store_n(&hint_page, (volatile uint32_t *)p, __ATOMIC_RELEASE);
    __atomic_store_n(&flocks_any, (const volatile uint32_t *)p, __ATOMIC_RELEASE);
}
/* flocks_m held: the file has lock records (on: before its first kernel lock) or none left. The order keeps the
 * total (word 0) at or above the sum of the counters even for a process killed in between: the counter's byte
 * first, the total before the counter going up, the counter before the total going down. */
static void hint_set(tt_flocks *l, bool on)
{
    if (l->hinted == on) return;
    l->hinted = on;
    __atomic_add_fetch(&flocks_locked_files, on ? 1 : -1, __ATOMIC_SEQ_CST);
    hint_init();
    uint32_t b = hint_counter(l->dev, l->ino);
    if (on) {
        uint32_t was = __atomic_fetch_add(&hint_local[b], 1, __ATOMIC_SEQ_CST);
        if (!hint_page) return;
        if (!was) hint_byte_shared(b);                      /* first: a sweep must see the count is alive */
        __atomic_add_fetch(&hint_page[0], 1, __ATOMIC_SEQ_CST);
        __atomic_add_fetch(&hint_page[b], 1, __ATOMIC_SEQ_CST);
    } else {
        uint32_t left = __atomic_sub_fetch(&hint_local[b], 1, __ATOMIC_SEQ_CST);
        if (!hint_page) return;
        __atomic_sub_fetch(&hint_page[b], 1, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&hint_page[0], 1, __ATOMIC_SEQ_CST);
        if (!left) hint_byte(F_UNLCK, b);
    }
}
/* flocks_m held: clear the counts of processes that died holding locks. The sweep takes a counter's byte
 * exclusively (no live process has a count there then, and none can add one until the byte is free again: a
 * locker takes the byte before it counts), clears the counter and lets go. Then the total: with every counter's
 * byte held exclusively and every counter 0, a total still above 0 (a process killed between its two steps) goes
 * back to 0. (Bug: the sweep only asked whether the byte was held and cleared afterwards by compare-and-swap: a
 * process that unlocked and another that locked the same file in between restored the value read, and the swap
 * erased the live count: transfers on that file were not checked against its lock.) */
static void hint_sweep(void)
{
    if (!hint_page || !__atomic_load_n(&hint_page[0], __ATOMIC_ACQUIRE)) return;
    uint64_t now = tt_tick_ms();
    if (now - __atomic_load_n(&hint_cleaned_ms, __ATOMIC_RELAXED) < 1000) return;
    __atomic_store_n(&hint_cleaned_ms, now, __ATOMIC_RELAXED);
    bool idle = true;
    for (uint32_t b = 1; b < 1024; b++) {
        uint32_t v = __atomic_load_n(&hint_page[b], __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&hint_local[b], __ATOMIC_RELAXED)) { idle = false; continue; }
        if (!v) continue;
        if (!hint_byte(F_WRLCK, b)) { idle = false; continue; }   /* a live holder (or another sweeper) */
        v = __atomic_exchange_n(&hint_page[b], 0, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&hint_page[0], v, __ATOMIC_SEQ_CST);
        hint_byte(F_UNLCK, b);
    }
    uint32_t t = __atomic_load_n(&hint_page[0], __ATOMIC_SEQ_CST);
    if (!idle || !t) return;
    for (uint32_t b = 1; b < 1024; b++) if (__atomic_load_n(&hint_page[b], __ATOMIC_SEQ_CST)) return;
    if (!hint_byte(F_WRLCK, 1, 1023)) return;   /* a live holder */
    bool none = true;
    for (uint32_t b = 1; b < 1024 && none; b++) if (__atomic_load_n(&hint_page[b], __ATOMIC_SEQ_CST)) none = false;
    if (none) __atomic_store_n(&hint_page[0], 0, __ATOMIC_SEQ_CST);
    hint_byte(F_UNLCK, 1, 1023);
}
/* without flocks_m: the sweep, when one is due. Every transfer on a file without locks comes through here while
 * any lock exists in the session: the clock is looked at on every 64th call of a thread only. */
static void hint_sweep_due(void)
{
    static __thread uint8_t calls;
    if (++calls & 63) return;
    volatile uint32_t *page = __atomic_load_n(&hint_page, __ATOMIC_ACQUIRE);
    if (!page || !__atomic_load_n(&page[0], __ATOMIC_RELAXED) || tt_tick_ms() - __atomic_load_n(&hint_cleaned_ms, __ATOMIC_RELAXED) < 1000) return;
    FLock g;
    hint_sweep();
}
/* the slow path of io_locked: some process holds locks somewhere. true: the transfer may not run. A file whose
 * counter (cached in the object) is 0 on the hint page and in this process has no locks anywhere: no syscall and no
 * mutex for it (bug: every transfer of every process paid fstat, lseek and the process-wide mutex then). */
static __attribute__((noinline)) bool io_lock_conflict(tt_object *o, int fd, const OVERLAPPED *ov, bool seek, DWORD n, bool write, ULONG key)
{
    if (__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE) == &flocks_one) { FLock g; hint_init(); }
    uint16_t idx = __atomic_load_n(&o->u.file.lk_hint, __ATOMIC_RELAXED);
    struct stat st;
    bool have_st = false;
    if (!idx) {
        if (fstat(fd, &st)) return false;
        have_st = true;
        idx = S_ISREG(st.st_mode) ? (uint16_t)hint_counter(st.st_dev, st.st_ino) : 0xFFFF;   /* 0xFFFF: no locks possible */
        __atomic_store_n(&o->u.file.lk_hint, idx, __ATOMIC_RELAXED);
    }
    volatile uint32_t *page = __atomic_load_n(&hint_page, __ATOMIC_ACQUIRE);
    bool others = idx != 0xFFFF && page && __atomic_load_n(&page[idx], __ATOMIC_SEQ_CST);
    if (idx == 0xFFFF || (!others && !__atomic_load_n(&hint_local[idx], __ATOMIC_SEQ_CST))) { hint_sweep_due(); return false; }
    off_t p = 0;
    if ((!have_st && fstat(fd, &st)) || (!seek && !(write && o->u.file.append) && (p = lseek(fd, 0, SEEK_CUR)) < 0)) return false;
    uint64_t off;
    if (write && o->u.file.append) off = (uint64_t)st.st_size;   /* appends at the end */
    else if (seek) off = (uint64_t)ov->OffsetHigh << 32 | ov->Offset;
    else off = (uint64_t)p;
    uint64_t len = off && n > 0 - off ? 0 - off : n;
    FLock g;
    tt_flocks *l = o->u.file.locks;
    if (!l) for (tt_flocks *f : flocks_files) if (f->dev == st.st_dev && f->ino == st.st_ino) { l = f; break; }
    if (l) for (auto &r : l->r) {
        if (!lk_overlap(off, len, r.off, r.len)) continue;
        bool own = r.owner == o && r.key == key;
        if (write ? !r.excl || !own : r.excl && !own) return true;
    }
    struct flock fl;
    if (others && kernel_range(off, len, &fl)) {
        fl.l_type = write ? F_WRLCK : F_RDLCK;
        int r, kfd = l && l->kfd >= 0 ? l->kfd : fd;
        do r = fcntl(kfd, F_OFD_GETLK, &fl); while (r < 0 && errno == EINTR);
        if (!r && fl.l_type != F_UNLCK) return true;
    }
    hint_sweep();
    return false;
}
/* flocks_m held: 0, or EAGAIN when another process holds a conflicting lock */
static int kset(tt_flocks *l, uint64_t off, uint64_t len, short type)
{
    struct flock fl;
    if (l->kfd < 0 || !kernel_range(off, len, &fl)) return 0;
    fl.l_type = type;
    for (;;) {
        if (!fcntl(l->kfd, F_OFD_SETLK, &fl)) return 0;
        if (errno == EINTR) continue;
        if (errno == EBADF && fl.l_type == F_WRLCK) { fl.l_type = F_RDLCK; continue; }   /* read-only private descriptor */
        if (errno == EAGAIN || errno == EACCES) return EAGAIN;
        /* no locks on this file system: this process only. ENOLCK is the system's lock table being full: an
         * unlock or a downgrade that fails that way leaves a kernel lock without a record until the handle closes */
        if (errno == ENOLCK) TT_TRACE("byte-range lock: fcntl(F_OFD_SETLK, type %d) failed: no lock records left (ENOLCK)\n", (int)type);
        return 0;
    }
}
/* flocks_m held: the kernel's locks over [off, off + len) set to what the process's records say, piece by piece:
 * exclusive where an exclusive record covers, shared where only shared ones do, none elsewhere. Each piece changes
 * with one F_OFD_SETLK, a conversion the kernel makes atomically, so a range never passes through "unlocked" for
 * another process to take (bug: an unlock dropped the whole range and re-applied the remaining records; a shared
 * lock over the process's own exclusive one downgraded it for a moment). EAGAIN when another process holds a
 * conflicting lock on a piece that had to go up. */
namespace { struct kpt { uint64_t v; bool top; /* v + 2^64 when top: an end at 2^64 */ bool operator<(const kpt &o) const { return top != o.top ? o.top : v < o.v; } bool operator==(const kpt &o) const { return top == o.top && v == o.v; } }; }
static kpt kend(uint64_t off, uint64_t len) { return off && len == 0 - off ? kpt{ 0, true } : kpt{ off + len, false }; }
static int kapply(tt_flocks *l, uint64_t off, uint64_t len)
{
    if (l->kfd < 0 || !len) return 0;
    const kpt start = { off, false }, end = kend(off, len);
    std::vector<kpt> pts = { start, end };
    for (auto &r : l->r) {
        if (!r.len || !lk_overlap(off, len, r.off, r.len)) continue;
        kpt a = { r.off, false }, b = kend(r.off, r.len);
        if (start < a) pts.push_back(a);
        if (b < end) pts.push_back(b);
    }
    std::sort(pts.begin(), pts.end());
    pts.erase(std::unique(pts.begin(), pts.end()), pts.end());
    int res = 0;
    uint64_t run = pts[0].v;                                /* interval starts are never at 2^64 */
    short run_type = -1;
    for (size_t i = 0; i < pts.size(); i++) {
        short t = -2;                                       /* at the end: flushes the last run */
        if (i + 1 < pts.size()) {
            t = F_UNLCK;
            for (auto &r : l->r)
                if (r.len && pts[i].v >= r.off && !lk_after(pts[i].v, r.off, r.len)) { if (r.excl) { t = F_WRLCK; break; } t = F_RDLCK; }
        }
        if (t != run_type) {
            if (run_type >= 0 && kset(l, run, pts[i].v - run /* wraps to 2^64 - run at the top */, run_type)) res = EAGAIN;
            run = pts[i].v; run_type = t;
        }
    }
    return res;
}
/* flocks_m held: 0 granted, 1 held by a handle of this process, 2 held by another process */
static int try_lock(tt_flocks *l, tt_object *o, uint64_t off, uint64_t len, bool excl, ULONG key)
{
    for (auto &r : l->r)
        if (lk_overlap(off, len, r.off, r.len) && (excl || (r.excl && (r.owner != o || r.key != key)))) return 1;
    hint_set(l, true);                                      /* before the kernel lock: transfers elsewhere look */
    l->r.push_back({ o, off, len, excl, key });
    if (kapply(l, off, len)) {                              /* another process: back to what the others say */
        l->r.pop_back();
        kapply(l, off, len);
        if (l->r.empty()) hint_set(l, false);
        return 2;
    }
    return 0;
}
/* the handle is done with locking (its object goes away): its records go, waiters retry */
void tt_flocks_release(tt_object *o)
{
    FLock g;
    tt_flocks *l = o->u.file.locks;
    if (!l) return;
    o->u.file.locks = nullptr;
    std::vector<tt_flock_rec> gone;
    for (size_t i = 0; i < l->r.size();) if (l->r[i].owner == o) { gone.push_back(l->r[i]); l->r.erase(l->r.begin() + (long)i); } else i++;
    if (!--l->handles) {
        for (size_t i = 0; i < flocks_files.size(); i++) if (flocks_files[i] == l) { flocks_files.erase(flocks_files.begin() + (long)i); break; }
        if (l->kfd >= 0) close(l->kfd);                     /* drops its kernel locks */
        hint_set(l, false);
        delete l;
    } else {
        for (auto &r : gone) kapply(l, r.off, r.len);
        if (l->r.empty()) hint_set(l, false);
    }
    fl_wake();
}
/* CancelIo(Ex), the last CloseHandle (iocp.cpp): end matching waiting lock requests (STATUS_CANCELLED); ov is the
 * OVERLAPPED or NtLockFile's IO_STATUS_BLOCK */
bool tt_flocks_cancel(tt_object *o, void *ov, tt_thread *only)
{
    if (!__atomic_load_n(&flocks_nwaits, __ATOMIC_ACQUIRE)) return false;   /* every CloseHandle comes here */
    FLock g;
    bool any = false;
    for (lk_wait *w : flocks_waits)
        if (w->o == o && !w->cancelled && (!ov || (w->ov ? (void *)w->ov : (void *)w->nt.io) == ov) && (!only || w->issuer == only)) { w->cancelled = true; any = true; }
    if (any) fl_wake();
    return any;
}
/* NtLockFile's completion: the IO_STATUS_BLOCK, the event, then the APC (to the issuing thread) or, without one, a
 * packet with the APC context to the handle's completion port */
struct nt_apc { void (WINAPI *fn)(void *, IO_STATUS_BLOCK_ *, ULONG); void *ctx; IO_STATUS_BLOCK_ *io; };
static WINAPI void nt_apc_thunk(ULONG_PTR p) { nt_apc a = *(nt_apc *)p; free((void *)p); a.fn(a.ctx, a.io, 0); }
static void nt_lock_complete(tt_object *o, const lk_nt &nt, NTSTATUS st, tt_thread *issuer, bool sync)
{
    nt.io->Information = 0;
    __atomic_store_n(&nt.io->Status, st, __ATOMIC_RELEASE);
    if (nt.ev) { tt::Ref e = tt::handle(nt.ev, TT_OBJ_EVENT); if (e) tt_event_set(e.get()); }
    if (nt.apc) {
        nt_apc *a = issuer ? (nt_apc *)malloc(sizeof *a) : nullptr;
        if (a) { *a = { (void (WINAPI *)(void *, IO_STATUS_BLOCK_ *, ULONG))nt.apc, nt.ctx, nt.io }; tt_queue_apc(issuer, nt_apc_thunk, (ULONG_PTR)a); }
    } else if (nt.ctx && o->port && !(sync && (o->port_flags & 1))) tt_iocp_post(o->port, o->port_key, nt.ctx, (DWORD)st, 0);
}
static void *lock_waiter(void *arg)
{
    lk_wait *w = (lk_wait *)arg;
    DWORD st;
    fl_lock();
    for (;;) {
        if (w->cancelled) { st = 0xC0000120; /* STATUS_CANCELLED */ break; }
        int r = try_lock(w->l, w->o, w->off, w->len, w->excl, w->key);
        if (!r) { st = 0; break; }
        if (r == 1) fl_wait();
        else fl_pause();
    }
    for (size_t i = 0; i < flocks_waits.size(); i++) if (flocks_waits[i] == w) { flocks_waits.erase(flocks_waits.begin() + (long)i); break; }
    __atomic_store_n(&flocks_nwaits, (int)flocks_waits.size(), __ATOMIC_RELEASE);
    fl_unlock();
    if (w->ov) tt_overlapped_complete(w->o, w->ov, st, 0, false);
    else {   /* the APC goes to the issuer only while it runs; its thread object keeps the structure alive */
        tt_thread *t = w->issuer_obj && !__atomic_load_n(&w->issuer_obj->u.thread.t->finished, __ATOMIC_ACQUIRE) ? w->issuer_obj->u.thread.t : nullptr;
        nt_lock_complete(w->o, w->nt, (NTSTATUS)st, t, false);
    }
    if (w->issuer_obj) tt_object_release(w->issuer_obj);
    tt_object_release(w->o);
    delete w;
    return NULL;
}
/* the file object of a lock call: a data file opened with FILE_READ_DATA or FILE_WRITE_DATA */
static tt::Ref lock_target(HANDLE h)
{
    tt::Ref o = file_handle(h);
    if (!o || o->u.file.fd < 0 || o->u.file.is_dir || o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.comm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return tt::Ref();
    }
    DWORD a = tt_handle_access(h);
    if (!a) a = o->u.file.access;                           /* 0: not opened by CreateFile, unchecked */
    if (a && !(a & 3 /* FILE_READ_DATA | FILE_WRITE_DATA */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return tt::Ref(); }
    struct stat st;   /* devices (NUL, CON, ...) take no byte-range locks: ERROR_INVALID_FUNCTION (bug: NUL took them) */
    if (!fstat(o->u.file.fd, &st) && !S_ISREG(st.st_mode)) { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return tt::Ref(); }
    return o;
}
/* ov: LockFileEx's OVERLAPPED, nt: NtLockFile's completion (completed on success; on an overlapped handle a wait
 * pends through it) */
static BOOL lock_range(HANDLE h, uint64_t off, uint64_t len, bool excl, bool wait, OVERLAPPED *ov, const lk_nt *nt = nullptr, ULONG key = 0)
{
    tt::Ref o = lock_target(h);
    if (!o) return FALSE;
    if (off && len > 0 - off) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* wraps around */
    struct stat st;
    if (fstat(o->u.file.fd, &st)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    fl_lock();
    tt_flocks *l = o->u.file.locks;
    if (!l) {
        for (tt_flocks *f : flocks_files) if (f->dev == st.st_dev && f->ino == st.st_ino) { l = f; break; }
        if (!l) {
            char p[48]; snprintf(p, sizeof p, "/proc/self/fd/%d", o->u.file.fd);
            int kfd = open(p, O_RDWR | O_CLOEXEC | O_NOCTTY);
            if (kfd < 0) kfd = open(p, O_RDONLY | O_CLOEXEC | O_NOCTTY);
            l = new tt_flocks{ st.st_dev, st.st_ino, 0, kfd, {}, false };
            flocks_files.push_back(l);
        }
        l->handles++;
        o->u.file.locks = l;
    }
    for (;;) {
        int r = try_lock(l, o.get(), off, len, excl, key);
        if (!r) break;
        if (!wait) { fl_unlock(); tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE; }
        if ((ov || nt) && o->u.file.overlapped) {          /* pends: a native thread waits */
            tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
            tt_object *me_obj = nt && nt->apc && me ? me->handle_obj : nullptr;
            if (me_obj) __atomic_add_fetch(&me_obj->refs, 1, __ATOMIC_ACQ_REL);
            lk_wait *w = new lk_wait{ l, o.get(), ov, nt ? *nt : lk_nt{}, off, len, excl, key, me, me_obj, false };
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            if (ov) {
                tt_overlapped_start(ov);
                ov->InternalHigh = 0;
                __atomic_store_n(&ov->Internal, (ULONG_PTR)0x103 /* STATUS_PENDING */, __ATOMIC_RELEASE);
            }
            flocks_waits.push_back(w);
            __atomic_store_n(&flocks_nwaits, (int)flocks_waits.size(), __ATOMIC_RELEASE);
            pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 64 << 10);
            pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            int e = pthread_create(&th, &a, lock_waiter, w);
            pthread_attr_destroy(&a);
            if (e) {
                flocks_waits.pop_back();
                __atomic_store_n(&flocks_nwaits, (int)flocks_waits.size(), __ATOMIC_RELEASE);
                fl_unlock();
                if (me_obj) tt_object_release(me_obj);
                if (ov) __atomic_store_n(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */, __ATOMIC_RELEASE);
                tt_object_release(o.get()); delete w;
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            fl_unlock();
            tt_set_last_error(ERROR_IO_PENDING);
            return FALSE;
        }
        if (r == 1) fl_wait();                              /* a handle of this process holds it */
        else fl_pause();                                    /* another process: no wakeup, poll */
    }
    fl_unlock();
    if (ov) { tt_overlapped_start(ov); tt_overlapped_complete(o.get(), ov, 0, 0, true); }   /* event, completion port */
    else if (nt) nt_lock_complete(o.get(), *nt, 0, tt_thread_has_teb() ? tt_current() : nullptr, true);
    return TRUE;
}
static BOOL unlock_range(HANDLE h, uint64_t off, uint64_t len, ULONG key = 0)
{
    tt::Ref o = lock_target(h);
    if (!o) return FALSE;
    FLock g;
    tt_flocks *l = o->u.file.locks;
    long hit = -1;   /* an exclusive lock goes before a shared one on the same range (Windows) */
    for (size_t i = 0; l && i < l->r.size(); i++) {
        tt_flock_rec &r = l->r[i];
        if (r.owner == o.get() && r.off == off && r.len == len && r.key == key && (hit < 0 || r.excl)) { hit = (long)i; if (r.excl) break; }
    }
    if (hit >= 0) {
        l->r.erase(l->r.begin() + hit);
        kapply(l, off, len);
        if (l->r.empty()) hint_set(l, false);
        fl_wake();
        return TRUE;
    }
    tt_set_last_error(158 /* ERROR_NOT_LOCKED */);
    return FALSE;
}
static uint64_t u64(DWORD lo, DWORD hi) { return (uint64_t)hi << 32 | lo; }
/* LockFile: exclusive, fails at once */
static WINAPI BOOL tt_LockFile(HANDLE h, DWORD lo, DWORD hi, DWORD nlo, DWORD nhi) { return lock_range(h, u64(lo, hi), u64(nlo, nhi), true, false, nullptr); }
static WINAPI BOOL tt_UnlockFile(HANDLE h, DWORD lo, DWORD hi, DWORD nlo, DWORD nhi) { return unlock_range(h, u64(lo, hi), u64(nlo, nhi)); }
static void overlapped_done(OVERLAPPED *o)
{
    o->Internal = 0; o->InternalHigh = 0;
    if (o->hEvent) ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "SetEvent"))(o->hEvent);
}
static WINAPI BOOL tt_LockFileEx(HANDLE h, DWORD flags, DWORD reserved, DWORD nlo, DWORD nhi, OVERLAPPED *o)
{
    if (!o || reserved || (flags & ~3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return lock_range(h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi), flags & 2 /* LOCKFILE_EXCLUSIVE_LOCK */, !(flags & 1 /* FAIL_IMMEDIATELY */), o);
}
static WINAPI BOOL tt_UnlockFileEx(HANDLE h, DWORD reserved, DWORD nlo, DWORD nhi, OVERLAPPED *o)
{
    if (!o || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL ok = unlock_range(h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi));
    if (ok) overlapped_done(o);
    return ok;
}
/* NtLockFile/NtUnlockFile: the same locks with a key. A request that fails at once leaves the IO_STATUS_BLOCK and
 * the event alone (the I/O manager writes neither for a synchronous error); the event is reset on entry. Bad
 * pointers are STATUS_ACCESS_VIOLATION (the system service's probe), a handle of another type
 * STATUS_OBJECT_TYPE_MISMATCH. The last error is not touched. */
static NTSTATUS lock_status(DWORD e, NTSTATUS conflict)
{
    switch (e) {
    case ERROR_LOCK_VIOLATION: return conflict;
    case 158: return (NTSTATUS)0xC000007E;               /* ERROR_NOT_LOCKED -> STATUS_RANGE_NOT_LOCKED */
    case ERROR_IO_PENDING: return (NTSTATUS)0x103;        /* STATUS_PENDING */
    case ERROR_INVALID_HANDLE: return (NTSTATUS)0xC0000008;
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
    case ERROR_INVALID_PARAMETER: return (NTSTATUS)0xC000000D;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC000009A;
    default: return (NTSTATUS)0xC0000001;                 /* STATUS_UNSUCCESSFUL */
    }
}
static NTSTATUS nt_lock_handle(HANDLE h)
{
    if (tt::handle(h, TT_OBJ_FILE)) return 0;
    return tt::handle(h, 0) ? (NTSTATUS)0xC0000024 /* STATUS_OBJECT_TYPE_MISMATCH */ : (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */;
}
static WINAPI NTSTATUS tt_NtLockFile(HANDLE h, HANDLE ev, void *apc, void *ctx, IO_STATUS_BLOCK_ *io, const LARGE_INTEGER_ *off,
                                     const LARGE_INTEGER_ *len, ULONG key, BOOLEAN fail_now, BOOLEAN excl)
{
    if (NTSTATUS st = nt_lock_handle(h)) return st;
    if (!io || !off || !len) return (NTSTATUS)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    if (apc) { tt::Ref f = tt::handle(h, TT_OBJ_FILE); if (f && f->port) return (NTSTATUS)0xC000000D; }   /* an APC and a port: STATUS_INVALID_PARAMETER */
    if (ev) {
        tt::Ref e = tt::handle(ev, 0);
        if (!e) return (NTSTATUS)0xC0000008;
        if (e->type != TT_OBJ_EVENT) return (NTSTATUS)0xC0000024;
        tt_event_reset(e.get());
    }
    DWORD saved = tt_get_last_error();
    lk_nt nt = { io, ev, apc, ctx };
    BOOL ok = lock_range(h, (uint64_t)off->QuadPart, (uint64_t)len->QuadPart, excl, !fail_now, nullptr, &nt, key);
    NTSTATUS st = ok ? 0 : lock_status(tt_get_last_error(), (NTSTATUS)0xC0000055 /* STATUS_LOCK_NOT_GRANTED */);
    tt_set_last_error(saved);
    return st;
}
static WINAPI NTSTATUS tt_NtUnlockFile(HANDLE h, IO_STATUS_BLOCK_ *io, const LARGE_INTEGER_ *off, const LARGE_INTEGER_ *len, ULONG key)
{
    if (NTSTATUS st = nt_lock_handle(h)) return st;
    if (!io || !off || !len) return (NTSTATUS)0xC0000005;
    DWORD saved = tt_get_last_error();
    BOOL ok = unlock_range(h, (uint64_t)off->QuadPart, (uint64_t)len->QuadPart, key);
    NTSTATUS st = ok ? 0 : lock_status(tt_get_last_error(), (NTSTATUS)0xC0000054);
    tt_set_last_error(saved);
    if (ok) { io->Information = 0; io->Status = 0; }
    return st;
}
TT_EXPORTS("ntdll", file_nt_lock, TT_X(NtLockFile), TT_X(NtUnlockFile),
    { "ZwLockFile", (void *)tt_NtLockFile }, { "ZwUnlockFile", (void *)tt_NtUnlockFile })

static void unix_to_ft(const struct timespec *ts, FILETIME *ft)
{
    uint64_t t = (uint64_t)ts->tv_sec * 10000000ull + ts->tv_nsec / 100 + 116444736000000000ull;
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32);
}
/* DOS attributes beyond what the mode bits say live in the "user.DOSATTRIB" extended attribute as
 * "0x%x", where Wine and Samba keep them, so prefixes stay interchangeable */
static const DWORD DOSATTRIB_STORED = 0x2 /* HIDDEN */ | 0x4 /* SYSTEM */ | 0x20 /* ARCHIVE */ | 0x100 /* TEMPORARY */ |
                                      0x1000 /* OFFLINE */ | 0x2000 /* NOT_CONTENT_INDEXED */;
static bool read_dosattrib(const char *path, DWORD *out)
{
    char v[32];
    ssize_t n = path ? getxattr(path, "user.DOSATTRIB", v, sizeof v - 1) : -1;
    if (n <= 0) return false;
    v[n] = 0;
    unsigned long x = strtoul(v, nullptr, 0);
    *out = (DWORD)x & (DOSATTRIB_STORED | 0x1 /* READONLY, for directories */);
    return true;
}
static __thread char find_full_path[PATH_MAX];   /* the entry next_entry stat()ed, for attrs_from_stat */
static DWORD attrs_from_stat(const struct stat *st, const char *name, const char *full = nullptr)
{
    bool dir = S_ISDIR(st->st_mode);
    DWORD a = dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE, stored;
    if (read_dosattrib(full ? full : name, &stored)) a = (dir ? FILE_ATTRIBUTE_DIRECTORY : 0) | stored;
    if (!dir && !(st->st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    const char *b = name ? strrchr(name, '/') : NULL;
    b = b ? b + 1 : name;
    if (b && b[0] == '.' && strcmp(b, ".") && strcmp(b, "..")) a |= FILE_ATTRIBUTE_HIDDEN;
    return a ? a : 0x80 /* FILE_ATTRIBUTE_NORMAL */;
}

typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime; DWORD dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow; } BY_HANDLE_FILE_INFORMATION;
static WINAPI BOOL tt_GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) return FALSE;
    struct stat st; fstat(fd, &st);
    fi->dwFileAttributes = attrs_from_stat(&st, o->u.file.path);
    unix_to_ft(&st.st_ctim, &fi->ftCreationTime); unix_to_ft(&st.st_atim, &fi->ftLastAccessTime); unix_to_ft(&st.st_mtim, &fi->ftLastWriteTime);
    fi->dwVolumeSerialNumber = tt_fp::volume_serial(st.st_dev, fd, o->u.file.path); fi->nFileSizeHigh = (DWORD)(st.st_size >> 32); fi->nFileSizeLow = (DWORD)st.st_size;
    fi->nNumberOfLinks = (DWORD)st.st_nlink; fi->nFileIndexHigh = (DWORD)(st.st_ino >> 32); fi->nFileIndexLow = (DWORD)st.st_ino;
    return TRUE;
}
static WINAPI BOOL tt_GetFileTime(HANDLE h, FILETIME *c, FILETIME *a, FILETIME *w)
{
    BY_HANDLE_FILE_INFORMATION fi;
    if (!tt_GetFileInformationByHandle(h, &fi)) return FALSE;
    if (c) *c = fi.ftCreationTime; if (a) *a = fi.ftLastAccessTime; if (w) *w = fi.ftLastWriteTime;
    return TRUE;
}
/* NULL, 0 and 0xFFFFFFFF'FFFFFFFF leave a time unchanged; Linux has no settable creation time, so that one
 * is accepted without effect */
static bool ft_to_timespec(const FILETIME *f, struct timespec *t)
{
    uint64_t v = f ? (uint64_t)f->dwHighDateTime << 32 | f->dwLowDateTime : 0;
    if (!v || v == ~0ull) { t->tv_sec = 0; t->tv_nsec = UTIME_OMIT; return false; }
    const uint64_t epoch = 116444736000000000ull;
    int64_t d = (int64_t)(v - epoch);
    t->tv_sec = d / 10000000; t->tv_nsec = (long)(d % 10000000) * 100;
    if (t->tv_nsec < 0) { t->tv_nsec += 1000000000; t->tv_sec--; }
    return true;
}
static WINAPI BOOL tt_SetFileTime(HANDLE h, const FILETIME *c, const FILETIME *a, const FILETIME *w)
{
    (void)c;
    tt::Ref o = file_handle(h);
    if (!o || o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    struct timespec ts[2];
    bool any = ft_to_timespec(a, &ts[0]) | ft_to_timespec(w, &ts[1]);
    if (any && futimens(o->u.file.fd, ts)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetFileInformationByHandleEx(HANDLE h, int cls, void *buf, DWORD size)
{
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    extern bool tt_pipe_file_info(tt_object *o, int cls, void *buf, DWORD size, BOOL *ok);
    BOOL ok = TRUE;
    if (o && o->u.file.pipe && buf && tt_pipe_file_info(o.get(), cls, buf, size, &ok)) return ok;
    if (fd < 0) { if (o) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* a known class with a buffer below its fixed part: ERROR_BAD_LENGTH (was ERROR_NOT_SUPPORTED) */
    static const DWORD min_size[19] = { 40, 24, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 24 };
    if (cls >= 0 && cls < 19 && min_size[cls] && (!buf || size < min_size[cls])) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
    struct stat st; fstat(fd, &st);
    if (cls == 0 && size >= 40) {          /* FileBasicInfo */
        uint8_t *b = ((uint8_t*)buf); FILETIME ft;
        unix_to_ft(&st.st_ctim, &ft); memcpy(b, &ft, 8); unix_to_ft(&st.st_atim, &ft); memcpy(b + 8, &ft, 8);
        unix_to_ft(&st.st_mtim, &ft); memcpy(b + 16, &ft, 8); memcpy(b + 24, &ft, 8);
        *(DWORD *)(b + 32) = attrs_from_stat(&st, o->u.file.path);
    } else if (cls == 1 && size >= 24) {   /* FileStandardInfo */
        uint8_t *b = ((uint8_t*)buf);
        *(LONGLONG *)b = (st.st_blocks * 512); *(LONGLONG *)(b + 8) = st.st_size; *(DWORD *)(b + 16) = (DWORD)st.st_nlink;
        extern bool tt_share_delete_pending(tt_object *o); b[20] = tt_share_delete_pending(o.get()); b[21] = S_ISDIR(st.st_mode);
    } else if (cls == 2 && size >= 8) {    /* FileNameInfo */
        char *wp = o->u.file.path ? tt_unix_to_win(o->u.file.path) : strdup("\\");
        char *np = wp[1] == ':' ? wp + 2 : wp;
        WCHAR *w = tt_u2w(np, -1); size_t l = tt_wcslen(w) * 2;
        *(DWORD *)buf = (DWORD)l;
        if (size < 4 + l) { ok = FALSE; tt_set_last_error(ERROR_MORE_DATA); }
        else memcpy((uint8_t *)buf + 4, w, l);
        free(w); free(wp);
    } else if (cls == 18 && size >= 24) {  /* FileIdInfo */
        memset(buf, 0, 24); *(ULONGLONG *)buf = tt_fp::volume_serial(st.st_dev, o->u.file.fd, o->u.file.path); *(ULONGLONG *)((uint8_t *)buf + 8) = st.st_ino;
    } else { ok = FALSE; tt_set_last_error(ERROR_NOT_SUPPORTED); }
    return ok;
}
static DWORD nt_error(NTSTATUS st)
{
    typedef DWORD (WINAPI *conv_t)(NTSTATUS);
    static conv_t conv = (conv_t)tt_builtin_lookup("ntdll", "RtlNtStatusToDosError");
    return conv(st);
}
/* SetFileInformationByHandle: NtSetInformationFile with the matching class (ntdll.cpp). The rename
 * classes take a DOS path, made absolute here; a bare name renames within the file's directory. */
static WINAPI BOOL tt_SetFileInformationByHandle(HANDLE h, int cls, void *buf, DWORD size)
{
    struct IOSB { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } io = {};
    typedef NTSTATUS (WINAPI *set_t)(HANDLE, IOSB *, void *, ULONG, int);
    static set_t nt_set = (set_t)tt_builtin_lookup("ntdll", "NtSetInformationFile");
    int nt;
    switch (cls) {
    case 0: nt = 4; break;    /* FileBasicInfo -> FileBasicInformation */
    case 3: nt = 10; break;   /* FileRenameInfo */
    case 4: nt = 13; break;   /* FileDispositionInfo */
    case 5: nt = 19; break;   /* FileAllocationInfo */
    case 6: nt = 20; break;   /* FileEndOfFileInfo */
    case 12: nt = 43; break;  /* FileIoPriorityHintInfo */
    case 21: nt = 64; break;  /* FileDispositionInfoEx */
    case 22: nt = 65; break;  /* FileRenameInfoEx */
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!buf) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    NTSTATUS st;
    if (nt == 10 || nt == 65) {
        const size_t P = sizeof(void *);   /* FILE_RENAME_INFO: flags, RootDirectory at P, FileNameLength at 2P, FileName at 2P+4 */
        if (size < 2 * P + 4 || *(DWORD *)((uint8_t *)buf + 2 * P) > size - (2 * P + 4)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        DWORD nl = *(DWORD *)((uint8_t *)buf + 2 * P);
        std::u16string name((const char16_t *)((uint8_t *)buf + 2 * P + 4), nl / 2);
        HANDLE root = *(HANDLE *)((uint8_t *)buf + P);
        bool bare = name.find(u'\\') == std::u16string::npos && name.find(u'/') == std::u16string::npos && name.find(u':') == std::u16string::npos;
        if (!root && name.compare(0, 4, u"\\\\?\\") == 0) name = u"\\??\\" + name.substr(4);   /* \\?\C:\x */
        else if (!root && !bare && name.compare(0, 4, u"\\??\\") != 0) {
            std::u16string dos = name;
            WCHAR full[4096];
            typedef DWORD (WINAPI *gfp_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
            static gfp_t gfp = (gfp_t)tt_builtin_lookup("kernel32", "GetFullPathNameW");
            DWORD l = gfp((const WCHAR *)dos.c_str(), 4096, full, NULL);
            if (!l || l >= 4096) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
            name = u"\\??\\" + std::u16string((const char16_t *)full, l);
        }
        std::vector<uint8_t> ri(2 * P + 4 + name.size() * 2 + 2);
        memcpy(ri.data(), buf, 2 * P);
        *(DWORD *)(ri.data() + 2 * P) = (DWORD)name.size() * 2;
        memcpy(ri.data() + 2 * P + 4, name.data(), name.size() * 2);
        st = nt_set(h, &io, ri.data(), (ULONG)ri.size(), nt);
    } else st = nt_set(h, &io, buf, size, nt);
    if (st) { tt_set_last_error(nt_error(st)); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ path-based APIs */

#define PATH_API_A(name, body) static WINAPI BOOL u8_##name(LPCSTR p) { char *u = tt_win_to_unix(p); BOOL r = body; free(u); return r; }
#define PATH_API_W(name) static WINAPI BOOL tt_##name##W(LPCWSTR p) { char *a = tt_w2u(p, -1); BOOL r = u8_##name(a); free(a); return r; }

static BOOL set_err(int ok) { if (!ok) tt_set_last_error(tt_errno_to_win(errno)); return ok; }
/* share.cpp's view of attributes and directories */
DWORD tt_file_attributes(const struct stat *st, const char *path) { return attrs_from_stat(st, path); }
bool tt_dir_is_empty(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return false;
    bool empty = true;
    while (struct dirent *e = readdir(d)) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) { empty = false; break; }
    closedir(d);
    return empty;
}
/* DeleteFile and RemoveDirectory (share.cpp): a read-only file or a directory cannot be deleted
 * (ERROR_ACCESS_DENIED where unlink would succeed: it only needs a writable directory), an open
 * that does not share delete blocks it (ERROR_SHARING_VIOLATION), the name goes at once */
extern DWORD tt_share_delete_path(const char *path, bool dir);
static BOOL delete_path(const char *u, bool dir)
{
    if (!u || !*u) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    DWORD e = tt_share_delete_path(u, dir);
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
/* a device name ("C:\\dir\\nul", "CON", "lpt1"; tt_path_device) in a call that changes the namespace: it names the
 * device, not a host file of that name, so the call fails and leaves such a file alone (review 100 R3: DeleteFile,
 * MoveFile, CreateDirectory, ... deleted, renamed or made host files named nul or con). err: the error for the device. */
static bool device_refused(const char *wpath, DWORD err)
{
    char dev[8];
    int kind = tt_path_device(wpath, dev);
    if (!kind) return false;
    tt_set_last_error(kind == TT_PATH_DEVICE_NODIR ? ERROR_PATH_NOT_FOUND : err);
    return true;
}
static WINAPI BOOL u8_DeleteFile(LPCSTR p)
{
    if (device_refused(p, ERROR_ACCESS_DENIED)) return FALSE;
    char *u = tt_win_to_unix(p); BOOL r = delete_path(u, false); free(u); return r;
}
PATH_API_W(DeleteFile)
static WINAPI BOOL u8_RemoveDirectory(LPCSTR p)
{
    if (device_refused(p, 267 /* ERROR_DIRECTORY: no directory */)) return FALSE;
    char *u = tt_win_to_unix(p); BOOL r = delete_path(u, true); free(u); return r;
}
PATH_API_W(RemoveDirectory)
static WINAPI BOOL u8_CreateDirectory(LPCSTR p, void *sa)
{
    if (DWORD e = tt_sa_check(sa)) { tt_set_last_error(e); return FALSE; }
    if (device_refused(p, ERROR_ACCESS_DENIED)) return FALSE;
    char *u = tt_win_to_unix(p);
    BOOL r = mkdir(u, 0755) == 0;
    if (!r) tt_set_last_error(errno == EEXIST ? ERROR_ALREADY_EXISTS : tt_errno_to_win(errno));
    else tt_dir_created(u, sa);   /* the directory keeps what its descriptor says */
    free(u);
    return r;
}
static WINAPI BOOL tt_CreateDirectoryW(LPCWSTR p, void *sa) { char *a = tt_w2u(p, -1); BOOL r = u8_CreateDirectory(a, sa); free(a); return r; }
static WINAPI BOOL tt_CreateDirectoryExW(LPCWSTR t, LPCWSTR p, void *sa) { (void)t; return tt_CreateDirectoryW(p, sa); }

/* a device has the attributes of an empty file (Windows: FILE_ATTRIBUTE_ARCHIVE, size 0, no times); 0: not one */
static int device_attrs(const char *wpath)
{
    char dev[8];
    int kind = tt_path_device(wpath, dev);
    if (kind == TT_PATH_DEVICE_NODIR) tt_set_last_error(ERROR_PATH_NOT_FOUND);
    return kind;
}
static WINAPI DWORD u8_GetFileAttributes(LPCSTR p)
{
    if (int k = device_attrs(p)) return k == TT_PATH_DEVICE ? FILE_ATTRIBUTE_ARCHIVE : INVALID_FILE_ATTRIBUTES;
    char *u = tt_win_to_unix(p);
    struct stat st;
    if (stat(u, &st) != 0) { tt_set_last_error(tt_path_error(u, errno)); free(u); return INVALID_FILE_ATTRIBUTES; }
    DWORD a = attrs_from_stat(&st, u);
    free(u);
    return a;
}
static WINAPI DWORD tt_GetFileAttributesW(LPCWSTR p) { char *a = tt_w2u(p, -1); DWORD r = u8_GetFileAttributes(a); free(a); return r; }
/* READONLY: the write bits of files (directories keep it as an attribute, as Windows only shows it);
 * HIDDEN, SYSTEM, ARCHIVE, ...: user.DOSATTRIB. FILE_ATTRIBUTE_NORMAL clears everything. */
static WINAPI BOOL u8_SetFileAttributes(LPCSTR p, DWORD a)
{
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (device_refused(p, ERROR_ACCESS_DENIED)) return FALSE;
    char *u = tt_win_to_unix(p);
    struct stat st;
    if (!u || stat(u, &st)) { tt_set_last_error(u ? tt_path_error(u, errno) : ERROR_FILE_NOT_FOUND); free(u); return FALSE; }
    if (a == 0x80) a = 0;
    bool dir = S_ISDIR(st.st_mode);
    /* the attribute first: user.* xattrs of a file need write permission, which READONLY takes away */
    mode_t m = dir ? st.st_mode : (a & FILE_ATTRIBUTE_READONLY) ? st.st_mode & ~(mode_t)(S_IWUSR | S_IWGRP | S_IWOTH) : st.st_mode | S_IWUSR;
    bool unlock = !dir && !(st.st_mode & S_IWUSR);
    if (unlock && chmod(u, (st.st_mode | S_IWUSR) & 07777)) { tt_set_last_error(tt_errno_to_win(errno)); free(u); return FALSE; }
    DWORD keep = a & (DOSATTRIB_STORED | (dir ? FILE_ATTRIBUTE_READONLY : 0));
    char v[16];
    int n = snprintf(v, sizeof v, "0x%x", (unsigned)keep);
    int xe = setxattr(u, "user.DOSATTRIB", v, (size_t)n, 0) ? errno : 0;
    if ((m != st.st_mode || unlock) && chmod(u, m & 07777)) { tt_set_last_error(tt_errno_to_win(errno)); free(u); return FALSE; }
    free(u);
    if (xe && xe != ENOTSUP && xe != EPERM) { tt_set_last_error(tt_errno_to_win(xe)); return FALSE; }   /* no xattrs: mode bits only */
    return TRUE;
}
static WINAPI BOOL tt_SetFileAttributesW(LPCWSTR p, DWORD a)
{
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *s = tt_w2u(p, -1); BOOL r = u8_SetFileAttributes(s, a); free(s); return r;
}
typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime; DWORD nFileSizeHigh, nFileSizeLow; } WIN32_FILE_ATTRIBUTE_DATA;
static WINAPI BOOL u8_GetFileAttributesEx(LPCSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d)
{
    (void)lvl;
    if (int k = device_attrs(p)) {
        if (k != TT_PATH_DEVICE) return FALSE;
        memset(d, 0, sizeof *d); d->dwFileAttributes = FILE_ATTRIBUTE_ARCHIVE;
        return TRUE;
    }
    char *u = tt_win_to_unix(p); struct stat st;
    if (stat(u, &st) != 0) { TT_TRACE("GetFileAttributesEx(%s -> %s) failed: %s\n", p, u, strerror(errno)); tt_set_last_error(tt_path_error(u, errno)); free(u); return FALSE; }
    d->dwFileAttributes = attrs_from_stat(&st, u); free(u);
    unix_to_ft(&st.st_ctim, &d->ftCreationTime); unix_to_ft(&st.st_atim, &d->ftLastAccessTime); unix_to_ft(&st.st_mtim, &d->ftLastWriteTime);
    d->nFileSizeHigh = (DWORD)(st.st_size >> 32); d->nFileSizeLow = (DWORD)st.st_size;
    return TRUE;
}
static WINAPI BOOL tt_GetFileAttributesExW(LPCWSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d) { char *a = tt_w2u(p, -1); BOOL r = u8_GetFileAttributesEx(a, lvl, d); free(a); return r; }

/* MoveFileEx: an open of the source for DELETE sharing everything, then FileRenameInformation
 * (share.cpp: ERROR_SHARING_VIOLATION when an open of the source does not share delete,
 * ERROR_ACCESS_DENIED when the replaced target is open); MOVEFILE_COPY_ALLOWED copies across
 * file systems. No new name: DeleteFile. */
extern NTSTATUS tt_share_rename(const char *src, tt_object *o, const char *dst, ULONG flags);
static WINAPI BOOL u8_CopyFile(LPCSTR a, LPCSTR b, BOOL fail);
static WINAPI BOOL u8_MoveFileEx(LPCSTR a, LPCSTR b, DWORD flags)
{
    if (!a) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (device_refused(a, ERROR_ACCESS_DENIED) || (b && device_refused(b, ERROR_ACCESS_DENIED))) return FALSE;
    if (!b) { char *ua = tt_win_to_unix(a); BOOL ok = delete_path(ua, false); free(ua); return ok; }
    char *ua = tt_win_to_unix(a), *ub = tt_win_to_unix(b);
    NTSTATUS st = tt_share_rename(ua, NULL, ub, flags & 1 /* REPLACE_EXISTING */);
    free(ua); free(ub);
    if (st == (NTSTATUS)0xC00000D4 /* NOT_SAME_DEVICE */ && (flags & 2 /* MOVEFILE_COPY_ALLOWED */))
        return u8_CopyFile(a, b, !(flags & 1)) && u8_DeleteFile(a);
    if (st) { tt_set_last_error(nt_error(st)); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_MoveFileExW(LPCWSTR a, LPCWSTR b, DWORD f) { char *x = tt_w2u(a, -1), *y = tt_w2u(b, -1); BOOL r = u8_MoveFileEx(x, y, f); free(x); free(y); return r; }
static WINAPI BOOL tt_MoveFileW(LPCWSTR a, LPCWSTR b) { return tt_MoveFileExW(a, b, 0); }
/* ReplaceFile: the replaced file (which must exist) optionally moves to the backup name, then
 * the replacement takes its place. Both steps are renames, so the replace itself is atomic. */
static WINAPI BOOL u8_ReplaceFile(LPCSTR replaced, LPCSTR replacement, LPCSTR backup, DWORD flags, void *x, void *y)
{
    (void)flags; (void)x; (void)y;
    if (!replaced || !replacement) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *ud = tt_win_to_unix(replaced), *us = tt_win_to_unix(replacement), *ub = backup ? tt_win_to_unix(backup) : NULL;
    BOOL ok = FALSE;
    if (access(ud, F_OK) != 0 || access(us, F_OK) != 0) tt_set_last_error(ERROR_FILE_NOT_FOUND);
    else if (ub && rename(ud, ub) != 0) tt_set_last_error(ERROR_UNABLE_TO_MOVE_REPLACEMENT);
    else if (rename(us, ud) != 0) tt_set_last_error(ub ? ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 : ERROR_UNABLE_TO_MOVE_REPLACEMENT);
    else ok = TRUE;
    free(ud); free(us); free(ub);
    return ok;
}
static WINAPI BOOL tt_ReplaceFileW(LPCWSTR replaced, LPCWSTR replacement, LPCWSTR backup, DWORD flags, void *x, void *y)
{
    char *a = replaced ? tt_w2u(replaced, -1) : NULL, *b = replacement ? tt_w2u(replacement, -1) : NULL, *c = backup ? tt_w2u(backup, -1) : NULL;
    BOOL r = u8_ReplaceFile(a, b, c, flags, x, y);
    free(a); free(b); free(c);
    return r;
}
/* CopyFile(Ex): the source opened for reading sharing everything, the target for writing sharing
 * read and write (so share modes of other opens apply: ERROR_SHARING_VIOLATION), the same file
 * twice is ERROR_SHARING_VIOLATION. The copy keeps the last-write time and the attributes (a
 * read-only source makes a read-only copy). CopyFileEx calls the progress routine per chunk:
 * PROGRESS_CANCEL deletes the target, PROGRESS_STOP keeps it, both fail with ERROR_REQUEST_ABORTED,
 * PROGRESS_QUIET stops the calls; *cancel set to TRUE cancels. */
typedef DWORD (WINAPI *copy_progress_t)(LARGE_INTEGER_ total, LARGE_INTEGER_ done, LARGE_INTEGER_ stream_size, LARGE_INTEGER_ stream_done,
                                        DWORD stream, DWORD reason, HANDLE src, HANDLE dst, void *data);
static BOOL copy_file(const char *a, const char *b, DWORD flags, copy_progress_t progress, void *data, BOOL *cancel)
{
    if (!a || !b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HANDLE h1 = create_file(a, GENERIC_READ, 7, OPEN_EXISTING, 0);
    if (h1 == INVALID_HANDLE_VALUE) return FALSE;
    tt::Ref s = tt::handle(h1, TT_OBJ_FILE);
    struct stat ss;
    if (!s || s->u.file.fd < 0 || fstat(s->u.file.fd, &ss) || S_ISDIR(ss.st_mode)) { tt_handle_close(h1); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    char *ub = tt_win_to_unix(b);
    struct stat ds;
    bool same = ub && !stat(ub, &ds) && ds.st_dev == ss.st_dev && ds.st_ino == ss.st_ino;
    free(ub);
    if (same) { tt_handle_close(h1); tt_set_last_error(32 /* ERROR_SHARING_VIOLATION */); return FALSE; }
    HANDLE h2 = create_file(b, GENERIC_WRITE, 3, (flags & 1 /* COPY_FILE_FAIL_IF_EXISTS */) ? CREATE_NEW : CREATE_ALWAYS, 0);
    if (h2 == INVALID_HANDLE_VALUE) { DWORD e = tt_get_last_error(); tt_handle_close(h1); tt_set_last_error(e); return FALSE; }
    tt::Ref d = tt::handle(h2, TT_OBJ_FILE);
    int in = s->u.file.fd, out = d->u.file.fd;
    DWORD err = 0;
    uint64_t total = (uint64_t)ss.st_size, done = 0;
    auto report = [&](DWORD reason) -> bool {
        if (cancel && *(volatile BOOL *)cancel) { err = 1235 /* ERROR_REQUEST_ABORTED */; return false; }
        if (!progress) return true;
        LARGE_INTEGER_ t, n; t.QuadPart = (LONGLONG)total; n.QuadPart = (LONGLONG)done;
        DWORD r = progress(t, n, t, n, 1, reason, h1, h2, data);
        if (r == 3 /* PROGRESS_QUIET */) progress = nullptr;
        else if (r == 1 /* PROGRESS_CANCEL */ || r == 2 /* PROGRESS_STOP */) { err = r == 1 ? 1235 : 1235 | 0x80000000u; return false; }
        return true;
    };
    lseek(in, 0, SEEK_SET);
    if (report(1 /* CALLBACK_STREAM_SWITCH */)) {
        char *buf = (char *)malloc(1 << 20);
        for (;;) {
            ssize_t n;
            do n = read(in, buf, 1 << 20); while (n < 0 && errno == EINTR);
            if (n < 0) { err = tt_errno_to_win(errno); break; }
            if (!n) break;
            for (ssize_t off = 0; off < n; ) {
                ssize_t w = write(out, buf + off, (size_t)(n - off));
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { err = w < 0 ? tt_errno_to_win(errno) : 112 /* ERROR_DISK_FULL */; break; }
                off += w;
            }
            if (err) break;
            done += (uint64_t)n;
            if (!report(0 /* CALLBACK_CHUNK_FINISHED */)) break;
        }
        free(buf);
    }
    bool keep = !err || err == (1235 | 0x80000000u);
    err &= 0x7FFFFFFF;
    if (keep) {   /* the source's last-write time and attributes */
        struct timespec ts[2] = { ss.st_atim, ss.st_mtim };
        futimens(out, ts);
        char v[32]; ssize_t xl = fgetxattr(in, "user.DOSATTRIB", v, sizeof v);
        if (xl > 0) fsetxattr(out, "user.DOSATTRIB", v, (size_t)xl, 0);
        if (!(ss.st_mode & S_IWUSR)) fchmod(out, ss.st_mode & 0555 & 07777);
    } else d->u.file.delete_on_close = true;   /* PROGRESS_CANCEL / failure: the partial copy goes */
    tt_handle_close(h1); tt_handle_close(h2);
    if (err) { tt_set_last_error(err); return FALSE; }
    char *u = tt_win_to_unix(b); tt_shortcuts_changed_unix(u); free(u);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL u8_CopyFile(LPCSTR a, LPCSTR b, BOOL fail) { return copy_file(a, b, fail ? 1 : 0, nullptr, nullptr, nullptr); }
static WINAPI BOOL tt_CopyFileW(LPCWSTR a, LPCWSTR b, BOOL f) { tt::U8 x(a), y(b); return copy_file(x, y, f ? 1 : 0, nullptr, nullptr, nullptr); }
static WINAPI BOOL tt_CopyFileExW(LPCWSTR a, LPCWSTR b, copy_progress_t p, void *d, BOOL *c, DWORD f) { tt::U8 x(a), y(b); return copy_file(x, y, f, p, d, c); }
static WINAPI BOOL tt_CopyFileExA(LPCSTR a, LPCSTR b, copy_progress_t p, void *d, BOOL *c, DWORD f) { tt::AU x(a, tt_file_cp()), y(b, tt_file_cp()); return copy_file(x, y, f, p, d, c); }
/* CopyFile2: CopyFileEx with an HRESULT; the COPYFILE2 progress callback is not called (no chunks reported) */
typedef struct { DWORD dwSize, dwCopyFlags; BOOL *pfCancel; void *pProgressRoutine, *pvCallbackContext; } COPYFILE2_EXTENDED_PARAMETERS_;
static WINAPI LONG tt_CopyFile2(LPCWSTR a, LPCWSTR b, COPYFILE2_EXTENDED_PARAMETERS_ *ep)
{
    tt::U8 x(a), y(b);
    if (copy_file(x, y, ep ? ep->dwCopyFlags : 0, nullptr, nullptr, ep ? ep->pfCancel : nullptr)) return 0;
    return (LONG)(0x80070000u | (tt_get_last_error() & 0xFFFF));   /* HRESULT_FROM_WIN32 */
}

/* ------------------------------------------------------------------ directories */

static WINAPI DWORD u8_GetCurrentDirectory(DWORD n, LPSTR buf)
{
    char *w = tt_cwd_get(); if (!w) return 0;
    DWORD l = (DWORD)strlen(w);
    if (l >= n) { free(w); return l + 1; }
    memcpy(buf, w, l + 1); free(w);
    return l;
}
static WINAPI DWORD tt_GetCurrentDirectoryW(DWORD n, LPWSTR buf)
{
    char tmp[PATH_MAX + 8]; DWORD l = u8_GetCurrentDirectory(sizeof tmp, tmp);
    if (!l) return 0;
    WCHAR *w = tt_u2w(tmp, -1); l = (DWORD)tt_wcslen(w);
    if (l >= n) { free(w); return l + 1; }
    memcpy(buf, w, (l + 1) * 2); free(w);
    return l;
}
DWORD tt_cwd_w(DWORD n, WCHAR *buf) { return tt_GetCurrentDirectoryW(n, buf); }   /* (rtl_path.cpp) */
DWORD tt_rtl_full_path(const WCHAR *name, ULONG size, WCHAR *buf, WCHAR **file_part, ULONG *type_out);   /* rtl_path.cpp */
static void full_path(const char *in, char *out, size_t n);
/* a 32-bit process keeps the Windows string (C:\windows\system32 is not reported as the SysWOW64 that
 * redirection made of it, and relative names resolve through the string with the redirection state
 * of the moment: tt_win_to_unix) */
static WINAPI BOOL u8_SetCurrentDirectory(LPCSTR p)
{
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char full[PATH_MAX * 2] = "";
    if (!TT_64) full_path(p, full, sizeof full);
    char *u = tt_win_to_unix(TT_64 || !full[0] ? p : full);
    BOOL r = set_err(u && chdir(u) == 0);
    free(u);
    if (r && !TT_64 && full[0] && full[1] == ':') {
        size_t l = strlen(full);
        while (l > 3 && full[l - 1] == '\\') full[--l] = 0;
        char host[PATH_MAX];
        if (getcwd(host, sizeof host)) tt_cwd_set(full, host);
    }
    return r;
}
static WINAPI BOOL tt_SetCurrentDirectoryW(LPCWSTR p) { char *a = tt_w2u(p, -1); BOOL r = u8_SetCurrentDirectory(a); free(a); return r; }

static DWORD copy_out_u8(const char *s, LPSTR buf, DWORD n) { DWORD l = (DWORD)strlen(s); if (l >= n) return l + 1; memcpy(buf, s, l + 1); return l; }
/* a UTF-8 path from Titania's internals in a file function's ANSI (or OEM) buffer: its length, or the
 * size needed with the NUL */
static DWORD copy_out_a(const char *s, LPSTR buf, DWORD n) { tt::UA a(s, tt_file_cp()); return copy_out_u8(a, buf, n); }
static DWORD copy_out_w(const char *s, LPWSTR buf, DWORD n) { WCHAR *w = tt_u2w(s, -1); DWORD l = (DWORD)tt_wcslen(w); if (l >= n) { free(w); return l + 1; } memcpy(buf, w, (l + 1) * 2); free(w); return l; }

static WINAPI DWORD u8_GetTempPath(DWORD n, LPSTR buf) { char *t = tt_env_get("TEMP"); char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\", t ? t : "C:\\windows\\temp"); free(t); return copy_out_u8(p, buf, n); }
static WINAPI DWORD tt_GetTempPathW(DWORD n, LPWSTR buf) { char p[MAX_PATH]; u8_GetTempPath(sizeof p, p); return copy_out_w(p, buf, n); }
static WINAPI DWORD tt_GetTempPath2W(DWORD n, LPWSTR buf) { return tt_GetTempPathW(n, buf); }
/* GetTempFileName (B2): the name is built in a MAX_PATH buffer: a directory longer than MAX_PATH - 14
 * fails with ERROR_BUFFER_OVERFLOW (Windows; it used to overflow a stack buffer). With unique == 0 the
 * numbers are tried until CREATE_NEW makes a file (bug: one try, the number was returned even when the
 * file existed); 0 and the error on every failure. A missing directory: ERROR_DIRECTORY (Wine's path.c) */
static unsigned tmpname_counter;
static UINT u16_GetTempFileName(LPCWSTR dir, LPCWSTR pre, UINT unique, WCHAR *out, bool *created)
{
    *created = false;
    if (!dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    size_t dl = tt_wcslen(dir);
    bool sep = dl && dir[dl - 1] == '\\';
    if (dl > MAX_PATH - 14) { tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */); return 0; }   /* (the name then always fits) */
    {
        char *d = tt_w2u(dir, -1);
        DWORD a = d ? u8_GetFileAttributes(d) : INVALID_FILE_ATTRIBUTES;
        free(d);
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { tt_set_last_error(267 /* ERROR_DIRECTORY */); return 0; }
    }
    WCHAR name[MAX_PATH], *p = name + dl;
    memcpy(name, dir, dl * sizeof(WCHAR));
    if (!sep) *p++ = '\\';
    for (int i = 0; pre && i < 3 && pre[i]; i++) *p++ = pre[i];
    auto put = [&](unsigned u) {
        static const char hex[] = "0123456789ABCDEF";
        for (int i = 0; i < 4; i++) p[i] = hex[(u >> (12 - 4 * i)) & 15];
        p[4] = '.'; p[5] = 't'; p[6] = 'm'; p[7] = 'p'; p[8] = 0;
    };
    unique &= 0xFFFF;
    if (unique) { put(unique); memcpy(out, name, ((p - name) + 9) * sizeof(WCHAR)); return unique; }
    /* 1..0xFFFF without a gap or a double: consecutive calls start at consecutive numbers (bug: "& 0xFFFF", then 0 -> 1,
     * so the call that wrapped to 0 started at the number a call before it had) */
    unsigned start = ((((unsigned)getpid() << 8) + __atomic_add_fetch(&tmpname_counter, 1, __ATOMIC_RELAXED)) % 0xFFFF) + 1;
    unsigned u = start;
    for (;;) {
        put(u);
        char *n = tt_w2u(name, -1);
        HANDLE h = n ? create_file(n, GENERIC_WRITE, 0, CREATE_NEW, 0) : INVALID_HANDLE_VALUE;
        free(n);
        if (h != INVALID_HANDLE_VALUE) { tt_handle_close(h); break; }
        DWORD e = n ? tt_get_last_error() : ERROR_NOT_ENOUGH_MEMORY;
        if (e != ERROR_FILE_EXISTS && e != ERROR_ALREADY_EXISTS && e != 32 /* ERROR_SHARING_VIOLATION */) { tt_set_last_error(e); return 0; }
        if (++u > 0xFFFF) u = 1;
        if (u == start) { tt_set_last_error(ERROR_FILE_EXISTS); return 0; }   /* all 65535 taken */
    }
    *created = true;
    memcpy(out, name, ((p - name) + 9) * sizeof(WCHAR));
    return u;
}
static WINAPI UINT tt_GetTempFileNameW(LPCWSTR dir, LPCWSTR pre, UINT unique, LPWSTR out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool created;
    return u16_GetTempFileName(dir, pre, unique, out, &created);
}
static WINAPI UINT tt_GetWindowsDirectoryA(LPSTR b, UINT n) { return copy_out_a("C:\\windows", b, n); }
static WINAPI UINT tt_GetWindowsDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows", b, n); }
static WINAPI UINT tt_GetSystemDirectoryA(LPSTR b, UINT n) { return copy_out_a("C:\\windows\\system32", b, n); }
static WINAPI UINT tt_GetSystemDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows\\system32", b, n); }
static WINAPI UINT tt_GetSystemWindowsDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows", b, n); }
/* 64-bit Windows has a SysWOW64 directory for 32-bit system files (both kinds of process see it). */
static WINAPI UINT tt_GetSystemWow64DirectoryW(LPWSTR b, UINT n)
{
    static const char16_t dir[] = u"C:\\windows\\SysWOW64";
    UINT len = (UINT)(sizeof dir / 2 - 1);
    if (!b || n <= len) return len + 1;
    memcpy(b, dir, sizeof dir);
    return len;
}
static WINAPI UINT tt_GetSystemWow64DirectoryA(LPSTR b, UINT n)
{
    static const char dir[] = "C:\\windows\\SysWOW64";
    UINT len = (UINT)(sizeof dir - 1);
    if (!b || n <= len) return len + 1;
    memcpy(b, dir, sizeof dir);
    return len;
}
/* WOW64 file-system redirection (tt_win_to_unix): a 32-bit process sees SysWOW64 as system32 unless
 * the thread turned that off. The "old value" is the previous state (1 = redirection was off). A
 * 64-bit process is not a WOW64 process: as on Windows (ntdll's STATUS_NOT_IMPLEMENTED), the three
 * calls fail with ERROR_INVALID_FUNCTION and leave the old value alone; programs take that as "not
 * WOW64". */
static WINAPI BOOL tt_Wow64DisableWow64FsRedirection(void **old)
{
    if (TT_64) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    if (!old) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    *old = (void *)(uintptr_t)tt_wow64_fsredir_off;
    tt_wow64_fsredir_off = true;
    return TRUE;
}
static WINAPI BOOL tt_Wow64RevertWow64FsRedirection(void *old)
{
    if (TT_64) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    tt_wow64_fsredir_off = old != NULL;
    return TRUE;
}
static WINAPI BOOLEAN tt_Wow64EnableWow64FsRedirection(BOOLEAN on)
{
    if (TT_64) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    tt_wow64_fsredir_off = !on;
    return TRUE;
}

/* RtlGetFullPathName_U (rtl_path.cpp) on UTF-8; "" when there is none or it does not fit.
 * (Bug: an own normalisation: trailing dots and spaces were kept ("foo." stayed "foo."), device names
 * ("C:\\dir\\nul", "COM1") became paths, "\\\\.\\" paths were not normalised, ".." went above a UNC share,
 * "C:foo" ignored the "=C:" variable, results were cut at 1040 bytes.) */
WCHAR *tt_rtl_full_alloc(const WCHAR *name, size_t *file_off);   /* rtl_path.cpp */
static WCHAR *full_path_w(const WCHAR *in, WCHAR **file_part)
{
    size_t fo;
    WCHAR *f = tt_rtl_full_alloc(in, &fo);
    if (file_part) *file_part = f && fo != (size_t)-1 ? f + fo : NULL;
    return f;
}
static void full_path(const char *in, char *out, size_t n)
{
    out[0] = 0;
    WCHAR *w = tt_u2w(in, -1);
    WCHAR *f = w ? full_path_w(w, NULL) : NULL;
    char *u = f ? tt_w2u(f, -1) : NULL;
    if (u && strlen(u) < n) memcpy(out, u, strlen(u) + 1);
    free(u); free(f); free(w);
}
/* in the file functions' code page: a backslash may be a DBCS trail byte, so the file part is found
 * by character */
static WINAPI DWORD tt_GetFullPathNameA(LPCSTR in, DWORD n, LPSTR buf, LPSTR *file)
{
    if (!in || !*in) return 0;   /* buffer, file part and last error untouched */
    tt::AU u(in, tt_file_cp());
    WCHAR *fpw = NULL, *w = tt_u2w(u, -1), *f = w ? full_path_w(w, &fpw) : NULL;
    free(w);
    if (!f) return 0;
    bool has_file = fpw != NULL;
    char *full = tt_w2u(f, -1);
    free(f);
    DWORD r = full ? copy_out_a(full, buf, n) : 0;
    free(full);
    if (file && r && r < n) {
        char *s = NULL;
        for (char *p = buf; *p; p = (char *)tt_cp_next_char(tt_file_cp(), p)) if (*p == '\\') s = p;
        *file = has_file && s && s[1] ? s + 1 : NULL;   /* (none for a root, a device, "\\\\server\\share") */
    }
    return r;
}
/* RtlGetFullPathName_U in characters */
static WINAPI DWORD tt_GetFullPathNameW(LPCWSTR in, DWORD n, LPWSTR buf, LPWSTR *file)
{
    if (!in || !*in) return 0;   /* buffer, file part and last error untouched (Windows 8 on) */
    ULONG bytes = n > 0x7FFFFFFE ? 0xFFFFFFFC : n * 2;
    DWORD r = tt_rtl_full_path(in, bytes, buf, file, NULL) / 2;
    if (tt_debug > 1 && r && r < n) { char *a = tt_w2u(in, -1), *b = tt_w2u(buf, -1); TT_TRACE("GetFullPathNameW(%s, %u) -> %s\n", a, n, b); free(a); free(b); }
    return r;
}
static WINAPI DWORD tt_GetLongPathNameW(LPCWSTR s, LPWSTR d, DWORD n) { DWORD l = (DWORD)tt_wcslen(s); if (l >= n) return l + 1; memmove(d, s, (l + 1) * 2); return l; }
static WINAPI DWORD tt_GetShortPathNameW(LPCWSTR s, LPWSTR d, DWORD n) { return tt_GetLongPathNameW(s, d, n); }
static WINAPI DWORD tt_GetLongPathNameA(LPCSTR s, LPSTR d, DWORD n) { return copy_out_u8(s, d, n); }   /* already in the caller's code page */
/* drives: C: (drive_c), Z: (the host's /) and every prefix dosdevices/<letter>: link that leads to a directory */
static bool drive_present(int i)
{
    if (i == 2 || i == 25) return true;
    char link[PATH_MAX]; struct stat st;
    snprintf(link, sizeof link, "%s/dosdevices/%c:", tt_prefix, 'a' + i);
    return !stat(link, &st) && S_ISDIR(st.st_mode);
}
static WINAPI DWORD tt_GetLogicalDrives(void)
{
    DWORD m = 0;
    for (int i = 0; i < 26; i++) if (drive_present(i)) m |= 1u << i;
    return m;
}
/* the type of the volume a host directory is on: network file systems are DRIVE_REMOTE, optical ones
 * DRIVE_CDROM, a file system on a block device the kernel marks removable (USB sticks, SD cards)
 * DRIVE_REMOVABLE, anything else DRIVE_FIXED (tmpfs too: Windows has no RAM disks by default; file systems
 * without a block device of their own, such as btrfs subvolumes, overlay or fuse, are fixed) */
static UINT unix_drive_type(const char *u)
{
    struct statfs fs; struct stat st;
    if (statfs(u, &fs) || stat(u, &st)) return 1;
    switch ((unsigned long)fs.f_type) {
    case 0x6969: case 0x517B: case 0xFF534D42: case 0xFE534D42: case 0x01021997: case 0x564C: case 0x6B414653: case 0x00C36400:
        return 4;   /* NFS, SMB, CIFS, SMB2, 9p, NCP, AFS, Ceph */
    case 0x9660: case 0x15013346:
        return 5;   /* ISO 9660, UDF */
    }
    if (!major(st.st_dev)) return 3;   /* anonymous device: no block device behind it */
    char sys[96], val[8] = "";
    for (int up = 0; up < 2; up++) {   /* a partition's flag is on its disk */
        snprintf(sys, sizeof sys, "/sys/dev/block/%u:%u/%sremovable", major(st.st_dev), minor(st.st_dev), up ? "../" : "");
        int fd = open(sys, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, val, sizeof val - 1);
        close(fd);
        if (n > 0 && val[0] == '1') return 2;
        if (n > 0) break;
    }
    return 3;
}
/* GetDriveType takes a root directory: "X:\", "X:" or "\" (the current drive). DRIVE_NO_ROOT_DIR (1) for a
 * drive letter without a drive and for anything that is not a root ("C:\Windows", relative paths, "C",
 * "") as on Windows (bug: a directory returned its volume's type); NULL is the current directory's drive.
 * C: (the prefix, Windows' system drive) and Z: (the host's /) are always DRIVE_FIXED: no Windows has a
 * removable or network system drive, and installers refuse one (bug: a prefix on NFS or a USB stick made
 * C: DRIVE_REMOTE/DRIVE_REMOVABLE). The other drives (dosdevices links) get their volume's type. */
static WINAPI UINT tt_GetDriveTypeW(LPCWSTR r)
{
    WCHAR cur[MAX_PATH * 4];
    if (!r) {
        DWORD n = tt_GetCurrentDirectoryW(MAX_PATH * 4, cur);
        if (!n || n >= MAX_PATH * 4) return 0;   /* DRIVE_UNKNOWN */
        if (cur[0] && cur[1] == ':') cur[3] = 0;
        r = cur;
    }
    const WCHAR *p = r;
    if (p[0] == '\\' && p[1] == '\\' && (p[2] == '?' || p[2] == '.') && p[3] == '\\') p += 4;
    WCHAR here[4];
    if ((p[0] == '\\' || p[0] == '/') && !p[1]) {   /* the current drive's root */
        DWORD n = tt_GetCurrentDirectoryW(MAX_PATH * 4, cur);
        if (!n || n >= MAX_PATH * 4 || cur[1] != ':') return 1;
        here[0] = cur[0]; here[1] = ':'; here[2] = '\\'; here[3] = 0;
        p = here;
    }
    bool letter = ((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':';
    if (!letter || !(!p[2] || ((p[2] == '\\' || p[2] == '/') && !p[3]))) return 1;   /* not a root directory */
    int d = (p[0] | 0x20) - 'a';
    if (!drive_present(d)) return 1;
    if (d == 2 || d == 25) return 3;   /* C:, Z: */
    char root[] = "C:\\";
    root[0] = (char)('A' + d);
    char *u = tt_win_to_unix(root);
    UINT t = u ? unix_drive_type(u) : 1;
    free(u);
    return t;
}
/* the root in the file code page (bug: read as UTF-8, a 1252 or Shift-JIS directory was "no root dir") */
static WINAPI UINT tt_GetDriveTypeA(LPCSTR r) { WCHAR *w = r ? tt_a2w(r, -1, tt_file_cp()) : NULL; UINT t = tt_GetDriveTypeW(w); free(w); return t; }
static WINAPI BOOL tt_GetDiskFreeSpaceExW(LPCWSTR p, ULONGLONG *avail, ULONGLONG *total, ULONGLONG *free_)
{
    char *a = tt_w2u(p ? p : (LPCWSTR)u"C:\\", -1); char *u = tt_win_to_unix(a); free(a);
    struct statvfs s; int r = statvfs(u, &s); free(u);
    if (r) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    if (avail) *avail = (ULONGLONG)s.f_bavail * s.f_frsize;
    if (total) *total = (ULONGLONG)s.f_blocks * s.f_frsize;
    if (free_) *free_ = (ULONGLONG)s.f_bfree * s.f_frsize;
    return TRUE;
}
static WINAPI BOOL tt_GetDiskFreeSpaceExA(LPCSTR p, ULONGLONG *a, ULONGLONG *t, ULONGLONG *f) { WCHAR *w = p ? tt_a2w(p, -1, tt_file_cp()) : NULL; BOOL r = tt_GetDiskFreeSpaceExW(w, a, t, f); free(w); return r; }
/* GetVolumeInformation: a drive's root ("C:\\", "\\\\?\\C:\\", its "\\\\?\\Volume{GUID}\\" name; NULL: the current drive's).
 * The serial is the one the file APIs report for files on the volume (src/fingerprint.cpp; bug: 0x48434C4E for
 * every drive of every machine while GetFileInformationByHandle said st_dev). No trailing backslash:
 * ERROR_INVALID_NAME; a directory below the root: ERROR_DIR_NOT_ROOT; no such drive: ERROR_PATH_NOT_FOUND. */
static __attribute__((noinline)) bool volume_root(LPCWSTR r, int *drive)
{
    WCHAR cur[MAX_PATH * 4];
    if (!r) {
        DWORD n = tt_GetCurrentDirectoryW(MAX_PATH * 4, cur);
        if (!n || n >= MAX_PATH * 4 || cur[1] != ':') { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
        cur[3] = 0; r = cur;
    }
    const WCHAR *p = r;
    if (p[0] == '\\' && p[1] == '\\' && (p[2] == '?' || p[2] == '.') && p[3] == '\\') {
        p += 4;
        static const char vol[] = "Volume{";   /* GetVolumeNameForVolumeMountPoint's names: the drive with that GUID */
        size_t i = 0; while (vol[i] && (p[i] | 0x20) == (vol[i] | 0x20)) i++;
        if (!vol[i]) {
            const WCHAR *e = p + i; while (*e && *e != '}') e++;
            if (e[0] == '}' && !e[1]) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return false; }   /* no trailing backslash */
            std::string g = "{";
            for (const WCHAR *c = p + i; c < e && g.size() < 40; c++) g += (char)(*c < 0x80 ? *c : '?');
            g += '}';
            char l = e[0] == '}' && e[1] == '\\' && !e[2] && g.size() == 38 ? tt_fp::volume_letter(g) : 0;
            if (l) { *drive = l - 'A'; if (!drive_present(*drive)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; } return true; }
            tt_set_last_error(ERROR_PATH_NOT_FOUND); return false;
        }
    }
    bool letter = ((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':';
    if (!letter) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    if (p[2] != '\\' && p[2] != '/') { tt_set_last_error(p[2] ? 144 /* ERROR_DIR_NOT_ROOT */ : 123 /* ERROR_INVALID_NAME */); return false; }
    if (p[3]) { tt_set_last_error(144 /* ERROR_DIR_NOT_ROOT */); return false; }
    *drive = (p[0] | 0x20) - 'a';
    if (!drive_present(*drive)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    return true;
}
static __attribute__((noinline)) DWORD drive_serial(int d)
{
    char root[] = "C:\\"; root[0] = (char)('A' + d);
    char *u = tt_win_to_unix(root);
    struct stat st;
    DWORD s = u && !stat(u, &st) ? tt_fp::volume_serial(st.st_dev, -1, u) : 0;
    free(u);
    return s;
}
static WINAPI BOOL tt_GetVolumeInformationW(LPCWSTR r, LPWSTR name, DWORD nl, DWORD *serial, DWORD *maxc, DWORD *flags, LPWSTR fs, DWORD fl)
{
    int d;
    if (!volume_root(r, &d)) return FALSE;
    if (name && nl) name[0] = 0;
    if (serial) *serial = drive_serial(d);
    if (maxc) *maxc = 255; if (flags) *flags = 0x3;
    if (fs && fl >= 5) { const char *n = "NTFS"; for (int i = 0; i < 5; i++) fs[i] = (WCHAR)n[i]; }
    return TRUE;
}

/* ------------------------------------------------------------------ FindFirstFile */

typedef struct {
    DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1; char cFileName[MAX_PATH]; char cAlternateFileName[14];
} WIN32_FIND_DATAA;
typedef struct {
    DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1; WCHAR cFileName[MAX_PATH]; WCHAR cAlternateFileName[14];
} WIN32_FIND_DATAW;

static bool find_next(tt_object *o, char *name, size_t n, struct stat *st)
{
    struct dirent *de;
    if (!o->u.find.dir) return false;   /* a FindFirstStreamW handle */
    while ((de = readdir(((DIR*)o->u.find.dir)))) {
        if (fnmatch(o->u.find.pattern, de->d_name, FNM_CASEFOLD) != 0 &&
            !(!strcmp(o->u.find.pattern, "*.*")) ) continue;
        snprintf(name, n, "%s", de->d_name);
        char full[PATH_MAX]; snprintf(full, sizeof full, "%s/%s", o->u.find.dirpath, de->d_name);
        if (stat(full, st) != 0) memset(st, 0, sizeof *st);
        snprintf(find_full_path, sizeof find_full_path, "%s", full);
        return true;
    }
    return false;
}
static void fill_find_meta(WIN32_FIND_DATAA *fd, const char *name, const struct stat *st)
{
    memset(fd, 0, sizeof *fd);
    fd->dwFileAttributes = attrs_from_stat(st, name, find_full_path);
    unix_to_ft(&st->st_ctim, &fd->ftCreationTime); unix_to_ft(&st->st_atim, &fd->ftLastAccessTime); unix_to_ft(&st->st_mtim, &fd->ftLastWriteTime);
    fd->nFileSizeHigh = (DWORD)(st->st_size >> 32); fd->nFileSizeLow = (DWORD)st->st_size;
}
/* the name in the file functions' code page (characters it lacks become best fit or '?', as on Windows) */
static void fill_find_a(WIN32_FIND_DATAA *fd, const char *name, const struct stat *st)
{
    fill_find_meta(fd, name, st);
    if (tt_cp_is_utf8(tt_file_cp())) snprintf(fd->cFileName, MAX_PATH, "%s", name);
    else { tt::A16 w(name, -1, 65001); int k = tt_utf16_to_mb(tt_file_cp(), w, -1, fd->cFileName, MAX_PATH); if (k < 0) fd->cFileName[MAX_PATH - 1] = 0; }
}
static void fill_find_w(WIN32_FIND_DATAW *fd, const char *name, const struct stat *st)
{
    WIN32_FIND_DATAA a; fill_find_meta(&a, name, st);
    memset(fd, 0, sizeof *fd);
    memcpy(fd, &a, offsetof(WIN32_FIND_DATAA, cFileName));
    tt_utf8_to_utf16(name, -1, fd->cFileName, MAX_PATH - 1);
}

/* FindFirstFile on a device name: one entry, the name as given, the attributes of an empty file (Windows) */
static tt_object *find_device(const char *wpat, char *name, size_t n, bool *is_dev)
{
    char dev[8];
    *is_dev = false;
    int kind = tt_path_device(wpat, dev);
    if (!kind) return NULL;
    *is_dev = true;
    if (kind == TT_PATH_DEVICE_NODIR) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return NULL; }
    const char *c = wpat;
    for (const char *q = wpat; *q; q++) if (*q == '\\' || *q == '/' || (*q == ':' && q == wpat + 1)) c = q + 1;
    size_t l = 0;
    while (c[l] && c[l] != '.' && c[l] != ':' && c[l] != ' ' && l + 1 < n) { name[l] = c[l]; l++; }
    name[l] = 0;
    return tt_object_new(TT_OBJ_FIND);   /* no directory: FindNextFile has nothing more */
}
static tt_object *find_open(const char *wpat)
{
    char tmp[PATH_MAX]; snprintf(tmp, sizeof tmp, "%s", wpat);
    char *sep = strrchr(tmp, '\\'); char *sep2 = strrchr(tmp, '/'); if (sep2 > sep) sep = sep2;
    const char *pat; char dir[PATH_MAX];
    if (sep) { *sep = 0; pat = sep + 1; snprintf(dir, sizeof dir, "%s", tmp[0] ? tmp : "\\"); if (strlen(dir) == 2 && dir[1] == ':') strcat(dir, "\\"); }
    else { pat = tmp; snprintf(dir, sizeof dir, "."); }
    char *ud = tt_win_to_unix(dir);
    DIR *d = opendir(ud);
    if (!d) { tt_set_last_error(errno == ENOENT ? ERROR_PATH_NOT_FOUND : tt_errno_to_win(errno)); free(ud); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_FIND);
    o->u.find.dir = d; o->u.find.dirpath = ud;
    o->u.find.pattern = strdup(!strcmp(pat, "*.*") ? "*" : pat);
    return o;
}
static WINAPI HANDLE tt_FindFirstFileA(LPCSTR pat, WIN32_FIND_DATAA *fd)
{
    tt::AU u8pat(pat, tt_file_cp());
    char name[NAME_MAX + 1]; struct stat st;
    bool dev;
    if (tt_object *o = find_device(u8pat, name, sizeof name, &dev)) { memset(&st, 0, sizeof st); find_full_path[0] = 0; fill_find_a(fd, name, &st); fd->dwFileAttributes = FILE_ATTRIBUTE_ARCHIVE;
        memset(&fd->ftCreationTime, 0, 3 * sizeof(FILETIME)); return tt_handle_alloc(o); }
    if (dev) return INVALID_HANDLE_VALUE;
    tt::Ref o(find_open(u8pat));
    if (!o) return INVALID_HANDLE_VALUE;
    if (!find_next(o.get(), name, sizeof name, &st)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    fill_find_a(fd, name, &st);
    return tt_handle_alloc(o.release());
}
static WINAPI HANDLE tt_FindFirstFileW(LPCWSTR pat, WIN32_FIND_DATAW *fd)
{
    tt::U8 u8pat(pat);
    char name[NAME_MAX + 1]; struct stat st;
    bool dev;
    if (tt_object *o = find_device(u8pat, name, sizeof name, &dev)) { memset(&st, 0, sizeof st); find_full_path[0] = 0; fill_find_w(fd, name, &st); fd->dwFileAttributes = FILE_ATTRIBUTE_ARCHIVE;
        memset(&fd->ftCreationTime, 0, 3 * sizeof(FILETIME)); return tt_handle_alloc(o); }
    if (dev) return INVALID_HANDLE_VALUE;
    tt::Ref o(find_open(u8pat));
    if (!o) return INVALID_HANDLE_VALUE;
    if (!find_next(o.get(), name, sizeof name, &st)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    fill_find_w(fd, name, &st);
    return tt_handle_alloc(o.release());
}
static WINAPI HANDLE tt_FindFirstFileExW(LPCWSTR pat, int lvl, WIN32_FIND_DATAW *fd, int op, void *f, DWORD flags) { (void)lvl; (void)op; (void)f; (void)flags; return tt_FindFirstFileW(pat, fd); }
static WINAPI HANDLE tt_FindFirstFileExA(LPCSTR pat, int lvl, WIN32_FIND_DATAA *fd, int op, void *f, DWORD flags) { (void)lvl; (void)op; (void)f; (void)flags; return tt_FindFirstFileA(pat, fd); }
static WINAPI BOOL tt_FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FIND);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    char name[NAME_MAX + 1]; struct stat st;
    bool ok = find_next(o.get(), name, sizeof name, &st);
    if (!ok) { tt_set_last_error(ERROR_NO_MORE_FILES); return FALSE; }
    fill_find_a(fd, name, &st);
    return TRUE;
}
static WINAPI BOOL tt_FindNextFileW(HANDLE h, WIN32_FIND_DATAW *fd)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FIND);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    char name[NAME_MAX + 1]; struct stat st;
    bool ok = find_next(o.get(), name, sizeof name, &st);
    if (!ok) { tt_set_last_error(ERROR_NO_MORE_FILES); return FALSE; }
    fill_find_w(fd, name, &st);
    return TRUE;
}
static WINAPI BOOL tt_FindClose(HANDLE h) { return tt_handle_close(h); }

/* FindFirstStreamW / FindNextStreamW: host files have one stream, the unnamed data stream "::$DATA"
 * (directories have none: ERROR_HANDLE_EOF, as a directory without named streams on NTFS). The handle
 * is a find handle (FindClose) that has nothing more to give. */
struct WIN32_FIND_STREAM_DATA_ { LONGLONG StreamSize; WCHAR cStreamName[MAX_PATH + 36]; };
static WINAPI HANDLE tt_FindFirstStreamW(LPCWSTR path, int level, void *data, DWORD flags)
{
    if (level != 0 /* FindStreamInfoStandard */ || flags || !data) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!path || !*path) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    char *u = tt_win_to_unix(tt::U8(path));
    struct stat st;
    int r = u ? stat(u, &st) : -1, e = errno;
    free(u);
    if (r) { tt_set_last_error(e == ENOENT ? ERROR_FILE_NOT_FOUND : tt_errno_to_win(e)); return INVALID_HANDLE_VALUE; }
    if (S_ISDIR(st.st_mode)) { tt_set_last_error(38 /* ERROR_HANDLE_EOF */); return INVALID_HANDLE_VALUE; }
    tt_object *o = tt_object_new(TT_OBJ_FIND);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    WIN32_FIND_STREAM_DATA_ *d = (WIN32_FIND_STREAM_DATA_ *)data;
    d->StreamSize = st.st_size;
    static const char name[] = "::$DATA";
    for (size_t i = 0; i < sizeof name; i++) d->cStreamName[i] = (WCHAR)name[i];
    return h;
}
static WINAPI BOOL tt_FindNextStreamW(HANDLE h, void *data)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FIND);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    (void)data;
    tt_set_last_error(38 /* ERROR_HANDLE_EOF */);
    return FALSE;
}

/* ------------------------------------------------------------------ file mappings */

/* ------------------------------------------------------------------ SEC_IMAGE sections
 * CreateFileMapping(file, ... | SEC_IMAGE): views of the PE file laid out as an image (headers, each
 * section at its RVA, the rest zero, relocated when not at the preferred base), as the Windows
 * memory manager maps them. The .NET runtime reads assemblies this way (mscorlib.dll's metadata
 * through a flat view was garbage: "mscorlib.dll could not be opened"). The views are private
 * copies: nothing writes back to the file. */
uintptr_t tt_max_app_address(void);
void *tt_vm_map(void *addr, size_t size, int prot, unsigned flags);   /* kernel32.cpp */
void tt_vm_unmap(void *addr, size_t size);
namespace {
struct pe_layout { uint32_t image_size, headers, align; uint64_t image_base; bool pe64; };
/* a valid PE image of either architecture (Windows maps any machine with SEC_IMAGE) */
bool pe_layout_of(int fd, pe_layout *l, std::vector<uint8_t> &hdr)
{
    hdr.assign(4096, 0);
    ssize_t n = pread(fd, hdr.data(), hdr.size(), 0);
    if (n < 0x40 || hdr[0] != 'M' || hdr[1] != 'Z') return false;
    uint32_t pe; memcpy(&pe, &hdr[0x3C], 4);
    /* the signature, the file header and the smallest optional header must lie in what was read (review 75 F2:
     * n - 0x78 underflowed for files of 64-119 bytes, and any e_lfanew passed) */
    if ((size_t)n < 0x78 || pe > (size_t)n - 0x78 || memcmp(&hdr[pe], "PE\0\0", 4)) return false;
    uint16_t nsec, ohsize, magic;
    memcpy(&nsec, &hdr[pe + 6], 2); memcpy(&ohsize, &hdr[pe + 20], 2); memcpy(&magic, &hdr[pe + 24], 2);
    if (magic != 0x10B && magic != 0x20B) return false;
    l->pe64 = magic == 0x20B;
    /* a section table that ends beyond the first 4 KiB (review 75 F4): the headers are read up to its end */
    size_t need = (size_t)pe + 24 + ohsize + (size_t)nsec * 40;
    if (need > hdr.size() && n == (ssize_t)hdr.size()) {
        hdr.assign(need, 0);
        n = pread(fd, hdr.data(), need, 0);
        if (n < 0x78) return false;
    }
    const uint8_t *oh = &hdr[pe + 24];
    if (need > (size_t)n || ohsize < (l->pe64 ? 112 : 96)) return false;
    memcpy(&l->align, oh + 32, 4); memcpy(&l->image_size, oh + 56, 4); memcpy(&l->headers, oh + 60, 4);
    if (l->pe64) memcpy(&l->image_base, oh + 24, 8); else { uint32_t b; memcpy(&b, oh + 28, 4); l->image_base = b; }
    if (!l->image_size || l->image_size > (1u << 30) || l->headers > l->image_size || !l->align) return false;
    return true;
}
int section_prot_of(uint32_t ch)
{
    int p = (ch & 0x40000000) ? PROT_READ : 0;
    if (ch & 0x80000000) p |= PROT_READ | PROT_WRITE;   /* copy-on-write: a private copy */
    if (ch & 0x20000000) p |= PROT_READ | PROT_EXEC;
    return p;
}
DWORD win_prot_of(int p) { return (p & PROT_EXEC) ? ((p & PROT_WRITE) ? 0x80 : 0x20) : (p & PROT_WRITE) ? 0x08 : p ? 0x02 : 0x01; }
struct image_view { uint8_t *base; size_t size; };
std::vector<image_view> image_views;
pthread_mutex_t image_views_lock = PTHREAD_MUTEX_INITIALIZER;

void *map_image_view(int fd, void *want, DWORD *err)
{
    pe_layout l; std::vector<uint8_t> hdr;
    if (!pe_layout_of(fd, &l, hdr)) { *err = 193; return NULL; }
    size_t size = ((size_t)l.image_size + 0xFFF) & ~(size_t)0xFFF;
    /* address space from the runtime's allocator (kernel32.cpp): the preferred base when it is free, else the
     * next free place on the allocation granularity, as Windows places views */
    uint8_t *base = NULL;
    if (want) {
        if ((uintptr_t)want & 0xFFFF) { *err = 1132 /* ERROR_MAPPED_ALIGNMENT */; return NULL; }
        base = (uint8_t *)tt_vm_map(want, size, PROT_READ | PROT_WRITE, 0);
        if (!base) { *err = 487; return NULL; }
    } else {
        if (!(l.image_base & 0xFFFF) && l.image_base >= 0x10000 && l.image_base + size - 1 <= tt_max_app_address())
            base = (uint8_t *)tt_vm_map((void *)(uintptr_t)l.image_base, size, PROT_READ | PROT_WRITE, 0);
        if (!base) base = (uint8_t *)tt_vm_map(NULL, size, PROT_READ | PROT_WRITE, 0);
        if (!base) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    }
    uint32_t pe; memcpy(&pe, &hdr[0x3C], 4);
    uint16_t nsec, ohsize; memcpy(&nsec, &hdr[pe + 6], 2); memcpy(&ohsize, &hdr[pe + 20], 2);
    size_t hbytes = std::min<size_t>(std::max<size_t>(l.headers, (size_t)pe + 24 + ohsize + (size_t)nsec * 40), size);
    if (pread(fd, base, hbytes, 0) < 0) { tt_vm_unmap(base, size); *err = 30 /* ERROR_READ_FAULT */; return NULL; }
    const uint8_t *sh = &hdr[pe + 24 + ohsize];
    for (uint16_t i = 0; i < nsec; i++, sh += 40) {
        uint32_t vsize, va, rsize, rptr;
        memcpy(&vsize, sh + 8, 4); memcpy(&va, sh + 12, 4); memcpy(&rsize, sh + 16, 4); memcpy(&rptr, sh + 20, 4);
        uint32_t n = vsize ? std::min(vsize, rsize) : rsize;
        if (!rptr || !n || va >= size) continue;
        if (n > size - va) n = (uint32_t)(size - va);
        if (pread(fd, base + va, n, rptr) < 0) { tt_vm_unmap(base, size); *err = 30 /* ERROR_READ_FAULT */; return NULL; }
    }
    /* base relocations when not at the preferred base */
    uint64_t delta = (uint64_t)(uintptr_t)base - l.image_base;
    const uint8_t *oh = &hdr[pe + 24];
    uint32_t nrva; memcpy(&nrva, oh + (l.pe64 ? 108 : 92), 4);
    uint32_t rva = 0, rsz = 0;
    if (nrva > 5 && ohsize >= (l.pe64 ? 112 : 96) + 6 * 8) { memcpy(&rva, oh + (l.pe64 ? 112 : 96) + 5 * 8, 4); memcpy(&rsz, oh + (l.pe64 ? 112 : 96) + 5 * 8 + 4, 4); }
    /* review 75 F1: offsets in 64 bits (page + entry + 4 wrapped in 32 bits and passed the bound, writing 4 GiB past
     * the view or just below it); an entry outside the image makes the image invalid, as for the Windows loader */
    if (delta && rva && rsz && rva < size && rsz <= size - rva) {
        for (size_t at = 0; at + 8 <= rsz;) {
            uint32_t page, bsz; memcpy(&page, base + rva + at, 4); memcpy(&bsz, base + rva + at + 4, 4);
            if (bsz < 8 || bsz > rsz - at) break;
            for (size_t k = 8; k + 2 <= bsz; k += 2) {
                uint16_t e; memcpy(&e, base + rva + at + k, 2);
                unsigned type = e >> 12;
                if (type == 0) continue;   /* IMAGE_REL_BASED_ABSOLUTE: padding */
                uint64_t off = (uint64_t)page + (e & 0xFFF), width = type == 10 ? 8 : type == 3 ? 4 : 2;
                if ((type > 3 && type != 10) || off + width > size) {   /* HIGH, LOW, HIGHLOW, DIR64; anything else is invalid */
                    tt_vm_unmap(base, size); *err = 193 /* ERROR_BAD_EXE_FORMAT */; return NULL;
                }
                if (type == 3) { uint32_t v; memcpy(&v, base + off, 4); v += (uint32_t)delta; memcpy(base + off, &v, 4); }
                else if (type == 10) { uint64_t v; memcpy(&v, base + off, 8); v += delta; memcpy(base + off, &v, 8); }
                else { uint16_t v; memcpy(&v, base + off, 2); v += (uint16_t)(type == 1 ? delta >> 16 : delta); memcpy(base + off, &v, 2); }
            }
            at += bsz;
        }
    }
    /* protections: an image with sections below the page size is one copy-on-write executable block, as on Windows */
    if (l.align < 0x1000) {
        mprotect(base, size, PROT_READ | PROT_WRITE | PROT_EXEC);
        tt_memory_register(base, size, 0x80, 0x1000000 /* MEM_IMAGE */, base);
    } else {
        size_t hsize = ((size_t)l.headers + 0xFFF) & ~(size_t)0xFFF;
        if (!hsize) hsize = 0x1000;
        mprotect(base, hsize, PROT_READ);
        tt_memory_register(base, hsize, 0x02, 0x1000000, base);
        sh = &hdr[pe + 24 + ohsize];
        for (uint16_t i = 0; i < nsec; i++, sh += 40) {
            uint32_t vsize, va, rsize, ch;
            memcpy(&vsize, sh + 8, 4); memcpy(&va, sh + 12, 4); memcpy(&rsize, sh + 16, 4); memcpy(&ch, sh + 36, 4);
            size_t len = ((size_t)(vsize ? vsize : rsize) + 0xFFF) & ~(size_t)0xFFF;
            if (va & 0xFFF || va >= size || !len) continue;
            if (len > size - va) len = size - va;
            int p = section_prot_of(ch);
            mprotect(base + va, len, p ? p : PROT_NONE);
            tt_memory_register(base + va, len, win_prot_of(p), 0x1000000, base);
        }
    }
    tt::ScopedLock lk(image_views_lock);
    image_views.push_back({ base, size });
    return base;
}
/* the extent of a SEC_IMAGE view at p, removed from the list */
bool image_view_take(const void *p, size_t *size)
{
    tt::ScopedLock lk(image_views_lock);
    for (size_t i = 0; i < image_views.size(); i++)
        if (image_views[i].base == p) { *size = image_views[i].size; image_views.erase(image_views.begin() + i); return true; }
    return false;
}
} // namespace

static WINAPI HANDLE u8_CreateFileMapping(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name)
{
    if (DWORD e = tt_sa_check(sa)) { tt_set_last_error(e); return NULL; }
    if (prot & 0x1000000 /* SEC_IMAGE */) {
        /* an image section needs a PE file: its size is the image's, whatever the caller asked */
        if (file == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        tt::Ref f = tt::handle(file, TT_OBJ_FILE);
        if (!f) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
        pe_layout l; std::vector<uint8_t> hdr;
        if (!pe_layout_of(f->u.file.fd, &l, hdr)) { tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */); return NULL; }
        int ifd = fcntl(f->u.file.fd, F_DUPFD_CLOEXEC, 0);
        if (ifd < 0) { tt_set_last_error(tt_errno_to_win(errno)); return NULL; }
        tt_object *o = tt_object_new(TT_OBJ_MAPPING);
        o->u.mapping.fd = ifd; o->u.mapping.size = l.image_size; o->u.mapping.prot = prot;
        tt_object_created(o, sa);
        tt_set_last_error(0);
        return tt_handle_alloc_sa(o, sa);
    }
    uint64_t size = ((uint64_t)hi << 32) | lo;
    int fd;
    bool existed = false;
    if (file == INVALID_HANDLE_VALUE && name && *name) {   /* named pagefile section: shared with other processes */
        DWORD err = 0; uint64_t real = 0;
        char *pn = tt_pns_translate(name, &err);   /* "alias\\name" in a private namespace */
        if (err) { tt_set_last_error(err); return NULL; }
        fd = tt_named_section(pn ? pn : name, size, true, &existed, &real, &err);
        if (fd < 0) { free(pn); tt_set_last_error(err); return NULL; }
        size = real;
        tt_object *o = tt_object_new(TT_OBJ_MAPPING);
        o->u.mapping.fd = fd; o->u.mapping.size = size; o->u.mapping.prot = prot;
        o->name = pn ? pn : strdup(name); tt_named_register(o);
        if (!existed) tt_object_created(o, sa);
        HANDLE h = tt_handle_alloc_sa(o, sa);
        tt_set_last_error(existed ? ERROR_ALREADY_EXISTS : 0);
        return h;
    }
    if (file == INVALID_HANDLE_VALUE) {
        if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        fd = memfd_create("titania-mapping", MFD_CLOEXEC);
        if (fd < 0 || ftruncate(fd, (off_t)size) != 0) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); if (fd >= 0) close(fd); return NULL; }
    } else {
        tt::Ref f = tt::handle(file, TT_OBJ_FILE);
        if (!f) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
        /* no host file behind the handle (a disk or volume device, diskdev.cpp: opened without data access): as a
         * section on a handle without FILE_READ_DATA (bug, review 136 L2: dup(-1), a mapping whose views failed) */
        if (f->u.file.fd < 0) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
        fd = dup(f->u.file.fd);
        struct stat st; fstat(fd, &st);
        if (!size) size = st.st_size;
        else if ((off_t)size > st.st_size && ((prot & 0xFF) == 0x04 || (prot & 0xFF) == 0x40)) { if (ftruncate(fd, (off_t)size)) {} }
    }
    tt_object *o = tt_object_new(TT_OBJ_MAPPING);
    o->u.mapping.fd = fd; o->u.mapping.size = size; o->u.mapping.prot = prot;
    tt_object_created(o, sa);
    tt_set_last_error(0);
    return tt_handle_alloc_sa(o, sa);   /* file-backed sections keep any name process-private */
}
static WINAPI HANDLE u8_OpenFileMapping(DWORD access, BOOL inherit, LPCSTR name)
{
    (void)access;
    if (!name || !*name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    bool existed; uint64_t size = 0; DWORD err = 0;
    char *pn = tt_pns_translate(name, &err);
    if (err) { tt_set_last_error(err); return NULL; }
    int fd = tt_named_section(pn ? pn : name, 0, false, &existed, &size, &err);
    if (fd < 0) { free(pn); tt_set_last_error(err); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_MAPPING);
    o->u.mapping.fd = fd; o->u.mapping.size = size; o->u.mapping.prot = 0x04;
    o->name = pn ? pn : strdup(name); tt_named_register(o);
    HANDLE h = tt_handle_alloc(o);
    if (inherit) tt_handle_set_flags(h, 1, 1);
    tt_handle_set_access(h, tt_section_access(access));
    return h;
}
static WINAPI HANDLE tt_CreateFileMappingW(HANDLE f, void *sa, DWORD p, DWORD hi, DWORD lo, LPCWSTR n) { char *a = tt_w2u(n, -1); HANDLE h = u8_CreateFileMapping(f, sa, p, hi, lo, a); free(a); return h; }
static WINAPI void *tt_MapViewOfFileEx(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T n, void *addr)
{
    tt::Ref o = tt::handle(h, TT_OBJ_MAPPING);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    off_t off = ((off_t)hi << 32) | lo;
    if (!n) n = o->u.mapping.size - off;
    {   /* Bug: a view address beyond user space was tried like any other. Windows: STATUS_INVALID_PARAMETER_3 */
        extern uintptr_t tt_max_app_address(void);
        uintptr_t max = tt_max_app_address();
        if (addr && ((uintptr_t)addr > max || n > max - (uintptr_t)addr + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    }
    DWORD granted = tt_handle_access(h);   /* a handle duplicated with fewer rights maps only what it may */
    if (granted && (((access & 0x2) && !(granted & 0x2)) || ((access & 0x4) && !(granted & 0x4)) || ((access & 0x20) && !(granted & 0x8)))) {
        tt_set_last_error(ERROR_ACCESS_DENIED); return NULL;
    }
    int prot = PROT_READ, flags = MAP_SHARED;
    /* FILE_MAP_WRITE wins over FILE_MAP_COPY (0x1, also part of FILE_MAP_ALL_ACCESS): copy-on-write
     * only when write access is not requested */
    if (access & 0x2 /* FILE_MAP_WRITE */) prot |= PROT_WRITE;
    else if (access & 0x1 /* FILE_MAP_COPY */) { flags = MAP_PRIVATE; prot |= PROT_WRITE; }
    if (access & 0x20 /* FILE_MAP_EXECUTE */) prot |= PROT_EXEC;
    if (o->u.mapping.prot & 0x1000000 /* SEC_IMAGE */) {   /* the whole image, from offset 0 */
        if (off || n > o->u.mapping.size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        DWORD err = 0;
        void *v = map_image_view(o->u.mapping.fd, addr, &err);
        if (!v) tt_set_last_error(err);
        return v;
    }
    /* address space from the runtime's allocator (kernel32.cpp: bottom-up from low addresses, as Windows places
     * views; on the 64 KiB allocation granularity, Chromium rounds down to find them), the file over it.
     * Bug: an address off the granularity was mapped; Windows: ERROR_MAPPED_ALIGNMENT. */
    extern void *tt_vm_map(void *addr, size_t size, int prot, unsigned flags);
    extern void tt_vm_unmap(void *addr, size_t size);
    if ((uintptr_t)addr & 0xFFFF) { tt_set_last_error(1132 /* ERROR_MAPPED_ALIGNMENT */); return NULL; }
    void *space = tt_vm_map(addr, n, PROT_NONE, 0);
    if (!space) { tt_set_last_error(errno == EEXIST ? 487 /* ERROR_INVALID_ADDRESS */ : errno == EINVAL ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    void *p = mmap(space, n, prot, flags | MAP_FIXED, o->u.mapping.fd, off);
    if (p == MAP_FAILED) { int e = errno; tt_vm_unmap(space, n); errno = e; }
    if (p == MAP_FAILED) { tt_set_last_error(tt_errno_to_win(errno)); return NULL; }
    tt_memory_register(p, (n + 0xFFF) & ~0xFFFul, (prot & PROT_WRITE) ? 0x04 : 0x02, 0x40000 /* MEM_MAPPED */, p);
    if (tt_debug > 1) TT_TRACE("MapViewOfFile -> %p (%#zx)\n", p, (size_t)n);
    return p;
}
static WINAPI void *tt_MapViewOfFile(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T n) { return tt_MapViewOfFileEx(h, access, hi, lo, n, NULL); }
static WINAPI BOOL tt_UnmapViewOfFile(const void *p)
{
    /* only a view we mapped, and only its own extent: a stale or wrong address must not take
     * whatever is mapped there now (a thread's TEB, for one) */
    extern bool tt_memory_view_size(const void *p, size_t *size);
    size_t n = 0;
    if (image_view_take(p, &n)) {   /* a SEC_IMAGE view */
        tt_memory_unregister((void *)p);
        tt_vm_unmap((void *)p, n);
        return TRUE;
    }
    if (!tt_memory_view_size(p, &n)) { TT_TRACE("UnmapViewOfFile(%p): not a view\n", p); { static int n; extern void tt_relay_dump(int); if (getenv("TITANIA_RELAY") && n++ < 2) tt_relay_dump(60); } tt_set_last_error(487 /* ERROR_INVALID_ADDRESS */); return FALSE; }
    tt_memory_unregister((void *)p);
    { extern void tt_vm_unmap(void *addr, size_t size); tt_vm_unmap((void *)p, n); }
    return TRUE;
}
static WINAPI BOOL tt_UnmapViewOfFileEx(const void *p, ULONG f) { (void)f; return tt_UnmapViewOfFile(p); }
/* NtFlushVirtualMemory (ntdll_vm.cpp: size 0 = to the end of the view, a free address fails); private memory
 * (STATUS_NOT_MAPPED_DATA) is not an error here, as in kernelbase */
static WINAPI BOOL tt_FlushViewOfFile(const void *p, SIZE_T n)
{
    struct IOSB { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } io = {};
    typedef NTSTATUS (WINAPI *flush_t)(HANDLE, void **, SIZE_T *, IOSB *);
    static flush_t flush = (flush_t)tt_builtin_lookup("ntdll", "NtFlushVirtualMemory");
    void *base = (void *)p; SIZE_T size = n;
    NTSTATUS st = flush((HANDLE)(LONG_PTR)-1, &base, &size, &io);
    if (st == (NTSTATUS)0xC0000088) st = 0;   /* STATUS_NOT_MAPPED_DATA */
    if (st) { tt_set_last_error(nt_error(st)); return FALSE; }
    return TRUE;
}
static WINAPI HANDLE tt_OpenFileMappingW(DWORD a, BOOL i, LPCWSTR n) { char *u = n ? tt_w2u(n, -1) : NULL; HANDLE h = u8_OpenFileMapping(a, i, u); free(u); return h; }

/* ------------------------------------------------------------------ pipes (anonymous) */

static WINAPI BOOL tt_CreatePipe(HANDLE *r, HANDLE *w, void *sa, DWORD sz)
{
    (void)sz;
    int fds[2];
    if (pipe2(fds, O_CLOEXEC)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    *r = tt_handle_alloc_sa(file_obj(fds[0], NULL), sa); *w = tt_handle_alloc_sa(file_obj(fds[1], NULL), sa);
    return TRUE;
}

/* ------------------------------------------------------------------ the A functions: the file code page (ANSI, or OEM after
 * SetFileApisToOEM) to and from the UTF-8 of the implementations above */
#define FCP tt_file_cp()
static WINAPI BOOL tt_DeleteFileA(LPCSTR p) { return u8_DeleteFile(tt::AU(p, FCP)); }
static WINAPI BOOL tt_RemoveDirectoryA(LPCSTR p) { return u8_RemoveDirectory(tt::AU(p, FCP)); }
static WINAPI BOOL tt_CreateDirectoryA(LPCSTR p, void *sa) { return u8_CreateDirectory(tt::AU(p, FCP), sa); }
static WINAPI DWORD tt_GetFileAttributesA(LPCSTR p) { return u8_GetFileAttributes(tt::AU(p, FCP)); }
static WINAPI BOOL tt_SetFileAttributesA(LPCSTR p, DWORD a) { return u8_SetFileAttributes(tt::AU(p, FCP), a); }
static WINAPI BOOL tt_GetFileAttributesExA(LPCSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d) { return u8_GetFileAttributesEx(tt::AU(p, FCP), lvl, d); }
static WINAPI BOOL tt_MoveFileExA(LPCSTR a, LPCSTR b, DWORD flags) { tt::AU x(a, FCP), y(b, FCP); return u8_MoveFileEx(x, y, flags); }
static WINAPI BOOL tt_MoveFileA(LPCSTR a, LPCSTR b) { return tt_MoveFileExA(a, b, 0); }
static WINAPI BOOL tt_ReplaceFileA(LPCSTR replaced, LPCSTR replacement, LPCSTR backup, DWORD flags, void *x, void *y)
{
    tt::AU a(replaced, FCP), b(replacement, FCP), c(backup, FCP);
    return u8_ReplaceFile(a, b, c, flags, x, y);
}
static WINAPI BOOL tt_CopyFileA(LPCSTR a, LPCSTR b, BOOL fail) { tt::AU x(a, FCP), y(b, FCP); return u8_CopyFile(x, y, fail); }
static WINAPI DWORD tt_GetCurrentDirectoryA(DWORD n, LPSTR buf)
{
    char tmp[PATH_MAX + 8];
    DWORD l = u8_GetCurrentDirectory(sizeof tmp, tmp);
    if (!l || l >= sizeof tmp) return 0;
    return copy_out_a(tmp, buf, n);
}
static WINAPI BOOL tt_SetCurrentDirectoryA(LPCSTR p) { return u8_SetCurrentDirectory(tt::AU(p, FCP)); }
static WINAPI DWORD tt_GetTempPathA(DWORD n, LPSTR buf) { char p[MAX_PATH * 4]; u8_GetTempPath(sizeof p, p); return copy_out_a(p, buf, n); }
static WINAPI UINT tt_GetTempFileNameA(LPCSTR dir, LPCSTR pre, UINT unique, LPSTR out)
{
    if (!dir || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::AU d(dir, FCP), p(pre, FCP);
    tt::U16 dw(d), pw(p);
    WCHAR o[MAX_PATH];
    bool created;
    UINT r = u16_GetTempFileName(dw, pw, unique, o, &created);
    if (!r) return 0;
    char *u = tt_w2u(o, -1);
    /* a multi-byte code page can make the ANSI name longer than MAX_PATH: fail, never a cut name */
    if (!u || copy_out_a(u, out, MAX_PATH) >= MAX_PATH) {
        if (created && u) u8_DeleteFile(u);
        free(u);
        tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */);
        return 0;
    }
    free(u);
    return r;
}
static WINAPI HANDLE tt_CreateFileMappingA(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name) { return u8_CreateFileMapping(file, sa, prot, hi, lo, tt::AU(name)); }
static WINAPI HANDLE tt_OpenFileMappingA(DWORD access, BOOL inherit, LPCSTR name) { return u8_OpenFileMapping(access, inherit, tt::AU(name)); }
#undef FCP

/* WriteConsole: console_output.cpp */
static WINAPI BOOL tt_ReadConsoleA(HANDLE h, void *b, DWORD n, DWORD *r, void *c) { (void)c; return tt_ReadFile(h, b, n, r, NULL); }

TT_EXPORTS("kernel32", file,
    TT_X(GetCompressedFileSizeW), TT_X(GetCompressedFileSizeA), TT_X(GetVolumePathNameW), TT_X(GetVolumePathNameA),
    TT_X(GetVolumeNameForVolumeMountPointW), TT_X(FindFirstFileNameW), TT_X(FindNextFileNameW),
    TT_X(GetStdHandle), TT_X(SetStdHandle), TT_X(CreateFileA), TT_X(CreateFileW), TT_X(CreateFile2),
    TT_X(ReadFile), TT_X(WriteFile), TT_X(ReadFileEx), TT_X(WriteFileEx),
    TT_X(SetFilePointer), TT_X(SetFilePointerEx), TT_X(GetFileSize), TT_X(GetFileSizeEx), TT_X(GetFileType), TT_X(FlushFileBuffers),
    TT_X(SetEndOfFile), TT_X(LockFile), TT_X(UnlockFile), TT_X(LockFileEx), TT_X(UnlockFileEx),
    TT_X(GetFileInformationByHandle), TT_X(GetFileTime), TT_X(SetFileTime), TT_X(GetFileInformationByHandleEx),
    TT_X(SetFileInformationByHandle),
    TT_X(DeleteFileA), TT_X(DeleteFileW), TT_X(RemoveDirectoryA), TT_X(RemoveDirectoryW), TT_X(CreateDirectoryA), TT_X(CreateDirectoryW),
    TT_X(CreateDirectoryExW), TT_X(GetFileAttributesA), TT_X(GetFileAttributesW), TT_X(SetFileAttributesA), TT_X(SetFileAttributesW),
    TT_X(GetFileAttributesExA), TT_X(GetFileAttributesExW), TT_X(MoveFileExA), TT_X(MoveFileExW), TT_X(MoveFileA), TT_X(MoveFileW),
    TT_X(ReplaceFileA), TT_X(ReplaceFileW), TT_X(CopyFileA), TT_X(CopyFileW), TT_X(CopyFileExW), TT_X(CopyFileExA), TT_X(CopyFile2),
    TT_X(GetCurrentDirectoryA), TT_X(GetCurrentDirectoryW), TT_X(SetCurrentDirectoryA), TT_X(SetCurrentDirectoryW),
    TT_X(GetTempPathA), TT_X(GetTempPathW), TT_X(GetTempPath2W), TT_X(GetTempFileNameA), TT_X(GetTempFileNameW),
    TT_X(GetWindowsDirectoryA), TT_X(GetWindowsDirectoryW), TT_X(GetSystemDirectoryA), TT_X(GetSystemDirectoryW),
    TT_X(GetSystemWindowsDirectoryW), TT_X(GetSystemWow64DirectoryW), TT_X(GetSystemWow64DirectoryA), TT_X(Wow64DisableWow64FsRedirection),
    TT_X(Wow64RevertWow64FsRedirection), TT_X(Wow64EnableWow64FsRedirection),
    TT_X(GetFullPathNameA), TT_X(GetFullPathNameW), TT_X(GetLongPathNameW), TT_X(GetShortPathNameW), TT_X(GetLongPathNameA),
    TT_X(FindFirstStreamW), TT_X(FindNextStreamW), TT_X(GetDriveTypeW), TT_X(GetDriveTypeA), TT_X(GetLogicalDrives), TT_X(GetDiskFreeSpaceExW), TT_X(GetDiskFreeSpaceExA),
    TT_X(GetVolumeInformationW),
    TT_X(FindFirstFileA), TT_X(FindFirstFileW), TT_X(FindFirstFileExA), TT_X(FindFirstFileExW), TT_X(FindNextFileA), TT_X(FindNextFileW), TT_X(FindClose),
    TT_X(CreateFileMappingA), TT_X(CreateFileMappingW), TT_X(MapViewOfFile), TT_X(MapViewOfFileEx), TT_X(UnmapViewOfFile),
    TT_X(UnmapViewOfFileEx), TT_X(FlushViewOfFile), TT_X(OpenFileMappingW), TT_X(OpenFileMappingA),
    TT_X(CreatePipe), TT_X(ReadConsoleA))
