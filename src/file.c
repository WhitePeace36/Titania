/*
 * Files, directories, file mappings, standard handles.
 * Paths are translated by hc_win_to_unix (drive mapping + case-insensitive resolution).
 */
#include "hc.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <errno.h>
#include <fnmatch.h>
#include <strings.h>
#include <limits.h>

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

static HANDLE std_handles[3];

void hc_file_object_destroy(hc_object *o)
{
    if (o->type == HC_OBJ_FILE) {
        if (o->u.file.fd > 2) close(o->u.file.fd);
        if (o->u.file.delete_on_close && o->u.file.path) { if (o->u.file.is_dir) rmdir(o->u.file.path); else unlink(o->u.file.path); }
        free(o->u.file.path);
    } else if (o->type == HC_OBJ_FIND) {
        if (o->u.find.dir) closedir(o->u.find.dir);
        free(o->u.find.dirpath); free(o->u.find.pattern);
    } else if (o->type == HC_OBJ_MAPPING) {
        if (o->u.mapping.fd >= 0) close(o->u.mapping.fd);
    }
}

static hc_object *file_obj(int fd, const char *path)
{
    hc_object *o = hc_object_new(HC_OBJ_FILE);
    o->u.file.fd = fd;
    o->u.file.path = path ? strdup(path) : NULL;
    return o;
}

HANDLE hc_std_handle(int fd)
{
    if (!std_handles[fd]) std_handles[fd] = hc_handle_alloc(file_obj(fd, NULL));
    return std_handles[fd];
}

static WINAPI HANDLE hc_GetStdHandle(DWORD n)
{
    switch (n) {
    case (DWORD)-10: return hc_std_handle(0);
    case (DWORD)-11: return hc_std_handle(1);
    case (DWORD)-12: return hc_std_handle(2);
    }
    return INVALID_HANDLE_VALUE;
}
static WINAPI BOOL hc_SetStdHandle(DWORD n, HANDLE h)
{
    int i = n == (DWORD)-10 ? 0 : n == (DWORD)-11 ? 1 : n == (DWORD)-12 ? 2 : -1;
    if (i < 0) return FALSE;
    std_handles[i] = h;
    return TRUE;
}

/* ------------------------------------------------------------------ CreateFile */

static HANDLE create_file(const char *wpath, DWORD acc, DWORD share, DWORD disp, DWORD flags)
{
    (void)share;
    if (!strcasecmp(wpath, "CONOUT$")) return hc_std_handle(1);
    if (!strcasecmp(wpath, "CONIN$")) return hc_std_handle(0);
    if (!strcasecmp(wpath, "NUL") || !strcasecmp(wpath, "\\\\.\\NUL")) {
        int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
        return hc_handle_alloc(file_obj(fd, NULL));
    }
    if (!strncmp(wpath, "\\\\.\\", 4)) {   /* devices (pipes, PhysicalDrive, HID...) */
        HC_TRACE("CreateFile on device %s not supported\n", wpath);
        hc_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    char *up = hc_win_to_unix(wpath);
    int of = O_CLOEXEC;
    bool rd = acc & (GENERIC_READ | GENERIC_ALL | 1), wr = acc & (GENERIC_WRITE | GENERIC_ALL | 2 | FILE_APPEND_DATA);
    of |= (rd && wr) ? O_RDWR : wr ? O_WRONLY : O_RDONLY;
    struct stat st;
    bool existed = stat(up, &st) == 0;
    if (existed && S_ISDIR(st.st_mode)) {
        if (!(flags & FILE_FLAG_BACKUP_SEMANTICS) && wr) { free(up); hc_set_last_error(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
        int fd = open(up, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) { hc_set_last_error(hc_errno_to_win(errno)); free(up); return INVALID_HANDLE_VALUE; }
        hc_object *o = file_obj(fd, up); o->u.file.is_dir = true; free(up);
        return hc_handle_alloc(o);
    }
    switch (disp) {
    case CREATE_NEW: of |= O_CREAT | O_EXCL; break;
    case CREATE_ALWAYS: of |= O_CREAT | O_TRUNC; break;
    case OPEN_EXISTING: break;
    case OPEN_ALWAYS: of |= O_CREAT; break;
    case TRUNCATE_EXISTING: of |= O_TRUNC; break;
    default: free(up); hc_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
    }
    if ((of & O_TRUNC) && (of & O_ACCMODE) == O_RDONLY) of = (of & ~O_ACCMODE) | O_RDWR;
    int fd = open(up, of, 0644);
    if (fd < 0) {
        DWORD e = hc_errno_to_win(errno);
        if (errno == EEXIST) e = ERROR_FILE_EXISTS;
        if (errno == ENOENT) { char *sl = strrchr(up, '/'); if (sl) { *sl = 0; if (access(up, F_OK) != 0) e = ERROR_PATH_NOT_FOUND; } }
        HC_TRACE("CreateFile(%s -> %s) failed: %u\n", wpath, up, e);
        free(up);
        hc_set_last_error(e);
        return INVALID_HANDLE_VALUE;
    }
    hc_object *o = file_obj(fd, up);
    o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
    o->u.file.append = (acc & FILE_APPEND_DATA) && !(acc & (GENERIC_WRITE | 2));
    free(up);
    hc_set_last_error(existed && (disp == CREATE_ALWAYS || disp == OPEN_ALWAYS) ? ERROR_ALREADY_EXISTS : 0);
    return hc_handle_alloc(o);
}

static WINAPI HANDLE hc_CreateFileA(LPCSTR n, DWORD a, DWORD s, void *sa, DWORD d, DWORD f, HANDLE t) { (void)sa; (void)t; return create_file(n, a, s, d, f); }
static WINAPI HANDLE hc_CreateFileW(LPCWSTR n, DWORD a, DWORD s, void *sa, DWORD d, DWORD f, HANDLE t) { (void)sa; (void)t; char *p = hc_w2u(n, -1); HANDLE h = create_file(p, a, s, d, f); free(p); return h; }
typedef struct { DWORD dwSize, dwFileAttributes, dwFileFlags, dwSecurityQosFlags; void *lpSecurityAttributes; HANDLE hTemplateFile; } CREATEFILE2_EXTENDED_PARAMETERS;
static WINAPI HANDLE hc_CreateFile2(LPCWSTR n, DWORD a, DWORD s, DWORD d, CREATEFILE2_EXTENDED_PARAMETERS *ep)
{ char *p = hc_w2u(n, -1); HANDLE h = create_file(p, a, s, d, ep ? ep->dwFileFlags : 0); free(p); return h; }

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED;

static int handle_fd(HANDLE h, hc_object **out)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_FILE);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return -1; }
    *out = o;
    return o->u.file.fd;
}

static void complete_overlapped(OVERLAPPED *ov, DWORD n)
{
    ov->Internal = 0; ov->InternalHigh = n;
    if (ov->hEvent) {
        hc_object *e = hc_handle_get((HANDLE)((uintptr_t)ov->hEvent & ~1ul), HC_OBJ_EVENT);
        if (e) { pthread_mutex_lock(&hc_sync_lock); e->u.event.signaled = true; hc_signal_object_locked(e); pthread_mutex_unlock(&hc_sync_lock); hc_object_release(e); }
    }
}

/* Overlapped I/O is completed synchronously (pread/pwrite at the requested offset). An
 * io_uring backend for true async + IOCP is on the roadmap. */
static WINAPI BOOL hc_ReadFile(HANDLE h, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    ssize_t r;
    if (ov) r = pread(fd, buf, n, ((off_t)ov->OffsetHigh << 32) | ov->Offset);
    else do r = read(fd, buf, n); while (r < 0 && errno == EINTR);
    hc_object_release(o);
    if (r < 0) { hc_set_last_error(hc_errno_to_win(errno)); if (nread) *nread = 0; return FALSE; }
    if (nread) *nread = (DWORD)r;
    if (ov) complete_overlapped(ov, (DWORD)r);
    if (ov && r == 0 && n) { hc_set_last_error(38 /* ERROR_HANDLE_EOF */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL hc_WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    ssize_t r;
    if (ov && !o->u.file.append && fd > 2) r = pwrite(fd, buf, n, ((off_t)ov->OffsetHigh << 32) | ov->Offset);
    else { if (o->u.file.append) lseek(fd, 0, SEEK_END); do r = write(fd, buf, n); while (r < 0 && errno == EINTR); }
    hc_object_release(o);
    if (r < 0) { hc_set_last_error(hc_errno_to_win(errno)); if (written) *written = 0; return FALSE; }
    if (written) *written = (DWORD)r;
    if (ov) complete_overlapped(ov, (DWORD)r);
    return TRUE;
}
static WINAPI BOOL hc_ReadFileEx(HANDLE h, void *b, DWORD n, OVERLAPPED *ov, void (WINAPI *cb)(DWORD, DWORD, OVERLAPPED *))
{ DWORD r = 0; BOOL ok = hc_ReadFile(h, b, n, &r, ov); if (cb) cb(ok ? 0 : hc_get_last_error(), r, ov); return ok; }
static WINAPI BOOL hc_WriteFileEx(HANDLE h, const void *b, DWORD n, OVERLAPPED *ov, void (WINAPI *cb)(DWORD, DWORD, OVERLAPPED *))
{ DWORD w = 0; BOOL ok = hc_WriteFile(h, b, n, &w, ov); if (cb) cb(ok ? 0 : hc_get_last_error(), w, ov); return ok; }
static WINAPI BOOL hc_GetOverlappedResult(HANDLE h, OVERLAPPED *ov, DWORD *n, BOOL wait) { (void)h; (void)wait; *n = (DWORD)ov->InternalHigh; return TRUE; }
static WINAPI BOOL hc_GetOverlappedResultEx(HANDLE h, OVERLAPPED *ov, DWORD *n, DWORD ms, BOOL a) { (void)ms; (void)a; return hc_GetOverlappedResult(h, ov, n, TRUE); }
static WINAPI BOOL hc_CancelIo(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL hc_CancelIoEx(HANDLE h, OVERLAPPED *o) { (void)h; (void)o; return TRUE; }

static WINAPI BOOL hc_SetFilePointerEx(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    off_t r = lseek(fd, dist, method == 0 ? SEEK_SET : method == 1 ? SEEK_CUR : SEEK_END);
    hc_object_release(o);
    if (r < 0) { hc_set_last_error(hc_errno_to_win(errno)); return FALSE; }
    if (newpos) *newpos = r;
    return TRUE;
}
static WINAPI DWORD hc_SetFilePointer(HANDLE h, LONG lo, LONG *hi, DWORD method)
{
    LONGLONG d = hi ? ((LONGLONG)*hi << 32) | (DWORD)lo : lo, np;
    if (!hc_SetFilePointerEx(h, d, &np, method)) return 0xFFFFFFFF;
    if (hi) *hi = (LONG)(np >> 32);
    hc_set_last_error(0);
    return (DWORD)np;
}
static WINAPI BOOL hc_GetFileSizeEx(HANDLE h, LONGLONG *sz)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    struct stat st; int r = fstat(fd, &st);
    hc_object_release(o);
    if (r) { hc_set_last_error(hc_errno_to_win(errno)); return FALSE; }
    *sz = st.st_size;
    return TRUE;
}
static WINAPI DWORD hc_GetFileSize(HANDLE h, DWORD *hi)
{
    LONGLONG s;
    if (!hc_GetFileSizeEx(h, &s)) return 0xFFFFFFFF;
    if (hi) *hi = (DWORD)(s >> 32);
    return (DWORD)s;
}
static WINAPI DWORD hc_GetFileType(HANDLE h)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return 0;
    struct stat st; fstat(fd, &st);
    hc_object_release(o);
    if (S_ISCHR(st.st_mode)) return 2;   /* FILE_TYPE_CHAR */
    if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) return 3;
    return 1;
}
static WINAPI BOOL hc_FlushFileBuffers(HANDLE h) { hc_object *o; int fd = handle_fd(h, &o); if (fd < 0) return FALSE; if (fd > 2) fdatasync(fd); hc_object_release(o); return TRUE; }
static WINAPI BOOL hc_SetEndOfFile(HANDLE h)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    int r = ftruncate(fd, lseek(fd, 0, SEEK_CUR));
    hc_object_release(o);
    return r == 0;
}
static WINAPI BOOL hc_LockFile(HANDLE h, DWORD a, DWORD b, DWORD c, DWORD d) { (void)h; (void)a; (void)b; (void)c; (void)d; return TRUE; }
static WINAPI BOOL hc_UnlockFile(HANDLE h, DWORD a, DWORD b, DWORD c, DWORD d) { (void)h; (void)a; (void)b; (void)c; (void)d; return TRUE; }
static WINAPI BOOL hc_LockFileEx(HANDLE h, DWORD f, DWORD r, DWORD l, DWORD hi, OVERLAPPED *o) { (void)h; (void)f; (void)r; (void)l; (void)hi; (void)o; return TRUE; }
static WINAPI BOOL hc_UnlockFileEx(HANDLE h, DWORD r, DWORD l, DWORD hi, OVERLAPPED *o) { (void)h; (void)r; (void)l; (void)hi; (void)o; return TRUE; }

static void unix_to_ft(const struct timespec *ts, FILETIME *ft)
{
    uint64_t t = (uint64_t)ts->tv_sec * 10000000ull + ts->tv_nsec / 100 + 116444736000000000ull;
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32);
}
static DWORD attrs_from_stat(const struct stat *st, const char *name)
{
    DWORD a = S_ISDIR(st->st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
    if (!(st->st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    const char *b = name ? strrchr(name, '/') : NULL;
    b = b ? b + 1 : name;
    if (b && b[0] == '.' && strcmp(b, ".") && strcmp(b, "..")) a |= FILE_ATTRIBUTE_HIDDEN;
    return a;
}

typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime; DWORD dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow; } BY_HANDLE_FILE_INFORMATION;
static WINAPI BOOL hc_GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    struct stat st; fstat(fd, &st);
    fi->dwFileAttributes = attrs_from_stat(&st, o->u.file.path);
    hc_object_release(o);
    unix_to_ft(&st.st_ctim, &fi->ftCreationTime); unix_to_ft(&st.st_atim, &fi->ftLastAccessTime); unix_to_ft(&st.st_mtim, &fi->ftLastWriteTime);
    fi->dwVolumeSerialNumber = (DWORD)st.st_dev; fi->nFileSizeHigh = (DWORD)(st.st_size >> 32); fi->nFileSizeLow = (DWORD)st.st_size;
    fi->nNumberOfLinks = (DWORD)st.st_nlink; fi->nFileIndexHigh = (DWORD)(st.st_ino >> 32); fi->nFileIndexLow = (DWORD)st.st_ino;
    return TRUE;
}
static WINAPI BOOL hc_GetFileTime(HANDLE h, FILETIME *c, FILETIME *a, FILETIME *w)
{
    BY_HANDLE_FILE_INFORMATION fi;
    if (!hc_GetFileInformationByHandle(h, &fi)) return FALSE;
    if (c) *c = fi.ftCreationTime; if (a) *a = fi.ftLastAccessTime; if (w) *w = fi.ftLastWriteTime;
    return TRUE;
}
static WINAPI BOOL hc_SetFileTime(HANDLE h, const FILETIME *c, const FILETIME *a, const FILETIME *w) { (void)h; (void)c; (void)a; (void)w; return TRUE; }
static WINAPI BOOL hc_GetFileInformationByHandleEx(HANDLE h, int cls, void *buf, DWORD size)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    struct stat st; fstat(fd, &st);
    BOOL ok = TRUE;
    if (cls == 0 && size >= 40) {          /* FileBasicInfo */
        uint8_t *b = buf; FILETIME ft;
        unix_to_ft(&st.st_ctim, &ft); memcpy(b, &ft, 8); unix_to_ft(&st.st_atim, &ft); memcpy(b + 8, &ft, 8);
        unix_to_ft(&st.st_mtim, &ft); memcpy(b + 16, &ft, 8); memcpy(b + 24, &ft, 8);
        *(DWORD *)(b + 32) = attrs_from_stat(&st, o->u.file.path);
    } else if (cls == 1 && size >= 24) {   /* FileStandardInfo */
        uint8_t *b = buf;
        *(LONGLONG *)b = (st.st_blocks * 512); *(LONGLONG *)(b + 8) = st.st_size; *(DWORD *)(b + 16) = (DWORD)st.st_nlink;
        b[20] = 0; b[21] = S_ISDIR(st.st_mode);
    } else if (cls == 2 && size >= 8) {    /* FileNameInfo */
        char *wp = o->u.file.path ? hc_unix_to_win(o->u.file.path) : strdup("\\");
        char *np = wp[1] == ':' ? wp + 2 : wp;
        WCHAR *w = hc_u2w(np, -1); size_t l = hc_wcslen(w) * 2;
        *(DWORD *)buf = (DWORD)l;
        if (size < 4 + l) { ok = FALSE; hc_set_last_error(ERROR_MORE_DATA); }
        else memcpy((uint8_t *)buf + 4, w, l);
        free(w); free(wp);
    } else if (cls == 18 && size >= 24) {  /* FileIdInfo */
        memset(buf, 0, 24); *(ULONGLONG *)buf = st.st_dev; *(ULONGLONG *)((uint8_t *)buf + 8) = st.st_ino;
    } else { ok = FALSE; hc_set_last_error(ERROR_NOT_SUPPORTED); }
    hc_object_release(o);
    return ok;
}
static WINAPI BOOL hc_SetFileInformationByHandle(HANDLE h, int cls, void *buf, DWORD size)
{
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return FALSE;
    BOOL ok = TRUE;
    if (cls == 4 && size >= 1) o->u.file.delete_on_close = *(BOOLEAN *)buf;            /* FileDispositionInfo */
    else if (cls == 6 && size >= 8) ok = ftruncate(fd, *(LONGLONG *)buf) == 0;         /* FileEndOfFileInfo */
    else if (cls == 5) ok = TRUE;                                                       /* FileAllocationInfo */
    hc_object_release(o);
    return ok;
}
static WINAPI DWORD hc_GetFinalPathNameByHandleW(HANDLE h, LPWSTR buf, DWORD n, DWORD flags)
{
    (void)flags;
    hc_object *o; int fd = handle_fd(h, &o);
    if (fd < 0) return 0;
    char *wp = o->u.file.path ? hc_unix_to_win(o->u.file.path) : strdup("C:\\");
    hc_object_release(o);
    char full[PATH_MAX + 8]; snprintf(full, sizeof full, "\\\\?\\%s", wp); free(wp);
    WCHAR *w = hc_u2w(full, -1); DWORD l = (DWORD)hc_wcslen(w);
    if (l >= n) { free(w); return l + 1; }
    memcpy(buf, w, (l + 1) * 2); free(w);
    return l;
}

/* ------------------------------------------------------------------ path-based APIs */

#define PATH_API_A(name, body) static WINAPI BOOL hc_##name##A(LPCSTR p) { char *u = hc_win_to_unix(p); BOOL r = body; free(u); return r; }
#define PATH_API_W(name) static WINAPI BOOL hc_##name##W(LPCWSTR p) { char *a = hc_w2u(p, -1); BOOL r = hc_##name##A(a); free(a); return r; }

static BOOL set_err(int ok) { if (!ok) hc_set_last_error(hc_errno_to_win(errno)); return ok; }
PATH_API_A(DeleteFile, set_err(unlink(u) == 0))
PATH_API_W(DeleteFile)
PATH_API_A(RemoveDirectory, set_err(rmdir(u) == 0))
PATH_API_W(RemoveDirectory)
static WINAPI BOOL hc_CreateDirectoryA(LPCSTR p, void *sa) { (void)sa; char *u = hc_win_to_unix(p); BOOL r = mkdir(u, 0755) == 0; if (!r) hc_set_last_error(errno == EEXIST ? ERROR_ALREADY_EXISTS : hc_errno_to_win(errno)); free(u); return r; }
static WINAPI BOOL hc_CreateDirectoryW(LPCWSTR p, void *sa) { char *a = hc_w2u(p, -1); BOOL r = hc_CreateDirectoryA(a, sa); free(a); return r; }
static WINAPI BOOL hc_CreateDirectoryExW(LPCWSTR t, LPCWSTR p, void *sa) { (void)t; return hc_CreateDirectoryW(p, sa); }

static WINAPI DWORD hc_GetFileAttributesA(LPCSTR p)
{
    char *u = hc_win_to_unix(p);
    struct stat st;
    if (stat(u, &st) != 0) { hc_set_last_error(hc_errno_to_win(errno)); free(u); return INVALID_FILE_ATTRIBUTES; }
    DWORD a = attrs_from_stat(&st, u);
    free(u);
    return a;
}
static WINAPI DWORD hc_GetFileAttributesW(LPCWSTR p) { char *a = hc_w2u(p, -1); DWORD r = hc_GetFileAttributesA(a); free(a); return r; }
static WINAPI BOOL hc_SetFileAttributesA(LPCSTR p, DWORD a) { (void)p; (void)a; return TRUE; }
static WINAPI BOOL hc_SetFileAttributesW(LPCWSTR p, DWORD a) { (void)p; (void)a; return TRUE; }
typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime; DWORD nFileSizeHigh, nFileSizeLow; } WIN32_FILE_ATTRIBUTE_DATA;
static WINAPI BOOL hc_GetFileAttributesExA(LPCSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d)
{
    (void)lvl;
    char *u = hc_win_to_unix(p); struct stat st;
    if (stat(u, &st) != 0) { hc_set_last_error(hc_errno_to_win(errno)); free(u); return FALSE; }
    d->dwFileAttributes = attrs_from_stat(&st, u); free(u);
    unix_to_ft(&st.st_ctim, &d->ftCreationTime); unix_to_ft(&st.st_atim, &d->ftLastAccessTime); unix_to_ft(&st.st_mtim, &d->ftLastWriteTime);
    d->nFileSizeHigh = (DWORD)(st.st_size >> 32); d->nFileSizeLow = (DWORD)st.st_size;
    return TRUE;
}
static WINAPI BOOL hc_GetFileAttributesExW(LPCWSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d) { char *a = hc_w2u(p, -1); BOOL r = hc_GetFileAttributesExA(a, lvl, d); free(a); return r; }

static WINAPI BOOL hc_MoveFileExA(LPCSTR a, LPCSTR b, DWORD flags)
{
    char *ua = hc_win_to_unix(a);
    if (!b) { int r = unlink(ua); free(ua); return r == 0; }
    char *ub = hc_win_to_unix(b);
    BOOL ok;
    if (!(flags & 1 /* REPLACE_EXISTING */) && access(ub, F_OK) == 0) { hc_set_last_error(ERROR_ALREADY_EXISTS); ok = FALSE; }
    else ok = set_err(rename(ua, ub) == 0);
    free(ua); free(ub);
    return ok;
}
static WINAPI BOOL hc_MoveFileExW(LPCWSTR a, LPCWSTR b, DWORD f) { char *x = hc_w2u(a, -1), *y = hc_w2u(b, -1); BOOL r = hc_MoveFileExA(x, y, f); free(x); free(y); return r; }
static WINAPI BOOL hc_MoveFileA(LPCSTR a, LPCSTR b) { return hc_MoveFileExA(a, b, 0); }
static WINAPI BOOL hc_MoveFileW(LPCWSTR a, LPCWSTR b) { return hc_MoveFileExW(a, b, 0); }
static WINAPI BOOL hc_ReplaceFileW(LPCWSTR a, LPCWSTR b, LPCWSTR bk, DWORD f, void *x, void *y) { (void)bk; (void)f; (void)x; (void)y; return hc_MoveFileExW(b, a, 1); }
static WINAPI BOOL hc_CopyFileA(LPCSTR a, LPCSTR b, BOOL fail)
{
    char *ua = hc_win_to_unix(a), *ub = hc_win_to_unix(b);
    int in = open(ua, O_RDONLY | O_CLOEXEC), out = -1; BOOL ok = FALSE;
    if (in >= 0) out = open(ub, O_WRONLY | O_CREAT | O_CLOEXEC | (fail ? O_EXCL : O_TRUNC), 0644);
    if (in >= 0 && out >= 0) {
        char buf[65536]; ssize_t n; ok = TRUE;
        while ((n = read(in, buf, sizeof buf)) > 0) if (write(out, buf, n) != n) { ok = FALSE; break; }
    } else hc_set_last_error(errno == EEXIST ? ERROR_FILE_EXISTS : hc_errno_to_win(errno));
    if (in >= 0) close(in);
    if (out >= 0) close(out);
    free(ua); free(ub);
    return ok;
}
static WINAPI BOOL hc_CopyFileW(LPCWSTR a, LPCWSTR b, BOOL f) { char *x = hc_w2u(a, -1), *y = hc_w2u(b, -1); BOOL r = hc_CopyFileA(x, y, f); free(x); free(y); return r; }
static WINAPI BOOL hc_CopyFileExW(LPCWSTR a, LPCWSTR b, void *p, void *d, BOOL *c, DWORD f) { (void)p; (void)d; (void)c; return hc_CopyFileW(a, b, (f & 1) != 0); }

/* ------------------------------------------------------------------ directories */

static WINAPI DWORD hc_GetCurrentDirectoryA(DWORD n, LPSTR buf)
{
    char cwd[PATH_MAX]; if (!getcwd(cwd, sizeof cwd)) return 0;
    char *w = hc_unix_to_win(cwd); DWORD l = (DWORD)strlen(w);
    if (l >= n) { free(w); return l + 1; }
    memcpy(buf, w, l + 1); free(w);
    return l;
}
static WINAPI DWORD hc_GetCurrentDirectoryW(DWORD n, LPWSTR buf)
{
    char tmp[PATH_MAX + 8]; DWORD l = hc_GetCurrentDirectoryA(sizeof tmp, tmp);
    if (!l) return 0;
    WCHAR *w = hc_u2w(tmp, -1); l = (DWORD)hc_wcslen(w);
    if (l >= n) { free(w); return l + 1; }
    memcpy(buf, w, (l + 1) * 2); free(w);
    return l;
}
static WINAPI BOOL hc_SetCurrentDirectoryA(LPCSTR p) { char *u = hc_win_to_unix(p); BOOL r = set_err(chdir(u) == 0); free(u); return r; }
static WINAPI BOOL hc_SetCurrentDirectoryW(LPCWSTR p) { char *a = hc_w2u(p, -1); BOOL r = hc_SetCurrentDirectoryA(a); free(a); return r; }

static DWORD copy_out_a(const char *s, LPSTR buf, DWORD n) { DWORD l = (DWORD)strlen(s); if (l >= n) return l + 1; memcpy(buf, s, l + 1); return l; }
static DWORD copy_out_w(const char *s, LPWSTR buf, DWORD n) { WCHAR *w = hc_u2w(s, -1); DWORD l = (DWORD)hc_wcslen(w); if (l >= n) { free(w); return l + 1; } memcpy(buf, w, (l + 1) * 2); free(w); return l; }

static WINAPI DWORD hc_GetTempPathA(DWORD n, LPSTR buf) { char *t = hc_env_get("TEMP"); char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\", t ? t : "C:\\windows\\temp"); free(t); return copy_out_a(p, buf, n); }
static WINAPI DWORD hc_GetTempPathW(DWORD n, LPWSTR buf) { char p[MAX_PATH]; hc_GetTempPathA(sizeof p, p); return copy_out_w(p, buf, n); }
static WINAPI DWORD hc_GetTempPath2W(DWORD n, LPWSTR buf) { return hc_GetTempPathW(n, buf); }
static WINAPI UINT hc_GetTempFileNameA(LPCSTR dir, LPCSTR pre, UINT unique, LPSTR out)
{
    static unsigned counter;
    unsigned u = unique ? unique : ((unsigned)getpid() << 8) + ++counter;
    sprintf(out, "%s%s%.3s%04X.tmp", dir, (dir[0] && dir[strlen(dir) - 1] == '\\') ? "" : "\\", pre ? pre : "", u & 0xFFFF);
    if (!unique) { HANDLE h = create_file(out, GENERIC_WRITE, 0, CREATE_NEW, 0); if (h != INVALID_HANDLE_VALUE) hc_handle_close(h); }
    return u & 0xFFFF;
}
static WINAPI UINT hc_GetTempFileNameW(LPCWSTR dir, LPCWSTR pre, UINT unique, LPWSTR out)
{ char *d = hc_w2u(dir, -1), *p = hc_w2u(pre, -1), o[MAX_PATH * 2]; UINT r = hc_GetTempFileNameA(d, p, unique, o); copy_out_w(o, out, MAX_PATH); free(d); free(p); return r; }
static WINAPI UINT hc_GetWindowsDirectoryA(LPSTR b, UINT n) { return copy_out_a("C:\\windows", b, n); }
static WINAPI UINT hc_GetWindowsDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows", b, n); }
static WINAPI UINT hc_GetSystemDirectoryA(LPSTR b, UINT n) { return copy_out_a("C:\\windows\\system32", b, n); }
static WINAPI UINT hc_GetSystemDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows\\system32", b, n); }
static WINAPI UINT hc_GetSystemWindowsDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows", b, n); }
static WINAPI UINT hc_GetSystemWow64DirectoryW(LPWSTR b, UINT n) { (void)b; (void)n; hc_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }

static void full_path(const char *in, char *out, size_t n)
{
    char cwd[MAX_PATH * 4];
    if ((in[0] && in[1] == ':') || (in[0] == '\\' && in[1] == '\\')) snprintf(out, n, "%s", in);
    else if (in[0] == '\\' || in[0] == '/') snprintf(out, n, "C:%s", in);
    else { hc_GetCurrentDirectoryA(sizeof cwd, cwd); snprintf(out, n, "%s\\%s", cwd, in); }
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
    /* collapse "." and ".." components */
    char *parts[256]; int np = 0; char tmp[MAX_PATH * 4]; snprintf(tmp, sizeof tmp, "%s", out);
    char *save, *tok = strtok_r(tmp, "\\", &save);
    while (tok && np < 256) {
        if (!strcmp(tok, ".")) {} else if (!strcmp(tok, "..")) { if (np > 1) np--; } else parts[np++] = tok;
        tok = strtok_r(NULL, "\\", &save);
    }
    size_t o = 0; out[0] = 0;
    for (int i = 0; i < np && o < n; i++) o += snprintf(out + o, n - o, "%s%s", parts[i], (i < np - 1 || np == 1) ? "\\" : "");
    size_t l = strlen(in);
    if (l && (in[l - 1] == '\\' || in[l - 1] == '/') && o && out[o - 1] != '\\' && o + 1 < n) { out[o++] = '\\'; out[o] = 0; }
}
static WINAPI DWORD hc_GetFullPathNameA(LPCSTR in, DWORD n, LPSTR buf, LPSTR *file)
{
    char full[MAX_PATH * 4]; full_path(in, full, sizeof full);
    DWORD r = copy_out_a(full, buf, n);
    if (file && r < n) { char *s = strrchr(buf, '\\'); *file = (s && s[1]) ? s + 1 : NULL; }
    return r;
}
static WINAPI DWORD hc_GetFullPathNameW(LPCWSTR in, DWORD n, LPWSTR buf, LPWSTR *file)
{
    char *a = hc_w2u(in, -1), full[MAX_PATH * 4]; full_path(a, full, sizeof full); free(a);
    DWORD r = copy_out_w(full, buf, n);
    if (file && r < n) { WCHAR *s = NULL; for (WCHAR *p = buf; *p; p++) if (*p == '\\') s = p; *file = (s && s[1]) ? s + 1 : NULL; }
    return r;
}
static WINAPI DWORD hc_GetLongPathNameW(LPCWSTR s, LPWSTR d, DWORD n) { DWORD l = (DWORD)hc_wcslen(s); if (l >= n) return l + 1; memmove(d, s, (l + 1) * 2); return l; }
static WINAPI DWORD hc_GetShortPathNameW(LPCWSTR s, LPWSTR d, DWORD n) { return hc_GetLongPathNameW(s, d, n); }
static WINAPI DWORD hc_GetLongPathNameA(LPCSTR s, LPSTR d, DWORD n) { return copy_out_a(s, d, n); }
static WINAPI UINT hc_GetDriveTypeW(LPCWSTR r) { (void)r; return 3; /* DRIVE_FIXED */ }
static WINAPI UINT hc_GetDriveTypeA(LPCSTR r) { (void)r; return 3; }
static WINAPI DWORD hc_GetLogicalDrives(void) { return (1u << 2) | (1u << 25); }   /* C: and Z: */
static WINAPI BOOL hc_GetDiskFreeSpaceExW(LPCWSTR p, ULONGLONG *avail, ULONGLONG *total, ULONGLONG *free_)
{
    char *a = hc_w2u(p ? p : (LPCWSTR)u"C:\\", -1); char *u = hc_win_to_unix(a); free(a);
    struct statvfs s; int r = statvfs(u, &s); free(u);
    if (r) { hc_set_last_error(hc_errno_to_win(errno)); return FALSE; }
    if (avail) *avail = (ULONGLONG)s.f_bavail * s.f_frsize;
    if (total) *total = (ULONGLONG)s.f_blocks * s.f_frsize;
    if (free_) *free_ = (ULONGLONG)s.f_bfree * s.f_frsize;
    return TRUE;
}
static WINAPI BOOL hc_GetDiskFreeSpaceExA(LPCSTR p, ULONGLONG *a, ULONGLONG *t, ULONGLONG *f) { WCHAR *w = p ? hc_u2w(p, -1) : NULL; BOOL r = hc_GetDiskFreeSpaceExW(w, a, t, f); free(w); return r; }
static WINAPI BOOL hc_GetVolumeInformationW(LPCWSTR r, LPWSTR name, DWORD nl, DWORD *serial, DWORD *maxc, DWORD *flags, LPWSTR fs, DWORD fl)
{
    (void)r;
    if (name && nl) name[0] = 0;
    if (serial) *serial = 0x48434C4E; if (maxc) *maxc = 255; if (flags) *flags = 0x3;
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

static bool find_next(hc_object *o, char *name, size_t n, struct stat *st)
{
    struct dirent *de;
    while ((de = readdir(o->u.find.dir))) {
        if (fnmatch(o->u.find.pattern, de->d_name, FNM_CASEFOLD) != 0 &&
            !(!strcmp(o->u.find.pattern, "*.*")) ) continue;
        snprintf(name, n, "%s", de->d_name);
        char full[PATH_MAX]; snprintf(full, sizeof full, "%s/%s", o->u.find.dirpath, de->d_name);
        if (stat(full, st) != 0) memset(st, 0, sizeof *st);
        return true;
    }
    return false;
}
static void fill_find_a(WIN32_FIND_DATAA *fd, const char *name, const struct stat *st)
{
    memset(fd, 0, sizeof *fd);
    fd->dwFileAttributes = attrs_from_stat(st, name);
    unix_to_ft(&st->st_ctim, &fd->ftCreationTime); unix_to_ft(&st->st_atim, &fd->ftLastAccessTime); unix_to_ft(&st->st_mtim, &fd->ftLastWriteTime);
    fd->nFileSizeHigh = (DWORD)(st->st_size >> 32); fd->nFileSizeLow = (DWORD)st->st_size;
    snprintf(fd->cFileName, MAX_PATH, "%s", name);
}
static void fill_find_w(WIN32_FIND_DATAW *fd, const char *name, const struct stat *st)
{
    WIN32_FIND_DATAA a; fill_find_a(&a, name, st);
    memset(fd, 0, sizeof *fd);
    memcpy(fd, &a, offsetof(WIN32_FIND_DATAA, cFileName));
    hc_utf8_to_utf16(name, -1, fd->cFileName, MAX_PATH - 1);
}

static hc_object *find_open(const char *wpat)
{
    char tmp[PATH_MAX]; snprintf(tmp, sizeof tmp, "%s", wpat);
    char *sep = strrchr(tmp, '\\'); char *sep2 = strrchr(tmp, '/'); if (sep2 > sep) sep = sep2;
    const char *pat; char dir[PATH_MAX];
    if (sep) { *sep = 0; pat = sep + 1; snprintf(dir, sizeof dir, "%s", tmp[0] ? tmp : "\\"); if (strlen(dir) == 2 && dir[1] == ':') strcat(dir, "\\"); }
    else { pat = tmp; snprintf(dir, sizeof dir, "."); }
    char *ud = hc_win_to_unix(dir);
    DIR *d = opendir(ud);
    if (!d) { hc_set_last_error(errno == ENOENT ? ERROR_PATH_NOT_FOUND : hc_errno_to_win(errno)); free(ud); return NULL; }
    hc_object *o = hc_object_new(HC_OBJ_FIND);
    o->u.find.dir = d; o->u.find.dirpath = ud;
    o->u.find.pattern = strdup(!strcmp(pat, "*.*") ? "*" : pat);
    return o;
}
static WINAPI HANDLE hc_FindFirstFileA(LPCSTR pat, WIN32_FIND_DATAA *fd)
{
    hc_object *o = find_open(pat);
    if (!o) return INVALID_HANDLE_VALUE;
    char name[NAME_MAX + 1]; struct stat st;
    if (!find_next(o, name, sizeof name, &st)) { hc_object_release(o); hc_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    fill_find_a(fd, name, &st);
    return hc_handle_alloc(o);
}
static WINAPI HANDLE hc_FindFirstFileW(LPCWSTR pat, WIN32_FIND_DATAW *fd)
{
    char *a = hc_w2u(pat, -1); hc_object *o = find_open(a); free(a);
    if (!o) return INVALID_HANDLE_VALUE;
    char name[NAME_MAX + 1]; struct stat st;
    if (!find_next(o, name, sizeof name, &st)) { hc_object_release(o); hc_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    fill_find_w(fd, name, &st);
    return hc_handle_alloc(o);
}
static WINAPI HANDLE hc_FindFirstFileExW(LPCWSTR pat, int lvl, WIN32_FIND_DATAW *fd, int op, void *f, DWORD flags) { (void)lvl; (void)op; (void)f; (void)flags; return hc_FindFirstFileW(pat, fd); }
static WINAPI HANDLE hc_FindFirstFileExA(LPCSTR pat, int lvl, WIN32_FIND_DATAA *fd, int op, void *f, DWORD flags) { (void)lvl; (void)op; (void)f; (void)flags; return hc_FindFirstFileA(pat, fd); }
static WINAPI BOOL hc_FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_FIND);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    char name[NAME_MAX + 1]; struct stat st;
    bool ok = find_next(o, name, sizeof name, &st);
    hc_object_release(o);
    if (!ok) { hc_set_last_error(ERROR_NO_MORE_FILES); return FALSE; }
    fill_find_a(fd, name, &st);
    return TRUE;
}
static WINAPI BOOL hc_FindNextFileW(HANDLE h, WIN32_FIND_DATAW *fd)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_FIND);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    char name[NAME_MAX + 1]; struct stat st;
    bool ok = find_next(o, name, sizeof name, &st);
    hc_object_release(o);
    if (!ok) { hc_set_last_error(ERROR_NO_MORE_FILES); return FALSE; }
    fill_find_w(fd, name, &st);
    return TRUE;
}
static WINAPI BOOL hc_FindClose(HANDLE h) { return hc_handle_close(h); }

/* ------------------------------------------------------------------ file mappings */

static WINAPI HANDLE hc_CreateFileMappingA(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name)
{
    (void)sa;
    uint64_t size = ((uint64_t)hi << 32) | lo;
    int fd;
    if (file == INVALID_HANDLE_VALUE) {
        if (name) { hc_object *ex = NULL; (void)ex; }
        fd = memfd_create(name ? name : "halcyon-mapping", MFD_CLOEXEC);
        if (fd < 0 || ftruncate(fd, (off_t)size) != 0) { hc_set_last_error(ERROR_NOT_ENOUGH_MEMORY); if (fd >= 0) close(fd); return NULL; }
    } else {
        hc_object *f = hc_handle_get(file, HC_OBJ_FILE);
        if (!f) { hc_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
        fd = dup(f->u.file.fd);
        hc_object_release(f);
        struct stat st; fstat(fd, &st);
        if (!size) size = st.st_size;
        else if ((off_t)size > st.st_size && ((prot & 0xFF) == 0x04 || (prot & 0xFF) == 0x40)) { if (ftruncate(fd, (off_t)size)) {} }
    }
    hc_object *o = hc_object_new(HC_OBJ_MAPPING);
    o->u.mapping.fd = fd; o->u.mapping.size = size; o->u.mapping.prot = prot;
    if (name) o->name = strdup(name);
    return hc_handle_alloc(o);
}
static WINAPI HANDLE hc_CreateFileMappingW(HANDLE f, void *sa, DWORD p, DWORD hi, DWORD lo, LPCWSTR n) { char *a = hc_w2u(n, -1); HANDLE h = hc_CreateFileMappingA(f, sa, p, hi, lo, a); free(a); return h; }
static WINAPI void *hc_MapViewOfFileEx(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T n, void *addr)
{
    hc_object *o = hc_handle_get(h, HC_OBJ_MAPPING);
    if (!o) { hc_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    off_t off = ((off_t)hi << 32) | lo;
    if (!n) n = o->u.mapping.size - off;
    int prot = PROT_READ, flags = MAP_SHARED;
    if (access & 0x2 /* FILE_MAP_WRITE */) prot |= PROT_WRITE;
    if (access & 0x1 /* FILE_MAP_COPY */) { flags = MAP_PRIVATE; prot |= PROT_WRITE; }
    if (access & 0x20 /* FILE_MAP_EXECUTE */) prot |= PROT_EXEC;
    void *p = mmap(addr, n, prot, flags | (addr ? MAP_FIXED_NOREPLACE : 0), o->u.mapping.fd, off);
    hc_object_release(o);
    if (p == MAP_FAILED) { hc_set_last_error(hc_errno_to_win(errno)); return NULL; }
    hc_memory_register(p, (n + 0xFFF) & ~0xFFFul, (prot & PROT_WRITE) ? 0x04 : 0x02, 0x40000 /* MEM_MAPPED */, p);
    return p;
}
static WINAPI void *hc_MapViewOfFile(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T n) { return hc_MapViewOfFileEx(h, access, hi, lo, n, NULL); }
static WINAPI BOOL hc_UnmapViewOfFile(const void *p)
{
    /* query our region table for the size */
    typedef struct { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; WORD PartitionId; SIZE_T RegionSize; DWORD State, Protect, Type; } MBI;
    MBI mbi; memset(&mbi, 0, sizeof mbi);
    SIZE_T (WINAPI *vq)(const void *, MBI *, SIZE_T) = hc_builtin_lookup("kernel32", "VirtualQuery");
    if (vq(p, &mbi, sizeof mbi) && mbi.RegionSize) munmap((void *)p, mbi.RegionSize);
    hc_memory_unregister((void *)p);
    return TRUE;
}
static WINAPI BOOL hc_UnmapViewOfFileEx(const void *p, ULONG f) { (void)f; return hc_UnmapViewOfFile(p); }
static WINAPI BOOL hc_FlushViewOfFile(const void *p, SIZE_T n) { msync((void *)((uintptr_t)p & ~0xFFFul), n ? n : 4096, MS_ASYNC); return TRUE; }
static WINAPI HANDLE hc_OpenFileMappingW(DWORD a, BOOL i, LPCWSTR n) { (void)a; (void)i; (void)n; hc_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }

/* ------------------------------------------------------------------ pipes (anonymous) */

static WINAPI BOOL hc_CreatePipe(HANDLE *r, HANDLE *w, void *sa, DWORD sz)
{
    (void)sa; (void)sz;
    int fds[2];
    if (pipe2(fds, O_CLOEXEC)) { hc_set_last_error(hc_errno_to_win(errno)); return FALSE; }
    *r = hc_handle_alloc(file_obj(fds[0], NULL)); *w = hc_handle_alloc(file_obj(fds[1], NULL));
    return TRUE;
}
static WINAPI BOOL hc_PeekNamedPipe(HANDLE h, void *b, DWORD n, DWORD *r, DWORD *avail, DWORD *left) { (void)h; (void)b; (void)n; if (r) *r = 0; if (avail) *avail = 0; if (left) *left = 0; return TRUE; }

/* console writes go straight to the fd */
static WINAPI BOOL hc_WriteConsoleA(HANDLE h, const void *b, DWORD n, DWORD *w, void *r) { (void)r; return hc_WriteFile(h, b, n, w, NULL); }
static WINAPI BOOL hc_WriteConsoleW(HANDLE h, const void *b, DWORD n, DWORD *w, void *r)
{
    (void)r;
    char *s = hc_w2u(b, (int)n);
    DWORD x; BOOL ok = hc_WriteFile(h, s, (DWORD)strlen(s), &x, NULL);
    free(s);
    if (w) *w = n;
    return ok;
}
static WINAPI BOOL hc_ReadConsoleA(HANDLE h, void *b, DWORD n, DWORD *r, void *c) { (void)c; return hc_ReadFile(h, b, n, r, NULL); }

HC_EXPORTS("kernel32", file,
    HC_X(GetStdHandle), HC_X(SetStdHandle), HC_X(CreateFileA), HC_X(CreateFileW), HC_X(CreateFile2),
    HC_X(ReadFile), HC_X(WriteFile), HC_X(ReadFileEx), HC_X(WriteFileEx), HC_X(GetOverlappedResult), HC_X(GetOverlappedResultEx),
    HC_X(CancelIo), HC_X(CancelIoEx),
    HC_X(SetFilePointer), HC_X(SetFilePointerEx), HC_X(GetFileSize), HC_X(GetFileSizeEx), HC_X(GetFileType), HC_X(FlushFileBuffers),
    HC_X(SetEndOfFile), HC_X(LockFile), HC_X(UnlockFile), HC_X(LockFileEx), HC_X(UnlockFileEx),
    HC_X(GetFileInformationByHandle), HC_X(GetFileTime), HC_X(SetFileTime), HC_X(GetFileInformationByHandleEx),
    HC_X(SetFileInformationByHandle), HC_X(GetFinalPathNameByHandleW),
    HC_X(DeleteFileA), HC_X(DeleteFileW), HC_X(RemoveDirectoryA), HC_X(RemoveDirectoryW), HC_X(CreateDirectoryA), HC_X(CreateDirectoryW),
    HC_X(CreateDirectoryExW), HC_X(GetFileAttributesA), HC_X(GetFileAttributesW), HC_X(SetFileAttributesA), HC_X(SetFileAttributesW),
    HC_X(GetFileAttributesExA), HC_X(GetFileAttributesExW), HC_X(MoveFileExA), HC_X(MoveFileExW), HC_X(MoveFileA), HC_X(MoveFileW),
    HC_X(ReplaceFileW), HC_X(CopyFileA), HC_X(CopyFileW), HC_X(CopyFileExW),
    HC_X(GetCurrentDirectoryA), HC_X(GetCurrentDirectoryW), HC_X(SetCurrentDirectoryA), HC_X(SetCurrentDirectoryW),
    HC_X(GetTempPathA), HC_X(GetTempPathW), HC_X(GetTempPath2W), HC_X(GetTempFileNameA), HC_X(GetTempFileNameW),
    HC_X(GetWindowsDirectoryA), HC_X(GetWindowsDirectoryW), HC_X(GetSystemDirectoryA), HC_X(GetSystemDirectoryW),
    HC_X(GetSystemWindowsDirectoryW), HC_X(GetSystemWow64DirectoryW),
    HC_X(GetFullPathNameA), HC_X(GetFullPathNameW), HC_X(GetLongPathNameW), HC_X(GetShortPathNameW), HC_X(GetLongPathNameA),
    HC_X(GetDriveTypeW), HC_X(GetDriveTypeA), HC_X(GetLogicalDrives), HC_X(GetDiskFreeSpaceExW), HC_X(GetDiskFreeSpaceExA),
    HC_X(GetVolumeInformationW),
    HC_X(FindFirstFileA), HC_X(FindFirstFileW), HC_X(FindFirstFileExA), HC_X(FindFirstFileExW), HC_X(FindNextFileA), HC_X(FindNextFileW), HC_X(FindClose),
    HC_X(CreateFileMappingA), HC_X(CreateFileMappingW), HC_X(MapViewOfFile), HC_X(MapViewOfFileEx), HC_X(UnmapViewOfFile),
    HC_X(UnmapViewOfFileEx), HC_X(FlushViewOfFile), HC_X(OpenFileMappingW),
    HC_X(CreatePipe), HC_X(PeekNamedPipe), HC_X(WriteConsoleA), HC_X(WriteConsoleW), HC_X(ReadConsoleA))
