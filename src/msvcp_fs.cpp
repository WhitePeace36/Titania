/*
 * msvcp140 (x86-64): the functions behind <experimental/filesystem> (_Stat, _Open_dir, _Read_dir,
 * _Make_dir, _Rename, _Statvfs, ...), the __crt* wrappers of the Windows API the STL exports for
 * binary compatibility, __set_stl_sync_api_mode, _Atexit, _Raise_handler and _XLgamma.
 * Behaviour follows Microsoft's STL (stl/src/filesys.cpp, winapisupp.cpp): results are the Win32
 * error codes or the sentinels the headers test for (-1, file_type::not_found, ...).
 */
#ifdef __x86_64__
#include "msvcp.h"
#include <math.h>

using namespace msvcp;

namespace {
typedef char16_t WCH;
enum { MAX_FS_NAME = 260 };
/* std::experimental::filesystem::file_type */
enum { FT_NOT_FOUND = -1, FT_NONE, FT_REGULAR, FT_DIRECTORY, FT_SYMLINK, FT_BLOCK, FT_CHARACTER, FT_FIFO, FT_SOCKET, FT_UNKNOWN };
enum : DWORD {
    ATTR_READONLY = 0x1, ATTR_DIRECTORY = 0x10, INVALID_ATTRS = 0xffffffff,
    E_FILE_NOT_FOUND = 2, E_PATH_NOT_FOUND = 3, E_INVALID_DRIVE = 15, E_BAD_NETPATH = 53, E_INVALID_PARAMETER = 87,
    E_INVALID_NAME = 123, E_BAD_PATHNAME = 161, E_ALREADY_EXISTS = 183,
    SHARE_ALL = 7, OPEN_EXISTING_ = 3, BACKUP_SEMANTICS = 0x02000000, FILE_READ_ATTRIBUTES_ = 0x80,
    FILE_WRITE_ATTRIBUTES_ = 0x100, GENERIC_WRITE_ = 0x40000000, MOVE_COPY_ALLOWED = 2,
};
struct ftime { DWORD lo, hi; };
struct attr_data { DWORD attrs; ftime created, accessed, written; DWORD size_hi, size_lo; };
struct find_data { DWORD attrs; ftime created, accessed, written; DWORD size_hi, size_lo, res0, res1; WCH name[260]; WCH alt[14]; DWORD x[3]; };
struct handle_info { DWORD attrs; ftime created, accessed, written; DWORD serial, size_hi, size_lo, links, index_hi, index_lo; };
struct space_info { uint64_t capacity, free, available; };
const int64_t TICKS_1601_TO_1970 = 116444736000000000LL;

template <class F> F k32(const char *n) { return api<F>("kernel32", n); }
#define K32(name, ...) MSVCP_API("kernel32", name, __VA_ARGS__)
#define GetLastError_ K32("GetLastError", DWORD (WINAPI *)(void))
#define CloseHandle_ K32("CloseHandle", BOOL (WINAPI *)(HANDLE))

WINAPI BOOL attributes(const WCH *path, attr_data *d)
{
    return path && K32("GetFileAttributesExW", BOOL (WINAPI *)(const WCH *, int, void *))(path, 0, d);
}
WINAPI HANDLE open_path(const WCH *path, DWORD access, DWORD flags)
{
    return K32("CreateFileW", HANDLE (WINAPI *)(const WCH *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))(
        path, access, SHARE_ALL, nullptr, OPEN_EXISTING_, flags, nullptr);
}
WINAPI bool handle_info_of(const WCH *path, handle_info *info)
{
    HANDLE h = path ? open_path(path, FILE_READ_ATTRIBUTES_, BACKUP_SEMANTICS) : INVALID_HANDLE_VALUE;
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = K32("GetFileInformationByHandle", BOOL (WINAPI *)(HANDLE, handle_info *))(h, info);
    CloseHandle_(h);
    return ok;
}
inline DWORD win32_result(BOOL ok) { return ok ? 0 : GetLastError_(); }
bool is_dot(const WCH *n) { return n[0] == '.' && (!n[1] || (n[1] == '.' && !n[2])); }
WINAPI WCH *copy_entry(WCH *dest, int *type, const find_data &d)
{
    int i = 0;
    for (; i < MAX_FS_NAME - 1 && d.name[i]; i++) dest[i] = d.name[i];
    dest[i] = 0;
    *type = d.attrs & ATTR_DIRECTORY ? FT_DIRECTORY : FT_REGULAR;
    return dest;
}
} // namespace

/* ------------------------------------------------------------------ <experimental/filesystem> */
/* file_type _Stat(const wchar_t *, perms *): not_found for the "no such path" errors, unknown otherwise */
static WINAPI int tt_Stat(const WCH *path, int *perms)
{
    attr_data d;
    if (attributes(path, &d)) {
        if (perms) *perms = d.attrs & ATTR_READONLY ? 0555 : 0777;
        return d.attrs & ATTR_DIRECTORY ? FT_DIRECTORY : FT_REGULAR;
    }
    if (!path) return FT_NOT_FOUND;
    switch (GetLastError_()) {
    case E_BAD_NETPATH: case E_BAD_PATHNAME: case E_FILE_NOT_FOUND: case E_INVALID_DRIVE:
    case E_INVALID_NAME: case E_INVALID_PARAMETER: case E_PATH_NOT_FOUND:
        return FT_NOT_FOUND;
    }
    return FT_UNKNOWN;
}
static WINAPI int tt_Lstat(const WCH *path, int *perms) { return tt_Stat(path, perms); }

/* uintmax_t _File_size(const wchar_t *): -1 on failure */
static WINAPI uint64_t tt_File_size(const WCH *path)
{
    attr_data d;
    if (!attributes(path, &d)) return ~0ull;
    return (uint64_t)d.size_hi << 32 | d.size_lo;
}
/* int64_t _Last_write_time(const wchar_t *): 100 ns ticks since 1970, -1 on failure */
static WINAPI int64_t tt_Last_write_time(const WCH *path)
{
    attr_data d;
    if (!attributes(path, &d)) return -1;
    return (int64_t)((uint64_t)d.written.hi << 32 | d.written.lo) - TICKS_1601_TO_1970;
}
/* int _Set_last_write_time(const wchar_t *, int64_t): nonzero on success */
static WINAPI int tt_Set_last_write_time(const WCH *path, int64_t when)
{
    HANDLE h = path ? open_path(path, FILE_WRITE_ATTRIBUTES_, BACKUP_SEMANTICS) : INVALID_HANDLE_VALUE;
    if (h == INVALID_HANDLE_VALUE) return 0;
    uint64_t t = (uint64_t)(when + TICKS_1601_TO_1970);
    ftime ft = { (DWORD)t, (DWORD)(t >> 32) };
    int ok = K32("SetFileTime", BOOL (WINAPI *)(HANDLE, const ftime *, const ftime *, const ftime *))(h, nullptr, nullptr, &ft) != 0;
    CloseHandle_(h);
    return ok;
}
/* int _Chmod(const wchar_t *, perms): only the write permission maps (onto the read-only attribute) */
static WINAPI int tt_Chmod(const WCH *path, int mode)
{
    DWORD old = path ? K32("GetFileAttributesW", DWORD (WINAPI *)(const WCH *))(path) : INVALID_ATTRS;
    if (old == INVALID_ATTRS) return -1;
    DWORD attrs = mode & 0222 ? old & ~ATTR_READONLY : old | ATTR_READONLY;
    return attrs == old || K32("SetFileAttributesW", BOOL (WINAPI *)(const WCH *, DWORD))(path, attrs) ? 0 : -1;
}

/* void *_Open_dir(wchar_t (&)[260], const wchar_t *, int &errno, file_type &): the first entry
 * besides "." and ".."; NULL with errno ERROR_BAD_PATHNAME for a bad directory, NULL with errno 0
 * and type unknown for an empty one */
static WINAPI WCH *tt_Read_dir(WCH *dest, HANDLE h, int *type);
static WINAPI HANDLE tt_Open_dir(WCH *dest, const WCH *dir, int *err, int *type)
{
    WCH wild[MAX_FS_NAME + 3];
    int n = 0;
    if (dir) for (; dir[n] && n < MAX_FS_NAME; n++) wild[n] = dir[n];
    if (dir && dir[n]) { *err = E_BAD_PATHNAME; dest[0] = 0; return nullptr; }
    if (n) { wild[n++] = '\\'; wild[n++] = '*'; }
    wild[n] = 0;
    find_data d;
    HANDLE h = K32("FindFirstFileExW", HANDLE (WINAPI *)(const WCH *, int, void *, int, void *, DWORD))(wild, 0, &d, 0, nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) { *err = E_BAD_PATHNAME; dest[0] = 0; return nullptr; }
    *err = 0;
    if (!is_dot(d.name)) copy_entry(dest, type, d);
    else tt_Read_dir(dest, h, type);
    if (!dest[0]) { K32("FindClose", BOOL (WINAPI *)(HANDLE))(h); return nullptr; }
    return h;
}
/* wchar_t *_Read_dir(wchar_t (&)[260], void *, file_type &): "" and type unknown at the end */
static WINAPI WCH *tt_Read_dir(WCH *dest, HANDLE h, int *type)
{
    find_data d;
    while (h && K32("FindNextFileW", BOOL (WINAPI *)(HANDLE, find_data *))(h, &d))
        if (!is_dot(d.name)) return copy_entry(dest, type, d);
    dest[0] = 0;
    *type = FT_UNKNOWN;
    return dest;
}
static WINAPI void tt_Close_dir(HANDLE h) { if (h) K32("FindClose", BOOL (WINAPI *)(HANDLE))(h); }

static WINAPI bool tt_Current_get(WCH *dest)
{
    dest[0] = 0;
    DWORD n = K32("GetCurrentDirectoryW", DWORD (WINAPI *)(DWORD, WCH *))(MAX_FS_NAME, dest);
    return n != 0 && n < MAX_FS_NAME;
}
static WINAPI bool tt_Current_set(const WCH *dir) { return K32("SetCurrentDirectoryW", BOOL (WINAPI *)(const WCH *))(dir) != 0; }
static WINAPI WCH *tt_Temp_get(WCH *dest)
{
    if (!K32("GetTempPathW", DWORD (WINAPI *)(DWORD, WCH *))(MAX_FS_NAME, dest)) dest[0] = 0;
    return dest;
}
/* the experimental symlink reader is not supported by Microsoft's STL either: always "" */
static WINAPI WCH *tt_Symlink_get(WCH *dest, const WCH *) { dest[0] = 0; return dest; }

/* int _Make_dir(const wchar_t *, const wchar_t *): 1 created, 0 already there, -1 error */
static WINAPI int tt_Make_dir(const WCH *path, const WCH *)
{
    if (K32("CreateDirectoryW", BOOL (WINAPI *)(const WCH *, void *))(path, nullptr)) return 1;
    return GetLastError_() == E_ALREADY_EXISTS ? 0 : -1;
}
static WINAPI bool tt_Remove_dir(const WCH *path) { return K32("RemoveDirectoryW", BOOL (WINAPI *)(const WCH *))(path) != 0; }

/* the rest return 0 or the Win32 error */
static WINAPI int tt_Copy_file(const WCH *from, const WCH *to)
{
    return win32_result(K32("CopyFileW", BOOL (WINAPI *)(const WCH *, const WCH *, BOOL))(from, to, FALSE));
}
static WINAPI int tt_Rename(const WCH *from, const WCH *to)
{
    return win32_result(K32("MoveFileExW", BOOL (WINAPI *)(const WCH *, const WCH *, DWORD))(from, to, MOVE_COPY_ALLOWED));
}
static WINAPI int tt_Unlink(const WCH *path) { return win32_result(K32("DeleteFileW", BOOL (WINAPI *)(const WCH *))(path)); }
static WINAPI int tt_Link(const WCH *existing, const WCH *link)
{
    if (!existing || !link) return E_INVALID_PARAMETER;
    return win32_result(K32("CreateHardLinkW", BOOL (WINAPI *)(const WCH *, const WCH *, void *))(link, existing, nullptr));
}
static WINAPI int tt_Symlink(const WCH *existing, const WCH *link)
{
    if (!existing || !link) return E_INVALID_PARAMETER;
    return win32_result(K32("CreateSymbolicLinkW", BOOLEAN (WINAPI *)(const WCH *, const WCH *, DWORD))(link, existing, 0));
}
static WINAPI int tt_Resize(const WCH *path, uint64_t size)
{
    HANDLE h = open_path(path, GENERIC_WRITE_, 0);
    if (h == INVALID_HANDLE_VALUE) return (int)GetLastError_();
    BOOL ok = K32("SetFilePointerEx", BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD))(h, (int64_t)size, nullptr, 0)
           && K32("SetEndOfFile", BOOL (WINAPI *)(HANDLE))(h);
    DWORD err = ok ? 0 : GetLastError_();
    CloseHandle_(h);
    return (int)err;
}
/* int _Equivalent(const wchar_t *, const wchar_t *): 1 same file, 0 different or one missing, -1 both missing */
static WINAPI int tt_Equivalent(const WCH *a, const WCH *b)
{
    handle_info ia, ib;
    bool oka = handle_info_of(a, &ia), okb = handle_info_of(b, &ib);
    if (!oka && !okb) return -1;
    if (!oka || !okb) return 0;
    return ia.serial == ib.serial && ia.index_hi == ib.index_hi && ia.index_lo == ib.index_lo;
}
static WINAPI uint64_t tt_Hard_links(const WCH *path)
{
    handle_info i;
    return handle_info_of(path, &i) ? i.links : ~0ull;
}
/* space_info _Statvfs(const wchar_t *) (returned through a hidden pointer): -1s on failure */
static WINAPI space_info *tt_Statvfs(space_info *ret, const WCH *path)
{
    ret->capacity = ret->free = ret->available = ~0ull;
    WCH dev[MAX_FS_NAME + 2];
    int n = 0;
    if (path) for (; path[n] && n < MAX_FS_NAME; n++) dev[n] = path[n];
    if (path && path[n]) return ret;
    if (!n || (dev[n - 1] != '/' && dev[n - 1] != '\\')) dev[n++] = '/';
    dev[n] = 0;
    uint64_t avail, total, free_;
    if (K32("GetDiskFreeSpaceExW", BOOL (WINAPI *)(const WCH *, uint64_t *, uint64_t *, uint64_t *))(dev, &avail, &total, &free_)) {
        ret->capacity = total; ret->free = free_; ret->available = avail;
    }
    return ret;
}

/* ------------------------------------------------------------------ __crt* wrappers */
namespace {
/* the locale argument is a name; old callers (msvcr-era signatures) pass an LCID */
WINAPI const WCH *locale_name(const WCH *loc, WCH *buf)
{
    if ((ULONG_PTR)loc >= 0x10000) return loc;
    if (!K32("LCIDToLocaleName", int (WINAPI *)(DWORD, WCH *, int, DWORD))((DWORD)(ULONG_PTR)loc, buf, 85, 0)) buf[0] = 0;
    return buf;
}
int wlen(const WCH *s, int n) { int i = 0; if (!s) return n; while (i < n && s[i]) i++; return i; }   /* NULL: CompareString reports it */
int alen(const char *s, int n) { int i = 0; if (!s) return n; while (i < n && s[i]) i++; return i; }
WINAPI UINT ansi_cp(const WCH *loc, int cp)
{
    if (cp) return (UINT)cp;
    DWORD v = 0;
    if (!K32("GetLocaleInfoEx", int (WINAPI *)(const WCH *, DWORD, WCH *, int))(loc, 0x1004 | 0x20000000, (WCH *)&v, 2)) return 0;
    return v;
}
#define CompareStringEx_ K32("CompareStringEx", int (WINAPI *)(const WCH *, DWORD, const WCH *, int, const WCH *, int, void *, void *, LPARAM))
#define LCMapStringEx_ K32("LCMapStringEx", int (WINAPI *)(const WCH *, DWORD, const WCH *, int, WCH *, int, void *, void *, LPARAM))
#define MultiByteToWideChar_ K32("MultiByteToWideChar", int (WINAPI *)(UINT, DWORD, const char *, int, WCH *, int))
#define WideCharToMultiByte_ K32("WideCharToMultiByte", int (WINAPI *)(UINT, DWORD, const WCH *, int, char *, int, const char *, BOOL *))
}
static WINAPI HANDLE tt___crtCreateEventExW(void *sa, const WCH *name, DWORD flags, DWORD access)
{
    return K32("CreateEventExW", HANDLE (WINAPI *)(void *, const WCH *, DWORD, DWORD))(sa, name, flags, access);
}
static WINAPI HANDLE tt___crtCreateSemaphoreExW(void *sa, LONG init, LONG max, const WCH *name, DWORD flags, DWORD access)
{
    return K32("CreateSemaphoreExW", HANDLE (WINAPI *)(void *, LONG, LONG, const WCH *, DWORD, DWORD))(sa, init, max, name, flags, access);
}
static WINAPI BOOL tt___crtInitializeCriticalSectionEx(void *cs, DWORD spin, DWORD flags)
{
    return K32("InitializeCriticalSectionEx", BOOL (WINAPI *)(void *, DWORD, DWORD))(cs, spin, flags);
}
static WINAPI void *tt___crtCreateThreadpoolTimer(void *cb, void *ctx, void *env)
{
    return K32("CreateThreadpoolTimer", void *(WINAPI *)(void *, void *, void *))(cb, ctx, env);
}
static WINAPI void tt___crtSetThreadpoolTimer(void *t, void *due, DWORD period, DWORD window)
{
    K32("SetThreadpoolTimer", void (WINAPI *)(void *, void *, DWORD, DWORD))(t, due, period, window);
}
static WINAPI void tt___crtWaitForThreadpoolTimerCallbacks(void *t, BOOL cancel)
{
    K32("WaitForThreadpoolTimerCallbacks", void (WINAPI *)(void *, BOOL))(t, cancel);
}
static WINAPI void tt___crtCloseThreadpoolTimer(void *t) { K32("CloseThreadpoolTimer", void (WINAPI *)(void *))(t); }
static WINAPI void *tt___crtCreateThreadpoolWait(void *cb, void *ctx, void *env)
{
    return K32("CreateThreadpoolWait", void *(WINAPI *)(void *, void *, void *))(cb, ctx, env);
}
static WINAPI void tt___crtSetThreadpoolWait(void *w, HANDLE h, void *timeout)
{
    K32("SetThreadpoolWait", void (WINAPI *)(void *, HANDLE, void *))(w, h, timeout);
}
static WINAPI void tt___crtCloseThreadpoolWait(void *w) { K32("CloseThreadpoolWait", void (WINAPI *)(void *))(w); }
static WINAPI void tt___crtFlushProcessWriteBuffers(void) { K32("FlushProcessWriteBuffers", void (WINAPI *)(void))(); }
static WINAPI void tt___crtFreeLibraryWhenCallbackReturns(void *inst, HMODULE m)
{
    K32("FreeLibraryWhenCallbackReturns", void (WINAPI *)(void *, HMODULE))(inst, m);
}
static WINAPI DWORD tt___crtGetCurrentProcessorNumber(void) { return K32("GetCurrentProcessorNumber", DWORD (WINAPI *)(void))(); }
static WINAPI uint64_t tt___crtGetTickCount64(void) { return K32("GetTickCount64", uint64_t (WINAPI *)(void))(); }
static WINAPI void tt___crtGetSystemTimePreciseAsFileTime(void *ft) { K32("GetSystemTimePreciseAsFileTime", void (WINAPI *)(void *))(ft); }
static WINAPI BOOL tt___crtGetFileInformationByHandleEx(HANDLE h, int cls, void *buf, DWORD size)
{
    return K32("GetFileInformationByHandleEx", BOOL (WINAPI *)(HANDLE, int, void *, DWORD))(h, cls, buf, size);
}
static WINAPI BOOL tt___crtSetFileInformationByHandle(HANDLE h, int cls, void *buf, DWORD size)
{
    return K32("SetFileInformationByHandle", BOOL (WINAPI *)(HANDLE, int, void *, DWORD))(h, cls, buf, size);
}
static WINAPI BOOL tt___crtInitOnceExecuteOnce(void *once, void *fn, void *param, void **ctx)
{
    return K32("InitOnceExecuteOnce", BOOL (WINAPI *)(void *, void *, void *, void **))(once, fn, param, ctx);
}
static WINAPI BOOLEAN tt___crtCreateSymbolicLinkW(const WCH *link, const WCH *target, DWORD flags)
{
    return K32("CreateSymbolicLinkW", BOOLEAN (WINAPI *)(const WCH *, const WCH *, DWORD))(link, target, flags);
}
/* no MSIX packages here: GetCurrentPackageId fails with APPMODEL_ERROR_NO_PACKAGE */
static WINAPI BOOL tt___crtIsPackagedApp(void)
{
    UINT32 len = 0;
    return K32("GetCurrentPackageId", LONG (WINAPI *)(UINT32 *, BYTE *))(&len, nullptr) == 122 /* ERROR_INSUFFICIENT_BUFFER */;
}
static WINAPI int tt___crtGetLocaleInfoEx(const WCH *loc, DWORD type, WCH *buf, int n)
{
    return K32("GetLocaleInfoEx", int (WINAPI *)(const WCH *, DWORD, WCH *, int))(loc, type, buf, n);
}
static WINAPI int tt___crtCompareStringEx(const WCH *loc, DWORD flags, const WCH *a, int na, const WCH *b, int nb)
{
    return CompareStringEx_(loc, flags, a, na, b, nb, nullptr, nullptr, 0);
}
static WINAPI int tt___crtLCMapStringEx(const WCH *loc, DWORD flags, const WCH *src, int n, WCH *dst, int ndst)
{
    return LCMapStringEx_(loc, flags, src, n, dst, ndst, nullptr, nullptr, 0);
}
/* CompareString compares past a NUL: the counts stop at one, like Microsoft's wrappers */
static WINAPI int tt___crtCompareStringW(const WCH *loc, DWORD flags, const WCH *a, int na, const WCH *b, int nb)
{
    WCH buf[86];
    if (na > 0) na = wlen(a, na);
    if (nb > 0) nb = wlen(b, nb);
    return CompareStringEx_(locale_name(loc, buf), flags, a, na, b, nb, nullptr, nullptr, 0);
}
static WINAPI int tt___crtCompareStringA(const WCH *loc, DWORD flags, const char *a, int na, const char *b, int nb, int cp)
{
    WCH buf[86];
    loc = locale_name(loc, buf);
    if (na > 0) na = alen(a, na);
    if (nb > 0) nb = alen(b, nb);
    if (!na || !nb) return !na && !nb ? 2 /* CSTR_EQUAL */ : !na ? 1 : 3;
    UINT page = ansi_cp(loc, cp);
    int wa = MultiByteToWideChar_(page, 0, a, na, nullptr, 0), wb = MultiByteToWideChar_(page, 0, b, nb, nullptr, 0);
    if (wa <= 0 || wb <= 0) return 0;
    WCH *sa = (WCH *)tt_heap_alloc((size_t)(wa + wb) * sizeof(WCH), false);
    if (!sa) return 0;
    MultiByteToWideChar_(page, 0, a, na, sa, wa);
    MultiByteToWideChar_(page, 0, b, nb, sa + wa, wb);
    int r = CompareStringEx_(loc, flags, sa, wa, sa + wa, wb, nullptr, nullptr, 0);
    tt_heap_free(sa);
    return r;
}
static WINAPI int tt___crtLCMapStringW(const WCH *loc, DWORD flags, const WCH *src, int n, WCH *dst, int ndst)
{
    WCH buf[86];
    if (n > 0) n = wlen(src, n);
    return LCMapStringEx_(locale_name(loc, buf), flags, src, n, dst, ndst, nullptr, nullptr, 0);
}
/* the source in the locale's (or the given) code page; a sort key (LCMAP_SORTKEY) is bytes already */
static WINAPI int tt___crtLCMapStringA(const WCH *loc, DWORD flags, const char *src, int n, char *dst, int ndst, int cp, BOOL)
{
    WCH buf[86];
    loc = locale_name(loc, buf);
    if (n > 0) n = alen(src, n);
    UINT page = ansi_cp(loc, cp);
    int wn = MultiByteToWideChar_(page, 0, src, n, nullptr, 0);
    if (wn <= 0) return 0;
    WCH *ws = (WCH *)tt_heap_alloc((size_t)wn * sizeof(WCH), false);
    if (!ws) return 0;
    MultiByteToWideChar_(page, 0, src, n, ws, wn);
    int r = 0;
    if (flags & 0x400) r = LCMapStringEx_(loc, flags, ws, wn, (WCH *)dst, ndst, nullptr, nullptr, 0);
    else {
        int mn = LCMapStringEx_(loc, flags, ws, wn, nullptr, 0, nullptr, nullptr, 0);
        WCH *ms = mn > 0 ? (WCH *)tt_heap_alloc((size_t)mn * sizeof(WCH), false) : nullptr;
        if (ms && LCMapStringEx_(loc, flags, ws, wn, ms, mn, nullptr, nullptr, 0))
            r = WideCharToMultiByte_(page, 0, ms, mn, ndst ? dst : nullptr, ndst, nullptr, nullptr);
        tt_heap_free(ms);
    }
    tt_heap_free(ws);
    return r;
}
/* chose between the Vista and the Windows 7 synchronisation APIs in early msvcp140; a no-op since */
static WINAPI void tt___set_stl_sync_api_mode(int) {}

/* ------------------------------------------------------------------ _Atexit, _Raise_handler, _XLgamma */
namespace {
/* _Atexit: up to 10 functions msvcp140 calls (last registered first) when it is unloaded at exit */
typedef void (WINAPI *vfn)(void);
vfn atexit_fns[10];
int atexit_count;
WINAPI int run_atexit(void)
{
    while (atexit_count > 0) {
        vfn f = atexit_fns[--atexit_count];
        if (f) f();
    }
    return 0;
}
}
static WINAPI void tt_Atexit(vfn f)
{
    lockit_enter(0);
    bool first = atexit_count == 0;
    if (atexit_count < 10) atexit_fns[atexit_count++] = f;
    lockit_leave(0);
    if (first) MSVCP_API("msvcrt", "_onexit", void *(WINAPI *)(int (WINAPI *)(void)))(run_atexit);
}
static void *raise_handler;   /* std::_Raise_handler: void (*)(const stdext::exception &), NULL by default */

static WINAPI __attribute__((noinline)) double lgamma_d(double x) { return lgamma(x); }
static WINAPI double tt_XLgamma(double x) { return lgamma_d(x); }
static WINAPI float tt_XLgammaf(float x) { return (float)lgamma_d(x); }

TT_EXPORTS("msvcp140", msvcp_fs,
    { "_Stat", (void *)tt_Stat }, { "_Lstat", (void *)tt_Lstat }, { "_File_size", (void *)tt_File_size },
    { "_Last_write_time", (void *)tt_Last_write_time }, { "_Set_last_write_time", (void *)tt_Set_last_write_time },
    { "_Chmod", (void *)tt_Chmod }, { "_Open_dir", (void *)tt_Open_dir }, { "_Read_dir", (void *)tt_Read_dir },
    { "_Close_dir", (void *)tt_Close_dir }, { "_Current_get", (void *)tt_Current_get }, { "_Current_set", (void *)tt_Current_set },
    { "_Temp_get", (void *)tt_Temp_get }, { "_Symlink_get", (void *)tt_Symlink_get }, { "_Make_dir", (void *)tt_Make_dir },
    { "_Remove_dir", (void *)tt_Remove_dir }, { "_Copy_file", (void *)tt_Copy_file }, { "_Rename", (void *)tt_Rename },
    { "_Unlink", (void *)tt_Unlink }, { "_Link", (void *)tt_Link }, { "_Symlink", (void *)tt_Symlink },
    { "_Resize", (void *)tt_Resize }, { "_Equivalent", (void *)tt_Equivalent }, { "_Hard_links", (void *)tt_Hard_links },
    { "_Statvfs", (void *)tt_Statvfs },
    TT_X(__crtCreateEventExW), TT_X(__crtCreateSemaphoreExW), TT_X(__crtInitializeCriticalSectionEx),
    TT_X(__crtCreateThreadpoolTimer), TT_X(__crtSetThreadpoolTimer), TT_X(__crtWaitForThreadpoolTimerCallbacks),
    TT_X(__crtCloseThreadpoolTimer), TT_X(__crtCreateThreadpoolWait), TT_X(__crtSetThreadpoolWait), TT_X(__crtCloseThreadpoolWait),
    TT_X(__crtFlushProcessWriteBuffers), TT_X(__crtFreeLibraryWhenCallbackReturns), TT_X(__crtGetCurrentProcessorNumber),
    TT_X(__crtGetTickCount64), TT_X(__crtGetSystemTimePreciseAsFileTime), TT_X(__crtGetFileInformationByHandleEx),
    TT_X(__crtSetFileInformationByHandle), TT_X(__crtInitOnceExecuteOnce), TT_X(__crtCreateSymbolicLinkW),
    TT_X(__crtIsPackagedApp), TT_X(__crtGetLocaleInfoEx), TT_X(__crtCompareStringEx), TT_X(__crtLCMapStringEx),
    TT_X(__crtCompareStringW), TT_X(__crtCompareStringA), TT_X(__crtLCMapStringW), TT_X(__crtLCMapStringA),
    TT_X(__set_stl_sync_api_mode),
    { "?_Atexit@@YAXP6AXXZ@Z", (void *)tt_Atexit }, { "?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA", (void *)&raise_handler },
    { "?_XLgamma@std@@YAMM@Z", (void *)tt_XLgammaf }, { "?_XLgamma@std@@YANN@Z", (void *)tt_XLgamma },
    { "?_XLgamma@std@@YAOO@Z", (void *)tt_XLgamma })
#endif
