/*
 * The C runtime's low-level I/O and its streams, as msvcrt.dll and the UCRT implement them.
 *
 *  - A descriptor indexes __pioinfo (msvcrt.dll's ioinfo layout, which old programs and runtimes read
 *    directly) and owns a Windows handle; all I/O goes through ReadFile/WriteFile, so descriptors work
 *    on files, pipes, consoles and anything _open_osfhandle is given, and numbers are the lowest free.
 *  - Text mode (the default, _fmode) turns "\r\n" into "\n" on reading and "\n" into "\r\n" on writing,
 *    and a Ctrl-Z ends the input. _O_U16TEXT/_O_U8TEXT/_O_WTEXT (fopen ",ccs=") read and write UTF-16
 *    in the program, UTF-16LE or UTF-8 in the file, and write or skip the byte order mark.
 *  - FILE is msvcrt's struct with the CRT's own buffer, so the old getc/putc macros (_cnt, _ptr,
 *    _filbuf, _flsbuf) and programs that look at _flag/_file work as on Windows; streams past the 20 in
 *    _iob are followed by a CRITICAL_SECTION (msvcrt's _FILEX, which mingw's _lock_file enters).
 * errno is the host's thread-local errno (see msvcrt.cpp): kernel32 calls here keep it, and only the
 * CRT's own Windows error numbers are stored.
 */
#include "titania.h"
#include "util/file_times.h"
#include "util/filetime.h"
#include "crt_refuse.h"
#include "crt_locale.h"
#include "util/dos_attrib.h"
#include "util/win_id.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_raise.h"
#include "util/host_io.h"
#include <vector>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <fcntl.h>   /* AT_EMPTY_PATH */
#include <sys/ioctl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace tt_crt {
extern __thread int *tls_errno __attribute__((tls_model("local-exec")));
CDECL int *tt__errno(void);
WINAPI const char *crt_strerror(int e, bool ucrt = false);
int crt_dosmaperr(DWORD e);
}   /* (msvcrt_internal.h) */

/* ------------------------------------------------------------------ constants */
__thread tt_unwind_list tt_unwind_locks;
namespace {
constexpr int O_WRONLY_ = 1, O_RDWR_ = 2, O_APPEND_ = 0x8, O_RANDOM_ = 0x10, O_SEQUENTIAL_ = 0x20, O_TEMPORARY_ = 0x40,
              O_NOINHERIT_ = 0x80, O_CREAT_ = 0x100, O_TRUNC_ = 0x200, O_EXCL_ = 0x400, O_SHORT_LIVED_ = 0x1000, O_OBTAIN_DIR_ = 0x2000,
              O_TEXT_ = 0x4000, O_BINARY_ = 0x8000, O_WTEXT_ = 0x10000, O_U16TEXT_ = 0x20000, O_U8TEXT_ = 0x40000;
constexpr int SH_DENYRW_ = 0x10, SH_DENYWR_ = 0x20, SH_DENYRD_ = 0x30, SH_DENYNO_ = 0x40, SH_SECURE_ = 0x80;
constexpr int S_IREAD_ = 0x100, S_IWRITE_ = 0x80;
/* Windows errno values (some differ from Linux) */
constexpr int ENOENT_ = 2, EIO_ = 5, E2BIG_ = 7, ENOEXEC_ = 8, EBADF_ = 9, ECHILD_ = 10, EAGAIN_ = 11, ENOMEM_ = 12, EACCES_ = 13,
              EBUSY_ = 16, EEXIST_ = 17, EXDEV_ = 18, EINVAL_ = 22, ENFILE_ = 23, EMFILE_ = 24, ENOSPC_ = 28, EPIPE_ = 32,
              ERANGE_ = 34, EDEADLOCK_ = 36, ENOTEMPTY_ = 41;
/* ioinfo.wxflag */
constexpr uint8_t WX_OPEN = 0x01, WX_ATEOF = 0x02, WX_READNL = 0x04, WX_PIPE = 0x08, WX_DONTINHERIT = 0x10, WX_APPEND = 0x20,
                  WX_TTY = 0x40, WX_TEXT = 0x80;
/* ioinfo.exflag (msvcrt.dll keeps the Unicode text mode here) */
constexpr int EF_UTF8 = 0x01, EF_UTF16 = 0x02, EF_CRIT_INIT = 0x04, EF_UNK_UNICODE = 0x08;
/* Titania's own: lookahead[0..1] hold a UTF-16 character (which may begin with the '\n' that otherwise
 * means "empty") */
constexpr int EF_LA_U16 = 0x10;
/* the stream's mode is one of CCS_ASKED (below), or _setmode made its text wide; the next _setmode takes it away */
constexpr int EF_CCS = 0x100;
/* opened with _O_U8TEXT: ucrtbase.dll's next _setmode names it (sweep396 wide.*.ucrtbase._open_with_40000) */
constexpr int EF_OPEN_U8 = 0x200;
/* FILE._flag (msvcrt.dll vs UCRT __crt_stdio_stream_data) */
constexpr int IOREAD = 0x1, IOWRT = 0x2, IONBF = 0x4, IOMYBUF = 0x8, IOEOF = 0x10, IOERR = 0x20, IOSTRG = 0x40, IORW = 0x80,
              IOUSERBUF = 0x100, IOSETVBUF = 0x400, IOCOMMIT = 0x4000;
constexpr int UIOREAD = 0x1, UIOWRT = 0x2, UIORW = 0x4, UIOEOF = 0x8, UIOERR = 0x10,
              UIOMYBUF = 0x40, UIOUSERBUF = 0x80, UIOSETVBUF = 0x100, UIONBF = 0x400, UIOALLOC = 0x2000, UIOCOMMIT = 0x4000;
constexpr int EOF_ = -1;
constexpr unsigned short WEOF_ = 0xFFFF;
constexpr int INTERNAL_BUFSIZ = 4096, SMALL_BUFSIZ = 512, STD_BUFSIZ = 512;
constexpr int IOB_ENTRIES = 20, STREAM_LOCKS = 16, IOB_SCAN_LOCK = 1;
constexpr int FD_BLOCK = 32, MAX_FILES = 8192, MAX_STREAMS = 8192;
const HANDLE INVALID_H = (HANDLE)(intptr_t)-1, NO_CONSOLE_H = (HANDLE)(intptr_t)-2;
constexpr int NO_CONSOLE_FD = -2;
enum textmode { TM_ANSI, TM_UTF8, TM_UTF16 };

struct cs_t { void *dbg; LONG lock_count, recursion; HANDLE owner, sem; ULONG_PTR spin; };
struct ioinfo { HANDLE handle; uint8_t wxflag; char lookahead[3]; int exflag; cs_t crit; };
TT_ASSERT64(sizeof(ioinfo) == 56, "msvcrt.dll ioinfo (x64)");
static_assert(TT_64 || sizeof(ioinfo) == 36, "msvcrt.dll ioinfo (x86)");
struct FILEm { char *_ptr; int _cnt; char *_base; int _flag; int _file; int _charbuf; int _bufsiz; char *_tmpfname; };
TT_ASSERT64(sizeof(FILEm) == 48, "FILE (x64)");
static_assert(TT_64 || sizeof(FILEm) == 32, "FILE (x86)");
struct file_crit { FILEm f; cs_t crit; };   /* msvcrt's _FILEX */
/* UCRT's __crt_stdio_stream_data: _base precedes _cnt, and every stream has an inline CRITICAL_SECTION */
struct FILEu { char *_ptr; char *_base; int _cnt; int _flag; int _file; int _charbuf; int _bufsiz; char *_tmpfname; cs_t crit; };
TT_ASSERT64(offsetof(FILEu, _base) == 8 && offsetof(FILEu, _cnt) == 16 && offsetof(FILEu, _flag) == 20 && offsetof(FILEu, crit) == 48, "UCRT FILE (x64)");
static_assert(TT_64 || (offsetof(FILEu, _base) == 4 && offsetof(FILEu, _cnt) == 8 && offsetof(FILEu, _flag) == 12 && offsetof(FILEu, crit) == 32), "UCRT FILE (x86)");

/* ------------------------------------------------------------------ kernel32, keeping errno */
struct SA { DWORD n; void *sd; BOOL inherit; };
template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
#define K32(name, ret, args) using name##_t = ret (WINAPI *) args; __attribute__((always_inline)) inline name##_t name##_p() { static void *slot; void *f = __atomic_load_n(&slot, __ATOMIC_RELAXED); return (name##_t)(__builtin_expect(f != nullptr, 1) ? f : tt_builtin_lookup_slot(&slot, "kernel32", #name)); }
K32(ReadFile, BOOL, (HANDLE, void *, DWORD, DWORD *, void *))
K32(WriteFile, BOOL, (HANDLE, const void *, DWORD, DWORD *, void *))
K32(SetFilePointerEx, BOOL, (HANDLE, int64_t, int64_t *, DWORD))
K32(GetFileType, DWORD, (HANDLE))
K32(CloseHandle, BOOL, (HANDLE))
K32(CreateFileW, HANDLE, (const WCHAR *, DWORD, DWORD, SA *, DWORD, DWORD, HANDLE))
K32(GetLastError, DWORD, (void))
K32(SetLastError, void, (DWORD))
K32(FlushFileBuffers, BOOL, (HANDLE))
K32(SetEndOfFile, BOOL, (HANDLE))
K32(GetFileSizeEx, BOOL, (HANDLE, int64_t *))
K32(LockFile, BOOL, (HANDLE, DWORD, DWORD, DWORD, DWORD))
K32(UnlockFile, BOOL, (HANDLE, DWORD, DWORD, DWORD, DWORD))
K32(CreatePipe, BOOL, (HANDLE *, HANDLE *, SA *, DWORD))
K32(GetStdHandle, HANDLE, (DWORD))
K32(SetStdHandle, BOOL, (DWORD, HANDLE))
K32(GetConsoleMode, BOOL, (HANDLE, DWORD *))
K32(WriteConsoleW, BOOL, (HANDLE, const WCHAR *, DWORD, DWORD *, void *))
K32(GetHandleInformation, BOOL, (HANDLE, DWORD *))
K32(InitializeCriticalSection, void, (cs_t *))
K32(EnterCriticalSection, void, (cs_t *))
K32(LeaveCriticalSection, void, (cs_t *))
K32(TryEnterCriticalSection, BOOL, (cs_t *))
K32(SetFileTime, BOOL, (HANDLE, const uint64_t *, const uint64_t *, const uint64_t *))
K32(PeekNamedPipe, BOOL, (HANDLE, void *, DWORD, DWORD *, DWORD *, DWORD *))
K32(Sleep, void, (DWORD))
#undef K32
__attribute__((always_inline)) inline int *crt_errno_ptr(void)
{
    int *p = tt_crt::tls_errno;
    return __builtin_expect(p != nullptr, 1) ? p : tt_crt::tt__errno();
}
struct KeepErrnoMs {
    int *p;
    int e;
    __attribute__((always_inline)) KeepErrnoMs() : p(crt_errno_ptr()), e(*p) {}
    __attribute__((always_inline)) ~KeepErrnoMs() { *p = e; }
};
using tt::KeepErrno;
#define KCALL(name, ...) ([&]() { KeepErrnoMs k_; return name##_p()(__VA_ARGS__); }())
[[gnu::noinline]] CDECL bool file_read_host_ms(HANDLE h, void *b, DWORD n, DWORD *got)
{
    KeepErrnoMs k;
    *got = 0;
    return tt_file_read_host(h, b, n, got, nullptr);
}
[[gnu::noinline]] CDECL bool file_write_host_ms(HANDLE h, const void *b, DWORD n, DWORD *written)
{
    KeepErrnoMs k;
    *written = 0;
    return tt_file_write_host(h, b, n, written, nullptr);
}
/* Stage wide console output into < 2 GiB guest-addressable scratch with OOM check and partial-write loop. */
[[gnu::noinline]] CDECL bool write_console_w_staged(HANDLE h, const WCHAR *p, size_t nchars)
{
    if (!nchars) return true;
    KeepErrnoMs k;
    constexpr DWORD kChunk = 2048;
    struct ConStage { WCHAR buf[kChunk]; DWORD written; };
    tt::GuestScratch<ConStage> st;
    if (!st) {
        SetLastError_p()(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return false;
    }
    size_t done = 0;
    while (done < nchars) {
        DWORD take = (nchars - done > kChunk) ? kChunk : (DWORD)(nchars - done);
        if (take == kChunk && nchars - done > kChunk && p[done + take - 1] >= 0xD800 && p[done + take - 1] < 0xDC00)
            take--;
        memcpy(st->buf, p + done, (size_t)take * sizeof(WCHAR));
        st->written = 0;
        if (!WriteConsoleW_p()(h, st->buf, take, &st->written, nullptr) || !st->written || st->written > take)
            return false;
        done += st->written;
    }
    return true;
}
HANDLE cur_process() { return (HANDLE)(intptr_t)-1; }

int crt_lock_n(int n);
void crt_unlock_n(int n);
}

extern "C" WINAPI ULONG *tt_crt_doserrno(void);   /* msvcrt.cpp */
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));
extern "C" void tt_crt_lock(int n);
extern "C" void tt_crt_unlock(int n);
extern "C" bool tt_crt_trylock(int n, pid_t *owner);

namespace {
int crt_lock_n(int n) { tt_crt_lock(n); return 0; }
void crt_unlock_n(int n) { tt_crt_unlock(n); }

/* the CRT's mapping of Windows errors to errno (_dosmaperr) */
int dos_to_errno(DWORD e)
{
    switch (e) {
    case 2: case 3: case 15: case 18: case 53: case 67: case 161: case 206: return ENOENT_;
    case 4: return EMFILE_;
    case 5: case 16: case 33: case 65: case 82: case 83: case 108: case 132: case 158: case 167: return EACCES_;
    case 6: case 114: case 130: return EBADF_;
    case 7: case 8: case 9: case 1816: return ENOMEM_;
    case 10: return E2BIG_;
    case 11: return ENOEXEC_;
    case 17: return EXDEV_;
    case 80: case 183: return EEXIST_;
    case 89: case 164: case 215: return EAGAIN_;
    case 109: return EPIPE_;
    case 112: return ENOSPC_;
    case 128: case 129: return ECHILD_;
    case 145: return ENOTEMPTY_;
    }
    if (e >= 19 && e <= 36) return EACCES_;
    if (e >= 188 && e <= 202) return ENOEXEC_;
    return EINVAL_;
}
[[gnu::noinline, gnu::cold]] CDECL int set_dos_errno_ms(DWORD e) { *tt_crt_doserrno() = e; return dos_to_errno(e); }
[[gnu::noinline, gnu::cold]] CDECL void set_errno_dos(DWORD e) { *tt_crt_doserrno() = e; *crt_errno_ptr() = dos_to_errno(e); }
[[gnu::noinline, gnu::cold]] CDECL void set_errno_last(void) { set_errno_dos(GetLastError_p()()); }
[[gnu::noinline, gnu::cold]] CDECL int fail(int e) { *crt_errno_ptr() = e; return -1; }
/* errno for the handler, and again for the caller: what the handler calls may have used the host's */
[[gnu::noinline, gnu::cold]] CDECL int fail_pmt(int e) { errno = e; tt_crt_invalid_parameter(); errno = e; return -1; }
template <crt_dll D> [[gnu::noinline, gnu::cold]] CDECL int refuse(int e) { errno = e; crt_refuse<D>(e); return -1; }   /* what Windows was asked about */
/* The descriptor functions call the handler for a descriptor that is not open, as Microsoft documents them (bug: only
 * _read did); -2, _fileno of a standard stream a GUI program never had, is only EBADF: `if (fd_closed(i)) return fail_fd(fd);` */
inline bool fd_closed(const ioinfo *i) { return !i || (i->handle != NO_CONSOLE_H && !(i->wxflag & WX_OPEN)); }
[[gnu::noinline, gnu::cold]] CDECL int fail_fd(int fd) { *tt_crt_doserrno() = 0; return fd == NO_CONSOLE_FD ? fail(EBADF_) : fail_pmt(EBADF_); }

/* ------------------------------------------------------------------ descriptor table */
ioinfo *block0;   /* descriptors 0-31: on the CRT heap like every block (see ioinfo_static_init) */
pthread_once_t io_once = PTHREAD_ONCE_INIT;
int crt_umask_[2] = {};
int max_streams = 512;
bool io_ready;
#ifdef __x86_64__
ioinfo badioinfo = { INVALID_H, WX_TEXT, { 0 }, 0, {} };
int crt_fmode_ = 0, ucrt_fmode_ = O_TEXT_, crt_commode_ = 0;   /* each runtime has a _fmode (Win11 26100, sweep344 state.*); the mask: msvcrt.dll's, ucrtbase.dll's (sweep324 p3._umask) */
FILEm iob[IOB_ENTRIES];
}
extern "C" { ioinfo *tt_crt_pioinfo[MAX_FILES / FD_BLOCK]; }
namespace {
inline ioinfo **pioinfo_tbl(void) { return tt_crt_pioinfo; }
inline ioinfo *badioinfo_ptr(void) { return &badioinfo; }
inline bool is_badioinfo(const ioinfo *i) { return i == &badioinfo; }
inline FILEm *iob_arr(void) { return iob; }
inline int *fmode_cell(bool ucrt) { return ucrt ? &ucrt_fmode_ : &crt_fmode_; }
inline int *commode_cell(void) { return &crt_commode_; }
#else
struct CrtIoLowData {
    ioinfo *pioinfo[MAX_FILES / FD_BLOCK];
    ioinfo badioinfo;
    FILEm iob[IOB_ENTRIES];
    int crt_fmode;
    int ucrt_fmode;
    int crt_commode;
};
}
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
extern "C" { ioinfo **tt_crt_pioinfo_low = nullptr; }
namespace {
CrtIoLowData *crt_io_low_ptr = nullptr;
CrtIoLowData *crt_io_low(void)
{
    CrtIoLowData *cur = __atomic_load_n(&crt_io_low_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<CrtIoLowData *>(tt_low_data_alloc(sizeof(CrtIoLowData), alignof(CrtIoLowData)));
    if (!p) return nullptr;
    p->badioinfo = { INVALID_H, WX_TEXT, { 0 }, 0, {} };
    p->crt_fmode = 0;
    p->ucrt_fmode = O_TEXT_;
    p->crt_commode = 0;
    CrtIoLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&crt_io_low_ptr, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    __atomic_store_n(&tt_crt_pioinfo_low, &p->pioinfo[0], __ATOMIC_RELEASE);
    return p;
}
inline ioinfo **pioinfo_tbl(void) { CrtIoLowData *d = crt_io_low(); return d ? d->pioinfo : nullptr; }
inline ioinfo *badioinfo_ptr(void) { CrtIoLowData *d = crt_io_low(); return d ? &d->badioinfo : nullptr; }
inline bool is_badioinfo(const ioinfo *i) { return !i || i == badioinfo_ptr(); }
inline FILEm *iob_arr(void) { CrtIoLowData *d = crt_io_low(); return d ? d->iob : nullptr; }
inline int *fmode_cell(bool ucrt) { CrtIoLowData *d = crt_io_low(); return d ? (ucrt ? &d->ucrt_fmode : &d->crt_fmode) : nullptr; }
inline int *commode_cell(void) { CrtIoLowData *d = crt_io_low(); return d ? &d->crt_commode : nullptr; }
#endif

ioinfo *new_block(void)
{
    ioinfo *b = (ioinfo *)tt_heap_alloc(FD_BLOCK * sizeof(ioinfo), true);
    if (b) for (int k = 0; k < FD_BLOCK; k++) { b[k].handle = INVALID_H; b[k].lookahead[0] = b[k].lookahead[1] = b[k].lookahead[2] = '\n'; }
    return b;
}
/* Block 0 comes from the CRT heap, as in msvcrt.dll and the UCRT: Python 2.7/3.3/3.4 take the size of
 * an ioinfo from _msize(__pioinfo[0]) / 32. Initialized from peb_init() (after tt_address_space_init,
 * so the process heap and block0 land below 8 TB on x86_64) and before tt_crt_inherit_fds runs. */
static pthread_once_t block0_once = PTHREAD_ONCE_INIT;
static void ioinfo_block0_init_once(void)
{
    block0 = new_block();
    if (!block0) abort();
    if (ioinfo **tbl = pioinfo_tbl()) tbl[0] = block0;
}
}
extern "C" void tt_crt_ioinfo_init(void) { pthread_once(&block0_once, ioinfo_block0_init_once); }
namespace {

textmode get_textmode(const ioinfo *i) { return i->exflag & EF_UTF8 ? TM_UTF8 : i->exflag & EF_UTF16 ? TM_UTF16 : TM_ANSI; }
void set_textmode(ioinfo *i, textmode m)
{
    if (i->exflag & EF_LA_U16) i->lookahead[0] = i->lookahead[1] = '\n';   /* a UTF-16 lookahead means nothing in another mode */
    i->exflag = (i->exflag & (EF_CRIT_INIT | EF_UNK_UNICODE)) | (m == TM_UTF8 ? EF_UTF8 : m == TM_UTF16 ? EF_UTF16 : 0);
}
void set_unicode(ioinfo *i, bool u) { if (u) i->exflag |= EF_UNK_UNICODE; else i->exflag &= ~EF_UNK_UNICODE; }

void io_init(void);
/* every stdio call comes here: the slow path is ms_abi (no xmm6-15 spill in the caller) */
[[gnu::noinline, gnu::cold]] CDECL void ensure_init_slow(void) { pthread_once(&io_once, io_init); }
inline void ensure_init(void) { if (__builtin_expect(!__atomic_load_n(&io_ready, __ATOMIC_ACQUIRE), 0)) ensure_init_slow(); }

__attribute__((always_inline)) inline ioinfo *get_ioinfo_nolock(int fd)
{
    ensure_init();
    ioinfo **tbl = pioinfo_tbl();
    ioinfo *b = (tbl && fd >= 0 && fd < MAX_FILES) ? __atomic_load_n(&tbl[fd / FD_BLOCK], __ATOMIC_ACQUIRE) : nullptr;
    return b ? b + fd % FD_BLOCK : badioinfo_ptr();
}
/* A descriptor's lock is created when it is first used. The mutex guarding that is a leaf lock (nothing is
 * taken while it is held): with the files lock (FilesLock) here, a thread holding a stream lock and
 * initialising its descriptor would wait for flush_all/_fcloseall, which hold the files lock and wait
 * for that stream. */
pthread_mutex_t cs_init_mutex = PTHREAD_MUTEX_INITIALIZER;
[[gnu::noinline, gnu::cold]] CDECL void init_cs_slow(ioinfo *i)
{
    pthread_mutex_lock(&cs_init_mutex);
    if (!(i->exflag & EF_CRIT_INIT)) { InitializeCriticalSection_p()(&i->crit); __atomic_or_fetch(&i->exflag, EF_CRIT_INIT, __ATOMIC_RELEASE); }
    pthread_mutex_unlock(&cs_init_mutex);
}
__attribute__((always_inline)) inline void init_cs(ioinfo *i)
{
    if (__builtin_expect(!(__atomic_load_n(&i->exflag, __ATOMIC_ACQUIRE) & EF_CRIT_INIT), 0))
        init_cs_slow(i);
}
CDECL TT_NOSP ioinfo *get_ioinfo(int fd)
{
    ioinfo *i = get_ioinfo_nolock(fd);
    if (is_badioinfo(i)) return i;
    init_cs(i);
    EnterCriticalSection_p()(&i->crit);
    return i;
}
CDECL TT_NOSP void release_ioinfo(ioinfo *i) { if (!is_badioinfo(i) && (i->exflag & EF_CRIT_INIT)) LeaveCriticalSection_p()(&i->crit); }
/* the locks below: lock, then the entry for a jump out of the call; the members go the other way round. A stream or file
 * whose thread ended in the call stays locked, as on Windows (its next user hangs, ExitProcess ends the process there:
 * recorded, 26100): a half-written buffer must not be written on. */
struct IoHold { ioinfo *i; __attribute__((always_inline)) ~IoHold() { release_ioinfo(i); } };
struct IoLock : IoHold {
    tt_unwind_entry unwind;
    __attribute__((always_inline)) explicit IoLock(int fd) : IoLock(get_ioinfo(fd)) {}
    __attribute__((always_inline)) explicit IoLock(ioinfo *held) : IoHold{held}, unwind(i, [](void *p) { if (!tt_unwind_ending) release_ioinfo((ioinfo *)p); }) {}
    __attribute__((always_inline)) ~IoLock() = default;
};

bool alloc_block(int fd)
{
    if (fd < 0 || fd >= MAX_FILES) { errno = ENFILE_; return false; }
    ioinfo **tbl = pioinfo_tbl();
    if (!tbl) { errno = ENOMEM_; return false; }
    ioinfo *b = new_block();
    if (!b) { errno = ENOMEM_; return false; }
    ioinfo *expected = nullptr;
    if (!__atomic_compare_exchange_n(&tbl[fd / FD_BLOCK], &expected, b, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) tt_heap_free(b);
    return true;
}
ioinfo *get_ioinfo_alloc_fd(int fd)
{
    ioinfo *i = get_ioinfo(fd);
    if (!is_badioinfo(i)) return i;
    if (!alloc_block(fd)) return badioinfo_ptr();
    return get_ioinfo(fd);
}
/* the lowest free descriptor, locked */
ioinfo *get_ioinfo_alloc(int *fd)
{
    *fd = -1;
    for (int k = 0; k < MAX_FILES; k++) {
        ioinfo *i = get_ioinfo_nolock(k);
        if (is_badioinfo(i)) {
            if (!alloc_block(k)) return badioinfo_ptr();
            i = get_ioinfo_nolock(k);
            if (is_badioinfo(i)) return badioinfo_ptr();
        }
        if (__atomic_load_n(&i->handle, __ATOMIC_RELAXED) != INVALID_H) continue;
        init_cs(i);
        if (TryEnterCriticalSection_p()(&i->crit)) {
            /* (deeper: this thread's own open further up has it, whose CreateFileW ran a hook of the program) */
            if (i->handle == INVALID_H && i->crit.recursion == 1) { *fd = k; return i; }
            LeaveCriticalSection_p()(&i->crit);
        }
    }
    errno = EMFILE_;
    return badioinfo_ptr();
}
CDECL TT_NOSP int fd_of(const ioinfo *i)
{
    ioinfo **tbl = pioinfo_tbl();
    if (!tbl) return -1;
    for (int b = 0; b < MAX_FILES / FD_BLOCK; b++) {
        ioinfo *blk = __atomic_load_n(&tbl[b], __ATOMIC_ACQUIRE);
        if (blk && i >= blk && i < blk + FD_BLOCK) return b * FD_BLOCK + (int)(i - blk);
    }
    return -1;
}
/* Where a descriptor was after the runtime's own last call on it, plus 1; 0: not known, -1: that call read text. Only a hint, as its handle can be moved
 * elsewhere: an fseek to a place that is surely not in the buffer need not ask the system first. */
int64_t fd_at[MAX_FILES];
/* The file bytes the last _O_U8TEXT read of each descriptor consumed (ftell maps the stream's UTF-16
 * buffer back to them, as the UCRT does with its startpos). */
int u8_raw[MAX_FILES];
void set_fd_at(int fd, int64_t v) { __atomic_store_n(&fd_at[fd], v, __ATOMIC_RELAXED); }
void clear_u8_raw(int fd) { if ((unsigned)fd < MAX_FILES) __atomic_store_n(&u8_raw[fd], 0, __ATOMIC_RELAXED); }
int64_t get_fd_at(int fd) { return (unsigned)fd < MAX_FILES ? __atomic_load_n(&fd_at[fd], __ATOMIC_RELAXED) : 0; }   /* (a program may have written _file) */
DWORD std_id(int fd) { return (DWORD)(-10 - fd); }   /* STD_INPUT_HANDLE ... STD_ERROR_HANDLE */
void set_fdinfo(ioinfo *i, HANDLE h, int flag)
{
    i->handle = h;
    i->wxflag = (uint8_t)(WX_OPEN | flag);
    i->lookahead[0] = i->lookahead[1] = i->lookahead[2] = '\n';
    set_unicode(i, false);
    set_textmode(i, TM_ANSI);
}
void set_fd(ioinfo *i, HANDLE h, int flag)
{
    set_fdinfo(i, h, flag & ~(WX_ATEOF | WX_READNL));
    int fd = fd_of(i);
    if (fd >= 0) { set_fd_at(fd, 0); clear_u8_raw(fd); }
    if (fd >= 0 && fd < 3 && h != NO_CONSOLE_H) KCALL(SetStdHandle, std_id(fd), h);
}
CDECL TT_NOSP void free_fd(ioinfo *i)
{
    int fd = fd_of(i);
    if (!is_badioinfo(i)) { i->handle = INVALID_H; i->wxflag = 0; }
    clear_u8_raw(fd);
    if (fd >= 0 && fd < 3) KCALL(SetStdHandle, std_id(fd), (HANDLE)nullptr);
}
int alloc_fd(HANDLE h, int flag)
{
    int fd;
    ioinfo *i = get_ioinfo_alloc(&fd);
    if (is_badioinfo(i)) return -1;
    set_fd(i, h, flag);
    release_ioinfo(i);
    return fd;
}
int type_flags(HANDLE h)
{
    DWORD t = KCALL(GetFileType, h) & 0xf;
    return t == 2 ? WX_TTY : t == 3 ? WX_PIPE : 0;
}

void init_std_streams(void)
{
    FILEm *arr = iob_arr();
    if (!arr) return;
    for (int k = 0; k < 3; k++) {
        FILEm *f = &arr[k];
        f->_file = block0[k].handle == NO_CONSOLE_H ? NO_CONSOLE_FD : k;
        f->_tmpfname = nullptr;
        f->_flag = k == 0 ? IOREAD : IOWRT;
    }
}

/* the standard descriptors: inherited ones (tt_crt_inherit_fds ran first) stay, the rest come from
 * GetStdHandle; all three start in text mode. A descriptor's lock is set up when it is first used
 * (EF_CRIT_INIT), as msvcrt.dll does. */
void io_init(void)
{
    tt_crt_ioinfo_init();
    for (int fd = 0; fd < 3; fd++) {
        ioinfo *i = &block0[fd];
        if ((i->wxflag & WX_OPEN) && i->handle != INVALID_H) continue;
        HANDLE h = KCALL(GetStdHandle, std_id(fd));
        int flags = WX_TEXT;
        DWORD t = h && h != INVALID_H ? KCALL(GetFileType, h) & 0xf : 0;
        if (!t) { h = NO_CONSOLE_H; flags |= WX_TTY; }
        else if (t == 2) flags |= WX_TTY;
        else if (t == 3) flags |= WX_PIPE;
        set_fdinfo(i, h, flags);
    }
    init_std_streams();
    __atomic_store_n(&io_ready, true, __ATOMIC_RELEASE);
}

/* ------------------------------------------------------------------ open */
/* what the runtimes do differently: the _fmode, and _O_OBTAIN_DIR, which msvcrt.dll does not know (sweep344 calls.*._open.folder) */
int open_flags(int oflags, bool ucrt)
{
    int *fm = fmode_cell(ucrt);
    if (!(oflags & (O_BINARY_ | O_TEXT_ | O_WTEXT_ | O_U16TEXT_ | O_U8TEXT_))) oflags |= (fm && (*fm & O_BINARY_)) ? O_BINARY_ : O_TEXT_;
    return ucrt ? oflags : oflags & ~O_OBTAIN_DIR_;
}
int split_oflags(int oflags)
{
    int wx = 0;
    if (oflags & O_APPEND_) wx |= WX_APPEND;
    if (!(oflags & O_BINARY_)) wx |= WX_TEXT;
    if (oflags & O_NOINHERIT_) wx |= WX_DONTINHERIT;
    return wx;
}
const unsigned char utf8_bom[3] = { 0xef, 0xbb, 0xbf }, utf16_bom[2] = { 0xff, 0xfe };
int check_bom(HANDLE h, int oflags, bool seek)
{
    unsigned char bom[3];
    DWORD r = 0;
    if (!file_read_host_ms(h, bom, 3, &r)) return oflags;
    if (r == 3 && !memcmp(bom, utf8_bom, 3)) oflags = (oflags & ~(O_WTEXT_ | O_U16TEXT_)) | O_U8TEXT_;
    else if (r >= 2 && !memcmp(bom, utf16_bom, 2)) {
        if (seek && r > 2) { int64_t np; KCALL(SetFilePointerEx, h, (int64_t)2, &np, 0); }
        oflags = (oflags & ~(O_WTEXT_ | O_U8TEXT_)) | O_U16TEXT_;
    } else if (seek) { int64_t np; KCALL(SetFilePointerEx, h, (int64_t)0, &np, 0); }
    return oflags;
}
bool write_all(HANDLE h, const void *p, DWORD n)
{
    DWORD done = 0, w;
    while (done < n && file_write_host_ms(h, (const char *)p + done, n - done, &w) && w) {
        if (w > n - done) return false;
        done += w;
    }
    return done == n;
}
}

/* _wsopen_dispatch: everything the open functions do. Returns 0 or the errno value; *fd is -1 on failure. */
extern "C" int tt_crt_wsopen(const WCHAR *path, int oflags, int shflags, int pmode, int *fd, int secure, bool ucrt)
{
    if (!fd) { fail_pmt(EINVAL_); return EINVAL_; }
    *fd = -1;
    if (!path) { fail_pmt(EINVAL_); return EINVAL_; }
    oflags = open_flags(oflags, ucrt);
    int wx = split_oflags(oflags);
    DWORD access = 0, creation, attrib, sharing;
    switch (oflags & 3) {
    case 0: access = 0x80000000; break;               /* GENERIC_READ */
    case O_WRONLY_: access = 0x40000000; break;       /* GENERIC_WRITE */
    case O_RDWR_: access = 0xC0000000; break;
    default: fail_pmt(EINVAL_); return EINVAL_;
    }
    if (oflags & O_CREAT_) {
        if (secure && (pmode & ~(S_IREAD_ | S_IWRITE_))) { fail_pmt(EINVAL_); return EINVAL_; }
        creation = (oflags & O_EXCL_) ? 1 /* CREATE_NEW */ : (oflags & O_TRUNC_) ? 2 /* CREATE_ALWAYS */ : 4 /* OPEN_ALWAYS */;
    } else creation = (oflags & O_TRUNC_) ? 5 /* TRUNCATE_EXISTING */ : 3 /* OPEN_EXISTING */;
    switch (shflags) {
    case SH_DENYRW_: sharing = 0; break;
    case SH_DENYWR_: sharing = 1; break;
    case SH_DENYRD_: sharing = 2; break;
    case SH_DENYNO_: sharing = 3; break;
    case SH_SECURE_: sharing = access == 0x80000000 ? 1 : 0; break;
    default: fail_pmt(EINVAL_); return EINVAL_;
    }
    attrib = ((oflags & O_CREAT_) && !(pmode & ~(crt_umask_[0] | crt_umask_[1]) & S_IWRITE_)) ? 0x1 /* READONLY */ : 0x80 /* NORMAL */;
    if (oflags & O_TEMPORARY_) { attrib |= 0x04000000; access |= 0x10000 /* DELETE */; sharing |= 4; }
    if (oflags & O_RANDOM_) attrib |= 0x10000000;
    if (oflags & O_SEQUENTIAL_) attrib |= 0x08000000;
    if (oflags & O_SHORT_LIVED_) attrib |= 0x100;
    if (oflags & O_OBTAIN_DIR_) attrib |= 0x02000000 /* BACKUP_SEMANTICS */;
    SA sa = { sizeof(SA), nullptr, !(oflags & O_NOINHERIT_) };
    bool unicode = !(oflags & O_BINARY_) && (oflags & (O_WTEXT_ | O_U16TEXT_ | O_U8TEXT_));
    /* a Unicode file opened for writing only: its BOM decides the encoding */
    if (unicode && (creation == 4 || creation == 3) && !(access & 0x80000000)) {
        HANDLE r = KCALL(CreateFileW, path, 0x80000000, 3, &sa, 3, 0x80, (HANDLE)nullptr);
        if (r != INVALID_H) { oflags = check_bom(r, oflags, false); KCALL(CloseHandle, r); }
    }
    /* the descriptor first, as the UCRT: without one the file must not be emptied. Its lock keeps it until the end */
    int nfd;
    IoLock slot(get_ioinfo_alloc(&nfd));
    if (is_badioinfo(slot.i)) return errno;
    HANDLE h = KCALL(CreateFileW, path, access, sharing, &sa, creation, attrib, (HANDLE)nullptr);
    if (h == INVALID_H) { set_errno_last(); return errno; }
    wx |= type_flags(h);
    /* Text-mode O_RDWR disk files: Windows UCRT strips trailing Ctrl-Z (0x1A); seeking -1 from EOF on an
     * empty file hits ERROR_NEGATIVE_SEEK -> EINVAL (22), which UCRT ignores without restoring errno.
     * Runs before BOM write so w+,ccs=UTF-8 on a fresh empty file leaves EINVAL too (Win11 26100). */
    if ((wx & WX_TEXT) && !(wx & (WX_TTY | WX_PIPE)) && (oflags & 3) == O_RDWR_ && !(oflags & (O_U16TEXT_ | O_WTEXT_))) {
        int64_t pos = 0;
        if (!KCALL(SetFilePointerEx, h, (int64_t)-1, &pos, (DWORD)2 /* FILE_END */)) {
            if (GetLastError_p()() == 131 /* ERROR_NEGATIVE_SEEK */) set_errno_dos(131);
        } else {
            if (!unicode) {
                char ch = 0;
                DWORD nr = 0;
                if (file_read_host_ms(h, &ch, 1, &nr) && nr == 1 && ch == 0x1A) {
                    int64_t p2 = 0;
                    if (KCALL(SetFilePointerEx, h, pos, &p2, (DWORD)0 /* FILE_BEGIN */)) KCALL(SetEndOfFile, h);
                }
            }
            int64_t p0 = 0;
            KCALL(SetFilePointerEx, h, (int64_t)0, &p0, (DWORD)0 /* FILE_BEGIN */);
        }
    }
    if (unicode) {
        int64_t size = 0;
        if ((access & 0x40000000) && (creation == 3 || creation == 4)) KCALL(GetFileSizeEx, h, &size);
        if ((access & 0x40000000) && (creation == 1 || creation == 2 || creation == 5 || ((creation == 3 || creation == 4) && !size))) {
            bool u8 = oflags & O_U8TEXT_;
            if (!write_all(h, u8 ? (const void *)utf8_bom : (const void *)utf16_bom, u8 ? 3 : 2)) {
                set_errno_last();
                int e = errno;
                KCALL(CloseHandle, h);
                errno = e;
                return e;
            }
            if (!u8) oflags |= O_U16TEXT_;
        } else if (access & 0x80000000) oflags = check_bom(h, oflags, true);
    }
    ioinfo *i = slot.i;
    set_fd(i, h, wx);
    set_fd_at(nfd, !unicode);   /* (behind the mark of a Unicode file) */
    *fd = nfd;
    if (!(oflags & O_BINARY_)) {
        if (oflags & O_WTEXT_) set_unicode(i, true);
        if (oflags & O_U16TEXT_) set_textmode(i, TM_UTF16);
        else if (oflags & O_U8TEXT_) { set_textmode(i, TM_UTF8); i->exflag |= EF_OPEN_U8; }
    }
    return 0;
}
namespace {
int sopen_a(const char *path, int oflags, int sh, int pmode, int *fd, int secure, bool ucrt)
{
    if (!fd) { fail_pmt(EINVAL_); return EINVAL_; }
    *fd = -1;
    if (!path) { fail_pmt(EINVAL_); return EINVAL_; }
    WCHAR *w = crt_ctype_cp(nullptr, ucrt) == 65001 ? tt_u2w(path, -1) : tt_acp2w(path, -1);
    if (!w) { *crt_errno_ptr() = ENOMEM_; return ENOMEM_; }
    int r = tt_crt_wsopen(w, oflags, sh, pmode, fd, secure, ucrt);
    free(w);
    return r;
}
}

template <bool ucrt> static CDECL int tt__wsopen_dispatch(const WCHAR *p, int of, int sh, int pm, int *fd, int secure) { return tt_crt_wsopen(p, of, sh, pm, fd, secure, ucrt); }
template <bool ucrt> static CDECL int tt__sopen_dispatch(const char *p, int of, int sh, int pm, int *fd, int secure) { return sopen_a(p, of, sh, pm, fd, secure, ucrt); }
template <bool ucrt> static CDECL int tt__wsopen_s(int *fd, const WCHAR *p, int of, int sh, int pm) { return tt_crt_wsopen(p, of, sh, pm, fd, 1, ucrt); }
template <bool ucrt> static CDECL int tt__sopen_s(int *fd, const char *p, int of, int sh, int pm) { return sopen_a(p, of, sh, pm, fd, 1, ucrt); }
template <bool ucrt> static CDECL int tt__sopen_s_nolock(int *fd, const char *p, int of, int sh, int pm) { return sopen_a(p, of, sh, pm, fd, 1, ucrt); }
template <bool ucrt> static CDECL int tt__wsopen_s_nolock(int *fd, const WCHAR *p, int of, int sh, int pm) { return tt_crt_wsopen(p, of, sh, pm, fd, 1, ucrt); }
/* the variadic forms read the permission argument only with _O_CREAT */
template <bool ucrt> static CDECL int tt__wsopen(const WCHAR *p, int of, int sh, ...)
{
    int pm = 0;
    if (of & O_CREAT_) { tt_va_list ap; tt_va_start(ap, sh); pm = __builtin_va_arg(ap, int); tt_va_end(ap); }
    int fd;
    return tt_crt_wsopen(p, of, sh, pm, &fd, 0, ucrt) ? -1 : fd;
}
template <bool ucrt> static CDECL int tt__sopen(const char *p, int of, int sh, ...)
{
    int pm = 0;
    if (of & O_CREAT_) { tt_va_list ap; tt_va_start(ap, sh); pm = __builtin_va_arg(ap, int); tt_va_end(ap); }
    int fd;
    return sopen_a(p, of, sh, pm, &fd, 0, ucrt) ? -1 : fd;
}
template <bool ucrt> static CDECL int tt__wopen(const WCHAR *p, int of, ...)
{
    int pm = 0;
    if (of & O_CREAT_) { tt_va_list ap; tt_va_start(ap, of); pm = __builtin_va_arg(ap, int); tt_va_end(ap); }
    int fd;
    return tt_crt_wsopen(p, of, SH_DENYNO_, pm, &fd, 0, ucrt) ? -1 : fd;
}
template <bool ucrt> static CDECL int tt__open(const char *p, int of, ...)
{
    int pm = 0;
    if (of & O_CREAT_) { tt_va_list ap; tt_va_start(ap, of); pm = __builtin_va_arg(ap, int); tt_va_end(ap); }
    int fd;
    return sopen_a(p, of, SH_DENYNO_, pm, &fd, 0, ucrt) ? -1 : fd;
}
template <bool ucrt> static CDECL int tt__creat(const char *p, int pm) { int fd; return sopen_a(p, O_CREAT_ | O_TRUNC_ | O_RDWR_, SH_DENYNO_, pm, &fd, 0, ucrt) ? -1 : fd; }
template <bool ucrt> static CDECL int tt__wcreat(const WCHAR *p, int pm) { int fd; return tt_crt_wsopen(p, O_CREAT_ | O_TRUNC_ | O_RDWR_, SH_DENYNO_, pm, &fd, 0, ucrt) ? -1 : fd; }

/* _open_osfhandle: the descriptor takes the handle over (_close closes it). Without a mode the
 * descriptor is binary (MFC's CStdioFile passes _O_TEXT only when it wants text). */
static CDECL int tt__open_osfhandle(intptr_t h, int oflags)
{
    if (!(oflags & (O_BINARY_ | O_TEXT_))) oflags |= O_BINARY_;
    DWORD t;
    {
        KeepErrno k;
        SetLastError_p()(0);
        t = GetFileType_p()((HANDLE)h);
        DWORD e = GetLastError_p()();
        if (!t && e) { k.e = dos_to_errno(e); *tt_crt_doserrno() = e; return -1; }
    }
    int flags = (t & 0xf) == 2 ? WX_TTY : (t & 0xf) == 3 ? WX_PIPE : 0;
    return alloc_fd((HANDLE)h, flags | split_oflags(oflags));
}
static CDECL intptr_t tt__get_osfhandle(int fd)
{
    ioinfo *i = get_ioinfo_nolock(fd);
    return fd_closed(i) ? fail_fd(fd) : (intptr_t)i->handle;
}

static CDECL TT_NOSP int tt__close(int fd)
{
    HANDLE h = INVALID_H;
    if (fd == 1 || fd == 2) {
        /* stdout and stderr sharing one handle: lock both in ascending order so concurrent _close(1)/_close(2) cannot leak */
        IoLock l1(1), l2(2);
        ioinfo *i = fd == 1 ? l1.i : l2.i, *sib = fd == 1 ? l2.i : l1.i;
        if (!(i->wxflag & WX_OPEN)) return fail_fd(fd);
        h = i->handle;
        bool shared = (sib->wxflag & WX_OPEN) && h == sib->handle;
        free_fd(i);
        if (shared || h == NO_CONSOLE_H) return 0;
    } else {
        IoLock l(fd);
        ioinfo *i = l.i;
        if (!(i->wxflag & WX_OPEN)) return fail_fd(fd);
        h = i->handle;
        free_fd(i);
        if (h == NO_CONSOLE_H) return 0;
    }
    KeepErrnoMs k;
    if (!CloseHandle_p()(h)) { k.e = set_dos_errno_ms(GetLastError_p()()); return -1; }
    return 0;
}

/* _dup2: the copy is inheritable and keeps the mode; returns 0 (not nd) */
static CDECL int tt__dup2(int od, int nd)
{
    { IoLock l(od); if (fd_closed(l.i)) return fail_fd(od); }
    if (nd < 0 || nd >= MAX_FILES) return fail_fd(nd);
    if (od == nd) return 0;   /* onto itself: nothing to do for an open descriptor */
    HANDLE old = INVALID_H;
    bool close_old = false;
    int ret;
    {
        int sib = (nd == 1) ? 2 : (nd == 2) ? 1 : -1;
        int fds[3] = { od, nd, -1 };
        int nfds = 2;
        if (sib >= 0 && sib != od) fds[nfds++] = sib;
        if (fds[0] > fds[1]) std::swap(fds[0], fds[1]);
        if (nfds == 3 && fds[1] > fds[2]) std::swap(fds[1], fds[2]);
        if (fds[0] > fds[1]) std::swap(fds[0], fds[1]);
        auto lock_slot = [&](int f) -> ioinfo * { return f < 0 ? badioinfo_ptr() : (f == nd ? get_ioinfo_alloc_fd(nd) : get_ioinfo(f)); };
        IoLock l0(lock_slot(fds[0]));
        IoLock l1(lock_slot(fds[1]));
        IoLock l2(lock_slot(nfds == 3 ? fds[2] : -1));
        auto pick = [&](int f) -> ioinfo * {
            if (f == fds[0]) return l0.i;
            if (f == fds[1]) return l1.i;
            if (nfds == 3 && f == fds[2]) return l2.i;
            return nullptr;
        };
        ioinfo *io = pick(od), *in = pick(nd), *isib = sib >= 0 ? pick(sib) : nullptr;
        if (is_badioinfo(in)) ret = fail(EBADF_);
        else if (io->wxflag & WX_OPEN) {
            HANDLE h;
            KeepErrno k;
            if (tt_duplicate_handle_internal(cur_process(), io->handle, cur_process(), &h, 0, TRUE, 2 /* DUPLICATE_SAME_ACCESS */)) {
                int wx = io->wxflag & ~WX_DONTINHERIT;
                int em = io->exflag & (EF_UTF8 | EF_UTF16 | EF_UNK_UNICODE);
                if (in->wxflag & WX_OPEN) {
                    old = in->handle;
                    bool shared = isib && (isib->wxflag & WX_OPEN) && old == isib->handle;
                    free_fd(in);
                    close_old = !shared && old != NO_CONSOLE_H;
                }
                set_fd(in, h, wx);
                in->exflag = (in->exflag & EF_CRIT_INIT) | em;
                ret = 0;
            } else { DWORD e = GetLastError_p()(); *tt_crt_doserrno() = e; k.e = dos_to_errno(e); ret = -1; }
        } else ret = fail(EBADF_);
    }
    if (close_old) { KeepErrno k; CloseHandle_p()(old); }
    return ret;
}
static CDECL int tt__dup(int od)
{
    HANDLE h = nullptr;
    int wx = 0, em = 0;
    {
        /* Lock only od to duplicate and snapshot flags, then unlock before allocating the target slot:
         * never hold two descriptor locks out of ascending order (avoids AB-BA deadlock with _dup2). */
        IoLock l(od);
        if (fd_closed(l.i)) return fail_fd(od);
        KeepErrno k;
        if (!tt_duplicate_handle_internal(cur_process(), l.i->handle, cur_process(), &h, 0, TRUE, 2 /* DUPLICATE_SAME_ACCESS */)) {
            DWORD e = GetLastError_p()();
            *tt_crt_doserrno() = e;
            k.e = dos_to_errno(e);
            return -1;
        }
        wx = l.i->wxflag & ~WX_DONTINHERIT;
        em = l.i->exflag & (EF_UTF8 | EF_UTF16 | EF_UNK_UNICODE);
    }
    int fd;
    ioinfo *in = get_ioinfo_alloc(&fd);
    if (is_badioinfo(in)) {
        KeepErrno k;
        CloseHandle_p()(h);
        return -1;
    }
    set_fd(in, h, wx);
    in->exflag = (in->exflag & EF_CRIT_INIT) | em;
    release_ioinfo(in);
    return fd;
}

namespace {
CDECL TT_NOSP int64_t lseek_locked(ioinfo *i, int64_t off, int whence)
{
    if (is_badioinfo(i) || i->handle == INVALID_H) return fail(EBADF_);
    if (whence < 0 || whence > 2) return fail(EINVAL_);
    int64_t np = 0;
    KeepErrnoMs k;
    if (!SetFilePointerEx_p()(i->handle, off, &np, (DWORD)whence)) {
        k.e = set_dos_errno_ms(GetLastError_p()());
        return -1;
    }
    i->wxflag &= ~WX_ATEOF;   /* (bug: WX_READNL too, which ftell asks for after a query of the position) */
    return np;
}
}
static CDECL TT_NOSP int64_t tt__lseeki64(int fd, int64_t off, int whence)
{
    IoLock l(fd);
    if (fd_closed(l.i)) return fail_fd(fd);
    int64_t r = lseek_locked(l.i, off, whence);
    set_fd_at(fd, r + 1);
    return r;
}
static CDECL TT_NOSP LONG tt__lseek(int fd, LONG off, int whence)
{
    IoLock l(fd);
    if (fd_closed(l.i)) return fail_fd(fd);
    int64_t r;
    if (whence == 0) {
        r = lseek_locked(l.i, off, 0);
    } else if (whence == 1) {
        r = lseek_locked(l.i, off, 1);
        if (r > 0x7FFFFFFF) {   /* position does not fit in LONG: restore original position */
            if (off != 0) lseek_locked(l.i, r - (int64_t)off, 0);
            r = fail(EINVAL_);
        }
    } else {
        int64_t cur = lseek_locked(l.i, 0, 1);
        if (cur < 0) return -1;
        r = lseek_locked(l.i, off, whence);
        if (r > 0x7FFFFFFF) {   /* the position does not fit a long: the file pointer goes back */
            lseek_locked(l.i, cur, 0);
            r = fail(EINVAL_);
        }
    }
    set_fd_at(fd, r + 1);
    return (LONG)r;
}
static CDECL TT_NOSP int64_t tt__telli64(int fd) { return tt__lseeki64(fd, 0, 1); }
static CDECL TT_NOSP LONG tt__tell(int fd) { return tt__lseek(fd, 0, 1); }
/* the handler only for a descriptor beyond the table, not for a closed one */
static CDECL TT_NOSP int tt__isatty(int fd)
{
    ioinfo *i = get_ioinfo_nolock(fd);
    if (is_badioinfo(i)) { fail_fd(fd); return 0; }
    return i->wxflag & WX_TTY;
}
static CDECL TT_NOSP int tt__eof(int fd)
{
    IoLock l(fd);
    ioinfo *i = l.i;
    if (fd_closed(i)) return fail_fd(fd);
    int64_t cur, end;
    if (!KCALL(SetFilePointerEx, i->handle, (int64_t)0, &cur, (DWORD)1)) return i->wxflag & WX_ATEOF ? 1 : fail(EBADF_);
    if (!KCALL(SetFilePointerEx, i->handle, (int64_t)0, &end, (DWORD)2)) return i->wxflag & WX_ATEOF ? 1 : fail(EBADF_);
    i->wxflag &= ~WX_ATEOF;   /* as every seek: only the position counts, also after a Ctrl-Z (Win11 26100, sweep344 grow.*._read) */
    if (cur == end) return 1;
    KCALL(SetFilePointerEx, i->handle, cur, (int64_t *)nullptr, (DWORD)0);
    return 0;
}
/* asked: a call Windows was asked about; the stream then refuses narrow characters (sweep396 wide.*.stream.*) */
static CDECL TT_NOSP int setmode_(int fd, int mode, bool ucrt, bool asked = false)
{
    if (mode != O_TEXT_ && mode != O_BINARY_ && mode != O_WTEXT_ && mode != O_U16TEXT_ && mode != O_U8TEXT_) return fail_pmt(EINVAL_);
    IoLock l(fd);
    ioinfo *i = l.i;
    if (!(i->wxflag & WX_OPEN)) return fail_fd(fd);
    int ret = (i->wxflag & WX_TEXT) ? (get_textmode(i) == TM_ANSI ? O_TEXT_ : ucrt && (i->exflag & (EF_CCS | EF_OPEN_U8)) && get_textmode(i) == TM_UTF8 ? O_U8TEXT_ : O_WTEXT_) : O_BINARY_;
    if (mode == O_BINARY_) { i->wxflag &= ~WX_TEXT; set_textmode(i, TM_ANSI); }
    else {
        i->wxflag |= WX_TEXT;
        set_textmode(i, mode == O_TEXT_ ? TM_ANSI : mode == O_U8TEXT_ ? TM_UTF8 : TM_UTF16);
        if (asked && ret == O_TEXT_ && mode != O_TEXT_) i->exflag |= EF_CCS;
    }
    return ret;
}

/* ------------------------------------------------------------------ _read */
namespace {
[[gnu::noinline, gnu::cold]] CDECL int read_fail(ioinfo *i)
{
    DWORD e = GetLastError_p()();
    if (e == 109 /* ERROR_BROKEN_PIPE */) { i->wxflag |= WX_ATEOF; return 0; }   /* nothing can follow; _eof cannot ask for a position */
    set_errno_dos(e);
    if (e == 5 /* ERROR_ACCESS_DENIED: not opened for reading */) *crt_errno_ptr() = EBADF_;
    return -1;
}
__attribute__((always_inline)) inline bool rf(HANDLE h, void *b, DWORD n, DWORD *got) { return file_read_host_ms(h, b, n, got); }
/* Guest callers (host=false) always go through ReadFile so < 2 GiB clamping, PAGE_WRITECOPY (.bss),
 * guard pages, and NtReadFile hooks are enforced; trusted internal CRT callers pass host=true. */
__attribute__((always_inline)) inline bool rf_i(HANDLE h, void *b, DWORD n, DWORD *got, bool host)
{
    if (__builtin_expect(!host, 1)) {
        KeepErrnoMs k;
        *got = 0;
        return ReadFile_p()(h, b, n, got, nullptr);
    }
    return file_read_host_ms(h, b, n, got);
}
[[gnu::noinline]] CDECL TT_NOSP void seek_back(ioinfo *i, int n) { int64_t np; KCALL(SetFilePointerEx, i->handle, (int64_t)-n, &np, 1); }
int utf8_len(unsigned char c) { return (c & 0xf8) == 0xf0 ? 4 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xe0) == 0xc0 ? 2 : 1; }
/* one UTF-8 character: its length in bytes and code point; an invalid or cut sequence is one byte of U+FFFD */
int u8_decode(const char *s, int n, uint32_t *out)
{
    unsigned char c = (unsigned char)s[0];
    int len = utf8_len(c);
    if (c < 0x80) { *out = c; return 1; }
    if ((c & 0xc0) == 0x80 || c >= 0xf8 || len > n) { *out = 0xFFFD; return 1; }
    uint32_t cp = c & (0x7f >> len);
    for (int t = 1; t < len; t++) {
        unsigned char d = (unsigned char)s[t];
        if ((d & 0xc0) != 0x80) { *out = 0xFFFD; return 1; }
        cp = cp << 6 | (d & 0x3f);
    }
    if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp < 0xE000)) { *out = 0xFFFD; return 1; }
    *out = cp;
    return len;
}
/* UTF-8 bytes to UTF-16; invalid sequences become U+FFFD */
int u8_to_u16(const char *s, int n, WCHAR *out, int cap)
{
    int k = 0;
    for (int p = 0; p < n && k < cap;) {
        uint32_t cp;
        int len = u8_decode(s + p, n - p, &cp);
        if (cp >= 0x10000) { if (k + 2 > cap) break; out[k++] = (WCHAR)(0xD800 + ((cp - 0x10000) >> 10)); out[k++] = (WCHAR)(0xDC00 + ((cp - 0x10000) & 0x3ff)); }
        else out[k++] = (WCHAR)cp;
        p += len;
    }
    return k;
}
void set_u8_raw(ioinfo *i, int64_t n)
{
    if (i->wxflag & (WX_PIPE | WX_TTY)) return;
    int fd = fd_of(i);
    if (fd >= 0) __atomic_store_n(&u8_raw[fd], (int)n, __ATOMIC_RELAXED);
}
/* _O_U8TEXT: UTF-8 in the file, UTF-16 out, CRLF -> LF; count is in bytes. As msvcrt.dll and the UCRT,
 * it reads count/2 bytes but at least 4, so with room for fewer than 4 UTF-16 units the text read can
 * be too long: then -1 and EINVAL (their MultiByteToWideChar's ERROR_INSUFFICIENT_BUFFER), the bytes
 * stay consumed. */
[[gnu::noinline]] CDECL int read_utf8(ioinfo *i, WCHAR *buf, unsigned count)
{
    HANDLE h = i->handle;
    bool pipe = i->wxflag & (WX_PIPE | WX_TTY);
    count /= 2;
    unsigned size = count < 4 ? 4 : count;
    char small[512];
    char *heap = size > sizeof small ? (char *)malloc(size) : nullptr;
    if (size > sizeof small && !heap) size = sizeof small;   /* out of memory: read less */
    struct Free { char *p; ~Free() { free(p); } } free_heap{heap};
    char *b = heap ? heap : small;
    if (count > size) count = size;
    DWORD pos = 0, got = 0;
    int64_t moved = 0;   /* how far this read moves the file pointer */
    for (int k = 0; k < 3 && i->lookahead[k] != '\n'; k++) { b[pos++] = i->lookahead[k]; i->lookahead[k] = '\n'; }
    DWORD k = 0;
    for (;;) {
        DWORD want = size - pos;
        if (!want) { k = pos; break; }
        if (!rf(h, b + pos, want, &got)) {
            if (!pos) return read_fail(i);
            if (GetLastError_p()() == 109 /* ERROR_BROKEN_PIPE */) i->wxflag |= WX_ATEOF;
            k = pos;
            break;
        }
        if (!got) {
            if (!pos) return 0;
            k = pos;
            break;
        }
        pos += got;
        moved += got;
        /* an incomplete last character waits for the next read */
        k = pos - 1;
        while (k > 0 && k + 4 > pos && ((unsigned char)b[k] & 0xc0) == 0x80) k--;   /* bug: k > pos - 4 wrapped for pos < 4 */
        if (k + (DWORD)utf8_len((unsigned char)b[k]) <= pos) k += (DWORD)utf8_len((unsigned char)b[k]);
        if (k > 0) break;
    }
    if (b[0] == '\n') i->wxflag |= WX_READNL; else i->wxflag &= ~WX_READNL;
    if (pipe) { for (DWORD t = 0; t < 3 && k + t < pos; t++) i->lookahead[t] = b[k + t]; }
    else if (k < pos) { seek_back(i, (int)(pos - k)); moved -= pos - k; }
    pos = k;
    DWORD j = 0;
    for (DWORD t = 0; t < pos; t++) {
        if (b[t] == 0x1a) { i->wxflag |= WX_ATEOF; break; }
        if (b[t] == '\r' && t + 1 == pos) {
            /* "\r" last: look at the next byte. A '\n' is never kept in lookahead[0] ('\n' there means
             * empty): on a pipe it goes out now, from a file it is read again. */
            char la;
            if (i->lookahead[0] != '\n' || !rf(h, &la, 1, &got) || !got) b[j++] = '\r';
            else if (la == '\n' && (j == 0 || pipe)) { b[j++] = '\n'; moved++; }
            else {
                if (la != '\n') b[j++] = '\r';
                if (pipe) i->lookahead[0] = la; else seek_back(i, 1);
            }
        } else if (b[t] != '\r' || b[t + 1] != '\n') b[j++] = b[t];
    }
    set_u8_raw(i, moved);
    if (count < 4) {   /* j <= 4 bytes: at most 4 UTF-16 units */
        WCHAR w[4];
        int n = u8_to_u16(b, (int)j, w, 4);
        if (n > (int)count) { set_errno_dos(122 /* ERROR_INSUFFICIENT_BUFFER */); return -1; }
        memcpy(buf, w, (size_t)n * 2);
        return n * 2;
    }
    int n = u8_to_u16(b, (int)j, buf, (int)count);
    return n * 2;
}
CDECL TT_NOSP int read_i(ioinfo *i, void *vbuf, unsigned count, bool host = false)
{
    char *buf = (char *)vbuf;
    if (!count) return 0;
    if (i->wxflag & WX_ATEOF) return 0;
    if (i->handle == INVALID_H || i->handle == NO_CONSOLE_H || !(i->wxflag & WX_OPEN)) return fail(EBADF_);
    if (!buf || count > INT_MAX) return fail_pmt(EINVAL_);
    textmode tm = get_textmode(i);
    int u16 = tm == TM_UTF16;
    if (tm != TM_ANSI && (count & 1)) return fail_pmt(EINVAL_);
    if ((i->wxflag & WX_TEXT) && tm == TM_UTF8) return read_utf8(i, (WCHAR *)vbuf, count);
    DWORD n = 0;
    if (i->lookahead[0] != '\n' || (i->exflag & EF_LA_U16)) {
        buf[0] = i->lookahead[0]; i->lookahead[0] = '\n';
        if (u16) { buf[1] = i->lookahead[1]; i->lookahead[1] = '\n'; }
        i->exflag &= ~EF_LA_U16;
        DWORD more;
        if (count > (unsigned)(1 + u16) && rf_i(i->handle, buf + 1 + u16, count - 1 - u16, &more, host)) n = more + 1 + u16;
        else n = 1 + u16;
    } else if (!rf_i(i->handle, buf, count, &n, host)) return read_fail(i);
    if (u16 && (n & 1)) n--;   /* msvcrt drops an odd trailing byte */
    if (!n) return 0;   /* not WX_ATEOF: the file may grow (bug: a program that follows a log read nothing more) */
    if (!(i->wxflag & WX_TEXT)) return (int)n;
    auto is = [&](DWORD p, char c) { return buf[p] == c && (!u16 || buf[p + 1] == 0); };
    if (is(0, '\n')) i->wxflag |= WX_READNL; else i->wxflag &= ~WX_READNL;
    DWORD j = 0, step = 1 + u16;
    auto put = [&](char c) { buf[j++] = c; if (u16) buf[j++] = 0; };
    for (DWORD p = 0; p < n; p += step) {
        if (is(p, 0x1a)) { i->wxflag |= WX_ATEOF; break; }   /* Ctrl-Z ends text input */
        if (is(p, '\r') && p + step == n) {
            /* "\r" last: look at the next character */
            char la[2] = { 0, '\n' };
            DWORD len;
            if (rf(i->handle, la, step, &len) && len) {
                bool lf = la[0] == '\n' && (!u16 || la[1] == 0);
                if (lf && j == 0) put('\n');
                else {
                    if (!lf) put('\r');
                    if (i->wxflag & (WX_PIPE | WX_TTY)) {
                        if (lf) put('\n');
                        else {   /* a UTF-16 character may start with 0x0a (U+xx0A): mark it */
                            i->lookahead[0] = la[0]; i->lookahead[1] = la[1];
                            if (u16) i->exflag |= EF_LA_U16;
                        }
                    } else seek_back(i, (int)step);
                }
            } else put('\r');
        } else if (!is(p, '\r') || !is(p + step, '\n')) {
            buf[j++] = buf[p];
            if (u16) buf[j++] = buf[p + 1];
        }
    }
    return (int)j;
}
}
static CDECL TT_NOSP int tt__read_i(int fd, void *buf, unsigned count, bool host)
{
    IoLock l(fd);
    if (fd_closed(l.i)) return fail_fd(fd);
    int r = read_i(l.i, buf, count, host);
    int64_t at = get_fd_at(fd);
    set_fd_at(fd, l.i->wxflag & WX_TEXT ? -1 : at > 0 && r >= 0 ? at + r : 0);
    return r;
}
static CDECL TT_NOSP int tt__read(int fd, void *buf, unsigned count) { return tt__read_i(fd, buf, count, false); }

/* ------------------------------------------------------------------ _write */
namespace {
bool is_console(ioinfo *i) { DWORD m; return (i->wxflag & WX_TTY) && KCALL(GetConsoleMode, i->handle, &m); }
[[gnu::noinline, gnu::cold]] CDECL int write_fail(void)
{
    DWORD e = GetLastError_p()();
    set_errno_dos(e);
    if (e == 5) *crt_errno_ptr() = EBADF_;
    return -1;
}
bool out_bytes(ioinfo *i, const void *p, DWORD n, bool console)
{
    if (console) return write_console_w_staged(i->handle, (const WCHAR *)p, n / 2);
    return write_all(i->handle, p, n);
}
struct WriteTextBuf {
    WriteTextBuf *next;
    alignas(8) char data[1];
};
WriteTextBuf *g_write_text_retired = nullptr;
void write_text_retire_drain(void);
TT_RETIRE_DRAIN_HOOK(g_write_text_drain_hook, write_text_retire_drain)
static void write_text_repush_retired(void *p)
{
    auto *list = static_cast<WriteTextBuf *>(p);
    if (!list) return;
    WriteTextBuf *tail = list;
    while (tail->next) tail = tail->next;
    WriteTextBuf *head = __atomic_load_n(&g_write_text_retired, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_write_text_retired, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_write_text_drain_hook);
}
void write_text_retire_drain(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_write_text_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_write_text_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, write_text_repush_retired, /*at_end=*/true);
    WriteTextBuf *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_write_text_retired, (WriteTextBuf *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        WriteTextBuf *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            repush.held(list);
            cur->next = nullptr;
        }
        free(cur);
    }
    repush.end();
}
void write_text_buf_drop(void *p)
{
    if (!p) return;
    if (tt_unwind_ending || tt_nosuspend) {
        WriteTextBuf *node = (WriteTextBuf *)p;
        WriteTextBuf *head = __atomic_load_n(&g_write_text_retired, __ATOMIC_RELAXED);
        do {
            node->next = head;
        } while (!__atomic_compare_exchange_n(&g_write_text_retired, &head, node, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_write_text_drain_hook);
        return;
    }
    free(p);
}
struct WriteTextBufGuard {
    WriteTextBuf *node = nullptr;
    tt::CallEntry entry;
    __attribute__((always_inline)) explicit WriteTextBufGuard(size_t data_sz) : entry(write_text_buf_drop)
    {
        if (!data_sz) return;
        WriteTextBuf *p = (WriteTextBuf *)malloc(offsetof(WriteTextBuf, data) + data_sz);
        if (!p) return;
        tt::NoStop ns;
        node = p;
        entry.held(p);
    }
    __attribute__((always_inline)) ~WriteTextBufGuard()
    {
        if (!node) return;
        WriteTextBuf *p = node;
        node = nullptr;
        {
            tt::NoStop ns;
            entry.pop();
        }
        free(p);
    }
    char *data() const { return node ? node->data : nullptr; }
    WriteTextBufGuard(const WriteTextBufGuard &) = delete;
    WriteTextBufGuard &operator=(const WriteTextBufGuard &) = delete;
};
/* apart, so that a binary write does not have the buffer on its stack */
[[gnu::noinline]] CDECL int write_text(ioinfo *i, const char *s, unsigned count, textmode tm)
{
    bool console = tm != TM_ANSI && is_console(i);
    constexpr DWORD kUcrtBuf = 5120;        /* the UCRT's size: a stream buffer of lines is one write (CRTR-4) */
    constexpr DWORD kUcrtConv = kUcrtBuf / 6;
    char sbo[2048];
    const bool need_u8 = (tm != TM_ANSI && tm != TM_UTF16 && !console);
    const bool need_heap = need_u8 ? (count > sizeof(sbo) / 6 - 2) : (count > sizeof(sbo) / 2 - 4);
    const size_t alloc_sz = need_heap ? (kUcrtBuf + (need_u8 ? kUcrtConv * sizeof(WCHAR) : 0)) : 0;
    WriteTextBufGuard hf(alloc_sz);
    char *heap_buf = hf.data();
    char *lf = heap_buf ? heap_buf : sbo;
    DWORD lf_cap = heap_buf ? kUcrtBuf : (DWORD)sizeof(sbo);
    WCHAR conv_sbo[sizeof(sbo) / 6];
    WCHAR *conv = (heap_buf && need_u8) ? (WCHAR *)(heap_buf + kUcrtBuf) : conv_sbo;
    DWORD conv_cap = (heap_buf && need_u8) ? kUcrtConv : (DWORD)(sizeof(conv_sbo) / sizeof(WCHAR));
    for (unsigned p = 0; p < count;) {
        DWORD j = 0;
        if (tm == TM_ANSI) {
            for (; p < count && j < lf_cap - 1; p++, j++) {
                if (s[p] == '\n') lf[j++] = '\r';
                lf[j] = s[p];
            }
        } else if (tm == TM_UTF16 || console) {
            for (; p < count && j < lf_cap - 3; p += 2, j += 2) {
                if (s[p] == '\n' && !s[p + 1]) { lf[j++] = '\r'; lf[j++] = 0; }
                lf[j] = s[p]; lf[j + 1] = s[p + 1];
            }
        } else {   /* _O_U8TEXT: UTF-16 in, UTF-8 out */
            DWORD c = 0;
            for (; p < count && c < conv_cap - 2; p += 2) {
                WCHAR ch; memcpy(&ch, s + p, 2);
                if (ch == '\n') conv[c++] = '\r';
                conv[c++] = ch;
            }
            /* keep a surrogate pair together */
            if (c && conv[c - 1] >= 0xD800 && conv[c - 1] < 0xDC00 && p < count) { WCHAR ch; memcpy(&ch, s + p, 2); conv[c++] = ch; p += 2; }
            j = (DWORD)tt_utf16_to_utf8(conv, (int)c, lf, (int)lf_cap);
        }
        if (!out_bytes(i, lf, j, console)) return write_fail();
    }
    return (int)count;
}
CDECL TT_NOSP int write_i(int fd, ioinfo *i, const void *vbuf, unsigned count, bool host = false)
{
    const char *s = (const char *)vbuf;
    if (i->handle == INVALID_H || i->handle == NO_CONSOLE_H || fd == NO_CONSOLE_FD || !(i->wxflag & WX_OPEN)) return fail(EBADF_);
    if (!count) return 0;
    if (!s || count > INT_MAX) return fail_pmt(EINVAL_);
    textmode tm = get_textmode(i);
    if (tm != TM_ANSI && (count & 1)) return fail_pmt(EINVAL_);
    if (i->wxflag & WX_APPEND) lseek_locked(i, 0, 2);
    if (!(i->wxflag & WX_TEXT)) {
        DWORD w = 0;
        if (__builtin_expect(!host, 1)) {
            KeepErrnoMs k;
            if (!WriteFile_p()(i->handle, s, count, &w, nullptr)) { int r = write_fail(); k.e = *crt_errno_ptr(); return r; }
        } else {
            if (!file_write_host_ms(i->handle, s, count, &w)) return write_fail();
        }
        if (!w && count) { set_dos_errno_ms(0); return fail(ENOSPC_); }
        return (int)w;
    }
    return write_text(i, s, count, tm);
}
}
static CDECL TT_NOSP int tt__write_i(int fd, const void *buf, unsigned count, bool host)
{
    IoLock l(fd);
    if (fd_closed(l.i)) return fail_fd(fd);
    return write_i(fd, l.i, buf, count, host);
}
static CDECL TT_NOSP int tt__write(int fd, const void *buf, unsigned count) { return tt__write_i(fd, buf, count, false); }

/* ------------------------------------------------------------------ the rest of the descriptor functions */
static CDECL TT_NOSP int tt__commit(int fd)
{
    IoLock l(fd);
    if (fd_closed(l.i)) return fail_fd(fd);
    KeepErrnoMs k;
    if (!FlushFileBuffers_p()(l.i->handle)) {
        DWORD e = GetLastError_p()();
        if (e == 6) return 0;   /* consoles cannot be flushed */
        k.e = set_dos_errno_ms(e);
        return -1;
    }
    return 0;
}
static int chsize_impl(int fd, int64_t size)
{
    IoLock l(fd);
    ioinfo *i = l.i;
    if (!(i->wxflag & WX_OPEN)) { fail_fd(fd); return EBADF_; }
    if (size < 0) { fail_pmt(EINVAL_); return EINVAL_; }
    int64_t cur = lseek_locked(i, 0, 1);
    if (cur < 0) return errno;
    int ret = 0;
    if (lseek_locked(i, size, 0) < 0) ret = errno;
    else {
        KeepErrno k;
        if (!SetEndOfFile_p()(i->handle)) {
            DWORD e = GetLastError_p()(); *tt_crt_doserrno() = e;
            ret = k.e = (e == 5 ? EACCES_ : dos_to_errno(e));
        }
    }
    int e = errno;
    lseek_locked(i, cur, 0);
    errno = e;
    return ret;
}
static CDECL int tt__chsize_s(int fd, int64_t size) { return chsize_impl(fd, size); }
static CDECL int tt__chsize(int fd, LONG size) { int r = chsize_impl(fd, size); if (r) { errno = r; return -1; } return 0; }
static CDECL TT_NOSP LONG tt__filelength(int fd)
{
    IoLock l(fd);
    if (fd_closed(l.i)) return fail_fd(fd);
    int64_t cur = lseek_locked(l.i, 0, 1);
    if (cur < 0) return -1;
    int64_t end = lseek_locked(l.i, 0, 2);
    if (end < 0) return -1;
    if (end != cur) lseek_locked(l.i, cur, 0);
    if (end > 0x7FFFFFFF) return fail(EINVAL_);
    return (LONG)end;
}
static CDECL TT_NOSP int64_t tt__filelengthi64(int fd)
{
    IoLock l(fd);
    if (fd_closed(l.i)) return fail_fd(fd);
    int64_t cur = lseek_locked(l.i, 0, 1);
    if (cur < 0) return -1;
    int64_t end = lseek_locked(l.i, 0, 2);
    if (end < 0) return -1;
    if (end != cur) lseek_locked(l.i, cur, 0);
    return end;
}
/* _locking: byte-range locks from the current position; the blocking modes try 10 times a second apart */
static CDECL int tt__locking(int fd, int mode, LONG n)
{
    IoLock l(fd);
    ioinfo *i = l.i;
    if (fd_closed(i)) return fail_fd(fd);
    if (n < 0) return fail_pmt(EINVAL_);   /* Win11 CRT treats any non-0/1/3 mode as non-blocking LockFile */
    int64_t pos = lseek_locked(i, 0, 1);
    if (pos < 0) return fail(EINVAL_);
    DWORD lo = (DWORD)pos, hi = (DWORD)((uint64_t)pos >> 32);
    BOOL ok;
    if (mode == 1 || mode == 3) {   /* _LK_LOCK, _LK_RLCK */
        ok = FALSE;
        for (int t = 0; t < 10 && !(ok = KCALL(LockFile, i->handle, lo, hi, (DWORD)n, (DWORD)0)); t++) if (t < 9) Sleep_p()(1000);
        if (!ok) return fail(EDEADLOCK_);
        return 0;
    }
    ok = mode == 0 ? KCALL(UnlockFile, i->handle, lo, hi, (DWORD)n, (DWORD)0) : KCALL(LockFile, i->handle, lo, hi, (DWORD)n, (DWORD)0);
    return ok ? 0 : fail(EACCES_);
}

/* _pipe: two descriptors on an anonymous pipe; inheritable unless _O_NOINHERIT */
template <bool ucrt> static CDECL int tt__pipe(int *fds, unsigned size, int mode)
{
    if (!fds) return fail_pmt(EINVAL_);
    if (mode & ~(O_BINARY_ | O_TEXT_ | O_NOINHERIT_ | O_WTEXT_ | O_U16TEXT_ | O_U8TEXT_)) return fail_pmt(EINVAL_);
    SA sa = { sizeof(SA), nullptr, !(mode & O_NOINHERIT_) };
    HANDLE r, w;
    {
        KeepErrno k;
        if (!CreatePipe_p()(&r, &w, &sa, size)) { DWORD e = GetLastError_p()(); *tt_crt_doserrno() = e; k.e = dos_to_errno(e); return -1; }
    }
    int wx = split_oflags(open_flags(mode, ucrt)) | WX_PIPE;
    int a = alloc_fd(r, wx);
    if (a < 0) { KCALL(CloseHandle, r); KCALL(CloseHandle, w); return fail(EMFILE_); }
    int b = alloc_fd(w, wx);
    if (b < 0) { tt__close(a); KCALL(CloseHandle, w); return fail(EMFILE_); }
    if (!(mode & O_BINARY_)) {
        textmode tm = (mode & O_U16TEXT_) || (mode & O_WTEXT_) ? TM_UTF16 : (mode & O_U8TEXT_) ? TM_UTF8 : TM_ANSI;
        set_textmode(get_ioinfo_nolock(a), tm); set_textmode(get_ioinfo_nolock(b), tm);
    }
    fds[0] = a; fds[1] = b;
    return 0;
}

/* _fstat: the host file behind the handle (pipes and devices by type) */
int tt_stat_birth(int dirfd, const char *path, int flags, struct stat *st, tt_btime *birth);   /* file.cpp */
/* birth: the creation time, the same one GetFileTime and _stat report (not the inode change time) */
/* both under the descriptor lock, as Windows' CRT: a racing _close (and a CreateFile reusing the handle value)
 * would otherwise make them stat or set the times of an unrelated file */
extern "C" int tt_crt_fd_host_stat(int fd, struct stat *st, tt_btime *birth, int *kind, int64_t *avail)
{
    IoLock l(fd);
    ioinfo *i = l.i;
    if (fd_closed(i)) return fail_fd(fd);
    if (i->handle == NO_CONSOLE_H) { *kind = 2; *avail = 0; return 0; }
    DWORD t = KCALL(GetFileType, i->handle) & 0xf;
    *avail = 0;
    if (t == 3) {
        DWORD a = 0;
        if (KCALL(PeekNamedPipe, i->handle, (void *)nullptr, (DWORD)0, (DWORD *)nullptr, &a, (DWORD *)nullptr)) *avail = a;
        *kind = 3; return 0;
    }
    if (t == 2) { *kind = 2; return 0; }
    tt_object *o = tt_handle_get(i->handle, TT_OBJ_FILE);
    if (!o) { errno = EBADF_; return -1; }
    int r;
    { KeepErrno k; r = o->u.file.fd >= 0 ? tt_stat_birth(o->u.file.fd, "", AT_EMPTY_PATH, st, birth) : -1; tt_dos_attrib d; if (!r && tt_dos_attrib_get(o->u.file.fd, &d)) tt_dos_created(d, birth); }
    tt_object_release(o);
    if (r) { errno = EBADF_; return -1; }
    *kind = 1;
    return 0;
}
/* _futime: SetFileTime on the handle (NULL: now) */
extern "C" int tt_crt_futime(int fd, int64_t atime, int64_t mtime, bool now)
{
    IoLock l(fd);
    ioinfo *i = l.i;
    if (fd_closed(i)) return fail_fd(fd);
    if (now) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); atime = mtime = ts.tv_sec; }
    if (atime < 0 || mtime < 0) { errno = EINVAL_; return -1; }
    uint64_t a = tt_unix_sec_to_ft100(atime), m = tt_unix_sec_to_ft100(mtime);
    KeepErrno k;
    if (!SetFileTime_p()(i->handle, nullptr, &a, &m)) { DWORD e = GetLastError_p()(); *tt_crt_doserrno() = e; k.e = dos_to_errno(e); return -1; }
    return 0;
}

/* The descriptor table a CRT child inherits (STARTUPINFO.lpReserved2): int count, count wxflag bytes,
 * count handles. Open descriptors without _O_NOINHERIT whose handle is inheritable go in. */
std::vector<BYTE> tt_crt_fd_table(void)
{
    ensure_init();
    constexpr int MAX_INHERIT_FDS = (0xFFFF - (int)sizeof(int)) / (int)(1 + sizeof(HANDLE));
    constexpr int LIMIT = MAX_FILES < MAX_INHERIT_FDS ? MAX_FILES : MAX_INHERIT_FDS;
    std::vector<BYTE> fl;
    std::vector<HANDLE> hs;
    int last = 0;
    ioinfo **tbl = pioinfo_tbl();
    for (int fd = 0; tbl && fd < LIMIT; fd++) {
        if (!__atomic_load_n(&tbl[fd / FD_BLOCK], __ATOMIC_ACQUIRE)) {
            fd = (fd / FD_BLOCK + 1) * FD_BLOCK - 1;
            continue;
        }
        IoLock l(fd);
        ioinfo *i = l.i;
        if (is_badioinfo(i) || i->handle == INVALID_H) continue;
        last = fd + 1;
        DWORD info = 0;
        if ((i->wxflag & (WX_OPEN | WX_DONTINHERIT)) == WX_OPEN && i->handle != NO_CONSOLE_H &&
            (fd < 3 || (KCALL(GetHandleInformation, i->handle, &info) && (info & 1)))) {
            if ((int)fl.size() < last) {
                if (!tt::try_vec_grow(fl, (size_t)last) || !tt::try_vec_grow(hs, (size_t)last))
                    return {};
                fl.resize((size_t)last, 0);
                hs.resize((size_t)last, INVALID_H);
            }
            fl[fd] = i->wxflag;
            hs[fd] = i->handle;
        }
    }
    if (last < 3) last = 3;
    if ((int)fl.size() < last) {
        if (!tt::try_vec_grow(fl, (size_t)last) || !tt::try_vec_grow(hs, (size_t)last))
            return {};
        fl.resize((size_t)last, 0);
        hs.resize((size_t)last, INVALID_H);
    }
    std::vector<BYTE> t;
    size_t total = sizeof(int) + (size_t)last * (1 + sizeof(HANDLE));
    if (!tt::try_vec_grow(t, total)) return {};
    t.resize(total, 0);
    memcpy(t.data(), &last, sizeof last);
    memcpy(t.data() + sizeof(int), fl.data(), (size_t)last);
    memcpy(t.data() + sizeof(int) + last, hs.data(), (size_t)last * sizeof(HANDLE));
    return t;
}
extern "C" void tt_crt_inherit_fds(const BYTE *blob, size_t size)
{
    tt_crt_ioinfo_init();
    if (!blob || size < sizeof(int)) return;
    unsigned count; memcpy(&count, blob, sizeof count);
    size_t body = size - sizeof(int);
    if (count > body) return;
    /* NH-06: detect parent handle width (8B from 64-bit, 4B from 32-bit) for 32<->64 lpReserved2 handoffs. */
    size_t rem = body - count;
    size_t hsz = sizeof(HANDLE);
    if (count > 0) {
        if (rem == (size_t)count * 8u) hsz = 8u;
        else if (rem == (size_t)count * 4u) hsz = 4u;
        else if (rem / sizeof(HANDLE) < (size_t)count && rem / (sizeof(HANDLE) == 8u ? 4u : 8u) >= (size_t)count)
            hsz = (sizeof(HANDLE) == 8u ? 4u : 8u);
    }
    /* the handles follow all count flag bytes; only the entries the size covers are used */
    const BYTE *flags = blob + sizeof(int), *hs = flags + count;
    size_t hfit = rem / hsz;
    unsigned n = count < hfit ? count : (unsigned)hfit;
    if (n > (unsigned)MAX_FILES) n = MAX_FILES;
    for (unsigned fd = 0; fd < n; fd++) {
        uint64_t raw = 0;
        if (hsz == 8u) {
            memcpy(&raw, hs + (size_t)fd * 8u, 8u);
        } else {
            uint32_t r32 = 0;
            memcpy(&r32, hs + (size_t)fd * 4u, 4u);
            raw = (r32 == 0xFFFFFFFFu) ? ~0ULL : (uint64_t)r32;
        }
        if (!(flags[fd] & WX_OPEN) || raw == 0 || raw == ~0ULL || raw == 0xFFFFFFFFULL || raw > (uint64_t)(uintptr_t)-1) continue;
        HANDLE h = (HANDLE)(uintptr_t)raw;
        tt_object *o = tt_handle_get(h, 0);   /* a handle the child has (inherited) */
        if (!o) continue;
        tt_object_release(o);
        /* this runs before the process's first thread is a Windows thread: no critical sections yet */
        ioinfo **tbl = pioinfo_tbl();
        if (!tbl) continue;
        if (!tbl[fd / FD_BLOCK] && !alloc_block((int)fd)) continue;
        /* the standard descriptors are text whatever the parent had */
        set_fdinfo(&tbl[fd / FD_BLOCK][fd % FD_BLOCK], h, (flags[fd] & ~WX_OPEN) | (fd < 3 ? WX_TEXT : 0));
    }
}

/* ------------------------------------------------------------------ _fmode, _commode, _umask */
template <bool ucrt> static CDECL int *tt___p__fmode(void) { return fmode_cell(ucrt); }
static CDECL int *tt___p__commode(void) { return commode_cell(); }
template <bool ucrt> static CDECL int tt__set_fmode(int m)
{
    if (m != O_TEXT_ && m != O_BINARY_ && m != O_WTEXT_) { fail_pmt(EINVAL_); return EINVAL_; }
    int *p = tt___p__fmode<ucrt>();
    if (!p) { errno = ENOMEM_; return ENOMEM_; }
    *p = m;
    return 0;
}
template <bool ucrt> static CDECL int tt__get_fmode(int *m)
{
    if (!m) { fail_pmt(EINVAL_); return EINVAL_; }
    int *p = tt___p__fmode<ucrt>();
    if (!p) { errno = ENOMEM_; return ENOMEM_; }
    *m = *p;
    return 0;
}
/* ================================================================== streams */
namespace {
file_crit *fstreams;       /* slots IOB_ENTRIES.. (never freed: a closed FILE stays valid memory, as on Windows) */
int stream_idx = 3;        /* slots below this have their critical section */
FILEu *ufstreams;          /* UCRT streams 0..MAX_STREAMS-1 (0..2 = stdin/stdout/stderr) */
int ustream_idx = 0;       /* slots below this have their critical section */
int ufstreams_ready = 0;

FILEm *get_file(int i)
{
    if (i >= max_streams) return nullptr;
    if (i < IOB_ENTRIES) { FILEm *arr = iob_arr(); return arr ? &arr[i] : nullptr; }
    file_crit *fs = __atomic_load_n(&fstreams, __ATOMIC_ACQUIRE);
    if (!fs) {
        file_crit *f = (file_crit *)tt_heap_alloc((MAX_STREAMS - IOB_ENTRIES) * sizeof(file_crit), true);
        if (!f) return nullptr;
        file_crit *expected = nullptr;
        if (!__atomic_compare_exchange_n(&fstreams, &expected, f, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            tt_heap_free(f);
            fs = expected;
        } else {
            fs = f;
        }
    }
    return &fs[i - IOB_ENTRIES].f;
}
int iob_index(const void *f) { FILEm *arr = iob_arr(); const FILEm *p = (const FILEm *)f; return arr && p >= arr && p < arr + IOB_ENTRIES ? (int)(p - arr) : -1; }
file_crit *ext_of(const void *f)
{
    file_crit *fs = __atomic_load_n(&fstreams, __ATOMIC_ACQUIRE);
    if (!fs) return nullptr;
    uintptr_t a = (uintptr_t)f, b = (uintptr_t)fs;
    if (a < b || a >= b + (MAX_STREAMS - IOB_ENTRIES) * sizeof(file_crit) || (a - b) % sizeof(file_crit)) return nullptr;
    return (file_crit *)f;
}
FILEu *ucrt_of(const void *f)
{
    FILEu *us = __atomic_load_n(&ufstreams, __ATOMIC_ACQUIRE);
    if (!us) return nullptr;
    uintptr_t a = (uintptr_t)f, b = (uintptr_t)us;
    if (a < b || a >= b + (size_t)MAX_STREAMS * sizeof(FILEu) || (a - b) % sizeof(FILEu)) return nullptr;
    return (FILEu *)f;
}
struct FView {
    void *raw;
    bool u;
    explicit FView(void *p) : raw(p), u(ucrt_of(p) != nullptr) {}
    char *&ptr() const { return u ? ((FILEu *)raw)->_ptr : ((FILEm *)raw)->_ptr; }
    char *&base() const { return u ? ((FILEu *)raw)->_base : ((FILEm *)raw)->_base; }
    int &cnt() const { return u ? ((FILEu *)raw)->_cnt : ((FILEm *)raw)->_cnt; }
    int &flag() const { return u ? ((FILEu *)raw)->_flag : ((FILEm *)raw)->_flag; }
    int &file() const { return u ? ((FILEu *)raw)->_file : ((FILEm *)raw)->_file; }
    int &charbuf() const { return u ? ((FILEu *)raw)->_charbuf : ((FILEm *)raw)->_charbuf; }
    int &bufsiz() const { return u ? ((FILEu *)raw)->_bufsiz : ((FILEm *)raw)->_bufsiz; }
    char *&tmpfname() const { return u ? ((FILEu *)raw)->_tmpfname : ((FILEm *)raw)->_tmpfname; }
    int fl_read() const { return u ? UIOREAD : IOREAD; }
    int fl_wrt() const { return u ? UIOWRT : IOWRT; }
    int fl_rw() const { return u ? UIORW : IORW; }
    bool opened() const { return flag() & (fl_read() | fl_wrt() | fl_rw()); }   /* else free, or only taken (fl_nbf alone) */
    int fl_nbf() const { return u ? UIONBF : IONBF; }
    int fl_mybuf() const { return u ? UIOMYBUF : IOMYBUF; }
    int fl_userbuf() const { return u ? UIOUSERBUF : IOUSERBUF; }
    int fl_setvbuf() const { return u ? UIOSETVBUF : IOSETVBUF; }
    int fl_eof() const { return u ? UIOEOF : IOEOF; }
    int fl_err() const { return u ? UIOERR : IOERR; }
    int fl_strg() const { return u ? 0 : IOSTRG; }
    int fl_commit() const { return u ? UIOCOMMIT : IOCOMMIT; }
    int mflags_to_native(int mf) const {
        if (!u) return mf;
        int uf = UIOALLOC;
        if (mf & IOREAD) uf |= UIOREAD;
        if (mf & IOWRT) uf |= UIOWRT;
        if (mf & IORW) uf |= UIORW;
        if (mf & IOCOMMIT) uf |= UIOCOMMIT;
        return uf;
    }
};
}

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static CDECL __attribute__((noinline)) void crt_lock_stream_ms(int k) { crt_lock_n(STREAM_LOCKS + k); }
static CDECL __attribute__((noinline)) void crt_unlock_stream_ms(int k) { crt_unlock_n(STREAM_LOCKS + k); }
static void (WINAPI *g_crt_enter_cs)(cs_t *);
static void (WINAPI *g_crt_leave_cs)(cs_t *);
static CDECL __attribute__((noinline, cold)) void crt_enter_cs_slow_ms(cs_t *cs)
{
    auto fn = EnterCriticalSection_p();
    __atomic_store_n(&g_crt_enter_cs, fn, __ATOMIC_RELEASE);
    fn(cs);
}
static CDECL __attribute__((noinline, cold)) void crt_leave_cs_slow_ms(cs_t *cs)
{
    auto fn = LeaveCriticalSection_p();
    __atomic_store_n(&g_crt_leave_cs, fn, __ATOMIC_RELEASE);
    fn(cs);
}
static CDECL TT_NOSP void tt__lock_file(void *f)
{
    int k = iob_index(f);
    if (k >= 0) { crt_lock_stream_ms(k); return; }
    cs_t *cs = nullptr;
    if (FILEu *u = ucrt_of(f)) cs = &u->crit;
    else if (file_crit *e = ext_of(f)) cs = &e->crit;
    else return;
    auto fn = __atomic_load_n(&g_crt_enter_cs, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fn != nullptr, 1)) { fn(cs); return; }
    crt_enter_cs_slow_ms(cs);
}
static CDECL TT_NOSP void tt__unlock_file(void *f)
{
    int k = iob_index(f);
    if (k >= 0) { crt_unlock_stream_ms(k); return; }
    cs_t *cs = nullptr;
    if (FILEu *u = ucrt_of(f)) cs = &u->crit;
    else if (file_crit *e = ext_of(f)) cs = &e->crit;
    else return;
    auto fn = __atomic_load_n(&g_crt_leave_cs, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fn != nullptr, 1)) { fn(cs); return; }
    crt_leave_cs_slow_ms(cs);
}
namespace {
struct Locked { void *f; };   /* a stream whose lock the thread has */
struct FHold { void *f; __attribute__((always_inline)) explicit FHold(void *p) : f(p) { ensure_init(); tt__lock_file(f); } __attribute__((always_inline)) explicit FHold(Locked s) : f(s.f) {} __attribute__((always_inline)) ~FHold() { tt__unlock_file(f); } };
struct FLock : FHold {
    tt_unwind_entry unwind;
    __attribute__((always_inline)) explicit FLock(void *p) : FHold(p), unwind(f, [](void *s) { if (!tt_unwind_ending) tt__unlock_file(s); }) {}
    __attribute__((always_inline)) explicit FLock(Locked s) : FHold(s), unwind(f, [](void *p) { if (!tt_unwind_ending) tt__unlock_file(p); }) {}
    __attribute__((always_inline)) ~FLock() = default;
};
/* a stream that is about to get a file: free again if none comes, also when a longjmp or an exception leaves the open
 * (the invalid-parameter handler, a hook of the program) */
struct NewHold : FHold {
    using FHold::FHold;
    static void end(void *s) { FView v(s); if (!v.opened()) v.flag() = 0; }
    __attribute__((always_inline)) ~NewHold() { end(f); }
};
struct NewStream : NewHold {
    tt_unwind_entry unwind;
    template <class T> __attribute__((always_inline)) explicit NewStream(T p) : NewHold(p), unwind(f, [](void *s) { if (!tt_unwind_ending) { end(s); tt__unlock_file(s); } }) {}
    __attribute__((always_inline)) ~NewStream() = default;
};
/* The stream table's lock: a mutex of its own and a no-suspend region, as it is held across the open of the
 * file. (Bug: it was the CRT's _lock(1), no region: a thread suspended inside fopen kept it, and the first
 * fopen, fclose or fflush(NULL) of the thread that had suspended it waited for good.) */
pthread_mutex_t files_mutex;
__attribute__((constructor)) void files_mutex_init(void)
{
    pthread_mutexattr_t a; pthread_mutexattr_init(&a); pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&files_mutex, &a); pthread_mutexattr_destroy(&a);
    tt_mutex_region(&files_mutex);
}
struct FilesHold { FilesHold() { pthread_mutex_lock(&files_mutex); } ~FilesHold() { pthread_mutex_unlock(&files_mutex); } };
struct FilesLock : FilesHold {
    __attribute__((always_inline)) FilesLock() {}
    tt_unwind_entry unwind{&files_mutex, [](void *m) { tt_mutex_unlock_unwind((pthread_mutex_t *)m); }, true};
};

/* ensure UCRT stream array & std streams 0..2 are initialized; files_mutex held by caller or fast-path */
void ensure_ucrt_iob_locked(void)
{
    if (__atomic_load_n(&ufstreams_ready, __ATOMIC_ACQUIRE)) return;
    ensure_init();
    FILEu *us = __atomic_load_n(&ufstreams, __ATOMIC_ACQUIRE);
    if (!us) {
        us = (FILEu *)tt_heap_alloc((size_t)MAX_STREAMS * sizeof(FILEu), true);
        if (!us) return;
        __atomic_store_n(&ufstreams, us, __ATOMIC_RELEASE);
    }
    for (int k = 0; k < 3; k++) {
        us[k]._file = block0[k].handle == NO_CONSOLE_H ? NO_CONSOLE_FD : k;
        us[k]._flag = (k == 0 ? UIOREAD : UIOWRT) | UIOALLOC;
        us[k]._ptr = us[k]._base = nullptr;
        us[k]._cnt = us[k]._bufsiz = 0;
        us[k]._tmpfname = nullptr;
        InitializeCriticalSection_p()(&us[k].crit);
    }
    ustream_idx = 3;
    __atomic_store_n(&ufstreams_ready, 1, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] CDECL void ensure_ucrt_iob_slow(void)
{
    FilesLock fl;
    ensure_ucrt_iob_locked();
}
inline void ensure_ucrt_iob(void)
{
    if (__builtin_expect(!__atomic_load_n(&ufstreams_ready, __ATOMIC_ACQUIRE), 0))
        ensure_ucrt_iob_slow();
}
inline void *std_fp(int idx)
{
    ensure_init();
    if (__atomic_load_n(&ufstreams_ready, __ATOMIC_ACQUIRE)) return &ufstreams[idx];
    FILEm *arr = iob_arr();
    return arr ? &arr[idx] : nullptr;
}
/* a free stream, now taken and locked (Locked); the files lock is held */
void *alloc_fp(bool ucrt = false)
{
    ensure_init();
    if (ucrt) {
        ensure_ucrt_iob_locked();
        FILEu *us = __atomic_load_n(&ufstreams, __ATOMIC_ACQUIRE);
        if (!us) return nullptr;
        for (int k = 3; k < max_streams; k++) {
            if (!us[k]._flag) {
                if (k >= ustream_idx) {
                    for (int t = ustream_idx; t <= k; t++) InitializeCriticalSection_p()(&us[t].crit);
                    ustream_idx = k + 1;
                }
                if (!TryEnterCriticalSection_p()(&us[k].crit)) continue;
                us[k]._flag = UIONBF;
                return &us[k];
            }
        }
        return nullptr;
    }
    for (int k = __atomic_load_n(&ufstreams_ready, __ATOMIC_ACQUIRE) ? 3 : 0; k < max_streams; k++) {
        FILEm *f = get_file(k);
        if (!f) return nullptr;
        if (!f->_flag) {
            /* A free stream whose lock another thread still holds: that thread is in fclose after the stream was
             * freed and before it unlocks it, maybe suspended right there. Handed out, the new owner's first
             * locked call waited for that lock, for good if the holder stayed suspended (bug: fopen and fclose
             * in a thread that had suspended another one inside fclose hung; process.c fopensusp). */
            if (k >= stream_idx) {
                for (int t = stream_idx > IOB_ENTRIES ? stream_idx : IOB_ENTRIES; t <= k; t++)
                    InitializeCriticalSection_p()(&fstreams[t - IOB_ENTRIES].crit);
                stream_idx = k + 1;
            }
            pid_t owner;
            if (!(k < IOB_ENTRIES ? tt_crt_trylock(STREAM_LOCKS + k, &owner) : TryEnterCriticalSection_p()(&fstreams[k - IOB_ENTRIES].crit))) continue;
            f->_flag = IONBF;
            return f;
        }
    }
    return nullptr;
}
int init_fp(void *fp, int fd, int flags)
{
    if (!(get_ioinfo_nolock(fd)->wxflag & WX_OPEN)) { *tt_crt_doserrno() = 0; return fail(EBADF_); }
    FView f(fp);
    f.ptr() = f.base() = nullptr;
    f.cnt() = 0;
    f.file() = fd;
    f.flag() = f.mflags_to_native(flags);
    f.tmpfname() = nullptr;
    return 0;
}
__attribute__((always_inline)) inline ioinfo *fdinfo(const FView &f) { return get_ioinfo_nolock(f.file()); }
bool is_text(const FView &f) { return fdinfo(f)->wxflag & WX_TEXT; }

CDECL int flush_buffer(const FView &f, bool host = false)   /* (CDECL: no xmm6-15 spill in the callers) */
{
    int ret = 0;
    if ((f.flag() & (f.fl_read() | f.fl_wrt())) == f.fl_wrt() && (f.flag() & (f.fl_mybuf() | f.fl_userbuf()))) {
        int n = (int)(f.ptr() - f.base());
        const char *p = f.base();
        while (n > 0) {
            int w = tt__write_i(f.file(), p, (unsigned)n, host);
            if (w <= 0) { f.flag() |= f.fl_err(); ret = EOF_; break; }
            p += w; n -= w;
        }
        if (!ret && (f.flag() & f.fl_rw())) f.flag() &= ~f.fl_wrt();
    }
    f.ptr() = f.base();
    f.cnt() = 0;
    clear_u8_raw(f.file());
    return ret;
}
/* _charbuf of a stream whose buffer is the runtime's own (else the character of an unbuffered one lies there): what the buffer
 * holds. BUF_BYTES: the bytes of the file before the descriptor's place; BUF_NEW: it was never filled; BUF_SEEK: emptied by an
 * fseek; BUF_OTHER: text, or bytes of an earlier place. With BUF_SMALL: out of SMALL_BUFSIZ bytes, which ftell of a text needs */
enum { BUF_BYTES, BUF_NEW, BUF_SEEK, BUF_OTHER, BUF_SMALL = 4 };
[[gnu::always_inline]] inline bool own_buffer(const FView &f) { return (f.flag() & (f.fl_mybuf() | f.fl_setvbuf())) == f.fl_mybuf(); }
/* Reads the next bytes into the buffer, for a call that wants so many. After an fseek in a stream for reading 512 bytes, once
 * (Win11 26100, sweep357 c.*, e.*); not for a call that wants as much or more (not recorded, and it would be two reads) */
[[gnu::always_inline]] inline int fill(const FView &f, size_t want)
{
    const bool own = own_buffer(f), small = own && f.charbuf() == BUF_SEEK && want < SMALL_BUFSIZ;
    int r = tt__read(f.file(), f.base(), small ? (unsigned)SMALL_BUFSIZ : (unsigned)f.bufsiz());
    if (own) f.charbuf() = r <= 0 ? BUF_OTHER | (f.charbuf() & BUF_SMALL) : (get_fd_at(f.file()) >= 0 ? BUF_BYTES : BUF_OTHER) | (small ? BUF_SMALL : 0);
    return r;
}
/* what the buffer holds is no longer what lies before the descriptor's place */
__attribute__((always_inline)) inline void buffer_passed(const FView &f) { if (own_buffer(f) && f.charbuf() != BUF_NEW) f.charbuf() = BUF_OTHER | (f.charbuf() & BUF_SMALL); }
/* a buffer for the stream; stdout on a terminal stays unbuffered, as stderr does on a terminal
 * (msvcrt.dll) or always (the UCRT) */
[[gnu::noinline]] CDECL bool alloc_buffer(const FView &f)
{
    if ((f.file() == 1 || f.file() == 2) && tt__isatty(f.file())) return false;
    if (f.file() == 2 && (f.u || __atomic_load_n(&ufstreams_ready, __ATOMIC_ACQUIRE))) return false;
    f.base() = (char *)tt_heap_alloc(INTERNAL_BUFSIZ, true);
    if (f.base()) { f.bufsiz() = INTERNAL_BUFSIZ; f.flag() |= f.fl_mybuf(); f.charbuf() = BUF_NEW; }
    else { f.base() = (char *)&f.charbuf(); f.bufsiz() = 2; f.flag() |= f.fl_nbf(); }
    f.ptr() = f.base();
    f.cnt() = 0;
    clear_u8_raw(f.file());
    return true;
}
/* printf and friends on an unbuffered terminal stdout/stderr write once, through a temporary stack buffer
 * (per-call so streams sharing fd 1/2 cannot race, and unwind-guarded so a fault detaches it) */
struct StdBufHold {
    void *fp;
    bool active;
    char buf[STD_BUFSIZ];
    explicit StdBufHold(void *p) : fp(p), active(false)
    {
        FView f(p);
        if ((f.file() == 1 || f.file() == 2) && !(f.flag() & (f.fl_nbf() | f.fl_mybuf() | f.fl_userbuf())) && tt__isatty(f.file())) {
            f.ptr() = f.base() = buf;
            f.bufsiz() = f.cnt() = STD_BUFSIZ;
            f.flag() |= f.fl_userbuf();
            active = true;
        }
    }
    static void detach(void *p)
    {
        FView f(p);
        f.ptr() = f.base() = nullptr;
        f.bufsiz() = f.cnt() = 0;
        f.flag() &= ~f.fl_userbuf();
    }
    ~StdBufHold()
    {
        if (!active) return;
        FView f(fp);
        flush_buffer(f, true);
        detach(fp);
    }
};
struct StdBufGuard : StdBufHold {
    tt_unwind_entry unwind;
    __attribute__((always_inline)) explicit StdBufGuard(void *p)
        : StdBufHold(p), unwind(active ? p : nullptr, [](void *s) { if (s && !tt_unwind_ending) detach(s); }) {}
};
bool buffered(const FView &f) { return f.flag() & (f.fl_nbf() | f.fl_mybuf() | f.fl_userbuf()); }
}

static CDECL TT_NOSP int tt__flsbuf(int c, void *fp);
static CDECL TT_NOSP int tt__filbuf(void *fp)
{
    if (!fp) return fail_pmt(EINVAL_);
    ensure_init();
    FView f(fp);
    if (f.flag() & f.fl_strg()) return EOF_;
    if (!buffered(f)) alloc_buffer(f);
    if (!(f.flag() & f.fl_read())) {
        if ((f.flag() & f.fl_wrt()) && (f.flag() & f.fl_rw()) && flush_buffer(f)) return EOF_;   /* (bug: read over what was written) */
        if (f.flag() & f.fl_rw()) f.flag() |= f.fl_read();
        else { f.flag() |= f.fl_err(); return EOF_; }        /* (Win11 26100, sweep315 close.*.a_read_error_before) */
    }
    if (!buffered(f)) {
        unsigned char c;
        int r = tt__read_i(f.file(), &c, 1, true);
        if (r != 1) { f.flag() |= r == 0 ? f.fl_eof() : f.fl_err(); return EOF_; }
        return c;
    }
    f.cnt() = (f.flag() & f.fl_nbf()) && get_textmode(fdinfo(f)) == TM_ANSI ? tt__read(f.file(), f.base(), 1) : fill(f, 1);
    if (f.cnt() <= 0) { f.flag() |= f.cnt() == 0 ? f.fl_eof() : f.fl_err(); f.cnt() = 0; return EOF_; }
    f.cnt()--;
    f.ptr() = f.base() + 1;
    return *(unsigned char *)f.base();
}
static CDECL TT_NOSP int tt__flsbuf(int c, void *fp)
{
    if (!fp) return fail_pmt(EINVAL_);
    ensure_init();
    FView f(fp);
    if (!buffered(f)) alloc_buffer(f);
    if (!(f.flag() & f.fl_wrt())) {
        if (!(f.flag() & f.fl_rw())) { f.flag() |= f.fl_err(); return fail(EBADF_); }
        f.flag() |= f.fl_wrt();
    }
    if (f.flag() & f.fl_read()) {
        if (!(f.flag() & f.fl_eof())) { f.flag() |= f.fl_err(); return EOF_; }
        f.cnt() = 0;
        f.ptr() = f.base();
        f.flag() &= ~(f.fl_read() | f.fl_eof());
    }
    if (f.flag() & (f.fl_mybuf() | f.fl_userbuf())) {
        if (f.cnt() <= 0) {
            /* append: _write seeks to the end before writing a full buffer; an empty one needs the seek
             * here, so that ftell counts from the end */
            if (!f.cnt() && f.ptr() == f.base() && (fdinfo(f)->wxflag & WX_APPEND)) tt__lseeki64(f.file(), 0, 2);
            int r = flush_buffer(f);
            if (r) return r;
            f.flag() |= f.fl_wrt();
            f.cnt() = f.bufsiz();
        }
        *f.ptr()++ = (char)c;
        f.cnt()--;
        return c & 0xff;
    }
    unsigned char cc = (unsigned char)c;
    f.cnt() = 0;
    if (tt__write_i(f.file(), &cc, 1, true) == 1) return c & 0xff;
    f.flag() |= f.fl_err();
    return EOF_;
}

/* ---- character and block I/O (the _nolock forms do the work) */
static CDECL __attribute__((noinline, cold)) int fgetc_refill_slow(void *fp) { return tt__filbuf(fp); }
static CDECL __attribute__((noinline, cold)) int fputc_flush_slow(int c, void *fp) { return tt__flsbuf(c, fp); }
static CDECL __attribute__((noinline, cold)) int fgetc_locked_slow(void *fp)
{
    tt_unwind_entry unwind(fp, [](void *s) { if (!tt_unwind_ending) tt__unlock_file(s); });
    return tt__filbuf(fp);
}
static CDECL __attribute__((noinline, cold)) int fputc_locked_slow(int c, void *fp)
{
    tt_unwind_entry unwind(fp, [](void *s) { if (!tt_unwind_ending) tt__unlock_file(s); });
    return tt__flsbuf(c, fp);
}
static CDECL TT_NOSP int tt__fgetc_nolock(void *fp)
{
    if (__builtin_expect(!fp, 0)) return fail_pmt(EINVAL_);
    FView f(fp);
    if (__builtin_expect(f.cnt() > 0, 1)) { f.cnt()--; return *(unsigned char *)f.ptr()++; }
    return fgetc_refill_slow(fp);
}
static CDECL TT_NOSP int tt__fputc_nolock(int c, void *fp)
{
    if (__builtin_expect(!fp, 0)) return fail_pmt(EINVAL_);
    FView f(fp);
    if (__builtin_expect(f.cnt() > 0, 1)) { *f.ptr()++ = (char)c; f.cnt()--; return c & 0xff; }
    return fputc_flush_slow(c, fp);
}
static inline __attribute__((always_inline)) void io_copy_bytes(void *dst, const void *src, size_t n)
{
    char *d = (char *)dst;
    const char *s = (const char *)src;
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) :: "memory");
}
static inline __attribute__((always_inline)) size_t io_strnlen_fast(const char *s, size_t max_n)
{
    size_t n = 0;
    while (n < max_n) {
        char c = s[n];
        __asm__ volatile("" : "+r"(c));
        if (!c) break;
        n++;
    }
    return n;
}
static inline __attribute__((always_inline)) size_t io_wcsnlen_fast(const WCHAR *s, size_t max_n)
{
    size_t n = 0;
    while (n < max_n) {
        WCHAR c = s[n];
        __asm__ volatile("" : "+r"(c));
        if (!c) break;
        n++;
    }
    return n;
}
static CDECL __attribute__((noinline, cold)) size_t fwrite_nolock_slow(const void *p, size_t size, size_t n, void *fp, bool host)
{
    FView f(fp);
    size_t left = size * n, done = 0;
    int bufsize = 1;
    if (buffered(f) || alloc_buffer(f)) bufsize = f.bufsiz();
    if (bufsize <= 0) bufsize = 1;
    const char *s = (const char *)p;
    while (left) {
        if (f.cnt() < 0) { f.flag() |= f.fl_err(); break; }
        if (f.cnt()) {
            if (f.u && (f.flag() & UIOREAD)) break;   /* they would never reach the file (Win11 26100, sweep357 f.*); msvcrt.dll says yes */
            size_t k = (size_t)f.cnt() > left ? left : (size_t)f.cnt();
            memcpy(f.ptr(), s, k);
            f.cnt() -= (int)k; f.ptr() += k;
            done += k; left -= k; s += k;
        } else if (left >= (size_t)bufsize) {
            if (!(f.flag() & f.fl_wrt()) && !(f.flag() & f.fl_rw())) { f.flag() |= f.fl_err(); errno = EBADF_; break; }
            if (f.flag() & f.fl_read()) {
                if (!(f.flag() & f.fl_eof())) { f.flag() |= f.fl_err(); break; }
                f.cnt() = 0;
                f.ptr() = f.base();
                f.flag() &= ~(f.fl_read() | f.fl_eof());
            }
            size_t k = left / (size_t)bufsize * (size_t)bufsize;
            if (k > 0x7FFFFFFF / (size_t)bufsize * (size_t)bufsize) k = 0x7FFFFFFF / (size_t)bufsize * (size_t)bufsize;
            if (flush_buffer(f) == EOF_) break;
            f.flag() |= f.fl_wrt();
            size_t want = k;
            while (want) {
                int w = tt__write_i(f.file(), s, (unsigned)want, host);
                if (w <= 0) { f.flag() |= f.fl_err(); return done / size; }
                done += (size_t)w; left -= (size_t)w; s += w; want -= (size_t)w;
            }
        } else {
            if (tt__flsbuf((unsigned char)*s, fp) == EOF_) break;
            done++; left--; s++;
        }
    }
    return done / size;
}
static CDECL TT_NOSP size_t fwrite_nolock_i(const void *p, size_t size, size_t n, void *fp, bool host)
{
    if (__builtin_expect(!size || !n, 0)) return 0;
    if (__builtin_expect(!fp || !p, 0)) { fail_pmt(EINVAL_); return 0; }
    if (__builtin_expect(n > SIZE_MAX / size, 0)) { fail_pmt(EINVAL_); return 0; }
    FView f(fp);
    size_t left = size * n;
    int avail = f.cnt();
    if (__builtin_expect(avail > 0 && left <= (size_t)avail && buffered(f) && !(f.u && (f.flag() & UIOREAD)), 1)) {
        io_copy_bytes(f.ptr(), p, left);
        f.cnt() = avail - (int)left;
        f.ptr() += left;
        return n;
    }
    return fwrite_nolock_slow(p, size, n, fp, host);
}
static CDECL TT_NOSP size_t tt__fwrite_nolock(const void *p, size_t size, size_t n, void *fp) { return fwrite_nolock_i(p, size, n, fp, false); }
static CDECL __attribute__((noinline, cold)) size_t fread_nolock_slow(void *p, size_t size, size_t n, void *fp)
{
    FView f(fp);
    size_t left = size * n, got = 0;
    char *d = (char *)p;
    if (f.cnt() > 0) {
        size_t k = left > (size_t)f.cnt() ? (size_t)f.cnt() : left;
        memcpy(d, f.ptr(), k);
        f.cnt() -= (int)k; f.ptr() += k;
        got += k; left -= k; d += k;
        if (!left) return n;
    }
    if (!(f.flag() & f.fl_read())) {
        if ((f.flag() & f.fl_wrt()) && (f.flag() & f.fl_rw()) && flush_buffer(f)) return got / size;   /* as in _filbuf */
        if (f.flag() & f.fl_rw()) f.flag() |= f.fl_read();
        else { f.flag() |= f.fl_err(); return got / size; }   /* (Win11 26100, sweep341 none.*) */
    }
    if (!buffered(f)) alloc_buffer(f);
    while (left) {
        int r;
        int bs = f.bufsiz() ? f.bufsiz() : INTERNAL_BUFSIZ;
        if (!f.cnt() && left < (size_t)f.bufsiz() && (f.flag() & (f.fl_mybuf() | f.fl_userbuf()))) {
            r = fill(f, left);
            f.ptr() = f.base();
            if (r > 0) { f.cnt() = r; if ((size_t)r > left) r = (int)left; memcpy(d, f.ptr(), (size_t)r); f.cnt() -= r; f.ptr() += r; }
        } else {
            buffer_passed(f);
            r = tt__read(f.file(), d, left > INT_MAX ? INT_MAX : left < (size_t)bs ? (unsigned)left : (unsigned)(left - left % (size_t)bs));
        }
        /* what came before an error counts, and a stream that met its end reads on (Win11 26100, sweep344 grow.*.fread) */
        if (r < 1) { f.flag() |= r ? f.fl_err() : f.fl_eof(); break; }
        got += (size_t)r; left -= (size_t)r; d += r;
    }
    return got / size;
}
static CDECL TT_NOSP size_t tt__fread_nolock(void *p, size_t size, size_t n, void *fp)
{
    if (__builtin_expect(!size || !n, 0)) return 0;
    if (__builtin_expect(!fp || !p, 0)) { fail_pmt(EINVAL_); return 0; }
    if (__builtin_expect(n > SIZE_MAX / size, 0)) { fail_pmt(EINVAL_); return 0; }
    FView f(fp);
    size_t left = size * n;
    int avail = f.cnt();
    if (__builtin_expect(avail > 0 && left <= (size_t)avail, 1)) {
        io_copy_bytes(p, f.ptr(), left);
        f.cnt() = avail - (int)left;
        f.ptr() += left;
        return n;
    }
    return fread_nolock_slow(p, size, n, fp);
}
static CDECL bool is_ccs(void *f);
/* REFUSE: -2 for a wide stream that has no buffer yet (sweep396 wide.*.ungetc) */
template <bool REFUSE> static CDECL TT_NOSP int ungetc_to(int c, void *fp)
{
    if (!fp) return fail_pmt(EINVAL_);
    FView f(fp);
    if (c == EOF_ || !((f.flag() & f.fl_read()) || (!f.u && (f.flag() & f.fl_rw()) && !(f.flag() & f.fl_wrt())))) return EOF_;
    if (REFUSE && !buffered(f) && is_ccs(fp)) return -2;
    if (!(f.flag() & f.fl_strg()) && !buffered(f) && !alloc_buffer(f)) {
        /* Unbuffered fd 1/2 streams (UCRT stderr or TTY) still need the inline pushback slot. */
        f.base() = f.ptr() = (char *)&f.charbuf();
        f.bufsiz() = 2;
        f.cnt() = 0;
        f.flag() |= f.fl_nbf();
    }
    if (!f.base()) return EOF_;
    if (!f.cnt() && f.ptr() == f.base()) f.ptr()++;
    if (f.ptr() > f.base()) {
        f.ptr()--;
        if (f.flag() & f.fl_strg()) { if (*f.ptr() != (char)c) { f.ptr()++; return EOF_; } }
        else *f.ptr() = (char)c;
        if (!f.cnt()) buffer_passed(f);   /* the only character in the buffer: gone at the next fseek, as before (not recorded) */
        f.cnt()++;
        f.flag() &= ~(f.fl_err() | f.fl_eof());
        f.flag() |= f.fl_read();
        return c & 0xff;
    }
    return EOF_;
}
static CDECL TT_NOSP int tt__ungetc_nolock(int c, void *fp) { return ungetc_to<false>(c, fp); }
namespace {
/* the stream's descriptor converts wide characters itself (binary or a Unicode text mode) */
__attribute__((always_inline)) inline bool wide_raw(const FView &f) { ioinfo *i = fdinfo(f); return get_textmode(i) != TM_ANSI || !(i->wxflag & WX_TEXT); }
[[gnu::noinline]] CDECL unsigned short fgetwc_mb_slow(void *fp, bool ucrt)
{
    int c = tt__fgetc_nolock(fp);
    if (c == EOF_) return WEOF_;
    if (unsigned cp = crt_ctype_cp(nullptr, ucrt); cp != 65001) {   /* the locale's encoding (bug: always UTF-8) */
        char mb[2] = { (char)c, 0 }; WCHAR w;
        int l = crt_mb_char(cp, mb, 1, &w);
        if (l == -2) {                                     /* a lead byte: its trail byte */
            int d = tt__fgetc_nolock(fp);
            if (d == EOF_) return WEOF_;
            mb[1] = (char)d;
            l = crt_mb_char(cp, mb, 2, &w);
            if (l < 0 && cp && tt_mb_to_utf16(cp, mb, 2, &w, 1) == 1) return w;
        }
        if (l < 0) { errno = 42 /* EILSEQ */; return WEOF_; }
        return l ? w : 0;
    }
    if (c < 0x80) return (unsigned short)c;
    if (c < 0xc2 || c > 0xf4) { errno = 42 /* EILSEQ */; return WEOF_; }
    int len = utf8_len((unsigned char)c);
    char mb[4] = { (char)c };
    for (int k = 1; k < len; k++) {
        int d = tt__fgetc_nolock(fp);
        if (d == EOF_) return WEOF_;
        if ((d & 0xc0) != 0x80) { tt__ungetc_nolock(d, fp); errno = 42 /* EILSEQ */; return WEOF_; }
        mb[k] = (char)d;
    }
    uint32_t cp = (unsigned char)mb[0] & (0x7f >> len);
    for (int k = 1; k < len; k++) cp = (cp << 6) | ((unsigned char)mb[k] & 0x3f);
    if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp < 0xE000)) {
        errno = 42 /* EILSEQ */;
        return WEOF_;
    }
    return cp >= 0x10000 ? (unsigned short)(0xD800 + ((cp - 0x10000) >> 10)) : (unsigned short)cp;   /* outside BMP: high surrogate (wint_t has 16 bits) */
}
}
/* fgetwc: two bytes in binary and Unicode modes, a multibyte character (UTF-8: the ANSI code page) in text mode */
static CDECL TT_NOSP unsigned short tt__fgetwc_nolock(void *fp)
{
    if (!fp) { fail_pmt(EINVAL_); return WEOF_; }
    FView f(fp);
    if (wide_raw(f)) {
        unsigned char b[2];
        for (int k = 0; k < 2; k++) { int c = tt__fgetc_nolock(fp); if (c == EOF_) return WEOF_; b[k] = (unsigned char)c; }
        return (unsigned short)(b[0] | b[1] << 8);
    }
    return fgetwc_mb_slow(fp, f.u);
}
static CDECL int tt__fflush_nolock(void *fp);
namespace {
[[gnu::noinline]] CDECL unsigned short fputwc_mb_slow(unsigned short wc, void *fp)
{
    FView f(fp);
    char mb[4];
    WCHAR w = wc;
    ioinfo *i = fdinfo(f);
    if (is_console(i)) {   /* a console: the character itself, as WriteConsoleW (the UCRT writes wide text to it so) */
        if (tt__fflush_nolock(fp)) return WEOF_;
        return write_console_w_staged(i->handle, &w, 1) ? wc : WEOF_;
    }
    unsigned cp = crt_ctype_cp(nullptr, f.u);
    int n;
    if (cp != 65001) n = crt_wc_char(cp, w, mb);   /* the locale's encoding (bug: always UTF-8) */
    else { if (w >= 0xD800 && w < 0xE000) { errno = 42; return WEOF_; } n = tt_utf16_to_utf8(&w, 1, mb, 4); }
    if (n <= 0) { errno = 42; return WEOF_; }
    if (fwrite_nolock_i(mb, (size_t)n, 1, fp, true) != 1) return WEOF_;
    return wc;
}
[[gnu::noinline]] CDECL unsigned short ungetwc_mb_slow(unsigned short wc, void *fp, bool ucrt)
{
    unsigned char b[4];
    WCHAR w = wc;
    unsigned cp = crt_ctype_cp(nullptr, ucrt);
    if (cp == 65001 && w >= 0xD800 && w < 0xE000) { errno = 42 /* EILSEQ */; return WEOF_; }
    int n = cp != 65001 ? crt_wc_char(cp, w, (char *)b) : tt_utf16_to_utf8(&w, 1, (char *)b, 4);
    if (n <= 0) return WEOF_;
    for (int k = n - 1; k >= 0; k--) if (tt__ungetc_nolock(b[k], fp) != b[k]) return WEOF_;
    return wc;
}
}
static CDECL TT_NOSP unsigned short tt__fputwc_nolock(unsigned short wc, void *fp)
{
    if (!fp) { fail_pmt(EINVAL_); return WEOF_; }
    FView f(fp);
    if (!wide_raw(f)) return fputwc_mb_slow(wc, fp);
    return fwrite_nolock_i(&wc, 2, 1, fp, true) == 1 ? wc : WEOF_;
}
static CDECL TT_NOSP unsigned short tt__ungetwc_nolock(unsigned short wc, void *fp)
{
    if (!fp) { fail_pmt(EINVAL_); return WEOF_; }
    if (wc == WEOF_) return WEOF_;
    FView f(fp);
    if (!wide_raw(f)) return ungetwc_mb_slow(wc, fp, f.u);
    unsigned char b[2] = { (unsigned char)wc, (unsigned char)(wc >> 8) };
    for (int k = 1; k >= 0; k--) if (tt__ungetc_nolock(b[k], fp) != b[k]) return WEOF_;
    return wc;
}

static CDECL TT_NOSP int tt_fgetc(void *fp)
{
    if (__builtin_expect(!fp, 0)) return fail_pmt(EINVAL_);
    FHold l(fp);
    FView f(fp);
    if (__builtin_expect(f.cnt() > 0, 1)) { f.cnt()--; return *(unsigned char *)f.ptr()++; }
    return fgetc_locked_slow(fp);
}
static CDECL TT_NOSP int tt_fputc(int c, void *fp)
{
    if (__builtin_expect(!fp, 0)) return fail_pmt(EINVAL_);
    FHold l(fp);
    FView f(fp);
    if (__builtin_expect(f.cnt() > 0, 1)) { *f.ptr()++ = (char)c; f.cnt()--; return c & 0xff; }
    return fputc_locked_slow(c, fp);
}
static CDECL unsigned short tt_fgetwc(void *f) { if (!f) { fail_pmt(EINVAL_); return WEOF_; } FLock l(f); return tt__fgetwc_nolock(f); }
static CDECL unsigned short tt_fputwc(unsigned short c, void *f) { if (!f) { fail_pmt(EINVAL_); return WEOF_; } FLock l(f); return tt__fputwc_nolock(c, f); }
static CDECL unsigned short tt_ungetwc(unsigned short c, void *f) { if (!f) { fail_pmt(EINVAL_); return WEOF_; } FLock l(f); return tt__ungetwc_nolock(c, f); }
static CDECL TT_NOSP int tt_getchar(void) { return tt_fgetc(std_fp(0)); }
static CDECL TT_NOSP int tt_putchar(int c) { return tt_fputc(c, std_fp(1)); }
static CDECL TT_NOSP int tt__getchar_nolock(void) { return tt__fgetc_nolock(std_fp(0)); }
static CDECL TT_NOSP int tt__putchar_nolock(int c) { return tt__fputc_nolock(c, std_fp(1)); }
static CDECL unsigned short tt_getwchar(void) { return tt_fgetwc(std_fp(0)); }
static CDECL unsigned short tt_putwchar(unsigned short c) { return tt_fputwc(c, std_fp(1)); }
static CDECL unsigned short tt__getwchar_nolock(void) { return tt__fgetwc_nolock(std_fp(0)); }
static CDECL unsigned short tt__putwchar_nolock(unsigned short c) { return tt__fputwc_nolock(c, std_fp(1)); }

/* fread_s: the destination size is checked before anything lands past it */
namespace {
[[gnu::noinline, gnu::cold]] CDECL size_t fread_s_fail(void *buf, size_t bufsize, int e)
{
    if (buf && bufsize) memset(buf, 0, bufsize);
    fail_pmt(e);
    return 0;
}
}
static CDECL TT_NOSP size_t tt__fread_nolock_s(void *buf, size_t bufsize, size_t elsize, size_t count, void *fp)
{
    if (__builtin_expect(!fp, 0)) return fread_s_fail(buf, bufsize, EINVAL_);
    if (__builtin_expect(!elsize || !count, 0)) return 0;
    if (__builtin_expect(!buf, 0)) { fail_pmt(EINVAL_); return 0; }
    if (__builtin_expect(SIZE_MAX / count < elsize, 0)) { fail_pmt(EINVAL_); return 0; }
    FView f(fp);
    size_t left = elsize * count;
    if (__builtin_expect(left <= bufsize && !(f.flag() & f.fl_strg()), 1))
        return tt__fread_nolock(buf, elsize, count, fp);
    size_t pos = 0;
    if (f.cnt() > 0) {
        size_t k = left < (size_t)f.cnt() ? left : (size_t)f.cnt();
        if (k > bufsize) return fread_s_fail(buf, bufsize, ERANGE_);
        tt__fread_nolock(buf, 1, k, fp);
        pos = k; left -= k;
        if (!left) return count;
    }
    if (f.flag() & f.fl_strg()) return pos / elsize;
    size_t room = bufsize - pos;
    if (room) {
        size_t got = tt__fread_nolock((char *)buf + pos, 1, room, fp);
        pos += got;
        if (got < room) return pos / elsize;
    }
    if (f.cnt() > 0 || tt__filbuf(fp) != EOF_) return fread_s_fail(buf, bufsize, ERANGE_);
    return pos / elsize;
}
static CDECL TT_NOSP size_t tt_fread_s(void *buf, size_t bufsize, size_t elsize, size_t count, void *f)
{
    if (!f) return fread_s_fail(buf, bufsize, EINVAL_);
    if (!elsize || !count) return 0;
    FLock l(f);
    return tt__fread_nolock_s(buf, bufsize, elsize, count, f);
}

/* ---- strings */
static CDECL WCHAR *tt_fgetws(WCHAR *s, int size, void *f)
{
    if (!f || !s || size <= 0) { fail_pmt(EINVAL_); return nullptr; }
    FLock l(f);
    WCHAR *start = s;
    unsigned short c = WEOF_;
    while (size > 1 && (c = tt__fgetwc_nolock(f)) != WEOF_ && c != '\n') { *s++ = c; size--; }
    if (c == WEOF_ && s == start) return nullptr;
    if (c != WEOF_ && size > 1) *s++ = c;
    *s = 0;
    return start;
}
static CDECL __attribute__((noinline, cold)) int fputws_slow(const WCHAR *s, void *fp)
{
    FView f(fp);
    size_t n = tt_wcslen(s);
    if (!is_text(f)) return tt__fwrite_nolock(s, 2, n, fp) == n ? 0 : EOF_;
    StdBufGuard tmp(fp);
    bool ok = true;
    for (size_t k = 0; k < n && ok; k++) ok = tt__fputwc_nolock(s[k], fp) != WEOF_;
    return ok ? 0 : (int)WEOF_;
}
static CDECL TT_NOSP int tt_fputws(const WCHAR *s, void *fp)
{
    if (__builtin_expect(!s || !fp, 0)) return fail_pmt(EINVAL_);
    FLock l(fp);
    FView f(fp);
    int avail = f.cnt();
    if (__builtin_expect(avail > 0 && buffered(f) && !(f.u && (f.flag() & UIOREAD)) && wide_raw(f), 1)) {
        size_t max_w = (size_t)avail >> 1;
        size_t n = io_wcsnlen_fast(s, max_w + 1);
        if (__builtin_expect(n <= max_w, 1)) {
            if (n) {
                size_t bytes = n * 2;
                io_copy_bytes(f.ptr(), s, bytes);
                f.cnt() = avail - (int)bytes;
                f.ptr() += bytes;
            }
            return 0;
        }
    }
    return fputws_slow(s, fp);
}
static CDECL __attribute__((noinline, cold)) int puts_slow(const char *s, void *fp)
{
    size_t n = strlen(s);
    StdBufGuard tmp(fp);
    return tt__fwrite_nolock(s, 1, n, fp) == n && fwrite_nolock_i("\n", 1, 1, fp, true) == 1 ? 0 : EOF_;
}
static CDECL TT_NOSP int tt_puts(const char *s)
{
    if (__builtin_expect(!s, 0)) return fail_pmt(EINVAL_);
    void *fp = std_fp(1);
    FLock l(fp);
    FView f(fp);
    int avail = f.cnt();
    if (__builtin_expect(avail > 0 && buffered(f) && !(f.u && (f.flag() & UIOREAD)), 1)) {
        size_t n = io_strnlen_fast(s, (size_t)avail);
        if (__builtin_expect(n < (size_t)avail, 1)) {
            char *dst = f.ptr();
            if (n) io_copy_bytes(dst, s, n);
            dst[n] = '\n';
            f.cnt() = avail - (int)(n + 1);
            f.ptr() = dst + n + 1;
            return 0;
        }
    }
    return puts_slow(s, fp);
}
static CDECL int tt__putws(const WCHAR *s)
{
    if (!s) return fail_pmt(EINVAL_);
    void *fp = std_fp(1);
    FLock l(fp);
    if (tt_fputws(s, fp) || tt__fputwc_nolock('\n', fp) == WEOF_) return (int)WEOF_;
    return 0;
}
/* gets_s: a line from stdin without the newline (and without CRs); too long drains to '\n'/EOF and invokes invalid-parameter */
template <crt_dll D> static CDECL char *tt_gets_s(char *buf, size_t len)
{
    if (!buf || !len) { crt_refuse<D>(EINVAL_); return nullptr; }
    char *start = buf;
    int c;
    {
        void *fp = std_fp(0);
        FLock l(fp);
        for (c = tt__fgetc_nolock(fp); len && c != EOF_ && c != '\n'; c = tt__fgetc_nolock(fp))
            if (c != '\r') { *buf++ = (char)c; len--; }
        if (!len) while (c != EOF_ && c != '\n') c = tt__fgetc_nolock(fp);
    }
    if (!len) { *start = 0; crt_refuse<D>(ERANGE_); return nullptr; }
    if (c == EOF_ && buf == start) return nullptr;
    *buf = 0;
    return start;
}
static CDECL char *tt_gets(char *buf) { return tt_gets_s<CRT_SHARED>(buf, (size_t)-1); }
template <crt_dll D> static CDECL WCHAR *tt__getws_s(WCHAR *buf, size_t len)
{
    if (!buf || !len) { crt_refuse<D>(EINVAL_); return nullptr; }
    WCHAR *start = buf;
    unsigned short c;
    {
        void *fp = std_fp(0);
        FLock l(fp);
        for (c = tt__fgetwc_nolock(fp); len && c != WEOF_ && c != '\n'; c = tt__fgetwc_nolock(fp))
            if (c != '\r') { *buf++ = c; len--; }
        if (!len) while (c != WEOF_ && c != '\n') c = tt__fgetwc_nolock(fp);
    }
    if (!len) { *start = 0; crt_refuse<D>(ERANGE_); return nullptr; }
    if (c == WEOF_ && buf == start) return nullptr;
    *buf = 0;
    return start;
}
static CDECL WCHAR *tt__getws(WCHAR *buf) { return tt__getws_s<CRT_SHARED>(buf, (size_t)-1); }
/* _getw/_putw: an int's bytes */
static CDECL TT_NOSP int tt__getw(void *fp)
{
    if (!fp) return fail_pmt(EINVAL_);
    FView f(fp);
    FLock l(fp);
    int v; unsigned char *b = (unsigned char *)&v;
    for (size_t k = 0; k < sizeof v; k++) {
        int c = tt__fgetc_nolock(fp);
        if (c == EOF_) { f.flag() |= f.fl_eof(); return EOF_; }
        b[k] = (unsigned char)c;
    }
    return v;
}
static CDECL int tt__putw(int v, void *fp)
{
    if (!fp) return fail_pmt(EINVAL_);
    FView f(fp);
    FLock l(fp);
    if (fwrite_nolock_i(&v, sizeof v, 1, fp, true) == 1) return v;
    f.flag() |= f.fl_err();
    return EOF_;
}

/* fn(arg) with the stream's lock (msvcrt_scanf.cpp) */
extern "C" TT_CRT_WINAPI int tt_crt_with_stream(void *fp, int (TT_CRT_WINAPI *fn)(void *), void *arg) { FLock l(fp); return fn(arg); }

/* printf's output (msvcrt_printf.cpp): narrow bytes, or wide characters converted as fputwc does */
extern "C" int tt_crt_write_file(void *fp, const char *s, size_t n)
{
    if (!fp) return fail_pmt(EINVAL_);
    FView f(fp);
    FLock l(fp);
    StdBufGuard tmp(fp);
    return fwrite_nolock_i(s, 1, n, fp, true) == n ? (int)n : -1;
}
extern "C" int tt_crt_write_file_w(void *fp, const WCHAR *s, size_t n)
{
    if (!fp) return fail_pmt(EINVAL_);
    FView f(fp);
    FLock l(fp);
    if (!is_text(f)) return fwrite_nolock_i(s, 2, n, fp, true) == n ? (int)n : -1;
    if (ioinfo *i = fdinfo(f); !wide_raw(f) && is_console(i)) {   /* a console: the text in one WriteConsoleW (pairs stay together) */
        if (tt__fflush_nolock(fp)) return -1;
        return n && !write_console_w_staged(i->handle, s, n) ? -1 : (int)n;
    }
    StdBufGuard tmp(fp);
    int r = (int)n;
    for (size_t k = 0; k < n; k++) if (tt__fputwc_nolock(s[k], fp) == WEOF_) { r = -1; break; }
    return r;
}

/* ---- position */
namespace {
/* the file bytes the UTF-16 characters of a Unicode text stream's write buffer become */
[[gnu::noinline]] CDECL int64_t wide_out_bytes(const char *p, size_t n, textmode tm)
{
    int64_t r = 0;
    for (size_t k = 0; k + 1 < n; k += 2) {
        WCHAR c; memcpy(&c, p + k, 2);
        if (tm == TM_UTF16) r += c == '\n' ? 4 : 2;
        else if (c == '\n') r += 2;
        else if (c < 0x80) r += 1;
        else if (c < 0x800) r += 2;
        else if (c >= 0xD800 && c < 0xDC00 && k + 3 < n) {
            WCHAR d; memcpy(&d, p + k + 2, 2);
            if (d >= 0xDC00 && d < 0xE000) { r += 4; k += 2; } else r += 3;
        } else r += 3;
    }
    return r;
}
/* ccs=UTF-8 reading: the last read turned the file bytes before lowio into the buffer; read them again
 * and step over the UTF-8 characters (CRLF as one) the program has consumed, as the UCRT does */
[[gnu::noinline]] CDECL int64_t utf8_read_pos(const FView &f, int64_t lowio)
{
    IoLock l(f.file());
    ioinfo *i = l.i;
    if (is_badioinfo(i)) return fail(EBADF_);
    int raw = (unsigned)f.file() < MAX_FILES ? __atomic_load_n(&u8_raw[f.file()], __ATOMIC_RELAXED) : 0;
    if (raw <= 0 || raw > lowio) return lowio;
    int64_t start = lowio - raw;
    size_t consumed = (size_t)(f.ptr() - f.base()) / 2;
    if (!consumed || start >= lowio) return start;
    DWORD n = (DWORD)(lowio - start), got = 0;
    char small[2048];
    char *heap = n > sizeof small ? (char *)malloc(n) : nullptr;
    if (n > sizeof small && !heap) return fail(ENOMEM_);
    struct Free { char *p; ~Free() { free(p); } } free_heap{heap};
    char *b = heap ? heap : small;
    bool ok = KCALL(SetFilePointerEx, i->handle, start, (int64_t *)nullptr, (DWORD)0) && rf(i->handle, b, n, &got);
    KCALL(SetFilePointerEx, i->handle, lowio, (int64_t *)nullptr, (DWORD)0);
    if (!ok) { set_errno_last(); return -1; }
    size_t w = 0;
    DWORD p = 0;
    while (w < consumed && p < got && b[p] != 0x1a) {
        if (b[p] == '\r' && p + 1 < got && b[p + 1] == '\n') { p += 2; w++; continue; }
        uint32_t cp;
        int len = u8_decode(b + p, (int)(got - p), &cp);
        size_t units = cp >= 0x10000 ? 2 : 1;
        if (w + units > consumed) break;   /* half a surrogate pair consumed: the character's start */
        w += units;
        p += (DWORD)len;
    }
    return start + p;
}
[[gnu::noinline]] CDECL TT_NOSP int64_t count_nl_bytes(const char *p, size_t n, int step)
{
    int64_t nl = 0;
    if (step == 1) {
        for (size_t k = 0; k < n; k++) if (p[k] == '\n') nl++;
    } else {
        for (size_t k = 0; k + 2 <= n; k += 2) if (p[k] == '\n' && p[k + 1] == 0) nl += 2;
    }
    return nl;
}
}
static CDECL TT_NOSP int64_t tt__ftelli64_nolock(void *fp)
{
    if (!fp) return fail_pmt(EINVAL_);
    FView f(fp);
    int64_t pos = tt__telli64(f.file());
    if (pos == -1) return -1;
    if (!(f.flag() & (f.fl_mybuf() | f.fl_userbuf()))) {
        if ((f.flag() & f.fl_read()) && f.cnt() > 0) pos -= f.cnt();
        return pos;
    }
    ioinfo *fi = fdinfo(f);
    bool text = fi->wxflag & WX_TEXT;
    textmode tm = text ? get_textmode(fi) : TM_ANSI;
    /* ANSI text: every '\n' was "\r\n" in the file; UTF-16 text the same in two-byte units */
    int step = tm == TM_UTF16 ? 2 : 1;
    if (f.flag() & f.fl_wrt()) {
        if (tm != TM_ANSI) return pos + wide_out_bytes(f.base(), (size_t)(f.ptr() - f.base()), tm);
        pos += f.ptr() - f.base();
        if (text) pos += count_nl_bytes(f.base(), (size_t)(f.ptr() - f.base()), 1);
    } else if (!f.cnt()) {
    } else if (tm == TM_UTF8) {
        return utf8_read_pos(f, pos);
    } else if (!text) {
        pos -= f.cnt();
    } else {
        int64_t end = tt__lseeki64(f.file(), 0, 2);
        if (end != pos && tt__lseeki64(f.file(), pos, 0) != pos) return -1;
        if (end <= pos) {
            pos -= f.cnt();
            pos -= count_nl_bytes(f.ptr(), (size_t)f.cnt(), step);
        } else {
            pos -= own_buffer(f) && (f.charbuf() & BUF_SMALL) ? SMALL_BUFSIZ : f.bufsiz();
            pos += f.ptr() - f.base();
            if (fdinfo(f)->wxflag & WX_READNL) pos -= step;
            pos += count_nl_bytes(f.base(), (size_t)(f.ptr() - f.base()), step);
        }
    }
    return pos;
}
static CDECL TT_NOSP int64_t tt__ftelli64(void *f) { if (!f) return fail_pmt(EINVAL_); FLock l(f); return tt__ftelli64_nolock(f); }
static CDECL TT_NOSP LONG tt__ftell_nolock(void *f)
{
    int64_t p = tt__ftelli64_nolock(f);
    if (p > 0x7FFFFFFF) return fail(EINVAL_);
    return (LONG)p;
}
static CDECL TT_NOSP LONG tt_ftell(void *f) { if (!f) return fail_pmt(EINVAL_); FLock l(f); return tt__ftell_nolock(f); }
namespace {
/* ucrtbase.dll, a binary stream for reading only: a place inside the buffer keeps the buffer and the descriptor's place, also when
 * the file has changed since. Where the buffer lies is worked out from where the descriptor is now (Win11 26100, sweep357 c.*, e.*) */
[[gnu::always_inline]] inline bool seek_in_buffer(FILEu *f, int64_t off, int whence)
{
    if (whence == 2 || f->_cnt <= 0 || (f->_flag & (UIOREAD | UIOWRT | UIORW | UIOMYBUF | UIOSETVBUF)) != (UIOREAD | UIOMYBUF) || (f->_charbuf & ~BUF_SMALL) != BUF_BYTES) return false;
    int64_t first = f->_base - f->_ptr, last = f->_cnt;   /* the buffer, from here */
    if (whence == 1 ? off < first || off > last : off < 0) return false;
    if (int64_t at = get_fd_at(f->_file); whence == 0 && at > 0 && (off > at - 1 || off < at - 1 - (last - first))) return false;
    if (get_ioinfo_nolock(f->_file)->wxflag & WX_TEXT) return false;
    int64_t pos = tt__telli64(f->_file);
    if (pos < 0) return false;
    if (whence == 0) off -= pos - last;
    if (off < first || off > last || pos - last + off < 0) return false;
    f->_ptr += off; f->_cnt -= (int)off;
    f->_flag &= ~UIOEOF;
    return true;
}
[[gnu::always_inline]] inline int seek_file(const FView &f, int64_t off, int whence, bool small)
{
    if (f.flag() & f.fl_wrt()) flush_buffer(f);
    f.ptr() = f.base();
    f.cnt() = 0;
    clear_u8_raw(f.file());
    if (f.flag() & f.fl_rw()) f.flag() &= ~(f.fl_read() | f.fl_wrt());
    f.flag() &= ~f.fl_eof();
    if (own_buffer(f) && f.charbuf() != BUF_NEW) f.charbuf() = small && (f.flag() & f.fl_read()) ? BUF_SEEK : BUF_OTHER;
    return tt__lseeki64(f.file(), off, whence) == -1 ? -1 : 0;
}
}
static CDECL TT_NOSP int tt__fseeki64_nolock(void *fp, int64_t off, int whence)
{
    if (!fp || whence < 0 || whence > 2) return fail_pmt(EINVAL_);
    FView f(fp);
    if (f.u && seek_in_buffer((FILEu *)fp, off, whence)) return 0;
    if (whence == 1 && (f.flag() & f.fl_read())) {
        int64_t cur = tt__ftelli64_nolock(fp);
        if (cur < 0) return -1;
        whence = 0;
        off += cur;
    }
    return seek_file(f, off, whence, true);
}
static CDECL int tt__fseeki64(void *f, int64_t off, int whence) { if (!f) return fail_pmt(EINVAL_); FLock l(f); return tt__fseeki64_nolock(f, off, whence); }
static CDECL int tt__fseek_nolock(void *f, LONG off, int whence) { return tt__fseeki64_nolock(f, off, whence); }
static CDECL int tt_fseek(void *f, LONG off, int whence) { return tt__fseeki64(f, off, whence); }
static CDECL TT_NOSP void tt_rewind(void *fp)
{
    if (!fp) { fail_pmt(EINVAL_); return; }
    FView f(fp);
    FLock l(fp);
    seek_file(f, 0, 0, false);
    f.flag() &= ~(f.fl_err() | f.fl_eof());
}
static CDECL TT_NOSP int tt_fgetpos(void *f, int64_t *pos)
{
    if (!f || !pos) return fail_pmt(EINVAL_);
    int64_t p = tt__ftelli64(f);
    tt_guest_write(pos, &p, sizeof p);
    return p == -1 ? -1 : 0;
}
static CDECL int tt_fsetpos(void *f, const int64_t *pos) { if (!f || !pos) return fail_pmt(EINVAL_); return tt__fseeki64(f, *pos, 0); }

/* ---- state */
/* ucrtbase.dll: 1, msvcrt.dll the flag, 16 and 32 (Win11 26100, sweep341 none.*, sweep315 close.*) */
static CDECL int tt_feof(void *fp) { if (!fp) return fail_pmt(EINVAL_), 0; FView f(fp); int e = f.flag() & f.fl_eof(); return f.u ? e != 0 : e; }
static CDECL int tt_ferror(void *fp) { if (!fp) return fail_pmt(EINVAL_), 0; FView f(fp); int e = f.flag() & f.fl_err(); return f.u ? e != 0 : e; }
namespace {
/* clearerr also forgets the descriptor's end of file (FEOFLAG), as the CRT does: a program following a
 * growing file, or reading the console after Ctrl-Z, reads on */
inline void clear_err_eof(const FView &f)
{
    f.flag() &= ~(f.fl_err() | f.fl_eof());
    if (f.file() < 0) return;
    IoLock l(f.file());
    if (!is_badioinfo(l.i)) l.i->wxflag &= ~WX_ATEOF;
}
}
static CDECL TT_NOSP void tt_clearerr(void *f) { if (!f) { fail_pmt(EINVAL_); return; } FLock l(f); clear_err_eof(FView(f)); }
static CDECL TT_NOSP int tt_clearerr_s(void *f) { if (!f) { fail_pmt(EINVAL_); return EINVAL_; } FLock l(f); clear_err_eof(FView(f)); return 0; }
static CDECL int tt__fileno(void *f) { if (!f) return fail_pmt(EINVAL_); return FView(f).file(); }
static CDECL TT_NOSP int tt_setvbuf(void *fp, char *buf, int mode, size_t size)
{
    if (!fp) return fail_pmt(EINVAL_);
    if (mode != 4 && mode != 0 && mode != 0x40) return fail_pmt(EINVAL_);   /* _IONBF, _IOFBF, _IOLBF */
    if (mode != 4 && (size < 2 || size > INT_MAX)) return fail_pmt(EINVAL_);
    size &= ~(size_t)1;   /* a UTF-16 character must not be split */
    FView f(fp);
    FLock l(fp);
    flush_buffer(f);
    if (f.flag() & f.fl_rw()) f.flag() &= ~(f.fl_read() | f.fl_wrt());
    if (f.flag() & f.fl_mybuf()) tt_heap_free(f.base());
    f.flag() &= ~(f.fl_nbf() | f.fl_mybuf() | f.fl_userbuf() | f.fl_setvbuf());
    f.cnt() = 0;
    if (mode == 4) { f.flag() |= f.fl_nbf(); f.base() = f.ptr() = (char *)&f.charbuf(); f.bufsiz() = 2; }
    else if (buf) { f.base() = f.ptr() = buf; f.flag() |= f.fl_userbuf(); f.bufsiz() = (int)size; }
    else {
        f.base() = f.ptr() = (char *)tt_heap_alloc(size, false);
        if (!f.base()) { f.bufsiz() = 0; return -1; }
        f.flag() |= f.fl_mybuf() | f.fl_setvbuf();
        f.bufsiz() = (int)size;
    }
    return 0;
}
static CDECL void tt_setbuf(void *f, char *buf) { tt_setvbuf(f, buf, buf ? 0 : 4, 512); }
static CDECL int tt__get_stream_buffer_pointers(void *fp, char ***base, char ***ptr, int **count)
{
    if (!fp) { fail_pmt(EINVAL_); return EINVAL_; }
    FView f(fp);
    if (base) *base = &f.base();
    if (ptr) *ptr = &f.ptr();
    if (count) *count = &f.cnt();
    return 0;
}

/* ---- flushing */
static CDECL int tt__fflush_nolock(void *fp);
namespace {
/* fflush(NULL) asks whether one failed; _flushall counts the streams whose flush did not (as the UCRT's common_flush_all) */
[[gnu::noinline]] CDECL int flush_all(int mask, int *failed = nullptr)
{
    int n = 0, bad = 0, end, uend;
    { FilesLock fl; end = stream_idx < max_streams ? stream_idx : max_streams; uend = ustream_idx < max_streams ? ustream_idx : max_streams; }
    /* without the files lock (a stream's slot is never freed): a fault in a buffer the program gave setvbuf is the
     * program's access violation, and could not be raised with it held (bug: the process ended) */
    for (int k = 0; k < end; k++) {
        FILEm *f = get_file(k);
        if (!f || !(f->_flag & mask)) continue;
        FLock l(f);
        if (f->_flag & mask) { if (tt__fflush_nolock(f)) bad = EOF_; else n++; }
    }
    if (FILEu *us = __atomic_load_n(&ufstreams, __ATOMIC_ACQUIRE)) {
        int umask = ((mask & IOREAD) ? UIOREAD : 0) | ((mask & IOWRT) ? UIOWRT : 0);
        for (int k = 0; k < uend; k++) {
            FILEu *u = &us[k];
            if (!(u->_flag & umask)) continue;
            FLock l(u);
            if (u->_flag & umask) { if (tt__fflush_nolock(u)) bad = EOF_; else n++; }
        }
    }
    if (failed) *failed = bad;
    return n;
}
}
[[gnu::noinline, gnu::cold]] static CDECL TT_NOSP int flush_null(void) { int bad; flush_all(IOWRT, &bad); return bad; }
static CDECL TT_NOSP int tt__fflush_nolock(void *fp)
{
    if (!fp) return flush_null();
    FView f(fp);
    /* ucrtbase.dll: a stream that reads keeps what it has read ahead (Win11 26100, sweep357 d.*, h.*; bug: up to 4096 bytes were lost) */
    int r = f.u && (f.flag() & (UIOREAD | UIOWRT)) == UIOREAD ? 0 : flush_buffer(f);
    if (!r && (f.flag() & f.fl_commit())) r = tt__commit(f.file()) ? EOF_ : 0;
    return r;
}
static CDECL TT_NOSP int tt_fflush(void *f) { if (!f) return flush_null(); FLock l(f); return tt__fflush_nolock(f); }
static CDECL TT_NOSP int tt__flushall(void) { return flush_all(IOWRT | IOREAD); }
void tt_crt_flush_all(void) { if (__atomic_load_n(&io_ready, __ATOMIC_ACQUIRE)) flush_all(IOWRT); }
/* The flush when the process ends (tt_exit_process). It must not wait for a lock that is never released: a
 * thread that was suspended or terminated inside printf, fputs, fclose or _write keeps the stream's or the
 * descriptor's lock, and TerminateProcess(GetCurrentProcess()), _exit, abort and the end of ExitProcess hung
 * in flush_all (Windows flushes nothing in TerminateProcess and ends a process that meets an orphaned lock
 * while it shuts down). Every lock is tried: held by a thread that has ended, the stream is left out at once;
 * held by a running thread (a printf in progress), it is waited for, 250 ms in all, so that nothing is lost in
 * the normal case. A holder that is suspended:
 *   mode 0, exit(): waited for like a running one. Windows' exit waits for the stream lock, and a thread inside
 *     printf that a garbage collector or a sampler has stopped for a moment is resumed again. (Bug: its stream
 *     was left out at once and stdout's buffer was lost.)
 *   mode 1, TerminateProcess on itself, _exit, abort: left out at once (Windows flushes nothing there).
 *   mode 2: ExitProcess has stopped every other thread, nobody will release anything: no waiting at all. */
extern bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);
namespace {
template <class Try> bool exit_lock(uint64_t deadline, bool suspended_gone, Try try_lock)
{
    for (;;) {
        pid_t owner = 0;
        if (try_lock(&owner)) return true;
        if (tt_monotonic_100ns() >= deadline || tt_thread_tid_stopped(owner, suspended_gone)) return false;
        struct timespec nap = { 0, 100000 };
        nanosleep(&nap, NULL);
    }
}
bool exit_lock_cs(uint64_t deadline, bool suspended_gone, cs_t *cs)
{
    return exit_lock(deadline, suspended_gone, [cs](pid_t *owner) {
        if (KCALL(TryEnterCriticalSection, cs)) return true;
        *owner = tt_linux_id((uint32_t)(uintptr_t)__atomic_load_n(&cs->owner, __ATOMIC_RELAXED));
        return false;
    });
}
bool exit_init_cs(ioinfo *i, uint64_t deadline, bool suspended_gone)
{
    if (__atomic_load_n(&i->exflag, __ATOMIC_ACQUIRE) & EF_CRIT_INIT) return true;
    if (!exit_lock(deadline, suspended_gone, [](pid_t *) { return pthread_mutex_trylock(&cs_init_mutex) == 0; })) return false;
    if (!(i->exflag & EF_CRIT_INIT)) { InitializeCriticalSection_p()(&i->crit); __atomic_or_fetch(&i->exflag, EF_CRIT_INIT, __ATOMIC_RELEASE); }
    pthread_mutex_unlock(&cs_init_mutex);
    return true;
}
}
void tt_crt_flush_all_exit(int mode)
{
    if (!__atomic_load_n(&io_ready, __ATOMIC_ACQUIRE)) return;
    uint64_t deadline = tt_monotonic_100ns() + (mode == 2 ? 0 : 2500000);
    bool suspended_gone = mode != 0;
    int end, uend;
    FILEu *us;
    /* snapshot stream bounds and drop files_mutex (a no-suspend region) before flushing guest setvbuf buffers or sleeping */
    if (!exit_lock(deadline, suspended_gone, [](pid_t *) { return pthread_mutex_trylock(&files_mutex) == 0; })) return;
    end = stream_idx < max_streams ? stream_idx : max_streams;
    uend = ustream_idx < max_streams ? ustream_idx : max_streams;
    us = __atomic_load_n(&ufstreams, __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(&files_mutex);
    for (int k = 0; k < end; k++) {
        FILEm *f = get_file(k);
        if (!f || !(f->_flag & IOWRT)) continue;
        int ik = iob_index(f);
        file_crit *e = ik < 0 ? ext_of(f) : nullptr;
        if (ik >= 0 ? !exit_lock(deadline, suspended_gone, [ik](pid_t *owner) { return tt_crt_trylock(STREAM_LOCKS + ik, owner); })
                    : !e || !exit_lock_cs(deadline, suspended_gone, &e->crit)) continue;
        FLock sl(Locked{f});
        if (!(f->_flag & IOWRT)) continue;
        /* the descriptor's lock, which the write takes: kept across the flush (it is recursive) */
        ioinfo *i = get_ioinfo_nolock(f->_file);
        if (is_badioinfo(i)) { tt__fflush_nolock(f); continue; }
        if (exit_init_cs(i, deadline, suspended_gone) && exit_lock_cs(deadline, suspended_gone, &i->crit)) {
            IoLock il(i);
            tt__fflush_nolock(f);
        }
    }
    if (us) {
        for (int k = 0; k < uend; k++) {
            FILEu *u = &us[k];
            if (!(u->_flag & UIOWRT)) continue;
            if (!exit_lock_cs(deadline, suspended_gone, &u->crit)) continue;
            FLock sl(Locked{u});
            if (!(u->_flag & UIOWRT)) continue;
            ioinfo *i = get_ioinfo_nolock(u->_file);
            if (is_badioinfo(i)) { tt__fflush_nolock(u); continue; }
            if (exit_init_cs(i, deadline, suspended_gone) && exit_lock_cs(deadline, suspended_gone, &i->crit)) {
                IoLock il(i);
                tt__fflush_nolock(u);
            }
        }
    }
}

/* ---- open and close */
namespace {
/* fopen's mode string; -1 (EINVAL) when it is not one */
int parse_mode(const WCHAR *mode, int *oflags, int *sflags, bool ucrt)
{
    if (!mode) return fail_pmt(EINVAL_);
    bool plus = false;
    for (const WCHAR *m = mode; *m && *m != ','; m++) if (*m == '+') plus = true;
    while (*mode == ' ') mode++;
    switch (*mode++) {
    case 'R': case 'r': *oflags = plus ? O_RDWR_ : 0; *sflags = plus ? IORW : IOREAD; break;
    case 'W': case 'w': *oflags = O_CREAT_ | O_TRUNC_ | (plus ? O_RDWR_ : O_WRONLY_); *sflags = plus ? IORW : IOWRT; break;
    case 'A': case 'a': *oflags = O_CREAT_ | O_APPEND_ | (plus ? O_RDWR_ : O_WRONLY_); *sflags = plus ? IORW : IOWRT; break;
    default: return fail_pmt(EINVAL_);
    }
    if (int *cm = commode_cell()) *sflags |= *cm;
    while (*mode && *mode != ',') {
        switch (*mode++) {
        case 'B': case 'b': *oflags = (*oflags | O_BINARY_) & ~O_TEXT_; break;
        case 't': *oflags = (*oflags | O_TEXT_) & ~O_BINARY_; break;
        case 'x':   /* the UCRT's exclusive create ("wx"); msvcrt.dll ignores it */
            if (!ucrt) break;
            if ((*oflags & (O_CREAT_ | O_APPEND_)) != O_CREAT_) return fail_pmt(EINVAL_);
            *oflags |= O_EXCL_;
            break;
        case 'D': *oflags |= O_TEMPORARY_; break;
        case 'T': *oflags |= O_SHORT_LIVED_; break;
        case 'c': *sflags |= IOCOMMIT; break;
        case 'n': *sflags &= ~IOCOMMIT; break;
        case 'N': *oflags |= O_NOINHERIT_; break;
        case 'S': if (!(*oflags & O_RANDOM_)) *oflags |= O_SEQUENTIAL_; break;
        case 'R': if (!(*oflags & O_SEQUENTIAL_)) *oflags |= O_RANDOM_; break;
        case '+': case ' ': break;
        default: if (ucrt) return fail_pmt(EINVAL_); break;   /* the UCRT refuses a letter it does not know ("rw"); msvcrt.dll skips it */
        }
    }
    if (*mode == ',') {
        mode++;
        while (*mode == ' ') mode++;
        if (mode[0] != 'c' || mode[1] != 'c' || mode[2] != 's') return fail_pmt(EINVAL_);
        mode += 3;
        while (*mode == ' ') mode++;
        if (*mode != '=') return fail_pmt(EINVAL_);
        mode++;
        while (*mode == ' ') mode++;
        auto prefix = [&](const char *p) { size_t k = 0; for (; p[k]; k++) { WCHAR c = mode[k]; if (c >= 'A' && c <= 'Z') c += 32; if (c != (WCHAR)p[k]) return (size_t)0; } return k; };
        size_t k;
        if ((k = prefix("utf-8"))) *oflags |= O_U8TEXT_;
        else if ((k = prefix("utf-16le"))) *oflags |= O_U16TEXT_;
        else if ((k = prefix("unicode"))) *oflags |= O_WTEXT_;
        else return fail_pmt(EINVAL_);
        mode += k;
        while (*mode == ' ') mode++;
    }
    if (*mode) return fail_pmt(EINVAL_);
    return 0;
}
/* What Windows was asked to fopen (sweep369 modes.*) and answered differently: refused with the program's end or without a handler. Every
 * other mode, and these in any other function, stay parse_mode's. */
/* sweep396 open.*: what the UCRT refuses in all six functions, and msvcrt.dll in the narrow and in the wide ones */
#define UCRT_396 "W|A|R|rnn|rnc|rSS|rRR|rU|ww|rbt|rtb|rcn"
#define MS_396 "W|A|R|rU"
#define MS_396_W MS_396 "|ww"
constexpr char MODES_UCRT[] = "|+r|R|ar|ax|q|z|r+b+|r+w|r+x|r++|r,|r,ccs|r,ccs=|r,ccs=UTF-8,x|r,ccs=UTF-9|r,xcs=UTF-8|rSR|rbb|rbt|rcc|rcn|rl|rtb|rtt|rw|rwbt|rx|rz|wl|wr|" UCRT_396;
constexpr char MODES_MSVCRT[] = "|+r|R|ar|ax|q|z|r+x|r,|r,ccs|r,ccs=|r,ccs=UTF-8,x|r,ccs=UTF-9|r,xcs=UTF-8|rl|rx|rz|wl|wr|wx|" MS_396;
/* z, rz and the empty one: sweep324 p3.* badmode, badmode2 */
template <crt_dll D> constexpr const char *MODES_W = D == CRT_UCRT ? "z|rz|r++|" UCRT_396 : "z|rz|" MS_396_W;
template <crt_dll D> constexpr const char *MODES_S = D == CRT_UCRT ? "|z|" UCRT_396 : "|z|" MS_396;
template <crt_dll D> constexpr const char *MODES_WS = D == CRT_UCRT ? "|z|" UCRT_396 : "|z|" MS_396_W;
/* fgetc and fputs refuse the stream of such a fopen, and ucrtbase.dll's _setmode names its UTF-8 */
constexpr char CCS_ASKED[] = "r,ccs=UTF-8|r,ccs=utf-8|r ,ccs=UTF-8|r, ccs=UTF-8|r,ccs = UTF-8|r,ccs=UTF-8 |rt,ccs=UTF-8|w,ccs=UNICODE|w,ccs=UTF-16LE";
template <class C> bool listed(const char *list, const C *mode)
{
    for (;; list++) {
        const C *m = mode;
        while (*m && *list != '|' && *m == (C)*list) { m++; list++; }
        if (!*m && (!*list || *list == '|')) return true;
        while (*list && *list != '|') list++;
        if (!*list) return false;
    }
}
template <crt_dll D> void *wfsopen(const WCHAR *path, const WCHAR *mode, int share, bool ucrt, const char *asked = nullptr)
{
    int of, sf;
    if (!path || !mode) { refuse<D>(EINVAL_); return nullptr; }
    if (asked && listed(asked, mode)) { refuse<D>(EINVAL_); return nullptr; }
    if (!ucrt && listed("rbt", mode)) mode = (const WCHAR *)u"rb"; else if (!ucrt && listed("rtb", mode)) mode = (const WCHAR *)u"rt";   /* the first of b and t counts (sweep396 open.none.msvcrt.*) */
    if (parse_mode(mode, &of, &sf, ucrt) < 0) return nullptr;
    if (D != CRT_SHARED && !*path) { errno = EINVAL_; return nullptr; }   /* no handler (sweep324 p3.fopen empty) */
    (void)tt_wcslen(path);   /* a bad pointer faults here, not with the lock held */
    int fd;
    void *f;
    {   /* the stream first, as the UCRT: without one the file must not be emptied */
        FilesLock fl;
        f = alloc_fp(ucrt);
    }
    if (!f) { errno = EMFILE_; return nullptr; }
    NewStream l(Locked{f});
    if (tt_crt_wsopen(path, of, share, S_IREAD_ | S_IWRITE_, &fd, 0, ucrt)) return nullptr;
    if (init_fp(f, fd, sf) < 0) { tt__close(fd); return nullptr; }
    return f;
}
template <crt_dll D> void *fsopen_a(const char *path, const char *mode, int share, bool ucrt, const char *asked = nullptr)
{
    if (!path || !mode) { refuse<D>(EINVAL_); return nullptr; }
    WCHAR *p = crt_ctype_cp(nullptr, ucrt) == 65001 ? tt_u2w(path, -1) : tt_acp2w(path, -1);
    WCHAR *m = p ? tt_u2w(mode, -1) : nullptr;
    if (!p || !m) { free(p); free(m); errno = ENOMEM_; return nullptr; }
    void *f = wfsopen<D>(p, m, share, ucrt, asked);
    free(p); free(m);
    return f;
}
void *wfdopen_(int fd, const WCHAR *mode, bool ucrt)
{
    int of, sf;
    if (parse_mode(mode, &of, &sf, ucrt) < 0) return nullptr;
    FilesLock fl;
    void *f = alloc_fp(ucrt);
    if (!f) { errno = EMFILE_; return nullptr; }
    NewStream l(Locked{f});
    return init_fp(f, fd, sf) < 0 ? nullptr : f;
}
}
template <crt_dll D> static CDECL void *fopen_(const char *p, const char *m)
{
    if (D == CRT_MSVCRT && m && listed("rwbt", m)) m = "rb";   /* (sweep369 modes.msvcrt.*) */
    void *f = fsopen_a<D>(p, m, SH_DENYNO_, D == CRT_UCRT, D == CRT_UCRT ? MODES_UCRT : MODES_MSVCRT);
    if (f && listed(CCS_ASKED, m)) {
        IoLock l(FView(f).file());
        if (get_textmode(l.i) != TM_ANSI) l.i->exflag |= EF_CCS;
    }
    return f;
}
/* what fopen refuses _fsopen refuses too; the rest was not asked (sweep396 open.*._fsopen.*, open.*._wfsopen.*) */
template <crt_dll D, class C> static bool not_shared(const char *list, const C *p, const C *m) { if (!p || !m || !listed(list, m)) return false; refuse<D>(EINVAL_); return true; }
static CDECL void *tt__wfsopen(const WCHAR *p, const WCHAR *m, int sh) { return not_shared<CRT_MSVCRT>(MS_396_W, p, m) ? nullptr : wfsopen<CRT_SHARED>(p, m, sh, false); }
static CDECL void *tt__fsopen(const char *p, const char *m, int sh) { return not_shared<CRT_MSVCRT>(MS_396, p, m) ? nullptr : fsopen_a<CRT_SHARED>(p, m, sh, false); }
static CDECL void *tt__wfopen(const WCHAR *p, const WCHAR *m) { return wfsopen<CRT_MSVCRT>(p, m, SH_DENYNO_, false, MODES_W<CRT_MSVCRT>); }
static CDECL TT_NOSP int tt_fclose(void *f);
[[gnu::noinline]] static int publish_fp_out(void **out, void *fp)
{
    int err = fp ? 0 : errno;
    tt::CallEntry fp_undo([](void *p) { if (p && !tt_unwind_ending) tt_fclose(p); });
    if (fp) fp_undo.held(fp);
    while (!tt_poke(out, fp)) {
        uintptr_t fa = tt_peek_fault_addr;
        int fvm = tt_peek_fault_vm;
        if (fvm == 1) {
            /* PAGE_GUARD: keep fp alive (unwind-guarded) so a continuing VEH can retry the store. */
            tt_raise_guest_fault(true);
            continue;
        }
        /* Access violation: roll back fp first while preserving the captured fault record. */
        if (fp) {
            void *to_close = fp;
            fp = nullptr;
            fp_undo.pop();
            tt_fclose(to_close);
        }
        tt_peek_fault_addr = fa;
        tt_peek_fault_vm = fvm;
        tt_raise_guest_fault(true);
        errno = EINVAL_;
        return EINVAL_;
    }
    fp_undo.pop();
    return err;
}
template <crt_dll D> static CDECL int fopen_s_(void **out, const char *p, const char *m)
{
    if (!out) { refuse<D>(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, fsopen_a<D>(p, m, SH_SECURE_, D == CRT_UCRT, MODES_S<D>));
}
template <crt_dll D> static CDECL int wfopen_s_(void **out, const WCHAR *p, const WCHAR *m)
{
    if (!out) { refuse<D>(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, wfsopen<D>(p, m, SH_SECURE_, D == CRT_UCRT, MODES_WS<D>));
}
/* the UCRT's versions know "x" and allocate UCRT FILEu streams */
static CDECL void *ucrt__wfsopen(const WCHAR *p, const WCHAR *m, int sh) { return not_shared<CRT_UCRT>(UCRT_396, p, m) ? nullptr : wfsopen<CRT_SHARED>(p, m, sh, true); }
static CDECL void *ucrt__fsopen(const char *p, const char *m, int sh) { return not_shared<CRT_UCRT>(UCRT_396, p, m) ? nullptr : fsopen_a<CRT_SHARED>(p, m, sh, true); }
static CDECL void *ucrt__wfopen(const WCHAR *p, const WCHAR *m) { return wfsopen<CRT_UCRT>(p, m, SH_DENYNO_, true, MODES_W<CRT_UCRT>); }
/* the "_o_" names: not asked */
static CDECL void *o_fopen(const char *p, const char *m) { return fsopen_a<CRT_SHARED>(p, m, SH_DENYNO_, true); }
static CDECL void *o__wfopen(const WCHAR *p, const WCHAR *m) { return wfsopen<CRT_SHARED>(p, m, SH_DENYNO_, true); }
static CDECL int o_fopen_s(void **out, const char *p, const char *m)
{
    if (!out || !p || !*p || !m || !*m) {
        if (out) while (!tt_poke(out, (void *)nullptr)) tt_raise_guest_fault(true);
        fail_pmt(EINVAL_);
        return EINVAL_;
    }
    return publish_fp_out(out, fsopen_a<CRT_SHARED>(p, m, SH_SECURE_, true));
}
static CDECL int o__wfopen_s(void **out, const WCHAR *p, const WCHAR *m)
{
    if (!out || !p || !*p || !m || !*m) {
        if (out) while (!tt_poke(out, (void *)nullptr)) tt_raise_guest_fault(true);
        fail_pmt(EINVAL_);
        return EINVAL_;
    }
    return publish_fp_out(out, wfsopen<CRT_SHARED>(p, m, SH_SECURE_, true));
}
static CDECL void *tt__wfdopen(int fd, const WCHAR *mode) { return wfdopen_(fd, mode, false); }
static CDECL void *ucrt__wfdopen(int fd, const WCHAR *mode) { return wfdopen_(fd, mode, true); }
static CDECL void *tt__fdopen(int fd, const char *mode)
{
    if (!mode) { fail_pmt(EINVAL_); return nullptr; }
    WCHAR *m = tt_u2w(mode, -1);
    if (!m) { errno = ENOMEM_; return nullptr; }
    void *f = wfdopen_(fd, m, false);
    free(m);
    return f;
}
static CDECL void *ucrt__fdopen(int fd, const char *mode)
{
    if (!mode) { fail_pmt(EINVAL_); return nullptr; }
    WCHAR *m = tt_u2w(mode, -1);
    if (!m) { errno = ENOMEM_; return nullptr; }
    void *f = wfdopen_(fd, m, true);
    free(m);
    return f;
}
[[gnu::noinline]] static CDECL void crt_free_ms(void *p) { free(p); }
[[gnu::noinline]] static CDECL void crt_heap_free_ms(void *p) { tt_heap_free(p); }
static CDECL TT_NOSP int fclose_nolock(void *fp, bool keep_reserved)
{
    if (!fp) return fail_pmt(EINVAL_);
    FView f(fp);
    if (!f.opened()) { f.flag() = keep_reserved ? f.fl_nbf() : 0; return EOF_; }
    char *tmpname = f.tmpfname();
    f.tmpfname() = nullptr;
    int flushed = f.flag() & f.fl_wrt() ? flush_buffer(f) : 0;   /* no commit, as the UCRT (bug: a full disk that showed up here only was a success) */
    if (f.flag() & f.fl_mybuf()) crt_heap_free_ms(f.base());
    f.flag() &= ~(f.fl_nbf() | f.fl_mybuf() | f.fl_userbuf());   /* before _close, which may call the invalid-parameter handler: one that jumps out leaves a stream that can be used (no buffer) and closed again */
    f.ptr() = f.base() = nullptr;   /* _bufsiz stays: the next stream in this slot reports it before buffering */
    f.cnt() = 0;
    int r = tt__close(f.file());
    f.flag() = keep_reserved ? f.fl_nbf() : 0;
    if (tmpname) crt_free_ms(tmpname);   /* tmpfile: _O_TEMPORARY deleted it with the handle */
    return r == -1 || flushed ? EOF_ : 0;   /* an earlier error does not count (Win11 26100, sweep315 close.*) */
}
static CDECL TT_NOSP int tt__fclose_nolock(void *fp) { return fclose_nolock(fp, false); }
static CDECL TT_NOSP int tt_fclose(void *f)
{
    if (!f) return fail_pmt(EINVAL_);
    FLock l(f);
    return tt__fclose_nolock(f);
}
static CDECL int tt__fcloseall(void)
{
    int n = 0, end, uend;
    FILEu *us;
    { FilesLock fl; end = stream_idx < max_streams ? stream_idx : max_streams; uend = ustream_idx < max_streams ? ustream_idx : max_streams; us = __atomic_load_n(&ufstreams, __ATOMIC_ACQUIRE); }
    for (int k = 3; k < end; k++) {
        FILEm *f = get_file(k);
        if (!f || !FView(f).opened()) continue;
        FLock l(f);
        if (FView(f).opened() && !tt__fclose_nolock(f)) n++;   /* (not one that a fopen has just taken) */
    }
    if (us) {
        for (int k = 3; k < uend; k++) {
            if (!FView(&us[k]).opened()) continue;
            FLock l(&us[k]);
            if (FView(&us[k]).opened() && !tt__fclose_nolock(&us[k])) n++;
        }
    }
    return n;
}
static CDECL int tt__rmtmp(void)
{
    int n = 0, end, uend;
    FILEu *us;
    { FilesLock fl; end = stream_idx < max_streams ? stream_idx : max_streams; uend = ustream_idx < max_streams ? ustream_idx : max_streams; us = __atomic_load_n(&ufstreams, __ATOMIC_ACQUIRE); }
    for (int k = 3; k < end; k++) {
        FILEm *f = get_file(k);
        if (!f || !__atomic_load_n(&f->_tmpfname, __ATOMIC_RELAXED)) continue;
        FLock l(f);
        if (f->_tmpfname) { tt__fclose_nolock(f); n++; }
    }
    if (us) {
        for (int k = 3; k < uend; k++) {
            if (!__atomic_load_n(&us[k]._tmpfname, __ATOMIC_RELAXED)) continue;
            FLock l(&us[k]);
            if (us[k]._tmpfname) { tt__fclose_nolock(&us[k]); n++; }
        }
    }
    return n;
}
/* the stream is closed before the mode is checked, as on Windows */
static void *wfreopen_(const WCHAR *path, const WCHAR *mode, void *fp, bool ucrt)
{
    if (!fp || !mode) { fail_pmt(EINVAL_); return nullptr; }
    if (!path) { fail_pmt(EINVAL_); return nullptr; }   /* changing only the mode is not supported on Windows either */
    (void)tt_wcslen(path);   /* a bad pointer faults here, not with the lock held */
    int of, sf, fd, bad = parse_mode(mode, &of, &sf, ucrt);
    /* Keep FLock(fp) and a non-zero sentinel flag across tt_crt_wsopen (no FilesLock held over I/O). */
    NewStream l(fp);
    fclose_nolock(fp, bad == 0);
    if (bad < 0) return nullptr;
    if (tt_crt_wsopen(path, of, SH_DENYNO_, S_IREAD_ | S_IWRITE_, &fd, 0, ucrt)) return nullptr;
    if (init_fp(fp, fd, sf) < 0) { tt__close(fd); return nullptr; }
    return fp;
}
static void *freopen_a(const char *path, const char *mode, void *f, bool ucrt)
{
    if (!path || !mode || !f) { fail_pmt(EINVAL_); return nullptr; }
    WCHAR *p = crt_ctype_cp(nullptr, ucrt) == 65001 ? tt_u2w(path, -1) : tt_acp2w(path, -1), *m = tt_u2w(mode, -1);
    if (!p || !m) { free(p); free(m); fail(ENOMEM_); return nullptr; }
    void *r = wfreopen_(p, m, f, ucrt);
    free(p); free(m);
    return r;
}
static CDECL void *tt__wfreopen(const WCHAR *p, const WCHAR *m, void *f) { return wfreopen_(p, m, f, false); }
static CDECL void *ucrt__wfreopen(const WCHAR *p, const WCHAR *m, void *f) { return wfreopen_(p, m, f, true); }
static CDECL void *tt_freopen(const char *p, const char *m, void *f) { return freopen_a(p, m, f, false); }
static CDECL void *ucrt_freopen(const char *p, const char *m, void *f) { return freopen_a(p, m, f, true); }
static CDECL int tt_freopen_s(void **out, const char *p, const char *m, void *f)
{
    if (!out) { fail_pmt(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, tt_freopen(p, m, f));
}
static CDECL int ucrt_freopen_s(void **out, const char *p, const char *m, void *f)
{
    if (!out) { fail_pmt(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, ucrt_freopen(p, m, f));
}
static CDECL int tt__wfreopen_s(void **out, const WCHAR *p, const WCHAR *m, void *f)
{
    if (!out) { fail_pmt(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, tt__wfreopen(p, m, f));
}
static CDECL int ucrt__wfreopen_s(void **out, const WCHAR *p, const WCHAR *m, void *f)
{
    if (!out) { fail_pmt(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, ucrt__wfreopen(p, m, f));
}
static CDECL int tt__getmaxstdio(void) { return max_streams; }
/* msvcrt.dll allows 2048 streams, the UCRT 8192 */
static int setmaxstdio(int n, int limit)
{
    FilesLock fl;
    if (n < IOB_ENTRIES || n > limit || n < stream_idx || n < ustream_idx) return fail(EINVAL_);
    return max_streams = n;
}
static CDECL int tt__setmaxstdio(int n) { return setmaxstdio(n, 2048); }
static CDECL int ucrt__setmaxstdio(int n) { return setmaxstdio(n, MAX_STREAMS); }

/* tmpfile: a new binary update stream on a file in the temporary directory that goes away with its
 * handle (_O_TEMPORARY); the name is kept in _tmpfname for _rmtmp */
static void *tmpfile_(bool ucrt)
{
    typedef DWORD (WINAPI *gtp_t)(DWORD, WCHAR *);
    static gtp_t gtp;
    if (!gtp) gtp = k32<gtp_t>("GetTempPathW");
    std::vector<WCHAR> dir;
    DWORD n = 0;
    {
        KeepErrno k;
        n = gtp(0, nullptr);
        while (n) {
            if (!tt::try_vec_grow(dir, (size_t)n + 1)) { k.e = ENOMEM_; return nullptr; }
            dir.resize((size_t)n + 1);
            DWORD got = gtp((DWORD)dir.size(), dir.data());
            if (!got) { n = 0; break; }
            if (got < dir.size()) { n = got; break; }
            n = got;
        }
    }
    if (!n) { errno = ENOENT_; return nullptr; }
    static unsigned counter;
    void *f;
    {   /* the stream first, as wfsopen: no lock of the table while a file is made on a slow disk */
        FilesLock fl;
        f = alloc_fp(ucrt);
    }
    if (!f) { errno = EMFILE_; return nullptr; }
    NewStream l(Locked{f});
    std::vector<WCHAR> path;
    for (int tries = 0; tries < 1000; tries++) {
        char name[48];
        snprintf(name, sizeof name, "t%x.%x", (unsigned)getpid(), __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED));
        size_t nlen = strlen(name);
        if (!tt::try_vec_grow(path, (size_t)n + nlen + 1)) { errno = ENOMEM_; return nullptr; }
        path.resize((size_t)n + nlen + 1);
        memcpy(path.data(), dir.data(), (size_t)n * sizeof(WCHAR));
        for (size_t i = 0; i < nlen; i++) path[(size_t)n + i] = (WCHAR)(unsigned char)name[i];
        path[(size_t)n + nlen] = 0;
        int fd;
        int r = tt_crt_wsopen(path.data(), O_CREAT_ | O_EXCL_ | O_BINARY_ | O_RDWR_ | O_TEMPORARY_, SH_DENYNO_, S_IREAD_ | S_IWRITE_, &fd, 0, ucrt);
        if (r == EEXIST_) continue;
        if (r) return nullptr;
        if (init_fp(f, fd, IORW) < 0) { tt__close(fd); return nullptr; }
        FView(f).tmpfname() = tt_w2u(path.data(), -1);
        return f;
    }
    errno = EEXIST_;
    return nullptr;
}
static CDECL void *tt_tmpfile(void) { return tmpfile_(false); }
static CDECL void *ucrt_tmpfile(void) { return tmpfile_(true); }
static CDECL int tt_tmpfile_s(void **out)
{
    if (!out) { fail_pmt(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, tmpfile_(false));
}
static CDECL int ucrt_tmpfile_s(void **out)
{
    if (!out) { fail_pmt(EINVAL_); return EINVAL_; }
    return publish_fp_out(out, tmpfile_(true));
}

/* ---- the standard streams */
static CDECL void *tt___iob_func(void) { ensure_init(); return iob_arr(); }
static CDECL void *tt___acrt_iob_func(unsigned i) { ensure_init(); FILEm *arr = iob_arr(); return (arr && i < 3) ? &arr[i] : nullptr; }
static CDECL TT_NOSP void *ucrt___acrt_iob_func(unsigned i) { ensure_ucrt_iob(); return i < 3 && ufstreams ? &ufstreams[i] : nullptr; }
extern "C" void tt_crt_io_init(void) { ensure_init(); }

/* perror: "s: message\n" straight to descriptor 2, after stderr's buffer */
static void perror_(const char *s, bool ucrt, bool s_host = false)
{
    int e = errno;
    const char *msg = tt_crt::crt_strerror(e, ucrt);
    if (!msg) msg = "Unknown error";
    void *errfp = std_fp(2);
    FLock l(errfp);
    tt__fflush_nolock(errfp);
    if (s && *s) { tt__write_i(2, s, (unsigned)strlen(s), s_host); tt__write_i(2, ": ", 2, true); }
    tt__write_i(2, msg, (unsigned)strlen(msg), true);
    tt__write_i(2, "\n", 1, true);
    errno = e;
}
static CDECL void tt_perror(const char *s) { perror_(s, false, false); }
static CDECL void tt__wperror(const WCHAR *s) { char *a = s ? tt_w2u(s, -1) : nullptr; perror_(a, false, true); free(a); }
static CDECL void ucrt_perror(const char *s) { perror_(s, true, false); }   /* ucrtbase: + the POSIX supplement's texts */
static CDECL void ucrt__wperror(const WCHAR *s) { char *a = s ? tt_w2u(s, -1) : nullptr; perror_(a, true, true); free(a); }

/* the namespace calls of msvcrt_file.cpp (_rmdir, _mkdir, rename, ...) report Win32 errors as here */
int tt_crt::crt_dosmaperr(DWORD e) { set_errno_dos(e); return -1; }

/* the calls Windows was asked about (sweep324 p3.* and bare.*, sweep341): ucrtbase.dll calls the program's handler or ends the
   program, msvcrt.dll has no handler. What is not looked at here goes on into the function both share, which calls the handler */
#define REFUSE_IF(bad, e, ret) if (__builtin_expect(bad, 0)) { refuse<D>(e); return ret; }
namespace {
__attribute__((always_inline)) inline bool closed(int fd) { return fd != NO_CONSOLE_FD && fd_closed(get_ioinfo_nolock(fd)); }
template <crt_dll D> [[gnu::noinline, gnu::cold]] CDECL int refuse_fd(void) { *tt_crt_doserrno() = 0; return refuse<D>(EBADF_); }
}
#define TT_D template <crt_dll D> static CDECL
TT_D int d__close(int fd) { return closed(fd) ? refuse_fd<D>() : tt__close(fd); }
TT_D int d__dup(int fd) { return closed(fd) ? refuse_fd<D>() : tt__dup(fd); }
TT_D int d__dup2(int fd, int to) { return closed(fd) ? refuse_fd<D>() : tt__dup2(fd, to); }
TT_D intptr_t d__get_osfhandle(int fd) { return closed(fd) ? refuse_fd<D>() : tt__get_osfhandle(fd); }
TT_D int d__isatty(int fd) { return is_badioinfo(get_ioinfo_nolock(fd)) && fd != NO_CONSOLE_FD ? refuse_fd<D>(), 0 : tt__isatty(fd); }
TT_D LONG d__lseek(int fd, LONG off, int whence) { return closed(fd) ? refuse_fd<D>() : tt__lseek(fd, off, whence); }
TT_D int d__read(int fd, void *b, unsigned n) { return closed(fd) ? refuse_fd<D>() : tt__read(fd, b, n); }
TT_D int d__write(int fd, const void *b, unsigned n) { REFUSE_IF(!b && n && !fd_closed(get_ioinfo_nolock(fd)), EINVAL_, -1) return tt__write(fd, b, n); }   /* -2 too is closed (sweep341 *._write(-2)) */
TT_D int d__setmode(int fd, int m)
{
    REFUSE_IF(m != O_TEXT_ && m != O_BINARY_ && m != O_WTEXT_ && m != O_U16TEXT_ && m != O_U8TEXT_, EINVAL_, -1)
    return closed(fd) ? refuse_fd<D>() : setmode_(fd, m, D == CRT_UCRT, D != CRT_SHARED);   /* (UTF-8: sweep369 modes_handler.ucrtbase."r,ccs=UTF-8") */
}
/* shortcut: a file is made read-only when either DLL's mask says so; a mask per DLL when _open and the rest know theirs */
TT_D int d__umask(int m) { int &mask = crt_umask_[D != CRT_MSVCRT], o = mask; mask = m & (S_IREAD_ | S_IWRITE_); return o; }
TT_D int d__umask_s(int m, int *old) { if (D != CRT_SHARED && old) *old = 0; REFUSE_IF(!old || (m & ~(S_IREAD_ | S_IWRITE_)), EINVAL_, EINVAL_) *old = d__umask<D>(m); return 0; }
TT_D int d_fclose(void *f) { REFUSE_IF(!f, EINVAL_, -1) return tt_fclose(f); }
TT_D int d_feof(void *f) { REFUSE_IF(!f, EINVAL_, 0) return tt_feof(f); }
TT_D int d_ferror(void *f) { REFUSE_IF(!f, EINVAL_, 0) return tt_ferror(f); }
TT_D int d__fileno(void *f) { REFUSE_IF(!f, EINVAL_, -1) return tt__fileno(f); }
/* a stream opened with ccs= has no narrow characters (sweep369 modes.*."r,ccs=UTF-8"); asked only while the buffer is empty */
[[gnu::noinline, gnu::noipa]] static CDECL bool is_ccs(void *f) { return fdinfo(FView(f))->exflag & EF_CCS; }
/* -2: refused, after the lock is given back; one way out of the block: a second one costs every call ten saved registers */
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int d_fgetc_slow(void *f)
{
    tt_unwind_entry unwind(f, [](void *s) { if (!tt_unwind_ending) tt__unlock_file(s); });
    return D != CRT_SHARED && is_ccs(f) ? -2 : tt__filbuf(f);
}
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int d_fputc_slow(int c, void *f)
{
    tt_unwind_entry unwind(f, [](void *s) { if (!tt_unwind_ending) tt__unlock_file(s); });
    return D != CRT_SHARED && is_ccs(f) ? -2 : tt__flsbuf(c, f);
}
TT_D TT_NOSP int d_fgetc(void *f)
{
    if (__builtin_expect(!f, 0)) return fail_pmt(EINVAL_);
    int r;
    {
        FHold l(f);
        const FView v(f);
        if (__builtin_expect(v.cnt() > 0, 1)) { v.cnt()--; r = *(unsigned char *)v.ptr()++; }
        else r = d_fgetc_slow<D>(f);
    }
    return __builtin_expect(r == -2, 0) ? refuse<D>(EINVAL_) : r;
}
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int d_fputs_slow(const char *s, void *f)
{
    const FView v(f);
    if (D != CRT_SHARED && v.cnt() <= 0 && is_ccs(f)) return -2;
    size_t n = strlen(s);
    StdBufGuard tmp(f);
    return tt__fwrite_nolock(s, 1, n, f) == n ? 0 : EOF_;
}
TT_D TT_NOSP int d_fputs(const char *s, void *f)
{
    REFUSE_IF(!f, EINVAL_, -1)
    if (__builtin_expect(!s, 0)) return fail_pmt(EINVAL_);
    int r;
    {
        FLock l(f);
        const FView v(f);
        int avail = v.cnt();
        if (__builtin_expect(avail > 0 && buffered(v) && !(v.u && (v.flag() & UIOREAD)), 1)) {
            size_t n = io_strnlen_fast(s, (size_t)avail + 1);
            if (__builtin_expect(n <= (size_t)avail, 1)) {
                if (n) { io_copy_bytes(v.ptr(), s, n); v.cnt() = avail - (int)n; v.ptr() += n; }
                r = 0;
            } else {
                r = d_fputs_slow<D>(s, f);
            }
        } else {
            r = d_fputs_slow<D>(s, f);
        }
    }
    return __builtin_expect(r == -2, 0) ? refuse<D>(EINVAL_) : r;
}
TT_D TT_NOSP int d_puts(const char *s) { REFUSE_IF(!s, EINVAL_, -1) return tt_puts(s); }
/* fgets, ungetc and fputc as fgetc (sweep396 wide.*) */
TT_D char *d_fgets(char *s, int size, void *f)
{
    REFUSE_IF(!f, EINVAL_, nullptr)
    if (!s || size <= 0) { fail_pmt(EINVAL_); return nullptr; }
    char *start = s;
    int c = EOF_;
    {
        FLock l(f);
        const FView v(f);
        while (size > 1) {
            if (__builtin_expect(v.cnt() > 0, 1)) { v.cnt()--; c = *(unsigned char *)v.ptr()++; }
            else c = D != CRT_SHARED && s == start && is_ccs(f) ? -2 : tt__filbuf(f);
            if (c < 0 || c == '\n') break;
            *s++ = (char)c; size--;
        }
    }
    if (__builtin_expect(c == -2, 0)) { refuse<D>(EINVAL_); return nullptr; }
    if (c == EOF_ && s == start) return nullptr;
    if (c != EOF_ && size > 1) *s++ = (char)c;
    *s = 0;
    return start;
}
TT_D int d_ungetc(int c, void *f)
{
    REFUSE_IF(!f, EINVAL_, -1)
    int r;
    { FLock l(f); r = ungetc_to<D != CRT_SHARED>(c, f); }
    return __builtin_expect(r == -2, 0) ? refuse<D>(EINVAL_) : r;
}
TT_D TT_NOSP int d_fputc(int c, void *f)
{
    if (__builtin_expect(!f, 0)) return fail_pmt(EINVAL_);
    int r;
    {
        FHold l(f);
        const FView v(f);
        if (__builtin_expect(v.cnt() > 0, 1)) { *v.ptr()++ = (char)c; v.cnt()--; r = c & 0xff; }
        else r = d_fputc_slow<D>(c, f);
    }
    return __builtin_expect(r == -2, 0) ? refuse<D>(EINVAL_) : r;
}
TT_D int d_tmpfile_s(void **out) { REFUSE_IF(!out, EINVAL_, EINVAL_) return D != CRT_MSVCRT ? ucrt_tmpfile_s(out) : tt_tmpfile_s(out); }
TT_D void *d_freopen(const char *p, const char *m, void *f) { REFUSE_IF(!f, EINVAL_, nullptr) return freopen_a(p, m, f, D != CRT_MSVCRT); }
TT_D void *d__fdopen(int fd, const char *m)
{
    REFUSE_IF(!m, EINVAL_, nullptr)
    if (D != CRT_SHARED && closed(fd)) { refuse_fd<D>(); return nullptr; }
    return D != CRT_MSVCRT ? ucrt__fdopen(fd, m) : tt__fdopen(fd, m);
}
template <crt_dll D> [[gnu::noinline, gnu::cold]] static CDECL size_t refuse_block(size_t s, size_t n) { if (s && n) refuse<D>(EINVAL_); return 0; }
TT_D size_t d_fread(void *p, size_t s, size_t n, void *f) { if (__builtin_expect(!f || !p, 0)) return refuse_block<D>(s, n); FLock l(f); return tt__fread_nolock(p, s, n, f); }
TT_D size_t d_fwrite(const void *p, size_t s, size_t n, void *f) { if (__builtin_expect(!f, 0)) return refuse_block<D>(s, n); FLock l(f); return tt__fwrite_nolock(p, s, n, f); }
TT_D LONG d_ftell(void *f) { REFUSE_IF(!f, EINVAL_, -1) return tt_ftell(f); }
TT_D int d_fseek(void *f, LONG off, int whence) { REFUSE_IF(!f || whence < 0 || whence > 2, EINVAL_, -1) return tt_fseek(f, off, whence); }
TT_D void d_rewind(void *f) { REFUSE_IF(!f, EINVAL_, ) tt_rewind(f); }
TT_D int d_setvbuf(void *f, char *b, int m, size_t n) { REFUSE_IF(!f || (m != 4 && m != 0 && m != 0x40), EINVAL_, -1) return tt_setvbuf(f, b, m, n); }
TT_D int d__open(const char *p, int of, ...) { REFUSE_IF(!p, EINVAL_, -1) tt_va_list ap; tt_va_start(ap, of); int pm = of & O_CREAT_ ? __builtin_va_arg(ap, int) : 0; tt_va_end(ap); return tt__open<D != CRT_MSVCRT>(p, of, pm); }
TT_D int d__wopen(const WCHAR *p, int of, ...) { REFUSE_IF(!p, EINVAL_, -1) tt_va_list ap; tt_va_start(ap, of); int pm = of & O_CREAT_ ? __builtin_va_arg(ap, int) : 0; tt_va_end(ap); return tt__wopen<D != CRT_MSVCRT>(p, of, pm); }
TT_D int d__get_fmode(int *m) { REFUSE_IF(!m, EINVAL_, EINVAL_) return tt__get_fmode<D != CRT_MSVCRT>(m); }
TT_D int d__set_fmode(int m) { REFUSE_IF(m != O_TEXT_ && m != O_BINARY_ && m != O_WTEXT_, EINVAL_, EINVAL_) return tt__set_fmode<D != CRT_MSVCRT>(m); }
/* o: "" or "_o_", ucrtbase.dll's second name, which was not asked and does what the function did before */
#define ASKED(D, o) \
    { o "_close", (void *)d__close<D> }, { o "_dup", (void *)d__dup<D> }, { o "_dup2", (void *)d__dup2<D> }, { o "_get_osfhandle", (void *)d__get_osfhandle<D> }, \
    { o "_isatty", (void *)d__isatty<D> }, { o "_lseek", (void *)d__lseek<D> }, { o "_read", (void *)d__read<D> }, { o "_write", (void *)d__write<D> }, \
    { o "_setmode", (void *)d__setmode<D> }, { o "_umask_s", (void *)d__umask_s<D> }, { o "fclose", (void *)d_fclose<D> }, { o "feof", (void *)d_feof<D> }, \
    { o "ferror", (void *)d_ferror<D> }, { o "_fileno", (void *)d__fileno<D> }, { o "fgets", (void *)d_fgets<D> }, { o "fputs", (void *)d_fputs<D> }, \
    { o "fread", (void *)d_fread<D> }, { o "fwrite", (void *)d_fwrite<D> }, { o "ftell", (void *)d_ftell<D> }, { o "fseek", (void *)d_fseek<D> }, \
    { o "rewind", (void *)d_rewind<D> }, { o "setvbuf", (void *)d_setvbuf<D> }, \
    { o "_open", (void *)d__open<D> }, { o "_wopen", (void *)d__wopen<D> }, { o "_get_fmode", (void *)d__get_fmode<D> }, { o "_set_fmode", (void *)d__set_fmode<D> }, \
    { o "fgetc", (void *)d_fgetc<D> }, { o "puts", (void *)d_puts<D> }, { o "ungetc", (void *)d_ungetc<D> }, { o "fputc", (void *)d_fputc<D> }, { o "tmpfile_s", (void *)d_tmpfile_s<D> }, \
    { o "freopen", (void *)d_freopen<D> }, { o "_fdopen", (void *)d__fdopen<D> }

#define OPEN_EXPORTS(u) \
    { "_sopen", (void *)tt__sopen<u> }, { "_wsopen", (void *)tt__wsopen<u> }, \
    { "_sopen_s", (void *)tt__sopen_s<u> }, { "_wsopen_s", (void *)tt__wsopen_s<u> }, { "_sopen_dispatch", (void *)tt__sopen_dispatch<u> }, \
    { "_wsopen_dispatch", (void *)tt__wsopen_dispatch<u> }, { "_creat", (void *)tt__creat<u> }, { "_wcreat", (void *)tt__wcreat<u> }, { "_pipe", (void *)tt__pipe<u> }, \
    { "__p__fmode", (void *)tt___p__fmode<u> }
TT_EXPORTS("msvcrt", crt_io, ASKED(CRT_MSVCRT, ""),
#ifdef __x86_64__
    { "__pioinfo", (void *)tt_crt_pioinfo }, { "__badioinfo", (void *)&badioinfo }, { "_iob", (void *)iob },
    { "_fmode", (void *)&crt_fmode_ }, { "_commode", (void *)&crt_commode_ },
#endif
    OPEN_EXPORTS(false), { "_sopen_s_nolock", (void *)tt__sopen_s_nolock<false> }, { "_wsopen_s_nolock", (void *)tt__wsopen_s_nolock<false> },
    TT_X(_open_osfhandle),
    TT_X(_lseeki64), TT_X(_tell), TT_X(_telli64), TT_X(_eof),
    TT_X(_commit), TT_X(_chsize), TT_X(_chsize_s), TT_X(_filelength), TT_X(_filelengthi64), TT_X(_locking),
    TT_X(__p__commode), { "_umask", (void *)d__umask<CRT_MSVCRT> },
    { "_close_nolock", (void *)tt__close }, { "_read_nolock", (void *)tt__read }, { "_write_nolock", (void *)tt__write },
    { "_lseek_nolock", (void *)tt__lseek }, { "_lseeki64_nolock", (void *)tt__lseeki64 }, { "_commit_nolock", (void *)tt__commit },
    TT_X(_lock_file), TT_X(_unlock_file), TT_X(_filbuf), TT_X(_flsbuf), TT_X(__iob_func), { "__p__iob", (void *)tt___iob_func }, TT_X(__acrt_iob_func),
    { "getc", (void *)tt_fgetc }, { "putc", (void *)tt_fputc }, TT_X(getchar), TT_X(putchar),
    { "_fgetchar", (void *)tt_getchar }, { "_fputchar", (void *)tt_putchar },
    TT_X(_fgetc_nolock), TT_X(_fputc_nolock), TT_X(_ungetc_nolock), { "_getc_nolock", (void *)tt__fgetc_nolock }, { "_putc_nolock", (void *)tt__fputc_nolock },
    TT_X(_getchar_nolock), TT_X(_putchar_nolock),
    TT_X(fgetwc), TT_X(fputwc), TT_X(ungetwc), { "getwc", (void *)tt_fgetwc }, { "putwc", (void *)tt_fputwc }, TT_X(getwchar), TT_X(putwchar),
    { "_fgetwchar", (void *)tt_getwchar }, { "_fputwchar", (void *)tt_putwchar }, TT_X(_fgetwc_nolock), TT_X(_fputwc_nolock), TT_X(_ungetwc_nolock),
    { "_getwc_nolock", (void *)tt__fgetwc_nolock }, { "_putwc_nolock", (void *)tt__fputwc_nolock }, TT_X(_getwchar_nolock), TT_X(_putwchar_nolock),
    TT_X(_fread_nolock), TT_X(_fwrite_nolock), TT_X(fread_s), TT_X(_fread_nolock_s),
    TT_X(fgetws), TT_X(fputws), TT_X(_putws), TT_X(gets), TT_MSVCRT(gets_s), TT_X(_getws), TT_MSVCRT(_getws_s),
    TT_X(_getw), TT_X(_putw),
    TT_X(_ftell_nolock), TT_X(_fseeki64), TT_X(_fseek_nolock),
    TT_X(_fseeki64_nolock), TT_X(fgetpos), TT_X(fsetpos),
    TT_X(clearerr), TT_X(clearerr_s), TT_X(setbuf), TT_X(_get_stream_buffer_pointers),
    TT_X(fflush), TT_X(_fflush_nolock), TT_X(_flushall),
    { "fopen", (void *)fopen_<CRT_MSVCRT> }, TT_X(_wfopen), { "fopen_s", (void *)fopen_s_<CRT_MSVCRT> }, { "_wfopen_s", (void *)wfopen_s_<CRT_MSVCRT> }, TT_X(_fsopen), TT_X(_wfsopen), TT_X(_wfdopen),
    TT_X(_fclose_nolock), TT_X(_fcloseall), TT_X(_rmtmp), TT_X(_wfreopen), TT_X(freopen_s), TT_X(_wfreopen_s),
    TT_X(_getmaxstdio), TT_X(_setmaxstdio), TT_X(perror), TT_X(_wperror), TT_X(tmpfile))
TT_EXPORTS("ucrtbase", ucrt_io, ASKED(CRT_UCRT, ""), ASKED(CRT_SHARED, "_o_"), OPEN_EXPORTS(true),
    { "_o_fopen", (void *)o_fopen }, { "_o__wfopen", (void *)o__wfopen }, { "_o_fopen_s", (void *)o_fopen_s }, { "_o__wfopen_s", (void *)o__wfopen_s },
    { "__acrt_iob_func", (void *)ucrt___acrt_iob_func }, { "fopen", (void *)fopen_<CRT_UCRT> }, { "_wfopen", (void *)ucrt__wfopen },
    { "fopen_s", (void *)fopen_s_<CRT_UCRT> }, { "_wfopen_s", (void *)wfopen_s_<CRT_UCRT> }, { "_fsopen", (void *)ucrt__fsopen }, { "_wfsopen", (void *)ucrt__wfsopen },
    { "_wfdopen", (void *)ucrt__wfdopen },
    { "_wfreopen", (void *)ucrt__wfreopen }, { "freopen_s", (void *)ucrt_freopen_s }, { "_wfreopen_s", (void *)ucrt__wfreopen_s },
    { "tmpfile", (void *)ucrt_tmpfile }, { "gets_s", (void *)tt_gets_s<CRT_SHARED> }, { "_getws_s", (void *)tt__getws_s<CRT_SHARED> },
    TT_X(_ftelli64), TT_X(_ftelli64_nolock),
    { "_umask", (void *)d__umask<CRT_UCRT> }, { "_setmaxstdio", (void *)ucrt__setmaxstdio }, { "perror", (void *)ucrt_perror }, { "_wperror", (void *)ucrt__wperror })

#ifndef __x86_64__
static tt_export crt_io_data_exp[5];
static tt_export_table crt_io_data_tab = { "msvcrt", crt_io_data_exp, 5, NULL };
__attribute__((constructor)) static void crt_io_data_init(void)
{
    CrtIoLowData *d = crt_io_low();
    if (!d) return;
    crt_io_data_exp[0] = { "__pioinfo",   (void *)d->pioinfo };
    crt_io_data_exp[1] = { "__badioinfo", (void *)&d->badioinfo };
    crt_io_data_exp[2] = { "_iob",        (void *)d->iob };
    crt_io_data_exp[3] = { "_fmode",      (void *)&d->crt_fmode };
    crt_io_data_exp[4] = { "_commode",    (void *)&d->crt_commode };
    tt_register_exports(&crt_io_data_tab);
}
#endif
