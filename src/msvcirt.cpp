/*
 * msvcirt.dll: classic MSVC 2.0 / 4.0 / 6.0 C++ iostreams runtime (ios, streambuf, filebuf,
 * strstreambuf, stdiobuf, istream, ostream, iostream, ifstream, ofstream, fstream, istrstream,
 * ostrstream, strstream, stdiostream, istream_withassign, ostream_withassign, Iostream_init,
 * exception, logic_error, cin/cout/cerr/clog, and lock helpers).
 *
 * Exact MSVC class layouts, virtual base tables (vbtable), vtables with RTTI complete object
 * locators, __thiscall (i386) / ms_abi (x86_64) calling conventions, and hidden virtual-base
 * constructor flags match Windows / Wine msvcirt.dll on both architectures.
 */
#include "titania.h"
#include "crt_locale.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#ifdef __x86_64__
#include "cxx_throw.h"
#define IRT_MEMBER WINAPI
#else
#define IRT_MEMBER __attribute__((thiscall))
#endif
#include <ctype.h>
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern "C" {
WINAPI void tt_sync_init_cs(void *cs);
WINAPI void tt_sync_delete_cs(void *cs);
WINAPI void tt_sync_enter_cs(void *cs);
WINAPI void tt_sync_leave_cs(void *cs);
#ifdef __x86_64__
extern void *tt_crt_pioinfo[256];   /* msvcrt_io.cpp: ABI-fixed __pioinfo blocks */
#else
extern void **tt_crt_pioinfo_low;   /* msvcrt_io.cpp: < 2 GiB __pioinfo blocks */
extern void *tt_low_data_alloc(size_t size, size_t align);
#endif
}

namespace tt_msvcirt {

constexpr int IRT_EOF = -1;
constexpr int RESERVE_SIZE = 512;
constexpr int STATEBUF_SIZE = 8;

/* Windows CRT open / share / permission flags (matching src/msvcrt_io.cpp) */
constexpr int CRT_O_RDONLY = 0x0000;
constexpr int CRT_O_WRONLY = 0x0001;
constexpr int CRT_O_RDWR   = 0x0002;
constexpr int CRT_O_APPEND = 0x0008;
constexpr int CRT_O_CREAT  = 0x0100;
constexpr int CRT_O_TRUNC  = 0x0200;
constexpr int CRT_O_EXCL   = 0x0400;
constexpr int CRT_O_TEXT   = 0x4000;
constexpr int CRT_O_BINARY = 0x8000;

constexpr int CRT_SH_DENYRW = 0x10;
constexpr int CRT_SH_DENYWR = 0x20;
constexpr int CRT_SH_DENYRD = 0x30;
constexpr int CRT_SH_DENYNO = 0x40;

constexpr int CRT_S_IREAD  = 0x0100;
constexpr int CRT_S_IWRITE = 0x0080;

/* Classic MSVC <ios.h> enums */
constexpr int IOSTATE_goodbit = 0x00;
constexpr int IOSTATE_eofbit  = 0x01;
constexpr int IOSTATE_failbit = 0x02;
constexpr int IOSTATE_badbit  = 0x04;

constexpr int OPENMODE_in        = 0x01;
constexpr int OPENMODE_out       = 0x02;
constexpr int OPENMODE_ate       = 0x04;
constexpr int OPENMODE_app       = 0x08;
constexpr int OPENMODE_trunc     = 0x10;
constexpr int OPENMODE_nocreate  = 0x20;
constexpr int OPENMODE_noreplace = 0x40;
constexpr int OPENMODE_binary    = 0x80;

constexpr int SEEKDIR_beg = 0;
constexpr int SEEKDIR_cur = 1;
constexpr int SEEKDIR_end = 2;

constexpr LONG FLAGS_skipws     = 0x0001;
constexpr LONG FLAGS_left       = 0x0002;
constexpr LONG FLAGS_right      = 0x0004;
constexpr LONG FLAGS_internal   = 0x0008;
constexpr LONG FLAGS_dec        = 0x0010;
constexpr LONG FLAGS_oct        = 0x0020;
constexpr LONG FLAGS_hex        = 0x0040;
constexpr LONG FLAGS_showbase   = 0x0080;
constexpr LONG FLAGS_showpoint  = 0x0100;
constexpr LONG FLAGS_uppercase  = 0x0200;
constexpr LONG FLAGS_showpos    = 0x0400;
constexpr LONG FLAGS_scientific = 0x0800;
constexpr LONG FLAGS_fixed      = 0x1000;
constexpr LONG FLAGS_unitbuf    = 0x2000;
constexpr LONG FLAGS_stdio      = 0x4000;

typedef LONG streampos;
typedef LONG streamoff;
typedef int filedesc;
typedef void *(CDECL *alloc_fn)(LONG);
typedef void (CDECL *free_fn)(void *);

/* Windows RTL_CRITICAL_SECTION layout (24B on i386, 40B on x86_64) */
struct crt_cs {
    void *DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
};
static_assert(sizeof(crt_cs) == (TT_64 ? 40 : 24), "crt_cs layout");

/* Exported static data constants & globals */
#ifdef __x86_64__
const int filebuf_sh_none  = 0x800;
const int filebuf_sh_read  = 0xa00;
const int filebuf_sh_write = 0xc00;
const int filebuf_openprot = 420;
const int filebuf_binary   = CRT_O_BINARY;
const int filebuf_text     = CRT_O_TEXT;

const LONG ios_adjustfield = FLAGS_left | FLAGS_right | FLAGS_internal;
const LONG ios_basefield   = FLAGS_dec | FLAGS_oct | FLAGS_hex;
const LONG ios_floatfield  = FLAGS_scientific | FLAGS_fixed;
int ios_fLockcInit         = 0;
int ios_sunk_with_stdio    = 0;
crt_cs ios_static_lock     = { (void *)(LONG_PTR)-1, -1, 0, nullptr, nullptr, 4000 };
LONG ios_maxbit            = 0x8000;
int ios_curindex           = -1;
LONG ios_statebuf[STATEBUF_SIZE + 1] = { 0 };
#endif
static int iostream_init_refs = 0;

/* Class layouts matching MSVC / Wine msvcirt.c */
struct streambuf {
    const void *const *vtable;
    int allocated;
    int unbuffered;
    int stored_char;
    char *base;
    char *ebuf;
    char *pbase;
    char *pptr;
    char *epptr;
    char *eback;
    char *gptr;
    char *egptr;
    int do_lock;
    crt_cs lock;
};

struct filebuf {
    streambuf base;
    filedesc fd;
    int close;
};

struct strstreambuf {
    streambuf base;
    int dynamic;
    int increase;
    int unknown;
    int constant;
    alloc_fn f_alloc;
    free_fn f_free;
};

struct stdiobuf {
    streambuf base;
    void *file;
};

struct ostream;
struct ios {
    const void *const *vtable;
    streambuf *sb;
    int state;
    int special[4];
    int delbuf;
    ostream *tie;
    LONG flags;
    int precision;
    char fill;
    int width;
    int do_lock;
    crt_cs lock;
};

struct ostream {
    const int *vbtable;
    int unknown;
};

struct istream {
    const int *vbtable;
    int extract_delim;
    int count;
};

struct iostream {
    istream base1;
    ostream base2;
};

struct exc_obj {
    const void *const *vtable;
    const char *name;
    int do_free;
};

constexpr int align_up(size_t sz, size_t al) { return (int)(((sz + al - 1) / al) * al); }

/* Exported virtual base tables */
#ifdef __x86_64__
const int ostream_vbtable[2]          = { 0, align_up(sizeof(ostream), alignof(ios)) };
const int istream_vbtable[2]          = { 0, align_up(sizeof(istream), alignof(ios)) };
const int iostream_vbtable_istream[2] = { 0, align_up(sizeof(iostream), alignof(ios)) };
const int iostream_vbtable_ostream[2] = { 0, align_up(sizeof(iostream), alignof(ios)) - (int)offsetof(iostream, base2) };
#endif

/* Global standard streams & static initial filebufs */
struct cin_holder { istream is; ios vbase; };
struct cout_holder { ostream os; ios vbase; };
struct iostream_holder { iostream io; ios vbase; };
static_assert(offsetof(cin_holder, vbase) == align_up(sizeof(istream), alignof(ios)), "cin layout");
static_assert(offsetof(cout_holder, vbase) == align_up(sizeof(ostream), alignof(ios)), "cout layout");
static_assert(offsetof(iostream_holder, vbase) == align_up(sizeof(iostream), alignof(ios)), "iostream layout");
static_assert(sizeof(cin_holder) == (size_t)align_up(sizeof(istream), alignof(ios)) + sizeof(ios), "cin stride");
static_assert(sizeof(cout_holder) == (size_t)align_up(sizeof(ostream), alignof(ios)) + sizeof(ios), "cout stride");
static_assert(sizeof(iostream_holder) == (size_t)align_up(sizeof(iostream), alignof(ios)) + sizeof(ios), "iostream stride");

#ifdef __x86_64__
cin_holder g_cin = {};
cout_holder g_cout = {}, g_cerr = {}, g_clog = {};
static filebuf g_cin_fb = {}, g_cout_fb = {}, g_cerr_fb = {}, g_clog_fb = {};
#else
struct MsvcirtLowData {
    int filebuf_sh_none;
    int filebuf_sh_read;
    int filebuf_sh_write;
    int filebuf_openprot;
    int filebuf_binary;
    int filebuf_text;
    LONG ios_adjustfield;
    LONG ios_basefield;
    LONG ios_floatfield;
    int ios_fLockcInit;
    int ios_sunk_with_stdio;
    crt_cs ios_static_lock;
    LONG ios_maxbit;
    int ios_curindex;
    LONG ios_statebuf[STATEBUF_SIZE + 1];
    int ostream_vbtable[2];
    int istream_vbtable[2];
    int iostream_vbtable_istream[2];
    int iostream_vbtable_ostream[2];
    cin_holder g_cin;
    cout_holder g_cout, g_cerr, g_clog;
    filebuf g_cin_fb, g_cout_fb, g_cerr_fb, g_clog_fb;
    const void *streambuf_vtbl[12];
    const void *filebuf_vtbl[12];
    const void *strstreambuf_vtbl[12];
    const void *stdiobuf_vtbl[12];
    const void *ios_vtbl[2];
    const void *ostream_vtbl[2];
    const void *ostream_withassign_vtbl[2];
    const void *ostrstream_vtbl[2];
    const void *ofstream_vtbl[2];
    const void *istream_vtbl[2];
    const void *istream_withassign_vtbl[2];
    const void *istrstream_vtbl[2];
    const void *ifstream_vtbl[2];
    const void *iostream_vtbl[2];
    const void *strstream_vtbl[2];
    const void *stdiostream_vtbl[2];
    const void *fstream_vtbl[2];
    const void *exception_vtbl[3];
    const void *logic_error_vtbl[3];
};
static MsvcirtLowData *g_irt_low = nullptr;
#define filebuf_sh_none          (g_irt_low->filebuf_sh_none)
#define filebuf_sh_read          (g_irt_low->filebuf_sh_read)
#define filebuf_sh_write         (g_irt_low->filebuf_sh_write)
#define filebuf_openprot         (g_irt_low->filebuf_openprot)
#define filebuf_binary           (g_irt_low->filebuf_binary)
#define filebuf_text             (g_irt_low->filebuf_text)
#define ios_adjustfield          (g_irt_low->ios_adjustfield)
#define ios_basefield            (g_irt_low->ios_basefield)
#define ios_floatfield           (g_irt_low->ios_floatfield)
#define ios_fLockcInit           (g_irt_low->ios_fLockcInit)
#define ios_sunk_with_stdio      (g_irt_low->ios_sunk_with_stdio)
#define ios_static_lock          (g_irt_low->ios_static_lock)
#define ios_maxbit               (g_irt_low->ios_maxbit)
#define ios_curindex             (g_irt_low->ios_curindex)
#define ios_statebuf             (g_irt_low->ios_statebuf)
#define ostream_vbtable          (g_irt_low->ostream_vbtable)
#define istream_vbtable          (g_irt_low->istream_vbtable)
#define iostream_vbtable_istream (g_irt_low->iostream_vbtable_istream)
#define iostream_vbtable_ostream (g_irt_low->iostream_vbtable_ostream)
#define g_cin                    (g_irt_low->g_cin)
#define g_cout                   (g_irt_low->g_cout)
#define g_cerr                   (g_irt_low->g_cerr)
#define g_clog                   (g_irt_low->g_clog)
#define g_cin_fb                 (g_irt_low->g_cin_fb)
#define g_cout_fb                (g_irt_low->g_cout_fb)
#define g_cerr_fb                (g_irt_low->g_cerr_fb)
#define g_clog_fb                (g_irt_low->g_clog_fb)
#define streambuf_vtbl           (g_irt_low->streambuf_vtbl)
#define filebuf_vtbl             (g_irt_low->filebuf_vtbl)
#define strstreambuf_vtbl        (g_irt_low->strstreambuf_vtbl)
#define stdiobuf_vtbl            (g_irt_low->stdiobuf_vtbl)
#define ios_vtbl                 (g_irt_low->ios_vtbl)
#define ostream_vtbl             (g_irt_low->ostream_vtbl)
#define ostream_withassign_vtbl  (g_irt_low->ostream_withassign_vtbl)
#define ostrstream_vtbl          (g_irt_low->ostrstream_vtbl)
#define ofstream_vtbl            (g_irt_low->ofstream_vtbl)
#define istream_vtbl             (g_irt_low->istream_vtbl)
#define istream_withassign_vtbl  (g_irt_low->istream_withassign_vtbl)
#define istrstream_vtbl          (g_irt_low->istrstream_vtbl)
#define ifstream_vtbl            (g_irt_low->ifstream_vtbl)
#define iostream_vtbl            (g_irt_low->iostream_vtbl)
#define strstream_vtbl           (g_irt_low->strstream_vtbl)
#define stdiostream_vtbl         (g_irt_low->stdiostream_vtbl)
#define fstream_vtbl             (g_irt_low->fstream_vtbl)
#define exception_vtbl           (g_irt_low->exception_vtbl)
#define logic_error_vtbl         (g_irt_low->logic_error_vtbl)
#endif

static bool is_static_fb(const void *p)
{
#ifndef __x86_64__
    if (!g_irt_low) return false;
#endif
    return p == &g_cin_fb || p == &g_cout_fb || p == &g_cerr_fb || p == &g_clog_fb;
}

/* Process-heap allocation matching msvcrt operator new / operator delete */
static void *irt_alloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }
static void irt_free(void *p) { if (p && !is_static_fb(p)) tt_heap_free(p); }

/* CRT I/O bridges into Titania's msvcrt (never host glibc FILE* or host fds) */
static int crt_sopen(const char *path, int oflag, int shflag, int pmode)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _sopen_s, int, int *, const char *, int, int, int);
    int fd = -1;
    if (!fn || fn(&fd, path, oflag, shflag, pmode) != 0) return -1;
    return fd;
}
static int crt_close(int fd)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _close, int, int);
    return fn ? fn(fd) : -1;
}
static int crt_read(int fd, void *buf, unsigned count)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _read, int, int, void *, unsigned);
    return fn ? fn(fd, buf, count) : -1;
}
static int crt_write(int fd, const void *buf, unsigned count)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _write, int, int, const void *, unsigned);
    return fn ? fn(fd, buf, count) : -1;
}
static LONG crt_lseek(int fd, LONG off, int origin)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _lseek, LONG, int, LONG, int);
    return fn ? fn(fd, off, origin) : -1;
}
static int crt_setmode(int fd, int mode)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _setmode, int, int, int);
    return fn ? fn(fd, mode) : -1;
}
/* Read-only ANSI text-mode query against msvcrt's ABI-fixed __pioinfo (never toggles _setmode). */
static bool crt_fd_is_text(int fd)
{
    constexpr int FD_BLOCK = 32, MAX_FILES = 8192;
    constexpr uint8_t WX_OPEN = 0x01, WX_TEXT = 0x80;
    constexpr int EF_UTF8 = 0x01, EF_UTF16 = 0x02;
    struct crt_ioinfo { HANDLE handle; uint8_t wxflag; char lookahead[3]; int exflag; crt_cs crit; };
    static_assert(sizeof(crt_ioinfo) == (TT_64 ? 56 : 36), "msvcrt ioinfo layout");
    if (fd < 0 || fd >= MAX_FILES) return false;
#ifdef __x86_64__
    auto *blk = (crt_ioinfo *)__atomic_load_n(&tt_crt_pioinfo[fd / FD_BLOCK], __ATOMIC_ACQUIRE);
#else
    void **tbl = __atomic_load_n(&tt_crt_pioinfo_low, __ATOMIC_ACQUIRE);
    if (!tbl) return false;
    auto *blk = (crt_ioinfo *)__atomic_load_n(&tbl[fd / FD_BLOCK], __ATOMIC_ACQUIRE);
#endif
    if (!blk) return false;
    crt_ioinfo *info = &blk[fd % FD_BLOCK];
    uint8_t wx = __atomic_load_n(&info->wxflag, __ATOMIC_RELAXED);
    if ((wx & (WX_OPEN | WX_TEXT)) != (WX_OPEN | WX_TEXT)) return false;
    return (__atomic_load_n(&info->exflag, __ATOMIC_RELAXED) & (EF_UTF8 | EF_UTF16)) == 0;
}
static int crt_fgetc(void *f)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", fgetc, int, void *);
    return fn && f ? fn(f) : IRT_EOF;
}
static int crt_fputc(int c, void *f)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", fputc, int, int, void *);
    return fn && f ? fn(c, f) : IRT_EOF;
}
static size_t crt_fread(void *buf, size_t sz, size_t cnt, void *f)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", fread, size_t, void *, size_t, size_t, void *);
    return fn && f ? fn(buf, sz, cnt, f) : 0;
}
static size_t crt_fwrite(const void *buf, size_t sz, size_t cnt, void *f)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", fwrite, size_t, const void *, size_t, size_t, void *);
    return fn && f ? fn(buf, sz, cnt, f) : 0;
}
static int crt_fseek(void *f, LONG off, int origin)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", fseek, int, void *, LONG, int);
    return fn && f ? fn(f, off, origin) : -1;
}
static LONG crt_ftell(void *f)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", ftell, LONG, void *);
    return fn && f ? fn(f) : -1;
}
static int crt_fflush(void *f)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", fflush, int, void *);
    return fn ? fn(f) : IRT_EOF;
}
static int crt_fileno(void *f)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _fileno, int, void *);
    return fn && f ? fn(f) : -1;
}
static void *crt_iob(unsigned idx)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", __acrt_iob_func, void *, unsigned);
    return fn ? fn(idx) : nullptr;
}
static int crt_printf_str(const char *s)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _write, int, int, const void *, unsigned);
    return (fn && s) ? fn(1, s, (unsigned)strlen(s)) : 0;
}

/* Vtable storage: slot 0 = RTTI Complete Object Locator, slot 1+ = virtual methods.
 * Exported ??_7*@6B@ symbols point to &*_vtbl[1]. */
#ifdef __x86_64__
const void *streambuf_vtbl[12];
const void *filebuf_vtbl[12];
const void *strstreambuf_vtbl[12];
const void *stdiobuf_vtbl[12];
const void *ios_vtbl[2];
const void *ostream_vtbl[2];
const void *ostream_withassign_vtbl[2];
const void *ostrstream_vtbl[2];
const void *ofstream_vtbl[2];
const void *istream_vtbl[2];
const void *istream_withassign_vtbl[2];
const void *istrstream_vtbl[2];
const void *ifstream_vtbl[2];
const void *iostream_vtbl[2];
const void *strstream_vtbl[2];
const void *stdiostream_vtbl[2];
const void *fstream_vtbl[2];
const void *exception_vtbl[3];
const void *logic_error_vtbl[3];
#endif

/* Forward declarations needed across classes */
static IRT_MEMBER void streambuf_setb(streambuf *self, char *ba, char *eb, int del);
static IRT_MEMBER streambuf *streambuf_setbuf(streambuf *self, char *buffer, int length);
static IRT_MEMBER void streambuf_setg(streambuf *self, char *ek, char *gp, char *eg);
static IRT_MEMBER void streambuf_setp(streambuf *self, char *pb, char *ep);
static IRT_MEMBER int streambuf_sgetc(streambuf *self);
static IRT_MEMBER int streambuf_snextc(streambuf *self);
static IRT_MEMBER filebuf *filebuf_close(filebuf *self);
static IRT_MEMBER ios *ios_assign(ios *self, const ios *rhs);
static IRT_MEMBER int ios_fail(const ios *self);
static IRT_MEMBER LONG ios_setf(ios *self, LONG flags);
static IRT_MEMBER LONG ios_setf_mask(ios *self, LONG flags, LONG mask);
static IRT_MEMBER void ios_clear(ios *self, int state);
static IRT_MEMBER void ios_init(ios *self, streambuf *sb);
static CDECL void ios_lock(ios *self);
static CDECL void ios_unlock(ios *self);
static CDECL void ios_lockc(void);
static CDECL void ios_unlockc(void);
static IRT_MEMBER ostream *ostream_flush(ostream *self);
static IRT_MEMBER ostream *ostream_assign_sb(ostream *self, streambuf *sb);
static IRT_MEMBER istream *istream_assign_sb(istream *self, streambuf *sb);
static IRT_MEMBER void istream_eatwhite(istream *self);
static IRT_MEMBER int istream_ipfx(istream *self, int need);
static IRT_MEMBER void istream_isfx(istream *self);
static IRT_MEMBER int istream_getint(istream *self, char *str);
static IRT_MEMBER int istream_getdouble(istream *self, char *str, int count);

static inline crt_cs *sb_cs(streambuf *s) { return (s && __atomic_load_n(&s->do_lock, __ATOMIC_RELAXED) < 0) ? &s->lock : nullptr; }
static inline crt_cs *ios_cs(ios *s) { return (s && __atomic_load_n(&s->do_lock, __ATOMIC_RELAXED) < 0) ? &s->lock : nullptr; }
static inline crt_cs *ios_buf_cs(ios *s) { return (s && s->sb && __atomic_load_n(&s->sb->do_lock, __ATOMIC_RELAXED) < 0) ? &s->sb->lock : nullptr; }

/* SEH/longjmp-safe Windows CRITICAL_SECTION guard for callbacks (at_end=false: LeaveCS needs owning thread TEB) */
struct ScopedCsLock {
    crt_cs *cs;
    tt::UnwindUndo undo;
    static void drop(void *p) { if (p) tt_sync_leave_cs(p); }
    __attribute__((always_inline)) explicit ScopedCsLock(crt_cs *c)
        : cs(c), undo(nullptr, drop)
    {
        if (cs) {
            tt_sync_enter_cs(cs);
            undo.held(cs);
        }
    }
    __attribute__((always_inline)) void disarm()
    {
        cs = nullptr;
        undo.end();
    }
    __attribute__((always_inline)) void unlock()
    {
        if (cs) {
            crt_cs *c = cs;
            cs = nullptr;
            undo.end();
            tt_sync_leave_cs(c);
        }
    }
    __attribute__((always_inline)) ~ScopedCsLock() { unlock(); }
    ScopedCsLock(const ScopedCsLock &) = delete;
    ScopedCsLock &operator=(const ScopedCsLock &) = delete;
};

static inline ios *ostream_get_ios(const ostream *self);
static inline ios *istream_get_ios(const istream *self);
static int ostream_opfx_impl(ostream *self, crt_cs **out_ios, crt_cs **out_buf);
static void ostream_osfx_impl(ostream *self, crt_cs *cs_ios, crt_cs *cs_buf);
static int istream_ipfx_impl(istream *self, int need, crt_cs **out_ios, crt_cs **out_buf);
static void istream_isfx_impl(istream *self, crt_cs *cs_ios, crt_cs *cs_buf);

struct ScopedOstreamPfx {
    ostream *os;
    bool ok;
    crt_cs *cs_ios;
    crt_cs *cs_buf;
    tt::UnwindUndo undo_ios;
    tt::UnwindUndo undo_buf;
    __attribute__((always_inline)) explicit ScopedOstreamPfx(ostream *s)
        : os(s), ok(false), cs_ios(nullptr), cs_buf(nullptr),
          undo_ios(nullptr, ScopedCsLock::drop), undo_buf(nullptr, ScopedCsLock::drop)
    {
        if (ostream_opfx_impl(os, &cs_ios, &cs_buf)) {
            ok = true;
            undo_ios.held(cs_ios);
            undo_buf.held(cs_buf);
        }
    }
    __attribute__((always_inline)) ~ScopedOstreamPfx()
    {
        if (ok) {
            undo_buf.end();
            undo_ios.end();
            ostream_osfx_impl(os, cs_ios, cs_buf);
        }
    }
    explicit operator bool() const { return ok; }
    ScopedOstreamPfx(const ScopedOstreamPfx &) = delete;
    ScopedOstreamPfx &operator=(const ScopedOstreamPfx &) = delete;
};

struct ScopedIstreamPfx {
    istream *is;
    bool ok;
    crt_cs *cs_ios;
    crt_cs *cs_buf;
    tt::UnwindUndo undo_ios;
    tt::UnwindUndo undo_buf;
    __attribute__((always_inline)) ScopedIstreamPfx(istream *s, int need)
        : is(s), ok(false), cs_ios(nullptr), cs_buf(nullptr),
          undo_ios(nullptr, ScopedCsLock::drop), undo_buf(nullptr, ScopedCsLock::drop)
    {
        if (istream_ipfx_impl(is, need, &cs_ios, &cs_buf)) {
            ok = true;
            undo_ios.held(cs_ios);
            undo_buf.held(cs_buf);
        }
    }
    __attribute__((always_inline)) ~ScopedIstreamPfx()
    {
        if (ok) {
            undo_buf.end();
            undo_ios.end();
            istream_isfx_impl(is, cs_ios, cs_buf);
        }
    }
    explicit operator bool() const { return ok; }
    ScopedIstreamPfx(const ScopedIstreamPfx &) = delete;
    ScopedIstreamPfx &operator=(const ScopedIstreamPfx &) = delete;
};

static inline const void *resolve_sb_slot(streambuf *sb, size_t slot)
{
    void *vtbl_raw = nullptr;
    if (!sb || !tt_peek_ptr(&sb->vtable, &vtbl_raw) || !vtbl_raw) return nullptr;
    const void *const *vtbl = (const void *const *)vtbl_raw;
    if (vtbl == &streambuf_vtbl[1] || vtbl == &filebuf_vtbl[1] ||
        vtbl == &strstreambuf_vtbl[1] || vtbl == &stdiobuf_vtbl[1])
        return vtbl[slot];
    void *fn = nullptr;
    if (!tt_peek_ptr(vtbl + slot, &fn)) return nullptr;
    return tt_code_callable(fn) ? fn : nullptr;
}

/* Virtual dispatch helpers on streambuf (dispatch through guest-visible vtable) */
static streambuf *call_sb_vdtor(streambuf *sb, unsigned flags)
{
    const void *fn = resolve_sb_slot(sb, 0);
    if (!fn) return sb;
    auto f = (streambuf *(IRT_MEMBER *)(streambuf *, unsigned))fn;
    if (tt_code_is_titania(fn)) return f(sb, flags);
    tt::AppCall ac;
    return f(sb, flags);
}
static int call_sb_sync(streambuf *sb)
{
    const void *fn = resolve_sb_slot(sb, 1);
    if (!fn) return IRT_EOF;
    auto f = (int (IRT_MEMBER *)(streambuf *))fn;
    if (tt_code_is_titania(fn)) return f(sb);
    tt::AppCall ac;
    return f(sb);
}
static streampos call_sb_seekoff(streambuf *sb, streamoff off, int dir, int mode)
{
    const void *fn = resolve_sb_slot(sb, 3);
    if (!fn) return IRT_EOF;
    auto f = (streampos (IRT_MEMBER *)(streambuf *, streamoff, int, int))fn;
    if (tt_code_is_titania(fn)) return f(sb, off, dir, mode);
    tt::AppCall ac;
    return f(sb, off, dir, mode);
}
static int call_sb_xsputn(streambuf *sb, const char *data, int len)
{
    const void *fn = resolve_sb_slot(sb, 5);
    if (!fn) return 0;
    auto f = (int (IRT_MEMBER *)(streambuf *, const char *, int))fn;
    if (tt_code_is_titania(fn)) return f(sb, data, len);
    tt::AppCall ac;
    return f(sb, data, len);
}
static int call_sb_xsgetn(streambuf *sb, char *buf, int count)
{
    const void *fn = resolve_sb_slot(sb, 6);
    if (!fn) return 0;
    auto f = (int (IRT_MEMBER *)(streambuf *, char *, int))fn;
    if (tt_code_is_titania(fn)) return f(sb, buf, count);
    tt::AppCall ac;
    return f(sb, buf, count);
}
static int call_sb_overflow(streambuf *sb, int c)
{
    const void *fn = resolve_sb_slot(sb, 7);
    if (!fn) return IRT_EOF;
    auto f = (int (IRT_MEMBER *)(streambuf *, int))fn;
    if (tt_code_is_titania(fn)) return f(sb, c);
    tt::AppCall ac;
    return f(sb, c);
}
static int call_sb_underflow(streambuf *sb)
{
    const void *fn = resolve_sb_slot(sb, 8);
    if (!fn) return IRT_EOF;
    auto f = (int (IRT_MEMBER *)(streambuf *))fn;
    if (tt_code_is_titania(fn)) return f(sb);
    tt::AppCall ac;
    return f(sb);
}
static int call_sb_pbackfail(streambuf *sb, int c)
{
    const void *fn = resolve_sb_slot(sb, 9);
    if (!fn) return IRT_EOF;
    auto f = (int (IRT_MEMBER *)(streambuf *, int))fn;
    if (tt_code_is_titania(fn)) return f(sb, c);
    tt::AppCall ac;
    return f(sb, c);
}
static int call_sb_doallocate(streambuf *sb)
{
    const void *fn = resolve_sb_slot(sb, 10);
    if (!fn) return IRT_EOF;
    auto f = (int (IRT_MEMBER *)(streambuf *))fn;
    if (tt_code_is_titania(fn)) return f(sb);
    tt::AppCall ac;
    return f(sb);
}

/* ================================================================== exception & logic_error */

static void exc_init(exc_obj *e, const void *const *vtbl, const char *name, bool copy)
{
    e->vtable = vtbl;
    e->name = name;
    e->do_free = 0;
    if (copy && name) {
        size_t n = strlen(name) + 1;
        char *s = (char *)irt_alloc(n);
        if (s) {
            memcpy(s, name, n);
            e->name = s;
            e->do_free = 1;
        } else {
            e->name = nullptr;
        }
    }
}

static inline bool irt_peek_count(const INT_PTR *ptr, INT_PTR *out)
{
    void *raw = nullptr;
    if (!tt_peek_ptr(ptr, &raw)) return false;
    INT_PTR n = (INT_PTR)(uintptr_t)raw;
    if (n < 0) return false;
    *out = n;
    return true;
}

static IRT_MEMBER exc_obj *MSVCP_exception_ctor(exc_obj *self, const char *const *name)
{
    if (!self) return nullptr;
    void *msg = nullptr;
    if (name) tt_peek_ptr(name, &msg);
    exc_init(self, &exception_vtbl[1], (const char *)msg, true);
    return self;
}

static IRT_MEMBER exc_obj *MSVCP_exception_default_ctor(exc_obj *self)
{
    if (!self) return nullptr;
    exc_init(self, &exception_vtbl[1], nullptr, false);
    return self;
}

static IRT_MEMBER exc_obj *exception_copy_ctor(exc_obj *self, const exc_obj *rhs)
{
    if (!self) return nullptr;
    if (!rhs) { exc_init(self, &exception_vtbl[1], nullptr, false); return self; }
    exc_init(self, &exception_vtbl[1], rhs->name, rhs->do_free != 0);
    return self;
}

static IRT_MEMBER void MSVCP_exception_dtor(exc_obj *self)
{
    if (!self) return;
    if (self->do_free) {
        irt_free((void *)self->name);
        self->name = nullptr;
        self->do_free = 0;
    }
}

static IRT_MEMBER exc_obj *MSVCP_exception_assign(exc_obj *self, const exc_obj *rhs)
{
    if (!self || !rhs || self == rhs) return self;
    const void *const *keep = self->vtable;
    MSVCP_exception_dtor(self);
    exc_init(self, keep, rhs->name, rhs->do_free != 0);
    return self;
}

static IRT_MEMBER const char *MSVCP_exception_what(const exc_obj *self)
{
    return (self && self->name) ? self->name : "Unknown exception";
}

static IRT_MEMBER void *MSVCP_exception_vector_dtor(exc_obj *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *count = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(count, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) MSVCP_exception_dtor(self + i);
        if (flags & 1) irt_free(count);
        return count;
    }
    MSVCP_exception_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER void *MSVCP_exception_scalar_dtor(exc_obj *self, unsigned flags)
{
    if (!self) return nullptr;
    MSVCP_exception_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER exc_obj *MSVCP_logic_error_ctor(exc_obj *self, const char *const *name)
{
    if (!self) return nullptr;
    void *msg = nullptr;
    if (name) tt_peek_ptr(name, &msg);
    exc_init(self, &logic_error_vtbl[1], (const char *)msg, true);
    return self;
}

static IRT_MEMBER exc_obj *logic_error_copy_ctor(exc_obj *self, const exc_obj *rhs)
{
    if (!self) return nullptr;
    if (!rhs) { exc_init(self, &logic_error_vtbl[1], nullptr, false); return self; }
    exc_init(self, &logic_error_vtbl[1], rhs->name, rhs->do_free != 0);
    return self;
}

static IRT_MEMBER void MSVCP_logic_error_dtor(exc_obj *self)
{
    MSVCP_exception_dtor(self);
}

static IRT_MEMBER exc_obj *MSVCP_logic_error_assign(exc_obj *self, const exc_obj *rhs)
{
    return MSVCP_exception_assign(self, rhs);
}

static IRT_MEMBER void *MSVCP_logic_error_vector_dtor(exc_obj *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *count = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(count, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) MSVCP_logic_error_dtor(self + i);
        if (flags & 1) irt_free(count);
        return count;
    }
    MSVCP_logic_error_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER void *MSVCP_logic_error_scalar_dtor(exc_obj *self, unsigned flags)
{
    if (!self) return nullptr;
    MSVCP_logic_error_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

/* ================================================================== streambuf */

static IRT_MEMBER streambuf *streambuf_reserve_ctor(streambuf *self, char *buffer, int length)
{
    if (!self) return nullptr;
    self->vtable = &streambuf_vtbl[1];
    self->allocated = 0;
    self->unbuffered = 0;
    self->stored_char = IRT_EOF;
    self->do_lock = -1;
    self->base = nullptr;
    self->ebuf = nullptr;
    streambuf_setbuf(self, buffer, length);
    streambuf_setg(self, nullptr, nullptr, nullptr);
    streambuf_setp(self, nullptr, nullptr);
    tt_sync_init_cs(&self->lock);
    return self;
}

static IRT_MEMBER streambuf *streambuf_ctor(streambuf *self)
{
    if (!self) return nullptr;
    streambuf_reserve_ctor(self, nullptr, 0);
    self->unbuffered = 0;
    return self;
}

static IRT_MEMBER streambuf *streambuf_copy_ctor(streambuf *self, const streambuf *copy)
{
    if (!self) return nullptr;
    if (copy) *self = *copy;
    else memset(self, 0, sizeof *self);
    self->vtable = &streambuf_vtbl[1];
    tt_sync_init_cs(&self->lock);
    return self;
}

static IRT_MEMBER void streambuf_dtor(streambuf *self)
{
    if (!self) return;
    if (self->allocated) {
        irt_free(self->base);
        self->allocated = 0;
        self->base = self->ebuf = nullptr;
    }
    tt_sync_delete_cs(&self->lock);
}

static IRT_MEMBER streambuf *streambuf_assign(streambuf *self, const streambuf *rhs)
{
    if (!self || self == rhs) return self;
    streambuf_dtor(self);
    return streambuf_copy_ctor(self, rhs);
}

static IRT_MEMBER streambuf *streambuf_vector_dtor(streambuf *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) streambuf_dtor(self + i);
        if (flags & 1) irt_free(ptr);
        return (streambuf *)ptr;
    }
    streambuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER streambuf *streambuf_scalar_dtor(streambuf *self, unsigned flags)
{
    if (!self) return nullptr;
    streambuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER int streambuf_doallocate(streambuf *self)
{
    if (!self) return IRT_EOF;
    char *reserve = (char *)irt_alloc(RESERVE_SIZE);
    if (!reserve) return IRT_EOF;
    streambuf_setb(self, reserve, reserve + RESERVE_SIZE, 1);
    return 1;
}

static IRT_MEMBER int streambuf_allocate(streambuf *self)
{
    if (!self) return IRT_EOF;
    if (self->base != nullptr || self->unbuffered) return 0;
    return call_sb_doallocate(self);
}

static IRT_MEMBER char *streambuf_base(const streambuf *self) { return self ? self->base : nullptr; }
static IRT_MEMBER int streambuf_blen(const streambuf *self)
{
    if (!self || (uintptr_t)self->ebuf <= (uintptr_t)self->base) return 0;
    uintptr_t d = (uintptr_t)self->ebuf - (uintptr_t)self->base;
    return d > (uintptr_t)INT_MAX ? INT_MAX : (int)d;
}
static IRT_MEMBER char *streambuf_eback(const streambuf *self) { return self ? self->eback : nullptr; }
static IRT_MEMBER char *streambuf_ebuf(const streambuf *self) { return self ? self->ebuf : nullptr; }
static IRT_MEMBER char *streambuf_egptr(const streambuf *self) { return self ? self->egptr : nullptr; }
static IRT_MEMBER char *streambuf_epptr(const streambuf *self) { return self ? self->epptr : nullptr; }
static IRT_MEMBER char *streambuf_gptr(const streambuf *self) { return self ? self->gptr : nullptr; }
static IRT_MEMBER char *streambuf_pbase(const streambuf *self) { return self ? self->pbase : nullptr; }
static IRT_MEMBER char *streambuf_pptr(const streambuf *self) { return self ? self->pptr : nullptr; }

static IRT_MEMBER void streambuf_clrlock(streambuf *self)
{
    if (!self) return;
    int cur = __atomic_load_n(&self->do_lock, __ATOMIC_RELAXED);
    while (cur <= 0 && !__atomic_compare_exchange_n(&self->do_lock, &cur, cur + 1, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

static IRT_MEMBER void streambuf_lock(streambuf *self)
{
    if (crt_cs *cs = sb_cs(self)) tt_sync_enter_cs(cs);
}

static IRT_MEMBER crt_cs *streambuf_lockptr(streambuf *self)
{
    return self ? &self->lock : nullptr;
}

static IRT_MEMBER void streambuf_gbump(streambuf *self, int count)
{
    if (self) self->gptr += count;
}

static IRT_MEMBER void streambuf_pbump(streambuf *self, int count)
{
    if (self) self->pptr += count;
}

static IRT_MEMBER int streambuf_in_avail(const streambuf *self)
{
    if (!self || (uintptr_t)self->egptr <= (uintptr_t)self->gptr) return 0;
    uintptr_t d = (uintptr_t)self->egptr - (uintptr_t)self->gptr;
    return d > (uintptr_t)INT_MAX ? INT_MAX : (int)d;
}

static IRT_MEMBER int streambuf_out_waiting(const streambuf *self)
{
    if (!self || (uintptr_t)self->pptr <= (uintptr_t)self->pbase) return 0;
    uintptr_t d = (uintptr_t)self->pptr - (uintptr_t)self->pbase;
    return d > (uintptr_t)INT_MAX ? INT_MAX : (int)d;
}

static IRT_MEMBER int streambuf_overflow(streambuf *self, int c)
{
    int rc = IRT_EOF;
    if (self) { (void)c; }
    return rc;
}

static IRT_MEMBER streampos streambuf_seekoff(streambuf *self, streamoff offset, int dir, int mode)
{
    streampos rc = IRT_EOF;
    if (self) { (void)offset; (void)dir; (void)mode; }
    return rc;
}

static IRT_MEMBER streampos streambuf_seekpos(streambuf *self, streampos pos, int mode)
{
    if (!self) return IRT_EOF;
    return call_sb_seekoff(self, pos, SEEKDIR_beg, mode);
}

static IRT_MEMBER int streambuf_pbackfail(streambuf *self, int c)
{
    if (!self) return IRT_EOF;
    if (self->eback && (uintptr_t)self->gptr > (uintptr_t)self->eback &&
        (uintptr_t)self->gptr <= (uintptr_t)self->egptr) {
        *--self->gptr = (char)c;
        return (int)(char)c;
    }
    if (call_sb_seekoff(self, -1, SEEKDIR_cur, OPENMODE_in) == IRT_EOF) return IRT_EOF;
    if (!self->unbuffered && self->egptr && (uintptr_t)self->gptr < (uintptr_t)self->egptr) {
        uintptr_t avail = (uintptr_t)self->egptr - (uintptr_t)self->gptr;
        if (avail > 1 && avail <= (uintptr_t)INT_MAX) memmove(self->gptr + 1, self->gptr, (size_t)(avail - 1));
        *self->gptr = (char)c;
    }
    return c;
}

static IRT_MEMBER void streambuf_setb(streambuf *self, char *ba, char *eb, int del)
{
    if (!self) return;
    if (self->allocated) irt_free(self->base);
    self->allocated = del;
    self->base = ba;
    self->ebuf = eb;
}

static IRT_MEMBER streambuf *streambuf_setbuf(streambuf *self, char *buffer, int length)
{
    if (!self || self->base != nullptr) return nullptr;
    if (buffer == nullptr || length <= 0 || (uintptr_t)buffer + (uintptr_t)length < (uintptr_t)buffer) {
        self->unbuffered = 1;
        self->base = self->ebuf = nullptr;
    } else {
        self->unbuffered = 0;
        self->base = buffer;
        self->ebuf = buffer + length;
    }
    return self;
}

static IRT_MEMBER void streambuf_setg(streambuf *self, char *ek, char *gp, char *eg)
{
    if (!self) return;
    self->eback = ek;
    self->gptr = gp;
    self->egptr = eg;
}

static IRT_MEMBER void streambuf_setlock(streambuf *self)
{
    if (self) __atomic_sub_fetch(&self->do_lock, 1, __ATOMIC_RELAXED);
}

static IRT_MEMBER void streambuf_setp(streambuf *self, char *pb, char *ep)
{
    if (!self) return;
    self->pbase = self->pptr = pb;
    self->epptr = ep;
}

static IRT_MEMBER int streambuf_sync(streambuf *self)
{
    if (!self) return IRT_EOF;
    return ((uintptr_t)self->gptr >= (uintptr_t)self->egptr &&
            (uintptr_t)self->pbase >= (uintptr_t)self->pptr) ? 0 : IRT_EOF;
}

static IRT_MEMBER void streambuf_unbuffered_set(streambuf *self, int buf)
{
    if (self) self->unbuffered = buf;
}

static IRT_MEMBER int streambuf_unbuffered_get(const streambuf *self)
{
    return self ? self->unbuffered : 0;
}

static IRT_MEMBER int streambuf_underflow(streambuf *self)
{
    int rc = IRT_EOF;
    if (self) { (void)self->base; }
    return rc;
}

static IRT_MEMBER void streambuf_unlock(streambuf *self)
{
    if (crt_cs *cs = sb_cs(self)) tt_sync_leave_cs(cs);
}

static IRT_MEMBER int streambuf_xsgetn(streambuf *self, char *buffer, int count)
{
    if (!self || !buffer || count <= 0) return 0;
    int copied = 0;
    if (self->unbuffered) {
        int ch = streambuf_sgetc(self);
        while (copied < count && ch != IRT_EOF) {
            buffer[copied++] = (char)ch;
            ch = streambuf_snextc(self);
        }
    } else {
        while (copied < count) {
            if (call_sb_underflow(self) == IRT_EOF)
                break;
            if ((uintptr_t)self->egptr <= (uintptr_t)self->gptr) break;
            uintptr_t avail = (uintptr_t)self->egptr - (uintptr_t)self->gptr;
            size_t want = (size_t)(count - copied);
            size_t chunk = avail < want ? (size_t)avail : want;
            memcpy(buffer + copied, self->gptr, chunk);
            self->gptr += chunk;
            copied += (int)chunk;
        }
    }
    return copied;
}

static IRT_MEMBER int streambuf_xsputn(streambuf *self, const char *data, int length)
{
    if (!self || !data || length <= 0) return 0;
    int copied = 0;
    while (copied < length) {
        if (self->unbuffered || (uintptr_t)self->pptr >= (uintptr_t)self->epptr) {
            if (call_sb_overflow(self, (unsigned char)data[copied]) == IRT_EOF)
                break;
            copied++;
        } else {
            uintptr_t avail = (uintptr_t)self->epptr - (uintptr_t)self->pptr;
            size_t want = (size_t)(length - copied);
            size_t chunk = avail < want ? (size_t)avail : want;
            memcpy(self->pptr, data + copied, chunk);
            self->pptr += chunk;
            copied += (int)chunk;
        }
    }
    return copied;
}

static IRT_MEMBER int streambuf_sgetc(streambuf *self)
{
    if (!self) return IRT_EOF;
    if (self->unbuffered) {
        if (self->stored_char == IRT_EOF)
            self->stored_char = call_sb_underflow(self);
        return self->stored_char;
    }
    return call_sb_underflow(self);
}

static IRT_MEMBER int streambuf_sputc(streambuf *self, int ch)
{
    if (!self) return IRT_EOF;
    return ((uintptr_t)self->pptr < (uintptr_t)self->epptr) ? (unsigned char)(*self->pptr++ = (char)ch) : call_sb_overflow(self, ch);
}

static IRT_MEMBER int streambuf_sgetn(streambuf *self, char *buffer, int count)
{
    return call_sb_xsgetn(self, buffer, count);
}

static IRT_MEMBER int streambuf_sputn(streambuf *self, const char *data, int length)
{
    return call_sb_xsputn(self, data, length);
}

static IRT_MEMBER int streambuf_snextc(streambuf *self)
{
    if (!self) return IRT_EOF;
    if (self->unbuffered) {
        if (self->stored_char == IRT_EOF)
            call_sb_underflow(self);
        self->stored_char = call_sb_underflow(self);
        return self->stored_char;
    }
    if ((uintptr_t)self->gptr >= (uintptr_t)self->egptr)
        call_sb_underflow(self);
    self->gptr++;
    return ((uintptr_t)self->gptr < (uintptr_t)self->egptr) ? (unsigned char)*self->gptr : call_sb_underflow(self);
}

static IRT_MEMBER int streambuf_sbumpc(streambuf *self)
{
    if (!self) return IRT_EOF;
    if (self->unbuffered) {
        int ret = self->stored_char;
        self->stored_char = IRT_EOF;
        return ret == IRT_EOF ? call_sb_underflow(self) : ret;
    }
    int ret;
    if ((uintptr_t)self->gptr < (uintptr_t)self->egptr) {
        ret = (unsigned char)*self->gptr++;
    } else {
        ret = call_sb_underflow(self);
        self->gptr++;
    }
    return ret;
}

static IRT_MEMBER void streambuf_stossc(streambuf *self)
{
    if (!self) return;
    if (self->unbuffered) {
        if (self->stored_char == IRT_EOF) call_sb_underflow(self);
        else self->stored_char = IRT_EOF;
    } else {
        if ((uintptr_t)self->gptr >= (uintptr_t)self->egptr) call_sb_underflow(self);
        if ((uintptr_t)self->gptr < (uintptr_t)self->egptr) self->gptr++;
    }
}

static IRT_MEMBER int streambuf_sputbackc(streambuf *self, char ch)
{
    if (!self) return IRT_EOF;
    /* Guard against gptr > egptr or NULL eback left by Win11 EOF gptr++ in sbumpc/snextc (H12S-8) */
    if (!self->unbuffered && self->eback &&
        (uintptr_t)self->gptr > (uintptr_t)self->eback &&
        (uintptr_t)self->gptr <= (uintptr_t)self->egptr)
        return (unsigned char)(*--self->gptr = ch);
    return call_sb_pbackfail(self, (unsigned char)ch);
}

static IRT_MEMBER void streambuf_dbp(streambuf *self)
{
    if (!self) return;
    char buf[256];
    if (self->unbuffered) {
        snprintf(buf, sizeof buf, "\nSTREAMBUF DEBUG INFO: this=%p, unbuffered\n", (void *)self);
    } else {
        snprintf(buf, sizeof buf,
                 "\nSTREAMBUF DEBUG INFO: this=%p, _fAlloc=%d\n"
                 " base()=%p, ebuf()=%p,  blen()=%d\n"
                 "pbase()=%p, pptr()=%p, epptr()=%p\n"
                 "eback()=%p, gptr()=%p, egptr()=%p\n",
                 (void *)self, self->allocated,
                 (void *)self->base, (void *)self->ebuf, streambuf_blen(self),
                 (void *)self->pbase, (void *)self->pptr, (void *)self->epptr,
                 (void *)self->eback, (void *)self->gptr, (void *)self->egptr);
    }
    crt_printf_str(buf);
}

/* ================================================================== filebuf */

static IRT_MEMBER filebuf *filebuf_copy_ctor(filebuf *self, const filebuf *copy)
{
    if (!self) return nullptr;
    if (copy) *self = *copy;
    else memset(self, 0, sizeof *self);
    self->base.vtable = &filebuf_vtbl[1];
    tt_sync_init_cs(&self->base.lock);
    return self;
}

static IRT_MEMBER filebuf *filebuf_fd_reserve_ctor(filebuf *self, filedesc fd, char *buffer, int length)
{
    if (!self) return nullptr;
    streambuf_reserve_ctor(&self->base, buffer, length);
    self->base.vtable = &filebuf_vtbl[1];
    self->fd = fd;
    self->close = 0;
    return self;
}

static IRT_MEMBER filebuf *filebuf_fd_ctor(filebuf *self, filedesc fd)
{
    if (!self) return nullptr;
    filebuf_fd_reserve_ctor(self, fd, nullptr, 0);
    self->base.unbuffered = 0;
    return self;
}

static IRT_MEMBER filebuf *filebuf_ctor(filebuf *self)
{
    return filebuf_fd_ctor(self, -1);
}

static IRT_MEMBER void filebuf_dtor(filebuf *self)
{
    if (!self) return;
    if (self->close) filebuf_close(self);
    else if (self->fd != -1) call_sb_sync(&self->base);
    streambuf_dtor(&self->base);
}

static IRT_MEMBER filebuf *filebuf_assign(filebuf *self, const filebuf *rhs)
{
    if (!self || self == rhs) return self;
    filebuf_dtor(self);
    return filebuf_copy_ctor(self, rhs);
}

static IRT_MEMBER filebuf *filebuf_vector_dtor(filebuf *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) filebuf_dtor(self + i);
        if (flags & 1) irt_free(ptr);
        return (filebuf *)ptr;
    }
    filebuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER filebuf *filebuf_scalar_dtor(filebuf *self, unsigned flags)
{
    if (!self) return nullptr;
    filebuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER filebuf *filebuf_attach(filebuf *self, filedesc fd)
{
    if (!self || self->fd != -1) return nullptr;
    ScopedCsLock lk(sb_cs(&self->base));
    self->fd = fd;
    streambuf_allocate(&self->base);
    return self;
}

static IRT_MEMBER filebuf *filebuf_close(filebuf *self)
{
    if (!self || self->fd == -1) return nullptr;
    ScopedCsLock lk(sb_cs(&self->base));
    int sync_rc = call_sb_sync(&self->base);
    int close_rc = crt_close(self->fd);
    if (close_rc == 0) {
        self->fd = -1;
        self->close = 0;
    }
    return (sync_rc == IRT_EOF || close_rc < 0) ? nullptr : self;
}

static IRT_MEMBER filedesc filebuf_fd(const filebuf *self) { return self ? self->fd : -1; }
static IRT_MEMBER int filebuf_is_open(const filebuf *self) { return self && self->fd != -1 ? 1 : 0; }

static IRT_MEMBER filebuf *filebuf_open(filebuf *self, const char *name, int mode, int protection)
{
    if (!self || !name || self->fd != -1) return nullptr;
    static const int inout_mode[4] = { -1, CRT_O_RDONLY, CRT_O_WRONLY, CRT_O_RDWR };
    static const int share_mode[4] = { CRT_SH_DENYRW, CRT_SH_DENYWR, CRT_SH_DENYRD, CRT_SH_DENYNO };

    if (mode & (OPENMODE_app | OPENMODE_trunc)) mode |= OPENMODE_out;
    int op_flags = inout_mode[mode & (OPENMODE_in | OPENMODE_out)];
    if (op_flags < 0) return nullptr;
    if (mode & OPENMODE_app) op_flags |= CRT_O_APPEND;
    if ((mode & OPENMODE_trunc) || ((mode & OPENMODE_out) && !(mode & (OPENMODE_in | OPENMODE_app | OPENMODE_ate))))
        op_flags |= CRT_O_TRUNC;
    if ((mode & OPENMODE_nocreate) && (mode & OPENMODE_noreplace)) return nullptr;
    if (!(mode & OPENMODE_nocreate)) op_flags |= CRT_O_CREAT;
    if (mode & OPENMODE_noreplace) op_flags |= CRT_O_EXCL;
    op_flags |= (mode & OPENMODE_binary) ? CRT_O_BINARY : CRT_O_TEXT;

    int sh_flags = (protection & filebuf_sh_none) ? share_mode[(protection >> 9) & 3] : CRT_SH_DENYNO;
    int fd = crt_sopen(name, op_flags, sh_flags, CRT_S_IREAD | CRT_S_IWRITE);
    if (fd < 0) return nullptr;

    ScopedCsLock lk(sb_cs(&self->base));
    self->close = 1;
    self->fd = fd;
    if ((mode & OPENMODE_ate) &&
        call_sb_seekoff(&self->base, 0, SEEKDIR_end, mode & (OPENMODE_in | OPENMODE_out)) == IRT_EOF) {
        crt_close(fd);
        self->fd = -1;
        self->close = 0;
    }
    if (self->fd != -1) streambuf_allocate(&self->base);
    return self->fd == -1 ? nullptr : self;
}

static IRT_MEMBER int filebuf_overflow(filebuf *self, int c)
{
    if (!self) return IRT_EOF;
    if (call_sb_sync(&self->base) == IRT_EOF) return IRT_EOF;
    if (self->base.unbuffered) {
        if (c == IRT_EOF) return 1;
        unsigned char ch = (unsigned char)c;
        return crt_write(self->fd, &ch, 1) == 1 ? (int)ch : IRT_EOF;
    }
    if (streambuf_allocate(&self->base) == IRT_EOF) return IRT_EOF;
    self->base.pbase = self->base.pptr = self->base.base;
    self->base.epptr = self->base.ebuf;
    if (c != IRT_EOF) {
        *self->base.pptr++ = (char)c;
        return 1;
    }
    return 1;
}

static IRT_MEMBER streampos filebuf_seekoff(filebuf *self, streamoff offset, int dir, int mode)
{
    (void)mode;
    if (!self || call_sb_sync(&self->base) == IRT_EOF) return IRT_EOF;
    return crt_lseek(self->fd, offset, dir);
}

static IRT_MEMBER streambuf *filebuf_setbuf(filebuf *self, char *buffer, int length)
{
    if (!self) return nullptr;
    if (filebuf_is_open(self) && self->base.base != nullptr) return nullptr;
    ScopedCsLock lk(sb_cs(&self->base));
    if (buffer == nullptr || length <= 0 || (uintptr_t)buffer + (uintptr_t)length < (uintptr_t)buffer) {
        self->base.unbuffered = 1;
    } else {
        streambuf_setb(&self->base, buffer, buffer + length, 0);
    }
    return &self->base;
}

static IRT_MEMBER int filebuf_setmode(filebuf *self, int mode)
{
    if (!self || self->fd == -1 || (mode != filebuf_text && mode != filebuf_binary)) return -1;
    ScopedCsLock lk(sb_cs(&self->base));
    return (call_sb_sync(&self->base) == IRT_EOF) ? -1 : crt_setmode(self->fd, mode);
}

static IRT_MEMBER int filebuf_sync(filebuf *self)
{
    if (!self || self->fd == -1) return IRT_EOF;
    if (self->base.unbuffered) return 0;

    if (self->base.pptr != nullptr && self->base.pbase != nullptr &&
        (uintptr_t)self->base.pptr > (uintptr_t)self->base.pbase) {
        uintptr_t diff = (uintptr_t)self->base.pptr - (uintptr_t)self->base.pbase;
        const char *p = self->base.pbase;
        while (diff > 0) {
            int count = diff > (uintptr_t)INT_MAX ? INT_MAX : (int)diff;
            if (crt_write(self->fd, p, (unsigned)count) != count)
                return IRT_EOF;
            p += count;
            diff -= (uintptr_t)count;
        }
    }
    self->base.pbase = self->base.pptr = self->base.epptr = nullptr;

    if (self->base.egptr != nullptr && self->base.gptr != nullptr &&
        (uintptr_t)self->base.egptr > (uintptr_t)self->base.gptr) {
        uintptr_t diff = (uintptr_t)self->base.egptr - (uintptr_t)self->base.gptr;
        if (diff > (uintptr_t)INT32_MAX) return IRT_EOF;
        LONG offset = (LONG)diff;
        if (crt_fd_is_text(self->fd)) {
            for (char *ptr = self->base.gptr; ptr < self->base.egptr; ptr++)
                if (*ptr == '\n') {
                    if (offset == INT32_MAX) return IRT_EOF;
                    offset++;
                }
        }
        if (crt_lseek(self->fd, -offset, SEEK_CUR) < 0)
            return IRT_EOF;
    }
    self->base.eback = self->base.gptr = self->base.egptr = nullptr;
    return 0;
}

static IRT_MEMBER int filebuf_underflow(filebuf *self)
{
    if (!self || self->fd == -1) return IRT_EOF;
    if (self->base.unbuffered) {
        unsigned char c = 0;
        return crt_read(self->fd, &c, 1) < 1 ? IRT_EOF : (int)c;
    }
    if ((uintptr_t)self->base.gptr >= (uintptr_t)self->base.egptr) {
        if (call_sb_sync(&self->base) == IRT_EOF) return IRT_EOF;
        if (!self->base.base && streambuf_allocate(&self->base) == IRT_EOF) return IRT_EOF;
        if (!self->base.ebuf || (uintptr_t)self->base.ebuf <= (uintptr_t)self->base.base) return IRT_EOF;
        uintptr_t diff = (uintptr_t)self->base.ebuf - (uintptr_t)self->base.base;
        int buffer_size = diff > (uintptr_t)INT_MAX ? INT_MAX : (int)diff;
        int read_bytes = crt_read(self->fd, self->base.base, (unsigned)buffer_size);
        if (read_bytes <= 0) return IRT_EOF;
        self->base.eback = self->base.gptr = self->base.base;
        self->base.egptr = self->base.base + read_bytes;
    }
    return (unsigned char)*self->base.gptr;
}

/* ================================================================== strstreambuf */

static IRT_MEMBER strstreambuf *strstreambuf_copy_ctor(strstreambuf *self, const strstreambuf *copy)
{
    if (!self) return nullptr;
    if (copy) *self = *copy;
    else memset(self, 0, sizeof *self);
    self->base.vtable = &strstreambuf_vtbl[1];
    tt_sync_init_cs(&self->base.lock);
    return self;
}

static IRT_MEMBER strstreambuf *strstreambuf_dynamic_ctor(strstreambuf *self, int length)
{
    if (!self) return nullptr;
    streambuf_ctor(&self->base);
    self->base.vtable = &strstreambuf_vtbl[1];
    self->dynamic = 1;
    self->increase = length > 0 ? length : 1;
    self->unknown = 0;
    self->constant = 0;
    self->f_alloc = nullptr;
    self->f_free = nullptr;
    return self;
}

static IRT_MEMBER strstreambuf *strstreambuf_funcs_ctor(strstreambuf *self, alloc_fn falloc, free_fn ffree)
{
    if (!self) return nullptr;
    strstreambuf_dynamic_ctor(self, 0);
    self->f_alloc = falloc;
    self->f_free = ffree;
    return self;
}

static IRT_MEMBER strstreambuf *strstreambuf_buffer_ctor(strstreambuf *self, char *buffer, int length, char *put)
{
    if (!self) return nullptr;
    char *end_buffer;
    if (length > 0) {
        end_buffer = (char *)((uintptr_t)buffer + (uintptr_t)length);
    } else if (length == 0) {
        end_buffer = buffer ? buffer + strlen(buffer) : nullptr;
    } else {
        end_buffer = (char *)(uintptr_t)-1;
    }
    streambuf_ctor(&self->base);
    streambuf_setb(&self->base, buffer, end_buffer, 0);
    if (put == nullptr) {
        streambuf_setg(&self->base, buffer, buffer, end_buffer);
    } else {
        streambuf_setg(&self->base, buffer, buffer, put);
        streambuf_setp(&self->base, put, end_buffer);
    }
    self->base.vtable = &strstreambuf_vtbl[1];
    self->dynamic = 0;
    self->increase = 0;
    self->unknown = 0;
    self->constant = 1;
    self->f_alloc = nullptr;
    self->f_free = nullptr;
    return self;
}

static IRT_MEMBER strstreambuf *strstreambuf_ubuffer_ctor(strstreambuf *self, unsigned char *buffer, int length, unsigned char *put)
{
    return strstreambuf_buffer_ctor(self, (char *)buffer, length, (char *)put);
}

static IRT_MEMBER strstreambuf *strstreambuf_ctor(strstreambuf *self)
{
    return strstreambuf_dynamic_ctor(self, 0);
}

static IRT_MEMBER void strstreambuf_dtor(strstreambuf *self)
{
    if (!self) return;
    if (self->dynamic && self->base.base) {
        char *buf = self->base.base;
        self->base.base = self->base.ebuf = nullptr;
        if (self->f_free) {
            if (tt_code_callable((const void *)self->f_free)) {
                if (tt_code_is_titania((const void *)self->f_free)) self->f_free(buf);
                else { tt::AppCall ac; self->f_free(buf); }
            }
        } else {
            irt_free(buf);
        }
    }
    streambuf_dtor(&self->base);
}

static IRT_MEMBER strstreambuf *strstreambuf_assign(strstreambuf *self, const strstreambuf *rhs)
{
    if (!self || self == rhs) return self;
    strstreambuf_dtor(self);
    return strstreambuf_copy_ctor(self, rhs);
}

static IRT_MEMBER strstreambuf *strstreambuf_vector_dtor(strstreambuf *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) strstreambuf_dtor(self + i);
        if (flags & 1) irt_free(ptr);
        return (strstreambuf *)ptr;
    }
    strstreambuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER strstreambuf *strstreambuf_scalar_dtor(strstreambuf *self, unsigned flags)
{
    if (!self) return nullptr;
    strstreambuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER int strstreambuf_doallocate(strstreambuf *self)
{
    if (!self) return IRT_EOF;
    char *prev_buffer = self->base.base;
    size_t prev_size = (prev_buffer && (uintptr_t)self->base.ebuf >= (uintptr_t)prev_buffer)
                       ? (size_t)((uintptr_t)self->base.ebuf - (uintptr_t)prev_buffer) : 0;
    size_t inc = self->increase > 0 ? (size_t)self->increase : 1u;
    if (prev_size > (size_t)INT_MAX || inc == 0 || inc > (size_t)INT_MAX - prev_size)
        return IRT_EOF;
    LONG new_size = (LONG)(prev_size + inc);
    char *new_buffer = nullptr;
    if (self->f_alloc) {
        if (!tt_code_callable((const void *)self->f_alloc)) return IRT_EOF;
        if (tt_code_is_titania((const void *)self->f_alloc)) new_buffer = (char *)self->f_alloc(new_size);
        else { tt::AppCall ac; new_buffer = (char *)self->f_alloc(new_size); }
    } else {
        new_buffer = (char *)irt_alloc((size_t)new_size);
    }
    if (!new_buffer || !tt_mem_writable(new_buffer, (size_t)new_size)) return IRT_EOF;
    bool had_prev = (prev_buffer && self->base.ebuf);
    if (had_prev) {
        size_t eback_off = self->base.egptr ? (size_t)((uintptr_t)self->base.eback - (uintptr_t)prev_buffer) : 0;
        size_t gptr_off  = self->base.egptr ? (size_t)((uintptr_t)self->base.gptr  - (uintptr_t)prev_buffer) : 0;
        size_t egptr_off = self->base.egptr ? (size_t)((uintptr_t)self->base.egptr - (uintptr_t)prev_buffer) : 0;
        size_t pbase_off = self->base.epptr ? (size_t)((uintptr_t)self->base.pbase - (uintptr_t)prev_buffer) : 0;
        size_t pptr_off  = self->base.epptr ? (size_t)((uintptr_t)self->base.pptr  - (uintptr_t)prev_buffer) : 0;
        size_t epptr_off = self->base.epptr ? (size_t)((uintptr_t)self->base.epptr - (uintptr_t)prev_buffer) : 0;
        if (prev_size > 0 && !tt_copy_guest(new_buffer, prev_buffer, prev_size)) {
            if (self->f_free) {
                if (tt_code_callable((const void *)self->f_free)) {
                    if (tt_code_is_titania((const void *)self->f_free)) self->f_free(new_buffer);
                    else { tt::AppCall ac; self->f_free(new_buffer); }
                }
            } else if (!self->f_alloc) {
                irt_free(new_buffer);
            }
            return IRT_EOF;
        }
        if (self->base.egptr) {
            self->base.eback = new_buffer + eback_off;
            self->base.gptr  = new_buffer + gptr_off;
            self->base.egptr = new_buffer + egptr_off;
        }
        if (self->base.epptr) {
            self->base.pbase = new_buffer + pbase_off;
            self->base.pptr  = new_buffer + pptr_off;
            self->base.epptr = new_buffer + epptr_off;
        }
    }
    streambuf_setb(&self->base, new_buffer, new_buffer + new_size, 0);
    if (had_prev) {
        if (self->f_free) {
            if (tt_code_callable((const void *)self->f_free)) {
                if (tt_code_is_titania((const void *)self->f_free)) self->f_free(prev_buffer);
                else { tt::AppCall ac; self->f_free(prev_buffer); }
            }
        } else {
            irt_free(prev_buffer);
        }
    }
    return 1;
}

static IRT_MEMBER void strstreambuf_freeze(strstreambuf *self, int frozen)
{
    if (self && !self->constant) self->dynamic = !frozen;
}

static IRT_MEMBER int strstreambuf_overflow(strstreambuf *self, int c)
{
    if (!self) return IRT_EOF;
    if ((uintptr_t)self->base.pptr >= (uintptr_t)self->base.epptr) {
        if (!self->dynamic || call_sb_doallocate(&self->base) == IRT_EOF)
            return IRT_EOF;
        if (!self->base.epptr)
            self->base.pbase = self->base.pptr = self->base.egptr ? self->base.egptr : self->base.base;
        self->base.epptr = self->base.ebuf;
    }
    if (c != IRT_EOF) {
        *self->base.pptr++ = (char)c;
        return 1;
    }
    return 1;
}

static IRT_MEMBER streampos strstreambuf_seekoff(strstreambuf *self, streamoff offset, int dir, int mode)
{
    if (!self || (unsigned)dir > (unsigned)SEEKDIR_end || !(mode & (OPENMODE_in | OPENMODE_out)))
        return IRT_EOF;
    streampos result = 0;
    if (mode & OPENMODE_in) {
        call_sb_underflow(&self->base);
        char *gbase[3] = { self->base.eback, self->base.gptr, self->base.egptr };
        if (!gbase[dir] || !self->base.eback) return IRT_EOF;
        uint64_t cap = (uintptr_t)self->base.egptr >= (uintptr_t)self->base.eback
                       ? (uint64_t)((uintptr_t)self->base.egptr - (uintptr_t)self->base.eback) : 0;
        uint64_t rel = (uintptr_t)gbase[dir] >= (uintptr_t)self->base.eback
                       ? (uint64_t)((uintptr_t)gbase[dir] - (uintptr_t)self->base.eback) : 0;
        if (offset < 0) {
            uint64_t neg = (uint64_t)(-(int64_t)offset);
            if (neg > rel) return IRT_EOF;
            rel -= neg;
        } else {
            uint64_t pos = (uint64_t)offset;
            if (pos > cap - rel) return IRT_EOF;
            rel += pos;
        }
        if (rel > (uint64_t)INT32_MAX) return IRT_EOF;
        self->base.gptr = self->base.eback + (size_t)rel;
        result = (streampos)rel;
    }
    if (mode & OPENMODE_out) {
        if (!self->base.epptr && call_sb_overflow(&self->base, IRT_EOF) == IRT_EOF)
            return IRT_EOF;
        char *pbase[3] = { self->base.pbase, self->base.pptr, self->base.epptr };
        if (!pbase[dir] || !self->base.pbase) return IRT_EOF;
        uint64_t cap = (uintptr_t)self->base.epptr >= (uintptr_t)self->base.pbase
                       ? (uint64_t)((uintptr_t)self->base.epptr - (uintptr_t)self->base.pbase) : 0;
        uint64_t rel = (uintptr_t)pbase[dir] >= (uintptr_t)self->base.pbase
                       ? (uint64_t)((uintptr_t)pbase[dir] - (uintptr_t)self->base.pbase) : 0;
        if (offset < 0) {
            uint64_t neg = (uint64_t)(-(int64_t)offset);
            if (neg > rel) return IRT_EOF;
            rel -= neg;
        } else {
            uint64_t pos = (uint64_t)offset;
            if (rel > (uint64_t)INT32_MAX || pos > (uint64_t)INT32_MAX - rel) return IRT_EOF;
            rel += pos;
        }
        if (rel > (uint64_t)INT32_MAX) return IRT_EOF;
        char *orig_pbase = self->base.pbase;
        if (rel > cap) {
            if (!self->dynamic) return IRT_EOF;
            uint64_t need = rel - cap;
            if (need > (uint64_t)INT_MAX) return IRT_EOF;
            if ((int64_t)rel > (int64_t)self->increase) self->increase = (int)rel;
            int rc = call_sb_doallocate(&self->base);
            if (rc == IRT_EOF) return IRT_EOF;
            self->base.epptr = self->base.ebuf;
            cap = (uintptr_t)self->base.epptr >= (uintptr_t)self->base.pbase
                  ? (uint64_t)((uintptr_t)self->base.epptr - (uintptr_t)self->base.pbase) : 0;
            if (rel > cap) return IRT_EOF;
            /* Win11 msvcirt.dll computes target pointer before doallocate() and does not rebase it. */
            self->base.pptr = (char *)((uintptr_t)orig_pbase + (uintptr_t)rel);
            return (streampos)rel;
        }
        self->base.pptr = self->base.pbase + (size_t)rel;
        result = (streampos)rel;
    }
    return result;
}

static IRT_MEMBER streambuf *strstreambuf_setbuf(strstreambuf *self, char *buffer, int length)
{
    (void)buffer;
    if (!self) return nullptr;
    if (length) self->increase = length;
    return &self->base;
}

static IRT_MEMBER char *strstreambuf_str(strstreambuf *self)
{
    if (!self) return nullptr;
    strstreambuf_freeze(self, 1);
    return self->base.base;
}

static IRT_MEMBER int strstreambuf_sync(strstreambuf *self)
{
    return self ? 0 : IRT_EOF;
}

static IRT_MEMBER int strstreambuf_underflow(strstreambuf *self)
{
    if (!self) return IRT_EOF;
    if ((uintptr_t)self->base.gptr < (uintptr_t)self->base.egptr)
        return (unsigned char)*self->base.gptr;
    if ((uintptr_t)self->base.egptr < (uintptr_t)self->base.pptr) {
        size_t goff = self->base.eback ? (size_t)((uintptr_t)self->base.gptr - (uintptr_t)self->base.eback) : 0;
        self->base.eback = self->base.base;
        self->base.gptr = self->base.base + goff;
        self->base.egptr = self->base.pptr;
    }
    return ((uintptr_t)self->base.gptr < (uintptr_t)self->base.egptr) ? (unsigned char)*self->base.gptr : IRT_EOF;
}

/* ================================================================== stdiobuf */

static IRT_MEMBER stdiobuf *stdiobuf_copy_ctor(stdiobuf *self, const stdiobuf *copy)
{
    if (!self) return nullptr;
    if (copy) *self = *copy;
    else memset(self, 0, sizeof *self);
    self->base.vtable = &stdiobuf_vtbl[1];
    tt_sync_init_cs(&self->base.lock);
    return self;
}

static IRT_MEMBER stdiobuf *stdiobuf_file_ctor(stdiobuf *self, void *file)
{
    if (!self) return nullptr;
    streambuf_reserve_ctor(&self->base, nullptr, 0);
    self->base.vtable = &stdiobuf_vtbl[1];
    self->file = file;
    return self;
}

static IRT_MEMBER void stdiobuf_dtor(stdiobuf *self)
{
    if (!self) return;
    call_sb_sync(&self->base);
    streambuf_dtor(&self->base);
}

static IRT_MEMBER stdiobuf *stdiobuf_assign(stdiobuf *self, const stdiobuf *rhs)
{
    if (!self || self == rhs) return self;
    stdiobuf_dtor(self);
    return stdiobuf_copy_ctor(self, rhs);
}

static IRT_MEMBER stdiobuf *stdiobuf_vector_dtor(stdiobuf *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) stdiobuf_dtor(self + i);
        if (flags & 1) irt_free(ptr);
        return (stdiobuf *)ptr;
    }
    stdiobuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER stdiobuf *stdiobuf_scalar_dtor(stdiobuf *self, unsigned flags)
{
    if (!self) return nullptr;
    stdiobuf_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER int stdiobuf_overflow(stdiobuf *self, int c)
{
    if (!self || !self->file) return IRT_EOF;
    if (self->base.unbuffered)
        return (c == IRT_EOF) ? 1 : crt_fputc(c, self->file);
    if (streambuf_allocate(&self->base) == IRT_EOF) return IRT_EOF;
    if (!self->base.epptr) {
        if ((uintptr_t)self->base.ebuf < (uintptr_t)self->base.base) return IRT_EOF;
        streambuf_setp(&self->base,
            self->base.base + ((uintptr_t)self->base.ebuf - (uintptr_t)self->base.base) / 2, self->base.ebuf);
    } else if ((uintptr_t)self->base.pptr > (uintptr_t)self->base.pbase) {
        size_t count = (size_t)((uintptr_t)self->base.pptr - (uintptr_t)self->base.pbase);
        if (crt_fwrite(self->base.pbase, 1, count, self->file) != count) return IRT_EOF;
        self->base.pptr = self->base.pbase;
    }
    if (c != IRT_EOF) {
        if ((uintptr_t)self->base.pbase >= (uintptr_t)self->base.epptr) return crt_fputc(c, self->file);
        *self->base.pptr++ = (char)c;
        return 1;
    }
    return 1;
}

static IRT_MEMBER int stdiobuf_pbackfail(stdiobuf *self, int c)
{
    if (!self) return IRT_EOF;
    return streambuf_pbackfail(&self->base, c);
}

static IRT_MEMBER streampos stdiobuf_seekoff(stdiobuf *self, streamoff offset, int dir, int mode)
{
    (void)mode;
    if (!self || !self->file) return IRT_EOF;
    call_sb_overflow(&self->base, IRT_EOF);
    if (crt_fseek(self->file, offset, dir)) return IRT_EOF;
    return crt_ftell(self->file);
}

static IRT_MEMBER int stdiobuf_setrwbuf(stdiobuf *self, int read_size, int write_size)
{
    if (!self || read_size < 0 || write_size < 0) return 0;
    if ((int64_t)read_size + (int64_t)write_size > INT_MAX) return 0;
    int buffer_size = read_size + write_size;
    if (!buffer_size) {
        streambuf_setb(&self->base, nullptr, nullptr, 0);
        streambuf_setg(&self->base, nullptr, nullptr, nullptr);
        streambuf_setp(&self->base, nullptr, nullptr);
        self->base.unbuffered = 1;
        return 0;
    }
    char *reserve = (char *)irt_alloc((size_t)buffer_size);
    if (!reserve) return 0;
    streambuf_setb(&self->base, reserve, reserve + buffer_size, 1);
    self->base.unbuffered = 0;
    if (read_size > 0) streambuf_setg(&self->base, reserve, reserve + read_size, reserve + read_size);
    else streambuf_setg(&self->base, nullptr, nullptr, nullptr);
    if (write_size > 0) streambuf_setp(&self->base, reserve + read_size, reserve + buffer_size);
    else streambuf_setp(&self->base, nullptr, nullptr);
    return 1;
}

static IRT_MEMBER void *stdiobuf_stdiofile(stdiobuf *self) { return self ? self->file : nullptr; }

static IRT_MEMBER int stdiobuf_sync(stdiobuf *self)
{
    if (!self || !self->file) return IRT_EOF;
    if (self->base.unbuffered) return 0;
    if (call_sb_overflow(&self->base, IRT_EOF) == IRT_EOF) return IRT_EOF;
    if ((uintptr_t)self->base.gptr < (uintptr_t)self->base.egptr) {
        int fd = crt_fileno(self->file);
        if (fd < 0) return IRT_EOF;
        uintptr_t diff = (uintptr_t)self->base.egptr - (uintptr_t)self->base.gptr;
        if (diff > (uintptr_t)INT32_MAX) return IRT_EOF;
        LONG offset = (LONG)diff;
        if (crt_fd_is_text(fd)) {
            for (char *ptr = self->base.gptr; ptr < self->base.egptr; ptr++)
                if (*ptr == '\n') {
                    if (offset == INT32_MAX) return IRT_EOF;
                    offset++;
                }
        }
        if (crt_fseek(self->file, -offset, SEEK_CUR)) return IRT_EOF;
        self->base.gptr = self->base.egptr;
    }
    return 0;
}

static IRT_MEMBER int stdiobuf_underflow(stdiobuf *self)
{
    if (!self || !self->file) return IRT_EOF;
    if (self->base.unbuffered) return crt_fgetc(self->file);
    if (streambuf_allocate(&self->base) == IRT_EOF) return IRT_EOF;
    if (!self->base.egptr) {
        if ((uintptr_t)self->base.ebuf < (uintptr_t)self->base.base) return IRT_EOF;
        char *middle = self->base.base + ((uintptr_t)self->base.ebuf - (uintptr_t)self->base.base) / 2;
        streambuf_setg(&self->base, self->base.base, middle, middle);
    }
    if ((uintptr_t)self->base.gptr >= (uintptr_t)self->base.egptr) {
        if (!self->base.eback || (uintptr_t)self->base.egptr <= (uintptr_t)self->base.eback) return IRT_EOF;
        size_t buffer_size = (size_t)((uintptr_t)self->base.egptr - (uintptr_t)self->base.eback);
        size_t read_bytes = crt_fread(self->base.eback, 1, buffer_size, self->file);
        if (read_bytes == 0) return IRT_EOF;
        memmove(self->base.egptr - read_bytes, self->base.eback, read_bytes);
        self->base.gptr = self->base.egptr - read_bytes;
    }
    return (unsigned char)*self->base.gptr++;
}

/* ================================================================== ios */

static IRT_MEMBER ios *ios_copy_ctor(ios *self, const ios *copy)
{
    if (!self) return nullptr;
    __atomic_fetch_add(&ios_fLockcInit, 1, __ATOMIC_RELAXED);
    self->vtable = &ios_vtbl[1];
    self->sb = nullptr;
    self->delbuf = 0;
    self->do_lock = -1;
    tt_sync_init_cs(&self->lock);
    return copy ? ios_assign(self, copy) : self;
}

static IRT_MEMBER ios *ios_sb_ctor(ios *self, streambuf *sb)
{
    if (!self) return nullptr;
    __atomic_fetch_add(&ios_fLockcInit, 1, __ATOMIC_RELAXED);
    self->vtable = &ios_vtbl[1];
    self->sb = sb;
    self->state = sb ? IOSTATE_goodbit : IOSTATE_badbit;
    self->special[0] = self->special[1] = self->special[2] = self->special[3] = 0;
    self->delbuf = 0;
    self->tie = nullptr;
    self->flags = 0;
    self->precision = 6;
    self->fill = ' ';
    self->width = 0;
    self->do_lock = -1;
    tt_sync_init_cs(&self->lock);
    return self;
}

static IRT_MEMBER ios *ios_ctor(ios *self) { return ios_sb_ctor(self, nullptr); }

static IRT_MEMBER void ios_dtor(ios *self)
{
    if (!self) return;
    __atomic_fetch_sub(&ios_fLockcInit, 1, __ATOMIC_RELAXED);
    if (self->delbuf && self->sb) call_sb_vdtor(self->sb, 1);
    self->sb = nullptr;
    self->state = IOSTATE_badbit;
    tt_sync_delete_cs(&self->lock);
}

static IRT_MEMBER ios *ios_assign(ios *self, const ios *rhs)
{
    if (!self || !rhs) return self;
    self->state = rhs->state;
    if (!self->sb) self->state |= IOSTATE_badbit;
    self->tie = rhs->tie;
    self->flags = rhs->flags;
    self->precision = (signed char)rhs->precision;
    self->fill = rhs->fill;
    self->width = (signed char)rhs->width;
    return self;
}

static IRT_MEMBER int ios_op_not(const ios *self) { return ios_fail(self); }
static IRT_MEMBER void *ios_op_void(const ios *self) { return ios_fail(self) ? nullptr : (void *)self; }

static IRT_MEMBER ios *ios_vector_dtor(ios *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) ios_dtor(self + i);
        if (flags & 1) irt_free(ptr);
        return (ios *)ptr;
    }
    ios_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER ios *ios_scalar_dtor(ios *self, unsigned flags)
{
    if (!self) return nullptr;
    ios_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER int ios_bad(const ios *self) { return self ? (self->state & IOSTATE_badbit) : IOSTATE_badbit; }

static CDECL LONG ios_bitalloc(void)
{
    ios_lockc();
    ios_maxbit <<= 1;
    LONG ret = ios_maxbit;
    ios_unlockc();
    return ret;
}

static IRT_MEMBER void ios_clear(ios *self, int state)
{
    if (!self) return;
    ScopedCsLock lk(ios_cs(self));
    self->state = state;
}

static CDECL void ios_clrlock(ios *self)
{
    if (!self) return;
    int cur = __atomic_load_n(&self->do_lock, __ATOMIC_RELAXED);
    while (cur <= 0 && !__atomic_compare_exchange_n(&self->do_lock, &cur, cur + 1, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    if (self->sb) streambuf_clrlock(self->sb);
}

static IRT_MEMBER void ios_delbuf_set(ios *self, int del) { if (self) self->delbuf = del; }
static IRT_MEMBER int ios_delbuf_get(const ios *self) { return self ? self->delbuf : 0; }

static CDECL ios *ios_dec(ios *self)
{
    if (self) ios_setf_mask(self, FLAGS_dec, ios_basefield);
    return self;
}

static IRT_MEMBER int ios_eof(const ios *self) { return self ? (self->state & IOSTATE_eofbit) : 0; }
static IRT_MEMBER int ios_fail(const ios *self) { return self ? (self->state & (IOSTATE_failbit | IOSTATE_badbit)) : IOSTATE_badbit; }

static IRT_MEMBER char ios_fill_set(ios *self, char fill)
{
    if (!self) return ' ';
    char prev = self->fill;
    self->fill = fill;
    return prev;
}

static IRT_MEMBER char ios_fill_get(const ios *self) { return self ? self->fill : ' '; }

static IRT_MEMBER LONG ios_flags_set(ios *self, LONG flags)
{
    if (!self) return 0;
    LONG prev = self->flags;
    self->flags = flags;
    return prev;
}

static IRT_MEMBER LONG ios_flags_get(const ios *self) { return self ? self->flags : 0; }
static IRT_MEMBER int ios_good(const ios *self) { return self && self->state == IOSTATE_goodbit ? 1 : 0; }

static CDECL ios *ios_hex(ios *self)
{
    if (self) ios_setf_mask(self, FLAGS_hex, ios_basefield);
    return self;
}

static IRT_MEMBER void ios_init(ios *self, streambuf *sb)
{
    if (!self) return;
    if (self->delbuf && self->sb) call_sb_vdtor(self->sb, 1);
    self->sb = sb;
    if (!sb) self->state |= IOSTATE_badbit;
    else self->state &= ~IOSTATE_badbit;
}

static LONG fallback_iword = 0;
static void *fallback_pword = nullptr;

static IRT_MEMBER LONG *ios_iword(const ios *self, int index)
{
    (void)self;
    if (index < 0 || index >= STATEBUF_SIZE) return &fallback_iword;
    return &ios_statebuf[index];
}

static CDECL void ios_lock(ios *self)
{
    if (crt_cs *cs = ios_cs(self)) tt_sync_enter_cs(cs);
}

static CDECL void ios_lockbuf(ios *self)
{
    if (self && self->sb) streambuf_lock(self->sb);
}

static CDECL void ios_lockc(void) { tt_sync_enter_cs(&ios_static_lock); }

static IRT_MEMBER crt_cs *ios_lockptr(ios *self) { return self ? &self->lock : nullptr; }

static CDECL ios *ios_oct(ios *self)
{
    if (self) ios_setf_mask(self, FLAGS_oct, ios_basefield);
    return self;
}

static IRT_MEMBER int ios_precision_set(ios *self, int prec)
{
    if (!self) return 0;
    int prev = self->precision;
    self->precision = prec;
    return prev;
}

static IRT_MEMBER int ios_precision_get(const ios *self) { return self ? self->precision : 0; }

static IRT_MEMBER void **ios_pword(const ios *self, int index)
{
    (void)self;
    if (index < 0 || index >= STATEBUF_SIZE) return &fallback_pword;
    /* Win11 26100 msvcirt.dll aliases pword() onto x_statebuf[] (STATEBUF_SIZE+1 avoids OOB at index 7; wave_1371). */
    return (void **)&ios_statebuf[index];
}

static IRT_MEMBER streambuf *ios_rdbuf(const ios *self) { return self ? self->sb : nullptr; }
static IRT_MEMBER int ios_rdstate(const ios *self) { return self ? self->state : IOSTATE_badbit; }

static IRT_MEMBER LONG ios_setf(ios *self, LONG flags)
{
    if (!self) return 0;
    ScopedCsLock lk(ios_cs(self));
    LONG prev = self->flags;
    self->flags |= flags;
    return prev;
}

static IRT_MEMBER LONG ios_setf_mask(ios *self, LONG flags, LONG mask)
{
    if (!self) return 0;
    ScopedCsLock lk(ios_cs(self));
    LONG prev = self->flags;
    self->flags = (self->flags & ~mask) | (flags & mask);
    return prev;
}

static CDECL void ios_setlock(ios *self)
{
    if (!self) return;
    __atomic_sub_fetch(&self->do_lock, 1, __ATOMIC_RELAXED);
    if (self->sb) streambuf_setlock(self->sb);
}

static IRT_MEMBER ostream *ios_tie_set(ios *self, ostream *ostr)
{
    if (!self) return nullptr;
    ostream *prev = self->tie;
    self->tie = ostr;
    return prev;
}

static IRT_MEMBER ostream *ios_tie_get(const ios *self) { return self ? self->tie : nullptr; }

static CDECL void ios_unlock(ios *self)
{
    if (crt_cs *cs = ios_cs(self)) tt_sync_leave_cs(cs);
}

static CDECL void ios_unlockbuf(ios *self)
{
    if (self && self->sb) streambuf_unlock(self->sb);
}

static CDECL void ios_unlockc(void) { tt_sync_leave_cs(&ios_static_lock); }

static IRT_MEMBER LONG ios_unsetf(ios *self, LONG flags)
{
    if (!self) return 0;
    ScopedCsLock lk(ios_cs(self));
    LONG prev = self->flags;
    self->flags &= ~flags;
    return prev;
}

static IRT_MEMBER int ios_width_set(ios *self, int width)
{
    if (!self) return 0;
    int prev = self->width;
    self->width = width;
    return prev;
}

static IRT_MEMBER int ios_width_get(const ios *self) { return self ? self->width : 0; }

static CDECL int ios_xalloc(void)
{
    ios_lockc();
    int ret = (ios_curindex < STATEBUF_SIZE - 1) ? ++ios_curindex : -1;
    ios_unlockc();
    return ret;
}

/* ================================================================== ostream */

static inline ios *ostream_get_ios(const ostream *self)
{
    return (self && self->vbtable) ? (ios *)((char *)self + self->vbtable[1]) : nullptr;
}
static inline ios *ostream_to_ios(const ostream *self)
{
    return (ios *)((char *)self + ostream_vbtable[1]);
}
static inline ostream *ios_to_ostream(const ios *base)
{
    return (ostream *)((char *)base - ostream_vbtable[1]);
}

static IRT_MEMBER ostream *ostream_ctor(ostream *self, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *base;
    if (virt_init) {
        self->vbtable = ostream_vbtable;
        base = ostream_get_ios(self);
        ios_ctor(base);
    } else {
        base = ostream_get_ios(self);
    }
    if (base) base->vtable = &ostream_vtbl[1];
    self->unknown = 0;
    return self;
}

static IRT_MEMBER ostream *ostream_sb_ctor(ostream *self, streambuf *sb, BOOL virt_init)
{
    if (!self) return nullptr;
    ostream_ctor(self, virt_init);
    ios_init(ostream_get_ios(self), sb);
    return self;
}

static IRT_MEMBER ostream *ostream_copy_ctor(ostream *self, const ostream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *cb = ostream_get_ios(copy);
    return ostream_sb_ctor(self, cb ? cb->sb : nullptr, virt_init);
}

static IRT_MEMBER void ostream_dtor(ios *base)
{
    if (!base) return;
    base->vtable = &ostream_vtbl[1];
}

static IRT_MEMBER ostream *ostream_assign_sb(ostream *self, streambuf *sb)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (!base) return self;
    ios_init(base, sb);
    base->state &= IOSTATE_badbit;
    base->delbuf = 0;
    base->tie = nullptr;
    base->flags = 0;
    base->precision = 6;
    base->fill = ' ';
    base->width = 0;
    return self;
}

static IRT_MEMBER ostream *ostream_assign(ostream *self, const ostream *rhs)
{
    if (!self) return nullptr;
    ios *rb = ostream_get_ios(rhs);
    return ostream_assign_sb(self, rb ? rb->sb : nullptr);
}

static IRT_MEMBER void ostream_vbase_dtor(ostream *self)
{
    if (!self) return;
    ios *base = ostream_to_ios(self);
    ostream_dtor(base);
    ios_dtor(base);
}

static IRT_MEMBER ostream *ostream_vector_dtor(ios *base, unsigned flags)
{
    if (!base) return nullptr;
    ostream *self = ios_to_ostream(base);
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        size_t stride = (size_t)ostream_vbtable[1] + sizeof(ios);
        for (INT_PTR i = n; i-- > 0;)
            ostream_vbase_dtor((ostream *)((char *)self + (size_t)i * stride));
        if (flags & 1) irt_free(ptr);
        return (ostream *)ptr;
    }
    ostream_vbase_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER ostream *ostream_scalar_dtor(ios *base, unsigned flags)
{
    if (!base) return nullptr;
    ostream *self = ios_to_ostream(base);
    ostream_vbase_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER ostream *ostream_flush(ostream *self)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (!base) return self;
    ScopedCsLock lk(ios_buf_cs(base));
    if (!base->sb || call_sb_sync(base->sb) == IRT_EOF)
        ios_clear(base, base->state | IOSTATE_failbit);
    return self;
}

static int ostream_opfx_impl(ostream *self, crt_cs **out_ios, crt_cs **out_buf)
{
    if (!self) return 0;
    ios *base = ostream_get_ios(self);
    if (!base) return 0;
    if (!ios_good(base)) {
        ios_clear(base, base->state | IOSTATE_failbit);
        return 0;
    }
    crt_cs *cs_ios = ios_cs(base);
    ScopedCsLock lk_ios(cs_ios);
    crt_cs *cs_buf = ios_buf_cs(base);
    ScopedCsLock lk_buf(cs_buf);
    if (base->tie) ostream_flush(base->tie);
    lk_buf.disarm();
    lk_ios.disarm();
    if (out_ios) *out_ios = cs_ios;
    if (out_buf) *out_buf = cs_buf;
    return 1;
}

static IRT_MEMBER int ostream_opfx(ostream *self)
{
    return ostream_opfx_impl(self, nullptr, nullptr);
}

static void ostream_osfx_impl(ostream *self, crt_cs *cs_ios, crt_cs *cs_buf)
{
    if (!self) return;
    ios *base = ostream_get_ios(self);
    if (!base) return;
    if (cs_buf) tt_sync_leave_cs(cs_buf);
    ios_width_set(base, 0);
    {
        tt::UnwindUndo undo_ios(cs_ios, ScopedCsLock::drop);
        if (base->flags & FLAGS_unitbuf) ostream_flush(self);
        if (base->flags & FLAGS_stdio) {
            crt_fflush(crt_iob(1));
            crt_fflush(crt_iob(2));
        }
        undo_ios.end();
    }
    if (cs_ios) tt_sync_leave_cs(cs_ios);
}

static IRT_MEMBER void ostream_osfx(ostream *self)
{
    if (!self) return;
    ios *base = ostream_get_ios(self);
    if (!base) return;
    ostream_osfx_impl(self, ios_cs(base), ios_buf_cs(base));
}

static IRT_MEMBER ostream *ostream_put(ostream *self, char c)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (ScopedOstreamPfx pfx(self); pfx) {
        if (!base->sb || streambuf_sputc(base->sb, (unsigned char)c) == IRT_EOF)
            base->state |= IOSTATE_badbit | IOSTATE_failbit;
    }
    return self;
}

static IRT_MEMBER ostream *ostream_seekp(ostream *self, streampos pos)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (!base) return self;
    ScopedCsLock lk(ios_buf_cs(base));
    if (!base->sb || streambuf_seekpos(base->sb, pos, OPENMODE_out) == IRT_EOF)
        ios_clear(base, base->state | IOSTATE_failbit);
    return self;
}

static IRT_MEMBER ostream *ostream_seekp_offset(ostream *self, streamoff off, int dir)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (!base) return self;
    ScopedCsLock lk(ios_buf_cs(base));
    if (!base->sb || call_sb_seekoff(base->sb, off, dir, OPENMODE_out) == IRT_EOF)
        ios_clear(base, base->state | IOSTATE_failbit);
    return self;
}

static IRT_MEMBER streampos ostream_tellp(ostream *self)
{
    if (!self) return IRT_EOF;
    ios *base = ostream_get_ios(self);
    if (!base) return IRT_EOF;
    ScopedCsLock lk(ios_buf_cs(base));
    streampos pos = base->sb ? call_sb_seekoff(base->sb, 0, SEEKDIR_cur, OPENMODE_out) : IRT_EOF;
    if (pos == IRT_EOF) ios_clear(base, base->state | IOSTATE_failbit);
    return pos;
}

static IRT_MEMBER ostream *ostream_write(ostream *self, const char *str, int count)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (ScopedOstreamPfx pfx(self); pfx) {
        if (count > 0 && (!str || !base->sb || streambuf_sputn(base->sb, str, count) != count))
            base->state |= IOSTATE_badbit | IOSTATE_failbit;
    }
    return self;
}

static ostream *ostream_writepad_len(ostream *self, const char *str1, const char *str2, int len2)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (!base || !base->sb) return self;
    int len1 = str1 ? (int)strlen(str1) : 0;
    if (len2 < 0) len2 = 0;

    if (base->flags & (FLAGS_left | FLAGS_internal)) {
        if (len1 > 0 && streambuf_sputn(base->sb, str1, len1) != len1)
            base->state |= IOSTATE_failbit | IOSTATE_badbit;
        if (!(base->flags & FLAGS_internal)) {
            if (len2 > 0 && streambuf_sputn(base->sb, str2, len2) != len2)
                base->state |= IOSTATE_failbit | IOSTATE_badbit;
        }
    }
    for (int i = len1 + len2; i < base->width; i++) {
        if (streambuf_sputc(base->sb, (unsigned char)base->fill) == IRT_EOF)
            base->state |= IOSTATE_failbit | IOSTATE_badbit;
    }
    if ((base->flags & (FLAGS_left | FLAGS_internal)) != FLAGS_left) {
        if (!(base->flags & (FLAGS_left | FLAGS_internal))) {
            if (len1 > 0 && streambuf_sputn(base->sb, str1, len1) != len1)
                base->state |= IOSTATE_failbit | IOSTATE_badbit;
        }
        if (len2 > 0 && streambuf_sputn(base->sb, str2, len2) != len2)
            base->state |= IOSTATE_failbit | IOSTATE_badbit;
    }
    return self;
}

static IRT_MEMBER ostream *ostream_writepad(ostream *self, const char *str1, const char *str2)
{
    return ostream_writepad_len(self, str1, str2, str2 ? (int)strlen(str2) : 0);
}

static ostream *ostream_internal_print_integer(ostream *ostr, int n, bool unsig, bool shrt)
{
    if (!ostr) return nullptr;
    ios *base = ostream_get_ios(ostr);
    char prefix_str[3] = { 0 };
    char number_str[32];

    if (ScopedOstreamPfx pfx(ostr); pfx) {
        unsigned int un = shrt ? (unsigned short)n : (unsigned int)n;
        int sn = shrt ? (short)n : n;
        int rc;
        if (base->flags & FLAGS_hex) {
            if (base->flags & FLAGS_showbase) {
                prefix_str[0] = '0';
                prefix_str[1] = (base->flags & FLAGS_uppercase) ? 'X' : 'x';
            }
            rc = snprintf(number_str, sizeof number_str, (base->flags & FLAGS_uppercase) ? "%X" : "%x", un);
        } else if (base->flags & FLAGS_oct) {
            if (base->flags & FLAGS_showbase) prefix_str[0] = '0';
            rc = snprintf(number_str, sizeof number_str, "%o", un);
        } else {
            if ((base->flags & FLAGS_showpos) && (unsig ? un != 0 : sn > 0)) prefix_str[0] = '+';
            rc = unsig ? snprintf(number_str, sizeof number_str, "%u", un)
                       : snprintf(number_str, sizeof number_str, "%d", sn);
        }
        if (rc > 0) ostream_writepad(ostr, prefix_str, number_str);
        else base->state |= IOSTATE_failbit;
    }
    return ostr;
}

static ostream *ostream_internal_print_float(ostream *ostr, double d, bool dbl)
{
    if (!ostr) return nullptr;
    ios *base = ostream_get_ios(ostr);
    char prefix_str[2] = { 0 };
    char number_str[64];
    char fmt[8] = { '%', '.', '*', 'f', 0 };
    int max_prec = dbl ? 15 : 6;
    int str_length = 1;

    if (ScopedOstreamPfx pfx(ostr); pfx) {
        if ((base->flags & FLAGS_showpos) && d > 0) {
            prefix_str[0] = '+';
            str_length++;
        }
        if ((base->flags & (FLAGS_scientific | FLAGS_fixed)) == FLAGS_scientific)
            fmt[3] = (base->flags & FLAGS_uppercase) ? 'E' : 'e';
        else if ((base->flags & (FLAGS_scientific | FLAGS_fixed)) != FLAGS_fixed)
            fmt[3] = (base->flags & FLAGS_uppercase) ? 'G' : 'g';
        if (base->flags & FLAGS_showpoint) {
            fmt[4] = fmt[3];
            fmt[3] = fmt[2];
            fmt[2] = fmt[1];
            fmt[1] = '#';
            fmt[5] = 0;
        }
        int prec = (base->precision >= 0 && base->precision <= max_prec) ? base->precision : max_prec;
        int n;
        if (isnan(d)) {
            n = snprintf(number_str, sizeof number_str, "%s", signbit(d) ? "-1.#IND" : "1.#QNAN");
        } else if (isinf(d)) {
            char fc = (base->flags & FLAGS_showpoint) ? fmt[4] : fmt[3];
            const char *inf_s = "1.#INF";
            if ((fc == 'g' || fc == 'G') && prec < 6)
                inf_s = prec <= 3 ? "1.#J" : (prec == 4 ? "1.#IO" : "1.#IN");
            n = snprintf(number_str, sizeof number_str, "%s%s", d < 0 ? "-" : "", inf_s);
        } else {
            n = snprintf(number_str, sizeof number_str, fmt, prec, d);
            if (char *p = strchr(number_str, '.')) *p = *crt_decimal_point(nullptr);   /* msvcrt.dll's current locale (Win11 26100: "1,5" in German) */
            /* MSVC msvcirt uses 3-digit exponents (e+001) instead of glibc's 2-digit (e+01) */
            if (n >= 4 && (size_t)n + 1 < sizeof number_str) {
                char *ep = strpbrk(number_str, "eE");
                if (ep && (ep[1] == '+' || ep[1] == '-') &&
                    ep[2] >= '0' && ep[2] <= '9' && ep[3] >= '0' && ep[3] <= '9' && ep[4] == '\0') {
                    ep[5] = '\0';
                    ep[4] = ep[3];
                    ep[3] = ep[2];
                    ep[2] = '0';
                    n++;
                }
            }
        }
        if (n < 0) {
            base->state |= IOSTATE_failbit;
        } else if (str_length + n > 24) {
            ostream_writepad(ostr, "", "");
        } else {
            ostream_writepad(ostr, prefix_str, number_str);
        }
    }
    return ostr;
}

static IRT_MEMBER ostream *ostream_print_char(ostream *self, char c)
{
    if (!self) return nullptr;
    if (ScopedOstreamPfx pfx(self); pfx)
        ostream_writepad_len(self, "", &c, 1);
    return self;
}

static IRT_MEMBER ostream *ostream_print_str(ostream *self, const char *str)
{
    if (!self) return nullptr;
    if (ScopedOstreamPfx pfx(self); pfx)
        ostream_writepad(self, "", str ? str : "");
    return self;
}

static IRT_MEMBER ostream *ostream_print_short(ostream *self, short n) { return ostream_internal_print_integer(self, n, false, true); }
static IRT_MEMBER ostream *ostream_print_unsigned_short(ostream *self, unsigned short n) { return ostream_internal_print_integer(self, n, true, true); }
static IRT_MEMBER ostream *ostream_print_int(ostream *self, int n) { return ostream_internal_print_integer(self, n, false, false); }
static IRT_MEMBER ostream *ostream_print_unsigned_int(ostream *self, unsigned int n) { return ostream_internal_print_integer(self, (int)n, true, false); }
static IRT_MEMBER ostream *ostream_print_float(ostream *self, float f) { return ostream_internal_print_float(self, (double)f, false); }
static IRT_MEMBER ostream *ostream_print_double(ostream *self, double d) { return ostream_internal_print_float(self, d, true); }

static IRT_MEMBER ostream *ostream_print_ptr(ostream *self, const void *ptr)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    char prefix_str[3] = { '0', 'x', 0 };
    char pointer_str[24];
    if (ScopedOstreamPfx pfx(self); pfx) {
        if (ptr && (base->flags & FLAGS_uppercase)) prefix_str[1] = 'X';
#ifdef __x86_64__
        int rc = snprintf(pointer_str, sizeof pointer_str, "%016llX", (unsigned long long)(uintptr_t)ptr);
#else
        int rc = snprintf(pointer_str, sizeof pointer_str, "%08X", (unsigned)(uintptr_t)ptr);
#endif
        if (rc > 0) ostream_writepad(self, prefix_str, pointer_str);
        else base->state |= IOSTATE_failbit;
    }
    return self;
}

static IRT_MEMBER ostream *ostream_print_streambuf(ostream *self, streambuf *sb)
{
    if (!self) return nullptr;
    ios *base = ostream_get_ios(self);
    if (ScopedOstreamPfx pfx(self); pfx) {
        if (sb && base->sb) {
            int c;
            while ((c = streambuf_sbumpc(sb)) != IRT_EOF) {
                if (streambuf_sputc(base->sb, c) == IRT_EOF) {
                    base->state |= IOSTATE_failbit;
                    break;
                }
            }
        }
    }
    return self;
}

static IRT_MEMBER ostream *ostream_print_manip(ostream *self, ostream *(CDECL *func)(ostream *))
{
    if (!self || !func || !tt_code_callable((const void *)func)) return self;
    if (tt_code_is_titania((const void *)func)) return func(self);
    tt::AppCall ac;
    return func(self);
}

static IRT_MEMBER ostream *ostream_print_ios_manip(ostream *self, ios *(CDECL *func)(ios *))
{
    if (self && func && tt_code_callable((const void *)func)) {
        if (tt_code_is_titania((const void *)func)) func(ostream_get_ios(self));
        else { tt::AppCall ac; func(ostream_get_ios(self)); }
    }
    return self;
}

static CDECL ostream *ostream_endl(ostream *self)
{
    if (!self) return nullptr;
    ostream_put(self, '\n');
    return ostream_flush(self);
}

static CDECL ostream *ostream_ends(ostream *self)
{
    return self ? ostream_put(self, 0) : nullptr;
}

static CDECL ostream *ostream_flush_manip(ostream *self)
{
    return self ? ostream_flush(self) : nullptr;
}

static IRT_MEMBER ostream *ostream_withassign_copy_ctor(ostream *self, const ostream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *base_copy = ostream_get_ios(copy);
    ios *base;
    if (virt_init) {
        self->vbtable = ostream_vbtable;
        base = ostream_get_ios(self);
        ios_copy_ctor(base, base_copy);
    } else {
        base = ostream_get_ios(self);
    }
    ios_init(base, base_copy ? base_copy->sb : nullptr);
    if (base) base->vtable = &ostream_withassign_vtbl[1];
    self->unknown = 0;
    return self;
}

static IRT_MEMBER ostream *ostream_withassign_sb_ctor(ostream *self, streambuf *sb, BOOL virt_init)
{
    if (!self) return nullptr;
    ostream_sb_ctor(self, sb, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) base->vtable = &ostream_withassign_vtbl[1];
    return self;
}

static IRT_MEMBER ostream *ostream_withassign_ctor(ostream *self, BOOL virt_init)
{
    if (!self) return nullptr;
    ostream_ctor(self, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) base->vtable = &ostream_withassign_vtbl[1];
    return self;
}

static ostream *ostrstream_internal_sb_ctor(ostream *self, strstreambuf *ssb, BOOL virt_init)
{
    if (ssb) ostream_sb_ctor(self, &ssb->base, virt_init);
    else ostream_ctor(self, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) {
        base->vtable = &ostrstream_vtbl[1];
        base->delbuf = ssb ? 1 : 0;
    }
    return self;
}

static IRT_MEMBER ostream *ostrstream_copy_ctor(ostream *self, const ostream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    ostream_withassign_copy_ctor(self, copy, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) base->vtable = &ostrstream_vtbl[1];
    return self;
}

static IRT_MEMBER ostream *ostrstream_buffer_ctor(ostream *self, char *buffer, int length, int mode, BOOL virt_init)
{
    if (!self) return nullptr;
    strstreambuf *ssb = (strstreambuf *)irt_alloc(sizeof(strstreambuf));
    if (!ssb) return ostrstream_internal_sb_ctor(self, nullptr, virt_init);
    strstreambuf_buffer_ctor(ssb, buffer, length, buffer);
    if (buffer && (mode & (OPENMODE_app | OPENMODE_ate)))
        ssb->base.pptr = buffer + (length > 0 ? strnlen(buffer, (size_t)length) : strlen(buffer));
    return ostrstream_internal_sb_ctor(self, ssb, virt_init);
}

static IRT_MEMBER ostream *ostrstream_ctor(ostream *self, BOOL virt_init)
{
    if (!self) return nullptr;
    strstreambuf *ssb = (strstreambuf *)irt_alloc(sizeof(strstreambuf));
    if (!ssb) return ostrstream_internal_sb_ctor(self, nullptr, virt_init);
    strstreambuf_ctor(ssb);
    return ostrstream_internal_sb_ctor(self, ssb, virt_init);
}

static IRT_MEMBER int ostrstream_pcount(const ostream *self)
{
    ios *base = ostream_get_ios(self);
    return base ? streambuf_out_waiting(base->sb) : 0;
}

static IRT_MEMBER strstreambuf *ostrstream_rdbuf(const ostream *self)
{
    ios *base = ostream_get_ios(self);
    return base ? (strstreambuf *)base->sb : nullptr;
}

static IRT_MEMBER char *ostrstream_str(ostream *self)
{
    return strstreambuf_str(ostrstream_rdbuf(self));
}

static IRT_MEMBER ostream *ofstream_copy_ctor(ostream *self, const ostream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    ostream_withassign_copy_ctor(self, copy, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) base->vtable = &ofstream_vtbl[1];
    return self;
}

static IRT_MEMBER ostream *ofstream_buffer_ctor(ostream *self, filedesc fd, char *buffer, int length, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (fb) filebuf_fd_reserve_ctor(fb, fd, buffer, length);
    ostream_sb_ctor(self, fb ? &fb->base : nullptr, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) { base->vtable = &ofstream_vtbl[1]; base->delbuf = fb ? 1 : 0; }
    return self;
}

static IRT_MEMBER ostream *ofstream_fd_ctor(ostream *self, filedesc fd, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (fb) filebuf_fd_ctor(fb, fd);
    ostream_sb_ctor(self, fb ? &fb->base : nullptr, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) { base->vtable = &ofstream_vtbl[1]; base->delbuf = fb ? 1 : 0; }
    return self;
}

static IRT_MEMBER ostream *ofstream_open_ctor(ostream *self, const char *name, int mode, int protection, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (fb) filebuf_ctor(fb);
    ostream_sb_ctor(self, fb ? &fb->base : nullptr, virt_init);
    ios *base = ostream_get_ios(self);
    if (base) {
        base->vtable = &ofstream_vtbl[1];
        base->delbuf = fb ? 1 : 0;
        if (!fb || filebuf_open(fb, name, mode | OPENMODE_out, protection) == nullptr)
            base->state |= IOSTATE_failbit;
    }
    return self;
}

static IRT_MEMBER ostream *ofstream_ctor(ostream *self, BOOL virt_init) { return ofstream_fd_ctor(self, -1, virt_init); }
static IRT_MEMBER filebuf *ofstream_rdbuf(const ostream *self) { ios *b = ostream_get_ios(self); return b ? (filebuf *)b->sb : nullptr; }
static IRT_MEMBER filedesc ofstream_fd(ostream *self) { return filebuf_fd(ofstream_rdbuf(self)); }

static IRT_MEMBER void ofstream_attach(ostream *self, filedesc fd)
{
    ios *base = ostream_get_ios(self);
    if (!base) return;
    if (filebuf_attach(ofstream_rdbuf(self), fd) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
}

static IRT_MEMBER void ofstream_close(ostream *self)
{
    ios *base = ostream_get_ios(self);
    if (!base) return;
    if (filebuf_close(ofstream_rdbuf(self)) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
    else
        ios_clear(base, IOSTATE_goodbit);
}

static IRT_MEMBER int ofstream_is_open(const ostream *self) { return filebuf_is_open(ofstream_rdbuf(self)); }

static IRT_MEMBER void ofstream_open(ostream *self, const char *name, int mode, int protection)
{
    ios *base = ostream_get_ios(self);
    if (!base) return;
    if (filebuf_open(ofstream_rdbuf(self), name, mode | OPENMODE_out, protection) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
}

static IRT_MEMBER streambuf *ofstream_setbuf(ostream *self, char *buffer, int length)
{
    ios *base = ostream_get_ios(self);
    filebuf *fb = ofstream_rdbuf(self);
    if (!base || !fb) return nullptr;
    if (filebuf_is_open(fb)) {
        ios_clear(base, base->state | IOSTATE_failbit);
        return nullptr;
    }
    return filebuf_setbuf(fb, buffer, length);
}

static IRT_MEMBER int ofstream_setmode(ostream *self, int mode) { return filebuf_setmode(ofstream_rdbuf(self), mode); }

/* ================================================================== istream */

static inline ios *istream_get_ios(const istream *self)
{
    return (self && self->vbtable) ? (ios *)((char *)self + self->vbtable[1]) : nullptr;
}
static inline ios *istream_to_ios(const istream *self)
{
    return (ios *)((char *)self + istream_vbtable[1]);
}
static inline istream *ios_to_istream(const ios *base)
{
    return (istream *)((char *)base - istream_vbtable[1]);
}

static IRT_MEMBER istream *istream_ctor(istream *self, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *base;
    if (virt_init) {
        self->vbtable = istream_vbtable;
        base = istream_get_ios(self);
        ios_ctor(base);
    } else {
        base = istream_get_ios(self);
    }
    if (base) {
        base->vtable = &istream_vtbl[1];
        base->flags |= FLAGS_skipws;
    }
    self->extract_delim = 0;
    self->count = 0;
    return self;
}

static IRT_MEMBER istream *istream_sb_ctor(istream *self, streambuf *sb, BOOL virt_init)
{
    if (!self) return nullptr;
    istream_ctor(self, virt_init);
    ios_init(istream_get_ios(self), sb);
    return self;
}

static IRT_MEMBER istream *istream_copy_ctor(istream *self, const istream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *cb = istream_get_ios(copy);
    return istream_sb_ctor(self, cb ? cb->sb : nullptr, virt_init);
}

static IRT_MEMBER void istream_dtor(ios *base)
{
    if (!base) return;
    base->vtable = &istream_vtbl[1];
}

static IRT_MEMBER istream *istream_assign_sb(istream *self, streambuf *sb)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (!base) return self;
    ios_init(base, sb);
    base->state &= IOSTATE_badbit;
    base->delbuf = 0;
    base->tie = nullptr;
    base->flags = FLAGS_skipws;
    base->precision = 6;
    base->fill = ' ';
    base->width = 0;
    self->count = 0;
    return self;
}

static IRT_MEMBER istream *istream_assign(istream *self, const istream *rhs)
{
    if (!self) return nullptr;
    ios *rb = istream_get_ios(rhs);
    return istream_assign_sb(self, rb ? rb->sb : nullptr);
}

static IRT_MEMBER void istream_vbase_dtor(istream *self)
{
    if (!self) return;
    ios *base = istream_to_ios(self);
    istream_dtor(base);
    ios_dtor(base);
}

static IRT_MEMBER istream *istream_vector_dtor(ios *base, unsigned flags)
{
    if (!base) return nullptr;
    istream *self = ios_to_istream(base);
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        size_t stride = (size_t)istream_vbtable[1] + sizeof(ios);
        for (INT_PTR i = n; i-- > 0;)
            istream_vbase_dtor((istream *)((char *)self + (size_t)i * stride));
        if (flags & 1) irt_free(ptr);
        return (istream *)ptr;
    }
    istream_vbase_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER istream *istream_scalar_dtor(ios *base, unsigned flags)
{
    if (!base) return nullptr;
    istream *self = ios_to_istream(base);
    istream_vbase_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static IRT_MEMBER void istream_eatwhite(istream *self)
{
    ios *base = istream_get_ios(self);
    if (!base || !base->sb) return;
    int c;
    {
        ScopedCsLock lk(ios_buf_cs(base));
        for (c = streambuf_sgetc(base->sb); c != IRT_EOF && isspace((unsigned char)c); c = streambuf_snextc(base->sb)) {}
    }
    if (c == IRT_EOF) ios_clear(base, base->state | IOSTATE_eofbit);
}

static IRT_MEMBER int istream_gcount(const istream *self) { return self ? self->count : 0; }

static int istream_ipfx_impl(istream *self, int need, crt_cs **out_ios, crt_cs **out_buf)
{
    if (!self) return 0;
    ios *base = istream_get_ios(self);
    if (!base) return 0;
    if (need) self->count = 0;
    if (!ios_good(base)) {
        ios_clear(base, base->state | IOSTATE_failbit);
        return 0;
    }
    crt_cs *cs_ios = ios_cs(base);
    ScopedCsLock lk_ios(cs_ios);
    crt_cs *cs_buf = ios_buf_cs(base);
    ScopedCsLock lk_buf(cs_buf);
    if (base->tie && (!need || (base->sb && streambuf_in_avail(base->sb) < need)))
        ostream_flush(base->tie);
    if ((base->flags & FLAGS_skipws) && !need) {
        istream_eatwhite(self);
        if (base->state & IOSTATE_eofbit) {
            base->state |= IOSTATE_failbit;
            return 0;
        }
    }
    lk_buf.disarm();
    lk_ios.disarm();
    if (out_ios) *out_ios = cs_ios;
    if (out_buf) *out_buf = cs_buf;
    return 1;
}

static IRT_MEMBER int istream_ipfx(istream *self, int need)
{
    return istream_ipfx_impl(self, need, nullptr, nullptr);
}

static void istream_isfx_impl(istream *self, crt_cs *cs_ios, crt_cs *cs_buf)
{
    if (!self) return;
    if (cs_buf) tt_sync_leave_cs(cs_buf);
    if (cs_ios) tt_sync_leave_cs(cs_ios);
}

static IRT_MEMBER void istream_isfx(istream *self)
{
    ios *base = istream_get_ios(self);
    if (!base) return;
    istream_isfx_impl(self, ios_cs(base), ios_buf_cs(base));
}

static IRT_MEMBER istream *istream_get_str_delim(istream *self, char *str, int count, int delim)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    int i = 0;
    if (ScopedIstreamPfx pfx(self, 1); pfx) {
        if (count > 1) {
            while (i < count - 1) {
                int ch = base->sb ? streambuf_sgetc(base->sb) : IRT_EOF;
                if (ch == IRT_EOF) {
                    base->state |= IOSTATE_eofbit;
                    if (!i) base->state |= IOSTATE_failbit;
                    break;
                }
                if (ch == delim) {
                    if (self->extract_delim) {
                        streambuf_stossc(base->sb);
                        self->count++;
                    }
                    break;
                }
                if (str) str[i] = (char)ch;
                streambuf_stossc(base->sb);
                i++;
            }
        }
        self->count += i;
    }
    if (str && count > 0) str[i] = 0;
    self->extract_delim = 0;
    return self;
}

static IRT_MEMBER istream *istream_get_str(istream *self, char *str, int count, char delim)
{
    return istream_get_str_delim(self, str, count, (unsigned char)delim);
}

static int istream_internal_get_char(istream *self, char *ch)
{
    ios *base = istream_get_ios(self);
    int ret = IRT_EOF;
    if (ScopedIstreamPfx pfx(self, 1); pfx) {
        ret = base->sb ? streambuf_sbumpc(base->sb) : IRT_EOF;
        if (ret != IRT_EOF) {
            self->count = 1;
        } else {
            base->state |= IOSTATE_eofbit;
            if (ch) base->state |= IOSTATE_failbit;
        }
        if (ch) *ch = (char)ret;
    }
    return ret;
}

static IRT_MEMBER istream *istream_get_char(istream *self, char *ch)
{
    istream_internal_get_char(self, ch);
    return self;
}

static IRT_MEMBER int istream_get(istream *self) { return istream_internal_get_char(self, nullptr); }

static IRT_MEMBER istream *istream_get_sb(istream *self, streambuf *sb, char delim)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (ScopedIstreamPfx pfx(self, 1); pfx) {
        int d = (signed char)delim;
        for (int ch = base->sb ? streambuf_sgetc(base->sb) : IRT_EOF; ch != d; ch = streambuf_snextc(base->sb)) {
            if (ch == IRT_EOF) {
                base->state |= IOSTATE_eofbit;
                break;
            }
            if (!sb || streambuf_sputc(sb, ch) == IRT_EOF)
                base->state |= IOSTATE_failbit;
            self->count++;
        }
    }
    return self;
}

static IRT_MEMBER istream *istream_getline(istream *self, char *str, int count, char delim)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    ScopedCsLock lk(ios_cs(base));
    self->extract_delim++;
    istream_get_str_delim(self, str, count, (unsigned char)delim);
    return self;
}

static IRT_MEMBER istream *istream_ignore(istream *self, int count, int delim)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    ScopedCsLock lk(ios_cs(base));
    self->extract_delim++;
    istream_get_str_delim(self, nullptr, count == INT_MAX ? INT_MAX : count + 1, delim);
    return self;
}

static IRT_MEMBER int istream_peek(istream *self)
{
    if (!self) return IRT_EOF;
    ios *base = istream_get_ios(self);
    int ret = IRT_EOF;
    if (ScopedIstreamPfx pfx(self, 1); pfx)
        ret = base->sb ? streambuf_sgetc(base->sb) : IRT_EOF;
    return ret;
}

static IRT_MEMBER istream *istream_putback(istream *self, char ch)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (ios_good(base)) {
        ScopedCsLock lk(ios_buf_cs(base));
        if (!base->sb || streambuf_sputbackc(base->sb, ch) == IRT_EOF)
            ios_clear(base, base->state | IOSTATE_failbit);
    }
    return self;
}

static IRT_MEMBER istream *istream_read(istream *self, char *str, int count)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (ScopedIstreamPfx pfx(self, 1); pfx) {
        self->count = (base->sb && str && count > 0) ? streambuf_sgetn(base->sb, str, count) : 0;
        if (self->count != count) base->state |= IOSTATE_eofbit | IOSTATE_failbit;
    }
    return self;
}

static IRT_MEMBER istream *istream_seekg(istream *self, streampos pos)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (!base) return self;
    ScopedCsLock lk(ios_buf_cs(base));
    if (!base->sb || streambuf_seekpos(base->sb, pos, OPENMODE_in) == IRT_EOF)
        ios_clear(base, base->state | IOSTATE_failbit);
    return self;
}

static IRT_MEMBER istream *istream_seekg_offset(istream *self, streamoff off, int dir)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (!base) return self;
    ScopedCsLock lk(ios_buf_cs(base));
    if (!base->sb || call_sb_seekoff(base->sb, off, dir, OPENMODE_in) == IRT_EOF)
        ios_clear(base, base->state | IOSTATE_failbit);
    return self;
}

static IRT_MEMBER int istream_sync(istream *self)
{
    if (!self) return IRT_EOF;
    ios *base = istream_get_ios(self);
    if (!base) return IRT_EOF;
    ScopedCsLock lk(ios_buf_cs(base));
    int ret = base->sb ? call_sb_sync(base->sb) : IRT_EOF;
    if (ret == IRT_EOF) ios_clear(base, base->state | IOSTATE_badbit | IOSTATE_failbit);
    return ret;
}

static IRT_MEMBER streampos istream_tellg(istream *self)
{
    if (!self) return IRT_EOF;
    ios *base = istream_get_ios(self);
    if (!base) return IRT_EOF;
    ScopedCsLock lk(ios_buf_cs(base));
    streampos pos = base->sb ? call_sb_seekoff(base->sb, 0, SEEKDIR_cur, OPENMODE_in) : IRT_EOF;
    if (pos == IRT_EOF) ios_clear(base, base->state | IOSTATE_failbit);
    return pos;
}

static bool getint_is_valid_digit(int ch, int base)
{
    if (ch < 0 || ch > 255) return false;
    if (base == 8) return ch >= '0' && ch <= '7';
    if (base == 16) return isxdigit(ch) != 0;
    return isdigit(ch) != 0;
}

static IRT_MEMBER int istream_getint(istream *self, char *str)
{
    if (!self || !str) return 0;
    ios *base = istream_get_ios(self);
    int num_base = 0, i = 0;
    bool scan_sign = true, scan_prefix = true, scan_x = false, valid_integer = false;
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        num_base = (base->flags & FLAGS_dec) ? 10 :
                   (base->flags & FLAGS_hex) ? 16 :
                   (base->flags & FLAGS_oct) ? 8 : 0;
        for (int ch = base->sb ? streambuf_sgetc(base->sb) : IRT_EOF; i < 15; ch = streambuf_snextc(base->sb)) {
            if ((ch == '+' || ch == '-') && scan_sign) {
                scan_sign = false;
            } else if ((ch == 'x' || ch == 'X') && scan_x) {
                scan_x = valid_integer = false;
                num_base = 16;
            } else if (ch == '0' && scan_prefix) {
                scan_sign = scan_prefix = false;
                scan_x = (!num_base || num_base == 16);
                valid_integer = true;
                if (!num_base) num_base = 8;
            } else if (getint_is_valid_digit(ch, num_base)) {
                scan_sign = scan_prefix = scan_x = false;
                valid_integer = true;
            } else {
                if (!valid_integer) {
                    base->state |= IOSTATE_failbit;
                    while (i > 0) {
                        if (streambuf_sputbackc(base->sb, str[--i]) == IRT_EOF)
                            base->state |= IOSTATE_badbit;
                    }
                } else if (ch == IRT_EOF) {
                    base->state |= IOSTATE_eofbit;
                    if (scan_x && !(base->flags & ios_basefield)) num_base = 0;
                }
                break;
            }
            str[i++] = (char)ch;
        }
        str[i] = 0;
    }
    return num_base;
}

static IRT_MEMBER int istream_getdouble(istream *self, char *str, int count)
{
    if (!self || !str) return -1;
    ios *base = istream_get_ios(self);
    int i = 0;
    bool scan_sign = true, scan_dot = true, scan_exp = true;
    bool valid_mantissa = false, valid_exponent = false;
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        if (count <= 0) {
            base->state |= IOSTATE_failbit;
            i = -1;
        } else {
            for (int ch = base->sb ? streambuf_sgetc(base->sb) : IRT_EOF; i < count; ch = streambuf_snextc(base->sb)) {
                if ((ch == '+' || ch == '-') && scan_sign) {
                    scan_sign = false;
                } else if (ch == '.' && scan_dot) {
                    scan_sign = scan_dot = false;
                } else if ((ch == 'e' || ch == 'E') && scan_exp) {
                    scan_sign = true;
                    scan_dot = scan_exp = false;
                } else if (ch >= 0 && ch <= 255 && isdigit(ch)) {
                    if (scan_exp) valid_mantissa = true;
                    else valid_exponent = true;
                    scan_sign = false;
                } else {
                    if (!scan_exp && !valid_exponent) {
                        if (i > 0 && streambuf_sputbackc(base->sb, str[--i]) == IRT_EOF)
                            base->state |= IOSTATE_badbit;
                    } else if (ch == IRT_EOF) {
                        base->state |= IOSTATE_eofbit;
                    }
                    if (!valid_mantissa) base->state |= IOSTATE_failbit;
                    break;
                }
                str[i++] = (char)ch;
            }
            if (i == count) {
                base->state |= IOSTATE_failbit;
                i--;
            }
            str[i] = 0;
        }
    }
    return i;
}

static IRT_MEMBER istream *istream_read_char(istream *self, char *ch)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        int ret = base->sb ? streambuf_sbumpc(base->sb) : IRT_EOF;
        if (ret == IRT_EOF) base->state |= IOSTATE_eofbit | IOSTATE_failbit;
        else if (ch) *ch = (char)ret;
    }
    return self;
}

static IRT_MEMBER istream *istream_read_str(istream *self, char *str)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    int count = 0;
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        if (str && base->sb) {
            unsigned int limit = base->width > 0 ? (unsigned int)(base->width - 1) : UINT_MAX;
            for (int ch = streambuf_sgetc(base->sb);
                 (unsigned int)count < limit && (ch == IRT_EOF || !isspace((unsigned char)ch));
                 ch = streambuf_snextc(base->sb)) {
                if (ch == IRT_EOF) {
                    base->state |= IOSTATE_eofbit;
                    break;
                }
                str[count++] = (char)ch;
            }
        }
        if (count) {
            if (str) str[count] = 0;
        } else {
            base->state |= IOSTATE_failbit;
        }
        base->width = 0;
    }
    return self;
}

static LONG istream_internal_read_integer(istream *self, LONG min_value, LONG max_value, bool set_flag)
{
    ios *base = istream_get_ios(self);
    char buffer[16] = { 0 };
    int num_base = istream_getint(self, buffer);
    errno = 0;
    long long v = strtoll(buffer, nullptr, num_base);
    if (errno == ERANGE) {
        if (set_flag) base->state |= IOSTATE_failbit;
        return v < 0 ? min_value : max_value;
    }
    if (v > max_value) { if (set_flag) base->state |= IOSTATE_failbit; return max_value; }
    if (v < min_value) { if (set_flag) base->state |= IOSTATE_failbit; return min_value; }
    return (LONG)v;
}

static ULONG istream_internal_read_unsigned_integer(istream *self, LONG min_value, ULONG max_value)
{
    ios *base = istream_get_ios(self);
    char buffer[16] = { 0 };
    int num_base = istream_getint(self, buffer);
    errno = 0;
    bool neg = buffer[0] == '-';
    if (neg) {
        if (max_value == UINT32_MAX) {
            unsigned long long mag = strtoull(buffer + 1, nullptr, num_base);
            if (errno == ERANGE || mag > (unsigned long long)UINT32_MAX) mag = UINT32_MAX;
            return (ULONG)(0u - (uint32_t)mag);
        }
        long long sv = strtoll(buffer, nullptr, num_base);
        if (errno == ERANGE || sv < (long long)min_value) {
            base->state |= IOSTATE_failbit;
            return max_value;
        }
        return (ULONG)sv;
    }
    unsigned long long v = strtoull(buffer, nullptr, num_base);
    if (errno == ERANGE || v > (unsigned long long)max_value) {
        base->state |= IOSTATE_failbit;
        return max_value;
    }
    return (ULONG)v;
}

static IRT_MEMBER istream *istream_read_short(istream *self, short *p)
{
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        short v = (short)istream_internal_read_integer(self, SHRT_MIN, SHRT_MAX, true);
        if (p) *p = v;
    }
    return self;
}

static IRT_MEMBER istream *istream_read_unsigned_short(istream *self, unsigned short *p)
{
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        unsigned short v = (unsigned short)istream_internal_read_unsigned_integer(self, SHRT_MIN, USHRT_MAX);
        if (p) *p = v;
    }
    return self;
}

static IRT_MEMBER istream *istream_read_int(istream *self, int *p)
{
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        int v = (int)istream_internal_read_integer(self, INT32_MIN, INT32_MAX, false);
        if (p) *p = v;
    }
    return self;
}

static IRT_MEMBER istream *istream_read_unsigned_int(istream *self, unsigned int *p)
{
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        unsigned int v = (unsigned int)istream_internal_read_unsigned_integer(self, INT32_MIN, UINT32_MAX);
        if (p) *p = v;
    }
    return self;
}

static IRT_MEMBER istream *istream_read_long(istream *self, LONG *p)
{
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        LONG v = istream_internal_read_integer(self, INT32_MIN, INT32_MAX, true);
        if (p) *p = v;
    }
    return self;
}

static IRT_MEMBER istream *istream_read_unsigned_long(istream *self, ULONG *p)
{
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        ULONG v = istream_internal_read_unsigned_integer(self, INT32_MIN, UINT32_MAX);
        if (p) *p = v;
    }
    return self;
}

static bool istream_internal_read_float(istream *self, int max_chars, double *out)
{
    char buffer[40] = { 0 };
    bool ok = false;
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        if (istream_getdouble(self, buffer, max_chars) > 0) {
            double v = crt_strtod(buffer, nullptr, nullptr);   /* "1.5" is 1 in German: '.' was taken, but is not the decimal point */
            if (out) *out = v;
            ok = true;
        }
    }
    return ok;
}

static IRT_MEMBER istream *istream_read_float(istream *self, float *f)
{
    double tmp = 0;
    if (istream_internal_read_float(self, 20, &tmp)) {
        if (tmp > FLT_MAX) tmp = FLT_MAX;
        else if (tmp < -FLT_MAX) tmp = -FLT_MAX;
        else if (tmp > 0 && tmp < FLT_MIN) tmp = FLT_MIN;
        else if (tmp < 0 && tmp > -FLT_MIN) tmp = -FLT_MIN;
        if (f) *f = (float)tmp;
    }
    return self;
}

static IRT_MEMBER istream *istream_read_double(istream *self, double *d)
{
    istream_internal_read_float(self, 28, d);
    return self;
}

static IRT_MEMBER istream *istream_read_long_double(istream *self, double *ld)
{
    istream_internal_read_float(self, 32, ld);
    return self;
}

static IRT_MEMBER istream *istream_read_streambuf(istream *self, streambuf *sb)
{
    if (!self) return nullptr;
    ios *base = istream_get_ios(self);
    if (ScopedIstreamPfx pfx(self, 0); pfx) {
        if (base->sb) {
            int ch;
            while ((ch = streambuf_sbumpc(base->sb)) != IRT_EOF) {
                if (!sb || streambuf_sputc(sb, ch) == IRT_EOF)
                    base->state |= IOSTATE_failbit;
            }
        }
    }
    return self;
}

static IRT_MEMBER istream *istream_read_manip(istream *self, istream *(CDECL *func)(istream *))
{
    if (!self || !func || !tt_code_callable((const void *)func)) return self;
    if (tt_code_is_titania((const void *)func)) return func(self);
    tt::AppCall ac;
    return func(self);
}

static IRT_MEMBER istream *istream_read_ios_manip(istream *self, ios *(CDECL *func)(ios *))
{
    if (self && func && tt_code_callable((const void *)func)) {
        if (tt_code_is_titania((const void *)func)) func(istream_get_ios(self));
        else { tt::AppCall ac; func(istream_get_ios(self)); }
    }
    return self;
}

static CDECL istream *istream_ws(istream *self)
{
    if (self) istream_eatwhite(self);
    return self;
}

static IRT_MEMBER istream *istream_withassign_copy_ctor(istream *self, const istream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *base_copy = istream_get_ios(copy);
    ios *base;
    if (virt_init) {
        self->vbtable = istream_vbtable;
        base = istream_get_ios(self);
        ios_copy_ctor(base, base_copy);
    } else {
        base = istream_get_ios(self);
    }
    ios_init(base, base_copy ? base_copy->sb : nullptr);
    if (base) {
        base->vtable = &istream_withassign_vtbl[1];
        base->flags |= FLAGS_skipws;
    }
    self->extract_delim = 0;
    self->count = 0;
    return self;
}

static IRT_MEMBER istream *istream_withassign_sb_ctor(istream *self, streambuf *sb, BOOL virt_init)
{
    if (!self) return nullptr;
    istream_sb_ctor(self, sb, virt_init);
    ios *base = istream_get_ios(self);
    if (base) base->vtable = &istream_withassign_vtbl[1];
    return self;
}

static IRT_MEMBER istream *istream_withassign_ctor(istream *self, BOOL virt_init)
{
    if (!self) return nullptr;
    istream_ctor(self, virt_init);
    ios *base = istream_get_ios(self);
    if (base) base->vtable = &istream_withassign_vtbl[1];
    return self;
}

static IRT_MEMBER istream *istrstream_copy_ctor(istream *self, const istream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    istream_withassign_copy_ctor(self, copy, virt_init);
    ios *base = istream_get_ios(self);
    if (base) base->vtable = &istrstream_vtbl[1];
    return self;
}

static IRT_MEMBER istream *istrstream_buffer_ctor(istream *self, char *buffer, int length, BOOL virt_init)
{
    if (!self) return nullptr;
    strstreambuf *ssb = (strstreambuf *)irt_alloc(sizeof(strstreambuf));
    if (ssb) strstreambuf_buffer_ctor(ssb, buffer, length, nullptr);
    istream_sb_ctor(self, ssb ? &ssb->base : nullptr, virt_init);
    ios *base = istream_get_ios(self);
    if (base) { base->vtable = &istrstream_vtbl[1]; base->delbuf = ssb ? 1 : 0; }
    return self;
}

static IRT_MEMBER istream *istrstream_str_ctor(istream *self, char *str, BOOL virt_init)
{
    return istrstream_buffer_ctor(self, str, 0, virt_init);
}

static IRT_MEMBER strstreambuf *istrstream_rdbuf(const istream *self)
{
    ios *base = istream_get_ios(self);
    return base ? (strstreambuf *)base->sb : nullptr;
}

static IRT_MEMBER char *istrstream_str(istream *self) { return strstreambuf_str(istrstream_rdbuf(self)); }

static IRT_MEMBER istream *ifstream_copy_ctor(istream *self, const istream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    istream_withassign_copy_ctor(self, copy, virt_init);
    ios *base = istream_get_ios(self);
    if (base) base->vtable = &ifstream_vtbl[1];
    return self;
}

static IRT_MEMBER istream *ifstream_buffer_ctor(istream *self, filedesc fd, char *buffer, int length, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (fb) filebuf_fd_reserve_ctor(fb, fd, buffer, length);
    istream_sb_ctor(self, fb ? &fb->base : nullptr, virt_init);
    ios *base = istream_get_ios(self);
    if (base) { base->vtable = &ifstream_vtbl[1]; base->delbuf = fb ? 1 : 0; }
    return self;
}

static IRT_MEMBER istream *ifstream_fd_ctor(istream *self, filedesc fd, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (fb) filebuf_fd_ctor(fb, fd);
    istream_sb_ctor(self, fb ? &fb->base : nullptr, virt_init);
    ios *base = istream_get_ios(self);
    if (base) { base->vtable = &ifstream_vtbl[1]; base->delbuf = fb ? 1 : 0; }
    return self;
}

static IRT_MEMBER istream *ifstream_open_ctor(istream *self, const char *name, int mode, int protection, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (fb) filebuf_ctor(fb);
    istream_sb_ctor(self, fb ? &fb->base : nullptr, virt_init);
    ios *base = istream_get_ios(self);
    if (base) {
        base->vtable = &ifstream_vtbl[1];
        base->delbuf = fb ? 1 : 0;
        if (!fb || filebuf_open(fb, name, mode | OPENMODE_in, protection) == nullptr)
            base->state |= IOSTATE_failbit;
    }
    return self;
}

static IRT_MEMBER istream *ifstream_ctor(istream *self, BOOL virt_init) { return ifstream_fd_ctor(self, -1, virt_init); }
static IRT_MEMBER filebuf *ifstream_rdbuf(const istream *self) { ios *b = istream_get_ios(self); return b ? (filebuf *)b->sb : nullptr; }
static IRT_MEMBER filedesc ifstream_fd(istream *self) { return filebuf_fd(ifstream_rdbuf(self)); }

static IRT_MEMBER void ifstream_attach(istream *self, filedesc fd)
{
    ios *base = istream_get_ios(self);
    if (!base) return;
    if (filebuf_attach(ifstream_rdbuf(self), fd) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
}

static IRT_MEMBER void ifstream_close(istream *self)
{
    ios *base = istream_get_ios(self);
    if (!base) return;
    if (filebuf_close(ifstream_rdbuf(self)) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
    else
        ios_clear(base, IOSTATE_goodbit);
}

static IRT_MEMBER int ifstream_is_open(const istream *self) { return filebuf_is_open(ifstream_rdbuf(self)); }

static IRT_MEMBER void ifstream_open(istream *self, const char *name, int mode, int protection)
{
    ios *base = istream_get_ios(self);
    if (!base) return;
    if (filebuf_open(ifstream_rdbuf(self), name, mode | OPENMODE_in, protection) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
}

static IRT_MEMBER streambuf *ifstream_setbuf(istream *self, char *buffer, int length)
{
    ios *base = istream_get_ios(self);
    filebuf *fb = ifstream_rdbuf(self);
    if (!base || !fb) return nullptr;
    if (filebuf_is_open(fb)) {
        ios_clear(base, base->state | IOSTATE_failbit);
        return nullptr;
    }
    return filebuf_setbuf(fb, buffer, length);
}

static IRT_MEMBER int ifstream_setmode(istream *self, int mode) { return filebuf_setmode(ifstream_rdbuf(self), mode); }

/* ================================================================== iostream, strstream, stdiostream, fstream */

static inline ios *iostream_to_ios(const iostream *self)
{
    return (ios *)((char *)self + iostream_vbtable_istream[1]);
}
static inline iostream *ios_to_iostream(const ios *base)
{
    return (iostream *)((char *)base - iostream_vbtable_istream[1]);
}

static IRT_MEMBER iostream *iostream_ctor(iostream *self, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *base;
    if (virt_init) {
        self->base1.vbtable = iostream_vbtable_istream;
        self->base2.vbtable = iostream_vbtable_ostream;
        base = istream_get_ios(&self->base1);
        ios_ctor(base);
    } else {
        base = istream_get_ios(&self->base1);
    }
    istream_ctor(&self->base1, FALSE);
    ostream_ctor(&self->base2, FALSE);
    if (base) base->vtable = &iostream_vtbl[1];
    return self;
}

static IRT_MEMBER iostream *iostream_sb_ctor(iostream *self, streambuf *sb, BOOL virt_init)
{
    if (!self) return nullptr;
    iostream_ctor(self, virt_init);
    ios_init(istream_get_ios(&self->base1), sb);
    return self;
}

static IRT_MEMBER iostream *iostream_copy_ctor(iostream *self, const iostream *copy, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *cb = copy ? istream_get_ios(&copy->base1) : nullptr;
    return iostream_sb_ctor(self, cb ? cb->sb : nullptr, virt_init);
}

static IRT_MEMBER void iostream_dtor(ios *base)
{
    if (!base) return;
    ostream_dtor(base);
    istream_dtor(base);
}

static IRT_MEMBER iostream *iostream_assign_sb(iostream *self, streambuf *sb)
{
    if (!self) return nullptr;
    self->base1.count = 0;
    ostream_assign_sb(&self->base2, sb);
    return self;
}

static IRT_MEMBER iostream *iostream_assign(iostream *self, const iostream *rhs)
{
    if (!self) return nullptr;
    ios *rb = rhs ? istream_get_ios(&rhs->base1) : nullptr;
    return iostream_assign_sb(self, rb ? rb->sb : nullptr);
}

static IRT_MEMBER void iostream_vbase_dtor(iostream *self)
{
    if (!self) return;
    ios *base = iostream_to_ios(self);
    iostream_dtor(base);
    ios_dtor(base);
}

static IRT_MEMBER iostream *iostream_vector_dtor(ios *base, unsigned flags)
{
    if (!base) return nullptr;
    iostream *self = ios_to_iostream(base);
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        size_t stride = (size_t)iostream_vbtable_istream[1] + sizeof(ios);
        for (INT_PTR i = n; i-- > 0;)
            iostream_vbase_dtor((iostream *)((char *)self + (size_t)i * stride));
        if (flags & 1) irt_free(ptr);
        return (iostream *)ptr;
    }
    iostream_vbase_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER iostream *iostream_scalar_dtor(ios *base, unsigned flags)
{
    if (!base) return nullptr;
    iostream *self = ios_to_iostream(base);
    iostream_vbase_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static iostream *iostream_internal_copy_ctor(iostream *self, const iostream *copy, const void *const *vtbl, BOOL virt_init)
{
    if (!self) return nullptr;
    ios *base_copy = copy ? istream_get_ios(&copy->base1) : nullptr;
    ios *base;
    if (virt_init) {
        self->base1.vbtable = iostream_vbtable_istream;
        self->base2.vbtable = iostream_vbtable_ostream;
        base = istream_get_ios(&self->base1);
        ios_copy_ctor(base, base_copy);
    } else {
        base = istream_get_ios(&self->base1);
    }
    ios_init(base, base_copy ? base_copy->sb : nullptr);
    istream_ctor(&self->base1, FALSE);
    ostream_ctor(&self->base2, FALSE);
    if (base) base->vtable = vtbl;
    return self;
}

static iostream *iostream_internal_sb_ctor(iostream *self, streambuf *sb, const void *const *vtbl, BOOL virt_init)
{
    iostream_ctor(self, virt_init);
    ios *base = istream_get_ios(&self->base1);
    if (base) {
        if (sb) ios_init(base, sb);
        else base->state |= IOSTATE_badbit;
        base->vtable = vtbl;
        base->delbuf = sb ? 1 : 0;
    }
    return self;
}

static IRT_MEMBER iostream *strstream_copy_ctor(iostream *self, const iostream *copy, BOOL virt_init)
{
    return iostream_internal_copy_ctor(self, copy, &strstream_vtbl[1], virt_init);
}

static IRT_MEMBER iostream *strstream_buffer_ctor(iostream *self, char *buffer, int length, int mode, BOOL virt_init)
{
    if (!self) return nullptr;
    strstreambuf *ssb = (strstreambuf *)irt_alloc(sizeof(strstreambuf));
    if (!ssb) return iostream_internal_sb_ctor(self, nullptr, &strstream_vtbl[1], virt_init);
    strstreambuf_buffer_ctor(ssb, buffer, length, buffer);
    if (buffer && (mode & OPENMODE_out) && (mode & (OPENMODE_app | OPENMODE_ate)))
        ssb->base.pptr = buffer + (length > 0 ? strnlen(buffer, (size_t)length) : strlen(buffer));
    return iostream_internal_sb_ctor(self, &ssb->base, &strstream_vtbl[1], virt_init);
}

static IRT_MEMBER iostream *strstream_ctor(iostream *self, BOOL virt_init)
{
    if (!self) return nullptr;
    strstreambuf *ssb = (strstreambuf *)irt_alloc(sizeof(strstreambuf));
    if (!ssb) return iostream_internal_sb_ctor(self, nullptr, &strstream_vtbl[1], virt_init);
    strstreambuf_ctor(ssb);
    return iostream_internal_sb_ctor(self, &ssb->base, &strstream_vtbl[1], virt_init);
}

static IRT_MEMBER int strstream_pcount(const iostream *self)
{
    ios *base = self ? istream_get_ios(&self->base1) : nullptr;
    return base ? streambuf_out_waiting(base->sb) : 0;
}

static IRT_MEMBER strstreambuf *strstream_rdbuf(const iostream *self)
{
    ios *base = self ? istream_get_ios(&self->base1) : nullptr;
    return base ? (strstreambuf *)base->sb : nullptr;
}

static IRT_MEMBER char *strstream_str(iostream *self) { return strstreambuf_str(strstream_rdbuf(self)); }

static IRT_MEMBER iostream *stdiostream_copy_ctor(iostream *self, const iostream *copy, BOOL virt_init)
{
    return iostream_internal_copy_ctor(self, copy, &stdiostream_vtbl[1], virt_init);
}

static IRT_MEMBER iostream *stdiostream_file_ctor(iostream *self, void *file, BOOL virt_init)
{
    if (!self) return nullptr;
    stdiobuf *stb = (stdiobuf *)irt_alloc(sizeof(stdiobuf));
    if (!stb) return iostream_internal_sb_ctor(self, nullptr, &stdiostream_vtbl[1], virt_init);
    stdiobuf_file_ctor(stb, file);
    return iostream_internal_sb_ctor(self, &stb->base, &stdiostream_vtbl[1], virt_init);
}

static IRT_MEMBER stdiobuf *stdiostream_rdbuf(const iostream *self)
{
    ios *base = self ? istream_get_ios(&self->base1) : nullptr;
    return base ? (stdiobuf *)base->sb : nullptr;
}

static IRT_MEMBER iostream *fstream_copy_ctor(iostream *self, const iostream *copy, BOOL virt_init)
{
    return iostream_internal_copy_ctor(self, copy, &fstream_vtbl[1], virt_init);
}

static IRT_MEMBER iostream *fstream_buffer_ctor(iostream *self, filedesc fd, char *buffer, int length, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (!fb) return iostream_internal_sb_ctor(self, nullptr, &fstream_vtbl[1], virt_init);
    filebuf_fd_reserve_ctor(fb, fd, buffer, length);
    return iostream_internal_sb_ctor(self, &fb->base, &fstream_vtbl[1], virt_init);
}

static IRT_MEMBER iostream *fstream_fd_ctor(iostream *self, filedesc fd, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (!fb) return iostream_internal_sb_ctor(self, nullptr, &fstream_vtbl[1], virt_init);
    filebuf_fd_ctor(fb, fd);
    return iostream_internal_sb_ctor(self, &fb->base, &fstream_vtbl[1], virt_init);
}

static IRT_MEMBER iostream *fstream_open_ctor(iostream *self, const char *name, int mode, int protection, BOOL virt_init)
{
    if (!self) return nullptr;
    filebuf *fb = (filebuf *)irt_alloc(sizeof(filebuf));
    if (fb) filebuf_ctor(fb);
    iostream_internal_sb_ctor(self, fb ? &fb->base : nullptr, &fstream_vtbl[1], virt_init);
    ios *base = istream_get_ios(&self->base1);
    if (base && (!fb || filebuf_open(fb, name, mode, protection) == nullptr))
        base->state |= IOSTATE_failbit;
    return self;
}

static IRT_MEMBER iostream *fstream_ctor(iostream *self, BOOL virt_init) { return fstream_fd_ctor(self, -1, virt_init); }
static IRT_MEMBER filebuf *fstream_rdbuf(const iostream *self) { ios *b = self ? istream_get_ios(&self->base1) : nullptr; return b ? (filebuf *)b->sb : nullptr; }
static IRT_MEMBER filedesc fstream_fd(iostream *self) { return filebuf_fd(fstream_rdbuf(self)); }

static IRT_MEMBER void fstream_attach(iostream *self, filedesc fd)
{
    ios *base = self ? istream_get_ios(&self->base1) : nullptr;
    if (!base) return;
    if (filebuf_attach(fstream_rdbuf(self), fd) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
}

static IRT_MEMBER void fstream_close(iostream *self)
{
    ios *base = self ? istream_get_ios(&self->base1) : nullptr;
    if (!base) return;
    if (filebuf_close(fstream_rdbuf(self)) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
    else
        ios_clear(base, IOSTATE_goodbit);
}

static IRT_MEMBER int fstream_is_open(const iostream *self) { return filebuf_is_open(fstream_rdbuf(self)); }

static IRT_MEMBER void fstream_open(iostream *self, const char *name, int mode, int protection)
{
    ios *base = self ? istream_get_ios(&self->base1) : nullptr;
    if (!base) return;
    if (filebuf_open(fstream_rdbuf(self), name, mode, protection) == nullptr)
        ios_clear(base, base->state | IOSTATE_failbit);
}

static IRT_MEMBER streambuf *fstream_setbuf(iostream *self, char *buffer, int length)
{
    ios *base = self ? istream_get_ios(&self->base1) : nullptr;
    filebuf *fb = fstream_rdbuf(self);
    if (!base || !fb) return nullptr;
    if (filebuf_is_open(fb)) {
        ios_clear(base, base->state | IOSTATE_failbit);
        return nullptr;
    }
    return filebuf_setbuf(fb, buffer, length);
}

static IRT_MEMBER int fstream_setmode(iostream *self, int mode) { return filebuf_setmode(fstream_rdbuf(self), mode); }

/* ================================================================== Iostream_init, sync_with_stdio, _mtlock */

static IRT_MEMBER void *Iostream_init_ios_ctor(void *self, ios *obj, int n)
{
    if (obj) {
        obj->delbuf = 1;
        if (n >= 0) {
            obj->tie = &g_cout.os;
            if (n > 0) ios_setf(obj, FLAGS_unitbuf);
        }
    }
    __atomic_fetch_add(&iostream_init_refs, 1, __ATOMIC_RELAXED);
    return self;
}

static IRT_MEMBER void *Iostream_init_ctor(void *self)
{
    __atomic_fetch_add(&iostream_init_refs, 1, __ATOMIC_RELAXED);
    return self;
}

static IRT_MEMBER void Iostream_init_dtor(void *self)
{
    if (self) __atomic_fetch_sub(&iostream_init_refs, 1, __ATOMIC_RELAXED);
}

static IRT_MEMBER void *Iostream_init_assign(void *self, const void *rhs)
{
    (void)rhs;
    return self;
}

#ifndef __x86_64__
static IRT_MEMBER void *Iostream_init_vector_dtor(void *self, unsigned flags)
{
    if (!self) return nullptr;
    if (flags & 2) {
        INT_PTR *ptr = (INT_PTR *)self - 1;
        INT_PTR n = 0;
        if (!irt_peek_count(ptr, &n)) return nullptr;
        for (INT_PTR i = n; i-- > 0;) Iostream_init_dtor((char *)self + i);
        if (flags & 1) irt_free(ptr);
        return ptr;
    }
    Iostream_init_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}

static IRT_MEMBER void *Iostream_init_scalar_dtor(void *self, unsigned flags)
{
    if (!self) return nullptr;
    Iostream_init_dtor(self);
    if (flags & 1) irt_free(self);
    return self;
}
#endif

static CDECL void tt_irt_dummy_export(void) {}

static CDECL void ios_sync_with_stdio(void)
{
    ScopedCsLock lk(&ios_static_lock);
    if (!ios_sunk_with_stdio) {
        ios_sunk_with_stdio++;
        stdiobuf *nb;
        if ((nb = (stdiobuf *)irt_alloc(sizeof(stdiobuf)))) {
            stdiobuf_file_ctor(nb, crt_iob(0));
            istream_assign_sb(&g_cin.is, &nb->base);
        } else {
            istream_assign_sb(&g_cin.is, nullptr);
        }
        g_cin.vbase.delbuf = 1;
        ios_setf(&g_cin.vbase, FLAGS_stdio);

        if ((nb = (stdiobuf *)irt_alloc(sizeof(stdiobuf)))) {
            stdiobuf_file_ctor(nb, crt_iob(1));
            stdiobuf_setrwbuf(nb, 0, 80);
            ostream_assign_sb(&g_cout.os, &nb->base);
        } else {
            ostream_assign_sb(&g_cout.os, nullptr);
        }
        g_cout.vbase.delbuf = 1;
        ios_setf(&g_cout.vbase, FLAGS_unitbuf | FLAGS_stdio);

        if ((nb = (stdiobuf *)irt_alloc(sizeof(stdiobuf)))) {
            stdiobuf_file_ctor(nb, crt_iob(2));
            stdiobuf_setrwbuf(nb, 0, 80);
            ostream_assign_sb(&g_cerr.os, &nb->base);
        } else {
            ostream_assign_sb(&g_cerr.os, nullptr);
        }
        g_cerr.vbase.delbuf = 1;
        ios_setf(&g_cerr.vbase, FLAGS_unitbuf | FLAGS_stdio);

        if ((nb = (stdiobuf *)irt_alloc(sizeof(stdiobuf)))) {
            stdiobuf_file_ctor(nb, crt_iob(2));
            stdiobuf_setrwbuf(nb, 0, 512);
            ostream_assign_sb(&g_clog.os, &nb->base);
        } else {
            ostream_assign_sb(&g_clog.os, nullptr);
        }
        g_clog.vbase.delbuf = 1;
        ios_setf(&g_clog.vbase, FLAGS_stdio);
    }
}

static CDECL void tt_irt_mtlock(crt_cs *crit)
{
    if (crit) tt_sync_enter_cs(crit);
}

static CDECL void tt_irt_mtunlock(crt_cs *crit)
{
    if (crit) tt_sync_leave_cs(crit);
}

/* ================================================================== vtables, RTTI & startup init */

#ifdef __x86_64__
static cxxthrow::rtti_class rtti_exc = { ".?AVexception@@", nullptr, sizeof(exc_obj), (void *)exception_copy_ctor, (void *)MSVCP_exception_dtor, exception_vtbl };
static cxxthrow::rtti_class rtti_logic = { ".?AVlogic_error@@", &rtti_exc, sizeof(exc_obj), (void *)logic_error_copy_ctor, (void *)MSVCP_logic_error_dtor, logic_error_vtbl };
#endif

static void fill_sb_vtable(const void **vt, void *vdtor, void *sync_fn, void *setbuf_fn,
                           void *seekoff_fn, void *overflow_fn, void *underflow_fn,
                           void *pback_fn, void *doalloc_fn)
{
    vt[0]  = nullptr;
    vt[1]  = vdtor;
    vt[2]  = sync_fn;
    vt[3]  = setbuf_fn;
    vt[4]  = seekoff_fn;
    vt[5]  = (void *)streambuf_seekpos;
    vt[6]  = (void *)streambuf_xsputn;
    vt[7]  = (void *)streambuf_xsgetn;
    vt[8]  = overflow_fn;
    vt[9]  = underflow_fn;
    vt[10] = pback_fn;
    vt[11] = doalloc_fn;
}

#ifndef __x86_64__
static tt_export msvcirt_data_exp[54];
static tt_export_table msvcirt_data_tab = { "msvcirt", msvcirt_data_exp, 54, NULL };
static tt_export msvcrt40_data_exp[53];
static tt_export_table msvcrt40_data_tab = { "msvcrt40", msvcrt40_data_exp, 53, NULL };
static tt_export msvcrt20_data_exp[52];
static tt_export_table msvcrt20_data_tab = { "msvcrt20", msvcrt20_data_exp, 52, NULL };
#endif

__attribute__((constructor)) static void init_msvcirt(void)
{
#ifndef __x86_64__
    g_irt_low = static_cast<MsvcirtLowData *>(tt_low_data_alloc(sizeof(MsvcirtLowData), alignof(MsvcirtLowData)));
    if (!g_irt_low) return;
    filebuf_sh_none  = 0x800;
    filebuf_sh_read  = 0xa00;
    filebuf_sh_write = 0xc00;
    filebuf_openprot = 420;
    filebuf_binary   = CRT_O_BINARY;
    filebuf_text     = CRT_O_TEXT;
    ios_adjustfield  = FLAGS_left | FLAGS_right | FLAGS_internal;
    ios_basefield    = FLAGS_dec | FLAGS_oct | FLAGS_hex;
    ios_floatfield   = FLAGS_scientific | FLAGS_fixed;
    ios_fLockcInit   = 0;
    ios_sunk_with_stdio = 0;
    ios_static_lock  = { (void *)(LONG_PTR)-1, -1, 0, nullptr, nullptr, 4000 };
    ios_maxbit       = 0x8000;
    ios_curindex     = -1;
    ostream_vbtable[0] = 0; ostream_vbtable[1] = align_up(sizeof(ostream), alignof(ios));
    istream_vbtable[0] = 0; istream_vbtable[1] = align_up(sizeof(istream), alignof(ios));
    iostream_vbtable_istream[0] = 0; iostream_vbtable_istream[1] = align_up(sizeof(iostream), alignof(ios));
    iostream_vbtable_ostream[0] = 0; iostream_vbtable_ostream[1] = align_up(sizeof(iostream), alignof(ios)) - (int)offsetof(iostream, base2);
#endif
    tt_sync_init_cs(&ios_static_lock);

    fill_sb_vtable(streambuf_vtbl, (void *)streambuf_vector_dtor, (void *)streambuf_sync,
                   (void *)streambuf_setbuf, (void *)streambuf_seekoff, (void *)streambuf_overflow,
                   (void *)streambuf_underflow, (void *)streambuf_pbackfail, (void *)streambuf_doallocate);
    fill_sb_vtable(filebuf_vtbl, (void *)filebuf_vector_dtor, (void *)filebuf_sync,
                   (void *)filebuf_setbuf, (void *)filebuf_seekoff, (void *)filebuf_overflow,
                   (void *)filebuf_underflow, (void *)streambuf_pbackfail, (void *)streambuf_doallocate);
    fill_sb_vtable(strstreambuf_vtbl, (void *)strstreambuf_vector_dtor, (void *)strstreambuf_sync,
                   (void *)strstreambuf_setbuf, (void *)strstreambuf_seekoff, (void *)strstreambuf_overflow,
                   (void *)strstreambuf_underflow, (void *)streambuf_pbackfail, (void *)strstreambuf_doallocate);
    fill_sb_vtable(stdiobuf_vtbl, (void *)stdiobuf_vector_dtor, (void *)stdiobuf_sync,
                   (void *)streambuf_setbuf, (void *)stdiobuf_seekoff, (void *)stdiobuf_overflow,
                   (void *)stdiobuf_underflow, (void *)stdiobuf_pbackfail, (void *)streambuf_doallocate);

    ios_vtbl[1]                = (void *)ios_vector_dtor;
    ostream_vtbl[1]            = (void *)ostream_vector_dtor;
    ostream_withassign_vtbl[1] = (void *)ostream_vector_dtor;
    ostrstream_vtbl[1]         = (void *)ostream_vector_dtor;
    ofstream_vtbl[1]           = (void *)ostream_vector_dtor;
    istream_vtbl[1]            = (void *)istream_vector_dtor;
    istream_withassign_vtbl[1] = (void *)istream_vector_dtor;
    istrstream_vtbl[1]         = (void *)istream_vector_dtor;
    ifstream_vtbl[1]           = (void *)istream_vector_dtor;
    iostream_vtbl[1]           = (void *)iostream_vector_dtor;
    strstream_vtbl[1]          = (void *)iostream_vector_dtor;
    stdiostream_vtbl[1]        = (void *)iostream_vector_dtor;
    fstream_vtbl[1]            = (void *)iostream_vector_dtor;

    exception_vtbl[1]          = (void *)MSVCP_exception_vector_dtor;
    exception_vtbl[2]          = (void *)MSVCP_exception_what;
    logic_error_vtbl[1]        = (void *)MSVCP_logic_error_vector_dtor;
    logic_error_vtbl[2]        = (void *)MSVCP_exception_what;
#ifdef __x86_64__
    cxxthrow::rtti_register(&rtti_exc);
    cxxthrow::rtti_register(&rtti_logic);
#endif

    /* Initialize global standard streams cin (fd 0), cout (fd 1), cerr (fd 2), clog (fd 2)
     * with static filebufs without entering any CS (TEB is not set up during constructors). */
    filebuf_fd_ctor(&g_cin_fb, 0);
    istream_withassign_sb_ctor(&g_cin.is, &g_cin_fb.base, TRUE);
    g_cin.vbase.delbuf = 1;
    g_cin.vbase.tie = &g_cout.os;

    filebuf_fd_ctor(&g_cout_fb, 1);
    ostream_withassign_sb_ctor(&g_cout.os, &g_cout_fb.base, TRUE);
    g_cout.vbase.delbuf = 1;

    filebuf_fd_ctor(&g_cerr_fb, 2);
    ostream_withassign_sb_ctor(&g_cerr.os, &g_cerr_fb.base, TRUE);
    g_cerr.vbase.delbuf = 1;
    g_cerr.vbase.tie = &g_cout.os;
    g_cerr.vbase.flags |= FLAGS_unitbuf;

    filebuf_fd_ctor(&g_clog_fb, 2);
    ostream_withassign_sb_ctor(&g_clog.os, &g_clog_fb.base, TRUE);
    g_clog.vbase.delbuf = 1;
    g_clog.vbase.tie = &g_cout.os;
#ifndef __x86_64__
    const tt_export common_52[52] = {
        { "??_7filebuf@@6B@", (void *)&filebuf_vtbl[1] },
        { "??_7fstream@@6B@", (void *)&fstream_vtbl[1] },
        { "??_7ifstream@@6B@", (void *)&ifstream_vtbl[1] },
        { "??_7ios@@6B@", (void *)&ios_vtbl[1] },
        { "??_7iostream@@6B@", (void *)&iostream_vtbl[1] },
        { "??_7istream@@6B@", (void *)&istream_vtbl[1] },
        { "??_7istream_withassign@@6B@", (void *)&istream_withassign_vtbl[1] },
        { "??_7istrstream@@6B@", (void *)&istrstream_vtbl[1] },
        { "??_7ofstream@@6B@", (void *)&ofstream_vtbl[1] },
        { "??_7ostream@@6B@", (void *)&ostream_vtbl[1] },
        { "??_7ostream_withassign@@6B@", (void *)&ostream_withassign_vtbl[1] },
        { "??_7ostrstream@@6B@", (void *)&ostrstream_vtbl[1] },
        { "??_7stdiobuf@@6B@", (void *)&stdiobuf_vtbl[1] },
        { "??_7stdiostream@@6B@", (void *)&stdiostream_vtbl[1] },
        { "??_7streambuf@@6B@", (void *)&streambuf_vtbl[1] },
        { "??_7strstream@@6B@", (void *)&strstream_vtbl[1] },
        { "??_7strstreambuf@@6B@", (void *)&strstreambuf_vtbl[1] },
        { "??_8fstream@@7Bistream@@@", (void *)iostream_vbtable_istream },
        { "??_8fstream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
        { "??_8ifstream@@7B@", (void *)istream_vbtable },
        { "??_8iostream@@7Bistream@@@", (void *)iostream_vbtable_istream },
        { "??_8iostream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
        { "??_8istream@@7B@", (void *)istream_vbtable },
        { "??_8istream_withassign@@7B@", (void *)istream_vbtable },
        { "??_8istrstream@@7B@", (void *)istream_vbtable },
        { "??_8ofstream@@7B@", (void *)ostream_vbtable },
        { "??_8ostream@@7B@", (void *)ostream_vbtable },
        { "??_8ostream_withassign@@7B@", (void *)ostream_vbtable },
        { "??_8ostrstream@@7B@", (void *)ostream_vbtable },
        { "??_8stdiostream@@7Bistream@@@", (void *)iostream_vbtable_istream },
        { "??_8stdiostream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
        { "??_8strstream@@7Bistream@@@", (void *)iostream_vbtable_istream },
        { "??_8strstream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
        { "?adjustfield@ios@@2JB", (void *)&ios_adjustfield },
        { "?basefield@ios@@2JB", (void *)&ios_basefield },
        { "?binary@filebuf@@2HB", (void *)&filebuf_binary },
        { "?cerr@@3Vostream_withassign@@A", (void *)&g_cerr },
        { "?cin@@3Vistream_withassign@@A", (void *)&g_cin },
        { "?clog@@3Vostream_withassign@@A", (void *)&g_clog },
        { "?cout@@3Vostream_withassign@@A", (void *)&g_cout },
        { "?fLockcInit@ios@@0HA", (void *)&ios_fLockcInit },
        { "?floatfield@ios@@2JB", (void *)&ios_floatfield },
        { "?openprot@filebuf@@2HB", (void *)&filebuf_openprot },
        { "?sh_none@filebuf@@2HB", (void *)&filebuf_sh_none },
        { "?sh_read@filebuf@@2HB", (void *)&filebuf_sh_read },
        { "?sh_write@filebuf@@2HB", (void *)&filebuf_sh_write },
        { "?sunk_with_stdio@ios@@0HA", (void *)&ios_sunk_with_stdio },
        { "?text@filebuf@@2HB", (void *)&filebuf_text },
        { "?x_curindex@ios@@0HA", (void *)&ios_curindex },
        { "?x_lockc@ios@@0U_CRT_CRITICAL_SECTION@@A", (void *)&ios_static_lock },
        { "?x_maxbit@ios@@0JA", (void *)&ios_maxbit },
        { "?x_statebuf@ios@@0PAJA", (void *)ios_statebuf },
    };
    memcpy(msvcirt_data_exp, common_52, sizeof common_52);
    msvcirt_data_exp[52] = { "??_7exception@@6B@", (void *)&exception_vtbl[1] };
    msvcirt_data_exp[53] = { "??_7logic_error@@6B@", (void *)&logic_error_vtbl[1] };
    tt_register_exports(&msvcirt_data_tab);

    memcpy(msvcrt40_data_exp, common_52, sizeof common_52);
    msvcrt40_data_exp[52] = { "??_7logic_error@@6B@", (void *)&logic_error_vtbl[1] };
    tt_register_exports(&msvcrt40_data_tab);

    memcpy(msvcrt20_data_exp, common_52, sizeof common_52);
    msvcrt20_data_exp[51] = { "?x_statebuf@ios@@0QAJA", (void *)ios_statebuf };
    tt_register_exports(&msvcrt20_data_tab);
#endif
}

} // namespace tt_msvcirt

using namespace tt_msvcirt;

TT_EXPORTS("msvcirt", msvcirt_exports,
#ifdef __x86_64__
    { "??0Iostream_init@@QEAA@AEAVios@@H@Z", (void *)Iostream_init_ios_ctor },
    { "??0Iostream_init@@QEAA@XZ", (void *)Iostream_init_ctor },
    { "??0exception@@QEAA@AEBQEBD@Z", (void *)MSVCP_exception_ctor },
    { "??0exception@@QEAA@AEBV0@@Z", (void *)exception_copy_ctor },
    { "??0exception@@QEAA@XZ", (void *)MSVCP_exception_default_ctor },
    { "??0filebuf@@QEAA@AEBV0@@Z", (void *)filebuf_copy_ctor },
    { "??0filebuf@@QEAA@H@Z", (void *)filebuf_fd_ctor },
    { "??0filebuf@@QEAA@HPEADH@Z", (void *)filebuf_fd_reserve_ctor },
    { "??0filebuf@@QEAA@XZ", (void *)filebuf_ctor },
    { "??0fstream@@QEAA@AEBV0@@Z", (void *)fstream_copy_ctor },
    { "??0fstream@@QEAA@H@Z", (void *)fstream_fd_ctor },
    { "??0fstream@@QEAA@HPEADH@Z", (void *)fstream_buffer_ctor },
    { "??0fstream@@QEAA@PEBDHH@Z", (void *)fstream_open_ctor },
    { "??0fstream@@QEAA@XZ", (void *)fstream_ctor },
    { "??0ifstream@@QEAA@AEBV0@@Z", (void *)ifstream_copy_ctor },
    { "??0ifstream@@QEAA@H@Z", (void *)ifstream_fd_ctor },
    { "??0ifstream@@QEAA@HPEADH@Z", (void *)ifstream_buffer_ctor },
    { "??0ifstream@@QEAA@PEBDHH@Z", (void *)ifstream_open_ctor },
    { "??0ifstream@@QEAA@XZ", (void *)ifstream_ctor },
    { "??0ios@@IEAA@AEBV0@@Z", (void *)ios_copy_ctor },
    { "??0ios@@IEAA@XZ", (void *)ios_ctor },
    { "??0ios@@QEAA@PEAVstreambuf@@@Z", (void *)ios_sb_ctor },
    { "??0iostream@@IEAA@AEBV0@@Z", (void *)iostream_copy_ctor },
    { "??0iostream@@IEAA@XZ", (void *)iostream_ctor },
    { "??0iostream@@QEAA@PEAVstreambuf@@@Z", (void *)iostream_sb_ctor },
    { "??0istream@@IEAA@AEBV0@@Z", (void *)istream_copy_ctor },
    { "??0istream@@IEAA@XZ", (void *)istream_ctor },
    { "??0istream@@QEAA@PEAVstreambuf@@@Z", (void *)istream_sb_ctor },
    { "??0istream_withassign@@QEAA@AEBV0@@Z", (void *)istream_withassign_copy_ctor },
    { "??0istream_withassign@@QEAA@PEAVstreambuf@@@Z", (void *)istream_withassign_sb_ctor },
    { "??0istream_withassign@@QEAA@XZ", (void *)istream_withassign_ctor },
    { "??0istrstream@@QEAA@AEBV0@@Z", (void *)istrstream_copy_ctor },
    { "??0istrstream@@QEAA@PEAD@Z", (void *)istrstream_str_ctor },
    { "??0istrstream@@QEAA@PEADH@Z", (void *)istrstream_buffer_ctor },
    { "??0logic_error@@QEAA@AEBQEBD@Z", (void *)MSVCP_logic_error_ctor },
    { "??0logic_error@@QEAA@AEBV0@@Z", (void *)logic_error_copy_ctor },
    { "??0ofstream@@QEAA@AEBV0@@Z", (void *)ofstream_copy_ctor },
    { "??0ofstream@@QEAA@H@Z", (void *)ofstream_fd_ctor },
    { "??0ofstream@@QEAA@HPEADH@Z", (void *)ofstream_buffer_ctor },
    { "??0ofstream@@QEAA@PEBDHH@Z", (void *)ofstream_open_ctor },
    { "??0ofstream@@QEAA@XZ", (void *)ofstream_ctor },
    { "??0ostream@@IEAA@AEBV0@@Z", (void *)ostream_copy_ctor },
    { "??0ostream@@IEAA@XZ", (void *)ostream_ctor },
    { "??0ostream@@QEAA@PEAVstreambuf@@@Z", (void *)ostream_sb_ctor },
    { "??0ostream_withassign@@QEAA@AEBV0@@Z", (void *)ostream_withassign_copy_ctor },
    { "??0ostream_withassign@@QEAA@PEAVstreambuf@@@Z", (void *)ostream_withassign_sb_ctor },
    { "??0ostream_withassign@@QEAA@XZ", (void *)ostream_withassign_ctor },
    { "??0ostrstream@@QEAA@AEBV0@@Z", (void *)ostrstream_copy_ctor },
    { "??0ostrstream@@QEAA@PEADHH@Z", (void *)ostrstream_buffer_ctor },
    { "??0ostrstream@@QEAA@XZ", (void *)ostrstream_ctor },
    { "??0stdiobuf@@QEAA@AEBV0@@Z", (void *)stdiobuf_copy_ctor },
    { "??0stdiobuf@@QEAA@PEAU_iobuf@@@Z", (void *)stdiobuf_file_ctor },
    { "??0stdiostream@@QEAA@AEBV0@@Z", (void *)stdiostream_copy_ctor },
    { "??0stdiostream@@QEAA@PEAU_iobuf@@@Z", (void *)stdiostream_file_ctor },
    { "??0streambuf@@IEAA@PEADH@Z", (void *)streambuf_reserve_ctor },
    { "??0streambuf@@IEAA@XZ", (void *)streambuf_ctor },
    { "??0streambuf@@QEAA@AEBV0@@Z", (void *)streambuf_copy_ctor },
    { "??0strstream@@QEAA@AEBV0@@Z", (void *)strstream_copy_ctor },
    { "??0strstream@@QEAA@PEADHH@Z", (void *)strstream_buffer_ctor },
    { "??0strstream@@QEAA@XZ", (void *)strstream_ctor },
    { "??0strstreambuf@@QEAA@AEBV0@@Z", (void *)strstreambuf_copy_ctor },
    { "??0strstreambuf@@QEAA@H@Z", (void *)strstreambuf_dynamic_ctor },
    { "??0strstreambuf@@QEAA@P6APEAXJ@ZP6AXPEAX@Z@Z", (void *)strstreambuf_funcs_ctor },
    { "??0strstreambuf@@QEAA@PEADH0@Z", (void *)strstreambuf_buffer_ctor },
    { "??0strstreambuf@@QEAA@PEAEH0@Z", (void *)strstreambuf_ubuffer_ctor },
    { "??0strstreambuf@@QEAA@XZ", (void *)strstreambuf_ctor },
    { "??1Iostream_init@@QEAA@XZ", (void *)Iostream_init_dtor },
    { "??1exception@@UEAA@XZ", (void *)MSVCP_exception_dtor },
    { "??1filebuf@@UEAA@XZ", (void *)filebuf_dtor },
    { "??1fstream@@UEAA@XZ", (void *)iostream_dtor },
    { "??1ifstream@@UEAA@XZ", (void *)istream_dtor },
    { "??1ios@@UEAA@XZ", (void *)ios_dtor },
    { "??1iostream@@UEAA@XZ", (void *)iostream_dtor },
    { "??1istream@@UEAA@XZ", (void *)istream_dtor },
    { "??1istream_withassign@@UEAA@XZ", (void *)istream_dtor },
    { "??1istrstream@@UEAA@XZ", (void *)istream_dtor },
    { "??1logic_error@@UEAA@XZ", (void *)MSVCP_logic_error_dtor },
    { "??1ofstream@@UEAA@XZ", (void *)ostream_dtor },
    { "??1ostream@@UEAA@XZ", (void *)ostream_dtor },
    { "??1ostream_withassign@@UEAA@XZ", (void *)ostream_dtor },
    { "??1ostrstream@@UEAA@XZ", (void *)ostream_dtor },
    { "??1stdiobuf@@UEAA@XZ", (void *)stdiobuf_dtor },
    { "??1stdiostream@@UEAA@XZ", (void *)iostream_dtor },
    { "??1streambuf@@UEAA@XZ", (void *)streambuf_dtor },
    { "??1strstream@@UEAA@XZ", (void *)iostream_dtor },
    { "??1strstreambuf@@UEAA@XZ", (void *)strstreambuf_dtor },
    { "??4Iostream_init@@QEAAAEAV0@AEBV0@@Z", (void *)Iostream_init_assign },
    { "??4exception@@QEAAAEAV0@AEBV0@@Z", (void *)MSVCP_exception_assign },
    { "??4filebuf@@QEAAAEAV0@AEBV0@@Z", (void *)filebuf_assign },
    { "??4fstream@@QEAAAEAV0@AEAV0@@Z", (void *)iostream_assign },
    { "??4ifstream@@QEAAAEAV0@AEBV0@@Z", (void *)istream_assign },
    { "??4ios@@IEAAAEAV0@AEBV0@@Z", (void *)ios_assign },
    { "??4iostream@@IEAAAEAV0@AEAV0@@Z", (void *)iostream_assign },
    { "??4iostream@@IEAAAEAV0@PEAVstreambuf@@@Z", (void *)iostream_assign_sb },
    { "??4istream@@IEAAAEAV0@AEBV0@@Z", (void *)istream_assign },
    { "??4istream@@IEAAAEAV0@PEAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istream_withassign@@QEAAAEAV0@AEBV0@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QEAAAEAVistream@@AEBV1@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QEAAAEAVistream@@PEAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istrstream@@QEAAAEAV0@AEBV0@@Z", (void *)istream_assign },
    { "??4logic_error@@QEAAAEAV0@AEBV0@@Z", (void *)MSVCP_logic_error_assign },
    { "??4ofstream@@QEAAAEAV0@AEBV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IEAAAEAV0@AEBV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IEAAAEAV0@PEAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostream_withassign@@QEAAAEAV0@AEBV0@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QEAAAEAVostream@@AEBV1@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QEAAAEAVostream@@PEAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostrstream@@QEAAAEAV0@AEBV0@@Z", (void *)ostream_assign },
    { "??4stdiobuf@@QEAAAEAV0@AEBV0@@Z", (void *)stdiobuf_assign },
    { "??4stdiostream@@QEAAAEAV0@AEAV0@@Z", (void *)iostream_assign },
    { "??4streambuf@@QEAAAEAV0@AEBV0@@Z", (void *)streambuf_assign },
    { "??4strstream@@QEAAAEAV0@AEAV0@@Z", (void *)iostream_assign },
    { "??4strstreambuf@@QEAAAEAV0@AEBV0@@Z", (void *)strstreambuf_assign },
    { "??5istream@@QEAAAEAV0@AEAC@Z", (void *)istream_read_char },
    { "??5istream@@QEAAAEAV0@AEAD@Z", (void *)istream_read_char },
    { "??5istream@@QEAAAEAV0@AEAE@Z", (void *)istream_read_char },
    { "??5istream@@QEAAAEAV0@AEAF@Z", (void *)istream_read_short },
    { "??5istream@@QEAAAEAV0@AEAG@Z", (void *)istream_read_unsigned_short },
    { "??5istream@@QEAAAEAV0@AEAH@Z", (void *)istream_read_int },
    { "??5istream@@QEAAAEAV0@AEAI@Z", (void *)istream_read_unsigned_int },
    { "??5istream@@QEAAAEAV0@AEAJ@Z", (void *)istream_read_long },
    { "??5istream@@QEAAAEAV0@AEAK@Z", (void *)istream_read_unsigned_long },
    { "??5istream@@QEAAAEAV0@AEAM@Z", (void *)istream_read_float },
    { "??5istream@@QEAAAEAV0@AEAN@Z", (void *)istream_read_double },
    { "??5istream@@QEAAAEAV0@AEAO@Z", (void *)istream_read_long_double },
    { "??5istream@@QEAAAEAV0@P6AAEAV0@AEAV0@@Z@Z", (void *)istream_read_manip },
    { "??5istream@@QEAAAEAV0@P6AAEAVios@@AEAV1@@Z@Z", (void *)istream_read_ios_manip },
    { "??5istream@@QEAAAEAV0@PEAC@Z", (void *)istream_read_str },
    { "??5istream@@QEAAAEAV0@PEAD@Z", (void *)istream_read_str },
    { "??5istream@@QEAAAEAV0@PEAE@Z", (void *)istream_read_str },
    { "??5istream@@QEAAAEAV0@PEAVstreambuf@@@Z", (void *)istream_read_streambuf },
    { "??6ostream@@QEAAAEAV0@C@Z", (void *)ostream_print_char },
    { "??6ostream@@QEAAAEAV0@D@Z", (void *)ostream_print_char },
    { "??6ostream@@QEAAAEAV0@E@Z", (void *)ostream_print_char },
    { "??6ostream@@QEAAAEAV0@F@Z", (void *)ostream_print_short },
    { "??6ostream@@QEAAAEAV0@G@Z", (void *)ostream_print_unsigned_short },
    { "??6ostream@@QEAAAEAV0@H@Z", (void *)ostream_print_int },
    { "??6ostream@@QEAAAEAV0@I@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QEAAAEAV0@J@Z", (void *)ostream_print_int },
    { "??6ostream@@QEAAAEAV0@K@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QEAAAEAV0@M@Z", (void *)ostream_print_float },
    { "??6ostream@@QEAAAEAV0@N@Z", (void *)ostream_print_double },
    { "??6ostream@@QEAAAEAV0@O@Z", (void *)ostream_print_double },
    { "??6ostream@@QEAAAEAV0@P6AAEAV0@AEAV0@@Z@Z", (void *)ostream_print_manip },
    { "??6ostream@@QEAAAEAV0@P6AAEAVios@@AEAV1@@Z@Z", (void *)ostream_print_ios_manip },
    { "??6ostream@@QEAAAEAV0@PEAVstreambuf@@@Z", (void *)ostream_print_streambuf },
    { "??6ostream@@QEAAAEAV0@PEBC@Z", (void *)ostream_print_str },
    { "??6ostream@@QEAAAEAV0@PEBD@Z", (void *)ostream_print_str },
    { "??6ostream@@QEAAAEAV0@PEBE@Z", (void *)ostream_print_str },
    { "??6ostream@@QEAAAEAV0@PEBX@Z", (void *)ostream_print_ptr },
    { "??7ios@@QEBAHXZ", (void *)ios_op_not },
    { "??Bios@@QEBAPEAXXZ", (void *)ios_op_void },
    { "??_7exception@@6B@", (void *)&exception_vtbl[1] },
    { "??_7filebuf@@6B@", (void *)&filebuf_vtbl[1] },
    { "??_7fstream@@6B@", (void *)&fstream_vtbl[1] },
    { "??_7ifstream@@6B@", (void *)&ifstream_vtbl[1] },
    { "??_7ios@@6B@", (void *)&ios_vtbl[1] },
    { "??_7iostream@@6B@", (void *)&iostream_vtbl[1] },
    { "??_7istream@@6B@", (void *)&istream_vtbl[1] },
    { "??_7istream_withassign@@6B@", (void *)&istream_withassign_vtbl[1] },
    { "??_7istrstream@@6B@", (void *)&istrstream_vtbl[1] },
    { "??_7logic_error@@6B@", (void *)&logic_error_vtbl[1] },
    { "??_7ofstream@@6B@", (void *)&ofstream_vtbl[1] },
    { "??_7ostream@@6B@", (void *)&ostream_vtbl[1] },
    { "??_7ostream_withassign@@6B@", (void *)&ostream_withassign_vtbl[1] },
    { "??_7ostrstream@@6B@", (void *)&ostrstream_vtbl[1] },
    { "??_7stdiobuf@@6B@", (void *)&stdiobuf_vtbl[1] },
    { "??_7stdiostream@@6B@", (void *)&stdiostream_vtbl[1] },
    { "??_7streambuf@@6B@", (void *)&streambuf_vtbl[1] },
    { "??_7strstream@@6B@", (void *)&strstream_vtbl[1] },
    { "??_7strstreambuf@@6B@", (void *)&strstreambuf_vtbl[1] },
    { "??_8fstream@@7Bistream@@@", (void *)iostream_vbtable_istream },
    { "??_8fstream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
    { "??_8ifstream@@7B@", (void *)istream_vbtable },
    { "??_8iostream@@7Bistream@@@", (void *)iostream_vbtable_istream },
    { "??_8iostream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
    { "??_8istream@@7B@", (void *)istream_vbtable },
    { "??_8istream_withassign@@7B@", (void *)istream_vbtable },
    { "??_8istrstream@@7B@", (void *)istream_vbtable },
    { "??_8ofstream@@7B@", (void *)ostream_vbtable },
    { "??_8ostream@@7B@", (void *)ostream_vbtable },
    { "??_8ostream_withassign@@7B@", (void *)ostream_vbtable },
    { "??_8ostrstream@@7B@", (void *)ostream_vbtable },
    { "??_8stdiostream@@7Bistream@@@", (void *)iostream_vbtable_istream },
    { "??_8stdiostream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
    { "??_8strstream@@7Bistream@@@", (void *)iostream_vbtable_istream },
    { "??_8strstream@@7Bostream@@@", (void *)iostream_vbtable_ostream },
    { "??_Dfstream@@QEAAXXZ", (void *)iostream_vbase_dtor },
    { "??_Difstream@@QEAAXXZ", (void *)istream_vbase_dtor },
    { "??_Diostream@@QEAAXXZ", (void *)iostream_vbase_dtor },
    { "??_Distream@@QEAAXXZ", (void *)istream_vbase_dtor },
    { "??_Distream_withassign@@QEAAXXZ", (void *)istream_vbase_dtor },
    { "??_Distrstream@@QEAAXXZ", (void *)istream_vbase_dtor },
    { "??_Dofstream@@QEAAXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream@@QEAAXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream_withassign@@QEAAXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostrstream@@QEAAXXZ", (void *)ostream_vbase_dtor },
    { "??_Dstdiostream@@QEAAXXZ", (void *)iostream_vbase_dtor },
    { "??_Dstrstream@@QEAAXXZ", (void *)iostream_vbase_dtor },
    { "?adjustfield@ios@@2JB", (void *)&ios_adjustfield },
    { "?allocate@streambuf@@IEAAHXZ", (void *)streambuf_allocate },
    { "?attach@filebuf@@QEAAPEAV1@H@Z", (void *)filebuf_attach },
    { "?attach@fstream@@QEAAXH@Z", (void *)fstream_attach },
    { "?attach@ifstream@@QEAAXH@Z", (void *)ifstream_attach },
    { "?attach@ofstream@@QEAAXH@Z", (void *)ofstream_attach },
    { "?bad@ios@@QEBAHXZ", (void *)ios_bad },
    { "?base@streambuf@@IEBAPEADXZ", (void *)streambuf_base },
    { "?basefield@ios@@2JB", (void *)&ios_basefield },
    { "?binary@filebuf@@2HB", (void *)&filebuf_binary },
    { "?bitalloc@ios@@SAJXZ", (void *)ios_bitalloc },
    { "?blen@streambuf@@IEBAHXZ", (void *)streambuf_blen },
    { "?cerr@@3Vostream_withassign@@A", (void *)&g_cerr },
    { "?cin@@3Vistream_withassign@@A", (void *)&g_cin },
    { "?clear@ios@@QEAAXH@Z", (void *)ios_clear },
    { "?clog@@3Vostream_withassign@@A", (void *)&g_clog },
    { "?close@filebuf@@QEAAPEAV1@XZ", (void *)filebuf_close },
    { "?close@fstream@@QEAAXXZ", (void *)fstream_close },
    { "?close@ifstream@@QEAAXXZ", (void *)ifstream_close },
    { "?close@ofstream@@QEAAXXZ", (void *)ofstream_close },
    { "?clrlock@ios@@QEAAXXZ", (void *)ios_clrlock },
    { "?clrlock@streambuf@@QEAAXXZ", (void *)streambuf_clrlock },
    { "?cout@@3Vostream_withassign@@A", (void *)&g_cout },
    { "?dbp@streambuf@@QEAAXXZ", (void *)streambuf_dbp },
    { "?dec@@YAAEAVios@@AEAV1@@Z", (void *)ios_dec },
    { "?delbuf@ios@@QEAAXH@Z", (void *)ios_delbuf_set },
    { "?delbuf@ios@@QEBAHXZ", (void *)ios_delbuf_get },
    { "?doallocate@streambuf@@MEAAHXZ", (void *)streambuf_doallocate },
    { "?doallocate@strstreambuf@@MEAAHXZ", (void *)strstreambuf_doallocate },
    { "?eatwhite@istream@@QEAAXXZ", (void *)istream_eatwhite },
    { "?eback@streambuf@@IEBAPEADXZ", (void *)streambuf_eback },
    { "?ebuf@streambuf@@IEBAPEADXZ", (void *)streambuf_ebuf },
    { "?egptr@streambuf@@IEBAPEADXZ", (void *)streambuf_egptr },
    { "?endl@@YAAEAVostream@@AEAV1@@Z", (void *)ostream_endl },
    { "?ends@@YAAEAVostream@@AEAV1@@Z", (void *)ostream_ends },
    { "?eof@ios@@QEBAHXZ", (void *)ios_eof },
    { "?epptr@streambuf@@IEBAPEADXZ", (void *)streambuf_epptr },
    { "?fLockcInit@ios@@0HA", (void *)&ios_fLockcInit },
    { "?fail@ios@@QEBAHXZ", (void *)ios_fail },
    { "?fd@filebuf@@QEBAHXZ", (void *)filebuf_fd },
    { "?fd@fstream@@QEBAHXZ", (void *)fstream_fd },
    { "?fd@ifstream@@QEBAHXZ", (void *)ifstream_fd },
    { "?fd@ofstream@@QEBAHXZ", (void *)ofstream_fd },
    { "?fill@ios@@QEAADD@Z", (void *)ios_fill_set },
    { "?fill@ios@@QEBADXZ", (void *)ios_fill_get },
    { "?flags@ios@@QEAAJJ@Z", (void *)ios_flags_set },
    { "?flags@ios@@QEBAJXZ", (void *)ios_flags_get },
    { "?floatfield@ios@@2JB", (void *)&ios_floatfield },
    { "?flush@@YAAEAVostream@@AEAV1@@Z", (void *)ostream_flush_manip },
    { "?flush@ostream@@QEAAAEAV1@XZ", (void *)ostream_flush },
    { "?freeze@strstreambuf@@QEAAXH@Z", (void *)strstreambuf_freeze },
    { "?gbump@streambuf@@IEAAXH@Z", (void *)streambuf_gbump },
    { "?gcount@istream@@QEBAHXZ", (void *)istream_gcount },
    { "?get@istream@@IEAAAEAV1@PEADHH@Z", (void *)istream_get_str_delim },
    { "?get@istream@@QEAAAEAV1@AEAC@Z", (void *)istream_get_char },
    { "?get@istream@@QEAAAEAV1@AEAD@Z", (void *)istream_get_char },
    { "?get@istream@@QEAAAEAV1@AEAE@Z", (void *)istream_get_char },
    { "?get@istream@@QEAAAEAV1@AEAVstreambuf@@D@Z", (void *)istream_get_sb },
    { "?get@istream@@QEAAAEAV1@PEACHD@Z", (void *)istream_get_str },
    { "?get@istream@@QEAAAEAV1@PEADHD@Z", (void *)istream_get_str },
    { "?get@istream@@QEAAAEAV1@PEAEHD@Z", (void *)istream_get_str },
    { "?get@istream@@QEAAHXZ", (void *)istream_get },
    { "?getdouble@istream@@AEAAHPEADH@Z", (void *)istream_getdouble },
    { "?getint@istream@@AEAAHPEAD@Z", (void *)istream_getint },
    { "?getline@istream@@QEAAAEAV1@PEACHD@Z", (void *)istream_getline },
    { "?getline@istream@@QEAAAEAV1@PEADHD@Z", (void *)istream_getline },
    { "?getline@istream@@QEAAAEAV1@PEAEHD@Z", (void *)istream_getline },
    { "?good@ios@@QEBAHXZ", (void *)ios_good },
    { "?gptr@streambuf@@IEBAPEADXZ", (void *)streambuf_gptr },
    { "?hex@@YAAEAVios@@AEAV1@@Z", (void *)ios_hex },
    { "?ignore@istream@@QEAAAEAV1@HH@Z", (void *)istream_ignore },
    { "?in_avail@streambuf@@QEBAHXZ", (void *)streambuf_in_avail },
    { "?init@ios@@IEAAXPEAVstreambuf@@@Z", (void *)ios_init },
    { "?ipfx@istream@@QEAAHH@Z", (void *)istream_ipfx },
    { "?is_open@filebuf@@QEBAHXZ", (void *)filebuf_is_open },
    { "?is_open@fstream@@QEBAHXZ", (void *)fstream_is_open },
    { "?is_open@ifstream@@QEBAHXZ", (void *)ifstream_is_open },
    { "?is_open@ofstream@@QEBAHXZ", (void *)ofstream_is_open },
    { "?isfx@istream@@QEAAXXZ", (void *)istream_isfx },
    { "?iword@ios@@QEBAAEAJH@Z", (void *)ios_iword },
    { "?lock@ios@@QEAAXXZ", (void *)ios_lock },
    { "?lock@streambuf@@QEAAXXZ", (void *)streambuf_lock },
    { "?lockbuf@ios@@QEAAXXZ", (void *)ios_lockbuf },
    { "?lockc@ios@@KAXXZ", (void *)ios_lockc },
    { "?lockptr@ios@@IEAAPEAU_CRT_CRITICAL_SECTION@@XZ", (void *)ios_lockptr },
    { "?lockptr@streambuf@@IEAAPEAU_CRT_CRITICAL_SECTION@@XZ", (void *)streambuf_lockptr },
    { "?oct@@YAAEAVios@@AEAV1@@Z", (void *)ios_oct },
    { "?open@filebuf@@QEAAPEAV1@PEBDHH@Z", (void *)filebuf_open },
    { "?open@fstream@@QEAAXPEBDHH@Z", (void *)fstream_open },
    { "?open@ifstream@@QEAAXPEBDHH@Z", (void *)ifstream_open },
    { "?open@ofstream@@QEAAXPEBDHH@Z", (void *)ofstream_open },
    { "?openprot@filebuf@@2HB", (void *)&filebuf_openprot },
    { "?opfx@ostream@@QEAAHXZ", (void *)ostream_opfx },
    { "?osfx@ostream@@QEAAXXZ", (void *)ostream_osfx },
    { "?out_waiting@streambuf@@QEBAHXZ", (void *)streambuf_out_waiting },
    { "?overflow@filebuf@@UEAAHH@Z", (void *)filebuf_overflow },
    { "?overflow@stdiobuf@@UEAAHH@Z", (void *)stdiobuf_overflow },
    { "?overflow@strstreambuf@@UEAAHH@Z", (void *)strstreambuf_overflow },
    { "?pbackfail@stdiobuf@@UEAAHH@Z", (void *)stdiobuf_pbackfail },
    { "?pbackfail@streambuf@@UEAAHH@Z", (void *)streambuf_pbackfail },
    { "?pbase@streambuf@@IEBAPEADXZ", (void *)streambuf_pbase },
    { "?pbump@streambuf@@IEAAXH@Z", (void *)streambuf_pbump },
    { "?pcount@ostrstream@@QEBAHXZ", (void *)ostrstream_pcount },
    { "?pcount@strstream@@QEBAHXZ", (void *)strstream_pcount },
    { "?peek@istream@@QEAAHXZ", (void *)istream_peek },
    { "?pptr@streambuf@@IEBAPEADXZ", (void *)streambuf_pptr },
    { "?precision@ios@@QEAAHH@Z", (void *)ios_precision_set },
    { "?precision@ios@@QEBAHXZ", (void *)ios_precision_get },
    { "?put@ostream@@QEAAAEAV1@C@Z", (void *)ostream_put },
    { "?put@ostream@@QEAAAEAV1@D@Z", (void *)ostream_put },
    { "?put@ostream@@QEAAAEAV1@E@Z", (void *)ostream_put },
    { "?putback@istream@@QEAAAEAV1@D@Z", (void *)istream_putback },
    { "?pword@ios@@QEBAAEAPEAXH@Z", (void *)ios_pword },
    { "?rdbuf@fstream@@QEBAPEAVfilebuf@@XZ", (void *)fstream_rdbuf },
    { "?rdbuf@ifstream@@QEBAPEAVfilebuf@@XZ", (void *)ifstream_rdbuf },
    { "?rdbuf@ios@@QEBAPEAVstreambuf@@XZ", (void *)ios_rdbuf },
    { "?rdbuf@istrstream@@QEBAPEAVstrstreambuf@@XZ", (void *)istrstream_rdbuf },
    { "?rdbuf@ofstream@@QEBAPEAVfilebuf@@XZ", (void *)ofstream_rdbuf },
    { "?rdbuf@ostrstream@@QEBAPEAVstrstreambuf@@XZ", (void *)ostrstream_rdbuf },
    { "?rdbuf@stdiostream@@QEBAPEAVstdiobuf@@XZ", (void *)stdiostream_rdbuf },
    { "?rdbuf@strstream@@QEBAPEAVstrstreambuf@@XZ", (void *)strstream_rdbuf },
    { "?rdstate@ios@@QEBAHXZ", (void *)ios_rdstate },
    { "?read@istream@@QEAAAEAV1@PEACH@Z", (void *)istream_read },
    { "?read@istream@@QEAAAEAV1@PEADH@Z", (void *)istream_read },
    { "?read@istream@@QEAAAEAV1@PEAEH@Z", (void *)istream_read },
    { "?sbumpc@streambuf@@QEAAHXZ", (void *)streambuf_sbumpc },
    { "?seekg@istream@@QEAAAEAV1@J@Z", (void *)istream_seekg },
    { "?seekg@istream@@QEAAAEAV1@JW4seek_dir@ios@@@Z", (void *)istream_seekg_offset },
    { "?seekoff@filebuf@@UEAAJJW4seek_dir@ios@@H@Z", (void *)filebuf_seekoff },
    { "?seekoff@stdiobuf@@UEAAJJW4seek_dir@ios@@H@Z", (void *)stdiobuf_seekoff },
    { "?seekoff@streambuf@@UEAAJJW4seek_dir@ios@@H@Z", (void *)streambuf_seekoff },
    { "?seekoff@strstreambuf@@UEAAJJW4seek_dir@ios@@H@Z", (void *)strstreambuf_seekoff },
    { "?seekp@ostream@@QEAAAEAV1@J@Z", (void *)ostream_seekp },
    { "?seekp@ostream@@QEAAAEAV1@JW4seek_dir@ios@@@Z", (void *)ostream_seekp_offset },
    { "?seekpos@streambuf@@UEAAJJH@Z", (void *)streambuf_seekpos },
    { "?setb@streambuf@@IEAAXPEAD0H@Z", (void *)streambuf_setb },
    { "?setbuf@filebuf@@UEAAPEAVstreambuf@@PEADH@Z", (void *)filebuf_setbuf },
    { "?setbuf@fstream@@QEAAPEAVstreambuf@@PEADH@Z", (void *)fstream_setbuf },
    { "?setbuf@ifstream@@QEAAPEAVstreambuf@@PEADH@Z", (void *)ifstream_setbuf },
    { "?setbuf@ofstream@@QEAAPEAVstreambuf@@PEADH@Z", (void *)ofstream_setbuf },
    { "?setbuf@streambuf@@UEAAPEAV1@PEADH@Z", (void *)streambuf_setbuf },
    { "?setbuf@strstreambuf@@UEAAPEAVstreambuf@@PEADH@Z", (void *)strstreambuf_setbuf },
    { "?setf@ios@@QEAAJJ@Z", (void *)ios_setf },
    { "?setf@ios@@QEAAJJJ@Z", (void *)ios_setf_mask },
    { "?setg@streambuf@@IEAAXPEAD00@Z", (void *)streambuf_setg },
    { "?setlock@ios@@QEAAXXZ", (void *)ios_setlock },
    { "?setlock@streambuf@@QEAAXXZ", (void *)streambuf_setlock },
    { "?setmode@filebuf@@QEAAHH@Z", (void *)filebuf_setmode },
    { "?setmode@fstream@@QEAAHH@Z", (void *)fstream_setmode },
    { "?setmode@ifstream@@QEAAHH@Z", (void *)ifstream_setmode },
    { "?setmode@ofstream@@QEAAHH@Z", (void *)ofstream_setmode },
    { "?setp@streambuf@@IEAAXPEAD0@Z", (void *)streambuf_setp },
    { "?setrwbuf@stdiobuf@@QEAAHHH@Z", (void *)stdiobuf_setrwbuf },
    { "?sgetc@streambuf@@QEAAHXZ", (void *)streambuf_sgetc },
    { "?sgetn@streambuf@@QEAAHPEADH@Z", (void *)streambuf_sgetn },
    { "?sh_none@filebuf@@2HB", (void *)&filebuf_sh_none },
    { "?sh_read@filebuf@@2HB", (void *)&filebuf_sh_read },
    { "?sh_write@filebuf@@2HB", (void *)&filebuf_sh_write },
    { "?snextc@streambuf@@QEAAHXZ", (void *)streambuf_snextc },
    { "?sputbackc@streambuf@@QEAAHD@Z", (void *)streambuf_sputbackc },
    { "?sputc@streambuf@@QEAAHH@Z", (void *)streambuf_sputc },
    { "?sputn@streambuf@@QEAAHPEBDH@Z", (void *)streambuf_sputn },
    { "?stdiofile@stdiobuf@@QEAAPEAU_iobuf@@XZ", (void *)stdiobuf_stdiofile },
    { "?stossc@streambuf@@QEAAXXZ", (void *)streambuf_stossc },
    { "?str@istrstream@@QEAAPEADXZ", (void *)istrstream_str },
    { "?str@ostrstream@@QEAAPEADXZ", (void *)ostrstream_str },
    { "?str@strstream@@QEAAPEADXZ", (void *)strstream_str },
    { "?str@strstreambuf@@QEAAPEADXZ", (void *)strstreambuf_str },
    { "?sunk_with_stdio@ios@@0HA", (void *)&ios_sunk_with_stdio },
    { "?sync@filebuf@@UEAAHXZ", (void *)filebuf_sync },
    { "?sync@istream@@QEAAHXZ", (void *)istream_sync },
    { "?sync@stdiobuf@@UEAAHXZ", (void *)stdiobuf_sync },
    { "?sync@streambuf@@UEAAHXZ", (void *)streambuf_sync },
    { "?sync@strstreambuf@@UEAAHXZ", (void *)strstreambuf_sync },
    { "?sync_with_stdio@ios@@SAXXZ", (void *)ios_sync_with_stdio },
    { "?tellg@istream@@QEAAJXZ", (void *)istream_tellg },
    { "?tellp@ostream@@QEAAJXZ", (void *)ostream_tellp },
    { "?text@filebuf@@2HB", (void *)&filebuf_text },
    { "?tie@ios@@QEAAPEAVostream@@PEAV2@@Z", (void *)ios_tie_set },
    { "?tie@ios@@QEBAPEAVostream@@XZ", (void *)ios_tie_get },
    { "?unbuffered@streambuf@@IEAAXH@Z", (void *)streambuf_unbuffered_set },
    { "?unbuffered@streambuf@@IEBAHXZ", (void *)streambuf_unbuffered_get },
    { "?underflow@filebuf@@UEAAHXZ", (void *)filebuf_underflow },
    { "?underflow@stdiobuf@@UEAAHXZ", (void *)stdiobuf_underflow },
    { "?underflow@strstreambuf@@UEAAHXZ", (void *)strstreambuf_underflow },
    { "?unlock@ios@@QEAAXXZ", (void *)ios_unlock },
    { "?unlock@streambuf@@QEAAXXZ", (void *)streambuf_unlock },
    { "?unlockbuf@ios@@QEAAXXZ", (void *)ios_unlockbuf },
    { "?unlockc@ios@@KAXXZ", (void *)ios_unlockc },
    { "?unsetf@ios@@QEAAJJ@Z", (void *)ios_unsetf },
    { "?what@exception@@UEBAPEBDXZ", (void *)MSVCP_exception_what },
    { "?width@ios@@QEAAHH@Z", (void *)ios_width_set },
    { "?width@ios@@QEBAHXZ", (void *)ios_width_get },
    { "?write@ostream@@QEAAAEAV1@PEBCH@Z", (void *)ostream_write },
    { "?write@ostream@@QEAAAEAV1@PEBDH@Z", (void *)ostream_write },
    { "?write@ostream@@QEAAAEAV1@PEBEH@Z", (void *)ostream_write },
    { "?writepad@ostream@@AEAAAEAV1@PEBD0@Z", (void *)ostream_writepad },
    { "?ws@@YAAEAVistream@@AEAV1@@Z", (void *)istream_ws },
    { "?x_curindex@ios@@0HA", (void *)&ios_curindex },
    { "?x_lockc@ios@@0U_CRT_CRITICAL_SECTION@@A", (void *)&ios_static_lock },
    { "?x_maxbit@ios@@0JA", (void *)&ios_maxbit },
    { "?x_statebuf@ios@@0PAJA", (void *)ios_statebuf },
    { "?xalloc@ios@@SAHXZ", (void *)ios_xalloc },
    { "?xsgetn@streambuf@@UEAAHPEADH@Z", (void *)streambuf_xsgetn },
    { "?xsputn@streambuf@@UEAAHPEBDH@Z", (void *)streambuf_xsputn },
    { "__dummy_export", (void *)tt_irt_dummy_export },
    { "_mtlock", (void *)tt_irt_mtlock },
    { "_mtunlock", (void *)tt_irt_mtunlock }
#else
    { "??0Iostream_init@@QAE@AAVios@@H@Z", (void *)Iostream_init_ios_ctor },
    { "??0Iostream_init@@QAE@XZ", (void *)Iostream_init_ctor },
    { "??0exception@@QAE@ABQBD@Z", (void *)MSVCP_exception_ctor },
    { "??0exception@@QAE@ABV0@@Z", (void *)exception_copy_ctor },
    { "??0exception@@QAE@XZ", (void *)MSVCP_exception_default_ctor },
    { "??0filebuf@@QAE@ABV0@@Z", (void *)filebuf_copy_ctor },
    { "??0filebuf@@QAE@H@Z", (void *)filebuf_fd_ctor },
    { "??0filebuf@@QAE@HPADH@Z", (void *)filebuf_fd_reserve_ctor },
    { "??0filebuf@@QAE@XZ", (void *)filebuf_ctor },
    { "??0fstream@@QAE@ABV0@@Z", (void *)fstream_copy_ctor },
    { "??0fstream@@QAE@H@Z", (void *)fstream_fd_ctor },
    { "??0fstream@@QAE@HPADH@Z", (void *)fstream_buffer_ctor },
    { "??0fstream@@QAE@PBDHH@Z", (void *)fstream_open_ctor },
    { "??0fstream@@QAE@XZ", (void *)fstream_ctor },
    { "??0ifstream@@QAE@ABV0@@Z", (void *)ifstream_copy_ctor },
    { "??0ifstream@@QAE@H@Z", (void *)ifstream_fd_ctor },
    { "??0ifstream@@QAE@HPADH@Z", (void *)ifstream_buffer_ctor },
    { "??0ifstream@@QAE@PBDHH@Z", (void *)ifstream_open_ctor },
    { "??0ifstream@@QAE@XZ", (void *)ifstream_ctor },
    { "??0ios@@IAE@ABV0@@Z", (void *)ios_copy_ctor },
    { "??0ios@@IAE@XZ", (void *)ios_ctor },
    { "??0ios@@QAE@PAVstreambuf@@@Z", (void *)ios_sb_ctor },
    { "??0iostream@@IAE@ABV0@@Z", (void *)iostream_copy_ctor },
    { "??0iostream@@IAE@XZ", (void *)iostream_ctor },
    { "??0iostream@@QAE@PAVstreambuf@@@Z", (void *)iostream_sb_ctor },
    { "??0istream@@IAE@ABV0@@Z", (void *)istream_copy_ctor },
    { "??0istream@@IAE@XZ", (void *)istream_ctor },
    { "??0istream@@QAE@PAVstreambuf@@@Z", (void *)istream_sb_ctor },
    { "??0istream_withassign@@QAE@ABV0@@Z", (void *)istream_withassign_copy_ctor },
    { "??0istream_withassign@@QAE@PAVstreambuf@@@Z", (void *)istream_withassign_sb_ctor },
    { "??0istream_withassign@@QAE@XZ", (void *)istream_withassign_ctor },
    { "??0istrstream@@QAE@ABV0@@Z", (void *)istrstream_copy_ctor },
    { "??0istrstream@@QAE@PAD@Z", (void *)istrstream_str_ctor },
    { "??0istrstream@@QAE@PADH@Z", (void *)istrstream_buffer_ctor },
    { "??0logic_error@@QAE@ABQBD@Z", (void *)MSVCP_logic_error_ctor },
    { "??0logic_error@@QAE@ABV0@@Z", (void *)logic_error_copy_ctor },
    { "??0ofstream@@QAE@ABV0@@Z", (void *)ofstream_copy_ctor },
    { "??0ofstream@@QAE@H@Z", (void *)ofstream_fd_ctor },
    { "??0ofstream@@QAE@HPADH@Z", (void *)ofstream_buffer_ctor },
    { "??0ofstream@@QAE@PBDHH@Z", (void *)ofstream_open_ctor },
    { "??0ofstream@@QAE@XZ", (void *)ofstream_ctor },
    { "??0ostream@@IAE@ABV0@@Z", (void *)ostream_copy_ctor },
    { "??0ostream@@IAE@XZ", (void *)ostream_ctor },
    { "??0ostream@@QAE@PAVstreambuf@@@Z", (void *)ostream_sb_ctor },
    { "??0ostream_withassign@@QAE@ABV0@@Z", (void *)ostream_withassign_copy_ctor },
    { "??0ostream_withassign@@QAE@PAVstreambuf@@@Z", (void *)ostream_withassign_sb_ctor },
    { "??0ostream_withassign@@QAE@XZ", (void *)ostream_withassign_ctor },
    { "??0ostrstream@@QAE@ABV0@@Z", (void *)ostrstream_copy_ctor },
    { "??0ostrstream@@QAE@PADHH@Z", (void *)ostrstream_buffer_ctor },
    { "??0ostrstream@@QAE@XZ", (void *)ostrstream_ctor },
    { "??0stdiobuf@@QAE@ABV0@@Z", (void *)stdiobuf_copy_ctor },
    { "??0stdiobuf@@QAE@PAU_iobuf@@@Z", (void *)stdiobuf_file_ctor },
    { "??0stdiostream@@QAE@ABV0@@Z", (void *)stdiostream_copy_ctor },
    { "??0stdiostream@@QAE@PAU_iobuf@@@Z", (void *)stdiostream_file_ctor },
    { "??0streambuf@@IAE@PADH@Z", (void *)streambuf_reserve_ctor },
    { "??0streambuf@@IAE@XZ", (void *)streambuf_ctor },
    { "??0streambuf@@QAE@ABV0@@Z", (void *)streambuf_copy_ctor },
    { "??0strstream@@QAE@ABV0@@Z", (void *)strstream_copy_ctor },
    { "??0strstream@@QAE@PADHH@Z", (void *)strstream_buffer_ctor },
    { "??0strstream@@QAE@XZ", (void *)strstream_ctor },
    { "??0strstreambuf@@QAE@ABV0@@Z", (void *)strstreambuf_copy_ctor },
    { "??0strstreambuf@@QAE@H@Z", (void *)strstreambuf_dynamic_ctor },
    { "??0strstreambuf@@QAE@P6APAXJ@ZP6AXPAX@Z@Z", (void *)strstreambuf_funcs_ctor },
    { "??0strstreambuf@@QAE@PADH0@Z", (void *)strstreambuf_buffer_ctor },
    { "??0strstreambuf@@QAE@PAEH0@Z", (void *)strstreambuf_ubuffer_ctor },
    { "??0strstreambuf@@QAE@XZ", (void *)strstreambuf_ctor },
    { "??1Iostream_init@@QAE@XZ", (void *)Iostream_init_dtor },
    { "??1exception@@UAE@XZ", (void *)MSVCP_exception_dtor },
    { "??1filebuf@@UAE@XZ", (void *)filebuf_dtor },
    { "??1fstream@@UAE@XZ", (void *)iostream_dtor },
    { "??1ifstream@@UAE@XZ", (void *)istream_dtor },
    { "??1ios@@UAE@XZ", (void *)ios_dtor },
    { "??1iostream@@UAE@XZ", (void *)iostream_dtor },
    { "??1istream@@UAE@XZ", (void *)istream_dtor },
    { "??1istream_withassign@@UAE@XZ", (void *)istream_dtor },
    { "??1istrstream@@UAE@XZ", (void *)istream_dtor },
    { "??1logic_error@@UAE@XZ", (void *)MSVCP_logic_error_dtor },
    { "??1ofstream@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostream@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostream_withassign@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostrstream@@UAE@XZ", (void *)ostream_dtor },
    { "??1stdiobuf@@UAE@XZ", (void *)stdiobuf_dtor },
    { "??1stdiostream@@UAE@XZ", (void *)iostream_dtor },
    { "??1streambuf@@UAE@XZ", (void *)streambuf_dtor },
    { "??1strstream@@UAE@XZ", (void *)iostream_dtor },
    { "??1strstreambuf@@UAE@XZ", (void *)strstreambuf_dtor },
    { "??4Iostream_init@@QAEAAV0@ABV0@@Z", (void *)Iostream_init_assign },
    { "??4exception@@QAEAAV0@ABV0@@Z", (void *)MSVCP_exception_assign },
    { "??4filebuf@@QAEAAV0@ABV0@@Z", (void *)filebuf_assign },
    { "??4fstream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4ifstream@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4ios@@IAEAAV0@ABV0@@Z", (void *)ios_assign },
    { "??4iostream@@IAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4iostream@@IAEAAV0@PAVstreambuf@@@Z", (void *)iostream_assign_sb },
    { "??4istream@@IAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4istream@@IAEAAV0@PAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istream_withassign@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QAEAAVistream@@ABV1@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QAEAAVistream@@PAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istrstream@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4logic_error@@QAEAAV0@ABV0@@Z", (void *)MSVCP_logic_error_assign },
    { "??4ofstream@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IAEAAV0@PAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostream_withassign@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QAEAAVostream@@ABV1@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QAEAAVostream@@PAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostrstream@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4stdiobuf@@QAEAAV0@ABV0@@Z", (void *)stdiobuf_assign },
    { "??4stdiostream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4streambuf@@QAEAAV0@ABV0@@Z", (void *)streambuf_assign },
    { "??4strstream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4strstreambuf@@QAEAAV0@ABV0@@Z", (void *)strstreambuf_assign },
    { "??5istream@@QAEAAV0@AAC@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAD@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAE@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAF@Z", (void *)istream_read_short },
    { "??5istream@@QAEAAV0@AAG@Z", (void *)istream_read_unsigned_short },
    { "??5istream@@QAEAAV0@AAH@Z", (void *)istream_read_int },
    { "??5istream@@QAEAAV0@AAI@Z", (void *)istream_read_unsigned_int },
    { "??5istream@@QAEAAV0@AAJ@Z", (void *)istream_read_long },
    { "??5istream@@QAEAAV0@AAK@Z", (void *)istream_read_unsigned_long },
    { "??5istream@@QAEAAV0@AAM@Z", (void *)istream_read_float },
    { "??5istream@@QAEAAV0@AAN@Z", (void *)istream_read_double },
    { "??5istream@@QAEAAV0@AAO@Z", (void *)istream_read_long_double },
    { "??5istream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z", (void *)istream_read_manip },
    { "??5istream@@QAEAAV0@P6AAAVios@@AAV1@@Z@Z", (void *)istream_read_ios_manip },
    { "??5istream@@QAEAAV0@PAC@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAD@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAE@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAVstreambuf@@@Z", (void *)istream_read_streambuf },
    { "??6ostream@@QAEAAV0@C@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@D@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@E@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@F@Z", (void *)ostream_print_short },
    { "??6ostream@@QAEAAV0@G@Z", (void *)ostream_print_unsigned_short },
    { "??6ostream@@QAEAAV0@H@Z", (void *)ostream_print_int },
    { "??6ostream@@QAEAAV0@I@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QAEAAV0@J@Z", (void *)ostream_print_int },
    { "??6ostream@@QAEAAV0@K@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QAEAAV0@M@Z", (void *)ostream_print_float },
    { "??6ostream@@QAEAAV0@N@Z", (void *)ostream_print_double },
    { "??6ostream@@QAEAAV0@O@Z", (void *)ostream_print_double },
    { "??6ostream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z", (void *)ostream_print_manip },
    { "??6ostream@@QAEAAV0@P6AAAVios@@AAV1@@Z@Z", (void *)ostream_print_ios_manip },
    { "??6ostream@@QAEAAV0@PAVstreambuf@@@Z", (void *)ostream_print_streambuf },
    { "??6ostream@@QAEAAV0@PBC@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBD@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBE@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBX@Z", (void *)ostream_print_ptr },
    { "??7ios@@QBEHXZ", (void *)ios_op_not },
    { "??Bios@@QBEPAXXZ", (void *)ios_op_void },
    { "??_Dfstream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Difstream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Diostream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Distream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Distream_withassign@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Distrstream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Dofstream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream_withassign@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostrstream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dstdiostream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Dstrstream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Eexception@@UAEPAXI@Z", (void *)MSVCP_exception_vector_dtor },
    { "??_Efilebuf@@UAEPAXI@Z", (void *)filebuf_vector_dtor },
    { "??_Efstream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Eifstream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eios@@UAEPAXI@Z", (void *)ios_vector_dtor },
    { "??_Eiostream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Eistream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eistream_withassign@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eistrstream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Elogic_error@@UAEPAXI@Z", (void *)MSVCP_logic_error_vector_dtor },
    { "??_Eofstream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostream_withassign@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostrstream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Estdiobuf@@UAEPAXI@Z", (void *)stdiobuf_vector_dtor },
    { "??_Estdiostream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Estreambuf@@UAEPAXI@Z", (void *)streambuf_vector_dtor },
    { "??_Estrstream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Estrstreambuf@@UAEPAXI@Z", (void *)strstreambuf_vector_dtor },
    { "??_Gexception@@UAEPAXI@Z", (void *)MSVCP_exception_scalar_dtor },
    { "??_Gfilebuf@@UAEPAXI@Z", (void *)filebuf_scalar_dtor },
    { "??_Gfstream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gifstream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gios@@UAEPAXI@Z", (void *)ios_scalar_dtor },
    { "??_Giostream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gistream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gistream_withassign@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gistrstream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Glogic_error@@UAEPAXI@Z", (void *)MSVCP_logic_error_scalar_dtor },
    { "??_Gofstream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostream_withassign@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostrstream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gstdiobuf@@UAEPAXI@Z", (void *)stdiobuf_scalar_dtor },
    { "??_Gstdiostream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gstreambuf@@UAEPAXI@Z", (void *)streambuf_scalar_dtor },
    { "??_Gstrstream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gstrstreambuf@@UAEPAXI@Z", (void *)strstreambuf_scalar_dtor },
    { "?allocate@streambuf@@IAEHXZ", (void *)streambuf_allocate },
    { "?attach@filebuf@@QAEPAV1@H@Z", (void *)filebuf_attach },
    { "?attach@fstream@@QAEXH@Z", (void *)fstream_attach },
    { "?attach@ifstream@@QAEXH@Z", (void *)ifstream_attach },
    { "?attach@ofstream@@QAEXH@Z", (void *)ofstream_attach },
    { "?bad@ios@@QBEHXZ", (void *)ios_bad },
    { "?base@streambuf@@IBEPADXZ", (void *)streambuf_base },
    { "?bitalloc@ios@@SAJXZ", (void *)ios_bitalloc },
    { "?blen@streambuf@@IBEHXZ", (void *)streambuf_blen },
    { "?clear@ios@@QAEXH@Z", (void *)ios_clear },
    { "?close@filebuf@@QAEPAV1@XZ", (void *)filebuf_close },
    { "?close@fstream@@QAEXXZ", (void *)fstream_close },
    { "?close@ifstream@@QAEXXZ", (void *)ifstream_close },
    { "?close@ofstream@@QAEXXZ", (void *)ofstream_close },
    { "?clrlock@ios@@QAAXXZ", (void *)ios_clrlock },
    { "?clrlock@streambuf@@QAEXXZ", (void *)streambuf_clrlock },
    { "?dbp@streambuf@@QAEXXZ", (void *)streambuf_dbp },
    { "?dec@@YAAAVios@@AAV1@@Z", (void *)ios_dec },
    { "?delbuf@ios@@QAEXH@Z", (void *)ios_delbuf_set },
    { "?delbuf@ios@@QBEHXZ", (void *)ios_delbuf_get },
    { "?doallocate@streambuf@@MAEHXZ", (void *)streambuf_doallocate },
    { "?doallocate@strstreambuf@@MAEHXZ", (void *)strstreambuf_doallocate },
    { "?eatwhite@istream@@QAEXXZ", (void *)istream_eatwhite },
    { "?eback@streambuf@@IBEPADXZ", (void *)streambuf_eback },
    { "?ebuf@streambuf@@IBEPADXZ", (void *)streambuf_ebuf },
    { "?egptr@streambuf@@IBEPADXZ", (void *)streambuf_egptr },
    { "?endl@@YAAAVostream@@AAV1@@Z", (void *)ostream_endl },
    { "?ends@@YAAAVostream@@AAV1@@Z", (void *)ostream_ends },
    { "?eof@ios@@QBEHXZ", (void *)ios_eof },
    { "?epptr@streambuf@@IBEPADXZ", (void *)streambuf_epptr },
    { "?fail@ios@@QBEHXZ", (void *)ios_fail },
    { "?fd@filebuf@@QBEHXZ", (void *)filebuf_fd },
    { "?fd@fstream@@QBEHXZ", (void *)fstream_fd },
    { "?fd@ifstream@@QBEHXZ", (void *)ifstream_fd },
    { "?fd@ofstream@@QBEHXZ", (void *)ofstream_fd },
    { "?fill@ios@@QAEDD@Z", (void *)ios_fill_set },
    { "?fill@ios@@QBEDXZ", (void *)ios_fill_get },
    { "?flags@ios@@QAEJJ@Z", (void *)ios_flags_set },
    { "?flags@ios@@QBEJXZ", (void *)ios_flags_get },
    { "?flush@@YAAAVostream@@AAV1@@Z", (void *)ostream_flush_manip },
    { "?flush@ostream@@QAEAAV1@XZ", (void *)ostream_flush },
    { "?freeze@strstreambuf@@QAEXH@Z", (void *)strstreambuf_freeze },
    { "?gbump@streambuf@@IAEXH@Z", (void *)streambuf_gbump },
    { "?gcount@istream@@QBEHXZ", (void *)istream_gcount },
    { "?get@istream@@IAEAAV1@PADHH@Z", (void *)istream_get_str_delim },
    { "?get@istream@@QAEAAV1@AAC@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAD@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAE@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAVstreambuf@@D@Z", (void *)istream_get_sb },
    { "?get@istream@@QAEAAV1@PACHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEAAV1@PADHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEAAV1@PAEHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEHXZ", (void *)istream_get },
    { "?getdouble@istream@@AAEHPADH@Z", (void *)istream_getdouble },
    { "?getint@istream@@AAEHPAD@Z", (void *)istream_getint },
    { "?getline@istream@@QAEAAV1@PACHD@Z", (void *)istream_getline },
    { "?getline@istream@@QAEAAV1@PADHD@Z", (void *)istream_getline },
    { "?getline@istream@@QAEAAV1@PAEHD@Z", (void *)istream_getline },
    { "?good@ios@@QBEHXZ", (void *)ios_good },
    { "?gptr@streambuf@@IBEPADXZ", (void *)streambuf_gptr },
    { "?hex@@YAAAVios@@AAV1@@Z", (void *)ios_hex },
    { "?ignore@istream@@QAEAAV1@HH@Z", (void *)istream_ignore },
    { "?in_avail@streambuf@@QBEHXZ", (void *)streambuf_in_avail },
    { "?init@ios@@IAEXPAVstreambuf@@@Z", (void *)ios_init },
    { "?ipfx@istream@@QAEHH@Z", (void *)istream_ipfx },
    { "?is_open@filebuf@@QBEHXZ", (void *)filebuf_is_open },
    { "?is_open@fstream@@QBEHXZ", (void *)fstream_is_open },
    { "?is_open@ifstream@@QBEHXZ", (void *)ifstream_is_open },
    { "?is_open@ofstream@@QBEHXZ", (void *)ofstream_is_open },
    { "?isfx@istream@@QAEXXZ", (void *)istream_isfx },
    { "?iword@ios@@QBEAAJH@Z", (void *)ios_iword },
    { "?lock@ios@@QAAXXZ", (void *)ios_lock },
    { "?lock@streambuf@@QAEXXZ", (void *)streambuf_lock },
    { "?lockbuf@ios@@QAAXXZ", (void *)ios_lockbuf },
    { "?lockc@ios@@KAXXZ", (void *)ios_lockc },
    { "?lockptr@ios@@IAEPAU_CRT_CRITICAL_SECTION@@XZ", (void *)ios_lockptr },
    { "?lockptr@streambuf@@IAEPAU_CRT_CRITICAL_SECTION@@XZ", (void *)streambuf_lockptr },
    { "?oct@@YAAAVios@@AAV1@@Z", (void *)ios_oct },
    { "?open@filebuf@@QAEPAV1@PBDHH@Z", (void *)filebuf_open },
    { "?open@fstream@@QAEXPBDHH@Z", (void *)fstream_open },
    { "?open@ifstream@@QAEXPBDHH@Z", (void *)ifstream_open },
    { "?open@ofstream@@QAEXPBDHH@Z", (void *)ofstream_open },
    { "?opfx@ostream@@QAEHXZ", (void *)ostream_opfx },
    { "?osfx@ostream@@QAEXXZ", (void *)ostream_osfx },
    { "?out_waiting@streambuf@@QBEHXZ", (void *)streambuf_out_waiting },
    { "?overflow@filebuf@@UAEHH@Z", (void *)filebuf_overflow },
    { "?overflow@stdiobuf@@UAEHH@Z", (void *)stdiobuf_overflow },
    { "?overflow@strstreambuf@@UAEHH@Z", (void *)strstreambuf_overflow },
    { "?pbackfail@stdiobuf@@UAEHH@Z", (void *)stdiobuf_pbackfail },
    { "?pbackfail@streambuf@@UAEHH@Z", (void *)streambuf_pbackfail },
    { "?pbase@streambuf@@IBEPADXZ", (void *)streambuf_pbase },
    { "?pbump@streambuf@@IAEXH@Z", (void *)streambuf_pbump },
    { "?pcount@ostrstream@@QBEHXZ", (void *)ostrstream_pcount },
    { "?pcount@strstream@@QBEHXZ", (void *)strstream_pcount },
    { "?peek@istream@@QAEHXZ", (void *)istream_peek },
    { "?pptr@streambuf@@IBEPADXZ", (void *)streambuf_pptr },
    { "?precision@ios@@QAEHH@Z", (void *)ios_precision_set },
    { "?precision@ios@@QBEHXZ", (void *)ios_precision_get },
    { "?put@ostream@@QAEAAV1@C@Z", (void *)ostream_put },
    { "?put@ostream@@QAEAAV1@D@Z", (void *)ostream_put },
    { "?put@ostream@@QAEAAV1@E@Z", (void *)ostream_put },
    { "?putback@istream@@QAEAAV1@D@Z", (void *)istream_putback },
    { "?pword@ios@@QBEAAPAXH@Z", (void *)ios_pword },
    { "?rdbuf@fstream@@QBEPAVfilebuf@@XZ", (void *)fstream_rdbuf },
    { "?rdbuf@ifstream@@QBEPAVfilebuf@@XZ", (void *)ifstream_rdbuf },
    { "?rdbuf@ios@@QBEPAVstreambuf@@XZ", (void *)ios_rdbuf },
    { "?rdbuf@istrstream@@QBEPAVstrstreambuf@@XZ", (void *)istrstream_rdbuf },
    { "?rdbuf@ofstream@@QBEPAVfilebuf@@XZ", (void *)ofstream_rdbuf },
    { "?rdbuf@ostrstream@@QBEPAVstrstreambuf@@XZ", (void *)ostrstream_rdbuf },
    { "?rdbuf@stdiostream@@QBEPAVstdiobuf@@XZ", (void *)stdiostream_rdbuf },
    { "?rdbuf@strstream@@QBEPAVstrstreambuf@@XZ", (void *)strstream_rdbuf },
    { "?rdstate@ios@@QBEHXZ", (void *)ios_rdstate },
    { "?read@istream@@QAEAAV1@PACH@Z", (void *)istream_read },
    { "?read@istream@@QAEAAV1@PADH@Z", (void *)istream_read },
    { "?read@istream@@QAEAAV1@PAEH@Z", (void *)istream_read },
    { "?sbumpc@streambuf@@QAEHXZ", (void *)streambuf_sbumpc },
    { "?seekg@istream@@QAEAAV1@J@Z", (void *)istream_seekg },
    { "?seekg@istream@@QAEAAV1@JW4seek_dir@ios@@@Z", (void *)istream_seekg_offset },
    { "?seekoff@filebuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)filebuf_seekoff },
    { "?seekoff@stdiobuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)stdiobuf_seekoff },
    { "?seekoff@streambuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)streambuf_seekoff },
    { "?seekoff@strstreambuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)strstreambuf_seekoff },
    { "?seekp@ostream@@QAEAAV1@J@Z", (void *)ostream_seekp },
    { "?seekp@ostream@@QAEAAV1@JW4seek_dir@ios@@@Z", (void *)ostream_seekp_offset },
    { "?seekpos@streambuf@@UAEJJH@Z", (void *)streambuf_seekpos },
    { "?setb@streambuf@@IAEXPAD0H@Z", (void *)streambuf_setb },
    { "?setbuf@filebuf@@UAEPAVstreambuf@@PADH@Z", (void *)filebuf_setbuf },
    { "?setbuf@fstream@@QAEPAVstreambuf@@PADH@Z", (void *)fstream_setbuf },
    { "?setbuf@ifstream@@QAEPAVstreambuf@@PADH@Z", (void *)ifstream_setbuf },
    { "?setbuf@ofstream@@QAEPAVstreambuf@@PADH@Z", (void *)ofstream_setbuf },
    { "?setbuf@streambuf@@UAEPAV1@PADH@Z", (void *)streambuf_setbuf },
    { "?setbuf@strstreambuf@@UAEPAVstreambuf@@PADH@Z", (void *)strstreambuf_setbuf },
    { "?setf@ios@@QAEJJ@Z", (void *)ios_setf },
    { "?setf@ios@@QAEJJJ@Z", (void *)ios_setf_mask },
    { "?setg@streambuf@@IAEXPAD00@Z", (void *)streambuf_setg },
    { "?setlock@ios@@QAAXXZ", (void *)ios_setlock },
    { "?setlock@streambuf@@QAEXXZ", (void *)streambuf_setlock },
    { "?setmode@filebuf@@QAEHH@Z", (void *)filebuf_setmode },
    { "?setmode@fstream@@QAEHH@Z", (void *)fstream_setmode },
    { "?setmode@ifstream@@QAEHH@Z", (void *)ifstream_setmode },
    { "?setmode@ofstream@@QAEHH@Z", (void *)ofstream_setmode },
    { "?setp@streambuf@@IAEXPAD0@Z", (void *)streambuf_setp },
    { "?setrwbuf@stdiobuf@@QAEHHH@Z", (void *)stdiobuf_setrwbuf },
    { "?sgetc@streambuf@@QAEHXZ", (void *)streambuf_sgetc },
    { "?sgetn@streambuf@@QAEHPADH@Z", (void *)streambuf_sgetn },
    { "?snextc@streambuf@@QAEHXZ", (void *)streambuf_snextc },
    { "?sputbackc@streambuf@@QAEHD@Z", (void *)streambuf_sputbackc },
    { "?sputc@streambuf@@QAEHH@Z", (void *)streambuf_sputc },
    { "?sputn@streambuf@@QAEHPBDH@Z", (void *)streambuf_sputn },
    { "?stdiofile@stdiobuf@@QAEPAU_iobuf@@XZ", (void *)stdiobuf_stdiofile },
    { "?stossc@streambuf@@QAEXXZ", (void *)streambuf_stossc },
    { "?str@istrstream@@QAEPADXZ", (void *)istrstream_str },
    { "?str@ostrstream@@QAEPADXZ", (void *)ostrstream_str },
    { "?str@strstream@@QAEPADXZ", (void *)strstream_str },
    { "?str@strstreambuf@@QAEPADXZ", (void *)strstreambuf_str },
    { "?sync@filebuf@@UAEHXZ", (void *)filebuf_sync },
    { "?sync@istream@@QAEHXZ", (void *)istream_sync },
    { "?sync@stdiobuf@@UAEHXZ", (void *)stdiobuf_sync },
    { "?sync@streambuf@@UAEHXZ", (void *)streambuf_sync },
    { "?sync@strstreambuf@@UAEHXZ", (void *)strstreambuf_sync },
    { "?sync_with_stdio@ios@@SAXXZ", (void *)ios_sync_with_stdio },
    { "?tellg@istream@@QAEJXZ", (void *)istream_tellg },
    { "?tellp@ostream@@QAEJXZ", (void *)ostream_tellp },
    { "?tie@ios@@QAEPAVostream@@PAV2@@Z", (void *)ios_tie_set },
    { "?tie@ios@@QBEPAVostream@@XZ", (void *)ios_tie_get },
    { "?unbuffered@streambuf@@IAEXH@Z", (void *)streambuf_unbuffered_set },
    { "?unbuffered@streambuf@@IBEHXZ", (void *)streambuf_unbuffered_get },
    { "?underflow@filebuf@@UAEHXZ", (void *)filebuf_underflow },
    { "?underflow@stdiobuf@@UAEHXZ", (void *)stdiobuf_underflow },
    { "?underflow@strstreambuf@@UAEHXZ", (void *)strstreambuf_underflow },
    { "?unlock@ios@@QAAXXZ", (void *)ios_unlock },
    { "?unlock@streambuf@@QAEXXZ", (void *)streambuf_unlock },
    { "?unlockbuf@ios@@QAAXXZ", (void *)ios_unlockbuf },
    { "?unlockc@ios@@KAXXZ", (void *)ios_unlockc },
    { "?unsetf@ios@@QAEJJ@Z", (void *)ios_unsetf },
    { "?what@exception@@UBEPBDXZ", (void *)MSVCP_exception_what },
    { "?width@ios@@QAEHH@Z", (void *)ios_width_set },
    { "?width@ios@@QBEHXZ", (void *)ios_width_get },
    { "?write@ostream@@QAEAAV1@PBCH@Z", (void *)ostream_write },
    { "?write@ostream@@QAEAAV1@PBDH@Z", (void *)ostream_write },
    { "?write@ostream@@QAEAAV1@PBEH@Z", (void *)ostream_write },
    { "?writepad@ostream@@AAEAAV1@PBD0@Z", (void *)ostream_writepad },
    { "?ws@@YAAAVistream@@AAV1@@Z", (void *)istream_ws },
    { "?xalloc@ios@@SAHXZ", (void *)ios_xalloc },
    { "?xsgetn@streambuf@@UAEHPADH@Z", (void *)streambuf_xsgetn },
    { "?xsputn@streambuf@@UAEHPBDH@Z", (void *)streambuf_xsputn },
    { "__dummy_export", (void *)tt_irt_dummy_export },
    { "_mtlock", (void *)tt_irt_mtlock },
    { "_mtunlock", (void *)tt_irt_mtunlock }
#endif
)

#ifndef __x86_64__
TT_EXPORTS("msvcrt40", msvcrt40_irt,
    { "??0Iostream_init@@QAE@AAVios@@H@Z", (void *)Iostream_init_ios_ctor },
    { "??0Iostream_init@@QAE@XZ", (void *)Iostream_init_ctor },
    { "??0filebuf@@QAE@ABV0@@Z", (void *)filebuf_copy_ctor },
    { "??0filebuf@@QAE@H@Z", (void *)filebuf_fd_ctor },
    { "??0filebuf@@QAE@HPADH@Z", (void *)filebuf_fd_reserve_ctor },
    { "??0filebuf@@QAE@XZ", (void *)filebuf_ctor },
    { "??0fstream@@QAE@ABV0@@Z", (void *)fstream_copy_ctor },
    { "??0fstream@@QAE@H@Z", (void *)fstream_fd_ctor },
    { "??0fstream@@QAE@HPADH@Z", (void *)fstream_buffer_ctor },
    { "??0fstream@@QAE@PBDHH@Z", (void *)fstream_open_ctor },
    { "??0fstream@@QAE@XZ", (void *)fstream_ctor },
    { "??0ifstream@@QAE@ABV0@@Z", (void *)ifstream_copy_ctor },
    { "??0ifstream@@QAE@H@Z", (void *)ifstream_fd_ctor },
    { "??0ifstream@@QAE@HPADH@Z", (void *)ifstream_buffer_ctor },
    { "??0ifstream@@QAE@PBDHH@Z", (void *)ifstream_open_ctor },
    { "??0ifstream@@QAE@XZ", (void *)ifstream_ctor },
    { "??0ios@@IAE@ABV0@@Z", (void *)ios_copy_ctor },
    { "??0ios@@IAE@XZ", (void *)ios_ctor },
    { "??0ios@@QAE@PAVstreambuf@@@Z", (void *)ios_sb_ctor },
    { "??0iostream@@IAE@ABV0@@Z", (void *)iostream_copy_ctor },
    { "??0iostream@@IAE@XZ", (void *)iostream_ctor },
    { "??0iostream@@QAE@PAVstreambuf@@@Z", (void *)iostream_sb_ctor },
    { "??0istream@@IAE@ABV0@@Z", (void *)istream_copy_ctor },
    { "??0istream@@IAE@XZ", (void *)istream_ctor },
    { "??0istream@@QAE@PAVstreambuf@@@Z", (void *)istream_sb_ctor },
    { "??0istream_withassign@@QAE@ABV0@@Z", (void *)istream_withassign_copy_ctor },
    { "??0istream_withassign@@QAE@PAVstreambuf@@@Z", (void *)istream_withassign_sb_ctor },
    { "??0istream_withassign@@QAE@XZ", (void *)istream_withassign_ctor },
    { "??0istrstream@@QAE@ABV0@@Z", (void *)istrstream_copy_ctor },
    { "??0istrstream@@QAE@PAD@Z", (void *)istrstream_str_ctor },
    { "??0istrstream@@QAE@PADH@Z", (void *)istrstream_buffer_ctor },
    { "??0logic_error@@QAE@ABQBD@Z", (void *)MSVCP_logic_error_ctor },
    { "??0logic_error@@QAE@ABV0@@Z", (void *)logic_error_copy_ctor },
    { "??0ofstream@@QAE@ABV0@@Z", (void *)ofstream_copy_ctor },
    { "??0ofstream@@QAE@H@Z", (void *)ofstream_fd_ctor },
    { "??0ofstream@@QAE@HPADH@Z", (void *)ofstream_buffer_ctor },
    { "??0ofstream@@QAE@PBDHH@Z", (void *)ofstream_open_ctor },
    { "??0ofstream@@QAE@XZ", (void *)ofstream_ctor },
    { "??0ostream@@IAE@ABV0@@Z", (void *)ostream_copy_ctor },
    { "??0ostream@@IAE@XZ", (void *)ostream_ctor },
    { "??0ostream@@QAE@PAVstreambuf@@@Z", (void *)ostream_sb_ctor },
    { "??0ostream_withassign@@QAE@ABV0@@Z", (void *)ostream_withassign_copy_ctor },
    { "??0ostream_withassign@@QAE@PAVstreambuf@@@Z", (void *)ostream_withassign_sb_ctor },
    { "??0ostream_withassign@@QAE@XZ", (void *)ostream_withassign_ctor },
    { "??0ostrstream@@QAE@ABV0@@Z", (void *)ostrstream_copy_ctor },
    { "??0ostrstream@@QAE@PADHH@Z", (void *)ostrstream_buffer_ctor },
    { "??0ostrstream@@QAE@XZ", (void *)ostrstream_ctor },
    { "??0stdiobuf@@QAE@ABV0@@Z", (void *)stdiobuf_copy_ctor },
    { "??0stdiobuf@@QAE@PAU_iobuf@@@Z", (void *)stdiobuf_file_ctor },
    { "??0stdiostream@@QAE@ABV0@@Z", (void *)stdiostream_copy_ctor },
    { "??0stdiostream@@QAE@PAU_iobuf@@@Z", (void *)stdiostream_file_ctor },
    { "??0streambuf@@IAE@PADH@Z", (void *)streambuf_reserve_ctor },
    { "??0streambuf@@IAE@XZ", (void *)streambuf_ctor },
    { "??0streambuf@@QAE@ABV0@@Z", (void *)streambuf_copy_ctor },
    { "??0strstream@@QAE@ABV0@@Z", (void *)strstream_copy_ctor },
    { "??0strstream@@QAE@PADHH@Z", (void *)strstream_buffer_ctor },
    { "??0strstream@@QAE@XZ", (void *)strstream_ctor },
    { "??0strstreambuf@@QAE@ABV0@@Z", (void *)strstreambuf_copy_ctor },
    { "??0strstreambuf@@QAE@H@Z", (void *)strstreambuf_dynamic_ctor },
    { "??0strstreambuf@@QAE@P6APAXJ@ZP6AXPAX@Z@Z", (void *)strstreambuf_funcs_ctor },
    { "??0strstreambuf@@QAE@PADH0@Z", (void *)strstreambuf_buffer_ctor },
    { "??0strstreambuf@@QAE@XZ", (void *)strstreambuf_ctor },
    { "??1Iostream_init@@QAE@XZ", (void *)Iostream_init_dtor },
    { "??1filebuf@@UAE@XZ", (void *)filebuf_dtor },
    { "??1fstream@@UAE@XZ", (void *)iostream_dtor },
    { "??1ifstream@@UAE@XZ", (void *)istream_dtor },
    { "??1ios@@UAE@XZ", (void *)ios_dtor },
    { "??1iostream@@UAE@XZ", (void *)iostream_dtor },
    { "??1istream@@UAE@XZ", (void *)istream_dtor },
    { "??1istream_withassign@@UAE@XZ", (void *)istream_dtor },
    { "??1istrstream@@UAE@XZ", (void *)istream_dtor },
    { "??1logic_error@@UAE@XZ", (void *)MSVCP_logic_error_dtor },
    { "??1ofstream@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostream@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostream_withassign@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostrstream@@UAE@XZ", (void *)ostream_dtor },
    { "??1stdiobuf@@UAE@XZ", (void *)stdiobuf_dtor },
    { "??1stdiostream@@UAE@XZ", (void *)iostream_dtor },
    { "??1streambuf@@UAE@XZ", (void *)streambuf_dtor },
    { "??1strstream@@UAE@XZ", (void *)iostream_dtor },
    { "??1strstreambuf@@UAE@XZ", (void *)strstreambuf_dtor },
    { "??4Iostream_init@@QAEAAV0@ABV0@@Z", (void *)Iostream_init_assign },
    { "??4filebuf@@QAEAAV0@ABV0@@Z", (void *)filebuf_assign },
    { "??4fstream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4ifstream@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4ios@@IAEAAV0@ABV0@@Z", (void *)ios_assign },
    { "??4iostream@@IAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4iostream@@IAEAAV0@PAVstreambuf@@@Z", (void *)iostream_assign_sb },
    { "??4istream@@IAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4istream@@IAEAAV0@PAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istream_withassign@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QAEAAVistream@@ABV1@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QAEAAVistream@@PAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istrstream@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4logic_error@@QAEAAV0@ABV0@@Z", (void *)MSVCP_logic_error_assign },
    { "??4ofstream@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IAEAAV0@PAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostream_withassign@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QAEAAVostream@@ABV1@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QAEAAVostream@@PAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostrstream@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4stdiobuf@@QAEAAV0@ABV0@@Z", (void *)stdiobuf_assign },
    { "??4stdiostream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4streambuf@@QAEAAV0@ABV0@@Z", (void *)streambuf_assign },
    { "??4strstream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4strstreambuf@@QAEAAV0@ABV0@@Z", (void *)strstreambuf_assign },
    { "??5istream@@QAEAAV0@AAC@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAD@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAE@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAF@Z", (void *)istream_read_short },
    { "??5istream@@QAEAAV0@AAG@Z", (void *)istream_read_unsigned_short },
    { "??5istream@@QAEAAV0@AAH@Z", (void *)istream_read_int },
    { "??5istream@@QAEAAV0@AAI@Z", (void *)istream_read_unsigned_int },
    { "??5istream@@QAEAAV0@AAJ@Z", (void *)istream_read_long },
    { "??5istream@@QAEAAV0@AAK@Z", (void *)istream_read_unsigned_long },
    { "??5istream@@QAEAAV0@AAM@Z", (void *)istream_read_float },
    { "??5istream@@QAEAAV0@AAN@Z", (void *)istream_read_double },
    { "??5istream@@QAEAAV0@AAO@Z", (void *)istream_read_long_double },
    { "??5istream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z", (void *)istream_read_manip },
    { "??5istream@@QAEAAV0@P6AAAVios@@AAV1@@Z@Z", (void *)istream_read_ios_manip },
    { "??5istream@@QAEAAV0@PAC@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAD@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAE@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAVstreambuf@@@Z", (void *)istream_read_streambuf },
    { "??6ostream@@QAEAAV0@C@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@D@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@E@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@F@Z", (void *)ostream_print_short },
    { "??6ostream@@QAEAAV0@G@Z", (void *)ostream_print_unsigned_short },
    { "??6ostream@@QAEAAV0@H@Z", (void *)ostream_print_int },
    { "??6ostream@@QAEAAV0@I@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QAEAAV0@J@Z", (void *)ostream_print_int },
    { "??6ostream@@QAEAAV0@K@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QAEAAV0@M@Z", (void *)ostream_print_float },
    { "??6ostream@@QAEAAV0@N@Z", (void *)ostream_print_double },
    { "??6ostream@@QAEAAV0@O@Z", (void *)ostream_print_double },
    { "??6ostream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z", (void *)ostream_print_manip },
    { "??6ostream@@QAEAAV0@P6AAAVios@@AAV1@@Z@Z", (void *)ostream_print_ios_manip },
    { "??6ostream@@QAEAAV0@PAVstreambuf@@@Z", (void *)ostream_print_streambuf },
    { "??6ostream@@QAEAAV0@PBC@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBD@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBE@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBX@Z", (void *)ostream_print_ptr },
    { "??7ios@@QBEHXZ", (void *)ios_op_not },
    { "??Bios@@QBEPAXXZ", (void *)ios_op_void },
    { "??_Dfstream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Difstream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Diostream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Distream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Distream_withassign@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Distrstream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Dofstream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream_withassign@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostrstream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dstdiostream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Dstrstream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_EIostream_init@@QAEPAXI@Z", (void *)Iostream_init_vector_dtor },
    { "??_Efilebuf@@UAEPAXI@Z", (void *)filebuf_vector_dtor },
    { "??_Efstream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Eifstream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eios@@UAEPAXI@Z", (void *)ios_vector_dtor },
    { "??_Eiostream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Eistream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eistream_withassign@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eistrstream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Elogic_error@@UAEPAXI@Z", (void *)MSVCP_logic_error_vector_dtor },
    { "??_Eofstream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostream_withassign@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostrstream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Estdiobuf@@UAEPAXI@Z", (void *)stdiobuf_vector_dtor },
    { "??_Estdiostream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Estreambuf@@UAEPAXI@Z", (void *)streambuf_vector_dtor },
    { "??_Estrstream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Estrstreambuf@@UAEPAXI@Z", (void *)strstreambuf_vector_dtor },
    { "??_GIostream_init@@QAEPAXI@Z", (void *)Iostream_init_scalar_dtor },
    { "??_Gfilebuf@@UAEPAXI@Z", (void *)filebuf_scalar_dtor },
    { "??_Gfstream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gifstream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gios@@UAEPAXI@Z", (void *)ios_scalar_dtor },
    { "??_Giostream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gistream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gistream_withassign@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gistrstream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Glogic_error@@UAEPAXI@Z", (void *)MSVCP_logic_error_scalar_dtor },
    { "??_Gofstream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostream_withassign@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostrstream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gstdiobuf@@UAEPAXI@Z", (void *)stdiobuf_scalar_dtor },
    { "??_Gstdiostream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gstreambuf@@UAEPAXI@Z", (void *)streambuf_scalar_dtor },
    { "??_Gstrstream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gstrstreambuf@@UAEPAXI@Z", (void *)strstreambuf_scalar_dtor },
    { "?allocate@streambuf@@IAEHXZ", (void *)streambuf_allocate },
    { "?attach@filebuf@@QAEPAV1@H@Z", (void *)filebuf_attach },
    { "?attach@fstream@@QAEXH@Z", (void *)fstream_attach },
    { "?attach@ifstream@@QAEXH@Z", (void *)ifstream_attach },
    { "?attach@ofstream@@QAEXH@Z", (void *)ofstream_attach },
    { "?bad@ios@@QBEHXZ", (void *)ios_bad },
    { "?base@streambuf@@IBEPADXZ", (void *)streambuf_base },
    { "?bitalloc@ios@@SAJXZ", (void *)ios_bitalloc },
    { "?blen@streambuf@@IBEHXZ", (void *)streambuf_blen },
    { "?clear@ios@@QAEXH@Z", (void *)ios_clear },
    { "?close@filebuf@@QAEPAV1@XZ", (void *)filebuf_close },
    { "?close@fstream@@QAEXXZ", (void *)fstream_close },
    { "?close@ifstream@@QAEXXZ", (void *)ifstream_close },
    { "?close@ofstream@@QAEXXZ", (void *)ofstream_close },
    { "?clrlock@ios@@QAAXXZ", (void *)ios_clrlock },
    { "?clrlock@streambuf@@QAEXXZ", (void *)streambuf_clrlock },
    { "?dbp@streambuf@@QAEXXZ", (void *)streambuf_dbp },
    { "?dec@@YAAAVios@@AAV1@@Z", (void *)ios_dec },
    { "?delbuf@ios@@QAEXH@Z", (void *)ios_delbuf_set },
    { "?delbuf@ios@@QBEHXZ", (void *)ios_delbuf_get },
    { "?doallocate@streambuf@@MAEHXZ", (void *)streambuf_doallocate },
    { "?doallocate@strstreambuf@@MAEHXZ", (void *)strstreambuf_doallocate },
    { "?eatwhite@istream@@QAEXXZ", (void *)istream_eatwhite },
    { "?eback@streambuf@@IBEPADXZ", (void *)streambuf_eback },
    { "?ebuf@streambuf@@IBEPADXZ", (void *)streambuf_ebuf },
    { "?egptr@streambuf@@IBEPADXZ", (void *)streambuf_egptr },
    { "?endl@@YAAAVostream@@AAV1@@Z", (void *)ostream_endl },
    { "?ends@@YAAAVostream@@AAV1@@Z", (void *)ostream_ends },
    { "?eof@ios@@QBEHXZ", (void *)ios_eof },
    { "?epptr@streambuf@@IBEPADXZ", (void *)streambuf_epptr },
    { "?fail@ios@@QBEHXZ", (void *)ios_fail },
    { "?fd@filebuf@@QBEHXZ", (void *)filebuf_fd },
    { "?fd@fstream@@QBEHXZ", (void *)fstream_fd },
    { "?fd@ifstream@@QBEHXZ", (void *)ifstream_fd },
    { "?fd@ofstream@@QBEHXZ", (void *)ofstream_fd },
    { "?fill@ios@@QAEDD@Z", (void *)ios_fill_set },
    { "?fill@ios@@QBEDXZ", (void *)ios_fill_get },
    { "?flags@ios@@QAEJJ@Z", (void *)ios_flags_set },
    { "?flags@ios@@QBEJXZ", (void *)ios_flags_get },
    { "?flush@@YAAAVostream@@AAV1@@Z", (void *)ostream_flush_manip },
    { "?flush@ostream@@QAEAAV1@XZ", (void *)ostream_flush },
    { "?freeze@strstreambuf@@QAEXH@Z", (void *)strstreambuf_freeze },
    { "?gbump@streambuf@@IAEXH@Z", (void *)streambuf_gbump },
    { "?gcount@istream@@QBEHXZ", (void *)istream_gcount },
    { "?get@istream@@IAEAAV1@PADHH@Z", (void *)istream_get_str_delim },
    { "?get@istream@@QAEAAV1@AAC@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAD@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAE@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAVstreambuf@@D@Z", (void *)istream_get_sb },
    { "?get@istream@@QAEAAV1@PACHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEAAV1@PADHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEAAV1@PAEHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEHXZ", (void *)istream_get },
    { "?getdouble@istream@@AAEHPADH@Z", (void *)istream_getdouble },
    { "?getint@istream@@AAEHPAD@Z", (void *)istream_getint },
    { "?getline@istream@@QAEAAV1@PACHD@Z", (void *)istream_getline },
    { "?getline@istream@@QAEAAV1@PADHD@Z", (void *)istream_getline },
    { "?getline@istream@@QAEAAV1@PAEHD@Z", (void *)istream_getline },
    { "?good@ios@@QBEHXZ", (void *)ios_good },
    { "?gptr@streambuf@@IBEPADXZ", (void *)streambuf_gptr },
    { "?hex@@YAAAVios@@AAV1@@Z", (void *)ios_hex },
    { "?ignore@istream@@QAEAAV1@HH@Z", (void *)istream_ignore },
    { "?in_avail@streambuf@@QBEHXZ", (void *)streambuf_in_avail },
    { "?init@ios@@IAEXPAVstreambuf@@@Z", (void *)ios_init },
    { "?ipfx@istream@@QAEHH@Z", (void *)istream_ipfx },
    { "?is_open@filebuf@@QBEHXZ", (void *)filebuf_is_open },
    { "?is_open@fstream@@QBEHXZ", (void *)fstream_is_open },
    { "?is_open@ifstream@@QBEHXZ", (void *)ifstream_is_open },
    { "?is_open@ofstream@@QBEHXZ", (void *)ofstream_is_open },
    { "?isfx@istream@@QAEXXZ", (void *)istream_isfx },
    { "?iword@ios@@QBEAAJH@Z", (void *)ios_iword },
    { "?lock@ios@@QAAXXZ", (void *)ios_lock },
    { "?lock@streambuf@@QAEXXZ", (void *)streambuf_lock },
    { "?lockbuf@ios@@QAAXXZ", (void *)ios_lockbuf },
    { "?lockc@ios@@KAXXZ", (void *)ios_lockc },
    { "?lockptr@ios@@IAEPAU_CRT_CRITICAL_SECTION@@XZ", (void *)ios_lockptr },
    { "?lockptr@streambuf@@IAEPAU_CRT_CRITICAL_SECTION@@XZ", (void *)streambuf_lockptr },
    { "?oct@@YAAAVios@@AAV1@@Z", (void *)ios_oct },
    { "?open@filebuf@@QAEPAV1@PBDHH@Z", (void *)filebuf_open },
    { "?open@fstream@@QAEXPBDHH@Z", (void *)fstream_open },
    { "?open@ifstream@@QAEXPBDHH@Z", (void *)ifstream_open },
    { "?open@ofstream@@QAEXPBDHH@Z", (void *)ofstream_open },
    { "?opfx@ostream@@QAEHXZ", (void *)ostream_opfx },
    { "?osfx@ostream@@QAEXXZ", (void *)ostream_osfx },
    { "?out_waiting@streambuf@@QBEHXZ", (void *)streambuf_out_waiting },
    { "?overflow@filebuf@@UAEHH@Z", (void *)filebuf_overflow },
    { "?overflow@stdiobuf@@UAEHH@Z", (void *)stdiobuf_overflow },
    { "?overflow@strstreambuf@@UAEHH@Z", (void *)strstreambuf_overflow },
    { "?pbackfail@stdiobuf@@UAEHH@Z", (void *)stdiobuf_pbackfail },
    { "?pbackfail@streambuf@@UAEHH@Z", (void *)streambuf_pbackfail },
    { "?pbase@streambuf@@IBEPADXZ", (void *)streambuf_pbase },
    { "?pbump@streambuf@@IAEXH@Z", (void *)streambuf_pbump },
    { "?pcount@ostrstream@@QBEHXZ", (void *)ostrstream_pcount },
    { "?pcount@strstream@@QBEHXZ", (void *)strstream_pcount },
    { "?peek@istream@@QAEHXZ", (void *)istream_peek },
    { "?pptr@streambuf@@IBEPADXZ", (void *)streambuf_pptr },
    { "?precision@ios@@QAEHH@Z", (void *)ios_precision_set },
    { "?precision@ios@@QBEHXZ", (void *)ios_precision_get },
    { "?put@ostream@@QAEAAV1@C@Z", (void *)ostream_put },
    { "?put@ostream@@QAEAAV1@D@Z", (void *)ostream_put },
    { "?put@ostream@@QAEAAV1@E@Z", (void *)ostream_put },
    { "?putback@istream@@QAEAAV1@D@Z", (void *)istream_putback },
    { "?pword@ios@@QBEAAPAXH@Z", (void *)ios_pword },
    { "?rdbuf@fstream@@QBEPAVfilebuf@@XZ", (void *)fstream_rdbuf },
    { "?rdbuf@ifstream@@QBEPAVfilebuf@@XZ", (void *)ifstream_rdbuf },
    { "?rdbuf@ios@@QBEPAVstreambuf@@XZ", (void *)ios_rdbuf },
    { "?rdbuf@istrstream@@QBEPAVstrstreambuf@@XZ", (void *)istrstream_rdbuf },
    { "?rdbuf@ofstream@@QBEPAVfilebuf@@XZ", (void *)ofstream_rdbuf },
    { "?rdbuf@ostrstream@@QBEPAVstrstreambuf@@XZ", (void *)ostrstream_rdbuf },
    { "?rdbuf@stdiostream@@QBEPAVstdiobuf@@XZ", (void *)stdiostream_rdbuf },
    { "?rdbuf@strstream@@QBEPAVstrstreambuf@@XZ", (void *)strstream_rdbuf },
    { "?rdstate@ios@@QBEHXZ", (void *)ios_rdstate },
    { "?read@istream@@QAEAAV1@PACH@Z", (void *)istream_read },
    { "?read@istream@@QAEAAV1@PADH@Z", (void *)istream_read },
    { "?read@istream@@QAEAAV1@PAEH@Z", (void *)istream_read },
    { "?sbumpc@streambuf@@QAEHXZ", (void *)streambuf_sbumpc },
    { "?seekg@istream@@QAEAAV1@J@Z", (void *)istream_seekg },
    { "?seekg@istream@@QAEAAV1@JW4seek_dir@ios@@@Z", (void *)istream_seekg_offset },
    { "?seekoff@filebuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)filebuf_seekoff },
    { "?seekoff@stdiobuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)stdiobuf_seekoff },
    { "?seekoff@streambuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)streambuf_seekoff },
    { "?seekoff@strstreambuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)strstreambuf_seekoff },
    { "?seekp@ostream@@QAEAAV1@J@Z", (void *)ostream_seekp },
    { "?seekp@ostream@@QAEAAV1@JW4seek_dir@ios@@@Z", (void *)ostream_seekp_offset },
    { "?seekpos@streambuf@@UAEJJH@Z", (void *)streambuf_seekpos },
    { "?setb@streambuf@@IAEXPAD0H@Z", (void *)streambuf_setb },
    { "?setbuf@filebuf@@UAEPAVstreambuf@@PADH@Z", (void *)filebuf_setbuf },
    { "?setbuf@fstream@@QAEPAVstreambuf@@PADH@Z", (void *)fstream_setbuf },
    { "?setbuf@ifstream@@QAEPAVstreambuf@@PADH@Z", (void *)ifstream_setbuf },
    { "?setbuf@ofstream@@QAEPAVstreambuf@@PADH@Z", (void *)ofstream_setbuf },
    { "?setbuf@streambuf@@UAEPAV1@PADH@Z", (void *)streambuf_setbuf },
    { "?setbuf@strstreambuf@@UAEPAVstreambuf@@PADH@Z", (void *)strstreambuf_setbuf },
    { "?setf@ios@@QAEJJ@Z", (void *)ios_setf },
    { "?setf@ios@@QAEJJJ@Z", (void *)ios_setf_mask },
    { "?setg@streambuf@@IAEXPAD00@Z", (void *)streambuf_setg },
    { "?setlock@ios@@QAAXXZ", (void *)ios_setlock },
    { "?setlock@streambuf@@QAEXXZ", (void *)streambuf_setlock },
    { "?setmode@filebuf@@QAEHH@Z", (void *)filebuf_setmode },
    { "?setmode@fstream@@QAEHH@Z", (void *)fstream_setmode },
    { "?setmode@ifstream@@QAEHH@Z", (void *)ifstream_setmode },
    { "?setmode@ofstream@@QAEHH@Z", (void *)ofstream_setmode },
    { "?setp@streambuf@@IAEXPAD0@Z", (void *)streambuf_setp },
    { "?setrwbuf@stdiobuf@@QAEHHH@Z", (void *)stdiobuf_setrwbuf },
    { "?sgetc@streambuf@@QAEHXZ", (void *)streambuf_sgetc },
    { "?sgetn@streambuf@@QAEHPADH@Z", (void *)streambuf_sgetn },
    { "?snextc@streambuf@@QAEHXZ", (void *)streambuf_snextc },
    { "?sputbackc@streambuf@@QAEHD@Z", (void *)streambuf_sputbackc },
    { "?sputc@streambuf@@QAEHH@Z", (void *)streambuf_sputc },
    { "?sputn@streambuf@@QAEHPBDH@Z", (void *)streambuf_sputn },
    { "?stdiofile@stdiobuf@@QAEPAU_iobuf@@XZ", (void *)stdiobuf_stdiofile },
    { "?stossc@streambuf@@QAEXXZ", (void *)streambuf_stossc },
    { "?str@istrstream@@QAEPADXZ", (void *)istrstream_str },
    { "?str@ostrstream@@QAEPADXZ", (void *)ostrstream_str },
    { "?str@strstream@@QAEPADXZ", (void *)strstream_str },
    { "?str@strstreambuf@@QAEPADXZ", (void *)strstreambuf_str },
    { "?sync@filebuf@@UAEHXZ", (void *)filebuf_sync },
    { "?sync@istream@@QAEHXZ", (void *)istream_sync },
    { "?sync@stdiobuf@@UAEHXZ", (void *)stdiobuf_sync },
    { "?sync@streambuf@@UAEHXZ", (void *)streambuf_sync },
    { "?sync@strstreambuf@@UAEHXZ", (void *)strstreambuf_sync },
    { "?sync_with_stdio@ios@@SAXXZ", (void *)ios_sync_with_stdio },
    { "?tellg@istream@@QAEJXZ", (void *)istream_tellg },
    { "?tellp@ostream@@QAEJXZ", (void *)ostream_tellp },
    { "?tie@ios@@QAEPAVostream@@PAV2@@Z", (void *)ios_tie_set },
    { "?tie@ios@@QBEPAVostream@@XZ", (void *)ios_tie_get },
    { "?unbuffered@streambuf@@IAEXH@Z", (void *)streambuf_unbuffered_set },
    { "?unbuffered@streambuf@@IBEHXZ", (void *)streambuf_unbuffered_get },
    { "?underflow@filebuf@@UAEHXZ", (void *)filebuf_underflow },
    { "?underflow@stdiobuf@@UAEHXZ", (void *)stdiobuf_underflow },
    { "?underflow@strstreambuf@@UAEHXZ", (void *)strstreambuf_underflow },
    { "?unlock@ios@@QAAXXZ", (void *)ios_unlock },
    { "?unlock@streambuf@@QAEXXZ", (void *)streambuf_unlock },
    { "?unlockbuf@ios@@QAAXXZ", (void *)ios_unlockbuf },
    { "?unlockc@ios@@KAXXZ", (void *)ios_unlockc },
    { "?unsetf@ios@@QAEJJ@Z", (void *)ios_unsetf },
    { "?width@ios@@QAEHH@Z", (void *)ios_width_set },
    { "?width@ios@@QBEHXZ", (void *)ios_width_get },
    { "?write@ostream@@QAEAAV1@PBCH@Z", (void *)ostream_write },
    { "?write@ostream@@QAEAAV1@PBDH@Z", (void *)ostream_write },
    { "?write@ostream@@QAEAAV1@PBEH@Z", (void *)ostream_write },
    { "?writepad@ostream@@AAEAAV1@PBD0@Z", (void *)ostream_writepad },
    { "?ws@@YAAAVistream@@AAV1@@Z", (void *)istream_ws },
    { "?xalloc@ios@@SAHXZ", (void *)ios_xalloc },
    { "?xsgetn@streambuf@@UAEHPADH@Z", (void *)streambuf_xsgetn },
    { "?xsputn@streambuf@@UAEHPBDH@Z", (void *)streambuf_xsputn },
    { "_mtlock", (void *)tt_irt_mtlock },
    { "_mtunlock", (void *)tt_irt_mtunlock }
)

TT_EXPORTS("msvcrt20", msvcrt20_irt,
    { "??0Iostream_init@@QAE@AAVios@@H@Z", (void *)Iostream_init_ios_ctor },
    { "??0Iostream_init@@QAE@XZ", (void *)Iostream_init_ctor },
    { "??0filebuf@@QAE@ABV0@@Z", (void *)filebuf_copy_ctor },
    { "??0filebuf@@QAE@H@Z", (void *)filebuf_fd_ctor },
    { "??0filebuf@@QAE@HPADH@Z", (void *)filebuf_fd_reserve_ctor },
    { "??0filebuf@@QAE@XZ", (void *)filebuf_ctor },
    { "??0fstream@@QAE@ABV0@@Z", (void *)fstream_copy_ctor },
    { "??0fstream@@QAE@H@Z", (void *)fstream_fd_ctor },
    { "??0fstream@@QAE@HPADH@Z", (void *)fstream_buffer_ctor },
    { "??0fstream@@QAE@PBDHH@Z", (void *)fstream_open_ctor },
    { "??0fstream@@QAE@XZ", (void *)fstream_ctor },
    { "??0ifstream@@QAE@ABV0@@Z", (void *)ifstream_copy_ctor },
    { "??0ifstream@@QAE@H@Z", (void *)ifstream_fd_ctor },
    { "??0ifstream@@QAE@HPADH@Z", (void *)ifstream_buffer_ctor },
    { "??0ifstream@@QAE@PBDHH@Z", (void *)ifstream_open_ctor },
    { "??0ifstream@@QAE@XZ", (void *)ifstream_ctor },
    { "??0ios@@IAE@ABV0@@Z", (void *)ios_copy_ctor },
    { "??0ios@@IAE@XZ", (void *)ios_ctor },
    { "??0ios@@QAE@PAVstreambuf@@@Z", (void *)ios_sb_ctor },
    { "??0iostream@@IAE@ABV0@@Z", (void *)iostream_copy_ctor },
    { "??0iostream@@IAE@XZ", (void *)iostream_ctor },
    { "??0iostream@@QAE@PAVstreambuf@@@Z", (void *)iostream_sb_ctor },
    { "??0istream@@IAE@ABV0@@Z", (void *)istream_copy_ctor },
    { "??0istream@@IAE@XZ", (void *)istream_ctor },
    { "??0istream@@QAE@PAVstreambuf@@@Z", (void *)istream_sb_ctor },
    { "??0istream_withassign@@QAE@ABV0@@Z", (void *)istream_withassign_copy_ctor },
    { "??0istream_withassign@@QAE@PAVstreambuf@@@Z", (void *)istream_withassign_sb_ctor },
    { "??0istream_withassign@@QAE@XZ", (void *)istream_withassign_ctor },
    { "??0istrstream@@QAE@ABV0@@Z", (void *)istrstream_copy_ctor },
    { "??0istrstream@@QAE@PAD@Z", (void *)istrstream_str_ctor },
    { "??0istrstream@@QAE@PADH@Z", (void *)istrstream_buffer_ctor },
    { "??0ofstream@@QAE@ABV0@@Z", (void *)ofstream_copy_ctor },
    { "??0ofstream@@QAE@H@Z", (void *)ofstream_fd_ctor },
    { "??0ofstream@@QAE@HPADH@Z", (void *)ofstream_buffer_ctor },
    { "??0ofstream@@QAE@PBDHH@Z", (void *)ofstream_open_ctor },
    { "??0ofstream@@QAE@XZ", (void *)ofstream_ctor },
    { "??0ostream@@IAE@ABV0@@Z", (void *)ostream_copy_ctor },
    { "??0ostream@@IAE@XZ", (void *)ostream_ctor },
    { "??0ostream@@QAE@PAVstreambuf@@@Z", (void *)ostream_sb_ctor },
    { "??0ostream_withassign@@QAE@ABV0@@Z", (void *)ostream_withassign_copy_ctor },
    { "??0ostream_withassign@@QAE@PAVstreambuf@@@Z", (void *)ostream_withassign_sb_ctor },
    { "??0ostream_withassign@@QAE@XZ", (void *)ostream_withassign_ctor },
    { "??0ostrstream@@QAE@ABV0@@Z", (void *)ostrstream_copy_ctor },
    { "??0ostrstream@@QAE@PADHH@Z", (void *)ostrstream_buffer_ctor },
    { "??0ostrstream@@QAE@XZ", (void *)ostrstream_ctor },
    { "??0stdiobuf@@QAE@ABV0@@Z", (void *)stdiobuf_copy_ctor },
    { "??0stdiobuf@@QAE@PAU_iobuf@@@Z", (void *)stdiobuf_file_ctor },
    { "??0stdiostream@@QAE@ABV0@@Z", (void *)stdiostream_copy_ctor },
    { "??0stdiostream@@QAE@PAU_iobuf@@@Z", (void *)stdiostream_file_ctor },
    { "??0streambuf@@IAE@PADH@Z", (void *)streambuf_reserve_ctor },
    { "??0streambuf@@IAE@XZ", (void *)streambuf_ctor },
    { "??0streambuf@@QAE@ABV0@@Z", (void *)streambuf_copy_ctor },
    { "??0strstream@@QAE@ABV0@@Z", (void *)strstream_copy_ctor },
    { "??0strstream@@QAE@PADHH@Z", (void *)strstream_buffer_ctor },
    { "??0strstream@@QAE@XZ", (void *)strstream_ctor },
    { "??0strstreambuf@@QAE@ABV0@@Z", (void *)strstreambuf_copy_ctor },
    { "??0strstreambuf@@QAE@H@Z", (void *)strstreambuf_dynamic_ctor },
    { "??0strstreambuf@@QAE@P6APAXJ@ZP6AXPAX@Z@Z", (void *)strstreambuf_funcs_ctor },
    { "??0strstreambuf@@QAE@PADH0@Z", (void *)strstreambuf_buffer_ctor },
    { "??0strstreambuf@@QAE@XZ", (void *)strstreambuf_ctor },
    { "??1Iostream_init@@QAE@XZ", (void *)Iostream_init_dtor },
    { "??1filebuf@@UAE@XZ", (void *)filebuf_dtor },
    { "??1fstream@@UAE@XZ", (void *)iostream_dtor },
    { "??1ifstream@@UAE@XZ", (void *)istream_dtor },
    { "??1ios@@UAE@XZ", (void *)ios_dtor },
    { "??1iostream@@UAE@XZ", (void *)iostream_dtor },
    { "??1istream@@UAE@XZ", (void *)istream_dtor },
    { "??1istream_withassign@@UAE@XZ", (void *)istream_dtor },
    { "??1istrstream@@UAE@XZ", (void *)istream_dtor },
    { "??1ofstream@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostream@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostream_withassign@@UAE@XZ", (void *)ostream_dtor },
    { "??1ostrstream@@UAE@XZ", (void *)ostream_dtor },
    { "??1stdiobuf@@UAE@XZ", (void *)stdiobuf_dtor },
    { "??1stdiostream@@UAE@XZ", (void *)iostream_dtor },
    { "??1streambuf@@UAE@XZ", (void *)streambuf_dtor },
    { "??1strstream@@UAE@XZ", (void *)iostream_dtor },
    { "??1strstreambuf@@UAE@XZ", (void *)strstreambuf_dtor },
    { "??4Iostream_init@@QAEAAV0@ABV0@@Z", (void *)Iostream_init_assign },
    { "??4filebuf@@QAEAAV0@ABV0@@Z", (void *)filebuf_assign },
    { "??4fstream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4ifstream@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4ios@@IAEAAV0@ABV0@@Z", (void *)ios_assign },
    { "??4iostream@@IAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4iostream@@IAEAAV0@PAVstreambuf@@@Z", (void *)iostream_assign_sb },
    { "??4istream@@IAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4istream@@IAEAAV0@PAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istream_withassign@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QAEAAVistream@@ABV1@@Z", (void *)istream_assign },
    { "??4istream_withassign@@QAEAAVistream@@PAVstreambuf@@@Z", (void *)istream_assign_sb },
    { "??4istrstream@@QAEAAV0@ABV0@@Z", (void *)istream_assign },
    { "??4ofstream@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream@@IAEAAV0@PAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostream_withassign@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QAEAAVostream@@ABV1@@Z", (void *)ostream_assign },
    { "??4ostream_withassign@@QAEAAVostream@@PAVstreambuf@@@Z", (void *)ostream_assign_sb },
    { "??4ostrstream@@QAEAAV0@ABV0@@Z", (void *)ostream_assign },
    { "??4stdiobuf@@QAEAAV0@ABV0@@Z", (void *)stdiobuf_assign },
    { "??4stdiostream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4streambuf@@QAEAAV0@ABV0@@Z", (void *)streambuf_assign },
    { "??4strstream@@QAEAAV0@AAV0@@Z", (void *)iostream_assign },
    { "??4strstreambuf@@QAEAAV0@ABV0@@Z", (void *)strstreambuf_assign },
    { "??5istream@@QAEAAV0@AAC@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAD@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAE@Z", (void *)istream_read_char },
    { "??5istream@@QAEAAV0@AAF@Z", (void *)istream_read_short },
    { "??5istream@@QAEAAV0@AAG@Z", (void *)istream_read_unsigned_short },
    { "??5istream@@QAEAAV0@AAH@Z", (void *)istream_read_int },
    { "??5istream@@QAEAAV0@AAI@Z", (void *)istream_read_unsigned_int },
    { "??5istream@@QAEAAV0@AAJ@Z", (void *)istream_read_long },
    { "??5istream@@QAEAAV0@AAK@Z", (void *)istream_read_unsigned_long },
    { "??5istream@@QAEAAV0@AAM@Z", (void *)istream_read_float },
    { "??5istream@@QAEAAV0@AAN@Z", (void *)istream_read_double },
    { "??5istream@@QAEAAV0@AAO@Z", (void *)istream_read_long_double },
    { "??5istream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z", (void *)istream_read_manip },
    { "??5istream@@QAEAAV0@P6AAAVios@@AAV1@@Z@Z", (void *)istream_read_ios_manip },
    { "??5istream@@QAEAAV0@PAC@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAD@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAE@Z", (void *)istream_read_str },
    { "??5istream@@QAEAAV0@PAVstreambuf@@@Z", (void *)istream_read_streambuf },
    { "??6ostream@@QAEAAV0@C@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@D@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@E@Z", (void *)ostream_print_char },
    { "??6ostream@@QAEAAV0@F@Z", (void *)ostream_print_short },
    { "??6ostream@@QAEAAV0@G@Z", (void *)ostream_print_unsigned_short },
    { "??6ostream@@QAEAAV0@H@Z", (void *)ostream_print_int },
    { "??6ostream@@QAEAAV0@I@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QAEAAV0@J@Z", (void *)ostream_print_int },
    { "??6ostream@@QAEAAV0@K@Z", (void *)ostream_print_unsigned_int },
    { "??6ostream@@QAEAAV0@M@Z", (void *)ostream_print_float },
    { "??6ostream@@QAEAAV0@N@Z", (void *)ostream_print_double },
    { "??6ostream@@QAEAAV0@O@Z", (void *)ostream_print_double },
    { "??6ostream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z", (void *)ostream_print_manip },
    { "??6ostream@@QAEAAV0@P6AAAVios@@AAV1@@Z@Z", (void *)ostream_print_ios_manip },
    { "??6ostream@@QAEAAV0@PAVstreambuf@@@Z", (void *)ostream_print_streambuf },
    { "??6ostream@@QAEAAV0@PBC@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBD@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBE@Z", (void *)ostream_print_str },
    { "??6ostream@@QAEAAV0@PBX@Z", (void *)ostream_print_ptr },
    { "??7ios@@QBEHXZ", (void *)ios_op_not },
    { "??Bios@@QBEPAXXZ", (void *)ios_op_void },
    { "??_Dfstream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Difstream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Diostream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Distream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Distream_withassign@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Distrstream@@QAEXXZ", (void *)istream_vbase_dtor },
    { "??_Dofstream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostream_withassign@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dostrstream@@QAEXXZ", (void *)ostream_vbase_dtor },
    { "??_Dstdiostream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_Dstrstream@@QAEXXZ", (void *)iostream_vbase_dtor },
    { "??_EIostream_init@@QAEPAXI@Z", (void *)Iostream_init_vector_dtor },
    { "??_Efilebuf@@UAEPAXI@Z", (void *)filebuf_vector_dtor },
    { "??_Efstream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Eifstream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eios@@UAEPAXI@Z", (void *)ios_vector_dtor },
    { "??_Eiostream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Eistream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eistream_withassign@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eistrstream@@UAEPAXI@Z", (void *)istream_vector_dtor },
    { "??_Eofstream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostream_withassign@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Eostrstream@@UAEPAXI@Z", (void *)ostream_vector_dtor },
    { "??_Estdiobuf@@UAEPAXI@Z", (void *)stdiobuf_vector_dtor },
    { "??_Estdiostream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Estreambuf@@UAEPAXI@Z", (void *)streambuf_vector_dtor },
    { "??_Estrstream@@UAEPAXI@Z", (void *)iostream_vector_dtor },
    { "??_Estrstreambuf@@UAEPAXI@Z", (void *)strstreambuf_vector_dtor },
    { "??_GIostream_init@@QAEPAXI@Z", (void *)Iostream_init_scalar_dtor },
    { "??_Gfilebuf@@UAEPAXI@Z", (void *)filebuf_scalar_dtor },
    { "??_Gfstream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gifstream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gios@@UAEPAXI@Z", (void *)ios_scalar_dtor },
    { "??_Giostream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gistream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gistream_withassign@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gistrstream@@UAEPAXI@Z", (void *)istream_scalar_dtor },
    { "??_Gofstream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostream_withassign@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gostrstream@@UAEPAXI@Z", (void *)ostream_scalar_dtor },
    { "??_Gstdiobuf@@UAEPAXI@Z", (void *)stdiobuf_scalar_dtor },
    { "??_Gstdiostream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gstreambuf@@UAEPAXI@Z", (void *)streambuf_scalar_dtor },
    { "??_Gstrstream@@UAEPAXI@Z", (void *)iostream_scalar_dtor },
    { "??_Gstrstreambuf@@UAEPAXI@Z", (void *)strstreambuf_scalar_dtor },
    { "?allocate@streambuf@@IAEHXZ", (void *)streambuf_allocate },
    { "?attach@filebuf@@QAEPAV1@H@Z", (void *)filebuf_attach },
    { "?attach@fstream@@QAEXH@Z", (void *)fstream_attach },
    { "?attach@ifstream@@QAEXH@Z", (void *)ifstream_attach },
    { "?attach@ofstream@@QAEXH@Z", (void *)ofstream_attach },
    { "?bad@ios@@QBEHXZ", (void *)ios_bad },
    { "?base@streambuf@@IBEPADXZ", (void *)streambuf_base },
    { "?bitalloc@ios@@SAJXZ", (void *)ios_bitalloc },
    { "?blen@streambuf@@IBEHXZ", (void *)streambuf_blen },
    { "?clear@ios@@QAEXH@Z", (void *)ios_clear },
    { "?close@filebuf@@QAEPAV1@XZ", (void *)filebuf_close },
    { "?close@fstream@@QAEXXZ", (void *)fstream_close },
    { "?close@ifstream@@QAEXXZ", (void *)ifstream_close },
    { "?close@ofstream@@QAEXXZ", (void *)ofstream_close },
    { "?clrlock@ios@@QAAXXZ", (void *)ios_clrlock },
    { "?clrlock@streambuf@@QAEXXZ", (void *)streambuf_clrlock },
    { "?dbp@streambuf@@QAEXXZ", (void *)streambuf_dbp },
    { "?dec@@YAAAVios@@AAV1@@Z", (void *)ios_dec },
    { "?delbuf@ios@@QAEXH@Z", (void *)ios_delbuf_set },
    { "?delbuf@ios@@QBEHXZ", (void *)ios_delbuf_get },
    { "?doallocate@streambuf@@MAEHXZ", (void *)streambuf_doallocate },
    { "?doallocate@strstreambuf@@MAEHXZ", (void *)strstreambuf_doallocate },
    { "?eatwhite@istream@@QAEXXZ", (void *)istream_eatwhite },
    { "?eback@streambuf@@IBEPADXZ", (void *)streambuf_eback },
    { "?ebuf@streambuf@@IBEPADXZ", (void *)streambuf_ebuf },
    { "?egptr@streambuf@@IBEPADXZ", (void *)streambuf_egptr },
    { "?endl@@YAAAVostream@@AAV1@@Z", (void *)ostream_endl },
    { "?ends@@YAAAVostream@@AAV1@@Z", (void *)ostream_ends },
    { "?eof@ios@@QBEHXZ", (void *)ios_eof },
    { "?epptr@streambuf@@IBEPADXZ", (void *)streambuf_epptr },
    { "?fail@ios@@QBEHXZ", (void *)ios_fail },
    { "?fd@filebuf@@QBEHXZ", (void *)filebuf_fd },
    { "?fd@fstream@@QBEHXZ", (void *)fstream_fd },
    { "?fd@ifstream@@QBEHXZ", (void *)ifstream_fd },
    { "?fd@ofstream@@QBEHXZ", (void *)ofstream_fd },
    { "?fill@ios@@QAEDD@Z", (void *)ios_fill_set },
    { "?fill@ios@@QBEDXZ", (void *)ios_fill_get },
    { "?flags@ios@@QAEJJ@Z", (void *)ios_flags_set },
    { "?flags@ios@@QBEJXZ", (void *)ios_flags_get },
    { "?flush@@YAAAVostream@@AAV1@@Z", (void *)ostream_flush_manip },
    { "?flush@ostream@@QAEAAV1@XZ", (void *)ostream_flush },
    { "?freeze@strstreambuf@@QAEXH@Z", (void *)strstreambuf_freeze },
    { "?gbump@streambuf@@IAEXH@Z", (void *)streambuf_gbump },
    { "?gcount@istream@@QBEHXZ", (void *)istream_gcount },
    { "?get@istream@@QAEAAV1@AAC@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAD@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAE@Z", (void *)istream_get_char },
    { "?get@istream@@QAEAAV1@AAVstreambuf@@D@Z", (void *)istream_get_sb },
    { "?get@istream@@QAEAAV1@PACHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEAAV1@PADHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEAAV1@PAEHD@Z", (void *)istream_get_str },
    { "?get@istream@@QAEHXZ", (void *)istream_get },
    { "?getdouble@istream@@AAEHPADH@Z", (void *)istream_getdouble },
    { "?getint@istream@@AAEHPAD@Z", (void *)istream_getint },
    { "?getline@istream@@QAEAAV1@PACHD@Z", (void *)istream_getline },
    { "?getline@istream@@QAEAAV1@PADHD@Z", (void *)istream_getline },
    { "?getline@istream@@QAEAAV1@PAEHD@Z", (void *)istream_getline },
    { "?good@ios@@QBEHXZ", (void *)ios_good },
    { "?gptr@streambuf@@IBEPADXZ", (void *)streambuf_gptr },
    { "?hex@@YAAAVios@@AAV1@@Z", (void *)ios_hex },
    { "?ignore@istream@@QAEAAV1@HH@Z", (void *)istream_ignore },
    { "?in_avail@streambuf@@QBEHXZ", (void *)streambuf_in_avail },
    { "?init@ios@@IAEXPAVstreambuf@@@Z", (void *)ios_init },
    { "?ipfx@istream@@QAEHH@Z", (void *)istream_ipfx },
    { "?is_open@filebuf@@QBEHXZ", (void *)filebuf_is_open },
    { "?is_open@fstream@@QBEHXZ", (void *)fstream_is_open },
    { "?is_open@ifstream@@QBEHXZ", (void *)ifstream_is_open },
    { "?is_open@ofstream@@QBEHXZ", (void *)ofstream_is_open },
    { "?isfx@istream@@QAEXXZ", (void *)istream_isfx },
    { "?iword@ios@@QBEAAJH@Z", (void *)ios_iword },
    { "?lock@ios@@QAAXXZ", (void *)ios_lock },
    { "?lock@streambuf@@QAEXXZ", (void *)streambuf_lock },
    { "?lockbuf@ios@@QAAXXZ", (void *)ios_lockbuf },
    { "?lockc@ios@@KAXXZ", (void *)ios_lockc },
    { "?lockptr@ios@@IAEPAU_CRT_CRITICAL_SECTION@@XZ", (void *)ios_lockptr },
    { "?lockptr@streambuf@@IAEPAU_CRT_CRITICAL_SECTION@@XZ", (void *)streambuf_lockptr },
    { "?oct@@YAAAVios@@AAV1@@Z", (void *)ios_oct },
    { "?open@filebuf@@QAEPAV1@PBDHH@Z", (void *)filebuf_open },
    { "?open@fstream@@QAEXPBDHH@Z", (void *)fstream_open },
    { "?open@ifstream@@QAEXPBDHH@Z", (void *)ifstream_open },
    { "?open@ofstream@@QAEXPBDHH@Z", (void *)ofstream_open },
    { "?opfx@ostream@@QAEHXZ", (void *)ostream_opfx },
    { "?osfx@ostream@@QAEXXZ", (void *)ostream_osfx },
    { "?out_waiting@streambuf@@QBEHXZ", (void *)streambuf_out_waiting },
    { "?overflow@filebuf@@UAEHH@Z", (void *)filebuf_overflow },
    { "?overflow@stdiobuf@@UAEHH@Z", (void *)stdiobuf_overflow },
    { "?overflow@strstreambuf@@UAEHH@Z", (void *)strstreambuf_overflow },
    { "?pbackfail@stdiobuf@@UAEHH@Z", (void *)stdiobuf_pbackfail },
    { "?pbackfail@streambuf@@UAEHH@Z", (void *)streambuf_pbackfail },
    { "?pbase@streambuf@@IBEPADXZ", (void *)streambuf_pbase },
    { "?pbump@streambuf@@IAEXH@Z", (void *)streambuf_pbump },
    { "?pcount@ostrstream@@QBEHXZ", (void *)ostrstream_pcount },
    { "?pcount@strstream@@QBEHXZ", (void *)strstream_pcount },
    { "?peek@istream@@QAEHXZ", (void *)istream_peek },
    { "?pptr@streambuf@@IBEPADXZ", (void *)streambuf_pptr },
    { "?precision@ios@@QAEHH@Z", (void *)ios_precision_set },
    { "?precision@ios@@QBEHXZ", (void *)ios_precision_get },
    { "?put@ostream@@QAEAAV1@C@Z", (void *)ostream_put },
    { "?put@ostream@@QAEAAV1@D@Z", (void *)ostream_put },
    { "?put@ostream@@QAEAAV1@E@Z", (void *)ostream_put },
    { "?putback@istream@@QAEAAV1@D@Z", (void *)istream_putback },
    { "?pword@ios@@QBEAAPAXH@Z", (void *)ios_pword },
    { "?rdbuf@fstream@@QBEPAVfilebuf@@XZ", (void *)fstream_rdbuf },
    { "?rdbuf@ifstream@@QBEPAVfilebuf@@XZ", (void *)ifstream_rdbuf },
    { "?rdbuf@ios@@QBEPAVstreambuf@@XZ", (void *)ios_rdbuf },
    { "?rdbuf@istrstream@@QBEPAVstrstreambuf@@XZ", (void *)istrstream_rdbuf },
    { "?rdbuf@ofstream@@QBEPAVfilebuf@@XZ", (void *)ofstream_rdbuf },
    { "?rdbuf@ostrstream@@QBEPAVstrstreambuf@@XZ", (void *)ostrstream_rdbuf },
    { "?rdbuf@stdiostream@@QBEPAVstdiobuf@@XZ", (void *)stdiostream_rdbuf },
    { "?rdbuf@strstream@@QBEPAVstrstreambuf@@XZ", (void *)strstream_rdbuf },
    { "?rdstate@ios@@QBEHXZ", (void *)ios_rdstate },
    { "?read@istream@@QAEAAV1@PACH@Z", (void *)istream_read },
    { "?read@istream@@QAEAAV1@PADH@Z", (void *)istream_read },
    { "?read@istream@@QAEAAV1@PAEH@Z", (void *)istream_read },
    { "?sbumpc@streambuf@@QAEHXZ", (void *)streambuf_sbumpc },
    { "?seekg@istream@@QAEAAV1@J@Z", (void *)istream_seekg },
    { "?seekg@istream@@QAEAAV1@JW4seek_dir@ios@@@Z", (void *)istream_seekg_offset },
    { "?seekoff@filebuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)filebuf_seekoff },
    { "?seekoff@stdiobuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)stdiobuf_seekoff },
    { "?seekoff@streambuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)streambuf_seekoff },
    { "?seekoff@strstreambuf@@UAEJJW4seek_dir@ios@@H@Z", (void *)strstreambuf_seekoff },
    { "?seekp@ostream@@QAEAAV1@J@Z", (void *)ostream_seekp },
    { "?seekp@ostream@@QAEAAV1@JW4seek_dir@ios@@@Z", (void *)ostream_seekp_offset },
    { "?seekpos@streambuf@@UAEJJH@Z", (void *)streambuf_seekpos },
    { "?setb@streambuf@@IAEXPAD0H@Z", (void *)streambuf_setb },
    { "?setbuf@filebuf@@UAEPAVstreambuf@@PADH@Z", (void *)filebuf_setbuf },
    { "?setbuf@fstream@@QAEPAVstreambuf@@PADH@Z", (void *)fstream_setbuf },
    { "?setbuf@ifstream@@QAEPAVstreambuf@@PADH@Z", (void *)ifstream_setbuf },
    { "?setbuf@ofstream@@QAEPAVstreambuf@@PADH@Z", (void *)ofstream_setbuf },
    { "?setbuf@streambuf@@UAEPAV1@PADH@Z", (void *)streambuf_setbuf },
    { "?setbuf@strstreambuf@@UAEPAVstreambuf@@PADH@Z", (void *)strstreambuf_setbuf },
    { "?setf@ios@@QAEJJ@Z", (void *)ios_setf },
    { "?setf@ios@@QAEJJJ@Z", (void *)ios_setf_mask },
    { "?setg@streambuf@@IAEXPAD00@Z", (void *)streambuf_setg },
    { "?setlock@ios@@QAAXXZ", (void *)ios_setlock },
    { "?setlock@streambuf@@QAEXXZ", (void *)streambuf_setlock },
    { "?setmode@filebuf@@QAEHH@Z", (void *)filebuf_setmode },
    { "?setmode@fstream@@QAEHH@Z", (void *)fstream_setmode },
    { "?setmode@ifstream@@QAEHH@Z", (void *)ifstream_setmode },
    { "?setmode@ofstream@@QAEHH@Z", (void *)ofstream_setmode },
    { "?setp@streambuf@@IAEXPAD0@Z", (void *)streambuf_setp },
    { "?setrwbuf@stdiobuf@@QAEHHH@Z", (void *)stdiobuf_setrwbuf },
    { "?sgetc@streambuf@@QAEHXZ", (void *)streambuf_sgetc },
    { "?sgetn@streambuf@@QAEHPADH@Z", (void *)streambuf_sgetn },
    { "?snextc@streambuf@@QAEHXZ", (void *)streambuf_snextc },
    { "?sputbackc@streambuf@@QAEHD@Z", (void *)streambuf_sputbackc },
    { "?sputc@streambuf@@QAEHH@Z", (void *)streambuf_sputc },
    { "?sputn@streambuf@@QAEHPBDH@Z", (void *)streambuf_sputn },
    { "?stdiofile@stdiobuf@@QAEPAU_iobuf@@XZ", (void *)stdiobuf_stdiofile },
    { "?stossc@streambuf@@QAEXXZ", (void *)streambuf_stossc },
    { "?str@istrstream@@QAEPADXZ", (void *)istrstream_str },
    { "?str@ostrstream@@QAEPADXZ", (void *)ostrstream_str },
    { "?str@strstream@@QAEPADXZ", (void *)strstream_str },
    { "?str@strstreambuf@@QAEPADXZ", (void *)strstreambuf_str },
    { "?sync@filebuf@@UAEHXZ", (void *)filebuf_sync },
    { "?sync@istream@@QAEHXZ", (void *)istream_sync },
    { "?sync@stdiobuf@@UAEHXZ", (void *)stdiobuf_sync },
    { "?sync@streambuf@@UAEHXZ", (void *)streambuf_sync },
    { "?sync@strstreambuf@@UAEHXZ", (void *)strstreambuf_sync },
    { "?sync_with_stdio@ios@@SAXXZ", (void *)ios_sync_with_stdio },
    { "?tellg@istream@@QAEJXZ", (void *)istream_tellg },
    { "?tellp@ostream@@QAEJXZ", (void *)ostream_tellp },
    { "?tie@ios@@QAEPAVostream@@PAV2@@Z", (void *)ios_tie_set },
    { "?tie@ios@@QBEPAVostream@@XZ", (void *)ios_tie_get },
    { "?unbuffered@streambuf@@IAEXH@Z", (void *)streambuf_unbuffered_set },
    { "?unbuffered@streambuf@@IBEHXZ", (void *)streambuf_unbuffered_get },
    { "?underflow@filebuf@@UAEHXZ", (void *)filebuf_underflow },
    { "?underflow@stdiobuf@@UAEHXZ", (void *)stdiobuf_underflow },
    { "?underflow@strstreambuf@@UAEHXZ", (void *)strstreambuf_underflow },
    { "?unlock@ios@@QAAXXZ", (void *)ios_unlock },
    { "?unlock@streambuf@@QAEXXZ", (void *)streambuf_unlock },
    { "?unlockbuf@ios@@QAAXXZ", (void *)ios_unlockbuf },
    { "?unlockc@ios@@KAXXZ", (void *)ios_unlockc },
    { "?unsetf@ios@@QAEJJ@Z", (void *)ios_unsetf },
    { "?width@ios@@QAEHH@Z", (void *)ios_width_set },
    { "?width@ios@@QBEHXZ", (void *)ios_width_get },
    { "?write@ostream@@QAEAAV1@PBCH@Z", (void *)ostream_write },
    { "?write@ostream@@QAEAAV1@PBDH@Z", (void *)ostream_write },
    { "?write@ostream@@QAEAAV1@PBEH@Z", (void *)ostream_write },
    { "?writepad@ostream@@AAEAAV1@PBD0@Z", (void *)ostream_writepad },
    { "?ws@@YAAAVistream@@AAV1@@Z", (void *)istream_ws },
    { "?xalloc@ios@@SAHXZ", (void *)ios_xalloc },
    { "?xsgetn@streambuf@@UAEHPADH@Z", (void *)streambuf_xsgetn },
    { "?xsputn@streambuf@@UAEHPBDH@Z", (void *)streambuf_xsputn },
    { "_mtlock", (void *)tt_irt_mtlock },
    { "_mtunlock", (void *)tt_irt_mtunlock }
)
#endif
