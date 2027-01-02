/*
 * Multimedia file I/O (winmm mmio*): files and memory files (FOURCC_MEM), buffered access
 * (MMIO_ALLOCBUF, mmioSetBuffer, mmioGetInfo / mmioAdvance / mmioSetInfo - the WAV loaders of the
 * DirectX SDK samples read this way), RIFF chunk navigation (mmioDescend / mmioAscend /
 * mmioCreateChunk), mmioStringToFOURCC, MMIO_EXIST / MMIO_DELETE / MMIO_PARSE.
 * Custom I/O procedures (mmioInstallIOProc, MMIOINFO.pIOProc, "archive.ext+element" names): a per-process table;
 * mmioOpen/Read/Write/Seek/Close/Rename and mmioSendMessage go to the procedure through MMIOM_* messages, buffered
 * the same way as files. The built-in DOS and MEM procedures are permanent table entries (MMIO_FINDPROC returns them
 * for procedures that chain to them, MMIO_REMOVEPROC refuses them); mmioOpen keeps its own file and memory paths.
 *
 * Also: PlaySoundA, sndPlaySoundA/W (on top of PlaySoundW) and the GetClassLong(Ptr)A/W family.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/ascii.h"
#include "util/close_error.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <climits>
#include <new>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <wctype.h>
#include <ctype.h>
#include <unistd.h>
#include <vector>

typedef DWORD FOURCC;
#define MMIO_RWMODE 0x3
#define MMIO_READ 0x0
#define MMIO_WRITE 0x1
#define MMIO_READWRITE 0x2
#define MMIO_CREATE 0x1000
#define MMIO_PARSE 0x100
#define MMIO_DELETE 0x200
#define MMIO_EXIST 0x4000
#define MMIO_ALLOCBUF 0x10000
#define MMIO_GETTEMP 0x20000
#define MMIO_DIRTY 0x10000000
#define MMIO_FINDCHUNK 0x10
#define MMIO_FINDRIFF 0x20
#define MMIO_FINDLIST 0x40
#define MMIO_CREATERIFF 0x20
#define MMIO_CREATELIST 0x40
#define MMIO_EMPTYBUF 0x10
#define MMIOERR_FILENOTFOUND 257
#define MMIOERR_OUTOFMEMORY 258
#define MMIOERR_CANNOTOPEN 259
#define MMIOERR_CANNOTCLOSE 260
#define MMIOERR_CANNOTREAD 261
#define MMIOERR_CANNOTWRITE 262
#define MMIOERR_CANNOTSEEK 263
#define MMIOERR_CANNOTEXPAND 264
#define MMIOERR_CHUNKNOTFOUND 265
#define MMIOERR_UNBUFFERED 266
#define MMSYSERR_INVALFLAG 10
#define MMSYSERR_INVALPARAM 11
#define MMSYSERR_INVALHANDLE 5
#define MMSYSERR_NOTSUPPORTED 8
#define FCC(a, b, c, d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b) << 8) | ((DWORD)(BYTE)(c) << 16) | ((DWORD)(BYTE)(d) << 24))
#define FOURCC_RIFF FCC('R', 'I', 'F', 'F')
#define FOURCC_LIST FCC('L', 'I', 'S', 'T')
#define FOURCC_MEM FCC('M', 'E', 'M', ' ')
#define FOURCC_DOS FCC('D', 'O', 'S', ' ')
#define MMIOM_READ 0
#define MMIOM_WRITE 1
#define MMIOM_SEEK 2
#define MMIOM_OPEN 3
#define MMIOM_CLOSE 4
#define MMIOM_RENAME 6
#define MMIOM_WRITEFLUSH 5
#define MMIO_FHOPEN 0x10
#define MMIO_SHAREMODE 0x70
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
#define FILE_SHARE_READ 1
#define FILE_SHARE_WRITE 2
#define CREATE_ALWAYS 2
#define OPEN_EXISTING 3
#define FILE_ATTRIBUTE_NORMAL 0x80
#define INVALID_SET_FILE_POINTER ((DWORD)-1)
#define MMIOM_USER 0x8000
#define MMIO_INSTALLPROC 0x00010000
#define MMIO_REMOVEPROC 0x00020000
#define MMIO_FINDPROC 0x00040000
#define MMIO_UNICODEPROC 0x01000000

/* mmsystem.h is byte-packed (pshpack1.h): on x64 htask is at 0x14, cchBuffer at 0x1C */
#pragma pack(push, 1)
typedef struct {
    DWORD dwFlags; FOURCC fccIOProc; void *pIOProc; UINT wErrorRet; HANDLE htask;
    LONG cchBuffer; char *pchBuffer, *pchNext, *pchEndRead, *pchEndWrite;
    LONG lBufOffset, lDiskOffset; DWORD adwInfo[3]; DWORD dwReserved1, dwReserved2; HANDLE hmmio;
} MMIOINFO_;
#pragma pack(pop)
static_assert(sizeof(MMIOINFO_) == (TT_64 ? 0x64 : 0x48), "MMIOINFO");
typedef struct { FOURCC ckid; DWORD cksize; FOURCC fccType; DWORD dwDataOffset; DWORD dwFlags; } MMCKINFO_;

typedef LRESULT (WINAPI *IOPROC)(char *info, UINT msg, LPARAM a, LPARAM b);
namespace {
/* installed I/O procedures, the most recent first (it shadows older ones with the same FOURCC) */
struct proc_entry { FOURCC fcc; IOPROC proc; bool wide; int users; proc_entry *next; };
struct mmio {
    pthread_mutex_t mu;      /* protects handle state; always released before calling external proc */
    MMIOINFO_ info;          /* the application-visible state (buffer pointers, offsets); the IOProc's MMIOINFO */
    HANDLE fh;               /* INVALID_HANDLE_VALUE: memory file or IOProc */
    bool own_buf, mem, can_expand, wide;
    IOPROC proc;             /* the program's I/O procedure (wide: it takes WCHAR names) */
    proc_entry *entry;       /* its table entry (in use while open), NULL for MMIOINFO.pIOProc */
    unsigned users;          /* calls that use it, and in one word (an unuse must not look at a freed one): */
    static constexpr unsigned CLOSED = 1u << 31;   /* off the list: the last user frees it, so no other file gets its handle before */
    mmio *next_open;
};
}
/* the built-in DOS procedure, for programs' procedures that chain to it (mmioInstallIOProc(FOURCC_DOS, NULL,
 * MMIO_FINDPROC)): a kernel32 file whose HANDLE is in adwInfo[0] (as Windows' HFILE), lDiskOffset its position */
#define K32(fn, type) ((type)tt_cached_builtin(&k32_##fn, "kernel32", #fn))
static void *k32_CreateFileA, *k32_CreateFileW, *k32_ReadFile, *k32_WriteFile, *k32_SetFilePointer, *k32_CloseHandle, *k32_MoveFileA,
    *k32_FlushFileBuffers, *k32_GetFullPathNameW, *k32_GetFullPathNameA, *k32_GetFileAttributesW, *k32_DeleteFileW, *k32_SearchPathW;
static WINAPI LRESULT dos_ioproc(char *info_, UINT msg, LPARAM a, LPARAM b)
{
    if (!info_ || !tt_mem_writable(info_, sizeof(MMIOINFO_))) return -1;
    MMIOINFO_ *info = (MMIOINFO_ *)info_;
    HANDLE h = (HANDLE)(intptr_t)(LONG)info->adwInfo[0];
    switch (msg) {
    case MMIOM_OPEN: {
        DWORD f = info->dwFlags;
        if (f & MMIO_GETTEMP) return MMIOERR_FILENOTFOUND;
        if (a) {   /* else the caller opened the file and put its handle in adwInfo[0] */
            DWORD rw = f & MMIO_RWMODE;
            DWORD access = rw == MMIO_WRITE ? GENERIC_WRITE : rw == MMIO_READWRITE ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ;
            DWORD share = (f & MMIO_SHAREMODE) == 0x10 ? 0 : (f & MMIO_SHAREMODE) == 0x20 ? FILE_SHARE_READ
                        : (f & MMIO_SHAREMODE) == 0x30 ? FILE_SHARE_WRITE : FILE_SHARE_READ | FILE_SHARE_WRITE;
            h = K32(CreateFileA, HANDLE (WINAPI *)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))(
                (const char *)a, access, share, nullptr, (f & MMIO_CREATE) ? CREATE_ALWAYS : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) { info->adwInfo[0] = (DWORD)-1; return (f & MMIO_CREATE) ? MMIOERR_CANNOTOPEN : MMIOERR_FILENOTFOUND; }
            info->adwInfo[0] = (DWORD)(uintptr_t)h;
        } else if (info->adwInfo[0] == (DWORD)-1) return MMIOERR_FILENOTFOUND;
        info->lDiskOffset = 0;
        return 0;
    }
    case MMIOM_CLOSE:
        if (!(a & MMIO_FHOPEN)) K32(CloseHandle, BOOL (WINAPI *)(HANDLE))(h);
        info->adwInfo[0] = (DWORD)-1;
        return 0;
    case MMIOM_READ: case MMIOM_WRITE: case MMIOM_WRITEFLUSH: {
        if (b < 0) return -1;
        DWORD n = 0;
        BOOL ok = msg == MMIOM_READ ? K32(ReadFile, BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))(h, (void *)a, (DWORD)b, &n, nullptr)
                                    : K32(WriteFile, BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *))(h, (const void *)a, (DWORD)b, &n, nullptr);
        if (!ok) return -1;
        info->lDiskOffset += (LONG)n;
        return (LRESULT)n;
    }
    case MMIOM_SEEK: {
        DWORD r = K32(SetFilePointer, DWORD (WINAPI *)(HANDLE, LONG, LONG *, DWORD))(h, (LONG)a, nullptr, (DWORD)b);
        if (r == INVALID_SET_FILE_POINTER) return -1;
        info->lDiskOffset = (LONG)r;
        return (LRESULT)(LONG)r;
    }
    case MMIOM_RENAME:
        return K32(MoveFileA, BOOL (WINAPI *)(const char *, const char *))((const char *)a, (const char *)b) ? 0 : MMIOERR_FILENOTFOUND;
    default: return MMSYSERR_NOTSUPPORTED;
    }
}
#undef K32
/* the built-in MEM procedure: the data lives in the buffer, so there is nothing to read or write behind it */
static WINAPI LRESULT mem_ioproc(char *info_, UINT msg, LPARAM a, LPARAM b)
{
    (void)b;
    MMIOINFO_ *info = (MMIOINFO_ *)info_;
    switch (msg) {
    case MMIOM_OPEN:
        if (info && tt_mem_writable(info, sizeof(MMIOINFO_)) && !(info->dwFlags & MMIO_CREATE))
            info->pchEndRead = info->pchEndWrite;
        return 0;
    case MMIOM_CLOSE: case MMIOM_READ: case MMIOM_WRITE: case MMIOM_WRITEFLUSH: return 0;
    case MMIOM_SEEK: return a;
    default: return MMSYSERR_NOTSUPPORTED;
    }
}
static proc_entry mem_entry = { FOURCC_MEM, mem_ioproc, false, 0, nullptr };
static proc_entry dos_entry = { FOURCC_DOS, dos_ioproc, false, 0, &mem_entry };
static bool builtin_entry(const proc_entry *e) { return e == &dos_entry || e == &mem_entry; }
static proc_entry *procs = &dos_entry;   /* installed ones go in front */
static pthread_mutex_t procs_lock = PTHREAD_MUTEX_INITIALIZER;
static proc_entry *proc_acquire(FOURCC fcc, tt::UnwindUndo *u = nullptr)
{
    tt::SysvScopedLock l(procs_lock);
    proc_entry *e = procs;
    while (e && e->fcc != fcc) e = e->next;
    if (e && builtin_entry(e)) e = nullptr;   /* mmioOpen's own file and memory paths */
    if (e) {
        e->users++;
        if (u) u->held(e);
    }
    return e;
}
static void proc_release(proc_entry *e, tt::UnwindUndo *u = nullptr)
{
    if (!e) { if (u) u->end(); return; }
    tt::SysvScopedLock l(procs_lock);
    if (u) u->end();
    e->users--;
}
static void proc_release_plain(void *p)
{
    proc_entry *e = (proc_entry *)p;
    if (!e) return;
    tt_mutex_lock_plain(&procs_lock);
    e->users--;
    tt_mutex_unlock_plain(&procs_lock);
}
/* "archive.pak+sound.wav": the extension before the last '+' names the I/O procedure ('PAK '); 0 without one */
static FOURCC name_proc(const WCHAR *name)
{
    if (!name) return 0;
    const WCHAR *plus = nullptr, *dot = nullptr;
    for (const WCHAR *p = name; *p; p++) if (*p == '+') plus = p;
    if (!plus) return 0;
    for (const WCHAR *p = plus; p > name; ) {   /* in the last path component before the '+' only */
        if (*--p == '\\' || *p == '/') break;
        if (*p == '.') { dot = p; break; }
    }
    if (!dot) return 0;
    char c[4] = { ' ', ' ', ' ', ' ' };
    for (int i = 0; i < 4 && dot + 1 + i < plus; i++) { WCHAR ch = dot[1 + i]; c[i] = (char)(ch < 128 ? tt_ascii_toupper(ch) : '?'); }
    return FCC(c[0], c[1], c[2], c[3]);
}
static WCHAR *guest_acp2w(const char *s)
{
    if (!s) return nullptr;
    WCHAR *w = tt_acp2w(s, -1);
    if (!w) return nullptr;
    size_t bytes = (tt_wcslen(w) + 1) * sizeof(WCHAR);
    WCHAR *g = (WCHAR *)tt_heap_alloc(bytes, false);
    if (g) memcpy(g, w, bytes);
    free(w);
    return g;
}
static char *guest_w2acp(const WCHAR *s)
{
    if (!s) return nullptr;
    char *a = tt_w2acp(s, -1);
    if (!a) return nullptr;
    size_t bytes = strlen(a) + 1;
    char *g = (char *)tt_heap_alloc(bytes, false);
    if (g) memcpy(g, a, bytes);
    free(a);
    return g;
}
static LRESULT send(mmio *m, UINT msg, LPARAM a, LPARAM b)
{
    if (!tt_code_callable((const void *)m->proc)) return -1;
    tt::AppCall app;
    return m->proc((char *)&m->info, msg, a, b);
}
/* Called with m->mu held: releases m->mu across the external MMIOPROC call and merges back its state updates. */
static LRESULT send_locked(mmio *m, UINT msg, LPARAM a, LPARAM b)
{
    MMIOINFO_ before = m->info;
    IOPROC proc = m->proc;
    LRESULT r = -1;
    MMIOINFO_ after = before;
    pthread_mutex_unlock(&m->mu);
    {
        tt::GuestScratch<MMIOINFO_> snap;
        if (snap) {
            *snap.get() = before;
            tt::UnwindUndo snap_undo(snap.heap ? snap.get() : nullptr, tt_heap_free, false, false);   /* preserve i386 fs:0 across MMIOPROC */
            if (tt_code_callable((const void *)proc)) { tt::AppCall app; r = proc((char *)snap.get(), msg, a, b); }
            after = *snap.get();
            snap_undo.end();
        }
    }
    pthread_mutex_lock(&m->mu);
    if (after.lDiskOffset != before.lDiskOffset) m->info.lDiskOffset = after.lDiskOffset;
    for (int i = 0; i < 3; i++)
        if (after.adwInfo[i] != before.adwInfo[i]) m->info.adwInfo[i] = after.adwInfo[i];
    if (after.wErrorRet != before.wErrorRet) m->info.wErrorRet = after.wErrorRet;
    return r;
}
/* the disk offset is the I/O procedure's to keep */
static void set_disk(mmio *m, LONG pos) { if (!m->proc) m->info.lDiskOffset = pos; }
/* n bytes at pos of the file or through the I/O procedure; -1: error */
static LONG dev_read(mmio *m, LONG pos, char *buf, LONG n, bool locked = false)
{
    if (m->proc) {
        if (m->info.lDiskOffset != pos) {
            LRESULT sr = locked ? send_locked(m, MMIOM_SEEK, pos, SEEK_SET) : send(m, MMIOM_SEEK, pos, SEEK_SET);
            if (sr == -1) return -1;
        }
        if (n <= 0) return 0;
        LONG got = (LONG)(locked ? send_locked(m, MMIOM_READ, (LPARAM)buf, n) : send(m, MMIOM_READ, (LPARAM)buf, n));
        return got > n ? n : got;
    }
    if (n < 0) return -1;
    DWORD sp = ((DWORD (WINAPI *)(HANDLE, LONG, LONG *, DWORD))tt_cached_builtin(&k32_SetFilePointer, "kernel32", "SetFilePointer"))(m->fh, pos, nullptr, 0 /* FILE_BEGIN */);
    if (sp == INVALID_SET_FILE_POINTER) return -1;
    DWORD got = 0;
    if (n > 0 && !((BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))tt_cached_builtin(&k32_ReadFile, "kernel32", "ReadFile"))(m->fh, buf, (DWORD)n, &got, nullptr)) return -1;
    m->info.lDiskOffset = pos + (LONG)got;
    return (LONG)got;
}
static LONG dev_write(mmio *m, LONG pos, const char *buf, LONG n, bool locked = false, bool flush = false)
{
    if (m->proc) {
        if (m->info.lDiskOffset != pos) {
            LRESULT sr = locked ? send_locked(m, MMIOM_SEEK, pos, SEEK_SET) : send(m, MMIOM_SEEK, pos, SEEK_SET);
            if (sr == -1) return -1;
        }
        UINT msg = flush ? MMIOM_WRITEFLUSH : MMIOM_WRITE;
        return n > 0 ? (LONG)(locked ? send_locked(m, msg, (LPARAM)buf, n) : send(m, msg, (LPARAM)buf, n)) : 0;
    }
    if (n < 0) return -1;
    DWORD sp = ((DWORD (WINAPI *)(HANDLE, LONG, LONG *, DWORD))tt_cached_builtin(&k32_SetFilePointer, "kernel32", "SetFilePointer"))(m->fh, pos, nullptr, 0 /* FILE_BEGIN */);
    if (sp == INVALID_SET_FILE_POINTER) return -1;
    DWORD w = 0;
    if (n > 0 && !((BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *))tt_cached_builtin(&k32_WriteFile, "kernel32", "WriteFile"))(m->fh, buf, (DWORD)n, &w, nullptr)) return -1;
    m->info.lDiskOffset = pos + (LONG)w;
    return (LONG)w;
}

/* open files: a handle is looked up, never dereferenced unchecked (an invalid or closed HMMIO is MMSYSERR_INVALHANDLE,
 * bug: it was read through) */
static mmio *open_files;
static mmio *retired_mmios;
static pthread_mutex_t files_lock = PTHREAD_MUTEX_INITIALIZER;
static void mmio_free(mmio *m);
static void mmio_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(mmio_retire_hook, mmio_drain_retired)
static void mmio_repush_list(void *p)
{
    auto *list = static_cast<mmio *>(p);
    if (!list) return;
    mmio *tail = list;
    while (tail->next_open) tail = tail->next_open;
    mmio *h = __atomic_load_n(&retired_mmios, __ATOMIC_RELAXED);
    do { tail->next_open = h; }
    while (!__atomic_compare_exchange_n(&retired_mmios, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&mmio_retire_hook);
}
static void mmio_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_mmios, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&mmio_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, mmio_repush_list, /*at_end=*/true);
    mmio *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_mmios, (mmio *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        mmio *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_open;
            cur->next_open = nullptr;
            repush.held(list);
        }
        mmio_free(cur);
    }
    repush.end();
}
static HANDLE publish(mmio *m, tt::UnwindUndo *u = nullptr)
{
    mmio_drain_retired();
    m->info.hmmio = (HANDLE)m;
    tt::SysvScopedLock l(files_lock);
    m->next_open = open_files; open_files = m;
    if (u) u->end();
    return (HANDLE)m;
}
static void mmio_free(mmio *m)
{
    if (m->own_buf) tt_heap_free(m->info.pchBuffer);
    pthread_mutex_destroy(&m->mu);
    tt_heap_free(m);
}
struct MmioUse {
    struct Drain { __attribute__((always_inline)) Drain() { tt_undo_left(); } } drain_;
    /* an exception out of the program's MMIOPROC, or the thread's end in it (recorded: after a jump out of the procedure fs:0 is the program's record) */
    tt::UnwindUndo use_unwind;
    mmio *const m;
    const bool calls;            /* it has a procedure (closed_ioproc keeps that true) */
    __attribute__((always_inline)) explicit MmioUse(HANDLE h)
        : use_unwind(nullptr, unuse, true, false), m(use(h, &use_unwind)), calls(m && m->proc) {}
    static mmio *use(HANDLE h, tt::UnwindUndo *u)
    {
        mmio_drain_retired();
        if (!h) return nullptr;
        tt::SysvScopedLock l(files_lock);
        for (mmio *x = open_files; x; x = x->next_open)
            if ((HANDLE)x == h) {
                __atomic_add_fetch(&x->users, 1, __ATOMIC_RELAXED);
                if (u) u->held(x);
                return x;
            }
        return nullptr;
    }
    static void unuse(void *p)
    {
        mmio *m = (mmio *)p;
        if (!m) return;
        if (__builtin_expect(__atomic_fetch_sub(&m->users, 1, __ATOMIC_ACQ_REL) == (mmio::CLOSED | 1), 0)) {
            if (tt_unwind_ending || tt_nosuspend) {
                mmio *h = __atomic_load_n(&retired_mmios, __ATOMIC_RELAXED);
                do { m->next_open = h; }
                while (!__atomic_compare_exchange_n(&retired_mmios, &h, m, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                tt_retire_drain_mark(&mmio_retire_hook);
            } else {
                mmio_free(m);
            }
        }
    }
    __attribute__((always_inline)) ~MmioUse()
    {
        if (m) {
            tt::NoStop ns;
            use_unwind.end();
            if (__builtin_expect(__atomic_fetch_sub(&m->users, 1, __ATOMIC_ACQ_REL) == (mmio::CLOSED | 1), 0))
                mmio_free(m);
        }
    }
    MmioUse(const MmioUse &) = delete;
    MmioUse &operator=(const MmioUse &) = delete;
    mmio *get() const { return m; }
};

/* current logical position */
static LONG cur_pos(mmio *m)
{
    if (m->info.pchBuffer) return m->info.lBufOffset + (LONG)(m->info.pchNext - m->info.pchBuffer);
    return m->proc ? m->info.lBufOffset : m->info.lDiskOffset;
}
/* write back the dirty part of a file buffer (Win11: sends MMIOM_WRITEFLUSH to custom IOProcs) */
static bool flush_buf(mmio *m, tt::UnwindUndo &io_undo)
{
    if (m->mem || !m->info.pchBuffer || !(m->info.dwFlags & MMIO_DIRTY)) return true;
    LONG n = (LONG)(m->info.pchNext - m->info.pchBuffer);
    if (m->info.pchEndRead > m->info.pchNext) n = (LONG)(m->info.pchEndRead - m->info.pchBuffer);
    if (n < 0) n = 0;
    if (n > m->info.cchBuffer) n = m->info.cchBuffer;
    LONG off = m->info.lBufOffset;
    if (m->proc && n > 0) {
        /* Copy out before dropping m->mu so a concurrent mmioSetBuffer cannot free pchBuffer mid-write. */
        char *tmp = (char *)tt_heap_alloc((size_t)n, false);
        if (!tmp) return false;
        if (!tt_peek_copy(tmp, m->info.pchBuffer, (size_t)n)) { tt_heap_free(tmp); return false; }   /* the program's buffer: it may be gone */
        m->info.dwFlags &= ~MMIO_DIRTY;
        io_undo.held(tmp);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        LONG wrote = dev_write(m, off, tmp, n, true, true);
        io_undo.held(nullptr);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_heap_free(tmp);
        if (wrote == n) return true;
    } else {
        if (!m->own_buf && n > 0 && !tt_mem_readable(m->info.pchBuffer, (size_t)n)) return false;
        m->info.dwFlags &= ~MMIO_DIRTY;
        if (dev_write(m, off, m->info.pchBuffer, n, true, true) == n) return true;
    }
    m->info.dwFlags |= MMIO_DIRTY;   /* still not written: the next flush, or mmioClose, says so too */
    return false;
}
/* refill the buffer at the current position (files); returns bytes available, -1: the buffer could not be written (called with m->mu held) */
static LONG fill_buf(mmio *m, tt::UnwindUndo &io_undo)
{
    if (m->mem) return (LONG)(m->info.pchEndRead - m->info.pchNext);
    LONG pos = cur_pos(m);
    if (!flush_buf(m, io_undo)) return -1;
    if (!m->info.pchBuffer || m->info.cchBuffer <= 0) return 0;
    LONG cch = m->info.cchBuffer;
    LONG got = 0;
    if (m->proc) {
        char *tmp = (char *)tt_heap_alloc((size_t)cch, false);
        if (!tmp) return 0;
        io_undo.held(tmp);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        got = dev_read(m, pos, tmp, cch, true);
        if (got < 0) got = 0;
        if (!m->info.pchBuffer || m->info.cchBuffer <= 0) { io_undo.held(nullptr); __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_heap_free(tmp); return 0; }
        if (got > m->info.cchBuffer) got = m->info.cchBuffer;
        bool ok_copy = true;
        if (got > 0) ok_copy = tt_poke_copy(m->info.pchBuffer, tmp, (size_t)got);
        io_undo.held(nullptr);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_heap_free(tmp);
        if (!ok_copy) return 0;
    } else {
        if (!m->own_buf && !tt_mem_writable(m->info.pchBuffer, (size_t)cch)) return 0;
        got = dev_read(m, pos, m->info.pchBuffer, cch, true);
        if (got < 0) got = 0;
        if (got > m->info.cchBuffer) got = m->info.cchBuffer;   /* a procedure claiming more than asked */
    }
    m->info.lBufOffset = pos;
    m->info.pchNext = m->info.pchBuffer;
    m->info.pchEndRead = m->info.pchBuffer + got;
    m->info.pchEndWrite = m->info.pchBuffer + m->info.cchBuffer;
    return got;
}

/* buffer for files and I/O procedures: the caller's, an allocated one (MMIO_ALLOCBUF) or none */
static bool setup_buf(mmio *m, const MMIOINFO_ *in, DWORD flags, LONG init_off = 0)
{
    if (in && in->pchBuffer) {
        m->info.dwFlags &= ~MMIO_ALLOCBUF;
        if (in->cchBuffer < 0) return false;
        LONG sz = in->cchBuffer > 0 ? in->cchBuffer : ((flags & MMIO_ALLOCBUF) ? 8192 : 0);
        if (sz > 0 && !tt_mem_writable(in->pchBuffer, (size_t)sz)) return false;
        m->info.pchBuffer = in->pchBuffer;
        m->info.cchBuffer = sz;
    } else {
        LONG want = (flags & MMIO_ALLOCBUF) ? (m->info.cchBuffer > 0 ? m->info.cchBuffer : 8192)
                                            : (m->info.cchBuffer > 0 ? m->info.cchBuffer : 0);
        if (want > 0) {
            m->info.pchBuffer = (char *)tt_heap_alloc((size_t)want, false);
            m->info.cchBuffer = m->info.pchBuffer ? want : 0;
            m->own_buf = m->info.pchBuffer != nullptr;
            if (m->own_buf) m->info.dwFlags |= MMIO_ALLOCBUF;
        } else {
            m->info.pchBuffer = nullptr;
            m->info.cchBuffer = 0;
            m->info.dwFlags &= ~MMIO_ALLOCBUF;
        }
    }
    m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
    m->info.pchEndWrite = m->info.pchBuffer ? m->info.pchBuffer + m->info.cchBuffer : nullptr;
    m->info.lBufOffset = m->info.lDiskOffset = init_off;
    return true;
}
/* name/aname: host snapshots for safe reads; guest_wname/guest_aname: caller buffers for MMIO_PARSE writeback & custom MMIOPROC */
static HANDLE open_impl(const WCHAR *name, WCHAR *guest_wname, const char *aname, char *guest_aname, bool wide_call, MMIOINFO_ *in, DWORD flags)
{
    MMIOINFO_ in_copy = {};
    const MMIOINFO_ *in_p = nullptr;
    if (in) {
        if (!tt_mem_writable(in, sizeof(MMIOINFO_))) return nullptr;
        memcpy(&in_copy, in, sizeof in_copy);
        in_p = &in_copy;
        in->wErrorRet = 0;
    }
    auto fail = [&](UINT e) -> HANDLE { if (in) in->wErrorRet = e; return nullptr; };
    IOPROC proc = in_p ? (IOPROC)in_p->pIOProc : nullptr;
    bool dos = proc == dos_ioproc;   /* the built-in procedures by pointer: the own paths */
    bool mem = in_p && ((!proc && in_p->fccIOProc == FOURCC_MEM) || proc == mem_ioproc);
    if (dos || mem) proc = nullptr;
    proc_entry *ent = nullptr;
    tt::UnwindUndo ent_undo(nullptr, proc_release_plain, true);
    FOURCC fcc = dos ? FOURCC_DOS : in_p ? in_p->fccIOProc : 0;
    bool wide = wide_call;
    if (!proc && !mem && !(flags & (MMIO_EXIST | MMIO_DELETE | MMIO_PARSE))) {
        if (!fcc) fcc = name_proc(name);   /* "archive.pak+element": the PAK procedure if one is installed, else a file */
        if (fcc && fcc != FOURCC_DOS) {
            ent = proc_acquire(fcc, &ent_undo);
            if (ent) { proc = ent->proc; wide = ent->wide; }
            else fcc = FOURCC_DOS;   /* Win11: an unknown fccIOProc opens with the file procedure */
        }
    }
    HANDLE dos_fh = INVALID_HANDLE_VALUE;
    LONG dos_off = 0;
    if (!mem && !proc) {
        if (flags & MMIO_PARSE) {
            if (!name && !aname) return fail(MMIOERR_FILENOTFOUND);
            if (wide_call) {
                auto gfpW = (DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **))tt_cached_builtin(&k32_GetFullPathNameW, "kernel32", "GetFullPathNameW");
                WCHAR sbuf[1024];
                std::vector<WCHAR> dbuf;
                const WCHAR *full = sbuf;
                DWORD len = gfpW(name, 1024, sbuf, nullptr);
                if (len >= 1024) {
                    DWORD cap = len;
                    for (int attempt = 0; attempt < 8 && len >= cap; attempt++) {
                        if (cap == UINT32_MAX || !tt::try_vec_grow(dbuf, (size_t)cap + 1u)) { len = 0; break; }
                        dbuf.resize((size_t)cap + 1u);
                        len = gfpW(name, (DWORD)dbuf.size(), dbuf.data(), nullptr);
                        if (!len) break;
                        if (len < dbuf.size()) { full = dbuf.data(); break; }
                        cap = len;
                    }
                    if (full != dbuf.data()) len = 0;
                }
                if (!len || len >= 128) {
                    if (len >= 128 && guest_wname) {
                        WCHAR z = 0;
                        if (tt_poke_copy(guest_wname, full, 127 * sizeof(WCHAR)))
                            tt_poke_copy(guest_wname + 127, &z, sizeof(z));
                    }
                    return fail(MMIOERR_OUTOFMEMORY);
                }
                if (!guest_wname || !tt_poke_copy(guest_wname, full, (len + 1) * sizeof(WCHAR))) return fail(MMSYSERR_INVALPARAM);
                return (HANDLE)(uintptr_t)1;
            } else {
                auto gfpA = (DWORD (WINAPI *)(const char *, DWORD, char *, char **))tt_cached_builtin(&k32_GetFullPathNameA, "kernel32", "GetFullPathNameA");
                char sbuf[1024];
                DWORD len = gfpA(aname, 1024, sbuf, nullptr);
                if (!len || len >= 128) return fail(MMIOERR_OUTOFMEMORY);
                if (!guest_aname || !tt_poke_copy(guest_aname, sbuf, len + 1)) return fail(MMSYSERR_INVALPARAM);
                return (HANDLE)(uintptr_t)1;
            }
        }
        if (flags & MMIO_DELETE) {
            if (!name) return fail(MMIOERR_FILENOTFOUND);
            return ((BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&k32_DeleteFileW, "kernel32", "DeleteFileW"))(name)
                ? (HANDLE)(uintptr_t)1 : fail(MMIOERR_FILENOTFOUND);
        }
        if (flags & MMIO_EXIST) {
            if (!name) return fail(MMIOERR_FILENOTFOUND);
            DWORD attr = ((DWORD (WINAPI *)(const WCHAR *))tt_cached_builtin(&k32_GetFileAttributesW, "kernel32", "GetFileAttributesW"))(name);
            return attr != 0xFFFFFFFFu ? (HANDLE)(uintptr_t)1 : fail(MMIOERR_FILENOTFOUND);
        }
        if (name) {
            DWORD rw = flags & MMIO_RWMODE;
            DWORD access = rw == MMIO_WRITE ? GENERIC_WRITE : rw == MMIO_READWRITE ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ;
            DWORD sm = flags & MMIO_SHAREMODE;
            DWORD share = sm == 0x10 ? 0 : sm == 0x20 ? FILE_SHARE_READ : sm == 0x30 ? FILE_SHARE_WRITE : (FILE_SHARE_READ | FILE_SHARE_WRITE);
            DWORD disp = (flags & MMIO_CREATE) ? CREATE_ALWAYS : OPEN_EXISTING;
            auto cfW = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&k32_CreateFileW, "kernel32", "CreateFileW");
            dos_fh = cfW(name, access, share, nullptr, disp, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (dos_fh == INVALID_HANDLE_VALUE && !(flags & MMIO_CREATE)) {
                auto spW = (DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **))tt_cached_builtin(&k32_SearchPathW, "kernel32", "SearchPathW");
                if (spW) {
                    WCHAR found[1024];
                    std::vector<WCHAR> dyn;
                    const WCHAR *resolved = nullptr;
                    DWORD sp_len = spW(nullptr, name, nullptr, 1024, found, nullptr);
                    if (sp_len > 0 && sp_len < 1024) {
                        resolved = found;
                    } else if (sp_len >= 1024) {
                        DWORD cap = sp_len;
                        for (int attempt = 0; attempt < 8; attempt++) {
                            if (cap == UINT32_MAX || !tt::try_vec_grow(dyn, (size_t)cap + 1u)) break;
                            dyn.resize((size_t)cap + 1u);
                            sp_len = spW(nullptr, name, nullptr, (DWORD)dyn.size(), dyn.data(), nullptr);
                            if (!sp_len) break;
                            if (sp_len < dyn.size()) { resolved = dyn.data(); break; }
                            cap = sp_len;
                        }
                    }
                    if (resolved)
                        dos_fh = cfW(resolved, access, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                }
            }
            if (dos_fh == INVALID_HANDLE_VALUE) return fail((flags & MMIO_CREATE) ? MMIOERR_CANNOTOPEN : MMIOERR_FILENOTFOUND);
        } else if (!in_p || in_p->adwInfo[0] != (DWORD)-1) {
            dos_fh = (HANDLE)(intptr_t)(LONG)(in_p ? in_p->adwInfo[0] : 0);
            DWORD cur = ((DWORD (WINAPI *)(HANDLE, LONG, LONG *, DWORD))tt_cached_builtin(&k32_SetFilePointer, "kernel32", "SetFilePointer"))(dos_fh, 0, nullptr, 1 /* FILE_CURRENT */);
            if (cur != INVALID_SET_FILE_POINTER) dos_off = (LONG)cur;
        } else {
            return fail(MMIOERR_FILENOTFOUND);
        }
    }
    mmio *m = (mmio *)tt_heap_alloc(sizeof *m, true);
    if (!m) {
        if (dos_fh != INVALID_HANDLE_VALUE && name) ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&k32_CloseHandle, "kernel32", "CloseHandle"))(dos_fh);
        proc_release(ent, &ent_undo);
        return fail(MMIOERR_OUTOFMEMORY);
    }
    pthread_mutex_init(&m->mu, nullptr);
    auto free_m = [&]() {
        pthread_mutex_destroy(&m->mu);
        tt_heap_free(m);
    };
    m->fh = INVALID_HANDLE_VALUE;
    if (in_p) m->info = *in_p;
    m->info.dwFlags = flags & ~MMIO_DIRTY;
    m->mem = mem;
    if (mem) {
        if (m->info.cchBuffer < 0) {
            free_m();
            return fail(MMSYSERR_INVALPARAM);
        }
        if (m->info.pchBuffer) {
            m->info.dwFlags &= ~MMIO_ALLOCBUF;
            if (m->info.cchBuffer == 0 && (flags & MMIO_ALLOCBUF)) m->info.cchBuffer = 8192;
            if (m->info.cchBuffer > 0) {
                bool need_w = (flags & MMIO_RWMODE) != MMIO_READ || (flags & MMIO_CREATE) != 0;
                bool ok = need_w ? tt_mem_writable(m->info.pchBuffer, (size_t)m->info.cchBuffer)
                                 : tt_mem_readable(m->info.pchBuffer, (size_t)m->info.cchBuffer);
                if (!ok) {
                    free_m();
                    return fail(MMSYSERR_INVALPARAM);
                }
            }
        } else {
            if (m->info.cchBuffer == 0 && (flags & MMIO_ALLOCBUF)) m->info.cchBuffer = 8192;
            if (m->info.cchBuffer > 0) {
                m->info.pchBuffer = (char *)tt_heap_alloc((size_t)m->info.cchBuffer, true);
                if (!m->info.pchBuffer) { free_m(); return fail(MMIOERR_OUTOFMEMORY); }
                m->own_buf = true;
                m->info.dwFlags |= MMIO_ALLOCBUF;
            } else {
                m->info.dwFlags &= ~MMIO_ALLOCBUF;
            }
        }
        m->can_expand = m->info.adwInfo[0] != 0;
        m->info.pchNext = m->info.pchBuffer;
        m->info.pchEndRead = m->info.pchBuffer + ((flags & MMIO_CREATE) ? 0 : m->info.cchBuffer);
        m->info.pchEndWrite = m->info.pchBuffer + m->info.cchBuffer;
    } else if (proc) {
        /* the procedure gets this MMIOINFO (adwInfo, dwFlags from the caller) and the name in its character set */
        m->proc = proc; m->wide = wide; m->entry = ent;
        m->info.pIOProc = (void *)proc;
        m->info.fccIOProc = fcc;
        if (!setup_buf(m, in_p, flags)) {
            free_m();
            proc_release(ent, &ent_undo);
            return fail(MMSYSERR_INVALPARAM);
        }
        m->info.hmmio = (HANDLE)m;
        void *conv = nullptr;
        LPARAM nm;
        if (wide == wide_call) nm = wide ? (LPARAM)guest_wname : (LPARAM)guest_aname;
        else if (wide) nm = (LPARAM)(conv = aname ? guest_acp2w(aname) : nullptr);
        else nm = (LPARAM)(conv = name ? guest_w2acp(name) : nullptr);
        tt::UnwindUndo m_undo(m, [](void *p) { mmio_free((mmio *)p); }, false);
        tt::UnwindUndo conv_undo(conv, tt_heap_free, false);
        LRESULT r = send(m, MMIOM_OPEN, nm, 0);
        conv_undo.end();
        tt_heap_free(conv);
        m_undo.end();
        if (r) {
            if (m->own_buf) tt_heap_free(m->info.pchBuffer);
            m->info.hmmio = nullptr;
            free_m();
            proc_release(ent, &ent_undo);
            return fail((UINT)r);
        }
        if (!m->info.pchBuffer) m->info.lBufOffset = m->info.lDiskOffset;
        return publish(m, &ent_undo);
    } else {
        m->fh = dos_fh;
        m->info.fccIOProc = FOURCC_DOS;
        m->info.adwInfo[0] = (DWORD)(uintptr_t)dos_fh;
        if (!setup_buf(m, in_p, flags, dos_off)) {
            if (dos_fh != INVALID_HANDLE_VALUE && name) ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&k32_CloseHandle, "kernel32", "CloseHandle"))(dos_fh);
            free_m();
            return fail(MMSYSERR_INVALPARAM);
        }
    }
    return publish(m);
}
static WINAPI HANDLE tt_mmioOpenW(WCHAR *name, MMIOINFO_ *in, DWORD flags)
{
    std::u16string snap;
    if (name) {
        bool oom = false;
        if (!tt_peek_guest_wstr(name, snap, false, &oom)) {
            if (in && tt_mem_writable(in, sizeof(MMIOINFO_))) in->wErrorRet = oom ? MMIOERR_OUTOFMEMORY : MMSYSERR_INVALPARAM;
            return nullptr;
        }
    }
    return open_impl(name ? (const WCHAR *)snap.c_str() : nullptr, name, nullptr, nullptr, true, in, flags);
}
static WINAPI HANDLE tt_mmioOpenA(char *name, MMIOINFO_ *in, DWORD flags)
{
    WCHAR *w = nullptr;
    std::string snap;
    if (name) {
        bool oom = false;
        if (!tt_peek_guest_astr(name, snap, false, &oom)) {
            if (in && tt_mem_writable(in, sizeof(MMIOINFO_))) in->wErrorRet = oom ? MMIOERR_OUTOFMEMORY : MMSYSERR_INVALPARAM;
            return nullptr;
        }
        if (snap.size() > (size_t)INT_MAX) {
            if (in && tt_mem_writable(in, sizeof(MMIOINFO_))) in->wErrorRet = MMIOERR_OUTOFMEMORY;
            return nullptr;
        }
        w = tt_acp2w(snap.c_str(), (int)snap.size());
        if (!w) {
            if (in && tt_mem_writable(in, sizeof(MMIOINFO_))) in->wErrorRet = MMIOERR_OUTOFMEMORY;
            return nullptr;
        }
    }
    tt::UnwindUndo w_undo(w, free);
    HANDLE h = open_impl(w, nullptr, name ? snap.c_str() : nullptr, name, false, in, flags);
    w_undo.end();
    free(w);
    return h;
}
/* the procedure of a closed file: a call that is still running in it must not reach the program's again */
static WINAPI LRESULT closed_ioproc(char *, UINT, LPARAM, LPARAM) { return -1; }
/* takes the file off the list; false: another mmioClose did */
static bool unlink_file(mmio *m)
{
    tt::SysvScopedLock l(files_lock);
    mmio **pp = &open_files;
    while (*pp && *pp != m) pp = &(*pp)->next_open;
    if (!*pp) return false;
    *pp = m->next_open;
    __atomic_or_fetch(&m->users, mmio::CLOSED, __ATOMIC_RELAXED);
    return true;
}
/* Recorded on Windows 11: no wait for calls that are still inside the MMIOPROC, on whichever thread or fiber (0; they go on);
 * the file is open until MMIOM_CLOSE returned, so an exception, a jump or the thread's end in it leaves it open, and a close
 * during it sends another one (both return 0). */
static WINAPI UINT tt_mmioClose(HANDLE h, UINT flags)
{
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    UINT r = 0;
    tt::UnwindUndo io_undo(nullptr, tt_heap_free, false, false);
    tt::SysvScopedLock ml(m->mu);
    if (u.calls && m->proc == closed_ioproc) return MMSYSERR_INVALHANDLE;   /* closed since the lookup */
    if (!u.calls && !m->mem && m->fh == INVALID_HANDLE_VALUE) return MMSYSERR_INVALHANDLE;
    if (!flush_buf(m, io_undo)) return MMIOERR_CANNOTWRITE;   /* Win11 (sweep165): failed flush returns 262 and keeps file open */
    if (u.calls) {
        if (m->proc == closed_ioproc) return MMSYSERR_INVALHANDLE;   /* closed concurrently or re-entrantly during flush_buf */
        LRESULT c = send_locked(m, MMIOM_CLOSE, (LPARAM)flags, 0);
        if (c) r = (UINT)c;
        {
            tt::NoStop ns;
            if (unlink_file(m)) { m->proc = closed_ioproc; proc_release(m->entry); }
        }
    } else {
        if (!unlink_file(m)) return MMSYSERR_INVALHANDLE;
        if (m->fh != INVALID_HANDLE_VALUE) {
            HANDLE fh = m->fh;
            if ((m->info.dwFlags & MMIO_RWMODE) != MMIO_READ && tt_handle_close_error(fh)) r = MMIOERR_CANNOTWRITE;
            m->fh = INVALID_HANDLE_VALUE;   /* a call that already found the file must not use a handle the program gets next */
            if (!(flags & MMIO_FHOPEN) && !((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&k32_CloseHandle, "kernel32", "CloseHandle"))(fh)) r = MMIOERR_CANNOTCLOSE;
        }
    }
    return r;
}
[[gnu::noinline]] static WINAPI LONG tt_mmioSeek(HANDLE h, LONG off, int origin)
{
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return -1;
    tt::UnwindUndo io_undo(nullptr, tt_heap_free, false, false);
    tt::SysvScopedLock ml(m->mu);
    LONG size = 0;
    if (m->mem && origin != SEEK_SET && origin != SEEK_CUR && origin != SEEK_END) {   /* Win11: rewinds, returns 0 */
        m->info.pchNext = m->info.pchBuffer;
        return 0;
    }
    if (m->mem) size = (LONG)(m->info.pchEndRead - m->info.pchBuffer);
    else if (origin == SEEK_END) {
        if (!flush_buf(m, io_undo)) return -1;
        if (m->proc) { size = (LONG)send_locked(m, MMIOM_SEEK, 0, SEEK_END); if (size < 0) return -1; }
        else {
            DWORD sp = ((DWORD (WINAPI *)(HANDLE, LONG, LONG *, DWORD))tt_cached_builtin(&k32_SetFilePointer, "kernel32", "SetFilePointer"))(m->fh, 0, nullptr, 2 /* FILE_END */);
            if (sp == INVALID_SET_FILE_POINTER) return -1;
            size = (LONG)sp;
            m->info.lDiskOffset = size;
        }
        if (m->info.pchBuffer && m->info.cchBuffer > 0) { LONG e = m->info.lBufOffset + (LONG)(m->info.pchEndRead - m->info.pchBuffer); if (e > size) size = e; }
    }
    LONG base = origin == SEEK_CUR ? cur_pos(m) : origin == SEEK_END ? size
              : (origin == SEEK_SET || m->mem || (m->info.pchBuffer && m->info.cchBuffer > 0)) ? 0 : -1;
    if (base < 0) return -1;
    int64_t pos64 = origin == SEEK_END ? ((int64_t)base - off) : ((int64_t)base + off);
    if (pos64 < 0 || pos64 > INT32_MAX) return -1;
    LONG pos = (LONG)pos64;
    if (m->mem) {
        if (pos > size) return -1;   /* Win11: within the data, not the whole buffer */
        m->info.pchNext = m->info.pchBuffer + pos;
        return pos;
    }
    if (m->info.pchBuffer && m->info.cchBuffer > 0) {
        if (pos >= m->info.lBufOffset && pos <= m->info.lBufOffset + (LONG)(m->info.pchEndRead - m->info.pchBuffer)) {
            m->info.pchNext = m->info.pchBuffer + (pos - m->info.lBufOffset);   /* inside the buffer */
            return pos;
        }
        if (!flush_buf(m, io_undo)) return -1;
        m->info.lBufOffset = pos; set_disk(m, pos);
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
        return pos;
    }
    if (m->proc) {
        /* Win11 (sweep165/169/187): unbuffered custom IOProc defers MMIOM_SEEK until the next read/write */
        m->info.lBufOffset = pos;
        return pos;
    }
    DWORD sp = ((DWORD (WINAPI *)(HANDLE, LONG, LONG *, DWORD))tt_cached_builtin(&k32_SetFilePointer, "kernel32", "SetFilePointer"))(m->fh, pos, nullptr, 0 /* FILE_BEGIN */);
    if (sp == INVALID_SET_FILE_POINTER) return -1;
    m->info.lDiskOffset = m->info.lBufOffset = pos;
    return pos;
}
[[gnu::noinline]] static WINAPI LONG tt_mmioRead(HANDLE h, char *buf, LONG n)
{
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return -1;
    if (n > 0 && (!buf || !tt_mem_writable(buf, (size_t)n))) {
        tt::SysvScopedLock ml(m->mu);
        return (m->mem && !m->info.pchBuffer) ? 0 : -1;
    }
    tt::UnwindUndo io_undo(nullptr, tt_heap_free, false, false);
    tt::SysvScopedLock ml(m->mu);
    if (m->mem && (n < 0 || !m->info.pchBuffer)) return 0;   /* Win11: nothing to read, not an error */
    if (n < 0) return -1;
    if (n == 0) return 0;
    LONG done = 0;
    if (m->info.pchBuffer && (m->mem || m->info.cchBuffer > 0)) {
        while (done < n) {
            if (!m->info.pchBuffer || (!m->mem && m->info.cchBuffer <= 0)) {
                LONG got = dev_read(m, cur_pos(m), buf + done, n - done, true);
                if (m->proc && got >= 0) m->info.lBufOffset = m->info.lDiskOffset;
                if (got > 0) done += got;
                break;
            }
            LONG avail = (LONG)(m->info.pchEndRead - m->info.pchNext);
            if (avail > 0) {
                LONG k = avail < n - done ? avail : n - done;
                if (!tt_poke_copy(buf + done, m->info.pchNext, (size_t)k)) return -1;
                m->info.pchNext += k; done += k;
                continue;
            }
            if (m->mem) break;
            if (m->info.cchBuffer > 0 && n - done >= m->info.cchBuffer) {
                LONG pos = cur_pos(m);
                if (!flush_buf(m, io_undo)) return done ? done : -1;
                LONG got = dev_read(m, pos, buf + done, n - done, true);
                if (got <= 0) break;
                done += got;
                m->info.lBufOffset = pos + got;
                m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
                break;
            }
            LONG got = fill_buf(m, io_undo);
            if (got < 0 && !done) return -1;
            if (got <= 0) break;
        }
        return done;
    }
    LONG got = dev_read(m, cur_pos(m), buf, n, true);
    if (m->proc && got >= 0) m->info.lBufOffset = m->info.lDiskOffset;
    return got;
}
[[gnu::noinline]] static WINAPI LONG tt_mmioWrite(HANDLE h, const char *buf, LONG n)
{
    MmioUse u(h);
    mmio *m = u.get();
    if (!m || n < 0 || (n > 0 && (!buf || !tt_mem_readable(buf, (size_t)n)))) return -1;
    tt::UnwindUndo io_undo(nullptr, tt_heap_free, false, false);
    tt::SysvScopedLock ml(m->mu);
    if (!m->mem && (m->info.dwFlags & MMIO_RWMODE) == MMIO_READ) return -1;   /* Win11: a memory file is writable */
    if (m->mem) {
        LONG pos = cur_pos(m);
        if (pos < 0) return -1;
        int64_t end = (int64_t)pos + (int64_t)n;
        if (end > INT32_MAX) return -1;
        if (end > (int64_t)m->info.cchBuffer) {
            if (!m->can_expand || !m->own_buf) return -1;
            int64_t nsz64 = end + (int64_t)m->info.adwInfo[0];
            if (nsz64 > INT32_MAX || (uint64_t)nsz64 > SIZE_MAX) return -1;
            LONG nsz = (LONG)nsz64;
            char *nb = (char *)tt_heap_realloc(m->info.pchBuffer, (size_t)nsz, false);
            if (!nb) return -1;
            LONG endr = (LONG)(m->info.pchEndRead - m->info.pchBuffer);
            m->info.pchBuffer = nb; m->info.cchBuffer = nsz;
            m->info.pchNext = nb + pos; m->info.pchEndRead = nb + endr; m->info.pchEndWrite = nb + nsz;
        }
        if (n) {
            if (!tt_poke_copy(m->info.pchNext, buf, (size_t)n)) return -1;
        }
        m->info.pchNext += n;
        if (m->info.pchNext > m->info.pchEndRead) m->info.pchEndRead = m->info.pchNext;
        return n;
    }
    if (m->info.pchBuffer && m->info.cchBuffer > 0) {   /* write through: flush the buffer, write, continue after */
        LONG pos = cur_pos(m);
        if (!flush_buf(m, io_undo)) return -1;
        LONG w = dev_write(m, pos, buf, n, true);
        m->info.lBufOffset = w > 0 ? pos + w : pos;
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
        return w;
    }
    LONG w = dev_write(m, cur_pos(m), buf, n, true);
    if (m->proc && w >= 0) m->info.lBufOffset = m->info.lDiskOffset;
    return w;
}
static WINAPI UINT tt_mmioGetInfo(HANDLE h, MMIOINFO_ *out, UINT flags)
{
    (void)flags;
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    if (!out || !tt_mem_writable(out, sizeof(MMIOINFO_))) return MMSYSERR_INVALPARAM;
    MMIOINFO_ snap;
    {
        tt::SysvScopedLock ml(m->mu);
        snap = m->info;
    }
    memcpy(out, &snap, sizeof snap);
    return 0;
}
static void apply_info(mmio *m, const MMIOINFO_ *in)
{
    /* the application moved pchNext (and may have written into the buffer) */
    if (in->pchNext >= m->info.pchBuffer && in->pchNext <= m->info.pchBuffer + m->info.cchBuffer) m->info.pchNext = in->pchNext;
    if (in->pchEndRead > m->info.pchEndRead && in->pchEndRead <= m->info.pchBuffer + m->info.cchBuffer) m->info.pchEndRead = in->pchEndRead;
    if (m->info.pchNext > m->info.pchEndRead) m->info.pchEndRead = m->info.pchNext;   /* Windows: bytes written at pchNext are data */
    if (in->dwFlags & MMIO_DIRTY) m->info.dwFlags |= MMIO_DIRTY;
}
static WINAPI UINT tt_mmioSetInfo(HANDLE h, const MMIOINFO_ *in, UINT flags)
{
    (void)flags;
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    if (!in || !tt_mem_readable(in, sizeof(MMIOINFO_))) return MMSYSERR_INVALPARAM;
    MMIOINFO_ loc;
    memcpy(&loc, in, sizeof loc);
    tt::SysvScopedLock ml(m->mu);
    apply_info(m, &loc);
    return 0;
}
static WINAPI UINT tt_mmioAdvance(HANDLE h, MMIOINFO_ *io, UINT flags)
{
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    MMIOINFO_ loc = {};
    if (io) {
        if (!tt_mem_writable(io, sizeof(MMIOINFO_))) return MMSYSERR_INVALPARAM;
        memcpy(&loc, io, sizeof loc);
    }
    MMIOINFO_ snap = {};
    UINT ret = 0;
    {
        tt::UnwindUndo io_undo(nullptr, tt_heap_free, false, false);
        tt::SysvScopedLock ml(m->mu);
        if (!m->info.pchBuffer) return MMIOERR_UNBUFFERED;
        if (io) apply_info(m, &loc);
        if (flags == MMIO_WRITE) {
            if (m->mem) {
                snap = m->info;
                ret = m->info.pchNext < m->info.pchEndWrite ? 0 : MMIOERR_CANNOTEXPAND;
            } else {
                if (m->info.pchNext > m->info.pchEndRead) m->info.pchEndRead = m->info.pchNext;
                m->info.dwFlags |= MMIO_DIRTY;
                LONG pos = cur_pos(m);
                if (!flush_buf(m, io_undo)) return MMIOERR_CANNOTWRITE;
                m->info.lBufOffset = pos; set_disk(m, pos);
                m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
                snap = m->info;
            }
        } else {
            if (!m->mem && fill_buf(m, io_undo) < 0) return MMIOERR_CANNOTWRITE;   /* the next block (may be empty at the end of the file: pchNext == pchEndRead) */
            snap = m->info;
        }
    }
    if (io) memcpy(io, &snap, sizeof snap);
    return ret;
}
static WINAPI UINT tt_mmioSetBuffer(HANDLE h, char *buf, LONG size, UINT flags)
{
    (void)flags;
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    if (size < 0) return MMSYSERR_INVALPARAM;
    if (size > 0 && buf && !tt_mem_writable(buf, (size_t)size)) return MMSYSERR_INVALPARAM;
    tt::UnwindUndo io_undo(nullptr, tt_heap_free, false, false);
    tt::SysvScopedLock ml(m->mu);
    LONG pos = cur_pos(m);
    if (!flush_buf(m, io_undo)) return MMIOERR_CANNOTWRITE;
    bool new_own = false;
    if (size > 0 && !buf) {
        buf = (char *)tt_heap_alloc((size_t)size, false);
        if (!buf) return MMIOERR_OUTOFMEMORY;
        new_own = true;
    }
    if (m->own_buf) tt_heap_free(m->info.pchBuffer);
    m->own_buf = new_own;
    if (new_own) m->info.dwFlags |= MMIO_ALLOCBUF;
    else m->info.dwFlags &= ~MMIO_ALLOCBUF;
    m->info.pchBuffer = buf;
    m->info.cchBuffer = size;
    m->info.pchNext = m->info.pchEndRead = buf;
    m->info.pchEndWrite = buf ? buf + size : nullptr;
    m->info.lBufOffset = pos; set_disk(m, pos);
    return 0;
}
static WINAPI UINT tt_mmioFlush(HANDLE h, UINT flags)
{
    MmioUse u(h);
    mmio *m = u.get();
    if (!m) return MMSYSERR_INVALHANDLE;
    tt::UnwindUndo io_undo(nullptr, tt_heap_free, false, false);
    tt::SysvScopedLock ml(m->mu);
    if (!flush_buf(m, io_undo)) return MMIOERR_CANNOTWRITE;
    if (m->fh != INVALID_HANDLE_VALUE && !((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&k32_FlushFileBuffers, "kernel32", "FlushFileBuffers"))(m->fh) &&
        (m->info.dwFlags & MMIO_RWMODE) != MMIO_READ && tt_get_last_error() != 5 /* ERROR_ACCESS_DENIED */ && tt_get_last_error() != 6 /* ERROR_INVALID_HANDLE */) return MMIOERR_CANNOTWRITE;
    if ((flags & MMIO_EMPTYBUF) && m->info.pchBuffer && !m->mem) {
        LONG pos = cur_pos(m);
        m->info.lBufOffset = pos; set_disk(m, pos);
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
    }
    return 0;
}
static bool rd(HANDLE h, void *p, LONG n) { return tt_mmioRead(h, (char *)p, n) == n; }
static WINAPI UINT tt_mmioDescend(HANDLE h, MMCKINFO_ *ck, const MMCKINFO_ *parent, UINT flags)
{
    if (flags & ~(MMIO_FINDCHUNK | MMIO_FINDRIFF | MMIO_FINDLIST)) return MMSYSERR_INVALFLAG;
    MmioUse u(h);
    if (!u.get() || !ck || !tt_mem_writable(ck, sizeof(MMCKINFO_))) return MMSYSERR_INVALPARAM;
    if (parent && !tt_mem_readable(parent, sizeof(MMCKINFO_))) return MMSYSERR_INVALPARAM;
    MMCKINFO_ par = {};
    if (parent) memcpy(&par, parent, sizeof par);
    uint64_t end = parent ? (uint64_t)par.dwDataOffset + par.cksize : 0x7FFFFFFFull;
    MMCKINFO_ cur = {};
    memcpy(&cur, ck, sizeof cur);
    FOURCC want_id = cur.ckid, want_type = cur.fccType;
    /* not found: the position stays where the search stopped (Win11 26100; Wine restores it) */
    auto not_found = [&]() -> UINT { memcpy(ck, &cur, sizeof cur); return MMIOERR_CHUNKNOTFOUND; };
    for (;;) {
        LONG start = tt_mmioSeek(h, 0, SEEK_CUR);
        if (start < 0 || (uint64_t)start + 8 > end) return not_found();
        DWORD hdr[2];
        if (!rd(h, hdr, 8)) return not_found();
        cur.ckid = hdr[0]; cur.cksize = hdr[1];
        cur.dwDataOffset = (DWORD)start + 8;
        cur.fccType = 0; cur.dwFlags = 0;
        bool container = cur.ckid == FOURCC_RIFF || cur.ckid == FOURCC_LIST;
        if (container && !rd(h, &cur.fccType, 4)) return not_found();
        /* a zero ckid (MMIO_FINDCHUNK) or form type (MMIO_FINDRIFF/FINDLIST) matches any (Windows,
         * Wine's mmio.c test_mmioDescend; bug: only chunks with ID or type 0) */
        bool match;
        if (flags & MMIO_FINDCHUNK) match = !want_id || cur.ckid == want_id;
        else if (flags & MMIO_FINDRIFF) match = cur.ckid == FOURCC_RIFF && (!want_type || cur.fccType == want_type);
        else if (flags & MMIO_FINDLIST) match = cur.ckid == FOURCC_LIST && (!want_type || cur.fccType == want_type);
        else match = true;
        if (match) { memcpy(ck, &cur, sizeof cur); return 0; }   /* positioned at the data (after the form type for RIFF/LIST) */
        uint64_t next = (uint64_t)cur.dwDataOffset + (((uint64_t)cur.cksize + 1u) & ~1ull);
        if (next <= (uint64_t)start || next > end || next > INT32_MAX) return not_found();
        if (tt_mmioSeek(h, (LONG)next, SEEK_SET) < 0) return not_found();
    }
}
static WINAPI UINT tt_mmioAscend(HANDLE h, MMCKINFO_ *ck, UINT flags)
{
    if (flags) return MMSYSERR_INVALFLAG;
    MmioUse u(h);
    if (!u.get() || !ck || !tt_mem_writable(ck, sizeof(MMCKINFO_))) return MMSYSERR_INVALPARAM;
    MMCKINFO_ cur = {};
    memcpy(&cur, ck, sizeof cur);
    if (cur.dwFlags & MMIO_DIRTY) {   /* created chunk: write its real size */
        LONG end = tt_mmioSeek(h, 0, SEEK_CUR);
        DWORD size = (DWORD)(end - (LONG)cur.dwDataOffset);
        if (size != cur.cksize) {
            cur.cksize = size;
            if (tt_mmioSeek(h, (LONG)cur.dwDataOffset - 4, SEEK_SET) < 0 || tt_mmioWrite(h, (const char *)&size, 4) != 4) { memcpy(ck, &cur, sizeof cur); return MMIOERR_CANNOTWRITE; }
        }
        tt_mmioSeek(h, end, SEEK_SET);
        if (size & 1) { char z = 0; if (tt_mmioWrite(h, &z, 1) != 1) { memcpy(ck, &cur, sizeof cur); return MMIOERR_CANNOTWRITE; } }
        cur.dwFlags &= ~MMIO_DIRTY;
        memcpy(ck, &cur, sizeof cur);
        return 0;
    }
    uint64_t next = (uint64_t)cur.dwDataOffset + (((uint64_t)cur.cksize + 1u) & ~1ull);
    if (next > INT32_MAX || tt_mmioSeek(h, (LONG)next, SEEK_SET) < 0) return MMIOERR_CANNOTSEEK;
    return 0;
}
static WINAPI UINT tt_mmioCreateChunk(HANDLE h, MMCKINFO_ *ck, UINT flags)
{
    if (flags & ~(MMIO_CREATERIFF | MMIO_CREATELIST)) return MMSYSERR_INVALFLAG;
    MmioUse u(h);
    if (!u.get() || !ck || !tt_mem_writable(ck, sizeof(MMCKINFO_))) return MMSYSERR_INVALPARAM;
    MMCKINFO_ cur = {};
    memcpy(&cur, ck, sizeof cur);
    LONG start = tt_mmioSeek(h, 0, SEEK_CUR);
    if (start < 0) return MMIOERR_CANNOTSEEK;
    if (flags & MMIO_CREATERIFF) cur.ckid = FOURCC_RIFF;
    if (flags & MMIO_CREATELIST) cur.ckid = FOURCC_LIST;
    DWORD hdr[3] = { cur.ckid, cur.cksize, cur.fccType };
    LONG n = (flags & (MMIO_CREATERIFF | MMIO_CREATELIST)) ? 12 : 8;
    cur.dwDataOffset = (DWORD)start + 8;   /* Win11: set before the write, so a failed chunk's mmioAscend cannot seek */
    if (tt_mmioWrite(h, (const char *)hdr, n) != n) { memcpy(ck, &cur, sizeof cur); return MMIOERR_CANNOTWRITE; }
    cur.dwFlags = MMIO_DIRTY;
    memcpy(ck, &cur, sizeof cur);
    return 0;
}
static WINAPI FOURCC tt_mmioStringToFOURCCA(const char *s, UINT flags)
{
    if (!s) return 0;
    char c[4] = { ' ', ' ', ' ', ' ' };
    for (size_t i = 0; i < 4; i++) {
        char ch = 0;
        if (!tt_peek_copy(&ch, s + i, 1)) return 0;
        if (!ch) break;
        c[i] = (flags & 0x10 /* MMIO_TOUPPER */) ? (char)toupper((unsigned char)ch) : ch;
    }
    return FCC(c[0], c[1], c[2], c[3]);
}
static WINAPI FOURCC tt_mmioStringToFOURCCW(const WCHAR *s, UINT flags)
{
    if (!s) return 0;
    char c[5] = { 0 };
    for (size_t i = 0; i < 4; i++) {
        WCHAR wc = 0;
        if (!tt_peek_copy(&wc, s + i, sizeof(WCHAR))) return 0;
        if (!wc) break;
        c[i] = (char)wc;
    }
    return tt_mmioStringToFOURCCA(c, flags);
}
/* MMIO_INSTALLPROC returns the procedure, MMIO_REMOVEPROC the removed one (the most recent with that FOURCC, or that
 * procedure; not while a file opened with it is open), MMIO_FINDPROC the one mmioOpen would use; NULL on failure.
 * Unicode procedures (mmioInstallIOProcW, MMIO_UNICODEPROC) get WCHAR names in MMIOM_OPEN and MMIOM_RENAME. */
static void *install_proc(FOURCC fcc, IOPROC proc, DWORD flags, bool wide)
{
    void *r = nullptr;
    pthread_mutex_lock(&procs_lock);
    switch (flags & (MMIO_INSTALLPROC | MMIO_REMOVEPROC | MMIO_FINDPROC)) {
    case MMIO_INSTALLPROC: {
        if (!proc) break;
        proc_entry *ne = new (std::nothrow) proc_entry{ fcc, proc, wide || (flags & MMIO_UNICODEPROC), 0, procs };
        if (!ne) break;
        procs = ne;
        r = (void *)proc;
        break;
    }
    case MMIO_REMOVEPROC: {
        proc_entry **pp = &procs;
        while (*pp && ((*pp)->fcc != fcc || (proc && (*pp)->proc != proc))) pp = &(*pp)->next;
        if (!*pp || (*pp)->users || builtin_entry(*pp)) break;   /* the built-in DOS and MEM stay */
        proc_entry *e = *pp;
        *pp = e->next;
        r = (void *)e->proc;
        delete e;
        break;
    }
    case MMIO_FINDPROC:
        for (proc_entry *e = procs; e; e = e->next) if (e->fcc == fcc) { r = (void *)e->proc; break; }
        break;
    default: break;
    }
    pthread_mutex_unlock(&procs_lock);
    return r;
}
static WINAPI void *tt_mmioInstallIOProcA(FOURCC f, void *proc, DWORD flags) { return install_proc(f, (IOPROC)proc, flags, false); }
static WINAPI void *tt_mmioInstallIOProcW(FOURCC f, void *proc, DWORD flags) { return install_proc(f, (IOPROC)proc, flags, true); }
/* Legacy Win16-thunking entry exported by winmm.dll: validates flags/FOURCC and delegates to the ANSI I/O proc table. */
static WINAPI void *tt_mmioInstallIOProc16(FOURCC f, void *proc, DWORD flags)
{
    constexpr DWORD kAllowed = MMIO_INSTALLPROC | MMIO_REMOVEPROC | MMIO_FINDPROC |
                               0x10000000u /* MMIO_GLOBALPROC */ | MMIO_UNICODEPROC;
    if (f == 0 || (flags & ~kAllowed) != 0) return nullptr;
    DWORD op = flags & (MMIO_INSTALLPROC | MMIO_REMOVEPROC | MMIO_FINDPROC);
    if (op == 0) return nullptr;
    if (op == MMIO_INSTALLPROC && !tt_code_callable(proc)) return nullptr;
    return install_proc(f, (IOPROC)proc, flags, false);
}
/* user-defined messages (MMIOM_USER and up) to the file's I/O procedure */
static WINAPI LRESULT tt_mmioSendMessage(HANDLE h, UINT msg, LPARAM a, LPARAM b)
{
    MmioUse u(h);
    mmio *m = u.get();
    if (!m || msg < MMIOM_USER) return 0;
    tt::SysvScopedLock ml(m->mu);
    if (!m->proc) return MMSYSERR_NOTSUPPORTED;   /* the built-in DOS and MEM procedures know no user messages */
    return send_locked(m, msg, a, b);
}
/* mmioRename through a program's I/O procedure (MMIOINFO.pIOProc or .fccIOProc, else the name's "+" extension);
 * -1: none, rename the file */
static LRESULT rename_proc(const WCHAR *wfrom, const WCHAR *wto, const char *afrom, const char *ato,
                           const WCHAR *wfrom_s, const WCHAR *wto_s, const char *afrom_s, const char *ato_s,
                           bool wide_call, const MMIOINFO_ *info, DWORD flags)
{
    IOPROC proc = info ? (IOPROC)info->pIOProc : nullptr;
    proc_entry *ent = nullptr;
    tt::UnwindUndo ent_undo(nullptr, proc_release_plain, true);
    bool wide = wide_call;
    FOURCC fcc = info ? info->fccIOProc : 0;
    if (!proc) {
        if (!fcc) {
            if (wfrom_s) fcc = name_proc(wfrom_s);
            else if (afrom_s) {
                WCHAR *w = tt_acp2w(afrom_s, -1);
                if (!w) return MMIOERR_OUTOFMEMORY;
                fcc = name_proc(w);
                free(w);
            }
        }
        if (!fcc || fcc == FOURCC_DOS || fcc == FOURCC_MEM || !(ent = proc_acquire(fcc, &ent_undo))) return -1;
        proc = ent->proc; wide = ent->wide;
    }
    tt::GuestScratch<MMIOINFO_> mi;
    if (!mi) { proc_release(ent, &ent_undo); return MMIOERR_OUTOFMEMORY; }
    if (info) *mi.get() = *info;
    mi->dwFlags = flags; mi->pIOProc = (void *)proc; mi->fccIOProc = fcc;
    void *c1 = nullptr, *c2 = nullptr;
    LPARAM a, b;
    if (wide == wide_call) { a = wide ? (LPARAM)wfrom : (LPARAM)afrom; b = wide ? (LPARAM)wto : (LPARAM)ato; }
    else if (wide) {
        c1 = afrom_s ? guest_acp2w(afrom_s) : nullptr;
        c2 = ato_s ? guest_acp2w(ato_s) : nullptr;
        if ((afrom_s && !c1) || (ato_s && !c2)) { tt_heap_free(c1); tt_heap_free(c2); proc_release(ent, &ent_undo); return MMIOERR_OUTOFMEMORY; }
        a = (LPARAM)c1; b = (LPARAM)c2;
    } else {
        c1 = wfrom_s ? guest_w2acp(wfrom_s) : nullptr;
        c2 = wto_s ? guest_w2acp(wto_s) : nullptr;
        if ((wfrom_s && !c1) || (wto_s && !c2)) { tt_heap_free(c1); tt_heap_free(c2); proc_release(ent, &ent_undo); return MMIOERR_OUTOFMEMORY; }
        a = (LPARAM)c1; b = (LPARAM)c2;
    }
    tt::UnwindUndo mi_undo(mi.heap ? mi.get() : nullptr, tt_heap_free, false);
    tt::UnwindUndo c1_undo(c1, tt_heap_free, false);
    tt::UnwindUndo c2_undo(c2, tt_heap_free, false);
    LRESULT r = -1;
    if (tt_code_callable((const void *)proc)) { tt::AppCall app; r = proc((char *)mi.get(), MMIOM_RENAME, a, b); }
    c2_undo.end();
    c1_undo.end();
    mi_undo.end();
    tt_heap_free(c1); tt_heap_free(c2);
    proc_release(ent, &ent_undo);
    return r;
}
/* MoveFile knows what is a name for a file, and the way where the host cannot do it in one step (bug, DATA LOSS: "there:x" made the file a stream) */
static UINT rename_file(const WCHAR *from, const WCHAR *to)
{
    auto move = TT_BUILTIN_FN("kernel32", MoveFileW, BOOL, LPCWSTR, LPCWSTR);
    return from && to && move && move(from, to) ? 0 : MMIOERR_FILENOTFOUND;
}
static WINAPI UINT tt_mmioRenameW(const WCHAR *from, const WCHAR *to, const MMIOINFO_ *info, DWORD flags)
{
    MMIOINFO_ info_snap{};
    if (info && !tt_peek_copy(&info_snap, info, sizeof(info_snap))) return MMSYSERR_INVALPARAM;
    std::u16string from_s, to_s;
    bool oom = false;
    if (from && !tt_peek_guest_wstr(from, from_s, false, &oom)) return oom ? MMIOERR_OUTOFMEMORY : MMSYSERR_INVALPARAM;
    if (to && !tt_peek_guest_wstr(to, to_s, false, &oom)) return oom ? MMIOERR_OUTOFMEMORY : MMSYSERR_INVALPARAM;
    const WCHAR *wf = from ? (const WCHAR *)from_s.c_str() : nullptr;
    const WCHAR *wt = to ? (const WCHAR *)to_s.c_str() : nullptr;
    LRESULT r = rename_proc(from, to, nullptr, nullptr, wf, wt, nullptr, nullptr, true, info ? &info_snap : nullptr, flags);
    if (r != -1) return (UINT)r;
    return rename_file(wf, wt);
}
static WINAPI UINT tt_mmioRenameA(const char *from, const char *to, const MMIOINFO_ *info, DWORD flags)
{
    MMIOINFO_ info_snap{};
    if (info && !tt_peek_copy(&info_snap, info, sizeof(info_snap))) return MMSYSERR_INVALPARAM;
    std::string from_s, to_s;
    bool oom = false;
    if (from && !tt_peek_guest_astr(from, from_s, false, &oom)) return oom ? MMIOERR_OUTOFMEMORY : MMSYSERR_INVALPARAM;
    if (to && !tt_peek_guest_astr(to, to_s, false, &oom)) return oom ? MMIOERR_OUTOFMEMORY : MMSYSERR_INVALPARAM;
    const char *af = from ? from_s.c_str() : nullptr;
    const char *at = to ? to_s.c_str() : nullptr;
    LRESULT r = rename_proc(nullptr, nullptr, from, to, nullptr, nullptr, af, at, false, info ? &info_snap : nullptr, flags);
    if (r != -1) return (UINT)r;
    if ((from && from_s.size() > (size_t)INT_MAX) || (to && to_s.size() > (size_t)INT_MAX)) return MMIOERR_OUTOFMEMORY;
    WCHAR *a = from ? tt_acp2w(from_s.c_str(), (int)from_s.size()) : nullptr;
    WCHAR *b = to ? tt_acp2w(to_s.c_str(), (int)to_s.size()) : nullptr;
    if ((from && !a) || (to && !b)) { free(a); free(b); return MMIOERR_OUTOFMEMORY; }
    r = rename_file(a, b);
    free(a); free(b);
    return (UINT)r;
}

/* ------------------------------------------------------------------ PlaySound A / sndPlaySound */

typedef BOOL (WINAPI *playsound_w_t)(LPCWSTR, HMODULE, DWORD);
static playsound_w_t playsound_w(void) { static void *s_psw = nullptr; return (playsound_w_t)tt_cached_builtin(&s_psw, "winmm", "PlaySoundW"); }
/* SND_MEMORY (0x4) passes a pointer; resource ids (SND_RESOURCE) and SND_ALIAS_ID may be integers.
 * SND_RESOURCE (0x40004) contains the SND_MEMORY bit, but its names are strings to convert. */
static WINAPI BOOL tt_PlaySoundA(LPCSTR name, HMODULE mod, DWORD flags)
{
    if (!playsound_w()) return FALSE;
    bool memory = (flags & 0x4) && (flags & 0x40004) != 0x40004;
    if (!name || memory || (uintptr_t)name < 0x10000) return playsound_w()((LPCWSTR)name, mod, flags);
    std::string s;
    if (!tt_peek_guest_astr(name, s, false) || s.size() > (size_t)INT_MAX) return FALSE;
    WCHAR *w = tt_acp2w(s.data(), (int)s.size());
    if (!w) return FALSE;
    BOOL r = playsound_w()(w, mod, flags);
    free(w);
    return r;
}
/* the PlaySound flags sndPlaySound passes on (Wine's winmm): SND_ALIAS_ID, SND_FILENAME and SND_RESOURCE
 * too. Bug: "& 0xFF" dropped SND_ALIAS_ID, so sndPlaySound(SND_ALIAS_SYSTEMASTERISK, SND_ALIAS_ID)
 * read the integer id as a string and crashed */
#define SND_KEEP_ (0x00040004u /* RESOURCE */ | 0x00110000u /* ALIAS_ID */ | 0x00020000u /* FILENAME */ | 0x1u | 0x8u | 0x4u | 0x2u | 0x10u)
static WINAPI BOOL tt_sndPlaySoundW(LPCWSTR name, UINT flags) { return playsound_w() ? playsound_w()(name, nullptr, flags & SND_KEEP_) : FALSE; }
static WINAPI BOOL tt_sndPlaySoundA(LPCSTR name, UINT flags) { return tt_PlaySoundA(name, nullptr, flags & SND_KEEP_); }

TT_EXPORTS("winmm", mmio,
    TT_X(mmioOpenW), TT_X(mmioOpenA), TT_X(mmioClose), TT_X(mmioSeek), TT_X(mmioRead), TT_X(mmioWrite), TT_X(mmioGetInfo),
    TT_X(mmioSetInfo), TT_X(mmioAdvance), TT_X(mmioSetBuffer), TT_X(mmioFlush), TT_X(mmioDescend), TT_X(mmioAscend),
    TT_X(mmioCreateChunk), TT_X(mmioStringToFOURCCA), TT_X(mmioStringToFOURCCW), TT_X(mmioInstallIOProcA),
    TT_X(mmioInstallIOProcW), TT_X(mmioInstallIOProc16), TT_X(mmioSendMessage), TT_X(mmioRenameA), TT_X(mmioRenameW), TT_X(PlaySoundA), { "PlaySound", (void *)tt_PlaySoundA },
    TT_X(sndPlaySoundW), TT_X(sndPlaySoundA))
