/*
 * Multimedia file I/O (winmm mmio*): files and memory files (FOURCC_MEM), buffered access
 * (MMIO_ALLOCBUF, mmioSetBuffer, mmioGetInfo / mmioAdvance / mmioSetInfo - the WAV loaders of the
 * DirectX SDK samples read this way), RIFF chunk navigation (mmioDescend / mmioAscend /
 * mmioCreateChunk), mmioStringToFOURCC, MMIO_EXIST / MMIO_DELETE / MMIO_PARSE.
 * Custom I/O procedures (mmioInstallIOProc) are not supported: opening with one fails.
 *
 * Also: PlaySoundA, sndPlaySoundA/W (on top of PlaySoundW) and the GetClassLong(Ptr)A/W family.
 */
#include "titania.h"
#include <stdio.h>
#include <sys/stat.h>
#include <wctype.h>
#include <ctype.h>
#include <unistd.h>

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
#define MMSYSERR_INVALPARAM 11
#define MMSYSERR_INVALHANDLE 5
#define MMSYSERR_NOTSUPPORTED 8
#define FCC(a, b, c, d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b) << 8) | ((DWORD)(BYTE)(c) << 16) | ((DWORD)(BYTE)(d) << 24))
#define FOURCC_RIFF FCC('R', 'I', 'F', 'F')
#define FOURCC_LIST FCC('L', 'I', 'S', 'T')
#define FOURCC_MEM FCC('M', 'E', 'M', ' ')
#define FOURCC_DOS FCC('D', 'O', 'S', ' ')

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

namespace {
struct mmio {
    MMIOINFO_ info;          /* the application-visible state (buffer pointers, offsets) */
    FILE *f;                 /* NULL: memory file */
    bool own_buf, mem, can_expand;
};
}

static mmio *get(HANDLE h) { mmio *m = (mmio *)h; return m && m->info.hmmio == h ? m : nullptr; }

/* current logical position */
static LONG cur_pos(mmio *m)
{
    if (m->info.pchBuffer) return m->info.lBufOffset + (LONG)(m->info.pchNext - m->info.pchBuffer);
    return m->info.lDiskOffset;
}
static LONG mem_size(mmio *m) { return m->info.cchBuffer; }
/* write back the dirty part of a file buffer */
static bool flush_buf(mmio *m)
{
    if (m->mem || !m->info.pchBuffer || !(m->info.dwFlags & MMIO_DIRTY)) return true;
    LONG n = (LONG)(m->info.pchEndWrite > m->info.pchNext ? m->info.pchNext - m->info.pchBuffer : m->info.pchNext - m->info.pchBuffer);
    if (m->info.pchEndRead > m->info.pchNext) n = (LONG)(m->info.pchEndRead - m->info.pchBuffer);
    fseek(m->f, m->info.lBufOffset, SEEK_SET);
    bool ok = fwrite(m->info.pchBuffer, 1, (size_t)n, m->f) == (size_t)n;
    m->info.dwFlags &= ~MMIO_DIRTY;
    return ok;
}
/* refill the buffer at the current position (files); returns bytes available */
static LONG fill_buf(mmio *m)
{
    if (m->mem) return (LONG)(m->info.pchEndRead - m->info.pchNext);
    LONG pos = cur_pos(m);
    flush_buf(m);
    fseek(m->f, pos, SEEK_SET);
    size_t got = fread(m->info.pchBuffer, 1, (size_t)m->info.cchBuffer, m->f);
    m->info.lBufOffset = pos;
    m->info.lDiskOffset = pos + (LONG)got;
    m->info.pchNext = m->info.pchBuffer;
    m->info.pchEndRead = m->info.pchBuffer + got;
    m->info.pchEndWrite = m->info.pchBuffer + m->info.cchBuffer;
    return (LONG)got;
}

static HANDLE open_impl(const WCHAR *name, MMIOINFO_ *in, DWORD flags)
{
    if (in) in->wErrorRet = 0;
    auto fail = [&](UINT e) -> HANDLE { if (in) in->wErrorRet = e; return nullptr; };
    bool mem = in && in->fccIOProc == FOURCC_MEM;
    if (in && in->pIOProc) return fail(MMSYSERR_NOTSUPPORTED);
    if (in && in->fccIOProc && !mem && in->fccIOProc != FOURCC_DOS) return fail(MMSYSERR_NOTSUPPORTED);
    char *path = nullptr;
    if (!mem) {
        if (!name) return fail(MMIOERR_FILENOTFOUND);
        tt::U8 u(name);
        path = tt_win_to_unix(u.c_str());
        if (!path) return fail(MMIOERR_FILENOTFOUND);
        if (flags & (MMIO_EXIST | MMIO_DELETE | MMIO_PARSE)) {
            struct stat st;
            bool exists = !stat(path, &st);
            HANDLE r = (HANDLE)(uintptr_t)1;
            if (flags & MMIO_DELETE) r = !unlink(path) ? (HANDLE)(uintptr_t)1 : fail(MMIOERR_FILENOTFOUND);
            else if ((flags & MMIO_EXIST) && !exists) r = fail(MMIOERR_FILENOTFOUND);
            free(path);
            return r;
        }
    }
    mmio *m = (mmio *)calloc(1, sizeof *m);
    if (in) m->info = *in;
    m->info.dwFlags = flags & ~MMIO_DIRTY;
    m->mem = mem;
    if (mem) {
        if (!m->info.pchBuffer && m->info.cchBuffer > 0) { m->info.pchBuffer = (char *)calloc(1, (size_t)m->info.cchBuffer); m->own_buf = true; }
        m->can_expand = m->info.adwInfo[0] != 0;
        m->info.pchNext = m->info.pchBuffer;
        m->info.pchEndRead = m->info.pchBuffer + ((flags & MMIO_CREATE) ? 0 : m->info.cchBuffer);
        m->info.pchEndWrite = m->info.pchBuffer + m->info.cchBuffer;
    } else {
        int rw = flags & MMIO_RWMODE;
        const char *mode = (flags & MMIO_CREATE) ? (rw == MMIO_READWRITE ? "w+b" : "wb") : (rw == MMIO_READ ? "rb" : "r+b");
        m->f = fopen(path, mode);
        free(path);
        if (!m->f) { free(m); return fail((flags & MMIO_CREATE) ? MMIOERR_CANNOTOPEN : MMIOERR_FILENOTFOUND); }
        LONG want = (flags & MMIO_ALLOCBUF) ? (m->info.cchBuffer > 0 ? m->info.cchBuffer : 8192) : 0;
        if (in && in->pchBuffer && in->cchBuffer > 0) { m->info.pchBuffer = in->pchBuffer; m->info.cchBuffer = in->cchBuffer; }
        else if (want) { m->info.pchBuffer = (char *)malloc((size_t)want); m->info.cchBuffer = want; m->own_buf = true; }
        else { m->info.pchBuffer = nullptr; m->info.cchBuffer = 0; }
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
        m->info.pchEndWrite = m->info.pchBuffer ? m->info.pchBuffer + m->info.cchBuffer : nullptr;
        m->info.lBufOffset = m->info.lDiskOffset = 0;
    }
    m->info.hmmio = (HANDLE)m;
    return (HANDLE)m;
}
static WINAPI HANDLE tt_mmioOpenW(WCHAR *name, MMIOINFO_ *in, DWORD flags) { return open_impl(name, in, flags); }
static WINAPI HANDLE tt_mmioOpenA(char *name, MMIOINFO_ *in, DWORD flags)
{
    WCHAR *w = name ? tt_acp2w(name, -1) : nullptr;
    HANDLE h = open_impl(w, in, flags);
    free(w);
    return h;
}
static WINAPI UINT tt_mmioClose(HANDLE h, UINT flags)
{
    (void)flags;
    mmio *m = get(h);
    if (!m) return MMSYSERR_INVALHANDLE;
    UINT r = 0;
    if (m->f) { if (!flush_buf(m)) r = MMIOERR_CANNOTWRITE; if (fclose(m->f)) r = MMIOERR_CANNOTCLOSE; }
    if (m->own_buf) free(m->info.pchBuffer);
    m->info.hmmio = nullptr;
    free(m);
    return r;
}
static WINAPI LONG tt_mmioSeek(HANDLE h, LONG off, int origin)
{
    mmio *m = get(h);
    if (!m) return -1;
    LONG size;
    if (m->mem) size = (LONG)(m->info.pchEndRead - m->info.pchBuffer);
    else { flush_buf(m); fseek(m->f, 0, SEEK_END); size = (LONG)ftell(m->f); if (m->info.pchBuffer) { LONG e = m->info.lBufOffset + (LONG)(m->info.pchEndRead - m->info.pchBuffer); if (e > size) size = e; } }
    LONG base = origin == SEEK_SET ? 0 : origin == SEEK_CUR ? cur_pos(m) : origin == SEEK_END ? size : -1;
    if (base < 0) return -1;
    LONG pos = base + off;
    if (pos < 0) return -1;
    if (m->mem) {
        if (pos > mem_size(m)) return -1;
        m->info.pchNext = m->info.pchBuffer + pos;
        return pos;
    }
    if (m->info.pchBuffer) {
        if (pos >= m->info.lBufOffset && pos <= m->info.lBufOffset + (LONG)(m->info.pchEndRead - m->info.pchBuffer)) {
            m->info.pchNext = m->info.pchBuffer + (pos - m->info.lBufOffset);   /* inside the buffer */
            return pos;
        }
        flush_buf(m);
        m->info.lBufOffset = m->info.lDiskOffset = pos;
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
        return pos;
    }
    if (fseek(m->f, pos, SEEK_SET)) return -1;
    m->info.lDiskOffset = pos;
    return pos;
}
static WINAPI LONG tt_mmioRead(HANDLE h, char *buf, LONG n)
{
    mmio *m = get(h);
    if (!m || n < 0) return -1;
    LONG done = 0;
    if (m->info.pchBuffer) {
        while (done < n) {
            LONG avail = (LONG)(m->info.pchEndRead - m->info.pchNext);
            if (avail <= 0) { if (m->mem || fill_buf(m) <= 0) break; continue; }
            LONG k = avail < n - done ? avail : n - done;
            memcpy(buf + done, m->info.pchNext, (size_t)k);
            m->info.pchNext += k; done += k;
        }
        return done;
    }
    fseek(m->f, m->info.lDiskOffset, SEEK_SET);
    size_t got = fread(buf, 1, (size_t)n, m->f);
    m->info.lDiskOffset += (LONG)got;
    return (LONG)got;
}
static WINAPI LONG tt_mmioWrite(HANDLE h, const char *buf, LONG n)
{
    mmio *m = get(h);
    if (!m || n < 0 || (m->info.dwFlags & MMIO_RWMODE) == MMIO_READ) return -1;
    if (m->mem) {
        LONG pos = cur_pos(m);
        if (pos + n > m->info.cchBuffer) {
            if (!m->can_expand || !m->own_buf) return -1;
            LONG nsz = pos + n + (LONG)m->info.adwInfo[0];
            char *nb = (char *)realloc(m->info.pchBuffer, (size_t)nsz);
            if (!nb) return -1;
            LONG endr = (LONG)(m->info.pchEndRead - m->info.pchBuffer);
            m->info.pchBuffer = nb; m->info.cchBuffer = nsz;
            m->info.pchNext = nb + pos; m->info.pchEndRead = nb + endr; m->info.pchEndWrite = nb + nsz;
        }
        memcpy(m->info.pchNext, buf, (size_t)n);
        m->info.pchNext += n;
        if (m->info.pchNext > m->info.pchEndRead) m->info.pchEndRead = m->info.pchNext;
        return n;
    }
    if (m->info.pchBuffer) {   /* write through: flush the buffer, write, continue after */
        LONG pos = cur_pos(m);
        flush_buf(m);
        fseek(m->f, pos, SEEK_SET);
        size_t w = fwrite(buf, 1, (size_t)n, m->f);
        m->info.lBufOffset = m->info.lDiskOffset = pos + (LONG)w;
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
        return (LONG)w;
    }
    fseek(m->f, m->info.lDiskOffset, SEEK_SET);
    size_t w = fwrite(buf, 1, (size_t)n, m->f);
    m->info.lDiskOffset += (LONG)w;
    return (LONG)w;
}
static WINAPI UINT tt_mmioGetInfo(HANDLE h, MMIOINFO_ *out, UINT flags)
{
    (void)flags;
    mmio *m = get(h);
    if (!m || !out) return MMSYSERR_INVALHANDLE;
    *out = m->info;
    return 0;
}
static WINAPI UINT tt_mmioSetInfo(HANDLE h, const MMIOINFO_ *in, UINT flags)
{
    (void)flags;
    mmio *m = get(h);
    if (!m || !in) return MMSYSERR_INVALHANDLE;
    /* the application moved pchNext (and may have written into the buffer) */
    if (in->pchNext >= m->info.pchBuffer && in->pchNext <= m->info.pchBuffer + m->info.cchBuffer) m->info.pchNext = in->pchNext;
    if (in->pchEndRead > m->info.pchEndRead && in->pchEndRead <= m->info.pchBuffer + m->info.cchBuffer) m->info.pchEndRead = in->pchEndRead;
    if (in->dwFlags & MMIO_DIRTY) m->info.dwFlags |= MMIO_DIRTY;
    return 0;
}
static WINAPI UINT tt_mmioAdvance(HANDLE h, MMIOINFO_ *io, UINT flags)
{
    mmio *m = get(h);
    if (!m) return MMSYSERR_INVALHANDLE;
    if (!m->info.pchBuffer) return MMIOERR_UNBUFFERED;
    if (io) tt_mmioSetInfo(h, io, 0);
    if (flags == MMIO_WRITE) {
        if (m->mem) { if (io) *io = m->info; return m->info.pchNext < m->info.pchEndWrite ? 0 : MMIOERR_CANNOTEXPAND; }
        if (m->info.pchNext > m->info.pchEndRead) m->info.pchEndRead = m->info.pchNext;
        m->info.dwFlags |= MMIO_DIRTY;
        LONG pos = cur_pos(m);
        if (!flush_buf(m)) return MMIOERR_CANNOTWRITE;
        m->info.lBufOffset = m->info.lDiskOffset = pos;
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
    } else if (!m->mem) {
        fill_buf(m);   /* the next block (may be empty at the end of the file: pchNext == pchEndRead) */
    }
    if (io) *io = m->info;
    return 0;
}
static WINAPI UINT tt_mmioSetBuffer(HANDLE h, char *buf, LONG size, UINT flags)
{
    (void)flags;
    mmio *m = get(h);
    if (!m || m->mem) return MMSYSERR_INVALHANDLE;
    LONG pos = cur_pos(m);
    flush_buf(m);
    if (m->own_buf) free(m->info.pchBuffer);
    m->own_buf = false;
    if (size > 0 && !buf) { buf = (char *)malloc((size_t)size); if (!buf) return MMIOERR_OUTOFMEMORY; m->own_buf = true; }
    m->info.pchBuffer = size > 0 ? buf : nullptr;
    m->info.cchBuffer = size > 0 ? size : 0;
    m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
    m->info.pchEndWrite = m->info.pchBuffer ? m->info.pchBuffer + size : nullptr;
    m->info.lBufOffset = m->info.lDiskOffset = pos;
    return 0;
}
static WINAPI UINT tt_mmioFlush(HANDLE h, UINT flags)
{
    mmio *m = get(h);
    if (!m) return MMSYSERR_INVALHANDLE;
    if (!flush_buf(m)) return MMIOERR_CANNOTWRITE;
    if (m->f) fflush(m->f);
    if ((flags & MMIO_EMPTYBUF) && m->info.pchBuffer && !m->mem) {
        LONG pos = cur_pos(m);
        m->info.lBufOffset = m->info.lDiskOffset = pos;
        m->info.pchNext = m->info.pchEndRead = m->info.pchBuffer;
    }
    return 0;
}
static bool rd(HANDLE h, void *p, LONG n) { return tt_mmioRead(h, (char *)p, n) == n; }
static WINAPI UINT tt_mmioDescend(HANDLE h, MMCKINFO_ *ck, const MMCKINFO_ *parent, UINT flags)
{
    if (!get(h) || !ck) return MMSYSERR_INVALPARAM;
    LONG end = parent ? (LONG)(parent->dwDataOffset + parent->cksize) : 0x7FFFFFFF;
    FOURCC want_id = ck->ckid, want_type = ck->fccType;
    const LONG old = tt_mmioSeek(h, 0, SEEK_CUR);
    /* not found: the position is back where the search started (Windows, Wine's mmio.c) */
    auto not_found = [&]() -> UINT { if (old >= 0) tt_mmioSeek(h, old, SEEK_SET); return MMIOERR_CHUNKNOTFOUND; };
    for (;;) {
        LONG start = tt_mmioSeek(h, 0, SEEK_CUR);
        if (start < 0 || start + 8 > end) return not_found();
        DWORD hdr[2];
        if (!rd(h, hdr, 8)) return not_found();
        ck->ckid = hdr[0]; ck->cksize = hdr[1];
        ck->dwDataOffset = (DWORD)start + 8;
        ck->fccType = 0; ck->dwFlags = 0;
        bool container = ck->ckid == FOURCC_RIFF || ck->ckid == FOURCC_LIST;
        if (container && !rd(h, &ck->fccType, 4)) return not_found();
        /* a zero ckid (MMIO_FINDCHUNK) or form type (MMIO_FINDRIFF/FINDLIST) matches any (Windows,
         * Wine's mmio.c test_mmioDescend; bug: only chunks with ID or type 0) */
        bool match;
        if (flags & MMIO_FINDCHUNK) match = !want_id || ck->ckid == want_id;
        else if (flags & MMIO_FINDRIFF) match = ck->ckid == FOURCC_RIFF && (!want_type || ck->fccType == want_type);
        else if (flags & MMIO_FINDLIST) match = ck->ckid == FOURCC_LIST && (!want_type || ck->fccType == want_type);
        else match = true;
        if (match) return 0;   /* positioned at the data (after the form type for RIFF/LIST) */
        if (tt_mmioSeek(h, (LONG)(ck->dwDataOffset + ((ck->cksize + 1) & ~1u)), SEEK_SET) < 0) return not_found();
    }
}
static WINAPI UINT tt_mmioAscend(HANDLE h, MMCKINFO_ *ck, UINT flags)
{
    (void)flags;
    if (!get(h) || !ck) return MMSYSERR_INVALPARAM;
    if (ck->dwFlags & MMIO_DIRTY) {   /* created chunk: write its real size */
        LONG end = tt_mmioSeek(h, 0, SEEK_CUR);
        DWORD size = (DWORD)(end - (LONG)ck->dwDataOffset);
        if (size != ck->cksize) {
            ck->cksize = size;
            tt_mmioSeek(h, (LONG)ck->dwDataOffset - 4, SEEK_SET);
            if (tt_mmioWrite(h, (const char *)&size, 4) != 4) return MMIOERR_CANNOTWRITE;
        }
        tt_mmioSeek(h, end, SEEK_SET);
        if (size & 1) { char z = 0; if (tt_mmioWrite(h, &z, 1) != 1) return MMIOERR_CANNOTWRITE; }
        ck->dwFlags &= ~MMIO_DIRTY;
        return 0;
    }
    if (tt_mmioSeek(h, (LONG)(ck->dwDataOffset + ((ck->cksize + 1) & ~1u)), SEEK_SET) < 0) return MMIOERR_CANNOTSEEK;
    return 0;
}
static WINAPI UINT tt_mmioCreateChunk(HANDLE h, MMCKINFO_ *ck, UINT flags)
{
    if (!get(h) || !ck) return MMSYSERR_INVALPARAM;
    LONG start = tt_mmioSeek(h, 0, SEEK_CUR);
    if (start < 0) return MMIOERR_CANNOTSEEK;
    if (flags & MMIO_CREATERIFF) ck->ckid = FOURCC_RIFF;
    if (flags & MMIO_CREATELIST) ck->ckid = FOURCC_LIST;
    DWORD hdr[3] = { ck->ckid, ck->cksize, ck->fccType };
    LONG n = (flags & (MMIO_CREATERIFF | MMIO_CREATELIST)) ? 12 : 8;
    if (tt_mmioWrite(h, (const char *)hdr, n) != n) return MMIOERR_CANNOTWRITE;
    ck->dwDataOffset = (DWORD)start + 8;
    ck->dwFlags = MMIO_DIRTY;
    return 0;
}
static WINAPI FOURCC tt_mmioStringToFOURCCA(const char *s, UINT flags)
{
    char c[4] = { ' ', ' ', ' ', ' ' };
    for (int i = 0; i < 4 && s && s[i]; i++) c[i] = (flags & 0x10 /* MMIO_TOUPPER */) ? (char)toupper((unsigned char)s[i]) : s[i];
    return FCC(c[0], c[1], c[2], c[3]);
}
static WINAPI FOURCC tt_mmioStringToFOURCCW(const WCHAR *s, UINT flags)
{
    char c[5] = { 0 };
    for (int i = 0; i < 4 && s && s[i]; i++) c[i] = (char)s[i];
    return tt_mmioStringToFOURCCA(c, flags);
}
static WINAPI void *tt_mmioInstallIOProcA(FOURCC f, void *proc, DWORD flags) { (void)f; (void)proc; (void)flags; return nullptr; }
static WINAPI void *tt_mmioInstallIOProcW(FOURCC f, void *proc, DWORD flags) { (void)f; (void)proc; (void)flags; return nullptr; }
static WINAPI LRESULT tt_mmioSendMessage(HANDLE h, UINT msg, LPARAM a, LPARAM b) { (void)h; (void)msg; (void)a; (void)b; return MMSYSERR_NOTSUPPORTED; }
static UINT rename_u8(const char *from, const char *to, const MMIOINFO_ *info, DWORD flags)
{
    (void)info; (void)flags;
    char *a = tt_win_to_unix(from), *b = tt_win_to_unix(to);
    int r = a && b ? rename(a, b) : -1;
    free(a); free(b);
    return r ? MMIOERR_FILENOTFOUND : 0;
}
static WINAPI UINT tt_mmioRenameW(const WCHAR *from, const WCHAR *to, const MMIOINFO_ *info, DWORD flags)
{
    tt::U8 a(from), b(to);
    return rename_u8(a.c_str(), b.c_str(), info, flags);
}
static WINAPI UINT tt_mmioRenameA(const char *from, const char *to, const MMIOINFO_ *info, DWORD flags) { tt::AU a(from), b(to); return rename_u8(a, b, info, flags); }

/* ------------------------------------------------------------------ PlaySound A / sndPlaySound */

typedef BOOL (WINAPI *playsound_w_t)(LPCWSTR, HMODULE, DWORD);
static playsound_w_t playsound_w(void) { static playsound_w_t f; if (!f) f = (playsound_w_t)tt_builtin_lookup("winmm", "PlaySoundW"); return f; }
/* SND_MEMORY (0x4) passes a pointer; resource ids (SND_RESOURCE) and SND_ALIAS_ID may be integers.
 * SND_RESOURCE (0x40004) contains the SND_MEMORY bit, but its names are strings to convert. */
static WINAPI BOOL tt_PlaySoundA(LPCSTR name, HMODULE mod, DWORD flags)
{
    if (!playsound_w()) return FALSE;
    bool memory = (flags & 0x4) && (flags & 0x40004) != 0x40004;
    if (!name || memory || (uintptr_t)name < 0x10000) return playsound_w()((LPCWSTR)name, mod, flags);
    WCHAR *w = tt_acp2w(name, -1);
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

/* ------------------------------------------------------------------ GetClassLong(Ptr) A/W */

ULONG_PTR tt_class_proc_get(HWND h, int size, bool unicode);   /* user32.cpp */
static WINAPI DWORD tt_GetClassLongA(HWND h, int i) { if (i == -24 /* GCL_WNDPROC */) return (DWORD)tt_class_proc_get(h, 4, false); typedef DWORD (WINAPI *f_t)(HWND, int); f_t f = (f_t)tt_builtin_lookup("user32", "GetClassLongW"); return f ? f(h, i) : 0; }

TT_EXPORTS("winmm", mmio,
    TT_X(mmioOpenW), TT_X(mmioOpenA), TT_X(mmioClose), TT_X(mmioSeek), TT_X(mmioRead), TT_X(mmioWrite), TT_X(mmioGetInfo),
    TT_X(mmioSetInfo), TT_X(mmioAdvance), TT_X(mmioSetBuffer), TT_X(mmioFlush), TT_X(mmioDescend), TT_X(mmioAscend),
    TT_X(mmioCreateChunk), TT_X(mmioStringToFOURCCA), TT_X(mmioStringToFOURCCW), TT_X(mmioInstallIOProcA),
    TT_X(mmioInstallIOProcW), TT_X(mmioSendMessage), TT_X(mmioRenameA), TT_X(mmioRenameW), TT_X(PlaySoundA),
    TT_X(sndPlaySoundW), TT_X(sndPlaySoundA))
/* GetClassLongPtrA is user32.cpp's */
TT_EXPORTS("user32", classlong, TT_X(GetClassLongA))
