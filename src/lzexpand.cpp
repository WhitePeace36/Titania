/*
 * OpenFile and the LZ expansion calls (kernel32; lz32.dll is the same table, loader.cpp).
 *
 * OpenFile is the 16-bit-era open: an OFSTRUCT carries the full path (128 characters at most), the file's DOS
 * date and time (Reserved1/2, compared under OF_VERIFY | OF_REOPEN) and the error (nErrCode). A bare name is
 * searched like SearchPath (the program's directory, the current one, the system directories, PATH);
 * OF_PARSE only fills the structure, OF_EXIST and OF_DELETE return 1, OF_CREATE truncates. OF_PROMPT shows
 * no dialog (there is no "insert disk" to ask for).
 *
 * LZ: files packed by COMPRESS.EXE (SZDD): "SZDD\x88\xf0\x27\x33", 'A', the last character of the original
 * name (packed names end in '_'), the expanded length (32-bit little endian), then LZSS data: a flag byte whose
 * bits (lowest first) say literal byte (1) or a two-byte reference (0) into a 4096-byte window that starts
 * filled with spaces at 0xFF0: position b1 | (b2 & 0xF0) << 4, length (b2 & 0x0F) + 3.
 *  - LZInit takes over a plain handle of a packed file and returns an LZ handle; a handle of a file that is not
 *    packed comes back unchanged, rewound. 16 slots as on Windows, but the values are 0x401 + 4 * slot rather than
 *    0x400 + slot: real handles are multiples of 4, so one can never be taken for an LZ handle (Windows has that
 *    ambiguity). One recursive lock covers each call, so LZClose on another thread cannot free a state in use.
 *  - LZRead expands from the current LZ position (a seek backwards restarts the expansion); at or past the
 *    expanded length a read returns 0 (Win11 26100), packed data ending early is LZERROR_READ. LZSeek moves only
 *    the expanded position (SEEK_END counts from the expanded length; past the end is allowed, a negative
 *    position is LZERROR_BADVALUE).
 *  - LZCopy/CopyLZFile expand (or copy) a whole file and give the target the source's write time; a plain
 *    source handle stays the caller's (only an LZ state LZCopy made for it is freed).
 *  - LZOpenFile opens with OpenFile, then the packed name (the last character of the extension replaced by
 *    '_', "._" appended to a name without one) and calls LZInit for OF_READ. The extension is what follows the
 *    last dot of the file name, as COMPRESS.EXE -r and EXPAND name files ("a.bcd.txt" -> "a.bcd.tx_"; bug: the
 *    first dot, Wine's rule). It turns to the packed name only when the plain one is not found, then for every mode but
 *    OF_CREATE; an x.txt that is in use is an error (run17 sweep215 lzopen; bug: x.tx_ on every error).
 *  - Names are UTF-16 inside: a file is searched, opened and deleted by its real name. Only szPathName is in the ANSI (OEM)
 *    code page, where the best fit of a name can be that of another file (1252: L with stroke becomes L); OF_REOPEN has no
 *    other name to go by.
 *  - GetExpandedName names the expanded file: the '_' at the end of a packed file's extension becomes the
 *    stored last character, in the case of the name's last letter.
 * Handles of other processes' LZ files are not shared (the state lives in the process, as on Windows).
 */
#include "titania.h"
#include "util/close_error.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include <ctype.h>
#include <string.h>
#include <string>

namespace {
constexpr int HFILE_ERROR_ = -1;
constexpr int LZERROR_BADINHANDLE = -1, LZERROR_BADOUTHANDLE = -2, LZERROR_READ = -3, LZERROR_WRITE = -4,
              LZERROR_GLOBALLOC = -5, LZERROR_BADVALUE = -7, LZERROR_UNKNOWNALG = -8;
constexpr UINT OF_READ = 0, OF_WRITE = 1, OF_READWRITE = 2, OF_SHARE_MASK = 0x70, OF_PARSE = 0x100, OF_DELETE = 0x200,
               OF_VERIFY = 0x400, OF_CREATE = 0x1000, OF_EXIST = 0x4000, OF_REOPEN = 0x8000;
constexpr DWORD ERROR_FILE_NOT_FOUND_ = 2, ERROR_FILENAME_EXCED_RANGE_ = 206, ERROR_INVALID_PARAMETER_ = 87;
struct OFSTRUCT_ { BYTE cBytes, fFixedDisk; WORD nErrCode, Reserved1, Reserved2; char szPathName[128]; };
static_assert(sizeof(OFSTRUCT_) == 136, "OFSTRUCT");
typedef struct { DWORD lo, hi; } FT;
#define TT_K32(name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "kernel32", "" name); })
HANDLE H(int f) { return (HANDLE)(LONG_PTR)f; }

HANDLE create(const WCHAR *path, DWORD access, DWORD share, DWORD disp)
{
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    return TT_K32("CreateFileW", cf_t)(path, access, share, nullptr, disp, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
}
DWORD share_of(UINT mode)
{
    switch (mode & OF_SHARE_MASK) {
    case 0x10: return 0;          /* OF_SHARE_EXCLUSIVE */
    case 0x20: return 1;          /* OF_SHARE_DENY_WRITE */
    case 0x30: return 2;          /* OF_SHARE_DENY_READ */
    default: return 3;            /* compatibility, OF_SHARE_DENY_NONE */
    }
}
bool read_all(HANDLE h, void *buf, DWORD n, DWORD *got)
{
    typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
    return TT_K32("ReadFile", rf_t)(h, buf, n, got, nullptr) != 0;
}
LONG seek(HANDLE h, LONG off, DWORD origin)
{
    typedef DWORD (WINAPI *sfp_t)(HANDLE, LONG, LONG *, DWORD);
    return (LONG)TT_K32("SetFilePointer", sfp_t)(h, off, nullptr, origin);
}

/* ---- the expander */
const BYTE magic[8] = { 'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33 };
constexpr int HEADER = 14, SLOTS = 16, LZ_BASE = 0x401, LZ_STEP = 4;
struct lzstate {
    int fd;                       /* the packed file's handle (owned unless borrowed) */
    char lastchar;
    DWORD length;                 /* the expanded length */
    DWORD at, want;               /* expanded position reached / asked for */
    BYTE window[4096]; unsigned wpos;
    unsigned flags;               /* the flag byte's remaining bits, 0x100 marks the end */
    unsigned refpos, reflen;      /* a reference being copied */
    BYTE in[2048]; DWORD inpos, inlen;
    uint64_t gen;
    bool eof;
};
lzstate *slots[SLOTS];
uint64_t lz_next_gen;
pthread_mutex_t slots_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void lz_lock_region(void) { tt_mutex_region(&slots_lock); }
struct LZLock { LZLock() { pthread_mutex_lock(&slots_lock); } ~LZLock() { pthread_mutex_unlock(&slots_lock); } };
int slot_of(int h) { return h >= LZ_BASE && h < LZ_BASE + SLOTS * LZ_STEP && (h - LZ_BASE) % LZ_STEP == 0 ? (h - LZ_BASE) / LZ_STEP : -1; }
lzstate *state(int h)   /* slots_lock held (an LZLock in the calling export) */
{
    int i = slot_of(h);
    return i < 0 ? nullptr : slots[i];
}
void restart(lzstate *s)
{
    memset(s->window, ' ', sizeof s->window);
    s->wpos = 0xFF0; s->flags = 0; s->reflen = 0; s->at = 0; s->inpos = s->inlen = 0; s->eof = false;
    seek(H(s->fd), HEADER, 0);
}
/* the next packed byte; false at the end of the file (or an error) */
bool next_in(lzstate *s, BYTE *b)
{
    if (s->inpos == s->inlen) {
        DWORD got = 0;
        if (s->eof || !read_all(H(s->fd), s->in, sizeof s->in, &got) || !got) { s->eof = true; return false; }
        s->inpos = 0; s->inlen = got;
    }
    *b = s->in[s->inpos++];
    return true;
}
/* one expanded byte; false at the end of the data */
bool expand_one(lzstate *s, BYTE *out)
{
    if (s->at >= s->length) return false;
    BYTE b;
    if (s->reflen) {
        b = s->window[s->refpos]; s->refpos = (s->refpos + 1) & 0xFFF; s->reflen--;
    } else {
        if (!(s->flags & 0x100)) { BYTE f; if (!next_in(s, &f)) return false; s->flags = f | 0xFF00; }
        bool literal = s->flags & 1;
        s->flags >>= 1;
        if (literal) { if (!next_in(s, &b)) return false; }
        else {
            BYTE b1, b2;
            if (!next_in(s, &b1) || !next_in(s, &b2)) return false;
            s->refpos = b1 | ((unsigned)(b2 & 0xF0) << 4);
            s->reflen = (b2 & 0x0F) + 3;
            b = s->window[s->refpos]; s->refpos = (s->refpos + 1) & 0xFFF; s->reflen--;
        }
    }
    s->window[s->wpos] = b; s->wpos = (s->wpos + 1) & 0xFFF;
    s->at++;
    *out = b;
    return true;
}
/* the header: 1 packed, 0 not packed, or an LZERROR */
int read_header(int fd, char *lastchar, DWORD *length)
{
    BYTE h[HEADER]; DWORD got = 0;
    if (seek(H(fd), 0, 0) == -1) return LZERROR_BADINHANDLE;
    if (!read_all(H(fd), h, HEADER, &got)) return LZERROR_BADINHANDLE;
    if (got != HEADER || memcmp(h, magic, 8)) return 0;
    if (h[8] != 'A') return LZERROR_UNKNOWNALG;
    *lastchar = (char)h[9];
    *length = (DWORD)h[10] | (DWORD)h[11] << 8 | (DWORD)h[12] << 16 | (DWORD)h[13] << 24;
    return 1;
}
int lz_read(int fd, char *buf, int n)
{
    lzstate *s = state(fd);
    if (!s) {
        if (fd < 0) return LZERROR_BADINHANDLE;
        if (n < 0) return LZERROR_BADVALUE;
        DWORD prev = tt_get_last_error();
        DWORD got = 0;
        if (read_all(H(fd), buf, (DWORD)n, &got)) return (int)got;
        DWORD err = tt_get_last_error();
        if (fd >= 0x400 && err == 6) tt_set_last_error(prev);
        return err == 6 ? LZERROR_BADINHANDLE : LZERROR_READ;
    }
    if (n < 0) return LZERROR_BADVALUE;
    if (s->at > s->want) restart(s);   /* backwards: from the start */
    BYTE b;
    while (s->at < s->want) if (!expand_one(s, &b)) break;
    if (s->at != s->want) return n && s->at < s->length ? LZERROR_READ : 0;   /* past the end: nothing, no error */
    int done = 0;
    while (done < n && expand_one(s, &b)) { buf[done++] = (char)b; s->want++; }
    return done || !n || s->at >= s->length ? done : LZERROR_READ;
}
/* names are looked at in UTF-16: the second byte of a character can be a '\\' or a '_' (932, 936) */
std::u16string wide_name(const char *fn)
{
    tt::A16 w(fn, -1, tt_file_cp());
    return w ? std::u16string((const char16_t *)w.c_str()) : std::u16string();
}
const WCHAR *W(const std::u16string &s) { return (const WCHAR *)s.c_str(); }
std::u16string full_path(const std::u16string &name)
{
    typedef DWORD (WINAPI *gfp_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    auto gfp = TT_K32("GetFullPathNameW", gfp_t);
    std::u16string b;
    for (int tries = 0; tries < 4; tries++) {
        DWORD cap = (DWORD)b.size();
        DWORD n = gfp(W(name), cap, cap ? (WCHAR *)b.data() : nullptr, nullptr);
        if (!n) return std::u16string();
        if (n < cap) { b.resize(n); return b; }
        b.resize(n);
    }
    return std::u16string();
}
/* p for szPathName, into out; false (out untouched): no path, or one that does not fit */
bool report(const std::u16string &p, char (&out)[128])
{
    tt::A8 a(W(p), -1, tt_file_cp());
    size_t n = a ? strlen(a) : 0;
    if (!n || n >= sizeof out) return false;
    memcpy(out, a.c_str(), n + 1);
    return true;
}
void dos_time(HANDLE h, WORD *date, WORD *time)
{
    typedef BOOL (WINAPI *gft_t)(HANDLE, FT *, FT *, FT *);
    typedef BOOL (WINAPI *ft2dos_t)(const FT *, WORD *, WORD *);
    FT ft = {};
    *date = *time = 0;
    if (TT_K32("GetFileTime", gft_t)(h, nullptr, nullptr, &ft)) TT_K32("FileTimeToDosDateTime", ft2dos_t)(&ft, date, time);
}
}

/* ------------------------------------------------------------------ OpenFile */
/* OpenFile with the name in UTF-16 (OF_REOPEN: the one in ofs) */
static int open_file(std::u16string want, OFSTRUCT_ *ofs, UINT mode, tt::Ref *out_obj = nullptr)
{
    if (out_obj) *out_obj = tt::Ref();
    if (mode & OF_REOPEN) want = wide_name(std::string(ofs->szPathName, strnlen(ofs->szPathName, sizeof ofs->szPathName)).c_str());
    WORD date0 = ofs->Reserved1, time0 = ofs->Reserved2;
    DWORD code = 0;   /* 183 when OF_CREATE emptied a file that was there */
    HANDLE h = INVALID_HANDLE_VALUE;
    tt::Ref h_obj;
    char path[sizeof ofs->szPathName];
    if (want.empty()) { tt_set_last_error(13 /* ERROR_INVALID_DATA */); goto fail; }
    for (char16_t ch : want) {
        if (ch < 0x20u) { tt_set_last_error(13 /* ERROR_INVALID_DATA */); goto fail; }
    }
    if (!report(want, path)) { tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); goto fail; }
    if (mode & (OF_PARSE | OF_CREATE)) {
        std::u16string fp = full_path(want);
        if (!report(fp, path)) { tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); goto fail; }
        if (mode & OF_PARSE) {
            ofs->cBytes = sizeof *ofs; ofs->fFixedDisk = 1; ofs->nErrCode = 0;
            strcpy(ofs->szPathName, path);
            tt_set_last_error(0);
            return 0;
        }
        strcpy(ofs->szPathName, path);
        h = create(W(fp), 0xC0000000, share_of(mode), 2 /* CREATE_ALWAYS */);
        if (h == INVALID_HANDLE_VALUE) goto fail;
        code = tt_get_last_error();
    } else {
        typedef DWORD (WINAPI *sp_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
        auto sp = TT_K32("SearchPathW", sp_t);
        std::u16string found;
        DWORD n = 0;
        bool fit = false;
        for (int tries = 0; tries < 4; tries++) {
            DWORD cap = (DWORD)found.size();
            n = sp(nullptr, W(want), nullptr, cap, cap ? (WCHAR *)found.data() : nullptr, nullptr);
            if (!n) break;
            if (n < cap) { found.resize(n); fit = true; break; }
            found.resize(n);
        }
        if (!n) {
            DWORD err = tt_get_last_error();
            report(full_path(want), ofs->szPathName);
            tt_set_last_error(err);
            goto fail;
        }
        if (!fit || !report(found, ofs->szPathName)) { tt_set_last_error(ERROR_FILENAME_EXCED_RANGE_); goto fail; }
        if (mode & OF_DELETE) {
            typedef BOOL (WINAPI *df_t)(const WCHAR *);
            if (!TT_K32("DeleteFileW", df_t)(W(found))) goto fail;
            ofs->cBytes = sizeof *ofs; ofs->fFixedDisk = 1; ofs->nErrCode = 0;
            tt_set_last_error(0);
            return 1;
        }
        static const DWORD access[] = { 0x80000000 /* GENERIC_READ */, 0x40000000 /* GENERIC_WRITE */, 0xC0000000 };
        /* (OF_EXIST: also a file that is open without sharing) */
        h = create(W(found), mode & OF_EXIST ? 0 : access[(mode & 3) < 3 ? (mode & 3) : 0], share_of(mode), 3 /* OPEN_EXISTING */);
        if (h == INVALID_HANDLE_VALUE) goto fail;
    }
    h_obj = tt::handle(h, 0);
    {
        WORD date, time;
        dos_time(h, &date, &time);
        if ((mode & (OF_VERIFY | OF_REOPEN)) == (OF_VERIFY | OF_REOPEN) && !(mode & OF_CREATE) && (date != date0 || time != time0)) {
            if (h_obj) tt_handle_close_if(h, h_obj.get());
            tt_set_last_error(ERROR_FILE_NOT_FOUND_);          /* changed since the first open */
            goto fail;
        }
        ofs->Reserved1 = date; ofs->Reserved2 = time;
    }
    ofs->cBytes = sizeof *ofs;
    ofs->fFixedDisk = 1;
    ofs->nErrCode = (WORD)code;
    tt_set_last_error(code);
    if (mode & OF_EXIST) { if (h_obj) tt_handle_close_if(h, h_obj.get()); return 1; }
    if (out_obj) *out_obj = std::move(h_obj);
    return (int)(LONG_PTR)h;
fail:
    ofs->nErrCode = (WORD)tt_get_last_error();
    return HFILE_ERROR_;
}
static WINAPI int tt_OpenFile(const char *name, OFSTRUCT_ *ofs, UINT mode)
{
    if (!ofs) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return HFILE_ERROR_; }
    OFSTRUCT_ local_ofs{};
    if (!tt_mem_writable(ofs, sizeof(*ofs)) || !tt_probe_peek_copy(&local_ofs, ofs, sizeof local_ofs)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return HFILE_ERROR_;
    }
    std::u16string want;
    if (name && !(mode & OF_REOPEN)) {
        std::string s;
        bool oom = false;
        if (!tt_peek_guest_astr(name, s, false, &oom)) {
            DWORD err = oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 998u /* ERROR_NOACCESS */;
            tt_set_last_error(err);
            local_ofs.nErrCode = (WORD)err;
            (void)tt_probe_poke_copy(ofs, &local_ofs, sizeof local_ofs);
            return HFILE_ERROR_;
        }
        want = wide_name(s.c_str());
    }
    tt::Ref h_obj;
    int r = open_file(std::move(want), &local_ofs, mode, &h_obj);
    if (!tt_probe_poke_copy(ofs, &local_ofs, sizeof local_ofs)) {
        if (r != HFILE_ERROR_ && !(mode & (OF_PARSE | OF_DELETE | OF_EXIST)) && h_obj)
            tt_handle_close_if(H(r), h_obj.get());
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return HFILE_ERROR_;
    }
    return r;
}

/* ------------------------------------------------------------------ LZ */
static WINAPI int tt_LZStart(void) { return 1; }
static WINAPI void tt_LZDone(void) {}
static WINAPI int tt_LZInit(int fd)
{
    LZLock g;
    if (state(fd)) return LZERROR_BADINHANDLE;              /* already an LZ handle */
    char last = 0; DWORD len = 0;
    int r = read_header(fd, &last, &len);
    if (r <= 0) {
        if (r == 0) { seek(H(fd), 0, 0); return fd; }        /* not packed: the handle itself */
        return r;
    }
    lzstate *s = (lzstate *)calloc(1, sizeof *s);
    if (!s) return LZERROR_GLOBALLOC;
    s->fd = fd; s->lastchar = last; s->length = len;
    s->gen = __atomic_add_fetch(&lz_next_gen, 1, __ATOMIC_RELAXED);
    for (int i = 0; i < SLOTS; i++)
        if (!slots[i]) {
            slots[i] = s;
            memset(s->window, ' ', sizeof s->window);
            s->wpos = 0xFF0;                                 /* the reader is right after the header */
            return LZ_BASE + i * LZ_STEP;
        }
    free(s);
    return LZERROR_GLOBALLOC;
}
/* frees the LZ state; close: the packed file's handle too */
static void lz_free(int h, bool close)   /* slots_lock held */
{
    int i = slot_of(h);
    lzstate *s = slots[i];
    slots[i] = nullptr;
    if (close) TT_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(H(s->fd));
    free(s);
}
static WINAPI void tt_LZClose(int h)
{
    LZLock g;
    if (state(h)) lz_free(h, true);
    else {
        if (h < 0) return;
        DWORD prev = tt_get_last_error();
        if (!TT_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(H(h)) && h >= 0x400 && tt_get_last_error() == 6)
            tt_set_last_error(prev);
    }
}
static WINAPI int tt_LZRead(int h, char *buf, int n)
{
    if (h < 0) return LZERROR_BADINHANDLE;
    if (n < 0) return LZERROR_BADVALUE;
    if (n == 0) { LZLock g; return lz_read(h, nullptr, 0); }
    if (!buf || !tt_mem_writable(buf, (size_t)n)) return LZERROR_BADVALUE;
    static constexpr int CHUNK = 2048;
    char tmp[CHUNK];
    int total = 0;
    while (total < n) {
        int want = n - total;
        if (want > CHUNK) want = CHUNK;
        int r;
        { LZLock g; r = lz_read(h, tmp, want); }
        if (r < 0) return total > 0 ? total : r;
        if (r > 0) {
            if (!tt_poke_copy(buf + total, tmp, (size_t)r)) return LZERROR_BADVALUE;
            total += r;
        }
        if (r < want) break;
    }
    return total;
}
static WINAPI LONG tt_LZSeek(int h, LONG off, int origin)
{
    LZLock g;
    lzstate *s = state(h);
    if (!s) {
        if (origin < 0 || origin > 2) return LZERROR_BADINHANDLE;
        if (h < 0) return LZERROR_BADINHANDLE;
        DWORD prev = tt_get_last_error();
        LONG r = seek(H(h), off, (DWORD)origin);
        if (r == -1 && h >= 0x400 && tt_get_last_error() == 6) tt_set_last_error(prev);
        return r == -1 ? LZERROR_BADINHANDLE : r;
    }
    int64_t base;
    switch (origin) {
    case 0: base = 0; break;
    case 1: base = s->want; break;
    case 2: base = s->length; break;
    default: return LZERROR_BADVALUE;
    }
    int64_t to = base + off;
    if (to < 0 || to > INT32_MAX) return LZERROR_BADVALUE;   /* Win11: past the end is allowed */
    s->want = (DWORD)to;
    return (LONG)to;
}
static WINAPI LONG tt_LZCopy(int src, int dst)
{
    bool made = false;
    bool is_lz = false;
    int time_fd = src;
    uint64_t orig_gen = 0;
    {
        LZLock g;
        if (!state(src)) {
            int r = tt_LZInit(src);
            if (r < 0) return r;
            made = r != src;
            src = r;
        }
        lzstate *ls = state(src);
        is_lz = ls != nullptr;
        time_fd = ls ? ls->fd : src;
        orig_gen = ls ? ls->gen : 0;
    }
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    char buf[2048];
    uint64_t total = 0;
    LONG err = 0;
    for (;;) {
        int n;
        if (is_lz) {
            LZLock g;
            lzstate *ls = state(src);
            if (!ls || ls->gen != orig_gen) { err = LZERROR_BADINHANDLE; break; }
            n = lz_read(src, buf, sizeof buf);
            if (n == LZERROR_READ && (ls->at >= ls->length || ls->eof)) n = 0;   /* the end */
        } else {
            DWORD got = 0;
            n = read_all(H(src), buf, sizeof buf, &got) ? (int)got : LZERROR_READ;
        }
        if (n < 0) { err = LZERROR_READ; break; }
        if (!n) break;
        DWORD put = 0;
        if (!TT_K32("WriteFile", wf_t)(H(dst), buf, (DWORD)n, &put, nullptr)) { err = tt_get_last_error() == 6 ? LZERROR_BADOUTHANDLE : LZERROR_WRITE; break; }
        if (put != (DWORD)n) { err = LZERROR_WRITE; break; }
        total += (uint64_t)n;
    }
    if (!err && tt_handle_close_error(H(dst))) err = LZERROR_WRITE;
    if (!err) {                                             /* the target gets the source's write time */
        typedef BOOL (WINAPI *gft_t)(HANDLE, FT *, FT *, FT *);
        typedef BOOL (WINAPI *sft_t)(HANDLE, const FT *, const FT *, const FT *);
        FT ft;
        if (TT_K32("GetFileTime", gft_t)(H(time_fd), nullptr, nullptr, &ft)) TT_K32("SetFileTime", sft_t)(H(dst), nullptr, nullptr, &ft);
    }
    if (made) {
        LZLock g;
        lzstate *ls = state(src);
        if (ls && ls->gen == orig_gen) lz_free(src, false); /* the caller's plain handle stays open */
    }
    if (err) return err;
    return total > (uint64_t)INT32_MAX ? (LONG)INT32_MAX : (LONG)total;
}
/* where the file part starts */
static size_t name_base(const std::u16string &m) { return m.find_last_of(u"\\/:") + 1; }   /* (npos + 1 is 0) */
/* the packed name: the extension's last character becomes '_' ("x.tx" -> "x.tx_" below 3 characters), "._"
 * goes on a name without one */
static std::u16string packed_name(std::u16string m)
{
    size_t dot = m.rfind(u'.');
    if (dot == std::u16string::npos || dot < name_base(m)) m += u"._";
    else if (m.size() - dot - 1 < 3) m += u'_';
    else m.back() = u'_';
    return m;
}
static int lz_open(const std::u16string &fn, OFSTRUCT_ *ofs, WORD mode)
{
    OFSTRUCT_ local_ofs{};
    if (!tt_mem_writable(ofs, sizeof(*ofs)) || !tt_peek_copy(&local_ofs, ofs, sizeof local_ofs)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return LZERROR_BADINHANDLE;
    }
    BYTE cbytes = local_ofs.cBytes;
    tt::Ref h_obj;
    int fd = open_file(fn, &local_ofs, mode, &h_obj);
    if (fd == HFILE_ERROR_ && local_ofs.nErrCode == ERROR_FILE_NOT_FOUND_ && !(mode & OF_CREATE))
        fd = open_file(packed_name(fn), &local_ofs, mode, &h_obj);
    if (fd == HFILE_ERROR_) {
        local_ofs.cBytes = cbytes;
        (void)tt_poke_copy(ofs, &local_ofs, sizeof local_ofs);
        return LZERROR_BADINHANDLE;
    }
    if (!tt_poke_copy(ofs, &local_ofs, sizeof local_ofs)) {
        if (!(mode & (OF_PARSE | OF_DELETE | OF_EXIST)) && h_obj)
            tt_handle_close_if(H(fd), h_obj.get());
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return LZERROR_BADINHANDLE;
    }
    if (mode & (OF_DELETE | OF_EXIST)) return 0;   /* (OpenFile: 1) */
    if ((mode & ~OF_SHARE_MASK) != OF_READ) return fd;
    int lz = tt_LZInit(fd);
    return lz < 0 ? fd : lz;
}
static WINAPI int tt_LZOpenFileA(const char *fn, OFSTRUCT_ *ofs, WORD mode)
{
    if (!fn || !ofs) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return LZERROR_BADINHANDLE; }
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(fn, s, false, &oom)) {
        tt_set_last_error(oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 998u /* ERROR_NOACCESS */);
        return oom ? LZERROR_GLOBALLOC : LZERROR_BADINHANDLE;
    }
    return lz_open(wide_name(s.c_str()), ofs, mode);
}
static WINAPI int tt_LZOpenFileW(const WCHAR *fn, OFSTRUCT_ *ofs, WORD mode)
{
    if (!fn || !ofs) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return LZERROR_BADINHANDLE; }
    std::u16string w;
    bool oom = false;
    if (!tt_peek_guest_wstr(fn, w, false, &oom)) {
        tt_set_last_error(oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 998u /* ERROR_NOACCESS */);
        return oom ? LZERROR_GLOBALLOC : LZERROR_BADINHANDLE;
    }
    return lz_open(w, ofs, mode);
}
static void apply_expanded_char(std::u16string &name, char last)
{
    bool lower = true;                                  /* Win32 MakeExpandedName: lowercase only if no uppercase letters in path */
    for (char16_t c : name) if (c >= u'A' && c <= u'Z') { lower = false; break; }
    if (isalpha((unsigned char)last)) last = (char)(lower ? tolower((unsigned char)last) : toupper((unsigned char)last));
    size_t dot = name.rfind(u'.');
    if (dot != std::u16string::npos && dot >= name_base(name)) {
        if (dot + 1 == name.size()) name.erase(dot);
        else if (name.back() == u'_') {
            char16_t c = 0;
            if (last) tt_mb_to_utf16(tt_file_cp(), &last, 1, (WCHAR *)&c, 1);
            if (c) name.back() = c;
            else name.erase(dot + 2 == name.size() ? dot : name.size() - 1);   /* "x._" -> "x" */
        }
    }
}
/* name: the packed file's, changed to the unpacked one's */
static int expanded_name(std::u16string &name)
{
    OFSTRUCT_ ofs = {};
    int fd = open_file(name, &ofs, OF_READ);
    if (fd == HFILE_ERROR_) return LZERROR_BADVALUE;
    char last = 0; DWORD len = 0;
    int r = read_header(fd, &last, &len);
    TT_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(H(fd));
    if (r > 0) apply_expanded_char(name, last);
    return 1;
}
static WINAPI int tt_GetExpandedNameA(const char *in, char *out)
{
    if (!in || !out) { tt_set_last_error(13 /* ERROR_INVALID_DATA */); return LZERROR_BADVALUE; }
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(in, s, false, &oom) || !tt_mem_writable(out, 1)) {
        tt_set_last_error(oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 998u /* ERROR_NOACCESS */);
        return oom ? LZERROR_GLOBALLOC : LZERROR_BADVALUE;
    }
    std::u16string name = wide_name(s.c_str());
    int r = expanded_name(name);
    if (r < 0) return r;
    tt::A8 a((const WCHAR *)name.c_str(), -1, tt_file_cp());
    if (!a) return LZERROR_GLOBALLOC;
    if (!tt_probe_poke_copy(out, a.c_str(), strlen(a) + 1)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return LZERROR_BADVALUE;
    }
    return r;
}
static WINAPI int tt_GetExpandedNameW(const WCHAR *in, WCHAR *out)
{
    if (!in || !out) return LZERROR_BADVALUE;
    std::u16string name;
    bool oom = false;
    if (!tt_peek_guest_wstr(in, name, false, &oom) || !tt_mem_writable(out, sizeof(WCHAR))) {
        tt_set_last_error(oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 998u /* ERROR_NOACCESS */);
        return oom ? LZERROR_GLOBALLOC : LZERROR_BADVALUE;
    }
    (void)expanded_name(name);
    if (!tt_probe_poke_copy(out, name.c_str(), (name.size() + 1) * sizeof(WCHAR))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return LZERROR_BADVALUE;
    }
    return 0; /* Win NT/10/11 GetExpandedNameW returns 0 */
}
static WINAPI int tt_LZCreateFileW(const WCHAR *name, DWORD access, DWORD share, DWORD disp, WCHAR *out_name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return LZERROR_BADINHANDLE; }
    std::u16string fname;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, fname, false, &oom)) {
        tt_set_last_error(oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 998u /* ERROR_NOACCESS */);
        return oom ? LZERROR_GLOBALLOC : LZERROR_BADINHANDLE;
    }
    if (out_name && !tt_mem_writable(out_name, sizeof(WCHAR))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return LZERROR_BADVALUE;
    }
    std::u16string opened = fname;
    HANDLE h = create(W(fname), access, share, disp);
    if (h == INVALID_HANDLE_VALUE && tt_get_last_error() == ERROR_FILE_NOT_FOUND_ &&
        (access & 0x80000001u /* GENERIC_READ | FILE_READ_DATA */) && disp == 3u /* OPEN_EXISTING */) {
        std::u16string packed = packed_name(fname);
        HANDLE h2 = create(W(packed), access, share, disp);
        if (h2 != INVALID_HANDLE_VALUE) { h = h2; opened = std::move(packed); }
    }
    if (h == INVALID_HANDLE_VALUE) return LZERROR_BADINHANDLE;
    int fd = (int)(INT_PTR)h;
    int lz = fd;
    bool packed_szdd = false;
    char last = 0;
    if (access & 0x80000001u /* GENERIC_READ | FILE_READ_DATA */) {
        lz = tt_LZInit(fd);
        if (lz < 0) {
            TT_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
            return lz;
        }
        if (lz != fd) {
            LZLock g;
            if (lzstate *s = state(lz)) { packed_szdd = true; last = s->lastchar; }
        }
    }
    if (out_name) {
        std::u16string exp = opened;
        if (packed_szdd) apply_expanded_char(exp, last);
        size_t bytes = (exp.size() + 1u) * sizeof(WCHAR);
        if (!tt_poke_copy(out_name, exp.c_str(), bytes)) {
            tt_LZClose(lz);
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return LZERROR_BADVALUE;
        }
    }
    return lz;
}
static WINAPI void tt_LZCloseFile(int h)
{
    tt_LZClose(h);
}
TT_EXPORTS("kernel32", lzexpand, TT_X(OpenFile), TT_X(LZStart), TT_X(LZDone), TT_X(LZInit), TT_X(LZClose), TT_X(LZCloseFile),
    TT_X(LZCreateFileW), TT_X(LZRead), TT_X(LZSeek), TT_X(LZCopy), { "CopyLZFile", (void *)tt_LZCopy },
    TT_X(LZOpenFileA), TT_X(LZOpenFileW), TT_X(GetExpandedNameA), TT_X(GetExpandedNameW))
TT_EXPORTS("lz32", lz32_dll, TT_X(LZStart), TT_X(LZDone), TT_X(LZInit), TT_X(LZClose), TT_X(LZCloseFile), TT_X(LZCreateFileW),
    TT_X(LZRead), TT_X(LZSeek), TT_X(LZCopy), { "CopyLZFile", (void *)tt_LZCopy }, TT_X(LZOpenFileA), TT_X(LZOpenFileW),
    TT_X(GetExpandedNameA), TT_X(GetExpandedNameW))
