/*
 * msvcrt / UCRT subset for PE programs (mingw-w64 msvcrt and UCRT builds, plus the parts of
 * the MSVC UCRT that games import through api-ms-win-crt-*).
 *
 * ABI notes:
 *  - LLP64: 'long' is 32 bits, wchar_t is 16 bits. Every function here is ms_abi.
 *  - Variadic ms_abi args are contiguous 8-byte slots, so printf is a small formatter that
 *    walks a uint64_t cursor and delegates single conversions to host snprintf.
 *  - libm is SysV and may clobber xmm6-15, which are callee-saved on Windows: all math
 *    functions go through ms_abi wrappers (the compiler saves/restores those registers).
 */
#include "titania.h"
#include "crt_locale.h"
#include <string>
#include <vector>
#include <math.h>
#include <fenv.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <wctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <strings.h>
#include <malloc.h>
#include <locale.h>
#include <signal.h>
#include <sys/ioctl.h>

/* ------------------------------------------------------------------ FILE emulation */

typedef struct { char *_ptr; int _cnt; char *_base; int _flag; int _file; int _charbuf; int _bufsiz; char *_tmpfname; } msFILE;
TT_ASSERT64(sizeof(msFILE) == 48, "msvcrt FILE is 48 bytes");
/* msvcrt's _FILEX: the FILE is followed by a CRITICAL_SECTION that mingw's _lock_file enters
 * directly for streams outside the 20-entry _iob array. Zeroed = unlocked. */
typedef struct { msFILE ms; uint8_t cs[40]; FILE *host; uint32_t magic; } msFILE_ext;
TT_ASSERT64(offsetof(msFILE_ext, cs) == 0x30, "_FILEX lock offset");

#define IOB_ENTRIES 20
static msFILE iob[IOB_ENTRIES];
static FILE *host_std[3];

static FILE *H(void *p)
{
    msFILE *f = ((msFILE*)p);
    if (f >= iob && f < iob + IOB_ENTRIES) return (f - iob) < 3 ? host_std[f - iob] : NULL;
    msFILE_ext *e = ((msFILE_ext*)p);
    return (e && e->magic == 0x46494C45) ? e->host : NULL;
}

__attribute__((constructor)) static void crt_init(void)
{
    host_std[0] = stdin; host_std[1] = stdout; host_std[2] = stderr;
    for (int i = 0; i < 3; i++) iob[i]._file = i;
}

void tt_crt_flush_all(void) { fflush(NULL); }

static CDECL msFILE *tt___iob_func(void) { return iob; }
static CDECL msFILE *tt___acrt_iob_func(unsigned i) { return i < IOB_ENTRIES ? &iob[i] : NULL; }

/* ------------------------------------------------------------------ printf engine */

typedef struct { char *buf; size_t len, cap; } sbuf;
static void sb_put(sbuf *s, const char *p, size_t n)
{
    if (s->len + n + 1 > s->cap) { s->cap = (s->len + n + 1) * 2 + 64; s->buf = ((char*)realloc(s->buf, s->cap)); }
    memcpy(s->buf + s->len, p, n); s->len += n; s->buf[s->len] = 0;
}

static size_t w16len_n(const WCHAR *w, int max) { size_t n = 0; while ((max < 0 || (int)n < max) && w[n]) n++; return n; }

/* wide: called from a wide function (%s means WCHAR*, %c means WCHAR) */
/* Variable arguments as the caller laid them out: on x64 every argument has an 8-byte slot; on
 * x86 ints and pointers take 4 bytes, 64-bit integers and doubles 8 (no alignment padding). */
static inline uint64_t next_arg(const uint8_t **ap, int bytes)
{
    uint64_t v;
#ifdef __x86_64__
    (void)bytes; memcpy(&v, *ap, 8); *ap += 8;
#else
    if (bytes == 8) { memcpy(&v, *ap, 8); *ap += 8; } else { uint32_t w; memcpy(&w, *ap, 4); v = w; *ap += 4; }
#endif
    return v;
}
#define ARG(bytes) next_arg(&ap, bytes)

/* the _locale_t of the UCRT entry point being formatted (NULL: the current locale) */
static __thread void *printf_locale;
struct use_loc { explicit use_loc(void *l) { printf_locale = l; } ~use_loc() { printf_locale = nullptr; } };
static void vformat(sbuf *out, const char *fmt, uint64_t *args, bool wide)
{
    const uint8_t *ap = (const uint8_t *)args;
    if (!out->buf) { out->cap = 128; out->buf = ((char*)malloc(out->cap)); out->buf[0] = 0; }
    size_t written_base = out->len;
    for (const char *p = fmt; *p; ) {
        if (*p != '%') { const char *q = strchr(p, '%'); size_t n = q ? (size_t)(q - p) : strlen(p); sb_put(out, p, n); p += n; continue; }
        const char *start = p++;
        if (*p == '%') { sb_put(out, "%", 1); p++; continue; }
        char flags[8]; int nf = 0;
        while (strchr("-+ #0", *p) && nf < 6) flags[nf++] = *p++;
        flags[nf] = 0;
        int width = -1, prec = -1;
        if (*p == '*') { width = (int)(int32_t)ARG(4); p++; if (width < 0) { if (nf < 6) { flags[nf++] = '-'; flags[nf] = 0; } width = -width; } }
        else if (isdigit((unsigned char)*p)) { width = 0; while (isdigit((unsigned char)*p)) width = width * 10 + (*p++ - '0'); }
        if (*p == '.') {
            p++; prec = 0;
            if (*p == '*') { prec = (int)(int32_t)ARG(4); p++; }
            else while (isdigit((unsigned char)*p)) prec = prec * 10 + (*p++ - '0');
        }
        int size = 4;           /* bytes of integer argument */
        int lng = 0;            /* 1 = l/w (wide for c/s), 2 = h (narrow for c/s) */
        for (;;) {
            if (*p == 'h') { p++; if (*p == 'h') { p++; size = 1; } else size = 2; lng = 2; }
            else if (*p == 'l') { p++; if (*p == 'l') { p++; size = 8; } else { size = 4; lng = 1; } }
            else if (*p == 'w') { p++; lng = 1; }
            else if (*p == 'L') { p++; }
            else if (*p == 'I') { p++; if (p[0] == '6' && p[1] == '4') { p += 2; size = 8; } else if (p[0] == '3' && p[1] == '2') { p += 2; size = 4; } else size = (int)sizeof(void *); }
            else if (*p == 'j') { p++; size = 8; }
            else if (*p == 'z' || *p == 't') { p++; size = (int)sizeof(void *); }
            else break;
        }
        char conv = *p ? *p++ : 0;
        char spec[64], tmp[512];
        int sl = snprintf(spec, sizeof spec, "%%%s", flags);
        if (width >= 0) sl += snprintf(spec + sl, sizeof spec - sl, "%d", width);
        if (prec >= 0) sl += snprintf(spec + sl, sizeof spec - sl, ".%d", prec);
        switch (conv) {
        case 'd': case 'i': {
            int64_t v = (int64_t)ARG(size == 8 ? 8 : 4);
            if (size == 1) v = (int8_t)v; else if (size == 2) v = (int16_t)v; else if (size == 4) v = (int32_t)v;
            snprintf(spec + sl, sizeof spec - sl, "lld");
            int n = snprintf(tmp, sizeof tmp, spec, (long long)v); sb_put(out, tmp, n > (int)sizeof tmp - 1 ? sizeof tmp - 1 : (size_t)n);
            break;
        }
        case 'u': case 'x': case 'X': case 'o': {
            uint64_t v = ARG(size == 8 ? 8 : 4);
            if (size == 1) v = (uint8_t)v; else if (size == 2) v = (uint16_t)v; else if (size == 4) v = (uint32_t)v;
            snprintf(spec + sl, sizeof spec - sl, "ll%c", conv);
            int n = snprintf(tmp, sizeof tmp, spec, (unsigned long long)v); sb_put(out, tmp, n > (int)sizeof tmp - 1 ? sizeof tmp - 1 : (size_t)n);
            break;
        }
        case 'p': {
            uint64_t v = ARG((int)sizeof(void *));
            int n = snprintf(tmp, sizeof tmp, "%0*llX", (int)(2 * sizeof(void *)), (unsigned long long)v);
            if (width > n) { char pad[256]; int k = width - n < 255 ? width - n : 255; memset(pad, ' ', k); if (strchr(flags, '-')) { sb_put(out, tmp, n); sb_put(out, pad, k); } else { sb_put(out, pad, k); sb_put(out, tmp, n); } }
            else sb_put(out, tmp, n);
            break;
        }
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
            union { uint64_t u; double d; } v = { ARG(8) };
            /* %a without a precision prints all 13 hex digits of a double ("0x1.0000000000000p+0"),
             * where glibc prints the shortest exact form */
            if ((conv == 'a' || conv == 'A') && prec < 0 && isfinite(v.d)) sl += snprintf(spec + sl, sizeof spec - sl, ".13");
            snprintf(spec + sl, sizeof spec - sl, "%c", conv);
            int n = snprintf(NULL, 0, spec, v.d);
            char *b = n < (int)sizeof tmp ? tmp : (char *)malloc(n + 1);
            snprintf(b, n + 1, spec, v.d);
            const char *dp = crt_decimal_point(printf_locale);
            char *dot = (dp[0] != '.' || dp[1]) ? strchr(b, '.') : nullptr;
            if (dot) { sb_put(out, b, dot - b); sb_put(out, dp, strlen(dp)); sb_put(out, dot + 1, n - (dot + 1 - b)); }   /* LC_NUMERIC */
            else sb_put(out, b, n);
            if (b != tmp) free(b);
            break;
        }
        case 'c': case 'C': {
            bool w = (conv == 'C') ? !(lng == 2) : (lng == 1 || (wide && lng != 2));
            uint32_t c = (uint32_t)ARG(4);
            char cs[8]; int cl;
            if (w) { WCHAR wc = (WCHAR)c; cl = tt_utf16_to_utf8(&wc, 1, cs, 7); } else { cs[0] = (char)c; cl = 1; }
            cs[cl < 0 ? 0 : cl] = 0;
            snprintf(spec + sl, sizeof spec - sl, "s");
            /* precision does not apply to %c */
            int n = snprintf(tmp, sizeof tmp, "%*s", width > 0 ? (strchr(flags, '-') ? -width : width) : 0, cs);
            if (!cs[0] && cl == 1) { sb_put(out, "\0", 1); out->len--; /* embedded NUL: keep length semantics simple */ }
            sb_put(out, tmp, n);
            break;
        }
        case 's': case 'S': case 'Z': {
            bool w = (conv == 'S') ? !(lng == 2) : (lng == 1 || (wide && lng != 2));
            void *ptr = (void *)(uintptr_t)ARG((int)sizeof(void *));
            const char *s; char *alloc = NULL;
            if (conv == 'Z' && ptr) {   /* ANSI_STRING / UNICODE_STRING */
                USHORT len = *(USHORT *)ptr; void *b = *(void **)((uint8_t *)ptr + sizeof(void *));
                if (w) s = alloc = tt_w2u(((const WCHAR*)b), len / 2); else { alloc = (char *)malloc(len + 1); memcpy(alloc, b, len); alloc[len] = 0; s = alloc; }
            } else if (!ptr) s = "(null)";
            else if (w) s = alloc = tt_w2u(((const WCHAR*)ptr), (int)w16len_n(((const WCHAR*)ptr), prec));
            else s = ((char*)ptr);
            snprintf(spec + sl, sizeof spec - sl, "s");
            int n = snprintf(NULL, 0, spec, s);
            char *b = n < (int)sizeof tmp ? tmp : (char *)malloc(n + 1);
            snprintf(b, n + 1, spec, s); sb_put(out, b, n);
            if (b != tmp) free(b);
            free(alloc);
            break;
        }
        case 'n': {
            void *ptr = (void *)(uintptr_t)ARG((int)sizeof(void *));
            int cnt = (int)(out->len - written_base);
            if (size == 8) *(int64_t *)ptr = cnt; else if (size == 2) *(int16_t *)ptr = (int16_t)cnt; else *(int32_t *)ptr = cnt;
            break;
        }
        default:
            sb_put(out, start, p - start);
            break;
        }
    }
}

/* format a narrow format string with ms va_list cursor */
static char *format_a(const char *fmt, uint64_t *args, size_t *len)
{
    sbuf s = { 0 };
    vformat(&s, fmt, args, false);
    *len = s.len;
    return s.buf;
}
/* wide format -> UTF-16 result */
static WCHAR *format_w(const WCHAR *fmt, uint64_t *args, size_t *wlen)
{
    char *f8 = tt_w2u(fmt, -1);
    sbuf s = { 0 };
    vformat(&s, f8, args, true);
    free(f8);
    WCHAR *w = tt_u2w(s.buf, (int)s.len);
    *wlen = tt_wcslen(w);
    free(s.buf);
    return w;
}

static int out_file(void *f, const char *s, size_t n) { FILE *h = H(f); if (!h) return -1; return (int)fwrite(s, 1, n, h); }
static int copy_bounded(char *buf, size_t count, const char *s, size_t n, bool c99)
{
    if (!buf || !count) return c99 ? (int)n : (n ? -1 : 0);
    if (n < count) { memcpy(buf, s, n + 1); return (int)n; }
    memcpy(buf, s, count - 1 + (c99 ? 0 : 1) > count ? count : count);
    if (c99) { memcpy(buf, s, count - 1); buf[count - 1] = 0; return (int)n; }
    memcpy(buf, s, count);   /* _snprintf: no terminator when truncated */
    return -1;
}
static int copy_bounded_w(WCHAR *buf, size_t count, const WCHAR *s, size_t n, bool c99)
{
    if (!buf || !count) return c99 ? (int)n : (n ? -1 : 0);
    if (n < count) { memcpy(buf, s, (n + 1) * 2); return (int)n; }
    if (c99) { memcpy(buf, s, (count - 1) * 2); buf[count - 1] = 0; return (int)n; }
    memcpy(buf, s, count * 2);
    return -1;
}

#define VA_BEGIN(last) tt_va_list ap_; tt_va_start(ap_, last); uint64_t *args = (uint64_t *)ap_
#define VA_END() tt_va_end(ap_)

static CDECL int tt_vfprintf(void *f, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); int r = out_file(f, s, n); free(s); return r < 0 ? -1 : (int)n; }
static CDECL int tt_fprintf(void *f, const char *fmt, ...) { VA_BEGIN(fmt); int r = tt_vfprintf(f, fmt, args); VA_END(); return r; }
static CDECL int tt_vprintf(const char *fmt, uint64_t *args) { return tt_vfprintf(&iob[1], fmt, args); }
static CDECL int tt_printf(const char *fmt, ...) { VA_BEGIN(fmt); int r = tt_vfprintf(&iob[1], fmt, args); VA_END(); return r; }
static CDECL int tt_vsprintf(char *buf, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); memcpy(buf, s, n + 1); free(s); return (int)n; }
static CDECL int tt_sprintf(char *buf, const char *fmt, ...) { VA_BEGIN(fmt); int r = tt_vsprintf(buf, fmt, args); VA_END(); return r; }
static CDECL int tt_vsnprintf(char *buf, size_t c, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); int r = copy_bounded(buf, c, s, n, true); free(s); return r; }
static CDECL int tt_snprintf(char *buf, size_t c, const char *fmt, ...) { VA_BEGIN(fmt); int r = tt_vsnprintf(buf, c, fmt, args); VA_END(); return r; }
static CDECL int tt__vsnprintf(char *buf, size_t c, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); int r = copy_bounded(buf, c, s, n, false); free(s); return r; }
static CDECL int tt__snprintf(char *buf, size_t c, const char *fmt, ...) { VA_BEGIN(fmt); int r = tt__vsnprintf(buf, c, fmt, args); VA_END(); return r; }
static CDECL int tt_sprintf_s(char *buf, size_t c, const char *fmt, ...) { VA_BEGIN(fmt); int r = tt_vsnprintf(buf, c, fmt, args); VA_END(); return r; }
static CDECL int tt_vsprintf_s(char *buf, size_t c, const char *fmt, uint64_t *args) { return tt_vsnprintf(buf, c, fmt, args); }
static CDECL int tt__vscprintf(const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); free(s); return (int)n; }
static CDECL int tt__scprintf(const char *fmt, ...) { VA_BEGIN(fmt); int r = tt__vscprintf(fmt, args); VA_END(); return r; }

static CDECL int tt_vfwprintf(void *f, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); char *s = tt_w2u(w, (int)n); int r = out_file(f, s, strlen(s)); free(s); free(w); return r < 0 ? -1 : (int)n; }
static CDECL int tt_fwprintf(void *f, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = tt_vfwprintf(f, fmt, args); VA_END(); return r; }
static CDECL int tt_wprintf(const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = tt_vfwprintf(&iob[1], fmt, args); VA_END(); return r; }
static CDECL int tt__vsnwprintf(WCHAR *buf, size_t c, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); int r = copy_bounded_w(buf, c, w, n, false); free(w); return r; }
static CDECL int tt__snwprintf(WCHAR *buf, size_t c, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = tt__vsnwprintf(buf, c, fmt, args); VA_END(); return r; }
static CDECL int tt_vswprintf_s(WCHAR *buf, size_t c, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); int r = copy_bounded_w(buf, c, w, n, true); free(w); return r; }
static CDECL int tt_swprintf_s(WCHAR *buf, size_t c, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = tt_vswprintf_s(buf, c, fmt, args); VA_END(); return r; }
static CDECL int tt__vswprintf(WCHAR *buf, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); memcpy(buf, w, (n + 1) * 2); free(w); return (int)n; }
static CDECL int tt_swprintf(WCHAR *buf, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = tt__vswprintf(buf, fmt, args); VA_END(); return r; }
static CDECL int tt__vscwprintf(const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); free(w); return (int)n; }

/* UCRT common entry points: options bit 1 (_CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION)
 * and bit 2 (STANDARD_SNPRINTF_BEHAVIOR) select the truncation semantics. */
static CDECL int tt___stdio_common_vfprintf(uint64_t opt, void *f, const char *fmt, void *loc, uint64_t *args) { (void)opt; use_loc ul_(loc); return tt_vfprintf(f, fmt, args); }
static CDECL int tt___stdio_common_vsprintf(uint64_t opt, char *buf, size_t c, const char *fmt, void *loc, uint64_t *args)
{
    use_loc ul_(loc); size_t n; char *s = format_a(fmt, args, &n);
    int r = copy_bounded(buf, c, s, n, (opt & 2) != 0);
    if (!(opt & 2) && r < 0 && buf && c && !(opt & 1)) buf[c - 1] = 0;
    free(s); return r;
}
static CDECL int tt___stdio_common_vsprintf_s(uint64_t opt, char *buf, size_t c, const char *fmt, void *loc, uint64_t *args) { (void)opt; use_loc ul_(loc); return tt_vsnprintf(buf, c, fmt, args); }
static CDECL int tt__vsnprintf_s(char *buf, size_t size, size_t count, const char *fmt, uint64_t *args);
static CDECL int tt___stdio_common_vsnprintf_s(uint64_t opt, char *buf, size_t c, size_t cnt, const char *fmt, void *loc, uint64_t *args) { (void)opt; use_loc ul_(loc); return tt__vsnprintf_s(buf, c, cnt, fmt, args); }
static CDECL int tt___stdio_common_vfwprintf(uint64_t opt, void *f, const WCHAR *fmt, void *loc, uint64_t *args) { (void)opt; use_loc ul_(loc); return tt_vfwprintf(f, fmt, args); }
static CDECL int tt___stdio_common_vswprintf(uint64_t opt, WCHAR *buf, size_t c, const WCHAR *fmt, void *loc, uint64_t *args)
{ use_loc ul_(loc); size_t n; WCHAR *w = format_w(fmt, args, &n); int r = copy_bounded_w(buf, c, w, n, (opt & 2) != 0); free(w); return r; }
static CDECL int tt___stdio_common_vswprintf_s(uint64_t opt, WCHAR *buf, size_t c, const WCHAR *fmt, void *loc, uint64_t *args) { (void)opt; use_loc ul_(loc); return tt_vswprintf_s(buf, c, fmt, args); }

/* the scanf family lives in msvcrt_scanf.cpp */

/* ------------------------------------------------------------------ stdio */

static CDECL int tt_fputc(int c, void *f) { FILE *h = H(f); return h ? fputc(c, h) : -1; }
static CDECL int tt_putc(int c, void *f) { return tt_fputc(c, f); }
static CDECL int tt_putchar(int c) { return fputc(c, stdout); }
static CDECL int tt_fputs(const char *s, void *f) { FILE *h = H(f); return h ? fputs(s, h) : -1; }
static CDECL int tt_puts(const char *s) { return puts(s); }
static CDECL size_t tt_fwrite(const void *p, size_t sz, size_t n, void *f) { FILE *h = H(f); return h ? fwrite(p, sz, n, h) : 0; }
static CDECL size_t tt_fread(void *p, size_t sz, size_t n, void *f) { FILE *h = H(f); return h ? fread(p, sz, n, h) : 0; }
static CDECL int tt_fgetc(void *f) { FILE *h = H(f); return h ? fgetc(h) : -1; }
static CDECL int tt_getc(void *f) { return tt_fgetc(f); }
static CDECL int tt_getchar(void) { return getchar(); }
static CDECL int tt_ungetc(int c, void *f) { FILE *h = H(f); return h ? ungetc(c, h) : -1; }
static CDECL char *tt_fgets(char *b, int n, void *f) { FILE *h = H(f); return h ? fgets(b, n, h) : NULL; }
static CDECL int tt_fflush(void *f) { if (!f) return fflush(NULL); FILE *h = H(f); return h ? fflush(h) : -1; }
static CDECL int tt_feof(void *f) { FILE *h = H(f); return h ? feof(h) : 1; }
static CDECL int tt_ferror(void *f) { FILE *h = H(f); return h ? ferror(h) : 1; }
static CDECL void tt_clearerr(void *f) { FILE *h = H(f); if (h) clearerr(h); }
static CDECL int tt_fseek(void *f, LONG off, int wh) { FILE *h = H(f); return h ? fseek(h, off, wh) : -1; }
static CDECL int tt__fseeki64(void *f, int64_t off, int wh) { FILE *h = H(f); return h ? fseeko(h, off, wh) : -1; }
static CDECL LONG tt_ftell(void *f) { FILE *h = H(f); return h ? (LONG)ftell(h) : -1; }
static CDECL int64_t tt__ftelli64(void *f) { FILE *h = H(f); return h ? ftello(h) : -1; }
static CDECL void tt_rewind(void *f) { FILE *h = H(f); if (h) rewind(h); }
static CDECL int tt_fgetpos(void *f, int64_t *pos) { FILE *h = H(f); if (!h) return -1; *pos = ftello(h); return 0; }
static CDECL int tt_fsetpos(void *f, const int64_t *pos) { FILE *h = H(f); return h ? fseeko(h, *pos, SEEK_SET) : -1; }
static CDECL int tt_setvbuf(void *f, char *b, int mode, size_t sz) { FILE *h = H(f); if (!h) return -1; return setvbuf(h, b, mode == 0 ? _IOFBF : mode == 0x40 ? _IOLBF : _IONBF, sz); }
static CDECL void tt_setbuf(void *f, char *b) { FILE *h = H(f); if (h) setbuf(h, b); }
static CDECL int tt__fileno(void *f) { FILE *h = H(f); return h ? fileno(h) : -1; }
static CDECL void tt__lock_file(void *f) { FILE *h = H(f); if (h) flockfile(h); }
static CDECL void tt__unlock_file(void *f) { FILE *h = H(f); if (h) funlockfile(h); }

static void *wrap_host(FILE *h)
{
    if (!h) return NULL;
    msFILE_ext *e = ((msFILE_ext*)calloc(1, sizeof *e));
    e->host = h; e->magic = 0x46494C45; e->ms._file = fileno(h);
    return e;
}
static CDECL void *tt_fopen(const char *path, const char *mode)
{
    char *up = tt_win_to_unix(path);
    char m[8]; size_t k = 0;
    const char *ccs = strstr(mode, ",ccs=");
    for (const char *c = mode; *c && k < 6 && (!ccs || c < ccs); c++)
        if (strchr("rwa+b", *c) || (*c == 'x' && mode[0] == 'w')) m[k++] = *c;   /* drop t, c, n, S, R, D, ccs=; x: exclusive ("wx") */
    m[k] = 0;
    FILE *h = fopen(up, m);
    if (!h) TT_TRACE("fopen(%s -> %s, %s) failed: %s\n", path, up, mode, strerror(errno));
    free(up);
    return wrap_host(h);
}
static CDECL void *tt__wfopen(const WCHAR *path, const WCHAR *mode) { char *p = tt_w2u(path, -1), *m = tt_w2u(mode, -1); void *f = tt_fopen(p, m); free(p); free(m); return f; }
static CDECL int tt_fopen_s(void **out, const char *p, const char *m) { *out = tt_fopen(p, m); return *out ? 0 : errno; }
static CDECL int tt__wfopen_s(void **out, const WCHAR *p, const WCHAR *m) { *out = tt__wfopen(p, m); return *out ? 0 : errno; }
static CDECL void *tt__fdopen(int fd, const char *mode) { char m[8]; size_t k = 0; for (const char *c = mode; *c && k < 6; c++) if (strchr("rwa+b", *c)) m[k++] = *c; m[k] = 0; return wrap_host(fdopen(fd, m)); }
static CDECL void *tt_freopen(const char *p, const char *m, void *f) { FILE *h = H(f); char *up = tt_win_to_unix(p); FILE *n = freopen(up, m, h); free(up); return n ? f : NULL; }
static CDECL int tt_fclose(void *f)
{
    FILE *h = H(f);
    if (!h) return -1;
    if ((msFILE *)f >= iob && (msFILE *)f < iob + IOB_ENTRIES) return fflush(h);
    int r = fclose(h);
    ((msFILE_ext *)f)->magic = 0;
    free(f);
    return r;
}
static CDECL void *tt_tmpfile(void) { return wrap_host(tmpfile()); }
/* remove/_unlink delete files only (DeleteFile's rules): a directory or a read-only file is EACCES
 * (bug: Linux's remove() deleted read-only files and empty directories) */
static CDECL int tt_remove(const char *p)
{
    if (!p) { errno = EINVAL; return -1; }
    char *u = tt_win_to_unix(p);
    struct stat st;
    int r;
    if (u && !lstat(u, &st) && (S_ISDIR(st.st_mode) || (!S_ISLNK(st.st_mode) && !(st.st_mode & S_IWUSR)))) { errno = EACCES; r = -1; }
    else r = unlink(u);
    free(u);
    return r;
}
static CDECL int tt__wremove(const WCHAR *p) { char *a = tt_w2u(p, -1); int r = tt_remove(a); free(a); return r; }
static CDECL int tt__unlink(const char *p) { return tt_remove(p); }
static CDECL int tt_rename(const char *a, const char *b) { char *x = tt_win_to_unix(a), *y = tt_win_to_unix(b); int r = rename(x, y); free(x); free(y); return r; }
static CDECL int tt__wrename(const WCHAR *a, const WCHAR *b) { char *x = tt_w2u(a, -1), *y = tt_w2u(b, -1); int r = tt_rename(x, y); free(x); free(y); return r; }

/* low-level io: CRT fds are host fds */
static CDECL int tt__open(const char *p, int flags, ...)
{
    VA_BEGIN(flags); int mode = (int)args[0]; VA_END();
    int f = 0;
    switch (flags & 3) { case 0: f = O_RDONLY; break; case 1: f = O_WRONLY; break; default: f = O_RDWR; }
    if (flags & 0x8) f |= O_APPEND; if (flags & 0x100) f |= O_CREAT; if (flags & 0x200) f |= O_TRUNC; if (flags & 0x400) f |= O_EXCL;
    char *u = tt_win_to_unix(p); int fd = open(u, f | O_CLOEXEC, (flags & 0x100) ? (mode ? 0644 : 0644) : 0); free(u);
    return fd;
}
static CDECL int tt__wopen(const WCHAR *p, int flags, int mode) { char *a = tt_w2u(p, -1); int r = tt__open(a, flags, mode); free(a); return r; }
/* The OS handle behind each CRT descriptor, as the CRT keeps it: _get_osfhandle returns the same handle
 * every time, _open_osfhandle hands the handle over to the descriptor, _close closes both. */
#define CRT_MAX_FDS 8192
static HANDLE crt_fd_handles[CRT_MAX_FDS];
static BOOL tt_CloseHandle(HANDLE h) { typedef BOOL (WINAPI *ch_t)(HANDLE); static ch_t f; if (!f) f = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle"); return f(h); }
static void fd_set_handle(int fd, HANDLE h)
{
    if (fd < 0 || fd >= CRT_MAX_FDS) return;
    HANDLE old = __atomic_exchange_n(&crt_fd_handles[fd], h, __ATOMIC_ACQ_REL);
    if (old && old != h) tt_CloseHandle(old);
}
static CDECL int tt__close(int fd)
{
    if (fd <= 2) return 0;
    fd_set_handle(fd, NULL);
    return close(fd);
}
static CDECL int tt__read(int fd, void *b, unsigned n) { return (int)read(fd, b, n); }
static CDECL int tt__write(int fd, const void *b, unsigned n) { return (int)write(fd, b, n); }
static CDECL LONG tt__lseek(int fd, LONG off, int wh) { return (LONG)lseek(fd, off, wh); }
static CDECL int64_t tt__lseeki64(int fd, int64_t off, int wh) { return lseek(fd, off, wh); }
static CDECL int tt__isatty(int fd) { return isatty(fd); }
static CDECL int tt__setmode(int fd, int m) { (void)fd; (void)m; return 0x8000; /* _O_TEXT was set */ }
static CDECL int tt__dup(int fd) { return dup(fd); }
static CDECL int tt__dup2(int a, int b) { return dup2(a, b) < 0 ? -1 : 0; }
static CDECL int tt__access(const char *p, int m) { char *u = tt_win_to_unix(p); int r = access(u, m & 6); free(u); return r; }
static CDECL int tt__waccess(const WCHAR *p, int m) { char *a = tt_w2u(p, -1); int r = tt__access(a, m); free(a); return r; }
static CDECL int tt__mkdir(const char *p) { char *u = tt_win_to_unix(p); int r = mkdir(u, 0755); free(u); return r; }
static CDECL int tt__wmkdir(const WCHAR *p) { char *a = tt_w2u(p, -1); int r = tt__mkdir(a); free(a); return r; }
static CDECL int tt__rmdir(const char *p) { char *u = tt_win_to_unix(p); int r = rmdir(u); free(u); return r; }
static CDECL int tt__chdir(const char *p) { char *u = tt_win_to_unix(p); int r = chdir(u); free(u); return r; }
static CDECL char *tt__getcwd(char *b, int n) { char c[4096]; if (!getcwd(c, sizeof c)) return NULL; char *w = tt_unix_to_win(c); if (!b) return w; snprintf(b, n, "%s", w); free(w); return b; }
static CDECL intptr_t tt__get_osfhandle(int fd)
{
    if (fd >= 0 && fd <= 2) return (intptr_t)tt_std_handle(fd);
    if (fd < 0 || fd >= CRT_MAX_FDS || fcntl(fd, F_GETFD) < 0) { errno = EBADF; return -1; }
    HANDLE h = __atomic_load_n(&crt_fd_handles[fd], __ATOMIC_ACQUIRE);
    if (h) return (intptr_t)h;
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    o->u.file.fd = dup(fd);
    h = tt_handle_alloc(o);
    HANDLE expected = NULL;
    if (!__atomic_compare_exchange_n(&crt_fd_handles[fd], &expected, h, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { tt_CloseHandle(h); h = expected; }
    return (intptr_t)h;
}
static CDECL int tt__open_osfhandle(intptr_t h, int flags)
{
    (void)flags;
    tt_object *o = tt_handle_get((HANDLE)h, TT_OBJ_FILE);
    if (!o) { errno = EBADF; return -1; }
    int fd = fcntl(o->u.file.fd, F_DUPFD_CLOEXEC, 3);
    tt_object_release(o);
    if (fd >= 0) fd_set_handle(fd, (HANDLE)h);   /* the descriptor owns the handle now */
    return fd;
}
/* _pipe: an anonymous pipe as two descriptors; inheritable handles unless _O_NOINHERIT (0x80) */
static BOOL tt_CreatePipe(HANDLE *r, HANDLE *w, void *sa, DWORD sz) { typedef BOOL (WINAPI *cp_t)(HANDLE *, HANDLE *, void *, DWORD); return ((cp_t)tt_builtin_lookup("kernel32", "CreatePipe"))(r, w, sa, sz); }
static CDECL int tt__pipe(int *fds, unsigned size, int mode)
{
    if (!fds) { errno = EINVAL; return -1; }
    struct { DWORD n; void *sd; BOOL inherit; } sa = { (DWORD)(sizeof(DWORD) + 2 * sizeof(void *)), NULL, !(mode & 0x80) };
    sa.n = sizeof sa;
    HANDLE r = NULL, w = NULL;
    if (!tt_CreatePipe(&r, &w, &sa, size)) { errno = EMFILE; return -1; }
    fds[0] = tt__open_osfhandle((intptr_t)r, mode);
    fds[1] = tt__open_osfhandle((intptr_t)w, mode);
    if (fds[0] < 0 || fds[1] < 0) { errno = EMFILE; return -1; }
    return 0;
}
/* _chmod: only _S_IWRITE matters on Windows (the read-only attribute) */
static CDECL int tt__chmod(const char *path, int mode)
{
    char *u = tt_win_to_unix(path);
    struct stat st;
    if (!u || stat(u, &st)) { free(u); errno = ENOENT; return -1; }
    mode_t m = st.st_mode & 07777;
    m = (mode & 0x80 /* _S_IWRITE */) ? (m | S_IWUSR) : (m & ~(mode_t)(S_IWUSR | S_IWGRP | S_IWOTH));
    int r = chmod(u, m);
    free(u);
    return r;
}
static CDECL int tt__wchmod(const WCHAR *path, int mode) { char *a = tt_w2u(path, -1); int r = tt__chmod(a, mode); free(a); return r; }
static CDECL int tt__umask(int m) { return (int)umask((mode_t)m); }
/* abort() behaviour flags (_WRITE_ABORT_MSG 1, _CALL_REPORTFAULT 2): kept, abort always just ends the process */
static unsigned crt_abort_flags = 3;
static CDECL unsigned tt__set_abort_behavior(unsigned flags, unsigned mask) { unsigned o = crt_abort_flags; crt_abort_flags = (o & ~mask) | (flags & mask); return o; }

/* The descriptor table a CRT child inherits (STARTUPINFO.lpReserved2): int count, count flag bytes
 * (FOPEN 0x01, FPIPE 0x08, FDEV 0x40), count handles. Descriptors whose handle is inheritable go in;
 * the child recreates them at the same numbers (tt_crt_inherit_fds). GIMP's plug-ins rely on it. */
static std::vector<BYTE> crt_fd_table(void)
{
    typedef BOOL (WINAPI *ghi_t)(HANDLE, DWORD *);
    ghi_t ghi = (ghi_t)tt_builtin_lookup("kernel32", "GetHandleInformation");
    int count = 0;
    for (int fd = 0; fd < CRT_MAX_FDS; fd++) if (crt_fd_handles[fd]) count = fd + 1;
    if (count < 3) count = 3;
    std::vector<BYTE> t(sizeof(int) + (size_t)count + (size_t)count * sizeof(HANDLE), 0);
    memcpy(t.data(), &count, sizeof(int));
    BYTE *flags = t.data() + sizeof(int);
    HANDLE *hs = (HANDLE *)(flags + count);
    for (int fd = 0; fd < count; fd++) {
        HANDLE h = fd <= 2 ? tt_std_handle(fd) : crt_fd_handles[fd];
        DWORD info = 0;
        if (!h || (fd > 2 && (!ghi || !ghi(h, &info) || !(info & 1 /* HANDLE_FLAG_INHERIT */)))) { hs[fd] = (HANDLE)(intptr_t)-1; continue; }
        struct stat st;
        flags[fd] = 0x01 | (fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode) ? 0x08 : 0);
        memcpy(&hs[fd], &h, sizeof h);
    }
    return t;
}
extern "C" void tt_crt_inherit_fds(const BYTE *blob, size_t size)
{
    if (!blob || size < sizeof(int)) return;
    int count; memcpy(&count, blob, sizeof count);
    if (count <= 0 || (size_t)count * (1 + sizeof(HANDLE)) + sizeof(int) > size) return;
    const BYTE *flags = blob + sizeof(int);
    const BYTE *hs = flags + count;
    for (int fd = 3; fd < count && fd < CRT_MAX_FDS; fd++) {
        HANDLE h; memcpy(&h, hs + (size_t)fd * sizeof(HANDLE), sizeof h);
        if (!(flags[fd] & 0x01) || h == (HANDLE)(intptr_t)-1 || !h) continue;
        tt_object *o = tt_handle_get(h, TT_OBJ_FILE);
        if (!o) continue;
        int src = o->u.file.fd;
        if (src >= 0 && fcntl(fd, F_GETFD) < 0) {   /* the number must be free (runtime descriptors stay) */
            if (dup3(src, fd, O_CLOEXEC) == fd) fd_set_handle(fd, h);
        } else if (src >= 0) TT_TRACE("crt: inherited descriptor %d is in use\n", fd);
        tt_object_release(o);
    }
}
/* _spawn* / _cwait: CreateProcessW. Like the CRT, the arguments are joined with spaces as given (callers
 * quote them); _P_WAIT returns the exit code, _P_NOWAIT(O) the process handle, _P_OVERLAY exits with
 * the child's code, _P_DETACH returns 0. The p variants search PATH (CreateProcess's search). */
typedef BOOL (WINAPI *crt_cp_t)(LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *);
typedef DWORD (WINAPI *crt_wait_t)(HANDLE, DWORD);
typedef BOOL (WINAPI *crt_gec_t)(HANDLE, DWORD *);
static intptr_t spawn_w(int mode, const WCHAR *path, const WCHAR *const *argv, const WCHAR *const *envp, bool search)
{
    if (!path || !argv) { errno = EINVAL; return -1; }
    std::u16string cmd;
    for (int i = 0; argv[i]; i++) { if (i) cmd += u' '; cmd += (const char16_t *)argv[i]; }
    std::u16string env;
    if (envp) { for (int i = 0; envp[i]; i++) { env += (const char16_t *)envp[i]; env += u'\0'; } env += u'\0'; if (env.size() == 1) env += u'\0'; }
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    std::vector<BYTE> fdtab = crt_fd_table();
    if (!fdtab.empty()) { si.r2 = (WORD)fdtab.size(); si.r3 = fdtab.data(); }
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    std::vector<char16_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    DWORD flags = 0x400 /* CREATE_UNICODE_ENVIRONMENT */ | (mode == 4 /* _P_DETACH */ ? 0x8 /* DETACHED_PROCESS */ : 0);
    crt_cp_t cp = (crt_cp_t)tt_builtin_lookup("kernel32", "CreateProcessW");
    bool has_sep = false;
    for (const WCHAR *c = path; *c; c++) if (*c == '\\' || *c == '/' || *c == ':') has_sep = true;
    if (!cp((search && !has_sep) ? NULL : path, (LPWSTR)buf.data(), NULL, NULL, TRUE, flags, envp ? (void *)env.data() : NULL, NULL, &si, &pi)) {
        errno = ENOENT; return -1;
    }
    tt_CloseHandle(pi.t);
    if (mode == 0 /* _P_WAIT */ || mode == 2 /* _P_OVERLAY */) {
        ((crt_wait_t)tt_builtin_lookup("kernel32", "WaitForSingleObject"))(pi.p, 0xFFFFFFFF);
        DWORD code = 0;
        ((crt_gec_t)tt_builtin_lookup("kernel32", "GetExitCodeProcess"))(pi.p, &code);
        tt_CloseHandle(pi.p);
        if (mode == 2) tt_exit_process((int)code);
        return (intptr_t)code;
    }
    if (mode == 4) { tt_CloseHandle(pi.p); return 0; }
    return (intptr_t)pi.p;
}
static WCHAR **argv_w(const char *const *a)
{
    if (!a) return NULL;
    int n = 0; while (a[n]) n++;
    WCHAR **w = (WCHAR **)calloc((size_t)n + 1, sizeof *w);
    for (int i = 0; i < n; i++) w[i] = tt_u2w(a[i], -1);
    return w;
}
static void argv_w_free(WCHAR **w) { if (!w) return; for (int i = 0; w[i]; i++) free(w[i]); free(w); }
static intptr_t spawn_a(int mode, const char *path, const char *const *argv, const char *const *envp, bool search)
{
    WCHAR *p = path ? tt_u2w(path, -1) : NULL;
    WCHAR **a = argv_w(argv), **e = argv_w(envp);
    intptr_t r = spawn_w(mode, p, a, e, search);
    free(p); argv_w_free(a); argv_w_free(e);
    return r;
}
static CDECL intptr_t tt__wspawnv(int m, const WCHAR *p, const WCHAR *const *a) { return spawn_w(m, p, a, NULL, false); }
static CDECL intptr_t tt__wspawnve(int m, const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(m, p, a, e, false); }
static CDECL intptr_t tt__wspawnvp(int m, const WCHAR *p, const WCHAR *const *a) { return spawn_w(m, p, a, NULL, true); }
static CDECL intptr_t tt__wspawnvpe(int m, const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(m, p, a, e, true); }
static CDECL intptr_t tt__spawnv(int m, const char *p, const char *const *a) { return spawn_a(m, p, a, NULL, false); }
static CDECL intptr_t tt__spawnve(int m, const char *p, const char *const *a, const char *const *e) { return spawn_a(m, p, a, e, false); }
static CDECL intptr_t tt__spawnvp(int m, const char *p, const char *const *a) { return spawn_a(m, p, a, NULL, true); }
static CDECL intptr_t tt__spawnvpe(int m, const char *p, const char *const *a, const char *const *e) { return spawn_a(m, p, a, e, true); }
/* the l variants: argument lists ending with NULL (and the environment after it for le/lpe) */
static CDECL intptr_t tt__spawnl(int m, const char *p, const char *a0, ...)
{
    const char *args[256]; int n = 0; args[n++] = a0;
    tt_va_list ap; tt_va_start(ap, a0);
    while (n < 255 && (args[n] = __builtin_va_arg(ap, const char *))) n++;
    tt_va_end(ap); args[n] = NULL;
    return spawn_a(m, p, args, NULL, false);
}
static CDECL intptr_t tt__spawnlp(int m, const char *p, const char *a0, ...)
{
    const char *args[256]; int n = 0; args[n++] = a0;
    tt_va_list ap; tt_va_start(ap, a0);
    while (n < 255 && (args[n] = __builtin_va_arg(ap, const char *))) n++;
    tt_va_end(ap); args[n] = NULL;
    return spawn_a(m, p, args, NULL, true);
}
static CDECL intptr_t tt__cwait(int *status, intptr_t h, int action)
{
    (void)action;
    if (((crt_wait_t)tt_builtin_lookup("kernel32", "WaitForSingleObject"))((HANDLE)h, 0xFFFFFFFF) != 0) { errno = ECHILD; return -1; }
    DWORD code = 0;
    ((crt_gec_t)tt_builtin_lookup("kernel32", "GetExitCodeProcess"))((HANDLE)h, &code);
    if (status) *status = (int)code;
    tt_CloseHandle((HANDLE)h);
    return h;
}
static CDECL int tt__commit(int fd) { return fsync(fd) && errno != EINVAL ? -1 : 0; }

/* MS struct _stat64. MSVC aligns 64-bit members to 8 bytes on i386 too (GCC would use 4). */
typedef int64_t ms_i64 __attribute__((aligned(8)));
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; ms_i64 st_size, st_atime_, st_mtime_, st_ctime_; } ms_stat64;
static_assert(sizeof(ms_stat64) == 56, "struct _stat64");
/* Windows' st_mode: readable always, writable unless read-only, executable for directories and
 * .exe/.com/.bat/.cmd files, the owner bits copied to group and other (bug: the host's permission
 * bits came through, so a 0644 file was not writable for group/other and directories not 0777) */
static uint16_t win_mode(uint16_t type, bool readonly, bool exec)
{
    uint16_t m = type | 0444;
    if (!readonly) m |= 0222;
    if (exec) m |= 0111;
    return m;
}
static bool exec_ext(const WCHAR *p, size_t n)
{
    if (n < 5 || p[n - 4] != '.') return false;
    char e[4]; for (int i = 0; i < 3; i++) { WCHAR c = p[n - 3 + i]; e[i] = (char)(c < 0x80 ? tolower(c) : 0); } e[3] = 0;
    return !strcmp(e, "exe") || !strcmp(e, "com") || !strcmp(e, "bat") || !strcmp(e, "cmd");
}
static int64_t ft_to_time(const DWORD *ft) { uint64_t v = ((uint64_t)ft[1] << 32) | ft[0]; return v ? (int64_t)(v / 10000000ULL) - 11644473600LL : -1; }
static CDECL unsigned tt__getdrive(void);
/* _stat on a path, as Windows: GetFileAttributesEx's view of the file (read-only flag, Windows path
 * rules: trailing spaces do not count), "X:" alone is not a file, and msvcrt.dll (not the UCRT) refuses
 * a trailing slash except on a root ("C:\"). st_dev and st_rdev are the drive number (C: = 2). */
extern "C" int tt_crt_stat_path(const WCHAR *path, ms_stat64 *m, bool ucrt)
{
    if (!path || !m) { errno = EINVAL; return -1; }
    size_t n = 0; while (path[n]) n++;
    while (n && path[n - 1] == ' ') n--;
    if (n == 2 && path[1] == ':') { errno = ENOENT; return -1; }
    if (!ucrt && n >= 2 && path[n - 2] != ':' && (path[n - 1] == '\\' || path[n - 1] == '/')) { errno = ENOENT; return -1; }
    WCHAR *p = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    memcpy(p, path, n * sizeof(WCHAR)); p[n] = 0;
    struct { DWORD attrs; DWORD ftc[2], fta[2], ftw[2]; DWORD size_hi, size_lo; } fa;
    typedef BOOL (WINAPI *gfaex_t)(const WCHAR *, int, void *);
    static gfaex_t gfaex = (gfaex_t)tt_builtin_lookup("kernel32", "GetFileAttributesExW");
    BOOL ok = gfaex(p, 0 /* GetFileExInfoStandard */, &fa);
    if (!ok) { free(p); errno = ENOENT; return -1; }
    memset(m, 0, sizeof *m);
    WCHAR d = p[0] >= 'a' && p[0] <= 'z' ? (WCHAR)(p[0] - 32) : p[0];
    m->st_dev = m->st_rdev = (n >= 2 && p[1] == ':' && d >= 'A' && d <= 'Z') ? (uint32_t)(d - 'A') : tt__getdrive() - 1;
    bool dir = fa.attrs & 0x10;
    m->st_mode = win_mode(dir ? 0x4000 : 0x8000, fa.attrs & 0x01, dir || exec_ext(p, n));
    m->st_nlink = 1;
    m->st_size = dir ? 0 : (int64_t)(((uint64_t)fa.size_hi << 32) | fa.size_lo);
    m->st_mtime_ = ft_to_time(fa.ftw);
    m->st_atime_ = fa.fta[0] | fa.fta[1] ? ft_to_time(fa.fta) : m->st_mtime_;
    m->st_ctime_ = fa.ftc[0] | fa.ftc[1] ? ft_to_time(fa.ftc) : m->st_mtime_;
    free(p);
    return 0;
}
/* _fstat on a descriptor: pipes are _S_IFIFO and character devices _S_IFCHR with the descriptor as
 * st_dev/st_rdev and no permission bits; files have st_dev 0 */
extern "C" int tt_crt_stat_fd(int fd, ms_stat64 *m)
{
    if (!m) { errno = EINVAL; return -1; }
    struct stat s;
    if (fd < 0 || fstat(fd, &s)) { errno = EBADF; return -1; }
    memset(m, 0, sizeof *m);
    m->st_nlink = 1;
    if (S_ISFIFO(s.st_mode) || S_ISSOCK(s.st_mode) || S_ISCHR(s.st_mode)) {
        m->st_mode = S_ISCHR(s.st_mode) ? 0x2000 : 0x1000;
        m->st_dev = m->st_rdev = (uint32_t)fd;
        if (!S_ISCHR(s.st_mode)) { int avail = 0; if (!ioctl(fd, FIONREAD, &avail)) m->st_size = avail; }
        return 0;
    }
    bool dir = S_ISDIR(s.st_mode);
    m->st_mode = win_mode(dir ? 0x4000 : 0x8000, !(s.st_mode & 0222), dir);
    m->st_size = dir ? 0 : s.st_size;
    m->st_atime_ = s.st_atime; m->st_mtime_ = s.st_mtime; m->st_ctime_ = s.st_ctime;
    return 0;
}
static CDECL int tt__wstat64(const WCHAR *p, ms_stat64 *m) { return tt_crt_stat_path(p, m, false); }
static CDECL int tt__stat64(const char *p, ms_stat64 *m) { if (!p) { errno = EINVAL; return -1; } WCHAR *w = tt_u2w(p, -1); int r = tt_crt_stat_path(w, m, false); free(w); return r; }
static CDECL int tt__fstat64(int fd, ms_stat64 *m) { return tt_crt_stat_fd(fd, m); }
/* _fstat32i64: 32-bit times, 64-bit size */
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; ms_i64 st_size; int32_t st_atime_, st_mtime_, st_ctime_; } ms_stati64;
static_assert(sizeof(ms_stati64) == 48, "struct _stat32i64");
static CDECL int tt__fstat32i64(int fd, ms_stati64 *m)
{
    ms_stat64 t; int r = tt__fstat64(fd, &t);
    if (r) return r;
    memset(m, 0, sizeof *m);
    m->st_dev = t.st_dev; m->st_ino = t.st_ino; m->st_mode = t.st_mode; m->st_nlink = t.st_nlink; m->st_uid = t.st_uid; m->st_gid = t.st_gid;
    m->st_rdev = t.st_rdev; m->st_size = t.st_size;
    m->st_atime_ = (int32_t)t.st_atime_; m->st_mtime_ = (int32_t)t.st_mtime_; m->st_ctime_ = (int32_t)t.st_ctime_;
    return 0;
}

/* ------------------------------------------------------------------ errno / locks / startup */

/* errno is the host's thread-local errno: Titania's CRT functions report through it, and the program's
 * own "errno = 0; strtod(...); if (errno)" sees exactly what the call set (copying the host value
 * into a separate variable on every _errno() call handed programs stale errors from unrelated calls). */
static CDECL int *tt__errno(void) { return &errno; }
static CDECL int tt__get_errno(int *e) { *e = errno; return 0; }
static CDECL int tt__set_errno(int e) { errno = e; return 0; }
static __thread unsigned long crt_doserrno;
static CDECL unsigned long *tt___doserrno(void) { return &crt_doserrno; }

static pthread_mutex_t crt_locks[64];
__attribute__((constructor)) static void locks_init(void)
{
    pthread_mutexattr_t a; pthread_mutexattr_init(&a); pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    for (int i = 0; i < 64; i++) pthread_mutex_init(&crt_locks[i], &a);
}
static CDECL void tt__lock(int n) { pthread_mutex_lock(&crt_locks[n & 63]); }
static CDECL void tt__unlock(int n) { pthread_mutex_unlock(&crt_locks[n & 63]); }

static int crt_fmode, crt_commode;
static char **crt_environ, **crt_initenv;
static WCHAR **crt_wenviron, **crt_winitenv;
static int crt_argc; static char **crt_argv; static WCHAR **crt_wargv;
static char *crt_acmdln; static WCHAR *crt_wcmdln;
static unsigned crt_app_type;

static void build_env(void)
{
    if (crt_environ) return;
    extern char **tt_env; extern int tt_env_n;
    crt_environ = ((char**)calloc(tt_env_n + 1, sizeof(char *)));
    crt_wenviron = ((WCHAR**)calloc(tt_env_n + 1, sizeof(WCHAR *)));
    for (int i = 0; i < tt_env_n; i++) { crt_environ[i] = strdup(tt_env[i]); crt_wenviron[i] = tt_u2w(tt_env[i], -1); }
    crt_initenv = crt_environ; crt_winitenv = crt_wenviron;
}
static void build_args(void)
{
    if (crt_argv) return;
    crt_argc = tt_argc;
    crt_argv = ((char**)calloc(tt_argc + 1, sizeof(char *)));
    crt_wargv = ((WCHAR**)calloc(tt_argc + 1, sizeof(WCHAR *)));
    for (int i = 0; i < tt_argc; i++) { crt_argv[i] = tt_argv[i]; crt_wargv[i] = tt_u2w(tt_argv[i], -1); }
    crt_acmdln = tt_cmdline_a; crt_wcmdln = tt_cmdline_w;
}

static CDECL int tt___getmainargs(int *argc, char ***argv, char ***env, int glob, void *si)
{ (void)glob; (void)si; build_args(); build_env(); *argc = crt_argc; *argv = crt_argv; *env = crt_environ; return 0; }
static CDECL int tt___wgetmainargs(int *argc, WCHAR ***argv, WCHAR ***env, int glob, void *si)
{ (void)glob; (void)si; build_args(); build_env(); *argc = crt_argc; *argv = crt_wargv; *env = crt_wenviron; return 0; }
static CDECL void tt___set_app_type(int t) { crt_app_type = (unsigned)t; }
static CDECL void tt__set_app_type(int t) { crt_app_type = (unsigned)t; }
static CDECL void tt___setusermatherr(void *f) { (void)f; }
static CDECL void tt__setusermatherr(void *f) { (void)f; }
typedef void (CDECL *vfn)(void);
typedef int (CDECL *ifn)(void);
static CDECL void tt__initterm(vfn *b, vfn *e) { for (; b < e; b++) if (*b) (*b)(); }
static CDECL int tt__initterm_e(ifn *b, ifn *e) { for (; b < e; b++) if (*b) { int r = (*b)(); if (r) return r; } return 0; }
static CDECL void tt__amsg_exit(int n) { tt_log("CRT runtime error R60%02d\n", n); tt_exit_process(255); }
static CDECL char ***tt___p__environ(void) { build_env(); return &crt_environ; }
static CDECL WCHAR ***tt___p__wenviron(void) { build_env(); return &crt_wenviron; }
static CDECL int *tt___p__fmode(void) { return &crt_fmode; }
static CDECL int *tt___p__commode(void) { return &crt_commode; }
static CDECL int *tt___p___argc(void) { build_args(); return &crt_argc; }
static CDECL char ***tt___p___argv(void) { build_args(); return &crt_argv; }
static CDECL WCHAR ***tt___p___wargv(void) { build_args(); return &crt_wargv; }
static CDECL char **tt___p__acmdln(void) { build_args(); return &crt_acmdln; }
static CDECL WCHAR **tt___p__wcmdln(void) { build_args(); return &crt_wcmdln; }
static CDECL int tt__configure_narrow_argv(int m) { (void)m; build_args(); return 0; }
static CDECL int tt__configure_wide_argv(int m) { (void)m; build_args(); return 0; }
static CDECL int tt__initialize_narrow_environment(void) { build_env(); return 0; }
static CDECL int tt__initialize_wide_environment(void) { build_env(); return 0; }
static CDECL char **tt__get_initial_narrow_environment(void) { build_env(); return crt_environ; }
static CDECL WCHAR **tt__get_initial_wide_environment(void) { build_env(); return crt_wenviron; }
static CDECL int tt__set_fmode(int m) { crt_fmode = m; return 0; }
static CDECL int tt__get_fmode(int *m) { *m = crt_fmode; return 0; }
static CDECL int tt__set_new_mode(int m) { (void)m; return 0; }
static int mb_cur_max_var = 1;   /* __mb_cur_max: the data export older programs read */
static CDECL int tt_mbtowc(WCHAR *d, const char *s, size_t n);
static CDECL size_t tt_mbstowcs(WCHAR *d, const char *s, size_t n);
static CDECL size_t tt_wcstombs(char *d, const WCHAR *s, size_t n);
static CDECL int tt_wctomb(char *d, WCHAR c);
static CDECL int tt__set_error_mode(int m) { (void)m; return 0; }
/* invalid parameter handlers: the thread-local one (_set_thread_local_invalid_parameter_handler) wins,
 * then the global one; without either, the call returns and the function reports EINVAL */
typedef void (CDECL *ip_handler_t)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
static void *crt_ip_handler;
extern "C" void *tt_crt_tl_ip_handler(void);
static CDECL void *tt__set_invalid_parameter_handler(void *h) { return __atomic_exchange_n(&crt_ip_handler, h, __ATOMIC_ACQ_REL); }
static CDECL void *tt__get_invalid_parameter_handler(void) { return __atomic_load_n(&crt_ip_handler, __ATOMIC_ACQUIRE); }
static CDECL void tt__invalid_parameter(const WCHAR *expr, const WCHAR *func, const WCHAR *file, unsigned line, uintptr_t r)
{
    void *h = tt_crt_tl_ip_handler();
    if (!h) h = __atomic_load_n(&crt_ip_handler, __ATOMIC_ACQUIRE);
    if (h) ((ip_handler_t)h)(expr, func, file, line, r);
    else TT_TRACE("CRT invalid parameter\n");
}
static CDECL void tt__invalid_parameter_noinfo(void) { tt__invalid_parameter(NULL, NULL, NULL, 0, 0); }
static CDECL void tt__invalid_parameter_noinfo_noreturn(void) { tt_log("CRT invalid parameter (noreturn)\n"); tt_exit_process(0xC000000D); }
static CDECL void tt__invoke_watson(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; tt_exit_process(0xC0000409); }
static CDECL int tt__crt_debugger_hook(int x) { return x; }
static CDECL unsigned tt__controlfp(unsigned n, unsigned m) { (void)n; (void)m; return 0x9001F; }
static CDECL int tt__controlfp_s(unsigned *c, unsigned n, unsigned m) { (void)n; (void)m; if (c) *c = 0x9001F; return 0; }
static CDECL void tt__fpreset(void) {}
static CDECL unsigned tt__clearfp(void) { return 0; }
static CDECL unsigned tt__statusfp(void) { return 0; }
static CDECL int tt__fpclass(double x) { switch (fpclassify(x)) { case FP_NAN: return 2; case FP_INFINITE: return signbit(x) ? 4 : 0x200; case FP_ZERO: return signbit(x) ? 0x20 : 0x40; case FP_SUBNORMAL: return signbit(x) ? 0x10 : 0x80; default: return signbit(x) ? 8 : 0x100; } }
static CDECL int tt__isnan(double x) { return isnan(x); }
static CDECL int tt__finite(double x) { return isfinite(x); }

/* exit handling */
static vfn exit_fns[256]; static int n_exit_fns;
static pthread_mutex_t exit_lock = PTHREAD_MUTEX_INITIALIZER;
static CDECL vfn tt__onexit(vfn f) { pthread_mutex_lock(&exit_lock); if (n_exit_fns < 256) exit_fns[n_exit_fns++] = f; pthread_mutex_unlock(&exit_lock); return f; }
static CDECL int tt_atexit(vfn f) { return tt__onexit(f) ? 0 : -1; }
static CDECL int tt__crt_atexit(vfn f) { return tt_atexit(f); }
static CDECL int tt__crt_at_quick_exit(vfn f) { (void)f; return 0; }
static void run_exit_fns(void)
{
    for (;;) {
        pthread_mutex_lock(&exit_lock);
        if (!n_exit_fns) { pthread_mutex_unlock(&exit_lock); break; }
        vfn f = exit_fns[--n_exit_fns];
        pthread_mutex_unlock(&exit_lock);
        f();
    }
}
static CDECL void tt__cexit(void) { run_exit_fns(); fflush(NULL); }
static CDECL void tt__c_exit(void) { fflush(NULL); }
static CDECL void __attribute__((noreturn)) tt_exit(int c) { run_exit_fns(); tt_exit_process(c); }
static CDECL void __attribute__((noreturn)) tt__exit(int c) { tt_exit_process(c); }
static CDECL void __attribute__((noreturn)) tt_quick_exit(int c) { tt_exit_process(c); }
static CDECL void __attribute__((noreturn)) tt_abort(void) { tt_log("abort() called by application\n"); tt_exit_process(3); }
typedef void (CDECL *terminate_t)(void);
static terminate_t terminate_handler;
/* terminate(): the set_terminate handler first, then abort, as the C++ runtime does */
static CDECL void __attribute__((noreturn)) tt_terminate(void)
{
    if (terminate_handler) terminate_handler();
    tt_log("terminate() called by application\n");
    tt_exit_process(3);
}
typedef struct { vfn *first, *last, *end; } onexit_table;
static CDECL int tt__initialize_onexit_table(onexit_table *t) { if (!t) return -1; t->first = t->last = t->end = NULL; return 0; }
static CDECL int tt__register_onexit_function(onexit_table *t, vfn f)
{
    if (!t) return -1;
    if (t->last == t->end) {
        size_t n = t->first ? (size_t)(t->end - t->first) : 0, nn = n ? n * 2 : 32;
        vfn *b = ((void (CDECL **)())realloc(t->first, nn * sizeof(vfn)));
        t->last = b + (t->first ? t->last - t->first : 0); t->first = b; t->end = b + nn;
    }
    *t->last++ = f;
    return 0;
}
static CDECL int tt__execute_onexit_table(onexit_table *t) { if (!t || !t->first) return 0; for (vfn *p = t->last; p-- > t->first; ) if (*p) (*p)(); free(t->first); t->first = t->last = t->end = NULL; return 0; }
static CDECL void tt__register_thread_local_exe_atexit_callback(void *cb) { (void)cb; }
static CDECL int tt__seh_filter_exe(unsigned code, void *ep) { (void)code; (void)ep; return 0; }
static CDECL int tt__seh_filter_dll(unsigned code, void *ep) { (void)code; (void)ep; return 0; }

static void *sig_handlers[32];
static CDECL void *tt_signal(int sig, void *h) { if (sig < 0 || sig >= 32) return (void *)-1; void *o = sig_handlers[sig]; sig_handlers[sig] = h; return o; }
static CDECL int tt_raise(int sig) { void (CDECL *h)(int) = (void (CDECL *)(int))(sig >= 0 && sig < 32 ? sig_handlers[sig] : NULL); if ((uintptr_t)h > 1) { h(sig); return 0; } if (sig == 22 /* SIGABRT */) tt_abort(); return 0; }
static CDECL void *tt___pxcptinfoptrs(void) { static __thread void *p; return &p; }

/* ------------------------------------------------------------------ memory */

/* the CRT heap is the process heap (tt_heap_*, see kernel32.cpp), as in the UCRT and modern msvcrt */
static CDECL void *tt_malloc(size_t n) { void *p = tt_heap_alloc(n ? n : 1, false); if (!p) errno = ENOMEM; return p; }
static CDECL void *tt_calloc(size_t a, size_t b)
{
    size_t n;
    if (__builtin_mul_overflow(a, b, &n)) { errno = ENOMEM; return NULL; }
    void *p = tt_heap_alloc(n ? n : 1, true); if (!p) errno = ENOMEM; return p;
}
static CDECL void *tt_realloc(void *p, size_t n) { if (!n && p) { tt_heap_free(p); return NULL; } void *q = tt_heap_realloc(p, n, false); if (!q) errno = ENOMEM; return q; }
static CDECL void tt_free(void *p) { tt_heap_free(p); }
static CDECL size_t tt__msize(void *p) { return tt_heap_size(p); }
static CDECL void *tt__recalloc(void *p, size_t a, size_t b) { size_t n; if (__builtin_mul_overflow(a, b, &n)) { errno = ENOMEM; return NULL; } return tt_heap_realloc(p, n ? n : 1, true); }
static CDECL void *tt__expand(void *p, size_t n) { return n <= tt_heap_size(p) ? p : NULL; }
/* aligned blocks keep the original pointer just below the returned block so _aligned_free
 * and _aligned_realloc work on any alignment */
static CDECL void *tt__aligned_malloc(size_t n, size_t al)
{
    if (al < 16) al = 16;
    uint8_t *raw = ((uint8_t*)malloc(n + al + 16));
    if (!raw) return NULL;
    uint8_t *p = (uint8_t *)(((uintptr_t)raw + 16 + al - 1) & ~(al - 1));
    ((void **)p)[-1] = raw; ((size_t *)p)[-2] = n;
    return p;
}
static CDECL void tt__aligned_free(void *p) { if (p) free(((void **)p)[-1]); }
static CDECL void *tt__aligned_realloc(void *p, size_t n, size_t al)
{
    if (!p) return tt__aligned_malloc(n, al);
    if (!n) { tt__aligned_free(p); return NULL; }
    void *q = tt__aligned_malloc(n, al);
    if (q) { size_t old = ((size_t *)p)[-2]; memcpy(q, p, old < n ? old : n); tt__aligned_free(p); }
    return q;
}
static CDECL size_t tt__aligned_msize(void *p, size_t al, size_t off) { (void)al; (void)off; return ((size_t *)p)[-2]; }
static CDECL void *tt__malloc_base(size_t n) { return tt_malloc(n); }
static CDECL void tt__free_base(void *p) { free(p); }
static CDECL void *tt__calloc_base(size_t a, size_t b) { return tt_calloc(a, b); }
static CDECL void *tt__realloc_base(void *p, size_t n) { return tt_realloc(p, n); }
static CDECL int tt__callnewh(size_t n) { (void)n; return 0; }
static CDECL int tt__query_new_mode(void) { return 0; }
static CDECL int tt__heapchk(void) { return -2; /* _HEAPOK */ }
static CDECL int tt__resetstkoflw(void) { return 1; }

static CDECL void *tt_memcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
static CDECL void *tt_memmove(void *d, const void *s, size_t n) { return memmove(d, s, n); }
static CDECL void *tt_memset(void *d, int c, size_t n) { return memset(d, c, n); }
static CDECL int tt_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
static CDECL void *tt_memchr(const void *s, int c, size_t n) { return ((void*)memchr(s, c, n)); }
static CDECL int tt_memcpy_s(void *d, size_t dn, const void *s, size_t n) { if (n > dn) { if (d) memset(d, 0, dn); return 34; } memcpy(d, s, n); return 0; }
static CDECL int tt_memmove_s(void *d, size_t dn, const void *s, size_t n) { if (n > dn) return 34; memmove(d, s, n); return 0; }
static CDECL int tt__memicmp(const void *a, const void *b, size_t n) { const unsigned char *x = ((const unsigned char*)a), *y = ((const unsigned char*)b); for (size_t i = 0; i < n; i++) { int c = tolower(x[i]) - tolower(y[i]); if (c) return c; } return 0; }

/* ------------------------------------------------------------------ narrow strings */

static CDECL size_t tt_strlen(const char *s) { return strlen(s); }
static CDECL size_t tt_strnlen(const char *s, size_t n) { return strnlen(s, n); }
static CDECL int tt_strcmp(const char *a, const char *b) { return strcmp(a, b); }
static CDECL int tt_strncmp(const char *a, const char *b, size_t n) { return strncmp(a, b, n); }
static CDECL int tt__stricmp(const char *a, const char *b) { return strcasecmp(a, b); }
static CDECL int tt__strnicmp(const char *a, const char *b, size_t n) { return strncasecmp(a, b, n); }
static CDECL char *tt_strcpy(char *d, const char *s) { return strcpy(d, s); }
static CDECL char *tt_strncpy(char *d, const char *s, size_t n) { return strncpy(d, s, n); }
static CDECL char *tt_strcat(char *d, const char *s) { return strcat(d, s); }
static CDECL char *tt_strncat(char *d, const char *s, size_t n) { return strncat(d, s, n); }
static CDECL int tt_strcpy_s(char *d, size_t n, const char *s) { size_t l = strlen(s); if (!d || l >= n) { if (d && n) d[0] = 0; return 34; } memcpy(d, s, l + 1); return 0; }
static CDECL int tt_strcat_s(char *d, size_t n, const char *s) { size_t a = strlen(d), l = strlen(s); if (a + l >= n) { d[0] = 0; return 34; } memcpy(d + a, s, l + 1); return 0; }
static CDECL int tt_strncpy_s(char *d, size_t n, const char *s, size_t c) { size_t l = strnlen(s, c); if (c == (size_t)-1) l = strlen(s); if (l >= n) { if (n) d[0] = 0; return 34; } memcpy(d, s, l); d[l] = 0; return 0; }
static CDECL int tt_strncat_s(char *d, size_t n, const char *s, size_t c) { size_t a = strlen(d), l = strnlen(s, c); if (a + l >= n) { d[0] = 0; return 34; } memcpy(d + a, s, l); d[a + l] = 0; return 0; }
static CDECL char *tt_strchr(const char *s, int c) { return ((char*)strchr(s, c)); }
static CDECL char *tt_strrchr(const char *s, int c) { return ((char*)strrchr(s, c)); }
static CDECL char *tt_strstr(const char *s, const char *n) { return ((char*)strstr(s, n)); }
static CDECL char *tt_strpbrk(const char *s, const char *a) { return ((char*)strpbrk(s, a)); }
static CDECL size_t tt_strspn(const char *s, const char *a) { return strspn(s, a); }
static CDECL size_t tt_strcspn(const char *s, const char *a) { return strcspn(s, a); }
static CDECL char *tt_strtok(char *s, const char *d) { static __thread char *save; return strtok_r(s, d, &save); }
static CDECL char *tt_strtok_s(char *s, const char *d, char **ctx) { return strtok_r(s, d, ctx); }
static CDECL char *tt__strdup(const char *s) { return s ? strdup(s) : NULL; }
static CDECL char *tt__strlwr(char *s) { for (char *p = s; *p; p++) *p = (char)tolower((unsigned char)*p); return s; }
static CDECL char *tt__strupr(char *s) { for (char *p = s; *p; p++) *p = (char)toupper((unsigned char)*p); return s; }
static CDECL int tt__strlwr_s(char *s, size_t n) { (void)n; tt__strlwr(s); return 0; }
static CDECL char *tt__strrev(char *s) { size_t n = strlen(s); for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; } return s; }
static CDECL char *tt_strerror(int e) { return strerror(e); }
static CDECL int tt_strerror_s(char *b, size_t n, int e) { snprintf(b, n, "%s", strerror(e)); return 0; }

static CDECL int tt_tolower(int c) { return tolower(c); }
static CDECL int tt_toupper(int c) { return toupper(c); }
static CDECL int tt__tolower(int c) { return c - 'A' + 'a'; }
static CDECL int tt__toupper(int c) { return c - 'a' + 'A'; }
static CDECL int tt_isalpha(int c) { return isalpha(c); }
static CDECL int tt_isdigit(int c) { return isdigit(c); }
static CDECL int tt_isalnum(int c) { return isalnum(c); }
static CDECL int tt_isspace(int c) { return isspace(c); }
static CDECL int tt_isupper(int c) { return isupper(c); }
static CDECL int tt_islower(int c) { return islower(c); }
static CDECL int tt_isxdigit(int c) { return isxdigit(c); }
static CDECL int tt_ispunct(int c) { return ispunct(c); }
static CDECL int tt_isprint(int c) { return isprint(c); }
static CDECL int tt_isgraph(int c) { return isgraph(c); }
static CDECL int tt_iscntrl(int c) { return iscntrl(c); }
static CDECL int tt_isblank(int c) { return isblank(c); }
static CDECL int tt__isctype(int c, int m) { int r = 0; if (isupper(c)) r |= 1; if (islower(c)) r |= 2; if (isdigit(c)) r |= 4; if (isspace(c)) r |= 8; if (ispunct(c)) r |= 0x10; if (iscntrl(c)) r |= 0x20; if (c == ' ') r |= 0x40; if (isxdigit(c)) r |= 0x80; if (isalpha(c)) r |= 0x100; return r & m; }
static WORD ctype_tab[257];
__attribute__((constructor)) static void ctype_init(void) { for (int c = 0; c < 256; c++) ctype_tab[c + 1] = (WORD)tt__isctype(c, 0x1FF); }
static WORD *ctype_ptr = ctype_tab + 1;
const WORD *tt_crt_pctype(void) { return ctype_tab + 1; }

/* numbers: LLP64 semantics (long = 32-bit) */
static CDECL LONG tt_strtol(const char *s, char **e, int b)
{
    long long v = strtoll(s, e, b);
    if (v > INT32_MAX) { errno = ERANGE; return INT32_MAX; }
    if (v < INT32_MIN) { errno = ERANGE; return INT32_MIN; }
    return (LONG)v;
}
static CDECL ULONG tt_strtoul(const char *s, char **e, int b)
{
    const char *p = s; while (isspace((unsigned char)*p)) p++;
    bool neg = *p == '-';
    unsigned long long v = strtoull(s, e, b);
    if (!neg && v > UINT32_MAX) { errno = ERANGE; return UINT32_MAX; }
    if (neg) { long long sv = strtoll(s, NULL, b); return (ULONG)(uint32_t)sv; }
    return (ULONG)v;
}
static CDECL int64_t tt__strtoi64(const char *s, char **e, int b) { return strtoll(s, e, b); }
static CDECL uint64_t tt__strtoui64(const char *s, char **e, int b) { return strtoull(s, e, b); }
static CDECL long long tt_strtoll(const char *s, char **e, int b) { return strtoll(s, e, b); }
static CDECL unsigned long long tt_strtoull(const char *s, char **e, int b) { return strtoull(s, e, b); }
static CDECL double tt_strtod(const char *s, char **e) { return crt_strtod(s, e, nullptr); }
static CDECL float tt_strtof(const char *s, char **e) { return crt_strtof(s, e, nullptr); }
static CDECL double tt_atof(const char *s) { return crt_strtod(s, nullptr, nullptr); }
static CDECL int tt_atoi(const char *s) { return (int)strtol(s, NULL, 10); }
static CDECL LONG tt_atol(const char *s) { return (LONG)strtol(s, NULL, 10); }
static CDECL long long tt_atoll(const char *s) { return atoll(s); }
static CDECL int64_t tt__atoi64(const char *s) { return atoll(s); }
static CDECL char *tt__itoa(int v, char *b, int r) { if (r == 10) sprintf(b, "%d", v); else if (r == 16) sprintf(b, "%x", v); else if (r == 8) sprintf(b, "%o", v); else { unsigned u = (unsigned)v; char t[40]; int i = 0; do { t[i++] = "0123456789abcdefghijklmnopqrstuvwxyz"[u % r]; u /= r; } while (u); int k = 0; while (i) b[k++] = t[--i]; b[k] = 0; } return b; }
static CDECL char *tt__ltoa(LONG v, char *b, int r) { return tt__itoa(v, b, r); }
static CDECL char *tt__ultoa(ULONG v, char *b, int r) { if (r == 16) sprintf(b, "%x", v); else sprintf(b, "%u", v); return b; }
static CDECL char *tt__i64toa(int64_t v, char *b, int r) { if (r == 16) sprintf(b, "%llx", (long long)v); else sprintf(b, "%lld", (long long)v); return b; }
static CDECL char *tt__ui64toa(uint64_t v, char *b, int r) { if (r == 16) sprintf(b, "%llx", (unsigned long long)v); else sprintf(b, "%llu", (unsigned long long)v); return b; }
static CDECL int tt__itoa_s(int v, char *b, size_t n, int r) { (void)n; tt__itoa(v, b, r); return 0; }
static CDECL int tt_abs(int x) { return abs(x); }
static CDECL LONG tt_labs(LONG x) { return x < 0 ? -x : x; }
static CDECL long long tt_llabs(long long x) { return llabs(x); }
static CDECL int64_t tt__abs64(int64_t x) { return x < 0 ? -x : x; }
typedef struct { int q, r; } div_t32;
static CDECL uint64_t tt_div(int a, int b) { div_t32 d = { a / b, a % b }; uint64_t r; memcpy(&r, &d, 8); return r; }
static CDECL uint64_t tt_ldiv(LONG a, LONG b) { return tt_div(a, b); }

static uint32_t rand_state = 1;
static CDECL void tt_srand(unsigned s) { rand_state = s; }
static CDECL int tt_rand(void) { rand_state = rand_state * 214013 + 2531011; return (rand_state >> 16) & 0x7FFF; }
static CDECL int tt_rand_s(unsigned *v) { return syscall(318 /* getrandom */, v, 4, 0) == 4 ? 0 : 22; }

static CDECL char *tt_getenv(const char *n) { static __thread char *last; free(last); last = tt_env_get(n); return last; }
static CDECL int tt_getenv_s(size_t *len, char *buf, size_t n, const char *name) { char *v = tt_env_get(name); if (!v) { *len = 0; if (buf && n) buf[0] = 0; return 0; } *len = strlen(v) + 1; if (buf && n >= *len) memcpy(buf, v, *len); free(v); return 0; }
static CDECL int tt__dupenv_s(char **out, size_t *len, const char *name) { *out = NULL; char *v = tt_env_get(name); if (v) { size_t l = strlen(v) + 1; *out = ((char*)malloc(l)); memcpy(*out, v, l); if (len) *len = l; free(v); } else if (len) *len = 0; return 0; }
static CDECL WCHAR *tt__wgetenv(const WCHAR *n) { static __thread WCHAR *last; free(last); last = NULL; char *a = tt_w2u(n, -1), *v = tt_env_get(a); free(a); if (v) { last = tt_u2w(v, -1); free(v); } return last; }
static CDECL int tt__putenv(const char *s) { const char *eq = strchr(s, '='); if (!eq) return -1; char *n = strndup(s, eq - s); tt_env_set(n, eq[1] ? eq + 1 : NULL); free(n); return 0; }
static CDECL int tt__putenv_s(const char *n, const char *v) { tt_env_set(n, *v ? v : NULL); return 0; }

/* qsort/bsearch with ms_abi comparators */
typedef int (CDECL *cmp_fn)(const void *, const void *);
typedef int (CDECL *cmp_s_fn)(void *, const void *, const void *);
static int qs_tramp(const void *a, const void *b, void *f) { return ((cmp_fn)f)(a, b); }
struct qs_s { cmp_s_fn f; void *ctx; };
static int qs_s_tramp(const void *a, const void *b, void *p) { struct qs_s *s = ((qs_s*)p); return s->f(s->ctx, a, b); }
static CDECL void tt_qsort(void *b, size_t n, size_t sz, cmp_fn f) { qsort_r(b, n, sz, qs_tramp, (void *)f); }
static CDECL void tt_qsort_s(void *b, size_t n, size_t sz, cmp_s_fn f, void *ctx) { struct qs_s s = { f, ctx }; qsort_r(b, n, sz, qs_s_tramp, &s); }
static CDECL void *tt_bsearch(const void *k, const void *b, size_t n, size_t sz, cmp_fn f)
{
    size_t lo = 0, hi = n;
    while (lo < hi) { size_t mid = (lo + hi) / 2; const void *e = (const char *)b + mid * sz; int c = f(k, e); if (!c) return (void *)e; if (c < 0) hi = mid; else lo = mid + 1; }
    return NULL;
}

/* ------------------------------------------------------------------ wide strings (UTF-16) */

static size_t tt_wcslen_impl(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
static CDECL size_t tt_crt_wcslen(const WCHAR *s) { return tt_wcslen_impl(s); }
static CDECL size_t tt_wcsnlen(const WCHAR *s, size_t m) { size_t n = 0; while (n < m && s[n]) n++; return n; }
static CDECL int tt_wcscmp(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return (*a > *b) - (*a < *b); }
static CDECL int tt_wcsncmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) { if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; if (!a[i]) return 0; } return 0; }
static CDECL int tt__wcsicmp(const WCHAR *a, const WCHAR *b) { for (;; a++, b++) { WCHAR x = (WCHAR)towlower(*a), y = (WCHAR)towlower(*b); if (x != y) return x < y ? -1 : 1; if (!x) return 0; } }
static CDECL int tt__wcsnicmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) { WCHAR x = (WCHAR)towlower(a[i]), y = (WCHAR)towlower(b[i]); if (x != y) return x < y ? -1 : 1; if (!x) return 0; } return 0; }
static CDECL WCHAR *tt_wcscpy(WCHAR *d, const WCHAR *s) { WCHAR *r = d; while ((*d++ = *s++)) {} return r; }
static CDECL WCHAR *tt_wcsncpy(WCHAR *d, const WCHAR *s, size_t n) { size_t i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d; }
static CDECL WCHAR *tt_wcscat(WCHAR *d, const WCHAR *s) { tt_wcscpy(d + tt_wcslen_impl(d), s); return d; }
static CDECL WCHAR *tt_wcsncat(WCHAR *d, const WCHAR *s, size_t n) { WCHAR *e = d + tt_wcslen_impl(d); size_t i = 0; for (; i < n && s[i]; i++) e[i] = s[i]; e[i] = 0; return d; }
static CDECL int tt_wcscpy_s(WCHAR *d, size_t n, const WCHAR *s) { size_t l = tt_wcslen_impl(s); if (l >= n) { if (n) d[0] = 0; return 34; } memcpy(d, s, (l + 1) * 2); return 0; }
static CDECL int tt_wcscat_s(WCHAR *d, size_t n, const WCHAR *s) { size_t a = tt_wcslen_impl(d), l = tt_wcslen_impl(s); if (a + l >= n) { d[0] = 0; return 34; } memcpy(d + a, s, (l + 1) * 2); return 0; }
static CDECL int tt_wcsncpy_s(WCHAR *d, size_t n, const WCHAR *s, size_t c) { size_t l = tt_wcsnlen(s, c); if (l >= n) { if (n) d[0] = 0; return 34; } memcpy(d, s, l * 2); d[l] = 0; return 0; }
static CDECL WCHAR *tt_wcschr(const WCHAR *s, WCHAR c) { for (;; s++) { if (*s == c) return (WCHAR *)s; if (!*s) return NULL; } }
static CDECL WCHAR *tt_wcsrchr(const WCHAR *s, WCHAR c) { const WCHAR *r = NULL; for (;; s++) { if (*s == c) r = s; if (!*s) return (WCHAR *)r; } }
static CDECL WCHAR *tt_wcsstr(const WCHAR *s, const WCHAR *n) { size_t l = tt_wcslen_impl(n); if (!l) return (WCHAR *)s; for (; *s; s++) if (!memcmp(s, n, l * 2)) return (WCHAR *)s; return NULL; }
static CDECL WCHAR *tt_wcspbrk(const WCHAR *s, const WCHAR *a) { for (; *s; s++) for (const WCHAR *p = a; *p; p++) if (*s == *p) return (WCHAR *)s; return NULL; }
static CDECL size_t tt_wcsspn(const WCHAR *s, const WCHAR *a) { size_t n = 0; for (; s[n]; n++) { const WCHAR *p = a; while (*p && *p != s[n]) p++; if (!*p) break; } return n; }
static CDECL size_t tt_wcscspn(const WCHAR *s, const WCHAR *a) { size_t n = 0; for (; s[n]; n++) for (const WCHAR *p = a; *p; p++) if (*p == s[n]) return n; return n; }
static CDECL WCHAR *tt__wcsdup(const WCHAR *s) { size_t l = (tt_wcslen_impl(s) + 1) * 2; WCHAR *d = ((WCHAR*)malloc(l)); memcpy(d, s, l); return d; }
static CDECL WCHAR *tt_wcstok(WCHAR *s, const WCHAR *d, WCHAR **ctx)
{
    static __thread WCHAR *save;
    WCHAR **c = ctx ? ctx : &save;
    if (!s) s = *c;
    if (!s) return NULL;
    s += tt_wcsspn(s, d);
    if (!*s) { *c = NULL; return NULL; }
    WCHAR *e = s + tt_wcscspn(s, d);
    if (*e) { *e = 0; *c = e + 1; } else *c = NULL;
    return s;
}
static CDECL WCHAR *tt_wcstok_s(WCHAR *s, const WCHAR *d, WCHAR **ctx) { return tt_wcstok(s, d, ctx); }
static CDECL WCHAR *tt_wmemcpy(WCHAR *d, const WCHAR *s, size_t n) { return ((WCHAR*)memcpy(d, s, n * 2)); }
static CDECL WCHAR *tt_wmemmove(WCHAR *d, const WCHAR *s, size_t n) { return ((WCHAR*)memmove(d, s, n * 2)); }
static CDECL WCHAR *tt_wmemset(WCHAR *d, WCHAR c, size_t n) { for (size_t i = 0; i < n; i++) d[i] = c; return d; }
static CDECL int tt_wmemcmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; return 0; }
static CDECL WCHAR *tt_wmemchr(const WCHAR *s, WCHAR c, size_t n) { for (size_t i = 0; i < n; i++) if (s[i] == c) return (WCHAR *)s + i; return NULL; }
/* Wide classification is Unicode on Windows regardless of the CRT locale, so it uses a
 * C.UTF-8 locale (glibc's "C" locale only classifies ASCII wide characters). The result is
 * a Windows ctype mask: _UPPER 1 _LOWER 2 _DIGIT 4 _SPACE 8 _PUNCT 0x10 _CONTROL 0x20
 * _BLANK 0x40 _HEX 0x80 _ALPHA 0x100 (the C1_* bits of GetStringTypeW). */
static locale_t wide_locale(void) {
    static locale_t loc;
    locale_t l = __atomic_load_n(&loc, __ATOMIC_ACQUIRE);
    if (l) return l;
    l = newlocale(LC_CTYPE_MASK, "C.UTF-8", (locale_t)0);
    if (!l) l = newlocale(LC_CTYPE_MASK, "C", (locale_t)0);
    locale_t expected = 0;
    if (!__atomic_compare_exchange_n(&loc, &expected, l, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { freelocale(l); l = expected; }
    return l;
}
static WORD wide_mask(WCHAR c) {
    if (c < 0x80) return ctype_tab[c + 1];
    locale_t l = wide_locale();
    WORD r = 0;
    if (iswupper_l(c, l)) r |= 0x1;
    if (iswlower_l(c, l)) r |= 0x2;
    if (iswdigit_l(c, l)) r |= 0x4;
    if (iswspace_l(c, l)) r |= 0x8;
    if (iswpunct_l(c, l)) r |= 0x10;
    if (iswcntrl_l(c, l)) r |= 0x20;
    if (iswblank_l(c, l)) r |= 0x40;
    if (iswalpha_l(c, l)) r |= 0x100;
    return r;
}
static CDECL int tt_iswspace(WCHAR c) { return wide_mask(c) & 0x8; }
static CDECL int tt_iswdigit(WCHAR c) { return wide_mask(c) & 0x4; }
static CDECL int tt_iswalpha(WCHAR c) { return wide_mask(c) & 0x103; }
static CDECL int tt_iswalnum(WCHAR c) { return wide_mask(c) & 0x107; }
static CDECL int tt_iswupper(WCHAR c) { return wide_mask(c) & 0x1; }
static CDECL int tt_iswlower(WCHAR c) { return wide_mask(c) & 0x2; }
static CDECL int tt_iswxdigit(WCHAR c) { return wide_mask(c) & 0x80; }
static CDECL int tt_iswpunct(WCHAR c) { return wide_mask(c) & 0x10; }
static CDECL int tt_iswprint(WCHAR c) { return c == ' ' || (wide_mask(c) & 0x117); }
static CDECL int tt_iswgraph(WCHAR c) { return wide_mask(c) & 0x117; }
static CDECL int tt_iswcntrl(WCHAR c) { return wide_mask(c) & 0x20; }
static CDECL int tt_iswblank(WCHAR c) { return c == '\t' || (wide_mask(c) & 0x40); }
static CDECL int tt_iswascii(WCHAR c) { return c < 0x80; }
static CDECL int tt___isascii(int c) { return (unsigned)c < 0x80; }
static CDECL int tt_iswctype(WCHAR c, WORD m) { return wide_mask(c) & m; }
static CDECL int tt_is_wctype(WCHAR c, WORD m) { return wide_mask(c) & m; }
/* wctype() names -> masks, as in the UCRT (_ALPHA includes _UPPER|_LOWER) */
static CDECL WORD tt_wctype(const char *name) {
    static const struct { const char *n; WORD m; } tab[] = {
        { "alnum", 0x107 }, { "alpha", 0x103 }, { "blank", 0x40 }, { "cntrl", 0x20 }, { "digit", 0x4 },
        { "graph", 0x117 }, { "lower", 0x2 }, { "print", 0x157 }, { "punct", 0x10 }, { "space", 0x8 },
        { "upper", 0x1 }, { "xdigit", 0x80 } };
    if (name) for (auto &e : tab) if (!strcmp(name, e.n)) return e.m;
    return 0;
}
/* wide number parsing: digits, signs, prefixes and exponents are ASCII, so the ASCII prefix of
 * the string parses with the narrow function and the end offset maps 1:1 to characters */
static char *ascii_prefix(const WCHAR *s, char *small, size_t cap)
{
    size_t n = 0; while (s[n] && s[n] < 0x80) n++;
    char *b = n < cap ? small : (char *)malloc(n + 1);
    for (size_t i = 0; i < n; i++) b[i] = (char)s[i];
    b[n] = 0;
    return b;
}
#define WIDE_CONV(name, type, call) \
    static CDECL type name(const WCHAR *s, WCHAR **e, int b) \
    { char sm[128], *a = ascii_prefix(s, sm, sizeof sm), *ae; type r = (type)call(a, &ae, b); if (e) *e = (WCHAR *)s + (ae - a); if (a != sm) free(a); return r; }
WIDE_CONV(tt_wcstol, LONG, tt_strtol)
WIDE_CONV(tt_wcstoul, ULONG, tt_strtoul)
WIDE_CONV(tt__wcstoi64, int64_t, strtoll)
static double wcstod_l(const WCHAR *s, WCHAR **e, void *loc)
{
    /* the locale's decimal point may be any character: it becomes '.' for the host parser, and a
     * '.' that is not the decimal point a character the parser stops at */
    const char *dp = crt_decimal_point(loc); WCHAR wdp = (WCHAR)(unsigned char)dp[0];
    if ((unsigned char)dp[0] >= 0x80) { WCHAR w[2]; if (tt_utf8_to_utf16(dp, (int)strlen(dp), w, 2) >= 1) wdp = w[0]; }
    size_t n = 0; while (s[n] && (s[n] < 0x80 || s[n] == wdp) && n < 4096) n++;
    char sm[128], *a = n < sizeof sm ? sm : (char *)malloc(n + 1);
    for (size_t i = 0; i < n; i++) a[i] = s[i] == wdp ? '.' : s[i] == '.' ? '\x01' : (char)s[i];
    a[n] = 0;
    char *ae; double r = strtod(a, &ae);
    if (e) *e = (WCHAR *)s + (ae - a);
    if (a != sm) free(a);
    return r;
}
static CDECL double tt_wcstod(const WCHAR *s, WCHAR **e) { return wcstod_l(s, e, nullptr); }
static CDECL int tt__wtoi(const WCHAR *s) { return (int)tt_wcstol(s, NULL, 10); }
static CDECL LONG tt__wtol(const WCHAR *s) { return tt_wcstol(s, NULL, 10); }
static CDECL double tt__wtof(const WCHAR *s) { return tt_wcstod(s, NULL); }
static CDECL size_t tt_wcstombs(char *d, const WCHAR *s, size_t n) { int l = tt_utf16_to_utf8(s, -1, NULL, 0) - 1; if (!d) return (size_t)l; char *t = tt_w2u(s, -1); size_t c = (size_t)l < n ? (size_t)l + 1 : n; memcpy(d, t, c); free(t); return (size_t)l < n ? (size_t)l : n; }
static CDECL size_t tt_mbstowcs(WCHAR *d, const char *s, size_t n) { int l = tt_utf8_to_utf16(s, -1, NULL, 0) - 1; if (!d) return (size_t)l; WCHAR *t = tt_u2w(s, -1); size_t c = (size_t)l < n ? (size_t)l + 1 : n; memcpy(d, t, c * 2); free(t); return (size_t)l < n ? (size_t)l : n; }
static CDECL int tt_mbtowc(WCHAR *d, const char *s, size_t n) { if (!s) return 0; if (!*s) { if (d) *d = 0; return 0; } WCHAR w[2]; int k = 1; unsigned char c = (unsigned char)*s; if (c >= 0xC0) k = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2; if ((size_t)k > n) return -1; tt_utf8_to_utf16(s, k, w, 2); if (d) *d = w[0]; return k; }
static CDECL int tt_wctomb(char *d, WCHAR c) { if (!d) return 0; return tt_utf16_to_utf8(&c, 1, d, 4); }
static CDECL size_t tt_mbrtowc(WCHAR *d, const char *s, size_t n, void *st) { (void)st; int r = tt_mbtowc(d, s, n); return r < 0 ? (size_t)-2 : (size_t)r; }
static CDECL size_t tt_wcrtomb(char *d, WCHAR c, void *st) { (void)st; return (size_t)tt_wctomb(d, c); }
static CDECL size_t tt_mbrlen(const char *s, size_t n, void *st) { return tt_mbrtowc(NULL, s, n, st); }
static CDECL int tt_mblen(const char *s, size_t n) { return tt_mbtowc(NULL, s, n); }
/* the _l variants: the locale argument is ignored (Titania's C runtime is UTF-8 throughout) */
static CDECL int tt__mbtowc_l(WCHAR *d, const char *s, size_t n, void *loc) { (void)loc; return tt_mbtowc(d, s, n); }
static CDECL int tt__mblen_l(const char *s, size_t n, void *loc) { (void)loc; return tt_mbtowc(NULL, s, n); }
static CDECL size_t tt__mbstowcs_l(WCHAR *d, const char *s, size_t n, void *loc) { (void)loc; return tt_mbstowcs(d, s, n); }
static CDECL size_t tt__wcstombs_l(char *d, const WCHAR *s, size_t n, void *loc) { (void)loc; return tt_wcstombs(d, s, n); }
static CDECL int tt__wctomb_l(char *d, WCHAR c, void *loc) { (void)loc; return tt_wctomb(d, c); }
static CDECL size_t tt_mbsrtowcs(WCHAR *d, const char **s, size_t n, void *st) { (void)st; size_t r = tt_mbstowcs(d, *s, n); if (d) *s = NULL; return r; }
static CDECL size_t tt_wcsrtombs(char *d, const WCHAR **s, size_t n, void *st) { (void)st; size_t r = tt_wcstombs(d, *s, n); if (d) *s = NULL; return r; }
static CDECL WCHAR tt_btowc(int c) { return (WCHAR)(c & 0x7F) == c ? (WCHAR)c : 0xFFFF; }
static CDECL int tt_wctob(WCHAR c) { return c < 0x80 ? c : -1; }
static CDECL int tt_fputwc(WCHAR c, void *f) { char b[5]; int n = tt_utf16_to_utf8(&c, 1, b, 4); return out_file(f, b, n) == n ? c : 0xFFFF; }
static CDECL int tt_fputws(const WCHAR *s, void *f) { char *a = tt_w2u(s, -1); int r = out_file(f, a, strlen(a)); free(a); return r < 0 ? -1 : 0; }
static CDECL int tt__putws(const WCHAR *s) { char *a = tt_w2u(s, -1); int r = puts(a); free(a); return r; }
static CDECL WCHAR tt_fgetwc(void *f) { int c = tt_fgetc(f); return c < 0 ? 0xFFFF : (WCHAR)c; }
static CDECL WCHAR *tt_fgetws(WCHAR *b, int n, void *f) { char *t = ((char*)malloc(n * 4 + 1)); if (!tt_fgets(t, n, f)) { free(t); return NULL; } tt_utf8_to_utf16(t, -1, b, n); b[n - 1] = 0; free(t); return b; }

/* ------------------------------------------------------------------ time */

static CDECL int64_t tt__time64(int64_t *t) { int64_t v = time(NULL); if (t) *t = v; return v; }
static CDECL int32_t tt__time32(int32_t *t) { int32_t v = (int32_t)time(NULL); if (t) *t = v; return v; }
static CDECL int32_t tt_clock(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); static int64_t start; int64_t ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000; if (!start) start = ms; return (int32_t)(ms - start); }
/* The MSVC struct tm is the 9 int fields (36 bytes); glibc's adds tm_gmtoff and tm_zone, so every
 * function converts (writing the host struct into the caller's would overrun it). */
struct ms_tm { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };
static_assert(sizeof(ms_tm) == 36, "MSVC struct tm");
static void tm_from_ms(const ms_tm *m, struct tm *h, bool local)
{
    memset(h, 0, sizeof *h);
    h->tm_sec = m->tm_sec; h->tm_min = m->tm_min; h->tm_hour = m->tm_hour; h->tm_mday = m->tm_mday; h->tm_mon = m->tm_mon;
    h->tm_year = m->tm_year; h->tm_wday = m->tm_wday; h->tm_yday = m->tm_yday; h->tm_isdst = m->tm_isdst;
    if (local) {   /* %z / %Z need the zone: take it from a normalised copy */
        struct tm c = *h; time_t t = mktime(&c);
        struct tm z; if (localtime_r(&t, &z)) { h->tm_gmtoff = z.tm_gmtoff; h->tm_zone = z.tm_zone; }
    } else h->tm_zone = "UTC";
}
/* Times are __time64_t internally. 32-bit Linux has a 32-bit time_t here, so the calendar is
 * computed directly (days from 1970-01-01, proleptic Gregorian) and the host only answers "what is
 * the UTC offset and is it summer time" -- for times past 2038 at the same date and weekday in an
 * equivalent year the host can represent. */
#define CRT_EINVAL 22
static const int64_t MAX_TIME64 = 32535215999LL;       /* _MAX__TIME64_T: 3000-12-31 23:59:59 UTC */
static const int64_t MAX_TIME32 = 0x7fffd27fLL;         /* _MAX__TIME32_T: 2038-01-18 23:59:59 UTC */
static int64_t days_from_civil(int64_t y, int m /* 1-12 */, int d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}
static bool is_leap(int64_t y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
static void gm_breakdown(int64_t t, ms_tm *o)
{
    int64_t days = t / 86400, secs = t % 86400;
    if (secs < 0) { secs += 86400; days--; }
    o->tm_hour = (int)(secs / 3600); o->tm_min = (int)(secs / 60 % 60); o->tm_sec = (int)(secs % 60);
    o->tm_wday = (int)(((days % 7) + 11) % 7);   /* 1970-01-01 was a Thursday */
    int64_t z = days + 719468, era = (z >= 0 ? z : z - 146096) / 146097, doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    int d = (int)(doy - (153 * mp + 2) / 5 + 1), m = (int)(mp < 10 ? mp + 3 : mp - 9);
    y += m <= 2;
    o->tm_year = (int)(y - 1900); o->tm_mon = m - 1; o->tm_mday = d;
    o->tm_yday = (int)(days - days_from_civil(y, 1, 1));
    o->tm_isdst = 0;
}
/* the host's UTC offset (seconds east) and summer-time flag at UTC time t */
static int host_offset(int64_t t, int *isdst)
{
    time_t ht = (time_t)t;
    if ((int64_t)ht != t) {   /* past the host's time_t: the same moment of an equivalent year in range */
        ms_tm u; gm_breakdown(t, &u);
        int64_t y = u.tm_year + 1900;
        int64_t jan1 = (days_from_civil(y, 1, 1) % 7 + 11) % 7;
        int64_t ey = 2012;
        for (int64_t c = 2009; c <= 2036; c++)
            if (is_leap(c) == is_leap(y) && (days_from_civil(c, 1, 1) % 7 + 11) % 7 == jan1) ey = c;
        ht = (time_t)(t + (days_from_civil(ey, 1, 1) - days_from_civil(y, 1, 1)) * 86400);
    }
    struct tm h;
    if (!localtime_r(&ht, &h)) { *isdst = 0; return 0; }
    *isdst = h.tm_isdst > 0;
    return (int)h.tm_gmtoff;
}
static bool local_breakdown(int64_t t, ms_tm *o)
{
    int dst, off = host_offset(t, &dst);
    gm_breakdown(t + off, o);
    o->tm_isdst = dst;
    return true;
}
static __thread ms_tm tm_buf;
static ms_tm *crt_time_conv(int64_t t, int64_t max, bool local, ms_tm *out)
{
    if (t < 0 || t > max) { errno = EINVAL; return NULL; }
    if (local) local_breakdown(t, out); else gm_breakdown(t, out);
    return out;
}
static int crt_time_conv_s(ms_tm *o, const int64_t *t, int64_t max, bool local)
{
    if (!o) { errno = EINVAL; return CRT_EINVAL; }
    if (!t || *t < 0 || *t > max) { memset(o, 0xFF, sizeof *o); errno = EINVAL; return CRT_EINVAL; }
    if (local) local_breakdown(*t, o); else gm_breakdown(*t, o);
    return 0;
}
static CDECL ms_tm *tt__localtime64(const int64_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME64, true, &tm_buf); }
static CDECL ms_tm *tt__gmtime64(const int64_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME64, false, &tm_buf); }
static CDECL int tt__gmtime64_s(ms_tm *o, const int64_t *t) { return crt_time_conv_s(o, t, MAX_TIME64, false); }
static CDECL ms_tm *tt__localtime32(const int32_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME32, true, &tm_buf); }
static CDECL ms_tm *tt__gmtime32(const int32_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME32, false, &tm_buf); }
static CDECL int tt__gmtime32_s(ms_tm *o, const int32_t *t) { int64_t v = t ? *t : -1; return crt_time_conv_s(o, t ? &v : NULL, MAX_TIME32, false); }
/* the fields as a count of seconds from 1970 (any out-of-range field carries over), normalised back */
static int64_t fields_to_utc(const ms_tm *t)
{
    int64_t mon = t->tm_mon, y = (int64_t)t->tm_year + 1900 + mon / 12;
    mon %= 12; if (mon < 0) { mon += 12; y--; }
    return (days_from_civil(y, (int)mon + 1, 1) + t->tm_mday - 1) * 86400 + (int64_t)t->tm_hour * 3600 + (int64_t)t->tm_min * 60 + t->tm_sec;
}
/* mktime: local fields to a time, the caller's struct normalised in place. tm_isdst > 0 says the fields
 * are summer time, 0 standard time, < 0 "find out". Results before 1970 or past max are -1. */
static int64_t crt_mktime(ms_tm *t, int64_t max, bool local)
{
    if (!t) { errno = EINVAL; return -1; }
    int64_t f = fields_to_utc(t), r = f;
    if (local) {
        int dst, off = host_offset(f, &dst);
        r = f - off;
        int dst2, off2 = host_offset(r, &dst2);   /* the offset at the result decides (DST edges) */
        r = f - off2;
        /* the caller's flag wins: summer-time fields in winter are an hour earlier, and the other way round */
        if (t->tm_isdst == 0 && dst2) r += 3600;
        else if (t->tm_isdst > 0 && !dst2) r -= 3600;
        (void)dst;
    }
    if (r < 0 || r > max) return -1;
    ms_tm n;
    if (local) local_breakdown(r, &n); else gm_breakdown(r, &n);
    *t = n;
    return r;
}
static CDECL int64_t tt__mktime64(ms_tm *t) { return crt_mktime(t, MAX_TIME64, true); }
static CDECL int32_t tt__mktime32(ms_tm *t) { return (int32_t)crt_mktime(t, MAX_TIME32, true); }
static CDECL int64_t tt__mkgmtime64(ms_tm *t) { return crt_mktime(t, MAX_TIME64, false); }
static CDECL int32_t tt__mkgmtime32(ms_tm *t) { return (int32_t)crt_mktime(t, MAX_TIME32, false); }
/* strftime with the LC_TIME names and pictures of td (NULL: the current locale's) */
static size_t format_time(char *b, size_t n, const char *f, const ms_tm *t, const crt_lc_time_data *td)
{
    if (!b || !f || !t || !n) { errno = EINVAL; return 0; }
    struct tm h; tm_from_ms(t, &h, true);
    return crt_format_time(b, n, f, &h, td);
}
static size_t wformat_time(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, const crt_lc_time_data *td)
{
    if (!b || !f || !t || !n) { errno = EINVAL; return 0; }
    char *fa = tt_w2u(f, -1), out[2048];
    size_t r = format_time(out, sizeof out, fa, t, td);
    free(fa);
    if (!r) { b[0] = 0; return 0; }
    int w = tt_utf8_to_utf16(out, (int)r, NULL, 0);
    if ((size_t)w + 1 > n) { b[0] = 0; errno = ERANGE; return 0; }
    tt_utf8_to_utf16(out, (int)r, b, w);
    b[w] = 0;
    return (size_t)w;
}
static CDECL size_t tt_strftime(char *b, size_t n, const char *f, const ms_tm *t) { return format_time(b, n, f, t, nullptr); }
static CDECL size_t tt_wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t) { return wformat_time(b, n, f, t, nullptr); }
static CDECL size_t tt__strftime_l(char *b, size_t n, const char *f, const ms_tm *t, void *l) { return format_time(b, n, f, t, crt_time_data(l)); }
static CDECL size_t tt__wcsftime_l(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *l) { return wformat_time(b, n, f, t, crt_time_data(l)); }
static CDECL WCHAR *tt__wgetcwd(WCHAR *b, int n);

/* the C++ library passes the time names it got from _Gettnames */
static CDECL size_t tt__Strftime(char *b, size_t n, const char *f, const ms_tm *t, void *lc) { return format_time(b, n, f, t, (const crt_lc_time_data *)lc); }
static CDECL size_t tt__Wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *lc) { return wformat_time(b, n, f, t, (const crt_lc_time_data *)lc); }

/* ---- smaller CRT functions ---- */
typedef int (CDECL *new_handler_t)(size_t);
static new_handler_t new_handler;
static CDECL new_handler_t tt__set_new_handler(new_handler_t h) { new_handler_t o = new_handler; new_handler = h; return o; }
static CDECL terminate_t tt_set_terminate(terminate_t h) { terminate_t o = terminate_handler; terminate_handler = h; return o; }

/* C++ operator new/delete as msvcrt.dll exports them: new calls the _set_new_handler handler
 * until it gives up and then returns NULL (msvcrt.dll does not throw) */
static CDECL void *tt_operator_new(size_t n)
{
    for (;;) {
        if (void *p = tt_heap_alloc(n ? n : 1, false)) return p;
        if (!new_handler || !new_handler(n)) { errno = ENOMEM; return nullptr; }
    }
}
static CDECL void tt_operator_delete(void *p) { if (p) tt_heap_free(p); }
/* a pure virtual call: the _set_purecall_handler handler, then R6025 */
typedef void (CDECL *purecall_t)(void);
static purecall_t purecall_handler;
static CDECL void __attribute__((noreturn)) tt__purecall(void)
{
    if (purecall_handler) purecall_handler();
    tt_log("R6025: pure virtual function call\n");
    tt_exit_process(3);
}
static CDECL purecall_t tt__set_purecall_handler(purecall_t h) { purecall_t o = purecall_handler; purecall_handler = h; return o; }
static CDECL purecall_t tt__get_purecall_handler(void) { return purecall_handler; }
/* msvcr100-120 internals that vcruntime-style startup code imports when the DLL is served by Titania */
static CDECL void *tt__calloc_crt(size_t n, size_t s) { if (s && n > (size_t)-1 / s) { errno = ENOMEM; return nullptr; } size_t b = n * s; return tt_heap_alloc(b ? b : 1, true); }
static CDECL void *tt__encoded_null(void) { return ((void *(WINAPI *)(void *))tt_builtin_lookup("kernel32", "EncodePointer"))(nullptr); }
static CDECL void tt___clean_type_info_names_internal(void *list) { (void)list; }
static CDECL void tt_type_info_dtor_internal(void *self) { (void)self; }   /* thiscall on i386: 'this' arrives in ecx, no stack arguments */
static CDECL int tt___CppXcptFilter(DWORD code, void *ptrs) { (void)ptrs; return code == 0xE06D7363 ? 1 /* EXECUTE_HANDLER */ : 0 /* CONTINUE_SEARCH */; }
static CDECL LONG tt___crtUnhandledException(void *ptrs) { return ((LONG (WINAPI *)(void *))tt_builtin_lookup("kernel32", "UnhandledExceptionFilter"))(ptrs); }
static CDECL void tt___crtTerminateProcess(UINT code) { tt_exit_process(code); }
static CDECL void tt___crtCaptureCurrentContext(void *ctx) { ((void (WINAPI *)(void *))tt_builtin_lookup("kernel32", "RtlCaptureContext"))(ctx); }
static CDECL void tt___crt_debugger_hook(int reserved) { (void)reserved; }
static CDECL size_t tt___strncnt(const char *s, size_t n) { size_t i = 0; while (i < n && s[i]) i++; return i; }
static CDECL int tt__wrmdir(const WCHAR *p) { char *a = tt_w2u(p, -1); char *u = a ? tt_win_to_unix(a) : nullptr; int r = u ? rmdir(u) : -1; if (!u) errno = ENOENT; free(a); free(u); return r; }
static CDECL int tt_wcsncat_s(WCHAR *d, size_t dn, const WCHAR *s, size_t n)
{
    if (!d || !dn || (!s && n)) return EINVAL;
    size_t dl = 0; while (dl < dn && d[dl]) dl++;
    if (dl == dn) { d[0] = 0; return EINVAL; }
    bool trunc = n == (size_t)-1;   /* _TRUNCATE: as much as fits */
    size_t i = 0;
    while (s && s[i] && (trunc || i < n)) {
        if (dl + i + 1 >= dn) {
            if (trunc) { d[dl + i] = 0; return 80; /* STRUNCATE */ }
            d[0] = 0; return ERANGE;
        }
        d[dl + i] = s[i]; i++;
    }
    d[dl + i] = 0;
    return 0;
}
static CDECL int tt_wmemmove_s(WCHAR *d, size_t dn, const WCHAR *s, size_t n)
{
    if (!n) return 0;
    if (!d || !s) return EINVAL;
    if (n > dn) return ERANGE;
    memmove(d, s, n * sizeof(WCHAR));
    return 0;
}
static CDECL int tt__wgetenv_s(size_t *req, WCHAR *buf, size_t n, const WCHAR *name)
{
    if (!req || !name) return EINVAL;
    WCHAR *v = tt__wgetenv(name);
    if (!v) { *req = 0; if (buf && n) buf[0] = 0; return 0; }
    size_t l = tt_wcslen_impl(v) + 1;
    *req = l;
    if (!buf) return 0;
    if (n < l) { if (n) buf[0] = 0; return ERANGE; }
    memcpy(buf, v, l * sizeof(WCHAR));
    return 0;
}
static CDECL WCHAR *tt__wgetdcwd(int drive, WCHAR *b, int n) { (void)drive; return tt__wgetcwd(b, n); }
static CDECL int tt_wcstombs_s(size_t *conv, char *d, size_t dn, const WCHAR *s, size_t n)
{
    if (!s) { if (conv) *conv = 0; return d && dn ? (d[0] = 0, EINVAL) : EINVAL; }
    std::string u; { char *t = tt_w2u(s, -1); u = t ? t : ""; free(t); }
    if (n != (size_t)-1 && u.size() > n) u.resize(n);   /* _TRUNCATE-like: at most n bytes */
    if (!d) { if (conv) *conv = u.size() + 1; return 0; }
    if (u.size() + 1 > dn) { if (n == (size_t)-1) { memcpy(d, u.data(), dn - 1); d[dn - 1] = 0; if (conv) *conv = dn; return 80 /* STRUNCATE */; } d[0] = 0; return ERANGE; }
    memcpy(d, u.c_str(), u.size() + 1);
    if (conv) *conv = u.size() + 1;
    return 0;
}

/* asctime: "Thu Jan 01 00:00:00 1970\n" (26 bytes with the NUL). The fields are validated (tm_wday
 * 0-6, a day that exists in the month, years from 1900); tm_yday is not looked at. Years past 9999
 * print a ':' and on as their thousands digit, the way Windows computes it (bug: glibc's %Y and %a
 * printed any year and weekday, and an invalid struct was not refused). */
static bool asc_format(const ms_tm *t, char *b)
{
    static const char days[] = "SunMonTueWedThuFriSat", mons[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (!t || t->tm_year < 0 || t->tm_mon < 0 || t->tm_mon > 11 || t->tm_hour < 0 || t->tm_hour > 23 || t->tm_min < 0 ||
        t->tm_min > 59 || t->tm_sec < 0 || t->tm_sec > 59 || t->tm_wday < 0 || t->tm_wday > 6 || t->tm_mday < 1 ||
        t->tm_mday > mdays[t->tm_mon] + (t->tm_mon == 1 && is_leap((int64_t)t->tm_year + 1900))) return false;
    int y = t->tm_year + 1900;
    memcpy(b, days + t->tm_wday * 3, 3); b[3] = ' ';
    memcpy(b + 4, mons + t->tm_mon * 3, 3); b[7] = ' ';
    b[8] = (char)('0' + t->tm_mday / 10); b[9] = (char)('0' + t->tm_mday % 10); b[10] = ' ';
    b[11] = (char)('0' + t->tm_hour / 10); b[12] = (char)('0' + t->tm_hour % 10); b[13] = ':';
    b[14] = (char)('0' + t->tm_min / 10); b[15] = (char)('0' + t->tm_min % 10); b[16] = ':';
    b[17] = (char)('0' + t->tm_sec / 10); b[18] = (char)('0' + t->tm_sec % 10); b[19] = ' ';
    b[20] = (char)('0' + y / 1000); b[21] = (char)('0' + y / 100 % 10); b[22] = (char)('0' + y / 10 % 10); b[23] = (char)('0' + y % 10);
    b[24] = '\n'; b[25] = 0;
    return true;
}
static __thread char asc_buf[26];
static __thread WCHAR wasc_buf[26];
static CDECL char *tt_asctime(const ms_tm *t) { if (!asc_format(t, asc_buf)) { errno = EINVAL; return NULL; } return asc_buf; }
static CDECL WCHAR *tt__wasctime(const ms_tm *t)
{
    char b[26];
    if (!asc_format(t, b)) { errno = EINVAL; return NULL; }
    for (int i = 0; i < 26; i++) wasc_buf[i] = (unsigned char)b[i];
    return wasc_buf;
}
template <class C> static int asctime_s_impl(C *buf, size_t n, const ms_tm *t)
{
    if (!buf || !n) { errno = EINVAL; return CRT_EINVAL; }
    buf[0] = 0;
    if (n < 26) { errno = 34 /* ERANGE */; return 34; }
    char b[26];
    if (!asc_format(t, b)) { errno = EINVAL; return CRT_EINVAL; }
    for (int i = 0; i < 26; i++) buf[i] = (unsigned char)b[i];
    return 0;
}
static CDECL int tt_asctime_s(char *b, size_t n, const ms_tm *t) { return asctime_s_impl(b, n, t); }
static CDECL int tt__wasctime_s(WCHAR *b, size_t n, const ms_tm *t) { return asctime_s_impl(b, n, t); }
static CDECL char *tt__ctime64(const int64_t *t) { ms_tm *m = tt__localtime64(t); return m ? tt_asctime(m) : NULL; }
static CDECL char *tt__ctime32(const int32_t *t) { ms_tm *m = tt__localtime32(t); return m ? tt_asctime(m) : NULL; }
static CDECL WCHAR *tt__wctime64(const int64_t *t) { ms_tm *m = tt__localtime64(t); return m ? tt__wasctime(m) : NULL; }
static CDECL WCHAR *tt__wctime32(const int32_t *t) { ms_tm *m = tt__localtime32(t); return m ? tt__wasctime(m) : NULL; }
template <class C> static int ctime_s_impl(C *buf, size_t n, const int64_t *t, int64_t max)
{
    if (!buf || !n) { errno = EINVAL; return CRT_EINVAL; }
    buf[0] = 0;
    if (n < 26) { errno = 34; return 34; }
    ms_tm m;
    if (!t || !crt_time_conv(*t, max, true, &m)) { errno = EINVAL; return CRT_EINVAL; }
    return asctime_s_impl(buf, n, &m);
}
static CDECL int tt__ctime64_s(char *b, size_t n, const int64_t *t) { return ctime_s_impl(b, n, t, MAX_TIME64); }
static CDECL int tt__ctime32_s(char *b, size_t n, const int32_t *t) { int64_t v = t ? *t : 0; return ctime_s_impl(b, n, t ? &v : NULL, MAX_TIME32); }
static CDECL int tt__wctime64_s(WCHAR *b, size_t n, const int64_t *t) { return ctime_s_impl(b, n, t, MAX_TIME64); }
static CDECL int tt__wctime32_s(WCHAR *b, size_t n, const int32_t *t) { int64_t v = t ? *t : 0; return ctime_s_impl(b, n, t ? &v : NULL, MAX_TIME32); }
static CDECL void tt__tzset(void) { tzset(); }
/* struct _timespec64 { __time64_t tv_sec; long tv_nsec; } (16 bytes on both architectures) */
struct ms_timespec64 { int64_t tv_sec; int32_t tv_nsec; };
static CDECL int tt__timespec64_get(ms_timespec64 *ts, int base)
{
    if (!ts || base != 1 /* TIME_UTC */) return 0;
    struct timespec h; clock_gettime(CLOCK_REALTIME, &h);
    ts->tv_sec = h.tv_sec; ts->tv_nsec = (int32_t)h.tv_nsec;
    return base;
}

/* ------------------------------------------------------------------ math (ms_abi wrappers) */

#define M1(n) static CDECL double tt_m_##n(double x) { return n(x); }
#define M2(n) static CDECL double tt_m_##n(double x, double y) { return n(x, y); }
#define M1F(n) static CDECL float tt_m_##n(float x) { return n(x); }
#define M2F(n) static CDECL float tt_m_##n(float x, float y) { return n(x, y); }
#define TT_M(n) { #n, (void *)tt_m_##n }
M1(sin) M1(cos) M1(tan) M1(asin) M1(acos) M1(atan) M1(sinh) M1(cosh) M1(tanh) M1(asinh) M1(acosh) M1(atanh)
M1(exp) M1(exp2) M1(expm1) M1(log) M1(log10) M1(log2) M1(log1p) M1(sqrt) M1(cbrt) M1(floor) M1(ceil) M1(round) M1(trunc)
M1(fabs) M1(rint) M1(nearbyint) M1(erf) M1(erfc) M1(tgamma) M1(lgamma) M1(logb)
M2(pow) M2(atan2) M2(fmod) M2(hypot) M2(fmin) M2(fmax) M2(copysign) M2(remainder) M2(nextafter) M2(fdim)
M1F(sinf) M1F(cosf) M1F(tanf) M1F(asinf) M1F(acosf) M1F(atanf) M1F(expf) M1F(exp2f) M1F(logf) M1F(log10f) M1F(log2f)
M1F(sqrtf) M1F(floorf) M1F(ceilf) M1F(roundf) M1F(truncf) M1F(fabsf) M1F(sinhf) M1F(coshf) M1F(tanhf) M1F(cbrtf) M1F(rintf)
M2F(powf) M2F(atan2f) M2F(fmodf) M2F(hypotf) M2F(fminf) M2F(fmaxf) M2F(copysignf)
static CDECL double tt_ldexp(double x, int e) { return ldexp(x, e); }
static CDECL double tt_frexp(double x, int *e) { return frexp(x, e); }
static CDECL double tt_modf(double x, double *i) { return modf(x, i); }
static CDECL float tt_modff(float x, float *i) { return modff(x, i); }
static CDECL float tt_ldexpf(float x, int e) { return ldexpf(x, e); }
static CDECL float tt_frexpf(float x, int *e) { return frexpf(x, e); }
static CDECL double tt_fma(double a, double b, double c) { return fma(a, b, c); }
static CDECL float tt_fmaf(float a, float b, float c) { return fmaf(a, b, c); }
static CDECL LONG tt_lround(double x) { return (LONG)lround(x); }
static CDECL LONG tt_lrint(double x) { return (LONG)lrint(x); }
static CDECL long long tt_llround(double x) { return llround(x); }
static CDECL long long tt_llrint(double x) { return llrint(x); }
static CDECL LONG tt_lroundf(float x) { return (LONG)lroundf(x); }
static CDECL LONG tt_lrintf(float x) { return (LONG)lrintf(x); }
static CDECL double tt__copysign(double x, double y) { return copysign(x, y); }
static CDECL double tt__chgsign(double x) { return -x; }
static CDECL double tt__hypot(double x, double y) { return hypot(x, y); }
static CDECL float tt__hypotf(float x, float y) { return hypotf(x, y); }
static CDECL double tt__logb(double x) { return logb(x); }
static CDECL double tt__nextafter(double x, double y) { return nextafter(x, y); }
static CDECL int tt__fdclass(float x);
static CDECL int tt__dclass(double x) { return fpclassify(x) == FP_NAN ? 2 : fpclassify(x) == FP_INFINITE ? 1 : fpclassify(x) == FP_ZERO ? 0 : fpclassify(x) == FP_SUBNORMAL ? -2 : -1; }
static CDECL int tt__fdclass(float x) { return fpclassify(x) == FP_NAN ? 2 : fpclassify(x) == FP_INFINITE ? 1 : fpclassify(x) == FP_ZERO ? 0 : fpclassify(x) == FP_SUBNORMAL ? -2 : -1; }   /* in float: 1e-40f is subnormal */
static CDECL int tt__dsign(double x) { return signbit(x) ? 0x8000 : 0; }
static CDECL int tt__fdsign(float x) { return signbit(x) ? 0x8000 : 0; }
/* MSVC's long double is double: the _ld* forms take and point to doubles. _dtest classifies through
 * a pointer, _dpcomp compares: _FP_LT 1, _FP_EQ 2, _FP_GT 4, 0 when unordered (NaN) */
static CDECL int tt__dtest(const double *x) { return tt__dclass(*x); }
static CDECL int tt__fdtest(const float *x) { return tt__fdclass(*x); }
static CDECL int tt__dpcomp(double x, double y) { return x < y ? 1 : x == y ? 2 : x > y ? 4 : 0; }
static CDECL int tt__fdpcomp(float x, float y) { return tt__dpcomp(x, y); }
static double crt_huge = HUGE_VAL;

/* misc */
static CDECL unsigned tt__rotl(unsigned v, int s) { s &= 31; return (v << s) | (v >> ((32 - s) & 31)); }
static CDECL unsigned tt__rotr(unsigned v, int s) { s &= 31; return (v >> s) | (v << ((32 - s) & 31)); }
static CDECL uint64_t tt__rotl64(uint64_t v, int s) { s &= 63; return (v << s) | (v >> ((64 - s) & 63)); }
static CDECL unsigned short tt__byteswap_ushort(unsigned short v) { return __builtin_bswap16(v); }
static CDECL ULONG tt__byteswap_ulong(ULONG v) { return __builtin_bswap32(v); }
static CDECL uint64_t tt__byteswap_uint64(uint64_t v) { return __builtin_bswap64(v); }
static CDECL int tt__getpid(void) { return getpid(); }
static CDECL unsigned tt__getdrive(void) { return 3; }
static CDECL int tt_system(const char *c) { TT_FIXME("system(\"%s\") not supported\n", c ? c : ""); return -1; }
static CDECL void tt__sleep(ULONG ms) { usleep(ms * 1000); }
static CDECL WCHAR *tt__wfullpath(WCHAR *buf, const WCHAR *path, size_t n);
/* bug: a buffer too small for the full path was filled anyway and returned (GetFullPathNameA's
 * "size needed" read as success); now NULL with ERANGE, as _wfullpath */
static CDECL char *tt__fullpath(char *b, const char *p, size_t n)
{
    WCHAR *wp = p ? tt_u2w(p, -1) : NULL, *w = tt__wfullpath(NULL, wp, 0);
    free(wp);
    if (!w) return NULL;
    int need = tt_utf16_to_utf8(w, -1, NULL, 0);
    if (!b) { b = (char *)tt_heap_alloc((size_t)need, false); n = (size_t)need; }   /* freed with free() */
    else if (n < (size_t)need) { tt_heap_free(w); errno = ERANGE; return NULL; }
    tt_utf16_to_utf8(w, -1, b, need);
    tt_heap_free(w);
    return b;
}
static CDECL void tt__splitpath(const char *path, char *drv, char *dir, char *fn, char *ext)
{
    const char *p = path, *d = NULL, *e = NULL;
    if (path[0] && path[1] == ':') { if (drv) { drv[0] = path[0]; drv[1] = ':'; drv[2] = 0; } p += 2; } else if (drv) drv[0] = 0;
    for (const char *c = p; *c; c++) { if (*c == '\\' || *c == '/') d = c; if (*c == '.') e = c; }
    if (e && d && e < d) e = NULL;
    const char *fs = d ? d + 1 : p;
    if (dir) { size_t l = (size_t)(fs - p); memcpy(dir, p, l); dir[l] = 0; }
    if (fn) { size_t l = e ? (size_t)(e - fs) : strlen(fs); memcpy(fn, fs, l); fn[l] = 0; }
    if (ext) strcpy(ext, e ? e : "");
}
static CDECL int tt__splitpath_s(const char *p, char *d, size_t dn, char *di, size_t din, char *f, size_t fn, char *e, size_t en)
{ (void)dn; (void)din; (void)fn; (void)en; tt__splitpath(p, d, di, f, e); return 0; }

/* C++ operator new/delete (mingw libstdc++ is static; MSVC programs use msvcp/vcruntime) */
static CDECL void *tt__Znwm(size_t n) { return malloc(n ? n : 1); }
static CDECL void tt__ZdlPv(void *p) { free(p); }

/* data exports */
static int crt_argc_data;
static CDECL int *tt___p__dummy(void) { return &crt_argc_data; }

TT_EXPORTS("msvcrt", crt,
    TT_X(__iob_func), TT_X(__acrt_iob_func), TT_X(_Strftime), TT_X(_Wcsftime), TT_X(_strftime_l), TT_X(_wcsftime_l), TT_X(_set_new_handler), TT_X(set_terminate), { "?set_terminate@@YAP6AXXZP6AXXZ@Z", (void *)tt_set_terminate },
    { "?terminate@@YAXXZ", (void *)tt_terminate }, { "_purecall", (void *)tt__purecall }, TT_X(_set_purecall_handler), TT_X(_get_purecall_handler),
    { TT_64 ? "??2@YAPEAX_K@Z" : "??2@YAPAXI@Z", (void *)tt_operator_new }, { TT_64 ? "??_U@YAPEAX_K@Z" : "??_U@YAPAXI@Z", (void *)tt_operator_new },
    { TT_64 ? "??3@YAXPEAX@Z" : "??3@YAXPAX@Z", (void *)tt_operator_delete }, { TT_64 ? "??_V@YAXPEAX@Z" : "??_V@YAXPAX@Z", (void *)tt_operator_delete },
    { "_malloc_crt", (void *)tt_malloc }, TT_X(_calloc_crt), TT_X(_encoded_null), TT_X(__clean_type_info_names_internal),
    { TT_64 ? "?_type_info_dtor_internal_method@type_info@@QEAAXXZ" : "?_type_info_dtor_internal_method@type_info@@QAEXXZ", (void *)tt_type_info_dtor_internal },
    TT_X(__CppXcptFilter), TT_X(__crtUnhandledException), TT_X(__crtTerminateProcess), TT_X(__crtCaptureCurrentContext),
    { "__crtCapturePreviousContext", (void *)tt___crtCaptureCurrentContext }, TT_X(__crt_debugger_hook), TT_X(__strncnt), TT_X(_wrmdir), TT_X(wcsncat_s), TT_X(wmemmove_s), TT_X(_wgetenv_s), TT_X(_wgetdcwd), TT_X(wcstombs_s), { "_iob", (void *)iob }, { "__mb_cur_max", (void *)&mb_cur_max_var }, TT_X(_fstat32i64), { "_fstati64", TT_64 ? (void *)tt__fstat64 : (void *)tt__fstat32i64 },
    TT_X(vfprintf), TT_X(fprintf), TT_X(vprintf), TT_X(printf), TT_X(vsprintf), TT_X(sprintf), TT_X(vsnprintf), TT_X(snprintf),
    TT_X(_vsnprintf), TT_X(_snprintf), TT_X(sprintf_s), TT_X(vsprintf_s), TT_X(_vscprintf), TT_X(_scprintf),
    TT_X(vfwprintf), TT_X(fwprintf), TT_X(wprintf), TT_X(_vsnwprintf), TT_X(_snwprintf), TT_X(vswprintf_s), TT_X(swprintf_s),
    { "_vswprintf", (void *)tt__vswprintf }, TT_X(swprintf), { "_swprintf", (void *)tt_swprintf }, TT_X(_vscwprintf),
    TT_X(__stdio_common_vfprintf), TT_X(__stdio_common_vsprintf), TT_X(__stdio_common_vsprintf_s), TT_X(__stdio_common_vsnprintf_s),
    TT_X(__stdio_common_vfwprintf), TT_X(__stdio_common_vswprintf), TT_X(__stdio_common_vswprintf_s),
    TT_X(fputc), TT_X(putc), TT_X(putchar), TT_X(fputs), TT_X(puts), TT_X(fwrite), TT_X(fread), TT_X(fgetc), TT_X(getc), TT_X(getchar),
    TT_X(ungetc), TT_X(fgets), TT_X(fflush), TT_X(feof), TT_X(ferror), TT_X(clearerr), TT_X(fseek), TT_X(_fseeki64), TT_X(ftell),
    TT_X(_ftelli64), TT_X(rewind), TT_X(fgetpos), TT_X(fsetpos), TT_X(setvbuf), TT_X(setbuf), TT_X(_fileno), TT_X(_lock_file), TT_X(_unlock_file),
    TT_X(fopen), TT_X(_wfopen), TT_X(fopen_s), TT_X(_wfopen_s), TT_X(_fdopen), TT_X(freopen), TT_X(fclose), TT_X(tmpfile),
    TT_X(remove), TT_X(_wremove), TT_X(_unlink), TT_X(rename), TT_X(_wrename),
    TT_X(_open), TT_X(_wopen), TT_X(_close), TT_X(_read), TT_X(_write), TT_X(_lseek), TT_X(_lseeki64), TT_X(_isatty), TT_X(_setmode),
    TT_X(_dup), TT_X(_dup2), TT_X(_access), TT_X(_waccess), TT_X(_mkdir), TT_X(_wmkdir), TT_X(_rmdir), TT_X(_chdir), TT_X(_getcwd),
    TT_X(_get_osfhandle), TT_X(_open_osfhandle), TT_X(_stat64), TT_X(_wstat64), TT_X(_fstat64),
    TT_X(_errno), TT_X(_get_errno), TT_X(_set_errno), TT_X(__doserrno), TT_X(_lock), TT_X(_unlock),
    TT_X(__getmainargs), TT_X(__wgetmainargs), TT_X(__set_app_type), TT_X(_set_app_type), TT_X(__setusermatherr), TT_X(_setusermatherr),
    TT_X(_initterm), TT_X(_initterm_e), TT_X(_amsg_exit), TT_X(__p__environ), TT_X(__p__wenviron), TT_X(__p__fmode), TT_X(__p__commode),
    TT_X(__p___argc), TT_X(__p___argv), TT_X(__p___wargv), TT_X(__p__acmdln), TT_X(__p__wcmdln),
    TT_X(_configure_narrow_argv), TT_X(_configure_wide_argv), TT_X(_initialize_narrow_environment), TT_X(_initialize_wide_environment),
    TT_X(_get_initial_narrow_environment), TT_X(_get_initial_wide_environment), TT_X(_set_fmode), TT_X(_get_fmode), TT_X(_set_new_mode),
    TT_X(_set_error_mode), TT_X(_set_abort_behavior), TT_X(_pipe), TT_X(_wspawnv), TT_X(_wspawnve), TT_X(_wspawnvp), TT_X(_wspawnvpe), TT_X(_spawnv),
    TT_X(_spawnve), TT_X(_spawnvp), TT_X(_spawnvpe), TT_X(_spawnl), TT_X(_spawnlp), TT_X(_cwait), TT_X(_commit), TT_X(_chmod), TT_X(_wchmod), TT_X(_umask), TT_X(_set_invalid_parameter_handler), TT_X(_get_invalid_parameter_handler), TT_X(_invalid_parameter), TT_X(_invalid_parameter_noinfo), TT_X(_invalid_parameter_noinfo_noreturn),
    TT_X(_invoke_watson), TT_X(_crt_debugger_hook), TT_X(_controlfp), TT_X(_controlfp_s), TT_X(_fpreset), TT_X(_clearfp), TT_X(_statusfp),
    TT_X(_fpclass), TT_X(_isnan), TT_X(_finite),
    TT_X(_onexit), TT_X(atexit), TT_X(_crt_atexit), TT_X(_crt_at_quick_exit), TT_X(_cexit), TT_X(_c_exit), TT_X(exit), TT_X(_exit),
    TT_X(quick_exit), TT_X(abort), TT_X(terminate), TT_X(_initialize_onexit_table), TT_X(_register_onexit_function),
    TT_X(_execute_onexit_table), TT_X(_register_thread_local_exe_atexit_callback), TT_X(_seh_filter_exe), TT_X(_seh_filter_dll),
    TT_X(signal), TT_X(raise), TT_X(__pxcptinfoptrs),
    TT_X(malloc), TT_X(calloc), TT_X(realloc), TT_X(free), TT_X(_msize), TT_X(_recalloc), TT_X(_expand),
    TT_X(_aligned_malloc), TT_X(_aligned_free), TT_X(_aligned_realloc), TT_X(_aligned_msize),
    TT_X(_malloc_base), TT_X(_free_base), TT_X(_calloc_base), TT_X(_realloc_base), TT_X(_callnewh), TT_X(_query_new_mode), TT_X(_heapchk), TT_X(_resetstkoflw),
    TT_X(memcpy), TT_X(memmove), TT_X(memset), TT_X(memcmp), TT_X(memchr), TT_X(memcpy_s), TT_X(memmove_s), TT_X(_memicmp),
    TT_X(strlen), TT_X(strnlen), TT_X(strcmp), TT_X(strncmp), TT_X(_stricmp), TT_X(_strnicmp), { "_strcmpi", (void *)tt__stricmp },
    { "stricmp", (void *)tt__stricmp }, { "strcasecmp", (void *)tt__stricmp }, { "strncasecmp", (void *)tt__strnicmp },
    TT_X(strcpy), TT_X(strncpy), TT_X(strcat), TT_X(strncat), TT_X(strcpy_s), TT_X(strcat_s), TT_X(strncpy_s), TT_X(strncat_s),
    TT_X(strchr), TT_X(strrchr), TT_X(strstr), TT_X(strpbrk), TT_X(strspn), TT_X(strcspn), TT_X(strtok), TT_X(strtok_s), TT_X(_strdup),
    { "strdup", (void *)tt__strdup }, TT_X(_strlwr), TT_X(_strupr), TT_X(_strlwr_s), TT_X(_strrev), TT_X(strerror), TT_X(strerror_s),
    TT_X(tolower), TT_X(toupper), TT_X(_tolower), TT_X(_toupper), TT_X(isalpha), TT_X(isdigit), TT_X(isalnum), TT_X(isspace), TT_X(isupper),
    TT_X(islower), TT_X(isxdigit), TT_X(ispunct), TT_X(isprint), TT_X(isgraph), TT_X(iscntrl), TT_X(isblank), TT_X(_isctype),
    { "_pctype", (void *)&ctype_ptr },
    TT_X(strtol), TT_X(strtoul), TT_X(_strtoi64), TT_X(_strtoui64), TT_X(strtoll), TT_X(strtoull), TT_X(strtod), TT_X(strtof), TT_X(atof),
    TT_X(atoi), TT_X(atol), TT_X(atoll), TT_X(_atoi64), TT_X(_itoa), TT_X(_ltoa), TT_X(_ultoa), TT_X(_i64toa), TT_X(_ui64toa), TT_X(_itoa_s),
    TT_X(abs), TT_X(labs), TT_X(llabs), TT_X(_abs64), TT_X(div), TT_X(ldiv), TT_X(srand), TT_X(rand), TT_X(rand_s),
    TT_X(getenv), TT_X(getenv_s), TT_X(_dupenv_s), TT_X(_wgetenv), TT_X(_putenv), TT_X(_putenv_s),
    TT_X(qsort), TT_X(qsort_s), TT_X(bsearch),
    { "wcslen", (void *)tt_crt_wcslen }, TT_X(wcsnlen), TT_X(wcscmp), TT_X(wcsncmp), TT_X(_wcsicmp), TT_X(_wcsnicmp), TT_X(wcscpy), TT_X(wcsncpy), TT_X(wcscat), TT_X(wcsncat),
    TT_X(wcscpy_s), TT_X(wcscat_s), TT_X(wcsncpy_s), TT_X(wcschr), TT_X(wcsrchr), TT_X(wcsstr), TT_X(wcspbrk), TT_X(wcsspn), TT_X(wcscspn),
    TT_X(_wcsdup), TT_X(wcstok), TT_X(wcstok_s),
    TT_X(wmemcpy), TT_X(wmemmove), TT_X(wmemset), TT_X(wmemcmp), TT_X(wmemchr),
    TT_X(iswspace), TT_X(iswdigit), TT_X(iswalpha), TT_X(iswalnum), TT_X(iswupper), TT_X(iswlower), TT_X(iswxdigit), TT_X(iswpunct),
    TT_X(iswprint), TT_X(iswgraph), TT_X(iswcntrl), TT_X(iswblank), TT_X(iswascii), TT_X(__isascii), { "isascii", (void *)tt___isascii }, TT_X(iswctype), TT_X(is_wctype), TT_X(wctype), TT_X(wcstol), TT_X(wcstoul), TT_X(_wcstoi64), TT_X(wcstod), TT_X(_wtoi), TT_X(_wtol), TT_X(_wtof),
    TT_X(wcstombs), TT_X(mbstowcs), TT_X(mbtowc), TT_X(_mbtowc_l), TT_X(_mblen_l), TT_X(_mbstowcs_l), TT_X(_wcstombs_l), TT_X(_wctomb_l), TT_X(wctomb), TT_X(mbrtowc), TT_X(wcrtomb), TT_X(mbrlen), TT_X(mblen), TT_X(mbsrtowcs),
    TT_X(wcsrtombs), TT_X(btowc), TT_X(wctob), TT_X(fputwc), TT_X(fputws), TT_X(_putws), TT_X(fgetwc), TT_X(fgetws),
    /* msvcrt.dll's names without a size take 32-bit times on x86 (bug: they were the 64-bit functions
     * there, and time(&t32) wrote 8 bytes) */
    TT_X(_time64), TT_X(_time32), { "time", TT_64 ? (void *)tt__time64 : (void *)tt__time32 }, TT_X(clock), TT_X(_localtime64), TT_X(_gmtime64),
    TT_X(_gmtime64_s), TT_X(_localtime32), { "localtime", TT_64 ? (void *)tt__localtime64 : (void *)tt__localtime32 },
    { "gmtime", TT_64 ? (void *)tt__gmtime64 : (void *)tt__gmtime32 }, { "gmtime_s", TT_64 ? (void *)tt__gmtime64_s : (void *)tt__gmtime32_s },
    TT_X(_gmtime32), TT_X(_gmtime32_s), TT_X(_mktime32), TT_X(_mkgmtime32), TT_X(wcsftime), TT_X(asctime), TT_X(asctime_s),
    TT_X(_wasctime), TT_X(_wasctime_s), TT_X(_ctime64), TT_X(_ctime32), { "ctime", TT_64 ? (void *)tt__ctime64 : (void *)tt__ctime32 },
    TT_X(_wctime64), TT_X(_wctime32), { "_wctime", TT_64 ? (void *)tt__wctime64 : (void *)tt__wctime32 }, TT_X(_ctime64_s), TT_X(_ctime32_s),
    TT_X(_wctime64_s), TT_X(_wctime32_s), { "ctime_s", TT_64 ? (void *)tt__ctime64_s : (void *)tt__ctime32_s },
    TT_X(_mktime64), { "mktime", TT_64 ? (void *)tt__mktime64 : (void *)tt__mktime32 }, TT_X(_mkgmtime64),
    { "_mkgmtime", TT_64 ? (void *)tt__mkgmtime64 : (void *)tt__mkgmtime32 }, TT_X(strftime), TT_X(_tzset), TT_X(_timespec64_get),
    TT_M(sin), TT_M(cos), TT_M(tan), TT_M(asin), TT_M(acos), TT_M(atan), TT_M(sinh), TT_M(cosh), TT_M(tanh), TT_M(asinh), TT_M(acosh), TT_M(atanh),
    TT_M(exp), TT_M(exp2), TT_M(expm1), TT_M(log), TT_M(log10), TT_M(log2), TT_M(log1p), TT_M(sqrt), TT_M(cbrt), TT_M(floor), TT_M(ceil),
    TT_M(round), TT_M(trunc), TT_M(fabs), TT_M(rint), TT_M(nearbyint), TT_M(erf), TT_M(erfc), TT_M(tgamma), TT_M(lgamma), TT_M(logb),
    TT_M(pow), TT_M(atan2), TT_M(fmod), TT_M(hypot), TT_M(fmin), TT_M(fmax), TT_M(copysign), TT_M(remainder), TT_M(nextafter), TT_M(fdim),
    TT_M(sinf), TT_M(cosf), TT_M(tanf), TT_M(asinf), TT_M(acosf), TT_M(atanf), TT_M(expf), TT_M(exp2f), TT_M(logf), TT_M(log10f), TT_M(log2f),
    TT_M(sqrtf), TT_M(floorf), TT_M(ceilf), TT_M(roundf), TT_M(truncf), TT_M(fabsf), TT_M(sinhf), TT_M(coshf), TT_M(tanhf), TT_M(cbrtf), TT_M(rintf),
    TT_M(powf), TT_M(atan2f), TT_M(fmodf), TT_M(hypotf), TT_M(fminf), TT_M(fmaxf), TT_M(copysignf),
    TT_X(ldexp), TT_X(frexp), TT_X(modf), TT_X(modff), TT_X(ldexpf), TT_X(frexpf), TT_X(fma), TT_X(fmaf), TT_X(lround), TT_X(lrint),
    TT_X(llround), TT_X(llrint), TT_X(lroundf), TT_X(lrintf), TT_X(_copysign), TT_X(_chgsign), TT_X(_hypot), TT_X(_hypotf), TT_X(_logb), TT_X(_nextafter),
    TT_X(_dclass), TT_X(_fdclass), TT_X(_dsign), TT_X(_fdsign), { "_ldclass", (void *)tt__dclass }, { "_ldsign", (void *)tt__dsign },
    TT_X(_dtest), TT_X(_fdtest), { "_ldtest", (void *)tt__dtest }, TT_X(_dpcomp), TT_X(_fdpcomp), { "_ldpcomp", (void *)tt__dpcomp }, { "_HUGE", (void *)&crt_huge },
    TT_X(_rotl), TT_X(_rotr), TT_X(_rotl64), TT_X(_byteswap_ushort), TT_X(_byteswap_ulong), TT_X(_byteswap_uint64),
    TT_X(_getpid), TT_X(_getdrive), TT_X(system), TT_X(_sleep), TT_X(_fullpath), TT_X(_splitpath), TT_X(_splitpath_s),
    TT_X(_Znwm), TT_X(_ZdlPv),
    { "__initenv", (void *)&crt_initenv }, { "__winitenv", (void *)&crt_winitenv }, { "_environ", (void *)&crt_environ },
    { "_wenviron", (void *)&crt_wenviron }, { "_fmode", (void *)&crt_fmode }, { "_commode", (void *)&crt_commode },
    { "__argc", (void *)&crt_argc }, { "__argv", (void *)&crt_argv }, { "__wargv", (void *)&crt_wargv },
    { "_acmdln", (void *)&crt_acmdln }, { "_wcmdln", (void *)&crt_wcmdln }, { "_dummy_p", (void *)tt___p__dummy })

/* ---- msvcrt.dll extras used by mingw-built games (Godot) ---- */
/* sharing flags (_SH_DENYRW ...) have no POSIX equivalent; Windows apps use them on their own files */
static CDECL void *tt__fsopen(const char *p, const char *m, int sh) { (void)sh; return tt_fopen(p, m); }
static CDECL void *tt__wfsopen(const WCHAR *p, const WCHAR *m, int sh) { (void)sh; return tt__wfopen(p, m); }
static CDECL WCHAR *tt__wgetcwd(WCHAR *b, int n)
{
    char *a = tt__getcwd(NULL, 0);
    if (!a) return NULL;
    WCHAR *w = tt_u2w(a, -1); free(a);
    if (!b) return w;                                        /* caller frees (malloc) */
    size_t l = tt_wcslen(w);
    if ((int)l + 1 > n) { free(w); errno = ERANGE; return NULL; }
    memcpy(b, w, (l + 1) * 2); free(w);
    return b;
}
static CDECL int tt__wchdir(const WCHAR *p) { char *a = tt_w2u(p, -1); int r = tt__chdir(a); free(a); return r; }
/* msvcrt x64 _fstat: struct _stat64i32 (32-bit size, 64-bit times), 48 bytes */
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; int32_t st_size; ms_i64 st_atime_, st_mtime_, st_ctime_; } ms_stat64i32;
static_assert(sizeof(ms_stat64i32) == 48, "struct _stat64i32");
static_assert(sizeof(ms_stat64i32) == 48);
static CDECL int tt__fstat64i32(int fd, ms_stat64i32 *m)
{
    ms_stat64 s;
    int r = tt__fstat64(fd, &s);
    if (r) return r;
    m->st_dev = s.st_dev; m->st_ino = s.st_ino; m->st_mode = s.st_mode; m->st_nlink = s.st_nlink; m->st_uid = s.st_uid;
    m->st_gid = s.st_gid; m->st_rdev = s.st_rdev; m->st_size = (int32_t)s.st_size;
    m->st_atime_ = s.st_atime_; m->st_mtime_ = s.st_mtime_; m->st_ctime_ = s.st_ctime_;
    return 0;
}
static CDECL void tt_perror(const char *s) { if (s && *s) fprintf(stderr, "%s: %s\n", s, strerror(errno)); else fprintf(stderr, "%s\n", strerror(errno)); }
/* _vsnprintf_s(buf, size, count, fmt, args): count _TRUNCATE (-1) truncates; otherwise output
 * that does not fit in min(count, size - 1) is an error with buf emptied */
static CDECL int tt__vsnprintf_s(char *buf, size_t size, size_t count, const char *fmt, uint64_t *args)
{
    if (!buf || !size || !fmt) { errno = EINVAL; return -1; }
    size_t n; char *s = format_a(fmt, args, &n);
    size_t lim = count == (size_t)-1 ? size - 1 : (count < size - 1 ? count : size - 1);
    int r;
    if (n <= lim) { memcpy(buf, s, n); buf[n] = 0; r = (int)n; }
    else if (count == (size_t)-1 || count < size) { memcpy(buf, s, lim); buf[lim] = 0; r = -1; }
    else { buf[0] = 0; errno = ERANGE; r = -1; }
    free(s);
    return r;
}
static CDECL int tt_freopen_s(void **out, const char *p, const char *m, void *f) { void *r = tt_freopen(p, m, f); if (out) *out = r; return r ? 0 : errno; }
static int crt_maxstdio = 512;
static CDECL int tt__getmaxstdio(void) { return crt_maxstdio; }
static CDECL int tt__setmaxstdio(int n) { if (n < 20 || n > 8192) { errno = EINVAL; return -1; } return crt_maxstdio = n; }
static CDECL int tt__chsize(int fd, long size) { return ftruncate(fd, size) == 0 ? 0 : (errno = EACCES, -1); }
static CDECL int tt__chsize_s(int fd, int64_t size) { return ftruncate(fd, size) == 0 ? 0 : errno; }
/* timezone data: _timezone is seconds west of UTC, _tzname the standard/daylight names */
static long crt_timezone, crt_dstbias = -3600; static int crt_daylight;
static char crt_tzname0[64] = "UTC", crt_tzname1[64] = "UTC"; static char *crt_tzname[2] = { crt_tzname0, crt_tzname1 };
__attribute__((constructor)) static void crt_tz_init(void)
{
    tzset();
    crt_timezone = timezone; crt_daylight = daylight;
    snprintf(crt_tzname0, sizeof crt_tzname0, "%s", tzname[0]); snprintf(crt_tzname1, sizeof crt_tzname1, "%s", tzname[1]);
}
static CDECL long *tt___p__timezone(void) { return &crt_timezone; }
static CDECL int *tt___p__daylight(void) { return &crt_daylight; }
static CDECL char **tt___p__tzname(void) { return crt_tzname; }

TT_EXPORTS("msvcrt", crt_games,
    TT_X(_fsopen), TT_X(_wfsopen), TT_X(_wgetcwd), TT_X(_wchdir), TT_X(_fstat64i32),
    TT_X(perror), TT_X(_vsnprintf_s), TT_X(freopen_s), TT_X(_getmaxstdio), TT_X(_setmaxstdio),
    TT_X(_chsize), TT_X(_chsize_s), { "_timezone", (void *)&crt_timezone }, { "_daylight", (void *)&crt_daylight },
    { "_dstbias", (void *)&crt_dstbias }, { "_tzname", (void *)crt_tzname }, { "__p__timezone", (void *)tt___p__timezone },
    { "__p__daylight", (void *)tt___p__daylight }, { "__p__tzname", (void *)tt___p__tzname })

/* ---- directory enumeration: _findfirst/_findnext/_findclose in all struct layouts ----
 * msvcrt's _findfirst/_wfindfirst use 64-bit times with a 32-bit size on x64 and 32-bit times on x86
 * (bug: x86 got the 64-bit times layout and programs read garbage times); the UCRT exports
 * every combination explicitly. All are built on FindFirstFileW. */
typedef struct { DWORD dwFileAttributes; DWORD ftC[2], ftA[2], ftW[2]; DWORD nFileSizeHigh, nFileSizeLow, r0, r1; WCHAR cFileName[260]; WCHAR cAlternateFileName[14]; DWORD x[3]; } crt_wfd;
typedef HANDLE (WINAPI *FindFirstFileW_fn)(const WCHAR *, crt_wfd *);
typedef BOOL (WINAPI *FindNextFileW_fn)(HANDLE, crt_wfd *);
typedef BOOL (WINAPI *FindClose_fn)(HANDLE);
enum find_layout { F32, F32I64, F64I32, F64 };
struct find_fields { unsigned attrib; int64_t tc, ta, tw; uint64_t size; const WCHAR *name; };
/* write one entry into the caller's struct; wide selects the name type */
static void find_store(void *out, find_layout L, bool wide, const find_fields &f)
{
    uint8_t *p = (uint8_t *)out;
    *(unsigned *)p = f.attrib;
    size_t name_off;
    switch (L) {
    case F32: *(int32_t *)(p + 4) = (int32_t)f.tc; *(int32_t *)(p + 8) = (int32_t)f.ta; *(int32_t *)(p + 12) = (int32_t)f.tw; *(uint32_t *)(p + 16) = (uint32_t)f.size; name_off = 20; break;
    case F32I64: *(int32_t *)(p + 4) = (int32_t)f.tc; *(int32_t *)(p + 8) = (int32_t)f.ta; *(int32_t *)(p + 12) = (int32_t)f.tw; *(uint64_t *)(p + 16) = f.size; name_off = 24; break;
    case F64I32: *(int64_t *)(p + 8) = f.tc; *(int64_t *)(p + 16) = f.ta; *(int64_t *)(p + 24) = f.tw; *(uint32_t *)(p + 32) = (uint32_t)f.size; name_off = 36; break;
    default: *(int64_t *)(p + 8) = f.tc; *(int64_t *)(p + 16) = f.ta; *(int64_t *)(p + 24) = f.tw; *(uint64_t *)(p + 32) = f.size; name_off = 40; break;
    }
    if (wide) { size_t n = tt_wcslen(f.name); if (n > 259) n = 259; memcpy(p + name_off, f.name, n * 2); ((WCHAR *)(p + name_off))[n] = 0; }
    else { char *u = tt_w2u(f.name, -1); snprintf((char *)(p + name_off), 260, "%s", u); free(u); }
}
static void find_fill(void *out, find_layout L, bool wide, const crt_wfd &w)
{
    find_fields f;
    f.attrib = w.dwFileAttributes & 0x37;    /* _A_RDONLY|HIDDEN|SYSTEM|SUBDIR|ARCH */
    f.tc = ft_to_time(w.ftC); f.ta = ft_to_time(w.ftA); f.tw = ft_to_time(w.ftW);
    f.size = ((uint64_t)w.nFileSizeHigh << 32) | w.nFileSizeLow;
    f.name = w.cFileName;
    find_store(out, L, wide, f);
}
static intptr_t find_first(const WCHAR *spec, void *out, find_layout L, bool wide)
{
    static FindFirstFileW_fn ff = (FindFirstFileW_fn)tt_builtin_lookup("kernel32", "FindFirstFileW");
    crt_wfd w;
    HANDLE h = ff(spec, &w);
    if (h == (HANDLE)(LONG_PTR)-1) { errno = ENOENT; return -1; }
    find_fill(out, L, wide, w);
    return (intptr_t)h;
}
static int find_next(intptr_t h, void *out, find_layout L, bool wide)
{
    static FindNextFileW_fn fn = (FindNextFileW_fn)tt_builtin_lookup("kernel32", "FindNextFileW");
    crt_wfd w;
    if (h == -1 || !fn((HANDLE)h, &w)) { errno = ENOENT; return -1; }
    find_fill(out, L, wide, w);
    return 0;
}
static CDECL int tt__findclose(intptr_t h)
{
    static FindClose_fn fc = (FindClose_fn)tt_builtin_lookup("kernel32", "FindClose");
    if (h == -1 || !fc((HANDLE)h)) { errno = ENOENT; return -1; }
    return 0;
}
#define FIND_PAIR(suffix, layout)                                                                                         \
    static CDECL intptr_t tt__findfirst##suffix(const char *s, void *o) { WCHAR *w = tt_u2w(s, -1); intptr_t r = find_first(w, o, layout, false); free(w); return r; } \
    static CDECL int tt__findnext##suffix(intptr_t h, void *o) { return find_next(h, o, layout, false); }               \
    static CDECL intptr_t tt__wfindfirst##suffix(const WCHAR *s, void *o) { return find_first(s, o, layout, true); }    \
    static CDECL int tt__wfindnext##suffix(intptr_t h, void *o) { return find_next(h, o, layout, true); }
FIND_PAIR(32, F32)
FIND_PAIR(32i64, F32I64)
FIND_PAIR(64i32, F64I32)
FIND_PAIR(64, F64)

/* ---- assorted UCRT/msvcrt entry points ---- */
/* __dllonexit(fn, &begin, &end): the onexit table of a DLL linked against the old msvcrt */
typedef void (CDECL *onexit_fn)(void);
static CDECL onexit_fn tt___dllonexit(onexit_fn fn, onexit_fn **begin, onexit_fn **end)
{
    if (!fn || !begin || !end) return NULL;
    size_t n = *begin ? (size_t)(*end - *begin) : 0;
    onexit_fn *t = (onexit_fn *)tt_heap_realloc(*begin, (n + 1) * sizeof *t, false);
    if (!t) return NULL;
    t[n] = fn; *begin = t; *end = t + n + 1;
    return fn;
}
static CDECL WCHAR *tt__wfullpath(WCHAR *buf, const WCHAR *path, size_t n)
{
    typedef DWORD (WINAPI *gfpn_fn)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static gfpn_fn gfpn = (gfpn_fn)tt_builtin_lookup("kernel32", "GetFullPathNameW");
    WCHAR dot[] = { '.', 0 };
    if (!path || !*path) path = dot;
    DWORD need = gfpn(path, 0, NULL, NULL);
    if (!need) { errno = ENOENT; return NULL; }
    if (!buf) { buf = (WCHAR *)tt_heap_alloc(need * sizeof(WCHAR), false); n = need; }   /* freed with free() */
    else if (n < need) { errno = ERANGE; return NULL; }
    gfpn(path, (DWORD)n, buf, NULL);
    return buf;
}
static CDECL int tt___lconv_init(void) { return 0; }
static CDECL void tt__lock_locales(void) {}
static CDECL void tt__unlock_locales(void) {}
/* the stream's buffer as the CRT sees it; Titania buffers in the host FILE, so it reads as empty */
static CDECL int tt__get_stream_buffer_pointers(void *f, char ***base, char ***ptr, int **count)
{
    if (!f) { errno = EINVAL; return EINVAL; }
    msFILE *m = (msFILE *)f;
    if (base) *base = &m->_base;
    if (ptr) *ptr = &m->_ptr;
    if (count) *count = &m->_cnt;
    return 0;
}
/* sys_errlist: the CRT's messages, which follow the C library errno values */
static int crt_sys_nerr = 44;
static char *crt_sys_errlist[44];
__attribute__((constructor)) static void crt_errlist_init(void)
{
    static const char *const msgs[44] = { "No error", "Operation not permitted", "No such file or directory", "No such process",
        "Interrupted function call", "Input/output error", "No such device or address", "Arg list too long", "Exec format error",
        "Bad file descriptor", "No child processes", "Resource temporarily unavailable", "Not enough space", "Permission denied",
        "Bad address", "Unknown error", "Resource device", "File exists", "Improper link", "No such device", "Not a directory",
        "Is a directory", "Invalid argument", "Too many open files in system", "Too many open files", "Inappropriate I/O control operation",
        "Unknown error", "File too large", "No space left on device", "Invalid seek", "Read-only file system", "Too many links",
        "Broken pipe", "Domain error", "Result too large", "Unknown error", "Resource deadlock avoided", "Unknown error",
        "Filename too long", "No locks available", "Function not implemented", "Directory not empty", "Illegal byte sequence", "Unknown error" };
    for (int i = 0; i < 44; i++) crt_sys_errlist[i] = (char *)msgs[i];
}
static CDECL int *tt___sys_nerr(void) { return &crt_sys_nerr; }
static CDECL char **tt___sys_errlist(void) { return crt_sys_errlist; }
/* lpCmdLine as WinMain receives it: the command line after the program name */
template <class C> static C *after_program(C *s)
{
    if (!s) return s;
    bool q = false;
    while (*s && (q || (*s != ' ' && *s != '\t'))) { if (*s == '"') q = !q; s++; }
    while (*s == ' ' || *s == '\t') s++;
    return s;
}
static CDECL WCHAR *tt__get_wide_winmain_command_line(void) { return after_program(tt_cmdline_w); }
static CDECL char *tt__get_narrow_winmain_command_line(void) { return after_program(tt_cmdline_a); }
/* FLT_ROUNDS: 0 toward zero, 1 nearest, 2 up, 3 down */
static CDECL int tt___fpe_flt_rounds(void)
{
    switch (fegetround()) { case FE_TOWARDZERO: return 0; case FE_UPWARD: return 2; case FE_DOWNWARD: return 3; default: return 1; }
}
static CDECL int tt__wputenv_s(const WCHAR *n, const WCHAR *v)
{
    if (!n || !v) { errno = EINVAL; return EINVAL; }
    char *a = tt_w2u(n, -1), *b = tt_w2u(v, -1);
    int r = tt__putenv_s(a, b); free(a); free(b);
    return r;
}
static CDECL int tt__wputenv(const WCHAR *s) { char *a = tt_w2u(s, -1); int r = tt__putenv(a); free(a); return r; }

TT_EXPORTS("msvcrt", crt_find,
    TT_X(_findfirst32), TT_X(_findnext32), TT_X(_wfindfirst32), TT_X(_wfindnext32), TT_X(_findfirst32i64), TT_X(_findnext32i64),
    TT_X(_wfindfirst32i64), TT_X(_wfindnext32i64), TT_X(_findfirst64i32), TT_X(_findnext64i32), TT_X(_wfindfirst64i32),
    TT_X(_wfindnext64i32), TT_X(_findfirst64), TT_X(_findnext64), TT_X(_wfindfirst64), TT_X(_wfindnext64), TT_X(_findclose),
    /* msvcrt.dll names: _finddata_t = 64-bit times (x86: 32-bit), 32-bit size; *i64 = 64-bit size */
    { "_findfirst", TT_64 ? (void *)tt__findfirst64i32 : (void *)tt__findfirst32 }, { "_findnext", TT_64 ? (void *)tt__findnext64i32 : (void *)tt__findnext32 },
    { "_wfindfirst", TT_64 ? (void *)tt__wfindfirst64i32 : (void *)tt__wfindfirst32 }, { "_wfindnext", TT_64 ? (void *)tt__wfindnext64i32 : (void *)tt__wfindnext32 },
    { "_findfirsti64", TT_64 ? (void *)tt__findfirst64 : (void *)tt__findfirst32i64 }, { "_findnexti64", TT_64 ? (void *)tt__findnext64 : (void *)tt__findnext32i64 },
    { "_wfindfirsti64", TT_64 ? (void *)tt__wfindfirst64 : (void *)tt__wfindfirst32i64 }, { "_wfindnexti64", TT_64 ? (void *)tt__wfindnext64 : (void *)tt__wfindnext32i64 },
    TT_X(__dllonexit), TT_X(_wfullpath), TT_X(__lconv_init), TT_X(_lock_locales), TT_X(_unlock_locales),
    TT_X(_get_stream_buffer_pointers), TT_X(__sys_nerr), TT_X(__sys_errlist), { "_sys_nerr", (void *)&crt_sys_nerr },
    { "_sys_errlist", (void *)crt_sys_errlist }, TT_X(_get_wide_winmain_command_line), TT_X(_get_narrow_winmain_command_line),
    TT_X(__fpe_flt_rounds), TT_X(_wputenv_s), TT_X(_wputenv))

/* ---- UCRT accessors for the timezone globals (the UCRT exports functions, not data) ---- */
static CDECL long *tt___timezone(void) { return &crt_timezone; }
static CDECL int *tt___daylight(void) { return &crt_daylight; }
static CDECL long *tt___dstbias(void) { return &crt_dstbias; }
static CDECL char **tt___tzname(void) { return crt_tzname; }
static CDECL int tt__get_timezone(long *v) { if (!v) return EINVAL; *v = crt_timezone; return 0; }
static CDECL int tt__get_daylight(int *v) { if (!v) return EINVAL; *v = crt_daylight; return 0; }
static CDECL int tt__get_dstbias(long *v) { if (!v) return EINVAL; *v = crt_dstbias; return 0; }
static CDECL int tt__get_tzname(size_t *ret, char *buf, size_t n, int i)
{
    if (i < 0 || i > 1 || (!buf && n) || !ret) return EINVAL;
    size_t l = strlen(crt_tzname[i]) + 1;
    *ret = l;
    if (!buf) return 0;
    if (n < l) return ERANGE;
    memcpy(buf, crt_tzname[i], l);
    return 0;
}
/* per-thread invalid parameter handlers (the handler is never called: Titania's CRT reports errors through errno) */
static thread_local void *crt_tl_ip_handler;
extern "C" void *tt_crt_tl_ip_handler(void) { return crt_tl_ip_handler; }
static CDECL void *tt__set_thread_local_invalid_parameter_handler(void *h) { void *o = crt_tl_ip_handler; crt_tl_ip_handler = h; return o; }
static CDECL void *tt__get_thread_local_invalid_parameter_handler(void) { return crt_tl_ip_handler; }
TT_EXPORTS("msvcrt", crt_tz_ucrt,
    TT_X(__timezone), TT_X(__daylight), TT_X(__dstbias), TT_X(__tzname), TT_X(_get_timezone), TT_X(_get_daylight),
    TT_X(_get_dstbias), TT_X(_get_tzname), TT_X(_set_thread_local_invalid_parameter_handler),
    TT_X(_get_thread_local_invalid_parameter_handler))

/* The old msvcrt putc/getc macros work on FILE::_cnt/_ptr and call these when the count runs out.
 * Titania never buffers in the FILE struct (_cnt stays 0), so every macro call lands here. */
static CDECL int tt__flsbuf(int c, void *f) { return tt_fputc(c & 0xff, f); }
static CDECL int tt__filbuf(void *f) { return tt_fgetc(f); }
TT_EXPORTS("msvcrt", crt_macro_buf, TT_X(_flsbuf), TT_X(_filbuf))

/* _snprintf_s family: at most min(count, size - 1) characters. count == _TRUNCATE: cut to fit,
 * return -1 when cut. Otherwise output that fits neither count nor the buffer empties the
 * buffer and sets ERANGE (the invalid-parameter path, without calling a handler). */
template <class C> static int copy_secure(C *buf, size_t size, size_t count, const C *s, size_t n)
{
    if (!buf || !size) { errno = EINVAL; return -1; }
    const size_t TRUNC = (size_t)-1;
    if (count != TRUNC && count < size) {
        size_t k = n < count ? n : count;
        memcpy(buf, s, k * sizeof(C)); buf[k] = 0;
        return n <= count ? (int)n : -1;
    }
    if (n < size) { memcpy(buf, s, (n + 1) * sizeof(C)); return (int)n; }
    if (count == TRUNC) { memcpy(buf, s, (size - 1) * sizeof(C)); buf[size - 1] = 0; return -1; }
    buf[0] = 0; errno = ERANGE;
    return -1;
}
static CDECL int tt__vsnwprintf_s(WCHAR *buf, size_t size, size_t count, const WCHAR *fmt, uint64_t *args)
{ size_t n; WCHAR *w = format_w(fmt, args, &n); int r = copy_secure(buf, size, count, w, n); free(w); return r; }
static CDECL int tt__snwprintf_s(WCHAR *buf, size_t size, size_t count, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = tt__vsnwprintf_s(buf, size, count, fmt, args); VA_END(); return r; }
static CDECL int tt__snprintf_s(char *buf, size_t size, size_t count, const char *fmt, ...) { VA_BEGIN(fmt); int r = tt__vsnprintf_s(buf, size, count, fmt, args); VA_END(); return r; }
static CDECL int tt__scwprintf(const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = tt__vscwprintf(fmt, args); VA_END(); return r; }
static CDECL int tt___stdio_common_vsnwprintf_s(uint64_t opt, WCHAR *buf, size_t size, size_t count, const WCHAR *fmt, void *loc, uint64_t *args)
{ (void)opt; use_loc ul_(loc); return tt__vsnwprintf_s(buf, size, count, fmt, args); }
TT_EXPORTS("msvcrt", crt_secure_printf, TT_X(_vsnwprintf_s), TT_X(_snwprintf_s), TT_X(_snprintf_s), TT_X(_scwprintf), TT_X(__stdio_common_vsnwprintf_s))

/* more of the integer/float conversion family; the locale only matters to the floating-point
 * forms (its decimal point) */
WIDE_CONV(tt__wcstoui64, uint64_t, strtoull)
static CDECL int64_t tt__wtoi64(const WCHAR *s) { return tt__wcstoi64(s, NULL, 10); }
static CDECL float tt_wcstof(const WCHAR *s, WCHAR **e) { return (float)tt_wcstod(s, e); }
static CDECL int64_t tt__wcstoi64_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt__wcstoi64(s, e, b); }
static CDECL uint64_t tt__wcstoui64_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt__wcstoui64(s, e, b); }
static CDECL LONG tt__wcstol_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt_wcstol(s, e, b); }
static CDECL ULONG tt__wcstoul_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt_wcstoul(s, e, b); }
static CDECL double tt__wcstod_l(const WCHAR *s, WCHAR **e, void *l) { return wcstod_l(s, e, l); }
static CDECL int64_t tt__strtoi64_l(const char *s, char **e, int b, void *l) { (void)l; return strtoll(s, e, b); }
static CDECL uint64_t tt__strtoui64_l(const char *s, char **e, int b, void *l) { (void)l; return strtoull(s, e, b); }
static CDECL LONG tt__strtol_l(const char *s, char **e, int b, void *l) { (void)l; return tt_strtol(s, e, b); }
static CDECL ULONG tt__strtoul_l(const char *s, char **e, int b, void *l) { (void)l; return tt_strtoul(s, e, b); }
TT_EXPORTS("msvcrt", crt_conv_more,
    TT_X(_wcstoui64), { "wcstoull", (void *)tt__wcstoui64 }, { "wcstoll", (void *)tt__wcstoi64 }, TT_X(_wtoi64), TT_X(wcstof),
    TT_X(_wcstoi64_l), TT_X(_wcstoui64_l), TT_X(_wcstol_l), TT_X(_wcstoul_l), TT_X(_wcstod_l), TT_X(_strtoi64_l), TT_X(_strtoui64_l),
    TT_X(_strtol_l), TT_X(_strtoul_l))
