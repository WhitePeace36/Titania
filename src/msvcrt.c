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
#include "hc.h"
#include <math.h>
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

/* ------------------------------------------------------------------ FILE emulation */

typedef struct { char *_ptr; int _cnt; char *_base; int _flag; int _file; int _charbuf; int _bufsiz; char *_tmpfname; } msFILE;
_Static_assert(sizeof(msFILE) == 48, "msvcrt FILE is 48 bytes");
/* msvcrt's _FILEX: the FILE is followed by a CRITICAL_SECTION that mingw's _lock_file enters
 * directly for streams outside the 20-entry _iob array. Zeroed = unlocked. */
typedef struct { msFILE ms; uint8_t cs[40]; FILE *host; uint32_t magic; } msFILE_ext;
_Static_assert(offsetof(msFILE_ext, cs) == 0x30, "_FILEX lock offset");

#define IOB_ENTRIES 20
static msFILE iob[IOB_ENTRIES];
static FILE *host_std[3];

static FILE *H(void *p)
{
    msFILE *f = p;
    if (f >= iob && f < iob + IOB_ENTRIES) return (f - iob) < 3 ? host_std[f - iob] : NULL;
    msFILE_ext *e = p;
    return (e && e->magic == 0x46494C45) ? e->host : NULL;
}

__attribute__((constructor)) static void crt_init(void)
{
    host_std[0] = stdin; host_std[1] = stdout; host_std[2] = stderr;
    for (int i = 0; i < 3; i++) iob[i]._file = i;
}

void hc_crt_flush_all(void) { fflush(NULL); }

static WINAPI msFILE *hc___iob_func(void) { return iob; }
static WINAPI msFILE *hc___acrt_iob_func(unsigned i) { return i < IOB_ENTRIES ? &iob[i] : NULL; }

/* ------------------------------------------------------------------ printf engine */

typedef struct { char *buf; size_t len, cap; } sbuf;
static void sb_put(sbuf *s, const char *p, size_t n)
{
    if (s->len + n + 1 > s->cap) { s->cap = (s->len + n + 1) * 2 + 64; s->buf = realloc(s->buf, s->cap); }
    memcpy(s->buf + s->len, p, n); s->len += n; s->buf[s->len] = 0;
}

static size_t w16len_n(const WCHAR *w, int max) { size_t n = 0; while ((max < 0 || (int)n < max) && w[n]) n++; return n; }

/* wide: called from a wide function (%s means WCHAR*, %c means WCHAR) */
static void vformat(sbuf *out, const char *fmt, uint64_t *args, bool wide)
{
    if (!out->buf) { out->cap = 128; out->buf = malloc(out->cap); out->buf[0] = 0; }
    size_t written_base = out->len;
    for (const char *p = fmt; *p; ) {
        if (*p != '%') { const char *q = strchr(p, '%'); size_t n = q ? (size_t)(q - p) : strlen(p); sb_put(out, p, n); p += n; continue; }
        const char *start = p++;
        if (*p == '%') { sb_put(out, "%", 1); p++; continue; }
        char flags[8]; int nf = 0;
        while (strchr("-+ #0", *p) && nf < 6) flags[nf++] = *p++;
        flags[nf] = 0;
        int width = -1, prec = -1;
        if (*p == '*') { width = (int)(int32_t)*args++; p++; if (width < 0) { if (nf < 6) { flags[nf++] = '-'; flags[nf] = 0; } width = -width; } }
        else if (isdigit((unsigned char)*p)) { width = 0; while (isdigit((unsigned char)*p)) width = width * 10 + (*p++ - '0'); }
        if (*p == '.') {
            p++; prec = 0;
            if (*p == '*') { prec = (int)(int32_t)*args++; p++; }
            else while (isdigit((unsigned char)*p)) prec = prec * 10 + (*p++ - '0');
        }
        int size = 4;           /* bytes of integer argument */
        int lng = 0;            /* 1 = l/w (wide for c/s), 2 = h (narrow for c/s) */
        for (;;) {
            if (*p == 'h') { p++; if (*p == 'h') { p++; size = 1; } else size = 2; lng = 2; }
            else if (*p == 'l') { p++; if (*p == 'l') { p++; size = 8; } else { size = 4; lng = 1; } }
            else if (*p == 'w') { p++; lng = 1; }
            else if (*p == 'L') { p++; }
            else if (*p == 'I') { p++; if (p[0] == '6' && p[1] == '4') { p += 2; size = 8; } else if (p[0] == '3' && p[1] == '2') { p += 2; size = 4; } else size = 8; }
            else if (*p == 'z' || *p == 'j' || *p == 't') { p++; size = 8; }
            else break;
        }
        char conv = *p ? *p++ : 0;
        char spec[64], tmp[512];
        int sl = snprintf(spec, sizeof spec, "%%%s", flags);
        if (width >= 0) sl += snprintf(spec + sl, sizeof spec - sl, "%d", width);
        if (prec >= 0) sl += snprintf(spec + sl, sizeof spec - sl, ".%d", prec);
        switch (conv) {
        case 'd': case 'i': {
            int64_t v = (int64_t)*args++;
            if (size == 1) v = (int8_t)v; else if (size == 2) v = (int16_t)v; else if (size == 4) v = (int32_t)v;
            snprintf(spec + sl, sizeof spec - sl, "lld");
            int n = snprintf(tmp, sizeof tmp, spec, (long long)v); sb_put(out, tmp, n > (int)sizeof tmp - 1 ? sizeof tmp - 1 : (size_t)n);
            break;
        }
        case 'u': case 'x': case 'X': case 'o': {
            uint64_t v = *args++;
            if (size == 1) v = (uint8_t)v; else if (size == 2) v = (uint16_t)v; else if (size == 4) v = (uint32_t)v;
            snprintf(spec + sl, sizeof spec - sl, "ll%c", conv);
            int n = snprintf(tmp, sizeof tmp, spec, (unsigned long long)v); sb_put(out, tmp, n > (int)sizeof tmp - 1 ? sizeof tmp - 1 : (size_t)n);
            break;
        }
        case 'p': {
            uint64_t v = *args++;
            int n = snprintf(tmp, sizeof tmp, "%016llX", (unsigned long long)v);
            if (width > n) { char pad[256]; int k = width - n < 255 ? width - n : 255; memset(pad, ' ', k); if (strchr(flags, '-')) { sb_put(out, tmp, n); sb_put(out, pad, k); } else { sb_put(out, pad, k); sb_put(out, tmp, n); } }
            else sb_put(out, tmp, n);
            break;
        }
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
            union { uint64_t u; double d; } v = { *args++ };
            snprintf(spec + sl, sizeof spec - sl, "%c", conv);
            int n = snprintf(NULL, 0, spec, v.d);
            char *b = n < (int)sizeof tmp ? tmp : malloc(n + 1);
            snprintf(b, n + 1, spec, v.d); sb_put(out, b, n);
            if (b != tmp) free(b);
            break;
        }
        case 'c': case 'C': {
            bool w = (conv == 'C') ? !(lng == 2) : (lng == 1 || (wide && lng != 2));
            uint32_t c = (uint32_t)*args++;
            char cs[8]; int cl;
            if (w) { WCHAR wc = (WCHAR)c; cl = hc_utf16_to_utf8(&wc, 1, cs, 7); } else { cs[0] = (char)c; cl = 1; }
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
            void *ptr = (void *)(uintptr_t)*args++;
            char *s, *alloc = NULL;
            if (conv == 'Z' && ptr) {   /* ANSI_STRING / UNICODE_STRING */
                USHORT len = *(USHORT *)ptr; void *b = *(void **)((uint8_t *)ptr + 8);
                if (w) s = alloc = hc_w2u(b, len / 2); else { s = alloc = malloc(len + 1); memcpy(s, b, len); s[len] = 0; }
            } else if (!ptr) s = "(null)";
            else if (w) s = alloc = hc_w2u(ptr, (int)w16len_n(ptr, prec));
            else s = ptr;
            snprintf(spec + sl, sizeof spec - sl, "s");
            int n = snprintf(NULL, 0, spec, s);
            char *b = n < (int)sizeof tmp ? tmp : malloc(n + 1);
            snprintf(b, n + 1, spec, s); sb_put(out, b, n);
            if (b != tmp) free(b);
            free(alloc);
            break;
        }
        case 'n': {
            void *ptr = (void *)(uintptr_t)*args++;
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
    char *f8 = hc_w2u(fmt, -1);
    sbuf s = { 0 };
    vformat(&s, f8, args, true);
    free(f8);
    WCHAR *w = hc_u2w(s.buf, (int)s.len);
    *wlen = hc_wcslen(w);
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

#define VA_BEGIN(last) __builtin_ms_va_list ap_; __builtin_ms_va_start(ap_, last); uint64_t *args = (uint64_t *)ap_
#define VA_END() __builtin_ms_va_end(ap_)

static WINAPI int hc_vfprintf(void *f, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); int r = out_file(f, s, n); free(s); return r < 0 ? -1 : (int)n; }
static WINAPI int hc_fprintf(void *f, const char *fmt, ...) { VA_BEGIN(fmt); int r = hc_vfprintf(f, fmt, args); VA_END(); return r; }
static WINAPI int hc_vprintf(const char *fmt, uint64_t *args) { return hc_vfprintf(&iob[1], fmt, args); }
static WINAPI int hc_printf(const char *fmt, ...) { VA_BEGIN(fmt); int r = hc_vfprintf(&iob[1], fmt, args); VA_END(); return r; }
static WINAPI int hc_vsprintf(char *buf, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); memcpy(buf, s, n + 1); free(s); return (int)n; }
static WINAPI int hc_sprintf(char *buf, const char *fmt, ...) { VA_BEGIN(fmt); int r = hc_vsprintf(buf, fmt, args); VA_END(); return r; }
static WINAPI int hc_vsnprintf(char *buf, size_t c, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); int r = copy_bounded(buf, c, s, n, true); free(s); return r; }
static WINAPI int hc_snprintf(char *buf, size_t c, const char *fmt, ...) { VA_BEGIN(fmt); int r = hc_vsnprintf(buf, c, fmt, args); VA_END(); return r; }
static WINAPI int hc__vsnprintf(char *buf, size_t c, const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); int r = copy_bounded(buf, c, s, n, false); free(s); return r; }
static WINAPI int hc__snprintf(char *buf, size_t c, const char *fmt, ...) { VA_BEGIN(fmt); int r = hc__vsnprintf(buf, c, fmt, args); VA_END(); return r; }
static WINAPI int hc_sprintf_s(char *buf, size_t c, const char *fmt, ...) { VA_BEGIN(fmt); int r = hc_vsnprintf(buf, c, fmt, args); VA_END(); return r; }
static WINAPI int hc_vsprintf_s(char *buf, size_t c, const char *fmt, uint64_t *args) { return hc_vsnprintf(buf, c, fmt, args); }
static WINAPI int hc__vscprintf(const char *fmt, uint64_t *args) { size_t n; char *s = format_a(fmt, args, &n); free(s); return (int)n; }
static WINAPI int hc__scprintf(const char *fmt, ...) { VA_BEGIN(fmt); int r = hc__vscprintf(fmt, args); VA_END(); return r; }

static WINAPI int hc_vfwprintf(void *f, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); char *s = hc_w2u(w, (int)n); int r = out_file(f, s, strlen(s)); free(s); free(w); return r < 0 ? -1 : (int)n; }
static WINAPI int hc_fwprintf(void *f, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = hc_vfwprintf(f, fmt, args); VA_END(); return r; }
static WINAPI int hc_wprintf(const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = hc_vfwprintf(&iob[1], fmt, args); VA_END(); return r; }
static WINAPI int hc__vsnwprintf(WCHAR *buf, size_t c, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); int r = copy_bounded_w(buf, c, w, n, false); free(w); return r; }
static WINAPI int hc__snwprintf(WCHAR *buf, size_t c, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = hc__vsnwprintf(buf, c, fmt, args); VA_END(); return r; }
static WINAPI int hc_vswprintf_s(WCHAR *buf, size_t c, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); int r = copy_bounded_w(buf, c, w, n, true); free(w); return r; }
static WINAPI int hc_swprintf_s(WCHAR *buf, size_t c, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = hc_vswprintf_s(buf, c, fmt, args); VA_END(); return r; }
static WINAPI int hc__vswprintf(WCHAR *buf, const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); memcpy(buf, w, (n + 1) * 2); free(w); return (int)n; }
static WINAPI int hc_swprintf(WCHAR *buf, const WCHAR *fmt, ...) { VA_BEGIN(fmt); int r = hc__vswprintf(buf, fmt, args); VA_END(); return r; }
static WINAPI int hc__vscwprintf(const WCHAR *fmt, uint64_t *args) { size_t n; WCHAR *w = format_w(fmt, args, &n); free(w); return (int)n; }

/* UCRT common entry points: options bit 1 (_CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION)
 * and bit 2 (STANDARD_SNPRINTF_BEHAVIOR) select the truncation semantics. */
static WINAPI int hc___stdio_common_vfprintf(uint64_t opt, void *f, const char *fmt, void *loc, uint64_t *args) { (void)opt; (void)loc; return hc_vfprintf(f, fmt, args); }
static WINAPI int hc___stdio_common_vsprintf(uint64_t opt, char *buf, size_t c, const char *fmt, void *loc, uint64_t *args)
{
    (void)loc; size_t n; char *s = format_a(fmt, args, &n);
    int r = copy_bounded(buf, c, s, n, (opt & 2) != 0);
    if (!(opt & 2) && r < 0 && buf && c && !(opt & 1)) buf[c - 1] = 0;
    free(s); return r;
}
static WINAPI int hc___stdio_common_vsprintf_s(uint64_t opt, char *buf, size_t c, const char *fmt, void *loc, uint64_t *args) { (void)opt; (void)loc; return hc_vsnprintf(buf, c, fmt, args); }
static WINAPI int hc___stdio_common_vsnprintf_s(uint64_t opt, char *buf, size_t c, size_t cnt, const char *fmt, void *loc, uint64_t *args) { (void)opt; (void)loc; (void)cnt; return hc_vsnprintf(buf, c, fmt, args); }
static WINAPI int hc___stdio_common_vfwprintf(uint64_t opt, void *f, const WCHAR *fmt, void *loc, uint64_t *args) { (void)opt; (void)loc; return hc_vfwprintf(f, fmt, args); }
static WINAPI int hc___stdio_common_vswprintf(uint64_t opt, WCHAR *buf, size_t c, const WCHAR *fmt, void *loc, uint64_t *args)
{ (void)loc; size_t n; WCHAR *w = format_w(fmt, args, &n); int r = copy_bounded_w(buf, c, w, n, (opt & 2) != 0); free(w); return r; }
static WINAPI int hc___stdio_common_vswprintf_s(uint64_t opt, WCHAR *buf, size_t c, const WCHAR *fmt, void *loc, uint64_t *args) { (void)opt; (void)loc; return hc_vswprintf_s(buf, c, fmt, args); }

/* scanf family: all variadic args are pointers, so forwarding up to 32 of them is exact. */
static int do_vsscanf(const char *s, const char *fmt, uint64_t *a)
{
    /* translate MS length modifiers (I64 -> ll, l is 32-bit) */
    char f2[1024]; size_t o = 0;
    for (const char *p = fmt; *p && o < sizeof f2 - 4; p++) {
        f2[o++] = *p;
        if (*p == '%') {
            while (p[1] && strchr("*0123456789", p[1])) f2[o++] = *++p;
            if (p[1] == 'I' && p[2] == '6' && p[3] == '4') { p += 3; f2[o++] = 'l'; f2[o++] = 'l'; }
            else if (p[1] == 'l' && p[2] != 'l' && strchr("diuxXon", p[2])) { p++; }
            else if (p[1] == 'l' && strchr("fFeEgG", p[2])) { f2[o++] = *++p; }
        }
    }
    f2[o] = 0;
    return sscanf(s, f2, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15],
                  a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23], a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]);
}
static WINAPI int hc_sscanf(const char *s, const char *fmt, ...) { VA_BEGIN(fmt); uint64_t a[32]; for (int i = 0; i < 32; i++) a[i] = args[i]; int r = do_vsscanf(s, fmt, a); VA_END(); return r; }
static WINAPI int hc_vsscanf(const char *s, const char *fmt, uint64_t *args) { uint64_t a[32]; for (int i = 0; i < 32; i++) a[i] = args[i]; return do_vsscanf(s, fmt, a); }
static WINAPI int hc___stdio_common_vsscanf(uint64_t opt, const char *s, size_t n, const char *fmt, void *loc, uint64_t *args)
{ (void)opt; (void)loc; char *c = n == (size_t)-1 ? (char *)s : strndup(s, n); int r = hc_vsscanf(c, fmt, args); if (c != s) free(c); return r; }

/* ------------------------------------------------------------------ stdio */

static WINAPI int hc_fputc(int c, void *f) { FILE *h = H(f); return h ? fputc(c, h) : -1; }
static WINAPI int hc_putc(int c, void *f) { return hc_fputc(c, f); }
static WINAPI int hc_putchar(int c) { return fputc(c, stdout); }
static WINAPI int hc_fputs(const char *s, void *f) { FILE *h = H(f); return h ? fputs(s, h) : -1; }
static WINAPI int hc_puts(const char *s) { return puts(s); }
static WINAPI size_t hc_fwrite(const void *p, size_t sz, size_t n, void *f) { FILE *h = H(f); return h ? fwrite(p, sz, n, h) : 0; }
static WINAPI size_t hc_fread(void *p, size_t sz, size_t n, void *f) { FILE *h = H(f); return h ? fread(p, sz, n, h) : 0; }
static WINAPI int hc_fgetc(void *f) { FILE *h = H(f); return h ? fgetc(h) : -1; }
static WINAPI int hc_getc(void *f) { return hc_fgetc(f); }
static WINAPI int hc_getchar(void) { return getchar(); }
static WINAPI int hc_ungetc(int c, void *f) { FILE *h = H(f); return h ? ungetc(c, h) : -1; }
static WINAPI char *hc_fgets(char *b, int n, void *f) { FILE *h = H(f); return h ? fgets(b, n, h) : NULL; }
static WINAPI int hc_fflush(void *f) { if (!f) return fflush(NULL); FILE *h = H(f); return h ? fflush(h) : -1; }
static WINAPI int hc_feof(void *f) { FILE *h = H(f); return h ? feof(h) : 1; }
static WINAPI int hc_ferror(void *f) { FILE *h = H(f); return h ? ferror(h) : 1; }
static WINAPI void hc_clearerr(void *f) { FILE *h = H(f); if (h) clearerr(h); }
static WINAPI int hc_fseek(void *f, LONG off, int wh) { FILE *h = H(f); return h ? fseek(h, off, wh) : -1; }
static WINAPI int hc__fseeki64(void *f, int64_t off, int wh) { FILE *h = H(f); return h ? fseeko(h, off, wh) : -1; }
static WINAPI LONG hc_ftell(void *f) { FILE *h = H(f); return h ? (LONG)ftell(h) : -1; }
static WINAPI int64_t hc__ftelli64(void *f) { FILE *h = H(f); return h ? ftello(h) : -1; }
static WINAPI void hc_rewind(void *f) { FILE *h = H(f); if (h) rewind(h); }
static WINAPI int hc_fgetpos(void *f, int64_t *pos) { FILE *h = H(f); if (!h) return -1; *pos = ftello(h); return 0; }
static WINAPI int hc_fsetpos(void *f, const int64_t *pos) { FILE *h = H(f); return h ? fseeko(h, *pos, SEEK_SET) : -1; }
static WINAPI int hc_setvbuf(void *f, char *b, int mode, size_t sz) { FILE *h = H(f); if (!h) return -1; return setvbuf(h, b, mode == 0 ? _IOFBF : mode == 0x40 ? _IOLBF : _IONBF, sz); }
static WINAPI void hc_setbuf(void *f, char *b) { FILE *h = H(f); if (h) setbuf(h, b); }
static WINAPI int hc__fileno(void *f) { FILE *h = H(f); return h ? fileno(h) : -1; }
static WINAPI void hc__lock_file(void *f) { FILE *h = H(f); if (h) flockfile(h); }
static WINAPI void hc__unlock_file(void *f) { FILE *h = H(f); if (h) funlockfile(h); }

static void *wrap_host(FILE *h)
{
    if (!h) return NULL;
    msFILE_ext *e = calloc(1, sizeof *e);
    e->host = h; e->magic = 0x46494C45; e->ms._file = fileno(h);
    return e;
}
static WINAPI void *hc_fopen(const char *path, const char *mode)
{
    char *up = hc_win_to_unix(path);
    char m[8]; size_t k = 0;
    for (const char *c = mode; *c && k < 6; c++) if (strchr("rwa+b", *c)) m[k++] = *c;   /* drop t, c, n, S, R, D, ccs= */
    m[k] = 0;
    FILE *h = fopen(up, m);
    if (!h) HC_TRACE("fopen(%s -> %s, %s) failed: %s\n", path, up, mode, strerror(errno));
    free(up);
    return wrap_host(h);
}
static WINAPI void *hc__wfopen(const WCHAR *path, const WCHAR *mode) { char *p = hc_w2u(path, -1), *m = hc_w2u(mode, -1); void *f = hc_fopen(p, m); free(p); free(m); return f; }
static WINAPI int hc_fopen_s(void **out, const char *p, const char *m) { *out = hc_fopen(p, m); return *out ? 0 : errno; }
static WINAPI int hc__wfopen_s(void **out, const WCHAR *p, const WCHAR *m) { *out = hc__wfopen(p, m); return *out ? 0 : errno; }
static WINAPI void *hc__fdopen(int fd, const char *mode) { char m[8]; size_t k = 0; for (const char *c = mode; *c && k < 6; c++) if (strchr("rwa+b", *c)) m[k++] = *c; m[k] = 0; return wrap_host(fdopen(fd, m)); }
static WINAPI void *hc_freopen(const char *p, const char *m, void *f) { FILE *h = H(f); char *up = hc_win_to_unix(p); FILE *n = freopen(up, m, h); free(up); return n ? f : NULL; }
static WINAPI int hc_fclose(void *f)
{
    FILE *h = H(f);
    if (!h) return -1;
    if ((msFILE *)f >= iob && (msFILE *)f < iob + IOB_ENTRIES) return fflush(h);
    int r = fclose(h);
    ((msFILE_ext *)f)->magic = 0;
    free(f);
    return r;
}
static WINAPI void *hc_tmpfile(void) { return wrap_host(tmpfile()); }
static WINAPI int hc_remove(const char *p) { char *u = hc_win_to_unix(p); int r = remove(u); free(u); return r; }
static WINAPI int hc__wremove(const WCHAR *p) { char *a = hc_w2u(p, -1); int r = hc_remove(a); free(a); return r; }
static WINAPI int hc__unlink(const char *p) { return hc_remove(p); }
static WINAPI int hc_rename(const char *a, const char *b) { char *x = hc_win_to_unix(a), *y = hc_win_to_unix(b); int r = rename(x, y); free(x); free(y); return r; }
static WINAPI int hc__wrename(const WCHAR *a, const WCHAR *b) { char *x = hc_w2u(a, -1), *y = hc_w2u(b, -1); int r = hc_rename(x, y); free(x); free(y); return r; }

/* low-level io: CRT fds are host fds */
static WINAPI int hc__open(const char *p, int flags, ...)
{
    VA_BEGIN(flags); int mode = (int)args[0]; VA_END();
    int f = 0;
    switch (flags & 3) { case 0: f = O_RDONLY; break; case 1: f = O_WRONLY; break; default: f = O_RDWR; }
    if (flags & 0x8) f |= O_APPEND; if (flags & 0x100) f |= O_CREAT; if (flags & 0x200) f |= O_TRUNC; if (flags & 0x400) f |= O_EXCL;
    char *u = hc_win_to_unix(p); int fd = open(u, f | O_CLOEXEC, (flags & 0x100) ? (mode ? 0644 : 0644) : 0); free(u);
    return fd;
}
static WINAPI int hc__wopen(const WCHAR *p, int flags, int mode) { char *a = hc_w2u(p, -1); int r = hc__open(a, flags, mode); free(a); return r; }
static WINAPI int hc__close(int fd) { return fd > 2 ? close(fd) : 0; }
static WINAPI int hc__read(int fd, void *b, unsigned n) { return (int)read(fd, b, n); }
static WINAPI int hc__write(int fd, const void *b, unsigned n) { return (int)write(fd, b, n); }
static WINAPI LONG hc__lseek(int fd, LONG off, int wh) { return (LONG)lseek(fd, off, wh); }
static WINAPI int64_t hc__lseeki64(int fd, int64_t off, int wh) { return lseek(fd, off, wh); }
static WINAPI int hc__isatty(int fd) { return isatty(fd); }
static WINAPI int hc__setmode(int fd, int m) { (void)fd; (void)m; return 0x8000; /* _O_TEXT was set */ }
static WINAPI int hc__dup(int fd) { return dup(fd); }
static WINAPI int hc__dup2(int a, int b) { return dup2(a, b) < 0 ? -1 : 0; }
static WINAPI int hc__access(const char *p, int m) { char *u = hc_win_to_unix(p); int r = access(u, m & 6); free(u); return r; }
static WINAPI int hc__waccess(const WCHAR *p, int m) { char *a = hc_w2u(p, -1); int r = hc__access(a, m); free(a); return r; }
static WINAPI int hc__mkdir(const char *p) { char *u = hc_win_to_unix(p); int r = mkdir(u, 0755); free(u); return r; }
static WINAPI int hc__wmkdir(const WCHAR *p) { char *a = hc_w2u(p, -1); int r = hc__mkdir(a); free(a); return r; }
static WINAPI int hc__rmdir(const char *p) { char *u = hc_win_to_unix(p); int r = rmdir(u); free(u); return r; }
static WINAPI int hc__chdir(const char *p) { char *u = hc_win_to_unix(p); int r = chdir(u); free(u); return r; }
static WINAPI char *hc__getcwd(char *b, int n) { char c[4096]; if (!getcwd(c, sizeof c)) return NULL; char *w = hc_unix_to_win(c); if (!b) return w; snprintf(b, n, "%s", w); free(w); return b; }
static WINAPI intptr_t hc__get_osfhandle(int fd) { if (fd >= 0 && fd <= 2) return (intptr_t)hc_std_handle(fd); hc_object *o = hc_object_new(HC_OBJ_FILE); o->u.file.fd = dup(fd); return (intptr_t)hc_handle_alloc(o); }
static WINAPI int hc__open_osfhandle(intptr_t h, int flags) { (void)flags; hc_object *o = hc_handle_get((HANDLE)h, HC_OBJ_FILE); if (!o) return -1; int fd = dup(o->u.file.fd); hc_object_release(o); return fd; }

/* MS struct _stat64 */
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; int64_t st_size, st_atime_, st_mtime_, st_ctime_; } ms_stat64;
static void conv_stat(const struct stat *s, ms_stat64 *m)
{
    memset(m, 0, sizeof *m);
    m->st_dev = (uint32_t)s->st_dev; m->st_ino = (uint16_t)s->st_ino;
    m->st_mode = (uint16_t)((S_ISDIR(s->st_mode) ? 0x4000 : S_ISCHR(s->st_mode) ? 0x2000 : 0x8000) | (s->st_mode & 0777));
    m->st_nlink = (int16_t)s->st_nlink; m->st_size = s->st_size;
    m->st_atime_ = s->st_atime; m->st_mtime_ = s->st_mtime; m->st_ctime_ = s->st_ctime;
}
static WINAPI int hc__stat64(const char *p, ms_stat64 *m) { char *u = hc_win_to_unix(p); struct stat s; int r = stat(u, &s); free(u); if (!r) conv_stat(&s, m); return r; }
static WINAPI int hc__wstat64(const WCHAR *p, ms_stat64 *m) { char *a = hc_w2u(p, -1); int r = hc__stat64(a, m); free(a); return r; }
static WINAPI int hc__fstat64(int fd, ms_stat64 *m) { struct stat s; int r = fstat(fd, &s); if (!r) conv_stat(&s, m); return r; }

/* ------------------------------------------------------------------ errno / locks / startup */

static __thread int crt_errno;
static WINAPI int *hc__errno(void) { crt_errno = errno; return &crt_errno; }
static WINAPI int hc__get_errno(int *e) { *e = errno; return 0; }
static WINAPI int hc__set_errno(int e) { errno = e; return 0; }
static __thread unsigned long crt_doserrno;
static WINAPI unsigned long *hc___doserrno(void) { return &crt_doserrno; }

static pthread_mutex_t crt_locks[64];
__attribute__((constructor)) static void locks_init(void)
{
    pthread_mutexattr_t a; pthread_mutexattr_init(&a); pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    for (int i = 0; i < 64; i++) pthread_mutex_init(&crt_locks[i], &a);
}
static WINAPI void hc__lock(int n) { pthread_mutex_lock(&crt_locks[n & 63]); }
static WINAPI void hc__unlock(int n) { pthread_mutex_unlock(&crt_locks[n & 63]); }

static int crt_fmode, crt_commode;
static char **crt_environ, **crt_initenv;
static WCHAR **crt_wenviron, **crt_winitenv;
static int crt_argc; static char **crt_argv; static WCHAR **crt_wargv;
static char *crt_acmdln; static WCHAR *crt_wcmdln;
static unsigned crt_app_type;

static void build_env(void)
{
    if (crt_environ) return;
    extern char **hc_env; extern int hc_env_n;
    crt_environ = calloc(hc_env_n + 1, sizeof(char *));
    crt_wenviron = calloc(hc_env_n + 1, sizeof(WCHAR *));
    for (int i = 0; i < hc_env_n; i++) { crt_environ[i] = strdup(hc_env[i]); crt_wenviron[i] = hc_u2w(hc_env[i], -1); }
    crt_initenv = crt_environ; crt_winitenv = crt_wenviron;
}
static void build_args(void)
{
    if (crt_argv) return;
    crt_argc = hc_argc;
    crt_argv = calloc(hc_argc + 1, sizeof(char *));
    crt_wargv = calloc(hc_argc + 1, sizeof(WCHAR *));
    for (int i = 0; i < hc_argc; i++) { crt_argv[i] = hc_argv[i]; crt_wargv[i] = hc_u2w(hc_argv[i], -1); }
    crt_acmdln = hc_cmdline_a; crt_wcmdln = hc_cmdline_w;
}

static WINAPI int hc___getmainargs(int *argc, char ***argv, char ***env, int glob, void *si)
{ (void)glob; (void)si; build_args(); build_env(); *argc = crt_argc; *argv = crt_argv; *env = crt_environ; return 0; }
static WINAPI int hc___wgetmainargs(int *argc, WCHAR ***argv, WCHAR ***env, int glob, void *si)
{ (void)glob; (void)si; build_args(); build_env(); *argc = crt_argc; *argv = crt_wargv; *env = crt_wenviron; return 0; }
static WINAPI void hc___set_app_type(int t) { crt_app_type = (unsigned)t; }
static WINAPI void hc__set_app_type(int t) { crt_app_type = (unsigned)t; }
static WINAPI void hc___setusermatherr(void *f) { (void)f; }
static WINAPI void hc__setusermatherr(void *f) { (void)f; }
typedef void (WINAPI *vfn)(void);
typedef int (WINAPI *ifn)(void);
static WINAPI void hc__initterm(vfn *b, vfn *e) { for (; b < e; b++) if (*b) (*b)(); }
static WINAPI int hc__initterm_e(ifn *b, ifn *e) { for (; b < e; b++) if (*b) { int r = (*b)(); if (r) return r; } return 0; }
static WINAPI void hc__amsg_exit(int n) { hc_log("CRT runtime error R60%02d\n", n); hc_exit_process(255); }
static WINAPI char ***hc___p__environ(void) { build_env(); return &crt_environ; }
static WINAPI WCHAR ***hc___p__wenviron(void) { build_env(); return &crt_wenviron; }
static WINAPI int *hc___p__fmode(void) { return &crt_fmode; }
static WINAPI int *hc___p__commode(void) { return &crt_commode; }
static WINAPI int *hc___p___argc(void) { build_args(); return &crt_argc; }
static WINAPI char ***hc___p___argv(void) { build_args(); return &crt_argv; }
static WINAPI WCHAR ***hc___p___wargv(void) { build_args(); return &crt_wargv; }
static WINAPI char **hc___p__acmdln(void) { build_args(); return &crt_acmdln; }
static WINAPI WCHAR **hc___p__wcmdln(void) { build_args(); return &crt_wcmdln; }
static WINAPI int hc__configure_narrow_argv(int m) { (void)m; build_args(); return 0; }
static WINAPI int hc__configure_wide_argv(int m) { (void)m; build_args(); return 0; }
static WINAPI int hc__initialize_narrow_environment(void) { build_env(); return 0; }
static WINAPI int hc__initialize_wide_environment(void) { build_env(); return 0; }
static WINAPI char **hc__get_initial_narrow_environment(void) { build_env(); return crt_environ; }
static WINAPI WCHAR **hc__get_initial_wide_environment(void) { build_env(); return crt_wenviron; }
static WINAPI int hc__set_fmode(int m) { crt_fmode = m; return 0; }
static WINAPI int hc__get_fmode(int *m) { *m = crt_fmode; return 0; }
static WINAPI int hc__set_new_mode(int m) { (void)m; return 0; }
static WINAPI int hc__configthreadlocale(int m) { (void)m; return 1; }
static WINAPI unsigned hc____lc_codepage_func(void) { return 65001; }
static WINAPI int hc____mb_cur_max_func(void) { return 1; }
static WINAPI unsigned hc___lc_codepage_func_dummy(void) { return 65001; }
static WINAPI int hc__set_error_mode(int m) { (void)m; return 0; }
static WINAPI void hc__set_invalid_parameter_handler(void *h) { (void)h; }
static WINAPI void hc__invalid_parameter_noinfo(void) { HC_FIXME("CRT invalid parameter\n"); }
static WINAPI void hc__invalid_parameter_noinfo_noreturn(void) { hc_log("CRT invalid parameter (noreturn)\n"); hc_exit_process(0xC000000D); }
static WINAPI void hc__invoke_watson(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; hc_exit_process(0xC0000409); }
static WINAPI int hc__crt_debugger_hook(int x) { return x; }
static WINAPI unsigned hc__controlfp(unsigned n, unsigned m) { (void)n; (void)m; return 0x9001F; }
static WINAPI int hc__controlfp_s(unsigned *c, unsigned n, unsigned m) { (void)n; (void)m; if (c) *c = 0x9001F; return 0; }
static WINAPI void hc__fpreset(void) {}
static WINAPI unsigned hc__clearfp(void) { return 0; }
static WINAPI unsigned hc__statusfp(void) { return 0; }
static WINAPI int hc__fpclass(double x) { switch (fpclassify(x)) { case FP_NAN: return 2; case FP_INFINITE: return signbit(x) ? 4 : 0x200; case FP_ZERO: return signbit(x) ? 0x20 : 0x40; case FP_SUBNORMAL: return signbit(x) ? 0x10 : 0x80; default: return signbit(x) ? 8 : 0x100; } }
static WINAPI int hc__isnan(double x) { return isnan(x); }
static WINAPI int hc__finite(double x) { return isfinite(x); }

/* exit handling */
static vfn exit_fns[256]; static int n_exit_fns;
static pthread_mutex_t exit_lock = PTHREAD_MUTEX_INITIALIZER;
static WINAPI vfn hc__onexit(vfn f) { pthread_mutex_lock(&exit_lock); if (n_exit_fns < 256) exit_fns[n_exit_fns++] = f; pthread_mutex_unlock(&exit_lock); return f; }
static WINAPI int hc_atexit(vfn f) { return hc__onexit(f) ? 0 : -1; }
static WINAPI int hc__crt_atexit(vfn f) { return hc_atexit(f); }
static WINAPI int hc__crt_at_quick_exit(vfn f) { (void)f; return 0; }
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
static WINAPI void hc__cexit(void) { run_exit_fns(); fflush(NULL); }
static WINAPI void hc__c_exit(void) { fflush(NULL); }
static WINAPI void __attribute__((noreturn)) hc_exit(int c) { run_exit_fns(); hc_exit_process(c); }
static WINAPI void __attribute__((noreturn)) hc__exit(int c) { hc_exit_process(c); }
static WINAPI void __attribute__((noreturn)) hc_quick_exit(int c) { hc_exit_process(c); }
static WINAPI void __attribute__((noreturn)) hc_abort(void) { hc_log("abort() called by application\n"); hc_exit_process(3); }
static WINAPI void __attribute__((noreturn)) hc_terminate(void) { hc_log("terminate() called by application\n"); hc_exit_process(3); }
typedef struct { vfn *first, *last, *end; } onexit_table;
static WINAPI int hc__initialize_onexit_table(onexit_table *t) { if (!t) return -1; t->first = t->last = t->end = NULL; return 0; }
static WINAPI int hc__register_onexit_function(onexit_table *t, vfn f)
{
    if (!t) return -1;
    if (t->last == t->end) {
        size_t n = t->first ? (size_t)(t->end - t->first) : 0, nn = n ? n * 2 : 32;
        vfn *b = realloc(t->first, nn * sizeof(vfn));
        t->last = b + (t->first ? t->last - t->first : 0); t->first = b; t->end = b + nn;
    }
    *t->last++ = f;
    return 0;
}
static WINAPI int hc__execute_onexit_table(onexit_table *t) { if (!t || !t->first) return 0; for (vfn *p = t->last; p-- > t->first; ) if (*p) (*p)(); free(t->first); t->first = t->last = t->end = NULL; return 0; }
static WINAPI void hc__register_thread_local_exe_atexit_callback(void *cb) { (void)cb; }
static WINAPI int hc__seh_filter_exe(unsigned code, void *ep) { (void)code; (void)ep; return 0; }
static WINAPI int hc__seh_filter_dll(unsigned code, void *ep) { (void)code; (void)ep; return 0; }

static void *sig_handlers[32];
static WINAPI void *hc_signal(int sig, void *h) { if (sig < 0 || sig >= 32) return (void *)-1; void *o = sig_handlers[sig]; sig_handlers[sig] = h; return o; }
static WINAPI int hc_raise(int sig) { void (WINAPI *h)(int) = sig >= 0 && sig < 32 ? sig_handlers[sig] : NULL; if ((uintptr_t)h > 1) { h(sig); return 0; } if (sig == 22 /* SIGABRT */) hc_abort(); return 0; }
static WINAPI void *hc___pxcptinfoptrs(void) { static __thread void *p; return &p; }

static struct { char *decimal_point, *thousands_sep, *grouping, *int_curr_symbol, *currency_symbol, *mon_decimal_point, *mon_thousands_sep,
                *mon_grouping, *positive_sign, *negative_sign; char frac[8]; WCHAR *w[6]; } crt_lconv = { ".", "", "", "", "", "", "", "", "", "", { 127, 127, 127, 127, 127, 127, 127, 127 }, { 0 } };
static WINAPI void *hc_localeconv(void) { return &crt_lconv; }
static WINAPI char *hc_setlocale(int cat, const char *loc) { (void)cat; (void)loc; return "C"; }
static WINAPI WCHAR *hc__wsetlocale(int cat, const WCHAR *loc) { (void)cat; (void)loc; static WCHAR c[2] = { 'C', 0 }; return c; }
static WINAPI void *hc__create_locale(int c, const char *l) { (void)c; (void)l; return (void *)1; }
static WINAPI void hc__free_locale(void *l) { (void)l; }
static WINAPI void *hc__get_current_locale(void) { return (void *)1; }
static WINAPI int hc____lc_collate_cp_func(void) { return 65001; }
static WINAPI WCHAR **hc____lc_locale_name_func(void) { static WCHAR *names[6]; return names; }

/* ------------------------------------------------------------------ memory */

static WINAPI void *hc_malloc(size_t n) { return malloc(n ? n : 1); }
static WINAPI void *hc_calloc(size_t a, size_t b) { return calloc(a ? a : 1, b ? b : 1); }
static WINAPI void *hc_realloc(void *p, size_t n) { if (!n && p) { free(p); return NULL; } return realloc(p, n); }
static WINAPI void hc_free(void *p) { free(p); }
static WINAPI size_t hc__msize(void *p) { return malloc_usable_size(p); }
static WINAPI void *hc__recalloc(void *p, size_t a, size_t b) { size_t old = p ? malloc_usable_size(p) : 0, n = a * b; void *q = realloc(p, n); if (q && n > old) memset((char *)q + old, 0, n - old); return q; }
static WINAPI void *hc__expand(void *p, size_t n) { return n <= malloc_usable_size(p) ? p : NULL; }
/* aligned blocks keep the original pointer just below the returned block so _aligned_free
 * and _aligned_realloc work on any alignment */
static WINAPI void *hc__aligned_malloc(size_t n, size_t al)
{
    if (al < 16) al = 16;
    uint8_t *raw = malloc(n + al + 16);
    if (!raw) return NULL;
    uint8_t *p = (uint8_t *)(((uintptr_t)raw + 16 + al - 1) & ~(al - 1));
    ((void **)p)[-1] = raw; ((size_t *)p)[-2] = n;
    return p;
}
static WINAPI void hc__aligned_free(void *p) { if (p) free(((void **)p)[-1]); }
static WINAPI void *hc__aligned_realloc(void *p, size_t n, size_t al)
{
    if (!p) return hc__aligned_malloc(n, al);
    if (!n) { hc__aligned_free(p); return NULL; }
    void *q = hc__aligned_malloc(n, al);
    if (q) { size_t old = ((size_t *)p)[-2]; memcpy(q, p, old < n ? old : n); hc__aligned_free(p); }
    return q;
}
static WINAPI size_t hc__aligned_msize(void *p, size_t al, size_t off) { (void)al; (void)off; return ((size_t *)p)[-2]; }
static WINAPI void *hc__malloc_base(size_t n) { return hc_malloc(n); }
static WINAPI void hc__free_base(void *p) { free(p); }
static WINAPI void *hc__calloc_base(size_t a, size_t b) { return hc_calloc(a, b); }
static WINAPI void *hc__realloc_base(void *p, size_t n) { return hc_realloc(p, n); }
static WINAPI int hc__callnewh(size_t n) { (void)n; return 0; }
static WINAPI int hc__query_new_mode(void) { return 0; }
static WINAPI int hc__heapchk(void) { return -2; /* _HEAPOK */ }
static WINAPI int hc__resetstkoflw(void) { return 1; }

static WINAPI void *hc_memcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
static WINAPI void *hc_memmove(void *d, const void *s, size_t n) { return memmove(d, s, n); }
static WINAPI void *hc_memset(void *d, int c, size_t n) { return memset(d, c, n); }
static WINAPI int hc_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
static WINAPI void *hc_memchr(const void *s, int c, size_t n) { return memchr(s, c, n); }
static WINAPI int hc_memcpy_s(void *d, size_t dn, const void *s, size_t n) { if (n > dn) { if (d) memset(d, 0, dn); return 34; } memcpy(d, s, n); return 0; }
static WINAPI int hc_memmove_s(void *d, size_t dn, const void *s, size_t n) { if (n > dn) return 34; memmove(d, s, n); return 0; }
static WINAPI int hc__memicmp(const void *a, const void *b, size_t n) { const unsigned char *x = a, *y = b; for (size_t i = 0; i < n; i++) { int c = tolower(x[i]) - tolower(y[i]); if (c) return c; } return 0; }

/* ------------------------------------------------------------------ narrow strings */

static WINAPI size_t hc_strlen(const char *s) { return strlen(s); }
static WINAPI size_t hc_strnlen(const char *s, size_t n) { return strnlen(s, n); }
static WINAPI int hc_strcmp(const char *a, const char *b) { return strcmp(a, b); }
static WINAPI int hc_strncmp(const char *a, const char *b, size_t n) { return strncmp(a, b, n); }
static WINAPI int hc__stricmp(const char *a, const char *b) { return strcasecmp(a, b); }
static WINAPI int hc__strnicmp(const char *a, const char *b, size_t n) { return strncasecmp(a, b, n); }
static WINAPI int hc_strcoll(const char *a, const char *b) { return strcmp(a, b); }
static WINAPI int hc__stricoll(const char *a, const char *b) { return strcasecmp(a, b); }
static WINAPI char *hc_strcpy(char *d, const char *s) { return strcpy(d, s); }
static WINAPI char *hc_strncpy(char *d, const char *s, size_t n) { return strncpy(d, s, n); }
static WINAPI char *hc_strcat(char *d, const char *s) { return strcat(d, s); }
static WINAPI char *hc_strncat(char *d, const char *s, size_t n) { return strncat(d, s, n); }
static WINAPI int hc_strcpy_s(char *d, size_t n, const char *s) { size_t l = strlen(s); if (!d || l >= n) { if (d && n) d[0] = 0; return 34; } memcpy(d, s, l + 1); return 0; }
static WINAPI int hc_strcat_s(char *d, size_t n, const char *s) { size_t a = strlen(d), l = strlen(s); if (a + l >= n) { d[0] = 0; return 34; } memcpy(d + a, s, l + 1); return 0; }
static WINAPI int hc_strncpy_s(char *d, size_t n, const char *s, size_t c) { size_t l = strnlen(s, c); if (c == (size_t)-1) l = strlen(s); if (l >= n) { if (n) d[0] = 0; return 34; } memcpy(d, s, l); d[l] = 0; return 0; }
static WINAPI int hc_strncat_s(char *d, size_t n, const char *s, size_t c) { size_t a = strlen(d), l = strnlen(s, c); if (a + l >= n) { d[0] = 0; return 34; } memcpy(d + a, s, l); d[a + l] = 0; return 0; }
static WINAPI char *hc_strchr(const char *s, int c) { return strchr(s, c); }
static WINAPI char *hc_strrchr(const char *s, int c) { return strrchr(s, c); }
static WINAPI char *hc_strstr(const char *s, const char *n) { return strstr(s, n); }
static WINAPI char *hc_strpbrk(const char *s, const char *a) { return strpbrk(s, a); }
static WINAPI size_t hc_strspn(const char *s, const char *a) { return strspn(s, a); }
static WINAPI size_t hc_strcspn(const char *s, const char *a) { return strcspn(s, a); }
static WINAPI char *hc_strtok(char *s, const char *d) { static __thread char *save; return strtok_r(s, d, &save); }
static WINAPI char *hc_strtok_s(char *s, const char *d, char **ctx) { return strtok_r(s, d, ctx); }
static WINAPI char *hc__strdup(const char *s) { return s ? strdup(s) : NULL; }
static WINAPI char *hc__strlwr(char *s) { for (char *p = s; *p; p++) *p = (char)tolower((unsigned char)*p); return s; }
static WINAPI char *hc__strupr(char *s) { for (char *p = s; *p; p++) *p = (char)toupper((unsigned char)*p); return s; }
static WINAPI int hc__strlwr_s(char *s, size_t n) { (void)n; hc__strlwr(s); return 0; }
static WINAPI char *hc__strrev(char *s) { size_t n = strlen(s); for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; } return s; }
static WINAPI char *hc_strerror(int e) { return strerror(e); }
static WINAPI int hc_strerror_s(char *b, size_t n, int e) { snprintf(b, n, "%s", strerror(e)); return 0; }
static WINAPI size_t hc_strxfrm(char *d, const char *s, size_t n) { return strxfrm(d, s, n); }

static WINAPI int hc_tolower(int c) { return tolower(c); }
static WINAPI int hc_toupper(int c) { return toupper(c); }
static WINAPI int hc__tolower(int c) { return c - 'A' + 'a'; }
static WINAPI int hc__toupper(int c) { return c - 'a' + 'A'; }
static WINAPI int hc_isalpha(int c) { return isalpha(c); }
static WINAPI int hc_isdigit(int c) { return isdigit(c); }
static WINAPI int hc_isalnum(int c) { return isalnum(c); }
static WINAPI int hc_isspace(int c) { return isspace(c); }
static WINAPI int hc_isupper(int c) { return isupper(c); }
static WINAPI int hc_islower(int c) { return islower(c); }
static WINAPI int hc_isxdigit(int c) { return isxdigit(c); }
static WINAPI int hc_ispunct(int c) { return ispunct(c); }
static WINAPI int hc_isprint(int c) { return isprint(c); }
static WINAPI int hc_isgraph(int c) { return isgraph(c); }
static WINAPI int hc_iscntrl(int c) { return iscntrl(c); }
static WINAPI int hc_isblank(int c) { return isblank(c); }
static WINAPI int hc__isctype(int c, int m) { int r = 0; if (isupper(c)) r |= 1; if (islower(c)) r |= 2; if (isdigit(c)) r |= 4; if (isspace(c)) r |= 8; if (ispunct(c)) r |= 0x10; if (iscntrl(c)) r |= 0x20; if (c == ' ') r |= 0x40; if (isxdigit(c)) r |= 0x80; if (isalpha(c)) r |= 0x100; return r & m; }
static WORD ctype_tab[257];
__attribute__((constructor)) static void ctype_init(void) { for (int c = 0; c < 256; c++) ctype_tab[c + 1] = (WORD)hc__isctype(c, 0x1FF); }
static WORD *ctype_ptr = ctype_tab + 1;
static WINAPI const WORD *hc___pctype_func(void) { return ctype_tab + 1; }

/* numbers: LLP64 semantics (long = 32-bit) */
static WINAPI LONG hc_strtol(const char *s, char **e, int b)
{
    long long v = strtoll(s, e, b);
    if (v > INT32_MAX) { errno = ERANGE; return INT32_MAX; }
    if (v < INT32_MIN) { errno = ERANGE; return INT32_MIN; }
    return (LONG)v;
}
static WINAPI ULONG hc_strtoul(const char *s, char **e, int b)
{
    const char *p = s; while (isspace((unsigned char)*p)) p++;
    bool neg = *p == '-';
    unsigned long long v = strtoull(s, e, b);
    if (!neg && v > UINT32_MAX) { errno = ERANGE; return UINT32_MAX; }
    if (neg) { long long sv = strtoll(s, NULL, b); return (ULONG)(uint32_t)sv; }
    return (ULONG)v;
}
static WINAPI int64_t hc__strtoi64(const char *s, char **e, int b) { return strtoll(s, e, b); }
static WINAPI uint64_t hc__strtoui64(const char *s, char **e, int b) { return strtoull(s, e, b); }
static WINAPI long long hc_strtoll(const char *s, char **e, int b) { return strtoll(s, e, b); }
static WINAPI unsigned long long hc_strtoull(const char *s, char **e, int b) { return strtoull(s, e, b); }
static WINAPI double hc_strtod(const char *s, char **e) { return strtod(s, e); }
static WINAPI float hc_strtof(const char *s, char **e) { return strtof(s, e); }
static WINAPI double hc_atof(const char *s) { return atof(s); }
static WINAPI int hc_atoi(const char *s) { return (int)strtol(s, NULL, 10); }
static WINAPI LONG hc_atol(const char *s) { return (LONG)strtol(s, NULL, 10); }
static WINAPI long long hc_atoll(const char *s) { return atoll(s); }
static WINAPI int64_t hc__atoi64(const char *s) { return atoll(s); }
static WINAPI char *hc__itoa(int v, char *b, int r) { if (r == 10) sprintf(b, "%d", v); else if (r == 16) sprintf(b, "%x", v); else if (r == 8) sprintf(b, "%o", v); else { unsigned u = (unsigned)v; char t[40]; int i = 0; do { t[i++] = "0123456789abcdefghijklmnopqrstuvwxyz"[u % r]; u /= r; } while (u); int k = 0; while (i) b[k++] = t[--i]; b[k] = 0; } return b; }
static WINAPI char *hc__ltoa(LONG v, char *b, int r) { return hc__itoa(v, b, r); }
static WINAPI char *hc__ultoa(ULONG v, char *b, int r) { if (r == 16) sprintf(b, "%x", v); else sprintf(b, "%u", v); return b; }
static WINAPI char *hc__i64toa(int64_t v, char *b, int r) { if (r == 16) sprintf(b, "%llx", (long long)v); else sprintf(b, "%lld", (long long)v); return b; }
static WINAPI char *hc__ui64toa(uint64_t v, char *b, int r) { if (r == 16) sprintf(b, "%llx", (unsigned long long)v); else sprintf(b, "%llu", (unsigned long long)v); return b; }
static WINAPI int hc__itoa_s(int v, char *b, size_t n, int r) { (void)n; hc__itoa(v, b, r); return 0; }
static WINAPI int hc_abs(int x) { return abs(x); }
static WINAPI LONG hc_labs(LONG x) { return x < 0 ? -x : x; }
static WINAPI long long hc_llabs(long long x) { return llabs(x); }
static WINAPI int64_t hc__abs64(int64_t x) { return x < 0 ? -x : x; }
typedef struct { int q, r; } div_t32;
static WINAPI uint64_t hc_div(int a, int b) { div_t32 d = { a / b, a % b }; uint64_t r; memcpy(&r, &d, 8); return r; }
static WINAPI uint64_t hc_ldiv(LONG a, LONG b) { return hc_div(a, b); }

static uint32_t rand_state = 1;
static WINAPI void hc_srand(unsigned s) { rand_state = s; }
static WINAPI int hc_rand(void) { rand_state = rand_state * 214013 + 2531011; return (rand_state >> 16) & 0x7FFF; }
static WINAPI int hc_rand_s(unsigned *v) { return syscall(318 /* getrandom */, v, 4, 0) == 4 ? 0 : 22; }

static WINAPI char *hc_getenv(const char *n) { static __thread char *last; free(last); last = hc_env_get(n); return last; }
static WINAPI int hc_getenv_s(size_t *len, char *buf, size_t n, const char *name) { char *v = hc_env_get(name); if (!v) { *len = 0; if (buf && n) buf[0] = 0; return 0; } *len = strlen(v) + 1; if (buf && n >= *len) memcpy(buf, v, *len); free(v); return 0; }
static WINAPI int hc__dupenv_s(char **out, size_t *len, const char *name) { *out = NULL; char *v = hc_env_get(name); if (v) { size_t l = strlen(v) + 1; *out = malloc(l); memcpy(*out, v, l); if (len) *len = l; free(v); } else if (len) *len = 0; return 0; }
static WINAPI WCHAR *hc__wgetenv(const WCHAR *n) { static __thread WCHAR *last; free(last); last = NULL; char *a = hc_w2u(n, -1), *v = hc_env_get(a); free(a); if (v) { last = hc_u2w(v, -1); free(v); } return last; }
static WINAPI int hc__putenv(const char *s) { const char *eq = strchr(s, '='); if (!eq) return -1; char *n = strndup(s, eq - s); hc_env_set(n, eq[1] ? eq + 1 : NULL); free(n); return 0; }
static WINAPI int hc__putenv_s(const char *n, const char *v) { hc_env_set(n, *v ? v : NULL); return 0; }

/* qsort/bsearch with ms_abi comparators */
typedef int (WINAPI *cmp_fn)(const void *, const void *);
typedef int (WINAPI *cmp_s_fn)(void *, const void *, const void *);
static int qs_tramp(const void *a, const void *b, void *f) { return ((cmp_fn)f)(a, b); }
struct qs_s { cmp_s_fn f; void *ctx; };
static int qs_s_tramp(const void *a, const void *b, void *p) { struct qs_s *s = p; return s->f(s->ctx, a, b); }
static WINAPI void hc_qsort(void *b, size_t n, size_t sz, cmp_fn f) { qsort_r(b, n, sz, qs_tramp, (void *)f); }
static WINAPI void hc_qsort_s(void *b, size_t n, size_t sz, cmp_s_fn f, void *ctx) { struct qs_s s = { f, ctx }; qsort_r(b, n, sz, qs_s_tramp, &s); }
static WINAPI void *hc_bsearch(const void *k, const void *b, size_t n, size_t sz, cmp_fn f)
{
    size_t lo = 0, hi = n;
    while (lo < hi) { size_t mid = (lo + hi) / 2; const void *e = (const char *)b + mid * sz; int c = f(k, e); if (!c) return (void *)e; if (c < 0) hi = mid; else lo = mid + 1; }
    return NULL;
}

/* ------------------------------------------------------------------ wide strings (UTF-16) */

static size_t hc_wcslen_impl(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
static WINAPI size_t hc_crt_wcslen(const WCHAR *s) { return hc_wcslen_impl(s); }
static WINAPI size_t hc_wcsnlen(const WCHAR *s, size_t m) { size_t n = 0; while (n < m && s[n]) n++; return n; }
static WINAPI int hc_wcscmp(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return (*a > *b) - (*a < *b); }
static WINAPI int hc_wcsncmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) { if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; if (!a[i]) return 0; } return 0; }
static WINAPI int hc__wcsicmp(const WCHAR *a, const WCHAR *b) { for (;; a++, b++) { WCHAR x = (WCHAR)towlower(*a), y = (WCHAR)towlower(*b); if (x != y) return x < y ? -1 : 1; if (!x) return 0; } }
static WINAPI int hc__wcsnicmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) { WCHAR x = (WCHAR)towlower(a[i]), y = (WCHAR)towlower(b[i]); if (x != y) return x < y ? -1 : 1; if (!x) return 0; } return 0; }
static WINAPI WCHAR *hc_wcscpy(WCHAR *d, const WCHAR *s) { WCHAR *r = d; while ((*d++ = *s++)) {} return r; }
static WINAPI WCHAR *hc_wcsncpy(WCHAR *d, const WCHAR *s, size_t n) { size_t i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d; }
static WINAPI WCHAR *hc_wcscat(WCHAR *d, const WCHAR *s) { hc_wcscpy(d + hc_wcslen_impl(d), s); return d; }
static WINAPI WCHAR *hc_wcsncat(WCHAR *d, const WCHAR *s, size_t n) { WCHAR *e = d + hc_wcslen_impl(d); size_t i = 0; for (; i < n && s[i]; i++) e[i] = s[i]; e[i] = 0; return d; }
static WINAPI int hc_wcscpy_s(WCHAR *d, size_t n, const WCHAR *s) { size_t l = hc_wcslen_impl(s); if (l >= n) { if (n) d[0] = 0; return 34; } memcpy(d, s, (l + 1) * 2); return 0; }
static WINAPI int hc_wcscat_s(WCHAR *d, size_t n, const WCHAR *s) { size_t a = hc_wcslen_impl(d), l = hc_wcslen_impl(s); if (a + l >= n) { d[0] = 0; return 34; } memcpy(d + a, s, (l + 1) * 2); return 0; }
static WINAPI int hc_wcsncpy_s(WCHAR *d, size_t n, const WCHAR *s, size_t c) { size_t l = hc_wcsnlen(s, c); if (l >= n) { if (n) d[0] = 0; return 34; } memcpy(d, s, l * 2); d[l] = 0; return 0; }
static WINAPI WCHAR *hc_wcschr(const WCHAR *s, WCHAR c) { for (;; s++) { if (*s == c) return (WCHAR *)s; if (!*s) return NULL; } }
static WINAPI WCHAR *hc_wcsrchr(const WCHAR *s, WCHAR c) { const WCHAR *r = NULL; for (;; s++) { if (*s == c) r = s; if (!*s) return (WCHAR *)r; } }
static WINAPI WCHAR *hc_wcsstr(const WCHAR *s, const WCHAR *n) { size_t l = hc_wcslen_impl(n); if (!l) return (WCHAR *)s; for (; *s; s++) if (!memcmp(s, n, l * 2)) return (WCHAR *)s; return NULL; }
static WINAPI WCHAR *hc_wcspbrk(const WCHAR *s, const WCHAR *a) { for (; *s; s++) for (const WCHAR *p = a; *p; p++) if (*s == *p) return (WCHAR *)s; return NULL; }
static WINAPI size_t hc_wcsspn(const WCHAR *s, const WCHAR *a) { size_t n = 0; for (; s[n]; n++) { const WCHAR *p = a; while (*p && *p != s[n]) p++; if (!*p) break; } return n; }
static WINAPI size_t hc_wcscspn(const WCHAR *s, const WCHAR *a) { size_t n = 0; for (; s[n]; n++) for (const WCHAR *p = a; *p; p++) if (*p == s[n]) return n; return n; }
static WINAPI WCHAR *hc__wcsdup(const WCHAR *s) { size_t l = (hc_wcslen_impl(s) + 1) * 2; WCHAR *d = malloc(l); memcpy(d, s, l); return d; }
static WINAPI WCHAR *hc__wcslwr(WCHAR *s) { for (WCHAR *p = s; *p; p++) *p = (WCHAR)towlower(*p); return s; }
static WINAPI WCHAR *hc__wcsupr(WCHAR *s) { for (WCHAR *p = s; *p; p++) *p = (WCHAR)towupper(*p); return s; }
static WINAPI int hc__wcslwr_s(WCHAR *s, size_t n) { (void)n; hc__wcslwr(s); return 0; }
static WINAPI int hc__wcsupr_s(WCHAR *s, size_t n) { (void)n; hc__wcsupr(s); return 0; }
static WINAPI WCHAR *hc_wcstok(WCHAR *s, const WCHAR *d, WCHAR **ctx)
{
    static __thread WCHAR *save;
    WCHAR **c = ctx ? ctx : &save;
    if (!s) s = *c;
    if (!s) return NULL;
    s += hc_wcsspn(s, d);
    if (!*s) { *c = NULL; return NULL; }
    WCHAR *e = s + hc_wcscspn(s, d);
    if (*e) { *e = 0; *c = e + 1; } else *c = NULL;
    return s;
}
static WINAPI WCHAR *hc_wcstok_s(WCHAR *s, const WCHAR *d, WCHAR **ctx) { return hc_wcstok(s, d, ctx); }
static WINAPI WCHAR *hc_wmemcpy(WCHAR *d, const WCHAR *s, size_t n) { return memcpy(d, s, n * 2); }
static WINAPI WCHAR *hc_wmemmove(WCHAR *d, const WCHAR *s, size_t n) { return memmove(d, s, n * 2); }
static WINAPI WCHAR *hc_wmemset(WCHAR *d, WCHAR c, size_t n) { for (size_t i = 0; i < n; i++) d[i] = c; return d; }
static WINAPI int hc_wmemcmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; return 0; }
static WINAPI WCHAR *hc_wmemchr(const WCHAR *s, WCHAR c, size_t n) { for (size_t i = 0; i < n; i++) if (s[i] == c) return (WCHAR *)s + i; return NULL; }
static WINAPI WCHAR hc_towlower(WCHAR c) { return (WCHAR)towlower(c); }
static WINAPI WCHAR hc_towupper(WCHAR c) { return (WCHAR)towupper(c); }
static WINAPI int hc_iswspace(WCHAR c) { return iswspace(c); }
static WINAPI int hc_iswdigit(WCHAR c) { return iswdigit(c); }
static WINAPI int hc_iswalpha(WCHAR c) { return iswalpha(c); }
static WINAPI int hc_iswalnum(WCHAR c) { return iswalnum(c); }
static WINAPI int hc_iswupper(WCHAR c) { return iswupper(c); }
static WINAPI int hc_iswlower(WCHAR c) { return iswlower(c); }
static WINAPI int hc_iswxdigit(WCHAR c) { return iswxdigit(c); }
static WINAPI int hc_iswpunct(WCHAR c) { return iswpunct(c); }
static WINAPI int hc_iswprint(WCHAR c) { return iswprint(c); }
static WINAPI int hc_iswctype(WCHAR c, WORD m) { return hc__isctype(c < 256 ? c : 'a', m); }
static WINAPI LONG hc_wcstol(const WCHAR *s, WCHAR **e, int b) { char *a = hc_w2u(s, -1), *ae; LONG r = hc_strtol(a, &ae, b); if (e) *e = (WCHAR *)s + (ae - a); free(a); return r; }
static WINAPI ULONG hc_wcstoul(const WCHAR *s, WCHAR **e, int b) { char *a = hc_w2u(s, -1), *ae; ULONG r = hc_strtoul(a, &ae, b); if (e) *e = (WCHAR *)s + (ae - a); free(a); return r; }
static WINAPI int64_t hc__wcstoi64(const WCHAR *s, WCHAR **e, int b) { char *a = hc_w2u(s, -1), *ae; int64_t r = strtoll(a, &ae, b); if (e) *e = (WCHAR *)s + (ae - a); free(a); return r; }
static WINAPI double hc_wcstod(const WCHAR *s, WCHAR **e) { char *a = hc_w2u(s, -1), *ae; double r = strtod(a, &ae); if (e) *e = (WCHAR *)s + (ae - a); free(a); return r; }
static WINAPI int hc__wtoi(const WCHAR *s) { return (int)hc_wcstol(s, NULL, 10); }
static WINAPI LONG hc__wtol(const WCHAR *s) { return hc_wcstol(s, NULL, 10); }
static WINAPI double hc__wtof(const WCHAR *s) { return hc_wcstod(s, NULL); }
static WINAPI size_t hc_wcstombs(char *d, const WCHAR *s, size_t n) { int l = hc_utf16_to_utf8(s, -1, NULL, 0) - 1; if (!d) return (size_t)l; char *t = hc_w2u(s, -1); size_t c = (size_t)l < n ? (size_t)l + 1 : n; memcpy(d, t, c); free(t); return (size_t)l < n ? (size_t)l : n; }
static WINAPI size_t hc_mbstowcs(WCHAR *d, const char *s, size_t n) { int l = hc_utf8_to_utf16(s, -1, NULL, 0) - 1; if (!d) return (size_t)l; WCHAR *t = hc_u2w(s, -1); size_t c = (size_t)l < n ? (size_t)l + 1 : n; memcpy(d, t, c * 2); free(t); return (size_t)l < n ? (size_t)l : n; }
static WINAPI int hc_mbtowc(WCHAR *d, const char *s, size_t n) { if (!s) return 0; if (!*s) { if (d) *d = 0; return 0; } WCHAR w[2]; int k = 1; unsigned char c = (unsigned char)*s; if (c >= 0xC0) k = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2; if ((size_t)k > n) return -1; hc_utf8_to_utf16(s, k, w, 2); if (d) *d = w[0]; return k; }
static WINAPI int hc_wctomb(char *d, WCHAR c) { if (!d) return 0; return hc_utf16_to_utf8(&c, 1, d, 4); }
static WINAPI size_t hc_mbrtowc(WCHAR *d, const char *s, size_t n, void *st) { (void)st; int r = hc_mbtowc(d, s, n); return r < 0 ? (size_t)-2 : (size_t)r; }
static WINAPI size_t hc_wcrtomb(char *d, WCHAR c, void *st) { (void)st; return (size_t)hc_wctomb(d, c); }
static WINAPI size_t hc_mbrlen(const char *s, size_t n, void *st) { return hc_mbrtowc(NULL, s, n, st); }
static WINAPI int hc_mblen(const char *s, size_t n) { return hc_mbtowc(NULL, s, n); }
static WINAPI size_t hc_mbsrtowcs(WCHAR *d, const char **s, size_t n, void *st) { (void)st; size_t r = hc_mbstowcs(d, *s, n); if (d) *s = NULL; return r; }
static WINAPI size_t hc_wcsrtombs(char *d, const WCHAR **s, size_t n, void *st) { (void)st; size_t r = hc_wcstombs(d, *s, n); if (d) *s = NULL; return r; }
static WINAPI WCHAR hc_btowc(int c) { return (WCHAR)(c & 0x7F) == c ? (WCHAR)c : 0xFFFF; }
static WINAPI int hc_wctob(WCHAR c) { return c < 0x80 ? c : -1; }
static WINAPI int hc_fputwc(WCHAR c, void *f) { char b[5]; int n = hc_utf16_to_utf8(&c, 1, b, 4); return out_file(f, b, n) == n ? c : 0xFFFF; }
static WINAPI int hc_fputws(const WCHAR *s, void *f) { char *a = hc_w2u(s, -1); int r = out_file(f, a, strlen(a)); free(a); return r < 0 ? -1 : 0; }
static WINAPI int hc__putws(const WCHAR *s) { char *a = hc_w2u(s, -1); int r = puts(a); free(a); return r; }
static WINAPI WCHAR hc_fgetwc(void *f) { int c = hc_fgetc(f); return c < 0 ? 0xFFFF : (WCHAR)c; }
static WINAPI WCHAR *hc_fgetws(WCHAR *b, int n, void *f) { char *t = malloc(n * 4 + 1); if (!hc_fgets(t, n, f)) { free(t); return NULL; } hc_utf8_to_utf16(t, -1, b, n); b[n - 1] = 0; free(t); return b; }

/* ------------------------------------------------------------------ time */

static WINAPI int64_t hc__time64(int64_t *t) { int64_t v = time(NULL); if (t) *t = v; return v; }
static WINAPI int32_t hc__time32(int32_t *t) { int32_t v = (int32_t)time(NULL); if (t) *t = v; return v; }
static WINAPI int32_t hc_clock(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); static int64_t start; int64_t ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000; if (!start) start = ms; return (int32_t)(ms - start); }
/* MS struct tm has the same 9 int fields */
static __thread struct tm tm_buf;
static WINAPI struct tm *hc__localtime64(const int64_t *t) { time_t v = (time_t)*t; localtime_r(&v, &tm_buf); return &tm_buf; }
static WINAPI struct tm *hc__gmtime64(const int64_t *t) { time_t v = (time_t)*t; gmtime_r(&v, &tm_buf); return &tm_buf; }
static WINAPI int hc__localtime64_s(struct tm *o, const int64_t *t) { time_t v = (time_t)*t; localtime_r(&v, o); return 0; }
static WINAPI int hc__gmtime64_s(struct tm *o, const int64_t *t) { time_t v = (time_t)*t; gmtime_r(&v, o); return 0; }
static WINAPI struct tm *hc__localtime32(const int32_t *t) { time_t v = *t; localtime_r(&v, &tm_buf); return &tm_buf; }
static WINAPI int64_t hc__mktime64(struct tm *t) { return mktime(t); }
static WINAPI int64_t hc__mkgmtime64(struct tm *t) { return timegm(t); }
static WINAPI size_t hc_strftime(char *b, size_t n, const char *f, const struct tm *t) { return strftime(b, n, f, t); }
static WINAPI double hc__difftime64(int64_t a, int64_t b) { return (double)(a - b); }
static WINAPI void hc__tzset(void) { tzset(); }
static WINAPI int hc__timespec64_get(struct timespec *ts, int base) { clock_gettime(CLOCK_REALTIME, ts); return base; }

/* ------------------------------------------------------------------ math (ms_abi wrappers) */

#define M1(n) static WINAPI double hc_m_##n(double x) { return n(x); }
#define M2(n) static WINAPI double hc_m_##n(double x, double y) { return n(x, y); }
#define M1F(n) static WINAPI float hc_m_##n(float x) { return n(x); }
#define M2F(n) static WINAPI float hc_m_##n(float x, float y) { return n(x, y); }
#define HC_M(n) { #n, (void *)hc_m_##n }
M1(sin) M1(cos) M1(tan) M1(asin) M1(acos) M1(atan) M1(sinh) M1(cosh) M1(tanh) M1(asinh) M1(acosh) M1(atanh)
M1(exp) M1(exp2) M1(expm1) M1(log) M1(log10) M1(log2) M1(log1p) M1(sqrt) M1(cbrt) M1(floor) M1(ceil) M1(round) M1(trunc)
M1(fabs) M1(rint) M1(nearbyint) M1(erf) M1(erfc) M1(tgamma) M1(lgamma) M1(logb)
M2(pow) M2(atan2) M2(fmod) M2(hypot) M2(fmin) M2(fmax) M2(copysign) M2(remainder) M2(nextafter) M2(fdim)
M1F(sinf) M1F(cosf) M1F(tanf) M1F(asinf) M1F(acosf) M1F(atanf) M1F(expf) M1F(exp2f) M1F(logf) M1F(log10f) M1F(log2f)
M1F(sqrtf) M1F(floorf) M1F(ceilf) M1F(roundf) M1F(truncf) M1F(fabsf) M1F(sinhf) M1F(coshf) M1F(tanhf) M1F(cbrtf) M1F(rintf)
M2F(powf) M2F(atan2f) M2F(fmodf) M2F(hypotf) M2F(fminf) M2F(fmaxf) M2F(copysignf)
static WINAPI double hc_ldexp(double x, int e) { return ldexp(x, e); }
static WINAPI double hc_frexp(double x, int *e) { return frexp(x, e); }
static WINAPI double hc_modf(double x, double *i) { return modf(x, i); }
static WINAPI float hc_modff(float x, float *i) { return modff(x, i); }
static WINAPI float hc_ldexpf(float x, int e) { return ldexpf(x, e); }
static WINAPI float hc_frexpf(float x, int *e) { return frexpf(x, e); }
static WINAPI double hc_fma(double a, double b, double c) { return fma(a, b, c); }
static WINAPI float hc_fmaf(float a, float b, float c) { return fmaf(a, b, c); }
static WINAPI LONG hc_lround(double x) { return (LONG)lround(x); }
static WINAPI LONG hc_lrint(double x) { return (LONG)lrint(x); }
static WINAPI long long hc_llround(double x) { return llround(x); }
static WINAPI long long hc_llrint(double x) { return llrint(x); }
static WINAPI LONG hc_lroundf(float x) { return (LONG)lroundf(x); }
static WINAPI LONG hc_lrintf(float x) { return (LONG)lrintf(x); }
static WINAPI double hc__copysign(double x, double y) { return copysign(x, y); }
static WINAPI double hc__chgsign(double x) { return -x; }
static WINAPI double hc__hypot(double x, double y) { return hypot(x, y); }
static WINAPI double hc__logb(double x) { return logb(x); }
static WINAPI double hc__nextafter(double x, double y) { return nextafter(x, y); }
static WINAPI int hc__dclass(double x) { return fpclassify(x) == FP_NAN ? 2 : fpclassify(x) == FP_INFINITE ? 1 : fpclassify(x) == FP_ZERO ? 0 : fpclassify(x) == FP_SUBNORMAL ? -2 : -1; }
static WINAPI int hc__fdclass(float x) { return hc__dclass(x); }
static WINAPI int hc__dsign(double x) { return signbit(x) ? 0x8000 : 0; }
static WINAPI int hc__fdsign(float x) { return signbit(x) ? 0x8000 : 0; }
static double crt_huge = HUGE_VAL;

/* misc */
static WINAPI unsigned hc__rotl(unsigned v, int s) { s &= 31; return (v << s) | (v >> ((32 - s) & 31)); }
static WINAPI unsigned hc__rotr(unsigned v, int s) { s &= 31; return (v >> s) | (v << ((32 - s) & 31)); }
static WINAPI uint64_t hc__rotl64(uint64_t v, int s) { s &= 63; return (v << s) | (v >> ((64 - s) & 63)); }
static WINAPI unsigned short hc__byteswap_ushort(unsigned short v) { return __builtin_bswap16(v); }
static WINAPI ULONG hc__byteswap_ulong(ULONG v) { return __builtin_bswap32(v); }
static WINAPI uint64_t hc__byteswap_uint64(uint64_t v) { return __builtin_bswap64(v); }
static WINAPI int hc__getpid(void) { return getpid(); }
static WINAPI unsigned hc__getdrive(void) { return 3; }
static WINAPI int hc_system(const char *c) { HC_FIXME("system(\"%s\") not supported\n", c ? c : ""); return -1; }
static WINAPI void hc__sleep(ULONG ms) { usleep(ms * 1000); }
static WINAPI char *hc__fullpath(char *b, const char *p, size_t n) { DWORD (WINAPI *gfp)(LPCSTR, DWORD, LPSTR, LPSTR *) = hc_builtin_lookup("kernel32", "GetFullPathNameA"); if (!b) { b = malloc(MAX_PATH * 2); n = MAX_PATH * 2; } return gfp(p, (DWORD)n, b, NULL) ? b : NULL; }
static WINAPI void hc__splitpath(const char *path, char *drv, char *dir, char *fn, char *ext)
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
static WINAPI int hc__splitpath_s(const char *p, char *d, size_t dn, char *di, size_t din, char *f, size_t fn, char *e, size_t en)
{ (void)dn; (void)din; (void)fn; (void)en; hc__splitpath(p, d, di, f, e); return 0; }

/* C++ operator new/delete (mingw libstdc++ is static; MSVC programs use msvcp/vcruntime) */
static WINAPI void *hc__Znwm(size_t n) { return malloc(n ? n : 1); }
static WINAPI void hc__ZdlPv(void *p) { free(p); }

/* data exports */
static int crt_argc_data;
static WINAPI int *hc___p__dummy(void) { return &crt_argc_data; }

HC_EXPORTS("msvcrt", crt,
    HC_X(__iob_func), HC_X(__acrt_iob_func),
    HC_X(vfprintf), HC_X(fprintf), HC_X(vprintf), HC_X(printf), HC_X(vsprintf), HC_X(sprintf), HC_X(vsnprintf), HC_X(snprintf),
    HC_X(_vsnprintf), HC_X(_snprintf), HC_X(sprintf_s), HC_X(vsprintf_s), HC_X(_vscprintf), HC_X(_scprintf),
    HC_X(vfwprintf), HC_X(fwprintf), HC_X(wprintf), HC_X(_vsnwprintf), HC_X(_snwprintf), HC_X(vswprintf_s), HC_X(swprintf_s),
    { "_vswprintf", (void *)hc__vswprintf }, HC_X(swprintf), { "_swprintf", (void *)hc_swprintf }, HC_X(_vscwprintf),
    HC_X(__stdio_common_vfprintf), HC_X(__stdio_common_vsprintf), HC_X(__stdio_common_vsprintf_s), HC_X(__stdio_common_vsnprintf_s),
    HC_X(__stdio_common_vfwprintf), HC_X(__stdio_common_vswprintf), HC_X(__stdio_common_vswprintf_s), HC_X(__stdio_common_vsscanf),
    HC_X(sscanf), HC_X(vsscanf),
    HC_X(fputc), HC_X(putc), HC_X(putchar), HC_X(fputs), HC_X(puts), HC_X(fwrite), HC_X(fread), HC_X(fgetc), HC_X(getc), HC_X(getchar),
    HC_X(ungetc), HC_X(fgets), HC_X(fflush), HC_X(feof), HC_X(ferror), HC_X(clearerr), HC_X(fseek), HC_X(_fseeki64), HC_X(ftell),
    HC_X(_ftelli64), HC_X(rewind), HC_X(fgetpos), HC_X(fsetpos), HC_X(setvbuf), HC_X(setbuf), HC_X(_fileno), HC_X(_lock_file), HC_X(_unlock_file),
    HC_X(fopen), HC_X(_wfopen), HC_X(fopen_s), HC_X(_wfopen_s), HC_X(_fdopen), HC_X(freopen), HC_X(fclose), HC_X(tmpfile),
    HC_X(remove), HC_X(_wremove), HC_X(_unlink), HC_X(rename), HC_X(_wrename),
    HC_X(_open), HC_X(_wopen), HC_X(_close), HC_X(_read), HC_X(_write), HC_X(_lseek), HC_X(_lseeki64), HC_X(_isatty), HC_X(_setmode),
    HC_X(_dup), HC_X(_dup2), HC_X(_access), HC_X(_waccess), HC_X(_mkdir), HC_X(_wmkdir), HC_X(_rmdir), HC_X(_chdir), HC_X(_getcwd),
    HC_X(_get_osfhandle), HC_X(_open_osfhandle), HC_X(_stat64), { "_stat64i32", (void *)hc__stat64 }, HC_X(_wstat64), HC_X(_fstat64),
    { "_fstat64i32", (void *)hc__fstat64 }, { "_wstat64i32", (void *)hc__wstat64 },
    HC_X(_errno), HC_X(_get_errno), HC_X(_set_errno), HC_X(__doserrno), HC_X(_lock), HC_X(_unlock),
    HC_X(__getmainargs), HC_X(__wgetmainargs), HC_X(__set_app_type), HC_X(_set_app_type), HC_X(__setusermatherr), HC_X(_setusermatherr),
    HC_X(_initterm), HC_X(_initterm_e), HC_X(_amsg_exit), HC_X(__p__environ), HC_X(__p__wenviron), HC_X(__p__fmode), HC_X(__p__commode),
    HC_X(__p___argc), HC_X(__p___argv), HC_X(__p___wargv), HC_X(__p__acmdln), HC_X(__p__wcmdln),
    HC_X(_configure_narrow_argv), HC_X(_configure_wide_argv), HC_X(_initialize_narrow_environment), HC_X(_initialize_wide_environment),
    HC_X(_get_initial_narrow_environment), HC_X(_get_initial_wide_environment), HC_X(_set_fmode), HC_X(_get_fmode), HC_X(_set_new_mode),
    HC_X(_configthreadlocale), HC_X(___lc_codepage_func), HC_X(___mb_cur_max_func), { "__lc_codepage_func", (void *)hc___lc_codepage_func_dummy },
    HC_X(_set_error_mode), HC_X(_set_invalid_parameter_handler), HC_X(_invalid_parameter_noinfo), HC_X(_invalid_parameter_noinfo_noreturn),
    HC_X(_invoke_watson), HC_X(_crt_debugger_hook), HC_X(_controlfp), HC_X(_controlfp_s), HC_X(_fpreset), HC_X(_clearfp), HC_X(_statusfp),
    HC_X(_fpclass), HC_X(_isnan), HC_X(_finite),
    HC_X(_onexit), HC_X(atexit), HC_X(_crt_atexit), HC_X(_crt_at_quick_exit), HC_X(_cexit), HC_X(_c_exit), HC_X(exit), HC_X(_exit),
    HC_X(quick_exit), HC_X(abort), HC_X(terminate), HC_X(_initialize_onexit_table), HC_X(_register_onexit_function),
    HC_X(_execute_onexit_table), HC_X(_register_thread_local_exe_atexit_callback), HC_X(_seh_filter_exe), HC_X(_seh_filter_dll),
    HC_X(signal), HC_X(raise), HC_X(__pxcptinfoptrs), HC_X(localeconv), HC_X(setlocale), HC_X(_wsetlocale), HC_X(_create_locale),
    HC_X(_free_locale), HC_X(_get_current_locale), HC_X(___lc_collate_cp_func), HC_X(___lc_locale_name_func),
    HC_X(malloc), HC_X(calloc), HC_X(realloc), HC_X(free), HC_X(_msize), HC_X(_recalloc), HC_X(_expand),
    HC_X(_aligned_malloc), HC_X(_aligned_free), HC_X(_aligned_realloc), HC_X(_aligned_msize),
    HC_X(_malloc_base), HC_X(_free_base), HC_X(_calloc_base), HC_X(_realloc_base), HC_X(_callnewh), HC_X(_query_new_mode), HC_X(_heapchk), HC_X(_resetstkoflw),
    HC_X(memcpy), HC_X(memmove), HC_X(memset), HC_X(memcmp), HC_X(memchr), HC_X(memcpy_s), HC_X(memmove_s), HC_X(_memicmp),
    HC_X(strlen), HC_X(strnlen), HC_X(strcmp), HC_X(strncmp), HC_X(_stricmp), HC_X(_strnicmp), { "_strcmpi", (void *)hc__stricmp },
    { "stricmp", (void *)hc__stricmp }, { "strcasecmp", (void *)hc__stricmp }, { "strncasecmp", (void *)hc__strnicmp },
    HC_X(strcoll), HC_X(_stricoll), HC_X(strcpy), HC_X(strncpy), HC_X(strcat), HC_X(strncat), HC_X(strcpy_s), HC_X(strcat_s), HC_X(strncpy_s), HC_X(strncat_s),
    HC_X(strchr), HC_X(strrchr), HC_X(strstr), HC_X(strpbrk), HC_X(strspn), HC_X(strcspn), HC_X(strtok), HC_X(strtok_s), HC_X(_strdup),
    { "strdup", (void *)hc__strdup }, HC_X(_strlwr), HC_X(_strupr), HC_X(_strlwr_s), HC_X(_strrev), HC_X(strerror), HC_X(strerror_s), HC_X(strxfrm),
    HC_X(tolower), HC_X(toupper), HC_X(_tolower), HC_X(_toupper), HC_X(isalpha), HC_X(isdigit), HC_X(isalnum), HC_X(isspace), HC_X(isupper),
    HC_X(islower), HC_X(isxdigit), HC_X(ispunct), HC_X(isprint), HC_X(isgraph), HC_X(iscntrl), HC_X(isblank), HC_X(_isctype), HC_X(__pctype_func),
    { "_pctype", (void *)&ctype_ptr },
    HC_X(strtol), HC_X(strtoul), HC_X(_strtoi64), HC_X(_strtoui64), HC_X(strtoll), HC_X(strtoull), HC_X(strtod), HC_X(strtof), HC_X(atof),
    HC_X(atoi), HC_X(atol), HC_X(atoll), HC_X(_atoi64), HC_X(_itoa), HC_X(_ltoa), HC_X(_ultoa), HC_X(_i64toa), HC_X(_ui64toa), HC_X(_itoa_s),
    HC_X(abs), HC_X(labs), HC_X(llabs), HC_X(_abs64), HC_X(div), HC_X(ldiv), HC_X(srand), HC_X(rand), HC_X(rand_s),
    HC_X(getenv), HC_X(getenv_s), HC_X(_dupenv_s), HC_X(_wgetenv), HC_X(_putenv), HC_X(_putenv_s),
    HC_X(qsort), HC_X(qsort_s), HC_X(bsearch),
    { "wcslen", (void *)hc_crt_wcslen }, HC_X(wcsnlen), HC_X(wcscmp), HC_X(wcsncmp), HC_X(_wcsicmp), HC_X(_wcsnicmp), HC_X(wcscpy), HC_X(wcsncpy), HC_X(wcscat), HC_X(wcsncat),
    HC_X(wcscpy_s), HC_X(wcscat_s), HC_X(wcsncpy_s), HC_X(wcschr), HC_X(wcsrchr), HC_X(wcsstr), HC_X(wcspbrk), HC_X(wcsspn), HC_X(wcscspn),
    HC_X(_wcsdup), HC_X(_wcslwr), HC_X(_wcsupr), HC_X(_wcslwr_s), HC_X(_wcsupr_s), HC_X(wcstok), HC_X(wcstok_s),
    HC_X(wmemcpy), HC_X(wmemmove), HC_X(wmemset), HC_X(wmemcmp), HC_X(wmemchr), HC_X(towlower), HC_X(towupper),
    HC_X(iswspace), HC_X(iswdigit), HC_X(iswalpha), HC_X(iswalnum), HC_X(iswupper), HC_X(iswlower), HC_X(iswxdigit), HC_X(iswpunct),
    HC_X(iswprint), HC_X(iswctype), HC_X(wcstol), HC_X(wcstoul), HC_X(_wcstoi64), HC_X(wcstod), HC_X(_wtoi), HC_X(_wtol), HC_X(_wtof),
    HC_X(wcstombs), HC_X(mbstowcs), HC_X(mbtowc), HC_X(wctomb), HC_X(mbrtowc), HC_X(wcrtomb), HC_X(mbrlen), HC_X(mblen), HC_X(mbsrtowcs),
    HC_X(wcsrtombs), HC_X(btowc), HC_X(wctob), HC_X(fputwc), HC_X(fputws), HC_X(_putws), HC_X(fgetwc), HC_X(fgetws),
    HC_X(_time64), HC_X(_time32), { "time", (void *)hc__time64 }, HC_X(clock), HC_X(_localtime64), HC_X(_gmtime64), HC_X(_localtime64_s),
    HC_X(_gmtime64_s), HC_X(_localtime32), { "localtime", (void *)hc__localtime64 }, { "gmtime", (void *)hc__gmtime64 },
    HC_X(_mktime64), { "mktime", (void *)hc__mktime64 }, HC_X(_mkgmtime64), HC_X(strftime), HC_X(_difftime64), HC_X(_tzset), HC_X(_timespec64_get),
    HC_M(sin), HC_M(cos), HC_M(tan), HC_M(asin), HC_M(acos), HC_M(atan), HC_M(sinh), HC_M(cosh), HC_M(tanh), HC_M(asinh), HC_M(acosh), HC_M(atanh),
    HC_M(exp), HC_M(exp2), HC_M(expm1), HC_M(log), HC_M(log10), HC_M(log2), HC_M(log1p), HC_M(sqrt), HC_M(cbrt), HC_M(floor), HC_M(ceil),
    HC_M(round), HC_M(trunc), HC_M(fabs), HC_M(rint), HC_M(nearbyint), HC_M(erf), HC_M(erfc), HC_M(tgamma), HC_M(lgamma), HC_M(logb),
    HC_M(pow), HC_M(atan2), HC_M(fmod), HC_M(hypot), HC_M(fmin), HC_M(fmax), HC_M(copysign), HC_M(remainder), HC_M(nextafter), HC_M(fdim),
    HC_M(sinf), HC_M(cosf), HC_M(tanf), HC_M(asinf), HC_M(acosf), HC_M(atanf), HC_M(expf), HC_M(exp2f), HC_M(logf), HC_M(log10f), HC_M(log2f),
    HC_M(sqrtf), HC_M(floorf), HC_M(ceilf), HC_M(roundf), HC_M(truncf), HC_M(fabsf), HC_M(sinhf), HC_M(coshf), HC_M(tanhf), HC_M(cbrtf), HC_M(rintf),
    HC_M(powf), HC_M(atan2f), HC_M(fmodf), HC_M(hypotf), HC_M(fminf), HC_M(fmaxf), HC_M(copysignf),
    HC_X(ldexp), HC_X(frexp), HC_X(modf), HC_X(modff), HC_X(ldexpf), HC_X(frexpf), HC_X(fma), HC_X(fmaf), HC_X(lround), HC_X(lrint),
    HC_X(llround), HC_X(llrint), HC_X(lroundf), HC_X(lrintf), HC_X(_copysign), HC_X(_chgsign), HC_X(_hypot), HC_X(_logb), HC_X(_nextafter),
    HC_X(_dclass), HC_X(_fdclass), HC_X(_dsign), HC_X(_fdsign), { "_HUGE", (void *)&crt_huge },
    HC_X(_rotl), HC_X(_rotr), HC_X(_rotl64), HC_X(_byteswap_ushort), HC_X(_byteswap_ulong), HC_X(_byteswap_uint64),
    HC_X(_getpid), HC_X(_getdrive), HC_X(system), HC_X(_sleep), HC_X(_fullpath), HC_X(_splitpath), HC_X(_splitpath_s),
    HC_X(_Znwm), HC_X(_ZdlPv),
    { "__initenv", (void *)&crt_initenv }, { "__winitenv", (void *)&crt_winitenv }, { "_environ", (void *)&crt_environ },
    { "_wenviron", (void *)&crt_wenviron }, { "_fmode", (void *)&crt_fmode }, { "_commode", (void *)&crt_commode },
    { "__argc", (void *)&crt_argc }, { "__argv", (void *)&crt_argv }, { "__wargv", (void *)&crt_wargv },
    { "_acmdln", (void *)&crt_acmdln }, { "_wcmdln", (void *)&crt_wcmdln }, { "_dummy_p", (void *)hc___p__dummy })
