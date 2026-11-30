/*
 * More of ntdll's runtime library, the pure-algorithm parts programs and native DLLs call
 * directly (Windows' documented and observed behaviour; tests/rtl.c has the cases):
 *
 *   strings    counted ANSI/Unicode string helpers that are not code-page conversions:
 *              compare/equal/prefix/copy/append/upper, integer <-> text, character search,
 *              duplicate/erase, the *Ex initialisers, case mapping of single characters
 *   memory     RtlCompareMemoryUlong, RtlFillMemoryUlong
 */
#include "titania.h"
#include "nls.h"

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D,
    ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    ST_NAME_TOO_LONG = (NTSTATUS)0xC0000106, ST_NOT_FOUND = (NTSTATUS)0xC0000225;

struct STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };

/* Unicode case mapping of one UTF-16 unit, as RtlUpcaseUnicodeChar/RtlDowncaseUnicodeChar
 * (locale independent; surrogates and unassigned units map to themselves) */
WCHAR wup(WCHAR c)
{
    if (c < 0x80) return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c;
    if (c >= 0xD800 && c <= 0xDFFF) return c;
    WCHAR r = c;
    tt_nls_case(nullptr, true, &c, 1, &r, 1);
    return r;
}
WCHAR wdown(WCHAR c)
{
    if (c < 0x80) return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c;
    if (c >= 0xD800 && c <= 0xDFFF) return c;
    WCHAR r = c;
    tt_nls_case(nullptr, false, &c, 1, &r, 1);
    return r;
}
/* RtlUpperChar maps only ASCII a-z on Windows (every code page) */
inline unsigned char aup(unsigned char c) { return c >= 'a' && c <= 'z' ? (unsigned char)(c - 32) : c; }

template <class C> int digit_of(C c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    return -1;
}
/* RtlCharToInteger / RtlUnicodeStringToInteger: leading white space (<= ' '), one sign, a 0b/0o/0x
 * prefix when base is 0, then digits up to the first that does not fit; no digits is 0 */
template <class C> NTSTATUS text_to_ulong(const C *s, size_t n, ULONG base, ULONG *value)
{
    size_t i = 0;
    bool counted = n != (size_t)-1;   /* a counted string skips embedded NULs as white space */
    while (i < n && (counted || s[i]) && (unsigned)s[i] <= ' ') i++;
    bool neg = false;
    if (i < n && s[i] == '+') i++;
    else if (i < n && s[i] == '-') { neg = true; i++; }
    if (base == 0) {
        base = 10;
        if (i + 1 < n && s[i] == '0') {
            if (s[i + 1] == 'b') { base = 2; i += 2; }
            else if (s[i + 1] == 'o') { base = 8; i += 2; }
            else if (s[i + 1] == 'x') { base = 16; i += 2; }
        }
    } else if (base != 2 && base != 8 && base != 10 && base != 16) return ST_INVALID_PARAMETER;
    if (!value) return ST_ACCESS_VIOLATION;
    ULONG v = 0;
    for (; i < n && s[i]; i++) {
        int d = digit_of(s[i]);
        if (d < 0 || (ULONG)d >= base) break;
        v = v * base + (ULONG)d;
    }
    *value = neg ? 0u - v : v;
    return ST_SUCCESS;
}
/* digits of v in base (upper case) at the end of buf[66]; returns the first */
char *ulong_text(uint64_t v, ULONG base, char *end)
{
    *--end = 0;
    do { int d = (int)(v % base); *--end = (char)(d < 10 ? '0' + d : 'A' + d - 10); v /= base; } while (v);
    return end;
}
bool valid_base(ULONG *base)
{
    if (*base == 0) *base = 10;
    return *base == 2 || *base == 8 || *base == 10 || *base == 16;
}
/* RtlIntegerToChar / RtlLargeIntegerToChar: NUL only when it fits */
NTSTATUS int_to_char(uint64_t v, ULONG base, ULONG length, char *out)
{
    if (!valid_base(&base)) return ST_INVALID_PARAMETER;
    char buf[66], *p = ulong_text(v, base, buf + sizeof buf);
    ULONG len = (ULONG)(buf + sizeof buf - 1 - p);
    if (len > length) return ST_BUFFER_OVERFLOW;
    if (!out) return ST_ACCESS_VIOLATION;
    memcpy(out, p, len < length ? len + 1 : len);
    return ST_SUCCESS;
}
/* RtlIntegerToUnicodeString / RtlInt64ToUnicodeString: Length is set even when the text and its
 * NUL do not fit (STATUS_BUFFER_OVERFLOW) */
NTSTATUS int_to_ustr(uint64_t v, ULONG base, UNICODE_STRING *s)
{
    if (!valid_base(&base)) return ST_INVALID_PARAMETER;
    if (!s) return ST_ACCESS_VIOLATION;
    char buf[66], *p = ulong_text(v, base, buf + sizeof buf);
    USHORT len = (USHORT)(buf + sizeof buf - 1 - p);
    s->Length = (USHORT)(len * 2);
    if (s->Length >= s->MaximumLength) return ST_BUFFER_OVERFLOW;
    for (USHORT i = 0; i <= len; i++) s->Buffer[i] = (WCHAR)(unsigned char)p[i];
    return ST_SUCCESS;
}

} // namespace

/* ================================================================== counted ANSI strings */

static WINAPI char tt_RtlUpperChar(char c) { return (char)aup((unsigned char)c); }
static WINAPI LONG tt_RtlCompareString(const STRING_ *a, const STRING_ *b, BOOLEAN ci)
{
    USHORT n = a->Length < b->Length ? a->Length : b->Length;
    const unsigned char *x = (const unsigned char *)a->Buffer, *y = (const unsigned char *)b->Buffer;
    for (USHORT i = 0; i < n; i++) {
        int cx = ci ? aup(x[i]) : x[i], cy = ci ? aup(y[i]) : y[i];
        if (cx != cy) return cx - cy;
    }
    return (LONG)a->Length - (LONG)b->Length;
}
static WINAPI BOOLEAN tt_RtlEqualString(const STRING_ *a, const STRING_ *b, BOOLEAN ci)
{
    return a->Length == b->Length && tt_RtlCompareString(a, b, ci) == 0;
}
/* is a a prefix of b */
static WINAPI BOOLEAN tt_RtlPrefixString(const STRING_ *a, const STRING_ *b, BOOLEAN ci)
{
    if (a->Length > b->Length) return FALSE;
    for (USHORT i = 0; i < a->Length; i++) {
        unsigned char x = (unsigned char)a->Buffer[i], y = (unsigned char)b->Buffer[i];
        if (ci ? aup(x) != aup(y) : x != y) return FALSE;
    }
    return TRUE;
}
/* copies what fits; no terminator; a NULL source empties the destination */
static WINAPI void tt_RtlCopyString(STRING_ *dst, const STRING_ *src)
{
    if (!src) { dst->Length = 0; return; }
    USHORT n = src->Length < dst->MaximumLength ? src->Length : dst->MaximumLength;
    memmove(dst->Buffer, src->Buffer, n);
    dst->Length = n;
}
static WINAPI void tt_RtlUpperString(STRING_ *dst, const STRING_ *src)
{
    USHORT n = src->Length < dst->MaximumLength ? src->Length : dst->MaximumLength;
    for (USHORT i = 0; i < n; i++) dst->Buffer[i] = (char)aup((unsigned char)src->Buffer[i]);
    dst->Length = n;
}
static WINAPI NTSTATUS tt_RtlAppendStringToString(STRING_ *dst, const STRING_ *src)
{
    if (!src->Length) return ST_SUCCESS;
    unsigned total = (unsigned)dst->Length + src->Length;
    if (total > dst->MaximumLength) return ST_BUFFER_TOO_SMALL;
    memmove(dst->Buffer + dst->Length, src->Buffer, src->Length);
    dst->Length = (USHORT)total;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlAppendAsciizToString(STRING_ *dst, const char *src)
{
    if (!src) return ST_SUCCESS;
    size_t n = strlen(src);
    if (n + dst->Length > dst->MaximumLength) return ST_BUFFER_TOO_SMALL;
    memmove(dst->Buffer + dst->Length, src, n);
    dst->Length = (USHORT)(dst->Length + n);
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlInitAnsiStringEx(STRING_ *s, const char *src)
{
    if (src) {
        size_t n = strlen(src);
        if (n > 0xFFFE) return ST_NAME_TOO_LONG;
        s->Length = (USHORT)n; s->MaximumLength = (USHORT)(n + 1);
    } else s->Length = s->MaximumLength = 0;
    s->Buffer = (char *)src;
    return ST_SUCCESS;
}
static WINAPI void tt_RtlFreeOemString(STRING_ *s) { if (s && s->Buffer) { tt_heap_free(s->Buffer); s->Buffer = NULL; s->Length = s->MaximumLength = 0; } }

/* ================================================================== integers and text */

static WINAPI NTSTATUS tt_RtlCharToInteger(const char *s, ULONG base, ULONG *value)
{
    if (!s) return ST_ACCESS_VIOLATION;
    return text_to_ulong(s, (size_t)-1, base, value);
}
static WINAPI NTSTATUS tt_RtlUnicodeStringToInteger(const UNICODE_STRING *s, ULONG base, ULONG *value)
{
    if (!s) return ST_ACCESS_VIOLATION;
    return text_to_ulong(s->Buffer, s->Length / 2, base, value);
}
static WINAPI NTSTATUS tt_RtlIntegerToChar(ULONG v, ULONG base, ULONG length, char *out) { return int_to_char(v, base, length, out); }
static WINAPI NTSTATUS tt_RtlLargeIntegerToChar(const ULONGLONG *v, ULONG base, ULONG length, char *out)
{
    if (!v) return ST_ACCESS_VIOLATION;
    return int_to_char(*v, base, length, out);
}
static WINAPI NTSTATUS tt_RtlIntegerToUnicodeString(ULONG v, ULONG base, UNICODE_STRING *s) { return int_to_ustr(v, base, s); }
static WINAPI NTSTATUS tt_RtlInt64ToUnicodeString(ULONGLONG v, ULONG base, UNICODE_STRING *s) { return int_to_ustr(v, base, s); }

/* ================================================================== counted Unicode strings */

static WINAPI WCHAR tt_RtlUpcaseUnicodeChar(WCHAR c) { return wup(c); }
static WINAPI WCHAR tt_RtlDowncaseUnicodeChar(WCHAR c) { return wdown(c); }
static WINAPI NTSTATUS tt_RtlDowncaseUnicodeString(UNICODE_STRING *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    if (!dst || !src) return ST_INVALID_PARAMETER;
    USHORT len = src->Length;
    if (alloc) {
        WCHAR *b = (WCHAR *)tt_heap_alloc(len + 2u, false);
        if (!b) return ST_NO_MEMORY;
        dst->Buffer = b; dst->MaximumLength = (USHORT)(len + 2u > 0xFFFF ? 0xFFFF : len + 2u);
    } else if (dst->MaximumLength < len) return ST_BUFFER_OVERFLOW;
    for (USHORT i = 0; i < len / 2; i++) dst->Buffer[i] = wdown(src->Buffer[i]);
    dst->Length = len;
    return ST_SUCCESS;
}
/* lengths in characters */
static WINAPI LONG tt_RtlCompareUnicodeStrings(const WCHAR *a, SIZE_T la, const WCHAR *b, SIZE_T lb, BOOLEAN ci)
{
    SIZE_T n = la < lb ? la : lb;
    for (SIZE_T i = 0; i < n; i++) {
        WCHAR x = ci ? wup(a[i]) : a[i], y = ci ? wup(b[i]) : b[i];
        if (x != y) return (LONG)x - (LONG)y;
    }
    return (LONG)(la - lb);
}
static WINAPI BOOLEAN tt_RtlPrefixUnicodeString(const UNICODE_STRING *a, const UNICODE_STRING *b, BOOLEAN ci)
{
    if (a->Length > b->Length) return FALSE;
    for (USHORT i = 0; i < a->Length / 2; i++)
        if (ci ? wup(a->Buffer[i]) != wup(b->Buffer[i]) : a->Buffer[i] != b->Buffer[i]) return FALSE;
    return TRUE;
}
static WINAPI NTSTATUS tt_RtlInitUnicodeStringEx(UNICODE_STRING *s, const WCHAR *src)
{
    if (src) {
        size_t n = tt_wcslen(src) * 2;
        if (n > 0xFFFC) return ST_NAME_TOO_LONG;
        s->Length = (USHORT)n; s->MaximumLength = (USHORT)(n + 2);
    } else s->Length = s->MaximumLength = 0;
    s->Buffer = (WCHAR *)src;
    return ST_SUCCESS;
}
/* flags: 1 RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE, 2 ..._ALLOCATE_NULL_STRING (only with 1) */
static WINAPI NTSTATUS tt_RtlDuplicateUnicodeString(ULONG flags, const UNICODE_STRING *src, UNICODE_STRING *dst)
{
    if (!src || !dst || src->Length > src->MaximumLength || (!src->Length && src->MaximumLength && !src->Buffer) ||
        flags == 2 || flags > 3) return ST_INVALID_PARAMETER;
    if (!src->Length && flags != 3) { dst->Length = dst->MaximumLength = 0; dst->Buffer = NULL; return ST_SUCCESS; }
    unsigned max = src->Length + (flags ? 2u : 0u);
    if (max > 0xFFFF) return ST_INVALID_PARAMETER;
    WCHAR *b = (WCHAR *)tt_heap_alloc(max ? max : 2, false);
    if (!b) return ST_NO_MEMORY;
    memcpy(b, src->Buffer, src->Length);
    if (flags) b[src->Length / 2] = 0;
    dst->Buffer = b; dst->Length = src->Length; dst->MaximumLength = (USHORT)max;
    return ST_SUCCESS;
}
static WINAPI void tt_RtlEraseUnicodeString(UNICODE_STRING *s)
{
    if (s && s->Buffer) { memset(s->Buffer, 0, s->MaximumLength); s->Length = 0; }
}
/* flags 0: first character of main that is in set, 1: the last one, 2: first not in set, 3:
 * last not in set; *pos: byte offset just past a forward match, of a backward match */
static WINAPI NTSTATUS tt_RtlFindCharInUnicodeString(ULONG flags, const UNICODE_STRING *main, const UNICODE_STRING *set, USHORT *pos)
{
    if (flags > 3) return ST_INVALID_PARAMETER;
    int n = main->Length / 2, m = set->Length / 2;
    bool want = !(flags & 2), back = flags & 1;
    auto in_set = [&](WCHAR c) { for (int j = 0; j < m; j++) if (set->Buffer[j] == c) return true; return false; };
    for (int k = 0; k < n; k++) {
        int i = back ? n - 1 - k : k;
        if (in_set(main->Buffer[i]) == want) { *pos = (USHORT)((back ? i : i + 1) * 2); return ST_SUCCESS; }
    }
    *pos = 0;
    return ST_NOT_FOUND;
}
static WINAPI BOOLEAN tt_RtlEqualComputerName(const UNICODE_STRING *a, const UNICODE_STRING *b)
{
    if (a->Length != b->Length) return FALSE;
    for (USHORT i = 0; i < a->Length / 2; i++) if (wup(a->Buffer[i]) != wup(b->Buffer[i])) return FALSE;
    return TRUE;
}

/* ================================================================== memory */

/* bytes from the start that are whole ULONGs equal to value */
static WINAPI SIZE_T tt_RtlCompareMemoryUlong(const void *src, SIZE_T len, ULONG value)
{
    const ULONG *p = (const ULONG *)src;
    SIZE_T i = 0, n = len / 4;
    while (i < n && p[i] == value) i++;
    return i * 4;
}
static WINAPI void tt_RtlFillMemoryUlong(void *dst, SIZE_T len, ULONG value)
{
    ULONG *p = (ULONG *)dst;
    for (SIZE_T i = 0; i < len / 4; i++) p[i] = value;
}

TT_EXPORTS("ntdll", rtl_ext,
    TT_X(RtlUpperChar), TT_X(RtlCompareString), TT_X(RtlEqualString), TT_X(RtlPrefixString), TT_X(RtlCopyString), TT_X(RtlUpperString),
    TT_X(RtlAppendStringToString), TT_X(RtlAppendAsciizToString), TT_X(RtlInitAnsiStringEx), TT_X(RtlFreeOemString),
    TT_X(RtlCharToInteger), TT_X(RtlUnicodeStringToInteger), TT_X(RtlIntegerToChar), TT_X(RtlLargeIntegerToChar),
    TT_X(RtlIntegerToUnicodeString), TT_X(RtlInt64ToUnicodeString),
    TT_X(RtlUpcaseUnicodeChar), TT_X(RtlDowncaseUnicodeChar), TT_X(RtlDowncaseUnicodeString), TT_X(RtlCompareUnicodeStrings),
    TT_X(RtlPrefixUnicodeString), TT_X(RtlInitUnicodeStringEx), TT_X(RtlDuplicateUnicodeString), TT_X(RtlEraseUnicodeString),
    TT_X(RtlFindCharInUnicodeString), TT_X(RtlEqualComputerName), { "RtlEqualDomainName", (void *)tt_RtlEqualComputerName },
    TT_X(RtlCompareMemoryUlong), TT_X(RtlFillMemoryUlong))
