/*
 * More of ntdll's runtime library, the pure-algorithm parts programs and native DLLs call
 * directly (Windows' documented and observed behaviour; tests/rtl.c has the cases):
 *
 *   strings    counted ANSI/Unicode string helpers that are not code-page conversions:
 *              compare/equal/prefix/copy/append/upper, integer <-> text, character search,
 *              duplicate/erase, the *Ex initialisers, case mapping of single characters
 *   memory     RtlCompareMemoryUlong, RtlFillMemoryUlong
 *   bitmaps    runs of set/clear bits: first or longest runs, next forward, last backward
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#include "nls.h"
#define TT_NOSP __attribute__((no_stack_protector))

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D,
    ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    ST_NAME_TOO_LONG = (NTSTATUS)0xC0000106, ST_NOT_FOUND = (NTSTATUS)0xC0000225;

struct STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };

/* Unicode case mapping of one UTF-16 unit, as RtlUpcaseUnicodeChar/RtlDowncaseUnicodeChar
 * (locale independent; surrogates and unassigned units map to themselves) */
WCHAR wup(WCHAR c)
{
    return tt_upcase16(c);
}
WCHAR wdown(WCHAR c)
{
    return tt_downcase16_hot(c);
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
    NTSTATUS pst = 0;
    auto rd = [&](size_t idx, C &ch) -> bool {
        if (!tt_probe_read_val(s + idx, &ch, &pst)) return false;
        return true;
    };
    C ch = 0;
    while (i < n) {
        if (!rd(i, ch)) return pst;
        if ((!counted && !ch) || (unsigned)ch > ' ') break;
        i++;
    }
    bool neg = false;
    if (i < n) {
        if (!rd(i, ch)) return pst;
        if (ch == '+') i++;
        else if (ch == '-') { neg = true; i++; }
    }
    if (base == 0) {
        base = 10;
        if (i + 1 < n) {
            C c0 = 0, c1 = 0;
            if (!rd(i, c0)) return pst;
            if (c0 == '0') {
                if (!rd(i + 1, c1)) return pst;
                if (c1 == 'b') { base = 2; i += 2; }
                else if (c1 == 'o') { base = 8; i += 2; }
                else if (c1 == 'x') { base = 16; i += 2; }
            }
        }
    } else if (base != 2 && base != 8 && base != 10 && base != 16) return ST_INVALID_PARAMETER;
    if (!value) return ST_ACCESS_VIOLATION;
    ULONG v = 0;
    for (; i < n; i++) {
        if (!rd(i, ch)) return pst;
        if (!ch) break;
        int d = digit_of(ch);
        if (d < 0 || (ULONG)d >= base) break;
        v = v * base + (ULONG)d;
    }
    ULONG out = neg ? 0u - v : v;
    if (!tt_probe_write_val(value, out, &pst)) return pst;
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
    NTSTATUS pst = 0;
    ULONG copy = len < length ? len + 1 : len;
    if (!out) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out, copy, &pst)) return pst;
    memcpy(out, p, copy);
    return ST_SUCCESS;
}
/* RtlIntegerToUnicodeString / RtlInt64ToUnicodeString: Length stays unchanged when the text and its
 * NUL do not fit (STATUS_BUFFER_OVERFLOW, Win11 26100) */
NTSTATUS int_to_ustr(uint64_t v, ULONG base, UNICODE_STRING *s)
{
    if (!valid_base(&base)) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!s) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(s, sizeof(*s), &pst)) return pst;
    char buf[66], *p = ulong_text(v, base, buf + sizeof buf);
    USHORT len = (USHORT)(buf + sizeof buf - 1 - p);
    USHORT byte_len = (USHORT)(len * 2);
    if ((ULONG)byte_len + 2u > s->MaximumLength) return ST_BUFFER_OVERFLOW;
    if (!s->Buffer) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(s->Buffer, (size_t)byte_len + 2u, &pst)) return pst;
    for (USHORT i = 0; i <= len; i++) s->Buffer[i] = (WCHAR)(unsigned char)p[i];
    s->Length = byte_len;
    return ST_SUCCESS;
}

} // namespace

/* ================================================================== counted ANSI strings */

static WINAPI char tt_RtlUpperChar(char c) { return (char)aup((unsigned char)c); }
static WINAPI LONG tt_RtlCompareString(const STRING_ *a, const STRING_ *b, BOOLEAN ci)
{
    if (!a || !b) return a ? 1 : (b ? -1 : 0);
    USHORT n = a->Length < b->Length ? a->Length : b->Length;
    const unsigned char *x = (const unsigned char *)a->Buffer, *y = (const unsigned char *)b->Buffer;
    if (n && (!x || !y)) return x ? 1 : (y ? -1 : 0);
    for (USHORT i = 0; i < n; i++) {
        int cx = ci ? aup(x[i]) : x[i], cy = ci ? aup(y[i]) : y[i];
        if (cx != cy) return cx - cy;
    }
    return (LONG)a->Length - (LONG)b->Length;
}
static WINAPI BOOLEAN tt_RtlEqualString(const STRING_ *a, const STRING_ *b, BOOLEAN ci)
{
    if (!a || !b) return a == b;
    return a->Length == b->Length && tt_RtlCompareString(a, b, ci) == 0;
}
/* is a a prefix of b */
static WINAPI BOOLEAN tt_RtlPrefixString(const STRING_ *a, const STRING_ *b, BOOLEAN ci)
{
    if (!a || !b) return FALSE;
    if (a->Length > b->Length) return FALSE;
    if (a->Length && (!a->Buffer || !b->Buffer)) return FALSE;
    for (USHORT i = 0; i < a->Length; i++) {
        unsigned char x = (unsigned char)a->Buffer[i], y = (unsigned char)b->Buffer[i];
        if (ci ? aup(x) != aup(y) : x != y) return FALSE;
    }
    return TRUE;
}
/* copies what fits; no terminator; a NULL source empties the destination */
static WINAPI void tt_RtlCopyString(STRING_ *dst, const STRING_ *src)
{
    if (!dst) return;
    if (!src) { dst->Length = 0; return; }
    USHORT n = src->Length < dst->MaximumLength ? src->Length : dst->MaximumLength;
    if (n && (!dst->Buffer || !src->Buffer)) { dst->Length = 0; return; }
    if (n) memmove(dst->Buffer, src->Buffer, n);
    dst->Length = n;
}
static WINAPI void tt_RtlUpperString(STRING_ *dst, const STRING_ *src)
{
    if (!dst || !src) return;
    USHORT n = src->Length < dst->MaximumLength ? src->Length : dst->MaximumLength;
    if (n && (!dst->Buffer || !src->Buffer)) { dst->Length = 0; return; }
    for (USHORT i = 0; i < n; i++) dst->Buffer[i] = (char)aup((unsigned char)src->Buffer[i]);
    dst->Length = n;
}
static WINAPI NTSTATUS tt_RtlAppendStringToString(STRING_ *dst, const STRING_ *src)
{
    if (!dst || !src) return ST_INVALID_PARAMETER;
    if (!src->Length) return ST_SUCCESS;
    unsigned total = (unsigned)dst->Length + src->Length;
    if (total > dst->MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (!dst->Buffer || !src->Buffer) return ST_INVALID_PARAMETER;
    memmove(dst->Buffer + dst->Length, src->Buffer, src->Length);
    dst->Length = (USHORT)total;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlAppendAsciizToString(STRING_ *dst, const char *src)
{
    if (!dst) return ST_INVALID_PARAMETER;
    if (!src) return ST_SUCCESS;
    STRING_ d{};
    if (!tt_peek_copy(&d, dst, sizeof d)) return ST_ACCESS_VIOLATION;
    size_t avail = d.MaximumLength >= d.Length ? (size_t)(d.MaximumLength - d.Length) : 0;
    std::string snap;
    switch (tt_peek_cstr_u8(src, snap, avail + 1, false)) {
    case TT_PROBE_STR_OK:       break;
    case TT_PROBE_STR_TOO_LONG: return ST_BUFFER_TOO_SMALL;
    case TT_PROBE_STR_OOM:      return ST_NO_MEMORY;
    default:                    return ST_ACCESS_VIOLATION;
    }
    size_t n = snap.size();
    if (n + d.Length > d.MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (n && !d.Buffer) return ST_INVALID_PARAMETER;
    if (n && !tt_poke_copy(d.Buffer + d.Length, snap.data(), n)) return ST_ACCESS_VIOLATION;
    USHORT new_len = (USHORT)(d.Length + n);
    if (!tt_poke_copy(&dst->Length, &new_len, sizeof new_len)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlInitAnsiStringEx(STRING_ *s, const char *src)
{
    if (!s) return ST_INVALID_PARAMETER;
    s->Length = s->MaximumLength = 0; s->Buffer = (char *)src;   /* Windows: an empty string on NAME_TOO_LONG */
    if (src) {
        size_t n = 0;
        if (!tt_safe_strnlen(src, 1, 0xFFFF, &n)) return ST_ACCESS_VIOLATION;
        if (n > 0xFFFE) return ST_NAME_TOO_LONG;
        s->Length = (USHORT)n; s->MaximumLength = (USHORT)(n + 1);
    }
    return ST_SUCCESS;
}
static WINAPI void tt_RtlFreeOemString(STRING_ *s) { if (s && s->Buffer) { tt_heap_free(s->Buffer); s->Buffer = NULL; s->Length = s->MaximumLength = 0; } }

/* ================================================================== integers and text */

static WINAPI TT_NOSP NTSTATUS tt_RtlCharToInteger(const char *s, ULONG base, ULONG *value)
{
    if (!s) return ST_ACCESS_VIOLATION;
    return text_to_ulong(s, (size_t)-1, base, value);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlUnicodeStringToInteger(const UNICODE_STRING *s, ULONG base, ULONG *value)
{
    if (!s) return ST_ACCESS_VIOLATION;
    NTSTATUS pst = 0;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(s, &u, &pst)) return pst;
    if (u.Length == 0 || (u.Length & 1)) {
        if (value && !tt_probe_write_val(value, (ULONG)0, &pst)) return pst;
        return ST_INVALID_PARAMETER;
    }
    if (!u.Buffer) return ST_ACCESS_VIOLATION;
    NTSTATUS st = text_to_ulong(u.Buffer, u.Length / 2, base, value);
    if (st == ST_INVALID_PARAMETER && value) {   /* bad base: Windows zeroes *value (RtlCharToInteger does not) */
        if (!tt_probe_write_val(value, (ULONG)0, &pst)) return pst;
    }
    return st;
}
static WINAPI NTSTATUS tt_RtlIntegerToChar(ULONG v, ULONG base, ULONG length, char *out) { return int_to_char(v, base, length, out); }
static WINAPI TT_NOSP NTSTATUS tt_RtlLargeIntegerToChar(const ULONGLONG *v, ULONG base, ULONG length, char *out)
{
    ULONGLONG val = 0;
    NTSTATUS pst = 0;
    if (!v) return ST_ACCESS_VIOLATION;
    if (!tt_probe_read_val(v, &val, &pst)) return pst;
    return int_to_char(val, base, length, out);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlIntegerToUnicodeString(ULONG v, ULONG base, UNICODE_STRING *s) { return int_to_ustr(v, base, s); }
static WINAPI TT_NOSP NTSTATUS tt_RtlInt64ToUnicodeString(ULONGLONG v, ULONG base, UNICODE_STRING *s) { return int_to_ustr(v, base, s); }

/* ================================================================== counted Unicode strings */

static WINAPI WCHAR tt_RtlUpcaseUnicodeChar(WCHAR c) { return wup(c); }
static WINAPI WCHAR tt_RtlDowncaseUnicodeChar(WCHAR c) { return wdown(c); }
static WINAPI TT_NOSP NTSTATUS tt_RtlDowncaseUnicodeString(UNICODE_STRING *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    if (!dst || !src) return ST_INVALID_PARAMETER;
    USHORT len = src->Length;
    const WCHAR *sbuf = src->Buffer;
    WCHAR *dbuf = nullptr;
    if (alloc) {
        if ((ULONG)len + 2u > 0xFFFFu) return ST_BUFFER_OVERFLOW;
        if (len >= 2 && !sbuf) return ST_ACCESS_VIOLATION;
        dbuf = (WCHAR *)tt_heap_alloc(len + 2u, false);
        if (!dbuf) return ST_NO_MEMORY;
    } else {
        if (dst->MaximumLength < len) return ST_BUFFER_OVERFLOW;
        if (len >= 2 && (!sbuf || !dst->Buffer)) return ST_ACCESS_VIOLATION;
        dbuf = dst->Buffer;
    }
    tt::UnwindUndo undo_dbuf(alloc ? (void *)dbuf : nullptr, tt_heap_free);
    for (USHORT i = 0; i < len / 2; i++) dbuf[i] = wdown(sbuf[i]);
    if (alloc) {
        dbuf[len / 2] = 0;
        dst->Buffer = dbuf;
        dst->MaximumLength = (USHORT)(len + 2u);
    }
    dst->Length = len;
    undo_dbuf.end();
    return ST_SUCCESS;
}
/* lengths in characters */
static WINAPI LONG tt_RtlCompareUnicodeStrings(const WCHAR *a, SIZE_T la, const WCHAR *b, SIZE_T lb, BOOLEAN ci)
{
    SIZE_T n = la < lb ? la : lb;
    for (SIZE_T i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (ci && x != y) { x = tt_upcase16_hot(x); y = tt_upcase16_hot(y); }
        if (x != y) return (LONG)x - (LONG)y;
    }
    if (la == lb) return 0;
    if (la < lb) {
        SIZE_T d = lb - la;
        return d >= 0x80000000u ? (LONG)0x80000000 : -(LONG)d;
    }
    SIZE_T d = la - lb;
    return d > 0x7FFFFFFFu ? (LONG)0x7FFFFFFF : (LONG)d;
}
static WINAPI BOOLEAN tt_RtlPrefixUnicodeString(const UNICODE_STRING *a, const UNICODE_STRING *b, BOOLEAN ci)
{
    if (!a || !b) return FALSE;
    if (a->Length > b->Length) return FALSE;
    if (a->Length >= 2 && (!a->Buffer || !b->Buffer)) return FALSE;
    for (USHORT i = 0; i < a->Length / 2; i++) {
        WCHAR x = a->Buffer[i], y = b->Buffer[i];
        if (x != y && (!ci || tt_upcase16_hot(x) != tt_upcase16_hot(y))) return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlInitUnicodeStringEx(UNICODE_STRING *s, const WCHAR *src)
{
    if (!s) return ST_INVALID_PARAMETER;
    s->Length = s->MaximumLength = 0; s->Buffer = (WCHAR *)src;   /* Windows: an empty string on NAME_TOO_LONG */
    if (src) {
        size_t n = 0;
        if (!tt_safe_strnlen(src, 2, 0x7FFF, &n)) return ST_ACCESS_VIOLATION;
        if (n > 0x7FFE) return ST_NAME_TOO_LONG;
        s->Length = (USHORT)(n * 2); s->MaximumLength = (USHORT)((n + 1) * 2);
    }
    return ST_SUCCESS;
}
/* flags: 1 RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE, 2 ..._ALLOCATE_NULL_STRING (only with 1) */
static WINAPI TT_NOSP NTSTATUS tt_RtlDuplicateUnicodeString(ULONG flags, const UNICODE_STRING *src, UNICODE_STRING *dst)
{
    if (!dst) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    UNICODE_STRING s = {};
    if (src && !tt_probe_read_val(src, &s, &pst)) return pst;
    if ((s.Length & 1u) || (s.MaximumLength & 1u) || s.Length > s.MaximumLength ||
        (s.MaximumLength && !s.Buffer) || flags == 2 || flags > 3) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dst, sizeof *dst, &pst)) return pst;
    if (!s.Length && flags != 3) {
        UNICODE_STRING z = {};
        if (!tt_poke_copy(dst, &z, sizeof z)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    unsigned max = s.Length + (flags ? 2u : 0u);
    if (max > 0xFFFF) return ST_INVALID_PARAMETER;
    if (s.Length && !tt_probe_read_range(s.Buffer, s.Length, &pst)) return pst;
    WCHAR *b = (WCHAR *)tt_heap_alloc(max ? max : 2, false);
    if (!b) return ST_NO_MEMORY;
    if (s.Length && !tt_peek_copy(b, s.Buffer, s.Length)) { tt_heap_free(b); return ST_ACCESS_VIOLATION; }
    if (flags) b[s.Length / 2] = 0;
    UNICODE_STRING out = {};
    out.Length = s.Length;
    out.MaximumLength = (USHORT)max;
    out.Buffer = b;
    if (!tt_poke_copy(dst, &out, sizeof out)) { tt_heap_free(b); return ST_ACCESS_VIOLATION; }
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
    if (flags > 3 || !main || !set || !pos) return ST_INVALID_PARAMETER;
    int n = main->Length / 2, m = set->Length / 2;
    if ((n > 0 && !main->Buffer) || (m > 0 && !set->Buffer)) { *pos = 0; return ST_INVALID_PARAMETER; }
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
    if (!a || !b) return FALSE;
    if (a->Length != b->Length) return FALSE;
    if (a->Length >= 2 && (!a->Buffer || !b->Buffer)) return FALSE;
    for (USHORT i = 0; i < a->Length / 2; i++) if (a->Buffer[i] != b->Buffer[i] && tt_upcase16_hot(a->Buffer[i]) != tt_upcase16_hot(b->Buffer[i])) return FALSE;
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

/* ================================================================== bitmap runs */

namespace {
struct RTL_BITMAP_ { ULONG SizeOfBitMap; TT_PAD64(pad) ULONG *Buffer; };
struct RTL_BITMAP_RUN_ { ULONG StartingIndex, NumberOfBits; };

inline bool bm_bit(const RTL_BITMAP_ *b, ULONG i) { return b->Buffer[i >> 5] >> (i & 31) & 1; }
/* the first run of bits equal to on at or after from: its start (~0u if none) and length */
ULONG bm_next_run(const RTL_BITMAP_ *b, ULONG from, bool on, ULONG *len)
{
    ULONG size = b->SizeOfBitMap, i = from;
    ULONG skip = on ? 0u : ~0u;   /* a whole word of these holds no start */
    while (i < size) {
        if (!(i & 31) && size - i >= 32 && b->Buffer[i >> 5] == skip) { i += 32; continue; }
        if (bm_bit(b, i) == on) break;
        i++;
    }
    if (i >= size) { *len = 0; return ~0u; }
    ULONG start = i, full = on ? ~0u : 0u;
    while (i < size) {
        if (!(i & 31) && size - i >= 32 && b->Buffer[i >> 5] == full) { i += 32; continue; }
        if (bm_bit(b, i) != on) break;
        i++;
    }
    *len = i - start;
    return start;
}
/* RtlFindSetRuns/RtlFindClearRuns: the first count runs, or the count longest (longest first) */
WINAPI ULONG bm_runs(const RTL_BITMAP_ *b, RTL_BITMAP_RUN_ *runs, ULONG count, bool longest, bool on)
{
    if (!b || !runs || !count) return 0;
    ULONG n = 0, pos = 0, len;
    while (pos < b->SizeOfBitMap) {
        ULONG at = bm_next_run(b, pos, on, &len);
        if (at == ~0u) break;
        pos = at + len;
        if (n < count) {
            ULONG k = n++;
            if (longest) while (k && runs[k - 1].NumberOfBits < len) { runs[k] = runs[k - 1]; k--; }   /* keep it sorted, stable */
            runs[k].StartingIndex = at; runs[k].NumberOfBits = len;
            if (!longest && n == count) break;
        } else if (len > runs[count - 1].NumberOfBits) {
            ULONG k = count - 1;
            while (k && runs[k - 1].NumberOfBits < len) { runs[k] = runs[k - 1]; k--; }
            runs[k].StartingIndex = at; runs[k].NumberOfBits = len;
        }
    }
    return n;
}
ULONG bm_next_forward(const RTL_BITMAP_ *b, ULONG from, ULONG *start, bool on)
{
    ULONG len = 0;
    if (b && start && from < b->SizeOfBitMap) *start = bm_next_run(b, from, on, &len);
    return len;
}
/* the run of bits equal to on that ends at or before from, scanning backwards */
ULONG bm_last_backward(const RTL_BITMAP_ *b, ULONG from, ULONG *start, bool on)
{
    if (!b || !start || from >= b->SizeOfBitMap) return 0;
    int64_t i = (int64_t)from;
    while (i >= 0 && bm_bit(b, (ULONG)i) != on) i--;
    if (i < 0) return 0;
    int64_t end = i;
    while (i >= 0 && bm_bit(b, (ULONG)i) == on) i--;
    *start = (ULONG)(i + 1);
    return (ULONG)(end - i);
}
ULONG bm_longest(const RTL_BITMAP_ *b, ULONG *start, bool on)
{
    RTL_BITMAP_RUN_ r;
    if (!b || !start) return 0;
    if (bm_runs(b, &r, 1, true, on) != 1) return 0;
    *start = r.StartingIndex;
    return r.NumberOfBits;
}
} // namespace

static WINAPI ULONG tt_RtlFindSetRuns(const RTL_BITMAP_ *b, RTL_BITMAP_RUN_ *runs, ULONG count, BOOLEAN longest) { return bm_runs(b, runs, count, longest, true); }
static WINAPI ULONG tt_RtlFindClearRuns(const RTL_BITMAP_ *b, RTL_BITMAP_RUN_ *runs, ULONG count, BOOLEAN longest) { return bm_runs(b, runs, count, longest, false); }
static WINAPI TT_NOSP ULONG tt_RtlFindNextForwardRunSet(const RTL_BITMAP_ *b, ULONG from, ULONG *start) { return bm_next_forward(b, from, start, true); }
static WINAPI TT_NOSP ULONG tt_RtlFindNextForwardRunClear(const RTL_BITMAP_ *b, ULONG from, ULONG *start) { return bm_next_forward(b, from, start, false); }
static WINAPI ULONG tt_RtlFindLastBackwardRunSet(const RTL_BITMAP_ *b, ULONG from, ULONG *start) { return bm_last_backward(b, from, start, true); }
static WINAPI ULONG tt_RtlFindLastBackwardRunClear(const RTL_BITMAP_ *b, ULONG from, ULONG *start) { return bm_last_backward(b, from, start, false); }
static WINAPI TT_NOSP ULONG tt_RtlFindLongestRunSet(const RTL_BITMAP_ *b, ULONG *start) { return bm_longest(b, start, true); }
static WINAPI TT_NOSP ULONG tt_RtlFindLongestRunClear(const RTL_BITMAP_ *b, ULONG *start) { return bm_longest(b, start, false); }

TT_EXPORTS("ntdll", rtl_bitmap_runs,
    TT_X(RtlFindSetRuns), TT_X(RtlFindClearRuns), TT_X(RtlFindNextForwardRunSet), TT_X(RtlFindNextForwardRunClear),
    TT_X(RtlFindLastBackwardRunSet), TT_X(RtlFindLastBackwardRunClear), TT_X(RtlFindLongestRunSet), TT_X(RtlFindLongestRunClear))
