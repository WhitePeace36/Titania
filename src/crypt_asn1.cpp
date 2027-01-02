/*
 * crypt32's ASN.1 layer: DER reading/writing, CryptEncodeObject(Ex)/CryptDecodeObject(Ex) for the
 * X.509/PKIX/PKCS structures programs use (certificates, CRLs, CTLs, requests, names, extensions,
 * keys, signer infos), the OID information table (CryptFindOIDInfo, CertOIDToAlgId,
 * CertAlgIdToOID) and X.500 name strings (CertNameToStr, CertStrToName, CertRDNValueToStr).
 *
 * Decoders fill the caller's buffer in two passes over the same code (a size pass with no buffer,
 * then the fill pass), the way Windows sizes its decoded structures: the structure first, then
 * the strings and blobs its pointers point to. Error codes follow Windows (Wine's encode/decode
 * tests, which run against Windows): CRYPT_E_ASN1_EOD for truncated data, CRYPT_E_ASN1_BADTAG for
 * an unexpected tag, CRYPT_E_ASN1_CORRUPT for a malformed length, STATUS_ACCESS_VIOLATION for a
 * NULL structure, ERROR_FILE_NOT_FOUND for an unknown structure type or encoding.
 */
#include "crypt_int.h"
#include "util/code_ptr.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/reg_set.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <wctype.h>
#include <time.h>
#include <algorithm>
#include <memory>
#include <new>

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

using namespace cr;

namespace cr {

std::string w2u(const WCHAR *w) { if (!w) return ""; char *u = tt_w2u(w, -1); std::string s(u ? u : ""); free(u); return s; }
std::vector<WCHAR> u2w(const std::string &s)
{
    WCHAR *w = tt_a2w(s.c_str(), (int)s.size(), 65001);
    size_t n = w ? tt_wcslen(w) : 0;
    std::vector<WCHAR> v(w, w + n); v.push_back(0); free(w);
    return v;
}
uint64_t now_ft() { return tt_now_ft100(); }
void *heap_alloc(size_t n) { return tt_local_alloc(n ? n : 1, false); }
BOOL put_bytes(const void *d, size_t n, void *out, DWORD *len)
{
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    DWORD want = (DWORD)n;
    if (!out) {
        if (!tt_poke(len, want)) return fail(E_ACCESS_VIOLATION);
        return TRUE;
    }
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof cap)) return fail(E_ACCESS_VIOLATION);
    if (cap < n) {
        if (!tt_poke(len, want)) return fail(E_ACCESS_VIOLATION);
        return fail(ERROR_MORE_DATA);
    }
    if (n && !tt_mem_writable(out, n)) return fail(E_ACCESS_VIOLATION);
    if (n && !tt_poke_copy(out, d, n)) return fail(E_ACCESS_VIOLATION);
    if (!tt_poke(len, want)) return fail(E_ACCESS_VIOLATION);
    return TRUE;
}

/* ================================================================== DER */

static bool der_tag_truncated(const BYTE *d, size_t n)
{
    if (!n) return true;
    if ((d[0] & 0x1F) != 0x1F) return false;
    for (size_t i = 1; i < n; i++)
        if (!(d[i] & 0x80)) return false;
    return true;
}

bool der_read(const BYTE *d, size_t n, tlv &t, DWORD *err)
{
    if (der_tag_truncated(d, n)) { *err = E_ASN1_EOD; return false; }
    if (n < 2) { *err = E_ASN1_EOD; return false; }
    t.start = d; t.tag = d[0];
    if ((d[0] & 0x1F) == 0x1F) { *err = E_ASN1_BADTAG; return false; }   /* multi-byte tags: none of ours */
    size_t len, hl;
    if (d[1] < 0x80) { len = d[1]; hl = 2; }
    else if (d[1] == 0x80) {   /* BER indefinite length (constructed only): ends at 00 00 */
        if (!(d[0] & 0x20) || tt_stack_ends(65536)) { *err = E_ASN1_CORRUPT; return false; }
        const BYTE *p = d + 2, *e = d + n;
        for (;;) {
            if (e - p < 2) { *err = E_ASN1_EOD; return false; }
            if (!p[0]) { if (p[1]) { *err = E_ASN1_CORRUPT; return false; } break; }   /* 00 xx: a broken end-of-contents */
            tlv c; if (!der_read(p, (size_t)(e - p), c, err)) return false;
            p += c.total;
        }
        t.v = d + 2; t.len = (size_t)(p - (d + 2)); t.total = (size_t)(p + 2 - d);
        return true;
    } else {
        unsigned nl = d[1] & 0x7F;
        if (nl > 4) { *err = E_ASN1_CORRUPT; return false; }   /* a length of more than 4 octets is malformed (Windows) */
        if (2 + nl > n) { *err = E_ASN1_CORRUPT; return false; }
        len = 0;
        for (unsigned i = 0; i < nl; i++) len = len << 8 | d[2 + i];
        hl = 2 + nl;
    }
    if (len > n - hl) { *err = E_ASN1_EOD; return false; }
    t.v = d + hl; t.len = len; t.total = hl + len;
    return true;
}
bool der_reader::next(tlv &t)
{
    if (err) return false;
    if (p >= e) { err = E_ASN1_EOD; return false; }
    /* an element running past its enclosing one is a corrupt structure, not a short input (Windows) */
    if (!der_read(p, (size_t)(e - p), t, &err)) { if (err == E_ASN1_EOD) err = E_ASN1_CORRUPT; return false; }
    p += t.total;
    return true;
}
bool der_reader::expect(BYTE tag, tlv &t)
{
    if (err) return false;
    if (p >= e) { err = E_ASN1_EOD; return false; }
    if (*p != tag) { err = E_ASN1_BADTAG; return false; }
    return next(t);
}
void der_len(std::vector<BYTE> &o, size_t n)
{
    if (n < 0x80) { o.push_back((BYTE)n); return; }
    BYTE b[8]; int k = 0;
    while (n) { b[k++] = (BYTE)n; n >>= 8; }
    o.push_back((BYTE)(0x80 | k));
    while (k) o.push_back(b[--k]);
}
bool der_put(std::vector<BYTE> &o, BYTE tag, const BYTE *v, size_t n)
{
    size_t len_bytes = 1;
    if (n >= 0x80) {
        size_t t = n;
        while (t) { len_bytes++; t >>= 8; }
    }
    size_t hdr = 0, need = 0;
    if (!tt::checked_add((size_t)1u, len_bytes, &hdr) ||
        !tt::checked_add(hdr, n, &hdr) ||
        !tt::checked_add(o.size(), hdr, &need) ||
        !tt::try_vec_grow(o, need))
        return false;
    o.push_back(tag);
    der_len(o, n);
    if (n) o.insert(o.end(), v, v + n);
    return true;
}

bool oid_encode(const char *oid, std::vector<BYTE> &out)
{
    std::vector<uint64_t> arcs;
    const char *p = oid;
    if (!p || !*p) return false;
    while (*p) {
        if (!isdigit((unsigned char)*p)) return false;
        uint64_t v = 0;
        while (isdigit((unsigned char)*p)) { v = v * 10 + (uint64_t)(*p - '0'); p++; }
        if (!tt::try_vec_grow(arcs, arcs.size() + 1)) return false;
        arcs.push_back(v);
        if (*p == '.') { p++; if (!*p) return false; }
        else if (*p) return false;
    }
    if (arcs.size() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40)) return false;
    auto put = [&](uint64_t v) -> bool {
        BYTE b[10]; int k = 0;
        do { b[k++] = (BYTE)(v & 0x7F); v >>= 7; } while (v);
        if (!tt::try_vec_grow(out, out.size() + (size_t)k)) return false;
        while (k) { BYTE x = b[--k]; out.push_back(k ? (BYTE)(x | 0x80) : x); }
        return true;
    };
    if (!put(arcs[0] * 40 + arcs[1])) return false;
    for (size_t i = 2; i < arcs.size(); i++) if (!put(arcs[i])) return false;
    return true;
}
std::string oid_decode(const BYTE *d, size_t n, bool *oom)
{
    if (oom) *oom = false;
    std::string s;
    uint64_t v = 0; bool first = true;
    for (size_t i = 0; i < n; i++) {
        v = v << 7 | (d[i] & 0x7F);
        if (d[i] & 0x80) continue;
        char b[32];
        int k;
        if (first) {
            unsigned a = v < 40 ? 0 : v < 80 ? 1 : 2;
            k = snprintf(b, sizeof b, "%u.%llu", a, (unsigned long long)(v - a * 40)); first = false;
        } else k = snprintf(b, sizeof b, ".%llu", (unsigned long long)v);
        size_t need = 0;
        if (k < 0 || !tt::checked_add(s.size(), (size_t)k, &need) || !tt::try_str_reserve(s, need)) {
            if (oom) *oom = true;
            return {};
        }
        s.append(b, (size_t)k); v = 0;
    }
    return s;
}
std::vector<BYTE> der_oid(const char *oid) { std::vector<BYTE> c, o; oid_encode(oid, c); der_put(o, 0x06, c); return o; }
std::vector<BYTE> der_uint_be(const BYTE *be, size_t n)
{
    while (n > 1 && !be[0]) { be++; n--; }
    std::vector<BYTE> v;
    bool pad = (!n || (be[0] & 0x80));
    size_t need = 0;
    if (!tt::checked_add(n, (size_t)(pad ? 1u : 0u), &need) || !tt::try_vec_grow(v, need))
        return {};
    if (pad) v.push_back(0);
    if (n) v.insert(v.end(), be, be + n);
    return der_wrap(0x02, v);
}
std::vector<BYTE> der_int(int64_t v)
{
    BYTE b[9]; int k = 0;
    int64_t x = v;
    do { b[k++] = (BYTE)(x & 0xFF); x >>= 8; } while (!(x == 0 && !(b[k - 1] & 0x80)) && !(x == -1 && (b[k - 1] & 0x80)));
    std::vector<BYTE> c;
    while (k) c.push_back(b[--k]);
    return der_wrap(0x02, c);
}

} // namespace cr

/* ================================================================== decoding */
namespace {

enum : BYTE { T_BOOL = 0x01, T_INT = 0x02, T_BITS = 0x03, T_OCTETS = 0x04, T_NULL = 0x05, T_OID = 0x06, T_ENUM = 0x0A, T_UTF8 = 0x0C,
              T_NUMERIC = 0x12, T_PRINTABLE = 0x13, T_T61 = 0x14, T_VIDEOTEX = 0x15, T_IA5 = 0x16, T_UTCTIME = 0x17, T_GENTIME = 0x18,
              T_GRAPHIC = 0x19, T_VISIBLE = 0x1A, T_GENERAL = 0x1B, T_UNIVERSAL = 0x1C, T_BMP = 0x1E, T_SEQ = 0x30, T_SET = 0x31 };
constexpr DWORD DECODE_ALLOC = 0x8000, DECODE_UNICODE_FLAGS = 0;   /* CRYPT_DECODE_ALLOC_FLAG */

struct dctx { packer &pk; DWORD flags; DWORD err = 0; bool size_only = false; /* a size query (no buffer) */ bool fail(DWORD e) { if (!err) err = e; return false; } };

/* little-endian copy of an INTEGER's content (CRYPT_INTEGER_BLOB keeps the sign bytes) */
void d_int_le(dctx &c, const tlv &t, BLOB *out, bool unsign)
{
    const BYTE *v = t.v; size_t n = t.len;
    if (unsign && n > 1 && !v[0]) { v++; n--; }
    BYTE *p = (BYTE *)c.pk.take(n ? n : 0, 1);
    if (out) { out->cbData = (DWORD)n; out->pbData = n ? p : nullptr; }
    if (p) for (size_t i = 0; i < n; i++) p[i] = v[n - 1 - i];
}
bool d_i32_value(dctx &c, const tlv &t, int32_t *out)
{
    if (!t.len) return c.fail(E_ASN1_CORRUPT);
    if (t.len > 4) return c.fail(E_ASN1_LARGE);
    uint32_t v = (t.v[0] & 0x80) ? ~0u : 0u;
    for (size_t i = 0; i < t.len; i++) v = (v << 8) | t.v[i];
    *out = (int32_t)v;
    return true;
}
bool d_u32_value(dctx &c, const tlv &t, DWORD *out)
{
    if (!t.len) return c.fail(E_ASN1_CORRUPT);
    if ((t.v[0] & 0x80) || t.len > 5 || (t.len == 5 && t.v[0] != 0))
        return c.fail(E_ASN1_LARGE);
    uint32_t v = 0;
    for (size_t i = 0; i < t.len; i++) v = (v << 8) | t.v[i];
    *out = v;
    return true;
}
/* a path length: Windows encodes the DWORD as a signed INTEGER, so a negative one decodes back to its bits */
bool d_path_len(dctx &c, const tlv &t, DWORD *out)
{
    if (t.len && (t.v[0] & 0x80)) { int32_t v; if (!d_i32_value(c, t, &v)) return false; *out = (DWORD)v; return true; }
    return d_u32_value(c, t, out);
}
char *d_oid(dctx &c, const tlv &t)
{
    bool oom = false;
    std::string s = oid_decode(t.v, t.len, &oom);
    if (oom) { c.fail(ERROR_NOT_ENOUGH_MEMORY); c.pk.overflow = true; return nullptr; }
    return c.pk.str(s);
}
bool d_algid(dctx &c, const tlv &t, ALGID *a)
{
    der_reader r(t.v, t.len); tlv o, p;
    if (!r.expect(T_OID, o)) return c.fail(r.err);
    char *s = d_oid(c, o);
    if (a) a->pszObjId = s;
    if (r.more() && r.next(p)) c.pk.blob(a ? &a->Parameters : nullptr, p.start, p.total);
    if (!r.err && r.more()) { tlv junk; r.next(junk); }   /* whatever follows must at least be well-formed */
    return !r.err || c.fail(r.err);
}
void d_raw(dctx &c, const tlv &t, BLOB *b)
{
    if (c.flags & 1 /* CRYPT_DECODE_NOCOPY_FLAG */) { if (b) { b->cbData = (DWORD)t.total; b->pbData = t.total ? (BYTE *)t.start : nullptr; } return; }
    c.pk.blob(b, t.start, t.total);
}
void d_octets(dctx &c, const tlv &t, BLOB *b)
{
    if (c.flags & 1 /* CRYPT_DECODE_NOCOPY_FLAG */) { if (b) { b->cbData = (DWORD)t.len; b->pbData = t.len ? (BYTE *)t.v : nullptr; } return; }
    c.pk.blob(b, t.v, t.len);
}
bool d_bits(dctx &c, const tlv &t, BITBLOB *b)
{
    if (!t.len) return c.fail(E_ASN1_CORRUPT);
    BYTE unused = t.v[0];
    if (unused > 7) return c.fail(E_ASN1_CORRUPT);
    BYTE *p;
    if ((c.flags & 1 /* CRYPT_DECODE_NOCOPY_FLAG */) && (t.len <= 1 || !unused))
        p = t.len > 1 ? (BYTE *)(t.v + 1) : nullptr;
    else {
        p = c.pk.bytes(t.v + 1, t.len - 1);
        if (p && t.len > 1 && unused) p[t.len - 2] &= (BYTE)(0xFF << unused);
    }
    if (b) { b->cbData = (DWORD)(t.len - 1); b->pbData = p; b->cUnusedBits = unused; }
    return true;
}
/* days since 1601-01-01 */
int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    return tt_days_from_civil(y, (int)m, (int)d) + 134774;   /* 1970 -> 1601 */
}
/* Win11 26100: a wrong tag or a malformed year/too short a time is CRYPT_E_ASN1_CORRUPT; a time that parses but is no
 * calendar time (Feb 29 2023, day "3A", a cut seconds field, before 1601) is CRYPT_E_BAD_ENCODE, its conversion's error.
 * convert false: only the format (X509_CHOICE_OF_TIME's size query does not convert). */
bool d_time(dctx &c, const tlv &t, FT *out, bool convert = true)
{
    if (t.tag != T_UTCTIME && t.tag != T_GENTIME) return c.fail(E_ASN1_CORRUPT);
    std::string s((const char *)t.v, t.len);
    size_t i = 0;
    bool bad_digit = false;   /* a field after the year holds a non-digit */
    auto num = [&](int digits, int *v) {
        if (i + (size_t)digits > s.size()) return false;
        int x = 0;
        for (int k = 0; k < digits; k++) { if (!isdigit((unsigned char)s[i])) bad_digit = true; x = x * 10 + s[i++] - '0'; }
        *v = x;
        return true;
    };
    int y, mo, d, h, mi = 0, sec = 0, ms = 0;
    bool ok;
    if (t.tag == T_UTCTIME) { ok = num(2, &y); if (ok) y += y < 50 ? 2000 : 1900; }
    else ok = num(4, &y);
    if (bad_digit) return c.fail(E_ASN1_CORRUPT);
    ok = ok && num(2, &mo) && num(2, &d) && num(2, &h);
    if (!ok) return c.fail(E_ASN1_CORRUPT);
    /* UTCTime needs the minutes; GeneralizedTime may stop at the hour */
    if (t.tag == T_UTCTIME || (i < s.size() && isdigit((unsigned char)s[i]))) { if (!num(2, &mi)) return c.fail(E_ASN1_CORRUPT); }
    if (i < s.size() && isdigit((unsigned char)s[i]) && !num(2, &sec)) bad_digit = true;   /* a cut seconds field */
    if (i < s.size() && (s[i] == '.' || s[i] == ',')) {
        i++; int scale = 100;
        while (i < s.size() && isdigit((unsigned char)s[i])) { ms += (s[i++] - '0') * scale; scale /= 10; }
    }
    int off = 0;
    if (i < s.size() && (s[i] == '+' || s[i] == '-')) {
        int sign = s[i++] == '+' ? 1 : -1, oh, om = 0;   /* the offset minutes are optional ("+01") */
        if (!num(2, &oh) || (i < s.size() && !num(2, &om))) return c.fail(E_ASN1_CORRUPT);
        off = sign * (oh * 60 + om);
    } else if (i < s.size() && s[i] == 'Z') i++;
    if (!convert) return true;
    static const unsigned char mdays[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (bad_digit || mo < 1 || mo > 12 || d < 1 || d > mdays[mo - 1] || (mo == 2 && d == 29 && !leap) || h > 23 || mi > 59 || sec > 59)
        return c.fail(E_BAD_ENCODE);
    /* Windows adds the offset (Wine's tests against Windows: "161000-0115" is 14:55) */
    int64_t secs = days_from_civil(y, (unsigned)mo, (unsigned)d) * 86400 + h * 3600 + mi * 60 + sec + off * 60;
    /* before the FILETIME epoch (year 0000...): no FILETIME (bug: wrapped into the far future, an always-valid certificate) */
    if (y < 1601 || secs < 0) return c.fail(E_BAD_ENCODE);
    if (out) *out = ft_of((uint64_t)secs * 10000000ull + (uint64_t)ms * 10000ull);
    return true;
}
bool d_ext(dctx &c, const tlv &t, EXT *e)
{
    der_reader r(t.v, t.len); tlv o, b, v;
    if (!r.expect(T_OID, o)) return c.fail(r.err);
    char *s = d_oid(c, o);
    BOOL crit = FALSE;
    if (r.opt(T_BOOL, b)) crit = b.len && b.v[0];
    if (!r.expect(T_OCTETS, v)) return c.fail(r.err);
    if (e) { e->pszObjId = s; e->fCritical = crit; }
    d_octets(c, v, e ? &e->Value : nullptr);
    return true;
}
/* SEQUENCE OF (or SET OF) items: count, array, then each item */
template <class T, class F> bool d_seq_of(dctx &c, const tlv &t, DWORD *count, T **arr, F item)
{
    std::vector<tlv> items;
    der_reader r(t.v, t.len);
    while (r.more()) { tlv x; if (!r.next(x)) return c.fail(r.err); items.push_back(x); }
    T *a = items.empty() ? nullptr : c.pk.alloc<T>(items.size());
    if (count) *count = (DWORD)items.size();
    if (arr) *arr = a;
    for (size_t i = 0; i < items.size(); i++) if (!item(items[i], a ? &a[i] : nullptr)) return false;
    return true;
}
bool d_exts(dctx &c, const tlv &t, DWORD *n, EXT **a)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, n, a, [&](const tlv &x, EXT *e) { if (x.tag != T_SEQ) return c.fail(E_ASN1_BADTAG); return d_ext(c, x, e); });
}

/* string values of names: 8-bit types as bytes; BMP, UTF-8 and universal strings as UTF-16 */
DWORD rdn_type_of_tag(BYTE tag)
{
    switch (tag) {
    case T_OCTETS: return 2; case T_NUMERIC: return 3; case T_PRINTABLE: return 4; case T_T61: return 5; case T_VIDEOTEX: return 6;
    case T_IA5: return 7; case T_GRAPHIC: return 8; case T_VISIBLE: return 9; case T_GENERAL: return 10; case T_UNIVERSAL: return 11;
    case T_BMP: return 12; case T_UTF8: return 13; default: return 0;
    }
}
std::vector<WCHAR> utf16_of(const tlv &t, bool *ok)
{
    std::vector<WCHAR> w; *ok = true;
    switch (t.tag) {
    case T_BMP: for (size_t i = 0; i + 1 < t.len; i += 2) w.push_back((WCHAR)(t.v[i] << 8 | t.v[i + 1])); break;
    case T_UNIVERSAL:
        for (size_t i = 0; i + 3 < t.len; i += 4) {
            uint32_t cp = (uint32_t)t.v[i] << 24 | t.v[i + 1] << 16 | t.v[i + 2] << 8 | t.v[i + 3];
            if (cp >= 0x10000) { cp -= 0x10000; w.push_back((WCHAR)(0xD800 + (cp >> 10))); w.push_back((WCHAR)(0xDC00 + (cp & 0x3FF))); }
            else w.push_back((WCHAR)cp);
        }
        break;
    case T_UTF8: { std::vector<WCHAR> x = u2w(std::string((const char *)t.v, t.len)); x.pop_back(); w = x; break; }
    default: for (size_t i = 0; i < t.len; i++) w.push_back(t.v[i]); break;   /* 8-bit types: Latin-1 */
    }
    return w;
}
bool d_name_value(dctx &c, const tlv &t, DWORD *type, BLOB *val, bool unicode)
{
    DWORD vt = rdn_type_of_tag(t.tag);
    if (!vt || (unicode && vt == 2)) return c.fail(E_ASN1_BADTAG);
    if (type) *type = vt;
    bool wide = unicode || vt == 11 || vt == 12 || vt == 13;
    if (!wide) { d_octets(c, t, val); if (val && !t.len) val->pbData = nullptr; return true; }
    bool ok; std::vector<WCHAR> w = utf16_of(t, &ok);
    size_t n = w.size();
    if (unicode) w.push_back(0);   /* X509_UNICODE_NAME: NUL-terminated, cbData without it */
    WCHAR *p = w.empty() ? nullptr : (WCHAR *)c.pk.take(w.size() * 2, 2);
    if (p) memcpy(p, w.data(), w.size() * 2);
    if (val) { val->cbData = (DWORD)(n * 2); val->pbData = n || unicode ? (BYTE *)p : nullptr; }
    return true;
}
bool d_name(dctx &c, const tlv &t, NAME_INFO *ni, bool unicode)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, ni ? &ni->cRDN : nullptr, ni ? &ni->rgRDN : nullptr, [&](const tlv &set, RDN *rdn) {
        if (set.tag != T_SET) return c.fail(E_ASN1_BADTAG);
        return d_seq_of(c, set, rdn ? &rdn->cRDNAttr : nullptr, rdn ? &rdn->rgRDNAttr : nullptr, [&](const tlv &atv, RDN_ATTR *a) {
            if (atv.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
            der_reader r(atv.v, atv.len); tlv o, v;
            if (!r.expect(T_OID, o) || !r.next(v)) return c.fail(r.err);
            char *s = d_oid(c, o);
            if (a) a->pszObjId = s;
            return d_name_value(c, v, a ? &a->dwValueType : nullptr, a ? &a->Value : nullptr, unicode);
        });
    });
}
bool d_spki(dctx &c, const tlv &t, SPKI *k)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv a, b;
    if (!r.expect(T_SEQ, a)) return c.fail(r.err);
    if (!d_algid(c, a, k ? &k->Algorithm : nullptr)) return false;
    if (!r.expect(T_BITS, b)) return c.fail(r.err);
    return d_bits(c, b, k ? &k->PublicKey : nullptr);
}
/* a signed structure (certificate, CRL, request): its to-be-signed part, or the input as is */
bool unwrap_signed(const tlv &t, tlv &tbs)
{
    if (t.tag != T_SEQ) return false;
    der_reader r(t.v, t.len); tlv a, b;
    if (!r.next(tbs) || tbs.tag != T_SEQ || !r.next(a) || a.tag != T_SEQ || !r.next(b) || b.tag != T_BITS || r.more()) return false;
    return true;
}
bool d_cert_info(dctx &c, const tlv &whole, CERT_INFO *ci)
{
    tlv t = whole, tbs;
    if (unwrap_signed(whole, tbs)) t = tbs;
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x;
    DWORD ver = 0;
    if (r.opt(0xA0, x)) { der_reader rv(x.v, x.len); tlv i; if (!rv.expect(T_INT, i) || !d_u32_value(c, i, &ver)) return c.fail(rv.err ? rv.err : c.err); }
    if (ci) ci->dwVersion = ver;
    if (!r.expect(T_INT, x)) return c.fail(r.err);
    d_int_le(c, x, ci ? &ci->SerialNumber : nullptr, false);
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, ci ? &ci->SignatureAlgorithm : nullptr)) return c.fail(r.err);
    if (!r.expect(T_SEQ, x)) return c.fail(r.err);
    d_raw(c, x, ci ? &ci->Issuer : nullptr);
    if (!r.expect(T_SEQ, x)) return c.fail(r.err);
    { der_reader v(x.v, x.len); tlv a, b;
      if (!v.next(a) || !d_time(c, a, ci ? &ci->NotBefore : nullptr) || !v.next(b) || !d_time(c, b, ci ? &ci->NotAfter : nullptr)) return c.fail(v.err); }
    if (!r.expect(T_SEQ, x)) return c.fail(r.err);
    d_raw(c, x, ci ? &ci->Subject : nullptr);
    if (!r.expect(T_SEQ, x) || !d_spki(c, x, ci ? &ci->SubjectPublicKeyInfo : nullptr)) return c.fail(r.err);
    if (r.opt(0x81, x)) { tlv b = x; b.tag = T_BITS; if (!d_bits(c, b, ci ? &ci->IssuerUniqueId : nullptr)) return false; }
    if (r.opt(0x82, x)) { tlv b = x; b.tag = T_BITS; if (!d_bits(c, b, ci ? &ci->SubjectUniqueId : nullptr)) return false; }
    if (r.opt(0xA3, x)) {
        der_reader re(x.v, x.len); tlv s;
        if (!re.expect(T_SEQ, s)) return c.fail(re.err);
        if (!d_exts(c, s, ci ? &ci->cExtension : nullptr, ci ? &ci->rgExtension : nullptr)) return false;
    }
    return !r.err || c.fail(r.err);
}
bool d_crl_info(dctx &c, const tlv &whole, CRL_INFO *ci)
{
    tlv t = whole, tbs;
    if (unwrap_signed(whole, tbs)) t = tbs;
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x;
    DWORD ver = 0;
    if (r.opt(T_INT, x) && !d_u32_value(c, x, &ver)) return false;
    if (ci) ci->dwVersion = ver;
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, ci ? &ci->SignatureAlgorithm : nullptr)) return c.fail(r.err);
    if (!r.expect(T_SEQ, x)) return c.fail(r.err == E_ASN1_BADTAG ? E_ASN1_CORRUPT : r.err);
    d_raw(c, x, ci ? &ci->Issuer : nullptr);
    if (!r.next(x) || !d_time(c, x, ci ? &ci->ThisUpdate : nullptr)) return c.fail(r.err);
    if ((r.peek() == T_UTCTIME || r.peek() == T_GENTIME) && (!r.next(x) || !d_time(c, x, ci ? &ci->NextUpdate : nullptr))) return c.fail(r.err);
    if (r.opt(T_SEQ, x)) {
        bool ok = d_seq_of(c, x, ci ? &ci->cCRLEntry : nullptr, ci ? &ci->rgCRLEntry : nullptr, [&](const tlv &e, CRL_ENTRY *ce) {
            der_reader re(e.v, e.len); tlv sn, tm, ex;
            if (e.tag != T_SEQ || !re.expect(T_INT, sn)) return c.fail(re.err ? re.err : E_ASN1_BADTAG);
            if (!sn.len) return c.fail(E_ASN1_CORRUPT);
            d_int_le(c, sn, ce ? &ce->SerialNumber : nullptr, false);
            if (!re.next(tm) || !d_time(c, tm, ce ? &ce->RevocationDate : nullptr)) return c.fail(re.err);
            if (re.opt(T_SEQ, ex)) return d_exts(c, ex, ce ? &ce->cExtension : nullptr, ce ? &ce->rgExtension : nullptr);
            return true;
        });
        if (!ok) return false;
    }
    if (r.opt(0xA0, x)) {
        der_reader re(x.v, x.len); tlv s;
        if (!re.expect(T_SEQ, s)) return c.fail(re.err);
        if (!d_exts(c, s, ci ? &ci->cExtension : nullptr, ci ? &ci->rgExtension : nullptr)) return false;
    }
    return !r.err || c.fail(r.err);
}
bool d_attr(dctx &c, const tlv &t, ATTR *a)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv o, s;
    if (!r.expect(T_OID, o)) return c.fail(r.err);
    char *id = d_oid(c, o);
    if (a) a->pszObjId = id;
    if (!r.expect(T_SET, s)) return c.fail(r.err);
    return d_seq_of(c, s, a ? &a->cValue : nullptr, a ? &a->rgValue : nullptr, [&](const tlv &v, BLOB *b) { d_raw(c, v, b); return true; });
}
bool d_attrs(dctx &c, const tlv &t, ATTRS *a)
{
    if (t.tag != T_SET && t.tag != 0xA0 && t.tag != 0xA1 && t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, a ? &a->cAttr : nullptr, a ? &a->rgAttr : nullptr, [&](const tlv &x, ATTR *at) { return d_attr(c, x, at); });
}
bool d_usage(dctx &c, const tlv &t, USAGE *u)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, u ? &u->cUsageIdentifier : nullptr, u ? &u->rgpszUsageIdentifier : nullptr, [&](const tlv &o, char **s) {
        if (o.tag != T_OID) return c.fail(E_ASN1_BADTAG);
        char *p = d_oid(c, o); if (s) *s = p; return true;
    });
}
bool d_ctl_info(dctx &c, const tlv &t, CTL_INFO *ci)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x;
    DWORD ver = 0;
    if (r.opt(T_INT, x) && !d_u32_value(c, x, &ver)) return false;
    if (ci) ci->dwVersion = ver;
    if (!r.expect(T_SEQ, x) || !d_usage(c, x, ci ? &ci->SubjectUsage : nullptr)) return c.fail(r.err);
    if (r.opt(T_OCTETS, x)) d_octets(c, x, ci ? &ci->ListIdentifier : nullptr);
    if (r.opt(T_INT, x)) d_int_le(c, x, ci ? &ci->SequenceNumber : nullptr, false);
    if (!r.next(x) || !d_time(c, x, ci ? &ci->ThisUpdate : nullptr)) return c.fail(r.err);
    if ((r.peek() == T_UTCTIME || r.peek() == T_GENTIME) && (!r.next(x) || !d_time(c, x, ci ? &ci->NextUpdate : nullptr))) return c.fail(r.err);
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, ci ? &ci->SubjectAlgorithm : nullptr)) return c.fail(r.err);
    if (r.opt(T_SEQ, x)) {
        bool ok = d_seq_of(c, x, ci ? &ci->cCTLEntry : nullptr, ci ? &ci->rgCTLEntry : nullptr, [&](const tlv &e, CTL_ENTRY *ce) {
            der_reader re(e.v, e.len); tlv id, s;
            if (e.tag != T_SEQ || !re.expect(T_OCTETS, id)) return c.fail(re.err ? re.err : E_ASN1_BADTAG);
            d_octets(c, id, ce ? &ce->SubjectIdentifier : nullptr);
            if (re.opt(T_SET, s)) return d_seq_of(c, s, ce ? &ce->cAttribute : nullptr, ce ? &ce->rgAttribute : nullptr, [&](const tlv &a, ATTR *at) { return d_attr(c, a, at); });
            return true;
        });
        if (!ok) return false;
    }
    if (r.opt(0xA0, x)) {
        der_reader re(x.v, x.len); tlv s;
        if (!re.expect(T_SEQ, s)) return c.fail(re.err);
        if (!d_exts(c, s, ci ? &ci->cExtension : nullptr, ci ? &ci->rgExtension : nullptr)) return false;
    }
    return !r.err || c.fail(r.err);
}
std::vector<WCHAR> ia5_w(const tlv &t) { std::vector<WCHAR> w(t.v, t.v + t.len); w.push_back(0); return w; }
bool d_alt_entry(dctx &c, const tlv &t, ALT_ENTRY *e)
{
    DWORD choice = (t.tag & 0x1F) + 1;
    if ((t.tag & 0xC0) != 0x80) return c.fail(E_ASN1_BADTAG);
    if (choice > 9) return c.fail(E_ASN1_CORRUPT);
    if (e) e->dwAltNameChoice = choice;
    switch (choice) {
    case 1: {   /* otherName: [0] { type-id OID, [0] EXPLICIT value } */
        if (!(t.tag & 0x20)) return c.fail(E_ASN1_BADTAG);
        OTHER_NAME *on = c.pk.alloc<OTHER_NAME>();
        if (e) e->pOtherName = on;
        der_reader r(t.v, t.len); tlv o, v;
        if (!r.expect(T_OID, o)) return c.fail(r.err);
        char *s = d_oid(c, o); if (on) on->pszObjId = s;
        if (r.opt(0xA0, v)) c.pk.blob(on ? &on->Value : nullptr, v.v, v.len);
        return true;
    }
    case 2: case 3: case 7: {
        if (t.tag & 0x20) return c.fail(E_ASN1_BADTAG);
        for (size_t i = 0; i < t.len; i++) if (t.v[i] == 0 || t.v[i] > 0x7F) return c.fail(E_ASN1_BADTAG);
        WCHAR *w = c.pk.wstr(ia5_w(t));
        if (e) e->pwsz = w;
        return true;
    }
    case 5: {   /* directoryName: [4] EXPLICIT Name */
        der_reader r(t.v, t.len); tlv n;
        if (!r.expect(T_SEQ, n)) return c.fail(r.err);
        d_raw(c, n, e ? &e->blob : nullptr);
        return true;
    }
    case 6: return c.fail(E_ASN1_BADTAG);   /* ediPartyName: unimplemented on Windows */
    case 8: d_octets(c, t, e ? &e->blob : nullptr); return true;
    case 9: { char *s = d_oid(c, t); if (e) e->pszRegisteredID = s; return true; }
    default: d_raw(c, t, e ? &e->blob : nullptr); return true;   /* x400Address: as encoded */
    }
}
bool d_alt_names(dctx &c, const tlv &t, ALT_INFO *ai)
{
    return d_seq_of(c, t, ai ? &ai->cAltEntry : nullptr, ai ? &ai->rgAltEntry : nullptr, [&](const tlv &x, ALT_ENTRY *e) { return d_alt_entry(c, x, e); });
}
bool d_dist_point_name(dctx &c, const tlv &t, DIST_POINT_NAME *n)
{
    der_reader r(t.v, t.len); tlv x;
    if (!r.next(x)) return c.fail(r.err);
    if (x.tag == 0xA0) { if (n) n->dwDistPointNameChoice = 1; return d_alt_names(c, x, n ? &n->FullName : nullptr); }
    if (x.tag == 0xA1) { if (n) n->dwDistPointNameChoice = 2; return true; }   /* nameRelativeToCRLIssuer: not decoded (Windows: no data) */
    return c.fail(E_ASN1_BADTAG);
}
bool d_policy_quals(dctx &c, const tlv &t, POLICY_INFO *pi)
{
    return d_seq_of(c, t, pi ? &pi->cPolicyQualifier : nullptr, pi ? &pi->rgPolicyQualifier : nullptr, [&](const tlv &q, POLICY_QUALIFIER *pq) {
        der_reader r(q.v, q.len); tlv o, v;
        if (q.tag != T_SEQ || !r.expect(T_OID, o)) return c.fail(r.err ? r.err : E_ASN1_BADTAG);
        char *s = d_oid(c, o); if (pq) pq->pszPolicyQualifierId = s;
        if (r.more() && r.next(v)) d_raw(c, v, pq ? &pq->Qualifier : nullptr);
        return true;
    });
}
bool d_subtrees(dctx &c, const tlv &t, DWORD *n, GENERAL_SUBTREE **a)
{
    return d_seq_of(c, t, n, a, [&](const tlv &s, GENERAL_SUBTREE *g) {
        der_reader r(s.v, s.len); tlv b, x;
        if (s.tag != T_SEQ || !r.next(b) || !d_alt_entry(c, b, g ? &g->Base : nullptr)) return c.fail(r.err ? r.err : c.err ? c.err : E_ASN1_BADTAG);
        DWORD v;
        if (r.opt(0x80, x)) { tlv i = x; i.tag = T_INT; if (!d_u32_value(c, i, &v)) return false; if (g) g->dwMinimum = v; }
        if (r.opt(0x81, x)) { tlv i = x; i.tag = T_INT; if (!d_u32_value(c, i, &v)) return false; if (g) { g->fMaximum = TRUE; g->dwMaximum = v; } }
        return true;
    });
}
bool d_signer_attrs(dctx &c, der_reader &r, BYTE tag, ATTRS *a)
{
    tlv x;
    if (r.opt(tag, x)) return d_seq_of(c, x, a ? &a->cAttr : nullptr, a ? &a->rgAttr : nullptr, [&](const tlv &y, ATTR *at) { return d_attr(c, y, at); });
    return true;
}
bool d_issuer_serial(dctx &c, const tlv &t, BLOB *issuer, BLOB *serial)
{
    der_reader r(t.v, t.len); tlv n, s;
    if (!r.expect(T_SEQ, n) || !r.expect(T_INT, s)) return c.fail(r.err);
    if (!s.len) return c.fail(E_ASN1_CORRUPT);   /* an INTEGER needs at least one octet */
    d_raw(c, n, issuer); d_int_le(c, s, serial, false);
    return true;
}

/* ---- one decoder per structure type: (element, packer) -> top-level structure at the start ---- */
typedef bool (*decoder)(dctx &c, const tlv &t);
#define DEC(name) bool name(dctx &c, const tlv &t)

DEC(dec_cert)
{
    SIGNED_CONTENT *s = c.pk.alloc<SIGNED_CONTENT>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv tbs, a, b;
    if (!r.next(tbs)) return c.fail(r.err);
    d_raw(c, tbs, s ? &s->ToBeSigned : nullptr);
    if (!r.expect(T_SEQ, a) || !d_algid(c, a, s ? &s->SignatureAlgorithm : nullptr)) return c.fail(r.err);
    if (!r.expect(T_BITS, b)) return c.fail(r.err);
    /* the signature bytes are stored reversed (little-endian), as CryptoAPI signatures are */
    if (!d_bits(c, b, s ? &s->Signature : nullptr)) return false;
    if (s && s->Signature.pbData) std::reverse(s->Signature.pbData, s->Signature.pbData + s->Signature.cbData);
    return true;
}
DEC(dec_cert_info) { return d_cert_info(c, t, c.pk.alloc<CERT_INFO>()); }
DEC(dec_crl_info) { return d_crl_info(c, t, c.pk.alloc<CRL_INFO>()); }
DEC(dec_request)
{
    REQUEST_INFO *q = c.pk.alloc<REQUEST_INFO>();
    tlv tt = t, tbs;
    if (unwrap_signed(t, tbs)) tt = tbs;
    if (tt.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(tt.v, tt.len); tlv x; DWORD v;
    if (!r.expect(T_INT, x) || !d_u32_value(c, x, &v)) return c.fail(r.err ? r.err : c.err);
    if (q) q->dwVersion = v;
    if (!r.expect(T_SEQ, x)) return c.fail(r.err);
    d_raw(c, x, q ? &q->Subject : nullptr);
    if (!r.expect(T_SEQ, x) || !d_spki(c, x, q ? &q->SubjectPublicKeyInfo : nullptr)) return c.fail(r.err);
    if (r.opt(0xA0, x)) return d_seq_of(c, x, q ? &q->cAttribute : nullptr, q ? &q->rgAttribute : nullptr, [&](const tlv &y, ATTR *at) { return d_attr(c, y, at); });
    return true;
}
DEC(dec_exts) { EXTS *e = c.pk.alloc<EXTS>(); return d_exts(c, t, e ? &e->cExtension : nullptr, e ? &e->rgExtension : nullptr); }
DEC(dec_name_value)
{
    NAME_VALUE *v = c.pk.alloc<NAME_VALUE>();
    return d_name_value(c, t, v ? &v->dwValueType : nullptr, v ? &v->Value : nullptr, false);
}
DEC(dec_unicode_name_value)
{
    NAME_VALUE *v = c.pk.alloc<NAME_VALUE>();
    return d_name_value(c, t, v ? &v->dwValueType : nullptr, v ? &v->Value : nullptr, true);
}
DEC(dec_name) { return d_name(c, t, c.pk.alloc<NAME_INFO>(), false); }
DEC(dec_unicode_name) { return d_name(c, t, c.pk.alloc<NAME_INFO>(), true); }
DEC(dec_spki) { return d_spki(c, t, c.pk.alloc<SPKI>()); }
DEC(dec_aki)
{
    AKI *a = c.pk.alloc<AKI>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x;
    if (r.opt(0x80, x)) d_octets(c, x, a ? &a->KeyId : nullptr);
    if (r.opt(0xA1, x)) { der_reader rn(x.v, x.len); tlv n; if (!rn.expect(T_SEQ, n)) return c.fail(rn.err); d_raw(c, n, a ? &a->CertIssuer : nullptr); }
    if (r.opt(0x82, x)) d_int_le(c, x, a ? &a->CertSerialNumber : nullptr, false);
    return !r.err || c.fail(r.err);
}
DEC(dec_aki2)
{
    AKI2 *a = c.pk.alloc<AKI2>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x;
    if (r.opt(0x80, x)) d_octets(c, x, a ? &a->KeyId : nullptr);
    if (r.opt(0xA1, x) && !d_alt_names(c, x, a ? &a->AuthorityCertIssuer : nullptr)) return false;
    if (r.opt(0x82, x)) d_int_le(c, x, a ? &a->AuthorityCertSerialNumber : nullptr, false);
    return !r.err || c.fail(r.err);
}
DEC(dec_alt_name) { if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG); return d_alt_names(c, t, c.pk.alloc<ALT_INFO>()); }
DEC(dec_basic1)
{
    BASIC1 *b = c.pk.alloc<BASIC1>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD v;
    if (!r.expect(T_BITS, x) || !d_bits(c, x, b ? &b->SubjectType : nullptr)) return c.fail(r.err);
    if (r.opt(T_INT, x)) { if (!d_path_len(c, x, &v)) return false; if (b) { b->fPathLenConstraint = TRUE; b->dwPathLenConstraint = v; } }
    if (r.opt(T_SEQ, x)) return d_seq_of(c, x, b ? &b->cSubtreesConstraint : nullptr, b ? &b->rgSubtreesConstraint : nullptr, [&](const tlv &n, BLOB *bl) { d_raw(c, n, bl); return true; });
    return true;
}
DEC(dec_basic2)
{
    BASIC2 *b = c.pk.alloc<BASIC2>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD v;
    if (r.opt(T_BOOL, x)) { if (x.len != 1) return c.fail(E_ASN1_CORRUPT); if (b) b->fCA = x.v[0] != 0; }
    if (r.opt(T_INT, x)) { if (!d_path_len(c, x, &v)) return false; if (b) { b->fPathLenConstraint = TRUE; b->dwPathLenConstraint = v; } }
    if (r.err) return c.fail(r.err);
    if (r.more()) return c.fail(E_ASN1_CORRUPT);
    return true;
}
DEC(dec_bits) { if (t.tag != T_BITS) return c.fail(E_ASN1_BADTAG); return d_bits(c, t, c.pk.alloc<BITBLOB>()); }
DEC(dec_policies)
{
    POLICIES *p = c.pk.alloc<POLICIES>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, p ? &p->cPolicyInfo : nullptr, p ? &p->rgPolicyInfo : nullptr, [&](const tlv &x, POLICY_INFO *pi) {
        der_reader r(x.v, x.len); tlv o, q;
        if (x.tag != T_SEQ || !r.expect(T_OID, o)) return c.fail(r.err ? r.err : E_ASN1_BADTAG);
        char *s = d_oid(c, o); if (pi) pi->pszPolicyIdentifier = s;
        if (r.opt(T_SEQ, q)) return d_policy_quals(c, q, pi);
        return true;
    });
}
DEC(dec_utc_time) { if (t.tag != T_UTCTIME) return c.fail(E_ASN1_BADTAG); return d_time(c, t, c.pk.alloc<FT>()); }
DEC(dec_time) { return d_time(c, t, c.pk.alloc<FT>(), !c.size_only); }
/* RSAPublicKey -> PUBLICKEYBLOB (CALG_RSA_KEYX) */
DEC(dec_rsa_pub)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv m, e;
    if (!r.expect(T_INT, m) || !r.expect(T_INT, e)) return c.fail(r.err);
    const BYTE *mv = m.v; size_t ml = m.len;
    while (ml > 1 && !mv[0]) { mv++; ml--; }
    DWORD ev; if (!d_u32_value(c, e, &ev)) return false;
    BYTE *b = (BYTE *)c.pk.take(20 + ml, 4);
    if (b) {
        b[0] = 6; b[1] = 2; b[2] = b[3] = 0; DWORD alg = 0xA400, magic = 0x31415352, bits = (DWORD)ml * 8, exp = ev;
        memcpy(b + 4, &alg, 4); memcpy(b + 8, &magic, 4); memcpy(b + 12, &bits, 4); memcpy(b + 16, &exp, 4);
        for (size_t i = 0; i < ml; i++) b[20 + i] = mv[ml - 1 - i];
    }
    return true;
}
/* RSAPublicKey -> BCRYPT_RSAKEY_BLOB */
DEC(dec_cng_rsa_pub)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv m, e;
    if (!r.expect(T_INT, m) || !r.expect(T_INT, e)) return c.fail(r.err);
    const BYTE *mv = m.v, *ev = e.v; size_t ml = m.len, el = e.len;
    while (ml > 1 && !mv[0]) { mv++; ml--; }
    while (el > 1 && !ev[0]) { ev++; el--; }
    BYTE *b = (BYTE *)c.pk.take(24 + el + ml, 4);
    if (b) {
        DWORD h[6] = { 0x31415352, (DWORD)ml * 8, (DWORD)el, (DWORD)ml, 0, 0 };
        memcpy(b, h, 24); memcpy(b + 24, ev, el); memcpy(b + 24 + el, mv, ml);
    }
    return true;
}
/* RSAPrivateKey -> PRIVATEKEYBLOB */
DEC(dec_rsa_priv)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv f[9];
    for (int i = 0; i < 9; i++) if (!r.expect(T_INT, f[i])) return c.fail(r.err);
    DWORD ev; if (!d_u32_value(c, f[2], &ev)) return false;
    auto strip = [](tlv &x) { while (x.len > 1 && !x.v[0]) { x.v++; x.len--; } };
    for (int i = 1; i < 9; i++) strip(f[i]);
    size_t ml = f[1].len, hl = (ml + 1) / 2;
    size_t total = 20 + ml + 5 * hl + ml;
    BYTE *b = (BYTE *)c.pk.take(total, 4);
    if (b) {
        memset(b, 0, total);
        b[0] = 7; b[1] = 2; DWORD alg = 0xA400, magic = 0x32415352, bits = (DWORD)ml * 8, exp = ev;
        memcpy(b + 4, &alg, 4); memcpy(b + 8, &magic, 4); memcpy(b + 12, &bits, 4); memcpy(b + 16, &exp, 4);
        auto le = [&](BYTE *dst, size_t width, const tlv &x) { for (size_t i = 0; i < x.len && i < width; i++) dst[i] = x.v[x.len - 1 - i]; };
        BYTE *p = b + 20;
        le(p, ml, f[1]); p += ml;                                   /* modulus */
        le(p, hl, f[4]); p += hl; le(p, hl, f[5]); p += hl;          /* prime1, prime2 */
        le(p, hl, f[6]); p += hl; le(p, hl, f[7]); p += hl;          /* exponent1, exponent2 */
        le(p, hl, f[8]); p += hl;                                   /* coefficient */
        le(p, ml, f[3]);                                            /* privateExponent */
    }
    return true;
}
DEC(dec_privkey_info)
{
    PRIVKEY_INFO *k = c.pk.alloc<PRIVKEY_INFO>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD v;
    if (!r.expect(T_INT, x) || !d_u32_value(c, x, &v)) return c.fail(r.err ? r.err : c.err);
    if (k) k->Version = v;
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, k ? &k->Algorithm : nullptr)) return c.fail(r.err);
    if (!r.expect(T_OCTETS, x)) return c.fail(r.err);
    d_octets(c, x, k ? &k->PrivateKey : nullptr);
    if (r.opt(0xA0, x)) { ATTRS *a = c.pk.alloc<ATTRS>(); if (k) k->pAttributes = a; return d_seq_of(c, x, a ? &a->cAttr : nullptr, a ? &a->rgAttr : nullptr, [&](const tlv &y, ATTR *at) { return d_attr(c, y, at); }); }
    return true;
}
DEC(dec_ecc_priv)
{
    ECC_PRIVKEY *k = c.pk.alloc<ECC_PRIVKEY>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD v;
    if (!r.expect(T_INT, x) || !d_u32_value(c, x, &v)) return c.fail(r.err ? r.err : c.err);
    if (k) k->dwVersion = v;
    if (!r.expect(T_OCTETS, x)) return c.fail(r.err);
    d_octets(c, x, k ? &k->PrivateKey : nullptr);
    if (r.opt(0xA0, x)) { der_reader ro(x.v, x.len); tlv o; if (!ro.expect(T_OID, o)) return c.fail(ro.err); char *s = d_oid(c, o); if (k) k->szCurveOid = s; }
    if (r.opt(0xA1, x)) { der_reader rb(x.v, x.len); tlv b; if (!rb.expect(T_BITS, b) || !d_bits(c, b, k ? &k->PublicKey : nullptr)) return c.fail(rb.err); }
    return true;
}
DEC(dec_attr) { return d_attr(c, t, c.pk.alloc<ATTR>()); }
DEC(dec_attrs) { if (t.tag != T_SET) return c.fail(E_ASN1_BADTAG); return d_attrs(c, t, c.pk.alloc<ATTRS>()); }
/* the content of an OCTET STRING, BER constructed form (segments, possibly nested) concatenated */
static bool gather_octets(const tlv &t, tt::TryBuf &out, DWORD *err)
{
    if (t.tag == T_OCTETS) {
        size_t next = 0;
        if (!tt::checked_add(out.size(), t.len, &next) || next > UINT32_MAX) { *err = E_ASN1_LARGE; return false; }
        if (!out.append(t.v, t.len)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        return true;
    }
    if (t.tag != (T_OCTETS | 0x20)) { *err = E_ASN1_BADTAG; return false; }
    if (tt_stack_ends(65536)) { *err = E_ASN1_CORRUPT; return false; }
    der_reader r(t.v, t.len); tlv seg;
    while (r.more()) {
        if (!r.next(seg)) { *err = r.err; return false; }
        if (!gather_octets(seg, out, err)) return false;
    }
    return true;
}
DEC(dec_octets)
{
    BLOB *b = c.pk.alloc<BLOB>();
    if (t.tag == T_OCTETS) { d_octets(c, t, b); return true; }
    tt::TryBuf v; DWORD err = 0;
    if (!gather_octets(t, v, &err)) return c.fail(err);
    c.pk.blob(b, (const BYTE *)v.data(), v.size());
    return true;
}
DEC(dec_int)
{
    int *v = c.pk.alloc<int>();
    if (t.tag != T_INT) return c.fail(E_ASN1_BADTAG);
    int32_t x;
    if (!d_i32_value(c, t, &x)) return false;
    if (v) *v = x;
    return true;
}
DEC(dec_enum)
{
    int *v = c.pk.alloc<int>();
    if (t.tag != T_ENUM) return c.fail(E_ASN1_BADTAG);
    /* Windows encodes ENUMERATED as an unsigned 32-bit value (0xffffff80 -> 00 ff ff ff 80) */
    tlv i = t; i.tag = T_INT;
    int32_t x = 0; DWORD u = 0;
    if (t.len && (t.v[0] & 0x80) ? !d_i32_value(c, i, &x) : !d_u32_value(c, i, &u)) return false;
    if (v) *v = t.len && (t.v[0] & 0x80) ? x : (int)u;
    return true;
}
/* an INTEGER with no content octets is corrupt (Win11 26100) */
DEC(dec_mb_int) { BLOB *b = c.pk.alloc<BLOB>(); if (t.tag != T_INT) return c.fail(E_ASN1_BADTAG); if (!t.len) return c.fail(E_ASN1_CORRUPT); d_int_le(c, t, b, false); return true; }
DEC(dec_mb_uint) { BLOB *b = c.pk.alloc<BLOB>(); if (t.tag != T_INT) return c.fail(E_ASN1_BADTAG); if (!t.len) return c.fail(E_ASN1_CORRUPT); d_int_le(c, t, b, true); return true; }
DEC(dec_aia)
{
    AIA *a = c.pk.alloc<AIA>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, a ? &a->cAccDescr : nullptr, a ? &a->rgAccDescr : nullptr, [&](const tlv &x, ACCESS_DESC *d) {
        der_reader r(x.v, x.len); tlv o, l;
        if (x.tag != T_SEQ || !r.expect(T_OID, o) || !r.next(l)) return c.fail(r.err ? r.err : E_ASN1_BADTAG);
        char *s = d_oid(c, o); if (d) d->pszAccessMethod = s;
        return d_alt_entry(c, l, d ? &d->AccessLocation : nullptr);
    });
}
DEC(dec_content_info)
{
    CONTENT_INFO *ci = c.pk.alloc<CONTENT_INFO>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv o, x;
    if (!r.expect(T_OID, o)) return c.fail(r.err);
    char *s = d_oid(c, o); if (ci) ci->pszObjId = s;
    if (r.opt(0xA0, x)) {
        der_reader rc(x.v, x.len); tlv inner;
        if (!rc.next(inner)) return c.fail(rc.err);
        c.pk.blob(ci ? &ci->Content : nullptr, x.v, x.len);
    }
    return !r.err || c.fail(r.err);
}
DEC(dec_seq_of_any)
{
    SEQ_OF_ANY *s = c.pk.alloc<SEQ_OF_ANY>();
    if (t.tag != T_SEQ && t.tag != T_SET) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, s ? &s->cValue : nullptr, s ? &s->rgValue : nullptr, [&](const tlv &x, BLOB *b) { d_raw(c, x, b); return true; });
}
DEC(dec_dist_points)
{
    DIST_POINTS *d = c.pk.alloc<DIST_POINTS>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, d ? &d->cDistPoint : nullptr, d ? &d->rgDistPoint : nullptr, [&](const tlv &x, CRL_DP *p) {
        if (x.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
        der_reader r(x.v, x.len); tlv y;
        if (r.opt(0xA0, y) && !d_dist_point_name(c, y, p ? &p->DistPointName : nullptr)) return false;
        if (r.opt(0x81, y)) { tlv b = y; b.tag = T_BITS; if (!d_bits(c, b, p ? &p->ReasonFlags : nullptr)) return false; }
        if (r.opt(0xA2, y) && !d_alt_names(c, y, p ? &p->CRLIssuer : nullptr)) return false;
        return !r.err || c.fail(r.err);
    });
}
DEC(dec_eku) { return d_usage(c, t, c.pk.alloc<USAGE>()); }
DEC(dec_ctl) { return d_ctl_info(c, t, c.pk.alloc<CTL_INFO>()); }
DEC(dec_issuing_dp)
{
    ISSUING_DP *d = c.pk.alloc<ISSUING_DP>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv y;
    if (r.opt(0xA0, y) && !d_dist_point_name(c, y, d ? &d->DistPointName : nullptr)) return false;
    if (r.opt(0x81, y) && d) d->fOnlyContainsUserCerts = y.len && y.v[0];
    if (r.opt(0x82, y) && d) d->fOnlyContainsCACerts = y.len && y.v[0];
    if (r.opt(0x83, y)) { tlv b = y; b.tag = T_BITS; if (!d_bits(c, b, d ? &d->OnlySomeReasonFlags : nullptr)) return false; }
    if (r.opt(0x84, y) && d) d->fIndirectCRL = y.len && y.v[0];
    return !r.err || c.fail(r.err);
}
DEC(dec_name_constraints)
{
    NAME_CONSTR *n = c.pk.alloc<NAME_CONSTR>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv y;
    if (r.opt(0xA0, y) && !d_subtrees(c, y, n ? &n->cPermittedSubtree : nullptr, n ? &n->rgPermittedSubtree : nullptr)) return false;
    if (r.opt(0xA1, y) && !d_subtrees(c, y, n ? &n->cExcludedSubtree : nullptr, n ? &n->rgExcludedSubtree : nullptr)) return false;
    return !r.err || c.fail(r.err);
}
DEC(dec_policy_mappings)
{
    POLICY_MAPPINGS *m = c.pk.alloc<POLICY_MAPPINGS>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, m ? &m->cPolicyMapping : nullptr, m ? &m->rgPolicyMapping : nullptr, [&](const tlv &x, POLICY_MAPPING *pm) {
        der_reader r(x.v, x.len); tlv a, b;
        if (x.tag != T_SEQ || !r.expect(T_OID, a) || !r.expect(T_OID, b)) return c.fail(r.err ? r.err : E_ASN1_BADTAG);
        char *s1 = d_oid(c, a), *s2 = d_oid(c, b);
        if (pm) { pm->pszIssuerDomainPolicy = s1; pm->pszSubjectDomainPolicy = s2; }
        return true;
    });
}
DEC(dec_policy_constraints)
{
    POLICY_CONSTRAINTS *p = c.pk.alloc<POLICY_CONSTRAINTS>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv y; DWORD v;
    if (r.opt(0x80, y)) { tlv i = y; i.tag = T_INT; if (!d_u32_value(c, i, &v)) return false; if (p) { p->fRequireExplicitPolicy = TRUE; p->dwRequireExplicitPolicySkipCerts = v; } }
    if (r.opt(0x81, y)) { tlv i = y; i.tag = T_INT; if (!d_u32_value(c, i, &v)) return false; if (p) { p->fInhibitPolicyMapping = TRUE; p->dwInhibitPolicyMappingSkipCerts = v; } }
    return !r.err || c.fail(r.err);
}
DEC(dec_signer_info)
{
    SIGNER_INFO *s = c.pk.alloc<SIGNER_INFO>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD v;
    if (!r.expect(T_INT, x) || !d_u32_value(c, x, &v)) return c.fail(r.err ? r.err : c.err);
    if (s) s->dwVersion = v;
    if (!r.expect(T_SEQ, x) || !d_issuer_serial(c, x, s ? &s->Issuer : nullptr, s ? &s->SerialNumber : nullptr)) return c.fail(r.err);
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, s ? &s->HashAlgorithm : nullptr)) return c.fail(r.err);
    if (!d_signer_attrs(c, r, 0xA0, s ? &s->AuthAttrs : nullptr)) return false;
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, s ? &s->HashEncryptionAlgorithm : nullptr)) return c.fail(r.err);
    if (!r.expect(T_OCTETS, x)) return c.fail(r.err);
    d_octets(c, x, s ? &s->EncryptedHash : nullptr);
    return d_signer_attrs(c, r, 0xA1, s ? &s->UnauthAttrs : nullptr);
}
DEC(dec_cms_signer_info)
{
    CMS_SIGNER_INFO *s = c.pk.alloc<CMS_SIGNER_INFO>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD v;
    if (!r.expect(T_INT, x) || !d_u32_value(c, x, &v)) return c.fail(r.err ? r.err : c.err);
    if (s) s->dwVersion = v;
    if (!r.next(x)) return c.fail(r.err);
    if (x.tag == T_SEQ) { if (s) s->SignerId.dwIdChoice = 1; if (!d_issuer_serial(c, x, s ? &s->SignerId.IssuerSerialNumber.Issuer : nullptr, s ? &s->SignerId.IssuerSerialNumber.SerialNumber : nullptr)) return false; }
    else if (x.tag == 0x80) { if (s) s->SignerId.dwIdChoice = 2; d_octets(c, x, s ? &s->SignerId.KeyId : nullptr); }
    else return c.fail(E_ASN1_BADTAG);
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, s ? &s->HashAlgorithm : nullptr)) return c.fail(r.err);
    if (!d_signer_attrs(c, r, 0xA0, s ? &s->AuthAttrs : nullptr)) return false;
    if (!r.expect(T_SEQ, x) || !d_algid(c, x, s ? &s->HashEncryptionAlgorithm : nullptr)) return c.fail(r.err);
    if (!r.expect(T_OCTETS, x)) return c.fail(r.err);
    d_octets(c, x, s ? &s->EncryptedHash : nullptr);
    return d_signer_attrs(c, r, 0xA1, s ? &s->UnauthAttrs : nullptr);
}
DEC(dec_ecc_sig)
{
    ECC_SIG *s = c.pk.alloc<ECC_SIG>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv a, b;
    if (!r.expect(T_INT, a) || !r.expect(T_INT, b)) return c.fail(r.err);
    d_int_le(c, a, s ? &s->r : nullptr, true); d_int_le(c, b, s ? &s->s : nullptr, true);
    return true;
}
DEC(dec_oid) { char **p = c.pk.alloc<char *>(); if (t.tag != T_OID) return c.fail(E_ASN1_BADTAG); char *s = d_oid(c, t); if (p) *p = s; return true; }
DEC(dec_algid) { ALGID *a = c.pk.alloc<ALGID>(); if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG); return d_algid(c, t, a); }
DEC(dec_user_notice)
{
    USER_NOTICE *n = c.pk.alloc<USER_NOTICE>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x;
    if (r.opt(T_SEQ, x)) {
        NOTICE_REF *ref = c.pk.alloc<NOTICE_REF>();
        if (n) n->pNoticeReference = ref;
        der_reader rr(x.v, x.len); tlv org, nums;
        if (!rr.next(org) || !rr.expect(T_SEQ, nums)) return c.fail(rr.err);
        char *o = c.pk.str(std::string((const char *)org.v, org.len)); if (ref) ref->pszOrganization = o;
        bool ok = d_seq_of(c, nums, ref ? &ref->cNoticeNumbers : nullptr, ref ? &ref->rgNoticeNumbers : nullptr, [&](const tlv &i, int *v) { int32_t l; if (i.tag != T_INT || !d_i32_value(c, i, &l)) return c.fail(c.err ? c.err : E_ASN1_BADTAG); if (v) *v = l; return true; });
        if (!ok) return false;
    }
    if (r.more() && r.next(x)) { bool ok; std::vector<WCHAR> w = utf16_of(x, &ok); w.push_back(0); WCHAR *p = c.pk.wstr(w); if (n) n->pszDisplayText = p; }
    return true;
}
DEC(dec_smime_caps)
{
    SMIME_CAPS *s = c.pk.alloc<SMIME_CAPS>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    return d_seq_of(c, t, s ? &s->cCapability : nullptr, s ? &s->rgCapability : nullptr, [&](const tlv &x, SMIME_CAP *cap) {
        der_reader r(x.v, x.len); tlv o, p;
        if (x.tag != T_SEQ || !r.expect(T_OID, o)) return c.fail(r.err ? r.err : E_ASN1_BADTAG);
        char *id = d_oid(c, o); if (cap) cap->pszObjId = id;
        if (r.more() && r.next(p)) d_raw(c, p, cap ? &cap->Parameters : nullptr);
        return true;
    });
}
bool d_ocsp_cert_id(dctx &c, const tlv &t, OCSP_CERT_ID *id)
{
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv alg, nh, kh, sn;
    if (!r.expect(T_SEQ, alg) || !d_algid(c, alg, id ? &id->HashAlgorithm : nullptr)) return c.fail(r.err ? r.err : c.err);
    if (!r.expect(T_OCTETS, nh) || !r.expect(T_OCTETS, kh) || !r.expect(T_INT, sn)) return c.fail(r.err);
    d_octets(c, nh, id ? &id->IssuerNameHash : nullptr);
    d_octets(c, kh, id ? &id->IssuerKeyHash : nullptr);
    d_int_le(c, sn, id ? &id->SerialNumber : nullptr, false);
    return true;
}
bool d_ocsp_sig_fields(dctx &c, der_reader &r, OCSP_SIG_INFO *si)
{
    auto align8 = [&]() { c.pk.pos = (c.pk.pos + 7u) & ~(size_t)7u; };
    tlv alg, sig, certs;
    if (!r.expect(T_SEQ, alg)) return c.fail(r.err);
    {
        der_reader ra(alg.v, alg.len); tlv o, p;
        if (!ra.expect(T_OID, o)) return c.fail(ra.err);
        char *s = d_oid(c, o);
        if (si) si->SignatureAlgorithm.pszObjId = s;
        align8();
        if (ra.more() && ra.next(p)) {
            c.pk.blob(si ? &si->SignatureAlgorithm.Parameters : nullptr, p.start, p.total);
            align8();
        }
        if (ra.err) return c.fail(ra.err);
    }
    if (!r.expect(T_BITS, sig) || !d_bits(c, sig, si ? &si->Signature : nullptr)) return c.fail(r.err ? r.err : c.err);
    align8();
    if (r.opt(0xA0, certs)) {
        der_reader rc(certs.v, certs.len); tlv seq;
        if (!rc.expect(T_SEQ, seq)) return c.fail(rc.err);
        if (!d_seq_of(c, seq, si ? &si->cCertEncoded : nullptr, si ? &si->rgCertEncoded : nullptr,
                      [&](const tlv &x, BLOB *b) { d_raw(c, x, b); align8(); return true; })) return false;
    }
    return !r.err || c.fail(r.err);
}
DEC(dec_ocsp_signed_req)
{
    OCSP_SIGNED_REQ *s = c.pk.alloc<OCSP_SIGNED_REQ>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv tbs, opt;
    if (!r.expect(T_SEQ, tbs)) return c.fail(r.err);
    d_raw(c, tbs, s ? &s->ToBeSigned : nullptr);
    if (r.opt(0xA0, opt)) {
        der_reader ro(opt.v, opt.len); tlv seq;
        if (!ro.expect(T_SEQ, seq)) return c.fail(ro.err);
        OCSP_SIG_INFO *si = c.pk.alloc<OCSP_SIG_INFO>();
        if (s) s->pOptionalSignatureInfo = si;
        der_reader rs(seq.v, seq.len);
        if (!d_ocsp_sig_fields(c, rs, si)) return false;
    }
    return !r.err || c.fail(r.err);
}
DEC(dec_ocsp_req)
{
    OCSP_REQ_INFO *q = c.pk.alloc<OCSP_REQ_INFO>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD ver = 0;
    if (r.opt(0xA0, x)) {
        der_reader rv(x.v, x.len); tlv i;
        if (!rv.expect(T_INT, i) || !d_u32_value(c, i, &ver)) return c.fail(rv.err ? rv.err : c.err);
    }
    if (q) q->dwVersion = ver;
    if (r.opt(0xA1, x)) {
        der_reader rn(x.v, x.len); tlv gn;
        if (!rn.next(gn)) return c.fail(rn.err);
        ALT_ENTRY *ae = c.pk.alloc<ALT_ENTRY>();
        if (q) q->pRequestorName = ae;
        if (!d_alt_entry(c, gn, ae)) return false;
    }
    if (!r.expect(T_SEQ, x)) return c.fail(r.err);
    bool ok = d_seq_of(c, x, q ? &q->cRequestEntry : nullptr, q ? &q->rgRequestEntry : nullptr, [&](const tlv &e, OCSP_REQ_ENTRY *re) {
        if (e.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
        der_reader rr(e.v, e.len); tlv cid, ex;
        if (!rr.expect(T_SEQ, cid) || !d_ocsp_cert_id(c, cid, re ? &re->CertId : nullptr)) return c.fail(rr.err ? rr.err : c.err);
        if (rr.opt(0xA0, ex)) {
            der_reader rex(ex.v, ex.len); tlv es;
            if (!rex.expect(T_SEQ, es) || !d_exts(c, es, re ? &re->cExtension : nullptr, re ? &re->rgExtension : nullptr))
                return c.fail(rex.err ? rex.err : c.err);
        }
        return !rr.err || c.fail(rr.err);
    });
    if (!ok) return false;
    if (r.opt(0xA2, x)) {
        der_reader rex(x.v, x.len); tlv es;
        if (!rex.expect(T_SEQ, es) || !d_exts(c, es, q ? &q->cExtension : nullptr, q ? &q->rgExtension : nullptr))
            return c.fail(rex.err ? rex.err : c.err);
    }
    return !r.err || c.fail(r.err);
}
DEC(dec_ocsp_resp)
{
    OCSP_RESP_INFO *ri = c.pk.alloc<OCSP_RESP_INFO>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv st, rb; DWORD status = 0;
    if (!r.expect(T_ENUM, st) || !d_u32_value(c, st, &status)) return c.fail(r.err ? r.err : c.err);
    if (ri) ri->dwStatus = status;
    if (r.opt(0xA0, rb)) {
        der_reader r1(rb.v, rb.len); tlv seq, oid, val;
        if (!r1.expect(T_SEQ, seq)) return c.fail(r1.err);
        der_reader r2(seq.v, seq.len);
        if (!r2.expect(T_OID, oid) || !r2.expect(T_OCTETS, val)) return c.fail(r2.err);
        char *s = d_oid(c, oid);
        if (ri) ri->pszObjId = s;
        d_octets(c, val, ri ? &ri->Value : nullptr);
    }
    return !r.err || c.fail(r.err);
}
DEC(dec_ocsp_basic_signed_resp)
{
    OCSP_BASIC_SIGNED_RESP *bs = c.pk.alloc<OCSP_BASIC_SIGNED_RESP>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv tbs;
    if (!r.expect(T_SEQ, tbs)) return c.fail(r.err);
    d_raw(c, tbs, bs ? &bs->ToBeSigned : nullptr);
    c.pk.pos = (c.pk.pos + 7u) & ~(size_t)7u;
    return d_ocsp_sig_fields(c, r, bs ? &bs->SignatureInfo : nullptr);
}
DEC(dec_ocsp_basic_resp)
{
    OCSP_BASIC_RESP *br = c.pk.alloc<OCSP_BASIC_RESP>();
    if (t.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
    der_reader r(t.v, t.len); tlv x; DWORD ver = 0;
    if (r.opt(0xA0, x)) {
        der_reader rv(x.v, x.len); tlv i;
        if (!rv.expect(T_INT, i) || !d_u32_value(c, i, &ver)) return c.fail(rv.err ? rv.err : c.err);
    }
    if (br) br->dwVersion = ver;
    if (!r.next(x)) return c.fail(r.err);
    if (x.tag == 0xA1) {
        der_reader rn(x.v, x.len); tlv nm;
        if (!rn.expect(T_SEQ, nm)) return c.fail(rn.err);
        if (br) br->dwResponderIdChoice = 1;
        d_raw(c, nm, br ? &br->ResponderId : nullptr);
    } else if (x.tag == 0xA2) {
        der_reader rk(x.v, x.len); tlv kh;
        if (!rk.expect(T_OCTETS, kh)) return c.fail(rk.err);
        if (br) br->dwResponderIdChoice = 2;
        d_octets(c, kh, br ? &br->ResponderId : nullptr);
    } else return c.fail(E_ASN1_BADTAG);
    if (!r.next(x) || !d_time(c, x, br ? &br->ProducedAt : nullptr)) return c.fail(r.err ? r.err : c.err);
    if (!r.expect(T_SEQ, x)) return c.fail(r.err);
    bool ok = d_seq_of(c, x, br ? &br->cResponseEntry : nullptr, br ? &br->rgResponseEntry : nullptr, [&](const tlv &e, OCSP_BASIC_RESP_ENTRY *re) {
        if (e.tag != T_SEQ) return c.fail(E_ASN1_BADTAG);
        der_reader rr(e.v, e.len); tlv cid, cs, tu, opt;
        if (!rr.expect(T_SEQ, cid) || !d_ocsp_cert_id(c, cid, re ? &re->CertId : nullptr)) return c.fail(rr.err ? rr.err : c.err);
        if (!rr.next(cs)) return c.fail(rr.err);
        if (cs.tag == 0x80) {
            if (re) re->dwCertStatus = 0;
        } else if (cs.tag == 0xA1) {
            if (re) re->dwCertStatus = 1;
            OCSP_BASIC_REVOKED *rv = c.pk.alloc<OCSP_BASIC_REVOKED>();
            if (re) re->pRevokedInfo = rv;
            der_reader rrv(cs.v, cs.len); tlv rt, reason;
            if (!rrv.next(rt) || !d_time(c, rt, rv ? &rv->RevocationDate : nullptr)) return c.fail(rrv.err ? rrv.err : c.err);
            if (rrv.opt(0xA0, reason)) {
                der_reader rrs(reason.v, reason.len); tlv en; DWORD rc = 0;
                if (!rrs.expect(T_ENUM, en) || !d_u32_value(c, en, &rc)) return c.fail(rrs.err ? rrs.err : c.err);
                if (rv) rv->dwCrlReasonCode = rc;
            }
            if (rrv.err) return c.fail(rrv.err); /* truncated/corrupt optional [0] revocationReason */
        } else if (cs.tag == 0x82) {
            if (re) re->dwCertStatus = 2;
        } else return c.fail(E_ASN1_BADTAG);
        if (!rr.next(tu) || !d_time(c, tu, re ? &re->ThisUpdate : nullptr)) return c.fail(rr.err ? rr.err : c.err);
        if (rr.opt(0xA0, opt)) {
            der_reader rnu(opt.v, opt.len); tlv nu;
            if (!rnu.next(nu) || !d_time(c, nu, re ? &re->NextUpdate : nullptr)) return c.fail(rnu.err ? rnu.err : c.err);
        }
        if (rr.opt(0xA1, opt)) {
            der_reader rex(opt.v, opt.len); tlv es;
            if (!rex.expect(T_SEQ, es) || !d_exts(c, es, re ? &re->cExtension : nullptr, re ? &re->rgExtension : nullptr))
                return c.fail(rex.err ? rex.err : c.err);
        }
        return !rr.err || c.fail(rr.err);
    });
    if (!ok) return false;
    if (r.opt(0xA1, x)) {
        der_reader rex(x.v, x.len); tlv es;
        if (!rex.expect(T_SEQ, es) || !d_exts(c, es, br ? &br->cExtension : nullptr, br ? &br->rgExtension : nullptr))
            return c.fail(rex.err ? rex.err : c.err);
    }
    return !r.err || c.fail(r.err);
}

struct coder { int id; const char *oid; decoder dec; bool (*enc)(const void *, std::vector<BYTE> &, DWORD *); };

} // namespace

/* ================================================================== encoding */
namespace {

typedef std::vector<BYTE> bytes;
struct ectx { DWORD err = 0; DWORD errsize = 0; bool fail(DWORD e, DWORD sz = 0) { if (!err) { err = e; errsize = sz; } return false; } };
thread_local DWORD enc_errsize;   /* "some functions propagate their errors through the size" */

template <class T> inline bool arr_ok(ectx &c, size_t n, const T *p)
{
    if (!n) return true;
    size_t bytes = 0;
    return p && tt::checked_mul(n, sizeof(T), &bytes) && tt_mem_readable(p, bytes) ? true : c.fail(E_ACCESS_VIOLATION);
}
inline bool blob_ok(ectx &c, const BLOB &b) { return arr_ok(c, b.cbData, b.pbData); }
inline bool bitblob_ok(ectx &c, const BITBLOB &b) { return arr_ok(c, b.cbData, b.pbData); }

bytes e_int_le(const BLOB &b, bool unsign)
{
    size_t n = b.cbData;
    const BYTE *d = b.pbData;
    if (n && !d) n = 0;
    bytes be;
    if (unsign) {
        while (n > 1 && !d[n - 1]) n--;
        if (!n) { be.push_back(0); return der_wrap(T_INT, be); }
        if (d[n - 1] & 0x80) be.push_back(0);
        for (size_t i = n; i > 0; i--) be.push_back(d[i - 1]);
        return der_wrap(T_INT, be);
    }
    if (n && (d[n - 1] & 0x80)) {
        while (n > 0 && d[n - 1] == 0xFF) n--;
        if (!n || d[n - 1] < 0x80) be.push_back(0xFF);
    } else if (n) {
        while (n > 0 && !d[n - 1]) n--;
        if (!n) n = 1;
        if (d[n - 1] > 0x7F) be.push_back(0);
    }
    for (size_t i = n; i > 0; i--) be.push_back(d[i - 1]);
    return der_wrap(T_INT, be);
}
bool e_oid(ectx &c, const char *oid, bytes &o)
{
    bytes v;
    if (!oid) return c.fail(E_INVALIDARG_);   /* a structure with a NULL OID (Windows) */
    std::string oid_s;
    bool oom = false;
    if (!tt_peek_guest_astr(oid, oid_s, false, &oom))
        return c.fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
    if (oid_s.empty()) return c.fail(E_INVALIDARG_);   /* an empty OID string is no OID (Win11 26100: EKU, names) */
    if (!oid_encode(oid_s.c_str(), v)) return c.fail(E_ASN1_BADARGS);   /* Windows: CRYPT_E_ASN1_ERROR family */
    size_t on = 0, add = 0;
    if (!tt::checked_add(v.size(), (size_t)10u, &add) || !tt::checked_add(o.size(), add, &on) ||
        !tt::try_vec_grow(o, on))
        return c.fail(ERROR_NOT_ENOUGH_MEMORY);
    der_put(o, T_OID, v);
    return true;
}
bool e_algid(ectx &c, const ALGID &a, bytes &o, bool null_params = false)
{
    bytes v;
    if (!a.pszObjId) der_put(v, T_OID, nullptr, 0);
    else if (!e_oid(c, a.pszObjId, v)) return false;
    if (a.Parameters.cbData) {
        if (!blob_ok(c, a.Parameters)) return false;
        v.insert(v.end(), a.Parameters.pbData, a.Parameters.pbData + a.Parameters.cbData);
    } else if (null_params) { v.push_back(T_NULL); v.push_back(0); }
    der_put(o, T_SEQ, v);
    return true;
}
bytes e_bits(const BITBLOB &b)
{
    if (b.cbData && !b.pbData) return der_wrap(T_BITS, bytes(1, 0));
    uint64_t total_bits = (uint64_t)b.cbData * 8ULL;
    size_t n; BYTE unused;
    if (!b.cUnusedBits) { n = b.cbData; unused = 0; }
    else if (total_bits > b.cUnusedBits) {
        uint64_t used_bits = total_bits - b.cUnusedBits;
        n = (size_t)((used_bits + 7ULL) / 8ULL);
        unused = (BYTE)((n * 8ULL) - used_bits);
    } else { n = 0; unused = 0; }
    bytes v; v.push_back(unused);
    if (n) { v.insert(v.end(), b.pbData, b.pbData + n); v.back() &= (BYTE)(0xFF << unused); }
    return der_wrap(T_BITS, v);
}
/* X509_BITS_WITHOUT_TRAILING_ZEROES / X509_KEY_USAGE as Windows writes it: no trailing zero bits */
bytes e_bits_trim(const BITBLOB &b)
{
    if (b.cbData && !b.pbData) return der_wrap(T_BITS, bytes(1, 0));
    BITBLOB t = b;
    uint64_t total_bits = (uint64_t)b.cbData * 8ULL;
    uint64_t bits = total_bits > b.cUnusedBits ? total_bits - b.cUnusedBits : 0;
    while (bits && !(b.pbData[(size_t)((bits - 1) / 8)] & (0x80 >> ((bits - 1) % 8)))) bits--;
    t.cbData = (DWORD)((bits + 7ULL) / 8ULL); t.cUnusedBits = (DWORD)((uint64_t)t.cbData * 8ULL - bits);
    return e_bits(t);
}
bytes e_time(uint64_t ft, bool utc_only, bool *ok)
{
    /* no time_t: 32-bit time_t cannot hold the years Windows encodes */
    int64_t secs = (int64_t)(ft / 10000000ull), days = secs / 86400, rem = secs % 86400;
    int64_t y64 = 0;
    int mo = 0, md = 0;
    tt_civil_from_days(days - 134774, &y64, &mo, &md);
    int y = (int)y64;
    struct { int tm_mday, tm_mon, tm_hour, tm_min, tm_sec; } tm;
    tm.tm_mday = md; tm.tm_mon = mo - 1;
    tm.tm_hour = (int)(rem / 3600); tm.tm_min = (int)(rem / 60 % 60); tm.tm_sec = (int)(rem % 60);
    char b[32];
    *ok = true;
    if (y >= 1950 && y < 2050) {
        snprintf(b, sizeof b, "%02d%02d%02d%02d%02d%02dZ", y % 100, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
        return der_wrap(T_UTCTIME, bytes(b, b + strlen(b)));
    }
    if (utc_only) { *ok = false; return {}; }
    snprintf(b, sizeof b, "%04d%02d%02d%02d%02d%02dZ", y, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return der_wrap(T_GENTIME, bytes(b, b + strlen(b)));
}
bool e_ext(ectx &c, const EXT &e, bytes &o)
{
    if (!blob_ok(c, e.Value)) return false;
    bytes v;
    if (!e_oid(c, e.pszObjId, v)) return false;
    if (e.fCritical) { v.push_back(T_BOOL); v.push_back(1); v.push_back(0xFF); }
    der_put(v, T_OCTETS, e.Value.pbData, e.Value.cbData);
    der_put(o, T_SEQ, v);
    return true;
}
bool e_exts(ectx &c, DWORD n, const EXT *a, bytes &o)
{
    if (!arr_ok(c, n, a)) return false;
    bytes v;
    for (DWORD i = 0; i < n; i++) if (!e_ext(c, a[i], v)) return false;
    der_put(o, T_SEQ, v);
    return true;
}
void e_blob_raw(const BLOB &b, bytes &o) { if (b.cbData && b.pbData) o.insert(o.end(), b.pbData, b.pbData + b.cbData); }
bool sort_set(std::vector<bytes> &items, bytes &o, BYTE tag = T_SET)
{
    std::sort(items.begin(), items.end(), [](const bytes &a, const bytes &b) {
        int r = memcmp(a.data(), b.data(), std::min(a.size(), b.size())); return r ? r < 0 : a.size() < b.size(); });
    bytes v; for (auto &i : items) append(v, i);
    der_put(o, tag, v);
    return true;
}
bool peek_wblob(ectx &c, const BLOB &b, std::u16string &out)
{
    bool oom = false;
    if (b.cbData) {
        if (!tt_peek_guest_wstr_n((const WCHAR *)b.pbData, b.cbData / 2, out, &oom))
            return c.fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
    } else if (b.pbData) {
        if (!tt_peek_guest_wstr((const WCHAR *)b.pbData, out, false, &oom))
            return c.fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
    } else {
        out.clear();
    }
    return true;
}
bool printable_ch(WCHAR c) { return c && c < 128 && ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || strchr(" '()+,-./:=?", (char)c)); }
/* a name value from UTF-16 (X509_UNICODE_NAME_VALUE) */
bool e_unicode_snap(ectx &c, DWORD type, const std::u16string &snap, bytes &o)
{
    const WCHAR *s = reinterpret_cast<const WCHAR *>(snap.data());
    size_t n = snap.size();
    bytes v;
    auto put_checked = [&](BYTE tag) -> bool {
        size_t on = 0, add = 0;
        if (!tt::checked_add(v.size(), (size_t)10u, &add) || !tt::checked_add(o.size(), add, &on) ||
            !tt::try_vec_grow(o, on))
            return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        der_put(o, tag, v);
        return true;
    };
    auto narrow = [&](BYTE tag, bool (*okch)(WCHAR), DWORD err) {
        if (!tt::try_vec_grow(v, n)) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t i = 0; i < n; i++) { if (okch && !okch(s[i])) return c.fail(err, (DWORD)i); v.push_back((BYTE)s[i]); }
        return put_checked(tag);
    };
    switch (type & 0xFF) {
    case 0: case 1: case 2: return c.fail(E_NOT_CHAR_STRING);
    case 3: return narrow(T_NUMERIC, [](WCHAR ch) { return (ch >= '0' && ch <= '9') || ch == ' '; }, E_INVALID_NUMERIC);
    case 4: return narrow(T_PRINTABLE, printable_ch, E_INVALID_PRINTABLE);
    case 5: return narrow(T_T61, nullptr, 0);
    case 6: return narrow(T_VIDEOTEX, nullptr, 0);
    case 7: return narrow(T_IA5, [](WCHAR ch) { return ch < 0x80; }, E_INVALID_IA5);
    case 8: return narrow(T_GRAPHIC, nullptr, 0);
    case 9: return narrow(T_VISIBLE, nullptr, 0);
    case 10: return narrow(T_GENERAL, nullptr, 0);
    case 11: {
        size_t need = 0;
        if (!tt::checked_mul(n, (size_t)4u, &need) || !tt::try_vec_grow(v, need)) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t i = 0; i < n; i++) {
            uint32_t cp = s[i];
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < n && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF) { cp = 0x10000 + ((cp - 0xD800) << 10) + (s[++i] - 0xDC00); }
            v.push_back((BYTE)(cp >> 24)); v.push_back((BYTE)(cp >> 16)); v.push_back((BYTE)(cp >> 8)); v.push_back((BYTE)cp);
        }
        return put_checked(T_UNIVERSAL);
    }
    case 12: {
        size_t need = 0;
        if (!tt::checked_mul(n, (size_t)2u, &need) || !tt::try_vec_grow(v, need)) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t i = 0; i < n; i++) { v.push_back((BYTE)(s[i] >> 8)); v.push_back((BYTE)s[i]); }
        return put_checked(T_BMP);
    }
    case 13: {
        size_t need = 0;
        if (!tt::checked_mul(n, (size_t)3u, &need) || !tt::try_vec_grow(v, need)) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t i = 0; i < n; i++) {
            uint32_t cp = s[i];
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < n && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (s[++i] - 0xDC00);
            }
            if (cp < 0x80) v.push_back((BYTE)cp);
            else if (cp < 0x800) { v.push_back((BYTE)(0xC0 | (cp >> 6))); v.push_back((BYTE)(0x80 | (cp & 0x3F))); }
            else if (cp < 0x10000) { v.push_back((BYTE)(0xE0 | (cp >> 12))); v.push_back((BYTE)(0x80 | ((cp >> 6) & 0x3F))); v.push_back((BYTE)(0x80 | (cp & 0x3F))); }
            else { v.push_back((BYTE)(0xF0 | (cp >> 18))); v.push_back((BYTE)(0x80 | ((cp >> 12) & 0x3F))); v.push_back((BYTE)(0x80 | ((cp >> 6) & 0x3F))); v.push_back((BYTE)(0x80 | (cp & 0x3F))); }
        }
        return put_checked(T_UTF8);
    }
    default: return c.fail(E_ASN1_CHOICE);
    }
}
bool e_unicode_value(ectx &c, DWORD type, const BLOB &val, bytes &o)
{
    if (!blob_ok(c, val)) return false;
    std::u16string snap;
    if (!peek_wblob(c, val, snap)) return false;
    return e_unicode_snap(c, type, snap, o);
}
/* a name value as X509_NAME holds it: 8-bit types as bytes, BMP/UTF-8/universal as UTF-16 */
bool e_name_value(ectx &c, DWORD type, const BLOB &val, bytes &o)
{
    if (!blob_ok(c, val)) return false;
    switch (type & 0xFF) {
    case 0: return c.fail(E_INVALIDARG_);
    case 1: e_blob_raw(val, o); return true;   /* CERT_RDN_ENCODED_BLOB */
    case 2: der_put(o, T_OCTETS, val.pbData, val.cbData); return true;
    case 3: der_put(o, T_NUMERIC, val.pbData, val.cbData); return true;
    case 4: der_put(o, T_PRINTABLE, val.pbData, val.cbData); return true;
    case 5: der_put(o, T_T61, val.pbData, val.cbData); return true;
    case 6: der_put(o, T_VIDEOTEX, val.pbData, val.cbData); return true;
    case 7: der_put(o, T_IA5, val.pbData, val.cbData); return true;
    case 8: der_put(o, T_GRAPHIC, val.pbData, val.cbData); return true;
    case 9: der_put(o, T_VISIBLE, val.pbData, val.cbData); return true;
    case 10: der_put(o, T_GENERAL, val.pbData, val.cbData); return true;
    case 11: case 12: case 13: return e_unicode_value(c, type, val, o);
    default: return c.fail(E_ASN1_CHOICE);
    }
}
bool e_name(ectx &c, const NAME_INFO &n, bytes &o, bool unicode)
{
    if (!arr_ok(c, n.cRDN, n.rgRDN)) return false;
    bytes seq;
    for (DWORD i = 0; i < n.cRDN; i++) {
        if (!arr_ok(c, n.rgRDN[i].cRDNAttr, n.rgRDN[i].rgRDNAttr)) return false;
        std::vector<bytes> atvs;
        for (DWORD k = 0; k < n.rgRDN[i].cRDNAttr; k++) {
            const RDN_ATTR &a = n.rgRDN[i].rgRDNAttr[k];
            bytes v;
            if (!e_oid(c, a.pszObjId, v)) return false;
            if (!blob_ok(c, a.Value)) return false;
            bool ok;
            if (unicode) {
                DWORD vt = a.dwValueType & 0xFF;
                if (vt == 0) {   /* CERT_RDN_ANY_TYPE: printable when possible, else BMP (or UTF-8 when asked) */
                    std::u16string snap;
                    if (!peek_wblob(c, a.Value, snap)) return false;
                    bool pr = true;
                    for (char16_t ch : snap) if (!printable_ch((WCHAR)ch)) pr = false;
                    vt = pr ? 4 : (a.dwValueType & 0x10000000) ? 13 : 12;
                    ok = e_unicode_snap(c, vt, snap, v);
                } else {
                    ok = vt == 1 ? (e_blob_raw(a.Value, v), true) : e_unicode_value(c, vt, a.Value, v);
                }
                if (!ok && c.err != E_NOT_CHAR_STRING) c.errsize = (i << 16) | (k << 8) | (c.errsize & 0xFF);   /* rdn/attr/char index */
            } else ok = e_name_value(c, a.dwValueType, a.Value, v);
            if (!ok) return false;
            atvs.push_back(der_wrap(T_SEQ, v));
        }
        sort_set(atvs, seq);
    }
    der_put(o, T_SEQ, seq);
    return true;
}
/* empty algorithm parameters become NULL, except in what CryptHashPublicKeyInfo hashes */
bool e_spki(ectx &c, const SPKI &k, bytes &o, bool null_params = true)
{
    if (!bitblob_ok(c, k.PublicKey)) return false;
    bytes v;
    if (!e_algid(c, k.Algorithm, v, null_params)) return false;
    append(v, e_bits(k.PublicKey));
    der_put(o, T_SEQ, v);
    return true;
}
bool e_ia5w(ectx &c, BYTE tag, const WCHAR *s, bytes &o, DWORD entry)
{
    bytes v;
    if (s) {
        std::u16string ws;
        bool oom = false;
        if (!tt_peek_guest_wstr(s, ws, false, &oom))
            return c.fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
        if (!tt::try_vec_grow(v, ws.size())) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t i = 0; i < ws.size(); i++) {
            if (ws[i] > 0x7F) return c.fail(E_INVALID_IA5, (entry << 16) | (DWORD)i);
            v.push_back((BYTE)ws[i]);
        }
    }
    size_t on = 0, add = 0;
    if (!tt::checked_add(v.size(), (size_t)10u, &add) || !tt::checked_add(o.size(), add, &on) ||
        !tt::try_vec_grow(o, on))
        return c.fail(ERROR_NOT_ENOUGH_MEMORY);
    der_put(o, tag, v);
    return true;
}
bool e_alt_entry(ectx &c, const ALT_ENTRY &e, bytes &o, DWORD idx)
{
    switch (e.dwAltNameChoice) {
    case 1: { bytes v; if (!e.pOtherName || !tt_mem_readable(e.pOtherName, sizeof(*e.pOtherName))) return c.fail(E_ACCESS_VIOLATION);
              if (!e_oid(c, e.pOtherName->pszObjId, v) || !blob_ok(c, e.pOtherName->Value)) return false;
              bytes val; e_blob_raw(e.pOtherName->Value, val); der_put(v, 0xA0, val); der_put(o, 0xA0, v); return true; }
    case 2: return e_ia5w(c, 0x81, e.pwsz, o, idx);
    case 3: return e_ia5w(c, 0x82, e.pwsz, o, idx);
    case 7: return e_ia5w(c, 0x86, e.pwsz, o, idx);
    case 5: { if (!blob_ok(c, e.blob)) return false; bytes v; e_blob_raw(e.blob, v); der_put(o, 0xA4, v); return true; }
    case 8: if (!blob_ok(c, e.blob)) return false; der_put(o, 0x87, e.blob.pbData, e.blob.cbData); return true;
    case 9: {
        bytes v;
        std::string oid_s;
        if (e.pszRegisteredID) {
            bool oom = false;
            if (!tt_peek_guest_astr(e.pszRegisteredID, oid_s, false, &oom))
                return c.fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
        }
        if (!oid_encode(oid_s.c_str(), v)) return c.fail(E_ASN1_BADARGS);
        size_t on = 0, add = 0;
        if (!tt::checked_add(v.size(), (size_t)10u, &add) || !tt::checked_add(o.size(), add, &on) ||
            !tt::try_vec_grow(o, on))
            return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        der_put(o, 0x88, v); return true;
    }
    case 4: case 6: if (!blob_ok(c, e.blob)) return false; e_blob_raw(e.blob, o); return true;
    default: return c.fail(E_INVALIDARG_);
    }
}
bool e_alt_names(ectx &c, const ALT_INFO &a, bytes &o, BYTE tag = T_SEQ)
{
    if (!arr_ok(c, a.cAltEntry, a.rgAltEntry)) return false;
    bytes v;
    for (DWORD i = 0; i < a.cAltEntry; i++) if (!e_alt_entry(c, a.rgAltEntry[i], v, i)) return false;
    der_put(o, tag, v);
    return true;
}
bool e_attr(ectx &c, const ATTR &a, bytes &o)
{
    if (!arr_ok(c, a.cValue, a.rgValue)) return false;
    bytes v;
    if (!e_oid(c, a.pszObjId, v)) return false;
    std::vector<bytes> vals;
    for (DWORD i = 0; i < a.cValue; i++) { if (!blob_ok(c, a.rgValue[i])) return false; bytes x; e_blob_raw(a.rgValue[i], x); vals.push_back(x); }
    sort_set(vals, v);
    der_put(o, T_SEQ, v);
    return true;
}
bool e_attrs(ectx &c, DWORD n, const ATTR *a, bytes &o, BYTE tag)
{
    if (!arr_ok(c, n, a)) return false;
    std::vector<bytes> items;
    for (DWORD i = 0; i < n; i++) { bytes x; if (!e_attr(c, a[i], x)) return false; items.push_back(x); }
    return sort_set(items, o, tag);
}
bool e_dist_point_name(ectx &c, const DIST_POINT_NAME &n, bytes &o)
{
    if (n.dwDistPointNameChoice == 0) return true;
    if (n.dwDistPointNameChoice != 1) return c.fail(E_INVALIDARG_);
    bytes full; if (!e_alt_names(c, n.FullName, full, 0xA0)) return false;
    der_put(o, 0xA0, full);
    return true;
}
bytes tagged(BYTE tag, const bytes &prim) { bytes o = prim; if (!o.empty()) o[0] = tag; return o; }

#define ENC(name, T) bool name(const void *info, bytes &o, DWORD *err) { if (!tt_mem_readable(info, sizeof(T))) { *err = E_ACCESS_VIOLATION; return false; } ectx c; const T &s = *(const T *)info; bool r = name##_(c, s, o); if (!r) { *err = c.err; enc_errsize = c.errsize; } return r; } \
                     bool name##_(ectx &c, const T &s, bytes &o)
#define ENCDECL(name, T) bool name##_(ectx &c, const T &s, bytes &o);

ENCDECL(enc_cert, SIGNED_CONTENT)
ENC(enc_cert, SIGNED_CONTENT)
{
    if (!blob_ok(c, s.ToBeSigned) || !bitblob_ok(c, s.Signature)) return false;
    bytes v; e_blob_raw(s.ToBeSigned, v);
    bool has_oid = s.SignatureAlgorithm.pszObjId != nullptr;
    if (!e_algid(c, s.SignatureAlgorithm, v, has_oid)) return false;
    BITBLOB sig = s.Signature;
    std::unique_ptr<BYTE, decltype(&free)> rev(sig.cbData ? (BYTE *)malloc(sig.cbData) : nullptr, free);
    if (sig.cbData && !rev) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
    for (DWORD i = 0; i < sig.cbData; i++) rev.get()[i] = sig.pbData[sig.cbData - 1 - i];
    sig.pbData = rev.get();
    append(v, e_bits(sig));
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_cert_info, CERT_INFO)
ENC(enc_cert_info, CERT_INFO)
{
    if (!blob_ok(c, s.SerialNumber) || !blob_ok(c, s.Issuer) || !blob_ok(c, s.Subject) ||
        !bitblob_ok(c, s.IssuerUniqueId) || !bitblob_ok(c, s.SubjectUniqueId)) return false;
    bytes v;
    if (s.dwVersion) der_put(v, 0xA0, der_int(s.dwVersion));
    append(v, e_int_le(s.SerialNumber, false));
    /* the to-be-signed parts keep empty algorithm parameters absent (Windows) */
    if (!e_algid(c, s.SignatureAlgorithm, v, false)) return false;
    e_blob_raw(s.Issuer, v);
    bool ok1, ok2; bytes val = e_time(ft64(s.NotBefore), false, &ok1); append(val, e_time(ft64(s.NotAfter), false, &ok2));
    der_put(v, T_SEQ, val);
    e_blob_raw(s.Subject, v);
    if (!e_spki(c, s.SubjectPublicKeyInfo, v, false)) return false;
    if (s.IssuerUniqueId.cbData) append(v, tagged(0x81, e_bits(s.IssuerUniqueId)));
    if (s.SubjectUniqueId.cbData) append(v, tagged(0x82, e_bits(s.SubjectUniqueId)));
    if (s.cExtension) { bytes x; if (!e_exts(c, s.cExtension, s.rgExtension, x)) return false; der_put(v, 0xA3, x); }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_crl_info, CRL_INFO)
ENC(enc_crl_info, CRL_INFO)
{
    if (!blob_ok(c, s.Issuer)) return false;
    bytes v; bool ok;
    if (s.dwVersion) append(v, der_int(s.dwVersion));
    if (!e_algid(c, s.SignatureAlgorithm, v, false)) return false;
    e_blob_raw(s.Issuer, v);
    append(v, e_time(ft64(s.ThisUpdate), false, &ok));
    if (ft64(s.NextUpdate)) append(v, e_time(ft64(s.NextUpdate), false, &ok));
    if (s.cCRLEntry) {
        if (!arr_ok(c, s.cCRLEntry, s.rgCRLEntry)) return false;
        bytes es;
        for (DWORD i = 0; i < s.cCRLEntry; i++) {
            const CRL_ENTRY &e = s.rgCRLEntry[i]; bytes x;
            if (!blob_ok(c, e.SerialNumber)) return false;
            append(x, e_int_le(e.SerialNumber, false)); append(x, e_time(ft64(e.RevocationDate), false, &ok));
            if (e.cExtension && !e_exts(c, e.cExtension, e.rgExtension, x)) return false;
            der_put(es, T_SEQ, x);
        }
        der_put(v, T_SEQ, es);
    }
    if (s.cExtension) { bytes x; if (!e_exts(c, s.cExtension, s.rgExtension, x)) return false; der_put(v, 0xA0, x); }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_request, REQUEST_INFO)
ENC(enc_request, REQUEST_INFO)
{
    if (!blob_ok(c, s.Subject)) return false;
    bytes v; append(v, der_int(s.dwVersion));
    e_blob_raw(s.Subject, v);
    if (!e_spki(c, s.SubjectPublicKeyInfo, v)) return false;
    if (!e_attrs(c, s.cAttribute, s.rgAttribute, v, 0xA0)) return false;
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_exts, EXTS)
ENC(enc_exts, EXTS) { return e_exts(c, s.cExtension, s.rgExtension, o); }
ENCDECL(enc_name_value, NAME_VALUE)
ENC(enc_name_value, NAME_VALUE) { return e_name_value(c, s.dwValueType, s.Value, o); }
ENCDECL(enc_unicode_name_value, NAME_VALUE)
ENC(enc_unicode_name_value, NAME_VALUE) { return e_unicode_value(c, s.dwValueType, s.Value, o); }
ENCDECL(enc_name, NAME_INFO)
ENC(enc_name, NAME_INFO) { return e_name(c, s, o, false); }
ENCDECL(enc_unicode_name, NAME_INFO)
ENC(enc_unicode_name, NAME_INFO) { return e_name(c, s, o, true); }
ENCDECL(enc_spki, SPKI)
ENC(enc_spki, SPKI) { return e_spki(c, s, o); }
ENCDECL(enc_aki, AKI)
ENC(enc_aki, AKI)
{
    if (!blob_ok(c, s.KeyId) || !blob_ok(c, s.CertIssuer) || !blob_ok(c, s.CertSerialNumber)) return false;
    bytes v;
    if (s.KeyId.cbData) der_put(v, 0x80, s.KeyId.pbData, s.KeyId.cbData);
    if (s.CertIssuer.cbData) { bytes n; e_blob_raw(s.CertIssuer, n); der_put(v, 0xA1, n); }
    if (s.CertSerialNumber.cbData) append(v, tagged(0x82, e_int_le(s.CertSerialNumber, false)));
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_aki2, AKI2)
ENC(enc_aki2, AKI2)
{
    if (!blob_ok(c, s.KeyId) || !blob_ok(c, s.AuthorityCertSerialNumber)) return false;
    bytes v;
    if (s.KeyId.cbData) der_put(v, 0x80, s.KeyId.pbData, s.KeyId.cbData);
    if (s.AuthorityCertIssuer.cAltEntry && !e_alt_names(c, s.AuthorityCertIssuer, v, 0xA1)) return false;
    if (s.AuthorityCertSerialNumber.cbData) append(v, tagged(0x82, e_int_le(s.AuthorityCertSerialNumber, false)));
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_alt_name, ALT_INFO)
ENC(enc_alt_name, ALT_INFO) { return e_alt_names(c, s, o); }
ENCDECL(enc_basic1, BASIC1)
ENC(enc_basic1, BASIC1)
{
    if (!bitblob_ok(c, s.SubjectType)) return false;
    bytes v; append(v, e_bits(s.SubjectType));
    if (s.fPathLenConstraint) append(v, der_int((int32_t)s.dwPathLenConstraint));   /* Win11: a signed INTEGER (-1: 02 01 FF) */
    if (s.cSubtreesConstraint) { if (!arr_ok(c, s.cSubtreesConstraint, s.rgSubtreesConstraint)) return false; bytes n; for (DWORD i = 0; i < s.cSubtreesConstraint; i++) { if (!blob_ok(c, s.rgSubtreesConstraint[i])) return false; e_blob_raw(s.rgSubtreesConstraint[i], n); } der_put(v, T_SEQ, n); }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_basic2, BASIC2)
ENC(enc_basic2, BASIC2)
{
    bytes v;
    if (s.fCA) { v.push_back(T_BOOL); v.push_back(1); v.push_back(0xFF); }
    if (s.fPathLenConstraint) append(v, der_int((int32_t)s.dwPathLenConstraint));   /* Win11: a signed INTEGER (-1: 02 01 FF) */
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_bits, BITBLOB)
ENC(enc_bits, BITBLOB) { if (!bitblob_ok(c, s)) return false; append(o, e_bits(s)); return true; }
ENCDECL(enc_bits_trim, BITBLOB)
ENC(enc_bits_trim, BITBLOB) { if (!bitblob_ok(c, s)) return false; append(o, e_bits_trim(s)); return true; }
ENCDECL(enc_policies, POLICIES)
ENC(enc_policies, POLICIES)
{
    if (!arr_ok(c, s.cPolicyInfo, s.rgPolicyInfo)) return false;
    bytes v;
    for (DWORD i = 0; i < s.cPolicyInfo; i++) {
        const POLICY_INFO &p = s.rgPolicyInfo[i]; bytes x;
        if (!e_oid(c, p.pszPolicyIdentifier, x)) return false;
        if (p.cPolicyQualifier) {
            if (!arr_ok(c, p.cPolicyQualifier, p.rgPolicyQualifier)) return false;
            bytes qs;
            for (DWORD k = 0; k < p.cPolicyQualifier; k++) {
                bytes q; if (!e_oid(c, p.rgPolicyQualifier[k].pszPolicyQualifierId, q)) return false;
                if (!blob_ok(c, p.rgPolicyQualifier[k].Qualifier)) return false;
                e_blob_raw(p.rgPolicyQualifier[k].Qualifier, q); der_put(qs, T_SEQ, q);
            }
            der_put(x, T_SEQ, qs);
        }
        der_put(v, T_SEQ, x);
    }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_utc_time, FT)
ENC(enc_utc_time, FT) { bool ok; bytes t = e_time(ft64(s), true, &ok); if (!ok) return c.fail(E_BAD_ENCODE); append(o, t); return true; }
ENCDECL(enc_time, FT)
ENC(enc_time, FT) { bool ok; append(o, e_time(ft64(s), false, &ok)); return true; }
/* PUBLICKEYBLOB (RSA) -> RSAPublicKey */
ENCDECL(enc_rsa_pub, BYTE)
ENC(enc_rsa_pub, BYTE)
{
    const BYTE *b = &s;
    if (!tt_mem_readable(b, 20)) return c.fail(E_ACCESS_VIOLATION);
    DWORD magic, bits, exp; memcpy(&magic, b + 8, 4); memcpy(&bits, b + 12, 4); memcpy(&exp, b + 16, 4);
    if (b[0] != 6 /* PUBLICKEYBLOB */) return c.fail(E_INVALIDARG_);
    if (magic != 0x31415352) return c.fail(E_ASN1_BADARGS);
    size_t ml = bits / 8, total = 0;
    if (!tt::checked_add((size_t)20, ml, &total) || !tt_mem_readable(b, total)) return c.fail(E_ACCESS_VIOLATION);
    std::unique_ptr<BYTE, decltype(&free)> mbe(ml ? (BYTE *)malloc(ml) : nullptr, free);
    if (ml && !mbe) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
    for (size_t i = 0; i < ml; i++) mbe.get()[i] = b[20 + ml - 1 - i];
    BYTE ebe[4] = { (BYTE)(exp >> 24), (BYTE)(exp >> 16), (BYTE)(exp >> 8), (BYTE)exp };
    bytes v = der_uint_be(mbe.get(), ml);
    bytes ev = der_uint_be(ebe, 4);
    if (v.empty() || ev.empty() || !append(v, ev) || !der_put(o, T_SEQ, v))
        return c.fail(ERROR_NOT_ENOUGH_MEMORY);
    return true;
}
ENCDECL(enc_cng_rsa_pub, BYTE)
ENC(enc_cng_rsa_pub, BYTE)
{
    if (!tt_mem_readable(&s, 24)) return c.fail(E_ACCESS_VIOLATION);
    DWORD h[6]; memcpy(h, &s, 24);
    size_t total = 24;
    if (!tt::checked_add(total, (size_t)h[2], &total) || !tt::checked_add(total, (size_t)h[3], &total) || !tt_mem_readable(&s, total))
        return c.fail(E_ACCESS_VIOLATION);
    const BYTE *e = &s + 24, *m = e + h[2];
    bytes v = der_uint_be(m, h[3]);
    bytes ev = der_uint_be(e, h[2]);
    if (v.empty() || ev.empty() || !append(v, ev) || !der_put(o, T_SEQ, v))
        return c.fail(ERROR_NOT_ENOUGH_MEMORY);
    return true;
}
ENCDECL(enc_attr, ATTR)
ENC(enc_attr, ATTR) { return e_attr(c, s, o); }
ENCDECL(enc_attrs, ATTRS)
ENC(enc_attrs, ATTRS) { return e_attrs(c, s.cAttr, s.rgAttr, o, T_SET); }
ENCDECL(enc_octets, BLOB)
ENC(enc_octets, BLOB) { if (!blob_ok(c, s)) return false; if (!der_put(o, T_OCTETS, s.pbData, s.cbData)) return c.fail(ERROR_NOT_ENOUGH_MEMORY); return true; }
ENCDECL(enc_int, int)
ENC(enc_int, int) { append(o, der_int(s)); return true; }
ENCDECL(enc_enum, int)
ENC(enc_enum, int) { append(o, tagged(T_ENUM, der_int((uint32_t)s))); return true; }   /* unsigned, as Windows */
ENCDECL(enc_mb_int, BLOB)
ENC(enc_mb_int, BLOB) { if (!blob_ok(c, s)) return false; append(o, e_int_le(s, false)); return true; }
ENCDECL(enc_mb_uint, BLOB)
ENC(enc_mb_uint, BLOB) { if (!blob_ok(c, s)) return false; append(o, e_int_le(s, true)); return true; }
ENCDECL(enc_aia, AIA)
ENC(enc_aia, AIA)
{
    if (!arr_ok(c, s.cAccDescr, s.rgAccDescr)) return false;
    bytes v;
    for (DWORD i = 0; i < s.cAccDescr; i++) {
        bytes x; if (!e_oid(c, s.rgAccDescr[i].pszAccessMethod, x) || !e_alt_entry(c, s.rgAccDescr[i].AccessLocation, x, i)) return false;
        der_put(v, T_SEQ, x);
    }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_content_info, CONTENT_INFO)
ENC(enc_content_info, CONTENT_INFO)
{
    if (!blob_ok(c, s.Content)) return false;
    bytes v; if (!e_oid(c, s.pszObjId, v)) return false;
    if (s.Content.cbData) { bytes x; e_blob_raw(s.Content, x); der_put(v, 0xA0, x); }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_seq_of_any, SEQ_OF_ANY)
ENC(enc_seq_of_any, SEQ_OF_ANY) { if (!arr_ok(c, s.cValue, s.rgValue)) return false; bytes v; for (DWORD i = 0; i < s.cValue; i++) { if (!blob_ok(c, s.rgValue[i])) return false; e_blob_raw(s.rgValue[i], v); } der_put(o, T_SEQ, v); return true; }
ENCDECL(enc_dist_points, DIST_POINTS)
ENC(enc_dist_points, DIST_POINTS)
{
    if (!s.cDistPoint) return c.fail(E_INVALIDARG_);   /* no points at all; an empty point is fine (Windows) */
    if (!arr_ok(c, s.cDistPoint, s.rgDistPoint)) return false;
    bytes v;
    for (DWORD i = 0; i < s.cDistPoint; i++) {
        const CRL_DP &p = s.rgDistPoint[i]; bytes x;
        if (!e_dist_point_name(c, p.DistPointName, x)) return false;
        if (p.ReasonFlags.cbData) { if (!bitblob_ok(c, p.ReasonFlags)) return false; append(x, tagged(0x81, e_bits(p.ReasonFlags))); }
        if (p.CRLIssuer.cAltEntry && !e_alt_names(c, p.CRLIssuer, x, 0xA2)) return false;
        der_put(v, T_SEQ, x);
    }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_eku, USAGE)
ENC(enc_eku, USAGE) { if (!arr_ok(c, s.cUsageIdentifier, s.rgpszUsageIdentifier)) return false; bytes v; for (DWORD i = 0; i < s.cUsageIdentifier; i++) if (!e_oid(c, s.rgpszUsageIdentifier[i], v)) return false; der_put(o, T_SEQ, v); return true; }
ENCDECL(enc_ctl, CTL_INFO)
ENC(enc_ctl, CTL_INFO)
{
    if (!arr_ok(c, s.SubjectUsage.cUsageIdentifier, s.SubjectUsage.rgpszUsageIdentifier)) return false;
    if (!blob_ok(c, s.ListIdentifier) || !blob_ok(c, s.SequenceNumber)) return false;
    bytes v, u; bool ok;
    if (s.dwVersion) append(v, der_int(s.dwVersion));
    for (DWORD i = 0; i < s.SubjectUsage.cUsageIdentifier; i++) if (!e_oid(c, s.SubjectUsage.rgpszUsageIdentifier[i], u)) return false;
    der_put(v, T_SEQ, u);
    if (s.ListIdentifier.cbData) der_put(v, T_OCTETS, s.ListIdentifier.pbData, s.ListIdentifier.cbData);
    if (s.SequenceNumber.cbData) append(v, e_int_le(s.SequenceNumber, false));
    append(v, e_time(ft64(s.ThisUpdate), false, &ok));
    if (ft64(s.NextUpdate)) append(v, e_time(ft64(s.NextUpdate), false, &ok));
    if (!e_algid(c, s.SubjectAlgorithm, v, s.SubjectAlgorithm.pszObjId != nullptr) /* NULL params only after a real OID */) return false;
    if (s.cCTLEntry) {
        if (!arr_ok(c, s.cCTLEntry, s.rgCTLEntry)) return false;
        bytes es;
        for (DWORD i = 0; i < s.cCTLEntry; i++) {
            if (!blob_ok(c, s.rgCTLEntry[i].SubjectIdentifier)) return false;
            bytes x; der_put(x, T_OCTETS, s.rgCTLEntry[i].SubjectIdentifier.pbData, s.rgCTLEntry[i].SubjectIdentifier.cbData);
            if (s.rgCTLEntry[i].cAttribute && !e_attrs(c, s.rgCTLEntry[i].cAttribute, s.rgCTLEntry[i].rgAttribute, x, T_SET)) return false;
            der_put(es, T_SEQ, x);
        }
        der_put(v, T_SEQ, es);
    }
    if (s.cExtension) { bytes x; if (!e_exts(c, s.cExtension, s.rgExtension, x)) return false; der_put(v, 0xA0, x); }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_issuing_dp, ISSUING_DP)
ENC(enc_issuing_dp, ISSUING_DP)
{
    bytes v;
    if (!e_dist_point_name(c, s.DistPointName, v)) return false;
    if (s.fOnlyContainsUserCerts) { v.push_back(0x81); v.push_back(1); v.push_back(0xFF); }
    if (s.fOnlyContainsCACerts) { v.push_back(0x82); v.push_back(1); v.push_back(0xFF); }
    if (s.OnlySomeReasonFlags.cbData) { if (!bitblob_ok(c, s.OnlySomeReasonFlags)) return false; append(v, tagged(0x83, e_bits(s.OnlySomeReasonFlags))); }
    if (s.fIndirectCRL) { v.push_back(0x84); v.push_back(1); v.push_back(0xFF); }
    der_put(o, T_SEQ, v);
    return true;
}
bool e_subtrees(ectx &c, DWORD n, const GENERAL_SUBTREE *a, BYTE tag, bytes &o)
{
    if (!arr_ok(c, n, a)) return false;
    bytes v;
    for (DWORD i = 0; i < n; i++) {
        bytes x; if (!e_alt_entry(c, a[i].Base, x, i)) return false;
        if (a[i].dwMinimum) append(x, tagged(0x80, der_int(a[i].dwMinimum)));
        if (a[i].fMaximum) append(x, tagged(0x81, der_int(a[i].dwMaximum)));
        der_put(v, T_SEQ, x);
    }
    der_put(o, tag, v);
    return true;
}
ENCDECL(enc_name_constraints, NAME_CONSTR)
ENC(enc_name_constraints, NAME_CONSTR)
{
    bytes v;
    if (s.cPermittedSubtree && !e_subtrees(c, s.cPermittedSubtree, s.rgPermittedSubtree, 0xA0, v)) return false;
    if (s.cExcludedSubtree && !e_subtrees(c, s.cExcludedSubtree, s.rgExcludedSubtree, 0xA1, v)) return false;
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_policy_mappings, POLICY_MAPPINGS)
ENC(enc_policy_mappings, POLICY_MAPPINGS)
{
    if (!arr_ok(c, s.cPolicyMapping, s.rgPolicyMapping)) return false;
    bytes v;
    for (DWORD i = 0; i < s.cPolicyMapping; i++) {
        bytes x; if (!e_oid(c, s.rgPolicyMapping[i].pszIssuerDomainPolicy, x) || !e_oid(c, s.rgPolicyMapping[i].pszSubjectDomainPolicy, x)) return false;
        der_put(v, T_SEQ, x);
    }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_policy_constraints, POLICY_CONSTRAINTS)
ENC(enc_policy_constraints, POLICY_CONSTRAINTS)
{
    bytes v;
    if (s.fRequireExplicitPolicy) append(v, tagged(0x80, der_int(s.dwRequireExplicitPolicySkipCerts)));
    if (s.fInhibitPolicyMapping) append(v, tagged(0x81, der_int(s.dwInhibitPolicyMappingSkipCerts)));
    der_put(o, T_SEQ, v);
    return true;
}
bool e_signer_common(ectx &c, const ALGID &ha, const ATTRS &aa, const ALGID &ea, const BLOB &eh, const ATTRS &ua, bytes &v)
{
    if (!e_algid(c, ha, v, true)) return false;
    if (aa.cAttr && !e_attrs(c, aa.cAttr, aa.rgAttr, v, 0xA0)) return false;
    if (!e_algid(c, ea, v, true)) return false;
    if (!blob_ok(c, eh)) return false;
    der_put(v, T_OCTETS, eh.pbData, eh.cbData);   /* EncryptedHash is kept as in the DER (unlike certificate signatures) */
    if (ua.cAttr && !e_attrs(c, ua.cAttr, ua.rgAttr, v, 0xA1)) return false;
    return true;
}
ENCDECL(enc_signer_info, SIGNER_INFO)
ENC(enc_signer_info, SIGNER_INFO)
{
    if (!s.Issuer.cbData) return c.fail(E_INVALIDARG_);
    if (!blob_ok(c, s.Issuer) || !blob_ok(c, s.SerialNumber)) return false;
    bytes v; append(v, der_int(s.dwVersion));
    bytes is; e_blob_raw(s.Issuer, is); append(is, e_int_le(s.SerialNumber, false)); der_put(v, T_SEQ, is);
    if (!e_signer_common(c, s.HashAlgorithm, s.AuthAttrs, s.HashEncryptionAlgorithm, s.EncryptedHash, s.UnauthAttrs, v)) return false;
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_cms_signer_info, CMS_SIGNER_INFO)
ENC(enc_cms_signer_info, CMS_SIGNER_INFO)
{
    bytes v; append(v, der_int(s.dwVersion));
    if (s.SignerId.dwIdChoice == 1) {
        if (!s.SignerId.IssuerSerialNumber.Issuer.cbData) return c.fail(E_INVALIDARG_);
        if (!blob_ok(c, s.SignerId.IssuerSerialNumber.Issuer) || !blob_ok(c, s.SignerId.IssuerSerialNumber.SerialNumber)) return false;
        bytes is; e_blob_raw(s.SignerId.IssuerSerialNumber.Issuer, is); append(is, e_int_le(s.SignerId.IssuerSerialNumber.SerialNumber, false)); der_put(v, T_SEQ, is);
    } else if (s.SignerId.dwIdChoice == 2) {
        if (!blob_ok(c, s.SignerId.KeyId)) return false;
        der_put(v, 0x80, s.SignerId.KeyId.pbData, s.SignerId.KeyId.cbData);
    } else return c.fail(E_INVALIDARG_);
    if (!e_signer_common(c, s.HashAlgorithm, s.AuthAttrs, s.HashEncryptionAlgorithm, s.EncryptedHash, s.UnauthAttrs, v)) return false;
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_ecc_sig, ECC_SIG)
ENC(enc_ecc_sig, ECC_SIG) { if (!blob_ok(c, s.r) || !blob_ok(c, s.s)) return false; bytes v; append(v, e_int_le(s.r, true)); append(v, e_int_le(s.s, true)); der_put(o, T_SEQ, v); return true; }
ENCDECL(enc_oid, char *)
ENC(enc_oid, char *) { return e_oid(c, s, o); }
ENCDECL(enc_algid, ALGID)
ENC(enc_algid, ALGID) { return e_algid(c, s, o, false); }
ENCDECL(enc_user_notice, USER_NOTICE)
ENC(enc_user_notice, USER_NOTICE)
{
    bytes v;
    if (s.pNoticeReference) {
        if (!tt_mem_readable(s.pNoticeReference, sizeof(*s.pNoticeReference))) return c.fail(E_ACCESS_VIOLATION);
        if (!arr_ok(c, s.pNoticeReference->cNoticeNumbers, s.pNoticeReference->rgNoticeNumbers)) return false;
        bytes r, n;
        std::string org_s;
        bool oom = false;
        if (s.pNoticeReference->pszOrganization &&
            !tt_peek_guest_astr(s.pNoticeReference->pszOrganization, org_s, false, &oom))
            return c.fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
        der_put(r, T_IA5, reinterpret_cast<const BYTE *>(org_s.data()), org_s.size());
        for (DWORD i = 0; i < s.pNoticeReference->cNoticeNumbers; i++) append(n, der_int(s.pNoticeReference->rgNoticeNumbers[i]));
        der_put(r, T_SEQ, n); der_put(v, T_SEQ, r);
    }
    if (s.pszDisplayText) { BLOB b = { 0, (BYTE *)s.pszDisplayText }; if (!e_unicode_value(c, 12, b, v)) return false; }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_smime_caps, SMIME_CAPS)
ENC(enc_smime_caps, SMIME_CAPS)
{
    if (!arr_ok(c, s.cCapability, s.rgCapability)) return false;
    bytes v;
    for (DWORD i = 0; i < s.cCapability; i++) { if (!blob_ok(c, s.rgCapability[i].Parameters)) return false; bytes x; if (!e_oid(c, s.rgCapability[i].pszObjId, x)) return false; e_blob_raw(s.rgCapability[i].Parameters, x); der_put(v, T_SEQ, x); }
    der_put(o, T_SEQ, v);
    return true;
}
/* PRIVATEKEYBLOB (RSA) -> RSAPrivateKey */
ENCDECL(enc_rsa_priv, BYTE)
ENC(enc_rsa_priv, BYTE)
{
    const BYTE *b = &s;
    if (!tt_mem_readable(b, 20)) return c.fail(E_ACCESS_VIOLATION);
    DWORD magic, bits, exp; memcpy(&magic, b + 8, 4); memcpy(&bits, b + 12, 4); memcpy(&exp, b + 16, 4);
    if (b[0] != 7 || magic != 0x32415352) return c.fail(E_ASN1_BADARGS);
    size_t ml = bits / 8, hl = (ml + 1) / 2, total = 0, five_hl = 0, two_ml = 0;
    if (!tt::checked_mul(ml, (size_t)2, &two_ml) || !tt::checked_mul(hl, (size_t)5, &five_hl) ||
        !tt::checked_add((size_t)20, two_ml, &total) || !tt::checked_add(total, five_hl, &total) ||
        !tt_mem_readable(b, total))
        return c.fail(E_ACCESS_VIOLATION);
    auto be = [&](const BYTE *p, size_t n, bytes &out_b) -> bool {
        std::unique_ptr<BYTE, decltype(&free)> x(n ? (BYTE *)malloc(n) : nullptr, free);
        if (n && !x) return c.fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t i = 0; i < n; i++) x.get()[i] = p[n - 1 - i];
        bytes der = der_uint_be(x.get(), n);
        if (n) OPENSSL_cleanse(x.get(), n);
        bool ok_b = !der.empty() && append(out_b, der);
        if (!der.empty()) OPENSSL_cleanse(der.data(), der.size());
        return ok_b ? true : c.fail(ERROR_NOT_ENOUGH_MEMORY);
    };
    const BYTE *p = b + 20;
    BYTE ebe[4] = { (BYTE)(exp >> 24), (BYTE)(exp >> 16), (BYTE)(exp >> 8), (BYTE)exp };
    bytes v = der_int(0);
    bool ok = !v.empty() && be(p, ml, v);
    if (ok) {
        bytes ev = der_uint_be(ebe, 4);
        ok = !ev.empty() && append(v, ev) &&
             be(p + ml + 5 * hl, ml, v) &&
             be(p + ml, hl, v) && be(p + ml + hl, hl, v) && be(p + ml + 2 * hl, hl, v) &&
             be(p + ml + 3 * hl, hl, v) && be(p + ml + 4 * hl, hl, v);
    }
    if (!ok && !c.err) c.fail(ERROR_NOT_ENOUGH_MEMORY);
    if (ok && !der_put(o, T_SEQ, v)) ok = c.fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!v.empty()) OPENSSL_cleanse(v.data(), v.size());
    return ok;
}
ENCDECL(enc_privkey_info, PRIVKEY_INFO)
ENC(enc_privkey_info, PRIVKEY_INFO)
{
    if (!blob_ok(c, s.PrivateKey)) return false;
    bytes v = der_int(s.Version);
    auto wipe_v = [&]() { if (!v.empty()) OPENSSL_cleanse(v.data(), v.size()); };
    if (!e_algid(c, s.Algorithm, v, false)) { wipe_v(); return false; }
    der_put(v, T_OCTETS, s.PrivateKey.pbData, s.PrivateKey.cbData);
    if (s.pAttributes) {
        if (!tt_mem_readable(s.pAttributes, sizeof(*s.pAttributes))) { wipe_v(); return c.fail(E_ACCESS_VIOLATION); }
        if (!e_attrs(c, s.pAttributes->cAttr, s.pAttributes->rgAttr, v, 0xA0)) { wipe_v(); return false; }
    }
    der_put(o, T_SEQ, v);
    wipe_v();
    return true;
}
bytes e_gentime(uint64_t ft)
{
    int64_t secs = (int64_t)(ft / 10000000ull), days = secs / 86400, rem = secs % 86400;
    int64_t y64 = 0;
    int mo = 0, mday = 0;
    tt_civil_from_days(days - 134774, &y64, &mo, &mday);
    int y = (int)y64, mon = mo - 1;
    char b[32];
    snprintf(b, sizeof b, "%04d%02d%02d%02d%02d%02dZ", y, mon + 1, mday, (int)(rem / 3600), (int)(rem / 60 % 60), (int)(rem % 60));
    return der_wrap(T_GENTIME, bytes(b, b + strlen(b)));
}
bool e_ocsp_cert_id(ectx &c, const OCSP_CERT_ID &id, bytes &o)
{
    if (!blob_ok(c, id.IssuerNameHash) || !blob_ok(c, id.IssuerKeyHash) || !blob_ok(c, id.SerialNumber)) return false;
    bytes v;
    if (!e_algid(c, id.HashAlgorithm, v, true)) return false;
    der_put(v, T_OCTETS, id.IssuerNameHash.pbData, id.IssuerNameHash.cbData);
    der_put(v, T_OCTETS, id.IssuerKeyHash.pbData, id.IssuerKeyHash.cbData);
    append(v, e_int_le(id.SerialNumber, false));
    der_put(o, T_SEQ, v);
    return true;
}
bool e_ocsp_sig_fields(ectx &c, const OCSP_SIG_INFO &si, bytes &v)
{
    if (!bitblob_ok(c, si.Signature) || !arr_ok(c, si.cCertEncoded, si.rgCertEncoded)) return false;
    if (!e_algid(c, si.SignatureAlgorithm, v, true)) return false;
    append(v, e_bits(si.Signature));
    if (si.cCertEncoded) {
        bytes cs, seq;
        for (DWORD i = 0; i < si.cCertEncoded; i++) {
            if (!blob_ok(c, si.rgCertEncoded[i])) return false;
            e_blob_raw(si.rgCertEncoded[i], cs);
        }
        der_put(seq, T_SEQ, cs);
        der_put(v, 0xA0, seq);
    }
    return true;
}
ENCDECL(enc_ocsp_signed_req, OCSP_SIGNED_REQ)
ENC(enc_ocsp_signed_req, OCSP_SIGNED_REQ)
{
    if (!blob_ok(c, s.ToBeSigned)) return false;
    bytes v;
    e_blob_raw(s.ToBeSigned, v);
    if (s.pOptionalSignatureInfo) {
        if (!tt_mem_readable(s.pOptionalSignatureInfo, sizeof(*s.pOptionalSignatureInfo))) return c.fail(E_ACCESS_VIOLATION);
        bytes sv, seq;
        if (!e_ocsp_sig_fields(c, *s.pOptionalSignatureInfo, sv)) return false;
        der_put(seq, T_SEQ, sv);
        der_put(v, 0xA0, seq);
    }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_ocsp_req, OCSP_REQ_INFO)
ENC(enc_ocsp_req, OCSP_REQ_INFO)
{
    if (!arr_ok(c, s.cRequestEntry, s.rgRequestEntry)) return false;
    bytes v;
    if (s.dwVersion) der_put(v, 0xA0, der_int(s.dwVersion));
    if (s.pRequestorName) {
        if (!tt_mem_readable(s.pRequestorName, sizeof(*s.pRequestorName))) return c.fail(E_ACCESS_VIOLATION);
        bytes rn;
        if (!e_alt_entry(c, *s.pRequestorName, rn, 0)) return false;
        der_put(v, 0xA1, rn);
    }
    bytes reqs;
    for (DWORD i = 0; i < s.cRequestEntry; i++) {
        const OCSP_REQ_ENTRY &re = s.rgRequestEntry[i];
        bytes r;
        if (!e_ocsp_cert_id(c, re.CertId, r)) return false;
        if (re.cExtension) { bytes ex; if (!e_exts(c, re.cExtension, re.rgExtension, ex)) return false; der_put(r, 0xA0, ex); }
        der_put(reqs, T_SEQ, r);
    }
    der_put(v, T_SEQ, reqs);
    if (s.cExtension) { bytes ex; if (!e_exts(c, s.cExtension, s.rgExtension, ex)) return false; der_put(v, 0xA2, ex); }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_ocsp_resp, OCSP_RESP_INFO)
ENC(enc_ocsp_resp, OCSP_RESP_INFO)
{
    bytes v = tagged(T_ENUM, der_int((int64_t)s.dwStatus));
    if (s.pszObjId) {
        if (!blob_ok(c, s.Value)) return false; /* Value only meaningful with responseBytes */
        bytes rb, seq;
        if (!e_oid(c, s.pszObjId, rb)) return false;
        der_put(rb, T_OCTETS, s.Value.pbData, s.Value.cbData);
        der_put(seq, T_SEQ, rb);
        der_put(v, 0xA0, seq);
    }
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_ocsp_basic_signed_resp, OCSP_BASIC_SIGNED_RESP)
ENC(enc_ocsp_basic_signed_resp, OCSP_BASIC_SIGNED_RESP)
{
    if (!blob_ok(c, s.ToBeSigned)) return false;
    bytes v;
    e_blob_raw(s.ToBeSigned, v);
    if (!e_ocsp_sig_fields(c, s.SignatureInfo, v)) return false;
    der_put(o, T_SEQ, v);
    return true;
}
ENCDECL(enc_ocsp_basic_resp, OCSP_BASIC_RESP)
ENC(enc_ocsp_basic_resp, OCSP_BASIC_RESP)
{
    if (!blob_ok(c, s.ResponderId) || !arr_ok(c, s.cResponseEntry, s.rgResponseEntry)) return false;
    bytes v;
    if (s.dwVersion) der_put(v, 0xA0, der_int(s.dwVersion));
    if (s.dwResponderIdChoice == 1) { bytes nm; e_blob_raw(s.ResponderId, nm); der_put(v, 0xA1, nm); }
    else if (s.dwResponderIdChoice == 2) { bytes kh; der_put(kh, T_OCTETS, s.ResponderId.pbData, s.ResponderId.cbData); der_put(v, 0xA2, kh); }
    else return c.fail(E_INVALIDARG_);
    append(v, e_gentime(ft64(s.ProducedAt)));
    bytes resps;
    for (DWORD i = 0; i < s.cResponseEntry; i++) {
        const OCSP_BASIC_RESP_ENTRY &re = s.rgResponseEntry[i];
        bytes r;
        if (!e_ocsp_cert_id(c, re.CertId, r)) return false;
        if (re.dwCertStatus == 0) { r.push_back(0x80); r.push_back(0); }
        else if (re.dwCertStatus == 1) {
            if (!re.pRevokedInfo || !tt_mem_readable(re.pRevokedInfo, sizeof(*re.pRevokedInfo))) return c.fail(E_ACCESS_VIOLATION);
            bytes rv = e_gentime(ft64(re.pRevokedInfo->RevocationDate));
            if (re.pRevokedInfo->dwCrlReasonCode) der_put(rv, 0xA0, tagged(T_ENUM, der_int((int64_t)re.pRevokedInfo->dwCrlReasonCode)));
            der_put(r, 0xA1, rv);
        } else if (re.dwCertStatus == 2) { r.push_back(0x82); r.push_back(0); }
        else return c.fail(E_INVALIDARG_);
        append(r, e_gentime(ft64(re.ThisUpdate)));
        if (ft64(re.NextUpdate)) der_put(r, 0xA0, e_gentime(ft64(re.NextUpdate)));
        if (re.cExtension) { bytes ex; if (!e_exts(c, re.cExtension, re.rgExtension, ex)) return false; der_put(r, 0xA1, ex); }
        der_put(resps, T_SEQ, r);
    }
    der_put(v, T_SEQ, resps);
    if (s.cExtension) { bytes ex; if (!e_exts(c, s.cExtension, s.rgExtension, ex)) return false; der_put(v, 0xA1, ex); }
    der_put(o, T_SEQ, v);
    return true;
}

} // namespace

/* ================================================================== the coder table */
namespace {
const coder coders[] = {
    { 1, nullptr, dec_cert, enc_cert }, { 2, nullptr, dec_cert_info, enc_cert_info }, { 3, nullptr, dec_crl_info, enc_crl_info },
    { 4, nullptr, dec_request, enc_request }, { 5, "2.5.29.1.1" /* unused */, dec_exts, enc_exts }, { 6, nullptr, dec_name_value, enc_name_value },
    { 7, nullptr, dec_name, enc_name }, { 8, nullptr, dec_spki, enc_spki }, { 9, "2.5.29.1", dec_aki, enc_aki },
    { 12, nullptr, dec_alt_name, enc_alt_name }, { 13, "2.5.29.10", dec_basic1, enc_basic1 }, { 14, "2.5.29.15", dec_bits, enc_bits_trim },
    { 15, "2.5.29.19", dec_basic2, enc_basic2 }, { 16, "2.5.29.32", dec_policies, enc_policies }, { 17, "1.2.840.113549.1.9.5", dec_utc_time, enc_utc_time },
    { 19, nullptr, dec_rsa_pub, enc_rsa_pub }, { 20, nullptr, dec_unicode_name, enc_unicode_name }, { 22, nullptr, dec_attr, enc_attr },
    { 24, nullptr, dec_unicode_name_value, enc_unicode_name_value }, { 25, "2.5.29.14", dec_octets, enc_octets }, { 26, nullptr, dec_bits, enc_bits },
    { 27, "2.5.29.20", dec_int, enc_int }, { 28, nullptr, dec_mb_int, enc_mb_int }, { 29, "2.5.29.21", dec_enum, enc_enum }, { 30, nullptr, dec_time, enc_time },
    { 31, "2.5.29.35", dec_aki2, enc_aki2 }, { 32, "1.3.6.1.5.5.7.1.1", dec_aia, enc_aia }, { 33, nullptr, dec_content_info, enc_content_info },
    { 34, nullptr, dec_seq_of_any, enc_seq_of_any }, { 35, "2.5.29.31", dec_dist_points, enc_dist_points }, { 36, "2.5.29.37", dec_eku, enc_eku },
    { 37, "1.3.6.1.4.1.311.10.1", dec_ctl, enc_ctl }, { 38, nullptr, dec_mb_uint, enc_mb_uint }, { 42, "1.2.840.113549.1.9.15", dec_smime_caps, enc_smime_caps },
    { 43, nullptr, dec_rsa_priv, enc_rsa_priv }, { 44, nullptr, dec_privkey_info, enc_privkey_info },
    { 46, "1.3.6.1.5.5.7.2.2", dec_user_notice, enc_user_notice }, { 47, nullptr, dec_ecc_sig, enc_ecc_sig }, { 48, nullptr, dec_attrs, enc_attrs },
    { 51, nullptr, dec_bits, enc_bits_trim }, { 54, "2.5.29.28", dec_issuing_dp, enc_issuing_dp }, { 55, "2.5.29.30", dec_name_constraints, enc_name_constraints },
    { 56, "2.5.29.33", dec_policy_mappings, enc_policy_mappings }, { 57, "2.5.29.36", dec_policy_constraints, enc_policy_constraints },
    { 65, nullptr, dec_ocsp_signed_req, enc_ocsp_signed_req }, { 66, nullptr, dec_ocsp_req, enc_ocsp_req },
    { 67, nullptr, dec_ocsp_resp, enc_ocsp_resp }, { 68, "1.3.6.1.5.5.7.48.1.1", dec_ocsp_basic_signed_resp, enc_ocsp_basic_signed_resp },
    { 69, nullptr, dec_ocsp_basic_resp, enc_ocsp_basic_resp },
    { 72, nullptr, dec_cng_rsa_pub, enc_cng_rsa_pub }, { 73, nullptr, dec_oid, enc_oid }, { 74, nullptr, dec_algid, enc_algid },
    { 82, nullptr, dec_ecc_priv, nullptr }, { 500, nullptr, dec_signer_info, enc_signer_info }, { 501, nullptr, dec_cms_signer_info, enc_cms_signer_info },
};
/* OIDs that select one of the coders above */
const struct { const char *oid; int id; } oid_coders[] = {
    { "2.5.29.17", 12 }, { "2.5.29.18", 12 }, { "2.5.29.7", 12 }, { "2.5.29.8", 12 }, { "1.3.6.1.4.1.311.10.2", 12 },   /* alt names, next update location */
    { "1.3.6.1.5.5.7.1.11", 32 }, { "2.5.29.54", 27 }, { "2.5.29.27", 27 }, { "2.5.29.46", 35 }, { "1.3.6.1.4.1.311.21.10", 16 },
    { "2.5.29.5", 56 }, { "2.5.29.3", 16 }, { "1.2.840.113549.1.9.3", 73 }, { "1.2.840.113549.1.9.4", 25 }, { "2.5.29.9", 34 },
    { "1.3.6.1.4.1.311.21.7", 34 },
};
const coder *find_coder(const char *type)
{
    uintptr_t id = (uintptr_t)type;
    if (id >> 16 == 0) { for (auto &c : coders) if (c.id == (int)id) return &c; return nullptr; }
    if (!strcmp(type, "2.5.29.1.1") || !strcmp(type, "1.3.6.1.4.1.311.2.1.14")) return find_coder((const char *)5);   /* szOID_CERT_EXTENSIONS */
    for (auto &c : coders) if (c.oid && !strcmp(c.oid, type)) return &c;
    for (auto &o : oid_coders) if (!strcmp(o.oid, type)) return find_coder((const char *)(uintptr_t)o.id);
    return nullptr;
}
bool valid_encoding(DWORD enc) { return (enc & 0xFFFF) == 1 /* X509_ASN_ENCODING */ || (enc & 0xFFFF0000) == 0x10000; }

/* run a decoder: both passes, the result at buf */
bool run_decoder(const coder *cd, const BYTE *d, size_t n, DWORD flags, BYTE *buf, size_t cap, size_t *need, DWORD *err)
{
    tlv t;
    if (!der_read(d, n, t, err)) {
        /* Windows checks the outer tag before the length: a wrong tag is CRYPT_E_ASN1_BADTAG even when the length
         * is malformed or runs past the data, unless the high-tag itself hit EOD before terminating. */
        if (n && !der_tag_truncated(d, n)) {
            tlv h; h.tag = d[0]; h.start = h.v = d;
            packer hp{ nullptr, 0 };
            dctx hc{ hp, flags };
            if (!cd->dec(hc, h) && hc.err == E_ASN1_BADTAG) *err = E_ASN1_BADTAG;
        }
        return false;
    }
    packer sz{ nullptr, 0 };
    dctx c1{ sz, flags };
    c1.size_only = !buf;
    if (!cd->dec(c1, t) || c1.err) { *err = c1.err ? c1.err : E_ASN1_CORRUPT; return false; }
    if (sz.overflow || sz.pos > UINT32_MAX) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    *need = sz.pos;
    if (!buf) return true;
    if (cap < sz.pos) { *err = ERROR_MORE_DATA; return false; }
    memset(buf, 0, sz.pos);
    packer pk{ buf, cap };
    dctx c2{ pk, flags };
    if (!cd->dec(c2, t) || c2.err) { *err = c2.err ? c2.err : E_ASN1_CORRUPT; return false; }
    if (pk.overflow) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    return true;
}
} // namespace

namespace cr {
const char *x509_type(int id) { return (const char *)(uintptr_t)id; }
bool encode(const char *type, const void *info, std::vector<BYTE> &out, DWORD *err)
{
    const coder *cd = find_coder(type);
    out.clear();
    if (!cd || !cd->enc) { *err = ERROR_FILE_NOT_FOUND; return false; }
    if (!info) { *err = E_ACCESS_VIOLATION; return false; }
    return cd->enc(info, out, err);
}
bool encode_spki_no_null(const SPKI &k, std::vector<BYTE> &out, DWORD *err)
{
    ectx c; out.clear();
    if (e_spki(c, k, out, false)) return true;
    *err = c.err;
    return false;
}
void *decode_alloc(const char *type, const BYTE *d, size_t n, DWORD *err, DWORD *size)
{
    const coder *cd = find_coder(type);
    if (!cd || !cd->dec) { *err = ERROR_FILE_NOT_FOUND; return nullptr; }
    if (!d) { *err = E_ACCESS_VIOLATION; return nullptr; }
    size_t need = 0;
    if (!run_decoder(cd, d, n, 0, nullptr, 0, &need, err)) return nullptr;
    BYTE *b = (BYTE *)tt_local_alloc(need ? need : 1, true);
    if (!b) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    if (!run_decoder(cd, d, n, 0, b, need, &need, err)) { tt_global_free(b); return nullptr; }
    if (size) *size = (DWORD)need;
    return b;
}
} // namespace cr

struct WvtCoderPair {
    const char *enc_name, *dec_name;
    void *(*enc_fn)(void);
    void *(*dec_fn)(void);
};
#define WVT_PAIR(base) { base "Encode", base "Decode", \
    []() -> void * { return TT_CACHED_BUILTIN("wintrust", base "Encode"); }, \
    []() -> void * { return TT_CACHED_BUILTIN("wintrust", base "Decode"); } }

static const WvtCoderPair *find_wvt_coder_pair(const char *type)
{
    if (!type) return nullptr;
    static constexpr WvtCoderPair p_agency   = WVT_PAIR("WVTAsn1SpcSpAgencyInfo");
    static constexpr WvtCoderPair p_mincrit  = WVT_PAIR("WVTAsn1SpcMinimalCriteriaInfo");
    static constexpr WvtCoderPair p_fincrit  = WVT_PAIR("WVTAsn1SpcFinancialCriteriaInfo");
    static constexpr WvtCoderPair p_indirect = WVT_PAIR("WVTAsn1SpcIndirectDataContent");
    static constexpr WvtCoderPair p_peimage  = WVT_PAIR("WVTAsn1SpcPeImageData");
    static constexpr WvtCoderPair p_link     = WVT_PAIR("WVTAsn1SpcLink");
    static constexpr WvtCoderPair p_stmt     = WVT_PAIR("WVTAsn1SpcStatementType");
    static constexpr WvtCoderPair p_opus     = WVT_PAIR("WVTAsn1SpcSpOpusInfo");
    static constexpr WvtCoderPair p_sig      = WVT_PAIR("WVTAsn1SpcSigInfo");
    static constexpr WvtCoderPair p_seal_i   = WVT_PAIR("WVTAsn1IntentToSealAttribute");
    static constexpr WvtCoderPair p_seal_s   = WVT_PAIR("WVTAsn1SealingSignatureAttribute");
    static constexpr WvtCoderPair p_seal_t   = WVT_PAIR("WVTAsn1SealingTimestampAttribute");
    static constexpr WvtCoderPair p_cat_nv   = WVT_PAIR("WVTAsn1CatNameValue");
    static constexpr WvtCoderPair p_cat_m    = WVT_PAIR("WVTAsn1CatMemberInfo");
    static constexpr WvtCoderPair p_cat_m2   = WVT_PAIR("WVTAsn1CatMemberInfo2");
    uintptr_t id = (uintptr_t)type;
    if ((id >> 16) == 0) {
        switch (id) {
        case 2000: return &p_agency;
        case 2001: return &p_mincrit;
        case 2002: return &p_fincrit;
        case 2003: return &p_indirect;
        case 2004: return &p_peimage;
        case 2005:
        case 2008:
        case 2009: return &p_link;
        case 2006: return &p_stmt;
        case 2007: return &p_opus;
        case 2130: return &p_sig;
        case 2221: return &p_cat_nv;
        case 2222: return &p_cat_m;
        case 2223: return &p_cat_m2;
        default: return nullptr;
        }
    }
    struct WvtOid { const char *oid; const WvtCoderPair *pair; };
    static constexpr WvtOid tbl[] = {
        { "1.3.6.1.4.1.311.2.1.4",  &p_indirect },
        { "1.3.6.1.4.1.311.2.1.10", &p_agency },
        { "1.3.6.1.4.1.311.2.1.11", &p_stmt },
        { "1.3.6.1.4.1.311.2.1.12", &p_opus },
        { "1.3.6.1.4.1.311.2.1.15", &p_peimage },
        { "1.3.6.1.4.1.311.2.1.18", &p_link },
        { "1.3.6.1.4.1.311.2.1.19", &p_link },
        { "1.3.6.1.4.1.311.2.1.20", &p_link },
        { "1.3.6.1.4.1.311.2.1.25", &p_link },
        { "1.3.6.1.4.1.311.2.1.26", &p_mincrit },
        { "1.3.6.1.4.1.311.2.1.27", &p_fincrit },
        { "1.3.6.1.4.1.311.2.1.28", &p_link },
        { "1.3.6.1.4.1.311.2.1.30", &p_sig },
        { "1.3.6.1.4.1.311.2.4.2",  &p_seal_i },
        { "1.3.6.1.4.1.311.2.4.3",  &p_seal_s },
        { "1.3.6.1.4.1.311.2.4.4",  &p_seal_t },
        { "1.3.6.1.4.1.311.12.2.1", &p_cat_nv },
        { "1.3.6.1.4.1.311.12.2.2", &p_cat_m },
        { "1.3.6.1.4.1.311.12.2.3", &p_cat_m2 },
    };
    for (const auto &e : tbl) {
        if (!strcmp(type, e.oid)) return e.pair;
    }
    return nullptr;
}
#undef WVT_PAIR

static void *lookup_nonex_coder(const char *set_name, DWORD enc, const char *type, bool is_encode)
{
    if (void *f = installed_coder(set_name, enc, type)) return f;
    if (valid_encoding(enc)) {
        if (const WvtCoderPair *p = find_wvt_coder_pair(type))
            return is_encode ? p->enc_fn() : p->dec_fn();
    }
    return nullptr;
}

static bool read_encode_para(ENCODE_PARA *para, void *(WINAPI **alloc_fn)(size_t), void (WINAPI **free_fn)(void *))
{
    *alloc_fn = nullptr;
    *free_fn = nullptr;
    if (!para) return true;
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, &para->cbSize, sizeof cb)) return false;
    if (cb >= offsetof(ENCODE_PARA, pfnAlloc) + sizeof(para->pfnAlloc)) {
        if (!tt_peek_copy(alloc_fn, &para->pfnAlloc, sizeof(*alloc_fn))) return false;
    }
    if (cb >= offsetof(ENCODE_PARA, pfnFree) + sizeof(para->pfnFree)) {
        if (!tt_peek_copy(free_fn, &para->pfnFree, sizeof(*free_fn))) return false;
    }
    if (*alloc_fn && !tt_code_callable((const void *)*alloc_fn)) return false;
    if (*free_fn && !tt_code_callable((const void *)*free_fn)) return false;
    return true;
}

struct crypt_alloc_undo {
    BYTE *b;
    void (WINAPI *free_fn)(void *);
};
static void crypt_free_undo(void *p)
{
    if (!p) return;
    auto *u = (crypt_alloc_undo *)p;
    BYTE *b = u->b;
    auto fn = u->free_fn;
    free(u);
    if (!b) return;
    if (!fn) tt_heap_free(b);
    else { tt::AppCall app; fn(b); }
}

static WINAPI BOOL tt_CryptEncodeObjectEx(DWORD enc, const char *type, const void *info, DWORD flags, ENCODE_PARA *para, void *out, DWORD *len)
{
    if (!out && !len) return fail(ERROR_INVALID_PARAMETER);
    if (len && !tt_mem_writable(len, sizeof *len)) return fail(ERROR_INVALID_PARAMETER);
    if (flags & 0x8000 /* CRYPT_ENCODE_ALLOC_FLAG */) {
        if (!out || !tt_mem_writable(out, sizeof(BYTE *))) return fail(ERROR_INVALID_PARAMETER);
        BYTE *z = nullptr;
        if (!tt_poke((BYTE **)out, z)) return fail(E_ACCESS_VIOLATION);
    }
    const coder *cd = nullptr;
    void *inst_ex = nullptr;
    void *inst_nonex = nullptr;
    {
        std::string type_s;
        const char *type_key = type;
        if (((uintptr_t)type >> 16)) {
            bool oom = false;
            if (!tt_peek_guest_astr(type, type_s, false, &oom))
                return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            type_key = type_s.c_str();
        }
        tt_set_last_error(0);
        cd = valid_encoding(enc) ? find_coder(type_key) : nullptr;
        if (!cd || !cd->enc) {
            inst_ex = installed_coder("CryptDllEncodeObjectEx", enc, type_key);
            if (!inst_ex) inst_nonex = lookup_nonex_coder("CryptDllEncodeObject", enc, type_key, true);
        }
    }
    if (!cd || !cd->enc) {
        typedef BOOL (WINAPI *encex_t)(DWORD, const char *, const void *, DWORD, ENCODE_PARA *, void *, DWORD *);
        typedef BOOL (WINAPI *enc_t)(DWORD, const char *, const void *, BYTE *, DWORD *);
        if (void *f = inst_ex) {
            if (!tt_code_callable(f)) return fail(E_ACCESS_VIOLATION);
            tt::AppCall app;
            return ((encex_t)f)(enc, type, info, flags, para, out, len);
        }
        if (void *f = inst_nonex) {
            if (!tt_code_callable(f)) return fail(E_ACCESS_VIOLATION);
            auto fn = (enc_t)f;
            if (!(flags & 0x8000)) {
                if (!len) return fail(ERROR_INVALID_PARAMETER);
                tt::AppCall app;
                return fn(enc, type, info, (BYTE *)out, len);
            }
            DWORD need = 0;
            BOOL ok = FALSE;
            { tt::AppCall app; ok = fn(enc, type, info, nullptr, &need); }
            if (!ok) {
                if (len) tt_poke(len, need);
                return FALSE;
            }
            void *(WINAPI *alloc_fn)(size_t) = nullptr;
            void (WINAPI *free_fn)(void *) = nullptr;
            if (!read_encode_para(para, &alloc_fn, &free_fn)) return fail(E_ACCESS_VIOLATION);
            size_t alloc_sz = need ? need : 1;
            BYTE *b = nullptr;
            if (alloc_fn) { tt::AppCall app; b = (BYTE *)alloc_fn(alloc_sz); }
            else b = (BYTE *)tt_local_alloc(alloc_sz, false);
            if (!b) return fail(14 /* ERROR_OUTOFMEMORY */);
            if (alloc_fn && !tt_mem_writable(b, alloc_sz)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
            DWORD got = need;
            {
                crypt_alloc_undo *u = (!alloc_fn || free_fn) ? (crypt_alloc_undo *)malloc(sizeof *u) : nullptr;
                if ((!alloc_fn || free_fn) && !u) {
                    if (!alloc_fn) tt_heap_free(b);
                    else { tt::AppCall app; free_fn(b); }
                    return fail(14 /* ERROR_OUTOFMEMORY */);
                }
                if (u) { u->b = b; u->free_fn = alloc_fn ? free_fn : nullptr; }
                {
                    tt::UnwindUndo b_undo(u, crypt_free_undo);
                    tt::AppCall app;
                    ok = fn(enc, type, info, b, &got);
                }
                free(u);
            }
            if (!ok) {
                DWORD err = tt_get_last_error();
                if (!alloc_fn) tt_heap_free(b);
                else if (free_fn) { tt::AppCall app; free_fn(b); }
                if (len) tt_poke(len, got);
                return fail(err);
            }
            if ((len && !tt_poke(len, got)) || !tt_poke_copy(out, &b, sizeof b)) {
                if (!alloc_fn) tt_heap_free(b);
                else if (free_fn) { tt::AppCall app; free_fn(b); }
                return fail(E_ACCESS_VIOLATION);
            }
            return TRUE;
        }
        if (tt_debug) TT_TRACE("CryptEncodeObjectEx: no encoder for %s\n", (uintptr_t)type >> 16 ? type : "(id)");
        if (len) tt_poke(len, (DWORD)0);
        return fail(ERROR_FILE_NOT_FOUND);
    }
    if (!info) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
    /* signer infos are PKCS #7 structures: the encoding type must say so */
    if (((uintptr_t)type == 500 || (uintptr_t)type == 501) && !(enc & 0x10000 /* PKCS_7_ASN_ENCODING */)) { if (len) tt_poke(len, (DWORD)0); return fail(E_INVALIDARG_); }
    std::vector<BYTE> o; DWORD err = 0;
    enc_errsize = 0;
    if (!cd->enc(info, o, &err)) { if (len) tt_poke(len, enc_errsize); return fail(err); }
    if (flags & 0x8000) {
        size_t alloc_sz = o.size() ? o.size() : 1;
        void *(WINAPI *alloc_fn)(size_t) = nullptr;
        void (WINAPI *free_fn)(void *) = nullptr;
        if (!read_encode_para(para, &alloc_fn, &free_fn)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
        BYTE *b = nullptr;
        if (alloc_fn) {
            auto *op = new (std::nothrow) std::vector<BYTE>(std::move(o));
            if (!op) { if (len) tt_poke(len, (DWORD)0); return fail(14 /* ERROR_OUTOFMEMORY */); }
            {
                tt::UnwindUndo o_undo(op, [](void *p) { delete (std::vector<BYTE> *)p; });
                tt::AppCall app;
                b = (BYTE *)alloc_fn(alloc_sz);
            }
            o = std::move(*op);
            delete op;
        }
        else b = (BYTE *)tt_local_alloc(alloc_sz, false);
        if (!b) { if (len) tt_poke(len, (DWORD)0); return fail(14 /* ERROR_OUTOFMEMORY */); }
        if (alloc_fn && !tt_mem_writable(b, alloc_sz)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }   /* the program's allocator */
        if (!o.empty() && !tt_probe_poke_copy(b, o.data(), o.size())) {
            std::vector<BYTE>().swap(o);
            if (len) tt_poke(len, (DWORD)0);
            if (!alloc_fn) tt_heap_free(b);
            else if (free_fn) { tt::AppCall app; free_fn(b); }
            return fail(E_ACCESS_VIOLATION);
        }
        size_t osz = o.size();
        std::vector<BYTE>().swap(o);
        if ((len && !tt_poke(len, (DWORD)osz)) || !tt_poke_copy(out, &b, sizeof b)) {
            if (!alloc_fn) tt_heap_free(b);
            else if (free_fn) { tt::AppCall app; free_fn(b); }
            return fail(E_ACCESS_VIOLATION);
        }
        return TRUE;
    }
    DWORD cap = 0;
    if (out && len && !tt_peek_copy(&cap, len, sizeof cap)) return fail(E_ACCESS_VIOLATION);
    if (out && len && cap < o.size()) {
        if (cap && tt_mem_writable(out, cap)) tt_poke_copy(out, o.data(), cap);
        if (!tt_poke(len, (DWORD)o.size())) return fail(E_ACCESS_VIOLATION);
        return fail(ERROR_MORE_DATA);
    }
    return put_bytes(o.data(), o.size(), out, len);
}
static WINAPI BOOL tt_CryptEncodeObject(DWORD enc, const char *type, const void *info, BYTE *out, DWORD *len)
{
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptEncodeObjectEx(enc, type, info, 0, nullptr, out, len);
}
static WINAPI BOOL tt_CryptDecodeObjectEx(DWORD enc, const char *type, const BYTE *d, DWORD n, DWORD flags, ENCODE_PARA *para, void *out, DWORD *len)
{
    if (!out && !len) return fail(ERROR_INVALID_PARAMETER);
    if (len && !tt_mem_writable(len, sizeof *len)) return fail(ERROR_INVALID_PARAMETER);
    if ((flags & 0x8000 /* CRYPT_DECODE_ALLOC_FLAG */) && (!out || !tt_mem_writable(out, sizeof(BYTE *)))) return fail(ERROR_INVALID_PARAMETER);
    if (flags & 0x8000) {
        BYTE *z = nullptr;
        if (!tt_poke((BYTE **)out, z)) return fail(E_ACCESS_VIOLATION);   /* no stale pointer when the decode fails */
    }
    const coder *cd = nullptr;
    void *inst_ex = nullptr;
    void *inst_nonex = nullptr;
    {
        std::string type_s;
        const char *type_key = type;
        if (((uintptr_t)type >> 16)) {
            bool oom = false;
            if (!tt_peek_guest_astr(type, type_s, false, &oom))
                return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            type_key = type_s.c_str();
        }
        cd = valid_encoding(enc) ? find_coder(type_key) : nullptr;
        if (!cd || !cd->dec) {
            inst_ex = installed_coder("CryptDllDecodeObjectEx", enc, type_key);
            if (!inst_ex) inst_nonex = lookup_nonex_coder("CryptDllDecodeObject", enc, type_key, false);
        }
    }
    if (!cd || !cd->dec) {
        typedef BOOL (WINAPI *decex_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, ENCODE_PARA *, void *, DWORD *);
        typedef BOOL (WINAPI *dec_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, DWORD *);
        if (void *f = inst_ex) {
            if (!tt_code_callable(f)) return fail(E_ACCESS_VIOLATION);
            tt::AppCall app;
            return ((decex_t)f)(enc, type, d, n, flags, para, out, len);
        }
        if (void *f = inst_nonex) {
            if (!tt_code_callable(f)) return fail(E_ACCESS_VIOLATION);
            auto fn = (dec_t)f;
            DWORD sub_flags = flags & ~0x8000u;
            if (!(flags & 0x8000)) {
                if (!len) return fail(ERROR_INVALID_PARAMETER);
                tt::AppCall app;
                return fn(enc, type, d, n, sub_flags, out, len);
            }
            DWORD need = 0;
            BOOL ok = FALSE;
            { tt::AppCall app; ok = fn(enc, type, d, n, sub_flags, nullptr, &need); }
            if (!ok) return FALSE;
            void *(WINAPI *alloc_fn)(size_t) = nullptr;
            void (WINAPI *free_fn)(void *) = nullptr;
            if (!read_encode_para(para, &alloc_fn, &free_fn)) return fail(E_ACCESS_VIOLATION);
            size_t alloc_sz = need ? need : 1;
            BYTE *b = nullptr;
            if (alloc_fn) { tt::AppCall app; b = (BYTE *)alloc_fn(alloc_sz); }
            else b = (BYTE *)tt_local_alloc(alloc_sz, true);
            if (!b) return fail(14 /* ERROR_OUTOFMEMORY */);
            if (alloc_fn && !tt_mem_writable(b, alloc_sz)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
            DWORD got = need;
            {
                crypt_alloc_undo *u = (!alloc_fn || free_fn) ? (crypt_alloc_undo *)malloc(sizeof *u) : nullptr;
                if ((!alloc_fn || free_fn) && !u) {
                    if (!alloc_fn) tt_heap_free(b);
                    else { tt::AppCall app; free_fn(b); }
                    return fail(14 /* ERROR_OUTOFMEMORY */);
                }
                if (u) { u->b = b; u->free_fn = alloc_fn ? free_fn : nullptr; }
                {
                    tt::UnwindUndo b_undo(u, crypt_free_undo);
                    tt::AppCall app;
                    ok = fn(enc, type, d, n, sub_flags, b, &got);
                }
                free(u);
            }
            if (!ok) {
                DWORD err = tt_get_last_error();
                if (!alloc_fn) tt_heap_free(b);
                else if (free_fn) { tt::AppCall app; free_fn(b); }
                return fail(err);
            }
            if ((len && !tt_poke(len, got)) || !tt_poke_copy(out, &b, sizeof b)) {
                if (!alloc_fn) tt_heap_free(b);
                else if (free_fn) { tt::AppCall app; free_fn(b); }
                return fail(E_ACCESS_VIOLATION);
            }
            tt_set_last_error(0);
            return TRUE;
        }
        if (tt_debug) TT_TRACE("CryptDecodeObjectEx: no decoder for %s\n", (uintptr_t)type >> 16 ? type : "(id)");
        if (len) tt_poke(len, (DWORD)0);
        return fail(ERROR_FILE_NOT_FOUND);
    }
    /* NULL with a length is no data, except for the types "to be signed" (2; 3 and 4 inferred): Windows reads them itself
     * first, to look for a signed blob */
    if (!n || (!d && !(cd->id >= 2 && cd->id <= 4))) { if (len) tt_poke(len, (DWORD)0); return fail(E_ASN1_EOD); }
    if (!d || !tt_mem_readable(d, n)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
    /* Snapshot guest input bytes before pass 1 when NOCOPY is clear so pass 2 cannot diverge on concurrent mutation. */
    BYTE stack_snap[2048];
    std::unique_ptr<BYTE[]> heap_snap;
    const BYTE *src = d;
    if (!(flags & 1 /* CRYPT_DECODE_NOCOPY_FLAG */)) {
        BYTE *dst = stack_snap;
        if (n > sizeof stack_snap) {
            heap_snap.reset(new (std::nothrow) BYTE[n]);
            if (!heap_snap) { if (len) tt_poke(len, (DWORD)0); return fail(14 /* ERROR_OUTOFMEMORY */); }
            dst = heap_snap.get();
        }
        if (!tt_peek_copy(dst, d, n)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
        src = dst;
    }
    size_t need = 0; DWORD err = 0;
    if (!run_decoder(cd, src, n, flags, nullptr, 0, &need, &err)) {
        if (tt_debug) {
            if ((uintptr_t)type >> 16)
                TT_TRACE("CryptDecodeObjectEx(%s, enc=%#x, n=%u, flags=%#x): decode failed err=%#x\n",
                         type, (unsigned)enc, (unsigned)n, (unsigned)flags, (unsigned)err);
            else
                TT_TRACE("CryptDecodeObjectEx(#%u, enc=%#x, n=%u, flags=%#x): decode failed err=%#x\n",
                         (unsigned)(uintptr_t)type, (unsigned)enc, (unsigned)n, (unsigned)flags, (unsigned)err);
        }
        if (len) tt_poke(len, (DWORD)0);
        return fail(err);
    }
    if (flags & 0x8000 /* CRYPT_DECODE_ALLOC_FLAG */) {
        if (!out) { if (len) tt_poke(len, (DWORD)0); return fail(ERROR_INVALID_PARAMETER); }
        if (!tt_mem_writable(out, sizeof(void *))) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
        if (len && !tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
        void *(WINAPI *alloc_fn)(size_t) = nullptr;
        void (WINAPI *free_fn)(void *) = nullptr;
        if (!read_encode_para(para, &alloc_fn, &free_fn)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
        BYTE *b = nullptr;
        if (alloc_fn) {
            tt::UnwindUndo snap_undo(heap_snap.get(), [](void *p) { delete[] (BYTE *)p; });
            tt::AppCall app;
            b = (BYTE *)alloc_fn(need);
        }
        else b = (BYTE *)tt_local_alloc(need ? need : 1, true);
        if (!b) { if (len) tt_poke(len, (DWORD)0); return fail(14 /* ERROR_OUTOFMEMORY */); }
        if (alloc_fn && need && !tt_mem_writable(b, need)) { if (len) tt_poke(len, (DWORD)0); return fail(E_ACCESS_VIOLATION); }
        size_t out_need = need;
        if (!run_decoder(cd, src, n, flags, b, need, &out_need, &err)) {
            heap_snap.reset();
            if (!alloc_fn) tt_global_free(b); else if (free_fn) { tt::AppCall app; free_fn(b); }
            if (len) tt_poke(len, (DWORD)0);
            return fail(err);
        }
        heap_snap.reset();
        if ((len && !tt_poke(len, (DWORD)out_need)) || !tt_poke_copy(out, &b, sizeof b)) {
            if (!alloc_fn) tt_global_free(b); else if (free_fn) { tt::AppCall app; free_fn(b); }
            return fail(E_ACCESS_VIOLATION);
        }
        tt_set_last_error(0);
        return TRUE;
    }
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof cap)) return fail(E_ACCESS_VIOLATION);
    tt_set_last_error(0);   /* success clears the last error */
    if (!out) { if (!tt_poke(len, (DWORD)need)) return fail(E_ACCESS_VIOLATION); return TRUE; }
    if (cap < need) { tt_poke(len, (DWORD)need); return fail(ERROR_MORE_DATA); }
    if (need && !tt_mem_writable(out, need)) return fail(E_ACCESS_VIOLATION);
    size_t out_need = need;
    if (!run_decoder(cd, src, n, flags, (BYTE *)out, need, &out_need, &err)) {
        tt_poke(len, (err == ERROR_MORE_DATA) ? (DWORD)out_need : (DWORD)0);
        return fail(err);
    }
    if (!tt_poke(len, (DWORD)out_need)) return fail(E_ACCESS_VIOLATION);
    return TRUE;
}
static WINAPI BOOL tt_CryptDecodeObject(DWORD enc, const char *type, const BYTE *d, DWORD n, DWORD flags, void *out, DWORD *len)
{
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptDecodeObjectEx(enc, type, d, n, flags & ~0x8000u, nullptr, out, len);
}

/* ================================================================== OID information */
namespace {
struct oid_info_row { const char *oid; const char *name; DWORD group; DWORD algid; DWORD extra[2]; };
/* algid 0xffffffff: CALG_OID_INFO_CNG_ONLY (SHA-2, AES, ECDSA, as Windows lists them).
 * groups: 1 hash, 2 encrypt, 3 public key, 4 signature, 5 RDN attribute, 6 extension/attribute, 7 enhanced key usage, 8 policy */
const oid_info_row oid_table[] = {
    { "1.2.840.113549.2.5", "md5", 1, 0x8003, { 0, 0 } }, { "1.3.14.3.2.26", "sha1", 1, 0x8004, { 0, 0 } },
    { "2.16.840.1.101.3.4.2.1", "sha256", 1, 0xffffffff, { 0, 0 } }, { "2.16.840.1.101.3.4.2.2", "sha384", 1, 0xffffffff, { 0, 0 } },
    { "2.16.840.1.101.3.4.2.3", "sha512", 1, 0xffffffff, { 0, 0 } }, { "1.2.840.113549.2.2", "md2", 1, 0x8001, { 0, 0 } },
    { "1.2.840.113549.2.4", "md4", 1, 0x8002, { 0, 0 } }, { "1.3.14.3.2.18", "sha", 1, 0x8004, { 0, 0 } },
    { "1.2.840.113549.3.4", "rc4", 2, 0x6801, { 0, 0 } }, { "1.2.840.113549.3.2", "rc2", 2, 0x6602, { 0, 0 } }, { "1.3.14.3.2.7", "des", 2, 0x6601, { 0, 0 } },
    { "1.2.840.113549.3.7", "3des", 2, 0x6603, { 0, 0 } }, { "2.16.840.1.101.3.4.1.2", "aes128", 2, 0xffffffff, { 0, 0 } },
    { "2.16.840.1.101.3.4.1.22", "aes192", 2, 0xffffffff, { 0, 0 } }, { "2.16.840.1.101.3.4.1.42", "aes256", 2, 0xffffffff, { 0, 0 } },
    { "1.2.840.113549.1.9.16.3.6", "CMS3DESwrap", 2, 0x6603, { 0, 0 } }, { "1.2.840.113549.1.9.16.3.7", "CMSRC2wrap", 2, 0x6602, { 0, 0 } },
    { "1.2.840.113549.1.1.1", "RSA", 3, 0xa400, { 0, 0 } }, { "1.2.840.10040.4.1", "DSA", 3, 0x2200, { 0, 0 } },
    { "1.2.840.10046.2.1", "DH", 3, 0xaa01, { 0, 0 } }, { "1.2.840.113549.1.3.1", "DH", 3, 0xaa01, { 0, 0 } },
    { "1.2.840.113549.1.9.16.3.5", "ESDH", 3, 0xaa02, { 0, 0 } }, { "1.3.14.3.2.12", "DSA", 3, 0x2200, { 0, 0 } },
    { "1.3.14.3.2.22", "RSA_KEYX", 3, 0xa400, { 0, 0 } }, { "2.16.840.1.101.2.1.1.20", "mosaicKMandUpdSig", 3, 0x2200, { 0, 0 } },
    { "1.2.840.10045.2.1", "ECC", 3, 0xfffffffe, { 0, 0 } }, { "1.2.840.113549.1.1.10", "RSASSA-PSS", 3, 0xa400, { 0, 0 } },
    { "1.2.840.113549.1.1.4", "md5RSA", 4, 0x8003, { 0x2400, 0 } }, { "1.2.840.113549.1.1.5", "sha1RSA", 4, 0x8004, { 0x2400, 0 } },
    { "1.2.840.113549.1.1.11", "sha256RSA", 4, 0xffffffff, { 0x2400, 0 } }, { "1.2.840.113549.1.1.12", "sha384RSA", 4, 0xffffffff, { 0x2400, 0 } },
    { "1.2.840.113549.1.1.13", "sha512RSA", 4, 0xffffffff, { 0x2400, 0 } }, { "1.2.840.113549.1.1.2", "md2RSA", 4, 0x8001, { 0x2400, 0 } },
    { "1.2.840.113549.1.1.3", "md4RSA", 4, 0x8002, { 0x2400, 0 } }, { "1.3.14.3.2.2", "md4RSA", 4, 0x8002, { 0x2400, 0 } },
    { "1.3.14.3.2.3", "md5RSA", 4, 0x8003, { 0x2400, 0 } }, { "1.3.14.3.2.4", "md4RSA", 4, 0x8002, { 0x2400, 0 } },
    { "1.3.14.3.2.13", "shaDSA", 4, 0x8004, { 0x2200, 0 } }, { "1.3.14.3.2.15", "shaRSA", 4, 0x8004, { 0x2400, 0 } },
    { "1.3.14.3.2.27", "dsaSHA1", 4, 0x8004, { 0x2200, 0 } }, { "1.3.14.7.2.3.1", "md2RSA", 4, 0x8001, { 0x2400, 0 } },
    { "2.16.840.1.101.2.1.1.19", "mosaicUpdatedSig", 4, 0x8004, { 0x2200, 0 } },
    { "1.2.840.10045.4.1", "sha1ECDSA", 4, 0xffffffff, { 0xfffffffe, 4 } }, { "1.2.840.10045.4.3.2", "sha256ECDSA", 4, 0xffffffff, { 0xfffffffe, 4 } },
    { "1.2.840.10045.4.3.3", "sha384ECDSA", 4, 0xffffffff, { 0xfffffffe, 4 } }, { "1.2.840.10045.4.3.4", "sha512ECDSA", 4, 0xffffffff, { 0xfffffffe, 4 } },
    { "1.3.14.3.2.29", "sha1RSA", 4, 0x8004, { 0x2400, 0 } }, { "1.2.840.10040.4.3", "sha1DSA", 4, 0x8004, { 0x2200, 0 } },
    { "2.5.4.3", "CN", 5, 0, { 0, 0 } }, { "2.5.4.7", "L", 5, 0, { 0, 0 } }, { "2.5.4.10", "O", 5, 0, { 0, 0 } }, { "2.5.4.11", "OU", 5, 0, { 0, 0 } },
    { "1.2.840.113549.1.9.1", "E", 5, 0, { 0, 0 } }, { "2.5.4.6", "C", 5, 0, { 0, 0 } }, { "2.5.4.8", "S", 5, 0, { 0, 0 } }, { "2.5.4.9", "STREET", 5, 0, { 0, 0 } },
    { "2.5.4.12", "T", 5, 0, { 0, 0 } }, { "2.5.4.42", "G", 5, 0, { 0, 0 } }, { "2.5.4.43", "I", 5, 0, { 0, 0 } }, { "2.5.4.4", "SN", 5, 0, { 0, 0 } },
    { "0.9.2342.19200300.100.1.25", "DC", 5, 0, { 0, 0 } }, { "2.5.4.13", "Description", 5, 0, { 0, 0 } }, { "2.5.4.17", "PostalCode", 5, 0, { 0, 0 } },
    { "2.5.4.18", "POBox", 5, 0, { 0, 0 } }, { "2.5.4.20", "Phone", 5, 0, { 0, 0 } }, { "2.5.4.24", "X21Address", 5, 0, { 0, 0 } },
    { "2.5.4.46", "dnQualifier", 5, 0, { 0, 0 } }, { "2.5.4.5", "SERIALNUMBER", 5, 0, { 0, 0 } }, { "0.9.2342.19200300.100.1.1", "UID", 5, 0, { 0, 0 } },
    { "1.2.840.113549.1.9.2", "Unstructured Name", 5, 0, { 0, 0 } }, { "2.5.4.15", "Business Category", 5, 0, { 0, 0 } },
    { "2.5.4.65", "Pseudonym", 5, 0, { 0, 0 } }, { "2.5.4.44", "Generation Qualifier", 5, 0, { 0, 0 } },
    { "2.5.29.15", "Key Usage", 6, 0, { 0, 0 } }, { "2.5.29.19", "Basic Constraints", 6, 0, { 0, 0 } }, { "2.5.29.17", "Subject Alternative Name", 6, 0, { 0, 0 } },
    { "2.5.29.18", "Issuer Alternative Name", 6, 0, { 0, 0 } }, { "2.5.29.14", "Subject Key Identifier", 6, 0, { 0, 0 } },
    { "2.5.29.35", "Authority Key Identifier", 6, 0, { 0, 0 } }, { "2.5.29.31", "CRL Distribution Points", 6, 0, { 0, 0 } },
    { "2.5.29.32", "Certificate Policies", 6, 0, { 0, 0 } }, { "2.5.29.37", "Enhanced Key Usage", 6, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.1.1", "Authority Information Access", 6, 0, { 0, 0 } }, { "2.5.29.20", "CRL Number", 6, 0, { 0, 0 } },
    { "2.5.29.21", "CRL Reason Code", 6, 0, { 0, 0 } }, { "2.5.29.30", "Name Constraints", 6, 0, { 0, 0 } },
    { "1.2.840.113549.1.9.3", "Content Type", 6, 0, { 0, 0 } }, { "1.2.840.113549.1.9.4", "Message Digest", 6, 0, { 0, 0 } },
    { "1.2.840.113549.1.9.5", "Signing Time", 6, 0, { 0, 0 } },
    /* Group 7: CRYPT_ENHKEY_USAGE_OID_GROUP_ID — standard Win11 26100 builtin Enhanced Key Usage OIDs */
    { "1.3.6.1.5.5.7.3.1", "Server Authentication", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.2", "Client Authentication", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.3", "Code Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.4", "Secure Email", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.5", "IP security end system", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.6", "IP security tunnel termination", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.7", "IP security user", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.8", "Time Stamping", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.7.3.9", "OCSP Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.5.8.2.2", "IP security IKE intermediate", 7, 0, { 0, 0 } },
    { "1.3.6.1.5.2.3.5", "KDC Authentication", 7, 0, { 0, 0 } },
    { "2.16.840.1.113730.4.1", "Netscape Server Gated Crypto", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.1", "Microsoft Trust List Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.2", "Microsoft Time Stamping", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.3", "Microsoft Server Gated Crypto", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.3.1", "Serialized Certificate Store", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.4", "Encrypting File System", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.4.1", "File Recovery", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.5", "Windows Hardware Driver Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.5.1", "Windows Hardware Driver Attested Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.6", "Windows System Component Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.7", "OEM Windows System Component Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.8", "Embedded Windows System Component Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.9", "Root List Signer", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.10", "Qualified Subordination", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.11", "Key Recovery", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.12", "Document Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.13", "Lifetime Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.14", "Mobile Device Software", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.15", "Smart Display", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.16", "CSP Signature", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.19", "Revoked List Signer", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.20", "Windows Kits Component", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.21", "Windows RT Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.22", "Protected Process Light Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.23", "Windows TCB Component", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.24", "Protected Process Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.25", "Windows Third Party Application Component", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.26", "Windows Software Extension Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.27", "Preview Build Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.30", "Disallowed List", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.31", "Pin Rules Signer", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.37", "Isolated User Mode", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.39", "Windows Hardware Driver Extended Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.41", "Biometric Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.3.42", "Enclave Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.5.1", "Digital Rights", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.5.2", "DRM Individualization", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.6.1", "Key Pack Licenses", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.6.2", "License Server Verification", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.20.1", "CTL Usage", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.20.2.1", "Certificate Request Agent", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.20.2.2", "Smart Card Logon", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.21.5", "Private Key Archival", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.21.6", "Key Recovery Agent", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.21.19", "Directory Service Email Replication", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.54.1.2", "Remote Desktop Authentication", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.61.1.1", "Kernel Mode Code Signing", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.61.4.1", "Early Launch Antimalware Driver", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.61.5.1", "HAL Extension", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.64.1.1", "Domain Name System (DNS) Server Trust", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.76.3.1", "Windows Store", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.76.5.1", "Dynamic Code Generator", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.76.6.1", "Windows Update", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.76.8.1", "Microsoft Publisher", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.80.1", "Document Encryption", 7, 0, { 0, 0 } },
    { "1.3.6.1.4.1.311.10.12.1", "Any Application Policy", 7, 0, { 0, 0 } },
    { "2.5.29.37.0", "Any Purpose", 7, 0, { 0, 0 } },
    { "2.5.29.32.0", "All Issuance Policies", 8, 0, { 0, 0 } },
};
}
namespace cr {
const char *oid_from_algid(DWORD a)
{
    if (!a || a == 0xfffffffeu) return nullptr;
    for (auto &r : oid_table) if ((r.group == 1 || r.group == 2 || r.group == 3) && r.algid == a) return r.oid;
    if (a == 0x2400) return "1.2.840.113549.1.1.1";   /* CALG_RSA_SIGN */
    return nullptr;
}
DWORD algid_from_oid(const char *oid)
{
    if (!oid) return 0;
    for (auto &r : oid_table) if (!strcmp(r.oid, oid) && r.group <= 4) return r.algid;
    return 0;
}
const char *rdn_short_name(const char *oid) { for (auto &r : oid_table) if (r.group == 5 && !strcmp(r.oid, oid)) return r.name; return nullptr; }
const EVP_MD *md_of_oid(const char *oid)
{
    if (!oid) return nullptr;
    if (!strcmp(oid, "2.16.840.1.101.3.4.2.1")) return EVP_sha256();
    if (!strcmp(oid, "2.16.840.1.101.3.4.2.2")) return EVP_sha384();
    if (!strcmp(oid, "2.16.840.1.101.3.4.2.3")) return EVP_sha512();
    if (!strcmp(oid, "1.2.840.10045.4.1")) return EVP_sha1();
    if (!strcmp(oid, "1.2.840.113549.1.1.11")) return EVP_sha256();
    if (!strcmp(oid, "1.2.840.113549.1.1.12")) return EVP_sha384();
    if (!strcmp(oid, "1.2.840.113549.1.1.13")) return EVP_sha512();
    if (!strcmp(oid, "1.2.840.10045.4.3.2")) return EVP_sha256();
    if (!strcmp(oid, "1.2.840.10045.4.3.3")) return EVP_sha384();
    if (!strcmp(oid, "1.2.840.10045.4.3.4")) return EVP_sha512();
    for (auto &r : oid_table) if ((r.group == 1 || r.group == 4) && !strcmp(r.oid, oid)) return md_of_algid(r.algid);
    return nullptr;
}
const EVP_MD *md_of_algid(DWORD a)
{
    switch (a) {
    case 0x8003: return EVP_md5(); case 0x8004: return EVP_sha1(); case 0x800c: return EVP_sha256();
    case 0x800d: return EVP_sha384(); case 0x800e: return EVP_sha512(); default: return nullptr;
    }
}
} // namespace cr

namespace {
struct OID_INFO_ { DWORD cbSize; const char *pszOID; const WCHAR *pwszName; DWORD dwGroupId; union { DWORD dwValue; DWORD Algid; DWORD dwLength; }; BLOB ExtraInfo;
                   const WCHAR *pwszCNGAlgid, *pwszCNGExtraAlgid; };
static_assert(sizeof(OID_INFO_) % alignof(DWORD) == 0, "OID_INFO_ alignment");
pthread_rwlock_t oid_info_lock = PTHREAD_RWLOCK_INITIALIZER;   /* oid_infos: read-only after oid_init */
std::vector<OID_INFO_ *> *oid_infos;
pthread_once_t oid_once = PTHREAD_ONCE_INIT;
const char *cng_of(DWORD algid)
{
    switch (algid) {
    case 0x8003: return "MD5"; case 0x8004: return "SHA1"; case 0x800c: return "SHA256"; case 0x800d: return "SHA384"; case 0x800e: return "SHA512";
    case 0x8001: return "MD2"; case 0x8002: return "MD4"; case 0x6801: return "RC4"; case 0x6602: return "RC2"; case 0x6601: return "DES";
    case 0x6603: return "3DES"; case 0x660e: case 0x660f: case 0x6610: return "AES"; case 0xa400: case 0x2400: return "RSA"; case 0x2200: return "DSA";
    default: return nullptr;
    }
}
void oid_init()
{
    oid_infos = new (std::nothrow) std::vector<OID_INFO_ *>();
    if (!oid_infos) return;
    size_t n = sizeof oid_table / sizeof oid_table[0];
    if (!tt::try_vec_grow(*oid_infos, n)) return;
    for (size_t i = 0; i < n; i++) {
        const oid_info_row &r = oid_table[i];
        const char *cng = nullptr, *cng2 = nullptr;
        if (r.group == 4) {
            if (r.algid == 0xffffffff) {
                if (!strcmp(r.oid, "1.2.840.10045.4.1")) cng = "SHA1";
                else if (!strcmp(r.oid, "1.2.840.10045.4.3.2") || !strcmp(r.oid, "1.2.840.113549.1.1.11")) cng = "SHA256";
                else if (!strcmp(r.oid, "1.2.840.10045.4.3.3") || !strcmp(r.oid, "1.2.840.113549.1.1.12")) cng = "SHA384";
                else if (!strcmp(r.oid, "1.2.840.10045.4.3.4") || !strcmp(r.oid, "1.2.840.113549.1.1.13")) cng = "SHA512";
                cng2 = r.extra[0] == 0x2400 ? "RSA" : "CryptOIDInfoECCParameters";
            } else {
                cng = cng_of(r.algid);
                cng2 = cng_of(r.extra[0]);
            }
        } else if (r.group <= 3) {
            if (r.algid == 0xfffffffe) { cng = "CryptOIDInfoECCParameters"; cng2 = ""; }
            else if (r.algid == 0xffffffff) {
                if (!strncmp(r.oid, "2.16.840.1.101.3.4.1.", 21)) cng = "AES";
                else if (!strcmp(r.oid, "2.16.840.1.101.3.4.2.1")) cng = "SHA256";
                else if (!strcmp(r.oid, "2.16.840.1.101.3.4.2.2")) cng = "SHA384";
                else if (!strcmp(r.oid, "2.16.840.1.101.3.4.2.3")) cng = "SHA512";
            } else cng = cng_of(r.algid);
        }
        std::vector<WCHAR> wname = u2w(r.name);
        std::vector<WCHAR> wcng = cng ? u2w(cng) : std::vector<WCHAR>();
        std::vector<WCHAR> wcng2 = cng2 ? u2w(cng2) : std::vector<WCHAR>();
        size_t oid_bytes = strlen(r.oid) + 1u;
        size_t extra_bytes = r.group == 4 ? 2u * sizeof(DWORD) : 0u;
        size_t total = sizeof(OID_INFO_) + extra_bytes +
                       wname.size() * sizeof(WCHAR) +
                       wcng.size() * sizeof(WCHAR) +
                       wcng2.size() * sizeof(WCHAR) +
                       oid_bytes;
        BYTE *blk = static_cast<BYTE *>(tt_heap_alloc(total, true));
        if (!blk) break;
        OID_INFO_ *info = reinterpret_cast<OID_INFO_ *>(blk);
        BYTE *p = blk + sizeof(OID_INFO_);
        info->cbSize = sizeof(*info);
        info->dwGroupId = r.group;
        info->Algid = r.algid;
        if (r.group == 4) {
            DWORD *extra_dst = reinterpret_cast<DWORD *>(p);
            extra_dst[0] = r.extra[0];
            extra_dst[1] = r.extra[1];
            info->ExtraInfo.cbData = r.extra[0] == 0x2400 ? 4 : 8;   /* RSA: { CALG_RSA_SIGN } alone (Win11 26100) */
            info->ExtraInfo.pbData = p;
            p += extra_bytes;
        }
        WCHAR *name_dst = reinterpret_cast<WCHAR *>(p);
        memcpy(name_dst, wname.data(), wname.size() * sizeof(WCHAR));
        info->pwszName = name_dst;
        p += wname.size() * sizeof(WCHAR);
        if (cng) {
            WCHAR *cng_dst = reinterpret_cast<WCHAR *>(p);
            memcpy(cng_dst, wcng.data(), wcng.size() * sizeof(WCHAR));
            info->pwszCNGAlgid = cng_dst;
            p += wcng.size() * sizeof(WCHAR);
        }
        if (cng2) {
            WCHAR *cng2_dst = reinterpret_cast<WCHAR *>(p);
            memcpy(cng2_dst, wcng2.data(), wcng2.size() * sizeof(WCHAR));
            info->pwszCNGExtraAlgid = cng2_dst;
            p += wcng2.size() * sizeof(WCHAR);
        }
        char *oid_dst = reinterpret_cast<char *>(p);
        memcpy(oid_dst, r.oid, oid_bytes);
        info->pszOID = oid_dst;
        oid_infos->push_back(info);
    }
}
}
/* CryptFindOIDInfo: by OID string, name, algorithm id or CNG algorithm */
static WINAPI const OID_INFO_ *tt_CryptFindOIDInfo(DWORD keytype, void *key, DWORD group)
{
    if (!key || keytype == 0 || keytype > 6) return nullptr;
    std::string key_oid;
    std::u16string key_w, key_w2;
    DWORD key_alg = 0, key_sign[2] = {};
    switch (keytype) {
    case 1:
        if (!tt_peek_guest_astr((const char *)key, key_oid)) return nullptr;
        break;
    case 2:
    case 5:
        if (!tt_peek_guest_wstr((const WCHAR *)key, key_w)) return nullptr;
        break;
    case 3:
        if (!tt_peek_copy(&key_alg, key, sizeof(DWORD))) return nullptr;
        break;
    case 4:
        if (!tt_peek_copy(key_sign, key, sizeof(key_sign))) return nullptr;
        break;
    case 6: {
        const WCHAR *ptrs[2] = {};
        if (!tt_peek_copy(ptrs, key, sizeof(ptrs))) return nullptr;
        if (!tt_peek_guest_wstr(ptrs[0], key_w) || !tt_peek_guest_wstr(ptrs[1], key_w2))
            return nullptr;
        break;
    }
    }
    pthread_once(&oid_once, oid_init);
    if (!oid_infos) return nullptr;
    group &= 0xFFFF;   /* CRYPT_OID_INFO_OID_GROUP_BIT_LEN_MASK bits above */
    tt::SysvScopedRdLock lk(oid_info_lock);
    for (OID_INFO_ *ep : *oid_infos) {
        const OID_INFO_ &info = *ep;
        if (group && info.dwGroupId != group) continue;
        bool m = false;
        switch (keytype) {
        case 1: m = info.pszOID && !strcmp(key_oid.c_str(), info.pszOID); break;                       /* CRYPT_OID_INFO_OID_KEY */
        case 2: m = info.pwszName && !cr::wicmp((const WCHAR *)key_w.c_str(), info.pwszName); break;   /* NAME_KEY */
        case 3: m = info.dwGroupId >= 1 && info.dwGroupId <= 4 && key_alg && key_alg != 0xffffffffu && key_alg != 0xfffffffeu && key_alg == info.Algid; break; /* ALGID_KEY */
        case 4: m = key_sign[0] == info.Algid && info.ExtraInfo.cbData >= 4 &&
                    memcmp(info.ExtraInfo.pbData, &key_sign[1], 4) == 0; break;                        /* SIGN_KEY */
        case 5: m = info.pwszCNGAlgid && !cr::wicmp((const WCHAR *)key_w.c_str(), info.pwszCNGAlgid); break; /* CNG_ALGID_KEY */
        case 6: m = info.pwszCNGAlgid && info.pwszCNGExtraAlgid &&
                    !cr::wicmp((const WCHAR *)key_w.c_str(), info.pwszCNGAlgid) &&
                    !cr::wicmp((const WCHAR *)key_w2.c_str(), info.pwszCNGExtraAlgid); break;          /* CNG_SIGN_KEY */
        }
        if (m) return ep;
    }
    return nullptr;
}

typedef BOOL (WINAPI *enum_oid_info_cb)(const OID_INFO_ *pInfo, void *pvArg);
static WINAPI BOOL tt_CryptEnumOIDInfo(DWORD group, DWORD flags, void *arg, enum_oid_info_cb cb)
{
    (void)flags;
    if (!cb || !tt_code_callable((const void *)cb)) return fail(E_INVALIDARG_);
    pthread_once(&oid_once, oid_init);
    if (!oid_infos) return fail(ERROR_NOT_ENOUGH_MEMORY);
    group &= 0xFFFF;
    std::unique_ptr<std::vector<const OID_INFO_ *>> snap(new (std::nothrow) std::vector<const OID_INFO_ *>());
    if (!snap) return fail(14 /* ERROR_OUTOFMEMORY */);
    {
        tt::SysvScopedRdLock lk(oid_info_lock);
        if (!tt::try_vec_grow(*snap, oid_infos->size())) return fail(14 /* ERROR_OUTOFMEMORY */);
        for (OID_INFO_ *ep : *oid_infos) {
            if (!group || ep->dwGroupId == group) snap->push_back(ep);
        }
    }
    tt::UnwindUndo snap_undo(snap.get(), [](void *p) { delete (std::vector<const OID_INFO_ *> *)p; });
    for (const OID_INFO_ *info : *snap) {
        BOOL cont = FALSE;
        { tt::AppCall app; cont = cb(info, arg); }
        if (!cont) return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptRegisterOIDInfo(const OID_INFO_ *info, DWORD flags)
{
    DWORD cb = 0;
    if (!info || !tt_peek_copy(&cb, &info->cbSize, sizeof cb)) return fail(E_INVALIDARG_);
    const size_t min_sz = sizeof(OID_INFO_) - 2 * sizeof(void *);
    if (cb != sizeof(OID_INFO_) && cb != min_sz) return fail(E_INVALIDARG_);
    OID_INFO_ in{};
    if (!tt_peek_copy(&in, info, cb)) return fail(E_INVALIDARG_);
    std::string oid_str;
    if (!in.pszOID || !tt_peek_guest_astr(in.pszOID, oid_str) || oid_str.empty()) return fail(E_INVALIDARG_);
    if (!in.dwGroupId) return TRUE;
    std::u16string name_u16, cng_u16, cng2_u16;
    if (!tt_peek_guest_wstr(in.pwszName, name_u16, true)) return fail(E_INVALIDARG_);
    if (!tt_peek_guest_wstr(in.pwszCNGAlgid, cng_u16, true)) return fail(E_INVALIDARG_);
    if (!tt_peek_guest_wstr(in.pwszCNGExtraAlgid, cng2_u16, true)) return fail(E_INVALIDARG_);
    std::vector<BYTE> extra;
    if (in.ExtraInfo.cbData) {
        if (!in.ExtraInfo.pbData || !tt_mem_readable(in.ExtraInfo.pbData, in.ExtraInfo.cbData))
            return fail(E_INVALIDARG_);
        if (!tt::try_vec_grow(extra, in.ExtraInfo.cbData))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        extra.resize(in.ExtraInfo.cbData);
        if (!tt_peek_copy(extra.data(), in.ExtraInfo.pbData, in.ExtraInfo.cbData))
            return fail(E_INVALIDARG_);
    }

    /* Persist in HKLM\Software\Microsoft\Cryptography\OID\EncodingType 0\CryptDllFindOIDInfo\<oid>!<group>.
     * Windows crypt32 only reads registered OID info from registry on load (does not expose it live in-process). */
    tt::RegSet reg;
    LONG rc = reg.open((HANDLE)(LONG_PTR)(int)0x80000002, u2w("Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptDllFindOIDInfo\\" +
                                                              oid_str + "!" + std::to_string(in.dwGroupId)));
    auto set = [&](const char16_t *n, DWORD type, const void *d, size_t cb) { if (!rc) rc = reg.set(n, type, d, cb); };
    if (flags) set(u"Flags", 4, &flags, sizeof(flags));
    if (!name_u16.empty()) set(u"Name", 1, name_u16.c_str(), (name_u16.size() + 1u) * 2u);
    if (in.Algid) set(u"Algid", 4, &in.Algid, sizeof(DWORD));
    if (!extra.empty()) set(u"ExtraInfo", 3, extra.data(), extra.size());
    if (!cng_u16.empty()) set(u"CNGAlgid", 1, cng_u16.c_str(), (cng_u16.size() + 1u) * 2u);
    if (!cng2_u16.empty()) set(u"CNGExtraAlgid", 1, cng2_u16.c_str(), (cng2_u16.size() + 1u) * 2u);
    if (!rc) return TRUE;
    reg.undo();
    return fail((DWORD)rc);
}

static WINAPI BOOL tt_CryptUnregisterOIDInfo(const OID_INFO_ *info)
{
    DWORD cb = 0;
    if (!info || !tt_peek_copy(&cb, &info->cbSize, sizeof cb)) return fail(E_INVALIDARG_);
    const size_t min_sz = sizeof(OID_INFO_) - 2 * sizeof(void *);
    if (cb != sizeof(OID_INFO_) && cb != min_sz) return fail(E_INVALIDARG_);
    OID_INFO_ in{};
    if (!tt_peek_copy(&in, info, cb)) return fail(E_INVALIDARG_);
    std::string oid;
    bool oom = false;
    if (!in.pszOID || !tt_peek_guest_astr(in.pszOID, oid, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    if (oid.empty()) return fail(E_INVALIDARG_);

    typedef LONG (WINAPI *rd_t)(HANDLE, const WCHAR *);
    auto rdel = (rd_t)TT_CACHED_BUILTIN("advapi32", "RegDeleteKeyW");
    LONG rc = ERROR_FILE_NOT_FOUND;
    if (rdel) {
        static constexpr char kOidPfx[] = "Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptDllFindOIDInfo\\";
        char gbuf[16];
        int glen = snprintf(gbuf, sizeof gbuf, "!%u", (unsigned)in.dwGroupId);
        size_t need = 0;
        if (glen < 0 || !tt::checked_add(sizeof(kOidPfx) - 1u + (size_t)glen, oid.size(), &need))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        std::string sub;
        if (!tt::try_str_reserve(sub, need)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        sub.append(kOidPfx, sizeof(kOidPfx) - 1u);
        sub.append(oid);
        sub.append(gbuf, (size_t)glen);
        tt::U16 wsub(sub.c_str());
        if (!wsub.c_str()) return fail(ERROR_NOT_ENOUGH_MEMORY);
        rc = rdel((HANDLE)(LONG_PTR)(int)0x80000002, wsub.c_str());
    }
    if (rc != 0) return fail(ERROR_FILE_NOT_FOUND);
    return TRUE;
}

static WINAPI const WCHAR *tt_CryptFindLocalizedName(const WCHAR *name)
{
    std::u16string name_w;
    if (!name || !tt_peek_guest_wstr(name, name_w) || name_w.empty()) return nullptr;
    static const struct { const char16_t *key; const char16_t *disp; } loc_names[] = {
        { u"ROOT", u"Trusted Root Certification Authorities" },
        { u"MY", u"Personal" },
        { u"CA", u"Intermediate Certification Authorities" },
        { u"ADDRESSBOOK", u"Other People" },
        { u"TrustedPublisher", u"Trusted Publishers" },
        { u"Disallowed", u"Untrusted Certificates" },
        { u"TrustedPeople", u"Trusted People" },
        { u"AuthRoot", u"Third-Party Root Certification Authorities" },
    };
    static WCHAR *loc_guest[sizeof(loc_names) / sizeof(loc_names[0])] = {};
    for (size_t i = 0; i < sizeof(loc_names) / sizeof(loc_names[0]); i++) {
        if (!cr::wicmp(reinterpret_cast<const WCHAR *>(name_w.c_str()), (const WCHAR *)loc_names[i].key)) {
            WCHAR *cur = __atomic_load_n(&loc_guest[i], __ATOMIC_ACQUIRE);
            if (__builtin_expect(cur != nullptr, 1)) return cur;
            size_t n = 0;
            while (loc_names[i].disp[n]) n++;
            size_t bytes = (n + 1u) * sizeof(WCHAR);
            WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
            if (!p) return nullptr;
            memcpy(p, loc_names[i].disp, bytes);
            WCHAR *expected = nullptr;
            if (!__atomic_compare_exchange_n(&loc_guest[i], &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                tt_heap_free(p);
                return expected;
            }
            return p;
        }
    }
    return nullptr;
}
static WINAPI const char *tt_CertAlgIdToOID(DWORD a) { return oid_from_algid(a); }
static WINAPI DWORD tt_CertOIDToAlgId(const char *oid)
{
    std::string s;
    if (!oid || !tt_peek_guest_astr(oid, s)) return 0;
    return algid_from_oid(s.c_str());
}

/* ================================================================== X.500 name strings */
namespace {
constexpr DWORD STR_SIMPLE = 1, STR_OID = 2, STR_X500 = 3, STR_SEMICOLON = 0x40000000, STR_NO_PLUS = 0x20000000, STR_NO_QUOTING = 0x10000000,
                STR_CRLF = 0x08000000, STR_COMMA = 0x04000000, STR_REVERSE = 0x02000000, STR_FORWARD = 0x01000000,
                STR_ENABLE_T61 = 0x00020000, STR_ENABLE_UTF8 = 0x00040000, STR_FORCE_UTF8_DIR = 0x00080000, STR_DISABLE_IE4_UTF8 = 0x00010000;
/* a value as text: 8-bit strings as Latin-1, the wide ones as UTF-16 */
std::vector<WCHAR> value_text(DWORD type, const BLOB &v, bool *oom = nullptr)
{
    if (oom) *oom = false;
    std::vector<WCHAR> w;
    if (v.cbData && !v.pbData) return w;
    if (type == 11 || type == 12 || type == 13) {
        size_t n = v.cbData / 2;
        if (!tt::try_vec_grow(w, n)) { if (oom) *oom = true; return {}; }
        const WCHAR *p = (const WCHAR *)v.pbData;
        if (n) w.assign(p, p + n);
    } else if (type == 1 || type == 2) {   /* encoded blob / octets: hex */
        static const char hx[] = "0123456789ABCDEF";
        size_t hex_chars = 0, need = 0;
        if (!tt::checked_mul((size_t)v.cbData, (size_t)2u, &hex_chars) ||
            !tt::checked_add(hex_chars, (size_t)1u, &need) ||
            !tt::try_vec_grow(w, need)) {
            if (oom) *oom = true;
            return {};
        }
        w.push_back('#');
        for (DWORD i = 0; i < v.cbData; i++) { w.push_back(hx[v.pbData[i] >> 4]); w.push_back(hx[v.pbData[i] & 15]); }
    } else {
        if (!tt::try_vec_grow(w, v.cbData)) { if (oom) *oom = true; return {}; }
        for (DWORD i = 0; i < v.cbData; i++) w.push_back(v.pbData[i]);
    }
    return w;
}
bool needs_quotes(const std::vector<WCHAR> &w)
{
    if (w.empty()) return true;
    auto space = [](WCHAR c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    if (space(w.front()) || space(w.back())) return true;
    for (WCHAR c : w) if (c == ',' || c == '+' || c == '=' || c == '"' || c == '\n' || c == '<' || c == '>' || c == '#' || c == ';' || c == '\r') return true;
    return false;
}
bool append_str(std::vector<WCHAR> &o, const char *s)
{
    size_t slen = strlen(s), need = 0;
    if (!tt::checked_add(o.size(), slen, &need) || !tt::try_vec_grow(o, need)) return false;
    for (size_t i = 0; i < slen; i++) o.push_back((WCHAR)(unsigned char)s[i]);
    return true;
}
}
namespace cr {
std::vector<WCHAR> name_to_str(const BLOB &name, DWORD type, size_t cap, DWORD *err_out)
{
    std::vector<WCHAR> o;
    DWORD err = 0;
    NAME_INFO *ni = name.pbData ? (NAME_INFO *)decode_alloc(x509_type(7), name.pbData, name.cbData, &err) : nullptr;
    if (!ni) { if (err_out) *err_out = err; return o; }
    auto fail_oom = [&]() -> std::vector<WCHAR> {
        tt_heap_free(ni);
        if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
        return {};
    };
    auto push_wc = [&](WCHAR ch) -> bool {
        if (!tt::try_vec_grow(o, o.size() + 1u)) return false;
        o.push_back(ch);
        return true;
    };
    DWORD fmt = type & 0xFFFF;
    const char *sep = (type & STR_SEMICOLON) ? "; " : (type & STR_CRLF) ? "\r\n" : ", ";
    const char *plus = (type & STR_NO_PLUS) ? " " : " + ";
    bool reverse = (type & STR_REVERSE) != 0;
    for (DWORD i = 0; i < ni->cRDN; i++) {
        const RDN &r = ni->rgRDN[reverse ? ni->cRDN - 1 - i : i];
        if (i && !append_str(o, sep)) return fail_oom();
        for (DWORD k = 0; k < r.cRDNAttr; k++) {
            const RDN_ATTR &a = r.rgRDNAttr[k];
            if (k && !append_str(o, plus)) return fail_oom();
            /* an attribute name that does not fit what is left of cap is left out whole, the rest is cut
             * (Win11 26100, 6 characters: "2.5.4.3=\"Quoted, Name\"" -> "=\"Quo") */
            auto key = [&](const char *pre, const char *s) -> bool {
                size_t klen = 0, need = 0;
                if (tt::checked_add(strlen(pre), strlen(s), &klen) &&
                    tt::checked_add(o.size(), klen, &need) && need <= cap) {
                    return append_str(o, pre) && append_str(o, s);
                }
                return true;
            };
            if (fmt == STR_OID) {
                if (!key("", a.pszObjId) || !push_wc('=')) return fail_oom();
            } else if (fmt == STR_X500) {
                const char *sn = rdn_short_name(a.pszObjId);
                if (!(sn ? key("", sn) : key("OID.", a.pszObjId)) || !push_wc('=')) return fail_oom();
            }
            bool v_oom = false;
            std::vector<WCHAR> v = value_text(a.dwValueType, a.Value, &v_oom);
            if (v_oom) return fail_oom();
            if (!(type & STR_NO_QUOTING) && needs_quotes(v)) {
                size_t extra = 2u;
                for (WCHAR c : v) if (c == '"') extra++;
                size_t add = 0, need = 0;
                if (!tt::checked_add(v.size(), extra, &add) ||
                    !tt::checked_add(o.size(), add, &need) ||
                    !tt::try_vec_grow(o, need))
                    return fail_oom();
                o.push_back('"');
                for (WCHAR c : v) { if (c == '"') o.push_back('"'); o.push_back(c); }
                o.push_back('"');
            } else {
                size_t need = 0;
                if (!tt::checked_add(o.size(), v.size(), &need) || !tt::try_vec_grow(o, need))
                    return fail_oom();
                if (!v.empty()) o.insert(o.end(), v.begin(), v.end());
            }
        }
    }
    tt_heap_free(ni);
    return o;
}
}
static DWORD out_wstr(const std::vector<WCHAR> &s, WCHAR *out, DWORD cch)
{
    DWORD n = (DWORD)s.size();
    if (!out || !cch) return n + 1;
    if (n >= cch) n = cch - 1;
    size_t bytes = 0;
    WCHAR nul = 0;
    if (!tt::checked_mul((size_t)n + 1u, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes) ||
        (n && !tt_poke_copy(out, s.data(), (size_t)n * 2)) || !tt_poke_copy(out + n, &nul, sizeof nul)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return n + 1;
}
static DWORD out_astr(const std::vector<WCHAR> &s, char *out, DWORD cch)
{
    size_t wneed = 0;
    std::vector<WCHAR> w;
    if (!tt::checked_add(s.size(), (size_t)1u, &wneed) || !tt::try_vec_grow(w, wneed)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (!s.empty()) w.assign(s.begin(), s.end());
    w.push_back(0);
    tt::A8 a8(w.data());   /* the ANSI code page (bug: UTF-8) */
    if (!a8.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    const char *a = a8.c_str();
    size_t alen = strlen(a);
    if (alen >= (size_t)UINT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD n = (DWORD)alen;
    if (!out || !cch) return n + 1;
    /* too small: Windows' conversion fills the buffer, then the call returns an empty string (1) */
    char nul = 0;
    if (n >= cch) {
        if (!tt_mem_writable(out, cch) || !tt_poke_copy(out, a, cch) || !tt_poke_copy(out, &nul, 1)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        return 1;
    }
    if (!tt_mem_writable(out, (size_t)n + 1u) || (n && !tt_poke_copy(out, a, n)) || !tt_poke_copy(out + n, &nul, 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return n + 1;
}
static bool probe_guest_blob(const BLOB *in, BLOB &out, std::vector<BYTE> &snap, bool *oom_out = nullptr)
{
    if (oom_out) *oom_out = false;
    if (!in) return false;
    if (!tt_peek_copy(&out, in, sizeof out)) return false;
    if (out.cbData) {
        if (!out.pbData || !tt_mem_readable(out.pbData, out.cbData)) return false;
        if (!tt::try_vec_grow(snap, out.cbData)) {
            if (oom_out) *oom_out = true;
            return false;
        }
        snap.resize(out.cbData);
        if (!tt_peek_copy(snap.data(), out.pbData, out.cbData)) return false;
        out.pbData = snap.data();
    } else {
        out.pbData = nullptr;
    }
    return true;
}
/* the name as text (cut to fit cap characters, see name_to_str); an unknown encoding type: no decoder
 * (ERROR_FILE_NOT_FOUND), a name that does not decode: the decoder's error (CRYPT_E_ASN1_EOD), the empty string */
static std::vector<WCHAR> name_text(DWORD enc, const BLOB *name, DWORD type, size_t cap = SIZE_MAX, bool *oom_out = nullptr)
{
    if (oom_out) *oom_out = false;
    if ((enc & 0xFFFF) != 1 /* X509_ASN_ENCODING */) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return {}; }
    DWORD err = 0;
    BLOB b{};
    std::vector<BYTE> snap;
    bool blob_oom = false;
    if (name && !probe_guest_blob(name, b, snap, &blob_oom)) {
        if (blob_oom && oom_out) *oom_out = true;
        tt_set_last_error(blob_oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
        return {};
    }
    std::vector<WCHAR> s = name ? name_to_str(b, type, cap, &err) : std::vector<WCHAR>();
    if (err == ERROR_NOT_ENOUGH_MEMORY && oom_out) *oom_out = true;
    tt_set_last_error(err);
    return s;
}
static WINAPI DWORD tt_CertNameToStrW(DWORD enc, const BLOB *name, DWORD type, WCHAR *out, DWORD cch)
{
    bool oom = false;
    std::vector<WCHAR> s = name_text(enc, name, type, out && cch ? cch - 1 : SIZE_MAX, &oom);
    if (oom) return 0;
    return out_wstr(s, out, cch);
}
static WINAPI DWORD tt_CertNameToStrA(DWORD enc, const BLOB *name, DWORD type, char *out, DWORD cch)
{
    bool oom = false;
    std::vector<WCHAR> s = name_text(enc, name, type, SIZE_MAX, &oom);
    if (oom) return 0;
    return out_astr(s, out, cch);
}
static WINAPI DWORD tt_CertRDNValueToStrW(DWORD type, const BLOB *v, WCHAR *out, DWORD cch)
{
    BLOB b{};
    std::vector<BYTE> snap;
    bool oom = false;
    if (v && !probe_guest_blob(v, b, snap, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
        return 0;
    }
    std::vector<WCHAR> s = v && type != 1 && type != 2 ? value_text(type, b, &oom) : std::vector<WCHAR>();
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (out && cch && s.size() >= cch) {
        WCHAR nul = 0;
        if (!tt_mem_writable(out, sizeof(WCHAR)) || !tt_poke_copy(out, &nul, sizeof nul)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return 1;
    }   /* too small: an empty string, unlike CertNameToStrW */
    return out_wstr(s, out, cch);
}
static WINAPI DWORD tt_CertRDNValueToStrA(DWORD type, const BLOB *v, char *out, DWORD cch)
{
    BLOB b{};
    std::vector<BYTE> snap;
    bool oom = false;
    if (v && !probe_guest_blob(v, b, snap, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
        return 0;
    }
    std::vector<WCHAR> s = v && type != 1 && type != 2 ? value_text(type, b, &oom) : std::vector<WCHAR>();
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    return out_astr(s, out, cch);
}

/* CertStrToName: "CN=x, O=\"a, b\"", OIDs ("OID.2.5.4.3=" or "2.5.4.3="), '+' joins attributes of one RDN */
namespace {
const char *oid_of_short_name(const std::vector<WCHAR> &k)
{
    std::vector<WCHAR> z = k; z.push_back(0);
    std::string s = w2u(z.data());
    static const struct { const char *n, *oid; } aliases[] = { { "ST", "2.5.4.8" }, { "Email", "1.2.840.113549.1.9.1" }, { "SN", "2.5.4.4" }, { "GN", "2.5.4.42" } };
    for (auto &a : aliases) if (!strcasecmp(a.n, s.c_str())) return a.oid;
    for (auto &r : oid_table) if (r.group == 5 && !strcasecmp(r.name, s.c_str())) return r.oid;
    return nullptr;
}
DWORD default_value_type(const char *oid)
{
    if (!strcmp(oid, "1.2.840.113549.1.9.1") || !strcmp(oid, "0.9.2342.19200300.100.1.25")) return 7;   /* E, DC: IA5 */
    if (!strcmp(oid, "2.5.4.6") || !strcmp(oid, "2.5.4.5")) return 4;                                  /* C, SERIALNUMBER: printable */
    return 0;
}
}
/* an unquoted "#" + hex digits value; shortcut: other "#" forms stay text, upgrade when Windows evidence shows them */
static bool hex_value(const std::vector<WCHAR> &val, std::vector<BYTE> &out)
{
    if (val.size() < 3 || val[0] != '#' || !(val.size() & 1)) return false;
    auto nib = [](WCHAR c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    for (size_t i = 1; i < val.size(); i += 2) {
        int h = nib(val[i]), l = nib(val[i + 1]);
        if (h < 0 || l < 0) return false;
        out.push_back((BYTE)(h << 4 | l));
    }
    return true;
}
static BOOL str_to_name(DWORD enc, const WCHAR *x500, DWORD type, BYTE *out, DWORD *len, const WCHAR **err_at)
{
    (void)enc;
    const WCHAR *nul_w = nullptr;
    if (err_at && (!tt_mem_writable(err_at, sizeof(*err_at)) || !tt_poke_copy(err_at, &nul_w, sizeof nul_w)))
        return fail(ERROR_INVALID_PARAMETER);
    if (!len || !tt_mem_writable(len, sizeof(*len))) return fail(ERROR_INVALID_PARAMETER);
    std::u16string x500_snap;
    if (x500) {
        bool oom = false;
        if (!tt_peek_guest_wstr(x500, x500_snap, false, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
    } else {
        x500 = (const WCHAR *)u"";   /* Win11 26100: a NULL string is the empty name */
    }
    const WCHAR *base = reinterpret_cast<const WCHAR *>(x500_snap.c_str());
    auto set_err_at = [&](const WCHAR *pos) {
        if (!err_at) return;
        const WCHAR *ep = x500 + (pos - base);
        (void)tt_poke_copy(err_at, &ep, sizeof ep);
    };
    DWORD fmt = type & 0xFFFF;
    if (fmt == STR_SIMPLE && *base) return fail(E_INVALIDARG_);   /* Win11 26100: CERT_SIMPLE_NAME_STR cannot be parsed back (but "" is an empty name) */
    struct item { std::string oid; std::vector<WCHAR> val; bool plus; bool quoted; };
    std::vector<item> items;
    const WCHAR *p = base;
    auto is_sep = [&](WCHAR c) {
        if (type & STR_SEMICOLON) return c == ';';
        if (type & STR_COMMA) return c == ',';
        if (type & STR_CRLF) return c == '\r' || c == '\n';
        return c == ',' || c == ';';
    };
    bool plus_next = false;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;   /* a second separator ("CN=a,,O=b") is an empty key: an error there */
        if (!*p) break;
        const WCHAR *ks = p;
        std::vector<WCHAR> key;
        while (*p && *p != '=' && !is_sep(*p) && *p != '+') key.push_back(*p++);
        while (!key.empty() && key.back() == ' ') key.pop_back();
        std::string oid;
        if (*p != '=') {
            set_err_at(ks);
            return fail(E_INVALID_X500);
        } else {
            p++;
            std::vector<WCHAR> z = key; z.push_back(0);
            std::string k = w2u(z.data());
            if (!strncasecmp(k.c_str(), "OID.", 4)) k = k.substr(4);
            if (!k.empty() && isdigit((unsigned char)k[0])) oid = k;
            else if (const char *o = oid_of_short_name(key)) oid = o;
            else { set_err_at(ks); return fail(E_INVALID_X500); }
        }
        while (*p == ' ') p++;
        std::vector<WCHAR> val;
        bool quoted = *p == '"' && !(type & STR_NO_QUOTING);
        if (quoted) {
            const WCHAR *open = p++;
            for (;;) {
                if (!*p) { set_err_at(open); return fail(E_INVALID_X500); }   /* at the opening quote (Win11 26100) */
                if (*p == '"') { if (p[1] == '"') { val.push_back('"'); p += 2; continue; } p++; break; }
                val.push_back(*p++);
            }
            while (*p == ' ') p++;
        } else {
            while (*p && !is_sep(*p) && !(*p == '+' && !(type & STR_NO_PLUS))) val.push_back(*p++);
            while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.pop_back();
        }
        items.push_back({ oid, val, plus_next, quoted });
        plus_next = false;
        if (*p == '+' && !(type & STR_NO_PLUS)) { plus_next = true; p++; }
        else if (*p && is_sep(*p)) p++;
        else if (*p) { set_err_at(p); return fail(E_INVALID_X500); }
    }
    if ((enc & 0xFFFF) != 1 /* X509_ASN_ENCODING */) return fail(ERROR_FILE_NOT_FOUND);   /* no encoder (checked after parsing) */
    /* encode: one RDN per item unless joined with '+'; the value type: printable when it fits */
    std::vector<std::vector<item>> rdns;
    for (auto &it : items) { if (it.plus && !rdns.empty()) rdns.back().push_back(it); else rdns.push_back({ it }); }
    if (type & STR_REVERSE) std::reverse(rdns.begin(), rdns.end());
    std::vector<BYTE> seq;
    for (auto &r : rdns) {
        std::vector<std::vector<BYTE>> atvs;
        for (auto &it : r) {
            std::vector<BYTE> ob;
            if (!oid_encode(it.oid.c_str(), ob)) return fail(E_ASN1_BADARGS);
            std::vector<BYTE> v = der_wrap(T_OID, ob);
            std::vector<BYTE> raw;
            if (!it.quoted && hex_value(it.val, raw)) {   /* "#0403..": the bytes as an OCTET STRING (Win11 26100) */
                append(v, der_wrap(T_OCTETS, raw));
                atvs.push_back(der_wrap(T_SEQ, v));
                continue;
            }
            DWORD vt = default_value_type(it.oid.c_str());
            bool printable = true, ascii = true;
            for (WCHAR c : it.val) { if (!printable_ch(c)) printable = false; if (c > 0x7F) ascii = false; }
            if (vt == 4 && !printable) vt = 0;
            if (vt == 7 && !ascii) vt = 0;
            if (!vt) vt = printable ? 4 : (type & STR_ENABLE_UTF8) || (type & STR_FORCE_UTF8_DIR) ? 13 : (type & STR_ENABLE_T61) && ascii ? 5 : 12;
            BLOB b = { (DWORD)(it.val.size() * 2), (BYTE *)it.val.data() };
            ectx c;
            if (!e_unicode_value(c, vt, b, v)) return fail(c.err);
            atvs.push_back(der_wrap(T_SEQ, v));
        }
        sort_set(atvs, seq);
    }
    std::vector<BYTE> o = der_wrap(T_SEQ, seq);
    if (!put_bytes(o.data(), o.size(), out, len)) return FALSE;
    tt_set_last_error(0);   /* Windows clears the last error on success */
    return TRUE;
}
static WINAPI BOOL tt_CertStrToNameW(DWORD enc, const WCHAR *x500, DWORD type, void *res, BYTE *out, DWORD *len, const WCHAR **err)
{
    (void)res;
    return str_to_name(enc, x500, type, out, len, err);
}
static WINAPI BOOL tt_CertStrToNameA(DWORD enc, const char *x500, DWORD type, void *res, BYTE *out, DWORD *len, const char **err)
{
    (void)res;
    const char *nul_p = nullptr;
    if (err && (!tt_mem_writable(err, sizeof(*err)) || !tt_poke_copy(err, &nul_p, sizeof nul_p)))
        return fail(ERROR_INVALID_PARAMETER);
    if (!x500) {
        DWORD z = 0;
        if (len && tt_mem_writable(len, sizeof(*len))) (void)tt_poke(len, z);
        return FALSE;
    }
    std::string x500_a;
    bool oom = false;
    if (!tt_peek_guest_astr(x500, x500_a, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
    if (x500_a.size() > (size_t)INT_MAX) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::A16 w(x500_a.c_str());   /* the ANSI code page (bug: UTF-8) */
    if (!w.c_str()) return fail(ERROR_NOT_ENOUGH_MEMORY);
    const WCHAR *e = nullptr;
    BOOL r = str_to_name(enc, w.c_str(), type, out, len, &e);
    if (!r && err && e && e >= w.c_str()) {   /* map the error position back to the narrow string */
        size_t off_w = (size_t)(e - w.c_str());
        const char *ep = x500;
        if (off_w <= (size_t)INT_MAX) {
            tt::A8 pre(w.c_str(), (int)off_w);
            ep = x500 + strlen(pre.c_str() ? pre.c_str() : "");
        }
        (void)tt_poke_copy(err, &ep, sizeof ep);
    }
    return r;
}

/* CryptFormatObject: a readable form of common structures (CRYPT_FORMAT_STR_MULTI_LINE: one per line) */
static WINAPI BOOL tt_CryptFormatObject(DWORD enc, DWORD ftype, DWORD fstr, void *fstruct, const char *type, const BYTE *d, DWORD n, void *out, DWORD *len)
{
    (void)ftype; (void)fstruct;
    if (!len || !tt_mem_writable(len, sizeof(*len))) return fail(ERROR_INVALID_PARAMETER);
    if (n && (!d || !tt_mem_readable(d, n))) return fail(E_ACCESS_VIOLATION);
    std::string type_s;
    const char *safe_type = type;
    if ((uintptr_t)type >> 16) {
        bool oom = false;
        if (!tt_peek_guest_astr(type, type_s, false, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
        safe_type = type_s.c_str();
    }
    std::vector<WCHAR> s;
    bool multi = fstr & 1;
    DWORD err = 0;
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);   /* no formatter for any other encoding */
    const coder *cd = safe_type ? find_coder(safe_type) : nullptr;
    auto is = [&](std::initializer_list<int> ids) { for (int id : ids) if (cd && cd == find_coder(x509_type(id))) return true; return false; };
    /* Windows' structured formatters (key usage, AKI2, AIA, CRL dist points too) reject empty input */
    if (!n && is({12, 14, 15, 31, 32, 35, 36})) return fail(E_INVALIDARG_);
    /* CRYPT_FORMAT_STR_NO_HEX: no hex-dump fallback */
    if ((fstr & 0x10) && !is({12, 15, 36})) return fail(ERROR_FILE_NOT_FOUND);
    BYTE stack_snap[2048];
    std::unique_ptr<BYTE[]> heap_snap;
    const BYTE *src = d;
    if (n && is({12, 15, 36})) {
        BYTE *dst = stack_snap;
        if (n > sizeof stack_snap) {
            heap_snap.reset(new (std::nothrow) BYTE[n]);
            if (!heap_snap) return fail(ERROR_NOT_ENOUGH_MEMORY);
            dst = heap_snap.get();
        }
        if (!tt_peek_copy(dst, d, n)) return fail(E_ACCESS_VIOLATION);
        src = dst;
    }
    if (cd == find_coder(x509_type(12))) {
        ALT_INFO *a = (ALT_INFO *)decode_alloc(x509_type(12), src, n, &err);
        if (!a) return fail(err);
        for (DWORD i = 0; i < a->cAltEntry; i++) {
            if (i) append_str(s, multi ? "\r\n" : ", ");
            const ALT_ENTRY &e = a->rgAltEntry[i];
            const char *lbl = e.dwAltNameChoice == 3 ? "DNS Name=" : e.dwAltNameChoice == 2 ? "RFC822 Name=" : e.dwAltNameChoice == 7 ? "URL=" : e.dwAltNameChoice == 8 ? "IP Address=" : "Other Name=";
            append_str(s, lbl);
            if (e.dwAltNameChoice == 2 || e.dwAltNameChoice == 3 || e.dwAltNameChoice == 7) for (const WCHAR *w = e.pwsz; *w; w++) s.push_back(*w);
            else if (e.dwAltNameChoice == 8 && e.blob.cbData == 4) { char b[20]; snprintf(b, sizeof b, "%u.%u.%u.%u", e.blob.pbData[0], e.blob.pbData[1], e.blob.pbData[2], e.blob.pbData[3]); append_str(s, b); }
        }
        tt_heap_free(a);
    } else if (cd == find_coder(x509_type(36))) {
        USAGE *u = (USAGE *)decode_alloc(x509_type(36), src, n, &err);
        if (!u) return fail(err);
        pthread_once(&oid_once, oid_init);
        for (DWORD i = 0; i < u->cUsageIdentifier; i++) {
            if (i) append_str(s, multi ? "\r\n" : ", ");
            const OID_INFO_ *oi = tt_CryptFindOIDInfo(1, u->rgpszUsageIdentifier[i], 7);
            if (oi) { for (const WCHAR *w = oi->pwszName; *w; w++) s.push_back(*w); append_str(s, " ("); }
            append_str(s, u->rgpszUsageIdentifier[i]);
            if (oi) s.push_back(')');
        }
        tt_heap_free(u);
    } else if (cd == find_coder(x509_type(15))) {
        BASIC2 *b = (BASIC2 *)decode_alloc(x509_type(15), src, n, &err);
        if (!b) return fail(err);
        append_str(s, b->fCA ? "Subject Type=CA" : "Subject Type=End Entity");
        append_str(s, multi ? "\r\n" : ", ");
        char x[48]; if (b->fPathLenConstraint) snprintf(x, sizeof x, "Path Length Constraint=%u", (unsigned)b->dwPathLenConstraint); else snprintf(x, sizeof x, "Path Length Constraint=None");
        append_str(s, x);
        tt_heap_free(b);
    } else {   /* anything else: hex bytes, as Windows does for unknown types */
        size_t chars = 0, need_chars = 0, need_bytes = 0;
        if (n) {
            if (!tt::checked_mul((size_t)n, (size_t)3, &chars)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            chars -= 1;
        }
        size_t extra = (multi && chars ? 2 : 0) + 1;
        if (!tt::checked_add(chars, extra, &need_chars) ||
            !tt::checked_mul(need_chars, sizeof(WCHAR), &need_bytes) ||
            need_bytes > UINT32_MAX)
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!out) { if (!tt_poke(len, (DWORD)need_bytes)) return fail(E_ACCESS_VIOLATION); return TRUE; }
        DWORD cap = 0;
        if (!tt_peek_copy(&cap, len, sizeof cap)) return fail(E_ACCESS_VIOLATION);
        if (cap < need_bytes) { if (!tt_poke(len, (DWORD)need_bytes)) return fail(E_ACCESS_VIOLATION); return fail(ERROR_MORE_DATA); }
        if (!tt_mem_writable(out, need_bytes)) return fail(E_ACCESS_VIOLATION);
        WCHAR *wbuf = (WCHAR *)malloc(need_bytes);
        if (!wbuf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        static const char hx[] = "0123456789abcdef";
        size_t pos = 0;
        BYTE chunk[256];
        for (DWORD off = 0; off < n; ) {
            DWORD take = n - off < sizeof(chunk) ? n - off : (DWORD)sizeof(chunk);
            if (!tt_peek_copy(chunk, d + off, take)) { free(wbuf); return fail(E_ACCESS_VIOLATION); }
            for (DWORD i = 0; i < take; i++) {
                if (off + i) wbuf[pos++] = ' ';
                wbuf[pos++] = (WCHAR)hx[chunk[i] >> 4];
                wbuf[pos++] = (WCHAR)hx[chunk[i] & 15];
            }
            off += take;
        }
        if (multi && chars) { wbuf[pos++] = '\r'; wbuf[pos++] = '\n'; }
        wbuf[pos++] = 0;
        bool ok = tt_poke_copy(out, wbuf, need_bytes);
        free(wbuf);
        if (!ok || !tt_poke(len, (DWORD)need_bytes)) return fail(E_ACCESS_VIOLATION);
        return TRUE;
    }
    if (multi && !s.empty()) append_str(s, "\r\n");
    s.push_back(0);
    return put_bytes(s.data(), s.size() * 2, out, len);
}


/* ================================================================== OID functions */
/* CryptInitOIDFunctionSet / CryptInstallOIDFunctionAddress / CryptGetOIDFunctionAddress /
 * CryptGetDefaultOIDFunctionAddress / CryptFreeOIDFunctionAddress: full refcounted HCRYPTOIDFUNCADDR
 * lifecycle + registry-backed OID function & default DLL registration */
namespace {
struct oid_func { DWORD enc; std::string oid; uintptr_t id; void *fn; HMODULE mod; };
struct oid_set { DWORD magic = 0x5344494F; std::string name; std::vector<oid_func> funcs; };
struct oid_func_addr {
    DWORD magic = 0x4144494F; /* 'OIDA' */
    int refs = 1;
    bool closed = false;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    HMODULE lib = nullptr;
    bool own_lib = false;
    std::vector<std::u16string> dll_list;
    size_t dll_idx = 0;
};
pthread_rwlock_t oid_lock = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t oid_reg_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<oid_set *> *oid_sets;
std::vector<oid_func_addr *> *oid_addrs;

oid_set *find_set(const char *name, bool create)
{
    {
        tt::SysvScopedRdLock l(oid_lock);
        if (oid_sets) for (oid_set *s : *oid_sets) if (s->name == name) return s;
    }
    if (!create) return nullptr;
    tt::SysvScopedWrLock l(oid_lock);
    if (!oid_sets) oid_sets = new (std::nothrow) std::vector<oid_set *>();
    if (!oid_sets) return nullptr;
    for (oid_set *s : *oid_sets) if (s->name == name) return s;   /* another thread made it meanwhile */
    oid_set *s = new (std::nothrow) oid_set();
    if (!s) return nullptr;
    size_t nlen = strlen(name);
    if (!tt::try_str_reserve(s->name, nlen) ||
        !tt::try_vec_grow(*oid_sets, oid_sets->size() + 1u)) {
        delete s;
        return nullptr;
    }
    s->name.assign(name, nlen);
    oid_sets->push_back(s);
    return s;
}
oid_set *as_oidset(void *h)
{
    if (!h) return nullptr;
    tt::SysvScopedRdLock l(oid_lock);
    if (!oid_sets) return nullptr;
    for (oid_set *s : *oid_sets) if (s == h && s->magic == 0x5344494F) return s;
    return nullptr;
}
oid_func_addr *alloc_func_addr(HMODULE lib, bool own_lib, int initial_refs = 1)
{
    auto *a = new (std::nothrow) oid_func_addr();
    if (!a) return nullptr;
    a->refs = initial_refs;
    a->lib = lib;
    a->own_lib = own_lib;
    tt::SysvScopedWrLock l(oid_lock);
    if (!oid_addrs) oid_addrs = new (std::nothrow) std::vector<oid_func_addr *>();
    if (!oid_addrs || !tt::try_vec_grow(*oid_addrs, oid_addrs->size() + 1u)) { delete a; return nullptr; }
    oid_addrs->push_back(a);
    return a;
}
oid_func_addr *acquire_func_addr(void *h)
{
    if (!h) return nullptr;
    tt::SysvScopedWrLock l(oid_lock);
    if (!oid_addrs) return nullptr;
    for (auto *a : *oid_addrs) {
        if (a == h && a->magic == 0x4144494F && !a->closed) {
            a->refs++;
            return a;
        }
    }
    return nullptr;
}
void release_func_addr_ref(oid_func_addr *a)
{
    if (!a) return;
    HMODULE lib_to_free = nullptr;
    oid_func_addr *to_delete = nullptr;
    {
        tt::SysvScopedWrLock l(oid_lock);
        if (--a->refs <= 0) {
            if (oid_addrs) {
                for (auto it = oid_addrs->begin(); it != oid_addrs->end(); ++it) {
                    if (*it == a) { oid_addrs->erase(it); break; }
                }
            }
            if (a->own_lib) lib_to_free = a->lib;
            a->magic = 0;
            to_delete = a;
        }
    }
    if (lib_to_free) {
        typedef BOOL (WINAPI *fl_t)(HMODULE);
        if (auto fl = (fl_t)TT_CACHED_BUILTIN("kernel32", "FreeLibrary")) fl(lib_to_free);
    }
    delete to_delete;
}
void *lookup_oid_func(oid_set *s, DWORD enc, const char *oid)
{
    if (!s) return nullptr;
    tt::SysvScopedRdLock l(oid_lock);
    uintptr_t id = (uintptr_t)oid;
    for (auto &f : s->funcs) {
        if (f.enc != enc) {
            if (!f.enc || !enc) continue;
            if ((f.enc & 0xFFFF) != (enc & 0xFFFF) && (f.enc & 0xFFFF0000) != (enc & 0xFFFF0000)) continue;
        }
        if (id >> 16 ? (!f.id && f.oid == oid) : f.id == id) return f.fn;
    }
    return nullptr;
}
std::string oid_reg_key(DWORD enc, const char *func, const char *oid)
{
    DWORD et = enc & 0xFFFFu;
    std::string oid_s;
    if ((uintptr_t)oid >> 16) oid_s = oid;
    else oid_s = "#" + std::to_string((unsigned)(uintptr_t)oid);
    return "Software\\Microsoft\\Cryptography\\OID\\EncodingType " + std::to_string(et) + "\\" + func + "\\" + oid_s;
}
std::string default_oid_reg_key(DWORD enc, const char *func)
{
    DWORD et = enc & 0xFFFFu;
    return "Software\\Microsoft\\Cryptography\\OID\\EncodingType " + std::to_string(et) + "\\" + func + "\\DEFAULT";
}
std::vector<std::u16string> read_default_dlls(DWORD enc, const char *func)
{
    std::vector<std::u16string> out;
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rq_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rc_t)(HANDLE);
    auto ropen = (ro_t)TT_CACHED_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rquery = (rq_t)TT_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
    auto rclose = (rc_t)TT_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return out;
    std::vector<WCHAR> wkey = u2w(default_oid_reg_key(enc, func));
    HANDLE hk = nullptr;
    if (ropen((HANDLE)(LONG_PTR)(int)0x80000002, wkey.data(), 0, 0x20019, &hk) != 0 || !hk) return out;
    DWORD type = 0, cb = 0;
    if (rquery(hk, (const WCHAR *)u"Dll", nullptr, &type, nullptr, &cb) == 0 && cb >= 2 && (type == 1 || type == 7)) {
        size_t wcnt = (size_t)(cb / 2) + 2;
        std::unique_ptr<WCHAR, decltype(&free)> buf((WCHAR *)calloc(wcnt, sizeof(WCHAR)), free);
        if (buf && rquery(hk, (const WCHAR *)u"Dll", nullptr, &type, (BYTE *)buf.get(), &cb) == 0) {
            const WCHAR *p = buf.get();
            const WCHAR *end = buf.get() + cb / 2;
            while (p < end && *p) {
                const WCHAR *q = p;
                while (q < end && *q) q++;
                if (q > p) out.emplace_back((const char16_t *)p, (size_t)(q - p));
                p = q + 1;
                if (type == 1) break;
            }
        }
    }
    rclose(hk);
    return out;
}
/* 0 or the error */
[[nodiscard]] DWORD write_default_dlls(DWORD enc, const char *func, const std::vector<std::u16string> &dlls)
{
    typedef LONG (WINAPI *rc_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *rs_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *rd_t)(HANDLE, const WCHAR *);
    typedef LONG (WINAPI *cl_t)(HANDLE);
    auto rcreate = (rc_t)TT_CACHED_BUILTIN("advapi32", "RegCreateKeyExW");
    auto rset = (rs_t)TT_CACHED_BUILTIN("advapi32", "RegSetValueExW");
    auto rdelv = (rd_t)TT_CACHED_BUILTIN("advapi32", "RegDeleteValueW");
    auto rclose = (cl_t)TT_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) return ERROR_CALL_NOT_IMPLEMENTED;
    std::vector<WCHAR> wkey = u2w(default_oid_reg_key(enc, func));
    HANDLE hk = nullptr;
    LONG rc = rcreate((HANDLE)(LONG_PTR)(int)0x80000002, wkey.data(), 0, nullptr, 0, 0x20006, nullptr, &hk, nullptr);
    if (rc != 0 || !hk) return (DWORD)rc;
    if (dlls.empty()) {
        if (rdelv) rc = rdelv(hk, (const WCHAR *)u"Dll");
        if (rc == ERROR_FILE_NOT_FOUND) rc = 0;
    } else {
        size_t total_w = 1;
        for (const auto &d : dlls) {
            if (!tt::checked_add(total_w, d.size(), &total_w) || !tt::checked_add(total_w, (size_t)1, &total_w)) {
                rclose(hk);
                return ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        size_t total_bytes = 0;
        if (!tt::checked_mul(total_w, sizeof(WCHAR), &total_bytes) || total_bytes > UINT32_MAX) {
            rclose(hk);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        std::vector<WCHAR> msz;
        if (!tt::try_vec_grow(msz, total_w)) {
            rclose(hk);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        for (const auto &d : dlls) {
            msz.insert(msz.end(), (const WCHAR *)d.data(), (const WCHAR *)(d.data() + d.size()));
            msz.push_back(0);
        }
        msz.push_back(0);
        rc = rset(hk, (const WCHAR *)u"Dll", 0, 7 /* REG_MULTI_SZ */, (const BYTE *)msz.data(), (DWORD)total_bytes);
    }
    rclose(hk);
    return (DWORD)rc;
}
bool load_func_from_dll(const WCHAR *dll, const char *func_name, HMODULE *lib_out, void **fn_out)
{
    typedef HMODULE (WINAPI *llw_t)(const WCHAR *);
    typedef void *(WINAPI *gpa_t)(HMODULE, const char *);
    typedef BOOL (WINAPI *fl_t)(HMODULE);
    auto llw = (llw_t)TT_CACHED_BUILTIN("kernel32", "LoadLibraryW");
    auto gpa = (gpa_t)TT_CACHED_BUILTIN("kernel32", "GetProcAddress");
    auto fl = (fl_t)TT_CACHED_BUILTIN("kernel32", "FreeLibrary");
    if (!llw || !gpa || !fl) return false;
    HMODULE m = llw(dll);
    if (!m) return false;
    void *fn = gpa(m, func_name);
    if (!fn) { fl(m); return false; }
    *lib_out = m;
    *fn_out = fn;
    return true;
}
}
struct OID_FUNC_ENTRY_ { const char *pszOID; void *pvFuncAddr; };
static WINAPI void *tt_CryptInitOIDFunctionSet(const char *name, DWORD flags)
{
    (void)flags;
    std::string name_s;
    if (!name || !tt_peek_guest_astr(name, name_s)) return (void *)(intptr_t)fail(E_INVALIDARG_);
    oid_set *s = find_set(name_s.c_str(), true);
    if (!s) return (void *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY);
    return s;
}
static WINAPI BOOL tt_CryptInstallOIDFunctionAddress(HMODULE mod, DWORD enc, const char *name, DWORD n, const OID_FUNC_ENTRY_ *entries, DWORD flags)
{
    std::string name_s;
    if (!name || !tt_peek_guest_astr(name, name_s) || name_s.empty()) return fail(E_INVALIDARG_);
    size_t entries_bytes = 0;
    if (n && (!entries || !tt::checked_mul((size_t)n, sizeof(OID_FUNC_ENTRY_), &entries_bytes) ||
              !tt_mem_readable(entries, entries_bytes)))
        return fail(E_INVALIDARG_);
    std::vector<oid_func> staged;
    if (n) {
        size_t staged_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(oid_func), &staged_bytes) || !tt::try_alloc_probe(staged_bytes))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        staged.reserve(n);
    }
    for (DWORD i = 0; i < n; i++) {
        OID_FUNC_ENTRY_ ent{};
        if (!tt_peek_copy(&ent, entries + i, sizeof ent)) return fail(E_INVALIDARG_);
        oid_func f{};
        f.enc = enc; f.fn = ent.pvFuncAddr; f.id = 0; f.mod = mod;
        if ((uintptr_t)ent.pszOID >> 16) {
            if (!tt_peek_guest_astr(ent.pszOID, f.oid)) return fail(E_INVALIDARG_);
        } else {
            f.id = (uintptr_t)ent.pszOID;
        }
        staged.push_back(std::move(f));
    }
    oid_set *s = find_set(name_s.c_str(), true);
    if (!s) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (flags & 1 /* CRYPT_INSTALL_OID_FUNC_BEFORE_FLAG */) std::reverse(staged.begin(), staged.end());
    tt::SysvScopedWrLock l(oid_lock);
    if (!staged.empty()) {
        size_t new_cnt = 0, new_bytes = 0;
        if (!tt::checked_add(s->funcs.size(), staged.size(), &new_cnt) ||
            !tt::checked_mul(new_cnt, sizeof(oid_func), &new_bytes))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (new_cnt > s->funcs.capacity()) {
            size_t grow_cnt = new_cnt, grow_bytes = new_bytes;
            if (s->funcs.capacity() <= SIZE_MAX / 2u && s->funcs.capacity() * 2u > grow_cnt) {
                size_t cand = s->funcs.capacity() * 2u, cand_bytes = 0;
                if (tt::checked_mul(cand, sizeof(oid_func), &cand_bytes) && tt::try_alloc_probe(cand_bytes)) {
                    grow_cnt = cand;
                    grow_bytes = cand_bytes;
                }
            }
            if (grow_cnt == new_cnt && !tt::try_alloc_probe(grow_bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            s->funcs.reserve(grow_cnt);
        }
        auto pos = (flags & 1 /* CRYPT_INSTALL_OID_FUNC_BEFORE_FLAG */) ? s->funcs.begin() : s->funcs.end();
        s->funcs.insert(pos, std::make_move_iterator(staged.begin()), std::make_move_iterator(staged.end()));
    }
    return TRUE;
}
static WINAPI BOOL tt_CryptGetOIDFunctionAddress(void *set, DWORD enc, const char *oid, DWORD flags, void **fn, void **hfunc)
{
    (void)flags;
    if (fn && tt_mem_writable(fn, sizeof(void *))) (void)tt_poke(fn, (void *)nullptr);
    if (hfunc && tt_mem_writable(hfunc, sizeof(void *))) (void)tt_poke(hfunc, (void *)nullptr);
    oid_set *s = as_oidset(set);
    if (!s || !fn || !tt_mem_writable(fn, sizeof(void *)) ||
        !hfunc || !tt_mem_writable(hfunc, sizeof(void *)))
        return fail(E_INVALIDARG_);
    auto publish_addr = [&](void *addr, oid_func_addr *ha) -> BOOL {
        if (!tt_poke(fn, addr) || !tt_poke(hfunc, (void *)ha)) {
            (void)tt_poke(fn, (void *)nullptr);
            release_func_addr_ref(ha);
            return fail(E_INVALIDARG_);
        }
        return TRUE;
    };
    if (!oid) return fail(ERROR_FILE_NOT_FOUND);
    std::string oid_s;
    const char *oid_key = oid;
    if (((uintptr_t)oid >> 16)) {
        if (!tt_peek_guest_astr(oid, oid_s)) return fail(E_INVALIDARG_);
        oid_key = oid_s.c_str();
    }
    void *f = lookup_oid_func(s, enc, oid_key);
    if (f) {
        oid_func_addr *ha = alloc_func_addr(nullptr, false);
        if (!ha) return fail(ERROR_NOT_ENOUGH_MEMORY);
        return publish_addr(f, ha);
    }
    /* Fallback: check registry-registered OID function DLL */
    std::string set_name;
    { tt::SysvScopedRdLock l(oid_lock); set_name = s->name; }
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rq_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rc_t)(HANDLE);
    auto ropen = (ro_t)TT_CACHED_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rquery = (rq_t)TT_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
    auto rclose = (rc_t)TT_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (ropen && rquery && rclose) {
        std::vector<WCHAR> wkey = u2w(oid_reg_key(enc, set_name.c_str(), oid_key));
        HANDLE hk = nullptr;
        if (ropen((HANDLE)(LONG_PTR)(int)0x80000002, wkey.data(), 0, 0x20019, &hk) == 0 && hk) {
            std::vector<WCHAR> dll_buf;
            DWORD type = 0, cb = 0;
            bool has_dll = false;
            if (rquery(hk, (const WCHAR *)u"Dll", nullptr, &type, nullptr, &cb) == 0 && (type == 1 || type == 2) && cb >= 2) {
                size_t wcnt = (size_t)(cb / 2) + 1;
                if (tt::try_vec_grow(dll_buf, wcnt)) {
                    dll_buf.assign(wcnt, 0);
                    if (rquery(hk, (const WCHAR *)u"Dll", nullptr, &type, (BYTE *)dll_buf.data(), &cb) == 0 &&
                        (type == 1 || type == 2) && dll_buf[0]) {
                        dll_buf[cb / 2 < dll_buf.size() ? cb / 2 : dll_buf.size() - 1] = 0;
                        has_dll = true;
                    }
                }
            }
            DWORD fcb = 0;
            std::string target_fn = set_name;
            if (rquery(hk, (const WCHAR *)u"FuncName", nullptr, &type, nullptr, &fcb) == 0 && type == 1 && fcb >= 2) {
                size_t wcnt = (size_t)(fcb / 2) + 1;
                std::vector<WCHAR> wfn;
                if (tt::try_vec_grow(wfn, wcnt)) {
                    wfn.assign(wcnt, 0);
                    if (rquery(hk, (const WCHAR *)u"FuncName", nullptr, &type, (BYTE *)wfn.data(), &fcb) == 0 && type == 1 && fcb >= 2) {
                        wfn[fcb / 2 < wfn.size() ? fcb / 2 : wfn.size() - 1] = 0;
                        target_fn = w2u(wfn.data());
                    }
                }
            }
            rclose(hk);
            if (has_dll) {
                HMODULE lib = nullptr;
                void *addr = nullptr;
                if (load_func_from_dll(dll_buf.data(), target_fn.c_str(), &lib, &addr)) {
                    oid_func_addr *ha = alloc_func_addr(lib, true);
                    if (!ha) {
                        if (lib) if (auto fl = (BOOL (WINAPI *)(HMODULE))TT_CACHED_BUILTIN("kernel32", "FreeLibrary")) fl(lib);
                        return fail(ERROR_NOT_ENOUGH_MEMORY);
                    }
                    return publish_addr(addr, ha);
                }
            }
        }
    }
    if (valid_encoding(enc) && (!set_name.compare("CryptDllEncodeObject") || !set_name.compare("CryptDllDecodeObject"))) {
        if (const WvtCoderPair *p = find_wvt_coder_pair(oid_key)) {
            const char *wvt = (set_name == "CryptDllEncodeObject") ? p->enc_name : p->dec_name;
            HMODULE lib = nullptr;
            void *addr = nullptr;
            if (load_func_from_dll((const WCHAR *)u"wintrust.dll", wvt, &lib, &addr)) {
                oid_func_addr *ha = alloc_func_addr(lib, true);
                if (!ha) {
                    if (lib) if (auto fl = (BOOL (WINAPI *)(HMODULE))TT_CACHED_BUILTIN("kernel32", "FreeLibrary")) fl(lib);
                    return fail(ERROR_NOT_ENOUGH_MEMORY);
                }
                return publish_addr(addr, ha);
            }
        }
    }
    return fail(ERROR_FILE_NOT_FOUND);
}
static WINAPI BOOL tt_CryptFreeOIDFunctionAddress(void *hfunc, DWORD flags)
{
    (void)flags;
    if (!hfunc) return TRUE;
    oid_func_addr *found = nullptr;
    {
        tt::SysvScopedWrLock l(oid_lock);
        if (oid_addrs) {
            for (auto *a : *oid_addrs) {
                if (a == hfunc && a->magic == 0x4144494F && !a->closed) {
                    a->closed = true;
                    found = a;
                    break;
                }
            }
        }
    }
    if (!found) return fail(E_INVALIDARG_);
    release_func_addr_ref(found);
    return TRUE;
}
static WINAPI BOOL tt_CryptGetDefaultOIDDllList(void *set, DWORD enc, WCHAR *list, DWORD *len)
{
    oid_set *s = as_oidset(set);
    if (!s || !len || !tt_mem_writable(len, sizeof(DWORD))) return fail(E_INVALIDARG_);
    std::string set_name;
    { tt::SysvScopedRdLock l(oid_lock); set_name = s->name; }
    std::vector<std::u16string> dlls;
    { tt::SysvScopedLock rl(oid_reg_lock); dlls = read_default_dlls(enc, set_name.c_str()); }
    size_t need_sz = 1; /* terminating NUL */
    for (const auto &d : dlls) {
        if (!tt::checked_add(need_sz, d.size(), &need_sz) || !tt::checked_add(need_sz, (size_t)1, &need_sz))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (need_sz > UINT32_MAX) return fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD need = (DWORD)need_sz;
    if (!list) {
        if (!tt_poke(len, need)) return fail(E_INVALIDARG_);
        return TRUE;
    }
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof cap)) return fail(E_INVALIDARG_);
    if (cap < need) {
        if (!tt_poke(len, need)) return fail(E_INVALIDARG_);
        return fail(ERROR_MORE_DATA);
    }
    size_t need_bytes = 0;
    if (!tt::checked_mul(need_sz, sizeof(WCHAR), &need_bytes) || !tt_mem_writable(list, need_bytes)) return fail(E_INVALIDARG_);
    WCHAR *p = list;
    WCHAR nul = 0;
    for (const auto &d : dlls) {
        if (!d.empty() && !tt_poke_copy(p, d.data(), d.size() * sizeof(WCHAR))) return fail(E_INVALIDARG_);
        p += d.size();
        if (!tt_poke_copy(p++, &nul, sizeof nul)) return fail(E_INVALIDARG_);
    }
    if (!tt_poke_copy(p, &nul, sizeof nul) || !tt_poke(len, need)) return fail(E_INVALIDARG_);
    return TRUE;
}
static WINAPI BOOL tt_CryptGetDefaultOIDFunctionAddress(void *set, DWORD enc, const WCHAR *dll, DWORD flags,
                                                        void **fn_out, void **hfunc_inout)
{
    (void)flags;
    oid_set *s = as_oidset(set);
    if (!s || !fn_out || !hfunc_inout || !tt_mem_writable(fn_out, sizeof(void *)) || !tt_mem_writable(hfunc_inout, sizeof(void *)))
        return fail(E_INVALIDARG_);
    if (!tt_poke(fn_out, (void *)nullptr)) return fail(E_INVALIDARG_);
    std::string set_name;
    { tt::SysvScopedRdLock l(oid_lock); set_name = s->name; }

    if (dll) {
        std::u16string dll_copy;
        bool oom = false;
        if (!tt_peek_guest_wstr(dll, dll_copy, false, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
        if (dll_copy.empty()) return fail(E_INVALIDARG_);
        if (!tt_poke(hfunc_inout, (void *)nullptr)) return fail(E_INVALIDARG_);
        HMODULE lib = nullptr;
        void *addr = nullptr;
        if (!load_func_from_dll((const WCHAR *)dll_copy.c_str(), set_name.c_str(), &lib, &addr)) return fail(ERROR_FILE_NOT_FOUND);
        oid_func_addr *ha = alloc_func_addr(lib, true);
        if (!ha) {
            if (lib) if (auto fl = (BOOL (WINAPI *)(HMODULE))TT_CACHED_BUILTIN("kernel32", "FreeLibrary")) fl(lib);
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (!tt_poke(fn_out, addr) || !tt_poke(hfunc_inout, (void *)ha)) {
            (void)tt_poke(fn_out, (void *)nullptr);
            release_func_addr_ref(ha);
            return fail(E_INVALIDARG_);
        }
        return TRUE;
    }

    void *hin = nullptr;
    if (!tt_peek_copy(&hin, hfunc_inout, sizeof hin)) return fail(E_INVALIDARG_);
    oid_func_addr *cur = nullptr;
    bool created = false;
    if (hin) {
        cur = acquire_func_addr(hin);
        if (!cur) return fail(E_INVALIDARG_);
    } else {
        std::vector<std::u16string> dlls;
        {
            tt::SysvScopedLock rl(oid_reg_lock);
            dlls = read_default_dlls(enc, set_name.c_str());
        }
        cur = alloc_func_addr(nullptr, false, 2 /* 1 caller + 1 in-flight */);
        if (!cur) return fail(ERROR_NOT_ENOUGH_MEMORY);
        cur->dll_list = std::move(dlls);
        cur->dll_idx = 0;
        created = true;
        if (!tt_poke(hfunc_inout, (void *)cur)) {
            tt_CryptFreeOIDFunctionAddress(cur, 0);
            release_func_addr_ref(cur);
            return fail(E_INVALIDARG_);
        }
    }

    /* Release previously loaded DLL from prior iteration outside locks */
    HMODULE prev = nullptr;
    {
        tt::SysvScopedLock cl(cur->mu);
        if (cur->own_lib && cur->lib) {
            prev = cur->lib;
            cur->lib = nullptr;
            cur->own_lib = false;
        }
    }
    if (prev) {
        typedef BOOL (WINAPI *fl_t)(HMODULE);
        if (auto fl = (fl_t)TT_CACHED_BUILTIN("kernel32", "FreeLibrary")) fl(prev);
    }

    for (;;) {
        std::u16string d;
        {
            tt::SysvScopedLock cl(cur->mu);
            if (cur->dll_idx >= cur->dll_list.size()) break;
            d = cur->dll_list[cur->dll_idx++];
        }
        HMODULE lib = nullptr;
        void *addr = nullptr;
        if (load_func_from_dll((const WCHAR *)d.c_str(), set_name.c_str(), &lib, &addr)) {
            HMODULE stale = nullptr;
            {
                tt::SysvScopedLock cl(cur->mu);
                if (cur->own_lib && cur->lib) stale = cur->lib;
                cur->lib = lib;
                cur->own_lib = true;
            }
            if (stale) {
                typedef BOOL (WINAPI *fl_t)(HMODULE);
                if (auto fl = (fl_t)TT_CACHED_BUILTIN("kernel32", "FreeLibrary")) fl(stale);
            }
            if (!tt_poke(fn_out, addr) || !tt_poke(hfunc_inout, (void *)cur)) {
                (void)tt_poke(fn_out, (void *)nullptr);
                if (created) {
                    (void)tt_poke(hfunc_inout, (void *)nullptr);
                    tt_CryptFreeOIDFunctionAddress(cur, 0);
                }
                release_func_addr_ref(cur);
                return fail(E_INVALIDARG_);
            }
            release_func_addr_ref(cur);
            return TRUE;
        }
    }
    tt_CryptFreeOIDFunctionAddress(cur, 0);
    release_func_addr_ref(cur);
    if (!tt_poke(hfunc_inout, (void *)nullptr)) return fail(E_INVALIDARG_);
    return fail(ERROR_FILE_NOT_FOUND);
}
static WINAPI BOOL tt_CryptRegisterDefaultOIDFunction(DWORD enc, const char *func, DWORD index, const WCHAR *dll)
{
    std::string func_s;
    if (!func || !tt_peek_guest_astr(func, func_s) || func_s.empty())
        return fail(E_INVALIDARG_);
    std::u16string target;
    bool oom = false;
    if (!dll || !tt_peek_guest_wstr(dll, target, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    if (target.empty()) return fail(E_INVALIDARG_);
    tt::SysvScopedLock rl(oid_reg_lock);
    std::vector<std::u16string> dlls = read_default_dlls(enc, func_s.c_str());
    for (const auto &d : dlls) {
        if (!cr::wicmp((const WCHAR *)d.c_str(), (const WCHAR *)target.c_str()))
            return fail(80 /* ERROR_FILE_EXISTS */);
    }
    if (!tt::try_vec_grow(dlls, dlls.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (index >= dlls.size()) dlls.push_back(std::move(target));
    else dlls.insert(dlls.begin() + (long)index, std::move(target));
    if (DWORD err = write_default_dlls(enc, func_s.c_str(), dlls)) return fail(err);
    return TRUE;
}
static WINAPI BOOL tt_CryptUnregisterDefaultOIDFunction(DWORD enc, const char *func, const WCHAR *dll)
{
    std::string func_s;
    if (!func || !tt_peek_guest_astr(func, func_s) || func_s.empty())
        return fail(E_INVALIDARG_);
    std::u16string target;
    bool oom = false;
    if (!dll || !tt_peek_guest_wstr(dll, target, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    if (target.empty()) return fail(E_INVALIDARG_);
    tt::SysvScopedLock rl(oid_reg_lock);
    std::vector<std::u16string> dlls = read_default_dlls(enc, func_s.c_str());
    bool found = false;
    for (auto it = dlls.begin(); it != dlls.end(); ++it) {
        if (!cr::wicmp((const WCHAR *)it->c_str(), (const WCHAR *)target.c_str())) {
            dlls.erase(it);
            found = true;
            break;
        }
    }
    if (!found) return fail(ERROR_FILE_NOT_FOUND);
    if (DWORD err = write_default_dlls(enc, func_s.c_str(), dlls)) return fail(err);
    return TRUE;
}
static WINAPI BOOL tt_CryptRegisterOIDFunction(DWORD enc, const char *name, const char *oid, const WCHAR *dll, const char *fn)
{
    if (!name) return TRUE;
    if (!oid) return fail(E_INVALIDARG_);
    std::string name_s, oid_s, fn_s;
    if (!tt_peek_guest_astr(name, name_s)) return fail(E_INVALIDARG_);
    const char *oid_key = oid;
    if (((uintptr_t)oid >> 16)) {
        if (!tt_peek_guest_astr(oid, oid_s)) return fail(E_INVALIDARG_);
        oid_key = oid_s.c_str();
    }
    std::u16string wdll;
    if (dll) {
        bool oom = false;
        if (!tt_peek_guest_wstr(dll, wdll, false, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    }
    if (fn && !tt_peek_guest_astr(fn, fn_s)) return fail(E_INVALIDARG_);
    if (name_s.empty()) return TRUE;
    tt::RegSet reg;
    LONG rc = reg.open((HANDLE)(LONG_PTR)(int)0x80000002, u2w(oid_reg_key(enc, name_s.c_str(), oid_key)));
    if (dll && !rc) {
        size_t wbytes = 0;
        if (!tt::checked_add(wdll.size(), (size_t)1, &wbytes) ||
            !tt::checked_mul(wbytes, sizeof(WCHAR), &wbytes) || wbytes > UINT32_MAX)
            rc = ERROR_NOT_ENOUGH_MEMORY;
        else
            rc = reg.set(u"Dll", 1, wdll.c_str(), (DWORD)wbytes);
    }
    if (fn && !rc) {
        std::vector<WCHAR> wfn = u2w(fn_s);
        rc = reg.set(u"FuncName", 1, wfn.data(), wfn.size() * 2);
    }
    if (!rc) return TRUE;
    reg.undo();
    return fail((DWORD)rc);
}
static WINAPI BOOL tt_CryptUnregisterOIDFunction(DWORD enc, const char *name, const char *oid)
{
    std::string name_s, oid_s;
    if (!name || !oid || !tt_peek_guest_astr(name, name_s)) return fail(E_INVALIDARG_);
    const char *oid_key = oid;
    if (((uintptr_t)oid >> 16)) {
        if (!tt_peek_guest_astr(oid, oid_s)) return fail(E_INVALIDARG_);
        oid_key = oid_s.c_str();
    }
    if (name_s.empty()) return TRUE;
    typedef LONG (WINAPI *rd_t)(HANDLE, const WCHAR *);
    auto rdel = (rd_t)TT_CACHED_BUILTIN("advapi32", "RegDeleteKeyW");
    if (!rdel) return fail(ERROR_FILE_NOT_FOUND);
    std::vector<WCHAR> wkey = u2w(oid_reg_key(enc, name_s.c_str(), oid_key));
    LONG rc = rdel((HANDLE)(LONG_PTR)(int)0x80000002, wkey.data());
    if (rc != 0) return fail((DWORD)rc);
    return TRUE;
}
static WINAPI BOOL tt_CryptGetOIDFunctionValue(DWORD enc, const char *func, const char *oid, const WCHAR *val_name,
                                              DWORD *val_type, BYTE *val_data, DWORD *cb_data)
{
    if (!func || !oid || !val_name) return fail(E_INVALIDARG_);
    std::string func_s, oid_s;
    std::u16string val_w;
    if (!tt_peek_guest_astr(func, func_s) || !tt_peek_guest_wstr(val_name, val_w))
        return fail(ERROR_INVALID_PARAMETER);
    if (val_type && !tt_mem_writable(val_type, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    if (cb_data && !tt_mem_writable(cb_data, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    const char *oid_key = oid;
    if (((uintptr_t)oid >> 16)) {
        if (!tt_peek_guest_astr(oid, oid_s)) return fail(ERROR_INVALID_PARAMETER);
        oid_key = oid_s.c_str();
    }
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rq_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rc_t)(HANDLE);
    auto ropen = (ro_t)TT_CACHED_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rquery = (rq_t)TT_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
    auto rclose = (rc_t)TT_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return fail(ERROR_FILE_NOT_FOUND);
    std::vector<WCHAR> wkey = u2w(oid_reg_key(enc, func_s.c_str(), oid_key));
    HANDLE hk = nullptr;
    LONG rc = ropen((HANDLE)(LONG_PTR)(int)0x80000002, wkey.data(), 0, 0x20019, &hk);
    if (rc != 0 || !hk) return fail((DWORD)rc);
    rc = rquery(hk, reinterpret_cast<const WCHAR *>(val_w.c_str()), nullptr, val_type, val_data, cb_data);
    rclose(hk);
    if (rc != 0) return fail((DWORD)rc);
    return TRUE;
}
static WINAPI BOOL tt_CryptSetOIDFunctionValue(DWORD enc, const char *func, const char *oid, const WCHAR *val_name,
                                              DWORD val_type, const BYTE *val_data, DWORD cb_data)
{
    if (!func || !oid || !val_name) return fail(E_INVALIDARG_);
    std::string func_s, oid_s;
    std::u16string val_w;
    if (!tt_peek_guest_astr(func, func_s) || !tt_peek_guest_wstr(val_name, val_w))
        return fail(ERROR_INVALID_PARAMETER);
    if (cb_data > 0 && (!val_data || !tt_mem_readable(val_data, cb_data)))
        return fail(998 /* ERROR_NOACCESS */);
    const char *oid_key = oid;
    if (((uintptr_t)oid >> 16)) {
        if (!tt_peek_guest_astr(oid, oid_s)) return fail(ERROR_INVALID_PARAMETER);
        oid_key = oid_s.c_str();
    }
    if (func_s.empty()) return TRUE;
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rs_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *rd_t)(HANDLE, const WCHAR *);
    typedef LONG (WINAPI *rc_t)(HANDLE);
    auto ropen = (ro_t)TT_CACHED_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rset = (rs_t)TT_CACHED_BUILTIN("advapi32", "RegSetValueExW");
    auto rdelv = (rd_t)TT_CACHED_BUILTIN("advapi32", "RegDeleteValueW");
    auto rclose = (rc_t)TT_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (!ropen || !rset || !rclose) return fail(ERROR_FILE_NOT_FOUND);
    std::vector<WCHAR> wkey = u2w(oid_reg_key(enc, func_s.c_str(), oid_key));
    HANDLE hk = nullptr;
    LONG rc = ropen((HANDLE)(LONG_PTR)(int)0x80000002, wkey.data(), 0, 0x20006, &hk);
    if (rc != 0 || !hk) return fail((DWORD)rc);
    if (!val_data && cb_data == 0 && rdelv) rc = rdelv(hk, reinterpret_cast<const WCHAR *>(val_w.c_str()));
    else rc = rset(hk, reinterpret_cast<const WCHAR *>(val_w.c_str()), 0, val_type, val_data, cb_data);
    rclose(hk);
    if (rc != 0) return fail((DWORD)rc);
    return TRUE;
}
namespace cr {
/* an encoder/decoder a program installed (CryptDllEncodeObjectEx etc.) */
void *installed_coder(const char *set, DWORD enc, const char *type) { return lookup_oid_func(find_set(set, false), enc, type); }
}

/* ---- CryptMem* ---- */
static WINAPI void *tt_CryptMemAlloc(ULONG n) { return tt_local_alloc(n ? n : 1, false); }
static WINAPI void *tt_CryptMemRealloc(void *p, ULONG n)
{
    if (!p) return tt_CryptMemAlloc(n);
    return tt_LocalReAlloc(p, n ? n : 1, 2 /* LMEM_MOVEABLE */);
}
static WINAPI void tt_CryptMemFree(void *p) { if (p) tt_heap_free(p); }

TT_EXPORTS("crypt32", crypt32_asn1,
    TT_X(CryptEncodeObjectEx), TT_X(CryptEncodeObject), TT_X(CryptDecodeObjectEx), TT_X(CryptDecodeObject),
    TT_X(CryptFindOIDInfo), TT_X(CryptEnumOIDInfo), TT_X(CryptRegisterOIDInfo), TT_X(CryptUnregisterOIDInfo),
    TT_X(CryptFindLocalizedName),
    TT_X(CertAlgIdToOID), TT_X(CertOIDToAlgId), TT_X(CertNameToStrW), TT_X(CertNameToStrA), TT_X(CertRDNValueToStrW), TT_X(CertRDNValueToStrA),
    TT_X(CertStrToNameW), TT_X(CertStrToNameA), TT_X(CryptFormatObject), TT_X(CryptMemAlloc), TT_X(CryptMemRealloc), TT_X(CryptMemFree),
    TT_X(CryptInitOIDFunctionSet), TT_X(CryptInstallOIDFunctionAddress), TT_X(CryptGetOIDFunctionAddress), TT_X(CryptFreeOIDFunctionAddress),
    TT_X(CryptGetDefaultOIDFunctionAddress), TT_X(CryptGetDefaultOIDDllList),
    TT_X(CryptRegisterDefaultOIDFunction), TT_X(CryptUnregisterDefaultOIDFunction),
    TT_X(CryptRegisterOIDFunction), TT_X(CryptUnregisterOIDFunction),
    TT_X(CryptGetOIDFunctionValue), TT_X(CryptSetOIDFunctionValue))
