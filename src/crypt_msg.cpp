/*
 * crypt32 messages and objects: PKCS#7 messages (CryptMsg*), CryptQueryObject, Authenticode
 * (WinVerifyTrust), base64/hex strings (CryptBinaryToString, CryptStringToBinary), DPAPI.
 */
#include "crypt_int.h"
#include "util/close_error.h"
#include "util/endian.h"
#include "util/handle_rights.h"
#include "util/fd_io.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/fd_sync.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/guid.h"
#include "util/base64.h"
#include "util/random.h"
#include "util/try_alloc.h"
#include "msi.h"
#include <algorithm>
#include <errno.h>
#include <new>
#include <string_view>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/rsa.h>
#include <openssl/ts.h>
#include <openssl/x509v3.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

using namespace cr;

namespace {
int asn1_len(const ASN1_STRING *a)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return (int)ASN1_STRING_get_length(a);
#else
    return ASN1_STRING_length(a);
#endif
}
typedef BLOB BLOB_;
typedef CERT_INFO CERT_INFO_;
typedef ALGID ALGID_;
typedef cr::GUID_ GUID;
std::string wstr8(const WCHAR *w) { return w2u(w); }
}

/* ---- base64 / hex strings ---- */
namespace {
bool to_base64_try(const BYTE *d, DWORD n, bool wrap, bool cr, bool eol_end, bool uri, tt::TryBuf &o)
{
    char chunk[1024];
    size_t pos = 0;
    auto flush = [&]() -> bool {
        if (!pos) return true;
        bool ok = o.append(chunk, pos);
        pos = 0;
        return ok;
    };
    auto putc_ch = [&](char c) -> bool {
        if (pos == sizeof(chunk) && !flush()) return false;
        chunk[pos++] = c;
        return true;
    };
    auto b64_ch = [&](unsigned idx) -> char {
        char c = TT_BASE64_TABLE[idx];
        if (uri) { if (c == '+') return '-'; if (c == '/') return '_'; }
        return c;
    };
    int col = 0;
    for (size_t i = 0; i < (size_t)n; i += 3) {
        uint32_t v = (uint32_t)d[i] << 16 | (i + 1 < (size_t)n ? (uint32_t)d[i + 1] << 8 : 0) | (i + 2 < (size_t)n ? d[i + 2] : 0);
        if (!putc_ch(b64_ch(v >> 18)) || !putc_ch(b64_ch((v >> 12) & 63))) return false;
        if (i + 1 < (size_t)n) { if (!putc_ch(b64_ch((v >> 6) & 63))) return false; }
        else if (!uri && !putc_ch('=')) return false;
        if (i + 2 < (size_t)n) { if (!putc_ch(b64_ch(v & 63))) return false; }
        else if (!uri && !putc_ch('=')) return false;
        if (wrap && (col += 4) == 64) {
            if (cr && !putc_ch('\r')) return false;
            if (!putc_ch('\n')) return false;
            col = 0;
        }
    }
    if (eol_end && (!wrap || col || n == 0)) {
        if (cr && !putc_ch('\r')) return false;
        if (!putc_ch('\n')) return false;
    }
    return flush();
}
/* stop_at_junk: CRYPT_STRING_BASE64 ends the data at a foreign character after whole 4-character groups (Win11 26100) */
bool from_base64(const char *s, size_t n, tt::TryBuf &out, bool &oom, bool stop_at_junk = false, bool uri = false, bool strict = false, bool *had_pad = nullptr)
{
    if (had_pad) *had_pad = false;
    unsigned char chunk[1024];
    size_t cpos = 0;
    auto flush = [&]() -> bool {
        if (!cpos) return true;
        if (!out.append(chunk, cpos)) { oom = true; return false; }
        cpos = 0;
        return true;
    };
    auto putb = [&](unsigned char b) -> bool {
        if (cpos == sizeof(chunk) && !flush()) return false;
        chunk[cpos++] = b;
        return true;
    };
    uint32_t acc = 0; int bits = 0, grp = 0;
    size_t i = 0;
    while (i < n) {
        char c = s[i++];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=') {
            if (grp == 0) {
                if (strict) {
                    int eqs = 1;
                    while (i < n) {
                        char c2 = s[i++];
                        if (c2 == '\r' || c2 == '\n' || c2 == ' ' || c2 == '\t') continue;
                        if (c2 != '=' || ++eqs > 3) return false;
                    }
                }
                if (had_pad) *had_pad = true;
                return flush();
            }
            int need = 4 - grp, eqs = 1;
            while (eqs < need && i < n) {
                char c2 = s[i++];
                if (c2 == '\r' || c2 == '\n' || c2 == ' ' || c2 == '\t') continue;
                if (c2 != '=') return false;
                eqs++;
            }
            if (eqs < need) return false;
            if (strict) {
                while (i < n) {
                    char c2 = s[i++];
                    if (c2 != '\r' && c2 != '\n' && c2 != ' ' && c2 != '\t') return false;
                }
            }
            if (grp == 1 && !putb((unsigned char)(((acc << 2) | 4u) & 0xFF))) return false;
            if (had_pad) *had_pad = true;
            return flush();
        }
        if (uri) {
            if (c == '-') c = '+';
            else if (c == '_') c = '/';
            else if (c == '+' || c == '/') return false;
        }
        int val = tt_base64_val((unsigned char)c);
        if (val < 0) return stop_at_junk && grp == 0 && (out.size() + cpos) > 0 && flush();
        acc = (acc << 6) | (uint32_t)val;
        bits += 6;
        grp = (grp + 1) & 3;
        if (bits >= 8) {
            bits -= 8;
            if (!putb((unsigned char)((acc >> bits) & 0xFF))) return false;
        }
    }
    if (grp == 1 && !putb((unsigned char)(((acc << 2) | 4u) & 0xFF))) return false;
    return flush();
}
bool find_pem(const char *s, size_t n, size_t *body_off, size_t *body_len, DWORD *skip_out)
{
    std::string_view sv(s, n);
    size_t b = sv.find("-----BEGIN ");
    if (b == std::string_view::npos) return false;
    size_t b_end = sv.find("-----", b + 11);
    if (b_end == std::string_view::npos) return false;
    size_t start = b_end + 5;
    size_t e = sv.find("-----END ", start);
    if (e == std::string_view::npos) return false;
    size_t e_end = sv.find("-----", e + 9);
    if (e_end == std::string_view::npos) return false;
    *body_off = start;
    *body_len = e - start;
    if (skip_out) *skip_out = b > (size_t)UINT32_MAX ? UINT32_MAX : (DWORD)b;
    return true;
}
BOOL encode_string(const BYTE *d, DWORD n, DWORD flags, tt::TryBuf &o)
{
    DWORD type = flags & 0xffff;
    bool nocrlf = (flags & 0x40000000) != 0, nocr = (flags & 0x80000000) != 0;
    const char *eol = nocrlf ? "" : (nocr ? "\n" : "\r\n");
    size_t eol_len = strlen(eol);
    bool wrap = !nocrlf;
    bool eol_end = !nocrlf;
    auto app = [&](const char *s, size_t l) -> bool { return o.append(s, l); };
    auto apps = [&](const char *s) -> bool { return o.append(s, strlen(s)); };
    auto oom = [&]() -> BOOL { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; };
    switch (type) {
    case 0:
        if ((((uint64_t)n + 2u) / 3u) * 4u >= (uint64_t)UINT32_MAX) return oom();
        if (!apps("-----BEGIN CERTIFICATE-----") || !app(eol, eol_len) ||
            !to_base64_try(d, n, wrap, !nocr, eol_end, false, o) ||
            !apps("-----END CERTIFICATE-----") || !app(eol, eol_len)) return oom();
        break;
    case 1:
        if ((((uint64_t)n + 2u) / 3u) * 4u >= (uint64_t)UINT32_MAX) return oom();
        if (!to_base64_try(d, n, wrap, !nocr, eol_end, false, o)) return oom();
        break;
    case 0xd:   /* CRYPT_STRING_BASE64URI: RFC 4648 base64url, without padding */
        if ((((uint64_t)n + 2u) / 3u) * 4u >= (uint64_t)UINT32_MAX) return oom();
        if (!to_base64_try(d, n, wrap, !nocr, eol_end, true, o)) return oom();
        break;
    case 3:
        if ((((uint64_t)n + 2u) / 3u) * 4u >= (uint64_t)UINT32_MAX) return oom();
        if (!apps("-----BEGIN NEW CERTIFICATE REQUEST-----") || !app(eol, eol_len) ||
            !to_base64_try(d, n, wrap, !nocr, eol_end, false, o) ||
            !apps("-----END NEW CERTIFICATE REQUEST-----") || !app(eol, eol_len)) return oom();
        break;
    case 9:
        if ((((uint64_t)n + 2u) / 3u) * 4u >= (uint64_t)UINT32_MAX) return oom();
        if (!apps("-----BEGIN X509 CRL-----") || !app(eol, eol_len) ||
            !to_base64_try(d, n, wrap, !nocr, eol_end, false, o) ||
            !apps("-----END X509 CRL-----") || !app(eol, eol_len)) return oom();
        break;
    case 0xc: {
        if ((uint64_t)n * 2u + eol_len >= (uint64_t)UINT32_MAX) return oom();
        static const char hx[] = "0123456789abcdef";
        char chunk[1024]; size_t pos = 0;
        for (size_t i = 0; i < (size_t)n; i++) {
            if (pos + 2 > sizeof(chunk)) { if (!app(chunk, pos)) return oom(); pos = 0; }
            chunk[pos++] = hx[d[i] >> 4]; chunk[pos++] = hx[d[i] & 15];
        }
        if ((pos && !app(chunk, pos)) || !app(eol, eol_len)) return oom();
        break;
    }
    case 4: {
        if ((uint64_t)n * 2u >= (uint64_t)UINT32_MAX) return oom();
        static const char hx[] = "0123456789abcdef";
        char chunk[1024]; size_t pos = 0;
        for (size_t i = 0; i < (size_t)n; i++) {
            if (pos + 6 > sizeof(chunk)) { if (!app(chunk, pos)) return oom(); pos = 0; }
            chunk[pos++] = hx[d[i] >> 4]; chunk[pos++] = hx[d[i] & 15];
            if (i + 1 < (size_t)n) {
                if (!nocrlf && (i + 1) % 16 == 0) { if (!nocr) chunk[pos++] = '\r'; chunk[pos++] = '\n'; }
                else if (!nocrlf && (i + 1) % 8 == 0) { chunk[pos++] = ' '; chunk[pos++] = ' '; }
                else chunk[pos++] = ' ';
            }
        }
        if ((pos && !app(chunk, pos)) || (!nocrlf && !app(eol, eol_len))) return oom();
        break;
    }
    case 5: case 0xa: case 0xb: {
        bool has_addr = (type == 0xa || type == 0xb);
        bool has_ascii = (type == 5 || type == 0xb);
        char line[128];
        for (size_t row = 0; row < n; row += 16) {
            size_t pos = 0;
            DWORD cnt = (DWORD)std::min<size_t>(16u, (size_t)n - row);
            if (has_addr) pos += (size_t)snprintf(line + pos, sizeof(line) - pos, "%04x\t", (unsigned)row);
            for (DWORD j = 0; j < cnt; j++) {
                pos += (size_t)snprintf(line + pos, sizeof(line) - pos, "%02x", d[row + j]);
                if (j + 1 < cnt) {
                    if (j == 7) { line[pos++] = ' '; line[pos++] = ' '; }
                    else line[pos++] = ' ';
                }
            }
            if (has_ascii) {
                for (DWORD j = cnt; j < 16; j++) {
                    if (j == 8) { memcpy(line + pos, "    ", 4); pos += 4; }
                    else { memcpy(line + pos, "   ", 3); pos += 3; }
                }
                memcpy(line + pos, "   ", 3); pos += 3;
                for (DWORD j = 0; j < cnt; j++) {
                    BYTE ch = d[row + j];
                    line[pos++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
                }
            }
            memcpy(line + pos, eol, eol_len); pos += eol_len;
            if (!app(line, pos)) return oom();
        }
        if (n == 0 && !app(eol, eol_len)) return oom();
        break;
    }
    case 2: if (!o.append(d, n)) return oom(); break;
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (o.size() >= (size_t)UINT32_MAX) return oom();
    return TRUE;
}
inline bool is_hex_sep(unsigned char c) { return c == '-' || c == ',' || c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
inline int hex_val(unsigned char c) { return tt_hex_val(c); }
BOOL decode_hex_direct(const char *s, size_t len, bool wide, DWORD type, BYTE *out, DWORD cap, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (skip) *skip = 0;
    if (used) *used = 0;
    size_t pos = 0;
    auto next_ch = [&]() -> int {
        if (pos >= len) return 0;
        unsigned char c = (unsigned char)s[pos++];
        return c ? (int)c : 0xFFFF;
    };
    int c = next_ch();
    while (c && c != 0xFFFF && is_hex_sep((unsigned char)c)) c = next_ch();
    size_t byte_idx = 0;
    int d1;
    while (c > 0 && c < 256 && (d1 = hex_val((unsigned char)c)) >= 0) {
        int c2 = next_ch();
        int d2 = (c2 > 0 && c2 < 256) ? hex_val((unsigned char)c2) : -1;
        if (d2 < 0) {
            if (!out) *cb = 0;
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        if (byte_idx == (size_t)UINT32_MAX) {
            if (!out) *cb = 0;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (out && byte_idx < cap) out[byte_idx] = (BYTE)((d1 << 4) | d2);
        byte_idx++;
        do { c = next_ch(); } while (c && c != 0xFFFF && is_hex_sep((unsigned char)c));
    }
    while (c) {
        if (c == 0xFFFF || !is_hex_sep((unsigned char)c)) {
            if (!out) *cb = 0;
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        c = next_ch();
    }
    if (out && byte_idx > cap) { tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    if (used) *used = (type == 0xc) ? 0xc : 4;
    *cb = (DWORD)byte_idx;
    return TRUE;
}
}
/* no data at all is an invalid parameter, whatever the format (Windows 10.0.26100) */
static WINAPI BOOL tt_CryptBinaryToStringA(const BYTE *d, DWORD n, DWORD flags, char *out, DWORD *cch)
{
    if (!d || !n || !cch || !tt_mem_writable(cch, sizeof(*cch)) || !tt_mem_readable(d, n)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD cap = *cch;
    DWORD type = flags & 0xffff;
    if (type == 2 /* CRYPT_STRING_BINARY */) {
        if (!out) { *cch = n; return TRUE; }
        if (cap < n) { *cch = n; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
        if (n && !tt_mem_writable(out, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (n) memcpy(out, d, n);
        *cch = n;
        return TRUE;
    }
    tt::TryBuf o; if (!encode_string(d, n, flags, o)) { if (!out) *cch = 0; return FALSE; }
    DWORD need = (DWORD)o.size() + 1;
    if (!out) { *cch = need; return TRUE; }
    if (cap < need) {
        if (cap > 0) {
            if (type == 0xc /* CRYPT_STRING_HEXRAW */) {
                if (cap >= 3) {
                    size_t cp = std::min<size_t>((size_t)((cap - 1) & ~1u), o.size());
                    if (!tt_mem_writable(out, cp + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                    if (cp) memcpy(out, o.data(), cp);
                    out[cp] = '\0';
                }
            } else if (type != 4) {
                size_t cp = std::min<size_t>(cap, o.size());
                if (cp && !tt_mem_writable(out, cp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                if (cp) memcpy(out, o.data(), cp);
                if (cap + 1 == need && type != 0xa) *cch = need;   /* Win11: only one short reports the size (not HEXADDR); else unchanged */
            }
        }
        tt_set_last_error(ERROR_MORE_DATA);
        return FALSE;
    }
    if (!tt_mem_writable(out, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (o.size()) memcpy(out, o.data(), o.size());
    out[o.size()] = '\0';
    *cch = (DWORD)o.size();
    return TRUE;
}
static WINAPI BOOL tt_CryptBinaryToStringW(const BYTE *d, DWORD n, DWORD flags, WCHAR *out, DWORD *cch)
{
    if (!d || !n || !cch || !tt_mem_writable(cch, sizeof(*cch)) || !tt_mem_readable(d, n)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD cap = *cch;
    DWORD type = flags & 0xffff;
    /* CRYPT_STRING_BINARY copies raw bytes (no UTF-16 widening, no NUL terminator); *cch is byte count. */
    if (type == 2 /* CRYPT_STRING_BINARY */) {
        if (!out) { *cch = n; return TRUE; }
        if (cap < n) { tt_set_last_error(ERROR_MORE_DATA); return FALSE; }   /* *cch unchanged (Win11 26100) */
        if (n && !tt_mem_writable(out, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (n) memcpy(out, d, n);
        *cch = n;
        return TRUE;
    }
    tt::TryBuf o; if (!encode_string(d, n, flags, o)) { if (!out) *cch = 0; return FALSE; }
    DWORD need = (DWORD)o.size() + 1;
    if (!out) { *cch = need; return TRUE; }
    if (cap == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cap < need) {
        /* Win11 26100: only the base64 forms report the size one short; the hex forms leave *cch */
        if (type != 4 && type != 5 && type != 0xa && type != 0xb && type != 0xc && cap + 1 == need) *cch = need;
        tt_set_last_error(ERROR_MORE_DATA);
        return FALSE;
    }
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &out_bytes) || !tt_mem_writable(out, out_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    for (size_t i = 0; i < o.size(); i++) out[i] = (WCHAR)(unsigned char)o.data()[i];
    out[o.size()] = 0;
    *cch = (DWORD)o.size();
    return TRUE;
}
static BOOL string_to_binary(const char *s, size_t slen, bool wide, DWORD flags, BYTE *out, DWORD cap, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (wide && slen == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (skip) *skip = 0;
    if (used) *used = 0;
    if (flags & ~0x2000FFFFu) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }   /* CRYPT_STRING_STRICT may be set */
    DWORD type = flags & 0xffff;
    if (type == 4 || type == 0xc)
        return decode_hex_direct(s, slen, wide, type, out, cap, cb, skip, used);
    bool oom = false;
    auto reset_buf = [](tt::TryBuf &b) { tt::TryBuf empty; b.swap(empty); };
    auto parse_hex_dump = [&](DWORD htype, tt::TryBuf &dst) -> bool {
        reset_buf(dst);
        bool has_addr = (htype == 0xa || htype == 0xb);
        bool has_ascii = (htype == 5 || htype == 0xb);
        size_t pos = 0;
        bool any = false;
        unsigned char chunk[1024];
        size_t cpos = 0;
        auto flush = [&]() -> bool {
            if (!cpos) return true;
            if (!dst.append(chunk, cpos)) { oom = true; return false; }
            cpos = 0;
            return true;
        };
        while (pos < slen) {
            size_t eol = pos;
            while (eol < slen && s[eol] != '\r' && s[eol] != '\n') eol++;
            size_t p = pos;
            while (p < eol && (s[p] == ' ' || s[p] == '\t')) p++;
            if (p < eol) {
                any = true;
                if (has_addr) {
                    size_t ap = p;
                    while (ap < eol && hex_val((unsigned char)s[ap]) >= 0) ap++;
                    if (ap == p || ap >= eol || (s[ap] != '\t' && s[ap] != ' ') || (ap - p < 4 && s[ap] != '\t'))
                        return false;
                    p = ap;
                    while (p < eol && (s[p] == ' ' || s[p] == '\t')) p++;
                }
                int row_bytes = 0;
                size_t sp = 0;
                while (p < eol && row_bytes < 16) {
                    int d1 = hex_val((unsigned char)s[p]);
                    int d2 = (p + 1 < eol) ? hex_val((unsigned char)s[p + 1]) : -1;
                    if (d1 < 0 || d2 < 0) return false;
                    if (cpos == sizeof(chunk) && !flush()) return false;
                    chunk[cpos++] = (unsigned char)((d1 << 4) | d2);
                    p += 2;
                    row_bytes++;
                    sp = 0;
                    while (p < eol && (s[p] == ' ' || s[p] == '\t')) { p++; sp++; }
                    if (has_ascii && sp >= 3) break;
                }
                /* the ASCII column sits 3+ blanks after the hex (Win11 26100: a 17th byte rejects the line) */
                if (!row_bytes || (p < eol && (!has_ascii || sp < 3))) return false;
                if (has_ascii && eol - p > (size_t)row_bytes) return false;   /* the ASCII column holds one character per byte */
            }
            pos = eol;
            while (pos < slen && (s[pos] == '\r' || s[pos] == '\n')) pos++;
        }
        return any && flush();
    };
    tt::TryBuf v;
    DWORD skip_pos = 0, resolved = type;
    bool ok = false;
    bool has_b64_pad = false;
    bool strict = (flags & 0x20000000u) != 0;   /* CRYPT_STRING_STRICT */
    switch (type) {
    case 1:
        ok = from_base64(s, slen, v, oom, !strict, false, strict, &has_b64_pad);
        resolved = 1;
        break;
    case 0xd:   /* CRYPT_STRING_BASE64URI */
        ok = from_base64(s, slen, v, oom, false, true, strict, &has_b64_pad);
        resolved = 0xd;
        break;
    case 0: case 3: case 9: {
        size_t bo = 0, bl = 0;
        if (find_pem(s, slen, &bo, &bl, &skip_pos)) ok = from_base64(s + bo, bl, v, oom, false, false, strict, &has_b64_pad);
        resolved = type;
        break;
    }
    case 6: {   /* CRYPT_STRING_BASE64_ANY */
        size_t bo = 0, bl = 0;
        if (find_pem(s, slen, &bo, &bl, &skip_pos) && from_base64(s + bo, bl, v, oom, false, false, strict, &has_b64_pad)) { ok = true; resolved = 0; }
        else if (!oom) {
            tt_set_last_error(ERROR_INVALID_DATA);
            reset_buf(v); skip_pos = 0; ok = from_base64(s, slen, v, oom, false, false, strict, &has_b64_pad); resolved = 1;
        }
        break;
    }
    case 2:
        if (!v.append(s, slen)) { oom = true; break; }
        ok = true; resolved = 2;
        break;
    case 7: {   /* CRYPT_STRING_ANY */
        size_t bo = 0, bl = 0;
        if (find_pem(s, slen, &bo, &bl, &skip_pos) && from_base64(s + bo, bl, v, oom, false, false, strict, &has_b64_pad)) { ok = true; resolved = 0; }
        else if (!oom) {
            tt_set_last_error(ERROR_INVALID_DATA);
            reset_buf(v); skip_pos = 0;
            if (from_base64(s, slen, v, oom, false, false, strict, &has_b64_pad) && v.size() > 0) { ok = true; resolved = 1; }
            else if (oom) { break; }
            /* the raw-bytes fallback is the A form's only: W fails with ERROR_INVALID_USER_BUFFER (Win11 26100) */
            else if (wide) { tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
            else {
                reset_buf(v);
                if (!v.append(s, slen)) { oom = true; break; }
                ok = true; resolved = 2;
            }
        }
        break;
    }
    case 8: {   /* CRYPT_STRING_HEX_ANY */
        if (parse_hex_dump(0xa, v)) { tt_set_last_error(ERROR_INVALID_DATA); ok = true; resolved = 0xa; }
        else if (!oom && parse_hex_dump(0xb, v)) { tt_set_last_error(ERROR_INVALID_DATA); ok = true; resolved = 0xb; }
        else if (!oom) {
            tt_set_last_error(ERROR_INVALID_DATA);
            DWORD probe_cb = 0;
            if (decode_hex_direct(s, slen, wide, 4, nullptr, 0, &probe_cb, nullptr, nullptr))
                return decode_hex_direct(s, slen, wide, 4, out, cap, cb, skip, used);
            if (parse_hex_dump(5, v)) { tt_set_last_error(ERROR_INVALID_DATA); ok = true; resolved = 5; }
            else if (!oom) { if (!out) *cb = 0; return FALSE; }
        }
        break;
    }
    case 5: case 0xa: case 0xb: {
        ok = parse_hex_dump(type, v);
        if (ok) tt_set_last_error(ERROR_INVALID_DATA);
        resolved = type;
        break;
    }
    default:
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (oom || v.size() > (size_t)UINT32_MAX) {
        if (!out) *cb = 0;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!ok) { if (!out) *cb = 0; tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }   /* size query zeroes *pcb (Win11 26100) */
    if (!out) {
        *cb = (DWORD)v.size();
        if (skip) *skip = skip_pos;
        if (used) *used = resolved;
        return TRUE;
    }
    if (type == 2 && cap < v.size()) {
        if (cap) memcpy(out, v.data(), cap);
        if (skip) *skip = skip_pos;
        if (used) *used = resolved;
        return TRUE;
    }
    if (cap < v.size()) {
        /* Win11 26100 (S132-RP-01 / S142-RP-01): CRYPT_STRING_ANY (W) refuses user buffer;
         * '='-padded Base64 forms return ERROR_INVALID_DATA for short buffers, while unpadded
         * Base64 and Hex forms return ERROR_MORE_DATA. */
        bool is_b64 = (type == 0 || type == 1 || type == 3 || type == 6 || type == 9 || type == 0xd);
        tt_set_last_error(type == 7 && wide ? 1784 /* ERROR_INVALID_USER_BUFFER */
                          : (is_b64 && has_b64_pad ? ERROR_INVALID_DATA : ERROR_MORE_DATA));
        return FALSE;
    }
    if (v.size()) memcpy(out, v.data(), v.size());
    *cb = (DWORD)v.size();
    if (skip) *skip = skip_pos;
    if (used) *used = resolved;
    return TRUE;
}
static WINAPI BOOL tt_CryptStringToBinaryA(const char *s, DWORD n, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!s || !cb || !tt_mem_writable(cb, sizeof(*cb))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((skip && !tt_mem_writable(skip, sizeof(*skip))) || (used && !tt_mem_writable(used, sizeof(*used)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD cap = *cb;
    size_t len = 0;
    if (n) {
        if (!tt_mem_readable(s, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        len = n;
    } else if (!tt_peek_len(s, &len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (out && cap && !tt_mem_writable(out, cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::TryBuf in;
    if (len) {
        char chunk[1024];
        for (size_t off = 0; off < len; ) {
            size_t take = std::min<size_t>(sizeof chunk, len - off);
            if (!tt_peek_copy(chunk, s + off, take)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!in.append(chunk, take)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            off += take;
        }
    }
    return string_to_binary(in.data(), in.size(), false, flags, out, cap, cb, skip, used);
}
static WINAPI BOOL tt_CryptStringToBinaryW(const WCHAR *s, DWORD n, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!s || !cb || !tt_mem_writable(cb, sizeof(*cb))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((skip && !tt_mem_writable(skip, sizeof(*skip))) || (used && !tt_mem_writable(used, sizeof(*used)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    DWORD cap = *cb;
    size_t len = 0;
    if (n) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_readable(s, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        len = n;
    } else if (!tt_peek_len(s, &len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (out && cap && !tt_mem_writable(out, cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::TryBuf in;
    if (len) {
        WCHAR wchunk[512];
        char achunk[512];
        for (size_t off = 0; off < len; ) {
            size_t take = std::min<size_t>(512u, len - off);
            if (!tt_peek_copy(wchunk, s + off, take * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            for (size_t i = 0; i < take; i++) achunk[i] = wchunk[i] < 128 ? (char)wchunk[i] : '?';
            if (!in.append(achunk, take)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            off += take;
        }
    }
    return string_to_binary(in.data(), in.size(), true, flags, out, cap, cb, skip, used);
}
/* ---- DPAPI: AES-256-GCM with a per-prefix key ---- */
namespace {
struct DATA_BLOB_ { DWORD cbData; BYTE *pbData; };
bool read_dpapi_key_file(const std::string &path, unsigned char out[32])
{
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
    bool ok = tt_pread_all(fd, out, 32, 0);
    close(fd);
    if (ok) return true;
    OPENSSL_cleanse(out, 32);
    return false;
}
bool write_full_fd(int fd, const unsigned char *buf, size_t n)
{
    return tt_write_all_fd(fd, buf, n);
}
bool fill_random(unsigned char *buf, size_t n)
{
    return tt_getrandom_full(buf, n);
}
bool dpapi_key(unsigned char key[32], bool reload = false)
{
    static unsigned char k[32]; static bool have;
    static bool loading;
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    auto dpapi_unwind = [](void *p) {
        if (!p) return;
        tt::PlainLock g(l);
        loading = false;
        pthread_cond_broadcast(&cv);
    };
    tt::UnwindUndo undo(nullptr, dpapi_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock g(l);
        while (loading) {
            if (tt_process_only_exiter()) return false;
            tt_cond_wait_look(&cv, &l);
        }
        if (reload) have = false;   /* (read dpapi.key again: another process may have replaced it) */
        if (have) {
            memcpy(key, k, 32);
            return true;
        }
        loading = true;
        undo.held((void *)1);
        tt_nosuspend_enter();
    }
    unsigned char local_k[32];
    bool local_have = false;
    std::string path = std::string(tt_prefix) + "/dpapi.key";
    if (read_dpapi_key_file(path, local_k)) {
        local_have = true;
    } else {
        unsigned char cand[32];
        if (fill_random(cand, sizeof cand)) {
            /* Publish atomically via a unique temp file + link() so concurrent processes racing to
             * initialize dpapi.key never see a partial file and never fail permanently on EEXIST. */
            std::string tmp;
            int tfd = -1;
            bool rnd_ok = true;
            for (int attempt = 0; attempt < 32 && tfd < 0; attempt++) {
                unsigned char rnd[8];
                if (!fill_random(rnd, sizeof rnd)) { rnd_ok = false; break; }
                char suf[32];
                snprintf(suf, sizeof suf, ".tmp.%02x%02x%02x%02x%02x%02x%02x%02x",
                         rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
                tmp = path + suf;
                do { tfd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); } while (tfd < 0 && errno == EINTR);
                if (tfd < 0 && errno != EEXIST) break;
            }
            bool linked = false;
            int link_err = 0;
            if (rnd_ok && tfd >= 0) {
                bool wok = write_full_fd(tfd, cand, sizeof cand) && tt_fd_sync(tfd, true) == 0 && tt_fd_close_error(tfd) == 0;
                close(tfd);
                if (wok) {
                    if (link(tmp.c_str(), path.c_str()) == 0) linked = true;
                    else link_err = errno;
                }
                unlink(tmp.c_str());
            }
            if (linked) {
                memcpy(local_k, cand, 32);
                local_have = true;
            } else if (link_err == EEXIST) {
                local_have = read_dpapi_key_file(path, local_k);
            } else if (link_err == EPERM || link_err == EOPNOTSUPP || link_err == ENOSYS || link_err == EXDEV) {
                int fd;
                do { fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
                if (fd >= 0) {
                    bool wok = write_full_fd(fd, cand, sizeof cand) && tt_fd_sync(fd, true) == 0 && tt_fd_close_error(fd) == 0;
                    close(fd);
                    if (wok) { memcpy(local_k, cand, 32); local_have = true; }
                    else unlink(path.c_str());
                } else if (errno == EEXIST) {
                    for (int tries = 0; tries < 50; tries++) {
                        if (read_dpapi_key_file(path, local_k)) { local_have = true; break; }
                        struct timespec ts = { 0, 1000000 };
                        while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
                    }
                }
            }
            OPENSSL_cleanse(cand, sizeof cand);
        }
    }
    {
        tt::SysvScopedLock g(l);
        if (local_have) {
            memcpy(k, local_k, 32);
            have = true;
        }
        loading = false;
        undo.end();
        pthread_cond_broadcast(&cv);
        tt_nosuspend_leave();
    }
    if (local_have) memcpy(key, local_k, 32);
    OPENSSL_cleanse(local_k, sizeof local_k);
    return local_have;
}
}
bool tt_dpapi_key(unsigned char key[32], bool reload) { return dpapi_key(key, reload); }   /* the credential manager's file store (credman.cpp) */
bool tt_dpapi_seal(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad)
{
    return cr::dpapi_seal(in, n, out, aad, naad);
}
bool tt_dpapi_open(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad)
{
    return cr::dpapi_open(in, n, out, aad, naad);
}
namespace {
bool dpapi_scope_key(bool local_machine, unsigned char out_key[32])
{
    unsigned char master[32];
    if (!dpapi_key(master)) return false;
    if (!local_machine) {
        memcpy(out_key, master, 32);
        OPENSSL_cleanse(master, sizeof master);
        return true;
    }
    static const unsigned char kMachineLabel[] = "DPAPI-LOCAL-MACHINE";
    unsigned len = 32;
    bool ok = HMAC(EVP_sha256(), master, 32, kMachineLabel, sizeof(kMachineLabel) - 1, out_key, &len) != nullptr && len == 32;
    OPENSSL_cleanse(master, sizeof master);
    return ok;
}
}
/* sealing for other modules (persisted private keys): nonce[12] | tag[16] | AES-256-GCM ciphertext */
namespace cr {
static constexpr size_t kDpapiGcmChunk = 0x40000000u; /* 1 GiB (< INT_MAX) */
static bool dpapi_gcm_feed(EVP_CIPHER_CTX *c, bool enc, BYTE *dst, const BYTE *src, size_t len, size_t *out_written)
{
    size_t off = 0, w = 0;
    while (off < len) {
        int take = (int)((len - off) > kDpapiGcmChunk ? kDpapiGcmChunk : (len - off));
        int l = 0;
        if (!(enc ? EVP_EncryptUpdate(c, dst ? dst + w : NULL, &l, src + off, take)
                  : EVP_DecryptUpdate(c, dst ? dst + w : NULL, &l, src + off, take)))
            return false;
        if (dst && l > 0) w += (size_t)l;
        off += (size_t)take;
    }
    if (out_written) *out_written = w;
    return true;
}
bool dpapi_seal(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad)
{
    unsigned char key[32];
    size_t total = 0;
    if (!tt::checked_add(n, (size_t)28, &total) || !dpapi_key(key)) return false;
    out.clear();
    if (total > out.capacity() && !tt::try_alloc_probe(total)) { OPENSSL_cleanse(key, 32); return false; }
    out.resize(total);
    if (!fill_random(out.data(), 12)) { OPENSSL_cleanse(key, 32); out.clear(); return false; }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0; size_t w = 0;
    bool ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, out.data()) &&
              (!naad || dpapi_gcm_feed(c, true, NULL, aad, naad, NULL)) &&
              (!n || dpapi_gcm_feed(c, true, out.data() + 28, in, n, &w)) &&
              EVP_EncryptFinal_ex(c, out.data() + 28 + w, &l) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out.data() + 12);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    if (!ok) { OPENSSL_cleanse(out.data(), out.size()); out.clear(); }
    return ok;
}
bool dpapi_open(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad)
{
    unsigned char key[32];
    if (n < 28 || !dpapi_key(key)) return false;
    size_t pt_len = n - 28;
    out.clear();
    if (pt_len > out.capacity() && !tt::try_alloc_probe(pt_len)) { OPENSSL_cleanse(key, 32); return false; }
    out.resize(pt_len);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l2 = 0; size_t w = 0;
    bool ok = c && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, in) &&
              (!naad || dpapi_gcm_feed(c, false, NULL, aad, naad, NULL)) &&
              (!pt_len || dpapi_gcm_feed(c, false, out.data(), in + 28, pt_len, &w)) &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + 12)) && EVP_DecryptFinal_ex(c, out.data() + w, &l2);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    if (!ok) { OPENSSL_cleanse(out.data(), out.size()); out.clear(); }
    return ok;
}
}
static bool dpapi_gcm_feed_guest(EVP_CIPHER_CTX *c, bool enc, BYTE *dst, const BYTE *guest_src,
                                 size_t len, size_t *out_written, bool *faulted)
{
    BYTE chunk[8192];
    size_t off = 0, w = 0, high_water = 0;
    bool ok = true;
    while (off < len) {
        size_t take = (len - off) > sizeof chunk ? sizeof chunk : (len - off);
        if (take > high_water) high_water = take;
        if (!tt_peek_copy(chunk, guest_src + off, take)) {
            if (faulted) *faulted = true;
            ok = false;
            break;
        }
        int l = 0;
        if (!(enc ? EVP_EncryptUpdate(c, dst ? dst + w : NULL, &l, chunk, (int)take)
                  : EVP_DecryptUpdate(c, dst ? dst + w : NULL, &l, chunk, (int)take))) {
            ERR_clear_error();
            ok = false;
            break;
        }
        if (dst && l > 0) w += (size_t)l;
        off += take;
    }
    if (high_water) OPENSSL_cleanse(chunk, high_water);
    if (out_written) *out_written = w;
    return ok;
}
/* blob: Windows' DPAPI_BLOB start (dwVersion 1, the DPAPI provider GUID: what programs test to tell a protected blob)
 * | "TTDP" | u32 desc bytes | desc (UTF-16) | nonce[12] | tag[16] | ciphertext; "TTDP" on is authenticated with the
 * entropy. Blobs from before the prefix (bare "TTDP") still open. */
static const BYTE dpapi_prefix[20] = { 1, 0, 0, 0, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB };
static WINAPI BOOL tt_CryptProtectData(DATA_BLOB_ *in, const WCHAR *desc, DATA_BLOB_ *entropy, void *res, void *prompt, DWORD flags, DATA_BLOB_ *out)
{
    (void)res;
    unsigned char key[32];
    if (!in || !out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DATA_BLOB_ in_s = {};
    if (!tt_peek_copy(&in_s, in, sizeof in_s) || !tt_mem_writable(out, sizeof *out) ||
        (prompt && !tt_mem_readable(prompt, sizeof(DWORD)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DATA_BLOB_ ent_s = {};
    if (entropy && !tt_peek_copy(&ent_s, entropy, sizeof ent_s)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    /* no input buffer fails even for 0 bytes (Win11 26100) */
    if (!in_s.pbData || (entropy && ent_s.cbData && !ent_s.pbData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (in_s.cbData > (DWORD)INT32_MAX || (entropy && ent_s.cbData > (DWORD)INT32_MAX)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t dlen = 0;
    uint64_t dl64 = 0;
    if (desc) {
        constexpr size_t max_dlen = (size_t)((INT32_MAX - 36) / 2);
        if (!tt_safe_wcsnlen(desc, max_dlen + 1, &dlen)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (dlen > max_dlen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        dl64 = (uint64_t)(dlen + 1) * 2u;
    }
    uint64_t hdr64 = 8u + dl64;
    uint64_t total64 = sizeof dpapi_prefix + hdr64 + 12u + 16u + (uint64_t)in_s.cbData;
    if (total64 > (uint64_t)INT32_MAX || total64 > (uint64_t)SIZE_MAX) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((in_s.cbData && !tt_mem_readable(in_s.pbData, in_s.cbData)) ||
        (entropy && ent_s.cbData && !tt_mem_readable(ent_s.pbData, ent_s.cbData))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD dl = (DWORD)dl64, hdr = (DWORD)hdr64, total = (DWORD)total64;
    bool local_machine = (flags & 0x4u /* CRYPTPROTECT_LOCAL_MACHINE */) != 0;
    if (!dpapi_scope_key(local_machine, key)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    BYTE *blob = (BYTE *)tt_local_alloc(total, false);
    if (!blob) { OPENSSL_cleanse(key, 32); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BYTE *b = blob + sizeof dpapi_prefix;
    memcpy(blob, dpapi_prefix, sizeof dpapi_prefix);
    memcpy(b, local_machine ? "TTDM" : "TTDP", 4);
    memcpy(b + 4, &dl, 4);
    if (dl) {
        if (dlen && !tt_peek_copy(b + 8, desc, dlen * sizeof(WCHAR))) {
            OPENSSL_cleanse(key, 32);
            tt_heap_free(blob);
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        WCHAR nul = 0;
        memcpy(b + 8 + dlen * sizeof(WCHAR), &nul, sizeof nul);
    }
    BYTE *nonce = b + hdr, *tag = nonce + 12, *ct = tag + 16;
    if (!fill_random(nonce, 12)) { OPENSSL_cleanse(key, 32); tt_heap_free(blob); return FALSE; }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l = 0, l2 = 0;
    size_t ct_written = 0;
    bool faulted = false;
    bool ok = c != NULL && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
              EVP_EncryptUpdate(c, NULL, &l, b, (int)hdr) == 1;
    if (ok && entropy && ent_s.cbData)
        ok = dpapi_gcm_feed_guest(c, true, NULL, ent_s.pbData, ent_s.cbData, NULL, &faulted);
    if (ok && in_s.cbData)
        ok = dpapi_gcm_feed_guest(c, true, ct, in_s.pbData, in_s.cbData, &ct_written, &faulted);
    if (ok) {
        ok = EVP_EncryptFinal_ex(c, ct + ct_written, &l2) == 1 &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    }
    EVP_CIPHER_CTX_free(c);
    OPENSSL_cleanse(key, 32);
    if (!ok) {
        ERR_clear_error();
        tt_heap_free(blob);
        tt_set_last_error(faulted ? ERROR_NOACCESS : NTE_BAD_KEY_);
        return FALSE;
    }
    DATA_BLOB_ out_blob = { total, blob };
    if (!tt_poke_copy(out, &out_blob, sizeof out_blob)) {
        tt_heap_free(blob);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(0 /* ERROR_SUCCESS */);
    return TRUE;
}
static WINAPI BOOL tt_CryptUnprotectData(DATA_BLOB_ *in, WCHAR **desc, DATA_BLOB_ *entropy, void *res, void *prompt, DWORD flags, DATA_BLOB_ *out)
{
    (void)res; (void)flags;
    unsigned char key[32];
    if (!in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DATA_BLOB_ in_s = {};
    if (!tt_peek_copy(&in_s, in, sizeof in_s) || !tt_mem_writable(out, sizeof *out) ||
        (desc && !tt_mem_writable(desc, sizeof *desc)) ||
        (prompt && !tt_mem_readable(prompt, sizeof(DWORD)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!in_s.pbData || !in_s.cbData) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (in_s.cbData > (DWORD)INT32_MAX) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!tt_mem_readable(in_s.pbData, in_s.cbData)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DATA_BLOB_ ent_s = {};
    if (entropy && !tt_peek_copy(&ent_s, entropy, sizeof ent_s)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    BYTE head[sizeof dpapi_prefix + 8];
    size_t head_n = in_s.cbData < sizeof head ? in_s.cbData : sizeof head;
    if (!tt_peek_copy(head, in_s.pbData, head_n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    const BYTE *bp = in_s.pbData;
    DWORD bn = in_s.cbData;
    const BYTE *hp = head;
    size_t hn = head_n;
    if (bn >= sizeof dpapi_prefix && !memcmp(hp, dpapi_prefix, sizeof dpapi_prefix)) {
        bp += sizeof dpapi_prefix;
        bn -= sizeof dpapi_prefix;
        hp += sizeof dpapi_prefix;
        hn -= sizeof dpapi_prefix;
    }
    /* Non-DPAPI short blobs (< 56B = 20B prefix + 36B header/nonce/tag): ERROR_INVALID_PARAMETER (Win11 26100 S124-CSR-18);
     * longer non-matching blobs (e.g. 96B garbage in wave_1016_sweep71_72): ERROR_INVALID_DATA */
    bool is_user = bn >= 36 && hn >= 8 && !memcmp(hp, "TTDP", 4);
    bool is_machine = bn >= 36 && hn >= 8 && !memcmp(hp, "TTDM", 4);
    if (!is_user && !is_machine) {
        tt_set_last_error(in_s.cbData < sizeof dpapi_prefix + 36 ? ERROR_INVALID_PARAMETER : ERROR_INVALID_DATA);
        return FALSE;
    }
    if (entropy && ent_s.cbData && (!ent_s.pbData || ent_s.cbData > (DWORD)INT32_MAX)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (entropy && ent_s.cbData && !tt_mem_readable(ent_s.pbData, ent_s.cbData)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD dl = 0;
    memcpy(&dl, hp + 4, 4);
    if (dl > bn - 36 || dl > (DWORD)(INT32_MAX - 8)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    DWORD hdr = 8 + dl;
    DWORD clen = bn - hdr - 28;
    if (clen > (DWORD)INT32_MAX) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    /* Snapshot authenticated header + nonce + tag once into host memory before GCM auth (H42-SEC-10). */
    tt::TryBuf hdr_snap;
    if (!hdr_snap.resize((size_t)hdr + 28u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(hdr_snap.bytes(), bp, (size_t)hdr + 28u)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    const BYTE *snap_b = hdr_snap.bytes();
    DWORD dl2 = 0;
    memcpy(&dl2, snap_b + 4, 4);
    if (memcmp(snap_b, is_machine ? "TTDM" : "TTDP", 4) != 0 || dl2 != dl) {
        OPENSSL_cleanse(hdr_snap.bytes(), hdr_snap.size());
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (!dpapi_scope_key(is_machine, key)) {
        OPENSSL_cleanse(hdr_snap.bytes(), hdr_snap.size());
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    const BYTE *nonce = snap_b + hdr, *tag = nonce + 12, *ct = bp + hdr + 28;
    BYTE *p = (BYTE *)tt_local_alloc(clen ? clen : 1, false);
    if (!p) {
        OPENSSL_cleanse(key, 32);
        OPENSSL_cleanse(hdr_snap.bytes(), hdr_snap.size());
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l = 0, l2 = 0;
    size_t pt_written = 0;
    bool faulted = false;
    bool ok = c != NULL && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
              EVP_DecryptUpdate(c, NULL, &l, snap_b, (int)hdr) == 1;
    if (ok && entropy && ent_s.cbData)
        ok = dpapi_gcm_feed_guest(c, false, NULL, ent_s.pbData, ent_s.cbData, NULL, &faulted);
    if (ok && clen)
        ok = dpapi_gcm_feed_guest(c, false, p, ct, clen, &pt_written, &faulted);
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) == 1 &&
             EVP_DecryptFinal_ex(c, p + pt_written, &l2) == 1;
    }
    EVP_CIPHER_CTX_free(c);
    OPENSSL_cleanse(key, 32);
    if (!ok) {
        ERR_clear_error();
        if (clen) OPENSSL_cleanse(p, clen);
        tt_heap_free(p);
        OPENSSL_cleanse(hdr_snap.bytes(), hdr_snap.size());
        tt_set_last_error(faulted ? ERROR_NOACCESS : ERROR_INVALID_DATA);
        return FALSE;
    }
    WCHAR *d = nullptr;
    if (desc) {
        d = (WCHAR *)tt_local_alloc(dl ? dl : 2, true);
        if (!d) {
            if (clen) OPENSSL_cleanse(p, clen);
            tt_heap_free(p);
            OPENSSL_cleanse(hdr_snap.bytes(), hdr_snap.size());
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (dl) memcpy(d, snap_b + 8, dl);
    }
    OPENSSL_cleanse(hdr_snap.bytes(), hdr_snap.size());
    if (!tt_mem_writable(out, sizeof *out) || (desc && !tt_mem_writable(desc, sizeof *desc))) {
        if (d) tt_heap_free(d);
        if (clen) OPENSSL_cleanse(p, clen);
        tt_heap_free(p);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DATA_BLOB_ out_blob = { clen, p };
    if (!tt_poke_copy(out, &out_blob, sizeof out_blob)) {
        if (d) tt_heap_free(d);
        if (clen) OPENSSL_cleanse(p, clen);
        tt_heap_free(p);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (desc && !tt_poke(desc, d)) {
        DATA_BLOB_ zero_blob = { 0, nullptr };
        if (tt_poke_copy(out, &zero_blob, sizeof zero_blob)) {
            if (clen) OPENSSL_cleanse(p, clen);
            tt_heap_free(p);
        }
        tt_heap_free(d);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(0 /* ERROR_SUCCESS */);
    return TRUE;
}
/* CryptProtectMemory forwards directly to SystemFunction040/RtlEncryptMemory (scopes 0, 1, 2, 4; 8-byte multiples, Win11 26100) */
LONG tt_rtl_mem_crypt(void *memory, ULONG length, ULONG flags, bool enc);   /* crypto.cpp */
namespace {
BOOL protect_memory(void *p, DWORD n, DWORD flags, bool enc)
{
    LONG st = tt_rtl_mem_crypt(p, n, flags, enc);
    if (st) tt_set_last_nt_error(st);
    return !st;
}
}
static WINAPI BOOL tt_CryptProtectMemory(void *p, DWORD n, DWORD flags) { return protect_memory(p, n, flags, true); }
static WINAPI BOOL tt_CryptUnprotectMemory(void *p, DWORD n, DWORD flags) { return protect_memory(p, n, flags, false); }
/* ================================================================== Authenticode and PKCS#7 messages */
/* WinVerifyTrust checks a PE file's embedded signature: the image hash (the file without its
 * checksum, its security directory entry and the signature) against the digest in the signed
 * SpcIndirectDataContent, the signer's messageDigest attribute against that content, and the
 * signature over the authenticated attributes, then the signer's chain for code signing against
 * the Root store (with the Microsoft Root Program through automatic root update; see verify_pe).
 * A timestamp (RFC 3161 or Authenticode countersignature) that verifies sets the time the chain is judged
 * at (validity periods aside). CryptQueryObject and CryptMsgGetParam expose the signature the way
 * programs read the publisher (signer info, certificates). */
namespace {
/* a PKCS #7 or CMS v3 SignedData message as OpenSSL reads it (the Authenticode/catalog checks below) */
struct p7msg {
    PKCS7 *p7 = nullptr;
    CMS_ContentInfo *cms = nullptr;
    STACK_OF(X509) *cms_certs = nullptr;
    STACK_OF(X509_CRL) *cms_crls = nullptr;
    p7msg() = default;
    p7msg(const p7msg &) = delete;
    p7msg &operator=(const p7msg &) = delete;
    ~p7msg() {
        PKCS7_free(p7);
        sk_X509_pop_free(cms_certs, X509_free);
        sk_X509_CRL_pop_free(cms_crls, X509_CRL_free);
        CMS_ContentInfo_free(cms);
    }
    STACK_OF(X509) *certs() const { return p7 ? p7->d.sign->cert : cms_certs; }
    STACK_OF(X509_CRL) *crls() const { return p7 ? p7->d.sign->crl : cms_crls; }
    PKCS7_SIGNER_INFO *p7_si0() const {
        STACK_OF(PKCS7_SIGNER_INFO) *sis = p7 ? PKCS7_get_signer_info(p7) : nullptr;
        return (sis && sk_PKCS7_SIGNER_INFO_num(sis) >= 1) ? sk_PKCS7_SIGNER_INFO_value(sis, 0) : nullptr;
    }
    CMS_SignerInfo *cms_si0() const {
        STACK_OF(CMS_SignerInfo) *sis = cms ? CMS_get0_SignerInfos(cms) : nullptr;
        return (sis && sk_CMS_SignerInfo_num(sis) >= 1) ? sk_CMS_SignerInfo_value(sis, 0) : nullptr;
    }
    int unauth_count() const {
        if (PKCS7_SIGNER_INFO *si = p7_si0()) return si->unauth_attr ? sk_X509_ATTRIBUTE_num(si->unauth_attr) : 0;
        if (CMS_SignerInfo *si = cms_si0()) { int n = CMS_unsigned_get_attr_count(si); return n > 0 ? n : 0; }
        return 0;
    }
    X509_ATTRIBUTE *unauth_attr(int i) const {
        if (PKCS7_SIGNER_INFO *si = p7_si0()) return si->unauth_attr ? sk_X509_ATTRIBUTE_value(si->unauth_attr, i) : nullptr;
        if (CMS_SignerInfo *si = cms_si0()) return CMS_unsigned_get_attr(si, i);
        return nullptr;
    }
    const ASN1_OCTET_STRING *signer0_sig() const {
        if (PKCS7_SIGNER_INFO *si = p7_si0()) return si->enc_digest;
        if (CMS_SignerInfo *si = cms_si0()) return CMS_SignerInfo_get0_signature(si);
        return nullptr;
    }
    X509 *signer0_cert() const {
        if (PKCS7_SIGNER_INFO *si = p7_si0()) {
            return (si->issuer_and_serial && si->issuer_and_serial->issuer && si->issuer_and_serial->serial)
                ? X509_find_by_issuer_and_serial(p7->d.sign->cert, si->issuer_and_serial->issuer, si->issuer_and_serial->serial)
                : nullptr;
        }
        if (CMS_SignerInfo *si = cms_si0()) {
            for (int i = 0; cms_certs && i < sk_X509_num(cms_certs); i++) {
                X509 *x = sk_X509_value(cms_certs, i);
                if (x && CMS_SignerInfo_cert_cmp(si, x) == 0) return x;
            }
        }
        return nullptr;
    }
};
p7msg *msg_from_der(const unsigned char *d, size_t n)
{
    if (!d || !n || n > (size_t)LONG_MAX) return nullptr;
    const unsigned char *p = d;
    /* Try PKCS#7 first (preserves bare-SEQUENCE Authenticode SpcIndirectDataContent & non-CMS .cat CTLs). */
    PKCS7 *p7 = d2i_PKCS7(NULL, &p, (long)n);
    if (p7) {
        if (!PKCS7_type_is_signed(p7) || !p7->d.sign) { PKCS7_free(p7); return nullptr; }
        p7msg *m = new (std::nothrow) p7msg;
        if (!m) { PKCS7_free(p7); return nullptr; }
        m->p7 = p7;
        return m;
    }
    ERR_clear_error();
    p = d;
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &p, (long)n);
    if (!cms) return nullptr;
    if (OBJ_obj2nid(CMS_get0_type(cms)) != NID_pkcs7_signed) { CMS_ContentInfo_free(cms); return nullptr; }
    p7msg *m = new (std::nothrow) p7msg;
    if (!m) { CMS_ContentInfo_free(cms); return nullptr; }
    m->cms = cms;
    m->cms_certs = CMS_get1_certs(cms);
    m->cms_crls = CMS_get1_crls(cms);
    return m;
}
/* the message's certificates as a store (CERT_STORE_PROV_MSG) */
void *msg_cert_store(void *h)
{
    return ((void *(WINAPI *)(const char *, DWORD, ULONG_PTR, DWORD, const void *))TT_CACHED_BUILTIN("crypt32", "CertOpenStore"))((const char *)1, 0x10001, 0, 0, h);
}
uint32_t rd32(Bytes f, size_t o) { return o + 4 <= f.size() ? (uint32_t)f[o] | f[o + 1] << 8 | f[o + 2] << 16 | (uint32_t)f[o + 3] << 24 : 0; }
uint16_t rd16(Bytes f, size_t o) { return o + 2 <= f.size() ? (uint16_t)(f[o] | f[o + 1] << 8) : 0; }
} // namespace

namespace cr {
std::string guid_to_braced_upper(const GUID_ &g) { return tt_guid_format_a(g, true, true); }
bool is_pe_file(Bytes f)
{
    if (f.size() < 0x40 || f[0] != 'M' || f[1] != 'Z') return false;
    uint32_t pe = rd32(f, 0x3c);
    if ((size_t)pe > f.size() || f.size() - (size_t)pe < 24 + 96 || memcmp(&f[pe], "PE\0\0", 4)) return false;
    uint16_t magic = rd16(f, (size_t)pe + 24);
    if (magic == 0x20b) return f.size() - (size_t)pe >= 24 + 112;
    return magic == 0x10b;
}
/* Overflow-safe PE security directory locator (checks SizeOfOptionalHeader covers DataDirectory[4]) */
bool pe_sec_dir_offset(Bytes f, size_t *pe_out, size_t *cks_out, size_t *dir_out)
{
    if (!is_pe_file(f)) return false;
    size_t pe = (size_t)rd32(f, 0x3c);
    uint16_t magic = rd16(f, pe + 24);
    size_t opt_fixed = (magic == 0x20b) ? 112 : 96;
    uint16_t opt_sz = rd16(f, pe + 20);
    if (opt_sz < opt_fixed + 5 * 8 || f.size() - pe < 24 + opt_fixed + 5 * 8) return false;
    if (pe_out) *pe_out = pe;
    if (cks_out) *cks_out = pe + 24 + 64;
    if (dir_out) *dir_out = pe + 24 + opt_fixed + 4 * 8;
    return true;
}
/* the PE's security directory: offset of its entry, the certificate table, the PKCS#7 inside */
bool pe_signature(Bytes f, size_t *dir, uint32_t *off, uint32_t *len, std::vector<unsigned char> *sig)
{
    size_t d = 0;
    if (!pe_sec_dir_offset(f, nullptr, nullptr, &d)) return false;
    *dir = d;   /* IMAGE_DIRECTORY_ENTRY_SECURITY */
    *off = rd32(f, *dir); *len = rd32(f, *dir + 4);
    /* the table lies after the headers and reaches EOF (trailing bytes after the security directory
     * invalidate the certificate table on Windows -> TRUST_E_NOSIGNATURE) */
    if (!*off || *len < 8 || *len > f.size() || *off != f.size() - *len || *off < *dir + 8) return false;
    uint32_t wl = rd32(f, *off);
    if (rd16(f, *off + 6) != 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */ || wl < 8 || wl > *len) return false;
    if (sig) sig->assign(f.begin() + *off + 8, f.begin() + *off + wl);
    return true;
}
bool pe_image_hash_any(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out, bool require_sig)
{
    if (!md) return false;
    size_t pe = 0, dir = 0, cks = 0; uint32_t off = 0, len = 0;
    bool has_sig = pe_signature(f, &dir, &off, &len, nullptr);
    if (has_sig) {
        if (!pe_sec_dir_offset(f, &pe, &cks, nullptr)) return false;
    } else {
        if (require_sig || !pe_sec_dir_offset(f, &pe, &cks, &dir)) return false;
    }
    size_t tail_end = has_sig ? (size_t)off : f.size();
    if (tail_end < dir + 8) return false;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) return false;
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, f.data(), cks);
    EVP_DigestUpdate(c, f.data() + cks + 4, dir - (cks + 4));

    /* Microsoft PE Authenticode spec: hash [dir+8, SizeOfHeaders), then non-empty sections
     * sorted by ascending PointerToRawData, then trailing bytes [sumOfBytesHashed, tail_end).
     * Fall back cleanly to linear [dir+8, tail_end) on absent/malformed section headers. */
    struct PeSec { size_t ptr, sz; };
    std::vector<PeSec> secs;
    size_t hdr_sz = (size_t)rd32(f, pe + 24 + 60); /* OptionalHeader.SizeOfHeaders */
    uint16_t nsecs = rd16(f, pe + 6);
    uint16_t opt_sz = rd16(f, pe + 20);
    size_t sec_off = pe + 24 + (size_t)opt_sz;
    bool use_sections = nsecs > 0 && hdr_sz >= dir + 8 && hdr_sz <= tail_end &&
                        sec_off <= tail_end && (size_t)nsecs * 40u <= tail_end - sec_off;
    if (use_sections) {
        secs.reserve(nsecs);
        size_t total_sec = hdr_sz;
        for (uint16_t i = 0; i < nsecs; i++) {
            size_t e = sec_off + (size_t)i * 40u;
            size_t rsz = (size_t)rd32(f, e + 16);
            size_t rptr = (size_t)rd32(f, e + 20);
            if (!rsz) continue;
            if (rptr > tail_end || rsz > tail_end - rptr || rsz > tail_end - total_sec) { use_sections = false; break; }
            total_sec += rsz;
            secs.push_back({ rptr, rsz });
        }
    }
    if (use_sections) {
        std::stable_sort(secs.begin(), secs.end(), [](const PeSec &a, const PeSec &b) { return a.ptr < b.ptr; });
        EVP_DigestUpdate(c, f.data() + dir + 8, hdr_sz - (dir + 8));
        size_t hashed = hdr_sz;
        for (const PeSec &s : secs) {
            EVP_DigestUpdate(c, f.data() + s.ptr, s.sz);
            hashed += s.sz;
        }
        if (tail_end > hashed) EVP_DigestUpdate(c, f.data() + hashed, tail_end - hashed);
    } else {
        EVP_DigestUpdate(c, f.data() + dir + 8, tail_end - (dir + 8));
    }
    if (!has_sig) {
        if (size_t rem = f.size() & 7) {
            static const unsigned char pad[7] = {};
            EVP_DigestUpdate(c, pad, 8 - rem);
        }
    } else if (f.size() - (size_t)off > (size_t)len) {
        EVP_DigestUpdate(c, f.data() + (size_t)off + len, f.size() - (size_t)off - len);
    }
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_DigestFinal_ex(c, h, &hl);
    EVP_MD_CTX_free(c);
    out.assign(h, h + hl);
    return true;
}

/* ---- Streaming fd-backed PE Authenticode (zero SIGBUS, zero full-file copy, ~64 KiB RAM) ---- */
static bool fd_not_truncated(int fd, uint64_t expected_size)
{
    struct stat st{};
    return fstat(fd, &st) == 0 && st.st_size >= 0 && (uint64_t)st.st_size >= expected_size;
}
static int open_seek_fd(int fd, uint64_t fsize)
{
    if (fsize <= (64u << 10)) return -1;
    char proc_path[64];
    snprintf(proc_path, sizeof proc_path, "/proc/self/fd/%d", fd);
    int sfd;
    do { sfd = open(proc_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (sfd < 0 && errno == EINTR);
    if (sfd < 0) return -1;
    off_t probe = lseek(sfd, 0, SEEK_DATA);
    if (probe < 0 && errno != ENXIO) {
        close(sfd);
        return -1;
    }
    return sfd;
}
static bool hash_fd_zero(uint64_t len, EVP_MD_CTX *ctx, unsigned char *buf, size_t buf_sz)
{
    if (!len) return true;
    size_t z = (size_t)std::min<uint64_t>(len, buf_sz);
    memset(buf, 0, z);
    while (len > 0) {
        size_t n = (size_t)std::min<uint64_t>(len, z);
        if (EVP_DigestUpdate(ctx, buf, n) != 1) return false;
        len -= n;
    }
    return true;
}
static bool hash_fd_pread(int fd, uint64_t off, uint64_t len, EVP_MD_CTX *ctx, unsigned char *buf, size_t buf_sz)
{
    while (len > 0) {
        size_t n = (size_t)std::min<uint64_t>(len, buf_sz);
        if (!tt_pread_all(fd, buf, n, off)) return false;
        if (EVP_DigestUpdate(ctx, buf, n) != 1) return false;
        off += n;
        len -= n;
    }
    return true;
}
static bool hash_fd_range(int fd, int sfd, uint64_t off, uint64_t len, EVP_MD_CTX *ctx, unsigned char *buf, size_t buf_sz)
{
    if (!len) return true;
    if (len > UINT64_MAX - off) return false;
    if (sfd < 0 || len <= buf_sz) return hash_fd_pread(fd, off, len, ctx, buf, buf_sz);
    uint64_t end = off + len;
    constexpr uint64_t kMaxOff = (uint64_t)std::numeric_limits<off_t>::max();
    if (end > kMaxOff) return false;
    while (off < end) {
        off_t d = lseek(sfd, (off_t)off, SEEK_DATA);
        if (d < 0) {
            if (errno == ENXIO) return hash_fd_zero(end - off, ctx, buf, buf_sz);
            return hash_fd_pread(fd, off, end - off, ctx, buf, buf_sz);
        }
        if ((uint64_t)d < off) return hash_fd_pread(fd, off, end - off, ctx, buf, buf_sz);
        if ((uint64_t)d > off) {
            uint64_t hole_end = std::min<uint64_t>((uint64_t)d, end);
            if (!hash_fd_zero(hole_end - off, ctx, buf, buf_sz)) return false;
            off = hole_end;
            if (off >= end) break;
        }
        off_t h = lseek(sfd, (off_t)off, SEEK_HOLE);
        if (h < 0 || (uint64_t)h <= off) return hash_fd_pread(fd, off, end - off, ctx, buf, buf_sz);
        uint64_t data_end = std::min<uint64_t>((uint64_t)h, end);
        if (!hash_fd_pread(fd, off, data_end - off, ctx, buf, buf_sz)) return false;
        off = data_end;
    }
    return true;
}
bool is_pe_fd(int fd, uint64_t fsize)
{
    if (fd < 0 || fsize < 0x40) return false;
    unsigned char dos[0x40];
    if (!tt_pread_all(fd, dos, sizeof dos, 0) || dos[0] != 'M' || dos[1] != 'Z') return false;
    uint64_t pe = tt_rd32_le(dos + 0x3c);
    if (pe > fsize || fsize - pe < 24 + 96) return false;
    unsigned char nt[26];
    if (!tt_pread_all(fd, nt, sizeof nt, pe) || memcmp(nt, "PE\0\0", 4) != 0) return false;
    uint16_t magic = tt_rd16_le(nt + 24);
    if (magic == 0x20b) return fsize - pe >= 24 + 112;
    return magic == 0x10b;
}
bool pe_sec_dir_offset_fd(int fd, uint64_t fsize, uint64_t *pe_out, uint64_t *cks_out, uint64_t *dir_out)
{
    if (fd < 0 || fsize < 0x40) return false;
    unsigned char dos[0x40];
    if (!tt_pread_all(fd, dos, sizeof dos, 0) || dos[0] != 'M' || dos[1] != 'Z') return false;
    uint64_t pe = tt_rd32_le(dos + 0x3c);
    if (pe > fsize || fsize - pe < 24 + 96) return false;
    unsigned char nt[26];
    if (!tt_pread_all(fd, nt, sizeof nt, pe) || memcmp(nt, "PE\0\0", 4) != 0) return false;
    uint16_t magic = tt_rd16_le(nt + 24);
    if (magic != 0x10b && magic != 0x20b) return false;
    uint64_t opt_fixed = (magic == 0x20b) ? 112 : 96;
    uint16_t opt_sz = tt_rd16_le(nt + 20);
    if (opt_sz < opt_fixed + 5 * 8 || fsize - pe < 24 + opt_fixed + 5 * 8) return false;
    if (pe_out) *pe_out = pe;
    if (cks_out) *cks_out = pe + 24 + 64;
    if (dir_out) *dir_out = pe + 24 + opt_fixed + 4 * 8;
    return true;
}
static bool pe_sig_at_dir_fd(int fd, uint64_t fsize, uint64_t d, uint32_t *off, uint32_t *len, tt::TryBuf *sig)
{
    unsigned char dir_buf[8];
    if (!tt_pread_all(fd, dir_buf, sizeof dir_buf, d)) return false;
    uint32_t o = tt_rd32_le(dir_buf), l = tt_rd32_le(dir_buf + 4);
    if (!o || l < 8 || (uint64_t)l > fsize || (uint64_t)o != fsize - (uint64_t)l || (uint64_t)o < d + 8) return false;
    unsigned char wc[8];
    if (!tt_pread_all(fd, wc, sizeof wc, (uint64_t)o)) return false;
    uint32_t wl = tt_rd32_le(wc);
    if (tt_rd16_le(wc + 6) != 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */ || wl < 8 || wl > l) return false;
    if (sig) {
        *sig = tt::TryBuf{};
        uint32_t rem = wl - 8;
        if (rem > 0) {
            constexpr size_t CHUNK = 64u << 10;
            unsigned char *buf = (unsigned char *)malloc(rem < CHUNK ? rem : CHUNK);
            if (!buf) return false;
            size_t cap = rem < CHUNK ? rem : CHUNK;
            uint64_t pos = (uint64_t)o + 8;
            bool ok = true;
            while (rem > 0) {
                size_t n = rem < cap ? rem : cap;
                if (!tt_pread_all(fd, buf, n, pos) || !sig->append(buf, n)) { ok = false; break; }
                pos += n;
                rem -= (uint32_t)n;
            }
            free(buf);
            if (!ok) { *sig = tt::TryBuf{}; return false; }
        }
    }
    if (!fd_not_truncated(fd, fsize)) {
        if (sig) *sig = tt::TryBuf{};
        return false;
    }
    if (off) *off = o;
    if (len) *len = l;
    return true;
}
bool pe_signature_fd(int fd, uint64_t fsize, uint64_t *dir, uint32_t *off, uint32_t *len, tt::TryBuf *sig)
{
    uint64_t d = 0;
    if (!pe_sec_dir_offset_fd(fd, fsize, nullptr, nullptr, &d)) return false;
    if (!pe_sig_at_dir_fd(fd, fsize, d, off, len, sig)) return false;
    if (dir) *dir = d;
    return true;
}
bool pe_image_hash_fd(int fd, uint64_t fsize, const EVP_MD *md, std::vector<unsigned char> &out, bool require_sig)
{
    if (!md || fd < 0) return false;
    uint64_t pe = 0, dir = 0, cks = 0;
    if (!pe_sec_dir_offset_fd(fd, fsize, &pe, &cks, &dir)) return false;
    uint32_t off = 0, len = 0;
    bool has_sig = pe_sig_at_dir_fd(fd, fsize, dir, &off, &len, nullptr);
    if (!has_sig && require_sig) return false;
    uint64_t tail_end = has_sig ? (uint64_t)off : fsize;
    if (tail_end < dir + 8) return false;
    unsigned char nt_hdr[24 + 64];
    if (!tt_pread_all(fd, nt_hdr, sizeof nt_hdr, pe)) return false;
    uint16_t nsecs = tt_rd16_le(nt_hdr + 6);
    uint16_t opt_sz = tt_rd16_le(nt_hdr + 20);
    uint64_t hdr_sz = (uint64_t)tt_rd32_le(nt_hdr + 24 + 60);
    uint64_t sec_off = pe + 24 + (uint64_t)opt_sz;

    struct PeSec { uint64_t ptr, sz; };
    std::vector<PeSec> secs;
    bool use_sections = nsecs > 0 && hdr_sz >= dir + 8 && hdr_sz <= tail_end &&
                        sec_off <= tail_end && (uint64_t)nsecs * 40ull <= tail_end - sec_off;
    if (use_sections) {
        size_t sec_bytes = (size_t)nsecs * 40u;
        unsigned char stack_sec[64 * 40];
        unsigned char *sec_heap = (nsecs > 64) ? (unsigned char *)malloc(sec_bytes) : nullptr;
        if (nsecs > 64 && !sec_heap) return false;
        unsigned char *sec_buf = sec_heap ? sec_heap : stack_sec;
        bool read_ok = tt_pread_all(fd, sec_buf, sec_bytes, sec_off);
        if (!read_ok) { free(sec_heap); return false; }
        secs.reserve(nsecs);
        uint64_t total_sec = hdr_sz;
        for (uint16_t i = 0; i < nsecs; i++) {
            const unsigned char *e = sec_buf + (size_t)i * 40u;
            uint64_t rsz = (uint64_t)tt_rd32_le(e + 16);
            uint64_t rptr = (uint64_t)tt_rd32_le(e + 20);
            if (!rsz) continue;
            if (rptr > tail_end || rsz > tail_end - rptr || rsz > tail_end - total_sec) { use_sections = false; break; }
            total_sec += rsz;
            secs.push_back({ rptr, rsz });
        }
        free(sec_heap);
    }

    constexpr size_t CHUNK = 64u << 10;
    unsigned char *buf = (unsigned char *)malloc(CHUNK);
    if (!buf) return false;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) { free(buf); return false; }
    int sfd = open_seek_fd(fd, fsize);
    bool ok = EVP_DigestInit_ex(c, md, NULL) == 1 &&
              hash_fd_range(fd, sfd, 0, cks, c, buf, CHUNK) &&
              hash_fd_range(fd, sfd, cks + 4, dir - (cks + 4), c, buf, CHUNK);
    if (ok) {
        if (use_sections) {
            std::stable_sort(secs.begin(), secs.end(), [](const PeSec &a, const PeSec &b) { return a.ptr < b.ptr; });
            ok = hash_fd_range(fd, sfd, dir + 8, hdr_sz - (dir + 8), c, buf, CHUNK);
            uint64_t hashed = hdr_sz;
            for (const PeSec &s : secs) {
                if (!ok) break;
                ok = hash_fd_range(fd, sfd, s.ptr, s.sz, c, buf, CHUNK);
                hashed += s.sz;
            }
            if (ok && tail_end > hashed)
                ok = hash_fd_range(fd, sfd, hashed, tail_end - hashed, c, buf, CHUNK);
        } else {
            ok = hash_fd_range(fd, sfd, dir + 8, tail_end - (dir + 8), c, buf, CHUNK);
        }
    }
    if (ok) {
        if (!has_sig) {
            if (size_t rem = (size_t)(fsize & 7u)) {
                static const unsigned char pad[7] = {};
                if (EVP_DigestUpdate(c, pad, 8 - rem) != 1) ok = false;
            }
        } else if (fsize - (uint64_t)off > (uint64_t)len) {
            ok = hash_fd_range(fd, sfd, (uint64_t)off + (uint64_t)len, fsize - (uint64_t)off - (uint64_t)len, c, buf, CHUNK);
        }
    }
    if (ok && !fd_not_truncated(fd, fsize)) ok = false;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (ok) ok = (EVP_DigestFinal_ex(c, h, &hl) == 1);
    if (sfd >= 0) close(sfd);
    EVP_MD_CTX_free(c);
    free(buf);
    if (!ok) return false;
    out.assign(h, h + hl);
    return true;
}
bool raw_file_hash_fd(int fd, uint64_t fsize, const EVP_MD *md, std::vector<unsigned char> &out)
{
    if (!md || fd < 0) return false;
    constexpr size_t CHUNK = 64u << 10;
    unsigned char *buf = (unsigned char *)malloc(CHUNK);
    if (!buf) return false;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) { free(buf); return false; }
    int sfd = open_seek_fd(fd, fsize);
    bool ok = EVP_DigestInit_ex(c, md, NULL) == 1 &&
              hash_fd_range(fd, sfd, 0, fsize, c, buf, CHUNK) &&
              fd_not_truncated(fd, fsize);
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (ok) ok = (EVP_DigestFinal_ex(c, h, &hl) == 1);
    if (sfd >= 0) close(sfd);
    EVP_MD_CTX_free(c);
    free(buf);
    if (!ok) return false;
    out.assign(h, h + hl);
    return true;
}
} // namespace cr
namespace {
bool pe_image_hash(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out) { return pe_image_hash_any(f, md, out, true); }
/* ---- Windows Installer packages (compound files: .msi, .msp): the signature is the PKCS#7 in the
 * root stream "\5DigitalSignature". Its digest covers every stream's bytes and every storage's
 * CLSID, the entries of a storage ordered by their names' UTF-16LE bytes, without "\5DigitalSignature".
 * With a "\5MsiDigitalSignatureEx" stream the metadata is signed too: the stream holds a hash over each
 * entry's name, size or CLSID, state bits and times (without the two signature streams), and it is
 * hashed as a stream at its sorted place (msi.dll's MsiSIP; Burn checks its packages' signatures this
 * way before caching them). osslsigncode puts the metadata hash first instead: the same digest only
 * while no root name sorts before "\5Msi..." (GameInputRedist.msi has one starting with U+4102 = 02 41). */
const char16_t CFB_SIG[] = u"\5DigitalSignature", CFB_SIG_EX[] = u"\5MsiDigitalSignatureEx";
bool is_cfb(Bytes f)
{
    static const unsigned char magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    return f.size() >= 512 && !memcmp(f.data(), magic, 8);
}
/* directory entries of a storage in the order the hash takes them */
std::vector<uint32_t> cfb_sorted(const msi::Storage &st, uint32_t idx)
{
    std::vector<uint32_t> c = st.children(idx);
    auto bytes = [&](uint32_t i) {
        std::string b;
        for (char16_t ch : st.dir[i].name) { b += (char)(ch & 0xFF); b += (char)(ch >> 8); }
        b.append(2, '\0');
        return b;
    };
    std::sort(c.begin(), c.end(), [&](uint32_t x, uint32_t y) {
        std::string a = bytes(x), b = bytes(y);
        int d = memcmp(a.data(), b.data(), std::min(a.size(), b.size()));
        return d ? d < 0 : a.size() > b.size();
    });
    return c;
}
bool cfb_is_sig(const msi::Storage &st, uint32_t i) { return st.dir[i].name == CFB_SIG || st.dir[i].name == CFB_SIG_EX; }
void cfb_meta(const msi::Storage &st, uint32_t i, EVP_MD_CTX *c)
{
    const msi::Storage::Entry &e = st.dir[i];
    if (e.type != 5) for (char16_t ch : e.name) { unsigned char b[2] = { (unsigned char)(ch & 0xFF), (unsigned char)(ch >> 8) }; EVP_DigestUpdate(c, b, 2); }
    if (e.type != 2) EVP_DigestUpdate(c, e.clsid, 16);
    else { unsigned char b[4] = { (unsigned char)e.size, (unsigned char)(e.size >> 8), (unsigned char)(e.size >> 16), (unsigned char)(e.size >> 24) }; EVP_DigestUpdate(c, b, 4); }
    unsigned char meta[20];   /* state bits, creation and modification time, as stored */
    for (int k = 0; k < 4; k++) meta[k] = (unsigned char)(e.state >> (k * 8));
    for (int k = 0; k < 8; k++) { meta[4 + k] = (unsigned char)(e.ctime >> (k * 8)); meta[12 + k] = (unsigned char)(e.mtime >> (k * 8)); }
    EVP_DigestUpdate(c, meta, 4);
    if (e.type != 5) EVP_DigestUpdate(c, meta + 4, 16);
}
/* `budget` + `visited` prevent cycles and shared-child DAG blowups; iterative worklist allows arbitrary nesting. */
bool cfb_prehash_dir(const msi::Storage &st, uint32_t root_idx, EVP_MD_CTX *c, size_t &budget)
{
    if (root_idx >= st.dir.size()) return false;
    std::vector<uint8_t> visited;
    if (!tt::try_vec_grow(visited, st.dir.size())) return false;
    visited.assign(st.dir.size(), 0);
    struct Frame { uint32_t idx; std::vector<uint32_t> kids; size_t pos; bool is_root; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) return false;
    visited[root_idx] = 1;
    cfb_meta(st, root_idx, c);
    stack.push_back({ root_idx, cfb_sorted(st, root_idx), 0, true });

    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        if (stack[top].pos >= stack[top].kids.size()) {
            stack.pop_back();
            continue;
        }
        uint32_t i = stack[top].kids[stack[top].pos++];
        bool is_root = stack[top].is_root;
        if (!budget-- || i >= st.dir.size()) return false;
        if (is_root && cfb_is_sig(st, i)) continue;
        if (st.dir[i].type == 2) {
            cfb_meta(st, i, c);
        } else if (st.dir[i].type == 1) {
            if (visited[i]) return false;
            visited[i] = 1;
            cfb_meta(st, i, c);
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return false;
            stack.push_back({ i, cfb_sorted(st, i), 0, false });
        }
    }
    return true;
}
bool cfb_hash_dir(const msi::Storage &st, uint32_t root_idx, EVP_MD_CTX *c, size_t &budget)
{
    if (root_idx >= st.dir.size()) return false;
    std::vector<uint8_t> visited;
    if (!tt::try_vec_grow(visited, st.dir.size())) return false;
    visited.assign(st.dir.size(), 0);
    struct Frame { uint32_t idx; std::vector<uint32_t> kids; size_t pos; bool is_root; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) return false;
    visited[root_idx] = 1;
    stack.push_back({ root_idx, cfb_sorted(st, root_idx), 0, true });

    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        if (stack[top].pos >= stack[top].kids.size()) {
            EVP_DigestUpdate(c, st.dir[stack[top].idx].clsid, 16);
            stack.pop_back();
            continue;
        }
        uint32_t i = stack[top].kids[stack[top].pos++];
        bool is_root = stack[top].is_root;
        if (!budget-- || i >= st.dir.size()) return false;
        if (is_root && st.dir[i].name == CFB_SIG) continue;   /* (the extended signature stream is hashed, in its place) */
        if (st.dir[i].type == 2) {
            std::vector<uint8_t> d;
            if (!st.read_stream(i, d)) return false;
            if (!d.empty()) EVP_DigestUpdate(c, d.data(), d.size());
        } else if (st.dir[i].type == 1) {
            if (visited[i]) return false;
            visited[i] = 1;
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return false;
            stack.push_back({ i, cfb_sorted(st, i), 0, false });
        }
    }
    return true;
}
bool cfb_stream(const msi::Storage &st, const char16_t *name, std::vector<unsigned char> &out)
{
    for (uint32_t i : st.children(0)) if (st.dir[i].type == 2 && st.dir[i].name == name) return st.read_stream(i, out);
    return false;
}
} // namespace

namespace cr {
bool is_cfb_file(Bytes f) { return is_cfb(f); }
bool is_cab_file(Bytes f) { return f.size() >= 36 && !memcmp(f.data(), "MSCF", 4); }
bool cfb_signature(Bytes f, std::vector<unsigned char> *sig)
{
    msi::Storage st;
    std::vector<unsigned char> s;
    if (!is_cfb(f) || !st.open_mem(f.data(), f.size()) || !cfb_stream(st, CFB_SIG, s) || s.empty()) return false;
    if (sig) *sig = s;
    return true;
}
/* the digest the signature must carry; false also when the extended signature stream does not hold
 * the metadata hash (changed names, sizes or times) */
bool cfb_image_hash(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out)
{
    msi::Storage st;
    if (!is_cfb(f) || !st.open_mem(f.data(), f.size())) return false;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) return false;
    bool ok = true;
    std::vector<unsigned char> ex;
    EVP_DigestInit_ex(c, md, NULL);
    if (cfb_stream(st, CFB_SIG_EX, ex)) {
        EVP_MD_CTX *pc = EVP_MD_CTX_new();
        if (!pc) { EVP_MD_CTX_free(c); return false; }
        EVP_DigestInit_ex(pc, md, NULL);
        size_t budget = st.dir.size();
        ok = cfb_prehash_dir(st, 0, pc, budget);
        EVP_DigestFinal_ex(pc, h, &hl);
        EVP_MD_CTX_free(pc);
        ok = ok && ex.size() == hl && !memcmp(ex.data(), h, hl);
    }
    size_t budget = st.dir.size();
    ok = ok && cfb_hash_dir(st, 0, c, budget);
    EVP_DigestFinal_ex(c, h, &hl);
    EVP_MD_CTX_free(c);
    if (ok) out.assign(h, h + hl);
    return ok;
}
/* ---- Cabinets: a signed cabinet reserves 20 bytes in its header (CFHEADER.cbCFHeader, flag
 * cfhdrRESERVE_PRESENT) that name where the PKCS#7 was appended: offset at 44, size at 48. The
 * digest covers the header without what signing changes (the checksum field at 4, iCabinet and the
 * reserve sizes and fields at 34..55), then everything up to the signature. */
bool cab_signature(Bytes f, uint32_t *pos, std::vector<unsigned char> *sig)
{
    /* the reserve sizes (cbCFHeader 20, cbCFFolder and cbCFData 0) and the first reserve field
     * (00 00 10 00) are outside the digest: require the layout Microsoft's signed cabinets have, or a
     * changed cbCFFolder/cbCFData moves where the extractor reads folders and data while the signature
     * still verifies */
    if (f.size() < 60 || memcmp(f.data(), "MSCF", 4) || !(rd16(f, 30) & 4) || rd32(f, 36) != 20 || rd32(f, 40) != 0x00100000) return false;
    uint32_t off = rd32(f, 44), len = rd32(f, 48);
    if (off < 60 || !len || len > f.size() || off > f.size() - len) return false;
    if (pos) *pos = off;
    if (sig) sig->assign(f.begin() + off, f.begin() + off + len);
    return true;
}
bool cab_image_hash(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out)
{
    uint32_t pos;
    if (!cab_signature(f, &pos, nullptr)) return false;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) return false;
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, f.data(), 4);
    EVP_DigestUpdate(c, f.data() + 8, 26);
    EVP_DigestUpdate(c, f.data() + 56, pos - 56);
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_DigestFinal_ex(c, h, &hl);
    EVP_MD_CTX_free(c);
    out.assign(h, h + hl);
    return true;
}
/* a signed file of any of these kinds: its PKCS#7, and the digest that PKCS#7 must hold */
bool file_signature(Bytes f, std::vector<unsigned char> *sig)
{
    size_t dir; uint32_t off, len;
    return pe_signature(f, &dir, &off, &len, sig) || cfb_signature(f, sig) || cab_signature(f, nullptr, sig);
}
bool file_image_hash(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out)
{
    return is_cfb(f) ? cfb_image_hash(f, md, out) : is_cab_file(f) ? cab_image_hash(f, md, out) : pe_image_hash(f, md, out);
}
/* the Authenticode hash of a PE file (signed or unsigned); other files: the hash of the bytes */
std::vector<unsigned char> file_hash_auth(Bytes f, const EVP_MD *md)
{
    std::vector<unsigned char> h;
    if (pe_image_hash_any(f, md, h, false)) return h;
    if (is_cfb(f) && cfb_image_hash(f, md, h)) return h;
    if (is_cab_file(f) && cab_image_hash(f, md, h)) return h;
    unsigned char b[EVP_MAX_MD_SIZE]; unsigned l = 0;
    EVP_Digest(f.data(), f.size(), b, &l, md, NULL);
    return std::vector<unsigned char>(b, b + l);
}
std::vector<unsigned char> file_hash_auth_fd(int fd, uint64_t fsize, const EVP_MD *md)
{
    std::vector<unsigned char> h;
    if (!md || fd < 0) return h;
    if (pe_image_hash_fd(fd, fsize, md, h, false)) return h;
    unsigned char head[8] = {};
    size_t hn = (size_t)std::min<uint64_t>(fsize, sizeof head);
    if (hn >= 4 && tt_pread_all(fd, head, hn, 0)) {
        static const unsigned char cfb_magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        bool maybe_cfb = (fsize >= 512 && hn == 8 && memcmp(head, cfb_magic, 8) == 0);
        bool maybe_cab = (fsize >= 36 && memcmp(head, "MSCF", 4) == 0);
        if (maybe_cfb || maybe_cab) {
            FileView fv;
            if (fv.map_fd(fd)) {
                if (maybe_cfb && cfb_image_hash(fv, md, h)) return h;
                if (maybe_cab && cab_image_hash(fv, md, h)) return h;
            }
        }
    }
    raw_file_hash_fd(fd, fsize, md, h);
    return h;
}
} // namespace cr
namespace {
/* the signed content: DER of SpcIndirectDataContent (Authenticode) or the data octets */
bool signed_content(const p7msg *m, std::vector<unsigned char> &der, bool *whole = nullptr)
{
    if (!m) return false;
    if (whole) *whole = true;   /* digest over all the bytes (CMS: an OCTET STRING), or over the SEQUENCE's value (Authenticode) */
    if (m->cms) {
        ASN1_OCTET_STRING **pos = CMS_get0_content(m->cms);
        if (!pos || !*pos) return false;
        const unsigned char *s = ASN1_STRING_get0_data(*pos);
        int len = asn1_len(*pos);
        if (len < 0 || (len > 0 && !s)) return false;
        if (len > 0) der.assign(s, s + len); else der.clear();
        return true;
    }
    if (!m->p7 || !m->p7->d.sign) return false;
    PKCS7 *c = m->p7->d.sign->contents;
    if (!c) return false;
    if (c->d.other && c->d.other->type == V_ASN1_OCTET_STRING && !PKCS7_type_is_data(c)) {
        ASN1_STRING *o = c->d.other->value.octet_string;
        der.assign(ASN1_STRING_get0_data(o), ASN1_STRING_get0_data(o) + asn1_len(o));
        return true;
    }
    if (PKCS7_type_is_data(c) && c->d.data) { der.assign(ASN1_STRING_get0_data(c->d.data), ASN1_STRING_get0_data(c->d.data) + asn1_len(c->d.data)); return true; }
    if (c->d.other && c->d.other->type == V_ASN1_SEQUENCE) {
        ASN1_STRING *s = c->d.other->value.sequence;
        der.assign(ASN1_STRING_get0_data(s), ASN1_STRING_get0_data(s) + asn1_len(s));
        if (whole) *whole = false;
        return true;
    }
    return false;
}
/* SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo } */
bool indirect_digest(const std::vector<unsigned char> &der, const EVP_MD **md, std::vector<unsigned char> &dig)
{
    const unsigned char *p = der.data(), *end = p + der.size();
    long l; int tag, cls;
    if (ASN1_get_object(&p, &l, &tag, &cls, end - p) & 0x80 || tag != V_ASN1_SEQUENCE) return false;
    const unsigned char *q = p;   /* first element: skip */
    if (ASN1_get_object(&q, &l, &tag, &cls, end - q) & 0x80) return false;
    q += l;
    if (ASN1_get_object(&q, &l, &tag, &cls, end - q) & 0x80 || tag != V_ASN1_SEQUENCE) return false;   /* DigestInfo */
    const unsigned char *di_end = q + l;
    X509_ALGOR *alg = d2i_X509_ALGOR(NULL, &q, di_end - q);
    if (!alg) return false;
    const ASN1_OBJECT *obj = nullptr; X509_ALGOR_get0(&obj, NULL, NULL, alg);
    const EVP_MD *dmd = obj ? EVP_get_digestbyobj(obj) : nullptr;
    X509_ALGOR_free(alg);
    ASN1_OCTET_STRING *os = d2i_ASN1_OCTET_STRING(NULL, &q, di_end - q);
    if (!os || !dmd || !ASN1_STRING_get0_data(os)) { ASN1_OCTET_STRING_free(os); return false; }
    if (md) *md = dmd;
    dig.assign(ASN1_STRING_get0_data(os), ASN1_STRING_get0_data(os) + asn1_len(os));
    ASN1_OCTET_STRING_free(os);
    return true;
}
} // namespace
namespace cr {
bool indirect_digest_der(const std::vector<unsigned char> &der, const EVP_MD **md, std::vector<unsigned char> &dig)
{
    return indirect_digest(der, md, dig);
}
} // namespace cr
namespace {
/* Verify a SignerInfo signature over DER-encoded authenticated attributes, supporting both
 * PKCS#1 v1.5 / ECDSA / DSA and RSASSA-PSS (decoding RSA_PSS_PARAMS from digest_enc_alg). */
bool verify_signer_sig(const PKCS7_SIGNER_INFO *si, X509 *signer, const EVP_MD *md, const unsigned char *abuf, int alen)
{
    if (!si || !signer || !md || !abuf || alen <= 0 || !si->enc_digest) return false;
    const unsigned char *sig = ASN1_STRING_get0_data(si->enc_digest);
    int siglen = asn1_len(si->enc_digest);
    if (!sig || siglen <= 0) return false;
    EVP_PKEY *pk = X509_get0_pubkey(signer);
    if (!pk) return false;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) return false;
    bool ok = false;
    if (si->digest_enc_alg && si->digest_enc_alg->algorithm &&
        OBJ_obj2nid(si->digest_enc_alg->algorithm) == NID_rsassaPss) {
        const EVP_MD *pss_md = EVP_sha1(), *mgf1_md = EVP_sha1();
        int salt_len = 20;
        bool pss_ok = true;
        if (si->digest_enc_alg->parameter) {
            if (si->digest_enc_alg->parameter->type != V_ASN1_SEQUENCE || !si->digest_enc_alg->parameter->value.sequence) {
                pss_ok = false;
            } else {
                const unsigned char *pp = ASN1_STRING_get0_data(si->digest_enc_alg->parameter->value.sequence);
                long pl = asn1_len(si->digest_enc_alg->parameter->value.sequence);
                RSA_PSS_PARAMS *pss = pp && pl > 0 ? d2i_RSA_PSS_PARAMS(nullptr, &pp, pl) : nullptr;
                if (!pss) {
                    pss_ok = false;
                } else {
                    if (pss->hashAlgorithm)
                        pss_md = pss->hashAlgorithm->algorithm ? EVP_get_digestbyobj(pss->hashAlgorithm->algorithm) : nullptr;
                    if (pss->maskGenAlgorithm) {
                        if (!pss->maskGenAlgorithm->algorithm || OBJ_obj2nid(pss->maskGenAlgorithm->algorithm) != NID_mgf1) {
                            pss_ok = false;
                        } else if (pss->maskGenAlgorithm->parameter) {
                            if (pss->maskGenAlgorithm->parameter->type != V_ASN1_SEQUENCE || !pss->maskGenAlgorithm->parameter->value.sequence) {
                                pss_ok = false;
                            } else {
                                const unsigned char *mp = ASN1_STRING_get0_data(pss->maskGenAlgorithm->parameter->value.sequence);
                                long ml = asn1_len(pss->maskGenAlgorithm->parameter->value.sequence);
                                X509_ALGOR *malg = mp && ml > 0 ? d2i_X509_ALGOR(nullptr, &mp, ml) : nullptr;
                                mgf1_md = (malg && malg->algorithm) ? EVP_get_digestbyobj(malg->algorithm) : nullptr;
                                X509_ALGOR_free(malg);
                            }
                        }
                    }
                    if (pss->saltLength) {
                        long sl = ASN1_INTEGER_get(pss->saltLength);
                        if (sl < 0 || sl > 1024) pss_ok = false;
                        else salt_len = (int)sl;
                    }
                    if (pss->trailerField && ASN1_INTEGER_get(pss->trailerField) != 1) pss_ok = false;
                    RSA_PSS_PARAMS_free(pss);
                }
            }
        }
        EVP_PKEY_CTX *pctx = nullptr;
        if (pss_ok && pss_md && mgf1_md &&
            EVP_DigestVerifyInit(c, &pctx, pss_md, NULL, pk) == 1 && pctx &&
            EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
            EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf1_md) > 0 &&
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, salt_len) > 0) {
            ok = EVP_DigestVerify(c, sig, (size_t)siglen, abuf, (size_t)alen) == 1;
        }
    } else {
        ok = EVP_DigestVerifyInit(c, NULL, md, NULL, pk) == 1 &&
             EVP_DigestVerify(c, sig, (size_t)siglen, abuf, (size_t)alen) == 1;
        if (!ok && EVP_PKEY_get_base_id(pk) == EVP_PKEY_RSA) {
            /* Legacy VeriSign/Symantec Authenticode countersignatures (and Windows CAPI
             * CPVerifySignature) sign the raw digest with PKCS#1 v1.5 without a DigestInfo wrapper. */
            unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
            if (EVP_Digest(abuf, (size_t)alen, h, &hl, md, NULL) == 1 && hl > 0) {
                EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(pk, NULL);
                ok = pctx && EVP_PKEY_verify_init(pctx) == 1 &&
                     EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) > 0 &&
                     EVP_PKEY_verify(pctx, sig, (size_t)siglen, h, hl) == 1;
                EVP_PKEY_CTX_free(pctx);
            }
        }
    }
    EVP_MD_CTX_free(c);
    return ok;
}
/* the signer's checks: messageDigest over the content's value bytes, signature over the attributes */
LONG verify_signer(const p7msg *m, const std::vector<unsigned char> &content, bool whole, X509 **signer_out)
{
    if (!m) return (LONG)0x800B0100;
    if (m->cms) {
        STACK_OF(CMS_SignerInfo) *sis = CMS_get0_SignerInfos(m->cms);
        if (!sis || sk_CMS_SignerInfo_num(sis) < 1) return (LONG)0x800B0100;   /* TRUST_E_NOSIGNATURE */
        CMS_SignerInfo *si = sk_CMS_SignerInfo_value(sis, 0);
        X509 *signer = m->signer0_cert();
        if (!si || !signer) return (LONG)0x800B0100;
        if (signer_out) *signer_out = signer;
        X509_ALGOR *dig_alg = nullptr;
        CMS_SignerInfo_get0_algs(si, nullptr, nullptr, &dig_alg, nullptr);
        const EVP_MD *md = (dig_alg && dig_alg->algorithm) ? EVP_get_digestbyobj(dig_alg->algorithm) : nullptr;
        if (!md) return (LONG)0x80096010;
        const unsigned char *p = content.data(); long l = (long)content.size(); int tag, cls;
        if (!whole && (ASN1_get_object(&p, &l, &tag, &cls, (long)content.size()) & 0x80)) return (LONG)0x80096010;
        if (l < 0 || (l > 0 && !p) || p < content.data() || (size_t)(p - content.data()) + (size_t)l > content.size()) return (LONG)0x80096010;
        unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
        if (EVP_Digest(l ? p : (const unsigned char *)"", (size_t)l, h, &hl, md, NULL) != 1) return (LONG)0x80096010;
        /* CMS_SignerInfo_verify() does NOT check messageDigest; verify it explicitly against the content hash. */
        const ASN1_OCTET_STRING *want = (const ASN1_OCTET_STRING *)CMS_signed_get0_data_by_OBJ(
            si, OBJ_nid2obj(NID_pkcs9_messageDigest), -3, V_ASN1_OCTET_STRING);
        if (!want || !ASN1_STRING_get0_data(want) || (unsigned)asn1_len(want) != hl ||
            memcmp(ASN1_STRING_get0_data(want), h, hl))
            return (LONG)0x80096010;   /* TRUST_E_BAD_DIGEST */
        CMS_SignerInfo_set1_signer_cert(si, signer);
        return CMS_SignerInfo_verify(si) == 1 ? 0 : (LONG)0x80096010;
    }
    PKCS7 *p7 = m->p7;
    if (!p7 || !PKCS7_type_is_signed(p7) || !p7->d.sign) return (LONG)0x800B0100;
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(p7);
    if (!sis || sk_PKCS7_SIGNER_INFO_num(sis) < 1) return (LONG)0x800B0100;   /* TRUST_E_NOSIGNATURE */
    PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, 0);
    if (!si || !si->issuer_and_serial || !si->issuer_and_serial->issuer || !si->issuer_and_serial->serial)
        return (LONG)0x800B0100;
    X509 *signer = X509_find_by_issuer_and_serial(p7->d.sign->cert, si->issuer_and_serial->issuer, si->issuer_and_serial->serial);
    if (!signer) return (LONG)0x800B0100;
    if (signer_out) *signer_out = signer;
    const EVP_MD *md = (si->digest_alg && si->digest_alg->algorithm) ? EVP_get_digestbyobj(si->digest_alg->algorithm) : nullptr;
    if (!md || !si->auth_attr || !si->enc_digest) return (LONG)0x80096010;
    /* the content's value: without the outer tag and length */
    const unsigned char *p = content.data(); long l = (long)content.size(); int tag, cls;
    if (!whole && (ASN1_get_object(&p, &l, &tag, &cls, (long)content.size()) & 0x80)) return (LONG)0x80096010;
    if (l < 0 || p < content.data() || (size_t)(p - content.data()) + (size_t)l > content.size()) return (LONG)0x80096010;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (EVP_Digest(p, (size_t)l, h, &hl, md, NULL) != 1) return (LONG)0x80096010;
    const ASN1_OCTET_STRING *want = PKCS7_digest_from_attributes(si->auth_attr);
    if (!want || !ASN1_STRING_get0_data(want) || (unsigned)asn1_len(want) != hl || memcmp(ASN1_STRING_get0_data(want), h, hl))
        return (LONG)0x80096010;   /* TRUST_E_BAD_DIGEST */
    unsigned char *abuf = NULL;
    int alen = ASN1_item_i2d((ASN1_VALUE *)si->auth_attr, &abuf, ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
    bool ok = verify_signer_sig(si, signer, md, abuf, alen);
    OPENSSL_free(abuf);
    return ok ? 0 : (LONG)0x80096010;
}
} // namespace
namespace cr {
bool read_all_fd(int fd, std::vector<unsigned char> &out, size_t max_bytes)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > max_bytes)
        return false;
    size_t want = (size_t)st.st_size;
    out.resize(want);
    if (!tt_read_all_fd(fd, out.data(), want)) {
        out.clear();
        return false;
    }
    return true;
}
bool write_file_atomic(const std::string &dst, const void *buf, size_t n, unsigned default_mode)
{
    if (dst.empty()) { errno = ENOENT; return false; }
    unsigned mode = default_mode;
    struct stat st;
    if (lstat(dst.c_str(), &st) == 0) {
        if (!S_ISREG(st.st_mode)) { errno = EPERM; return false; }
        mode = static_cast<unsigned>(st.st_mode & 0777);
    }
    return tt_write_file_atomic(dst.c_str(), buf, n, mode, true);
}
bool ensure_dir_unix_nofollow(const std::string &path, unsigned mode)
{
    struct stat st;
    if (lstat(path.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    size_t slash = path.find_last_of('/');
    if (slash != std::string::npos && slash > 0) {
        if (!ensure_dir_unix_nofollow(path.substr(0, slash), mode)) return false;
    }
    if (mkdir(path.c_str(), (mode_t)mode) == 0 || errno == EEXIST) {
        return lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    }
    return false;
}
bool int_eq_blob(const BLOB &a, const BLOB &b)
{
    DWORD na = a.cbData, nb = b.cbData;
    if ((na && !a.pbData) || (nb && !b.pbData)) return false;
    while (na && !a.pbData[na - 1]) na--;
    while (nb && !b.pbData[nb - 1]) nb--;
    return na == nb && (!na || !memcmp(a.pbData, b.pbData, na));
}
bool read_reg_wstr(HANDLE key, const WCHAR *val_name, WCHAR *buf, size_t cap_chars)
{
    if (!key || !val_name || !buf || cap_chars < 2) return false;
    typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto rquery = (reg_query_t)TT_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
    if (!rquery) return false;
    DWORD type = 0, sz = (DWORD)((cap_chars - 1) * sizeof(WCHAR));
    if (rquery(key, val_name, nullptr, &type, (BYTE *)buf, &sz) != 0) return false;
    if (type != 1 /* REG_SZ */ && type != 2 /* REG_EXPAND_SZ */) return false;
    size_t chars = sz / sizeof(WCHAR);
    if (chars >= cap_chars) chars = cap_chars - 1;
    buf[chars] = 0;
    return buf[0] != 0;
}
FileView::~FileView()
{
    if (mapped_) {
        (void)mprotect((void *)data(), size(), PROT_NONE);
        tt_vm_unhide_range(data(), size());
        munmap((void *)data(), size());
    }
}
bool FileView::map_fd(int fd, size_t max)
{
    if (mapped_) {
        (void)mprotect((void *)data(), size(), PROT_NONE);
        tt_vm_unhide_range(data(), size());
        munmap((void *)data(), size());
        static_cast<Bytes &>(*this) = Bytes();
        mapped_ = false;
    }
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) return false;
    file_size = (uint64_t)st.st_size;
    if (max == SIZE_MAX && file_size > (uint64_t)SIZE_MAX) return false;
    size_t n = file_size < max ? (size_t)file_size : max;
    if (!n) return true;   /* an empty file: nothing to read */
    /* Stage as PROT_NONE -> tt_vm_hide_range -> RW (and PROT_NONE -> unhide -> munmap on teardown) so a
     * concurrent VirtualQuery scan never observes an unhidden PAGE_READWRITE host mapping.
     * For large sparse files (e.g. 2 GiB PE images), copy only allocated SEEK_DATA extents so holes remain
     * demand-zero anonymous pages costing zero RSS. */
    void *p = mmap(nullptr, n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) return false;
    tt_vm_hide_range(p, n);
    if (mprotect(p, n, PROT_READ | PROT_WRITE) != 0) {
        tt_vm_unhide_range(p, n);
        munmap(p, n);
        return false;
    }
    bool ok = false;
    if (n <= (4u << 20)) {
        ok = tt_pread_all(fd, p, n, 0);
    } else {
        char proc_path[64];
        snprintf(proc_path, sizeof proc_path, "/proc/self/fd/%d", fd);
        int sfd;
        do { sfd = open(proc_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (sfd < 0 && errno == EINTR);
        bool used_seek = false;
        if (sfd >= 0) {
            off_t probe = lseek(sfd, 0, SEEK_DATA);
            if (probe >= 0 || errno == ENXIO) {
                used_seek = true;
                ok = true;
                off_t pos = 0;
                while (ok && (uint64_t)pos < (uint64_t)n) {
                    off_t d = (pos == 0) ? probe : lseek(sfd, pos, SEEK_DATA);
                    if (d < 0) {
                        if (errno == ENXIO) break;
                        ok = false;
                        break;
                    }
                    if ((uint64_t)d >= (uint64_t)n) break;
                    off_t h = lseek(sfd, d, SEEK_HOLE);
                    if (h < 0 || h <= d) { ok = false; break; }
                    uint64_t end = (uint64_t)h < (uint64_t)n ? (uint64_t)h : (uint64_t)n;
                    size_t len = (size_t)(end - (uint64_t)d);
                    if (!tt_pread_all(fd, (uint8_t *)p + (size_t)d, len, (uint64_t)d)) { ok = false; break; }
                    pos = (off_t)end;
                }
                struct stat st2;
                if (ok && (fstat(fd, &st2) != 0 || st2.st_size < 0 || (uint64_t)st2.st_size < (uint64_t)n))
                    ok = false;
            }
            close(sfd);
        }
        if (!used_seek) {
            constexpr size_t CHUNK = 256u << 10;
            uint8_t *scratch = (uint8_t *)malloc(CHUNK);
            if (scratch) {
                ok = true;
                for (size_t off = 0; ok && off < n;) {
                    size_t want = n - off < CHUNK ? n - off : CHUNK;
                    if (!tt_pread_all(fd, scratch, want, off)) { ok = false; break; }
                    bool nonzero = false;
                    for (size_t i = 0; i < want; i++) {
                        if (scratch[i]) { nonzero = true; break; }
                    }
                    if (nonzero)
                        memcpy((uint8_t *)p + off, scratch, want);
                    off += want;
                }
                free(scratch);
            }
        }
    }
    if (!ok) {
        (void)mprotect(p, n, PROT_NONE);
        tt_vm_unhide_range(p, n);
        munmap(p, n);
        return false;
    }
    static_cast<Bytes &>(*this) = Bytes((const unsigned char *)p, n);
    mapped_ = true;
    return true;
}
bool map_file_w(const WCHAR *path, FileView &out, size_t max)
{
    if (!path || !*path) return false;
    std::string w = w2u(path);
    char *u = tt_win_to_unix(w.c_str());
    if (!u) return false;
    int fd = tt_open_regular_ro(u);
    free(u);
    if (fd < 0) return false;
    bool ok = out.map_fd(fd, max);
    close(fd);
    return ok;
}
SubjectFd::~SubjectFd() { reset(); }
void SubjectFd::reset()
{
    if (owns_fd_ && fd >= 0) close(fd);
    fd = -1;
    size = 0;
    owns_fd_ = false;
    hold_ = tt::Ref{};
}
bool SubjectFd::open_unix(const char *path)
{
    reset();
    if (!path || !*path) return false;
    struct stat st{};
    int f = tt_open_regular_ro(path, &st);
    if (f < 0) return false;
    if (st.st_size < 0) { close(f); return false; }
    fd = f;
    size = (uint64_t)st.st_size;
    owns_fd_ = true;
    return true;
}
bool SubjectFd::open_w(const WCHAR *path)
{
    reset();
    if (!path || !*path) return false;
    std::string w = w2u(path);
    char *u = tt_win_to_unix(w.c_str());
    if (!u) return false;
    bool ok = open_unix(u);
    free(u);
    return ok;
}
bool SubjectFd::open_handle(HANDLE h)
{
    reset();
    DWORD acc = 0;
    tt::Ref fo = tt_ref_rights(h, TT_OBJ_FILE, &acc);
    if (!fo || (acc && !(acc & 1 /* FILE_READ_DATA */))) return false;
    struct stat st{};
    if (fo->u.file.fd < 0 || fstat(fo->u.file.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0)
        return false;
    fd = fo->u.file.fd;
    size = (uint64_t)st.st_size;
    owns_fd_ = false;
    hold_ = std::move(fo);
    return true;
}
} // namespace cr
namespace {
/* the signer's chain as CertGetCertificateChain builds it (the Root store, the signature's certificates)
 * for a usage, mapped as the Authenticode policy does: 0, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_CERT_SIGNATURE,
 * CERT_E_UNTRUSTEDROOT (it ends in a self-signed certificate the Root store does not hold), CERT_E_CHAINING
 * (partial: an issuer is in neither the signature nor the stores; or cyclic) or CERT_E_WRONG_USAGE. With a
 * verified timestamp the chain is judged at its time (CERT_CHAIN_TIMESTAMP_TIME, as wintrust does), which
 * decides whether a root Microsoft disabled later still anchors it. Validity periods aside. */
LONG chain_check(void *store, const CERT_CONTEXT *signer, const char *usage, uint64_t ts, DWORD flags)
{
    if (!signer) return (LONG)0x800B010A;   /* CERT_E_CHAINING */
    typedef BOOL (WINAPI *chain_t)(void *, const CERT_CONTEXT *, const FT *, void *, const void *, DWORD, void *, const void **);
    typedef void (WINAPI *free_t)(const void *);
    const char *oids[] = { usage };
    struct { DWORD cbSize; struct { DWORD dwType; USAGE Usage; } RequestedUsage; } para; memset(&para, 0, sizeof para); para.cbSize = sizeof para;
    if (usage) { para.RequestedUsage.Usage.cUsageIdentifier = 1; para.RequestedUsage.Usage.rgpszUsageIdentifier = (char **)oids; }
    FT t; memcpy(&t, &ts, sizeof t);
    if (ts) flags |= 0x200 /* CERT_CHAIN_TIMESTAMP_TIME */;
    const void *chain = nullptr;
    LONG bad = (LONG)0x800B010A;   /* fail closed if CertGetCertificateChain fails */
    auto get_chain = (chain_t)TT_CACHED_BUILTIN("crypt32", "CertGetCertificateChain");
    if (get_chain && get_chain(nullptr, signer, ts ? &t : nullptr, store, &para, flags, nullptr, &chain) && chain) {
        struct TS { DWORD e, i; };
        struct CC { DWORD cbSize; TS ts; };
        DWORD e = ((const CC *)chain)->ts.e;
        bad = 0;
        if (e & 0x4000000 /* CERT_TRUST_IS_EXPLICIT_DISTRUST */) bad = (LONG)0x800B0111;   /* TRUST_E_EXPLICIT_DISTRUST */
        else if (e & 0x8 /* CERT_TRUST_IS_NOT_SIGNATURE_VALID (weak hashes too) */) bad = (LONG)0x80096004;   /* TRUST_E_CERT_SIGNATURE */
        else if (e & 0x80 /* CERT_TRUST_IS_CYCLIC */) bad = (LONG)0x800B010A;           /* CERT_E_CHAINING */
        else if (e & 0x20 /* CERT_TRUST_IS_UNTRUSTED_ROOT */) bad = (LONG)0x800B0109; /* CERT_E_UNTRUSTEDROOT */
        else if (e & 0x10000 /* CERT_TRUST_IS_PARTIAL_CHAIN */) bad = (LONG)0x800B010A;
        else if (e & 0x10 /* CERT_TRUST_IS_NOT_VALID_FOR_USAGE */) bad = (LONG)0x800B0110;   /* CERT_E_WRONG_USAGE */
        else if (e & 0x400 /* CERT_TRUST_INVALID_BASIC_CONSTRAINTS */) bad = (LONG)0x80096019;   /* TRUST_E_BASIC_CONSTRAINTS */
        else if (e & 0x6800 /* CERT_TRUST_INVALID_NAME_CONSTRAINTS | EXCLUDED | NOT_PERMITTED */) bad = (LONG)0x800B0114;  /* CERT_E_INVALID_NAME */
        else if (e & 0x200 /* CERT_TRUST_INVALID_POLICY_CONSTRAINTS */) bad = (LONG)0x800B0113;  /* CERT_E_INVALID_POLICY */
        else if (e & 0x8000000 /* CERT_TRUST_HAS_NOT_SUPPORTED_CRITICAL_EXT */) bad = (LONG)0x800B0105;   /* CERT_E_CRITICAL */
        else if (e & 0x4 /* CERT_TRUST_IS_REVOKED */) bad = (LONG)0x800B010C;           /* CERT_E_REVOKED */
        else if (e & 0x1 /* CERT_TRUST_IS_NOT_TIME_VALID */) bad = (LONG)0x800B0101;    /* CERT_E_EXPIRED */
        ((free_t)TT_CACHED_BUILTIN("crypt32", "CertFreeCertificateChain"))(chain);
    }
    return bad;
}
/* True when the signer cert carries szOID_KP_LIFETIME_SIGNING (1.3.6.1.4.1.311.10.3.13) */
bool signer_has_lifetime_eku(X509 *signer)
{
    if (!signer) return false;
    EXTENDED_KEY_USAGE *eku = (EXTENDED_KEY_USAGE *)X509_get_ext_d2i(signer, NID_ext_key_usage, nullptr, nullptr);
    if (!eku) return false;
    bool found = false;
    for (int i = 0; i < sk_ASN1_OBJECT_num(eku); i++) {
        char oid[64] = {};
        OBJ_obj2txt(oid, sizeof oid, sk_ASN1_OBJECT_value(eku, i), 1);
        if (!strcmp(oid, "1.3.6.1.4.1.311.10.3.13")) { found = true; break; }
    }
    EXTENDED_KEY_USAGE_free(eku);
    return found;
}
/* Map WinVerifyTrust dwProvFlags + fdwRevocationChecks to CertGetCertificateChain flags */
DWORD wtd_chain_flags(DWORD prov_flags, DWORD rev_checks)
{
    DWORD cf = (prov_flags & 0x1000u /* WTD_CACHE_ONLY_URL_RETRIEVAL */) ? 0x4u : 0u;
    if (!(prov_flags & 0x10u /* WTD_REVOCATION_CHECK_NONE */)) {
        if (prov_flags & 0x20u /* WTD_REVOCATION_CHECK_END_CERT */) cf |= 0x10000000u;
        if (prov_flags & 0x40u /* WTD_REVOCATION_CHECK_CHAIN */) cf |= 0x20000000u;
        if ((prov_flags & 0x80u /* WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT */) || rev_checks == 1 /* WTD_REVOKE_WHOLECHAIN */)
            cf |= 0x40000000u;
    }
    return cf;
}
/* Verify the chain of the OpenSSL-verified signer directly, using the PKCS#7's embedded certs/CRLs
 * rather than re-decoding the PKCS#7 with a second parser (avoids ASN.1/X509_NAME differentials). */
LONG chain_verdict(X509 *signer, STACK_OF(X509) *certs, STACK_OF(X509_CRL) *crls, const char *usage, uint64_t ts, DWORD flags, bool lifetime_signing = false)
{
    if (!signer) return (LONG)0x800B010A;   /* CERT_E_CHAINING */
    if (lifetime_signing || signer_has_lifetime_eku(signer)) ts = 0;
    unsigned char *sder = nullptr;
    int sdl = i2d_X509(signer, &sder);
    const CERT_CONTEXT *cc = sdl > 0 ? cert_create(sder, (size_t)sdl) : nullptr;
    OPENSSL_free(sder);
    if (!cc) return (LONG)0x800B010A;
    void *store = store_new_memory();
    if (!store) { cert_free(cc); return (LONG)0x800B010A; }
    typedef BOOL (WINAPI *add_cert_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **);
    typedef BOOL (WINAPI *add_crl_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CRL_CONTEXT **);
    auto add_cert = (add_cert_t)TT_CACHED_BUILTIN("crypt32", "CertAddEncodedCertificateToStore");
    auto add_crl = (add_crl_t)TT_CACHED_BUILTIN("crypt32", "CertAddEncodedCRLToStore");
    for (int i = 0; certs && i < sk_X509_num(certs); i++) {
        X509 *x = sk_X509_value(certs, i);
        if (!x) continue;
        unsigned char *der = nullptr;
        int dl = i2d_X509(x, &der);
        if (dl > 0 && add_cert) add_cert(store, 1 /* X509_ASN_ENCODING */, der, (DWORD)dl, 4 /* CERT_STORE_ADD_ALWAYS */, nullptr);
        OPENSSL_free(der);
    }
    bool has_crl = false;
    for (int i = 0; crls && i < sk_X509_CRL_num(crls); i++) {
        X509_CRL *crl = sk_X509_CRL_value(crls, i);
        if (!crl) continue;
        unsigned char *der = nullptr;
        int dl = i2d_X509_CRL(crl, &der);
        if (dl > 0 && add_crl && add_crl(store, 1 /* X509_ASN_ENCODING */, der, (DWORD)dl, 4 /* CERT_STORE_ADD_ALWAYS */, nullptr)) has_crl = true;
        OPENSSL_free(der);
    }
    /* CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT; unasked (no explicit revocation check flags) only against
     * the embedded CRLs and the cache (CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY): no fetching */
    if (has_crl && !(flags & 0x70000000u)) flags |= 0x40000000u | 0x80000000u;
    LONG bad = chain_check(store, cc, usage, ts, flags);
    store_close(store);
    cert_free(cc);
    return bad;
}
/* a SignerInfo's signature over its authenticated attributes by `x`, and its messageDigest attribute
 * against the hash of `data` */
bool signer_attrs_ok(PKCS7_SIGNER_INFO *si, X509 *x, const unsigned char *data, size_t n)
{
    if (!si || !x || !si->digest_alg || !si->digest_alg->algorithm || !si->auth_attr || !si->enc_digest) return false;
    const EVP_MD *md = EVP_get_digestbyobj(si->digest_alg->algorithm);
    if (!md) return false;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (EVP_Digest(data, n, h, &hl, md, NULL) != 1) return false;
    const ASN1_OCTET_STRING *want = PKCS7_digest_from_attributes(si->auth_attr);
    if (!want || !ASN1_STRING_get0_data(want) || (unsigned)asn1_len(want) != hl || memcmp(ASN1_STRING_get0_data(want), h, hl)) return false;
    unsigned char *abuf = NULL;
    int alen = ASN1_item_i2d((ASN1_VALUE *)si->auth_attr, &abuf, ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
    bool ok = verify_signer_sig(si, x, md, abuf, alen);
    OPENSSL_free(abuf);
    return ok;
}
/* the timestamper must name time stamping in its extended key usage (Windows: a timestamp without it
 * counts as none); a certificate without the extension does not qualify */
bool tsa_eku_ok(X509 *x)
{
    return x && (X509_get_extension_flags(x) & EXFLAG_XKUSAGE) && (X509_get_extended_key_usage(x) & XKU_TIMESTAMP);
}
uint64_t asn1_time_ft(const ASN1_TIME *t)
{
    struct tm tm;
    if (!t || ASN1_TIME_to_tm(t, &tm) != 1) return 0;
    /* days since 1601-01-01 from the civil date, without time_t (32 bits on i386: dates after 2038 would wrap) */
    long long y = tm.tm_year + 1900LL, m = tm.tm_mon + 1, d = tm.tm_mday;
    y -= m <= 2;
    long long era = (y >= 0 ? y : y - 399) / 400, yoe = y - era * 400;
    long long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long long days = era * 146097 + doe - 719468 + 134774;   /* 719468: 0000-03-01 -> 1970-01-01; 134774: 1601 -> 1970 */
    long long s = days * 86400LL + tm.tm_hour * 3600LL + tm.tm_min * 60LL + tm.tm_sec;
    return s > 0 ? (uint64_t)s * 10000000ull : 0;
}
/* the time of the signer's timestamp (FILETIME), 0 when it has none that verifies: an RFC 3161 token
 * (unsigned attribute 1.3.6.1.4.1.311.3.3.1) whose messageImprint is the hash of the signer's signature,
 * or an Authenticode countersignature (1.2.840.113549.1.9.6) whose messageDigest is (its signingTime);
 * either signed correctly by a certificate whose chain is trusted for time stamping */
uint64_t timestamp_ft(const p7msg *m, DWORD flags)
{
    if (!m) return 0;
    const ASN1_OCTET_STRING *sig = m->signer0_sig();
    if (!sig) return 0;
    const unsigned char *sv = ASN1_STRING_get0_data(sig); int sn_i = asn1_len(sig);
    if (!sv || sn_i <= 0) return 0;
    size_t sn = (size_t)sn_i;
    int na = m->unauth_count();
    for (int i = 0; i < na; i++) {
        X509_ATTRIBUTE *a = m->unauth_attr(i);
        if (!a) continue;
        const ASN1_OBJECT *aobj = X509_ATTRIBUTE_get0_object(a);
        if (!aobj) continue;
        char o[64]; OBJ_obj2txt(o, sizeof o, aobj, 1);
        int nval = X509_ATTRIBUTE_count(a);
        for (int j = 0; j < nval; j++) {
            const ASN1_TYPE *v = X509_ATTRIBUTE_get0_type(a, j);
            if (!v || v->type != V_ASN1_SEQUENCE || !v->value.sequence) continue;
            const unsigned char *p = ASN1_STRING_get0_data(v->value.sequence); long n = asn1_len(v->value.sequence);
            if (!p || n <= 0) continue;
            uint64_t ft = 0;
            if (!strcmp(o, "1.3.6.1.4.1.311.3.3.1")) {
                /* RFC 3161 TSA tokens use CMS SignedData (often v3 with [1..3] CertificateChoices /
                 * [1] RevocationInfoChoices that legacy d2i_PKCS7 rejects). */
                const unsigned char *tp = p;
                CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &tp, n);
                if (cms && OBJ_obj2nid(CMS_get0_type(cms)) == NID_pkcs7_signed) {
                    p7msg tm;
                    tm.cms = cms;
                    tm.cms_certs = CMS_get1_certs(cms);
                    tm.cms_crls = CMS_get1_crls(cms);
                    std::vector<unsigned char> tst;
                    bool whole = true; X509 *tsa = nullptr;
                    if (signed_content(&tm, tst, &whole) && whole && !verify_signer(&tm, tst, true, &tsa)) {
                        const unsigned char *q = tst.data();
                        if (TS_TST_INFO *ti = d2i_TS_TST_INFO(NULL, &q, (long)tst.size())) {
                            TS_MSG_IMPRINT *mi = TS_TST_INFO_get_msg_imprint(ti);
                            X509_ALGOR *malg = mi ? TS_MSG_IMPRINT_get_algo(mi) : nullptr;
                            const EVP_MD *md = (malg && malg->algorithm) ? EVP_get_digestbyobj(malg->algorithm) : nullptr;
                            ASN1_OCTET_STRING *want = mi ? TS_MSG_IMPRINT_get_msg(mi) : nullptr;
                            unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
                            if (md && want && ASN1_STRING_get0_data(want) && EVP_Digest(sv, sn, h, &hl, md, NULL) &&
                                (unsigned)asn1_len(want) == hl && !memcmp(ASN1_STRING_get0_data(want), h, hl))
                                ft = asn1_time_ft(TS_TST_INFO_get_time(ti));
                            TS_TST_INFO_free(ti);
                        }
                        if (ft && (!tsa_eku_ok(tsa) || chain_verdict(tsa, tm.certs(), tm.crls(), "1.3.6.1.5.5.7.3.8", ft, flags))) ft = 0;
                    }
                } else {
                    CMS_ContentInfo_free(cms);
                }
            } else if (!strcmp(o, "1.2.840.113549.1.9.6")) {
                PKCS7_SIGNER_INFO *cs = d2i_PKCS7_SIGNER_INFO(NULL, &p, n);
                X509 *x = (cs && cs->issuer_and_serial && cs->issuer_and_serial->issuer && cs->issuer_and_serial->serial)
                    ? X509_find_by_issuer_and_serial(m->certs(), cs->issuer_and_serial->issuer, cs->issuer_and_serial->serial)
                    : nullptr;
                if (x && tsa_eku_ok(x) && signer_attrs_ok(cs, x, sv, sn)) {
                    const ASN1_TYPE *st = PKCS7_get_signed_attribute(cs, NID_pkcs9_signingTime);
                    if (st && (st->type == V_ASN1_UTCTIME || st->type == V_ASN1_GENERALIZEDTIME)) ft = asn1_time_ft(st->value.utctime);
                    if (ft && chain_verdict(x, m->certs(), m->crls(), "1.3.6.1.5.5.7.3.8", ft, flags)) ft = 0;
                }
                PKCS7_SIGNER_INFO_free(cs);
            }
            if (ft) return ft;
        }
    }
    return 0;
}
/* verdicts of signatures this process has verified (like the chain engine's cache): SHA-256 of the
 * signature blob (signer, certificates, timestamps), the chain flags and the weak-hash and root update
 * policy values; only successes, for 30 s at most and only while no trusted store changed */
struct verdict_entry { unsigned char key[32]; unsigned gen; uint64_t at; uint64_t ts; };
uint64_t verdict_now_ms() { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000; }
DWORD hklm_dword(const char16_t *key, const char16_t *name)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *reg_get_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    DWORD v = 0, n = sizeof v;
    if (((reg_get_t)TT_CACHED_BUILTIN("advapi32", "RegGetValueW"))((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)key, (const WCHAR *)name, 0x10 /* RRF_RT_REG_DWORD */, nullptr, &v, &n)) return 0xFFFFFFFF;
    return v;
}
pthread_mutex_t verdict_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<verdict_entry> *verdicts;
bool verdict_key(Bytes sig, DWORD flags, unsigned char key[32])
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) return false;
    unsigned l = 0;
    DWORD pol[2] = { hklm_dword(u"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CertDllCreateCertificateChainEngine\\Config\\Default", u"WeakMd5AllFlags"),
                     hklm_dword(u"Software\\Policies\\Microsoft\\SystemCertificates\\AuthRoot", u"DisableRootAutoUpdate") };
    bool ok = EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(c, sig.data(), sig.size()) == 1 &&
              EVP_DigestUpdate(c, &flags, sizeof flags) == 1 &&
              EVP_DigestUpdate(c, pol, sizeof pol) == 1 &&
              EVP_DigestFinal_ex(c, key, &l) == 1;
    EVP_MD_CTX_free(c);
    return ok;
}
/* g: the trust generation from before the verdict was looked for */
bool verdict_cached(const unsigned char key[32], unsigned g, uint64_t *ts_out)
{
    tt::SysvScopedLock l(verdict_lock);
    uint64_t now = verdict_now_ms();
    if (verdicts) for (auto &v : *verdicts) if (!memcmp(v.key, key, 32) && v.gen == g && now - v.at < 30000) {
        *ts_out = v.ts;
        return true;   /* 30 s at most */
    }
    return false;
}
void verdict_remember(const unsigned char key[32], unsigned g, uint64_t ts)
{
    tt::SysvScopedLock l(verdict_lock);
    if (!verdicts) {
        verdicts = new (std::nothrow) std::vector<verdict_entry>();
        if (!verdicts) return;
    }
    uint64_t now = verdict_now_ms();
    for (auto &v : *verdicts) if (!memcmp(v.key, key, 32)) { v.gen = g; v.at = now; v.ts = ts; return; }
    if (verdicts->size() >= 256) verdicts->erase(verdicts->begin());
    if (!tt::try_vec_grow(*verdicts, verdicts->size() + 1u)) return;
    verdict_entry v; memcpy(v.key, key, 32); v.gen = g; v.at = now; v.ts = ts;
    verdicts->push_back(v);
}
/* Extract nested Authenticode signatures (szOID_NESTED_SIGNATURE = 1.3.6.1.4.1.311.2.4.1) from a primary PKCS#7/CMS */
void extract_nested_sigs(Bytes primary_sig, std::vector<std::vector<unsigned char>> &out)
{
    out.clear();
    if (primary_sig.empty()) return;
    p7msg *m = msg_from_der(primary_sig.data(), primary_sig.size());
    if (!m) return;
    int na = m->unauth_count();
    for (int i = 0; i < na; i++) {
        X509_ATTRIBUTE *a = m->unauth_attr(i);
        if (!a) continue;
        const ASN1_OBJECT *aobj = X509_ATTRIBUTE_get0_object(a);
        if (!aobj) continue;
        char o[64];
        OBJ_obj2txt(o, sizeof o, aobj, 1);
        if (strcmp(o, "1.3.6.1.4.1.311.2.4.1")) continue;
        int nval = X509_ATTRIBUTE_count(a);
        for (int j = 0; j < nval; j++) {
            const ASN1_TYPE *v = X509_ATTRIBUTE_get0_type(a, j);
            if (!v || v->type != V_ASN1_SEQUENCE || !v->value.sequence) continue;
            const unsigned char *p = ASN1_STRING_get0_data(v->value.sequence);
            long n = asn1_len(v->value.sequence);
            if (!p || n <= 0) continue;
            if (p7msg *nm = msg_from_der(p, (size_t)n)) {
                delete nm;
                std::vector<unsigned char> blob;
                if (!tt::try_vec_grow(blob, (size_t)n) || !tt::try_vec_grow(out, out.size() + 1)) break;
                blob.assign(p, p + n);
                out.push_back(std::move(blob));
            }
        }
    }
    delete m;
}
/* WinVerifyTrust on one file with a specific PKCS#7 signature blob (streaming PE fd or mapped Bytes) */
LONG verify_pe_sig_impl(const SubjectFd *pe_sf, Bytes f, Bytes sig, const std::string &name,
                        bool root_store = true, DWORD chain_flags = 0,
                        std::vector<unsigned char> *verified_signer_der = nullptr, bool hash_only = false,
                        bool lifetime_signing = false, uint64_t *verified_ts = nullptr)
{
    if (verified_ts) *verified_ts = 0;
    p7msg *m = msg_from_der(sig.data(), sig.size());
    if (!m) return hash_only ? (LONG)0x800B0100 : (LONG)0x8009200D;   /* CRYPT_E_BAD_MSG */
    std::vector<unsigned char> content, want, have;
    const EVP_MD *md = nullptr;
    LONG r = 0;
    bool whole = true;
    if (!signed_content(m, content, &whole) || !indirect_digest(content, &md, want)) r = (LONG)0x80096010;
    else if (!(pe_sf ? pe_image_hash_fd(pe_sf->fd, pe_sf->size, md, have, true) : file_image_hash(f, md, have)) || have != want)
        r = (LONG)0x80096010;   /* the file was changed after signing */
    if (hash_only && r == (LONG)0x80096010) r = (LONG)0x800B0100;   /* WTD_HASH_ONLY_FLAG: bad digest reports TRUST_E_NOSIGNATURE */
    X509 *signer = nullptr;
    if (!r) r = verify_signer(m, content, whole, &signer);
    if (signer && verified_signer_der) {
        unsigned char *der = nullptr;
        int dl = i2d_X509(signer, &der);
        if (dl > 0) verified_signer_der->assign(der, der + dl);
        OPENSSL_free(der);
    }
    /* the chain against the Root store, for every format as on Windows (DECISION 18 for packages and
     * cabinets, topic 101 for PE images): a chain that ends in a self-signed certificate the Root store
     * does not hold is CERT_E_UNTRUSTEDROOT, one that reaches no root (an issuer left out of the
     * signature and not in the stores: a partial chain) CERT_E_CHAINING (Wine's wintrust tests: the
     * same for such a signature). The Root store covers the Microsoft Root Program through automatic
     * root update (crypt_chain.cpp), so honest third-party signatures anchor as they do on Windows. */
    if (!r && root_store && !hash_only) {
        unsigned char key[32];
        bool have_key = verdict_key(sig, chain_flags | (lifetime_signing ? 0x800u : 0u), key);
        uint64_t ts = 0;
        unsigned gen = trust_generation();
        if (have_key && verdict_cached(key, gen, &ts)) {
            if (verified_ts) *verified_ts = ts;
        } else {
            ts = (lifetime_signing || signer_has_lifetime_eku(signer)) ? 0 : timestamp_ft(m, chain_flags);
            if (verified_ts) *verified_ts = ts;
            r = chain_verdict(signer, m->certs(), m->crls(), "1.3.6.1.5.5.7.3.3",
                              ts, chain_flags, lifetime_signing);
            if (!r && have_key) verdict_remember(key, gen, ts);
        }
    }
    if (!r && signer && __builtin_expect(tt_debug, 0)) {
        X509_STORE *trust = X509_STORE_new();
        X509_STORE_CTX *ctx = trust ? X509_STORE_CTX_new() : nullptr;
        if (trust && ctx) {
            void *root = system_store_open("Root");
            for (const CERT_CONTEXT *c : store_certs(root)) { if (X509 *x = cert_x509(c)) X509_STORE_add_cert(trust, x); cert_free(c); }
            store_close(root);
            if (X509_STORE_CTX_init(ctx, trust, signer, m->certs()) == 1) {
                X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_ANY);
                X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), X509_V_FLAG_NO_CHECK_TIME);
                int ok = X509_verify_cert(ctx);
                char sub[256]; X509_NAME_oneline(X509_get_subject_name(signer), sub, sizeof sub);
                TT_TRACE("WinVerifyTrust(%s): signed by %s, chain %s\n", name.c_str(), sub, ok == 1 ? "trusted" : X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)));
            }
        }
        X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
    }
    if (r) TT_TRACE("WinVerifyTrust(%s): %#x\n", name.c_str(), (unsigned)(DWORD)r);
    delete m;
    return r;
}
/* WinVerifyTrust on one file (a PE image, a Windows Installer package or a cabinet): 0 or a TRUST_E_* code */
LONG verify_pe(Bytes f, const std::string &name, bool root_store = true, DWORD chain_flags = 0,
               std::vector<unsigned char> *verified_signer_der = nullptr, bool hash_only = false)
{
    std::vector<unsigned char> sig;
    if (!file_signature(f, &sig)) {
        if (!hash_only && !is_pe_file(f) && !is_cfb(f) && !is_cab_file(f))
            return (LONG)0x800B0003;   /* TRUST_E_SUBJECT_FORM_UNKNOWN */
        return (LONG)0x800B0100;       /* TRUST_E_NOSIGNATURE */
    }
    return verify_pe_sig_impl(nullptr, f, sig, name, root_store, chain_flags, verified_signer_der, hash_only);
}
} // namespace

/* Authenticode check of a file Titania itself runs (the VC++ redistributable, src/redist.cpp): the
 * WinVerifyTrust checks above, then the signer's chain built from the signature's certificates must
 * end at one of the given roots (DER) and only there, and the signer must carry the extended key
 * usage extension with code signing in it. The host CA store plays no part. Validity periods are not
 * checked: the signatures are timestamped and outlive their leaf certificates, as on Windows.
 * Returns 0 or a TRUST_E_ and CERT_E_ code; the signer's subject ("/C=US/.../O=Microsoft
 * Corporation/CN=...") goes to subject, its organization and common name, each exactly as the one
 * such RDN holds it ("" when there is none or more than one), to org and cn (each 256 bytes). */
LONG tt_authenticode_check_file(const char *unix_path, const unsigned char *const *roots, const size_t *root_lens, int nroots,
                                char *subject, size_t subject_size, char *org, char *cn)
{
    if (subject && subject_size) subject[0] = 0;
    if (org) org[0] = 0;
    if (cn) cn[0] = 0;
    SubjectFd sf;
    if (!sf.open_unix(unix_path)) return (LONG)0x80092003;   /* CRYPT_E_FILE_ERROR */
    tt::TryBuf pe_sig;
    std::vector<unsigned char> vec_sig;
    Bytes sig;
    LONG r = 0;
    if (is_pe_fd(sf.fd, sf.size)) {
        if (!pe_signature_fd(sf.fd, sf.size, nullptr, nullptr, nullptr, &pe_sig))
            return (LONG)0x800B0100;   /* TRUST_E_NOSIGNATURE */
        sig = Bytes((const unsigned char *)pe_sig.data(), pe_sig.size());
        r = verify_pe_sig_impl(&sf, Bytes(), sig, unix_path, false);
    } else {
        FileView fv;
        if (!fv.map_fd(sf.fd)) return (LONG)0x80092003;
        r = verify_pe(fv, unix_path, false);   /* the chain is checked below, against the given roots only */
        if (!r) {
            file_signature(fv, &vec_sig);
            sig = vec_sig;
        }
    }
    if (r) return r;
    p7msg *m = msg_from_der(sig.data(), sig.size());
    if (!m) return (LONG)0x8009200D;
    X509 *signer = m->signer0_cert();
    if (!signer) { delete m; return (LONG)0x800B0100; }
    X509_STORE *trust = X509_STORE_new();
    X509_STORE_CTX *ctx = trust ? X509_STORE_CTX_new() : nullptr;
    if (!trust || !ctx) {
        X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
        delete m;
        return (LONG)0x8007000E; /* E_OUTOFMEMORY */
    }
    for (int i = 0; i < nroots; i++) {
        const unsigned char *p = roots[i];
        if (X509 *x = d2i_X509(NULL, &p, (long)root_lens[i])) { X509_STORE_add_cert(trust, x); X509_free(x); }
    }
    if (X509_STORE_CTX_init(ctx, trust, signer, m->certs()) != 1) {
        X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
        delete m;
        return (LONG)0x8007000E; /* E_OUTOFMEMORY */
    }
    X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_ANY);
    X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), X509_V_FLAG_NO_CHECK_TIME);
    int ok = X509_verify_cert(ctx);
    if (ok != 1) {
        int e = X509_STORE_CTX_get_error(ctx);
        r = e == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || e == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN ||
            e == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT || e == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ? (LONG)0x800B0109 /* CERT_E_UNTRUSTEDROOT */
                                                                                                  : (LONG)0x800B010A; /* CERT_E_CHAINING */
        TT_TRACE("authenticode %s: chain: %s\n", unix_path, X509_verify_cert_error_string(e));
    } else {
        /* code signing listed in the extended key usage (review 73a F7: a leaf without the extension
         * passed, X509_get_extended_key_usage reports every usage then) */
        uint32_t xku = X509_get_extended_key_usage(signer);
        if (!(X509_get_extension_flags(signer) & EXFLAG_XKUSAGE) || !(xku & XKU_CODE_SIGN)) r = (LONG)0x800B0110;   /* CERT_E_WRONG_USAGE */
    }
    if (subject && subject_size) X509_NAME_oneline(X509_get_subject_name(signer), subject, (int)subject_size);
    const X509_NAME *sn = X509_get_subject_name(signer);
    auto one = [&](int nid, char *out) {
        int i = X509_NAME_get_index_by_NID(sn, nid, -1);
        if (!out || i < 0 || X509_NAME_get_index_by_NID(sn, nid, i) >= 0) return;   /* none, or more than one */
        const ASN1_STRING *v = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(sn, i));
        unsigned char *u = nullptr;
        int n = ASN1_STRING_to_UTF8(&u, v);
        if (n > 0 && n < 256 && !memchr(u, 0, (size_t)n)) { memcpy(out, u, (size_t)n); out[n] = 0; }
        OPENSSL_free(u);
    };
    one(NID_organizationName, org);
    one(NID_commonName, cn);
    X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
    delete m;
    return r;
}

/* CryptQueryObject: a file or blob holding a signed PE, a PKCS#7 message or a certificate */
static WINAPI BOOL tt_CryptQueryObject(DWORD t, const void *o, DWORD ect, DWORD eft, DWORD f, DWORD *et, DWORD *ct, DWORD *ft, void **s, void **m, const void **c)
{
    (void)f;
    if ((et && !tt_mem_writable(et, sizeof(*et))) || (ct && !tt_mem_writable(ct, sizeof(*ct))) ||
        (ft && !tt_mem_writable(ft, sizeof(*ft))) || (s && !tt_mem_writable(s, sizeof(*s))) ||
        (m && !tt_mem_writable(m, sizeof(*m))) || (c && !tt_mem_writable(c, sizeof(*c)))) {
        tt_set_last_error(E_INVALIDARG_);
        return FALSE;
    }
    if (s) *s = NULL;
    if (m) *m = NULL;
    if (c) *c = NULL;
    tt::TryBuf blob_snap;
    FileView data;
    SubjectFd sf;
    bool stream_pe = false;
    if (t == 1 /* CERT_QUERY_OBJECT_FILE */) {
        size_t olen = 0;
        if (!o || !tt_peek_len((const WCHAR *)o, &olen)) {
            tt_set_last_error(E_INVALIDARG_);
            return FALSE;
        }
        if (!sf.open_w((const WCHAR *)o)) {
            if (__builtin_expect(tt_debug, 0)) {
                char *u = o ? tt_w2u((const WCHAR *)o, -1) : nullptr;
                TT_TRACE("CryptQueryObject(FILE, '%s') failed: cannot read file\n", u ? u : "(null)");
                free(u);
            }
            tt_set_last_error(0x80070002u);   /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
            return FALSE;
        }
        if (sf.size == 0) {
            tt_set_last_error(0x80004005u);   /* E_FAIL: empty file cannot be mapped by CryptQueryObject */
            return FALSE;
        }
        if (is_pe_fd(sf.fd, sf.size)) {
            stream_pe = true;
        } else if (!data.map_fd(sf.fd)) {
            if (__builtin_expect(tt_debug, 0)) {
                char *u = o ? tt_w2u((const WCHAR *)o, -1) : nullptr;
                TT_TRACE("CryptQueryObject(FILE, '%s') failed: cannot read file\n", u ? u : "(null)");
                free(u);
            }
            tt_set_last_error(0x80070002u);
            return FALSE;
        }
    }
    else if (t == 2 /* CERT_QUERY_OBJECT_BLOB */ && o) {
        BLOB_ b{};
        if (!tt_peek_copy(&b, o, sizeof b) || !b.cbData || !b.pbData || !tt_mem_readable(b.pbData, b.cbData)) {
            tt_set_last_error(E_INVALIDARG_);
            return FALSE;
        }
        if (!blob_snap.resize(b.cbData)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(blob_snap.bytes(), b.pbData, b.cbData)) {
            tt_set_last_error(E_INVALIDARG_);
            return FALSE;
        }
        data.borrow(Bytes(blob_snap.bytes(), blob_snap.size()));
    }
    else {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CryptQueryObject: invalid args type=%u obj=%p\n", (unsigned)t, o);
        tt_set_last_error(E_INVALIDARG_);
        return FALSE;
    }
    bool allow_bin = (eft & 2u /* CERT_QUERY_FORMAT_FLAG_BINARY */) != 0;
    /* a message, certificate or PFX in binary is a DER SEQUENCE: anything else (an .exe of any size) is not
     * handed to decoders that copy their whole input */
    bool is_der = !data.empty() && data[0] == 0x30;
    bool allow_b64 = (eft & 4u /* CERT_QUERY_FORMAT_FLAG_BASE64_ENCODED */) != 0;
    auto out_msg = [&](void *msg, DWORD type, DWORD fmt) {
        if (et) *et = 0x10001;   /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */
        if (ct) *ct = type;
        if (ft) *ft = fmt;
        if (s) *s = msg_cert_store(msg);
        if (m) *m = msg; else msg_close(msg);
        return TRUE;
    };
    auto decode_b64_any = [&](const char *s_in, size_t slen, tt::TryBuf &out) -> bool {
        tt::TryBuf empty; out.swap(empty);
        bool oom = false;
        size_t bo = 0, bl = 0;
        if (find_pem(s_in, slen, &bo, &bl, nullptr) && from_base64(s_in + bo, bl, out, oom)) return !oom && out.size() > 0;
        if (oom) return false;
        tt::TryBuf empty2; out.swap(empty2);
        return from_base64(s_in, slen, out, oom) && !oom && out.size() > 0;
    };
    auto decode_b64_a = [&](tt::TryBuf &out) -> bool {
        if (data.empty()) return false;
        /* Reject UTF-16LE buffers (embedded NULs before trailing NUL) for ASCII Base64 */
        size_t slen = data.size();
        while (slen > 0 && data[slen - 1] == 0) slen--;
        if (!slen) return false;
        for (size_t i = 0; i < slen; i++) if (data[i] == 0) return false;
        return decode_b64_any((const char *)data.data(), slen, out);
    };
    auto decode_b64_w = [&](tt::TryBuf &out) -> bool {
        if (data.size() < 4 || (data.size() & 1u)) return false;
        size_t wlen = data.size() / 2;
        while (wlen > 0 && !data[2 * wlen - 1] && !data[2 * wlen - 2]) wlen--;
        if (!wlen) return false;
        tt::TryBuf ascii;
        char chunk[1024];
        for (size_t off = 0; off < wlen;) {
            size_t take = std::min<size_t>(sizeof chunk, wlen - off);
            for (size_t i = 0; i < take; i++) {
                uint16_t ch = tt_rd16_le(data.data() + (off + i) * 2);
                chunk[i] = ch < 128 ? (char)ch : '?';
            }
            if (!ascii.append(chunk, take)) return false;
            off += take;
        }
        return decode_b64_any(ascii.data(), ascii.size(), out);
    };
    std::vector<unsigned char> sig;
    if (stream_pe) {
        tt::TryBuf pe_sig;
        if (allow_bin && (ect & (1u << 10)) && pe_signature_fd(sf.fd, sf.size, nullptr, nullptr, nullptr, &pe_sig)) {
            DWORD e;
            if (void *msg = msg_decode((const unsigned char *)pe_sig.data(), pe_sig.size(), true, &e)) return out_msg(msg, 10, 1);
        }
        if (__builtin_expect(tt_debug, 0)) {
            char *u = o ? tt_w2u((const WCHAR *)o, -1) : nullptr;
            TT_TRACE("CryptQueryObject(type=1, file='%s', ect=%#x, size=%llu): no matching content\n",
                     u ? u : "(null)", (unsigned)ect, (unsigned long long)sf.size);
            free(u);
        }
        tt_set_last_error(E_NO_MATCH);
        return FALSE;
    }
    if (allow_bin && (ect & (1u << 10)) && file_signature(data, &sig)) {   /* CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED */
        bool temp_ok = true;
        if (t == 2 /* CERT_QUERY_OBJECT_BLOB */) {
            typedef DWORD (WINAPI *gtp_t)(DWORD, WCHAR *);
            typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
            auto gtp = (gtp_t)TT_CACHED_BUILTIN("kernel32", "GetTempPathW");
            auto gfa = (gfa_t)TT_CACHED_BUILTIN("kernel32", "GetFileAttributesW");
            WCHAR sbo[512];
            WCHAR *tp = sbo;
            std::vector<WCHAR> heap_tp;
            DWORD cap = 512;
            DWORD n = gtp ? gtp(cap, tp) : 0;
            while (gtp && n >= cap) {
                if (n == UINT32_MAX) { n = 0; break; }
                size_t want = (size_t)n + 1u;
                if (!tt::try_vec_grow(heap_tp, want)) { n = 0; break; }
                heap_tp.resize(want);
                tp = heap_tp.data();
                cap = (DWORD)want;
                n = gtp(cap, tp);
            }
            DWORD attr = (gfa && n > 0 && n < cap) ? gfa(tp) : 0xFFFFFFFFu;
            if (attr == 0xFFFFFFFFu || !(attr & 0x10u)) temp_ok = false;
        }
        if (temp_ok) {
            DWORD e;
            if (void *msg = msg_decode(sig.data(), sig.size(), true, &e)) return out_msg(msg, 10, 1);
        }
    }
    if (allow_bin && is_der && (ect & (1u << 8))) {
        DWORD e;
        if (void *msg = msg_decode(data.data(), data.size(), true, &e)) return out_msg(msg, 8, 1);
    }
    if (allow_b64 && (ect & (1u << 8))) {
        tt::TryBuf dec;
        if (decode_b64_a(dec) || decode_b64_w(dec)) {
            DWORD e;
            if (void *msg = msg_decode((const unsigned char *)dec.data(), dec.size(), true, &e)) return out_msg(msg, 8, 2);
        }
    }
    if (ect & (1u << 1)) {   /* CERT_QUERY_CONTENT_FLAG_CERT: DER or ASCII Base64/PEM */
        auto try_cert = [&](Bytes der, DWORD fmt) -> BOOL {
            if (const CERT_CONTEXT *x = der.empty() ? nullptr : cert_create(der.data(), der.size())) {
                if (et) *et = 1;
                if (ct) *ct = 1;    /* CERT_QUERY_CONTENT_CERT */
                if (ft) *ft = fmt;
                void *st = store_new_memory();
                const CERT_CONTEXT *in = nullptr;
                typedef BOOL (WINAPI *add_t)(void *, const CERT_CONTEXT *, DWORD, const CERT_CONTEXT **);
                ((add_t)TT_CACHED_BUILTIN("crypt32", "CertAddCertificateContextToStore"))(st, x, 4, &in);
                cert_free(x);
                if (s) *s = st; else store_close(st);
                if (c) *c = in; else cert_free(in);
                return TRUE;
            }
            return FALSE;
        };
        if (allow_bin && is_der && try_cert(data, 1)) return TRUE;
        if (allow_b64) {
            tt::TryBuf dec;
            if (decode_b64_a(dec) && try_cert(Bytes((const unsigned char *)dec.data(), dec.size()), 2)) return TRUE;
        }
    }
    if (allow_bin && is_der && (ect & (1u << 12))) {   /* CERT_QUERY_CONTENT_FLAG_PFX */
        typedef BOOL (WINAPI *ispfx_t)(BLOB_ *);
        auto ispfx = (ispfx_t)TT_CACHED_BUILTIN("crypt32", "PFXIsPFXBlob");
        BLOB_ pb = { (DWORD)data.size(), (BYTE *)data.data() };
        if (ispfx && ispfx(&pb)) {
            if (et) *et = 1;    /* X509_ASN_ENCODING */
            if (ct) *ct = 12;   /* CERT_QUERY_CONTENT_PFX */
            if (ft) *ft = 1;    /* CERT_QUERY_FORMAT_BINARY */
            return TRUE;
        }
    }
    if (__builtin_expect(tt_debug, 0)) {
        if (t == 1 /* CERT_QUERY_OBJECT_FILE */) {
            char *u = o ? tt_w2u((const WCHAR *)o, -1) : nullptr;
            TT_TRACE("CryptQueryObject(type=1, file='%s', ect=%#x, size=%zu): no matching content\n",
                     u ? u : "(null)", (unsigned)ect, data.size());
            free(u);
        } else {
            TT_TRACE("CryptQueryObject(type=%u, ect=%#x, size=%zu): no matching content\n",
                     (unsigned)t, (unsigned)ect, data.size());
        }
    }
    tt_set_last_error(E_NO_MATCH);
    return FALSE;
}

/* ---- WinVerifyTrust: Authenticode of a file or catalog (path or handle), with provider data for the
 * WTHelper* functions while the state is open (WTD_STATEACTION_VERIFY ... CLOSE) ---- */
namespace cr {
bool map_handle(HANDLE h, FileView &out, size_t max)
{
    DWORD acc = 0;
    tt::Ref fo = tt_ref_rights(h, TT_OBJ_FILE, &acc);
    if (!fo || (acc && !(acc & 1 /* FILE_READ_DATA */))) return false;   /* as ReadFile, and Windows' mapping, refuse it */
    return out.map_fd(fo->u.file.fd, max);
}
} // namespace cr
namespace {
constexpr DWORD WVT_MAGIC = 0x54535657;
/* All dynamic arrays inside pd (pahStores, pasSigners, pasCertChain, pasCounterSigners, pasProvPrivData)
 * are process heap memory, as from pfnAlloc: the program grows them with WintrustLoadFunctionPointers' pfnAdd*
 * functions (wt_append) and may free or replace them itself.
 * pd MUST stay at offset 0 followed immediately by pSigState/pSigSettings (Win8+ CRYPT_PROVIDER_DATA tail)
 * because Windows callers cast hWVTStateData directly to CRYPT_PROVIDER_DATA *. */
struct WINTRUST_SIGNATURE_SETTINGS_ {
    DWORD cbStruct;
    DWORD dwIndex;
    DWORD dwFlags;
    DWORD cSecondarySigs;
    DWORD dwVerifiedSigIndex;
    void *pCryptoPolicy;
};
static_assert(sizeof(WINTRUST_SIGNATURE_SETTINGS_) == (TT_64 ? 32 : 24), "WINTRUST_SIGNATURE_SETTINGS ABI");
struct CRYPT_PROVIDER_SIGSTATE_ {
    DWORD cbStruct;
    void **rhSecondarySigs;
    void *hPrimarySig;
    BOOL fFirstAttemptMade;
    BOOL fNoMoreSigs;
    DWORD cSecondarySigs;
    DWORD dwCurrentIndex;
    BOOL fSupportMultiSig;
    DWORD dwCryptoPolicySupport;
    DWORD iAttemptCount;
    BOOL fCheckedSealing;
    void *pSealingSignature;
};
static_assert(sizeof(CRYPT_PROVIDER_SIGSTATE_) == (TT_64 ? 64 : 48), "CRYPT_PROVIDER_SIGSTATE ABI");
struct wvt_state {
    PROV_DATA pd{};
    void *pSigState = nullptr;
    void *pSigSettings = nullptr;
    DWORD magic = WVT_MAGIC;
    std::atomic<int> refs{1};
    DWORD steps[38] = {};
    void *msg = nullptr;
    void *primary_msg = nullptr;
    std::vector<void *> secondary_msgs;
    CRYPT_PROVIDER_SIGSTATE_ sig_state{};
    const void *chain = nullptr;
    std::vector<BYTE> signer_info;
    GUID_ action{};
};
static_assert(offsetof(wvt_state, pd) == 0, "hWVTStateData == &pd");
static_assert(offsetof(PROV_DATA, hWndParent) == (TT_64 ? 0x18 : 0x0C), "CRYPT_PROVIDER_DATA.hWndParent ABI");
static_assert(offsetof(wvt_state, pSigState) == sizeof(PROV_DATA), "CRYPT_PROVIDER_DATA.pSigState ABI");
static_assert(offsetof(wvt_state, pSigSettings) == sizeof(PROV_DATA) + sizeof(void *), "CRYPT_PROVIDER_DATA.pSigSettings ABI");
pthread_mutex_t wvt_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<wvt_state *> *wvt_states;
void free_prov_sgnrs(PROV_SGNR *sgnrs, DWORD count)
{
    if (!sgnrs) return;
    for (DWORD i = 0; i < count; i++) {
        if (sgnrs[i].pasCertChain) {
            for (DWORD j = 0; j < sgnrs[i].csCertChain; j++) {
                if (sgnrs[i].pasCertChain[j].pCert) cert_free(sgnrs[i].pasCertChain[j].pCert);
            }
            tt_heap_free(sgnrs[i].pasCertChain);
        }
        free_prov_sgnrs(sgnrs[i].pasCounterSigners, sgnrs[i].csCounterSigners);
    }
    tt_heap_free(sgnrs);
}
void wvt_destroy(wvt_state *s)
{
    free_prov_sgnrs(s->pd.pasSigners, s->pd.csSigners);
    if (s->pd.pahStores) {
        for (DWORD i = 0; i < s->pd.chStores; i++) {
            if (s->pd.pahStores[i]) store_close(s->pd.pahStores[i]);
        }
        tt_heap_free(s->pd.pahStores);
    }
    tt_heap_free(s->pd.pasProvPrivData);
    if (s->chain) ((void (WINAPI *)(const void *))TT_CACHED_BUILTIN("crypt32", "CertFreeCertificateChain"))(s->chain);
    if (s->primary_msg && s->primary_msg != s->msg) msg_close(s->primary_msg);
    for (void *sm : s->secondary_msgs) if (sm && sm != s->msg) msg_close(sm);
    if (s->msg) msg_close(s->msg);
    tt::kill_magic(s->magic);
    delete s;
}
void wvt_put(wvt_state *s)
{
    if (s && s->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) wvt_destroy(s);
}
struct wvt_ref {
    wvt_state *s = nullptr;
    explicit wvt_ref(wvt_state *p = nullptr) : s(p) {}
    ~wvt_ref() { wvt_put(s); }
    wvt_ref(const wvt_ref &) = delete;
    wvt_ref &operator=(const wvt_ref &) = delete;
    wvt_ref(wvt_ref &&o) noexcept : s(o.s) { o.s = nullptr; }
    wvt_state *operator->() const { return s; }
    explicit operator bool() const { return s != nullptr; }
};
wvt_ref get_wvt(const void *h)
{
    tt::SysvScopedLock l(wvt_lock);
    if (!h || !wvt_states) return wvt_ref();
    for (wvt_state *s : *wvt_states) {
        if (s == h) { s->refs.fetch_add(1, std::memory_order_relaxed); return wvt_ref(s); }
    }
    return wvt_ref();
}
wvt_ref take_wvt(const void *h)
{
    tt::SysvScopedLock l(wvt_lock);
    if (!h || !wvt_states) return wvt_ref();
    for (auto it = wvt_states->begin(); it != wvt_states->end(); ++it) {
        if (*it == h) { wvt_state *s = *it; wvt_states->erase(it); return wvt_ref(s); }
    }
    return wvt_ref();
}
/* Build provider data from PKCS#7 SignedData bytes (embedded signature or catalog file).
 * When OpenSSL already verified the signer, pass its DER so pasCertChain is built from the
 * exact verified signer rather than re-selecting a signer through a second parser. */
wvt_state *wvt_make_from_sig(HWND hwnd, Bytes sig, void *data, const GUID *action, DWORD subj_choice,
                             const std::vector<unsigned char> *verified_signer_der = nullptr,
                             Bytes primary_sig = Bytes(),
                             const std::vector<std::vector<unsigned char>> *secondary_sigs = nullptr,
                             DWORD verified_idx = 0, DWORD attempt_count = 1,
                             void *sig_settings = nullptr, uint64_t ts = 0, DWORD cf = 0)
{
    wvt_state *s = new (std::nothrow) wvt_state();
    if (!s) return nullptr;
    memset(&s->pd, 0, sizeof s->pd);
    s->pd.cbStruct = (DWORD)(sizeof(PROV_DATA) + 2 * sizeof(void *));
    s->pd.pWintrustData = data;
    s->pd.hWndParent = hwnd;
    s->pd.dwEncoding = 0x10001;
    s->pSigSettings = sig_settings;
    if (action && tt_mem_readable(action, sizeof s->action)) memcpy(&s->action, action, sizeof s->action);
    s->pd.pgActionID = &s->action;
    s->pd.cdwTrustStepErrors = 38; s->pd.padwTrustStepErrors = s->steps;
    s->pd.dwSubjectChoice = subj_choice;
    s->pd.sftSystemTime = ft_of(now_ft());
    DWORD derr = 0;
    if (!sig.empty()) if (void *m = msg_decode(sig.data(), sig.size(), true, &derr)) {
        s->msg = m;
        s->pd.hMsg = m;
        void *store = msg_cert_store(m);
        if (store) {
            void **stores = (void **)tt_heap_alloc(sizeof(void *), true);
            if (stores) {
                stores[0] = store;
                s->pd.chStores = 1;
                s->pd.pahStores = stores;
            } else {
                store_close(store);
                store = nullptr;
            }
        }
        DWORD l = 0;
        if (msg_get_param(m, 6 /* CMSG_SIGNER_INFO_PARAM */, 0, nullptr, &l) && l) {
            s->signer_info.resize(l);
            msg_get_param(m, 6, 0, s->signer_info.data(), &l);
            SIGNER_INFO *si = (SIGNER_INFO *)s->signer_info.data();
            PROV_SGNR *sgnr = (PROV_SGNR *)tt_heap_alloc(sizeof(PROV_SGNR), true);
            if (sgnr) {
                sgnr->cbStruct = sizeof *sgnr;
                sgnr->psSigner = si;
                sgnr->sftVerifyAsOf = ts ? ft_of(ts) : s->pd.sftSystemTime;
                const CERT_CONTEXT *signer = nullptr;
                if (verified_signer_der && !verified_signer_der->empty())
                    signer = cert_create(verified_signer_der->data(), verified_signer_der->size());
                if (!signer && store) {
                    CERT_INFO ci; memset(&ci, 0, sizeof ci); ci.Issuer = si->Issuer; ci.SerialNumber = si->SerialNumber;
                    typedef const CERT_CONTEXT *(WINAPI *subj_t)(void *, DWORD, CERT_INFO *);
                    signer = ((subj_t)TT_CACHED_BUILTIN("crypt32", "CertGetSubjectCertificateFromStore"))(store, 0x10001, &ci);
                }
                if (signer) {
                    typedef BOOL (WINAPI *chain_t)(void *, const CERT_CONTEXT *, const FT *, void *, const void *, DWORD, void *, const void **);
                    struct { DWORD cbSize; struct { DWORD dwType; USAGE Usage; } RequestedUsage; } para; memset(&para, 0, sizeof para); para.cbSize = sizeof para;
                    FT ft = ft_of(ts);
                    DWORD cflags = cf | (ts ? 0x200u /* CERT_CHAIN_TIMESTAMP_TIME */ : 0u);
                    const void *chain = nullptr;
                    if (((chain_t)TT_CACHED_BUILTIN("crypt32", "CertGetCertificateChain"))(nullptr, signer, ts ? &ft : nullptr, store, &para, cflags, nullptr, &chain) && chain) {
                        s->chain = chain; sgnr->pChainContext = chain;
                        /* CERT_CHAIN_CONTEXT -> the first simple chain -> its elements */
                        struct TS { DWORD e, i; };
                        struct EL { DWORD cbSize; const CERT_CONTEXT *c; TS ts; };
                        struct SC { DWORD cbSize; TS ts; DWORD n; EL **el; };
                        struct CC { DWORD cbSize; TS ts; DWORD n; SC **sc; };
                        const CC *cc = (const CC *)chain;
                        DWORD ncerts = cc->n ? cc->sc[0]->n : 0;
                        if (ncerts) {
                            PROV_CERT *certs = (PROV_CERT *)tt_heap_alloc(ncerts * sizeof(PROV_CERT), true);
                            if (certs) {
                                typedef const CERT_CONTEXT *(WINAPI *dup_t)(const CERT_CONTEXT *);
                                auto pdup = (dup_t)TT_CACHED_BUILTIN("crypt32", "CertDuplicateCertificateContext");
                                for (DWORD i = 0; i < ncerts; i++) {
                                    const EL *el = cc->sc[0]->el[i];
                                    certs[i].cbStruct = sizeof certs[i];
                                    certs[i].pCert = pdup(el->c);
                                    certs[i].fSelfSigned = (el->ts.i & 0x8) != 0;
                                    certs[i].fTrustedRoot = certs[i].fSelfSigned && !(el->ts.e & 0x20);
                                    certs[i].fCommercial = TRUE;
                                    certs[i].dwConfidence = 0x30000000 | ((el->ts.e & 0x8) ? 0 : 0x10000000);
                                    certs[i].dwError = (el->ts.e & 0x1) ? 0x800B0101 : 0;
                                    certs[i].pChainElement = (void *)el;
                                }
                                sgnr->csCertChain = ncerts;
                                sgnr->pasCertChain = certs;
                            }
                        }
                    }
                    cert_free(signer);
                }
                s->pd.csSigners = 1;
                s->pd.pasSigners = sgnr;
            }
        }
    }
    if (s->pSigSettings && !primary_sig.empty()) {
        s->sig_state.cbStruct = sizeof(CRYPT_PROVIDER_SIGSTATE_);
        s->sig_state.fSupportMultiSig = TRUE;
        s->sig_state.dwCryptoPolicySupport = 0x7u; /* WSS_OBJTRUST_SUPPORT | WSS_SIGTRUST_SUPPORT | WSS_CERTTRUST_SUPPORT */
        s->sig_state.fFirstAttemptMade = TRUE;
        s->sig_state.dwCurrentIndex = verified_idx;
        s->sig_state.iAttemptCount = attempt_count;
        if (verified_idx == 0 && s->msg) {
            s->primary_msg = s->msg;
        } else {
            DWORD perr = 0;
            s->primary_msg = msg_decode(primary_sig.data(), primary_sig.size(), true, &perr);
        }
        s->sig_state.hPrimarySig = s->primary_msg;
        if (secondary_sigs && !secondary_sigs->empty()) {
            s->secondary_msgs.reserve(secondary_sigs->size());
            for (size_t i = 0; i < secondary_sigs->size(); i++) {
                void *sm = nullptr;
                if (verified_idx == (DWORD)(i + 1) && s->msg) {
                    sm = s->msg;
                } else {
                    DWORD serr = 0;
                    sm = msg_decode((*secondary_sigs)[i].data(), (*secondary_sigs)[i].size(), true, &serr);
                }
                s->secondary_msgs.push_back(sm);
            }
        }
        s->sig_state.cSecondarySigs = (DWORD)s->secondary_msgs.size();
        s->sig_state.rhSecondarySigs = s->secondary_msgs.empty() ? nullptr : s->secondary_msgs.data();
        s->sig_state.fNoMoreSigs = (verified_idx >= s->sig_state.cSecondarySigs) ? TRUE : FALSE;
        s->pSigState = &s->sig_state;
    }
    bool tracked = false;
    {
        tt::SysvScopedLock lk(wvt_lock);
        alignas(std::vector<wvt_state *>) static unsigned char buf[sizeof(std::vector<wvt_state *>)];
        if (!wvt_states) wvt_states = new (buf) std::vector<wvt_state *>();
        if (tt::try_vec_grow(*wvt_states, wvt_states->size() + 1u)) {
            wvt_states->push_back(s);
            tracked = true;
        }
    }
    if (!tracked) { wvt_destroy(s); return nullptr; }
    return s;
}
wvt_state *wvt_make(HWND hwnd, Bytes f, void *data, const GUID *action,
                    const std::vector<unsigned char> *verified_signer_der = nullptr,
                    void *sig_settings = nullptr)
{
    std::vector<unsigned char> sig;
    if (!f.empty()) file_signature(f, &sig);
    return wvt_make_from_sig(hwnd, sig, data, action, 1, verified_signer_der, Bytes(), nullptr, 0, 1, sig_settings);
}
/* Build provider data directly from a CERT_CONTEXT (WTD_CHOICE_CERT). Takes ownership of extra_store if non-null. */
wvt_state *wvt_make_from_cert(HWND hwnd, const CERT_CONTEXT *cert, void *extra_store, void *data,
                              const GUID *action, uint64_t ts, DWORD cf)
{
    wvt_state *s = new (std::nothrow) wvt_state();
    if (!s) {
        if (extra_store) store_close(extra_store);
        return nullptr;
    }
    memset(&s->pd, 0, sizeof s->pd);
    s->pd.cbStruct = (DWORD)(sizeof(PROV_DATA) + 2 * sizeof(void *));
    s->pd.pWintrustData = data;
    s->pd.hWndParent = hwnd;
    s->pd.dwEncoding = 0x10001;
    if (action && tt_mem_readable(action, sizeof s->action)) memcpy(&s->action, action, sizeof s->action);
    s->pd.pgActionID = &s->action;
    s->pd.cdwTrustStepErrors = 38; s->pd.padwTrustStepErrors = s->steps;
    s->pd.dwSubjectChoice = 5 /* WTD_CHOICE_CERT */;
    s->pd.sftSystemTime = ft_of(now_ft());
    if (extra_store) {
        void **stores = (void **)tt_heap_alloc(sizeof(void *), true);
        if (stores) {
            stores[0] = extra_store;
            s->pd.chStores = 1;
            s->pd.pahStores = stores;
        } else {
            store_close(extra_store);
            extra_store = nullptr;
        }
    }
    if (cert) {
        PROV_SGNR *sgnr = (PROV_SGNR *)tt_heap_alloc(sizeof(PROV_SGNR), true);
        if (sgnr) {
            sgnr->cbStruct = sizeof *sgnr;
            sgnr->sftVerifyAsOf = ts ? ft_of(ts) : s->pd.sftSystemTime;
            typedef BOOL (WINAPI *chain_t)(void *, const CERT_CONTEXT *, const FT *, void *, const void *, DWORD, void *, const void **);
            struct { DWORD cbSize; struct { DWORD dwType; USAGE Usage; } RequestedUsage; } para; memset(&para, 0, sizeof para); para.cbSize = sizeof para;
            FT ft = ft_of(ts);
            DWORD cflags = cf | (ts ? 0x200u /* CERT_CHAIN_TIMESTAMP_TIME */ : 0u);
            const void *chain = nullptr;
            auto get_chain = (chain_t)TT_CACHED_BUILTIN("crypt32", "CertGetCertificateChain");
            if (get_chain && get_chain(nullptr, cert, ts ? &ft : nullptr, extra_store, &para, cflags, nullptr, &chain) && chain) {
                s->chain = chain; sgnr->pChainContext = chain;
                struct TS { DWORD e, i; };
                struct EL { DWORD cbSize; const CERT_CONTEXT *c; TS ts; };
                struct SC { DWORD cbSize; TS ts; DWORD n; EL **el; };
                struct CC { DWORD cbSize; TS ts; DWORD n; SC **sc; };
                const CC *cc = (const CC *)chain;
                DWORD ncerts = cc->n ? cc->sc[0]->n : 0;
                if (ncerts) {
                    PROV_CERT *certs = (PROV_CERT *)tt_heap_alloc(ncerts * sizeof(PROV_CERT), true);
                    if (certs) {
                        typedef const CERT_CONTEXT *(WINAPI *dup_t)(const CERT_CONTEXT *);
                        auto pdup = (dup_t)TT_CACHED_BUILTIN("crypt32", "CertDuplicateCertificateContext");
                        for (DWORD i = 0; i < ncerts; i++) {
                            const EL *el = cc->sc[0]->el[i];
                            certs[i].cbStruct = sizeof certs[i];
                            certs[i].pCert = pdup(el->c);
                            certs[i].fSelfSigned = (el->ts.i & 0x8) != 0;
                            certs[i].fTrustedRoot = certs[i].fSelfSigned && !(el->ts.e & 0x20);
                            certs[i].fCommercial = TRUE;
                            certs[i].dwConfidence = 0x30000000 | ((el->ts.e & 0x8) ? 0 : 0x10000000);
                            certs[i].dwError = (el->ts.e & 0x1) ? 0x800B0101 : 0;
                            certs[i].pChainElement = (void *)el;
                        }
                        sgnr->csCertChain = ncerts;
                        sgnr->pasCertChain = certs;
                    }
                }
            }
            s->pd.csSigners = 1;
            s->pd.pasSigners = sgnr;
        }
    }
    bool tracked = false;
    {
        tt::SysvScopedLock lk(wvt_lock);
        alignas(std::vector<wvt_state *>) static unsigned char buf[sizeof(std::vector<wvt_state *>)];
        if (!wvt_states) wvt_states = new (buf) std::vector<wvt_state *>();
        if (tt::try_vec_grow(*wvt_states, wvt_states->size() + 1u)) {
            wvt_states->push_back(s);
            tracked = true;
        }
    }
    if (!tracked) { wvt_destroy(s); return nullptr; }
    return s;
}
struct WINTRUST_CERT_INFO_ {
    DWORD cbStruct;
    const WCHAR *pcwszDisplayName;
    const CERT_CONTEXT *psCertContext;
    DWORD chStores;
    void *const *pahStores;
    DWORD dwFlags;
    const FT *psftVerifyAsOf;
};
static_assert(sizeof(WINTRUST_CERT_INFO_) == (TT_64 ? 56 : 28), "WINTRUST_CERT_INFO ABI");
void copy_store_into(void *dst, void *src)
{
    if (!dst || !src) return;
    typedef const CERT_CONTEXT *(WINAPI *ecert_t)(void *, const CERT_CONTEXT *);
    typedef BOOL (WINAPI *acert_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **);
    typedef const CRL_CONTEXT *(WINAPI *ecrl_t)(void *, const CRL_CONTEXT *);
    typedef BOOL (WINAPI *acrl_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CRL_CONTEXT **);
    auto ecert = (ecert_t)TT_CACHED_BUILTIN("crypt32", "CertEnumCertificatesInStore");
    auto acert = (acert_t)TT_CACHED_BUILTIN("crypt32", "CertAddEncodedCertificateToStore");
    auto ecrl = (ecrl_t)TT_CACHED_BUILTIN("crypt32", "CertEnumCRLsInStore");
    auto acrl = (acrl_t)TT_CACHED_BUILTIN("crypt32", "CertAddEncodedCRLToStore");
    if (ecert && acert) {
        const CERT_CONTEXT *c = nullptr;
        while ((c = ecert(src, c)) != nullptr)
            acert(dst, 1 /* X509_ASN_ENCODING */, c->pbCertEncoded, c->cbCertEncoded, 4 /* CERT_STORE_ADD_ALWAYS */, nullptr);
    }
    if (ecrl && acrl) {
        const CRL_CONTEXT *r = nullptr;
        while ((r = ecrl(src, r)) != nullptr)
            acrl(dst, 1 /* X509_ASN_ENCODING */, r->pbCrlEncoded, r->cbCrlEncoded, 4 /* CERT_STORE_ADD_ALWAYS */, nullptr);
    }
}
}
static LONG win_verify_trust(HWND hwnd, const GUID *action, void *data);
/* TITANIA_DEBUG=1: every WinVerifyTrust call with its subject, action and answer (a protector that checks its own
 * signature, or a system file's, ends the process quietly when the answer is not 0) */
static WINAPI LONG tt_WinVerifyTrust(HWND h, const GUID *action, void *data)
{
    LONG r = win_verify_trust(h, action, data);
    if (__builtin_expect(tt_debug, 0)) {
        constexpr size_t MIN_WTD_SZ = offsetof(WINTRUST_DATA_, dwProvFlags) + sizeof(DWORD);
        WINTRUST_DATA_ ds{};
        bool has_d = data && tt_probe_peek_copy(&ds, data, MIN_WTD_SZ);
        std::string subj = "?";
        if (has_d) {
            WINTRUST_FILE_INFO_ fis{};
            if (ds.dwUnionChoice == 1 && ds.pChoice && tt_peek_copy(&fis, ds.pChoice, sizeof(fis))) {
                if (!fis.pcwszFilePath) {
                    subj = "(handle)";
                } else {
                    std::u16string fp;
                    subj = tt_peek_guest_wstr(fis.pcwszFilePath, fp, false) ? wstr8((const WCHAR *)fp.c_str()) : "(unreadable)";
                }
            } else subj = "union choice " + std::to_string(ds.dwUnionChoice) + (ds.dwUnionChoice == 2 ? " (catalog)" : "");
        }
        char g[40] = "NULL";
        GUID act{};
        if (action && tt_peek_copy(&act, action, sizeof act))
            tt_guid_format_a(act, g, sizeof g, false, false);
        tt_log("WinVerifyTrust(%s, action %s, state action %u, prov flags %#x) from %p -> %#x\n", subj.c_str(), g,
               has_d ? (unsigned)ds.dwStateAction : 0u,
               has_d ? (unsigned)ds.dwProvFlags : 0u,
               __builtin_return_address(0), (unsigned)(DWORD)r);
    }
    return r;
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static LONG win_verify_trust(HWND hwnd, const GUID *action, void *data)
{
    WINTRUST_DATA_ *d = (WINTRUST_DATA_ *)data;
    constexpr size_t MIN_WTD_SZ = offsetof(WINTRUST_DATA_, dwProvFlags) + sizeof(DWORD);
    WINTRUST_DATA_ dsnap = {};
    if (!d || !tt_probe_peek_copy(&dsnap, d, MIN_WTD_SZ)) {
        ULONG_PTR info[2] = { 0, (ULONG_PTR)d };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        tt_set_last_error(0x80070057u);
        return (LONG)0x80070057;
    }
    const bool have_full_wtd = dsnap.cbStruct >= sizeof(WINTRUST_DATA_) &&
                               tt_probe_peek_copy((char *)&dsnap + MIN_WTD_SZ,
                                                  (const char *)d + MIN_WTD_SZ,
                                                  sizeof(WINTRUST_DATA_) - MIN_WTD_SZ);
    if (dsnap.dwStateAction == 2 /* WTD_STATEACTION_CLOSE */) {
        { wvt_ref s = take_wvt(dsnap.hWVTStateData); }
        tt_poke(&d->hWVTStateData, (HANDLE)nullptr);
        /* Windows preserves LastError on WTD_STATEACTION_CLOSE (Wine wintrust:softpub line 867) */
        return 0;
    }
    GUID action_snap = {};
    const GUID *action_p = nullptr;
    if (!action || !tt_peek_copy(&action_snap, action, sizeof action_snap)) {
        tt_set_last_error(0);
        return (LONG)0x800B0001; /* TRUST_E_PROVIDER_UNKNOWN */
    }
    action_p = &action_snap;
    {
        typedef BOOL (WINAPI *load_pfns_t)(const GUID *, void *);
        auto fn_load = (load_pfns_t)TT_CACHED_BUILTIN("wintrust", "WintrustLoadFunctionPointers");
        if (fn_load) {
            struct { DWORD cb; void *pad[24]; } pf{};
            pf.cb = sizeof(pf);
            if (!fn_load(action_p, &pf)) {
                tt_set_last_error(0);
                return (LONG)0x800B0001; /* TRUST_E_PROVIDER_UNKNOWN */
            }
        }
    }
    if (dsnap.cbStruct < MIN_WTD_SZ) {
        tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */);
        return 1;
    }
    void *sig_settings = have_full_wtd ? dsnap.pSignatureSettings : nullptr;
    auto finish = [&](LONG r, Bytes sig_or_file, bool is_catalog,
                      const std::vector<unsigned char> *verified_signer_der,
                      uint64_t verified_ts = 0, DWORD chain_flags = 0) -> LONG {
        if (dsnap.dwStateAction == 1 /* WTD_STATEACTION_VERIFY */ &&
            tt_mem_writable(&d->hWVTStateData, sizeof(d->hWVTStateData))) {
            wvt_state *s = is_catalog
                ? wvt_make_from_sig(hwnd, sig_or_file, d, action_p, 2, verified_signer_der, Bytes(), nullptr, 0, 1, sig_settings, verified_ts, chain_flags)
                : wvt_make(hwnd, sig_or_file, d, action_p, verified_signer_der, sig_settings);
            if (!s) {
                d->hWVTStateData = nullptr;
                r = (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
            } else {
                s->pd.dwFinalError = (DWORD)r;
                d->hWVTStateData = s;
            }
        }
        tt_set_last_error((DWORD)r);
        return r;
    };
    static const std::vector<unsigned char> kEmptyBytes;
    if (dsnap.dwUnionChoice == 2 /* WTD_CHOICE_CATALOG */ && dsnap.pChoice) {
        WINTRUST_CATALOG_INFO_ *ci = (WINTRUST_CATALOG_INFO_ *)dsnap.pChoice;
        constexpr size_t MIN_CAT_INFO = offsetof(WINTRUST_CATALOG_INFO_, pcCatalogContext) + sizeof(const CTL_CONTEXT *);
        DWORD ci_cb = 0;
        if (!tt_mem_readable(ci, sizeof(DWORD)))
            return finish((LONG)0x80070057, kEmptyBytes, true, nullptr);
        memcpy(&ci_cb, ci, sizeof ci_cb);
        size_t csz = std::min<size_t>(ci_cb, sizeof(WINTRUST_CATALOG_INFO_));
        if (ci_cb < MIN_CAT_INFO || !tt_mem_readable(ci, csz))
            return finish((LONG)0x80070057, kEmptyBytes, true, nullptr);
        WINTRUST_CATALOG_INFO_ cis = {};
        memcpy(&cis, ci, csz);
        cis.cbStruct = ci_cb;

        FileView cat;
        bool got_cat = false;
        if (cis.pcCatalogContext && tt_mem_readable(cis.pcCatalogContext, sizeof(CTL_CONTEXT))) {
            CTL_CONTEXT ctl_snap = {};
            memcpy(&ctl_snap, cis.pcCatalogContext, sizeof ctl_snap);
            if (ctl_snap.pbCtlEncoded && ctl_snap.cbCtlEncoded &&
                tt_mem_readable(ctl_snap.pbCtlEncoded, ctl_snap.cbCtlEncoded)) {
                cat.borrow(Bytes(ctl_snap.pbCtlEncoded, ctl_snap.cbCtlEncoded));
                got_cat = true;
            }
        }
        size_t clen = 0;
        if (!got_cat && cis.pcwszCatalogFilePath && tt_peek_len(cis.pcwszCatalogFilePath, &clen) &&
            map_file_w(cis.pcwszCatalogFilePath, cat)) {
            got_cat = true;
        }
        if (!got_cat || !is_catalog_bytes(cat)) return finish((LONG)0x800B0003, kEmptyBytes, true, nullptr);

        /* Require an explicit member binding (calculated hash OR readable member file): never skip! */
        tt::TryBuf calc_hash_buf;
        const BYTE *calc_hash = nullptr;
        DWORD calc_hash_len = 0;
        FileView member_bytes;
        const Bytes *member_ptr = nullptr;
        if (cis.pbCalculatedFileHash && cis.cbCalculatedFileHash) {
            if (!tt_mem_readable(cis.pbCalculatedFileHash, cis.cbCalculatedFileHash))
                return finish((LONG)0x80070057, kEmptyBytes, true, nullptr);
            BYTE hchunk[1024];
            for (size_t off = 0; off < cis.cbCalculatedFileHash;) {
                size_t take = std::min<size_t>(sizeof hchunk, (size_t)cis.cbCalculatedFileHash - off);
                if (!tt_peek_copy(hchunk, cis.pbCalculatedFileHash + off, take))
                    return finish((LONG)0x80070057, kEmptyBytes, true, nullptr);
                if (!calc_hash_buf.append(hchunk, take))
                    return finish((LONG)0x8007000E, kEmptyBytes, true, nullptr);
                off += take;
            }
            calc_hash = (const BYTE *)calc_hash_buf.data();
            calc_hash_len = (DWORD)calc_hash_buf.size();
        } else {
            size_t mlen = 0;
            bool ok = (cis.hMemberFile && cis.hMemberFile != (HANDLE)(intptr_t)-1)
                          ? map_handle(cis.hMemberFile, member_bytes)
                          : (cis.pcwszMemberFilePath && tt_peek_len(cis.pcwszMemberFilePath, &mlen) &&
                             map_file_w(cis.pcwszMemberFilePath, member_bytes));
            if (!ok) return finish((LONG)0x800B0003, kEmptyBytes, true, nullptr); /* TRUST_E_SUBJECT_FORM_UNKNOWN */
            member_ptr = &member_bytes;
        }
        size_t tlen = 0;
        const WCHAR *member_tag = (cis.pcwszMemberTag && tt_peek_len(cis.pcwszMemberTag, &tlen)) ? cis.pcwszMemberTag : nullptr;

        LONG r = 0;
        std::vector<unsigned char> verified_signer_der;
        uint64_t chosen_cat_ts = 0;
        std::vector<unsigned char> cat_primary(cat.data(), cat.data() + cat.size());
        std::vector<std::vector<unsigned char>> cat_secondary;
        const std::vector<unsigned char> *chosen_cat_sig = &cat_primary;
        DWORD cf = wtd_chain_flags(dsnap.dwProvFlags, dsnap.fdwRevocationChecks);
        bool lifetime_signing = (dsnap.dwProvFlags & 0x800u /* WTD_LIFETIME_SIGNING_FLAG */) != 0;
        if (!catalog_match_member(cat, member_tag, calc_hash, calc_hash_len, member_ptr)) {
            r = (LONG)0x80096010; /* TRUST_E_BAD_DIGEST */
        } else {
            extract_nested_sigs(cat_primary, cat_secondary);
            DWORD total_sigs = 1u + (DWORD)cat_secondary.size();
            r = (LONG)0x800B0100;
            for (DWORD idx = 0; idx < total_sigs; idx++) {
                const std::vector<unsigned char> &cand = (idx == 0) ? cat_primary : cat_secondary[idx - 1];
                if (idx > 0 && (!is_catalog_bytes(Bytes(cand.data(), cand.size())) ||
                                !catalog_match_member(Bytes(cand.data(), cand.size()), member_tag,
                                                      calc_hash, calc_hash_len, member_ptr)))
                    continue;
                p7msg *m = msg_from_der(cand.data(), cand.size());
                if (!m) { if (idx == 0) r = (LONG)0x800B0100; continue; }
                std::vector<unsigned char> content; bool whole = true;
                X509 *signer = nullptr;
                LONG cr = 0;
                std::vector<unsigned char> sder;
                if (!signed_content(m, content, &whole)) cr = (LONG)0x80096010;
                else cr = verify_signer(m, content, whole, &signer);
                if (signer) {
                    unsigned char *der = nullptr;
                    int dl = i2d_X509(signer, &der);
                    if (dl > 0) sder.assign(der, der + dl);
                    OPENSSL_free(der);
                }
                uint64_t cts = 0;
                if (!cr) {
                    cts = (lifetime_signing || signer_has_lifetime_eku(signer)) ? 0 : timestamp_ft(m, cf);
                    cr = chain_verdict(signer, m->certs(), m->crls(), "1.3.6.1.5.5.7.3.3",
                                       cts, cf, lifetime_signing);
                }
                delete m;
                if (idx == 0 || cr == 0) {
                    r = cr;
                    verified_signer_der = std::move(sder);
                    chosen_cat_sig = &cand;
                    chosen_cat_ts = cts;
                }
                if (cr == 0) break;
            }
        }
        return finish(r, *chosen_cat_sig, true, &verified_signer_der, chosen_cat_ts, cf);
    }
    if (dsnap.dwUnionChoice == 5 /* WTD_CHOICE_CERT */) {
        WINTRUST_CERT_INFO_ *ci = (WINTRUST_CERT_INFO_ *)dsnap.pChoice;
        constexpr size_t MIN_CERT_INFO = offsetof(WINTRUST_CERT_INFO_, psCertContext) + sizeof(const CERT_CONTEXT *);
        DWORD ci_cb = 0;
        if (!ci || !tt_mem_readable(ci, sizeof(DWORD)))
            return finish(ERROR_INVALID_PARAMETER, kEmptyBytes, false, nullptr);
        memcpy(&ci_cb, ci, sizeof ci_cb);
        size_t csz = std::min<size_t>(ci_cb, sizeof(WINTRUST_CERT_INFO_));
        if (ci_cb < MIN_CERT_INFO || !tt_mem_readable(ci, csz))
            return finish(ERROR_INVALID_PARAMETER, kEmptyBytes, false, nullptr);
        WINTRUST_CERT_INFO_ cis = {};
        memcpy(&cis, ci, csz);
        cis.cbStruct = ci_cb;
        CERT_CONTEXT cert_snap = {};
        if (!cis.psCertContext || !tt_mem_readable(cis.psCertContext, sizeof(CERT_CONTEXT)))
            return finish(ERROR_INVALID_PARAMETER, kEmptyBytes, false, nullptr);
        memcpy(&cert_snap, cis.psCertContext, sizeof cert_snap);
        if (!cert_snap.pbCertEncoded || !cert_snap.cbCertEncoded ||
            !tt_mem_readable(cert_snap.pbCertEncoded, cert_snap.cbCertEncoded))
            return finish(ERROR_INVALID_PARAMETER, kEmptyBytes, false, nullptr);
        /* Build an owned refcounted CERT_CONTEXT from the snapshotted DER so CertGetCertificateChain /
         * WTHelperGetProvCertFromChain never retain a dangling pointer to stack-local cert_snap. */
        const CERT_CONTEXT *leaf_cert = cert_create(cert_snap.pbCertEncoded, cert_snap.cbCertEncoded);
        void *extra_store = store_new_memory();
        if (extra_store && cert_snap.hCertStore)
            copy_store_into(extra_store, cert_snap.hCertStore);
        if (cis.cbStruct >= offsetof(WINTRUST_CERT_INFO_, pahStores) + sizeof(void *) && cis.chStores) {
            size_t stores_bytes = 0;
            if (!cis.pahStores ||
                !tt::checked_mul((size_t)cis.chStores, sizeof(void *), &stores_bytes) ||
                !tt_mem_readable(cis.pahStores, stores_bytes)) {
                if (extra_store) store_close(extra_store);
                if (leaf_cert) cert_free(leaf_cert);
                return finish((LONG)0x80070057, kEmptyBytes, false, nullptr);
            }
            void **stores_snap = (void **)malloc(stores_bytes);
            if (!stores_snap) {
                if (extra_store) store_close(extra_store);
                if (leaf_cert) cert_free(leaf_cert);
                return finish((LONG)0x8007000E, kEmptyBytes, false, nullptr);
            }
            if (!tt_peek_copy(stores_snap, cis.pahStores, stores_bytes)) {
                free(stores_snap);
                if (extra_store) store_close(extra_store);
                if (leaf_cert) cert_free(leaf_cert);
                return finish((LONG)0x80070057, kEmptyBytes, false, nullptr);
            }
            for (DWORD i = 0; i < cis.chStores; i++)
                if (extra_store && stores_snap[i]) copy_store_into(extra_store, stores_snap[i]);
            free(stores_snap);
        }
        uint64_t ts = 0;
        if (cis.cbStruct >= sizeof(WINTRUST_CERT_INFO_) && cis.psftVerifyAsOf) {
            if (!tt_mem_readable(cis.psftVerifyAsOf, sizeof(FT))) {
                if (extra_store) store_close(extra_store);
                if (leaf_cert) cert_free(leaf_cert);
                return finish((LONG)0x80070057, kEmptyBytes, false, nullptr);
            }
            memcpy(&ts, cis.psftVerifyAsOf, sizeof ts);
        }
        static const GUID kGenericVerifyV2 = { 0x00AAC56Bu, 0xCD44u, 0x11D0u, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
        static const GUID kDriverVerify = { 0xF750E6C3u, 0x38EEu, 0x11D1u, { 0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
        const char *usage = nullptr;
        if (action_p && (!memcmp(action_p, &kGenericVerifyV2, sizeof *action_p) || !memcmp(action_p, &kDriverVerify, sizeof *action_p)))
            usage = "1.3.6.1.5.5.7.3.3";
        DWORD cf = wtd_chain_flags(dsnap.dwProvFlags, dsnap.fdwRevocationChecks);
        if (dsnap.dwProvFlags & 0x800u /* WTD_LIFETIME_SIGNING_FLAG */) ts = 0;
        LONG r = chain_check(extra_store, leaf_cert, usage, ts, cf);
        if (dsnap.dwStateAction == 1 /* WTD_STATEACTION_VERIFY */ &&
            tt_mem_writable(&d->hWVTStateData, sizeof(d->hWVTStateData))) {
            wvt_state *s = wvt_make_from_cert(hwnd, leaf_cert, extra_store, d, action_p, ts, cf);
            extra_store = nullptr;   /* ownership transferred to wvt_state */
            if (!s) {
                d->hWVTStateData = nullptr;
                r = (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
            } else {
                s->pd.dwFinalError = (DWORD)r;
                d->hWVTStateData = s;
            }
        }
        if (extra_store) store_close(extra_store);
        if (leaf_cert) cert_free(leaf_cert);
        tt_set_last_error((DWORD)r);
        return r;
    }
    if (dsnap.dwUnionChoice < 1 || dsnap.dwUnionChoice > 5)
        return finish(ERROR_INVALID_PARAMETER, kEmptyBytes, false, nullptr);
    if (dsnap.dwUnionChoice != 1 /* WTD_CHOICE_FILE */ || !dsnap.pChoice)
        return finish((LONG)0x800B0100, kEmptyBytes, false, nullptr);   /* blobs: not here */
    WINTRUST_FILE_INFO_ *fi = (WINTRUST_FILE_INFO_ *)dsnap.pChoice;
    constexpr size_t MIN_FI_SZ = offsetof(WINTRUST_FILE_INFO_, pgKnownSubject);
    if (!tt_mem_readable(fi, MIN_FI_SZ))
        return finish((LONG)0x80070057, kEmptyBytes, false, nullptr);
    WINTRUST_FILE_INFO_ fis = {};
    memcpy(&fis, fi, MIN_FI_SZ);
    size_t flen = 0;
    const WCHAR *fi_path = (fis.pcwszFilePath && tt_peek_len(fis.pcwszFilePath, &flen)) ? fis.pcwszFilePath : nullptr;
    SubjectFd sf;
    bool ok = fis.hFile && fis.hFile != (HANDLE)(intptr_t)-1 ? sf.open_handle(fis.hFile) : fi_path && sf.open_w(fi_path);
    if (!ok) return finish((LONG)0x80092003, kEmptyBytes, false, nullptr);   /* CRYPT_E_FILE_ERROR */
    if (sf.size == 0) return finish((LONG)0x800B0003, kEmptyBytes, false, nullptr);   /* TRUST_E_SUBJECT_FORM_UNKNOWN */
    bool stream_pe = is_pe_fd(sf.fd, sf.size);
    FileView f;
    if (!stream_pe && !f.map_fd(sf.fd))
        return finish((LONG)0x80092003, kEmptyBytes, false, nullptr);   /* CRYPT_E_FILE_ERROR */
    /* Map WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_REVOCATION_CHECK_*, WTD_REVOKE_WHOLECHAIN, WTD_LIFETIME_SIGNING_FLAG */
    DWORD cf = wtd_chain_flags(dsnap.dwProvFlags, dsnap.fdwRevocationChecks);
    bool lifetime_signing = (dsnap.dwProvFlags & 0x800u /* WTD_LIFETIME_SIGNING_FLAG */) != 0;
    bool hash_only = (dsnap.dwProvFlags & 0x200u /* WTD_HASH_ONLY_FLAG */) != 0;
    std::string subj_name = fi_path ? wstr8(fi_path) : std::string("(handle)");
    std::vector<unsigned char> verified_signer_der;
    WINTRUST_SIGNATURE_SETTINGS_ *ss = nullptr;
    WINTRUST_SIGNATURE_SETTINGS_ sss = {};
    constexpr size_t MIN_SS_SZ = offsetof(WINTRUST_SIGNATURE_SETTINGS_, pCryptoPolicy);
    if (have_full_wtd && dsnap.pSignatureSettings && tt_mem_readable(dsnap.pSignatureSettings, MIN_SS_SZ)) {
        auto *cand = (WINTRUST_SIGNATURE_SETTINGS_ *)dsnap.pSignatureSettings;
        memcpy(&sss, cand, MIN_SS_SZ);
        if (sss.cbStruct >= MIN_SS_SZ) ss = cand;
    }
    tt::TryBuf primary_pe_sig;
    std::vector<unsigned char> primary_vec_sig;
    std::vector<std::vector<unsigned char>> secondary_sigs;
    bool has_primary_sig = stream_pe
        ? pe_signature_fd(sf.fd, sf.size, nullptr, nullptr, nullptr, &primary_pe_sig)
        : file_signature(f, &primary_vec_sig);
    if (!has_primary_sig) {
        if (ss && (sss.dwFlags & 2u /* WSS_GET_SECONDARY_SIG_COUNT */) && tt_mem_writable(&ss->cSecondarySigs, sizeof(DWORD)))
            ss->cSecondarySigs = 0;
        LONG r = (!hash_only && !stream_pe && !is_pe_file(f) && !is_cfb(f) && !is_cab_file(f)) ? (LONG)0x800B0003 : (LONG)0x800B0100;
        return finish(r, stream_pe ? Bytes(kEmptyBytes) : Bytes(f), false, nullptr);
    }
    Bytes primary_sig = stream_pe
        ? Bytes((const unsigned char *)primary_pe_sig.data(), primary_pe_sig.size())
        : Bytes(primary_vec_sig);
    extract_nested_sigs(primary_sig, secondary_sigs);
    if (ss && (sss.dwFlags & 2u /* WSS_GET_SECONDARY_SIG_COUNT */) && tt_mem_writable(&ss->cSecondarySigs, sizeof(DWORD)))
        ss->cSecondarySigs = (DWORD)secondary_sigs.size();
    LONG r = (LONG)0x800B0100;
    DWORD verified_idx = 0, attempt_count = 0;
    uint64_t verified_ts = 0;
    Bytes chosen_sig;
    const SubjectFd *pe_sf = stream_pe ? &sf : nullptr;
    if (ss && (sss.dwFlags & 1u /* WSS_VERIFY_SPECIFIC */)) {
        DWORD idx = sss.dwIndex;
        verified_idx = idx;
        if (idx <= (DWORD)secondary_sigs.size()) {
            chosen_sig = (idx == 0) ? primary_sig : Bytes(secondary_sigs[idx - 1]);
            r = verify_pe_sig_impl(pe_sf, f, chosen_sig, subj_name, true, cf, dsnap.dwStateAction == 1 ? &verified_signer_der : nullptr, hash_only, lifetime_signing, &verified_ts);
            attempt_count = 1;
            if (tt_mem_writable(&ss->dwVerifiedSigIndex, sizeof(DWORD))) ss->dwVerifiedSigIndex = idx;
        }
    } else {
        DWORD total = 1u + (DWORD)secondary_sigs.size();
        LONG primary_r = (LONG)0x800B0100;
        uint64_t primary_ts = 0;
        std::vector<unsigned char> primary_signer_der;
        for (DWORD idx = 0; idx < total; idx++) {
            Bytes cand_sig = (idx == 0) ? primary_sig : Bytes(secondary_sigs[idx - 1]);
            verified_signer_der.clear();
            uint64_t cand_ts = 0;
            LONG cr = verify_pe_sig_impl(pe_sf, f, cand_sig, subj_name, true, cf, dsnap.dwStateAction == 1 ? &verified_signer_der : nullptr, hash_only, lifetime_signing, &cand_ts);
            if (idx == 0) { primary_r = cr; primary_signer_der = verified_signer_der; primary_ts = cand_ts; }
            r = cr;
            chosen_sig = cand_sig;
            verified_idx = idx;
            verified_ts = cand_ts;
            attempt_count = idx + 1;
            if (cr == 0) break;
        }
        /* When !ss and all signatures failed, report primary signature's error & signer (matching Win11). */
        if (!ss && r != 0 && total > 1) {
            r = primary_r;
            verified_signer_der = std::move(primary_signer_der);
            verified_ts = primary_ts;
            chosen_sig = primary_sig;
            verified_idx = 0;
        }
        if (ss && tt_mem_writable(&ss->dwVerifiedSigIndex, sizeof(DWORD))) ss->dwVerifiedSigIndex = verified_idx;
    }
    if (dsnap.dwStateAction == 1 /* WTD_STATEACTION_VERIFY */ && tt_mem_writable(&d->hWVTStateData, sizeof(d->hWVTStateData))) {
        wvt_state *s = wvt_make_from_sig(hwnd, chosen_sig, d, action_p, 1, &verified_signer_der, primary_sig, &secondary_sigs, verified_idx, attempt_count, sig_settings, verified_ts, cf);
        if (!s) {
            d->hWVTStateData = nullptr;
            r = (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
        } else {
            s->pd.dwFinalError = (DWORD)r;
            d->hWVTStateData = s;
        }
    }
    tt_set_last_error((DWORD)r);
    return r;
}
static WINAPI LONG tt_WinVerifyTrustEx(HWND h, const GUID *action, void *data) { return tt_WinVerifyTrust(h, action, data); }
static WINAPI void *tt_WTHelperProvDataFromStateData(HANDLE h) { wvt_ref s = get_wvt(h); return s ? &s->pd : nullptr; }
static WINAPI void *tt_WTHelperGetProvSignerFromChain(void *pd, DWORD idx, BOOL counter, DWORD cidx)
{
    if (!pd) return nullptr;
    wvt_ref hold = get_wvt(pd);
    if (!hold && !tt_mem_readable(pd, sizeof(PROV_DATA))) return nullptr;
    PROV_DATA ps{};
    if (!tt_peek_copy(&ps, pd, sizeof ps)) return nullptr;
    if (idx >= ps.csSigners || !ps.pasSigners) return nullptr;
    size_t off = 0;
    uintptr_t addr = 0;
    if (!tt::checked_mul((size_t)idx, sizeof(PROV_SGNR), &off) ||
        !tt::checked_add((uintptr_t)ps.pasSigners, (uintptr_t)off, &addr))
        return nullptr;
    PROV_SGNR *s = (PROV_SGNR *)addr;
    PROV_SGNR ss{};
    if (!tt_peek_copy(&ss, s, sizeof ss)) return nullptr;
    if (counter) {
        if (cidx >= ss.csCounterSigners || !ss.pasCounterSigners) return nullptr;
        size_t coff = 0;
        uintptr_t caddr = 0;
        if (!tt::checked_mul((size_t)cidx, sizeof(PROV_SGNR), &coff) ||
            !tt::checked_add((uintptr_t)ss.pasCounterSigners, (uintptr_t)coff, &caddr) ||
            !tt_mem_readable((const void *)caddr, sizeof(PROV_SGNR)))
            return nullptr;
        return (void *)caddr;
    }
    return s;
}
static WINAPI void *tt_WTHelperGetProvCertFromChain(void *sgnr, DWORD idx)
{
    PROV_SGNR ss{};
    if (!sgnr || !tt_peek_copy(&ss, sgnr, sizeof ss)) return nullptr;
    if (idx >= ss.csCertChain || !ss.pasCertChain) return nullptr;
    size_t off = 0;
    uintptr_t addr = 0;
    if (!tt::checked_mul((size_t)idx, sizeof(PROV_CERT), &off) ||
        !tt::checked_add((uintptr_t)ss.pasCertChain, (uintptr_t)off, &addr) ||
        !tt_mem_readable((const void *)addr, sizeof(PROV_CERT)))
        return nullptr;
    return (void *)addr;
}

TT_EXPORTS("crypt32", crypt32_msg,
    TT_X(CryptBinaryToStringA), TT_X(CryptBinaryToStringW), TT_X(CryptStringToBinaryA), TT_X(CryptStringToBinaryW),
    TT_X(CryptProtectData), TT_X(CryptUnprotectData), TT_X(CryptProtectMemory), TT_X(CryptUnprotectMemory),
    TT_X(CryptQueryObject))
TT_EXPORTS("wintrust", wintrust, TT_X(WinVerifyTrust), TT_X(WinVerifyTrustEx), TT_X(WTHelperProvDataFromStateData),
    TT_X(WTHelperGetProvSignerFromChain), TT_X(WTHelperGetProvCertFromChain))
