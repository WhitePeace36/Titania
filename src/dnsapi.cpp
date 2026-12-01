/*
 * dnsapi: DnsQuery_W/_A/_UTF8 on the host resolver (res_nquery: /etc/resolv.conf, the wire answer parsed
 * here into DNS_RECORD lists), DnsFree, DnsRecordListFree. Like Windows' resolver, "localhost" and
 * address literals are answered without a query. The answer section becomes the record list (Windows
 * lists CNAME records first, then the records of the alias); records of other types in the answer than
 * the one asked for come along as on Windows.
 */
#include "titania.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <resolv.h>
#include <netdb.h>
#include <string>
#include <vector>
#include <strings.h>
#include <pthread.h>
#include <wctype.h>
#include <atomic>

namespace {
enum : WORD { T_A_ = 1, T_NS_ = 2, T_CNAME_ = 5, T_SOA_ = 6, T_PTR_ = 12, T_MX_ = 15, T_TXT_ = 16, T_AAAA_ = 28, T_SRV_ = 33, T_ANY_ = 255 };
enum : DWORD { DNS_ERROR_RCODE_FORMAT_ERROR_ = 9001, DNS_ERROR_RCODE_SERVER_FAILURE_ = 9002, DNS_ERROR_RCODE_NAME_ERROR_ = 9003,
               DNS_ERROR_RCODE_NOT_IMPLEMENTED_ = 9004, DNS_ERROR_RCODE_REFUSED_ = 9005, DNS_INFO_NO_RECORDS_ = 9501,
               DNS_ERROR_INVALID_NAME_ = 123, ERROR_TIMEOUT_ = 1460 };
enum : DWORD { DNS_QUERY_NO_WIRE_QUERY_ = 0x10 };
enum { CS_UNICODE = 1, CS_UTF8 = 2, CS_ANSI = 3 };

/* DNS_RECORD (windns.h): the A/W/UTF8 forms differ only in their strings */
struct DNS_RECORD_ {
    DNS_RECORD_ *pNext;
    void *pName;
    WORD wType, wDataLength;
    DWORD Flags;      /* Section:2 Delete:1 CharSet:2 */
    DWORD dwTtl, dwReserved;
    union {
        DWORD A;
        BYTE AAAA[16];
        struct { void *pNameHost; } PTR;                                  /* PTR, CNAME, NS */
        struct { void *pNameExchange; WORD wPreference, Pad; } MX;
        struct { DWORD dwStringCount; void *pStringArray[1]; } TXT;
        struct { void *pNameTarget; WORD wPriority, wWeight, wPort, Pad; } SRV;
        struct { void *pNamePrimaryServer, *pNameAdministrator; DWORD dwSerialNo, dwRefresh, dwRetry, dwExpire, dwDefaultTtl; } SOA;
        struct { void *pNameMailbox, *pNameErrorsMailbox; } MINFO;      /* MINFO, RP */
        BYTE raw[1];
    } Data;
};

/* one allocation per record: the record, then its strings */
struct builder {
    int cs;
    std::vector<std::string> strs;   /* UTF-8 */
    size_t str_bytes(const std::string &s) const
    {
        if (cs == CS_UNICODE) return ((size_t)tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0) + 1) * 2;
        if (cs == CS_ANSI) return strlen(tt::UA(s.c_str()).c_str()) + 1;
        return s.size() + 1;
    }
    void *put(BYTE *&p, const std::string &s) const
    {
        void *r = p;
        if (cs == CS_UNICODE) { int n = tt_utf8_to_utf16(s.c_str(), -1, (WCHAR *)p, (int)(str_bytes(s) / 2)); p += ((size_t)n + 1) * 2; ((WCHAR *)r)[n] = 0; }
        else if (cs == CS_ANSI) { tt::UA a(s.c_str()); size_t n = strlen(a.c_str()) + 1; memcpy(p, a.c_str(), n); p += n; }
        else { memcpy(p, s.c_str(), s.size() + 1); p += s.size() + 1; }
        return r;
    }
};
size_t align8(size_t n) { return (n + 7) & ~(size_t)7; }

DNS_RECORD_ *new_record(int cs, const std::string &name, WORD type, DWORD ttl, size_t data_len, const std::vector<std::string> &strs, DWORD section = 1)
{
    builder b{ cs, strs };
    size_t base = offsetof(DNS_RECORD_, Data) + (data_len > sizeof(DNS_RECORD_::Data) ? data_len : sizeof(DNS_RECORD_::Data));
    size_t total = align8(base) + b.str_bytes(name);
    for (auto &s : strs) total += b.str_bytes(s);
    DNS_RECORD_ *r = (DNS_RECORD_ *)calloc(1, total);
    if (!r) return nullptr;
    BYTE *p = (BYTE *)r + align8(base);
    r->pName = b.put(p, name);
    r->wType = type;
    r->wDataLength = (WORD)data_len;
    r->Flags = section | (DWORD)cs << 3;
    r->dwTtl = ttl;
    /* the caller fills Data; the strings follow the record (pointers set by fill below) */
    r->dwReserved = (DWORD)(p - (BYTE *)r);   /* where the data strings start, used by fill; cleared there */
    return r;
}
/* set the data string pointers, in order */
void fill(DNS_RECORD_ *r, int cs, const std::vector<std::string> &strs, std::vector<void **> slots)
{
    builder b{ cs, strs };
    BYTE *p = (BYTE *)r + r->dwReserved;
    for (size_t i = 0; i < strs.size() && i < slots.size(); i++) *slots[i] = b.put(p, strs[i]);
    r->dwReserved = 0;
}

void free_list(DNS_RECORD_ *r) { while (r) { DNS_RECORD_ *n = r->pNext; free(r); r = n; } }

/* the DNS message (RFC 1035): names with compression pointers, big-endian fields */
struct wire { const BYTE *base; size_t len; };
WORD get16(const BYTE *p) { return (WORD)(p[0] << 8 | p[1]); }
DWORD get32(const BYTE *p) { return (DWORD)p[0] << 24 | (DWORD)p[1] << 16 | (DWORD)p[2] << 8 | p[3]; }
/* the name at off as dotted text; returns the bytes it takes at off, -1 when malformed */
int get_name(const wire &w, size_t off, std::string &out)
{
    out.clear();
    int used = -1;
    size_t p = off;
    for (int hops = 0; hops < 128; hops++) {
        if (p >= w.len) return -1;
        BYTE c = w.base[p];
        if ((c & 0xC0) == 0xC0) {
            if (p + 1 >= w.len) return -1;
            if (used < 0) used = (int)(p + 2 - off);
            p = (size_t)(c & 0x3F) << 8 | w.base[p + 1];
            continue;
        }
        if (c & 0xC0) return -1;
        if (!c) {
            if (used < 0) used = (int)(p + 1 - off);
            if (out.empty()) out = ".";
            return used;
        }
        if (p + 1 + c > w.len || out.size() + c + 1 > 255) return -1;
        if (!out.empty()) out += '.';
        out.append((const char *)w.base + p + 1, c);
        p += 1 + c;
    }
    return -1;
}

/* a record from the wire answer, or nullptr for types not represented (skipped) */
DNS_RECORD_ *wire_record(int cs, const wire &w, const std::string &name, WORD type, DWORD ttl, size_t rdoff, unsigned len)
{
    const BYTE *rd = w.base + rdoff;
    std::string dn, dn2;
    switch (type) {
    case T_A_: {
        if (len != 4) return nullptr;
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, 4, {});
        if (r) { memcpy(&r->Data.A, rd, 4); r->dwReserved = 0; }
        return r;
    }
    case T_AAAA_: {
        if (len != 16) return nullptr;
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, 16, {});
        if (r) { memcpy(r->Data.AAAA, rd, 16); r->dwReserved = 0; }
        return r;
    }
    case T_PTR_: case T_CNAME_: case T_NS_: {
        if (get_name(w, rdoff, dn) < 0) return nullptr;
        std::vector<std::string> s{ dn };
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, sizeof r->Data.PTR, s);
        if (r) fill(r, cs, s, { &r->Data.PTR.pNameHost });
        return r;
    }
    case T_MX_: {
        if (len < 3 || get_name(w, rdoff + 2, dn) < 0) return nullptr;
        std::vector<std::string> s{ dn };
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, sizeof r->Data.MX, s);
        if (r) { r->Data.MX.wPreference = get16(rd); fill(r, cs, s, { &r->Data.MX.pNameExchange }); }
        return r;
    }
    case T_SRV_: {
        if (len < 7 || get_name(w, rdoff + 6, dn) < 0) return nullptr;
        std::vector<std::string> s{ dn };
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, sizeof r->Data.SRV, s);
        if (r) { r->Data.SRV.wPriority = get16(rd); r->Data.SRV.wWeight = get16(rd + 2); r->Data.SRV.wPort = get16(rd + 4); fill(r, cs, s, { &r->Data.SRV.pNameTarget }); }
        return r;
    }
    case T_SOA_: {
        int n1 = get_name(w, rdoff, dn);
        if (n1 < 0) return nullptr;
        int n2 = get_name(w, rdoff + (size_t)n1, dn2);
        if (n2 < 0 || (unsigned)(n1 + n2 + 20) > len) return nullptr;
        std::vector<std::string> s{ dn, dn2 };
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, sizeof r->Data.SOA, s);
        if (!r) return nullptr;
        const u_char *q = rd + n1 + n2;
        r->Data.SOA.dwSerialNo = get32(q); r->Data.SOA.dwRefresh = get32(q + 4); r->Data.SOA.dwRetry = get32(q + 8);
        r->Data.SOA.dwExpire = get32(q + 12); r->Data.SOA.dwDefaultTtl = get32(q + 16);
        fill(r, cs, s, { &r->Data.SOA.pNamePrimaryServer, &r->Data.SOA.pNameAdministrator });
        return r;
    }
    case T_TXT_: {
        std::vector<std::string> s;
        for (unsigned i = 0; i < len; ) { unsigned n = rd[i]; if (i + 1 + n > len) return nullptr; s.emplace_back((const char *)rd + i + 1, n); i += 1 + n; }
        size_t dl = offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray) + sizeof(void *) * (s.empty() ? 1 : s.size());
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, dl, s);
        if (!r) return nullptr;
        r->Data.TXT.dwStringCount = (DWORD)s.size();
        std::vector<void **> slots;
        for (size_t i = 0; i < s.size(); i++) slots.push_back(&r->Data.TXT.pStringArray[i]);
        fill(r, cs, s, slots);
        return r;
    }
    }
    return nullptr;
}

DWORD rcode_error(int rc)
{
    switch (rc) {
    case 1: return DNS_ERROR_RCODE_FORMAT_ERROR_;
    case 2: return DNS_ERROR_RCODE_SERVER_FAILURE_;
    case 3: return DNS_ERROR_RCODE_NAME_ERROR_;
    case 4: return DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
    case 5: return DNS_ERROR_RCODE_REFUSED_;
    default: return 9000 + (DWORD)rc;
    }
}

DWORD parse_answer(const BYTE *msg, size_t len, int cs, DNS_RECORD_ **out);
/* the test hook (TITANIA_TEST_HOOKS=1): the program's environment variable TITANIA_TEST_DNS_SERVER
 * ("a.b.c.d:port", a loopback responder of the test's own) replaces the host's name servers, so the tests
 * never send a query to a real resolver */
void test_server(struct __res_state *st)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || h[0] != '1') return;
    char v[64];
    typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
    gev_t gev = (gev_t)tt_builtin_lookup("kernel32", "GetEnvironmentVariableA");
    DWORD n = gev ? gev("TITANIA_TEST_DNS_SERVER", v, sizeof v) : 0;
    if (!n || n >= sizeof v) return;
    char *colon = strchr(v, ':');
    if (!colon) return;
    *colon = 0;
    struct sockaddr_in sa = {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)atoi(colon + 1));
    if (inet_pton(AF_INET, v, &sa.sin_addr) != 1) return;
    if ((ntohl(sa.sin_addr.s_addr) >> 24) != 127) return;   /* loopback responders only: a test hook never redirects queries off the host */
    st->nsaddr_list[0] = sa;
    st->nscount = 1;
    st->retry = 1;
    st->retrans = 2;
}
/* the query in UTF-8; *out gets the record list in charset cs */
DWORD query(const char *name, WORD type, DWORD opts, int cs, DNS_RECORD_ **out)
{
    *out = nullptr;
    size_t n = strlen(name);
    if (!n || n > 255) return DNS_ERROR_INVALID_NAME_;
    std::string nm(name);
    if (nm.size() > 1 && nm.back() == '.') nm.pop_back();
    /* answered by the resolver itself: address literals, localhost (Windows: 127.0.0.1 and ::1) */
    in_addr a4; in6_addr a6;
    bool lit4 = inet_pton(AF_INET, nm.c_str(), &a4) == 1, lit6 = !lit4 && inet_pton(AF_INET6, nm.c_str(), &a6) == 1;
    bool local = !strcasecmp(nm.c_str(), "localhost");
    if (lit4 || lit6 || local) {
        if ((type == T_A_ && (lit4 || local)) || (type == T_AAAA_ && (lit6 || local))) {
            DNS_RECORD_ *r = new_record(cs, nm, type, 0, type == T_A_ ? 4 : 16, {});
            if (!r) return ERROR_NOT_ENOUGH_MEMORY;
            r->dwReserved = 0;
            if (type == T_A_) { if (local) a4.s_addr = htonl(INADDR_LOOPBACK); memcpy(&r->Data.A, &a4, 4); }
            else { if (local) a6 = in6addr_loopback; memcpy(r->Data.AAAA, &a6, 16); }
            *out = r;
            return 0;
        }
        if (local || type == T_A_ || type == T_AAAA_) return DNS_INFO_NO_RECORDS_;
    }
    if (opts & DNS_QUERY_NO_WIRE_QUERY_) return DNS_ERROR_RCODE_NAME_ERROR_;   /* nothing cached */
    struct __res_state st;
    memset(&st, 0, sizeof st);
    if (res_ninit(&st)) return DNS_ERROR_RCODE_SERVER_FAILURE_;
    test_server(&st);
    std::vector<u_char> ans(65536);
    int len = res_nquery(&st, nm.c_str(), ns_c_in, type, ans.data(), (int)ans.size());
    int herr = st.res_h_errno;
    res_nclose(&st);
    if (len < 0) {
        /* res_nquery fails for NXDOMAIN and NODATA too; h_errno tells them apart */
        if (herr == HOST_NOT_FOUND) return DNS_ERROR_RCODE_NAME_ERROR_;
        if (herr == NO_DATA) return DNS_INFO_NO_RECORDS_;
        if (herr == TRY_AGAIN) return ERROR_TIMEOUT_;
        return DNS_ERROR_RCODE_SERVER_FAILURE_;
    }
    return parse_answer(ans.data(), (size_t)len, cs, out);
}
/* the answer section of a DNS response as a record list */
DWORD parse_answer(const BYTE *msg, size_t len, int cs, DNS_RECORD_ **out)
{
    *out = nullptr;
    wire w{ msg, len };
    if (len < 12) return DNS_ERROR_RCODE_FORMAT_ERROR_;
    if (int rc = msg[3] & 0xF) return rcode_error(rc);
    unsigned qd = get16(msg + 4), an = get16(msg + 6);
    size_t p = 12;
    std::string name;
    for (unsigned i = 0; i < qd; i++) {
        int n = get_name(w, p, name);
        if (n < 0 || p + (size_t)n + 4 > len) return DNS_ERROR_RCODE_FORMAT_ERROR_;
        p += (size_t)n + 4;
    }
    DNS_RECORD_ *head = nullptr, **tail = &head;
    for (unsigned i = 0; i < an; i++) {
        int n = get_name(w, p, name);
        if (n < 0 || p + (size_t)n + 10 > len) break;
        p += (size_t)n;
        WORD type = get16(msg + p), cls = get16(msg + p + 2);
        DWORD ttl = get32(msg + p + 4);
        unsigned rdlen = get16(msg + p + 8);
        p += 10;
        if (p + rdlen > len) break;
        DNS_RECORD_ *r = cls == 1 ? wire_record(cs, w, name, type, ttl, p, rdlen) : nullptr;
        p += rdlen;
        if (!r) continue;
        *tail = r; tail = &r->pNext;
    }
    if (!head) return DNS_INFO_NO_RECORDS_;
    *out = head;
    return 0;
}
} // namespace

static WINAPI LONG tt_DnsQuery_UTF8(const char *name, WORD type, DWORD opts, void *extra, DNS_RECORD_ **out, void **reserved)
{
    (void)extra; (void)reserved;
    if (!name || !out) return ERROR_INVALID_PARAMETER;
    return (LONG)query(name, type, opts, CS_UTF8, out);
}
static WINAPI LONG tt_DnsQuery_W(const WCHAR *name, WORD type, DWORD opts, void *extra, DNS_RECORD_ **out, void **reserved)
{
    (void)extra; (void)reserved;
    if (!name || !out) return ERROR_INVALID_PARAMETER;
    return (LONG)query(tt::U8(name), type, opts, CS_UNICODE, out);
}
/* the ANSI form: the name and the strings of the records in the ANSI code page (bug: UTF-8; host
 * names are mostly ASCII, but an IDN name or a TXT record in UTF-8 reached the caller as such) */
static WINAPI LONG tt_DnsQuery_A(const char *name, WORD type, DWORD opts, void *extra, DNS_RECORD_ **out, void **reserved)
{
    (void)extra; (void)reserved;
    if (!name || !out) return ERROR_INVALID_PARAMETER;
    DWORD e = query(tt::AU(name), type, opts, CS_ANSI, out);
    return (LONG)e;
}
/* DnsFreeFlat 0, DnsFreeRecordList 1, DnsFreeParsedMessageFields 2. Every block dnsapi hands out is a
 * record list, so the flat form frees the whole list too (bug: it freed the first record only) */
static WINAPI void tt_DnsFree(void *p, int type)
{
    if (!p) return;
    if (type == 0 || type == 1) free_list((DNS_RECORD_ *)p);
}
static WINAPI void tt_DnsRecordListFree(DNS_RECORD_ *p, int type) { (void)type; free_list(p); }

/* ================================================================== names, cache, copies, DnsQueryEx */
enum : DWORD { ERROR_INVALID_NAME_ = 123, DNS_ERROR_NON_RFC_NAME_ = 9556, DNS_ERROR_INVALID_NAME_CHAR_ = 9560, DNS_REQUEST_PENDING_ = 9506,
               ERROR_CANCELLED_ = 1223 };
enum { DnsNameDomain_, DnsNameDomainLabel_, DnsNameHostnameFull_, DnsNameHostnameLabel_, DnsNameWildcard_, DnsNameSrvRecord_ };
namespace {
std::u16string to16(const void *s, int cs)   /* a dnsapi string in charset cs */
{
    if (!s) return u"";
    if (cs == CS_UNICODE) return std::u16string((const char16_t *)s);
    WCHAR *w = cs == CS_UTF8 ? tt_u2w((const char *)s, -1) : tt_a2w((const char *)s, -1, tt_acp);
    std::u16string r = w ? (const char16_t *)w : u"";
    free(w);
    return r;
}
std::string to8(const void *s, int cs) { std::u16string w = to16(s, cs); char *u = tt_w2u((const WCHAR *)w.c_str(), -1); std::string r = u ? u : ""; free(u); return r; }
/* Windows' rules (Wine's dnsapi tests, verified on Windows) */
DWORD validate(const char16_t *name, int format)
{
    enum { EXT = 1, NUM = 2, NONNUM = 4, DOT = 8, DOTDOT = 16, SPACE = 32, INV = 64, AST = 128, UND = 256, LONG = 512 };
    static const char16_t invalid[] = u"{|}~[\\]^':;<=>?@!\"#$%&`()+/,";
    if (!name) return ERROR_INVALID_NAME_;
    unsigned st = 0, i = 0, j = 0;
    for (const char16_t *p = name; *p; p++, i++, j++) {
        if (*p == '.') { j = 0; st |= DOT; if (p[1] == '.') st |= DOTDOT; }
        else if (*p < '0' || *p > '9') st |= NONNUM;
        else st |= NUM;
        if (j > 62) st |= LONG;
        bool bad = false; for (const char16_t *q = invalid; *q; q++) if (*q == *p) bad = true;
        if (bad) st |= INV;
        else if (*p > 127) st |= EXT;
        else if (*p == ' ') st |= SPACE;
        else if (*p == '_') st |= UND;
        else if (*p == '*') st |= AST;
    }
    if (!i || i > 255 || (st & (LONG | DOTDOT)) || (name[0] == '.' && name[1])) return ERROR_INVALID_NAME_;
    switch (format) {
    case DnsNameDomainLabel_: case DnsNameHostnameLabel_:
        if (st & DOT) return ERROR_INVALID_NAME_;
        [[fallthrough]];
    case DnsNameDomain_: case DnsNameHostnameFull_:
        if (st & (EXT | UND)) return DNS_ERROR_NON_RFC_NAME_;
        if (st & (SPACE | INV | AST)) return DNS_ERROR_INVALID_NAME_CHAR_;
        return 0;
    case DnsNameWildcard_:
        if (!(st & NONNUM) && (st & NUM)) return ERROR_INVALID_NAME_;
        if (name[0] != '*') return ERROR_INVALID_NAME_;
        if (name[1] && name[1] != '.') return DNS_ERROR_INVALID_NAME_CHAR_;
        if (st & (EXT | SPACE | INV)) return ERROR_INVALID_NAME_;
        return 0;
    case DnsNameSrvRecord_:
        if (!(st & NONNUM) && (st & NUM)) return ERROR_INVALID_NAME_;
        if (name[0] != '_') return ERROR_INVALID_NAME_;
        if ((st & UND) && !name[1]) return DNS_ERROR_NON_RFC_NAME_;
        if (st & (EXT | SPACE | INV)) return ERROR_INVALID_NAME_;
        return 0;
    }
    return 0;   /* unknown formats: Windows accepts */
}
char16_t fold(char16_t c) { return c >= 'a' && c <= 'z' ? (char16_t)(c - 32) : c < 128 ? c : (char16_t)towupper(c); }
bool name_eq(const char16_t *a, const char16_t *b)
{
    if (!a && !b) return true;
    if (!a || !b) return false;
    size_t la = 0, lb = 0;
    while (a[la]) la++;
    while (b[lb]) lb++;
    while (la && a[la - 1] == '.') la--;   /* trailing dots do not count */
    while (lb && b[lb - 1] == '.') lb--;
    if (la != lb) return false;
    for (size_t i = 0; i < la; i++) if (fold(a[i]) != fold(b[i])) return false;
    return true;
}
/* a record in another charset (DnsRecordCopyEx): the types with strings rebuilt in their shapes (windns.h:
 * DNS_PTR_DATA, DNS_MX_DATA, DNS_TXT_DATA, DNS_MINFO_DATA, SOA, SRV), the pointer-free ones byte for byte;
 * the remaining types with pointers are refused (bug: DNAME, HINFO, MINFO ... were copied byte for byte,
 * their pointers into the source list, which dangled once that was freed) */
DNS_RECORD_ *copy_record(const DNS_RECORD_ *src, int in, int out)
{
    std::string name = to8(src->pName, in);
    DWORD section = src->Flags & 3;
    auto mk = [&](size_t dl, const std::vector<std::string> &s) { DNS_RECORD_ *r = new_record(out, name, src->wType, src->dwTtl, dl, s, section); if (r) r->Flags = (src->Flags & ~0x18u) | (DWORD)out << 3; return r; };
    switch (src->wType) {
    case T_PTR_: case T_CNAME_: case T_NS_: case 3 /* MD */: case 4 /* MF */: case 7 /* MB */: case 8 /* MG */: case 9 /* MR */: case 39 /* DNAME */: {
        std::vector<std::string> s{ to8(src->Data.PTR.pNameHost, in) };
        DNS_RECORD_ *r = mk(sizeof src->Data.PTR, s); if (r) fill(r, out, s, { &r->Data.PTR.pNameHost }); return r;
    }
    case T_MX_: case 18 /* AFSDB */: case 21 /* RT */: {
        std::vector<std::string> s{ to8(src->Data.MX.pNameExchange, in) };
        DNS_RECORD_ *r = mk(sizeof src->Data.MX, s); if (r) { r->Data.MX.wPreference = src->Data.MX.wPreference; fill(r, out, s, { &r->Data.MX.pNameExchange }); } return r;
    }
    case T_SRV_: {
        std::vector<std::string> s{ to8(src->Data.SRV.pNameTarget, in) };
        DNS_RECORD_ *r = mk(sizeof src->Data.SRV, s);
        if (r) { r->Data.SRV.wPriority = src->Data.SRV.wPriority; r->Data.SRV.wWeight = src->Data.SRV.wWeight; r->Data.SRV.wPort = src->Data.SRV.wPort; fill(r, out, s, { &r->Data.SRV.pNameTarget }); }
        return r;
    }
    case T_SOA_: {
        std::vector<std::string> s{ to8(src->Data.SOA.pNamePrimaryServer, in), to8(src->Data.SOA.pNameAdministrator, in) };
        DNS_RECORD_ *r = mk(sizeof src->Data.SOA, s);
        if (r) { r->Data.SOA = src->Data.SOA; fill(r, out, s, { &r->Data.SOA.pNamePrimaryServer, &r->Data.SOA.pNameAdministrator }); }
        return r;
    }
    case 14 /* MINFO */: case 17 /* RP */: {
        std::vector<std::string> s{ to8(src->Data.MINFO.pNameMailbox, in), to8(src->Data.MINFO.pNameErrorsMailbox, in) };
        DNS_RECORD_ *r = mk(sizeof src->Data.MINFO, s);
        if (r) fill(r, out, s, { &r->Data.MINFO.pNameMailbox, &r->Data.MINFO.pNameErrorsMailbox });
        return r;
    }
    case T_TXT_: case 13 /* HINFO */: case 19 /* X25 */: case 20 /* ISDN */: {
        std::vector<std::string> s;
        for (DWORD i = 0; i < src->Data.TXT.dwStringCount && i < 65536; i++) s.push_back(to8(src->Data.TXT.pStringArray[i], in));
        size_t dl = offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray) + sizeof(void *) * (s.empty() ? 1 : s.size());
        DNS_RECORD_ *r = mk(dl, s);
        if (!r) return nullptr;
        r->Data.TXT.dwStringCount = (DWORD)s.size();
        std::vector<void **> slots;
        for (size_t i = 0; i < s.size(); i++) slots.push_back(&r->Data.TXT.pStringArray[i]);
        fill(r, out, s, slots);
        return r;
    }
    case 24 /* SIG */: case 30 /* NXT */: case 35 /* NAPTR */: case 46 /* RRSIG */: case 47 /* NSEC */:
    case 249 /* TKEY */: case 250 /* TSIG */: case 0xFF02 /* WINSR */:
        return nullptr;   /* pointers this copy does not know how to follow */
    default: {   /* A, AAAA, WKS, NULL, KEY, DS, OPT, WINS and the like: data inline */
        DNS_RECORD_ *r = mk(src->wDataLength, {});
        if (r) { memcpy(&r->Data, &src->Data, src->wDataLength); r->dwReserved = 0; }
        return r;
    }
    }
}

/* DnsQueryEx (windns.h); version 1 fields, later versions only add after them */
typedef void (WINAPI *dns_done_cb)(void *ctx, struct DNS_QUERY_RESULT_ *res);
struct DNS_QUERY_REQUEST_ { ULONG Version; const WCHAR *QueryName; WORD QueryType; alignas(8) ULONG64 QueryOptions; void *pDnsServerList; ULONG InterfaceIndex; dns_done_cb pQueryCompletionCallback; void *pQueryContext; };
struct DNS_QUERY_RESULT_ { ULONG Version; LONG QueryStatus; alignas(8) ULONG64 QueryOptions; DNS_RECORD_ *pQueryRecords; void *Reserved; };
struct DNS_QUERY_CANCEL_ { char Reserved[32]; };
static_assert(sizeof(DNS_QUERY_RESULT_) == (TT_64 ? 32 : 24), "DNS_QUERY_RESULT layout");
static_assert(offsetof(DNS_QUERY_REQUEST_, QueryOptions) == (TT_64 ? 24 : 16), "DNS_QUERY_REQUEST layout");
struct async_query {
    uint64_t id; std::string name; WORD type; DWORD opts;
    DNS_QUERY_RESULT_ *res; dns_done_cb cb; void *ctx;
    std::atomic<int> state{ 0 };   /* 0 running, 1 completed or cancelled: the callback ran or runs */
    std::atomic<int> refs{ 2 };    /* the thread and the table */
};
pthread_mutex_t aq_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<async_query *> aq_table;
uint64_t aq_next = 1;
constexpr uint32_t CANCEL_MAGIC = 0x51534E44;   /* "DNSQ" */
void aq_release(async_query *q) { if (!--q->refs) delete q; }
void aq_unlist(async_query *q)
{
    pthread_mutex_lock(&aq_lock);
    for (size_t i = 0; i < aq_table.size(); i++) if (aq_table[i] == q) { aq_table.erase(aq_table.begin() + (long)i); pthread_mutex_unlock(&aq_lock); aq_release(q); return; }
    pthread_mutex_unlock(&aq_lock);
}
WINAPI DWORD aq_thread(void *p)
{
    async_query *q = (async_query *)p;
    DNS_RECORD_ *recs = nullptr;
    DWORD st = query(q->name.c_str(), q->type, q->opts, CS_UNICODE, &recs);
    int run = 0;
    if (q->state.compare_exchange_strong(run, 1)) {
        q->res->QueryStatus = (LONG)st; q->res->pQueryRecords = recs;
        aq_unlist(q);
        q->cb(q->ctx, q->res);
    } else free_list(recs);   /* cancelled meanwhile: the answer is dropped */
    aq_release(q);
    return 0;
}
WINAPI DWORD aq_cancelled(void *p)   /* the cancelled query's callback, on a thread of its own as a completion would be */
{
    async_query *q = (async_query *)p;
    q->res->QueryStatus = (LONG)ERROR_CANCELLED_; q->res->pQueryRecords = nullptr;
    q->cb(q->ctx, q->res);
    aq_release(q);
    return 0;
}
typedef HANDLE (WINAPI *CreateThread_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
typedef BOOL (WINAPI *CloseHandle_t)(HANDLE);
bool spawn(DWORD (WINAPI *fn)(void *), void *arg)
{
    static CreateThread_t ct; static CloseHandle_t ch;
    if (!ct) { ch = (CloseHandle_t)tt_builtin_lookup("kernel32", "CloseHandle"); ct = (CreateThread_t)tt_builtin_lookup("kernel32", "CreateThread"); }
    HANDLE t = ct ? ct(nullptr, 0, fn, arg, 0, nullptr) : nullptr;
    if (t) ch(t);
    return t != nullptr;
}
} // namespace

static WINAPI LONG tt_DnsValidateName_W(const WCHAR *name, int format) { return (LONG)validate((const char16_t *)name, format); }
static WINAPI LONG tt_DnsValidateName_A(const char *name, int format) { if (!name) return ERROR_INVALID_NAME_; return (LONG)validate(to16(name, CS_ANSI).c_str(), format); }
static WINAPI LONG tt_DnsValidateName_UTF8(const char *name, int format) { if (!name) return ERROR_INVALID_NAME_; return (LONG)validate(to16(name, CS_UTF8).c_str(), format); }
/* case-insensitive, trailing dots ignored; NULL equals only NULL */
static WINAPI BOOL tt_DnsNameCompare_W(const WCHAR *a, const WCHAR *b) { return name_eq((const char16_t *)a, (const char16_t *)b); }
static WINAPI BOOL tt_DnsNameCompare_A(const char *a, const char *b)
{
    if (!a || !b) return !a && !b;
    return name_eq(to16(a, CS_ANSI).c_str(), to16(b, CS_ANSI).c_str());
}
/* Titania keeps no resolver cache (every query goes to the host resolver): flushing it always works */
static WINAPI BOOL tt_DnsFlushResolverCache(void) { return TRUE; }
static WINAPI BOOL tt_DnsFlushResolverCacheEntry_A(const char *name) { return name != nullptr; }
static WINAPI BOOL tt_DnsFlushResolverCacheEntry_UTF8(const char *name) { return name != nullptr; }
static WINAPI BOOL tt_DnsFlushResolverCacheEntry_W(const WCHAR *name) { return name != nullptr; }
/* the cache table: Windows' cache always holds the hosts file's names; here they are all it holds
 * (A/AAAA per name, as /etc/hosts lists them). Freed with DnsFree(..., DnsFreeFlat) or entry by entry. */
struct DNS_CACHE_ENTRY_ { DNS_CACHE_ENTRY_ *pNext; WCHAR *pszName; WORD wType, wDataLength; ULONG dwFlags; };
static WINAPI BOOL tt_DnsGetCacheDataTable(DNS_CACHE_ENTRY_ **out)
{
    if (!out) return FALSE;
    *out = nullptr;
    std::vector<std::pair<std::string, WORD>> names;
    if (FILE *f = fopen("/etc/hosts", "r")) {
        char line[1024];
        while (fgets(line, sizeof line, f)) {
            char *h = strchr(line, '#'); if (h) *h = 0;
            char *save = nullptr, *addr = strtok_r(line, " \t\r\n", &save);
            if (!addr) continue;
            in6_addr a6; in_addr a4;
            WORD type = inet_pton(AF_INET, addr, &a4) == 1 ? T_A_ : inet_pton(AF_INET6, addr, &a6) == 1 ? T_AAAA_ : 0;
            if (!type) continue;
            for (char *n; (n = strtok_r(nullptr, " \t\r\n", &save)); ) {
                bool dup = false;
                for (auto &e : names) if (e.second == type && !strcasecmp(e.first.c_str(), n)) dup = true;
                if (!dup && names.size() < 4096) names.emplace_back(n, type);
            }
        }
        fclose(f);
    }
    DNS_CACHE_ENTRY_ *head = nullptr, **tail = &head;
    for (auto &e : names) {
        WCHAR *w = tt_u2w(e.first.c_str(), -1);
        size_t wl = w ? (tt_wcslen(w) + 1) * 2 : 2;
        DNS_CACHE_ENTRY_ *c = (DNS_CACHE_ENTRY_ *)calloc(1, sizeof *c + wl);
        if (!c) { free(w); break; }
        c->pszName = (WCHAR *)(c + 1);
        if (w) memcpy(c->pszName, w, wl);
        free(w);
        c->wType = e.second; c->wDataLength = e.second == T_A_ ? 4 : 16;
        *tail = c; tail = &c->pNext;
    }
    *out = head;
    return TRUE;
}
/* DnsCharSetUnicode 1, Utf8 2, Ansi 3 */
static WINAPI DNS_RECORD_ *tt_DnsRecordCopyEx(DNS_RECORD_ *src, int in, int out)
{
    if (!src || in < CS_UNICODE || in > CS_ANSI || out < CS_UNICODE || out > CS_ANSI) return nullptr;
    return copy_record(src, in, out);
}
static WINAPI DNS_RECORD_ *tt_DnsRecordSetCopyEx(DNS_RECORD_ *src, int in, int out)
{
    if (!src || in < CS_UNICODE || in > CS_ANSI || out < CS_UNICODE || out > CS_ANSI) return nullptr;
    DNS_RECORD_ *head = nullptr, **tail = &head;
    for (DNS_RECORD_ *s = src; s; s = s->pNext) {
        DNS_RECORD_ *r = copy_record(s, in, out);
        if (!r) { free_list(head); return nullptr; }
        *tail = r; tail = &r->pNext;
    }
    return head;
}
/* Windows (Wine's tests, verified on Windows): the last record of the list is cut off and returned */
static WINAPI DNS_RECORD_ *tt_DnsRecordSetDetach(DNS_RECORD_ *set)
{
    for (DNS_RECORD_ *r = set; r; r = r->pNext)
        if (r->pNext && !r->pNext->pNext) { DNS_RECORD_ *last = r->pNext; r->pNext = nullptr; return last; }
    return nullptr;
}
/* sync without a callback; with one, DNS_REQUEST_PENDING and the callback gets the result later (on
 * another thread); DnsCancelQuery ends a pending query with ERROR_CANCELLED */
static WINAPI LONG tt_DnsQueryEx(DNS_QUERY_REQUEST_ *req, DNS_QUERY_RESULT_ *res, DNS_QUERY_CANCEL_ *cancel)
{
    if (!req || !res || !req->QueryName || req->Version < 1 || req->Version > 3 || res->Version < 1 || res->Version > 3) return ERROR_INVALID_PARAMETER;
    res->QueryStatus = 0; res->QueryOptions = req->QueryOptions; res->pQueryRecords = nullptr; res->Reserved = nullptr;
    std::string name = tt::U8(req->QueryName).c_str();
    DWORD opts = (DWORD)req->QueryOptions;
    if (!req->pQueryCompletionCallback) {
        DWORD st = query(name.c_str(), req->QueryType, opts, CS_UNICODE, &res->pQueryRecords);
        res->QueryStatus = (LONG)st;
        return (LONG)st;
    }
    async_query *q = new async_query;
    q->name = name; q->type = req->QueryType; q->opts = opts; q->res = res; q->cb = req->pQueryCompletionCallback; q->ctx = req->pQueryContext;
    pthread_mutex_lock(&aq_lock);
    q->id = aq_next++;
    aq_table.push_back(q);
    pthread_mutex_unlock(&aq_lock);
    if (cancel) { memset(cancel, 0, sizeof *cancel); memcpy(cancel->Reserved, &CANCEL_MAGIC, 4); memcpy(cancel->Reserved + 8, &q->id, 8); }
    if (!spawn(aq_thread, q)) { aq_unlist(q); aq_release(q); return ERROR_NOT_ENOUGH_MEMORY; }
    return DNS_REQUEST_PENDING_;
}
static WINAPI LONG tt_DnsCancelQuery(DNS_QUERY_CANCEL_ *cancel)
{
    if (!cancel) return ERROR_INVALID_PARAMETER;
    uint32_t magic; uint64_t id;
    memcpy(&magic, cancel->Reserved, 4); memcpy(&id, cancel->Reserved + 8, 8);
    if (magic != CANCEL_MAGIC) return ERROR_INVALID_PARAMETER;
    async_query *q = nullptr;
    pthread_mutex_lock(&aq_lock);
    for (size_t i = 0; i < aq_table.size(); i++) if (aq_table[i]->id == id) { q = aq_table[i]; aq_table.erase(aq_table.begin() + (long)i); break; }
    pthread_mutex_unlock(&aq_lock);
    if (!q) return 0;   /* already completed: nothing to cancel */
    int run = 0;
    if (!q->state.compare_exchange_strong(run, 1)) { aq_release(q); return 0; }   /* completing right now */
    if (!spawn(aq_cancelled, q)) aq_cancelled(q);   /* the table's reference goes to the callback */
    return 0;
}

TT_EXPORTS("dnsapi", dnsapi, TT_X(DnsQuery_W), TT_X(DnsQuery_A), TT_X(DnsQuery_UTF8), TT_X(DnsFree), TT_X(DnsRecordListFree),
    TT_X(DnsQueryEx), TT_X(DnsCancelQuery), TT_X(DnsValidateName_W), TT_X(DnsValidateName_A), TT_X(DnsValidateName_UTF8),
    TT_X(DnsNameCompare_W), TT_X(DnsNameCompare_A), TT_X(DnsFlushResolverCache), TT_X(DnsFlushResolverCacheEntry_A),
    TT_X(DnsFlushResolverCacheEntry_UTF8), TT_X(DnsFlushResolverCacheEntry_W), TT_X(DnsGetCacheDataTable),
    TT_X(DnsRecordCopyEx), TT_X(DnsRecordSetCopyEx), TT_X(DnsRecordSetDetach))
