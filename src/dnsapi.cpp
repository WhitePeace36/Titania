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

TT_EXPORTS("dnsapi", dnsapi, TT_X(DnsQuery_W), TT_X(DnsQuery_A), TT_X(DnsQuery_UTF8), TT_X(DnsFree), TT_X(DnsRecordListFree))
