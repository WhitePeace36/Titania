/*
 * dnsapi: DnsQuery_W/_A/_UTF8 on the host resolver (res_nquery: /etc/resolv.conf, the wire answer parsed
 * here into DNS_RECORD lists), DnsFree, DnsRecordListFree. Like Windows' resolver, "localhost" and
 * address literals are answered without a query. The answer section becomes the record list (Windows
 * lists CNAME records first, then the records of the alias); records of other types in the answer than
 * the one asked for come along as on Windows.
 */
#include "titania.h"
#include "fingerprint.h"
#include "iphlpapi_shared.h"
#include "nls.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/idn.h"
#include "util/io_threads.h"
#include "util/peek_len.h"
#include "util/plain_lock.h"
#include "util/poll_eintr.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "util/random.h"
#include "util/str_conv.h"
#include "util/sized_read.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/box_vec.h"
#include "util/wipe.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <netinet/in.h>
#include <resolv.h>
#include <netdb.h>
#include <deque>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <poll.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>

extern bool tt_process_is_shutting_down(void);   /* process_thread.cpp */
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <strings.h>
#include <pthread.h>
#include <wctype.h>
#include <atomic>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
enum : WORD { T_A_ = 1, T_NS_ = 2, T_CNAME_ = 5, T_SOA_ = 6, T_PTR_ = 12, T_MX_ = 15, T_TXT_ = 16, T_KEY_ = 25, T_AAAA_ = 28, T_SRV_ = 33, T_DNSKEY_ = 48, T_ANY_ = 255 };
enum : DWORD { DNS_ERROR_RCODE_FORMAT_ERROR_ = 9001, DNS_ERROR_RCODE_SERVER_FAILURE_ = 9002, DNS_ERROR_RCODE_NAME_ERROR_ = 9003,
               DNS_ERROR_RCODE_NOT_IMPLEMENTED_ = 9004, DNS_ERROR_RCODE_REFUSED_ = 9005, DNS_INFO_NO_RECORDS_ = 9501,
               DNS_ERROR_INVALID_NAME_ = 123, ERROR_TIMEOUT_ = 1460 };
enum : DWORD { DNS_QUERY_USE_TCP_ONLY_ = 0x2, DNS_QUERY_NO_WIRE_QUERY_ = 0x10 };
enum { CS_UNICODE = 1, CS_UTF8 = 2, CS_ANSI = 3 };

struct DNS_ADDR_ {
    char MaxSa[32];
    DWORD DnsAddrUserDword[8];
};
struct DNS_ADDR_ARRAY_ {
    DWORD MaxCount, AddrCount, Tag;
    WORD Family, WordReserved;
    DWORD Flags, MatchFlag, Reserved1, Reserved2;
    DNS_ADDR_ AddrArray[1];
};
static_assert(sizeof(DNS_ADDR_) == 64 && offsetof(DNS_ADDR_ARRAY_, AddrArray) == 32, "DNS_ADDR_ARRAY layout");

/* Copy guest memory into a fallible TryBuf in 2 KiB chunks (0 = ok, ERROR_INVALID_PARAMETER = fault, ERROR_NOT_ENOUGH_MEMORY = OOM). */
DWORD peek_try_buf(const void *src, size_t bytes, tt::TryBuf &out)
{
    BYTE chunk[2048];
    for (size_t off = 0; off < bytes; ) {
        size_t take = std::min(sizeof chunk, bytes - off);
        if (!tt_peek_copy(chunk, (const BYTE *)src + off, take)) return ERROR_INVALID_PARAMETER;
        if (!out.append(chunk, take)) return ERROR_NOT_ENOUGH_MEMORY;
        off += take;
    }
    return 0;
}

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
        struct { WORD wFlags; BYTE chProtocol, chAlgorithm; WORD wKeyLength, wPad; BYTE Key[1]; } KEY; /* KEY, DNSKEY */
        struct { DWORD dwByteCount; BYTE Data[1]; } Null;                /* NULL and types unknown to windns.h */
        BYTE raw[1];
    } Data;
};
static_assert(offsetof(decltype(DNS_RECORD_::Data.KEY), Key) == 8, "DNS_KEY_DATA layout");
struct DNS_CACHE_ENTRY_ { DNS_CACHE_ENTRY_ *pNext; WCHAR *pszName; WORD wType, wDataLength; ULONG dwFlags; };
static_assert(offsetof(DNS_CACHE_ENTRY_, pNext) == offsetof(DNS_RECORD_, pNext), "DNS_CACHE_ENTRY pNext offset");

/* one allocation per record: the record, then its strings */
struct builder {
    int cs;
    std::vector<std::string> strs;   /* UTF-8 */
    size_t str_bytes(const std::string &s) const
    {
        if (cs == CS_UNICODE) {
            int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
            if (n < 0) return 0;
            size_t u1 = 0, bytes = 0;
            if (!tt::checked_add((size_t)n, (size_t)1u, &u1) || !tt::checked_mul(u1, (size_t)2u, &bytes)) return 0;
            return bytes;
        }
        if (cs == CS_ANSI) {
            tt::UA a(s.c_str());
            if (!a.c_str()) return 0;
            size_t bytes = 0;
            if (!tt::checked_add(strlen(a.c_str()), (size_t)1u, &bytes)) return 0;
            return bytes;
        }
        size_t bytes = 0;
        if (!tt::checked_add(s.size(), (size_t)1u, &bytes)) return 0;
        return bytes;
    }
    void *put(BYTE *&p, const std::string &s) const
    {
        void *r = p;
        if (cs == CS_UNICODE) { int n = tt_utf8_to_utf16(s.c_str(), -1, (WCHAR *)p, (int)(str_bytes(s) / 2)); p += ((size_t)n + 1) * 2; ((WCHAR *)r)[n] = 0; }
        else if (cs == CS_ANSI) { tt::UA a(s.c_str()); const char *ap = a.c_str() ? a.c_str() : ""; size_t n = strlen(ap) + 1; memcpy(p, ap, n); p += n; }
        else { memcpy(p, s.c_str(), s.size() + 1); p += s.size() + 1; }
        return r;
    }
};
bool safe_align8(size_t n, size_t *out)
{
    size_t t = 0;
    if (!tt::checked_add(n, (size_t)7u, &t)) return false;
    *out = t & ~(size_t)7u;
    return true;
}

struct dns_net_info_owned {
    void *search;
    std::vector<void *> adapters;
};
pthread_mutex_t dns_alloc_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> dns_list_nodes;   /* tracked DNS_RECORD_ list nodes */
std::unordered_set<void *> dns_cache_nodes;  /* tracked DNS_CACHE_ENTRY_ nodes (separate from pszName) */
std::unordered_set<void *> dns_cache_names;  /* tracked DNS_CACHE_ENTRY_::pszName blocks */
std::unordered_set<void *> dns_ctx_handles;  /* tracked live DnsAcquireContextHandle handles */
std::unordered_map<void *, std::vector<void *>> dns_search_infos;  /* tracked DNS_SEARCH_INFORMATION_ + owned child strings */
std::unordered_map<void *, std::vector<void *>> dns_adapter_infos; /* tracked DNS_ADAPTER_INFORMATION_ + owned child buffers */
std::unordered_map<void *, dns_net_info_owned>  dns_net_infos;     /* tracked DNS_NETWORK_INFORMATION_ + owned children */

typedef void *(WINAPI *dns_alloc_fn)(DWORD size);
typedef void *(WINAPI *dns_realloc_fn)(void *mem, DWORD size);
typedef void (WINAPI *dns_free_fn)(void *mem);
struct dns_custom_block {
    dns_realloc_fn rfn;
    dns_free_fn ffn;
};
dns_alloc_fn g_dns_alloc = nullptr;
dns_realloc_fn g_dns_realloc = nullptr;
dns_free_fn g_dns_free = nullptr;
std::unordered_map<void *, dns_custom_block> dns_custom_allocs;
std::atomic<bool> g_dns_has_custom_alloc{ false };
std::atomic<size_t> g_dns_custom_count{ 0 };
std::atomic<DWORD> g_last_update_ip{ 0 };

void record_server_list_ip(const void *servers)
{
    if (!servers || !tt_mem_readable(servers, sizeof(DWORD) * 2)) return;
    DWORD count = 0, ip = 0;
    memcpy(&count, servers, sizeof count);
    if (count > 0) {
        memcpy(&ip, (const BYTE *)servers + sizeof(DWORD), sizeof ip);
        if (ip != 0) g_last_update_ip.store(ip, std::memory_order_relaxed);
    }
}

void *WINAPI dns_heap_alloc(size_t n)
{
    if (n > 0x7FFFFFFFu) return nullptr;
    size_t sz = n ? n : 1;
    if (!g_dns_has_custom_alloc.load(std::memory_order_acquire))
        return tt_local_alloc(sz, true);
    dns_alloc_fn afn = nullptr;
    dns_custom_block blk = {};
    {
        tt::ScopedLock l(dns_alloc_lock);
        afn = g_dns_alloc;
        blk.rfn = g_dns_realloc;
        blk.ffn = g_dns_free;
    }
    if (afn) {
        if (!tt_code_callable((const void *)afn)) return nullptr;
        void *p = nullptr;
        { tt::AppCall app; p = afn((DWORD)sz); }
        if (!p || !tt_mem_writable(p, sz) || !tt_poke_zero(p, sz)) {
            if (p && blk.ffn && tt_code_callable((const void *)blk.ffn)) { tt::AppCall app; blk.ffn(p); }
            return nullptr;
        }
        bool tracked = false;
        {
            tt::ScopedLock l(dns_alloc_lock);
            if (dns_custom_allocs.find(p) != dns_custom_allocs.end() || tt::try_hash_insert_probe(dns_custom_allocs)) {
                dns_custom_allocs[p] = blk;
                g_dns_custom_count.store(dns_custom_allocs.size(), std::memory_order_release);
                tracked = true;
            }
        }
        if (!tracked) {
            if (blk.ffn && tt_code_callable((const void *)blk.ffn)) { tt::AppCall app; blk.ffn(p); }
            return nullptr;
        }
        return p;
    }
    return tt_local_alloc(sz, true);
}

void dns_heap_free(void *p)
{
    if (!p) return;
    if (g_dns_custom_count.load(std::memory_order_acquire) == 0) {
        tt_heap_free(p);
        return;
    }
    bool custom = false;
    dns_free_fn ffn = nullptr;
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        auto it = dns_custom_allocs.find(p);
        if (it != dns_custom_allocs.end()) {
            custom = true;
            ffn = it->second.ffn;
            dns_custom_allocs.erase(it);
            g_dns_custom_count.store(dns_custom_allocs.size(), std::memory_order_release);
        }
    }
    if (custom) {
        if (ffn && tt_code_callable((const void *)ffn)) { tt::AppCall app; ffn(p); }
    } else {
        tt_heap_free(p);
    }
}

void *dns_list_alloc(size_t n)
{
    void *p = dns_heap_alloc(n);
    if (!p) return nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (tt::try_hash_insert_probe(dns_list_nodes)) {
            dns_list_nodes.insert(p);
            ok = true;
        }
    }
    if (!ok) {
        dns_heap_free(p);
        return nullptr;
    }
    return p;
}

DNS_RECORD_ *new_record(int cs, const std::string &name, WORD type, DWORD ttl, size_t data_len, const std::vector<std::string> &strs, DWORD section = 1)
{
    if (data_len > 0xFFFF) return nullptr;   /* wDataLength is a WORD */
    builder b{ cs, strs };
    size_t base = offsetof(DNS_RECORD_, Data) + (data_len > sizeof(DNS_RECORD_::Data) ? data_len : sizeof(DNS_RECORD_::Data));
    size_t base_aligned = 0, total = 0;
    size_t name_bytes = b.str_bytes(name);
    if (!name_bytes || !safe_align8(base, &base_aligned) || !tt::checked_add(base_aligned, name_bytes, &total))
        return nullptr;
    for (auto &s : strs) {
        size_t sb = b.str_bytes(s);
        if (!sb || !tt::checked_add(total, sb, &total)) return nullptr;
    }
    if (total > 0x7FFFFFFFu) return nullptr;
    DNS_RECORD_ *r = (DNS_RECORD_ *)dns_list_alloc(total);
    if (!r) return nullptr;
    BYTE *p = (BYTE *)r + base_aligned;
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

void free_list(DNS_RECORD_ *r)
{
    if (!r) return;
    bool is_cache = false;
    { tt::SysvScopedLock l(dns_alloc_lock); is_cache = dns_cache_nodes.count(r) != 0; }
    if (is_cache) {
        DNS_CACHE_ENTRY_ *c = (DNS_CACHE_ENTRY_ *)r;
        while (c) {
            bool tracked = false, free_name = false;
            WCHAR *name = nullptr;
            DNS_CACHE_ENTRY_ *n = nullptr;
            {
                tt::SysvScopedLock l(dns_alloc_lock);
                tracked = dns_cache_nodes.erase(c) != 0;
                if (tracked) {
                    void *np = nullptr, *nextp = nullptr;
                    if (tt_peek_ptr(&c->pszName, &np)) name = (WCHAR *)np;
                    if (tt_peek_ptr(&c->pNext, &nextp)) n = (DNS_CACHE_ENTRY_ *)nextp;
                    if (name) free_name = dns_cache_names.erase(name) != 0;
                }
            }
            if (!tracked) break;
            if (free_name) dns_heap_free(name);
            dns_heap_free(c);
            c = n;
        }
        return;
    }
    while (r) {
        bool tracked = false;
        { tt::SysvScopedLock l(dns_alloc_lock); tracked = dns_list_nodes.erase(r) != 0; }
        if (!tracked) break;
        DNS_RECORD_ *n = r->pNext;
        dns_heap_free(r);
        r = n;
    }
}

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
    uint64_t sbits[8] = {};
    std::vector<uint64_t> hbits;
    uint64_t *bits = sbits;
    if (w.len > sizeof(sbits) * 8u) {
        size_t nwords = (w.len + 63u) / 64u;
        if (!tt::try_vec_grow(hbits, nwords)) return -1;
        hbits.assign(nwords, 0ull);
        bits = hbits.data();
    }
    for (;;) {
        if (p >= w.len) return -1;
        uint64_t mask = 1ull << (p & 63u);
        if (bits[p >> 6] & mask) return -1;   /* compression pointer cycle */
        bits[p >> 6] |= mask;
        BYTE c = w.base[p];
        if ((c & 0xC0) == 0xC0) {
            if (p + 1 >= w.len) return -1;
            if (used < 0) used = (int)(p + 2 - off);
            size_t target = ((size_t)(c & 0x3F) << 8) | w.base[p + 1];
            if (target >= w.len || target == p) return -1;
            p = target;
            continue;
        }
        if (c & 0xC0) return -1;
        if (!c) {
            if (used < 0) used = (int)(p + 1 - off);
            if (out.empty()) out = ".";
            return used;
        }
        if (c > w.len - p - 1 || out.size() + c + 1 > 255) return -1;
        if (!out.empty()) out += '.';
        out.append((const char *)w.base + p + 1, c);
        p += 1 + c;
    }
}

/* a record from the wire answer, or nullptr for types not represented (skipped).
 * Win11: DnsExtractRecordsFromMessage_* includes the trailing string bytes in wDataLength for
 * PTR/CNAME/MX/SRV, whereas DnsQuery_* reports only the fixed DNS_*_DATA struct size. */
DNS_RECORD_ *wire_record(int cs, const wire &w, const std::string &name, WORD type, DWORD ttl, size_t rdoff, unsigned len, bool include_str_len = false)
{
    if (rdoff > w.len || len > w.len - rdoff) return nullptr;
    /* Bound get_name() strictly to rdoff + len so malformed RDATA can never read into subsequent
     * records, while still permitting backward RFC 1035 compression pointers (< rdoff < rdw.len). */
    const wire rdw{ w.base, rdoff + len };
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
    case T_PTR_: case T_CNAME_: case T_NS_: case 3 /* MD */: case 4 /* MF */: case 7 /* MB */: case 8 /* MG */: case 9 /* MR */: case 39 /* DNAME */: {
        int used = get_name(rdw, rdoff, dn);
        if (used < 0 || (unsigned)used > len) return nullptr;
        std::vector<std::string> s{ dn };
        size_t dl = sizeof(DNS_RECORD_::Data.PTR) + (include_str_len ? builder{ cs, s }.str_bytes(dn) : 0);
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, dl, s);
        if (r) fill(r, cs, s, { &r->Data.PTR.pNameHost });
        return r;
    }
    case T_MX_: case 18 /* AFSDB */: case 21 /* RT */: {
        if (len < 3) return nullptr;
        int used = get_name(rdw, rdoff + 2, dn);
        if (used < 0 || (unsigned)used > len - 2) return nullptr;
        std::vector<std::string> s{ dn };
        size_t dl = sizeof(DNS_RECORD_::Data.MX) + (include_str_len ? builder{ cs, s }.str_bytes(dn) : 0);
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, dl, s);
        if (r) { r->Data.MX.wPreference = get16(rd); fill(r, cs, s, { &r->Data.MX.pNameExchange }); }
        return r;
    }
    case T_SRV_: {
        if (len < 7) return nullptr;
        int used = get_name(rdw, rdoff + 6, dn);
        if (used < 0 || (unsigned)used > len - 6) return nullptr;
        std::vector<std::string> s{ dn };
        size_t dl = sizeof(DNS_RECORD_::Data.SRV) + (include_str_len ? builder{ cs, s }.str_bytes(dn) : 0);
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, dl, s);
        if (r) { r->Data.SRV.wPriority = get16(rd); r->Data.SRV.wWeight = get16(rd + 2); r->Data.SRV.wPort = get16(rd + 4); fill(r, cs, s, { &r->Data.SRV.pNameTarget }); }
        return r;
    }
    case T_SOA_: {
        int n1 = get_name(rdw, rdoff, dn);
        if (n1 < 0 || (unsigned)n1 >= len) return nullptr;
        int n2 = get_name(rdw, rdoff + (size_t)n1, dn2);
        if (n2 < 0 || (unsigned)n2 > len - (unsigned)n1 || len - (unsigned)n1 - (unsigned)n2 < 20) return nullptr;
        std::vector<std::string> s{ dn, dn2 };
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, sizeof r->Data.SOA, s);
        if (!r) return nullptr;
        const u_char *q = rd + n1 + n2;
        r->Data.SOA.dwSerialNo = get32(q); r->Data.SOA.dwRefresh = get32(q + 4); r->Data.SOA.dwRetry = get32(q + 8);
        r->Data.SOA.dwExpire = get32(q + 12); r->Data.SOA.dwDefaultTtl = get32(q + 16);
        fill(r, cs, s, { &r->Data.SOA.pNamePrimaryServer, &r->Data.SOA.pNameAdministrator });
        return r;
    }
    case 14 /* MINFO */: case 17 /* RP */: {
        int n1 = get_name(rdw, rdoff, dn);
        if (n1 < 0 || (unsigned)n1 >= len) return nullptr;
        int n2 = get_name(rdw, rdoff + (size_t)n1, dn2);
        if (n2 < 0 || (unsigned)n2 > len - (unsigned)n1) return nullptr;
        std::vector<std::string> s{ dn, dn2 };
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, sizeof r->Data.MINFO, s);
        if (r) fill(r, cs, s, { &r->Data.MINFO.pNameMailbox, &r->Data.MINFO.pNameErrorsMailbox });
        return r;
    }
    case T_TXT_: case 13 /* HINFO */: case 19 /* X25 */: case 20 /* ISDN */: {
        std::vector<std::string> s;
        for (unsigned i = 0; i < len; ) { unsigned n = rd[i]; if (n > len - i - 1) return nullptr; s.emplace_back((const char *)rd + i + 1, n); i += 1 + n; }
        size_t dl = offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray) + sizeof(void *) * (s.empty() ? 1 : s.size());
        if (dl > 0xFFFF) return nullptr;   /* wDataLength is a WORD */
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, dl, s);
        if (!r) return nullptr;
        r->Data.TXT.dwStringCount = (DWORD)s.size();
        std::vector<void **> slots;
        for (size_t i = 0; i < s.size(); i++) slots.push_back(&r->Data.TXT.pStringArray[i]);
        fill(r, cs, s, slots);
        return r;
    }
    case T_KEY_: case T_DNSKEY_: {
        if (len < 4) return nullptr;
        size_t kl = len - 4;
        size_t dl = offsetof(decltype(DNS_RECORD_::Data.KEY), Key) + kl;
        if (dl > 0xFFFF) return nullptr;
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, dl, {});
        if (!r) return nullptr;
        r->Data.KEY.wFlags = get16(rd);
        r->Data.KEY.chProtocol = rd[2];
        r->Data.KEY.chAlgorithm = rd[3];
        r->Data.KEY.wKeyLength = (WORD)kl;
        r->Data.KEY.wPad = 0;
        if (kl) memcpy(r->Data.KEY.Key, rd + 4, kl);
        r->dwReserved = 0;
        return r;
    }
    /* shortcut: windns.h types with other shapes (WKS, SIG, NXT, ATMA, NAPTR, OPT, DS, RRSIG, NSEC,
     * DHCID, NSEC3*, TLSA, TKEY, TSIG, WINS*) are skipped; give them their DNS_*_DATA shapes when an app needs one */
    case 11: case 24: case 30: case 34: case 35: case 41: case 43: case 46: case 47: case 49: case 50: case 51: case 52:
    case 249: case 250: case 0xFF01: case 0xFF02:
        return nullptr;
    default: {   /* NULL and the types windns.h has no shape for: DNS_NULL_DATA, the rdata as it came */
        size_t dl = offsetof(decltype(DNS_RECORD_::Data.Null), Data) + len;
        if (dl > 0xFFFF) return nullptr;   /* wDataLength is a WORD */
        DNS_RECORD_ *r = new_record(cs, name, type, ttl, dl, {});
        if (r) { r->Data.Null.dwByteCount = len; memcpy(r->Data.Null.Data, rd, len); r->dwReserved = 0; }
        return r;
    }
    }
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
bool mdns_resolve_local_name(const char *name, bool want_v4, bool want_v6, bool allow_wire,
                             std::vector<DWORD> &v4_out, std::vector<std::array<BYTE, 16>> &v6_out);
struct mdns_rr;
void update_remote_cache_locked(const mdns_rr &rr, int64_t now);
bool is_dot_local_name(const std::string &nm)
{
    if (nm.size() <= 6) return false;
    return tt_ascii_ieq(std::string_view(nm).substr(nm.size() - 6), ".local");
}
uint16_t test_mdns_loopback_port()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || h[0] != '1') return 0;
    const char *ev = getenv("TITANIA_TEST_MDNS_PORT");
    char v[32] = {};
    if (ev && *ev) {
        snprintf(v, sizeof v, "%s", ev);
    } else if (tt_thread_has_teb()) {
#define DNS_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
        typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
        gev_t gev = (gev_t)DNS_CACHED_API("kernel32", "GetEnvironmentVariableA");
        DWORD n = gev ? gev("TITANIA_TEST_MDNS_PORT", v, sizeof v) : 0;
        if (!n || n >= sizeof v) return 0;
    } else {
        return 0;
    }
    long port = strtol(v, nullptr, 10);
    return (port > 0 && port <= 65535) ? (uint16_t)port : 0;
}
bool has_test_dns_server()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || h[0] != '1') return false;
    char v[64];
    typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
    gev_t gev = (gev_t)DNS_CACHED_API("kernel32", "GetEnvironmentVariableA");
    DWORD n = gev ? gev("TITANIA_TEST_DNS_SERVER", v, sizeof v) : 0;
    return n > 0 && n < sizeof v;
}
void clear_res_servers(struct __res_state *st)
{
    for (int i = 0; i < MAXNS; i++) {
        free(st->_u._ext.nsaddrs[i]);
        st->_u._ext.nsaddrs[i] = nullptr;
        st->_u._ext.nssocks[i] = -1;
        st->_u._ext.nsmap[i] = MAXNS;
    }
    st->_u._ext.nscount = 0;
    st->_u._ext.nscount6 = 0;
    st->_u._ext.nsinit = 0;
    memset(st->nsaddr_list, 0, sizeof st->nsaddr_list);
    st->nscount = 0;
}
void apply_res_servers(struct __res_state *st, const std::vector<sockaddr_storage> &srvs)
{
    if (srvs.empty()) return;
    clear_res_servers(st);
    for (const auto &ss : srvs) {
        if (st->nscount >= MAXNS) break;
        int idx = st->nscount;
        if (ss.ss_family == AF_INET) {
            memcpy(&st->nsaddr_list[idx], &ss, sizeof(sockaddr_in));
            if (!st->nsaddr_list[idx].sin_port) st->nsaddr_list[idx].sin_port = htons(53);
            st->nscount++;
        } else if (ss.ss_family == AF_INET6) {
            auto *s6 = (sockaddr_in6 *)malloc(sizeof(sockaddr_in6));
            if (!s6) break;
            memcpy(s6, &ss, sizeof(sockaddr_in6));
            if (!s6->sin6_port) s6->sin6_port = htons(53);
            st->nsaddr_list[idx].sin_family = 0;
            st->_u._ext.nsaddrs[idx] = s6;
            st->_u._ext.nscount6++;
            st->nscount++;
        }
    }
}
bool extract_ip4_servers(const void *pExtra, std::vector<sockaddr_storage> &out)
{
    out.clear();
    if (!pExtra) return true;
    DWORD cnt = 0;
    if (!tt_peek_copy(&cnt, pExtra, sizeof cnt)) return false;
    if (!cnt) return true;
    size_t bytes = 0;
    const BYTE *arr = (const BYTE *)pExtra + sizeof(DWORD);
    if (!tt::checked_mul((size_t)cnt, sizeof(DWORD), &bytes) || !tt_mem_readable(arr, bytes)) return false;
    for (DWORD i = 0; i < cnt && out.size() < MAXNS; i++) {
        DWORD ip = 0;
        if (!tt_peek_copy(&ip, arr + (size_t)i * sizeof(DWORD), sizeof ip)) return false;
        if (!ip) continue;
        sockaddr_in s4 = {};
        s4.sin_family = AF_INET;
        s4.sin_port = htons(53);
        s4.sin_addr.s_addr = ip;
        sockaddr_storage ss = {};
        memcpy(&ss, &s4, sizeof s4);
        out.push_back(ss);
    }
    return true;
}
bool extract_dns_addr_servers(const void *pList, std::vector<sockaddr_storage> &out)
{
    out.clear();
    if (!pList) return true;
    DNS_ADDR_ARRAY_ hdr = {};
    if (!tt_peek_copy(&hdr, pList, offsetof(DNS_ADDR_ARRAY_, AddrArray))) return false;
    if (!hdr.AddrCount) return true;
    size_t bytes = 0;
    const BYTE *arr = (const BYTE *)pList + offsetof(DNS_ADDR_ARRAY_, AddrArray);
    if (!tt::checked_mul((size_t)hdr.AddrCount, sizeof(DNS_ADDR_), &bytes) || !tt_mem_readable(arr, bytes)) return false;
    for (DWORD i = 0; i < hdr.AddrCount && out.size() < MAXNS; i++) {
        DNS_ADDR_ a = {};
        if (!tt_peek_copy(&a, arr + (size_t)i * sizeof(DNS_ADDR_), sizeof a)) return false;
        WORD fam = 0;
        memcpy(&fam, a.MaxSa, sizeof fam);
        if (fam == AF_INET) {
            sockaddr_in s4 = {};
            memcpy(&s4, a.MaxSa, sizeof s4);
            s4.sin_family = AF_INET;
            if (!s4.sin_port) s4.sin_port = htons(53);
            if (!s4.sin_addr.s_addr) continue;
            sockaddr_storage ss = {};
            memcpy(&ss, &s4, sizeof s4);
            out.push_back(ss);
        } else if (fam == tt_net::WS_AF_INET6_) {
            sockaddr_in6 s6 = {};
            memcpy(&s6, a.MaxSa, sizeof s6);
            s6.sin6_family = AF_INET6;
            if (!s6.sin6_port) s6.sin6_port = htons(53);
            if (IN6_IS_ADDR_UNSPECIFIED(&s6.sin6_addr)) continue;
            sockaddr_storage ss = {};
            memcpy(&ss, &s6, sizeof s6);
            out.push_back(ss);
        }
    }
    return true;
}
/* the test hook (TITANIA_TEST_HOOKS=1): the program's environment variable TITANIA_TEST_DNS_SERVER
 * ("a.b.c.d:port", a loopback responder of the test's own) replaces the host's name servers, so the tests
 * never send a query to a real resolver */
void test_server(struct __res_state *st)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || h[0] != '1') return;
    char v[64];
    typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
    gev_t gev = (gev_t)DNS_CACHED_API("kernel32", "GetEnvironmentVariableA");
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
    clear_res_servers(st);
    st->nsaddr_list[0] = sa;
    st->nscount = 1;
    st->retry = 1;
    st->retrans = 2;
}
/* the query in UTF-8; *out gets the record list in charset cs */
DWORD query(const char *name, WORD type, DWORD opts, int cs, DNS_RECORD_ **out, const std::vector<sockaddr_storage> *servers = nullptr)
{
    *out = nullptr;
    size_t n = strlen(name);
    if (!n || n > 255) return DNS_ERROR_INVALID_NAME_;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c <= 0x20 || c == 0x7F) return 9560 /* DNS_ERROR_INVALID_NAME_CHAR */;
    }
    std::string nm(name);
    if (nm.size() > 1 && nm.back() == '.') nm.pop_back();
    /* an empty label ("a..b") or one over 63 bytes is no DNS name */
    for (size_t a = 0; nm != "." && a <= nm.size(); ) {
        size_t e = nm.find('.', a); if (e == std::string::npos) e = nm.size();
        if (e == a || e - a > 63) return DNS_ERROR_INVALID_NAME_;
        a = e + 1;
    }
    /* answered by the resolver itself: address literals, localhost (Windows: 127.0.0.1 and ::1) */
    in_addr a4; in6_addr a6;
    bool lit4 = inet_pton(AF_INET, nm.c_str(), &a4) == 1, lit6 = !lit4 && inet_pton(AF_INET6, nm.c_str(), &a6) == 1;
    bool has_non_ascii = false;
    if (!lit4 && !lit6) {
        for (unsigned char c : nm) {
            if (c < 0x80) {
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
                    return 9560 /* DNS_ERROR_INVALID_NAME_CHAR */;
            } else {
                has_non_ascii = true;
            }
        }
        if (has_non_ascii) {
            /* Strict UTF-8 check: reject malformed bytes, C1 controls (U+0080..U+00A0), U+FFFD, and noncharacters */
            std::u16string u16;
            if (!tt_utf8_to_u16_strict(nm.data(), nm.size(), u16)) return 9560;
            for (size_t i = 0; i < u16.size(); i++) {
                uint32_t cp = u16[i];
                if (cp < 0x80u) continue;
                if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < u16.size())
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | ((uint32_t)u16[++i] - 0xDC00u));
                if ((cp >= 0x80u && cp <= 0xA0u) || cp == 0xFFFDu || (cp >= 0xFDD0u && cp <= 0xFDEFu) || (cp & 0xFFFFu) >= 0xFFFEu)
                    return 9560;
            }
        }
        if (has_non_ascii && !(opts & 0x00100000u /* DNS_QUERY_DISABLE_IDN_ENCODING */)) {
            std::string puny;
            if (!tt_idn_to_ascii_u8(nm, puny) || puny.size() > 255) return DNS_ERROR_INVALID_NAME_;
            nm = std::move(puny);
        }
    }
    bool local = !strcasecmp(nm.c_str(), "localhost");
    if (lit4 || lit6 || local) {
        if ((type == T_A_ && (lit4 || local)) || (type == T_AAAA_ && (lit6 || local))) {
            DWORD ttl = (lit4 || lit6) ? 604800u : 0u;
            DWORD sec = (lit4 || lit6) ? 0u : 1u;
            DNS_RECORD_ *r = new_record(cs, nm, type, ttl, type == T_A_ ? 4 : 16, {}, sec);
            if (!r) return ERROR_NOT_ENOUGH_MEMORY;
            if (lit4 || lit6) r->Flags |= 0x2000u; /* Reserved = 0x20 */
            r->dwReserved = 0;
            if (type == T_A_) { if (local) a4.s_addr = htonl(INADDR_LOOPBACK); memcpy(&r->Data.A, &a4, 4); }
            else { if (local) a6 = in6addr_loopback; memcpy(r->Data.AAAA, &a6, 16); }
            *out = r;
            return 0;
        }
        if (local || type == T_A_ || type == T_AAAA_) return DNS_INFO_NO_RECORDS_;
    }
    /* Win11 resolves the local computer's own hostname locally to its adapter addresses (preferring
     * up non-loopback interfaces, falling back to loopback) unless DNS_QUERY_WIRE_ONLY or
     * DNS_QUERY_NO_LOCAL_NAME is set. */
    if ((type == T_A_ || type == T_AAAA_) && !(opts & (0x100u /* DNS_QUERY_WIRE_ONLY */ | 0x20u /* DNS_QUERY_NO_LOCAL_NAME */))) {
        std::string host = tt_fp::dns_host_name(), dom = tt_fp::dns_domain();
        bool self_host = !host.empty() &&
            (!strcasecmp(nm.c_str(), host.c_str()) ||
             (!dom.empty() && !strcasecmp(nm.c_str(), (host + "." + dom).c_str())));
        if (self_host) {
            std::vector<tt_net::ifc> ifs = tt_net::interfaces();
            DNS_RECORD_ *head = nullptr, **tail = &head;
            if (type == T_A_) {
                std::vector<DWORD> addrs;
                auto add4 = [&](DWORD ip) {
                    for (DWORD x : addrs) if (x == ip) return;
                    addrs.push_back(ip);
                };
                for (const tt_net::ifc &i : ifs) {
                    if (!tt_net::up(i) || i.iftype == 24 || i.name == "lo") continue;
                    for (const tt_net::uaddr &u : i.v4)
                        add4(((const sockaddr_in *)&u.a)->sin_addr.s_addr);
                }
                if (addrs.empty()) add4(htonl(INADDR_LOOPBACK));
                for (DWORD ip : addrs) {
                    DNS_RECORD_ *r = new_record(cs, nm, T_A_, 1200u, 4, {}, 1u);
                    if (!r) { free_list(head); return ERROR_NOT_ENOUGH_MEMORY; }
                    r->dwReserved = 0;
                    memcpy(&r->Data.A, &ip, 4);
                    *tail = r; tail = &r->pNext;
                }
            } else {
                struct v6b { BYTE b[16]; };
                std::vector<v6b> addrs;
                auto add6 = [&](const BYTE b[16]) {
                    for (const v6b &x : addrs) if (!memcmp(x.b, b, 16)) return;
                    v6b v; memcpy(v.b, b, 16); addrs.push_back(v);
                };
                for (int pass = 0; pass < 2 && addrs.empty(); pass++) {
                    for (const tt_net::ifc &i : ifs) {
                        if (!tt_net::up(i) || i.iftype == 24 || i.name == "lo") continue;
                        for (const tt_net::uaddr &u : i.v6) {
                            const BYTE *b = ((const sockaddr_in6 *)&u.a)->sin6_addr.s6_addr;
                            bool ll = b[0] == 0xFE && (b[1] & 0xC0) == 0x80;
                            if (pass == 0 && ll) continue;
                            add6(b);
                        }
                    }
                }
                if (addrs.empty()) add6(in6addr_loopback.s6_addr);
                for (const v6b &v : addrs) {
                    DNS_RECORD_ *r = new_record(cs, nm, T_AAAA_, 1200u, 16, {}, 1u);
                    if (!r) { free_list(head); return ERROR_NOT_ENOUGH_MEMORY; }
                    r->dwReserved = 0;
                    memcpy(r->Data.AAAA, v.b, 16);
                    *tail = r; tail = &r->pNext;
                }
            }
            *out = head;
            return 0;
        }
    }
    if ((type == T_A_ || type == T_AAAA_) && is_dot_local_name(nm) &&
        !(opts & 0x20u /* DNS_QUERY_NO_LOCAL_NAME */) &&
        (!has_test_dns_server() || test_mdns_loopback_port() != 0)) {
        std::vector<DWORD> v4s;
        std::vector<std::array<BYTE, 16>> v6s;
        bool allow_wire = !(opts & DNS_QUERY_NO_WIRE_QUERY_);
        if (mdns_resolve_local_name(nm.c_str(), type == T_A_, type == T_AAAA_, allow_wire, v4s, v6s)) {
            DNS_RECORD_ *head = nullptr, **tail = &head;
            if (type == T_A_) {
                for (DWORD ip : v4s) {
                    DNS_RECORD_ *r = new_record(cs, nm, T_A_, 120u, 4, {}, 1u);
                    if (!r) { free_list(head); return ERROR_NOT_ENOUGH_MEMORY; }
                    r->dwReserved = 0;
                    memcpy(&r->Data.A, &ip, 4);
                    *tail = r; tail = &r->pNext;
                }
            } else {
                for (const auto &ip6 : v6s) {
                    DNS_RECORD_ *r = new_record(cs, nm, T_AAAA_, 120u, 16, {}, 1u);
                    if (!r) { free_list(head); return ERROR_NOT_ENOUGH_MEMORY; }
                    r->dwReserved = 0;
                    memcpy(r->Data.AAAA, ip6.data(), 16);
                    *tail = r; tail = &r->pNext;
                }
            }
            if (head) { *out = head; return 0; }
        }
    }
    if (opts & DNS_QUERY_NO_WIRE_QUERY_) return 9701 /* DNS_ERROR_RECORD_DOES_NOT_EXIST: nothing cached */;
    struct __res_state st;
    memset(&st, 0, sizeof st);
    if (res_ninit(&st)) return DNS_ERROR_RCODE_SERVER_FAILURE_;
#ifdef RES_USE_EDNS0
    st.options |= RES_USE_EDNS0;
#endif
    if (opts & DNS_QUERY_USE_TCP_ONLY_) st.options |= RES_USEVC;
    if (has_test_dns_server()) test_server(&st);
    else if (servers && !servers->empty()) apply_res_servers(&st, *servers);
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
/* the answer, authority and additional sections of a DNS response as a record list */
DWORD parse_answer(const BYTE *msg, size_t len, int cs, DNS_RECORD_ **out)
{
    *out = nullptr;
    wire w{ msg, len };
    if (len < 12) return DNS_ERROR_RCODE_FORMAT_ERROR_;
    if (int rc = msg[3] & 0xF) return rcode_error(rc);
    unsigned qd = get16(msg + 4);
    unsigned counts[3] = { get16(msg + 6), get16(msg + 8), get16(msg + 10) };
    if (!counts[0]) return DNS_INFO_NO_RECORDS_;
    size_t p = 12;
    std::string name;
    for (unsigned i = 0; i < qd; i++) {
        int n = get_name(w, p, name);
        if (n < 0 || (size_t)n > len - p || len - p - (size_t)n < 4) return DNS_ERROR_RCODE_FORMAT_ERROR_;
        p += (size_t)n + 4;
    }
    DNS_RECORD_ *head = nullptr, **tail = &head;
    for (DWORD section = 1; section <= 3; section++) {
        for (unsigned i = 0; i < counts[section - 1]; i++) {
            int n = get_name(w, p, name);
            if (n < 0 || (size_t)n > len - p || len - p - (size_t)n < 10) goto done;
            p += (size_t)n;
            WORD type = get16(msg + p), cls = get16(msg + p + 2);
            DWORD ttl = get32(msg + p + 4);
            unsigned rdlen = get16(msg + p + 8);
            p += 10;
            if (rdlen > len - p) goto done;
            DNS_RECORD_ *r = (cls == 1 && type != 41 /* OPT */) ? wire_record(cs, w, name, type, ttl, p, rdlen) : nullptr;
            p += rdlen;
            if (!r) continue;
            r->Flags = (r->Flags & ~3u) | section;
            *tail = r; tail = &r->pNext;
        }
    }
done:
    if (!head) return DNS_INFO_NO_RECORDS_;
    *out = head;
    return 0;
}
/* DnsQuery_*: no result pointer is a query whose records are dropped (Windows returns its status) */
DWORD query_to(const char *name, WORD type, DWORD opts, int cs, DNS_RECORD_ **out, const std::vector<sockaddr_storage> *servers = nullptr)
{
    DNS_RECORD_ *r = nullptr;
    DWORD e = query(name, type, opts, cs, &r, servers);
    if (out) {
        if (!tt_poke_copy(out, &r, sizeof r)) { free_list(r); return ERROR_INVALID_PARAMETER; }
    } else {
        free_list(r);
    }
    return e;
}
} // namespace

static void sd_drain_retired();

static WINAPI LONG tt_DnsQuery_UTF8(const char *name, WORD type, DWORD opts, void *extra, DNS_RECORD_ **out, void **reserved)
{
    sd_drain_retired();
    (void)reserved;
    if (opts & 0xF0000000u) return ERROR_INVALID_PARAMETER;
    if (!name) return ERROR_INVALID_PARAMETER;
    std::string sname;
    bool oom = false;
    if (!tt_peek_guest_astr(name, sname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (out && !tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
    std::vector<sockaddr_storage> servers;
    if (extra && !extract_ip4_servers(extra, servers)) return ERROR_INVALID_PARAMETER;
    return (LONG)query_to(sname.c_str(), type, opts, CS_UTF8, out, servers.empty() ? nullptr : &servers);
}
static WINAPI LONG tt_DnsQuery_W(const WCHAR *name, WORD type, DWORD opts, void *extra, DNS_RECORD_ **out, void **reserved)
{
    sd_drain_retired();
    (void)reserved;
    if (opts & 0xF0000000u) return ERROR_INVALID_PARAMETER;
    if (!name) return ERROR_INVALID_PARAMETER;
    std::u16string wname;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, wname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (out && !tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
    std::vector<sockaddr_storage> servers;
    if (extra && !extract_ip4_servers(extra, servers)) return ERROR_INVALID_PARAMETER;
    tt::U8 nu((const WCHAR *)wname.c_str());
    if (!nu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    return (LONG)query_to(nu.c_str(), type, opts, CS_UNICODE, out, servers.empty() ? nullptr : &servers);
}
/* the ANSI form: the name and the strings of the records in the ANSI code page (bug: UTF-8; host
 * names are mostly ASCII, but an IDN name or a TXT record in UTF-8 reached the caller as such) */
static WINAPI LONG tt_DnsQuery_A(const char *name, WORD type, DWORD opts, void *extra, DNS_RECORD_ **out, void **reserved)
{
    sd_drain_retired();
    (void)reserved;
    if (opts & 0xF0000000u) return ERROR_INVALID_PARAMETER;
    if (!name) return ERROR_INVALID_PARAMETER;
    std::string aname;
    bool oom = false;
    if (!tt_peek_guest_astr(name, aname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (out && !tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
    std::vector<sockaddr_storage> servers;
    if (extra && !extract_ip4_servers(extra, servers)) return ERROR_INVALID_PARAMETER;
    tt::AU nu(aname.c_str());
    if (!nu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    return (LONG)query_to(nu.c_str(), type, opts, CS_ANSI, out, servers.empty() ? nullptr : &servers);
}
/* Forward declarations for tracked info frees & registration policy queries */
struct DNS_SERVER_INFORMATION_ {
    DWORD ipAddress;
    DWORD Priority;
};
struct DNS_ADAPTER_INFORMATION_ {
    char *pszAdapterGuidName;
    char *pszDomain;
    DWORD *pIPAddresses;      /* IP4_ARRAY * */
    DWORD *pIPSubnetMasks;    /* IP4_ARRAY * */
    DWORD InfoFlags;
    DWORD cServerCount;
    DNS_SERVER_INFORMATION_ aipServers[1];
};
struct DNS_SEARCH_INFORMATION_ {
    char *pszPrimaryDomainName;
    DWORD cNameCount;
    char *aSearchListNames[1];
};
struct DNS_NETWORK_INFORMATION_ {
    DNS_SEARCH_INFORMATION_ *pSearchInformation;
    DWORD cAdapterCount;
    DNS_ADAPTER_INFORMATION_ *aAdapterInfoList[1];
};
struct DNS_IP_ADDRESS_INFO_ {
    DWORD ipAddress;
    DWORD subnetMask;
};
static WINAPI void tt_DnsFreeAdapterInformation(DNS_ADAPTER_INFORMATION_ *pAdapterInfo);
static WINAPI void tt_DnsFreeSearchInformation(DNS_SEARCH_INFORMATION_ *pSearchInfo);
static WINAPI void tt_DnsFreeNetworkInformation(DNS_NETWORK_INFORMATION_ *pNetInfo);
static WINAPI BOOL tt_DnsIsDynamicRegistrationEnabled(const WCHAR *pwszAdapterName);
static WINAPI BOOL tt_DnsIsAdapterDomainNameRegistrationEnabled(const WCHAR *pwszAdapterName);
static WINAPI DWORD tt_DnsGetMaxNumberOfAddressesToRegister(const WCHAR *pwszAdapterName);

/* DnsFreeFlat 0, DnsFreeRecordList 1, DnsFreeParsedMessageFields 2. Record, cache, and DNS_*_INFORMATION
 * structures are tracked so DnsFree / DnsApiFree / DnsRecordListFree / DnsFree*Information always free cleanly. */
static WINAPI void tt_DnsFree(void *p, int type)
{
    sd_drain_retired();
    if (!p) return;
    if (type == 1) { free_list((DNS_RECORD_ *)p); return; }
    if (type == 0) {
        int kind = 0; /* 0 flat, 1 list, 2 net, 3 search, 4 adapter */
        {
            tt::SysvScopedLock l(dns_alloc_lock);
            if (dns_list_nodes.count(p)) kind = 1;
            else if (dns_net_infos.count(p)) kind = 2;
            else if (dns_search_infos.count(p)) kind = 3;
            else if (dns_adapter_infos.count(p)) kind = 4;
            else { dns_cache_nodes.erase(p); dns_cache_names.erase(p); }
        }
        if (kind == 1) free_list((DNS_RECORD_ *)p);
        else if (kind == 2) tt_DnsFreeNetworkInformation((DNS_NETWORK_INFORMATION_ *)p);
        else if (kind == 3) tt_DnsFreeSearchInformation((DNS_SEARCH_INFORMATION_ *)p);
        else if (kind == 4) tt_DnsFreeAdapterInformation((DNS_ADAPTER_INFORMATION_ *)p);
        else dns_heap_free(p);
    }
}
static WINAPI void tt_DnsRecordListFree(DNS_RECORD_ *p, int type) { sd_drain_retired(); (void)type; free_list(p); }

/* ================================================================== names, cache, copies, DnsQueryEx */
enum : DWORD { ERROR_INVALID_NAME_ = 123, DNS_ERROR_NON_RFC_NAME_ = 9556, DNS_ERROR_INVALID_NAME_CHAR_ = 9560, DNS_REQUEST_PENDING_ = 9506,
               ERROR_CANCELLED_ = 1223 };
enum { DnsNameDomain_, DnsNameDomainLabel_, DnsNameHostnameFull_, DnsNameHostnameLabel_, DnsNameWildcard_, DnsNameSrvRecord_ };
namespace {
std::u16string to16(const void *s, int cs)   /* a dnsapi string in charset cs */
{
    if (!s) return u"";
    if (cs == CS_UNICODE) return std::u16string((const char16_t *)s);
    WCHAR *w = tt_a2w((const char *)s, -1, cs == CS_UTF8 ? 65001 : tt_acp);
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
    for (const char16_t *p = name; *p; p++, i++) {
        if (*p == '.') { j = 0; st |= DOT; if (p[1] == '.') st |= DOTDOT; }
        else {
            if (++j > 63) st |= LONG;
            if (*p < '0' || *p > '9') st |= NONNUM;
            else st |= NUM;
        }
        bool bad = false; for (const char16_t *q = invalid; *q; q++) if (*q == *p) bad = true;
        if (bad) st |= INV;
        else if (*p > 127) st |= EXT;
        else if (*p == ' ') st |= SPACE;
        else if (*p == '_') st |= UND;
        else if (*p == '*') st |= AST;
    }
    unsigned max_len = (i > 1 && name[i - 1] == '.') ? 254u : 253u;   /* RFC 1035 / Win11 255-octet wire cap */
    if (!i || (i > 1 && i > max_len) || (st & (LONG | DOTDOT)) || (name[0] == '.' && name[1])) return ERROR_INVALID_NAME_;
    switch (format) {
    case DnsNameDomainLabel_: case DnsNameHostnameLabel_:
        if (st & DOT) return ERROR_INVALID_NAME_;
        [[fallthrough]];
    case DnsNameDomain_: case DnsNameHostnameFull_: case 6:
        if (st & (SPACE | INV | AST)) return DNS_ERROR_INVALID_NAME_CHAR_;
        if (st & UND) return DNS_ERROR_NON_RFC_NAME_;   /* extended (IDN) characters are fine (Win11 26100) */
        return 0;
    case DnsNameWildcard_:
        if (!(st & NONNUM) && (st & NUM)) return ERROR_INVALID_NAME_;
        if (name[0] != '*') return ERROR_INVALID_NAME_;
        if (name[1] && name[1] != '.') return DNS_ERROR_INVALID_NAME_CHAR_;
        if (st & (EXT | SPACE | INV)) return ERROR_INVALID_NAME_;
        for (const char16_t *p = name + 1; *p; p++) if (*p == '*') return DNS_ERROR_INVALID_NAME_CHAR_;
        return 0;
    case DnsNameSrvRecord_:
        if (!(st & NONNUM) && (st & NUM)) return ERROR_INVALID_NAME_;
        if (name[0] != '_') return ERROR_INVALID_NAME_;
        if ((st & UND) && !name[1]) return DNS_ERROR_NON_RFC_NAME_;
        if (st & (EXT | SPACE | INV)) return ERROR_INVALID_NAME_;
        if (st & AST) return DNS_ERROR_INVALID_NAME_CHAR_;
        return 0;
    }
    return ERROR_INVALID_PARAMETER;
}
char16_t fold(char16_t c) { return c >= 'a' && c <= 'z' ? (char16_t)(c - 32) : c < 128 ? c : (char16_t)tt_upcase16_hot(c); }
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
bool safe_to16(const void *s, int cs, std::u16string &out)
{
    if (!s) { out.clear(); return true; }
    if (cs == CS_UNICODE) {
        size_t n = 0, bytes = 0;
        if (!tt_peek_len((const WCHAR *)s, &n) || !tt::checked_mul(n, sizeof(WCHAR), &bytes)) return false;
        if (!tt::try_str_reset_resize(out, n)) return false;
        if (bytes && !tt_peek_copy(out.data(), s, bytes)) { out.clear(); return false; }
        size_t nul = out.find(u'\0');
        if (nul != std::u16string::npos) out.resize(nul);
        return true;
    }
    size_t n = 0;
    if (!tt_peek_len((const char *)s, &n) || n >= (size_t)INT_MAX) return false;
    std::string tmp;
    if (!tt::try_str_reset_resize(tmp, n)) return false;
    if (n && !tt_peek_copy(tmp.data(), s, n)) return false;
    size_t nul = tmp.find('\0');
    if (nul != std::string::npos) tmp.resize(nul);
    WCHAR *w = tt_a2w(tmp.c_str(), -1, cs == CS_UTF8 ? 65001 : tt_acp);
    if (!w) return false;
    out.assign((const char16_t *)w);
    free(w);
    return true;
}
bool safe_to8(const void *s, int cs, std::string &out)
{
    std::u16string w;
    if (!safe_to16(s, cs, w)) return false;
    char *u = tt_w2u((const WCHAR *)w.c_str(), -1);
    if (!u) return false;
    out.assign(u);
    free(u);
    return true;
}
DNS_RECORD_ *copy_record(const DNS_RECORD_ *src, int in, int out)
{
    if (!src || !tt_mem_readable(src, offsetof(DNS_RECORD_, Data))) return nullptr;
    const void *p_name = src->pName;
    WORD wtype = src->wType;
    WORD dlen = src->wDataLength;
    DWORD flags = src->Flags;
    DWORD ttl = src->dwTtl;
    std::string name;
    if (!safe_to8(p_name, in, name)) return nullptr;
    DWORD section = flags & 3;
    auto mk = [&](size_t dl, const std::vector<std::string> &s) { DNS_RECORD_ *r = new_record(out, name, wtype, ttl, dl, s, section); if (r) r->Flags = (flags & ~0x18u) | (DWORD)out << 3; return r; };
    switch (wtype) {
    case T_PTR_: case T_CNAME_: case T_NS_: case 3 /* MD */: case 4 /* MF */: case 7 /* MB */: case 8 /* MG */: case 9 /* MR */: case 39 /* DNAME */: {
        if (dlen < sizeof src->Data.PTR || !tt_mem_readable(&src->Data, sizeof src->Data.PTR)) return nullptr;
        std::string host;
        if (!safe_to8(src->Data.PTR.pNameHost, in, host)) return nullptr;
        std::vector<std::string> s{ std::move(host) };
        DNS_RECORD_ *r = mk(sizeof src->Data.PTR, s); if (r) fill(r, out, s, { &r->Data.PTR.pNameHost }); return r;
    }
    case T_MX_: case 18 /* AFSDB */: case 21 /* RT */: {
        if (dlen < sizeof src->Data.MX || !tt_mem_readable(&src->Data, sizeof src->Data.MX)) return nullptr;
        auto mx = src->Data.MX;
        std::string exch;
        if (!safe_to8(mx.pNameExchange, in, exch)) return nullptr;
        std::vector<std::string> s{ std::move(exch) };
        DNS_RECORD_ *r = mk(sizeof src->Data.MX, s); if (r) { r->Data.MX.wPreference = mx.wPreference; fill(r, out, s, { &r->Data.MX.pNameExchange }); } return r;
    }
    case T_SRV_: {
        if (dlen < sizeof src->Data.SRV || !tt_mem_readable(&src->Data, sizeof src->Data.SRV)) return nullptr;
        auto srv = src->Data.SRV;
        std::string tgt;
        if (!safe_to8(srv.pNameTarget, in, tgt)) return nullptr;
        std::vector<std::string> s{ std::move(tgt) };
        DNS_RECORD_ *r = mk(sizeof src->Data.SRV, s);
        if (r) { r->Data.SRV.wPriority = srv.wPriority; r->Data.SRV.wWeight = srv.wWeight; r->Data.SRV.wPort = srv.wPort; fill(r, out, s, { &r->Data.SRV.pNameTarget }); }
        return r;
    }
    case T_SOA_: {
        if (dlen < sizeof src->Data.SOA || !tt_mem_readable(&src->Data, sizeof src->Data.SOA)) return nullptr;
        auto soa = src->Data.SOA;
        std::string pri, adm;
        if (!safe_to8(soa.pNamePrimaryServer, in, pri) || !safe_to8(soa.pNameAdministrator, in, adm)) return nullptr;
        std::vector<std::string> s{ std::move(pri), std::move(adm) };
        DNS_RECORD_ *r = mk(sizeof src->Data.SOA, s);
        if (r) { r->Data.SOA = soa; fill(r, out, s, { &r->Data.SOA.pNamePrimaryServer, &r->Data.SOA.pNameAdministrator }); }
        return r;
    }
    case 14 /* MINFO */: case 17 /* RP */: {
        if (dlen < sizeof src->Data.MINFO || !tt_mem_readable(&src->Data, sizeof src->Data.MINFO)) return nullptr;
        auto mi = src->Data.MINFO;
        std::string mb, emb;
        if (!safe_to8(mi.pNameMailbox, in, mb) || !safe_to8(mi.pNameErrorsMailbox, in, emb)) return nullptr;
        std::vector<std::string> s{ std::move(mb), std::move(emb) };
        DNS_RECORD_ *r = mk(sizeof src->Data.MINFO, s);
        if (r) fill(r, out, s, { &r->Data.MINFO.pNameMailbox, &r->Data.MINFO.pNameErrorsMailbox });
        return r;
    }
    case T_TXT_: case 13 /* HINFO */: case 19 /* X25 */: case 20 /* ISDN */: {
        constexpr size_t max_txt = (0xFFFFu - offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray)) / sizeof(void *);
        if (dlen < sizeof(DWORD) || !tt_mem_readable(&src->Data.TXT.dwStringCount, sizeof(DWORD))) return nullptr;
        DWORD cnt = src->Data.TXT.dwStringCount;
        if (cnt > max_txt) return nullptr;
        size_t need = cnt ? (offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray) + (size_t)cnt * sizeof(void *)) : sizeof(DWORD);
        if (dlen < need || !tt_mem_readable(&src->Data, need)) return nullptr;
        std::vector<std::string> s;
        s.reserve(cnt);
        for (DWORD i = 0; i < cnt; i++) {
            std::string elem;
            if (!safe_to8(src->Data.TXT.pStringArray[i], in, elem)) return nullptr;
            s.push_back(std::move(elem));
        }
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
        if (dlen && !tt_mem_readable(&src->Data, dlen)) return nullptr;
        DNS_RECORD_ *r = mk(dlen, {});
        if (r) { if (dlen) memcpy(&r->Data, &src->Data, dlen); r->dwReserved = 0; }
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
    std::vector<sockaddr_storage> servers;
    DNS_QUERY_RESULT_ *res; dns_done_cb cb; void *ctx;
    std::atomic<int> state{ 0 };   /* 0 running, 1 completed or cancelled: the callback ran or runs */
    std::atomic<int> refs{ 2 };    /* the thread and the table */
};
pthread_mutex_t aq_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<async_query *> aq_table;
std::atomic<uint64_t> aq_next{ 1 };
constexpr uint32_t CANCEL_MAGIC = 0x51534E44;   /* "DNSQ" */
void aq_release(async_query *q) { if (!--q->refs) delete q; }
void aq_release_undo(void *p) { aq_release((async_query *)p); }
WINAPI DWORD aq_thread(void *p)
{
    async_query *q = (async_query *)p;
    DNS_RECORD_ *recs = nullptr;
    DWORD st = query(q->name.c_str(), q->type, q->opts, CS_UNICODE, &recs, q->servers.empty() ? nullptr : &q->servers);
    bool won = false;
    {
        tt::SysvScopedLock l(aq_lock);
        for (size_t i = 0; i < aq_table.size(); i++) {
            if (aq_table[i] == q) {
                aq_table.erase(aq_table.begin() + (long)i);
                aq_release(q);   /* table ref; worker still holds >=1 ref */
                break;
            }
        }
        int run = 0;
        won = q->state.compare_exchange_strong(run, 1);
    }
    if (won) {
        bool wrote = tt_poke(&q->res->QueryStatus, (LONG)st) && tt_poke(&q->res->pQueryRecords, recs);
        if (!wrote) free_list(recs);
        if (q->cb && tt_code_callable((const void *)q->cb)) {
            tt::UnwindUndo rel(q, aq_release_undo);
            tt::AppCall app;
            q->cb(q->ctx, q->res);
        }
    } else free_list(recs);   /* cancelled meanwhile: the answer is dropped */
    aq_release(q);
    return 0;
}
WINAPI DWORD aq_cancelled(void *p)   /* the cancelled query's callback, on a thread of its own as a completion would be */
{
    async_query *q = (async_query *)p;
    (void)tt_poke(&q->res->QueryStatus, (LONG)ERROR_CANCELLED_);
    (void)tt_poke(&q->res->pQueryRecords, (DNS_RECORD_ *)nullptr);
    if (q->cb && tt_code_callable((const void *)q->cb)) {
        tt::UnwindUndo rel(q, aq_release_undo);
        tt::AppCall app;
        q->cb(q->ctx, q->res);
    }
    aq_release(q);
    return 0;
}
extern "C" bool tt_tp_queue_work_internal(DWORD (WINAPI *fn)(void *), void *ctx);   /* threadpool.cpp */
typedef BOOL (WINAPI *QueueUserWorkItem_t)(DWORD (WINAPI *)(void *), void *, ULONG);
bool spawn(DWORD (WINAPI *fn)(void *), void *arg)
{
    if (!tt_thread_has_teb()) return tt_tp_queue_work_internal(fn, arg);
    auto quwi = (QueueUserWorkItem_t)DNS_CACHED_API("kernel32", "QueueUserWorkItem");
    if (!quwi) return tt_tp_queue_work_internal(fn, arg);
    DWORD saved = tt_get_last_error();
    BOOL ok = quwi(fn, arg, 0x10 /* WT_EXECUTELONGFUNCTION */);
    tt_set_last_error(saved);
    return ok != FALSE;
}
} // namespace

static WINAPI LONG tt_DnsValidateName_W(const WCHAR *name, int format)
{
    if (!name) return ERROR_INVALID_NAME_;
    std::u16string s;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, s, false, &oom)) {
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
        return ERROR_INVALID_NAME_;
    }
    if (s.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ERROR_INVALID_NAME_; }
    return (LONG)validate(s.c_str(), format);
}
static WINAPI LONG tt_DnsValidateName_A(const char *name, int format)
{
    if (!name) return ERROR_INVALID_NAME_;
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(name, s, false, &oom)) {
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
        return ERROR_INVALID_NAME_;
    }
    std::u16string w;
    if (!tt_acp_to_u16(s, w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
    return (LONG)validate(w.c_str(), format);
}
static WINAPI LONG tt_DnsValidateName_UTF8(const char *name, int format)
{
    if (!name) return ERROR_INVALID_NAME_;
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(name, s, false, &oom)) {
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
        return ERROR_INVALID_NAME_;
    }
    std::u16string w;
    if (!tt_utf8_to_u16(s, w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
    return (LONG)validate(w.c_str(), format);
}
/* case-insensitive, trailing dots ignored; NULL equals only NULL; identical pointers match without deref */
static WINAPI BOOL tt_DnsNameCompare_W(const WCHAR *a, const WCHAR *b)
{
    if (a == b) return TRUE;
    if (!a || !b) return FALSE;
    std::u16string sa, sb;
    if (!tt_peek_guest_wstr(a, sa) || !tt_peek_guest_wstr(b, sb)) return FALSE;
    return name_eq(sa.c_str(), sb.c_str());
}
static WINAPI BOOL tt_DnsNameCompare_A(const char *a, const char *b)
{
    if (a == b) return TRUE;
    if (!a || !b) return FALSE;
    std::string sa, sb;
    if (!tt_peek_guest_astr(a, sa) || !tt_peek_guest_astr(b, sb)) return FALSE;
    std::u16string wa, wb;
    if (!tt_acp_to_u16(sa, wa) || !tt_acp_to_u16(sb, wb)) return FALSE;
    return name_eq(wa.c_str(), wb.c_str());
}
/* the resolver cache is Winsock's getaddrinfo cache (ws2_32_dns.cpp); flushing it always works. DNS names are
 * ASCII (punycode), so the ANSI, UTF-8 and UTF-16 forms of a cached name are the same bytes */
static WINAPI BOOL tt_DnsFlushResolverCache(void) { tt_dns_cache_flush(nullptr); return TRUE; }
static WINAPI BOOL tt_DnsFlushResolverCacheEntry_A(const char *name) { std::string s; if (!name || !tt_peek_guest_astr(name, s)) return FALSE; tt_dns_cache_flush(s.c_str()); return TRUE; }
static WINAPI BOOL tt_DnsFlushResolverCacheEntry_UTF8(const char *name) { std::string s; if (!name || !tt_peek_guest_astr(name, s)) return FALSE; tt_dns_cache_flush(s.c_str()); return TRUE; }
static WINAPI BOOL tt_DnsFlushResolverCacheEntry_W(const WCHAR *name)
{
    std::u16string s;
    if (!name || !tt_peek_guest_wstr(name, s)) return FALSE;
    if (s.size() < 256) {   /* longer than a DNS name: not cached either */
        char a[256];
        for (size_t i = 0; i < s.size(); i++) a[i] = s[i] < 0x80 ? (char)s[i] : '?';   /* a non-ASCII name is never cached */
        a[s.size()] = 0;
        tt_dns_cache_flush(a);
    }
    return TRUE;
}
/* the cache table: Windows' cache always holds the hosts file's names; here they are all it holds
 * (A/AAAA per name, as /etc/hosts lists them). Each entry and its pszName are separate dns_heap_alloc
 * blocks so both per-node DnsFree(pszName/entry, DnsFreeFlat) and DnsFree(head, DnsFreeRecordList) are safe. */
namespace {
uint64_t dns_now_ms()
{
    uint64_t ms = tt_monotonic_100ns() / 10000ull;
    return ms ? ms : 1;
}
std::string hosts_canon_tok(const char *tok)
{
    size_t n = strlen(tok);
    if (n > 1 && tok[n - 1] == '.') n--;
    std::string r;
    if (!tt::try_str_reserve(r, n)) return r;
    for (size_t i = 0; i < n; i++) {
        char c = tok[i];
        r.push_back((c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c);
    }
    return r;
}
struct HostsFileCache {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint64_t checked_ms = 0;
    bool has_file = false;
    struct timespec mtim = {};
    off_t size = 0;
    ino_t ino = 0;
    size_t line_count = 0;
    std::vector<std::pair<std::string, WORD>> cache_names;
    std::vector<std::string> canon_names;
};
HostsFileCache g_hosts_cache;

void hosts_cache_ensure()
{
    uint64_t now = dns_now_ms();
    bool have_cache = false, prev_has = false;
    struct timespec prev_mtim = {};
    off_t prev_size = 0;
    ino_t prev_ino = 0;
    {
        tt::SysvScopedLock l(g_hosts_cache.lock);
        if (g_hosts_cache.checked_ms && (now <= g_hosts_cache.checked_ms || now - g_hosts_cache.checked_ms < 1000u)) return;
        have_cache = g_hosts_cache.checked_ms != 0;
        prev_has = g_hosts_cache.has_file;
        prev_mtim = g_hosts_cache.mtim;
        prev_size = g_hosts_cache.size;
        prev_ino = g_hosts_cache.ino;
    }
    struct stat st = {};
    bool has_file = (stat("/etc/hosts", &st) == 0);
    if (have_cache && has_file == prev_has &&
        (!has_file || (st.st_mtim.tv_sec == prev_mtim.tv_sec && st.st_mtim.tv_nsec == prev_mtim.tv_nsec &&
                       st.st_size == prev_size && st.st_ino == prev_ino))) {
        tt::SysvScopedLock l(g_hosts_cache.lock);
        if (now > g_hosts_cache.checked_ms) g_hosts_cache.checked_ms = now;
        return;
    }
    std::vector<std::pair<std::string, WORD>> fresh_names;
    std::vector<std::string> fresh_canon;
    std::unordered_set<std::string> seen;
    size_t line_count = 0;
    has_file = false;
    memset(&st, 0, sizeof st);
    if (FILE *f = fopen("/etc/hosts", "re")) {
        has_file = (fstat(fileno(f), &st) == 0);
        std::string line;
        while (tt_getline_str(f, line)) {
            line_count++;
            size_t h = line.find('#');
            if (h != std::string::npos) line.resize(h);
            char *save = nullptr, *addr = strtok_r(line.data(), " \t\r\n", &save);
            if (!addr) continue;
            in6_addr a6; in_addr a4;
            WORD type = inet_pton(AF_INET, addr, &a4) == 1 ? T_A_ : inet_pton(AF_INET6, addr, &a6) == 1 ? T_AAAA_ : 0;
            for (char *n; (n = strtok_r(nullptr, " \t\r\n", &save)); ) {
                std::string cn = hosts_canon_tok(n);
                if (!cn.empty() && tt::try_vec_grow(fresh_canon, fresh_canon.size() + 1))
                    fresh_canon.push_back(std::move(cn));
                if (!type) continue;
                std::string key = tt_ascii_lower_str(n);
                if (key.empty() || !tt::try_str_reserve(key, key.size() + 2)) continue;
                key.push_back(':');
                key.push_back(type == T_A_ ? '4' : '6');
                if (tt::try_hash_insert_probe(seen) && seen.insert(std::move(key)).second) {
                    std::string ns;
                    size_t nl = strlen(n);
                    if (tt::try_str_reserve(ns, nl) && tt::try_vec_grow(fresh_names, fresh_names.size() + 1)) {
                        ns.assign(n, nl);
                        fresh_names.emplace_back(std::move(ns), type);
                    }
                }
            }
        }
        fclose(f);
    }
    std::sort(fresh_canon.begin(), fresh_canon.end());
    fresh_canon.erase(std::unique(fresh_canon.begin(), fresh_canon.end()), fresh_canon.end());
    std::vector<std::pair<std::string, WORD>> old_names;
    std::vector<std::string> old_canon;
    {
        tt::SysvScopedLock l(g_hosts_cache.lock);
        old_names.swap(g_hosts_cache.cache_names);
        old_canon.swap(g_hosts_cache.canon_names);
        g_hosts_cache.cache_names.swap(fresh_names);
        g_hosts_cache.canon_names.swap(fresh_canon);
        g_hosts_cache.has_file = has_file;
        g_hosts_cache.mtim = st.st_mtim;
        g_hosts_cache.size = st.st_size;
        g_hosts_cache.ino = st.st_ino;
        g_hosts_cache.line_count = line_count;
        if (now > g_hosts_cache.checked_ms) g_hosts_cache.checked_ms = now;
    }
}
} // namespace
static WINAPI BOOL tt_DnsGetCacheDataTable(DNS_CACHE_ENTRY_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return FALSE;
    *out = nullptr;
    hosts_cache_ensure();
    std::vector<std::pair<std::string, WORD>> names;
    {
        tt::SysvScopedLock l(g_hosts_cache.lock);
        if (tt::try_vec_grow(names, g_hosts_cache.cache_names.size())) {
            for (const auto &e : g_hosts_cache.cache_names) {
                std::string s;
                if (!tt::try_str_reserve(s, e.first.size())) break;
                s.assign(e.first.data(), e.first.size());
                names.emplace_back(std::move(s), e.second);
            }
        }
    }
    DNS_CACHE_ENTRY_ *head = nullptr, **tail = &head;
    for (auto &e : names) {
        WCHAR *w = tt_u2w(e.first.c_str(), -1);
        size_t wl = w ? (tt_wcslen(w) + 1) * 2 : 2;
        DNS_CACHE_ENTRY_ *c = (DNS_CACHE_ENTRY_ *)dns_heap_alloc(sizeof *c);
        WCHAR *name = c ? (WCHAR *)dns_heap_alloc(wl) : nullptr;
        if (!c || !name) { dns_heap_free(name); dns_heap_free(c); free(w); break; }
        if (w) memcpy(name, w, wl);
        free(w);
        c->pszName = name;
        c->wType = e.second; c->wDataLength = e.second == T_A_ ? 4 : 16;
        bool tracked = false;
        {
            tt::SysvScopedLock l(dns_alloc_lock);
            size_t b1 = 0, b2 = 0, tot = 0;
            if (tt::hash_insert_probe_bytes(dns_cache_nodes, &b1) &&
                tt::hash_insert_probe_bytes(dns_cache_names, &b2) &&
                !__builtin_add_overflow(b1, b2, &tot) &&
                tt::try_alloc_probe(tot)) {
                dns_cache_nodes.insert(c);
                dns_cache_names.insert(name);
                tracked = true;
            }
        }
        if (!tracked) { dns_heap_free(name); dns_heap_free(c); break; }
        *tail = c; tail = &c->pNext;
    }
    if (!tt_poke(out, head)) {
        free_list((DNS_RECORD_ *)head);
        return FALSE;
    }
    return TRUE;
}
/* DnsCharSetUnicode 1, Utf8 2, Ansi 3; Windows defaults unknown charset values rather than failing */
static int norm_dns_charset(int cs) { return (cs >= CS_UNICODE && cs <= CS_ANSI) ? cs : CS_UNICODE; }
static WINAPI DNS_RECORD_ *tt_DnsRecordCopyEx(DNS_RECORD_ *src, int in, int out)
{
    if (!src || !tt_mem_readable(src, offsetof(DNS_RECORD_, Data))) return nullptr;
    if (!tt_mem_readable(&src->Data, src->wDataLength)) return nullptr;
    return copy_record(src, norm_dns_charset(in), norm_dns_charset(out));
}
static WINAPI DNS_RECORD_ *tt_DnsRecordSetCopyEx(DNS_RECORD_ *src, int in, int out)
{
    if (!src) return nullptr;
    int cin = norm_dns_charset(in), cout = norm_dns_charset(out);
    DNS_RECORD_ *head = nullptr, **tail = &head;
    for (DNS_RECORD_ *s = src; s; s = s->pNext) {
        if (!tt_mem_readable(s, offsetof(DNS_RECORD_, Data)) || !tt_mem_readable(&s->Data, s->wDataLength)) {
            free_list(head);
            return nullptr;
        }
        DNS_RECORD_ *r = copy_record(s, cin, cout);
        if (!r) { free_list(head); return nullptr; }
        *tail = r; tail = &r->pNext;
    }
    return head;
}
/* Windows (Wine's tests, verified on Windows): the last record of the list is cut off and returned */
static WINAPI DNS_RECORD_ *tt_DnsRecordSetDetach(DNS_RECORD_ *set)
{
    DNS_RECORD_ *slow = set;
    size_t step = 0;
    while (set) {
        if (!tt_mem_readable(set, sizeof(void *))) return nullptr;
        DNS_RECORD_ *nx = set->pNext;
        if (!nx) return nullptr;
        if (!tt_mem_readable(nx, sizeof(void *))) return nullptr;
        if (!nx->pNext) {
            if (!tt_mem_writable(&set->pNext, sizeof(void *))) return nullptr;
            set->pNext = nullptr;
            return nx;
        }
        set = nx;
        if ((++step & 1) == 0) slow = slow->pNext;
        if (set == slow) return nullptr;
    }
    return nullptr;
}
/* sync without a callback; with one, DNS_REQUEST_PENDING and the callback gets the result later (on
 * another thread); DnsCancelQuery ends a pending query with ERROR_CANCELLED */
static WINAPI LONG tt_DnsQueryEx(DNS_QUERY_REQUEST_ *req, DNS_QUERY_RESULT_ *res, DNS_QUERY_CANCEL_ *cancel)
{
    if (!req || !res || !tt_mem_readable(req, sizeof *req) || !tt_mem_writable(res, sizeof *res)) return ERROR_INVALID_PARAMETER;
    if (cancel && !tt_mem_writable(cancel, sizeof *cancel)) return ERROR_INVALID_PARAMETER;
    DNS_QUERY_REQUEST_ rq{};
    ULONG res_ver = 0;
    if (!tt_peek_copy(&rq, req, sizeof rq) || !tt_peek_copy(&res_ver, &res->Version, sizeof res_ver))
        return ERROR_INVALID_PARAMETER;
    if (!rq.QueryName || rq.Version < 1 || rq.Version > 3 || res_ver < 1 || res_ver > 3) return ERROR_INVALID_PARAMETER;
    std::u16string wname;
    if (!tt_read_guest_wstr(rq.QueryName, wname, 512)) return ERROR_INVALID_PARAMETER;
    size_t wn = wname.size();
    if (rq.pQueryCompletionCallback && !tt_code_callable((const void *)rq.pQueryCompletionCallback)) return ERROR_INVALID_PARAMETER;
    std::vector<sockaddr_storage> servers;
    if (rq.pDnsServerList && !extract_dns_addr_servers(rq.pDnsServerList, servers)) return ERROR_INVALID_PARAMETER;
    DNS_QUERY_RESULT_ init_r = {};
    init_r.Version = res_ver;
    init_r.QueryOptions = rq.QueryOptions;
    if (!tt_probe_poke_copy(res, &init_r, sizeof init_r)) return ERROR_INVALID_PARAMETER;
    /* Win11 26100 (S138-OPEN-4): empty QueryName with DNS_QUERY_NO_WIRE_QUERY succeeds with 0 records. */
    if (wn == 0 && (rq.QueryOptions & DNS_QUERY_NO_WIRE_QUERY_)) {
        if (!rq.pQueryCompletionCallback) return 0;
        if (cancel) { DNS_QUERY_CANCEL_ z = {}; if (!tt_probe_poke_copy(cancel, &z, sizeof z)) return ERROR_INVALID_PARAMETER; }
        return 0;
    }
    tt::U8 nu((const WCHAR *)wname.c_str());
    if (!nu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    std::string name = nu.c_str();
    DWORD opts = (DWORD)rq.QueryOptions;
    if (!rq.pQueryCompletionCallback) {
        DNS_RECORD_ *recs = nullptr;
        DWORD st = query(name.c_str(), rq.QueryType, opts, CS_UNICODE, &recs, servers.empty() ? nullptr : &servers);
        LONG lst = (LONG)st;
        if (!tt_poke_copy(&res->pQueryRecords, &recs, sizeof recs) ||
            !tt_poke_copy(&res->QueryStatus, &lst, sizeof lst)) {
            DNS_RECORD_ *null_r = nullptr;
            (void)tt_poke_copy(&res->pQueryRecords, &null_r, sizeof null_r);
            free_list(recs);
            return ERROR_INVALID_PARAMETER;
        }
        return lst;
    }
    async_query *q = new (std::nothrow) async_query;
    if (!q) return ERROR_NOT_ENOUGH_MEMORY;
    uint64_t qid = aq_next.fetch_add(1, std::memory_order_relaxed);
    q->id = qid;
    q->name = std::move(name); q->type = rq.QueryType; q->opts = opts; q->servers = std::move(servers);
    q->res = res; q->cb = rq.pQueryCompletionCallback; q->ctx = rq.pQueryContext;
    if (!spawn(aq_thread, q)) { delete q; return ERROR_NOT_ENOUGH_MEMORY; }
    bool drop_ref = false;
    {
        tt::SysvScopedLock l(aq_lock);
        if (q->state.load(std::memory_order_acquire) == 0 && tt::try_vec_grow(aq_table, aq_table.size() + 1))
            aq_table.push_back(q);
        else
            drop_ref = true;
    }
    if (drop_ref) aq_release(q);
    if (cancel) {
        DNS_QUERY_CANCEL_ cbuf = {};
        memcpy(cbuf.Reserved, &CANCEL_MAGIC, 4);
        memcpy(cbuf.Reserved + 8, &qid, 8);
        (void)tt_probe_poke_copy(cancel, &cbuf, sizeof cbuf);
    }
    return DNS_REQUEST_PENDING_;
}
static WINAPI LONG tt_DnsCancelQuery(DNS_QUERY_CANCEL_ *cancel)
{
    DNS_QUERY_CANCEL_ cbuf = {};
    if (!cancel || !tt_probe_peek_copy(&cbuf, cancel, sizeof cbuf)) return ERROR_INVALID_PARAMETER;
    uint32_t magic; uint64_t id;
    memcpy(&magic, cbuf.Reserved, 4); memcpy(&id, cbuf.Reserved + 8, 8);
    if (magic != CANCEL_MAGIC) return ERROR_INVALID_PARAMETER;
    async_query *q = nullptr;
    bool won = false;
    {
        tt::SysvScopedLock l(aq_lock);
        for (size_t i = 0; i < aq_table.size(); i++) {
            if (aq_table[i]->id == id) {
                q = aq_table[i];
                aq_table.erase(aq_table.begin() + (long)i);
                int run = 0;
                won = q->state.compare_exchange_strong(run, 1);
                break;
            }
        }
    }
    if (!q) return 0;   /* already completed: nothing to cancel */
    if (!won) { aq_release(q); return 0; }   /* completing right now */
    if (!spawn(aq_cancelled, q)) aq_cancelled(q);   /* the table's reference goes to the callback */
    return 0;
}

/* ================================================================== messages, record comparison, contexts */
namespace {
enum : DWORD { DNS_ERROR_BAD_PACKET_ = 9502, ERROR_MORE_DATA_ = 234 };
struct DNS_HEADER_ { WORD Xid; BYTE Flags1, Flags2; WORD QuestionCount, AnswerCount, NameServerCount, AdditionalCount; };
/* two dnsapi strings of charsets ca/cb, exactly (TXT) or as DNS names (case and trailing dots ignored) */
bool str_eq(const void *a, const void *b, int ca, int cb, bool name)
{
    if (!a || !b) return a == b;
    std::u16string x, y;
    if (!safe_to16(a, ca, x) || !safe_to16(b, cb, y)) return false;
    return name ? name_eq(x.c_str(), y.c_str()) : x == y;
}
/* Windows compares type, section, the delete flag, owner name and data; the TTL and the charset do not count.
 * Real Win11 (10.0.26100, dnsapi:record 136/136 & tests/iphlpapi.c:858-862) always interprets DnsRecordCompare /
 * DnsRecordSetCompare inputs as Unicode (DNS_RECORDW) regardless of Flags.S.CharSet. */
bool record_eq(const DNS_RECORD_ *a, const DNS_RECORD_ *b)
{
    if (!a || !b || !tt_mem_readable(a, offsetof(DNS_RECORD_, Data)) || !tt_mem_readable(b, offsetof(DNS_RECORD_, Data))) return false;
    WORD type_a = a->wType, type_b = b->wType;
    WORD len_a = a->wDataLength, len_b = b->wDataLength;
    if (type_a != type_b || (a->Flags & 7) != (b->Flags & 7)) return false;
    int ca = CS_UNICODE, cb = CS_UNICODE;
    auto seq = [ca, cb](const void *x, const void *y) { return str_eq(x, y, ca, cb, true); };
    if (!seq(a->pName, b->pName)) return false;
    auto check_len = [&](size_t need) {
        return len_a >= need && len_b >= need && tt_mem_readable(&a->Data, need) && tt_mem_readable(&b->Data, need);
    };
    switch (type_a) {
    case T_PTR_: case T_CNAME_: case T_NS_: case 3: case 4: case 7: case 8: case 9: case 39:
        return check_len(sizeof a->Data.PTR) && seq(a->Data.PTR.pNameHost, b->Data.PTR.pNameHost);
    case T_MX_: case 18: case 21:
        return check_len(sizeof a->Data.MX) && a->Data.MX.wPreference == b->Data.MX.wPreference && seq(a->Data.MX.pNameExchange, b->Data.MX.pNameExchange);
    case T_SRV_:
        return check_len(sizeof a->Data.SRV) && a->Data.SRV.wPriority == b->Data.SRV.wPriority && a->Data.SRV.wWeight == b->Data.SRV.wWeight && a->Data.SRV.wPort == b->Data.SRV.wPort
            && seq(a->Data.SRV.pNameTarget, b->Data.SRV.pNameTarget);
    case T_SOA_:
        return check_len(sizeof a->Data.SOA) && a->Data.SOA.dwSerialNo == b->Data.SOA.dwSerialNo && a->Data.SOA.dwRefresh == b->Data.SOA.dwRefresh && a->Data.SOA.dwRetry == b->Data.SOA.dwRetry
            && a->Data.SOA.dwExpire == b->Data.SOA.dwExpire && a->Data.SOA.dwDefaultTtl == b->Data.SOA.dwDefaultTtl
            && seq(a->Data.SOA.pNamePrimaryServer, b->Data.SOA.pNamePrimaryServer) && seq(a->Data.SOA.pNameAdministrator, b->Data.SOA.pNameAdministrator);
    case 14: case 17:
        return check_len(sizeof a->Data.MINFO) && seq(a->Data.MINFO.pNameMailbox, b->Data.MINFO.pNameMailbox) && seq(a->Data.MINFO.pNameErrorsMailbox, b->Data.MINFO.pNameErrorsMailbox);
    case T_TXT_: case 13: case 19: case 20: {
        constexpr size_t max_txt = (0xFFFFu - offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray)) / sizeof(void *);
        if (!check_len(sizeof(DWORD))) return false;
        DWORD ca_n = a->Data.TXT.dwStringCount, cb_n = b->Data.TXT.dwStringCount;
        if (ca_n != cb_n || ca_n > max_txt) return false;
        size_t need = ca_n ? (offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray) + (size_t)ca_n * sizeof(void *)) : sizeof(DWORD);
        if (!check_len(need)) return false;
        for (DWORD i = 0; i < ca_n; i++) if (!str_eq(a->Data.TXT.pStringArray[i], b->Data.TXT.pStringArray[i], ca, cb, false)) return false;
        return true;
    }
    /* shortcut: SIG, NXT, NAPTR, RRSIG, NSEC, TKEY, TSIG, WINSR hold pointers, compared here as raw bytes (equal only
     * when they share their strings); follow them when an app compares such records */
    default:
        return len_a == len_b && (!len_a || (tt_mem_readable(&a->Data, len_a) && tt_mem_readable(&b->Data, len_b) && !memcmp(&a->Data, &b->Data, len_a)));
    }
}
/* the records of a message whose header counts are in host order (DNS_BYTE_FLIP_HEADER_COUNTS done), every
 * section, each record marked with its section. Empty messages and empty responses (QR=1, Flags1 & 0x80)
 * return DNS_ERROR_BAD_PACKET; question-only queries (QR=0) return 0 with *out == nullptr (Windows parity). */
DWORD extract(const BYTE *msg, size_t len, int cs, DNS_RECORD_ **out)
{
    if (!msg || !out || len <= sizeof(DNS_HEADER_)) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(msg, len) || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    DNS_RECORD_ *null_r = nullptr;
    if (!tt_probe_poke_copy(out, &null_r, sizeof null_r)) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> copy;
    if (!tt::try_vec_grow(copy, len)) return ERROR_NOT_ENOUGH_MEMORY;
    copy.resize(len);
    if (!tt_probe_peek_copy(copy.data(), msg, len)) return ERROR_INVALID_PARAMETER;
    const BYTE *m = copy.data();
    DNS_HEADER_ h; memcpy(&h, m, sizeof h);
    wire w{ m, len };
    size_t p = sizeof h;
    std::string name;
    for (unsigned i = 0; i < h.QuestionCount; i++) {
        int n = get_name(w, p, name);
        if (n < 0 || (size_t)n > len - p || len - p - (size_t)n < 4) return DNS_ERROR_BAD_PACKET_;
        p += (size_t)n + 4;
    }
    if (!h.AnswerCount && !h.NameServerCount && !h.AdditionalCount) return (h.Flags1 & 0x80) ? (DWORD)DNS_ERROR_BAD_PACKET_ : 0u;
    DNS_RECORD_ *head = nullptr, **tail = &head;
    unsigned counts[3] = { h.AnswerCount, h.NameServerCount, h.AdditionalCount };
    for (DWORD section = 1; section <= 3; section++)
        for (unsigned i = 0; i < counts[section - 1]; i++) {
            int n = get_name(w, p, name);
            if (n < 0 || (size_t)n > len - p || len - p - (size_t)n < 10) { free_list(head); return DNS_ERROR_BAD_PACKET_; }
            p += (size_t)n;
            WORD type = get16(m + p), cls = get16(m + p + 2);
            DWORD ttl = get32(m + p + 4);
            unsigned rdlen = get16(m + p + 8);
            p += 10;
            if (rdlen > len - p) { free_list(head); return DNS_ERROR_BAD_PACKET_; }
            DNS_RECORD_ *r = cls == 1 ? wire_record(cs, w, name, type, ttl, p, rdlen, true) : nullptr;
            p += rdlen;
            if (!r) continue;   /* a type without a DNS_RECORD shape here, or another class */
            r->Flags = (r->Flags & ~3u) | section;
            *tail = r; tail = &r->pNext;
        }
    if (!tt_probe_poke_copy(out, &head, sizeof head)) { free_list(head); return ERROR_INVALID_PARAMETER; }
    return 0;
}
/* one question (class IN) after a header: recursion desired as asked, the count in network order. Windows wants
 * room for a whole UDP message (1472 bytes) and says so in *size, without a last error (oracle p14.net.dns.*) */
BOOL write_question(BYTE *buf, DWORD *size, const std::string &name, WORD type, WORD xid, BOOL recurse)
{
    DWORD cap = 0;
    if (!size || !tt_mem_writable(size, sizeof *size) || !tt_probe_peek_copy(&cap, size, sizeof cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BYTE body[260];
    size_t blen = 0;
    size_t nlen = name.size();
    if (nlen > 1 && name[nlen - 1] == '.') nlen--;
    if (nlen > 253) { tt_set_last_error(DNS_ERROR_INVALID_NAME_); return FALSE; }
    if (nlen > 0 && !(nlen == 1 && name[0] == '.')) {
        size_t a = 0;
        while (a <= nlen) {
            size_t e = name.find('.', a);
            if (e == std::string::npos || e > nlen) e = nlen;
            size_t llen = e - a;
            if (llen == 0 || llen > 63 || blen + 1u + llen > 254u) {
                tt_set_last_error(DNS_ERROR_INVALID_NAME_);
                return FALSE;
            }
            body[blen++] = (BYTE)llen;
            memcpy(body + blen, name.data() + a, llen);
            blen += llen;
            a = e + 1;
        }
    }
    body[blen++] = 0;
    body[blen++] = (BYTE)(type >> 8);
    body[blen++] = (BYTE)type;
    body[blen++] = 0;
    body[blen++] = 1 /* IN */;
    DWORD need = (DWORD)(sizeof(DNS_HEADER_) + blen);
    constexpr DWORD udp_max = 1472;   /* the largest DNS message in one Ethernet UDP packet */
    if (!buf || cap < udp_max) {
        DWORD um = udp_max;
        if (!tt_probe_poke_copy(size, &um, sizeof um)) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DNS_HEADER_ h = {};
    h.Xid = xid; h.Flags1 = recurse ? 1 : 0; h.QuestionCount = htons(1);
    BYTE pkt[sizeof(DNS_HEADER_) + 260];
    memcpy(pkt, &h, sizeof h);
    memcpy(pkt + sizeof h, body, blen);
    if (!tt_probe_poke_copy(buf, pkt, need) || !tt_probe_poke_copy(size, &need, sizeof need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
/* DnsAcquireContextHandle: the security context of dynamic updates; the credentials are copied, as Windows does */
constexpr DWORD DNS_CTX_MAGIC = 0x444E5343;
struct dns_ctx { DWORD magic; DWORD flags; std::u16string user, domain, password; bool has_creds; };
struct auth_identity { void *User; ULONG UserLength; void *Domain; ULONG DomainLength; void *Password; ULONG PasswordLength; ULONG Flags; };
DWORD acquire_ctx(DWORD flags, const auth_identity *id, HANDLE *out, int cs)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    auth_identity snap = {};
    if (id && (!tt_mem_readable(id, sizeof snap) || !tt_peek_copy(&snap, id, sizeof snap)))
        return ERROR_INVALID_PARAMETER;
    dns_ctx *c = new (std::nothrow) dns_ctx{ DNS_CTX_MAGIC, flags, u"", u"", u"", id != nullptr };
    if (!c) return ERROR_NOT_ENOUGH_MEMORY;
    if (id) {
        /* SEC_WINNT_AUTH_IDENTITY_UNICODE (2) names the strings' charset, ANSI otherwise */
        int scs = snap.Flags == 2 ? CS_UNICODE : cs == CS_UNICODE ? CS_ANSI : cs;
        /* counted strings, not NUL-terminated: never read past n */
        auto take = [scs](const void *s, ULONG n, std::u16string &dst) -> bool {
            if (!n) { dst.clear(); return true; }
            if (!s) return false;
            if (scs == CS_UNICODE) {
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)n, sizeof(char16_t), &bytes) || !tt_mem_readable(s, bytes))
                    return false;
                dst.resize(n);
                if (!tt_peek_copy(dst.data(), s, bytes)) { tt_wipe(dst); dst.clear(); return false; }
                return true;
            }
            if (n > (ULONG)INT_MAX || !tt_mem_readable(s, n)) return false;
            std::string raw(n, '\0');
            tt_wipe_on_exit wipe_raw{ raw };
            if (!tt_peek_copy(raw.data(), s, n)) return false;
            unsigned cp = scs == CS_UTF8 ? 65001u : tt_acp;
            int wn = tt_mb_to_utf16(cp, raw.data(), (int)n, nullptr, 0);
            if (wn < 0) return false;
            dst.resize((size_t)wn);
            if (wn > 0) tt_mb_to_utf16(cp, raw.data(), (int)n, (WCHAR *)dst.data(), wn);
            return true;
        };
        if (!take(snap.User, snap.UserLength, c->user) ||
            !take(snap.Domain, snap.DomainLength, c->domain) ||
            !take(snap.Password, snap.PasswordLength, c->password)) {
            tt_wipe(c->password);
            delete c;
            return ERROR_INVALID_PARAMETER;
        }
    }
    bool tracked = false;
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (tt::try_hash_insert_probe(dns_ctx_handles)) {
            dns_ctx_handles.insert(c);
            tracked = true;
        }
    }
    if (!tracked) {
        tt_wipe(c->password);
        delete c;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke(out, (HANDLE)c)) {
        bool owned = false;
        { tt::SysvScopedLock l(dns_alloc_lock); owned = dns_ctx_handles.erase(c) != 0; }
        if (owned) {
            c->magic = 0;
            tt_wipe(c->password);
            delete c;
        }
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
} // namespace

static WINAPI LONG tt_DnsExtractRecordsFromMessage_W(void *buf, WORD len, DNS_RECORD_ **out) { return (LONG)extract((const BYTE *)buf, len, CS_UNICODE, out); }
static WINAPI LONG tt_DnsExtractRecordsFromMessage_UTF8(void *buf, WORD len, DNS_RECORD_ **out) { return (LONG)extract((const BYTE *)buf, len, CS_UTF8, out); }
static WINAPI BOOL tt_DnsWriteQuestionToBuffer_W(void *buf, DWORD *size, const WCHAR *name, WORD type, WORD xid, BOOL recurse)
{
    std::u16string u16;
    tt_probe_str_status st = tt_peek_cstr_u16(name, u16, 1024, false);
    if (st != TT_PROBE_STR_OK) {
        tt_set_last_error(st == TT_PROBE_STR_TOO_LONG ? (DWORD)DNS_ERROR_INVALID_NAME_ : (DWORD)ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL ok = write_question((BYTE *)buf, size, to8(u16.c_str(), CS_UNICODE), type, xid, recurse);
    if (ok && u16.empty()) tt_set_last_error(ERROR_INVALID_PARAMETER);
    return ok;
}
static WINAPI BOOL tt_DnsWriteQuestionToBuffer_UTF8(void *buf, DWORD *size, const char *name, WORD type, WORD xid, BOOL recurse)
{
    std::string s;
    tt_probe_str_status st = tt_peek_cstr_u8(name, s, 1024, false);
    if (st != TT_PROBE_STR_OK) {
        tt_set_last_error(st == TT_PROBE_STR_TOO_LONG ? (DWORD)DNS_ERROR_INVALID_NAME_ : (DWORD)ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return write_question((BYTE *)buf, size, s, type, xid, recurse);
}
static WINAPI BOOL tt_DnsRecordCompare(DNS_RECORD_ *a, DNS_RECORD_ *b)
{
    if (!a || !b) return a == b;
    return record_eq(a, b);
}
/* equal sets: every record of each is in the other, in any order; the differences as copies (DnsRecordListFree) */
static WINAPI BOOL tt_DnsRecordSetCompare(DNS_RECORD_ *s1, DNS_RECORD_ *s2, DNS_RECORD_ **d1, DNS_RECORD_ **d2)
{
    if (d1) { if (!tt_mem_writable(d1, sizeof *d1)) return FALSE; *d1 = nullptr; }
    if (d2) { if (!tt_mem_writable(d2, sizeof *d2)) return FALSE; *d2 = nullptr; }
    if (!s1 && !s2) return FALSE;   /* Windows (Wine's tests, run on Windows) */
    auto chain_ok = [](DNS_RECORD_ *r) -> bool {
        for (; r; r = r->pNext) if (!tt_mem_readable(r, offsetof(DNS_RECORD_, Data))) return false;
        return true;
    };
    if (!chain_ok(s1) || !chain_ok(s2)) return FALSE;
    bool same = true;
    auto diff = [&same](DNS_RECORD_ *from, DNS_RECORD_ *other, DNS_RECORD_ **outl) {
        DNS_RECORD_ **tail = outl;
        for (DNS_RECORD_ *r = from; r; r = r->pNext) {
            bool found = false;
            for (DNS_RECORD_ *o = other; o && !found; o = o->pNext) found = record_eq(r, o);
            if (found) continue;
            same = false;
            if (!tail) continue;
            if (DNS_RECORD_ *c = copy_record(r, CS_UNICODE, CS_UNICODE)) { *tail = c; tail = &c->pNext; }
        }
    };
    diff(s1, s2, d1);
    diff(s2, s1, d2);
    return same;
}
static WINAPI LONG tt_DnsAcquireContextHandle_W(DWORD flags, void *creds, HANDLE *out) { return (LONG)acquire_ctx(flags, (const auth_identity *)creds, out, CS_UNICODE); }
static WINAPI LONG tt_DnsAcquireContextHandle_A(DWORD flags, void *creds, HANDLE *out) { return (LONG)acquire_ctx(flags, (const auth_identity *)creds, out, CS_ANSI); }
static WINAPI LONG tt_DnsAcquireContextHandle_UTF8(DWORD flags, void *creds, HANDLE *out) { return (LONG)acquire_ctx(flags, (const auth_identity *)creds, out, CS_UTF8); }
static WINAPI void tt_DnsReleaseContextHandle(HANDLE h)
{
    if (!h) return;
    bool owned = false;
    { tt::SysvScopedLock l(dns_alloc_lock); owned = dns_ctx_handles.erase(h) != 0; }
    if (!owned) return;
    dns_ctx *c = (dns_ctx *)h;
    c->magic = 0;
    for (char16_t &ch : c->password) ch = 0;   /* no secret left in freed memory */
    delete c;
}

/* ================================================================== DnsQueryConfig, DNS-SD, record-set updates */

namespace {
enum : DWORD {
    DNS_CONFIG_FLAG_ALLOC_       = 0x00000001,
    ERROR_CALL_NOT_IMPLEMENTED_  = 120,
    DNS_ERROR_NO_DNS_SERVERS_    = 9852,
};

struct DNS_SERVICE_INSTANCE_ {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE  *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
};
static_assert(sizeof(DNS_SERVICE_INSTANCE_) == (TT_64 ? 72 : 40) &&
              offsetof(DNS_SERVICE_INSTANCE_, wPort) == (TT_64 ? 32 : 16) &&
              offsetof(DNS_SERVICE_INSTANCE_, dwPropertyCount) == (TT_64 ? 40 : 24) &&
              offsetof(DNS_SERVICE_INSTANCE_, keys) == (TT_64 ? 48 : 28) &&
              offsetof(DNS_SERVICE_INSTANCE_, values) == (TT_64 ? 56 : 32) &&
              offsetof(DNS_SERVICE_INSTANCE_, dwInterfaceIndex) == (TT_64 ? 64 : 36),
              "DNS_SERVICE_INSTANCE layout");

void *dns_local_alloc(SIZE_T n)
{
    return dns_heap_alloc(n ? n : 1);
}

/* Deliver a raw byte payload via DnsQueryConfig (handles NULL query, ERROR_MORE_DATA, and DNS_CONFIG_FLAG_ALLOC) */
LONG config_deliver(DWORD flag, void *buf, DWORD *buflen, const void *src, DWORD need)
{
    if (!buflen || !tt_mem_writable(buflen, sizeof *buflen)) return ERROR_INVALID_PARAMETER;
    if (flag & DNS_CONFIG_FLAG_ALLOC_) {
        if (!buf || !tt_mem_writable(buf, sizeof(void *))) return ERROR_INVALID_PARAMETER;
        void *mem = dns_local_alloc(need);
        if (!mem) return ERROR_NOT_ENOUGH_MEMORY;
        if (need) memcpy(mem, src, need);
        if (!tt_probe_poke_copy(buf, &mem, sizeof mem) || !tt_probe_poke_copy(buflen, &need, sizeof need)) {
            void *z = nullptr; (void)tt_probe_poke_copy(buf, &z, sizeof z);
            dns_heap_free(mem);
            return ERROR_INVALID_PARAMETER;
        }
        return 0;
    }
    if (!buf) {
        return tt_probe_poke_copy(buflen, &need, sizeof need) ? 0 : ERROR_INVALID_PARAMETER;
    }
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, buflen, sizeof cap)) return ERROR_INVALID_PARAMETER;
    if (cap < need) {
        return tt_probe_poke_copy(buflen, &need, sizeof need) ? (LONG)ERROR_MORE_DATA_ : (LONG)ERROR_INVALID_PARAMETER;
    }
    if (need) {
        if (!tt_mem_writable(buf, need) || !tt_probe_poke_copy(buf, src, need)) return ERROR_INVALID_PARAMETER;
    }
    return tt_probe_poke_copy(buflen, &need, sizeof need) ? 0 : ERROR_INVALID_PARAMETER;
}

LONG config_deliver_str(DWORD flag, void *buf, DWORD *buflen, const std::string &utf8, int cs)
{
    if (cs == CS_UNICODE) {
        int n = tt_utf8_to_utf16(utf8.c_str(), -1, nullptr, 0);
        if (n < 1) n = 1;
        std::vector<WCHAR> w((size_t)n, 0);
        tt_utf8_to_utf16(utf8.c_str(), -1, w.data(), n);
        return config_deliver(flag, buf, buflen, w.data(), (DWORD)(n * 2));
    }
    if (cs == CS_ANSI) {
        tt::UA a(utf8.c_str());
        if (!a.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
        return config_deliver(flag, buf, buflen, a.c_str(), (DWORD)(strlen(a.c_str()) + 1));
    }
    return config_deliver(flag, buf, buflen, utf8.c_str(), (DWORD)(utf8.size() + 1));
}

struct ResolvSearchCache {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint64_t checked_ms = 0;
    bool has_file = false;
    struct timespec mtim = {};
    off_t size = 0;
    ino_t ino = 0;
    std::vector<std::string> list;
};
ResolvSearchCache g_resolv_search_cache;

bool copy_str_vec_safe(std::vector<std::string> &dst, const std::vector<std::string> &src)
{
    if (!tt::try_vec_grow(dst, src.size())) return false;
    dst.clear();
    for (const std::string &s : src) {
        std::string c;
        if (!tt::try_str_reserve(c, s.size())) return false;
        c.assign(s.data(), s.size());
        dst.push_back(std::move(c));
    }
    return true;
}

std::vector<std::string> resolv_search_list()
{
    std::vector<std::string> out;
    uint64_t now = dns_now_ms();
    bool have_cache = false, prev_has = false;
    struct timespec prev_mtim = {};
    off_t prev_size = 0;
    ino_t prev_ino = 0;
    {
        tt::SysvScopedLock l(g_resolv_search_cache.lock);
        if (g_resolv_search_cache.checked_ms && (now <= g_resolv_search_cache.checked_ms || now - g_resolv_search_cache.checked_ms < 1000u)) {
            copy_str_vec_safe(out, g_resolv_search_cache.list);
            return out;
        }
        have_cache = g_resolv_search_cache.checked_ms != 0;
        prev_has = g_resolv_search_cache.has_file;
        prev_mtim = g_resolv_search_cache.mtim;
        prev_size = g_resolv_search_cache.size;
        prev_ino = g_resolv_search_cache.ino;
    }
    struct stat st = {};
    bool has_file = (stat("/etc/resolv.conf", &st) == 0);
    if (have_cache && has_file == prev_has &&
        (!has_file || (st.st_mtim.tv_sec == prev_mtim.tv_sec && st.st_mtim.tv_nsec == prev_mtim.tv_nsec &&
                       st.st_size == prev_size && st.st_ino == prev_ino))) {
        tt::SysvScopedLock l(g_resolv_search_cache.lock);
        if (now > g_resolv_search_cache.checked_ms) g_resolv_search_cache.checked_ms = now;
        copy_str_vec_safe(out, g_resolv_search_cache.list);
        return out;
    }
    has_file = false;
    memset(&st, 0, sizeof st);
    if (FILE *f = fopen("/etc/resolv.conf", "re")) {
        has_file = (fstat(fileno(f), &st) == 0);
        std::string line;
        while (tt_getline_str(f, line)) {
            size_t cut = line.find_first_of("#;");
            if (cut != std::string::npos) line.resize(cut);
            char *save = nullptr, *kw = strtok_r(line.data(), " \t\r\n", &save);
            if (!kw) continue;
            if (!strcmp(kw, "search") || !strcmp(kw, "domain")) {
                out.clear();   /* last search/domain directive wins per resolv.conf(5) */
                for (char *tok; (tok = strtok_r(nullptr, " \t\r\n", &save)); ) {
                    size_t tl = strlen(tok);
                    std::string s;
                    if (!tt::try_str_reserve(s, tl) || !tt::try_vec_grow(out, out.size() + 1)) break;
                    s.assign(tok, tl);
                    out.push_back(std::move(s));
                    if (!strcmp(kw, "domain")) break;
                }
            }
        }
        fclose(f);
    }
    std::vector<std::string> cache_copy, old_list;
    if (copy_str_vec_safe(cache_copy, out)) {
        tt::SysvScopedLock l(g_resolv_search_cache.lock);
        old_list.swap(g_resolv_search_cache.list);
        g_resolv_search_cache.list.swap(cache_copy);
        g_resolv_search_cache.has_file = has_file;
        g_resolv_search_cache.mtim = st.st_mtim;
        g_resolv_search_cache.size = st.st_size;
        g_resolv_search_cache.ino = st.st_ino;
        if (now > g_resolv_search_cache.checked_ms) g_resolv_search_cache.checked_ms = now;
    }
    return out;
}

WCHAR *dup_wstr(const WCHAR *s)
{
    if (!s) return nullptr;
    size_t n = tt_wcslen(s) + 1;
    WCHAR *p = (WCHAR *)malloc(n * sizeof(WCHAR));
    if (p) memcpy(p, s, n * sizeof(WCHAR));
    return p;
}

bool valid_dns_ctx(HANDLE ctx)
{
    if (!ctx) return true;
    tt::SysvScopedLock l(dns_alloc_lock);
    return dns_ctx_handles.count(ctx) != 0;
}
} // namespace

static WINAPI LONG tt_DnsQueryConfig(DWORD config, DWORD flag, const WCHAR *adapter, void *reserved, void *buf, DWORD *buflen)
{
    (void)adapter; (void)reserved;
    if (!buflen || !tt_mem_writable(buflen, sizeof *buflen)) return ERROR_INVALID_PARAMETER;
    if (flag & ~DNS_CONFIG_FLAG_ALLOC_) return ERROR_INVALID_PARAMETER;

    switch (config) {
    case 0: /* DnsConfigPrimaryDomainName_W */
    case 3: /* DnsConfigAdapterDomainName_W */
    case 1: /* DnsConfigPrimaryDomainName_A */
    case 4: /* DnsConfigAdapterDomainName_A */
    case 2: /* DnsConfigPrimaryDomainName_UTF8 */
    case 5: /* DnsConfigAdapterDomainName_UTF8 */ {
        std::string dom = tt_fp::dns_domain();
        if (dom.empty()) {
            if ((flag & DNS_CONFIG_FLAG_ALLOC_) && !buf) return ERROR_INVALID_PARAMETER;
            DWORD z = 0;
            if (!tt_probe_poke_copy(buflen, &z, sizeof z)) return ERROR_INVALID_PARAMETER;
            return 14 /* ERROR_OUTOFMEMORY: Win11 workgroup with no primary DNS suffix */;
        }
        int cs = (config == 0 || config == 3) ? CS_UNICODE :
                 (config == 1 || config == 4) ? CS_ANSI : CS_UTF8;
        return config_deliver_str(flag, buf, buflen, dom, cs);
    }
    case 12: /* DnsConfigHostName_W */
        return config_deliver_str(flag, buf, buflen, tt_fp::dns_host_name(), CS_UNICODE);
    case 13: /* DnsConfigHostName_A */
        return config_deliver_str(flag, buf, buflen, tt_fp::dns_host_name(), CS_ANSI);
    case 14: /* DnsConfigHostName_UTF8 */
        return config_deliver_str(flag, buf, buflen, tt_fp::dns_host_name(), CS_UTF8);
    case 15: /* DnsConfigFullHostName_W */
    case 16: /* DnsConfigFullHostName_A */
    case 17: /* DnsConfigFullHostName_UTF8 */ {
        std::string host = tt_fp::dns_host_name(), dom = tt_fp::dns_domain();
        std::string fqdn = dom.empty() ? host : (host + "." + dom);
        int cs = config == 15 ? CS_UNICODE : config == 16 ? CS_ANSI : CS_UTF8;
        return config_deliver_str(flag, buf, buflen, fqdn, cs);
    }
    case 6: { /* DnsConfigDnsServerList: IP4_ARRAY */
        std::vector<sockaddr_storage> all = tt_net::dns_servers();
        std::vector<DWORD> v4;
        for (const auto &s : all) {
            if (s.ss_family == AF_INET) {
                DWORD ip = 0; memcpy(&ip, &((const sockaddr_in *)&s)->sin_addr, 4);
                v4.push_back(ip);
            }
        }
        std::vector<DWORD> out(1 + v4.size());
        out[0] = (DWORD)v4.size();
        for (size_t i = 0; i < v4.size(); i++) out[1 + i] = v4[i];
        return config_deliver(flag, buf, buflen, out.data(), (DWORD)(out.size() * sizeof(DWORD)));
    }
    case 7: { /* DnsConfigSearchList / DnsConfigSearchInformation: double-NUL UTF-16 multi-string */
        std::vector<std::string> sl = resolv_search_list();
        std::vector<WCHAR> multi;
        for (const std::string &s : sl) {
            int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
            if (n < 1) continue;
            size_t base = multi.size();
            multi.resize(base + (size_t)n, 0);
            tt_utf8_to_utf16(s.c_str(), -1, multi.data() + base, n);
        }
        if (multi.empty()) multi.push_back(0);
        multi.push_back(0);
        return config_deliver(flag, buf, buflen, multi.data(), (DWORD)(multi.size() * sizeof(WCHAR)));
    }
    case 8: /* DnsConfigAdapterInfo: documented as "Not implemented" on Windows (use GetAdaptersAddresses) */
        return ERROR_CALL_NOT_IMPLEMENTED_;
    case 9: { /* DnsConfigPrimaryHostNameRegistrationEnabled */
        std::u16string adap_s;
        if (adapter) {
            bool oom = false;
            if (!tt_peek_guest_wstr(adapter, adap_s, false, &oom))
                return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        }
        DWORD val = tt_DnsIsDynamicRegistrationEnabled(adapter ? reinterpret_cast<const WCHAR *>(adap_s.c_str()) : nullptr) ? 1u : 0u;
        return config_deliver(flag, buf, buflen, &val, sizeof val);
    }
    case 10: { /* DnsConfigAdapterHostNameRegistrationEnabled */
        std::u16string adap_s;
        if (adapter) {
            bool oom = false;
            if (!tt_peek_guest_wstr(adapter, adap_s, false, &oom))
                return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        }
        DWORD val = tt_DnsIsAdapterDomainNameRegistrationEnabled(adapter ? reinterpret_cast<const WCHAR *>(adap_s.c_str()) : nullptr) ? 1u : 0u;
        return config_deliver(flag, buf, buflen, &val, sizeof val);
    }
    case 11: { /* DnsConfigAddressRegistrationMaxCount */
        std::u16string adap_s;
        if (adapter) {
            bool oom = false;
            if (!tt_peek_guest_wstr(adapter, adap_s, false, &oom))
                return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        }
        DWORD val = tt_DnsGetMaxNumberOfAddressesToRegister(adapter ? reinterpret_cast<const WCHAR *>(adap_s.c_str()) : nullptr);
        return config_deliver(flag, buf, buflen, &val, sizeof val);
    }
    case 4144: /* DnsConfigDnsServersUnspec */
    case 4145: /* DnsConfigDnsServersIpv4 */
    case 4146: /* DnsConfigDnsServersIpv6 */ {
        int want = config == 4145 ? AF_INET : config == 4146 ? AF_INET6 : 0;
        std::vector<sockaddr_storage> all = tt_net::dns_servers(), keep;
        for (const auto &s : all) if (!want || s.ss_family == want) keep.push_back(s);
        if (keep.empty()) return DNS_ERROR_NO_DNS_SERVERS_;
        DWORD need = (DWORD)(offsetof(DNS_ADDR_ARRAY_, AddrArray) + keep.size() * sizeof(DNS_ADDR_));
        std::vector<BYTE> out(need, 0);
        DNS_ADDR_ARRAY_ *arr = (DNS_ADDR_ARRAY_ *)out.data();
        arr->MaxCount = arr->AddrCount = (DWORD)keep.size();
        /* Win11 26100 leaves DNS_ADDR_ARRAY::Family == 0; each DNS_ADDR::MaxSa carries its sa_family. */
        for (size_t i = 0; i < keep.size(); i++) {
            if (keep[i].ss_family == AF_INET) {
                memcpy(arr->AddrArray[i].MaxSa, &keep[i], sizeof(sockaddr_in));
                arr->AddrArray[i].DnsAddrUserDword[0] = sizeof(sockaddr_in);
            } else {
                memcpy(arr->AddrArray[i].MaxSa, &keep[i], sizeof(sockaddr_in6));
                uint16_t af6 = tt_net::WS_AF_INET6_;
                memcpy(arr->AddrArray[i].MaxSa, &af6, 2);
                arr->AddrArray[i].DnsAddrUserDword[0] = sizeof(sockaddr_in6);
            }
        }
        return config_deliver(flag, buf, buflen, out.data(), need);
    }
    default:
        return ERROR_INVALID_PARAMETER;
    }
}

static pthread_mutex_t g_dns_svc_inst_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_dns_svc_inst_live;

static bool dns_svc_inst_register(DNS_SERVICE_INSTANCE_ *inst)
{
    if (!inst) return false;
    tt::SysvScopedLock l(g_dns_svc_inst_lock);
    if (!tt::try_hash_insert_probe(g_dns_svc_inst_live)) return false;
    g_dns_svc_inst_live.insert(inst);
    return true;
}

static WINAPI void tt_DnsServiceFreeInstance(DNS_SERVICE_INSTANCE_ *inst)
{
    if (!inst) return;
    {
        tt::SysvScopedLock l(g_dns_svc_inst_lock);
        if (g_dns_svc_inst_live.erase(inst) == 0) return;
    }
    free(inst->pszInstanceName);
    free(inst->pszHostName);
    free(inst->ip4Address);
    free(inst->ip6Address);
    for (DWORD i = 0; i < inst->dwPropertyCount; i++) {
        if (inst->keys) free(inst->keys[i]);
        if (inst->values) free(inst->values[i]);
    }
    free(inst->keys);
    free(inst->values);
    free(inst);
}

static WINAPI DNS_SERVICE_INSTANCE_ *tt_DnsServiceConstructInstance(
    const WCHAR *name, const WCHAR *host, const DWORD *ip4, const void *ip6,
    WORD port, WORD priority, WORD weight, DWORD count, const WCHAR **keys, const WCHAR **values)
{
    std::u16string sname, shost;
    if (!name || !tt_peek_guest_wstr(name, sname) || sname.empty()) return nullptr;
    if (host && !tt_peek_guest_wstr(host, shost)) return nullptr;
    DWORD ip4_snap = 0;
    BYTE ip6_snap[16] = {};
    if (ip4 && !tt_peek_copy(&ip4_snap, ip4, sizeof(ip4_snap))) return nullptr;
    if (ip6 && !tt_peek_copy(ip6_snap, ip6, sizeof(ip6_snap))) return nullptr;
    size_t arr_bytes = 0;
    if (count > 0 && (!keys || !values || !tt::checked_mul((size_t)count, sizeof(WCHAR *), &arr_bytes))) return nullptr;
    if (count > 0 && (!tt_mem_readable(keys, arr_bytes) || !tt_mem_readable(values, arr_bytes)))
        return nullptr;
    DNS_SERVICE_INSTANCE_ *inst = (DNS_SERVICE_INSTANCE_ *)calloc(1, sizeof *inst);
    if (!inst) return nullptr;
    if (!dns_svc_inst_register(inst)) { free(inst); return nullptr; }

    if (!(inst->pszInstanceName = dup_wstr((const WCHAR *)sname.c_str()))) { tt_DnsServiceFreeInstance(inst); return nullptr; }
    if (host && !(inst->pszHostName = dup_wstr((const WCHAR *)shost.c_str()))) { tt_DnsServiceFreeInstance(inst); return nullptr; }
    if (ip4) {
        inst->ip4Address = (DWORD *)malloc(sizeof(DWORD));
        if (!inst->ip4Address) { tt_DnsServiceFreeInstance(inst); return nullptr; }
        memcpy(inst->ip4Address, &ip4_snap, sizeof(DWORD));
    }
    if (ip6) {
        inst->ip6Address = (BYTE *)malloc(16);
        if (!inst->ip6Address) { tt_DnsServiceFreeInstance(inst); return nullptr; }
        memcpy(inst->ip6Address, ip6_snap, 16);
    }
    inst->wPort = port;
    inst->wPriority = priority;
    inst->wWeight = weight;
    inst->dwPropertyCount = count;
    if (count) {
        inst->keys = (WCHAR **)calloc(count, sizeof(WCHAR *));
        inst->values = (WCHAR **)calloc(count, sizeof(WCHAR *));
        if (!inst->keys || !inst->values) { tt_DnsServiceFreeInstance(inst); return nullptr; }
        for (DWORD i = 0; i < count; i++) {
            void *kp_raw = nullptr, *vp_raw = nullptr;
            if (!tt_peek_ptr(keys + i, &kp_raw) || !tt_peek_ptr(values + i, &vp_raw)) {
                tt_DnsServiceFreeInstance(inst); return nullptr;
            }
            const WCHAR *kw = (const WCHAR *)kp_raw, *vw = (const WCHAR *)vp_raw;
            if (kw) {
                size_t klen = 0, kb = 0;
                if (!tt_peek_len(kw, &klen) || !tt::checked_mul(klen + 1, sizeof(WCHAR), &kb) ||
                    !(inst->keys[i] = (WCHAR *)malloc(kb)) || !tt_peek_copy(inst->keys[i], kw, kb)) {
                    tt_DnsServiceFreeInstance(inst); return nullptr;
                }
                inst->keys[i][klen] = 0;
            }
            if (vw) {
                size_t vlen = 0, vb = 0;
                if (!tt_peek_len(vw, &vlen) || !tt::checked_mul(vlen + 1, sizeof(WCHAR), &vb) ||
                    !(inst->values[i] = (WCHAR *)malloc(vb)) || !tt_peek_copy(inst->values[i], vw, vb)) {
                    tt_DnsServiceFreeInstance(inst); return nullptr;
                }
                inst->values[i][vlen] = 0;
            }
        }
    }
    return inst;
}

static bool readable_dns_record(const void *p)
{
    constexpr size_t hdr = offsetof(DNS_RECORD_, Data);
    if (!p || !tt_mem_readable(p, hdr)) return false;
    WORD dlen = 0;
    memcpy(&dlen, (const BYTE *)p + offsetof(DNS_RECORD_, wDataLength), sizeof dlen);
    return tt_mem_readable(p, hdr + (size_t)dlen);
}
static LONG modify_records_in_set(void *add, void *del, DWORD opts, HANDLE ctx, void *servers, void *reserved)
{
    (void)opts;
    if ((!add && !del) || reserved || !valid_dns_ctx(ctx)) return ERROR_INVALID_PARAMETER;
    if (add && !readable_dns_record(add)) return ERROR_INVALID_PARAMETER;
    if (del && !readable_dns_record(del)) return ERROR_INVALID_PARAMETER;
    record_server_list_ip(servers);
    return DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
}
static LONG replace_record_set(void *set, DWORD opts, HANDLE ctx, void *servers, void *reserved)
{
    (void)opts;
    if (!set || reserved || !valid_dns_ctx(ctx)) return ERROR_INVALID_PARAMETER;
    if (!readable_dns_record(set)) return ERROR_INVALID_PARAMETER;
    record_server_list_ip(servers);
    return DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
}
static WINAPI LONG tt_DnsModifyRecordsInSet_A(void *a, void *d, DWORD o, HANDLE c, void *s, void *r) { return modify_records_in_set(a, d, o, c, s, r); }
static WINAPI LONG tt_DnsModifyRecordsInSet_W(void *a, void *d, DWORD o, HANDLE c, void *s, void *r) { return modify_records_in_set(a, d, o, c, s, r); }
static WINAPI LONG tt_DnsModifyRecordsInSet_UTF8(void *a, void *d, DWORD o, HANDLE c, void *s, void *r) { return modify_records_in_set(a, d, o, c, s, r); }
static WINAPI LONG tt_DnsReplaceRecordSetA(void *set, DWORD o, HANDLE c, void *s, void *r) { return replace_record_set(set, o, c, s, r); }
static WINAPI LONG tt_DnsReplaceRecordSetW(void *set, DWORD o, HANDLE c, void *s, void *r) { return replace_record_set(set, o, c, s, r); }
static WINAPI LONG tt_DnsReplaceRecordSetUTF8(void *set, DWORD o, HANDLE c, void *s, void *r) { return replace_record_set(set, o, c, s, r); }

/* ================================================================== DNS-SD & Multicast DNS (RFC 6762 / 6763) */

namespace {
enum : DWORD {
    ERROR_ALREADY_EXISTS_        = 183,
    ERROR_NOT_FOUND_             = 1168,
    DNS_QUERY_REQUEST_VERSION1_  = 1,
    DNS_QUERY_REQUEST_VERSION2_  = 2,
    DNS_QUERY_RESULTS_VERSION1_  = 1,
    MDNS_DEFAULT_TTL_            = 120,
    MDNS_HANDLE_MAGIC_           = 0x534E444D, /* "MDNS" */
};

enum : uint32_t {
    SD_TAG_BROWSE_     = 1u,
    SD_TAG_RESOLVE_    = 2u,
    SD_TAG_REGISTER_   = 3u,
    SD_TAG_MDNS_QUERY_ = 4u,
};

struct DNS_SERVICE_CANCEL_ {
    void *reserved;
};
static_assert(sizeof(DNS_SERVICE_CANCEL_) == sizeof(void *), "DNS_SERVICE_CANCEL layout");

typedef void (WINAPI *dns_svc_browse_cb)(DWORD status, void *ctx, DNS_RECORD_ *rec);
typedef void (WINAPI *dns_svc_resolve_cb)(DWORD status, void *ctx, DNS_SERVICE_INSTANCE_ *inst);
typedef void (WINAPI *dns_svc_register_cb)(DWORD status, void *ctx, DNS_SERVICE_INSTANCE_ *inst);

struct DNS_SERVICE_BROWSE_REQUEST_ {
    ULONG Version;
    ULONG InterfaceIndex;
    const WCHAR *QueryName;
    union {
        dns_svc_browse_cb pBrowseCallback;
        dns_done_cb pBrowseCallbackV2;
    };
    void *pQueryContext;
};
static_assert(sizeof(DNS_SERVICE_BROWSE_REQUEST_) == (TT_64 ? 32 : 20) &&
              offsetof(DNS_SERVICE_BROWSE_REQUEST_, QueryName) == 8 &&
              offsetof(DNS_SERVICE_BROWSE_REQUEST_, pBrowseCallback) == (TT_64 ? 16 : 12) &&
              offsetof(DNS_SERVICE_BROWSE_REQUEST_, pQueryContext) == (TT_64 ? 24 : 16),
              "DNS_SERVICE_BROWSE_REQUEST layout");

struct DNS_SERVICE_RESOLVE_REQUEST_ {
    ULONG Version;
    ULONG InterfaceIndex;
    WCHAR *QueryName;
    dns_svc_resolve_cb pResolveCompletionCallback;
    void *pQueryContext;
};
static_assert(sizeof(DNS_SERVICE_RESOLVE_REQUEST_) == (TT_64 ? 32 : 20) &&
              offsetof(DNS_SERVICE_RESOLVE_REQUEST_, QueryName) == 8 &&
              offsetof(DNS_SERVICE_RESOLVE_REQUEST_, pResolveCompletionCallback) == (TT_64 ? 16 : 12) &&
              offsetof(DNS_SERVICE_RESOLVE_REQUEST_, pQueryContext) == (TT_64 ? 24 : 16),
              "DNS_SERVICE_RESOLVE_REQUEST layout");

struct DNS_SERVICE_REGISTER_REQUEST_ {
    ULONG Version;
    ULONG InterfaceIndex;
    DNS_SERVICE_INSTANCE_ *pServiceInstance;
    dns_svc_register_cb pRegisterCompletionCallback;
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
};
static_assert(sizeof(DNS_SERVICE_REGISTER_REQUEST_) == (TT_64 ? 48 : 28) &&
              offsetof(DNS_SERVICE_REGISTER_REQUEST_, pServiceInstance) == 8 &&
              offsetof(DNS_SERVICE_REGISTER_REQUEST_, pRegisterCompletionCallback) == (TT_64 ? 16 : 12) &&
              offsetof(DNS_SERVICE_REGISTER_REQUEST_, pQueryContext) == (TT_64 ? 24 : 16) &&
              offsetof(DNS_SERVICE_REGISTER_REQUEST_, hCredentials) == (TT_64 ? 32 : 20) &&
              offsetof(DNS_SERVICE_REGISTER_REQUEST_, unicastEnabled) == (TT_64 ? 40 : 24),
              "DNS_SERVICE_REGISTER_REQUEST layout");

struct MDNS_QUERY_HANDLE_ {
    WCHAR nameBuf[256];
    WORD wType;
    void *pSubscription;
    void *pWnfCallbackParams;
    ULONG stateNameData[2];
};
static_assert(sizeof(MDNS_QUERY_HANDLE_) == (TT_64 ? 544 : 532) &&
              offsetof(MDNS_QUERY_HANDLE_, wType) == 512 &&
              offsetof(MDNS_QUERY_HANDLE_, pSubscription) == (TT_64 ? 520 : 516) &&
              offsetof(MDNS_QUERY_HANDLE_, pWnfCallbackParams) == (TT_64 ? 528 : 520) &&
              offsetof(MDNS_QUERY_HANDLE_, stateNameData) == (TT_64 ? 536 : 524),
              "MDNS_QUERY_HANDLE layout");

typedef void (WINAPI *mdns_query_cb)(void *ctx, MDNS_QUERY_HANDLE_ *handle, DNS_QUERY_RESULT_ *res);

struct MDNS_QUERY_REQUEST_ {
    ULONG Version;
    ULONG ulRefCount;
    const WCHAR *Query;
    WORD QueryType;
    alignas(8) ULONG64 QueryOptions;
    ULONG InterfaceIndex;
    mdns_query_cb pQueryCallback;
    void *pQueryContext;
    BOOL fAnswerReceived;
    ULONG ulResendCount;
};
static_assert(sizeof(MDNS_QUERY_REQUEST_) == (TT_64 ? 64 : 48) &&
              offsetof(MDNS_QUERY_REQUEST_, Query) == 8 &&
              offsetof(MDNS_QUERY_REQUEST_, QueryType) == (TT_64 ? 16 : 12) &&
              offsetof(MDNS_QUERY_REQUEST_, QueryOptions) == (TT_64 ? 24 : 16) &&
              offsetof(MDNS_QUERY_REQUEST_, InterfaceIndex) == (TT_64 ? 32 : 24) &&
              offsetof(MDNS_QUERY_REQUEST_, pQueryCallback) == (TT_64 ? 40 : 28) &&
              offsetof(MDNS_QUERY_REQUEST_, pQueryContext) == (TT_64 ? 48 : 32) &&
              offsetof(MDNS_QUERY_REQUEST_, fAnswerReceived) == (TT_64 ? 56 : 36) &&
              offsetof(MDNS_QUERY_REQUEST_, ulResendCount) == (TT_64 ? 60 : 40),
              "MDNS_QUERY_REQUEST layout");

int64_t sd_now_ms()
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

bool sd_shutdown_in_progress()
{
    return ::tt_process_is_shutting_down();
}

WCHAR *dup_u8_to_wstr(const std::string &u8)
{
    int n = tt_utf8_to_utf16(u8.c_str(), -1, nullptr, 0);
    if (n < 1) n = 1;
    WCHAR *w = (WCHAR *)malloc((size_t)n * sizeof(WCHAR));
    if (!w) return nullptr;
    w[0] = 0;
    tt_utf8_to_utf16(u8.c_str(), -1, w, n);
    w[n - 1] = 0;
    return w;
}

bool safe_read_wstr(const WCHAR *p, size_t max_chars, std::u16string &out)
{
    return tt_read_guest_wstr(p, out, max_chars == 0 ? SIZE_MAX : max_chars);
}

bool safe_read_u8(const WCHAR *p, size_t max_chars, std::string &out)
{
    std::u16string w;
    if (!safe_read_wstr(p, max_chars, w)) return false;
    tt::U8 u((const WCHAR *)w.c_str());
    if (!u.c_str()) return false;
    size_t ulen = strlen(u.c_str());
    if (!tt::try_str_reserve(out, ulen)) return false;
    out.assign(u.c_str(), ulen);
    return true;
}

std::string strip_trailing_dot(std::string s)
{
    if (s.size() > 1 && s.back() == '.') s.pop_back();
    return s;
}

std::string canon_dns_name(const std::string &s)
{
    std::string r = strip_trailing_dot(s);
    for (char &c : r)
        if (c >= 'A' && c <= 'Z') c = (char)(c + ('a' - 'A'));
    return r;
}

bool normalize_wire_name(const std::string &raw, std::string &out, bool allow_root = false)
{
    if (raw.empty() || raw.size() > 254u) return false;
    if (raw == ".") {
        if (!allow_root) return false;
        out = ".";
        return true;
    }
    size_t nlen = raw.size();
    if (raw[nlen - 1] == '.') nlen--; /* strip at most one trailing root dot */
    if (!nlen || nlen > 253u) return false;
    size_t a = 0, wire_len = 1; /* terminating root 0 byte */
    while (a <= nlen) {
        size_t e = raw.find('.', a);
        if (e == std::string::npos || e > nlen) e = nlen;
        size_t llen = e - a;
        if (llen == 0 || llen > 63) return false;
        wire_len += 1 + llen;
        if (wire_len > 255) return false;
        if (e == nlen) break;
        a = e + 1;
    }
    if (!tt::try_str_reserve(out, nlen)) return false;
    out.assign(raw.data(), nlen);
    return true;
}

/* Windows allows browsing "_http._tcp" (implicit ".local") as well as "_http._tcp.local". */
bool normalize_browse_name(const std::string &raw, std::string &out)
{
    std::string nm;
    if (!normalize_wire_name(raw, nm, false)) return false;
    std::string lo = canon_dns_name(nm);
    if ((lo.size() >= 5 && lo.compare(lo.size() - 5, 5, "._tcp") == 0) ||
        (lo.size() >= 5 && lo.compare(lo.size() - 5, 5, "._udp") == 0)) {
        nm += ".local";
        return normalize_wire_name(nm, out, false);
    }
    out = std::move(nm);
    return true;
}

/* Extract DNS-SD service type suffix (e.g. "_http._tcp.local") from an instance FQDN. */
std::string extract_service_type(const std::string &raw)
{
    std::string nm = strip_trailing_dot(raw);
    std::vector<size_t> starts;
    starts.push_back(0);
    for (size_t i = 0; i < nm.size(); i++)
        if (nm[i] == '.' && i + 1 < nm.size()) starts.push_back(i + 1);
    for (size_t idx = 2; idx < starts.size(); idx++) {
        size_t s = starts[idx];
        size_t e = (idx + 1 < starts.size()) ? (starts[idx + 1] - 1) : nm.size();
        std::string lbl = canon_dns_name(nm.substr(s, e - s));
        if (lbl == "_tcp" || lbl == "_udp")
            return nm.substr(starts[idx - 1]);
    }
    if (starts.size() >= 2) return nm.substr(starts[1]);
    return nm;
}

std::string default_local_host()
{
    std::string h = tt_fp::dns_host_name();
    if (h.empty()) h = "localhost";
    std::string lo = canon_dns_name(h);
    if (lo.size() < 6 || lo.compare(lo.size() - 6, 6, ".local") != 0)
        h += ".local";
    return h;
}

void default_local_addrs(DWORD if_index, bool &has4, DWORD &ip4, bool &has6, BYTE ip6[16])
{
    has4 = false;
    has6 = false;
    ip4 = 0;
    memset(ip6, 0, 16);
    std::vector<tt_net::ifc> ifs = tt_net::interfaces();
    /* Prefer requested interface, then first up non-loopback interface, then loopback. */
    auto scan = [&](bool want_exact, bool allow_loopback) {
        for (const tt_net::ifc &i : ifs) {
            if (want_exact && i.index != if_index) continue;
            if (!want_exact && !tt_net::up(i)) continue;
            bool is_lo = (i.iftype == 24) || (i.name == "lo");
            if (!allow_loopback && is_lo) continue;
            if (!has4 && !i.v4.empty()) {
                memcpy(&ip4, &((const sockaddr_in *)&i.v4[0].a)->sin_addr, 4);
                has4 = true;
            }
            if (!has6 && !i.v6.empty()) {
                memcpy(ip6, &((const sockaddr_in6 *)&i.v6[0].a)->sin6_addr, 16);
                has6 = true;
            }
            if (has4 && has6) return;
        }
    };
    if (if_index != 0) scan(true, true);
    if (!has4 || !has6) scan(false, false);
    if (!has4 || !has6) scan(false, true);
    if (!has4) {
        ip4 = htonl(INADDR_LOOPBACK);
        has4 = true;
    }
}

bool if_matches(DWORD query_if, DWORD svc_if)
{
    return query_if == 0 || svc_if == 0 || query_if == svc_if;
}

struct sd_prop {
    std::string key;
    std::string val;
    bool has_val = false;
};

struct reg_service {
    std::string instance_name;
    std::string canon_instance;
    std::string service_type;
    std::string canon_type;
    std::string host_name;
    std::string canon_host;
    DWORD ip4 = 0;
    DWORD eff_ip4 = 0;
    DWORD if_index = 0;
    WORD port = 0, priority = 0, weight = 0;
    BYTE ip6[16] = {};
    BYTE eff_ip6[16] = {};
    bool has_ip4 = false;
    bool has_ip6 = false;
    bool has_eff_ip4 = false;
    bool has_eff_ip6 = false;
    bool unicast_enabled = false;
    std::vector<sd_prop> props;
};

DWORD service_from_instance(const DNS_SERVICE_INSTANCE_ &in, DWORD req_if, bool unicast, reg_service &out)
{
    if (!in.pszInstanceName) return ERROR_INVALID_PARAMETER;
    /* DNS-SD TXT record wDataLength is 16-bit WORD (pinned by tests/nsi_dns.c:1972). */
    if (in.dwPropertyCount > 4096u) return ERROR_INVALID_PARAMETER;
    if (in.dwPropertyCount > 0) {
        size_t arr_bytes = 0;
        if (!in.keys || !in.values || !tt::checked_mul((size_t)in.dwPropertyCount, sizeof(WCHAR *), &arr_bytes)) return ERROR_INVALID_PARAMETER;
        if (!tt_mem_readable(in.keys, arr_bytes) || !tt_mem_readable(in.values, arr_bytes)) return ERROR_INVALID_PARAMETER;
    }

    std::string raw_inst, inst;
    if (!safe_read_u8(in.pszInstanceName, 512, raw_inst) || !normalize_wire_name(raw_inst, inst, false)) return ERROR_INVALID_PARAMETER;

    std::string host;
    if (in.pszHostName) {
        std::string raw_host;
        if (!safe_read_u8(in.pszHostName, 512, raw_host)) return ERROR_INVALID_PARAMETER;
        if (!raw_host.empty() && !normalize_wire_name(raw_host, host, false)) return ERROR_INVALID_PARAMETER;
    }
    if (host.empty()) host = default_local_host();

    DWORD ip4_v = 0;
    BYTE ip6_v[16] = {};
    if (in.ip4Address && (!tt_mem_readable(in.ip4Address, 4) || !tt_probe_peek_copy(&ip4_v, in.ip4Address, 4))) return ERROR_INVALID_PARAMETER;
    if (in.ip6Address && (!tt_mem_readable(in.ip6Address, 16) || !tt_probe_peek_copy(ip6_v, in.ip6Address, 16))) return ERROR_INVALID_PARAMETER;

    out = {};
    out.instance_name = inst;
    out.canon_instance = canon_dns_name(inst);
    out.service_type = extract_service_type(inst);
    out.canon_type = canon_dns_name(out.service_type);
    out.host_name = host;
    out.canon_host = canon_dns_name(host);
    out.port = in.wPort;
    out.priority = in.wPriority;
    out.weight = in.wWeight;
    out.if_index = in.dwInterfaceIndex ? in.dwInterfaceIndex : req_if;
    out.unicast_enabled = unicast;

    if (in.ip4Address) {
        out.ip4 = ip4_v;
        out.has_ip4 = true;
    }
    if (in.ip6Address) {
        memcpy(out.ip6, ip6_v, 16);
        out.has_ip6 = true;
    }
    if (out.has_ip4 || out.has_ip6) {
        out.has_eff_ip4 = out.has_ip4;
        out.eff_ip4 = out.ip4;
        out.has_eff_ip6 = out.has_ip6;
        memcpy(out.eff_ip6, out.ip6, 16);
    } else {
        /* Compute effective local interface address(es) outside sd_lock so LAN mDNS, browse
         * additional sections, and resolves advertise usable A/AAAA records for NULL-IP registrations. */
        default_local_addrs(out.if_index, out.has_eff_ip4, out.eff_ip4, out.has_eff_ip6, out.eff_ip6);
    }

    if (in.dwPropertyCount > 0 && !tt::try_vec_grow(out.props, in.dwPropertyCount)) return ERROR_NOT_ENOUGH_MEMORY;
    for (DWORD i = 0; i < in.dwPropertyCount; i++) {
        WCHAR *kw = nullptr, *vw = nullptr;
        if (!tt_probe_peek_copy(&kw, in.keys + i, sizeof kw) ||
            !tt_probe_peek_copy(&vw, in.values + i, sizeof vw))
            return ERROR_INVALID_PARAMETER;
        if (!kw) return ERROR_INVALID_PARAMETER;
        sd_prop p;
        if (!safe_read_u8(kw, 0, p.key)) return ERROR_INVALID_PARAMETER;
        if (vw) {
            if (!safe_read_u8(vw, 0, p.val)) return ERROR_INVALID_PARAMETER;
            p.has_val = true;
        }
        out.props.push_back(std::move(p));
    }
    return ERROR_SUCCESS;
}

DNS_SERVICE_INSTANCE_ *instance_from_service(const reg_service &svc, bool use_effective_ip)
{
    DNS_SERVICE_INSTANCE_ *inst = (DNS_SERVICE_INSTANCE_ *)calloc(1, sizeof *inst);
    if (!inst) return nullptr;
    if (!dns_svc_inst_register(inst)) { free(inst); return nullptr; }

    inst->pszInstanceName = dup_u8_to_wstr(svc.instance_name);
    inst->pszHostName = dup_u8_to_wstr(svc.host_name);
    if (!inst->pszInstanceName || !inst->pszHostName) { tt_DnsServiceFreeInstance(inst); return nullptr; }

    bool use_ip4 = use_effective_ip ? svc.has_eff_ip4 : svc.has_ip4;
    bool use_ip6 = use_effective_ip ? svc.has_eff_ip6 : svc.has_ip6;
    DWORD ip4 = use_effective_ip ? svc.eff_ip4 : svc.ip4;
    const BYTE *ip6 = use_effective_ip ? svc.eff_ip6 : svc.ip6;

    if (use_ip4) {
        inst->ip4Address = (DWORD *)malloc(sizeof(DWORD));
        if (!inst->ip4Address) { tt_DnsServiceFreeInstance(inst); return nullptr; }
        memcpy(inst->ip4Address, &ip4, sizeof(DWORD));
    }
    if (use_ip6) {
        inst->ip6Address = (BYTE *)malloc(16);
        if (!inst->ip6Address) { tt_DnsServiceFreeInstance(inst); return nullptr; }
        memcpy(inst->ip6Address, ip6, 16);
    }

    inst->wPort = svc.port;
    inst->wPriority = svc.priority;
    inst->wWeight = svc.weight;
    inst->dwInterfaceIndex = svc.if_index;
    inst->dwPropertyCount = (DWORD)svc.props.size();

    if (!svc.props.empty()) {
        inst->keys = (WCHAR **)calloc(svc.props.size(), sizeof(WCHAR *));
        inst->values = (WCHAR **)calloc(svc.props.size(), sizeof(WCHAR *));
        if (!inst->keys || !inst->values) { tt_DnsServiceFreeInstance(inst); return nullptr; }
        for (size_t i = 0; i < svc.props.size(); i++) {
            inst->keys[i] = dup_u8_to_wstr(svc.props[i].key);
            if (!inst->keys[i]) { tt_DnsServiceFreeInstance(inst); return nullptr; }
            if (svc.props[i].has_val) {
                inst->values[i] = dup_u8_to_wstr(svc.props[i].val);
                if (!inst->values[i]) { tt_DnsServiceFreeInstance(inst); return nullptr; }
            }
        }
    }
    return inst;
}

std::vector<std::string> service_txt_strings(const reg_service &svc)
{
    std::vector<std::string> out;
    for (const sd_prop &p : svc.props) {
        std::string s = p.has_val ? (p.key + "=" + p.val) : p.key;
        if (s.size() > 255) s.resize(255);
        out.push_back(std::move(s));
    }
    if (out.empty()) out.emplace_back(); /* RFC 6763 §6.1: empty TXT holds a single empty string */
    return out;
}

/* ---- DNS_RECORD_ builders (allocated via new_record so DnsRecordListFree frees them cleanly) ---- */

void append_rec(DNS_RECORD_ *&head, DNS_RECORD_ **&tail, DNS_RECORD_ *r)
{
    if (!r) return;
    *tail = r;
    tail = &r->pNext;
}

DNS_RECORD_ *make_ptr_rec(const std::string &owner, const std::string &target, DWORD ttl, DWORD section)
{
    std::vector<std::string> s{ target };
    DNS_RECORD_ *r = new_record(CS_UNICODE, owner, T_PTR_, ttl, sizeof r->Data.PTR, s, section);
    if (r) fill(r, CS_UNICODE, s, { &r->Data.PTR.pNameHost });
    return r;
}

DNS_RECORD_ *make_cname_rec(const std::string &owner, const std::string &target, DWORD ttl, DWORD section)
{
    std::vector<std::string> s{ target };
    DNS_RECORD_ *r = new_record(CS_UNICODE, owner, T_CNAME_, ttl, sizeof r->Data.PTR, s, section);
    if (r) fill(r, CS_UNICODE, s, { &r->Data.PTR.pNameHost });
    return r;
}

DNS_RECORD_ *make_srv_rec(const std::string &owner, const std::string &target, WORD prio, WORD weight, WORD port, DWORD ttl, DWORD section)
{
    std::vector<std::string> s{ target };
    DNS_RECORD_ *r = new_record(CS_UNICODE, owner, T_SRV_, ttl, sizeof r->Data.SRV, s, section);
    if (r) {
        r->Data.SRV.wPriority = prio;
        r->Data.SRV.wWeight = weight;
        r->Data.SRV.wPort = port;
        fill(r, CS_UNICODE, s, { &r->Data.SRV.pNameTarget });
    }
    return r;
}

DNS_RECORD_ *make_txt_rec(const std::string &owner, const std::vector<std::string> &strs, DWORD ttl, DWORD section)
{
    constexpr size_t max_txt = (65535 - offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray)) / sizeof(void *);
    std::vector<std::string> s = strs;
    if (s.empty()) s.emplace_back();
    if (s.size() > max_txt) s.resize(max_txt);
    size_t dl = offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray) + sizeof(void *) * s.size();
    DNS_RECORD_ *r = new_record(CS_UNICODE, owner, T_TXT_, ttl, dl, s, section);
    if (!r) return nullptr;
    r->Data.TXT.dwStringCount = (DWORD)s.size();
    std::vector<void **> slots;
    slots.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) slots.push_back(&r->Data.TXT.pStringArray[i]);
    fill(r, CS_UNICODE, s, slots);
    return r;
}

DNS_RECORD_ *make_a_rec(const std::string &owner, DWORD ip4, DWORD ttl, DWORD section)
{
    DNS_RECORD_ *r = new_record(CS_UNICODE, owner, T_A_, ttl, 4, {}, section);
    if (r) { memcpy(&r->Data.A, &ip4, 4); r->dwReserved = 0; }
    return r;
}

DNS_RECORD_ *make_aaaa_rec(const std::string &owner, const BYTE ip6[16], DWORD ttl, DWORD section)
{
    DNS_RECORD_ *r = new_record(CS_UNICODE, owner, T_AAAA_, ttl, 16, {}, section);
    if (r) { memcpy(r->Data.AAAA, ip6, 16); r->dwReserved = 0; }
    return r;
}

static inline void append_rec_tracked(DNS_RECORD_ *&head, DNS_RECORD_ **&tail, DNS_RECORD_ *r,
                                      std::vector<DNS_RECORD_ *> *track, bool &tracked)
{
    append_rec(head, tail, r);
    if (!tracked && head && track) {
        track->push_back(head);
        tracked = true;
    }
}

void append_service_additional(DNS_RECORD_ *&head, DNS_RECORD_ **&tail, const reg_service &svc, DWORD ttl,
                               std::vector<DNS_RECORD_ *> *track = nullptr, bool *tracked = nullptr)
{
    bool dummy = false;
    bool &tr = tracked ? *tracked : dummy;
    append_rec_tracked(head, tail, make_srv_rec(svc.instance_name, svc.host_name, svc.priority, svc.weight, svc.port, ttl, 3), track, tr);
    append_rec_tracked(head, tail, make_txt_rec(svc.instance_name, service_txt_strings(svc), ttl, 3), track, tr);
    if (svc.has_eff_ip4) append_rec_tracked(head, tail, make_a_rec(svc.host_name, svc.eff_ip4, ttl, 3), track, tr);
    if (svc.has_eff_ip6) append_rec_tracked(head, tail, make_aaaa_rec(svc.host_name, svc.eff_ip6, ttl, 3), track, tr);
}

DNS_RECORD_ *build_browse_records_for_service(const reg_service &svc, const std::string &canon_browse, DWORD ttl,
                                              bool allow_meta = true, std::vector<DNS_RECORD_ *> *track = nullptr)
{
    DNS_RECORD_ *head = nullptr, **tail = &head;
    bool tracked = false;
    if (canon_browse == "_services._dns-sd._udp.local") {
        if (!allow_meta) return nullptr;
        append_rec_tracked(head, tail, make_ptr_rec("_services._dns-sd._udp.local", svc.service_type, ttl, 1), track, tracked);
        return head;
    }
    if (canon_browse != svc.canon_type) return nullptr;
    append_rec_tracked(head, tail, make_ptr_rec(svc.service_type, svc.instance_name, ttl, 1), track, tracked);
    if (ttl > 0) append_service_additional(head, tail, svc, ttl, track, &tracked);
    return head;
}

void append_query_records_for_service(DNS_RECORD_ *&head, DNS_RECORD_ **&tail, const reg_service &svc,
                                      const std::string &canon_qname, WORD qtype, DWORD ttl,
                                      bool include_addr, bool allow_meta,
                                      std::vector<DNS_RECORD_ *> *track, bool &tracked)
{
    if (qtype == T_PTR_ || qtype == T_ANY_) {
        if (canon_qname == "_services._dns-sd._udp.local") {
            if (allow_meta) append_rec_tracked(head, tail, make_ptr_rec("_services._dns-sd._udp.local", svc.service_type, ttl, 1), track, tracked);
        } else if (canon_qname == svc.canon_type) {
            append_rec_tracked(head, tail, make_ptr_rec(svc.service_type, svc.instance_name, ttl, 1), track, tracked);
            if (qtype == T_PTR_ && ttl > 0) append_service_additional(head, tail, svc, ttl, track, &tracked);
        }
    }
    if ((qtype == T_SRV_ || qtype == T_ANY_) && canon_qname == svc.canon_instance)
        append_rec_tracked(head, tail, make_srv_rec(svc.instance_name, svc.host_name, svc.priority, svc.weight, svc.port, ttl, 1), track, tracked);
    if ((qtype == T_TXT_ || qtype == T_ANY_) && canon_qname == svc.canon_instance)
        append_rec_tracked(head, tail, make_txt_rec(svc.instance_name, service_txt_strings(svc), ttl, 1), track, tracked);
    if (include_addr && ttl > 0 && (qtype == T_A_ || qtype == T_ANY_) && canon_qname == svc.canon_host && svc.has_eff_ip4)
        append_rec_tracked(head, tail, make_a_rec(svc.host_name, svc.eff_ip4, ttl, 1), track, tracked);
    if (include_addr && ttl > 0 && (qtype == T_AAAA_ || qtype == T_ANY_) && canon_qname == svc.canon_host && svc.has_eff_ip6)
        append_rec_tracked(head, tail, make_aaaa_rec(svc.host_name, svc.eff_ip6, ttl, 1), track, tracked);
}

DNS_RECORD_ *build_query_records_for_service(const reg_service &svc, const std::string &canon_qname, WORD qtype, DWORD ttl,
                                             bool include_addr = true, bool allow_meta = true, std::vector<DNS_RECORD_ *> *track = nullptr)
{
    DNS_RECORD_ *head = nullptr, **tail = &head;
    bool tracked = false;
    append_query_records_for_service(head, tail, svc, canon_qname, qtype, ttl, include_addr, allow_meta, track, tracked);
    return head;
}

/* ---- RFC 6762 mDNS wire packet encoder & strict bounds-checked decoder ---- */

void put16(std::vector<BYTE> &b, WORD v)
{
    b.push_back((BYTE)(v >> 8));
    b.push_back((BYTE)(v & 0xFF));
}

void put32(std::vector<BYTE> &b, DWORD v)
{
    b.push_back((BYTE)(v >> 24));
    b.push_back((BYTE)((v >> 16) & 0xFF));
    b.push_back((BYTE)((v >> 8) & 0xFF));
    b.push_back((BYTE)(v & 0xFF));
}

bool encode_wire_name(std::vector<BYTE> &out, const std::string &raw)
{
    std::string nm = strip_trailing_dot(raw);
    if (nm.empty()) return false;
    size_t start = out.size();
    if (nm != ".") {
        size_t a = 0;
        while (a <= nm.size()) {
            size_t e = nm.find('.', a);
            if (e == std::string::npos) e = nm.size();
            size_t llen = e - a;
            if (llen == 0 || llen > 63) { out.resize(start); return false; }
            out.push_back((BYTE)llen);
            out.insert(out.end(), nm.begin() + (long)a, nm.begin() + (long)e);
            if (e == nm.size()) break;
            a = e + 1;
        }
    }
    out.push_back(0);
    if (out.size() - start > 255) { out.resize(start); return false; }
    return true;
}

std::vector<BYTE> build_mdns_query_pkt(const std::string &qname, WORD qtype)
{
    std::vector<BYTE> pkt;
    pkt.reserve(64);
    put16(pkt, 0);     /* XID = 0 per RFC 6762 §18.1 */
    put16(pkt, 0);     /* Flags = standard query */
    put16(pkt, 1);     /* QDCOUNT = 1 */
    put16(pkt, 0);     /* ANCOUNT = 0 */
    put16(pkt, 0);     /* NSCOUNT = 0 */
    put16(pkt, 0);     /* ARCOUNT = 0 */
    if (!encode_wire_name(pkt, qname)) return {};
    put16(pkt, qtype);
    put16(pkt, 1);     /* QCLASS = IN (QM multicast response) */
    return pkt;
}

bool append_wire_rr(std::vector<BYTE> &pkt, const std::string &owner, WORD type, WORD cls, DWORD ttl, const std::vector<BYTE> &rdata)
{
    if (rdata.size() > 65535 || pkt.size() + rdata.size() + 300 > 8940) return false;
    size_t save = pkt.size();
    if (!encode_wire_name(pkt, owner)) return false;
    put16(pkt, type);
    put16(pkt, cls);
    put32(pkt, ttl);
    put16(pkt, (WORD)rdata.size());
    pkt.insert(pkt.end(), rdata.begin(), rdata.end());
    if (pkt.size() > 8940) { pkt.resize(save); return false; }
    return true;
}

std::vector<BYTE> build_mdns_response_pkt(const reg_service &svc, DWORD ttl, bool include_meta = true)
{
    std::vector<BYTE> pkt(12, 0);
    pkt[2] = 0x84; /* QR=1, AA=1 per RFC 6762 §18.4 */
    WORD ancount = 0;

    auto add_ptr = [&](const std::string &owner, const std::string &target) {
        std::vector<BYTE> rd;
        if (encode_wire_name(rd, target) && append_wire_rr(pkt, owner, T_PTR_, 0x0001, ttl, rd))
            ancount++;
    };
    add_ptr(svc.service_type, svc.instance_name);
    if (include_meta) add_ptr("_services._dns-sd._udp.local", svc.service_type);

    /* Unique records use the RFC 6762 §10.2 cache-flush bit (0x8001). */
    {
        std::vector<BYTE> rd;
        put16(rd, svc.priority);
        put16(rd, svc.weight);
        put16(rd, svc.port);
        if (encode_wire_name(rd, svc.host_name) && append_wire_rr(pkt, svc.instance_name, T_SRV_, 0x8001, ttl, rd))
            ancount++;
    }
    {
        std::vector<BYTE> rd;
        for (const std::string &s : service_txt_strings(svc)) {
            size_t n = s.size() > 255 ? 255 : s.size();
            if (rd.size() + 1 + n > 65535) break;
            rd.push_back((BYTE)n);
            rd.insert(rd.end(), s.begin(), s.begin() + (long)n);
        }
        if (append_wire_rr(pkt, svc.instance_name, T_TXT_, 0x8001, ttl, rd))
            ancount++;
    }
    /* RFC 6762 §10.1: never broadcast TTL=0 goodbye for shared host A/AAAA records on service deregister. */
    if (ttl > 0 && svc.has_eff_ip4) {
        std::vector<BYTE> rd(4);
        memcpy(rd.data(), &svc.eff_ip4, 4);
        if (append_wire_rr(pkt, svc.host_name, T_A_, 0x8001, ttl, rd))
            ancount++;
    }
    if (ttl > 0 && svc.has_eff_ip6) {
        std::vector<BYTE> rd(16);
        memcpy(rd.data(), svc.eff_ip6, 16);
        if (append_wire_rr(pkt, svc.host_name, T_AAAA_, 0x8001, ttl, rd))
            ancount++;
    }
    if (!ancount) return {};
    pkt[6] = (BYTE)(ancount >> 8);
    pkt[7] = (BYTE)(ancount & 0xFF);
    return pkt;
}

struct mdns_question {
    std::string name;
    std::string canon;
    WORD type = 0;
    bool unicast_resp = false;
};

struct mdns_rr {
    std::string owner;
    std::string canon_owner;
    std::string target;   /* PTR/CNAME/SRV target */
    std::vector<std::string> txts;
    DWORD ttl = 0;
    DWORD section = 1;
    DWORD ip4 = 0;
    WORD type = 0;
    WORD prio = 0, weight = 0, port = 0;
    BYTE ip6[16] = {};
};

struct parsed_mdns_pkt {
    bool is_response = false;
    std::vector<mdns_question> questions;
    std::vector<mdns_rr> rrs;
};

bool parse_mdns_packet(const BYTE *msg, size_t len, parsed_mdns_pkt &out)
{
    out = {};
    if (!msg || len < 12) return false;
    WORD flags = get16(msg + 2);
    /* RFC 6762 §18.3 & §18.11: ignore packets with non-zero OPCODE or non-zero RCODE. */
    if ((flags & 0x7800u) != 0 || (flags & 0x000Fu) != 0) return false;
    out.is_response = (flags & 0x8000u) != 0;

    unsigned qd = get16(msg + 4);
    unsigned counts[3] = { get16(msg + 6), get16(msg + 8), get16(msg + 10) };

    wire w{ msg, len };
    size_t p = 12;
    std::string name;
    for (unsigned i = 0; i < qd; i++) {
        int n = get_name(w, p, name);
        if (n < 0 || (size_t)n > len - p || len - p - (size_t)n < 4) return false;
        p += (size_t)n;
        WORD qtype = get16(msg + p);
        WORD qcls = get16(msg + p + 2);
        p += 4;
        if ((qcls & 0x7FFFu) == 1 || (qcls & 0x7FFFu) == 255) {
            mdns_question q;
            q.name = strip_trailing_dot(name);
            q.canon = canon_dns_name(q.name);
            q.type = qtype;
            q.unicast_resp = (qcls & 0x8000u) != 0;
            if (!tt::try_vec_grow(out.questions, out.questions.size() + 1u)) return false;
            out.questions.push_back(std::move(q));
        }
    }

    for (DWORD sec = 1; sec <= 3; sec++) {
        for (unsigned i = 0; i < counts[sec - 1]; i++) {
            int n = get_name(w, p, name);
            if (n < 0 || (size_t)n > len - p || len - p - (size_t)n < 10) return false;
            p += (size_t)n;
            WORD type = get16(msg + p);
            WORD cls = get16(msg + p + 2) & 0x7FFFu; /* strip RFC 6762 cache-flush bit */
            DWORD ttl = get32(msg + p + 4);
            unsigned rdlen = get16(msg + p + 8);
            p += 10;
            if (rdlen > len - p) return false;
            size_t rdoff = p;
            p += rdlen;
            if (cls != 1) continue;

            mdns_rr rr;
            rr.owner = strip_trailing_dot(name);
            rr.canon_owner = canon_dns_name(rr.owner);
            rr.type = type;
            rr.ttl = ttl;
            rr.section = sec;

            const wire rdw{ w.base, rdoff + rdlen };
            const BYTE *rd = msg + rdoff;
            bool ok = false;
            if (type == T_A_) {
                if (rdlen == 4) { memcpy(&rr.ip4, rd, 4); ok = true; }
            } else if (type == T_AAAA_) {
                if (rdlen == 16) { memcpy(rr.ip6, rd, 16); ok = true; }
            } else if (type == T_PTR_ || type == T_CNAME_) {
                std::string dn;
                if (rdlen >= 1) {
                    int used = get_name(rdw, rdoff, dn);
                    if (used >= 0 && (unsigned)used == rdlen) { rr.target = strip_trailing_dot(dn); ok = true; }
                }
            } else if (type == T_SRV_) {
                std::string dn;
                if (rdlen >= 7) {
                    int used = get_name(rdw, rdoff + 6, dn);
                    if (used >= 0 && (unsigned)used == rdlen - 6) {
                        rr.prio = get16(rd);
                        rr.weight = get16(rd + 2);
                        rr.port = get16(rd + 4);
                        rr.target = strip_trailing_dot(dn);
                        ok = true;
                    }
                }
            } else if (type == T_TXT_) {
                bool txt_ok = true;
                for (unsigned off = 0; off < rdlen; ) {
                    unsigned slen = rd[off];
                    if (slen > rdlen - off - 1) { txt_ok = false; break; }
                    if (!tt::try_vec_grow(rr.txts, rr.txts.size() + 1u)) return false;
                    rr.txts.emplace_back((const char *)rd + off + 1, slen);
                    off += 1 + slen;
                }
                ok = txt_ok;
            }
            if (ok) {
                if (!tt::try_vec_grow(out.rrs, out.rrs.size() + 1u)) return false;
                out.rrs.push_back(std::move(rr));
            }
        }
    }
    return true;
}

DNS_RECORD_ *rec_from_mdns_rr(const mdns_rr &rr, DWORD section_override)
{
    DWORD sec = section_override ? section_override : rr.section;
    switch (rr.type) {
    case T_PTR_:
        return make_ptr_rec(rr.owner, rr.target, rr.ttl, sec);
    case T_CNAME_:
        return make_cname_rec(rr.owner, rr.target, rr.ttl, sec);
    case T_SRV_:
        return make_srv_rec(rr.owner, rr.target, rr.prio, rr.weight, rr.port, rr.ttl, sec);
    case T_TXT_:
        return make_txt_rec(rr.owner, rr.txts, rr.ttl, sec);
    case T_A_:
        return make_a_rec(rr.owner, rr.ip4, rr.ttl, sec);
    case T_AAAA_:
        return make_aaaa_rec(rr.owner, rr.ip6, rr.ttl, sec);
    default:
        return nullptr;
    }
}

/* ---- DNS-SD / mDNS async operation state & synchronized callback dispatch ---- */

enum { SD_OP_PENDING = 0, SD_OP_DONE = 1, SD_OP_CANCELLED = 2 };

struct cached_rr {
    alignas(8) int64_t expires_ms = 0;
    mdns_rr rr;
};

struct browse_item {
    DWORD status = 0;
    DNS_RECORD_ *recs = nullptr;
};

struct browse_op {
    alignas(8) int64_t next_send_ms = 0;
    alignas(8) int64_t resend_ms = 1000;
    uint32_t token = 0;
    ULONG version = 1;
    DWORD if_index = 0;
    std::string query_name;
    std::string canon_qname;
    dns_svc_browse_cb cb_v1 = nullptr;
    dns_done_cb cb_v2 = nullptr;
    void *ctx = nullptr;
    std::deque<browse_item> queue;
    bool dispatching = false;
    bool cancelled = false;
    int refs = 1;
    browse_op *next_retired = nullptr;
};

struct mdns_query_op {
    alignas(8) ULONG64 query_options = 0;
    alignas(8) int64_t next_send_ms = 0;
    alignas(8) int64_t resend_ms = 1000;
    uint32_t token = 0;
    WORD qtype = 0;
    DWORD if_index = 0;
    std::string query_name;
    std::string canon_qname;
    mdns_query_cb cb = nullptr;
    void *ctx = nullptr;
    MDNS_QUERY_HANDLE_ *caller_handle = nullptr;
    std::deque<DNS_RECORD_ *> queue;
    bool dispatching = false;
    pid_t dispatch_tid = 0;
    bool cancelled = false;
    int refs = 1;
    mdns_query_op *next_retired = nullptr;
};

struct resolve_op {
    alignas(8) int64_t next_send_ms = 0;
    alignas(8) int64_t resend_ms = 1000;
    alignas(8) int64_t srv_fallback_ms = 0;
    uint32_t token = 0;
    DWORD if_index = 0;
    std::string query_name;
    std::string canon_qname;
    dns_svc_resolve_cb cb = nullptr;
    void *ctx = nullptr;
    int state = SD_OP_PENDING;
    bool queried_host = false;
    int refs = 1;
};

struct reg_op {
    uint32_t token = 0;
    reg_service svc;
    dns_svc_register_cb cb = nullptr;
    void *ctx = nullptr;
    int state = SD_OP_PENDING;
    int refs = 1;
};

struct dereg_op {
    dns_svc_register_cb cb = nullptr;
    void *ctx = nullptr;
    DNS_SERVICE_INSTANCE_ *inst = nullptr;
};

struct sent_pkt_sig {
    alignas(8) uint64_t hash = 0;
    alignas(8) int64_t expires_ms = 0;
    size_t len = 0;
};

pthread_mutex_t sd_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t  sd_cond = PTHREAD_COND_INITIALIZER;

uint32_t sd_next_seq = 1;
std::deque<uint32_t> sd_cancelled_tokens;
std::deque<uint32_t> sd_completed_tokens;
std::deque<sent_pkt_sig> sd_sent_resps;
constexpr size_t SD_TOKEN_RING_CAP = 512;
constexpr size_t SD_SENT_RING_CAP = 64;

uint64_t sd_pkt_hash(const BYTE *buf, size_t len)
{
    return tt_fnv1a_64(buf, len);
}

void sd_record_sent_resp(const std::vector<BYTE> &pkt)
{
    if (pkt.empty()) return;
    int64_t now = sd_now_ms();
    uint64_t h = sd_pkt_hash(pkt.data(), pkt.size());
    tt::SysvScopedLock l(sd_lock);
    while (!sd_sent_resps.empty() && sd_sent_resps.front().expires_ms <= now)
        sd_sent_resps.pop_front();
    if (sd_sent_resps.size() >= SD_SENT_RING_CAP) sd_sent_resps.pop_front();
    if (!tt::try_deque_push_ok(sd_sent_resps)) return;
    sd_sent_resps.push_back(sent_pkt_sig{ h, now + 5000, pkt.size() });
}

bool sd_is_own_sent_resp_locked(const BYTE *buf, size_t len, int64_t now)
{
    uint64_t h = sd_pkt_hash(buf, len);
    while (!sd_sent_resps.empty() && sd_sent_resps.front().expires_ms <= now)
        sd_sent_resps.pop_front();
    for (const sent_pkt_sig &s : sd_sent_resps)
        if (s.len == len && s.hash == h && s.expires_ms > now) return true;
    return false;
}

std::vector<reg_service> sd_reg_services;
std::vector<reg_op *> sd_active_regs;
std::vector<browse_op *> sd_active_browses;
std::vector<resolve_op *> sd_active_resolves;
std::vector<mdns_query_op *> sd_active_queries;
std::unordered_map<std::string, std::vector<cached_rr>> sd_remote_cache;
int64_t sd_remote_cache_min_exp_ms = INT64_MAX;
struct SdPinSet {
    std::vector<browse_op *> b;
    std::vector<mdns_query_op *> q;
    SdPinSet *next_retired = nullptr;
};
browse_op *sd_retired_browses = nullptr;
mdns_query_op *sd_retired_queries = nullptr;
SdPinSet *sd_retired_pin_sets = nullptr;
browse_op *sd_deferred_browses = nullptr;     /* deferred from retire hook while g_dns_custom_count > 0 */
mdns_query_op *sd_deferred_queries = nullptr;
uint32_t sd_has_retired = 0;
uint32_t sd_has_deferred = 0;

static void sd_drain_retired_hook();
TT_RETIRE_DRAIN_HOOK(g_dns_sd_drain_hook, sd_drain_retired_hook)

void sd_retire_browse_locked(browse_op *op)
{
    op->next_retired = sd_retired_browses;
    sd_retired_browses = op;
    __atomic_store_n(&sd_has_retired, 1u, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_dns_sd_drain_hook);
}
void sd_retire_query_locked(mdns_query_op *op)
{
    op->next_retired = sd_retired_queries;
    sd_retired_queries = op;
    __atomic_store_n(&sd_has_retired, 1u, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_dns_sd_drain_hook);
}
static void sd_repush_browses(void *p)
{
    auto *rem = static_cast<browse_op *>(p);
    if (!rem) return;
    browse_op *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(sd_lock);
        tail->next_retired = sd_retired_browses;
        sd_retired_browses = rem;
        __atomic_store_n(&sd_has_retired, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_dns_sd_drain_hook);
}
static void sd_repush_queries(void *p)
{
    auto *rem = static_cast<mdns_query_op *>(p);
    if (!rem) return;
    mdns_query_op *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(sd_lock);
        tail->next_retired = sd_retired_queries;
        sd_retired_queries = rem;
        __atomic_store_n(&sd_has_retired, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_dns_sd_drain_hook);
}
static void sd_repush_pin_sets(void *p)
{
    auto *rem = static_cast<SdPinSet *>(p);
    if (!rem) return;
    SdPinSet *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(sd_lock);
        tail->next_retired = sd_retired_pin_sets;
        sd_retired_pin_sets = rem;
        __atomic_store_n(&sd_has_retired, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_dns_sd_drain_hook);
}
static void sd_drain_retired_impl(bool allow_guest_free)
{
    if (__builtin_expect(!__atomic_load_n(&sd_has_retired, __ATOMIC_ACQUIRE) &&
                         (!allow_guest_free || !__atomic_load_n(&sd_has_deferred, __ATOMIC_ACQUIRE)), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        if (__atomic_load_n(&sd_has_retired, __ATOMIC_ACQUIRE))
            tt_retire_drain_mark(&g_dns_sd_drain_hook);
        return;
    }
    tt::UnwindUndo repush_bl(nullptr, sd_repush_browses, /*at_end=*/true);
    tt::UnwindUndo repush_ql(nullptr, sd_repush_queries, /*at_end=*/true);
    tt::UnwindUndo repush_pl(nullptr, sd_repush_pin_sets, /*at_end=*/true);
    browse_op *bl = nullptr;
    mdns_query_op *ql = nullptr;
    SdPinSet *pl = nullptr;
    {
        tt::SysvScopedLock l(sd_lock);
        bl = sd_retired_browses; sd_retired_browses = nullptr;
        ql = sd_retired_queries; sd_retired_queries = nullptr;
        pl = sd_retired_pin_sets; sd_retired_pin_sets = nullptr;
        __atomic_store_n(&sd_has_retired, 0u, __ATOMIC_RELEASE);
        if (allow_guest_free) {
            if (sd_deferred_browses) {
                browse_op *tail = sd_deferred_browses;
                while (tail->next_retired) tail = tail->next_retired;
                tail->next_retired = bl;
                bl = sd_deferred_browses;
                sd_deferred_browses = nullptr;
            }
            if (sd_deferred_queries) {
                mdns_query_op *tail = sd_deferred_queries;
                while (tail->next_retired) tail = tail->next_retired;
                tail->next_retired = ql;
                ql = sd_deferred_queries;
                sd_deferred_queries = nullptr;
            }
            __atomic_store_n(&sd_has_deferred, 0u, __ATOMIC_RELEASE);
        }
        repush_bl.held(bl);
        repush_ql.held(ql);
        repush_pl.held(pl);
    }
    while (pl) {
        SdPinSet *cur = pl;
        {
            tt::NoStop ns;
            pl = cur->next_retired;
            repush_pl.held(pl);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush_pl.end();
    while (bl) {
        browse_op *cur = bl;
        if (!allow_guest_free && !cur->queue.empty() && g_dns_custom_count.load(std::memory_order_acquire) != 0) {
            tt::SysvScopedLock l(sd_lock);
            bl = cur->next_retired;
            repush_bl.held(bl);
            cur->next_retired = sd_deferred_browses;
            sd_deferred_browses = cur;
            __atomic_store_n(&sd_has_deferred, 1u, __ATOMIC_RELEASE);
            continue;
        }
        while (!cur->queue.empty()) {
            DNS_RECORD_ *recs;
            {
                tt::NoStop ns;
                recs = cur->queue.front().recs;
                cur->queue.pop_front();
            }
            if (recs) free_list(recs);
        }
        {
            tt::NoStop ns;
            bl = cur->next_retired;
            repush_bl.held(bl);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush_bl.end();
    while (ql) {
        mdns_query_op *cur = ql;
        if (!allow_guest_free && !cur->queue.empty() && g_dns_custom_count.load(std::memory_order_acquire) != 0) {
            tt::SysvScopedLock l(sd_lock);
            ql = cur->next_retired;
            repush_ql.held(ql);
            cur->next_retired = sd_deferred_queries;
            sd_deferred_queries = cur;
            __atomic_store_n(&sd_has_deferred, 1u, __ATOMIC_RELEASE);
            continue;
        }
        while (!cur->queue.empty()) {
            DNS_RECORD_ *recs;
            {
                tt::NoStop ns;
                recs = cur->queue.front();
                cur->queue.pop_front();
            }
            if (recs) free_list(recs);
        }
        {
            tt::NoStop ns;
            ql = cur->next_retired;
            repush_ql.held(ql);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush_ql.end();
}
static void sd_drain_retired_hook() { sd_drain_retired_impl(false); }

int sd_wakeup_fd = -1;
int sd_sock4 = -1;
int sd_sock6 = -1;
int sd_pump_state = 0; /* 0 = stopped, 1 = starting, 2 = running */
pid_t sd_pump_starter_tid = 0;

static tt::FiberVal<void *> sd_in_cb_op;

bool decode_cancel_token(const DNS_SERVICE_CANCEL_ *pCancelHandle, uint32_t expected_tag, uint32_t &tok)
{
    if (!pCancelHandle || !tt_mem_readable(pCancelHandle, sizeof *pCancelHandle)) return false;
    void *raw = nullptr;
    memcpy(&raw, &pCancelHandle->reserved, sizeof raw);
    uintptr_t v = (uintptr_t)raw;
    if (!v) return false;
#if TT_64
    if (v > 0xFFFFFFFFu) return false;
#endif
    tok = (uint32_t)v;
    return (tok >> 28) == expected_tag;
}

uint32_t sd_alloc_token_locked(uint32_t tag)
{
    uint32_t seq = sd_next_seq++;
    if (sd_next_seq >= 0x0FFFFFFFu) sd_next_seq = 1;
    return (tag << 28) | (seq & 0x0FFFFFFFu);
}

uint32_t sd_token_tag(uint32_t tok) { return tok >> 28; }

void sd_ring_add_locked(std::deque<uint32_t> &ring, uint32_t tok)
{
    if (!tok) return;
    for (uint32_t v : ring) if (v == tok) return;
    if (ring.size() >= SD_TOKEN_RING_CAP) ring.pop_front();
    if (!tt::try_deque_push_ok(ring)) return;
    ring.push_back(tok);
}

bool sd_ring_has_locked(const std::deque<uint32_t> &ring, uint32_t tok)
{
    for (uint32_t v : ring) if (v == tok) return true;
    return false;
}

bool sd_ring_take_locked(std::deque<uint32_t> &ring, uint32_t tok)
{
    for (auto it = ring.begin(); it != ring.end(); ++it) {
        if (*it == tok) { ring.erase(it); return true; }
    }
    return false;
}

void sd_free_trash(std::vector<DNS_RECORD_ *> &trash)
{
    for (DNS_RECORD_ *r : trash) free_list(r);
    trash.clear();
    sd_drain_retired();
}

void sd_unref_browse_locked(browse_op *op, std::vector<DNS_RECORD_ *> &trash)
{
    if (--op->refs == 0) {
        while (!op->queue.empty()) {
            if (op->queue.front().recs) {
                if (!tt::try_vec_grow(trash, trash.size() + 1u)) {
                    sd_retire_browse_locked(op);
                    return;
                }
                trash.push_back(op->queue.front().recs);
            }
            op->queue.pop_front();
        }
        delete op;
    }
}

void sd_unref_query_locked(mdns_query_op *op, std::vector<DNS_RECORD_ *> &trash)
{
    if (--op->refs == 0) {
        while (!op->queue.empty()) {
            if (op->queue.front()) {
                if (!tt::try_vec_grow(trash, trash.size() + 1u)) {
                    sd_retire_query_locked(op);
                    return;
                }
                trash.push_back(op->queue.front());
            }
            op->queue.pop_front();
        }
        delete op;
    }
}

void sd_unref_resolve_locked(resolve_op *op)
{
    if (--op->refs == 0) delete op;
}

void sd_unref_reg_locked(reg_op *op)
{
    if (--op->refs == 0) delete op;
}

void sd_wake_pump()
{
    int fd = __atomic_load_n(&sd_wakeup_fd, __ATOMIC_ACQUIRE);
    if (fd >= 0) {
        uint64_t one = 1;
        ssize_t r;
        do { r = write(fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
    }
}

int open_mdns_sock4()
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    uint16_t test_port = test_mdns_loopback_port();
    sockaddr_in sa = {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(test_port ? test_port : 5353);
    sa.sin_addr.s_addr = test_port ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    if (bind(fd, (const sockaddr *)&sa, sizeof sa) < 0) {
        sa.sin_port = 0;
        if (bind(fd, (const sockaddr *)&sa, sizeof sa) < 0) {
            TT_TRACE("dnsapi: mDNS IPv4 bind failed errno=%d\n", errno);
            close(fd);
            return -1;
        }
    }
    if (test_port) return fd;
    unsigned char ttl = 255, loop = 1;
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    ip_mreq mreq = {};
    inet_pton(AF_INET, "224.0.0.251", &mreq.imr_multiaddr);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof mreq) < 0) {
        /* Fallback to loopback multicast interface when no non-loopback route exists (e.g. isolated netns). */
        mreq.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
        if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof mreq) == 0) {
            in_addr lo{}; lo.s_addr = htonl(INADDR_LOOPBACK);
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof lo);
        } else {
            TT_TRACE("dnsapi: mDNS IPv4 multicast join unavailable errno=%d\n", errno);
        }
    }
    return fd;
}

int open_mdns_sock6()
{
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    sockaddr_in6 sa = {};
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(5353);
    sa.sin6_addr = in6addr_any;
    if (bind(fd, (const sockaddr *)&sa, sizeof sa) < 0) {
        sa.sin6_port = 0;
        if (bind(fd, (const sockaddr *)&sa, sizeof sa) < 0) {
            TT_TRACE("dnsapi: mDNS IPv6 bind failed errno=%d\n", errno);
            close(fd);
            return -1;
        }
    }
    int hops = 255, loop = 1;
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof hops);
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof loop);
    ipv6_mreq mreq = {};
    inet_pton(AF_INET6, "ff02::fb", &mreq.ipv6mr_multiaddr);
    mreq.ipv6mr_interface = 0;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof mreq) < 0)
        TT_TRACE("dnsapi: mDNS IPv6 multicast join unavailable errno=%d\n", errno);
    return fd;
}

ssize_t sendto_eintr(int fd, const void *buf, size_t len, int flags, const sockaddr *dst, socklen_t dlen)
{
    ssize_t r;
    do { r = sendto(fd, buf, len, flags, dst, dlen); } while (r < 0 && errno == EINTR);
    return r;
}

ssize_t recvfrom_eintr(int fd, void *buf, size_t len, int flags, sockaddr *src, socklen_t *slen)
{
    ssize_t r;
    socklen_t cap = slen ? *slen : 0;
    do {
        if (slen) *slen = cap;
        r = recvfrom(fd, buf, len, flags, src, slen);
    } while (r < 0 && errno == EINTR);
    return r;
}

void mdns_send_multicast(const std::vector<BYTE> &pkt)
{
    if (pkt.empty()) return;
    int s4 = __atomic_load_n(&sd_sock4, __ATOMIC_ACQUIRE);
    int s6 = __atomic_load_n(&sd_sock6, __ATOMIC_ACQUIRE);
    uint16_t test_port = test_mdns_loopback_port();
    if (s4 >= 0) {
        sockaddr_in dst = {};
        dst.sin_family = AF_INET;
        if (test_port) {
            dst.sin_port = htons(test_port);
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        } else {
            dst.sin_port = htons(5353);
            inet_pton(AF_INET, "224.0.0.251", &dst.sin_addr);
        }
        (void)sendto_eintr(s4, pkt.data(), pkt.size(), MSG_DONTWAIT, (const sockaddr *)&dst, sizeof dst);
    }
    if (!test_port && s6 >= 0) {
        sockaddr_in6 dst = {};
        dst.sin6_family = AF_INET6;
        dst.sin6_port = htons(5353);
        inet_pton(AF_INET6, "ff02::fb", &dst.sin6_addr);
        (void)sendto_eintr(s6, pkt.data(), pkt.size(), MSG_DONTWAIT, (const sockaddr *)&dst, sizeof dst);
    }
}

bool mdns_resolve_local_name(const char *name, bool want_v4, bool want_v6, bool allow_wire,
                             std::vector<DWORD> &v4_out, std::vector<std::array<BYTE, 16>> &v6_out)
{
    v4_out.clear();
    v6_out.clear();
    if (!name || !*name) return false;
    std::string norm;
    if (!normalize_wire_name(name, norm, false)) return false;
    std::string canon = canon_dns_name(norm);

    auto add_v4 = [&](DWORD ip) {
        for (DWORD x : v4_out) if (x == ip) return;
        v4_out.push_back(ip);
    };
    auto add_v6 = [&](const BYTE b[16]) {
        for (const auto &x : v6_out) if (memcmp(x.data(), b, 16) == 0) return;
        std::array<BYTE, 16> a{};
        memcpy(a.data(), b, 16);
        v6_out.push_back(a);
    };

    /* 1. Local registered services and non-expired mDNS cache (zero network I/O). */
    int64_t now = sd_now_ms();
    {
        tt::SysvScopedLock l(sd_lock);
        for (const reg_service &svc : sd_reg_services) {
            if (svc.canon_host != canon) continue;
            if (want_v4 && svc.has_eff_ip4) add_v4(svc.eff_ip4);
            if (want_v6 && svc.has_eff_ip6) add_v6(svc.eff_ip6);
        }
        if (auto it = sd_remote_cache.find(canon); it != sd_remote_cache.end()) {
            for (const cached_rr &c : it->second) {
                if (c.expires_ms <= now) continue;
                if (want_v4 && c.rr.type == T_A_) add_v4(c.rr.ip4);
                if (want_v6 && c.rr.type == T_AAAA_) add_v6(c.rr.ip6);
            }
        }
    }
    if (!v4_out.empty() || !v6_out.empty()) return true;

    /* 2. Local machine's own <hostname>.local address. */
    std::string local_host = default_local_host();
    if (canon == canon_dns_name(local_host)) {
        bool ok4 = false, ok6 = false;
        DWORD ip4 = 0;
        BYTE ip6[16] = {};
        default_local_addrs(0, ok4, ip4, ok6, ip6);
        if (want_v4 && ok4) add_v4(ip4);
        if (want_v6 && ok6) add_v6(ip6);
        if (!v4_out.empty() || !v6_out.empty()) return true;
    }

    if (!allow_wire) return false;

    /* 3. Bounded short non-blocking one-shot mDNS UDP query (0 delay if unreachable). */
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return false;
    uint16_t test_port = test_mdns_loopback_port();
    sockaddr_in dst = {};
    dst.sin_family = AF_INET;
    if (test_port) {
        dst.sin_port = htons(test_port);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        dst.sin_port = htons(5353);
        inet_pton(AF_INET, "224.0.0.251", &dst.sin_addr);
        unsigned char ttl = 255, loop = 1;
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    }
    bool sent = false;
    auto send_q = [&](WORD qt) {
        std::vector<BYTE> q = build_mdns_query_pkt(norm, qt);
        if (q.size() >= 12) {
            /* Request unicast response (QU bit) so ephemeral-port reply arrives directly on fd. */
            q[q.size() - 2] |= 0x80u;
            if (sendto_eintr(fd, q.data(), q.size(), MSG_DONTWAIT, (const sockaddr *)&dst, sizeof dst) > 0)
                sent = true;
        }
    };
    if (want_v4) send_q(T_A_);
    if (want_v6) send_q(T_AAAA_);
    if (!sent) {
        close(fd);
        return false;
    }

    int64_t deadline = sd_now_ms() + 150;
    constexpr size_t kMdnsRxBuf = 4096;
    std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[kMdnsRxBuf]);
    if (!buf) {
        close(fd);
        return false;
    }
    while (v4_out.empty() && v6_out.empty()) {
        int64_t rem = deadline - sd_now_ms();
        if (rem <= 0) break;
        pollfd pfd{ fd, POLLIN, 0 };
        int pr = tt_poll_eintr(&pfd, 1, (int)rem);
        if (pr <= 0 || !(pfd.revents & POLLIN)) break;
        for (;;) {
            ssize_t n = recvfrom_eintr(fd, buf.get(), kMdnsRxBuf, MSG_DONTWAIT, nullptr, nullptr);
            if (n <= 0) break;
            parsed_mdns_pkt pkt;
            if (!parse_mdns_packet(buf.get(), (size_t)n, pkt) || !pkt.is_response) {
                if (sd_now_ms() >= deadline) break;
                continue;
            }
            int64_t rx_now = sd_now_ms();
            for (const mdns_rr &rr : pkt.rrs) {
                if (rr.canon_owner != canon || rr.ttl == 0) continue;
                if (want_v4 && rr.type == T_A_) add_v4(rr.ip4);
                if (want_v6 && rr.type == T_AAAA_) add_v6(rr.ip6);
            }
            if (!v4_out.empty() || !v6_out.empty()) {
                tt::SysvScopedLock l(sd_lock);
                for (const mdns_rr &rr : pkt.rrs)
                    if (rr.canon_owner == canon) update_remote_cache_locked(rr, rx_now);
            }
            if (rx_now >= deadline) break;
        }
    }
    close(fd);
    return !v4_out.empty() || !v6_out.empty();
}

/* ---- Per-operation serialized Windows callback workers ---- */

void unwind_browse_end(void *p)
{
    browse_op *op = (browse_op *)p;
    if (!op) return;
    tt_mutex_lock_plain(&sd_lock);
    op->dispatching = false;
    pthread_cond_broadcast(&sd_cond);
    if (--op->refs == 0) sd_retire_browse_locked(op);
    tt_mutex_unlock_plain(&sd_lock);
}

void unwind_browse_seh_drain(void *p)
{
    browse_op *op = (browse_op *)p;
    if (!op) return;
    for (;;) {
        DNS_RECORD_ *batch[32];
        size_t n = 0;
        bool more = false;
        {
            tt::SysvScopedLock l(sd_lock);
            while (!op->queue.empty() && n < 32) {
                if (op->queue.front().recs) batch[n++] = op->queue.front().recs;
                op->queue.pop_front();
            }
            more = !op->queue.empty();
        }
        for (size_t i = 0; i < n; i++) free_list(batch[i]);
        if (!more) break;
    }
    sd_drain_retired();
}

void unwind_browse_unref_only(void *p)
{
    browse_op *op = (browse_op *)p;
    if (!op) return;
    tt_mutex_lock_plain(&sd_lock);
    if (--op->refs == 0) sd_retire_browse_locked(op);
    tt_mutex_unlock_plain(&sd_lock);
}

WINAPI DWORD browse_worker_thread(void *p)
{
    browse_op *op = (browse_op *)p;
    tt::UnwindUndo u_end(op, unwind_browse_end, /*at_end=*/true);
    tt::UnwindUndo u_drain(op, unwind_browse_seh_drain, /*at_end=*/false);
    for (;;) {
        browse_item item;
        ULONG ver = 1;
        dns_svc_browse_cb cb1 = nullptr;
        dns_done_cb cb2 = nullptr;
        void *ctx = nullptr;
        std::vector<DNS_RECORD_ *> trash;
        bool done = false;
        {
            tt::SysvScopedLock l(sd_lock);
            if (op->queue.empty()) {
                op->dispatching = false;
                pthread_cond_broadcast(&sd_cond);
                sd_unref_browse_locked(op, trash);
                u_drain.end();
                u_end.end();
                done = true;
            } else {
                item = op->queue.front();
                op->queue.pop_front();
                ver = op->version;
                cb1 = op->cb_v1;
                cb2 = op->cb_v2;
                ctx = op->ctx;
            }
        }
        sd_free_trash(trash);
        if (done) return 0;
        void *prev = nullptr;
        tt::UnwindUndo u_cb([&]() { return prev = sd_in_cb_op.get(); }, [](void *x) { sd_in_cb_op.set(x); }, /*at_end=*/false);
        sd_in_cb_op.set(op);
        if (ver == DNS_QUERY_REQUEST_VERSION2_) {
            if (cb2 && tt_code_callable((const void *)cb2)) {
                DNS_QUERY_RESULT_ qr = {};
                qr.Version = DNS_QUERY_RESULTS_VERSION1_;
                qr.QueryStatus = (LONG)item.status;
                qr.QueryOptions = 0;
                qr.pQueryRecords = item.recs;
                qr.Reserved = nullptr;
                tt::AppCall app;
                cb2(ctx, &qr);
            } else {
                free_list(item.recs);
            }
        } else {
            if (cb1 && tt_code_callable((const void *)cb1)) {
                tt::AppCall app;
                cb1(item.status, ctx, item.recs);
            } else {
                free_list(item.recs);
            }
        }
        u_cb.end();
        sd_in_cb_op.set(prev);
    }
}

void enqueue_browse_locked(browse_op *op, DWORD status, DNS_RECORD_ *recs, std::vector<browse_op *> &to_spawn, std::vector<DNS_RECORD_ *> &trash)
{
    if ((!op->dispatching && !tt::try_vec_grow(to_spawn, to_spawn.size() + 1)) ||
        !tt::try_deque_push_ok(op->queue)) {
        if (recs && tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(recs);
        return;
    }
    op->queue.push_back(browse_item{ status, recs });
    if (!op->dispatching) {
        op->dispatching = true;
        op->refs++;
        to_spawn.push_back(op);
    }
}

void launch_browse_workers(const std::vector<browse_op *> &list)
{
    for (browse_op *op : list) {
        if (!spawn(browse_worker_thread, op)) {
            std::vector<DNS_RECORD_ *> trash;
            {
                tt::SysvScopedLock l(sd_lock);
                op->dispatching = false;
                pthread_cond_broadcast(&sd_cond);
                sd_unref_browse_locked(op, trash);
            }
            sd_free_trash(trash);
        }
    }
}

void unwind_query_end(void *p)
{
    mdns_query_op *op = (mdns_query_op *)p;
    if (!op) return;
    tt_mutex_lock_plain(&sd_lock);
    op->dispatching = false;
    op->dispatch_tid = 0;
    pthread_cond_broadcast(&sd_cond);
    if (--op->refs == 0) sd_retire_query_locked(op);
    tt_mutex_unlock_plain(&sd_lock);
}

void unwind_query_seh_drain(void *p)
{
    mdns_query_op *op = (mdns_query_op *)p;
    if (!op) return;
    for (;;) {
        DNS_RECORD_ *batch[32];
        size_t n = 0;
        bool more = false;
        {
            tt::SysvScopedLock l(sd_lock);
            while (!op->queue.empty() && n < 32) {
                if (op->queue.front()) batch[n++] = op->queue.front();
                op->queue.pop_front();
            }
            more = !op->queue.empty();
        }
        for (size_t i = 0; i < n; i++) free_list(batch[i]);
        if (!more) break;
    }
    sd_drain_retired();
}

void unwind_query_unref_only(void *p)
{
    mdns_query_op *op = (mdns_query_op *)p;
    if (!op) return;
    tt_mutex_lock_plain(&sd_lock);
    if (--op->refs == 0) sd_retire_query_locked(op);
    tt_mutex_unlock_plain(&sd_lock);
}

WINAPI DWORD mdns_query_worker_thread(void *p)
{
    mdns_query_op *op = (mdns_query_op *)p;
    tt::UnwindUndo u_end(op, unwind_query_end, /*at_end=*/true);
    tt::UnwindUndo u_drain(op, unwind_query_seh_drain, /*at_end=*/false);
    for (;;) {
        DNS_RECORD_ *recs = nullptr;
        mdns_query_cb cb = nullptr;
        void *ctx = nullptr;
        MDNS_QUERY_HANDLE_ *h = nullptr;
        ULONG64 opts = 0;
        std::vector<DNS_RECORD_ *> trash;
        bool done = false;
        {
            tt::SysvScopedLock l(sd_lock);
            op->dispatch_tid = tt_current()->tid;
            if (op->cancelled || op->queue.empty()) {
                while (!op->queue.empty()) {
                    if (op->queue.front()) {
                        if (!tt::try_vec_grow(trash, trash.size() + 1u)) break;
                        trash.push_back(op->queue.front());
                    }
                    op->queue.pop_front();
                }
                op->dispatching = false;
                op->dispatch_tid = 0;
                pthread_cond_broadcast(&sd_cond);
                sd_unref_query_locked(op, trash);
                u_drain.end();
                u_end.end();
                done = true;
            } else {
                recs = op->queue.front();
                op->queue.pop_front();
                cb = op->cb;
                ctx = op->ctx;
                h = op->caller_handle;
                opts = op->query_options;
            }
        }
        sd_free_trash(trash);
        if (done) return 0;
        void *prev = nullptr;
        tt::UnwindUndo u_cb([&]() { return prev = sd_in_cb_op.get(); }, [](void *x) { sd_in_cb_op.set(x); }, /*at_end=*/false);
        sd_in_cb_op.set(op);
        if (cb && tt_code_callable((const void *)cb)) {
            tt::GuestScratch<DNS_QUERY_RESULT_> qr;
            if (qr) {
                tt::UnwindUndo qr_u(qr.heap ? (void *)qr.get() : nullptr, tt_heap_free);
                qr->Version = DNS_QUERY_RESULTS_VERSION1_;
                qr->QueryStatus = 0;
                qr->QueryOptions = opts;
                qr->pQueryRecords = recs;
                qr->Reserved = nullptr;
                tt::AppCall app;
                cb(ctx, h, qr.get());
            } else {
                free_list(recs);
            }
        } else {
            free_list(recs);
        }
        u_cb.end();
        sd_in_cb_op.set(prev);
    }
}

void enqueue_query_locked(mdns_query_op *op, DNS_RECORD_ *recs, std::vector<mdns_query_op *> &to_spawn, std::vector<DNS_RECORD_ *> &trash)
{
    if (!recs || op->cancelled) { if (recs && tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(recs); return; }
    if ((!op->dispatching && !tt::try_vec_grow(to_spawn, to_spawn.size() + 1)) ||
        !tt::try_deque_push_ok(op->queue)) {
        if (tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(recs);
        return;
    }
    op->queue.push_back(recs);
    if (!op->dispatching) {
        op->dispatching = true;
        op->refs++;
        to_spawn.push_back(op);
    }
}

void launch_query_workers(const std::vector<mdns_query_op *> &list)
{
    for (mdns_query_op *op : list) {
        if (!spawn(mdns_query_worker_thread, op)) {
            std::vector<DNS_RECORD_ *> trash;
            {
                tt::SysvScopedLock l(sd_lock);
                op->dispatching = false;
                op->dispatch_tid = 0;
                pthread_cond_broadcast(&sd_cond);
                sd_unref_query_locked(op, trash);
            }
            sd_free_trash(trash);
        }
    }
}

struct resolve_delivery {
    dns_svc_resolve_cb cb = nullptr;
    void *ctx = nullptr;
    DWORD status = 0;
    DNS_SERVICE_INSTANCE_ *inst = nullptr;
};

/* Heap-owned split unwind helpers for off-lock new_record building:
 *  - SdPinSet (at_end=true): strictly host-only (tt_mutex_lock_plain only, no guest calls / ScopedLock).
 *  - SdBuiltSet (at_end=false): runs on SEH unwind at tt_nosuspend == 0 to free records/instances. */
void unwind_sd_pin_set(void *p)
{
    auto *ps = (SdPinSet *)p;
    if (!ps) return;
    tt_mutex_lock_plain(&sd_lock);
    for (browse_op *&op : ps->b) {
        if (--op->refs == 0) sd_retire_browse_locked(op);
        op = nullptr;
    }
    for (mdns_query_op *&op : ps->q) {
        if (--op->refs == 0) sd_retire_query_locked(op);
        op = nullptr;
    }
    ps->next_retired = sd_retired_pin_sets;
    sd_retired_pin_sets = ps;
    __atomic_store_n(&sd_has_retired, 1u, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_dns_sd_drain_hook);
    tt_mutex_unlock_plain(&sd_lock);
}

struct SdBuiltSet {
    std::vector<DNS_RECORD_ *> recs;
    DNS_SERVICE_INSTANCE_ *inst = nullptr;
    std::vector<resolve_delivery *> resolves;
};
void unwind_sd_built_set(void *p)
{
    auto *bs = (SdBuiltSet *)p;
    if (!bs) return;
    sd_free_trash(bs->recs);
    if (bs->inst) tt_DnsServiceFreeInstance(bs->inst);
    for (resolve_delivery *d : bs->resolves) {
        if (d) { tt_DnsServiceFreeInstance(d->inst); delete d; }
    }
    delete bs;
}

WINAPI DWORD resolve_cb_thread(void *p)
{
    resolve_delivery *d = (resolve_delivery *)p;
    dns_svc_resolve_cb cb = d->cb;
    void *ctx = d->ctx;
    DWORD status = d->status;
    DNS_SERVICE_INSTANCE_ *inst = d->inst;
    delete d;
    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(status, ctx, inst); }
    else if (inst) tt_DnsServiceFreeInstance(inst);
    return 0;
}

void dispatch_resolve_delivery(resolve_delivery *d)
{
    if (!spawn(resolve_cb_thread, d)) {
        tt_DnsServiceFreeInstance(d->inst);
        delete d;
    }
}

DNS_SERVICE_INSTANCE_ *build_instance_from_cache_locked(const std::string &canon_inst, const std::string &orig_name, DWORD if_idx, int64_t now, bool require_addr, std::string *missing_host)
{
    const mdns_rr *srv = nullptr;
    const mdns_rr *txt = nullptr;
    if (auto it = sd_remote_cache.find(canon_inst); it != sd_remote_cache.end()) {
        for (const cached_rr &c : it->second) {
            if (c.expires_ms <= now) continue;
            if (c.rr.type == T_SRV_) srv = &c.rr;
            else if (c.rr.type == T_TXT_) txt = &c.rr;
        }
    }
    if (!srv) return nullptr;

    std::string canon_host = canon_dns_name(srv->target);
    const mdns_rr *rec_a = nullptr;
    const mdns_rr *rec_aaaa = nullptr;
    if (auto it = sd_remote_cache.find(canon_host); it != sd_remote_cache.end()) {
        for (const cached_rr &c : it->second) {
            if (c.expires_ms <= now) continue;
            if (c.rr.type == T_A_ && !rec_a) rec_a = &c.rr;
            else if (c.rr.type == T_AAAA_ && !rec_aaaa) rec_aaaa = &c.rr;
        }
    }
    if (require_addr && !rec_a && !rec_aaaa) {
        if (missing_host) *missing_host = srv->target;
        return nullptr;
    }

    reg_service svc;
    const std::string &inst_src = srv->owner.empty() ? orig_name : srv->owner;
    if (!tt::try_str_reserve(svc.instance_name, inst_src.size()) ||
        !tt::try_str_reserve(svc.canon_instance, canon_inst.size()) ||
        !tt::try_str_reserve(svc.host_name, srv->target.size()) ||
        !tt::try_str_reserve(svc.canon_host, canon_host.size()))
        return nullptr;
    svc.instance_name = inst_src;
    svc.canon_instance = canon_inst;
    svc.host_name = srv->target;
    svc.canon_host = canon_host;
    svc.port = srv->port;
    svc.priority = srv->prio;
    svc.weight = srv->weight;
    svc.if_index = if_idx;
    if (rec_a) { svc.has_ip4 = svc.has_eff_ip4 = true; svc.ip4 = svc.eff_ip4 = rec_a->ip4; }
    if (rec_aaaa) { svc.has_ip6 = svc.has_eff_ip6 = true; memcpy(svc.ip6, rec_aaaa->ip6, 16); memcpy(svc.eff_ip6, rec_aaaa->ip6, 16); }
    if (txt) {
        if (!tt::try_vec_grow(svc.props, txt->txts.size())) return nullptr;
        for (const std::string &s : txt->txts) {
            if (s.empty()) continue;
            sd_prop prop;
            size_t eq = s.find('=');
            if (eq == std::string::npos) {
                if (!tt::try_str_reserve(prop.key, s.size())) return nullptr;
                prop.key = s;
            } else {
                size_t vlen = s.size() - (eq + 1);
                if (!tt::try_str_reserve(prop.key, eq) ||
                    !tt::try_str_reserve(prop.val, vlen))
                    return nullptr;
                prop.key.assign(s.data(), eq);
                prop.has_val = true;
                prop.val.assign(s.data() + eq + 1, vlen);
            }
            svc.props.push_back(std::move(prop));
        }
    }
    return instance_from_service(svc, false);
}

void sd_remote_cache_sweep_locked(int64_t now)
{
    int64_t next_min = INT64_MAX;
    for (auto it = sd_remote_cache.begin(); it != sd_remote_cache.end(); ) {
        auto &v = it->second;
        size_t cw = 0;
        for (size_t i = 0; i < v.size(); i++) {
            if (v[i].expires_ms > now) {
                if (v[i].expires_ms < next_min) next_min = v[i].expires_ms;
                if (cw != i) v[cw] = std::move(v[i]);
                cw++;
            }
        }
        v.erase(v.begin() + (ptrdiff_t)cw, v.end());
        if (v.empty()) it = sd_remote_cache.erase(it);
        else ++it;
    }
    sd_remote_cache_min_exp_ms = next_min;
}

void update_remote_cache_locked(const mdns_rr &rr, int64_t now)
{
    if (now >= sd_remote_cache_min_exp_ms)
        sd_remote_cache_sweep_locked(now);
    auto matches_key = [&](const mdns_rr &a, const mdns_rr &b) {
        if (a.type != b.type || a.canon_owner != b.canon_owner) return false;
        if (a.type == T_PTR_) return canon_dns_name(a.target) == canon_dns_name(b.target);
        if (a.type == T_A_) return a.ip4 == b.ip4;
        if (a.type == T_AAAA_) return memcmp(a.ip6, b.ip6, 16) == 0;
        return true; /* SRV, TXT are unique per owner */
    };
    auto it = sd_remote_cache.find(rr.canon_owner);
    if (it != sd_remote_cache.end()) {
        auto &v = it->second;
        size_t cw = 0;
        for (size_t i = 0; i < v.size(); i++) {
            if (v[i].expires_ms > now && !matches_key(v[i].rr, rr)) {
                if (cw != i) v[cw] = std::move(v[i]);
                cw++;
            }
        }
        v.erase(v.begin() + (ptrdiff_t)cw, v.end());
        if (rr.ttl == 0) {
            if (v.empty()) sd_remote_cache.erase(it);
            return; /* TTL=0 goodbye removes record from cache */
        }
    } else if (rr.ttl == 0) {
        return;
    }
    size_t rr_bytes = rr.owner.size() + rr.canon_owner.size() + rr.target.size() +
                      rr.txts.size() * sizeof(std::string) + 128u;
    for (const std::string &t : rr.txts) {
        if (__builtin_add_overflow(rr_bytes, t.size() + 32u, &rr_bytes)) return;
    }
    if (it == sd_remote_cache.end()) {
        if (!tt::try_hash_insert_probe(sd_remote_cache, rr.canon_owner.size() + 64u)) return;
        it = sd_remote_cache.emplace(rr.canon_owner, std::vector<cached_rr>()).first;
    }
    if (!tt::try_vec_grow(it->second, it->second.size() + 1u) || !tt::try_alloc_probe(rr_bytes)) {
        if (it->second.empty()) sd_remote_cache.erase(it);
        return;
    }
    int64_t ttl_ms = (int64_t)(rr.ttl > 7200 ? 7200 : rr.ttl) * 1000;
    int64_t exp = now + ttl_ms;
    it->second.push_back(cached_rr{ exp, rr });
    if (exp < sd_remote_cache_min_exp_ms) sd_remote_cache_min_exp_ms = exp;
}

bool rr_is_local_echo_locked(const mdns_rr &rr)
{
    /* Self-sent packets are already filtered by sd_is_own_sent_resp_locked; suppress only unique
     * locally owned service-instance records here so shared host A/AAAA from other local processes
     * (e.g. Avahi or another Titania process) are preserved. */
    for (const reg_service &svc : sd_reg_services) {
        if (rr.type == T_PTR_) {
            if (rr.canon_owner == svc.canon_type && canon_dns_name(rr.target) == svc.canon_instance) return true;
        } else if (rr.type == T_SRV_ || rr.type == T_TXT_) {
            if (rr.canon_owner == svc.canon_instance) return true;
        }
    }
    return false;
}

void mdns_handle_incoming(const BYTE *buf, size_t len, const sockaddr_storage &from, socklen_t from_len, int recv_sock)
{
    parsed_mdns_pkt pkt;
    if (!parse_mdns_packet(buf, len, pkt)) return;

    if (!pkt.is_response) {
        /* Incoming mDNS query: respond for any matching locally registered services. */
        struct mdns_reply { std::vector<BYTE> pkt; bool unicast = false; };
        std::vector<mdns_reply> replies;
        uint16_t src_port = 0;
        if (from.ss_family == AF_INET) src_port = ntohs(((const sockaddr_in *)&from)->sin_port);
        else if (from.ss_family == AF_INET6) src_port = ntohs(((const sockaddr_in6 *)&from)->sin6_port);
        bool port_unicast = (src_port && src_port != 5353);

        {
            tt::SysvScopedLock l(sd_lock);
            for (const reg_service &svc : sd_reg_services) {
                bool hit = false;
                bool svc_unicast = port_unicast;
                for (const mdns_question &q : pkt.questions) {
                    bool qmatch = false;
                    if ((q.type == T_PTR_ || q.type == T_ANY_) &&
                        (q.canon == svc.canon_type || q.canon == "_services._dns-sd._udp.local")) qmatch = true;
                    else if ((q.type == T_SRV_ || q.type == T_TXT_ || q.type == T_ANY_) && q.canon == svc.canon_instance) qmatch = true;
                    else if ((q.type == T_A_ || q.type == T_AAAA_ || q.type == T_ANY_) && q.canon == svc.canon_host) qmatch = true;
                    if (qmatch) {
                        hit = true;
                        if (q.unicast_resp) svc_unicast = true;
                    }
                }
                if (hit) {
                    std::vector<BYTE> resp = build_mdns_response_pkt(svc, MDNS_DEFAULT_TTL_, true);
                    if (!resp.empty() && tt::try_vec_grow(replies, replies.size() + 1u))
                        replies.push_back(mdns_reply{ std::move(resp), svc_unicast });
                }
            }
        }
        for (const mdns_reply &r : replies) {
            sd_record_sent_resp(r.pkt);
            if (r.unicast && recv_sock >= 0 && from_len > 0)
                (void)sendto_eintr(recv_sock, r.pkt.data(), r.pkt.size(), MSG_DONTWAIT, (const sockaddr *)&from, from_len);
            else
                mdns_send_multicast(r.pkt);
        }
        return;
    }

    if (pkt.rrs.empty()) return;

    int64_t now = sd_now_ms();
    std::vector<browse_op *> spawn_browses;
    std::vector<mdns_query_op *> spawn_queries;
    std::vector<resolve_delivery *> done_resolves;
    std::vector<std::vector<BYTE>> followup_queries;
    std::vector<mdns_rr> remote_rrs;
    struct inc_browse_snap { browse_op *op; std::string canon_qname; DNS_RECORD_ *recs = nullptr; };
    struct inc_query_snap  { mdns_query_op *op; std::string canon_qname; WORD qtype; DNS_RECORD_ *recs = nullptr; };
    std::vector<inc_browse_snap> b_snaps;
    std::vector<inc_query_snap> q_snaps;
    SdPinSet *pin_set = new (std::nothrow) SdPinSet;
    SdBuiltSet *built_set = new (std::nothrow) SdBuiltSet;
    if (!pin_set || !built_set) { delete pin_set; delete built_set; return; }
    tt::UnwindUndo pin_undo(nullptr, unwind_sd_pin_set, /*at_end=*/true);
    tt::UnwindUndo built_undo(nullptr, unwind_sd_built_set, /*at_end=*/false);

    {
        tt::SysvScopedLock l(sd_lock);
        if (sd_is_own_sent_resp_locked(buf, len, now)) { delete pin_set; delete built_set; return; }
        for (const mdns_rr &rr : pkt.rrs) {
            if (rr_is_local_echo_locked(rr)) continue;
            update_remote_cache_locked(rr, now);
            if (tt::try_vec_grow(remote_rrs, remote_rrs.size() + 1)) remote_rrs.push_back(rr);
        }
        if (remote_rrs.empty()) { delete pin_set; delete built_set; return; }

        for (browse_op *op : sd_active_browses) {
            if (op->cancelled) continue;
            if (!tt::try_vec_grow(pin_set->b, pin_set->b.size() + 1) ||
                !tt::try_vec_grow(b_snaps, b_snaps.size() + 1)) continue;
            op->refs++;
            pin_set->b.push_back(op);
            b_snaps.push_back(inc_browse_snap{ op, op->canon_qname, nullptr });
        }
        for (mdns_query_op *op : sd_active_queries) {
            if (op->cancelled) continue;
            if (!tt::try_vec_grow(pin_set->q, pin_set->q.size() + 1) ||
                !tt::try_vec_grow(q_snaps, q_snaps.size() + 1)) continue;
            op->refs++;
            pin_set->q.push_back(op);
            q_snaps.push_back(inc_query_snap{ op, op->canon_qname, op->qtype, nullptr });
        }

        /* 3. Complete any active DnsServiceResolve requests */
        size_t rw = 0;
        for (size_t i = 0; i < sd_active_resolves.size(); i++) {
            resolve_op *op = sd_active_resolves[i];
            if (op->state != SD_OP_PENDING) { sd_active_resolves[rw++] = op; continue; }
            std::string need_host;
            DNS_SERVICE_INSTANCE_ *inst = build_instance_from_cache_locked(op->canon_qname, op->query_name, op->if_index, now, true, &need_host);
            if (inst) {
                op->state = SD_OP_DONE;
                sd_ring_add_locked(sd_completed_tokens, op->token);
                auto *rd = new (std::nothrow) resolve_delivery{ op->cb, op->ctx, 0, inst };
                if (rd && tt::try_vec_grow(built_set->resolves, built_set->resolves.size() + 1)) built_set->resolves.push_back(rd);
                else { delete rd; tt_DnsServiceFreeInstance(inst); }
                sd_unref_resolve_locked(op);
                continue;
            }
            if (!need_host.empty() && !op->queried_host) {
                op->queried_host = true;
                op->srv_fallback_ms = now + 500;
                std::vector<BYTE> q4 = build_mdns_query_pkt(need_host, T_A_);
                std::vector<BYTE> q6 = build_mdns_query_pkt(need_host, T_AAAA_);
                if (!q4.empty() && tt::try_vec_grow(followup_queries, followup_queries.size() + 1)) followup_queries.push_back(std::move(q4));
                if (!q6.empty() && tt::try_vec_grow(followup_queries, followup_queries.size() + 1)) followup_queries.push_back(std::move(q6));
            }
            sd_active_resolves[rw++] = op;
        }
        sd_active_resolves.resize(rw);
        pin_undo.held(pin_set);
        built_undo.held(built_set);
    }

    /* Build DNS_RECORD_ lists off sd_lock (custom DnsApiHeapReset allocators may re-enter or raise SEH). */
    for (inc_browse_snap &bs : b_snaps) {
        DNS_RECORD_ *head = nullptr, **tail = &head;
        bool tracked = false;
        auto track = [&]() { if (!tracked && head) { built_set->recs.push_back(head); tracked = true; } };
        std::unordered_set<std::string> ptr_targets;
        for (const mdns_rr &rr : remote_rrs) {
            if (rr.type == T_PTR_ && rr.canon_owner == bs.canon_qname) {
                append_rec(head, tail, rec_from_mdns_rr(rr, 1));
                track();
                ptr_targets.insert(canon_dns_name(rr.target));
            }
        }
        if (!head) continue;
        std::unordered_set<std::string> hosts;
        for (const mdns_rr &rr : remote_rrs) {
            if (rr.type != T_SRV_ && rr.type != T_TXT_) continue;
            if (!ptr_targets.count(rr.canon_owner)) continue;
            append_rec(head, tail, rec_from_mdns_rr(rr, 3));
            if (rr.type == T_SRV_) hosts.insert(canon_dns_name(rr.target));
        }
        for (const mdns_rr &rr : remote_rrs) {
            if (rr.type != T_A_ && rr.type != T_AAAA_) continue;
            if (hosts.count(rr.canon_owner)) append_rec(head, tail, rec_from_mdns_rr(rr, 3));
        }
        bs.recs = head;
    }
    for (inc_query_snap &qs : q_snaps) {
        DNS_RECORD_ *head = nullptr, **tail = &head;
        bool tracked = false;
        auto track = [&]() { if (!tracked && head) { built_set->recs.push_back(head); tracked = true; } };
        std::unordered_set<std::string> ptr_targets;
        for (const mdns_rr &rr : remote_rrs) {
            if (rr.canon_owner != qs.canon_qname) continue;
            if (qs.qtype != T_ANY_ && rr.type != qs.qtype) continue;
            append_rec(head, tail, rec_from_mdns_rr(rr, 1));
            track();
            if (rr.type == T_PTR_) ptr_targets.insert(canon_dns_name(rr.target));
        }
        if (!head) continue;
        if (qs.qtype == T_PTR_) {
            std::unordered_set<std::string> hosts;
            for (const mdns_rr &rr : remote_rrs) {
                if (rr.type != T_SRV_ && rr.type != T_TXT_) continue;
                if (!ptr_targets.count(rr.canon_owner)) continue;
                append_rec(head, tail, rec_from_mdns_rr(rr, 3));
                if (rr.type == T_SRV_) hosts.insert(canon_dns_name(rr.target));
            }
            for (const mdns_rr &rr : remote_rrs) {
                if (rr.type != T_A_ && rr.type != T_AAAA_) continue;
                if (hosts.count(rr.canon_owner)) append_rec(head, tail, rec_from_mdns_rr(rr, 3));
            }
        }
        qs.recs = head;
    }

    std::vector<DNS_RECORD_ *> trash;
    (void)tt::try_vec_grow(trash, b_snaps.size() + q_snaps.size());
    {
        tt::SysvScopedLock l(sd_lock);
        for (inc_browse_snap &bs : b_snaps) {
            if (bs.recs) {
                if (!bs.op->cancelled) enqueue_browse_locked(bs.op, 0, bs.recs, spawn_browses, trash);
                else if (tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(bs.recs);
            }
            sd_unref_browse_locked(bs.op, trash);
        }
        for (inc_query_snap &qs : q_snaps) {
            if (qs.recs) enqueue_query_locked(qs.op, qs.recs, spawn_queries, trash);
            sd_unref_query_locked(qs.op, trash);
        }
        done_resolves.swap(built_set->resolves);
        built_set->recs.clear();
        built_undo.end();
        pin_undo.end();
    }
    delete built_set;
    delete pin_set;
    sd_free_trash(trash);

    for (const auto &q : followup_queries) mdns_send_multicast(q);
    launch_browse_workers(spawn_browses);
    launch_query_workers(spawn_queries);
    for (resolve_delivery *d : done_resolves) dispatch_resolve_delivery(d);
}

void drain_stale_udp(int fd)
{
    if (fd < 0) return;
    BYTE discard[64];
    for (int i = 0; i < 256; i++) {
        if (recvfrom_eintr(fd, discard, sizeof discard, MSG_DONTWAIT, nullptr, nullptr) <= 0) break;
    }
}

/* Discard datagrams buffered while idle BEFORE exposing a new operation or sending its query,
 * so fresh replies to the new query are never dropped while stale pre-idle packets are cleared. */
void mdns_drain_if_idle()
{
    bool idle = false;
    {
        tt::SysvScopedLock l(sd_lock);
        idle = sd_reg_services.empty() && sd_active_browses.empty() &&
               sd_active_resolves.empty() && sd_active_queries.empty();
    }
    if (idle) {
        drain_stale_udp(__atomic_load_n(&sd_sock4, __ATOMIC_ACQUIRE));
        drain_stale_udp(__atomic_load_n(&sd_sock6, __ATOMIC_ACQUIRE));
    }
}

WINAPI DWORD mdns_pump_thread(void *)
{
    constexpr size_t kMdnsPumpBuf = 9000;
    BYTE *buf = (BYTE *)malloc(kMdnsPumpBuf);
    if (!buf) {
        tt::SysvScopedLock l(sd_lock);
        sd_pump_state = 0;
        pthread_cond_broadcast(&sd_cond);
        return 0;
    }
    tt::UnwindUndo buf_undo(buf, free);
    for (;;) {
        int s4 = -1, s6 = -1, wfd = -1;
        bool active_net = false;
        int timeout_ms = -1;
        int64_t now = sd_now_ms();
        {
            tt::SysvScopedLock l(sd_lock);
            wfd = __atomic_load_n(&sd_wakeup_fd, __ATOMIC_ACQUIRE);
            s4 = __atomic_load_n(&sd_sock4, __ATOMIC_ACQUIRE);
            s6 = __atomic_load_n(&sd_sock6, __ATOMIC_ACQUIRE);
            active_net = !sd_reg_services.empty() || !sd_active_browses.empty() ||
                         !sd_active_resolves.empty() || !sd_active_queries.empty();
            int64_t soonest = -1;
            auto consider = [&](int64_t t) {
                if (t <= 0) return;
                if (soonest < 0 || t < soonest) soonest = t;
            };
            for (const browse_op *op : sd_active_browses) consider(op->next_send_ms);
            for (const mdns_query_op *op : sd_active_queries) consider(op->next_send_ms);
            for (const resolve_op *op : sd_active_resolves) {
                consider(op->next_send_ms);
                consider(op->srv_fallback_ms);
            }
            if (soonest >= 0) {
                int64_t diff = soonest - now;
                timeout_ms = diff <= 0 ? 0 : (diff > 60000 ? 60000 : (int)diff);
            }
        }

        pollfd pfds[3];
        nfds_t nfds = 0;
        if (wfd >= 0) { pfds[nfds].fd = wfd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (active_net && s4 >= 0) { pfds[nfds].fd = s4; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (active_net && s6 >= 0) { pfds[nfds].fd = s6; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (nfds == 0) break;

        int pr = tt_poll_eintr(pfds, nfds, timeout_ms);
        if (pr < 0) break;

        /* Drain wakeup eventfd */
        if (wfd >= 0 && pfds[0].fd == wfd) {
            if (pfds[0].revents & POLLNVAL) break;
            if (pfds[0].revents & POLLIN) {
                uint64_t v = 0;
                ssize_t rr;
                do { rr = read(wfd, &v, sizeof v); } while (rr < 0 && errno == EINTR);
            }
        }

        /* Drain incoming mDNS datagrams and clear any asynchronous UDP SO_ERROR (POLLERR). */
        for (nfds_t k = 0; k < nfds; k++) {
            if (pfds[k].fd == wfd) continue;
            if (pfds[k].revents & POLLNVAL) {
                if (pfds[k].fd == s4) __atomic_store_n(&sd_sock4, -1, __ATOMIC_RELEASE);
                if (pfds[k].fd == s6) __atomic_store_n(&sd_sock6, -1, __ATOMIC_RELEASE);
                continue;
            }
            if (pfds[k].revents & (POLLERR | POLLHUP)) {
                int err = 0;
                socklen_t elen = sizeof err;
                (void)getsockopt(pfds[k].fd, SOL_SOCKET, SO_ERROR, &err, &elen);
            }
            if (!(pfds[k].revents & POLLIN)) continue;
            for (;;) {
                if (sd_shutdown_in_progress() || tt_process_only_exiter()) break;
                sockaddr_storage from = {};
                socklen_t flen = sizeof from;
                ssize_t n = recvfrom_eintr(pfds[k].fd, buf, kMdnsPumpBuf, MSG_DONTWAIT, (sockaddr *)&from, &flen);
                if (n <= 0) break;
                mdns_handle_incoming(buf, (size_t)n, from, flen, pfds[k].fd);
            }
        }

        /* Process scheduled query retransmissions and resolve SRV fallback completions */
        now = sd_now_ms();
        std::vector<std::vector<BYTE>> to_send;
        std::vector<resolve_delivery *> fallback_resolves;
        {
            tt::SysvScopedLock l(sd_lock);
            for (browse_op *op : sd_active_browses) {
                if (!op->cancelled && op->next_send_ms > 0 && now >= op->next_send_ms) {
                    std::vector<BYTE> q = build_mdns_query_pkt(op->query_name, T_PTR_);
                    if (!q.empty() && tt::try_vec_grow(to_send, to_send.size() + 1)) to_send.push_back(std::move(q));
                    op->next_send_ms = now + op->resend_ms;
                    if (op->resend_ms < 60000) op->resend_ms *= 2;
                }
            }
            for (mdns_query_op *op : sd_active_queries) {
                if (!op->cancelled && op->next_send_ms > 0 && now >= op->next_send_ms) {
                    std::vector<BYTE> q = build_mdns_query_pkt(op->query_name, op->qtype);
                    if (!q.empty() && tt::try_vec_grow(to_send, to_send.size() + 1)) to_send.push_back(std::move(q));
                    op->next_send_ms = now + op->resend_ms;
                    if (op->resend_ms < 60000) op->resend_ms *= 2;
                }
            }
            size_t rw = 0;
            for (size_t i = 0; i < sd_active_resolves.size(); i++) {
                resolve_op *op = sd_active_resolves[i];
                if (op->state == SD_OP_PENDING && op->srv_fallback_ms > 0 && now >= op->srv_fallback_ms) {
                    DNS_SERVICE_INSTANCE_ *inst = build_instance_from_cache_locked(op->canon_qname, op->query_name, op->if_index, now, false, nullptr);
                    if (inst) {
                        op->state = SD_OP_DONE;
                        sd_ring_add_locked(sd_completed_tokens, op->token);
                        auto *rd = new (std::nothrow) resolve_delivery{ op->cb, op->ctx, 0, inst };
                        if (rd && tt::try_vec_grow(fallback_resolves, fallback_resolves.size() + 1)) fallback_resolves.push_back(rd);
                        else { delete rd; tt_DnsServiceFreeInstance(inst); }
                        sd_unref_resolve_locked(op);
                        continue;
                    }
                    op->srv_fallback_ms = 0;
                }
                if (op->state == SD_OP_PENDING && op->next_send_ms > 0 && now >= op->next_send_ms) {
                    std::vector<BYTE> qs = build_mdns_query_pkt(op->query_name, T_SRV_);
                    std::vector<BYTE> qt = build_mdns_query_pkt(op->query_name, T_TXT_);
                    if (!qs.empty() && tt::try_vec_grow(to_send, to_send.size() + 1)) to_send.push_back(std::move(qs));
                    if (!qt.empty() && tt::try_vec_grow(to_send, to_send.size() + 1)) to_send.push_back(std::move(qt));
                    op->next_send_ms = now + op->resend_ms;
                    if (op->resend_ms < 60000) op->resend_ms *= 2;
                }
                sd_active_resolves[rw++] = op;
            }
            sd_active_resolves.resize(rw);
        }
        for (const auto &q : to_send) mdns_send_multicast(q);
        for (resolve_delivery *d : fallback_resolves) dispatch_resolve_delivery(d);
    }
    buf_undo.end();
    free(buf);
    {
        tt::SysvScopedLock l(sd_lock);
        sd_pump_state = 0;
        pthread_cond_broadcast(&sd_cond);
    }
    return 0;
}

/* Open mDNS sockets/eventfd and start the pump thread strictly OUTSIDE sd_lock to avoid
 * lock-order inversions with CreateThread / loader locks. */
void mdns_ensure_started()
{
    struct unstoppable { bool on = false; ~unstoppable() { if (on) tt_nosuspend_leave(); } } starting;
    int wfd = -1, s4 = -1, s6 = -1;
    {
        tt::SysvScopedLock l(sd_lock);
        while (sd_pump_state == 1 && !sd_shutdown_in_progress() && !tt_process_only_exiter()) {
            if (sd_pump_starter_tid && tt_thread_tid_stopped(sd_pump_starter_tid, false)) {
                sd_pump_state = 0;
                sd_pump_starter_tid = 0;
                break;
            }
            tt_cond_wait_look(&sd_cond, &sd_lock);
        }
        if (sd_pump_state == 2 || sd_shutdown_in_progress() || tt_process_only_exiter()) return;
        sd_pump_state = 1;
        sd_pump_starter_tid = tt_current()->tid;
        starting.on = true;
        tt_nosuspend_enter();
        wfd = __atomic_load_n(&sd_wakeup_fd, __ATOMIC_ACQUIRE);
        s4 = __atomic_load_n(&sd_sock4, __ATOMIC_ACQUIRE);
        s6 = __atomic_load_n(&sd_sock6, __ATOMIC_ACQUIRE);
    }
    if (wfd < 0) {
        wfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wfd >= 0) __atomic_store_n(&sd_wakeup_fd, wfd, __ATOMIC_RELEASE);
    }
    if (s4 < 0) {
        s4 = open_mdns_sock4();
        if (s4 >= 0) __atomic_store_n(&sd_sock4, s4, __ATOMIC_RELEASE);
    }
    if (s6 < 0) {
        s6 = open_mdns_sock6();
        if (s6 >= 0) __atomic_store_n(&sd_sock6, s6, __ATOMIC_RELEASE);
    }
    DWORD err = 0;
    HANDLE th = (wfd >= 0) ? tt_thread_create_internal(64 << 10, mdns_pump_thread, nullptr, 0, nullptr, &err) : NULL;
    tt::Ref ho = th ? tt::handle(th, TT_OBJ_THREAD) : tt::Ref{};
    bool ok = th != NULL;
    {
        tt::SysvScopedLock l(sd_lock);
        sd_pump_state = ok ? 2 : 0;
        sd_pump_starter_tid = 0;
        pthread_cond_broadcast(&sd_cond);
    }
    starting.on = false;
    tt_nosuspend_leave();
    if (ho) tt_handle_close_if(th, ho.get());
}

/* ---- Register / DeRegister async worker threads ---- */

bool reg_conflict_locked(const reg_service &svc)
{
    for (const reg_service &cur : sd_reg_services)
        if (cur.canon_instance == svc.canon_instance && if_matches(cur.if_index, svc.if_index))
            return true;
    return false;
}

bool has_service_of_type_locked(const std::string &canon_type, DWORD if_index)
{
    for (const reg_service &cur : sd_reg_services)
        if (cur.canon_type == canon_type && if_matches(if_index, cur.if_index))
            return true;
    return false;
}

WINAPI DWORD reg_worker_thread(void *p)
{
    reg_op *op = (reg_op *)p;
    dns_svc_register_cb cb = nullptr;
    void *ctx = nullptr;
    DWORD status = 0;
    DNS_SERVICE_INSTANCE_ *inst_copy = nullptr;
    std::vector<BYTE> announce_pkt;
    std::vector<browse_op *> spawn_browses;
    std::vector<mdns_query_op *> spawn_queries;
    struct pending_resolve_match { dns_svc_resolve_cb cb; void *ctx; reg_service svc; };
    std::vector<pending_resolve_match> matched_resolves;
    struct reg_browse_target { browse_op *op; std::string canon_qname; bool allow_meta; DNS_RECORD_ *recs = nullptr; };
    struct reg_query_target  { mdns_query_op *op; std::string canon_qname; WORD qtype; bool allow_meta; DNS_RECORD_ *recs = nullptr; };
    std::vector<reg_browse_target> b_targets;
    std::vector<reg_query_target> q_targets;
    reg_service svc_snap;
    bool registered = false;
    SdPinSet *pin_set = new (std::nothrow) SdPinSet;
    SdBuiltSet *built_set = new (std::nothrow) SdBuiltSet;
    tt::UnwindUndo pin_undo(nullptr, unwind_sd_pin_set, /*at_end=*/true);
    tt::UnwindUndo built_undo(nullptr, unwind_sd_built_set, /*at_end=*/false);

    {
        tt::SysvScopedLock l(sd_lock);
        if (op->state != SD_OP_PENDING) {
            sd_unref_reg_locked(op);
            delete pin_set;
            delete built_set;
            return 0;
        }
        op->state = SD_OP_DONE;
        for (size_t i = 0; i < sd_active_regs.size(); i++) {
            if (sd_active_regs[i] == op) {
                sd_active_regs.erase(sd_active_regs.begin() + (long)i);
                sd_unref_reg_locked(op); /* drop table ref; worker still holds its own ref */
                break;
            }
        }
        if (op->token) sd_ring_add_locked(sd_completed_tokens, op->token);
        cb = op->cb;
        ctx = op->ctx;

        if (reg_conflict_locked(op->svc)) {
            status = ERROR_ALREADY_EXISTS_;
        } else if (!tt::try_vec_grow(sd_reg_services, sd_reg_services.size() + 1)) {
            status = ERROR_NOT_ENOUGH_MEMORY;
        } else {
            /* Remember existing service types before inserting so meta-browsers aren't notified twice. */
            std::vector<uint8_t> meta_already;
            if (tt::try_vec_grow(meta_already, sd_active_browses.size())) {
                for (const browse_op *bop : sd_active_browses)
                    meta_already.push_back(bop->canon_qname == "_services._dns-sd._udp.local" &&
                                           has_service_of_type_locked(op->svc.canon_type, bop->if_index) ? 1u : 0u);
            }
            std::vector<uint8_t> q_meta_already;
            if (tt::try_vec_grow(q_meta_already, sd_active_queries.size())) {
                for (const mdns_query_op *qop : sd_active_queries)
                    q_meta_already.push_back(qop->canon_qname == "_services._dns-sd._udp.local" &&
                                             has_service_of_type_locked(op->svc.canon_type, qop->if_index) ? 1u : 0u);
            }

            sd_reg_services.push_back(op->svc);
            const reg_service &svc = sd_reg_services.back();
            inst_copy = instance_from_service(svc, false);
            if (!inst_copy) {
                sd_reg_services.pop_back();
                status = ERROR_NOT_ENOUGH_MEMORY;
            } else {
                status = 0;
                registered = true;
                svc_snap = svc;
                announce_pkt = build_mdns_response_pkt(svc, MDNS_DEFAULT_TTL_, true);

                if (pin_set && built_set) {
                    for (size_t bi = 0; bi < sd_active_browses.size(); bi++) {
                        browse_op *bop = sd_active_browses[bi];
                        if (bop->cancelled || !if_matches(bop->if_index, svc.if_index)) continue;
                        if (!tt::try_vec_grow(pin_set->b, pin_set->b.size() + 1) ||
                            !tt::try_vec_grow(b_targets, b_targets.size() + 1)) continue;
                        bop->refs++;
                        pin_set->b.push_back(bop);
                        bool allow_m = bi < meta_already.size() ? !meta_already[bi] : true;
                        b_targets.push_back(reg_browse_target{ bop, bop->canon_qname, allow_m, nullptr });
                    }

                    for (size_t qi = 0; qi < sd_active_queries.size(); qi++) {
                        mdns_query_op *qop = sd_active_queries[qi];
                        if (qop->cancelled || !if_matches(qop->if_index, svc.if_index)) continue;
                        if (!tt::try_vec_grow(pin_set->q, pin_set->q.size() + 1) ||
                            !tt::try_vec_grow(q_targets, q_targets.size() + 1)) continue;
                        qop->refs++;
                        pin_set->q.push_back(qop);
                        bool allow_m = qi < q_meta_already.size() ? !q_meta_already[qi] : true;
                        q_targets.push_back(reg_query_target{ qop, qop->canon_qname, qop->qtype, allow_m, nullptr });
                    }
                    if (!b_targets.empty() || !q_targets.empty()) {
                        built_set->inst = inst_copy;
                        pin_undo.held(pin_set);
                        built_undo.held(built_set);
                    }
                }

                /* Complete any pending DnsServiceResolve waiting for this service */
                size_t rw = 0;
                for (size_t i = 0; i < sd_active_resolves.size(); i++) {
                    resolve_op *rop = sd_active_resolves[i];
                    if (rop->state == SD_OP_PENDING && rop->canon_qname == svc.canon_instance && if_matches(rop->if_index, svc.if_index) &&
                        tt::try_vec_grow(matched_resolves, matched_resolves.size() + 1)) {
                        rop->state = SD_OP_DONE;
                        sd_ring_add_locked(sd_completed_tokens, rop->token);
                        matched_resolves.push_back(pending_resolve_match{ rop->cb, rop->ctx, svc });
                        sd_unref_resolve_locked(rop);
                        continue;
                    }
                    sd_active_resolves[rw++] = rop;
                }
                sd_active_resolves.resize(rw);
            }
        }
        sd_unref_reg_locked(op);
    }

    if (registered && (!b_targets.empty() || !q_targets.empty())) {
        for (reg_browse_target &bt : b_targets)
            bt.recs = build_browse_records_for_service(svc_snap, bt.canon_qname, MDNS_DEFAULT_TTL_, bt.allow_meta, &built_set->recs);
        for (reg_query_target &qt : q_targets)
            qt.recs = build_query_records_for_service(svc_snap, qt.canon_qname, qt.qtype, MDNS_DEFAULT_TTL_, true, qt.allow_meta, &built_set->recs);
        std::vector<DNS_RECORD_ *> trash;
        (void)tt::try_vec_grow(trash, b_targets.size() + q_targets.size());
        {
            tt::SysvScopedLock l(sd_lock);
            for (reg_browse_target &bt : b_targets) {
                if (bt.recs) {
                    if (!bt.op->cancelled) enqueue_browse_locked(bt.op, 0, bt.recs, spawn_browses, trash);
                    else if (tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(bt.recs);
                }
                sd_unref_browse_locked(bt.op, trash);
            }
            for (reg_query_target &qt : q_targets) {
                if (qt.recs) enqueue_query_locked(qt.op, qt.recs, spawn_queries, trash);
                sd_unref_query_locked(qt.op, trash);
            }
            built_set->recs.clear();
            built_set->inst = nullptr;
            built_undo.end();
            pin_undo.end();
        }
        sd_free_trash(trash);
    }
    delete built_set;
    delete pin_set;

    if (!announce_pkt.empty()) {
        sd_record_sent_resp(announce_pkt);
        mdns_send_multicast(announce_pkt);
        sd_wake_pump();
    }
    launch_browse_workers(spawn_browses);
    launch_query_workers(spawn_queries);
    for (const pending_resolve_match &m : matched_resolves) {
        DNS_SERVICE_INSTANCE_ *rinst = instance_from_service(m.svc, true);
        auto *rd = new (std::nothrow) resolve_delivery{ m.cb, m.ctx, rinst ? 0u : (DWORD)ERROR_NOT_ENOUGH_MEMORY, rinst };
        if (rd) dispatch_resolve_delivery(rd);
        else if (rinst) tt_DnsServiceFreeInstance(rinst);
    }

    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(status, ctx, inst_copy); }
    else if (inst_copy) tt_DnsServiceFreeInstance(inst_copy);
    return 0;
}

WINAPI DWORD reg_cancel_cb_thread(void *p)
{
    reg_op *op = (reg_op *)p;
    dns_svc_register_cb cb = op->cb;
    void *ctx = op->ctx;
    { tt::SysvScopedLock l(sd_lock); sd_unref_reg_locked(op); }
    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(ERROR_CANCELLED_, ctx, nullptr); }
    return 0;
}

WINAPI DWORD dereg_worker_thread(void *p)
{
    dereg_op *op = (dereg_op *)p;
    dns_svc_register_cb cb = op->cb;
    void *ctx = op->ctx;
    DNS_SERVICE_INSTANCE_ *inst = op->inst;
    delete op;
    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(0, ctx, inst); }
    else if (inst) tt_DnsServiceFreeInstance(inst);
    return 0;
}

struct local_resolve_arg {
    resolve_op *op = nullptr;
    reg_service svc;
    bool from_local = false;
};

WINAPI DWORD resolve_local_worker_thread(void *p)
{
    local_resolve_arg *arg = (local_resolve_arg *)p;
    resolve_op *op = arg->op;
    dns_svc_resolve_cb cb = nullptr;
    void *ctx = nullptr;
    bool won = false;
    {
        tt::SysvScopedLock l(sd_lock);
        if (op->state == SD_OP_PENDING) {
            op->state = SD_OP_DONE;
            for (size_t i = 0; i < sd_active_resolves.size(); i++) {
                if (sd_active_resolves[i] == op) {
                    sd_active_resolves.erase(sd_active_resolves.begin() + (long)i);
                    sd_unref_resolve_locked(op); /* drop table ref */
                    break;
                }
            }
            sd_ring_add_locked(sd_completed_tokens, op->token);
            cb = op->cb;
            ctx = op->ctx;
            won = true;
        }
        sd_unref_resolve_locked(op);
    }
    DNS_SERVICE_INSTANCE_ *inst = won ? instance_from_service(arg->svc, arg->from_local) : nullptr;
    delete arg;
    if (won) {
        if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(inst ? 0u : (DWORD)ERROR_NOT_ENOUGH_MEMORY, ctx, inst); }
        else if (inst) tt_DnsServiceFreeInstance(inst);
    }
    return 0;
}
} // namespace

static void sd_drain_retired() { sd_drain_retired_impl(true); }

static WINAPI LONG tt_DnsServiceBrowse(DNS_SERVICE_BROWSE_REQUEST_ *pRequest, DNS_SERVICE_CANCEL_ *pCancel)
{
    sd_drain_retired();
    if (!pRequest || !pCancel) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(pRequest, sizeof *pRequest) || !tt_mem_writable(pCancel, sizeof *pCancel))
        return ERROR_INVALID_PARAMETER;
    DNS_SERVICE_BROWSE_REQUEST_ req;
    if (!tt_probe_peek_copy(&req, pRequest, sizeof req)) return ERROR_INVALID_PARAMETER;
    if (req.Version != DNS_QUERY_REQUEST_VERSION1_ && req.Version != DNS_QUERY_REQUEST_VERSION2_)
        return ERROR_INVALID_PARAMETER;
    if (!req.QueryName) return ERROR_INVALID_PARAMETER;
    if (req.Version == DNS_QUERY_REQUEST_VERSION1_ && (!req.pBrowseCallback || !tt_code_callable((const void *)req.pBrowseCallback)))
        return ERROR_INVALID_PARAMETER;
    if (req.Version == DNS_QUERY_REQUEST_VERSION2_ && (!req.pBrowseCallbackV2 || !tt_code_callable((const void *)req.pBrowseCallbackV2)))
        return ERROR_INVALID_PARAMETER;

    std::string raw_qname, qname;
    if (!safe_read_u8(req.QueryName, 0, raw_qname) || !normalize_browse_name(raw_qname, qname))
        return ERROR_INVALID_PARAMETER;
    std::string canon = canon_dns_name(qname);

    mdns_ensure_started();
    mdns_drain_if_idle();

    if (!tt::try_alloc_probe(sizeof(browse_op) + 1024u)) return ERROR_NOT_ENOUGH_MEMORY;
    browse_op *op = new (std::nothrow) browse_op;
    if (!op) return ERROR_NOT_ENOUGH_MEMORY;
    op->version = req.Version;
    op->if_index = req.InterfaceIndex;
    op->query_name = std::move(qname);
    op->canon_qname = std::move(canon);
    if (req.Version == DNS_QUERY_REQUEST_VERSION2_) op->cb_v2 = req.pBrowseCallbackV2;
    else op->cb_v1 = req.pBrowseCallback;
    op->ctx = req.pQueryContext;
    op->next_send_ms = sd_now_ms() + 1000;
    op->resend_ms = 2000;

    uint32_t tok = 0;
    {
        tt::SysvScopedLock l(sd_lock);
        tok = sd_alloc_token_locked(SD_TAG_BROWSE_);
        op->token = tok;
    }
    /* Write guest cancel handle outside sd_lock before exposing op in sd_active_browses. */
    void *tok_ptr = (void *)(uintptr_t)tok;
    if (!tt_poke_copy(&pCancel->reserved, &tok_ptr, sizeof tok_ptr)) {
        delete op;
        return ERROR_INVALID_PARAMETER;
    }

    SdBuiltSet *built_set = new (std::nothrow) SdBuiltSet;
    if (!built_set) {
        delete op;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    tt::UnwindUndo pin_undo(nullptr, unwind_browse_unref_only, /*at_end=*/true);
    tt::UnwindUndo built_undo(nullptr, unwind_sd_built_set, /*at_end=*/false);

    std::vector<reg_service> matches;
    bool list_oom = false;
    {
        tt::SysvScopedLock l(sd_lock);
        if (!tt::try_vec_grow(sd_active_browses, sd_active_browses.size() + 1)) {
            list_oom = true;
        } else {
            sd_active_browses.push_back(op);
            op->refs++; /* pin across off-lock record building */
            pin_undo.held(op);
            built_undo.held(built_set);
            std::unordered_set<std::string> meta_seen;
            for (const reg_service &svc : sd_reg_services) {
                if (!if_matches(op->if_index, svc.if_index)) continue;
                if (op->canon_qname == "_services._dns-sd._udp.local") {
                    if (!tt::try_hash_insert_probe(meta_seen, svc.canon_type.size()) || !meta_seen.insert(svc.canon_type).second) continue;
                }
                if (tt::try_vec_grow(matches, matches.size() + 1)) matches.push_back(svc);
            }
        }
    }
    if (list_oom) {
        void *null_p = nullptr;
        (void)tt_probe_poke_copy(&pCancel->reserved, &null_p, sizeof null_p);
        delete built_set;
        delete op;
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    for (const reg_service &svc : matches)
        (void)build_browse_records_for_service(svc, op->canon_qname, MDNS_DEFAULT_TTL_, true, &built_set->recs);
    std::vector<BYTE> qpkt = build_mdns_query_pkt(op->query_name, T_PTR_);

    std::vector<browse_op *> spawn_browses;
    std::vector<DNS_RECORD_ *> trash;
    (void)tt::try_vec_grow(trash, built_set->recs.size());
    {
        tt::SysvScopedLock l(sd_lock);
        for (DNS_RECORD_ *recs : built_set->recs) {
            if (!op->cancelled) enqueue_browse_locked(op, 0, recs, spawn_browses, trash);
            else if (tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(recs);
        }
        built_set->recs.clear();
        sd_unref_browse_locked(op, trash);
        built_undo.end();
        pin_undo.end();
    }
    delete built_set;
    sd_free_trash(trash);

    if (!qpkt.empty()) mdns_send_multicast(qpkt);
    sd_wake_pump();
    launch_browse_workers(spawn_browses);
    return (LONG)DNS_REQUEST_PENDING_;
}

static WINAPI LONG tt_DnsServiceBrowseCancel(DNS_SERVICE_CANCEL_ *pCancelHandle)
{
    sd_drain_retired();
    if (!pCancelHandle || !tt_mem_readable(pCancelHandle, sizeof *pCancelHandle)) return ERROR_INVALID_PARAMETER;
    void *raw = nullptr;
    if (!tt_probe_peek_copy(&raw, &pCancelHandle->reserved, sizeof raw)) return ERROR_INVALID_PARAMETER;
    if (!raw) return (LONG)ERROR_CANCELLED_;
    DNS_SERVICE_CANCEL_ csnap = { raw };
    uint32_t tok = 0;
    if (!decode_cancel_token(&csnap, SD_TAG_BROWSE_, tok)) return ERROR_INVALID_PARAMETER;

    std::vector<browse_op *> spawn_browses;
    std::vector<DNS_RECORD_ *> trash;
    {
        tt::SysvScopedLock l(sd_lock);
        browse_op *op = nullptr;
        for (size_t i = 0; i < sd_active_browses.size(); i++) {
            if (sd_active_browses[i]->token == tok) {
                op = sd_active_browses[i];
                sd_active_browses.erase(sd_active_browses.begin() + (long)i);
                break;
            }
        }
        if (!op) {
            return sd_ring_has_locked(sd_cancelled_tokens, tok) ? (LONG)ERROR_CANCELLED_ : (LONG)ERROR_INVALID_PARAMETER;
        }
        op->cancelled = true;
        sd_ring_add_locked(sd_cancelled_tokens, tok);
        while (!op->queue.empty()) {
            if (op->queue.front().recs && tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(op->queue.front().recs);
            op->queue.pop_front();
        }
        /* Windows: cancelling a browse triggers one final callback with Status == ERROR_CANCELLED. */
        enqueue_browse_locked(op, ERROR_CANCELLED_, nullptr, spawn_browses, trash);
        sd_unref_browse_locked(op, trash); /* drop table ref; worker holds a ref until ERROR_CANCELLED finishes */
    }
    sd_free_trash(trash);
    sd_wake_pump();
    /* Never silently drop the guaranteed final ERROR_CANCELLED callback if spawn() fails. */
    for (browse_op *bop : spawn_browses) {
        if (!spawn(browse_worker_thread, bop)) browse_worker_thread(bop);
    }
    return 0;
}

static WINAPI DWORD tt_DnsServiceRegister(DNS_SERVICE_REGISTER_REQUEST_ *pRequest, DNS_SERVICE_CANCEL_ *pCancel)
{
    if (!pRequest) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(pRequest, sizeof *pRequest)) return ERROR_INVALID_PARAMETER;
    if (pCancel && !tt_mem_writable(pCancel, sizeof *pCancel)) return ERROR_INVALID_PARAMETER;
    DNS_SERVICE_REGISTER_REQUEST_ req;
    if (!tt_probe_peek_copy(&req, pRequest, sizeof req)) return ERROR_INVALID_PARAMETER;
    if (req.Version != DNS_QUERY_REQUEST_VERSION1_) return ERROR_INVALID_PARAMETER;
    if (!req.pServiceInstance || !req.pRegisterCompletionCallback || !tt_code_callable((const void *)req.pRegisterCompletionCallback))
        return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(req.pServiceInstance, sizeof(DNS_SERVICE_INSTANCE_))) return ERROR_INVALID_PARAMETER;
    if (req.hCredentials && !valid_dns_ctx(req.hCredentials)) return ERROR_INVALID_PARAMETER;

    DNS_SERVICE_INSTANCE_ inst_snap;
    if (!tt_probe_peek_copy(&inst_snap, req.pServiceInstance, sizeof inst_snap)) return ERROR_INVALID_PARAMETER;
    reg_service svc;
    if (DWORD s_err = service_from_instance(inst_snap, req.InterfaceIndex, req.unicastEnabled != 0, svc))
        return s_err;

    mdns_ensure_started();
    mdns_drain_if_idle();

    reg_op *op = new (std::nothrow) reg_op;
    if (!op) return ERROR_NOT_ENOUGH_MEMORY;
    op->svc = std::move(svc);
    op->cb = req.pRegisterCompletionCallback;
    op->ctx = req.pQueryContext;
    op->refs = 2; /* table + worker */

    uint32_t tok = 0;
    {
        tt::SysvScopedLock l(sd_lock);
        if (reg_conflict_locked(op->svc)) {
            delete op;
            return ERROR_ALREADY_EXISTS_;
        }
        if (pCancel) {
            tok = sd_alloc_token_locked(SD_TAG_REGISTER_);
            op->token = tok;
        }
    }
    if (!spawn(reg_worker_thread, op)) {
        delete op;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    {
        tt::SysvScopedLock l(sd_lock);
        if (op->state == SD_OP_PENDING && tt::try_vec_grow(sd_active_regs, sd_active_regs.size() + 1))
            sd_active_regs.push_back(op);
        else
            sd_unref_reg_locked(op);
    }
    if (pCancel) {
        void *tok_ptr = (void *)(uintptr_t)tok;
        (void)tt_probe_poke_copy(&pCancel->reserved, &tok_ptr, sizeof tok_ptr);
    }
    return DNS_REQUEST_PENDING_;
}

static WINAPI DWORD tt_DnsServiceRegisterCancel(DNS_SERVICE_CANCEL_ *pCancelHandle)
{
    if (!pCancelHandle || !tt_mem_readable(pCancelHandle, sizeof *pCancelHandle)) return ERROR_INVALID_PARAMETER;
    void *raw = nullptr;
    if (!tt_probe_peek_copy(&raw, &pCancelHandle->reserved, sizeof raw)) return ERROR_INVALID_PARAMETER;
    if (!raw) return (DWORD)ERROR_CANCELLED_;
    DNS_SERVICE_CANCEL_ csnap = { raw };
    uint32_t tok = 0;
    if (!decode_cancel_token(&csnap, SD_TAG_REGISTER_, tok)) return ERROR_INVALID_PARAMETER;

    reg_op *op = nullptr;
    {
        tt::SysvScopedLock l(sd_lock);
        for (size_t i = 0; i < sd_active_regs.size(); i++) {
            if (sd_active_regs[i]->token == tok) {
                op = sd_active_regs[i];
                sd_active_regs.erase(sd_active_regs.begin() + (long)i);
                break;
            }
        }
        if (!op) {
            if (sd_ring_take_locked(sd_completed_tokens, tok)) {
                sd_ring_add_locked(sd_cancelled_tokens, tok);
                return 0; /* already completed; no second callback */
            }
            return sd_ring_has_locked(sd_cancelled_tokens, tok) ? (DWORD)ERROR_CANCELLED_ : (DWORD)ERROR_INVALID_PARAMETER;
        }
        op->state = SD_OP_CANCELLED;
        sd_ring_add_locked(sd_cancelled_tokens, tok);
    }
    /* Table's ref transfers to reg_cancel_cb_thread */
    if (!spawn(reg_cancel_cb_thread, op)) reg_cancel_cb_thread(op);
    return 0;
}

static WINAPI DWORD tt_DnsServiceDeRegister(DNS_SERVICE_REGISTER_REQUEST_ *pRequest, DNS_SERVICE_CANCEL_ *pCancel)
{
    if (!pRequest || pCancel != nullptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(pRequest, sizeof *pRequest)) return ERROR_INVALID_PARAMETER;
    DNS_SERVICE_REGISTER_REQUEST_ req;
    if (!tt_probe_peek_copy(&req, pRequest, sizeof req)) return ERROR_INVALID_PARAMETER;
    if (req.Version != DNS_QUERY_REQUEST_VERSION1_) return ERROR_INVALID_PARAMETER;
    if (!req.pServiceInstance || !req.pRegisterCompletionCallback || !tt_code_callable((const void *)req.pRegisterCompletionCallback))
        return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(req.pServiceInstance, sizeof(DNS_SERVICE_INSTANCE_))) return ERROR_INVALID_PARAMETER;
    if (req.hCredentials && !valid_dns_ctx(req.hCredentials)) return ERROR_INVALID_PARAMETER;

    DNS_SERVICE_INSTANCE_ inst_snap;
    if (!tt_probe_peek_copy(&inst_snap, req.pServiceInstance, sizeof inst_snap)) return ERROR_INVALID_PARAMETER;
    std::string raw_inst, norm_inst;
    if (!safe_read_u8(inst_snap.pszInstanceName, 512, raw_inst) || !normalize_wire_name(raw_inst, norm_inst, false))
        return ERROR_INVALID_PARAMETER;
    std::string canon = canon_dns_name(norm_inst);
    DWORD want_if = inst_snap.dwInterfaceIndex ? inst_snap.dwInterfaceIndex : req.InterfaceIndex;

    /* Snapshot the matching service and allocate inst_copy BEFORE committing deregistration or
     * enqueueing browse/query workers so OOM can never leave browsers wedged with dispatching=true. */
    reg_service snap;
    {
        tt::SysvScopedLock l(sd_lock);
        size_t found = sd_reg_services.size();
        for (size_t i = 0; i < sd_reg_services.size(); i++) {
            if (sd_reg_services[i].canon_instance == canon && if_matches(want_if, sd_reg_services[i].if_index)) {
                found = i;
                break;
            }
        }
        if (found == sd_reg_services.size()) return ERROR_NOT_FOUND_;
        snap = sd_reg_services[found];
    }

    DNS_SERVICE_INSTANCE_ *inst_copy = instance_from_service(snap, false);
    if (!inst_copy) return ERROR_NOT_ENOUGH_MEMORY;

    SdPinSet *pin_set = new (std::nothrow) SdPinSet;
    SdBuiltSet *built_set = new (std::nothrow) SdBuiltSet;
    if (!pin_set || !built_set) {
        delete pin_set;
        delete built_set;
        tt_DnsServiceFreeInstance(inst_copy);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    tt::UnwindUndo pin_undo(nullptr, unwind_sd_pin_set, /*at_end=*/true);
    tt::UnwindUndo built_undo(nullptr, unwind_sd_built_set, /*at_end=*/false);

    reg_service removed;
    std::vector<BYTE> goodbye_pkt;
    std::vector<browse_op *> spawn_browses;
    std::vector<mdns_query_op *> spawn_queries;
    struct dereg_browse_target { browse_op *op; std::string canon_qname; bool allow_meta; DNS_RECORD_ *recs = nullptr; };
    struct dereg_query_target  { mdns_query_op *op; std::string canon_qname; WORD qtype; bool allow_meta; DNS_RECORD_ *recs = nullptr; };
    std::vector<dereg_browse_target> b_targets;
    std::vector<dereg_query_target> q_targets;
    {
        tt::SysvScopedLock l(sd_lock);
        size_t found = sd_reg_services.size();
        for (size_t i = 0; i < sd_reg_services.size(); i++) {
            if (sd_reg_services[i].canon_instance == canon && if_matches(want_if, sd_reg_services[i].if_index)) {
                found = i;
                break;
            }
        }
        if (found == sd_reg_services.size()) {
            delete pin_set;
            delete built_set;
            tt_DnsServiceFreeInstance(inst_copy);
            return ERROR_NOT_FOUND_;
        }
        removed = std::move(sd_reg_services[found]);
        sd_reg_services.erase(sd_reg_services.begin() + (long)found);
        /* Purge any cached records for this service instance so subsequent resolves cannot see stale entries. */
        sd_remote_cache.erase(removed.canon_instance);
        for (auto it = sd_remote_cache.begin(); it != sd_remote_cache.end(); ) {
            auto &v = it->second;
            size_t cw = 0;
            for (size_t i = 0; i < v.size(); i++) {
                const mdns_rr &rr = v[i].rr;
                if (!(rr.type == T_PTR_ && canon_dns_name(rr.target) == removed.canon_instance)) {
                    if (cw != i) v[cw] = std::move(v[i]);
                    cw++;
                }
            }
            v.erase(v.begin() + (ptrdiff_t)cw, v.end());
            if (v.empty()) it = sd_remote_cache.erase(it);
            else ++it;
        }
        bool any_other_type = has_service_of_type_locked(removed.canon_type, 0);
        goodbye_pkt = build_mdns_response_pkt(removed, 0, !any_other_type); /* RFC 6762 §10.1 goodbye (TTL=0) */

        for (browse_op *bop : sd_active_browses) {
            if (bop->cancelled || !if_matches(bop->if_index, removed.if_index)) continue;
            if (!tt::try_vec_grow(pin_set->b, pin_set->b.size() + 1) ||
                !tt::try_vec_grow(b_targets, b_targets.size() + 1)) continue;
            bool allow_meta = !has_service_of_type_locked(removed.canon_type, bop->if_index);
            bop->refs++;
            pin_set->b.push_back(bop);
            b_targets.push_back(dereg_browse_target{ bop, bop->canon_qname, allow_meta, nullptr });
        }

        for (mdns_query_op *qop : sd_active_queries) {
            if (qop->cancelled || !if_matches(qop->if_index, removed.if_index)) continue;
            if (!tt::try_vec_grow(pin_set->q, pin_set->q.size() + 1) ||
                !tt::try_vec_grow(q_targets, q_targets.size() + 1)) continue;
            bool allow_meta = !has_service_of_type_locked(removed.canon_type, qop->if_index);
            qop->refs++;
            pin_set->q.push_back(qop);
            q_targets.push_back(dereg_query_target{ qop, qop->canon_qname, qop->qtype, allow_meta, nullptr });
        }
        if (!b_targets.empty() || !q_targets.empty()) {
            built_set->inst = inst_copy;
            pin_undo.held(pin_set);
            built_undo.held(built_set);
        }
    }

    if (!b_targets.empty() || !q_targets.empty()) {
        for (dereg_browse_target &bt : b_targets)
            bt.recs = build_browse_records_for_service(removed, bt.canon_qname, 0, bt.allow_meta, &built_set->recs);
        for (dereg_query_target &qt : q_targets)
            qt.recs = build_query_records_for_service(removed, qt.canon_qname, qt.qtype, 0, false, qt.allow_meta, &built_set->recs);
        std::vector<DNS_RECORD_ *> trash;
        (void)tt::try_vec_grow(trash, b_targets.size() + q_targets.size());
        {
            tt::SysvScopedLock l(sd_lock);
            for (dereg_browse_target &bt : b_targets) {
                if (bt.recs) {
                    if (!bt.op->cancelled) enqueue_browse_locked(bt.op, 0, bt.recs, spawn_browses, trash);
                    else if (tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(bt.recs);
                }
                sd_unref_browse_locked(bt.op, trash);
            }
            for (dereg_query_target &qt : q_targets) {
                if (qt.recs) enqueue_query_locked(qt.op, qt.recs, spawn_queries, trash);
                sd_unref_query_locked(qt.op, trash);
            }
            built_set->recs.clear();
            built_set->inst = nullptr;
            built_undo.end();
            pin_undo.end();
        }
        sd_free_trash(trash);
    }
    delete built_set;
    delete pin_set;

    if (!goodbye_pkt.empty()) {
        sd_record_sent_resp(goodbye_pkt);
        mdns_send_multicast(goodbye_pkt);
    }
    sd_wake_pump();
    launch_browse_workers(spawn_browses);
    launch_query_workers(spawn_queries);

    dereg_op *dop = new (std::nothrow) dereg_op{ req.pRegisterCompletionCallback, req.pQueryContext, inst_copy };
    if (!dop || !spawn(dereg_worker_thread, dop)) {
        tt_DnsServiceFreeInstance(inst_copy);
        delete dop;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return DNS_REQUEST_PENDING_;
}

static WINAPI LONG tt_DnsServiceResolve(DNS_SERVICE_RESOLVE_REQUEST_ *pRequest, DNS_SERVICE_CANCEL_ *pCancel)
{
    if (!pRequest || !pCancel) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(pRequest, sizeof *pRequest) || !tt_mem_writable(pCancel, sizeof *pCancel))
        return ERROR_INVALID_PARAMETER;
    DNS_SERVICE_RESOLVE_REQUEST_ req;
    if (!tt_probe_peek_copy(&req, pRequest, sizeof req)) return ERROR_INVALID_PARAMETER;
    if (req.Version != DNS_QUERY_REQUEST_VERSION1_) return ERROR_INVALID_PARAMETER;
    if (!req.QueryName || !req.pResolveCompletionCallback || !tt_code_callable((const void *)req.pResolveCompletionCallback))
        return ERROR_INVALID_PARAMETER;

    std::string raw_qname, qname;
    if (!safe_read_u8(req.QueryName, 512, raw_qname) || !normalize_wire_name(raw_qname, qname, false))
        return ERROR_INVALID_PARAMETER;
    std::string canon = canon_dns_name(qname);

    mdns_ensure_started();
    mdns_drain_if_idle();

    resolve_op *op = new (std::nothrow) resolve_op;
    if (!op) return ERROR_NOT_ENOUGH_MEMORY;
    op->if_index = req.InterfaceIndex;
    op->query_name = qname;
    op->canon_qname = canon;
    op->cb = req.pResolveCompletionCallback;
    op->ctx = req.pQueryContext;
    op->next_send_ms = sd_now_ms() + 1000;
    op->resend_ms = 2000;

    uint32_t tok = 0;
    bool found_local = false;
    bool list_oom = false;
    reg_service local_svc;
    DNS_SERVICE_INSTANCE_ *cached_inst = nullptr;
    std::string need_host;
    {
        tt::SysvScopedLock l(sd_lock);
        tok = sd_alloc_token_locked(SD_TAG_RESOLVE_);
        op->token = tok;
        for (const reg_service &svc : sd_reg_services) {
            if (svc.canon_instance == canon && if_matches(op->if_index, svc.if_index)) {
                local_svc = svc;
                found_local = true;
                op->next_send_ms = 0;
                op->refs++; /* table + local worker */
                break;
            }
        }
        if (!found_local) {
            int64_t now = sd_now_ms();
            cached_inst = build_instance_from_cache_locked(canon, qname, op->if_index, now, true, &need_host);
            if (cached_inst) {
                op->state = SD_OP_DONE;
                sd_ring_add_locked(sd_completed_tokens, tok);
                sd_unref_resolve_locked(op);
            } else if (!tt::try_vec_grow(sd_active_resolves, sd_active_resolves.size() + 1)) {
                list_oom = true;
                delete op;
            } else {
                if (!need_host.empty()) {
                    op->queried_host = true;
                    op->srv_fallback_ms = now + 500;
                }
                sd_active_resolves.push_back(op);
            }
        }
    }
    if (list_oom) return ERROR_NOT_ENOUGH_MEMORY;

    if (found_local) {
        local_resolve_arg *arg = new (std::nothrow) local_resolve_arg{ op, std::move(local_svc), true };
        if (!arg || !spawn(resolve_local_worker_thread, arg)) {
            delete arg;
            delete op;
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        {
            tt::SysvScopedLock l(sd_lock);
            if (op->state == SD_OP_PENDING && tt::try_vec_grow(sd_active_resolves, sd_active_resolves.size() + 1))
                sd_active_resolves.push_back(op);
            else
                sd_unref_resolve_locked(op);
        }
        void *tok_ptr = (void *)(uintptr_t)tok;
        (void)tt_probe_poke_copy(&pCancel->reserved, &tok_ptr, sizeof tok_ptr);
        return (LONG)DNS_REQUEST_PENDING_;
    }

    if (cached_inst) {
        resolve_delivery *d = new (std::nothrow) resolve_delivery{ req.pResolveCompletionCallback, req.pQueryContext, 0, cached_inst };
        if (!d || !spawn(resolve_cb_thread, d)) {
            {
                tt::SysvScopedLock l(sd_lock);
                sd_ring_take_locked(sd_completed_tokens, tok);
            }
            tt_DnsServiceFreeInstance(cached_inst);
            delete d;
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        void *tok_ptr = (void *)(uintptr_t)tok;
        (void)tt_probe_poke_copy(&pCancel->reserved, &tok_ptr, sizeof tok_ptr);
        return (LONG)DNS_REQUEST_PENDING_;
    }

    void *tok_ptr = (void *)(uintptr_t)tok;
    if (!tt_probe_poke_copy(&pCancel->reserved, &tok_ptr, sizeof tok_ptr)) {
        bool removed = false;
        {
            tt::SysvScopedLock l(sd_lock);
            for (size_t i = 0; i < sd_active_resolves.size(); i++) {
                if (sd_active_resolves[i] == op) {
                    sd_active_resolves.erase(sd_active_resolves.begin() + (long)i);
                    sd_unref_resolve_locked(op);
                    removed = true;
                    break;
                }
            }
        }
        return removed ? (LONG)ERROR_INVALID_PARAMETER : (LONG)DNS_REQUEST_PENDING_;
    }

    std::vector<BYTE> qs = build_mdns_query_pkt(qname, T_SRV_);
    std::vector<BYTE> qt = build_mdns_query_pkt(qname, T_TXT_);
    if (!qs.empty()) mdns_send_multicast(qs);
    if (!qt.empty()) mdns_send_multicast(qt);
    if (!need_host.empty()) {
        std::vector<BYTE> q4 = build_mdns_query_pkt(need_host, T_A_);
        std::vector<BYTE> q6 = build_mdns_query_pkt(need_host, T_AAAA_);
        if (!q4.empty()) mdns_send_multicast(q4);
        if (!q6.empty()) mdns_send_multicast(q6);
    }
    sd_wake_pump();
    return (LONG)DNS_REQUEST_PENDING_;
}

static WINAPI LONG tt_DnsServiceResolveCancel(DNS_SERVICE_CANCEL_ *pCancelHandle)
{
    if (!pCancelHandle || !tt_mem_readable(pCancelHandle, sizeof *pCancelHandle)) return ERROR_INVALID_PARAMETER;
    void *raw = nullptr;
    if (!tt_probe_peek_copy(&raw, &pCancelHandle->reserved, sizeof raw)) return ERROR_INVALID_PARAMETER;
    if (!raw) return (LONG)ERROR_CANCELLED_;
    DNS_SERVICE_CANCEL_ csnap = { raw };
    uint32_t tok = 0;
    if (!decode_cancel_token(&csnap, SD_TAG_RESOLVE_, tok)) return ERROR_INVALID_PARAMETER;

    resolve_delivery *d = nullptr;
    dns_svc_resolve_cb cancel_cb = nullptr;
    void *cancel_ctx = nullptr;
    {
        tt::SysvScopedLock l(sd_lock);
        resolve_op *op = nullptr;
        for (size_t i = 0; i < sd_active_resolves.size(); i++) {
            if (sd_active_resolves[i]->token == tok) {
                op = sd_active_resolves[i];
                sd_active_resolves.erase(sd_active_resolves.begin() + (long)i);
                break;
            }
        }
        if (!op) {
            if (sd_ring_take_locked(sd_completed_tokens, tok)) {
                sd_ring_add_locked(sd_cancelled_tokens, tok);
                return 0; /* already completed */
            }
            return sd_ring_has_locked(sd_cancelled_tokens, tok) ? (LONG)ERROR_CANCELLED_ : (LONG)ERROR_INVALID_PARAMETER;
        }
        op->state = SD_OP_CANCELLED;
        sd_ring_add_locked(sd_cancelled_tokens, tok);
        cancel_cb = op->cb;
        cancel_ctx = op->ctx;
        d = new (std::nothrow) resolve_delivery{ cancel_cb, cancel_ctx, ERROR_CANCELLED_, nullptr };
        sd_unref_resolve_locked(op);
    }
    sd_wake_pump();
    if (!d) { if (cancel_cb && tt_code_callable((const void *)cancel_cb)) { tt::AppCall app; cancel_cb(ERROR_CANCELLED_, cancel_ctx, nullptr); } }
    else if (!spawn(resolve_cb_thread, d)) resolve_cb_thread(d);
    return 0;
}

static WINAPI LONG tt_DnsStartMulticastQuery(MDNS_QUERY_REQUEST_ *pQueryRequest, MDNS_QUERY_HANDLE_ *pHandle)
{
    sd_drain_retired();
    if (!pQueryRequest || !pHandle) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(pQueryRequest, sizeof *pQueryRequest) || !tt_mem_writable(pHandle, sizeof *pHandle))
        return ERROR_INVALID_PARAMETER;
    MDNS_QUERY_REQUEST_ req;
    if (!tt_probe_peek_copy(&req, pQueryRequest, sizeof req)) return ERROR_INVALID_PARAMETER;
    if (req.Version != DNS_QUERY_REQUEST_VERSION1_) return ERROR_INVALID_PARAMETER;
    if (!req.Query || !req.pQueryCallback || !tt_code_callable((const void *)req.pQueryCallback) || req.QueryType == 0)
        return ERROR_INVALID_PARAMETER;

    std::u16string q16;
    if (!safe_read_wstr(req.Query, 256, q16) || q16.empty()) return ERROR_INVALID_PARAMETER;
    tt::U8 qu((const WCHAR *)q16.c_str());
    if (!qu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    std::string qname;
    if (!normalize_wire_name(qu.c_str(), qname, false))
        return ERROR_INVALID_PARAMETER;
    std::string canon = canon_dns_name(qname);

    /* Pre-fetch local host fallback outside sd_lock in case query targets <hostname>.local */
    std::string local_host = default_local_host();
    bool is_local_host_q = (canon == canon_dns_name(local_host)) &&
                           (req.QueryType == T_A_ || req.QueryType == T_AAAA_ || req.QueryType == T_ANY_);
    bool def4_ok = false, def6_ok = false;
    DWORD def4 = 0;
    BYTE def6[16] = {};
    if (is_local_host_q) default_local_addrs(req.InterfaceIndex, def4_ok, def4, def6_ok, def6);

    mdns_ensure_started();
    mdns_drain_if_idle();

    if (!tt::try_alloc_probe(sizeof(mdns_query_op) + 1024u)) return ERROR_NOT_ENOUGH_MEMORY;
    mdns_query_op *op = new (std::nothrow) mdns_query_op;
    if (!op) return ERROR_NOT_ENOUGH_MEMORY;
    op->query_options = req.QueryOptions;
    op->qtype = req.QueryType;
    op->if_index = req.InterfaceIndex;
    op->query_name = std::move(qname);
    op->canon_qname = std::move(canon);
    op->cb = req.pQueryCallback;
    op->ctx = req.pQueryContext;
    op->caller_handle = pHandle;
    op->next_send_ms = sd_now_ms() + 1000;
    op->resend_ms = 2000;

    uint32_t tok = 0;
    {
        tt::SysvScopedLock l(sd_lock);
        tok = sd_alloc_token_locked(SD_TAG_MDNS_QUERY_);
        op->token = tok;
    }

    /* Populate caller's opaque MDNS_QUERY_HANDLE strictly outside sd_lock before exposing op. */
    MDNS_QUERY_HANDLE_ h = {};
    memcpy(h.nameBuf, q16.c_str(), (q16.size() + 1) * sizeof(WCHAR));
    h.wType = req.QueryType;
    h.pSubscription = (void *)(uintptr_t)tok;
    h.stateNameData[0] = MDNS_HANDLE_MAGIC_;
    h.stateNameData[1] = tok;
    if (!tt_poke_copy(pHandle, &h, sizeof h)) {
        delete op;
        return ERROR_INVALID_PARAMETER;
    }

    SdBuiltSet *built_set = new (std::nothrow) SdBuiltSet;
    if (!built_set) {
        delete op;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    tt::UnwindUndo pin_undo(nullptr, unwind_query_unref_only, /*at_end=*/true);
    tt::UnwindUndo built_undo(nullptr, unwind_sd_built_set, /*at_end=*/false);

    std::vector<reg_service> snap_svcs;
    WORD qtype = op->qtype;
    bool list_oom = false;
    {
        tt::SysvScopedLock l(sd_lock);
        if (!tt::try_vec_grow(sd_active_queries, sd_active_queries.size() + 1)) {
            list_oom = true;
        } else {
            sd_active_queries.push_back(op);
            op->refs++; /* pin across off-lock record building */
            pin_undo.held(op);
            built_undo.held(built_set);
            for (const reg_service &svc : sd_reg_services)
                if (if_matches(op->if_index, svc.if_index) && tt::try_vec_grow(snap_svcs, snap_svcs.size() + 1))
                    snap_svcs.push_back(svc);
        }
    }
    if (list_oom) {
        MDNS_QUERY_HANDLE_ zh = {};
        (void)tt_probe_poke_copy(pHandle, &zh, sizeof zh);
        delete built_set;
        delete op;
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    DNS_RECORD_ *head = nullptr, **tail = &head;
    bool head_tracked = false;
    auto track_head = [&]() { if (!head_tracked && head) { built_set->recs.push_back(head); head_tracked = true; } };

    /* Check locally registered services (and local host A/AAAA) off sd_lock for immediate answers */
    std::unordered_set<std::string> seen_meta;
    std::unordered_set<DWORD> seen_a;
    std::vector<std::string> seen_aaaa;
    for (const reg_service &svc : snap_svcs) {
        if ((qtype == T_PTR_ || qtype == T_ANY_) && op->canon_qname == "_services._dns-sd._udp.local") {
            if (!seen_meta.insert(svc.canon_type).second) continue;
        }
        if ((qtype == T_A_ || qtype == T_ANY_) && op->canon_qname == svc.canon_host && svc.has_eff_ip4) {
            if (seen_a.insert(svc.eff_ip4).second) { append_rec(head, tail, make_a_rec(svc.host_name, svc.eff_ip4, MDNS_DEFAULT_TTL_, 1)); track_head(); }
            if (qtype == T_A_) continue;
        }
        if ((qtype == T_AAAA_ || qtype == T_ANY_) && op->canon_qname == svc.canon_host && svc.has_eff_ip6) {
            std::string k6((const char *)svc.eff_ip6, 16);
            bool dup = false;
            for (const std::string &e : seen_aaaa) if (e == k6) { dup = true; break; }
            if (!dup) { seen_aaaa.push_back(std::move(k6)); append_rec(head, tail, make_aaaa_rec(svc.host_name, svc.eff_ip6, MDNS_DEFAULT_TTL_, 1)); track_head(); }
            if (qtype == T_AAAA_) continue;
        }
        if (qtype != T_A_ && qtype != T_AAAA_) {
            append_query_records_for_service(head, tail, svc, op->canon_qname, qtype, MDNS_DEFAULT_TTL_, false, true, &built_set->recs, head_tracked);
        }
    }
    if (is_local_host_q) {
        if ((qtype == T_A_ || qtype == T_ANY_) && def4_ok && seen_a.insert(def4).second) {
            append_rec(head, tail, make_a_rec(local_host, def4, MDNS_DEFAULT_TTL_, 1));
            track_head();
        }
        if ((qtype == T_AAAA_ || qtype == T_ANY_) && def6_ok) {
            std::string k6((const char *)def6, 16);
            bool dup = false;
            for (const std::string &e : seen_aaaa) if (e == k6) { dup = true; break; }
            if (!dup) { append_rec(head, tail, make_aaaa_rec(local_host, def6, MDNS_DEFAULT_TTL_, 1)); track_head(); }
        }
    }
    std::vector<BYTE> qpkt = build_mdns_query_pkt(op->query_name, req.QueryType);

    std::vector<mdns_query_op *> spawn_queries;
    std::vector<DNS_RECORD_ *> trash;
    {
        tt::SysvScopedLock l(sd_lock);
        if (head) enqueue_query_locked(op, head, spawn_queries, trash);
        head = nullptr;
        built_set->recs.clear();
        sd_unref_query_locked(op, trash);
        built_undo.end();
        pin_undo.end();
    }
    delete built_set;
    sd_free_trash(trash);

    if (!qpkt.empty()) mdns_send_multicast(qpkt);
    sd_wake_pump();
    launch_query_workers(spawn_queries);
    return 0; /* Windows: DnsStartMulticastQuery returns ERROR_SUCCESS on success */
}

static WINAPI LONG tt_DnsStopMulticastQuery(MDNS_QUERY_HANDLE_ *pHandle)
{
    sd_drain_retired();
    if (!pHandle || !tt_mem_writable(pHandle, sizeof *pHandle)) return ERROR_INVALID_PARAMETER;
    ULONG state[2] = {};
    void *sub = nullptr;
    if (!tt_probe_peek_copy(state, (const BYTE *)pHandle + offsetof(MDNS_QUERY_HANDLE_, stateNameData), sizeof state) ||
        !tt_probe_peek_copy(&sub, (const BYTE *)pHandle + offsetof(MDNS_QUERY_HANDLE_, pSubscription), sizeof sub))
        return ERROR_INVALID_PARAMETER;
    if (state[0] != MDNS_HANDLE_MAGIC_ || sd_token_tag(state[1]) != SD_TAG_MDNS_QUERY_)
        return ERROR_INVALID_PARAMETER;
    uint32_t tok = state[1];

    std::vector<DNS_RECORD_ *> trash;
    {
        tt::SysvScopedLock l(sd_lock);
        mdns_query_op *op = nullptr;
        size_t found_idx = sd_active_queries.size();
        for (size_t i = 0; i < sd_active_queries.size(); i++) {
            if (sd_active_queries[i]->token == tok) {
                op = sd_active_queries[i];
                found_idx = i;
                break;
            }
        }
        if (!op) {
            return sd_ring_has_locked(sd_cancelled_tokens, tok) ? (LONG)ERROR_CANCELLED_ : (LONG)ERROR_INVALID_PARAMETER;
        }
        if ((uintptr_t)sub != (uintptr_t)tok)
            return ERROR_INVALID_PARAMETER;
        sd_active_queries.erase(sd_active_queries.begin() + (long)found_idx);
        op->cancelled = true;
        sd_ring_add_locked(sd_cancelled_tokens, tok);
        while (!op->queue.empty()) {
            if (op->queue.front() && tt::try_vec_grow(trash, trash.size() + 1)) trash.push_back(op->queue.front());
            op->queue.pop_front();
        }

        /* Wait for any in-flight callback unless called from inside that callback or during shutdown. */
        if (sd_in_cb_op.get() != op && op->dispatch_tid != tt_current()->tid && !sd_shutdown_in_progress() && !tt_process_only_exiter()) {
            while (op->dispatching && !sd_shutdown_in_progress() && !tt_process_only_exiter()) {
                if (op->dispatch_tid && tt_thread_tid_stopped(op->dispatch_tid, false)) break;
                tt_cond_wait_look(&sd_cond, &sd_lock);
            }
        }
        sd_unref_query_locked(op, trash);
    }
    sd_free_trash(trash);
    void *null_sub = nullptr;
    bool wrote = tt_poke_copy((BYTE *)pHandle + offsetof(MDNS_QUERY_HANDLE_, pSubscription), &null_sub, sizeof null_sub);
    sd_wake_pump();
    return wrote ? 0 : ERROR_INVALID_PARAMETER;
}

/* ================================================================== Topic 427: Heap, Strings, Types, System Info, Registration & Policy */

namespace {
constexpr DWORD DNS_ERROR_RCODE_YXDOMAIN_ = 9006;

std::atomic<bool>  g_bnode_enabled{ false };
std::atomic<LONG>  g_async_reg_refs{ 0 };
std::atomic<bool>  g_dhcp_reg_init{ false };

pthread_mutex_t dns_policy_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_dyn_reg_default = true;
bool g_adapter_dom_reg_default = true;
DWORD g_max_addr_reg_default = 1;
std::unordered_map<std::string, bool>  g_dyn_reg_adapters;
std::unordered_map<std::string, bool>  g_adapter_dom_reg_adapters;
std::unordered_map<std::string, DWORD> g_max_addr_reg_adapters;

struct dns_async_reg_entry {
    std::string adapter;
    std::string host;
    std::string domain;
    tt::TryBuf addrs;
    DWORD flags = 0;
};
std::vector<dns_async_reg_entry> g_async_regs;

struct dns_dhcp_reg_entry {
    DWORD ip4 = 0;
    std::string host;
    DWORD ttl = 0;
    DWORD flags = 0;
};
std::vector<dns_dhcp_reg_entry> g_dhcp_regs;

bool valid_charset(int cs) { return cs >= CS_UNICODE && cs <= CS_ANSI; }

bool read_dns_input_str(const void *src, DWORD cch, int cs, std::u16string &out16)
{
    out16.clear();
    if (!src || !valid_charset(cs)) return false;
    if (cs == CS_UNICODE) {
        if (cch == 0) return tt_peek_guest_wstr((const WCHAR *)src, out16);
        tt_probe_str_status st = tt_peek_cstr_u16((const WCHAR *)src, out16, cch, false);
        if (st == TT_PROBE_STR_OK) return true;
        if (st != TT_PROBE_STR_TOO_LONG) return false;
        if (!tt_peek_guest_wstr_n((const WCHAR *)src, cch, out16)) return false;
        size_t nul = out16.find(u'\0');
        if (nul != std::u16string::npos) out16.resize(nul);
        return true;
    }
    std::string raw;
    if (cch == 0) {
        if (!tt_peek_guest_astr((const char *)src, raw)) return false;
    } else {
        tt_probe_str_status st = tt_peek_cstr_u8((const char *)src, raw, cch, false);
        if (st == TT_PROBE_STR_TOO_LONG) {
            if (!tt::try_str_reset_resize(raw, cch)) return false;
            if (!tt_probe_peek_copy(raw.data(), src, cch)) { raw.clear(); return false; }
            size_t nul = raw.find('\0');
            if (nul != std::string::npos) raw.resize(nul);
        } else if (st != TT_PROBE_STR_OK) {
            return false;
        }
    }
    if (raw.empty()) return true;
    return cs == CS_UTF8 ? tt_utf8_to_u16(raw, out16) : tt_acp_to_u16(raw, out16);
}

bool encode_dns_output_str(const std::u16string &in16, int cs, std::vector<BYTE> &out)
{
    out.clear();
    if (!valid_charset(cs)) return false;
    if (cs == CS_UNICODE) {
        size_t bytes = 0;
        if (!tt::checked_add(in16.size(), (size_t)1, &bytes) || !tt::checked_mul(bytes, sizeof(WCHAR), &bytes)) return false;
        if (!tt::try_vec_grow(out, bytes)) return false;
        out.resize(bytes, 0);
        if (!in16.empty()) memcpy(out.data(), in16.data(), in16.size() * sizeof(WCHAR));
        return true;
    }
    char *u8 = tt_w2u((const WCHAR *)in16.c_str(), -1);
    if (!u8) return false;
    if (cs == CS_UTF8) {
        size_t len = strlen(u8);
        if (!tt::try_vec_grow(out, len + 1)) { free(u8); return false; }
        out.resize(len + 1, 0);
        if (len) memcpy(out.data(), u8, len);
        free(u8);
        return true;
    }
    tt::UA a(u8);
    const char *as = a.c_str();
    if (!as) { free(u8); return false; }
    size_t len = strlen(as);
    if (!tt::try_vec_grow(out, len + 1)) { free(u8); return false; }
    out.resize(len + 1, 0);
    if (len) memcpy(out.data(), as, len);
    free(u8);
    return true;
}

char *dns_alloc_cstr(const std::string &s)
{
    size_t need = 0;
    if (!tt::checked_add(s.size(), (size_t)1, &need)) return nullptr;
    char *p = (char *)dns_heap_alloc(need);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

void *dns_alloc_encoded(const std::string &utf8, int cs)
{
    std::u16string u16 = to16(utf8.c_str(), CS_UTF8);
    std::vector<BYTE> enc;
    if (!encode_dns_output_str(u16, cs, enc)) return nullptr;
    void *p = dns_heap_alloc(enc.size());
    if (!p) return nullptr;
    memcpy(p, enc.data(), enc.size());
    return p;
}

DWORD *dns_alloc_ip4_array(const std::vector<DWORD> &ips)
{
    size_t slots = ips.empty() ? 1 : ips.size();
    size_t bytes = 0;
    if (!tt::checked_add((size_t)1, slots, &bytes) || !tt::checked_mul(bytes, sizeof(DWORD), &bytes)) return nullptr;
    DWORD *arr = (DWORD *)dns_heap_alloc(bytes);
    if (!arr) return nullptr;
    arr[0] = (DWORD)ips.size();
    for (size_t i = 0; i < ips.size(); i++) arr[1 + i] = ips[i];
    return arr;
}

bool policy_adapter_key(const WCHAR *adapter, std::string &out)
{
    out.clear();
    if (!adapter) return true;
    std::u16string u16;
    if (!tt_peek_guest_wstr(adapter, u16)) return false;
    if (u16.empty()) return true;
    tt::U8 u8((const WCHAR *)u16.c_str());
    if (!u8.c_str()) return false;
    const char *s = u8.c_str();
    size_t ulen = strlen(s);
    if (ulen > 1 && s[ulen - 1] == '.') ulen--;
    if (!tt::try_str_reserve(out, ulen)) return false;
    out.assign(s, ulen);
    for (char &c : out)
        if (c >= 'A' && c <= 'Z') c = (char)(c + ('a' - 'A'));
    return true;
}

/* Split a UTF-16 DNS name into lowercase labels (at most one trailing dot stripped). */
bool split_dns_labels(const std::u16string &in, std::vector<std::u16string> &labels)
{
    labels.clear();
    if (in.empty()) return false;
    size_t len = in.size();
    if (in[len - 1] == u'.') len--;
    if (len == 0) return true; /* root "." */
    size_t a = 0;
    while (a <= len) {
        size_t e = a;
        while (e < len && in[e] != u'.') e++;
        if (e == a || e - a > 63) return false;
        std::u16string lbl;
        lbl.reserve(e - a);
        for (size_t i = a; i < e; i++) lbl.push_back(fold(in[i]));
        labels.push_back(std::move(lbl));
        if (e == len) break;
        a = e + 1;
    }
    return true;
}

/* Returns DNS_NAME_COMPARE_STATUS: 0 NotEqual, 1 Equal, 2 LeftParent, 3 RightParent, 4 Invalid */
DWORD compare_names_ex(const void *a, const void *b, int cs)
{
    if (!a || !b || !valid_charset(cs)) return 4;
    std::u16string ua, ub;
    if (!read_dns_input_str(a, 0, cs, ua) || !read_dns_input_str(b, 0, cs, ub)) return 4;
    std::vector<std::u16string> la, lb;
    if (!split_dns_labels(ua, la) || !split_dns_labels(ub, lb)) return 4;
    if (la.size() == lb.size()) {
        for (size_t i = 0; i < la.size(); i++)
            if (la[i] != lb[i]) return 0;
        return 1;
    }
    /* Check if the shorter label list is a right-aligned suffix (parent domain) of the longer. */
    if (la.size() < lb.size()) {
        size_t off = lb.size() - la.size();
        for (size_t i = 0; i < la.size(); i++)
            if (la[i] != lb[off + i]) return 0;
        return 2; /* LeftParent: a is parent of b */
    }
    size_t off = la.size() - lb.size();
    for (size_t i = 0; i < lb.size(); i++)
        if (la[off + i] != lb[i]) return 0;
    return 3; /* RightParent: b is parent of a */
}

struct dns_type_entry {
    WORD type;
    const char *name;
    bool writable;
};

const dns_type_entry g_dns_types[] = {
    { 1,      "A",          true  },
    { 2,      "NS",         true  },
    { 3,      "MD",         true  },
    { 4,      "MF",         true  },
    { 5,      "CNAME",      true  },
    { 6,      "SOA",        true  },
    { 7,      "MB",         true  },
    { 8,      "MG",         true  },
    { 9,      "MR",         true  },
    { 10,     "NULL",       true  },
    { 11,     "WKS",        true  },
    { 12,     "PTR",        true  },
    { 13,     "HINFO",      true  },
    { 14,     "MINFO",      true  },
    { 15,     "MX",         true  },
    { 16,     "TXT",        true  },
    { 17,     "RP",         true  },
    { 18,     "AFSDB",      true  },
    { 19,     "X25",        true  },
    { 20,     "ISDN",       true  },
    { 21,     "RT",         true  },
    { 24,     "SIG",        true  },
    { 25,     "KEY",        true  },
    { 28,     "AAAA",       true  },
    { 29,     "LOC",        true  },
    { 30,     "NXT",        true  },
    { 33,     "SRV",        true  },
    { 34,     "ATMA",       true  },
    { 35,     "NAPTR",      true  },
    { 36,     "KX",         true  },
    { 37,     "CERT",       true  },
    { 39,     "DNAME",      true  },
    { 41,     "OPT",        false },
    { 43,     "DS",         true  },
    { 44,     "SSHFP",      true  },
    { 45,     "IPSECKEY",   true  },
    { 46,     "RRSIG",      true  },
    { 47,     "NSEC",       true  },
    { 48,     "DNSKEY",     true  },
    { 49,     "DHCID",      true  },
    { 50,     "NSEC3",      true  },
    { 51,     "NSEC3PARAM", true  },
    { 52,     "TLSA",       true  },
    { 249,    "TKEY",       false },
    { 250,    "TSIG",       false },
    { 251,    "IXFR",       false },
    { 252,    "AXFR",       false },
    { 253,    "MAILB",      false },
    { 254,    "MAILA",      false },
    { 255,    "ANY",        false },
    { 0xFF01, "WINS",       true  },
    { 0xFF02, "WINSR",      true  },
};

std::string primary_domain_u8()
{
    std::string d = tt_fp::dns_domain();
    if (!d.empty()) return d;
    std::vector<std::string> sl = resolv_search_list();
    return sl.empty() ? std::string() : sl[0];
}

std::vector<DWORD> host_v4_dns_servers()
{
    std::vector<DWORD> out;
    for (const sockaddr_storage &s : tt_net::dns_servers()) {
        if (s.ss_family == AF_INET) {
            DWORD ip = 0;
            memcpy(&ip, &((const sockaddr_in *)&s)->sin_addr, 4);
            out.push_back(ip);
        }
    }
    return out;
}

std::vector<std::pair<DWORD, DWORD>> host_v4_addr_infos()
{
    std::vector<std::pair<DWORD, DWORD>> primary, loopback;
    for (const tt_net::ifc &i : tt_net::interfaces()) {
        bool is_lo = (i.iftype == 24) || (i.name == "lo");
        for (const tt_net::uaddr &u : i.v4) {
            if (u.a.ss_family != AF_INET) continue;
            DWORD ip = 0;
            memcpy(&ip, &((const sockaddr_in *)&u.a)->sin_addr, 4);
            DWORD mask = (u.prefix > 0 && u.prefix <= 32) ? htonl(0xFFFFFFFFu << (32 - u.prefix)) : 0;
            if (is_lo) loopback.emplace_back(ip, mask);
            else primary.emplace_back(ip, mask);
        }
    }
    if (!primary.empty()) return primary;
    if (!loopback.empty()) return loopback;
    return { { htonl(INADDR_LOOPBACK), htonl(0xFF000000u) } };
}

DNS_ADAPTER_INFORMATION_ *alloc_adapter_info(const std::string &guid_name, const std::string &domain,
                                             const std::vector<DWORD> &ips, const std::vector<DWORD> &masks,
                                             const std::vector<DWORD> &servers, DWORD info_flags)
{
    size_t extra_srv = servers.size() > 1 ? (servers.size() - 1) : 0;
    size_t extra_bytes = 0, total = 0;
    if (!tt::checked_mul(extra_srv, sizeof(DNS_SERVER_INFORMATION_), &extra_bytes) ||
        !tt::checked_add(sizeof(DNS_ADAPTER_INFORMATION_), extra_bytes, &total))
        return nullptr;
    DNS_ADAPTER_INFORMATION_ *ai = (DNS_ADAPTER_INFORMATION_ *)dns_heap_alloc(total);
    if (!ai) return nullptr;
    ai->pszAdapterGuidName = dns_alloc_cstr(guid_name);
    ai->pszDomain = dns_alloc_cstr(domain);
    ai->pIPAddresses = dns_alloc_ip4_array(ips);
    ai->pIPSubnetMasks = dns_alloc_ip4_array(masks);
    if (!ai->pszAdapterGuidName || !ai->pszDomain || !ai->pIPAddresses || !ai->pIPSubnetMasks) {
        dns_heap_free(ai->pszAdapterGuidName);
        dns_heap_free(ai->pszDomain);
        dns_heap_free(ai->pIPAddresses);
        dns_heap_free(ai->pIPSubnetMasks);
        dns_heap_free(ai);
        return nullptr;
    }
    ai->InfoFlags = info_flags;
    ai->cServerCount = (DWORD)servers.size();
    for (size_t i = 0; i < servers.size(); i++) {
        ai->aipServers[i].ipAddress = servers[i];
        ai->aipServers[i].Priority = 0;
    }
    std::vector<void *> owned_children;
    bool tracked = false;
    if (tt::try_vec_grow(owned_children, 4u)) {
        owned_children.push_back(ai->pszAdapterGuidName);
        owned_children.push_back(ai->pszDomain);
        owned_children.push_back(ai->pIPAddresses);
        owned_children.push_back(ai->pIPSubnetMasks);
        tt::SysvScopedLock l(dns_alloc_lock);
        if (tt::try_hash_insert_probe(dns_adapter_infos)) {
            dns_adapter_infos.emplace(ai, std::move(owned_children));
            tracked = true;
        }
    }
    if (!tracked) {
        dns_heap_free(ai->pszAdapterGuidName);
        dns_heap_free(ai->pszDomain);
        dns_heap_free(ai->pIPAddresses);
        dns_heap_free(ai->pIPSubnetMasks);
        dns_heap_free(ai);
        return nullptr;
    }
    return ai;
}

bool name_in_hosts_file(const std::string &canon_name)
{
    hosts_cache_ensure();
    tt::SysvScopedLock l(g_hosts_cache.lock);
    return std::binary_search(g_hosts_cache.canon_names.begin(), g_hosts_cache.canon_names.end(), canon_name);
}

LONG check_name_collision_impl(const void *name, DWORD options, int cs)
{
    if (!name) return ERROR_INVALID_PARAMETER;
    std::u16string u16;
    if (!read_dns_input_str(name, 0, cs, u16) || u16.empty()) return DNS_ERROR_INVALID_NAME_;
    DWORD vst = validate(u16.c_str(), DnsNameDomain_);
    if (vst && vst != DNS_ERROR_NON_RFC_NAME_) return (LONG)vst;
    tt::U8 u8s((const WCHAR *)u16.c_str());
    if (!u8s.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    std::string u8 = u8s.c_str();
    std::string cn = canon_dns_name(u8);
    if (cn == "localhost" || cn == canon_dns_name(tt_fp::dns_host_name()) || name_in_hosts_file(cn))
        return (LONG)DNS_ERROR_RCODE_YXDOMAIN_;
    if (options & DNS_QUERY_NO_WIRE_QUERY_) return 0;
    DNS_RECORD_ *recs = nullptr;
    DWORD st = query(u8.c_str(), T_A_, options, CS_UTF8, &recs);
    if (recs) { free_list(recs); return (LONG)DNS_ERROR_RCODE_YXDOMAIN_; }
    if (st == DNS_ERROR_RCODE_NAME_ERROR_ || st == DNS_INFO_NO_RECORDS_) return 0;
    return (LONG)st;
}

LONG add_record_set_impl(HANDLE hCreds, DNS_RECORD_ *pRecSet, DWORD dwOptions, void *pServerList, void *pReserved)
{
    (void)dwOptions;
    if (!pRecSet || pReserved || !valid_dns_ctx(hCreds)) return ERROR_INVALID_PARAMETER;
    if (!readable_dns_record(pRecSet)) return ERROR_INVALID_PARAMETER;
    record_server_list_ip(pServerList);
    return (LONG)DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
}

LONG modify_record_set_impl(HANDLE hCreds, DNS_RECORD_ *pCurSet, DNS_RECORD_ *pNewSet, DWORD dwOptions, void *pServerList, void *pReserved)
{
    (void)dwOptions;
    if ((!pCurSet && !pNewSet) || pReserved || !valid_dns_ctx(hCreds)) return ERROR_INVALID_PARAMETER;
    if (pCurSet && !readable_dns_record(pCurSet)) return ERROR_INVALID_PARAMETER;
    if (pNewSet && !readable_dns_record(pNewSet)) return ERROR_INVALID_PARAMETER;
    record_server_list_ip(pServerList);
    return (LONG)DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
}

WINAPI DWORD async_reg_host_addrs_impl(const void *adapter, const void *host, const void *addrs, DWORD addr_count,
                                const void *servers, DWORD server_count, const void *domain,
                                void *cb, void *ctx, DWORD flags, int cs)
{
    (void)cb; (void)ctx;
    if (!host) return ERROR_INVALID_PARAMETER;
    size_t addr_bytes = 0, srv_bytes = 0;
    if (addr_count > 0 && (!addrs || !tt::checked_mul((size_t)addr_count, sizeof(DWORD), &addr_bytes) ||
                           !tt_mem_readable(addrs, addr_bytes)))
        return ERROR_INVALID_PARAMETER;
    if (server_count > 0 && (!servers || !tt::checked_mul((size_t)server_count, sizeof(DWORD), &srv_bytes) ||
                             !tt_mem_readable(servers, srv_bytes)))
        return ERROR_INVALID_PARAMETER;
    std::u16string host16, adapter16, dom16;
    if (!read_dns_input_str(host, 0, cs, host16) || host16.empty()) return ERROR_INVALID_PARAMETER;
    if (adapter && !read_dns_input_str(adapter, 0, cs, adapter16)) return ERROR_INVALID_PARAMETER;
    if (domain && !read_dns_input_str(domain, 0, cs, dom16)) return ERROR_INVALID_PARAMETER;
    if (server_count > 0) {
        DWORD sip = 0;
        if (!tt_peek_copy(&sip, servers, sizeof sip)) return ERROR_INVALID_PARAMETER;
        if (sip != 0) g_last_update_ip.store(sip, std::memory_order_relaxed);
    }
    tt::U8 au((const WCHAR *)adapter16.c_str()), hu((const WCHAR *)host16.c_str()), du((const WCHAR *)dom16.c_str());
    if (!au.c_str() || !hu.c_str() || !du.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    dns_async_reg_entry e;
    e.adapter = au.c_str();
    e.host = hu.c_str();
    e.domain = du.c_str();
    e.flags = flags;
    if (addr_count > 0) {
        DWORD pe = peek_try_buf(addrs, addr_bytes, e.addrs);
        if (pe) return pe;
    }
    {
        tt::SysvScopedLock l(dns_policy_lock);
        if (!tt::try_vec_grow(g_async_regs, g_async_regs.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
        g_async_regs.push_back(std::move(e));
    }
    return 0;
}

LONG update_test_impl(HANDLE hContext, const void *pszName, DWORD dwOptions, void *pServerList, int cs)
{
    if (!pszName || !valid_dns_ctx(hContext)) return ERROR_INVALID_PARAMETER;
    std::u16string u16;
    if (!read_dns_input_str(pszName, 0, cs, u16) || u16.empty()) return DNS_ERROR_INVALID_NAME_;
    DWORD vst = validate(u16.c_str(), DnsNameDomain_);
    if (vst && vst != DNS_ERROR_NON_RFC_NAME_) return (LONG)vst;
    record_server_list_ip(pServerList);
    if (dwOptions & DNS_QUERY_NO_WIRE_QUERY_) return 0;
    return (LONG)DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
}
} // namespace

static WINAPI void *tt_DnsApiAlloc(DWORD size) { return dns_heap_alloc(size); }
static WINAPI void *tt_DnsApiAllocZero(DWORD size) { return dns_heap_alloc(size); }
static WINAPI void tt_DnsApiFree(void *pData);
static WINAPI void *tt_DnsApiRealloc(void *pMem, DWORD size)
{
    if (size > 0x7FFFFFFFu) return nullptr;
    if (!pMem) return dns_heap_alloc(size);
    if (!size) { tt_DnsApiFree(pMem); return nullptr; }
    bool is_custom = false;
    dns_custom_block blk = {};
    if (g_dns_custom_count.load(std::memory_order_acquire) != 0) {
        tt::SysvScopedLock l(dns_alloc_lock);
        auto it = dns_custom_allocs.find(pMem);
        if (it != dns_custom_allocs.end()) {
            is_custom = true;
            blk = it->second;
        }
    }
    void *np = nullptr;
    if (is_custom) {
        if (!blk.rfn || !tt_code_callable((const void *)blk.rfn)) return nullptr;
        { tt::AppCall app; np = blk.rfn(pMem, size); }
        if (np && !tt_mem_writable(np, size)) return nullptr;
    } else {
        np = tt_heap_realloc(pMem, size, false);
    }
    if (np && np != pMem) {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (is_custom) {
            if (auto nh = dns_custom_allocs.extract(pMem)) {
                nh.key() = np;
                nh.mapped() = blk;
                dns_custom_allocs.insert(std::move(nh));
            }
            g_dns_custom_count.store(dns_custom_allocs.size(), std::memory_order_release);
        }
        if (auto nh = dns_list_nodes.extract(pMem)) { nh.value() = np; dns_list_nodes.insert(std::move(nh)); }
        if (auto nh = dns_cache_nodes.extract(pMem)) { nh.value() = np; dns_cache_nodes.insert(std::move(nh)); }
        if (auto nh = dns_cache_names.extract(pMem)) { nh.value() = np; dns_cache_names.insert(std::move(nh)); }
    }
    return np;
}
static WINAPI void tt_DnsApiFree(void *pData)
{
    sd_drain_retired();
    if (!pData) return;
    int kind = 0;
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (dns_net_infos.count(pData)) kind = 2;
        else if (dns_search_infos.count(pData)) kind = 3;
        else if (dns_adapter_infos.count(pData)) kind = 4;
        else if (dns_list_nodes.erase(pData)) kind = 1;
        else { dns_cache_nodes.erase(pData); dns_cache_names.erase(pData); }
    }
    if (kind == 2) tt_DnsFreeNetworkInformation((DNS_NETWORK_INFORMATION_ *)pData);
    else if (kind == 3) tt_DnsFreeSearchInformation((DNS_SEARCH_INFORMATION_ *)pData);
    else if (kind == 4) tt_DnsFreeAdapterInformation((DNS_ADAPTER_INFORMATION_ *)pData);
    else dns_heap_free(pData);
}
static WINAPI void tt_DnsApiHeapReset(void *pAlloc, void *pRealloc, void *pFree)
{
    sd_drain_retired();
    if ((pAlloc && !tt_code_callable(pAlloc)) ||
        (pRealloc && !tt_code_callable(pRealloc)) ||
        (pFree && !tt_code_callable(pFree)))
        return;
    tt::SysvScopedLock l(dns_alloc_lock);
    g_dns_alloc = (dns_alloc_fn)pAlloc;
    g_dns_realloc = (dns_realloc_fn)pRealloc;
    g_dns_free = (dns_free_fn)pFree;
    g_dns_has_custom_alloc.store(pAlloc != nullptr, std::memory_order_release);
}
static WINAPI DNS_RECORD_ *tt_DnsAllocateRecord(WORD wBufferLength)
{
    size_t dsz = wBufferLength > sizeof(DNS_RECORD_::Data) ? (size_t)wBufferLength : sizeof(DNS_RECORD_::Data);
    size_t total = 0;
    if (!tt::checked_add(offsetof(DNS_RECORD_, Data), dsz, &total)) return nullptr;
    DNS_RECORD_ *r = (DNS_RECORD_ *)dns_list_alloc(total);
    if (r) r->wDataLength = wBufferLength;
    return r;
}

static WINAPI DWORD tt_DnsGetBufferLengthForStringCopy(const void *pchString, DWORD cchString, int CharSetIn, int CharSetOut)
{
    std::u16string u16;
    if (!read_dns_input_str(pchString, cchString, CharSetIn, u16)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::vector<BYTE> enc;
    if (!encode_dns_output_str(u16, CharSetOut, enc) || enc.size() > 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return (DWORD)enc.size();
}
static WINAPI DWORD tt_DnsCopyStringEx(void *pBuffer, const void *pszString, DWORD cchString, int CharSetIn, int CharSetOut)
{
    if (!pBuffer) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string u16;
    if (!read_dns_input_str(pszString, cchString, CharSetIn, u16)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::vector<BYTE> enc;
    if (!encode_dns_output_str(u16, CharSetOut, enc) || enc.size() > 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!tt_mem_writable(pBuffer, enc.size())) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    memcpy(pBuffer, enc.data(), enc.size());
    size_t nul_sz = (CharSetOut == CS_UNICODE) ? sizeof(WCHAR) : 1;
    tt_set_last_error(0);
    return (DWORD)(enc.size() >= nul_sz ? enc.size() - nul_sz : 0);
}
static WINAPI char *tt_DnsCreateStringCopy(const char *pchString, DWORD cchString)
{
    if (!pchString) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    size_t len = 0;
    if (cchString == 0) {
        if (!tt_peek_len(pchString, &len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
    } else {
        if (!tt_safe_strnlen(pchString, 1, cchString, &len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
    }
    size_t alloc_sz = 0;
    if (!tt::checked_add(len, (size_t)1, &alloc_sz)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    char *out = (char *)dns_heap_alloc(alloc_sz);
    if (!out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (len && !tt_peek_copy(out, pchString, len)) {
        dns_heap_free(out);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    out[len] = '\0';
    return out;
}
static WINAPI void *tt_DnsStringCopyAllocateEx(const void *pString, DWORD cchString, int CharSetIn, int CharSetOut)
{
    std::u16string u16;
    if (!read_dns_input_str(pString, cchString, CharSetIn, u16)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::vector<BYTE> enc;
    if (!encode_dns_output_str(u16, CharSetOut, enc) || enc.size() > 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    void *buf = dns_heap_alloc(enc.size());
    if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    memcpy(buf, enc.data(), enc.size());
    return buf;
}
static WINAPI char *tt_DnsCreateStandardDnsNameCopy(const char *pchName, DWORD cchName, DWORD dwFlag)
{
    (void)dwFlag;
    if (!pchName) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string nm;
    if (cchName == 0) {
        bool oom = false;
        if (!tt_peek_guest_astr(pchName, nm, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return nullptr;
        }
    } else {
        char chunk[256];
        size_t rem = cchName;
        const char *cur = pchName;
        while (rem > 0) {
            size_t step = rem < sizeof(chunk) ? rem : sizeof(chunk);
            size_t got = 0;
            bool ok = tt_peek_copy(chunk, cur, step, &got);
            const void *nul = got ? memchr(chunk, 0, got) : nullptr;
            size_t take = nul ? (size_t)((const char *)nul - chunk) : got;
            if (take) {
                size_t want = 0;
                if (!tt::checked_add(nm.size(), take, &want) || !tt::try_str_reserve(nm, want)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                nm.append(chunk, take);
            }
            if (nul) break;
            if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            cur += step;
            rem -= step;
        }
    }
    while (!nm.empty() && (nm.back() == ' ' || nm.back() == '\t')) nm.pop_back();
    size_t start = 0;
    while (start < nm.size() && (nm[start] == ' ' || nm[start] == '\t')) start++;
    nm.erase(0, start);
    if (nm.empty()) { tt_set_last_error(DNS_ERROR_INVALID_NAME_); return nullptr; }
    std::u16string u16 = to16(nm.c_str(), CS_UTF8);
    DWORD vst = validate(u16.c_str(), DnsNameDomain_);
    if (vst && vst != DNS_ERROR_NON_RFC_NAME_) { tt_set_last_error(vst); return nullptr; }
    return dns_alloc_cstr(nm);
}
static WINAPI DWORD tt_DnsNameCopy(BYTE *pBuffer, DWORD *pdwBufLength, const void *pchString, DWORD cchString, int CharSetIn, int CharSetOut)
{
    if (!pdwBufLength || !tt_mem_writable(pdwBufLength, sizeof *pdwBufLength)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::u16string u16;
    if (!read_dns_input_str(pchString, cchString, CharSetIn, u16)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::vector<BYTE> enc;
    if (!encode_dns_output_str(u16, CharSetOut, enc) || enc.size() > 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    DWORD need = (DWORD)enc.size();
    if (!pBuffer || *pdwBufLength < need) {
        *pdwBufLength = need;
        tt_set_last_error(ERROR_MORE_DATA_);
        return 0;
    }
    if (!tt_mem_writable(pBuffer, need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    memcpy(pBuffer, enc.data(), need);
    *pdwBufLength = need;
    return need;
}
static WINAPI void *tt_DnsNameCopyAllocate(const void *pchString, DWORD cchString, int CharSetIn, int CharSetOut)
{
    return tt_DnsStringCopyAllocateEx(pchString, cchString, CharSetIn, CharSetOut);
}
static WINAPI DWORD tt_DnsDowncaseDnsNameLabel(char *pchResult, DWORD cchResult, const char *pchLabel, DWORD cchLabel)
{
    if (!pchResult || !pchLabel) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::string dyn;
    char stack_buf[1025];
    char *buf = stack_buf;
    size_t len = 0;
    if (cchLabel == 0) {
        bool oom = false;
        if (!tt_peek_guest_astr(pchLabel, dyn, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return 0;
        }
        len = dyn.size();
        buf = dyn.data();
    } else if (cchLabel <= 1024u) {
        size_t max_in = (size_t)cchLabel;
        while (len < max_in) {
            if (len > UINTPTR_MAX - (uintptr_t)pchLabel) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            const char *cur = pchLabel + len;
            size_t rem = 4096u - ((uintptr_t)cur & 4095u);
            size_t chunk = max_in - len;
            if (chunk > rem) chunk = rem;
            if (!tt_peek_copy(stack_buf + len, cur, chunk)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            const void *z = memchr(stack_buf + len, 0, chunk);
            if (z) { len = (size_t)((const char *)z - stack_buf); break; }
            len += chunk;
        }
        stack_buf[len] = '\0';
    } else {
        size_t max_in = (size_t)cchLabel;
        while (len < max_in) {
            if (len > UINTPTR_MAX - (uintptr_t)pchLabel) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            const char *cur = pchLabel + len;
            size_t rem = 4096u - ((uintptr_t)cur & 4095u);
            size_t chunk = max_in - len;
            if (chunk > rem) chunk = rem;
            if (chunk > 1024u) chunk = 1024u;
            if (!tt_peek_copy(stack_buf, cur, chunk)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            const void *z = memchr(stack_buf, 0, chunk);
            size_t take = z ? (size_t)((const char *)z - stack_buf) : chunk;
            size_t need = 0;
            if (take && (!tt::checked_add(dyn.size(), take, &need) || !tt::try_str_reserve(dyn, need))) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
            if (take) dyn.append(stack_buf, take);
            len += take;
            if (z) break;
        }
        len = dyn.size();
        buf = dyn.data();
    }
    if (len >= (size_t)UINT32_MAX || cchResult < (DWORD)(len + 1u)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)buf[i];
        if (ch >= 'A' && ch <= 'Z') buf[i] = (char)(ch + ('a' - 'A'));
    }
    if (!tt_poke_copy(pchResult, buf, len + 1u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt_set_last_error(0);
    return (DWORD)len;
}
static WINAPI char *tt_DnsWriteReverseNameStringForIpAddress(char *pBuffer, DWORD ip4)
{
    if (!pBuffer) return nullptr;
    BYTE b[4];
    memcpy(b, &ip4, 4);
    char tmp[64];
    int n = snprintf(tmp, sizeof tmp, "%u.%u.%u.%u.in-addr.arpa.", b[3], b[2], b[1], b[0]);
    if (n <= 0 || (size_t)n >= sizeof tmp) return nullptr;
    if (!tt_mem_writable(pBuffer, (size_t)n + 1)) return nullptr;
    memcpy(pBuffer, tmp, (size_t)n + 1);
    return pBuffer + n;
}
static WINAPI char *tt_DnsCreateReverseNameStringForIpAddress(DWORD ip4)
{
    BYTE b[4];
    memcpy(b, &ip4, 4);
    char tmp[64];
    int n = snprintf(tmp, sizeof tmp, "%u.%u.%u.%u.in-addr.arpa.", b[3], b[2], b[1], b[0]);
    if (n <= 0 || (size_t)n >= sizeof tmp) return nullptr;
    return dns_alloc_cstr(std::string(tmp, (size_t)n));
}
static WINAPI char *tt_DnsIpv6AddressToString(char *pchString, const BYTE *pIp6Addr)
{
    if (!pchString || !pIp6Addr || !tt_mem_readable(pIp6Addr, 16)) return nullptr;
    char tmp[INET6_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET6, pIp6Addr, tmp, sizeof tmp)) return nullptr;
    size_t len = strlen(tmp);
    if (!tt_mem_writable(pchString, len + 1)) return nullptr;
    memcpy(pchString, tmp, len + 1);
    return pchString + len;
}
static WINAPI BOOL tt_DnsIpv6StringToAddress(BYTE *pIp6Addr, const char *pchString, DWORD dwStringLength)
{
    if (!pIp6Addr || !pchString || !tt_mem_writable(pIp6Addr, 16)) return FALSE;
    char tmp[128];
    if (dwStringLength == 0) {
        std::string snap;
        if (tt_peek_cstr_u8(pchString, snap, 128, false) != TT_PROBE_STR_OK || snap.empty()) return FALSE;
        memcpy(tmp, snap.data(), snap.size() + 1);
    } else {
        if (dwStringLength >= 128 || !tt_peek_copy(tmp, pchString, dwStringLength)) return FALSE;
        tmp[dwStringLength] = '\0';
    }
    in6_addr a6 = {};
    if (inet_pton(AF_INET6, tmp, &a6) != 1) return FALSE;
    return tt_poke_copy(pIp6Addr, &a6, 16) ? TRUE : FALSE;
}
static WINAPI BOOL tt_DnsIsAMailboxType(WORD wType)
{
    return (wType == 7 /* MB */ || wType == 8 /* MG */ || wType == 9 /* MR */ ||
            wType == 14 /* MINFO */ || wType == 17 /* RP */) ? TRUE : FALSE;
}
static WINAPI BYTE tt_DnsIsStatusRcode(LONG status)
{
    if (status >= 9001 && status <= 9018) return (BYTE)(status - 9000);
    return 0;
}
static WINAPI BOOL tt_DnsIsStringCountValidForTextType(WORD wType, WORD StringCount)
{
    switch (wType) {
    case T_TXT_: return StringCount >= 1 ? TRUE : FALSE;
    case 13 /* HINFO */: return StringCount == 2 ? TRUE : FALSE;
    case 19 /* X25 */:   return StringCount == 1 ? TRUE : FALSE;
    case 20 /* ISDN */:  return (StringCount == 1 || StringCount == 2) ? TRUE : FALSE;
    default: return FALSE;
    }
}
static WINAPI LONG tt_DnsMapRcodeToStatus(BYTE rcode)
{
    if (rcode == 0) return 0;
    if (rcode <= 18) return (LONG)rcode_error(rcode);
    return (LONG)DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
}
static const char *dns_guest_cstr(char **slot, const char *lit)
{
    char *cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    size_t len = strlen(lit) + 1u;
    char *p = static_cast<char *>(tt_heap_alloc(len, false));
    if (!p) return nullptr;
    memcpy(p, lit, len);
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(slot, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}
static WINAPI const char *tt_DnsStatusString(LONG status)
{
    static constexpr struct { DWORD code; const char *name; } kStatuses[] = {
        { 0,    "NO_ERROR" },
        { 87,   "ERROR_INVALID_PARAMETER" },
        { 120,  "ERROR_CALL_NOT_IMPLEMENTED" },
        { 123,  "ERROR_INVALID_NAME" },
        { 234,  "ERROR_MORE_DATA" },
        { 1223, "ERROR_CANCELLED" },
        { 1460, "ERROR_TIMEOUT" },
        { 9001, "DNS_ERROR_RCODE_FORMAT_ERROR" },
        { 9002, "DNS_ERROR_RCODE_SERVER_FAILURE" },
        { 9003, "DNS_ERROR_RCODE_NAME_ERROR" },
        { 9004, "DNS_ERROR_RCODE_NOT_IMPLEMENTED" },
        { 9005, "DNS_ERROR_RCODE_REFUSED" },
        { 9006, "DNS_ERROR_RCODE_YXDOMAIN" },
        { 9007, "DNS_ERROR_RCODE_YXRRSET" },
        { 9008, "DNS_ERROR_RCODE_NXRRSET" },
        { 9009, "DNS_ERROR_RCODE_NOTAUTH" },
        { 9010, "DNS_ERROR_RCODE_NOTZONE" },
        { 9016, "DNS_ERROR_RCODE_BADSIG" },
        { 9017, "DNS_ERROR_RCODE_BADKEY" },
        { 9018, "DNS_ERROR_RCODE_BADTIME" },
        { 9501, "DNS_INFO_NO_RECORDS" },
        { 9502, "DNS_ERROR_BAD_PACKET" },
        { 9506, "DNS_REQUEST_PENDING" },
        { 9556, "DNS_ERROR_NON_RFC_NAME" },
        { 9560, "DNS_ERROR_INVALID_NAME_CHAR" },
        { 9852, "DNS_ERROR_NO_DNS_SERVERS" },
    };
    static char *s_status_guest[sizeof(kStatuses) / sizeof(kStatuses[0])] = {};
    static char *s_unknown_guest = nullptr;
    DWORD code = (DWORD)status;
    for (size_t i = 0; i < sizeof(kStatuses) / sizeof(kStatuses[0]); i++)
        if (kStatuses[i].code == code) return dns_guest_cstr(&s_status_guest[i], kStatuses[i].name);
    return dns_guest_cstr(&s_unknown_guest, "DNS_STATUS_UNKNOWN");
}
static WINAPI BOOL tt_DnsNameCompare_UTF8(const char *a, const char *b)
{
    if (a == b) return TRUE;
    if (!a || !b) return FALSE;
    std::u16string ua, ub;
    if (!read_dns_input_str(a, 0, CS_UTF8, ua) || !read_dns_input_str(b, 0, CS_UTF8, ub)) return FALSE;
    return name_eq(ua.c_str(), ub.c_str()) ? TRUE : FALSE;
}
static WINAPI DWORD tt_DnsNameCompareEx_A(const char *a, const char *b, DWORD reserved) { (void)reserved; return compare_names_ex(a, b, CS_ANSI); }
static WINAPI DWORD tt_DnsNameCompareEx_W(const WCHAR *a, const WCHAR *b, DWORD reserved) { (void)reserved; return compare_names_ex(a, b, CS_UNICODE); }
static WINAPI DWORD tt_DnsNameCompareEx_UTF8(const char *a, const char *b, DWORD reserved) { (void)reserved; return compare_names_ex(a, b, CS_UTF8); }
static WINAPI DWORD tt_DnsRelationalCompare_W(const WCHAR *a, const WCHAR *b) { return compare_names_ex(a, b, CS_UNICODE); }
static WINAPI DWORD tt_DnsRelationalCompare_UTF8(const char *a, const char *b) { return compare_names_ex(a, b, CS_UTF8); }

static WINAPI LONG tt_DnsValidateNameOrIp_TempW(const WCHAR *pwszName, int Format)
{
    std::u16string u16;
    if (!read_dns_input_str(pwszName, 0, CS_UNICODE, u16) || u16.empty()) return (LONG)ERROR_INVALID_NAME_;
    tt::U8 u8s((const WCHAR *)u16.c_str());
    if (!u8s.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    std::string u8 = u8s.c_str();
    in_addr a4 = {};
    in6_addr a6 = {};
    if (inet_pton(AF_INET, u8.c_str(), &a4) == 1 || inet_pton(AF_INET6, u8.c_str(), &a6) == 1)
        return 0;
    return (LONG)validate(u16.c_str(), Format);
}
static char *g_dns_type_guest[sizeof(g_dns_types) / sizeof(g_dns_types[0])] = {};
static char *g_dns_type_unknown_guest = nullptr;
static WINAPI const char *tt_DnsRecordStringForType(WORD wType)
{
    for (size_t i = 0; i < sizeof(g_dns_types) / sizeof(g_dns_types[0]); i++)
        if (g_dns_types[i].type == wType) return dns_guest_cstr(&g_dns_type_guest[i], g_dns_types[i].name);
    return dns_guest_cstr(&g_dns_type_unknown_guest, "UNKNOWN");
}
static WINAPI const char *tt_DnsRecordStringForWritableType(WORD wType)
{
    for (size_t i = 0; i < sizeof(g_dns_types) / sizeof(g_dns_types[0]); i++)
        if (g_dns_types[i].type == wType)
            return g_dns_types[i].writable ? dns_guest_cstr(&g_dns_type_guest[i], g_dns_types[i].name) : nullptr;
    return nullptr;
}
static WINAPI WORD tt_DnsRecordTypeForName(const char *pszName, DWORD cchName)
{
    if (!pszName) return 0;
    char buf[64];
    size_t len = 0;
    if (cchName == 0) {
        std::string snap;
        if (tt_peek_cstr_u8(pszName, snap, 64, false) != TT_PROBE_STR_OK || snap.empty()) return 0;
        len = snap.size();
        memcpy(buf, snap.data(), len + 1);
    } else {
        if (cchName >= 64 || !tt_peek_copy(buf, pszName, cchName)) return 0;
        len = cchName;
        buf[len] = '\0';
    }
    for (const dns_type_entry &e : g_dns_types)
        if (!strcasecmp(buf, e.name)) return e.type;
    if (!strcasecmp(buf, "ALL") || !strcmp(buf, "*")) return T_ANY_;
    if (!strcasecmp(buf, "TEXT")) return T_TXT_;
    if (len > 4 && !strncasecmp(buf, "TYPE", 4)) {
        unsigned long v = 0;
        bool ok = true;
        for (size_t i = 4; i < len; i++) {
            if (buf[i] < '0' || buf[i] > '9') { ok = false; break; }
            v = v * 10u + (unsigned long)(buf[i] - '0');
            if (v > 0xFFFFu) { ok = false; break; }
        }
        if (ok && v > 0) return (WORD)v;
    }
    return 0;
}
static WINAPI DWORD tt_DnsWinsRecordFlagForString(const char *pchName, DWORD cchName)
{
    if (!pchName) return 0;
    char buf[64];
    if (cchName == 0) {
        std::string snap;
        if (tt_peek_cstr_u8(pchName, snap, 64, false) != TT_PROBE_STR_OK || snap.empty()) return 0;
        memcpy(buf, snap.data(), snap.size() + 1);
    } else {
        if (cchName >= 64 || !tt_peek_copy(buf, pchName, cchName)) return 0;
        buf[cchName] = '\0';
    }
    if (!strcasecmp(buf, "LOCAL")) return 0x00010000u;
    if (!strcasecmp(buf, "SCOPE")) return 0x80000000u;
    return 0;
}
static WINAPI char *tt_DnsWinsRecordFlagString(DWORD dwFlag, char *pchBuf)
{
    if (!pchBuf) return nullptr;
    const char *s = (dwFlag & 0x00010000u) ? "LOCAL" : (dwFlag & 0x80000000u) ? "SCOPE" : "";
    size_t len = strlen(s);
    if (!tt_mem_writable(pchBuf, len + 1)) return nullptr;
    memcpy(pchBuf, s, len + 1);
    return pchBuf + len;
}
static WINAPI DWORD tt_GetCurrentTimeInSeconds(void)
{
    return (DWORD)time(nullptr);
}
static WINAPI DNS_SERVICE_INSTANCE_ *tt_DnsServiceCopyInstance(DNS_SERVICE_INSTANCE_ *pOrig)
{
    if (!pOrig || !tt_mem_readable(pOrig, sizeof *pOrig)) return nullptr;
    DNS_SERVICE_INSTANCE_ snap = {};
    if (!tt_peek_copy(&snap, pOrig, sizeof snap)) return nullptr;
    std::u16string inst_w, host_w;
    if (snap.pszInstanceName && !safe_read_wstr(snap.pszInstanceName, 0, inst_w)) return nullptr;
    if (snap.pszHostName && !safe_read_wstr(snap.pszHostName, 0, host_w)) return nullptr;
    DWORD ip4_val = 0;
    BYTE ip6_val[16] = {};
    if (snap.ip4Address && !tt_peek_copy(&ip4_val, snap.ip4Address, sizeof(DWORD))) return nullptr;
    if (snap.ip6Address && !tt_peek_copy(ip6_val, snap.ip6Address, 16)) return nullptr;
    DNS_SERVICE_INSTANCE_ *copy = tt_DnsServiceConstructInstance(
        snap.pszInstanceName ? (const WCHAR *)inst_w.c_str() : nullptr,
        snap.pszHostName ? (const WCHAR *)host_w.c_str() : nullptr,
        snap.ip4Address ? &ip4_val : nullptr,
        snap.ip6Address ? ip6_val : nullptr,
        snap.wPort, snap.wPriority, snap.wWeight, snap.dwPropertyCount,
        (const WCHAR **)snap.keys, (const WCHAR **)snap.values);
    if (copy) copy->dwInterfaceIndex = snap.dwInterfaceIndex;
    return copy;
}

/* System / network / search / adapter DNS info */
static WINAPI char *tt_DnsGetHostName_A(void) { return (char *)dns_alloc_encoded(tt_fp::dns_host_name(), CS_ANSI); }
static WINAPI WCHAR *tt_DnsGetHostName_W(void) { return (WCHAR *)dns_alloc_encoded(tt_fp::dns_host_name(), CS_UNICODE); }
static WINAPI char *tt_DnsGetHostName_UTF8(void) { return (char *)dns_alloc_encoded(tt_fp::dns_host_name(), CS_UTF8); }
static WINAPI char *tt_DnsGetPrimaryDomainName_A(void) { return (char *)dns_alloc_encoded(primary_domain_u8(), CS_ANSI); }
static WINAPI WCHAR *tt_DnsGetPrimaryDomainName_W(void) { return (WCHAR *)dns_alloc_encoded(primary_domain_u8(), CS_UNICODE); }
static WINAPI char *tt_DnsGetPrimaryDomainName_UTF8(void) { return (char *)dns_alloc_encoded(primary_domain_u8(), CS_UTF8); }
static WINAPI WCHAR *tt_DnsGetDomainName(void) { return tt_DnsGetPrimaryDomainName_W(); }

static WINAPI DWORD tt_DnsGetDnsServerList(DWORD **ppDnsServerList)
{
    if (!ppDnsServerList || !tt_mem_writable(ppDnsServerList, sizeof *ppDnsServerList)) return 0;
    *ppDnsServerList = nullptr;
    std::vector<DWORD> srvs = host_v4_dns_servers();
    DWORD *arr = dns_alloc_ip4_array(srvs);
    if (!arr) return 0;
    *ppDnsServerList = arr;
    return (DWORD)srvs.size();
}
static WINAPI DWORD tt_DnsGetIpAddressList(DWORD **ppIpAddressList)
{
    if (!ppIpAddressList || !tt_mem_writable(ppIpAddressList, sizeof *ppIpAddressList)) return 0;
    *ppIpAddressList = nullptr;
    std::vector<std::pair<DWORD, DWORD>> infos = host_v4_addr_infos();
    std::vector<DWORD> ips;
    ips.reserve(infos.size());
    for (const auto &p : infos) ips.push_back(p.first);
    DWORD *arr = dns_alloc_ip4_array(ips);
    if (!arr) return 0;
    *ppIpAddressList = arr;
    return (DWORD)ips.size();
}
static WINAPI DWORD tt_DnsGetIpAddressInfoList(DNS_IP_ADDRESS_INFO_ **ppIpAddressInfoList)
{
    if (!ppIpAddressInfoList || !tt_mem_writable(ppIpAddressInfoList, sizeof *ppIpAddressInfoList)) return 0;
    *ppIpAddressInfoList = nullptr;
    std::vector<std::pair<DWORD, DWORD>> infos = host_v4_addr_infos();
    size_t bytes = 0;
    if (!tt::checked_mul(infos.size(), sizeof(DNS_IP_ADDRESS_INFO_), &bytes)) return 0;
    DNS_IP_ADDRESS_INFO_ *out = (DNS_IP_ADDRESS_INFO_ *)dns_heap_alloc(bytes ? bytes : sizeof(DNS_IP_ADDRESS_INFO_));
    if (!out) return 0;
    for (size_t i = 0; i < infos.size(); i++) {
        out[i].ipAddress = infos[i].first;
        out[i].subnetMask = infos[i].second;
    }
    *ppIpAddressInfoList = out;
    return (DWORD)infos.size();
}
static WINAPI void tt_DnsFreeAdapterInformation(DNS_ADAPTER_INFORMATION_ *pAdapterInfo)
{
    if (!pAdapterInfo) return;
    std::vector<void *> children;
    bool owned = false;
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        auto it = dns_adapter_infos.find(pAdapterInfo);
        if (it != dns_adapter_infos.end()) {
            owned = true;
            children = std::move(it->second);
            dns_adapter_infos.erase(it);
        }
    }
    if (!owned) return;
    for (void *c : children) dns_heap_free(c);
    dns_heap_free(pAdapterInfo);
}
static WINAPI DNS_SEARCH_INFORMATION_ *tt_DnsGetSearchInformation(void)
{
    std::string prim = primary_domain_u8();
    std::vector<std::string> sl = resolv_search_list();
    size_t extra = sl.size() > 1 ? (sl.size() - 1) : 0;
    size_t extra_bytes = 0, total = 0;
    if (!tt::checked_mul(extra, sizeof(char *), &extra_bytes) ||
        !tt::checked_add(sizeof(DNS_SEARCH_INFORMATION_), extra_bytes, &total))
        return nullptr;
    DNS_SEARCH_INFORMATION_ *si = (DNS_SEARCH_INFORMATION_ *)dns_heap_alloc(total);
    if (!si) return nullptr;
    std::vector<void *> children;
    children.reserve(1 + sl.size());
    si->pszPrimaryDomainName = dns_alloc_cstr(prim);
    if (!si->pszPrimaryDomainName) { dns_heap_free(si); return nullptr; }
    children.push_back(si->pszPrimaryDomainName);
    si->cNameCount = (DWORD)sl.size();
    for (size_t i = 0; i < sl.size(); i++) {
        si->aSearchListNames[i] = dns_alloc_cstr(sl[i]);
        if (!si->aSearchListNames[i]) {
            for (void *c : children) dns_heap_free(c);
            dns_heap_free(si);
            return nullptr;
        }
        children.push_back(si->aSearchListNames[i]);
    }
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (!tt::try_hash_insert_probe(dns_search_infos)) {
            l.unlock();
            for (void *c : children) dns_heap_free(c);
            dns_heap_free(si);
            return nullptr;
        }
        dns_search_infos[si] = std::move(children);
    }
    return si;
}
static WINAPI void tt_DnsFreeSearchInformation(DNS_SEARCH_INFORMATION_ *pSearchInfo)
{
    if (!pSearchInfo) return;
    std::vector<void *> children;
    bool owned = false;
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        auto it = dns_search_infos.find(pSearchInfo);
        if (it != dns_search_infos.end()) {
            owned = true;
            children = std::move(it->second);
            dns_search_infos.erase(it);
        }
    }
    if (!owned) return;
    for (void *c : children) dns_heap_free(c);
    dns_heap_free(pSearchInfo);
}
static WINAPI DNS_NETWORK_INFORMATION_ *tt_DnsGetNetworkInformation(void)
{
    DNS_SEARCH_INFORMATION_ *si = tt_DnsGetSearchInformation();
    if (!si) return nullptr;
    std::vector<DWORD> srvs = host_v4_dns_servers();
    std::string dom = primary_domain_u8();
    std::vector<DNS_ADAPTER_INFORMATION_ *> adapters;
    for (const tt_net::ifc &i : tt_net::interfaces()) {
        std::vector<DWORD> ips, masks;
        for (const tt_net::uaddr &u : i.v4) {
            if (u.a.ss_family != AF_INET) continue;
            DWORD ip = 0;
            memcpy(&ip, &((const sockaddr_in *)&u.a)->sin_addr, 4);
            DWORD mask = (u.prefix > 0 && u.prefix <= 32) ? htonl(0xFFFFFFFFu << (32 - u.prefix)) : 0;
            ips.push_back(ip);
            masks.push_back(mask);
        }
        std::string gname = tt_net::guid_str(tt_net::guid_of(i.name));
        DWORD flags = tt_net::up(i) ? 1u : 0u;
        DNS_ADAPTER_INFORMATION_ *ai = alloc_adapter_info(gname, dom, ips, masks, srvs, flags);
        if (!ai) {
            for (DNS_ADAPTER_INFORMATION_ *x : adapters) tt_DnsFreeAdapterInformation(x);
            tt_DnsFreeSearchInformation(si);
            return nullptr;
        }
        adapters.push_back(ai);
    }
    size_t extra = adapters.size() > 1 ? (adapters.size() - 1) : 0;
    size_t extra_bytes = 0, total = 0;
    if (!tt::checked_mul(extra, sizeof(DNS_ADAPTER_INFORMATION_ *), &extra_bytes) ||
        !tt::checked_add(sizeof(DNS_NETWORK_INFORMATION_), extra_bytes, &total)) {
        for (DNS_ADAPTER_INFORMATION_ *x : adapters) tt_DnsFreeAdapterInformation(x);
        tt_DnsFreeSearchInformation(si);
        return nullptr;
    }
    DNS_NETWORK_INFORMATION_ *ni = (DNS_NETWORK_INFORMATION_ *)dns_heap_alloc(total);
    if (!ni) {
        for (DNS_ADAPTER_INFORMATION_ *x : adapters) tt_DnsFreeAdapterInformation(x);
        tt_DnsFreeSearchInformation(si);
        return nullptr;
    }
    ni->pSearchInformation = si;
    ni->cAdapterCount = (DWORD)adapters.size();
    dns_net_info_owned own;
    own.search = si;
    own.adapters.reserve(adapters.size());
    for (size_t i = 0; i < adapters.size(); i++) {
        ni->aAdapterInfoList[i] = adapters[i];
        own.adapters.push_back(adapters[i]);
    }
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (!tt::try_hash_insert_probe(dns_net_infos)) {
            l.unlock();
            for (DNS_ADAPTER_INFORMATION_ *x : adapters) tt_DnsFreeAdapterInformation(x);
            tt_DnsFreeSearchInformation(si);
            dns_heap_free(ni);
            return nullptr;
        }
        dns_net_infos[ni] = std::move(own);
    }
    return ni;
}
static WINAPI void tt_DnsFreeNetworkInformation(DNS_NETWORK_INFORMATION_ *pNetInfo)
{
    if (!pNetInfo) return;
    dns_net_info_owned own = {};
    bool owned = false;
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        auto it = dns_net_infos.find(pNetInfo);
        if (it != dns_net_infos.end()) {
            owned = true;
            own = std::move(it->second);
            dns_net_infos.erase(it);
        }
    }
    if (!owned) return;
    tt_DnsFreeSearchInformation((DNS_SEARCH_INFORMATION_ *)own.search);
    for (void *a : own.adapters) tt_DnsFreeAdapterInformation((DNS_ADAPTER_INFORMATION_ *)a);
    dns_heap_free(pNetInfo);
}
static WINAPI DWORD tt_DnsGetLastServerUpdateIP(void)
{
    return g_last_update_ip.load(std::memory_order_relaxed);
}
static WINAPI LONG tt_DnsFindAuthoritativeZone(const char *pszName, DWORD dwFlags, void *aipQueryServers, DNS_NETWORK_INFORMATION_ **ppNetworkInfo)
{
    if (!pszName || !ppNetworkInfo || !tt_mem_writable(ppNetworkInfo, sizeof *ppNetworkInfo))
        return ERROR_INVALID_PARAMETER;
    *ppNetworkInfo = nullptr;
    std::u16string u16;
    if (!read_dns_input_str(pszName, 0, CS_UTF8, u16) || u16.empty()) return (LONG)DNS_ERROR_INVALID_NAME_;
    DWORD vst = validate(u16.c_str(), DnsNameDomain_);
    if (vst && vst != DNS_ERROR_NON_RFC_NAME_) return (LONG)vst;
    tt::U8 nmu((const WCHAR *)u16.c_str());
    if (!nmu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    std::string nm = nmu.c_str();

    std::vector<DWORD> srvs;
    if (aipQueryServers) {
        if (!tt_mem_readable(aipQueryServers, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
        DWORD cnt = 0;
        memcpy(&cnt, aipQueryServers, sizeof cnt);
        if (cnt > 0) {
            size_t total_bytes = 0;
            if (cnt == UINT32_MAX || !tt::checked_mul((size_t)cnt + 1u, sizeof(DWORD), &total_bytes) ||
                !tt_mem_readable(aipQueryServers, total_bytes))
                return ERROR_INVALID_PARAMETER;
            if (!tt::try_vec_grow(srvs, cnt)) return ERROR_NOT_ENOUGH_MEMORY;
            srvs.resize(cnt);
            if (!tt_peek_copy(srvs.data(), (const BYTE *)aipQueryServers + sizeof(DWORD), (size_t)cnt * sizeof(DWORD)))
                return ERROR_INVALID_PARAMETER;
            if (srvs[0] != 0) g_last_update_ip.store(srvs[0], std::memory_order_relaxed);
        }
    }
    if (srvs.empty()) srvs = host_v4_dns_servers();

    std::string cn = canon_dns_name(nm);
    bool is_local = (cn == "localhost" || cn == "." || (dwFlags & DNS_QUERY_NO_WIRE_QUERY_));
    if (!is_local) {
        DNS_RECORD_ *recs = nullptr;
        DWORD st = query(nm.c_str(), T_SOA_, dwFlags, CS_UTF8, &recs);
        if (recs) free_list(recs);
        if (st != 0) return (LONG)st;
    }
    if (srvs.empty()) srvs.push_back(htonl(INADDR_LOOPBACK));
    g_last_update_ip.store(srvs[0], std::memory_order_relaxed);

    DNS_SEARCH_INFORMATION_ *si = (DNS_SEARCH_INFORMATION_ *)dns_heap_alloc(sizeof(DNS_SEARCH_INFORMATION_));
    if (!si) return ERROR_NOT_ENOUGH_MEMORY;
    si->pszPrimaryDomainName = dns_alloc_cstr(nm);
    if (!si->pszPrimaryDomainName) { dns_heap_free(si); return ERROR_NOT_ENOUGH_MEMORY; }
    si->cNameCount = 0;
    std::vector<void *> si_children;
    if (!tt::try_vec_grow(si_children, 1u)) {
        dns_heap_free(si->pszPrimaryDomainName);
        dns_heap_free(si);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    si_children.push_back(si->pszPrimaryDomainName);
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (!tt::try_hash_insert_probe(dns_search_infos)) {
            l.unlock();
            dns_heap_free(si->pszPrimaryDomainName);
            dns_heap_free(si);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        dns_search_infos.emplace(si, std::move(si_children));
    }

    DNS_ADAPTER_INFORMATION_ *ai = alloc_adapter_info("FAZ", nm, {}, {}, srvs, 1);
    if (!ai) { tt_DnsFreeSearchInformation(si); return ERROR_NOT_ENOUGH_MEMORY; }

    DNS_NETWORK_INFORMATION_ *ni = (DNS_NETWORK_INFORMATION_ *)dns_heap_alloc(sizeof(DNS_NETWORK_INFORMATION_));
    if (!ni) { tt_DnsFreeAdapterInformation(ai); tt_DnsFreeSearchInformation(si); return ERROR_NOT_ENOUGH_MEMORY; }
    ni->pSearchInformation = si;
    ni->cAdapterCount = 1;
    ni->aAdapterInfoList[0] = ai;
    dns_net_info_owned ni_own{ si, {} };
    if (!tt::try_vec_grow(ni_own.adapters, ni_own.adapters.size() + 1u)) {
        dns_heap_free(ni);
        tt_DnsFreeAdapterInformation(ai);
        tt_DnsFreeSearchInformation(si);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    ni_own.adapters.push_back(ai);
    {
        tt::SysvScopedLock l(dns_alloc_lock);
        if (!tt::try_hash_insert_probe(dns_net_infos)) {
            l.unlock();
            dns_heap_free(ni);
            tt_DnsFreeAdapterInformation(ai);
            tt_DnsFreeSearchInformation(si);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        dns_net_infos.emplace(ni, std::move(ni_own));
    }
    if (!tt_poke_copy(ppNetworkInfo, &ni, sizeof ni)) {
        tt_DnsFreeNetworkInformation(ni);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}

/* Registration policy & dynamic update APIs */
static WINAPI BOOL tt_DnsEnableDynamicRegistration(const WCHAR *pwszAdapterName)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(dns_policy_lock);
    if (k.empty()) g_dyn_reg_default = true;
    else {
        auto it = g_dyn_reg_adapters.find(k);
        if (it != g_dyn_reg_adapters.end()) it->second = true;
        else {
            if (!tt::try_hash_insert_probe(g_dyn_reg_adapters)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            g_dyn_reg_adapters.emplace(std::move(k), true);
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_DnsDisableDynamicRegistration(const WCHAR *pwszAdapterName)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(dns_policy_lock);
    if (k.empty()) g_dyn_reg_default = false;
    else {
        auto it = g_dyn_reg_adapters.find(k);
        if (it != g_dyn_reg_adapters.end()) it->second = false;
        else {
            if (!tt::try_hash_insert_probe(g_dyn_reg_adapters)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            g_dyn_reg_adapters.emplace(std::move(k), false);
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_DnsIsDynamicRegistrationEnabled(const WCHAR *pwszAdapterName)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(dns_policy_lock);
    if (!k.empty()) {
        auto it = g_dyn_reg_adapters.find(k);
        if (it != g_dyn_reg_adapters.end()) return it->second ? TRUE : FALSE;
    }
    return g_dyn_reg_default ? TRUE : FALSE;
}
static WINAPI BOOL tt_DnsEnableAdapterDomainNameRegistration(const WCHAR *pwszAdapterName)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(dns_policy_lock);
    if (k.empty()) g_adapter_dom_reg_default = true;
    else {
        auto it = g_adapter_dom_reg_adapters.find(k);
        if (it != g_adapter_dom_reg_adapters.end()) it->second = true;
        else {
            if (!tt::try_hash_insert_probe(g_adapter_dom_reg_adapters)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            g_adapter_dom_reg_adapters.emplace(std::move(k), true);
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_DnsDisableAdapterDomainNameRegistration(const WCHAR *pwszAdapterName)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(dns_policy_lock);
    if (k.empty()) g_adapter_dom_reg_default = false;
    else {
        auto it = g_adapter_dom_reg_adapters.find(k);
        if (it != g_adapter_dom_reg_adapters.end()) it->second = false;
        else {
            if (!tt::try_hash_insert_probe(g_adapter_dom_reg_adapters)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            g_adapter_dom_reg_adapters.emplace(std::move(k), false);
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_DnsIsAdapterDomainNameRegistrationEnabled(const WCHAR *pwszAdapterName)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(dns_policy_lock);
    if (!k.empty()) {
        auto it = g_adapter_dom_reg_adapters.find(k);
        if (it != g_adapter_dom_reg_adapters.end()) return it->second ? TRUE : FALSE;
    }
    return g_adapter_dom_reg_default ? TRUE : FALSE;
}
static WINAPI DWORD tt_DnsGetMaxNumberOfAddressesToRegister(const WCHAR *pwszAdapterName)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::SysvScopedLock l(dns_policy_lock);
    if (!k.empty()) {
        auto it = g_max_addr_reg_adapters.find(k);
        if (it != g_max_addr_reg_adapters.end()) return it->second;
    }
    return g_max_addr_reg_default;
}
static WINAPI DWORD tt_DnsSetMaxNumberOfAddressesToRegister(const WCHAR *pwszAdapterName, DWORD dwMaxCount)
{
    std::string k;
    if (!policy_adapter_key(pwszAdapterName, k)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock l(dns_policy_lock);
    if (k.empty()) g_max_addr_reg_default = dwMaxCount;
    else {
        auto it = g_max_addr_reg_adapters.find(k);
        if (it != g_max_addr_reg_adapters.end()) it->second = dwMaxCount;
        else {
            if (!tt::try_hash_insert_probe(g_max_addr_reg_adapters)) return ERROR_NOT_ENOUGH_MEMORY;
            g_max_addr_reg_adapters.emplace(std::move(k), dwMaxCount);
        }
    }
    return 0;
}
static WINAPI DWORD tt_DnsEnableBNodeResolverThread(void)
{
    g_bnode_enabled.store(true, std::memory_order_relaxed);
    return 0;
}
static WINAPI DWORD tt_DnsDisableBNodeResolverThread(void)
{
    g_bnode_enabled.store(false, std::memory_order_relaxed);
    return 0;
}

static WINAPI LONG tt_DnsAddRecordSet_A(HANDLE h, DNS_RECORD_ *r, DWORD o, void *s, void *res) { return add_record_set_impl(h, r, o, s, res); }
static WINAPI LONG tt_DnsAddRecordSet_W(HANDLE h, DNS_RECORD_ *r, DWORD o, void *s, void *res) { return add_record_set_impl(h, r, o, s, res); }
static WINAPI LONG tt_DnsAddRecordSet_UTF8(HANDLE h, DNS_RECORD_ *r, DWORD o, void *s, void *res) { return add_record_set_impl(h, r, o, s, res); }
static WINAPI LONG tt_DnsModifyRecordSet_A(HANDLE h, DNS_RECORD_ *c, DNS_RECORD_ *n, DWORD o, void *s, void *res) { return modify_record_set_impl(h, c, n, o, s, res); }
static WINAPI LONG tt_DnsModifyRecordSet_W(HANDLE h, DNS_RECORD_ *c, DNS_RECORD_ *n, DWORD o, void *s, void *res) { return modify_record_set_impl(h, c, n, o, s, res); }
static WINAPI LONG tt_DnsModifyRecordSet_UTF8(HANDLE h, DNS_RECORD_ *c, DNS_RECORD_ *n, DWORD o, void *s, void *res) { return modify_record_set_impl(h, c, n, o, s, res); }
static WINAPI LONG tt_DnsReplaceRecordSet_A(void *set, DWORD o, HANDLE c, void *s, void *r) { return replace_record_set(set, o, c, s, r); }
static WINAPI LONG tt_DnsReplaceRecordSet_W(void *set, DWORD o, HANDLE c, void *s, void *r) { return replace_record_set(set, o, c, s, r); }
static WINAPI LONG tt_DnsReplaceRecordSet_UTF8(void *set, DWORD o, HANDLE c, void *s, void *r) { return replace_record_set(set, o, c, s, r); }
static WINAPI LONG tt_DnsCheckNameCollision_A(const char *name, DWORD opts) { return check_name_collision_impl(name, opts, CS_ANSI); }
static WINAPI LONG tt_DnsCheckNameCollision_W(const WCHAR *name, DWORD opts) { return check_name_collision_impl(name, opts, CS_UNICODE); }
static WINAPI LONG tt_DnsCheckNameCollision_UTF8(const char *name, DWORD opts) { return check_name_collision_impl(name, opts, CS_UTF8); }

static WINAPI TT_NOSP DWORD tt_DnsAsyncRegisterInit(const WCHAR *pwszAdapterName)
{
    if (pwszAdapterName) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(pwszAdapterName, SIZE_MAX / sizeof(WCHAR), &len)) return ERROR_INVALID_PARAMETER;
    }
    g_async_reg_refs.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}
static WINAPI DWORD tt_DnsAsyncRegisterTerm(void)
{
    LONG prev = g_async_reg_refs.load(std::memory_order_acquire);
    while (prev > 0 && !g_async_reg_refs.compare_exchange_weak(prev, prev - 1, std::memory_order_acq_rel)) {}
    if (prev <= 1) {
        tt::SysvScopedLock l(dns_policy_lock);
        g_async_regs.clear();
    }
    return 0;
}
static WINAPI DWORD tt_DnsAsyncRegisterHostAddrs_A(const char *a, const char *h, void *ha, DWORD hc, void *ds, DWORD sc, const char *d, void *cb, void *ctx, DWORD fl)
{ return async_reg_host_addrs_impl(a, h, ha, hc, ds, sc, d, cb, ctx, fl, CS_ANSI); }
static WINAPI DWORD tt_DnsAsyncRegisterHostAddrs_W(const WCHAR *a, const WCHAR *h, void *ha, DWORD hc, void *ds, DWORD sc, const WCHAR *d, void *cb, void *ctx, DWORD fl)
{ return async_reg_host_addrs_impl(a, h, ha, hc, ds, sc, d, cb, ctx, fl, CS_UNICODE); }
static WINAPI DWORD tt_DnsAsyncRegisterHostAddrs_UTF8(const char *a, const char *h, void *ha, DWORD hc, void *ds, DWORD sc, const char *d, void *cb, void *ctx, DWORD fl)
{ return async_reg_host_addrs_impl(a, h, ha, hc, ds, sc, d, cb, ctx, fl, CS_UTF8); }

static WINAPI TT_NOSP DWORD tt_DnsDhcpSrvRegisterInit(const WCHAR *pwszLogFile, DWORD dwMaxQueueSize)
{
    (void)dwMaxQueueSize;
    if (pwszLogFile) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(pwszLogFile, SIZE_MAX / sizeof(WCHAR), &len)) return ERROR_INVALID_PARAMETER;
    }
    g_dhcp_reg_init.store(true, std::memory_order_release);
    return 0;
}
static WINAPI DWORD tt_DnsDhcpSrvRegisterTerm(void)
{
    g_dhcp_reg_init.store(false, std::memory_order_release);
    tt::SysvScopedLock l(dns_policy_lock);
    g_dhcp_regs.clear();
    return 0;
}
static WINAPI DWORD tt_DnsDhcpSrvRegisterHostName_W(DWORD ip4, const WCHAR *pwszHostName, DWORD dwTtl, DWORD dwFlags,
                                                    void *pCallback, void *pContext, void *pDnsServers, DWORD dwServerCount,
                                                    HANDLE hCreds, DWORD r1, DWORD r2, DWORD r3)
{
    (void)pCallback; (void)pContext; (void)r1; (void)r2; (void)r3;
    if (!g_dhcp_reg_init.load(std::memory_order_acquire)) return 21 /* ERROR_NOT_READY */;
    if (!pwszHostName || !valid_dns_ctx(hCreds)) return ERROR_INVALID_PARAMETER;
    size_t sbytes = 0;
    if (dwServerCount > 0 && (!pDnsServers || !tt::checked_mul((size_t)dwServerCount, sizeof(DWORD), &sbytes) ||
                              !tt_mem_readable(pDnsServers, sbytes)))
        return ERROR_INVALID_PARAMETER;
    std::u16string u16;
    if (!read_dns_input_str(pwszHostName, 0, CS_UNICODE, u16) || u16.empty()) return DNS_ERROR_INVALID_NAME_;
    DWORD vst = validate(u16.c_str(), DnsNameDomain_);
    if (vst && vst != DNS_ERROR_NON_RFC_NAME_) return vst;
    if (dwServerCount > 0) {
        DWORD sip = 0;
        memcpy(&sip, pDnsServers, sizeof sip);
        if (sip != 0) g_last_update_ip.store(sip, std::memory_order_relaxed);
    }
    tt::U8 hu((const WCHAR *)u16.c_str());
    if (!hu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    dns_dhcp_reg_entry e;
    e.ip4 = ip4;
    e.host = hu.c_str();
    e.ttl = dwTtl;
    e.flags = dwFlags;
    {
        tt::SysvScopedLock l(dns_policy_lock);
        if (!tt::try_vec_grow(g_dhcp_regs, g_dhcp_regs.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
        g_dhcp_regs.push_back(std::move(e));
    }
    return 0;
}
static WINAPI DWORD tt_DnsRemoveRegistrations(void)
{
    tt::SysvScopedLock l(dns_policy_lock);
    g_async_regs.clear();
    g_dhcp_regs.clear();
    return 0;
}
static WINAPI DWORD tt_DnsNotifyResolver(DWORD dwFlag, void *pReserved)
{
    (void)dwFlag;
    if (pReserved) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI LONG tt_DnsUpdate(void *pRecordSet, DWORD dwOptions, HANDLE hContext, void *pServerList, void *pReserved)
{
    if (!pRecordSet || pReserved || !valid_dns_ctx(hContext)) return ERROR_INVALID_PARAMETER;
    if (!readable_dns_record(pRecordSet)) return ERROR_INVALID_PARAMETER;
    record_server_list_ip(pServerList);
    (void)dwOptions;
    return (LONG)DNS_ERROR_RCODE_NOT_IMPLEMENTED_;
}
static WINAPI LONG tt_DnsUpdateTest_A(HANDLE h, const char *n, DWORD o, void *s) { return update_test_impl(h, n, o, s, CS_ANSI); }
static WINAPI LONG tt_DnsUpdateTest_W(HANDLE h, const WCHAR *n, DWORD o, void *s) { return update_test_impl(h, n, o, s, CS_UNICODE); }
static WINAPI LONG tt_DnsUpdateTest_UTF8(HANDLE h, const char *n, DWORD o, void *s) { return update_test_impl(h, n, o, s, CS_UTF8); }

/* DnsValidateUtf8Byte (undocumented): one step of a UTF-8 validator. *trail is the number of continuation
 * bytes still owed by the sequence in progress; the byte must fit that state, and the count is updated. */
constexpr LONG ERROR_INVALID_DATA_ = 13;
static WINAPI LONG tt_DnsValidateUtf8Byte(BYTE ch, DWORD *trail)
{
    if (!trail || !tt_mem_writable(trail, sizeof *trail)) return ERROR_INVALID_PARAMETER;
    DWORD n;
    memcpy(&n, trail, sizeof n);
    if (ch < 0x80) return n ? ERROR_INVALID_DATA_ : 0;
    if ((ch & 0xC0) == 0x80) {            /* continuation byte: only inside a sequence */
        if (!n) return ERROR_INVALID_DATA_;
        n--;
    } else {                               /* lead byte: only between sequences */
        if (n) return ERROR_INVALID_DATA_;
        if ((ch & 0xE0) == 0xC0) n = 1;
        else if ((ch & 0xF0) == 0xE0) n = 2;
        else if ((ch & 0xF8) == 0xF0) n = 3;
        else return ERROR_INVALID_DATA_;
    }
    memcpy(trail, &n, sizeof n);
    return 0;
}

/* DnsRecordBuild_UTF8 / _W (undocumented): one DNS_RECORD from text arguments, the way a zone file or an
 * update tool writes the data (A: address; MX: preference, exchange; SRV: priority, weight, port, target;
 * SOA: primary, admin, serial, refresh, retry, expire, minimum; TXT: strings). No arguments give a record
 * without data (wDataLength 0), as dynamic-update prerequisites and deletes use. The record is appended to
 * the DNS_RRSET when one is given. Unlike Windows the owner name is copied into the record's allocation, so
 * DnsRecordListFree frees everything and the record does not dangle when the caller's string goes away.
 * Failure: NULL, last error ERROR_INVALID_PARAMETER (arguments), DNS_ERROR_INVALID_TYPE (no text form for
 * the type) or ERROR_INVALID_DATA (text that does not parse). */
static bool rb_num(const std::string &s, DWORD max, DWORD &out)
{
    if (s.empty() || s.size() > 10) return false;
    unsigned long long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + (unsigned)(c - '0');
    }
    if (v > max) return false;
    out = (DWORD)v;
    return true;
}
static bool rb_text(const void *src, int cs, std::string &out)
{
    std::u16string w;
    if (!read_dns_input_str(src, 0, cs, w)) return false;
    char *u = tt_w2u((const WCHAR *)w.c_str(), -1);
    if (!u) return false;
    out = u;
    free(u);
    return true;
}
/* the record for (type, args), or nullptr with *err set */
static DNS_RECORD_ *rb_make(int cs, const std::string &name, WORD type, BYTE section, const std::vector<std::string> &a, DWORD *err)
{
    enum : DWORD { DNS_ERROR_INVALID_TYPE_ = 9551 };
    DNS_RECORD_ *r = nullptr;
    DWORD n[5] = {};
    *err = ERROR_INVALID_DATA_;
    if (a.empty()) {
        r = new_record(cs, name, type, 0, 0, {}, section);
    } else switch (type) {
    case T_A_: {
        struct in_addr a4;
        if (a.size() != 1 || inet_pton(AF_INET, a[0].c_str(), &a4) != 1) return nullptr;
        if ((r = new_record(cs, name, type, 0, 4, {}, section))) memcpy(&r->Data.A, &a4, 4);
        break;
    }
    case T_AAAA_: {
        struct in6_addr a6;
        if (a.size() != 1 || inet_pton(AF_INET6, a[0].c_str(), &a6) != 1) return nullptr;
        if ((r = new_record(cs, name, type, 0, 16, {}, section))) memcpy(r->Data.AAAA, &a6, 16);
        break;
    }
    case T_NS_: case 3 /* MD */: case 4 /* MF */: case T_CNAME_: case 7 /* MB */: case 8 /* MG */: case 9 /* MR */: case T_PTR_:
        if (a.size() != 1) return nullptr;
        if ((r = new_record(cs, name, type, 0, sizeof r->Data.PTR, a, section))) fill(r, cs, a, { &r->Data.PTR.pNameHost });
        break;
    case T_MX_: case 18 /* AFSDB */: case 21 /* RT */: {
        if (a.size() != 2 || !rb_num(a[0], 0xFFFF, n[0])) return nullptr;
        std::vector<std::string> s{ a[1] };
        if ((r = new_record(cs, name, type, 0, sizeof r->Data.MX, s, section))) {
            r->Data.MX.wPreference = (WORD)n[0];
            fill(r, cs, s, { &r->Data.MX.pNameExchange });
        }
        break;
    }
    case T_SRV_: {
        if (a.size() != 4 || !rb_num(a[0], 0xFFFF, n[0]) || !rb_num(a[1], 0xFFFF, n[1]) || !rb_num(a[2], 0xFFFF, n[2])) return nullptr;
        std::vector<std::string> s{ a[3] };
        if ((r = new_record(cs, name, type, 0, sizeof r->Data.SRV, s, section))) {
            r->Data.SRV.wPriority = (WORD)n[0];
            r->Data.SRV.wWeight = (WORD)n[1];
            r->Data.SRV.wPort = (WORD)n[2];
            fill(r, cs, s, { &r->Data.SRV.pNameTarget });
        }
        break;
    }
    case T_SOA_: {
        if (a.size() != 7) return nullptr;
        for (int i = 0; i < 5; i++) if (!rb_num(a[2 + i], 0xFFFFFFFFu, n[i])) return nullptr;
        std::vector<std::string> s{ a[0], a[1] };
        if ((r = new_record(cs, name, type, 0, sizeof r->Data.SOA, s, section))) {
            r->Data.SOA.dwSerialNo = n[0];
            r->Data.SOA.dwRefresh = n[1];
            r->Data.SOA.dwRetry = n[2];
            r->Data.SOA.dwExpire = n[3];
            r->Data.SOA.dwDefaultTtl = n[4];
            fill(r, cs, s, { &r->Data.SOA.pNamePrimaryServer, &r->Data.SOA.pNameAdministrator });
        }
        break;
    }
    case 14 /* MINFO */: case 17 /* RP */:
        if (a.size() != 2) return nullptr;
        if ((r = new_record(cs, name, type, 0, sizeof r->Data.MINFO, a, section)))
            fill(r, cs, a, { &r->Data.MINFO.pNameMailbox, &r->Data.MINFO.pNameErrorsMailbox });
        break;
    case T_TXT_: case 13 /* HINFO */: case 19 /* X25 */: case 20 /* ISDN */: {
        if (!tt_DnsIsStringCountValidForTextType(type, (WORD)a.size())) return nullptr;   /* HINFO 2, X25 1, ISDN 1-2 */
        size_t dl = offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray) + sizeof(void *) * a.size();
        if (!(r = new_record(cs, name, type, 0, dl, a, section))) break;   /* argc is capped, dl cannot overflow */
        r->Data.TXT.dwStringCount = (DWORD)a.size();
        std::vector<void **> slots;
        for (size_t i = 0; i < a.size(); i++) slots.push_back(&r->Data.TXT.pStringArray[i]);
        fill(r, cs, a, slots);
        break;
    }
    default:
        *err = DNS_ERROR_INVALID_TYPE_;
        return nullptr;
    }
    if (!r) { *err = 8 /* ERROR_NOT_ENOUGH_MEMORY */; return nullptr; }
    r->dwReserved = 0;   /* new_record's scratch offset when the record has no strings */
    return r;
}
static DNS_RECORD_ *record_build_impl(void *rrset, const void *owner, WORD type, BOOL add, BYTE section, int argc, void *const *argv, int cs)
{
    struct rrset_t { DNS_RECORD_ *first, *last; } set = {};
    std::string name;
    std::vector<std::string> a;
    /* Windows parity unverified (no SDK prototype/docs): NULL owner, section > 3 and argc > 256 are rejected here */
    bool ok = argc >= 0 && argc <= 256 && section <= 3 && rb_text(owner, cs, name)
              && (!argc || (argv && tt_mem_readable(argv, (size_t)argc * sizeof(void *))));
    for (int i = 0; ok && i < argc; i++) {
        void *p;
        memcpy(&p, argv + i, sizeof p);
        a.emplace_back();
        ok = rb_text(p, cs, a.back());
    }
    if (ok && rrset) {   /* DNS_RRSET_INIT points pLastRR at the set itself, so pLastRR->pNext is always a store */
        ok = tt_mem_writable(rrset, sizeof set);
        if (ok) { memcpy(&set, rrset, sizeof set); ok = set.last && tt_mem_writable(set.last, sizeof(void *)); }
    }
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    DWORD err = 0;
    DNS_RECORD_ *r = rb_make(cs, name, type, section, a, &err);
    if (!r) { tt_set_last_error(err); return nullptr; }
    if (!add) r->Flags |= 4;   /* Delete */
    if (rrset) {
        memcpy(set.last, &r, sizeof r);   /* pNext is the first member */
        set.last = r;
        memcpy((BYTE *)rrset + sizeof(void *), &set.last, sizeof set.last);
    }
    return r;
}
static WINAPI DNS_RECORD_ *tt_DnsRecordBuild_UTF8(void *rrset, const char *owner, WORD type, BOOL add, BYTE section, int argc, char **argv)
{ return record_build_impl(rrset, owner, type, add, section, argc, (void *const *)argv, CS_UTF8); }
static WINAPI DNS_RECORD_ *tt_DnsRecordBuild_W(void *rrset, const WCHAR *owner, WORD type, BOOL add, BYTE section, int argc, WCHAR **argv)
{ return record_build_impl(rrset, owner, type, add, section, argc, (void *const *)argv, CS_UNICODE); }

/* ================================================================== Win26100 dnsapi completeness (+254 -> 100%) */
namespace {
struct DnsConnProxyStore {
    DWORD type = 0, flags = 0, sw = 0;
    WORD port = 0;
    std::string friendly, server, user, pass, excep, extra, script;
};
struct DnsQueryBlob_ {
    DWORD status = 0;
    LONG refs = 1;
    DNS_RECORD_ *records = nullptr;
};
struct HostsFileEntry_ {
    size_t line_idx = 0;
    size_t line_count = 0;
    int refs = 1;
};
pthread_mutex_t g_dns26_mu = PTHREAD_MUTEX_INITIALIZER;
std::atomic<void *> g_dns_debug_globals{ nullptr };
std::unordered_map<DWORD, DWORD> *g_dns_cfg_dwords;
std::unordered_map<std::string, tt::TryBuf> *g_dns_cfg_vals;
std::unordered_map<std::string, DnsConnProxyStore> *g_dns_conn_proxy;
std::unordered_map<std::string, std::vector<BYTE>> *g_dns_conn_policy;
std::unordered_map<std::u16string, std::vector<BYTE>> *g_dns_nrpt_rules;
std::unordered_map<std::string, tt::TryBuf> *g_dns_wk_props;
tt::TryBuf *g_dns_retry_timeouts;
std::unordered_set<int> *g_dns_sockets;
std::unordered_map<uintptr_t, DnsQueryBlob_ *> *g_dns_blobs;
std::unordered_map<uintptr_t, HostsFileEntry_ *> *g_dns_hosts_map;
uintptr_t g_dns26_next_h = 0x74002u;
std::atomic<int> g_dns_zt_enabled{ 0 };
std::atomic<uint32_t> g_dns_net_ver{ 1 };
std::atomic<uint16_t> g_dns_xid_seq{ 0x1337u };
#ifdef __x86_64__
BYTE tt_DnsGlobals[256] = {};
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static BYTE *g_dns_globals_low = nullptr;
static BYTE *dns_globals_ptr(void)
{
    BYTE *cur = __atomic_load_n(&g_dns_globals_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<BYTE *>(tt_low_data_alloc(256, 16));
    if (!p) return nullptr;
    memset(p, 0, 256);
    BYTE *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_dns_globals_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

bool dns26_wstr(const WCHAR *w, std::u16string &out, size_t max_c = 0)
{
    (void)max_c;
    if (!w) { out.clear(); return true; }
    size_t n = 0, bytes = 0;
    if (!tt_peek_len(w, &n) || !tt::checked_mul(n, sizeof(WCHAR), &bytes)) return false;
    if (!tt::try_str_reset_resize(out, n)) return false;
    if (bytes && !tt_peek_copy(out.data(), w, bytes)) { out.clear(); return false; }
    size_t nul = out.find(u'\0');
    if (nul != std::u16string::npos) out.resize(nul);
    return true;
}
std::string dns26_u16_to_u8(const std::u16string &w)
{
    if (w.empty() || w.size() > (size_t)INT_MAX) return {};
    int need = tt_utf16_to_utf8((const WCHAR *)w.c_str(), (int)w.size(), nullptr, 0);
    if (need <= 0) return {};
    std::string s((size_t)need, '\0');
    tt_utf16_to_utf8((const WCHAR *)w.c_str(), (int)w.size(), s.data(), need);
    return s;
}
WCHAR *dns26_wdup(const std::u16string &w)
{
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(w.size(), (size_t)1, &chars) || !tt::checked_mul(chars, sizeof(WCHAR), &bytes) || bytes > 0x7FFFFFFFu)
        return nullptr;
    WCHAR *p = (WCHAR *)tt_DnsApiAllocZero((DWORD)bytes);
    if (!p) return nullptr;
    if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
    p[w.size()] = 0;
    return p;
}
WCHAR *dns26_wdup_a(const char *s)
{
    return dns26_wdup(to16(s, CS_UTF8));
}

struct DnsMsgBuf_ {
    void *pNext;
    WORD BufferLength;
    WORD MessageLength;
    DWORD fTcp;
    DWORD fSwapped;
    int Socket;
    BYTE RemoteAddr[32];
    BYTE MessageHead[12];
    BYTE MessageBody[512];
};
struct HostsFileCtx_ {
    uint32_t magic;
    uintptr_t handle;
};
struct DnsGuid_ { DWORD d1; WORD d2, d3; BYTE d4[8]; };
static_assert(sizeof(DnsGuid_) == 16, "GUID size");
} // namespace

/* 1. Globals, Debug, String/Addr/Reverse/Record Utilities (20) */
static WINAPI DWORD tt_DnsApiSetDebugGlobals(void *g) { g_dns_debug_globals.store(g, std::memory_order_release); return 0; }
static WINAPI DWORD tt_DnsDisableIdnEncoding(DWORD flags, const WCHAR *name)
{
    (void)flags;
    std::u16string s;
    if (name && !dns26_wstr(name, s, 1024)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_DnsUnicodeToUtf8(const WCHAR *in, DWORD in_len)
{
    size_t bytes = 0;
    if (!in || !in_len || in_len > (DWORD)INT32_MAX ||
        __builtin_mul_overflow((size_t)in_len, sizeof(WCHAR), &bytes) ||
        !tt_mem_readable(in, bytes)) return 0;
    int need = tt_utf16_to_utf8(in, (int)in_len, nullptr, 0);
    return need > 0 ? (DWORD)need : 0;
}
static WINAPI DWORD tt_DnsUtf8ToUnicode(const char *in, DWORD in_len)
{
    if (!in || !in_len || in_len > (DWORD)INT32_MAX || !tt_mem_readable(in, in_len)) return 0;
    int need = tt_utf8_to_utf16(in, (int)in_len, nullptr, 0);
    return need > 0 ? (DWORD)need : 0;
}
static WINAPI BOOL tt_DnsStringToAddress(BYTE *addr, DWORD *addr_len, BOOL *is_v6, const char *str, DWORD flags, void *extra)
{
    (void)flags; (void)extra;
    if (!addr || !addr_len || !tt_mem_writable(addr_len, sizeof *addr_len) || !str) return FALSE;
    std::string s;
    if (!tt_peek_guest_astr(str, s) || s.empty()) return FALSE;
    struct in_addr a4;
    if (inet_pton(AF_INET, s.c_str(), &a4) == 1) {
        if (*addr_len < 4 || !tt_mem_writable(addr, 4)) { *addr_len = 4; return FALSE; }
        memcpy(addr, &a4, 4); *addr_len = 4;
        if (is_v6 && tt_mem_writable(is_v6, sizeof *is_v6)) *is_v6 = FALSE;
        return TRUE;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, s.c_str(), &a6) == 1) {
        if (*addr_len < 16 || !tt_mem_writable(addr, 16)) { *addr_len = 16; return FALSE; }
        memcpy(addr, &a6, 16); *addr_len = 16;
        if (is_v6 && tt_mem_writable(is_v6, sizeof *is_v6)) *is_v6 = TRUE;
        return TRUE;
    }
    return FALSE;
}
static WINAPI WCHAR *tt_DnsWriteReverseNameStringForIpAddressW(WCHAR *buf, DWORD ip4)
{
    if (!buf || !tt_mem_writable(buf, 32 * sizeof(WCHAR))) return nullptr;
    char tmp[64] = {};
    char *end = tt_DnsWriteReverseNameStringForIpAddress(tmp, ip4);
    if (!end) return nullptr;
    size_t n = (size_t)(end - tmp);
    for (size_t i = 0; i <= n; i++) buf[i] = (WCHAR)(unsigned char)tmp[i];
    return buf + n;
}
struct DnsIp6Val_ { BYTE b[16]; };
static WINAPI WCHAR *tt_DnsIp6AddressToReverseNameW(WCHAR *buf, DnsIp6Val_ ip6)
{
    if (!buf || !tt_mem_writable(buf, 74 * sizeof(WCHAR))) return nullptr;
    static const char hx[] = "0123456789abcdef";
    WCHAR *p = buf;
    for (int i = 15; i >= 0; i--) {
        *p++ = (WCHAR)hx[ip6.b[i] & 0xF]; *p++ = '.';
        *p++ = (WCHAR)hx[(ip6.b[i] >> 4) & 0xF]; *p++ = '.';
    }
    const char *suf = "ip6.arpa.";
    for (size_t i = 0; suf[i]; i++) *p++ = (WCHAR)suf[i];
    *p = 0;
    return p;
}
static WINAPI BOOL tt_DnsIp6ReverseNameToAddressW(BYTE *ip6, const WCHAR *name)
{
    if (!ip6 || !tt_mem_writable(ip6, 16) || !name) return FALSE;
    std::u16string w;
    if (!dns26_wstr(name, w, 128)) return FALSE;
    BYTE nibs[32]; int nc = 0;
    for (size_t i = 0; i < w.size() && nc < 32; i++) {
        char16_t c = w[i];
        if (c == '.') continue;
        int v = (c >= '0' && c <= '9') ? (c - '0') : (c >= 'a' && c <= 'f') ? (c - 'a' + 10) : (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
        if (v < 0) break;
        nibs[nc++] = (BYTE)v;
    }
    if (nc != 32) return FALSE;
    for (int i = 0; i < 16; i++) ip6[15 - i] = (BYTE)(nibs[i * 2] | (nibs[i * 2 + 1] << 4));
    return TRUE;
}
static WINAPI DWORD tt_DnsBuildDotHost(const WCHAR *host, WORD port, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    if (!tt_poke(out, (WCHAR *)nullptr)) return ERROR_INVALID_PARAMETER;
    std::u16string h;
    if (!host || !dns26_wstr(host, h, 512) || h.empty()) return ERROR_INVALID_PARAMETER;
    char pb[16]; snprintf(pb, sizeof pb, ":%u", (unsigned)(port ? port : 853u));
    std::u16string full = h;
    for (size_t i = 0; pb[i]; i++) full.push_back((char16_t)pb[i]);
    WCHAR *res = dns26_wdup(full);
    if (!res) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, res)) { tt_DnsApiFree(res); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_DnsSplitDotHost(const WCHAR *dot_host, WCHAR **host, WORD *port)
{
    if (host && (!tt_mem_writable(host, sizeof *host) || !tt_poke(host, (WCHAR *)nullptr))) return ERROR_INVALID_PARAMETER;
    WORD def_port = 853;
    if (port && (!tt_mem_writable(port, sizeof *port) || !tt_probe_poke_copy(port, &def_port, sizeof def_port))) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!dot_host || !dns26_wstr(dot_host, s, 512) || s.empty()) return ERROR_INVALID_PARAMETER;
    size_t col = s.rfind(':');
    std::u16string h = s;
    WORD p = 853;
    if (col != std::u16string::npos && (s.find(']') == std::u16string::npos || col > s.find(']'))) {
        unsigned pv = 0;
        bool ok = col + 1 < s.size();
        for (size_t i = col + 1; ok && i < s.size(); i++) {
            if (s[i] < '0' || s[i] > '9') ok = false;
            else pv = pv * 10 + (unsigned)(s[i] - '0');
        }
        if (ok && pv > 0 && pv <= 65535) { h = s.substr(0, col); p = (WORD)pv; }
    }
    WCHAR *hres = nullptr;
    if (host) {
        hres = dns26_wdup(h);
        if (!hres) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_poke(host, hres)) { tt_DnsApiFree(hres); return ERROR_INVALID_PARAMETER; }
    }
    if (port && !tt_probe_poke_copy(port, &p, sizeof p)) {
        if (hres) { (void)tt_poke(host, (WCHAR *)nullptr); tt_DnsApiFree(hres); }
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI BOOL tt_DnsIsFlatRecord(const DNS_RECORD_ *rec, void *a2, void *a3, void *a4)
{
    (void)a2; (void)a3; (void)a4;
    if (!rec || !tt_mem_readable(rec, offsetof(DNS_RECORD_, Data))) return FALSE;
    WORD t = rec->wType;
    return (t == T_A_ || t == T_AAAA_ || t == 10 || t == 11 || t == 25 || t == 48) ? TRUE : FALSE;
}
static WINAPI BOOL tt_DnsIsNSECType(WORD type) { return (type == 47 || type == 50 || type == 51) ? TRUE : FALSE; }
static WINAPI void tt_DnsRecordListUnmapV4MappedAAAAInPlace(DNS_RECORD_ *list)
{
    static const BYTE v4pfx[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF };
    for (DNS_RECORD_ *r = list; r && tt_mem_writable(r, offsetof(DNS_RECORD_, Data) + 16); r = r->pNext) {
        if (r->wType == T_AAAA_ && r->wDataLength == 16 && memcmp(r->Data.AAAA, v4pfx, 12) == 0) {
            DWORD ip4 = 0;
            memcpy(&ip4, r->Data.AAAA + 12, 4);
            r->wType = T_A_; r->wDataLength = 4; r->Data.A = ip4;
        }
    }
}
static WINAPI DNS_ADDR_ARRAY_ *tt_DnsAddrArrayCreate(DWORD count)
{
    size_t elem_bytes = 0, sz = 0;
    if (!tt::checked_mul((size_t)std::max<DWORD>(count, 1), sizeof(DNS_ADDR_), &elem_bytes) ||
        !tt::checked_add(offsetof(DNS_ADDR_ARRAY_, AddrArray), elem_bytes, &sz) || sz > 0x7FFFFFFFu)
        return nullptr;
    auto *arr = (DNS_ADDR_ARRAY_ *)tt_DnsApiAllocZero((DWORD)sz);
    if (!arr) return nullptr;
    arr->MaxCount = count;
    return arr;
}
static WINAPI BOOL tt_DnsAddrArrayAddAddr(DNS_ADDR_ARRAY_ *arr, const DNS_ADDR_ *addr, DWORD family, DWORD match)
{
    (void)family; (void)match;
    if (!arr || !addr || !tt_mem_writable(arr, offsetof(DNS_ADDR_ARRAY_, AddrArray)) || !tt_mem_readable(addr, sizeof *addr))
        return FALSE;
    if (arr->AddrCount >= arr->MaxCount) return FALSE;
    if (!tt_mem_writable(&arr->AddrArray[arr->AddrCount], sizeof(DNS_ADDR_))) return FALSE;
    arr->AddrArray[arr->AddrCount++] = *addr;
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_DnsAddrArrayAddIp4(DNS_ADDR_ARRAY_ *arr, DWORD ip4, DWORD match)
{
    DNS_ADDR_ a = {};
    struct sockaddr_in s4 = {}; s4.sin_family = AF_INET; s4.sin_addr.s_addr = ip4;
    memcpy(a.MaxSa, &s4, sizeof s4);
    a.DnsAddrUserDword[0] = sizeof(s4);
    return tt_DnsAddrArrayAddAddr(arr, &a, AF_INET, match);
}
static WINAPI TT_NOSP BOOL tt_DnsAddrBuildFromDnsRecord(DNS_ADDR_ *addr, const DNS_RECORD_ *rec)
{
    if (!addr || !rec || !tt_mem_writable(addr, sizeof *addr) || !tt_mem_readable(rec, offsetof(DNS_RECORD_, Data) + 4))
        return FALSE;
    memset(addr, 0, sizeof *addr);
    if (rec->wType == T_A_) {
        struct sockaddr_in s4 = {}; s4.sin_family = AF_INET; s4.sin_addr.s_addr = rec->Data.A;
        memcpy(addr->MaxSa, &s4, sizeof s4); addr->DnsAddrUserDword[0] = sizeof(s4);
        return TRUE;
    }
    if (rec->wType == T_AAAA_ && tt_mem_readable(rec, offsetof(DNS_RECORD_, Data) + 16)) {
        struct sockaddr_in6 s6 = {}; s6.sin6_family = 23u /* WS_AF_INET6 */; memcpy(&s6.sin6_addr, rec->Data.AAAA, 16);
        memcpy(addr->MaxSa, &s6, sizeof s6); addr->DnsAddrUserDword[0] = sizeof(s6);
        return TRUE;
    }
    return FALSE;
}
static WINAPI void tt_Dns_SetRecordDatalength(DNS_RECORD_ *rec, WORD len)
{
    if (rec && tt_mem_writable(rec, offsetof(DNS_RECORD_, Data))) rec->wDataLength = len;
}
static WINAPI void tt_Dns_SetRecordsScopeId(DNS_RECORD_ *list, DWORD scope, void *a3)
{
    (void)scope; (void)a3;
    for (DNS_RECORD_ *r = list; r && tt_mem_writable(r, offsetof(DNS_RECORD_, Data)); r = r->pNext) {}
}
static WINAPI void tt_Dns_SetRecordsSection(DNS_RECORD_ *list, DWORD section)
{
    for (DNS_RECORD_ *r = list; r && tt_mem_writable(r, offsetof(DNS_RECORD_, Data)); r = r->pNext)
        r->Flags = (r->Flags & ~3u) | (section & 3u);
}
static WINAPI void tt_Dns_SetRecordsTtl(DNS_RECORD_ *list, DWORD ttl)
{
    for (DNS_RECORD_ *r = list; r && tt_mem_writable(r, offsetof(DNS_RECORD_, Data)); r = r->pNext)
        r->dwTtl = ttl;
}

/* 2. QueryEx A/W/UTF8, QueryRaw, DDR, Cache, Validation, Resolver (26) */
namespace {
struct DNS_QUERY_INFO_ {
    const void *pName;
    WORD wType;
    WORD wPad;
    DWORD Flags;
    DWORD Status;
    DNS_RECORD_ *pAnswerRecords;
    DNS_RECORD_ *pAliasRecords;
    DNS_RECORD_ *pAdditionalRecords;
    DNS_RECORD_ *pAuthorityRecords;
    void *pServerList;
};

struct DNS_CUSTOM_SERVER_ {
    DWORD dwServerType;
    alignas(8) ULONG64 ullFlags;
    void *pwszTemplate;
    alignas(4) BYTE MaxSa[32];
};
struct DNS_QUERY_RAW_RESULT_ {
    ULONG version;
    LONG queryStatus;
    alignas(8) ULONG64 queryOptions;
    alignas(8) ULONG64 queryRawOptions;
    alignas(8) ULONG64 responseFlags;
    ULONG queryRawResponseSize;
    BYTE *queryRawResponse;
    DNS_RECORD_ *queryRecords;
    ULONG protocol;
    alignas(4) BYTE maxSa[32];
};
typedef void (WINAPI *dns_raw_cb_t)(void *ctx, DNS_QUERY_RAW_RESULT_ *res);
struct DNS_QUERY_RAW_REQUEST_ {
    ULONG version;
    ULONG resultsVersion;
    ULONG dnsQueryRawSize;
    BYTE *dnsQueryRaw;
    WCHAR *dnsQueryName;
    USHORT dnsQueryType;
    alignas(8) ULONG64 queryOptions;
    ULONG interfaceIndex;
    dns_raw_cb_t queryCompletionCallback;
    void *queryContext;
    alignas(8) ULONG64 queryRawOptions;
    ULONG customServersSize;
    DNS_CUSTOM_SERVER_ *customServers;
    ULONG protocol;
    alignas(4) BYTE maxSa[32];
};
static_assert(sizeof(DNS_CUSTOM_SERVER_) == 56, "DNS_CUSTOM_SERVER layout");
#ifdef __x86_64__
static_assert(sizeof(DNS_QUERY_RAW_RESULT_) == 96, "DNS_QUERY_RAW_RESULT x64 layout");
static_assert(sizeof(DNS_QUERY_RAW_REQUEST_) == 136, "DNS_QUERY_RAW_REQUEST x64 layout");
#else
static_assert(sizeof(DNS_QUERY_RAW_RESULT_) == 80, "DNS_QUERY_RAW_RESULT x86 layout");
static_assert(sizeof(DNS_QUERY_RAW_REQUEST_) == 104, "DNS_QUERY_RAW_REQUEST x86 layout");
#endif

struct dns_raw_job {
    uint64_t id = 0;
    std::vector<BYTE> wire_q;
    std::vector<sockaddr_storage> servers;
    ULONG results_ver = 1;
    ULONG64 qopts = 0;
    ULONG64 qraw_opts = 0;
    ULONG req_proto = 0;
    dns_raw_cb_t cb = nullptr;
    void *ctx = nullptr;
    std::atomic<int> state{ 0 };
    std::atomic<int> refs{ 2 };
};
pthread_mutex_t g_raw_mu = PTHREAD_MUTEX_INITIALIZER;
std::vector<dns_raw_job *> g_raw_jobs;
std::unordered_set<void *> g_raw_results;
std::atomic<uint64_t> g_raw_next_id{ 1 };
constexpr uint32_t RAW_CANCEL_MAGIC = 0x52415751u; /* "QWAR" */

void raw_job_release(dns_raw_job *j) { if (j && --j->refs == 0) delete j; }
void raw_job_release_undo(void *p) { raw_job_release((dns_raw_job *)p); }

bool dns_sockaddr_from_win(const void *sa, sockaddr_storage &out, socklen_t &out_len, WORD def_port = 53)
{
    if (!sa || !tt_mem_readable(sa, sizeof(WORD))) return false;
    WORD fam = 0;
    if (!tt_probe_peek_copy(&fam, sa, sizeof fam)) return false;
    memset(&out, 0, sizeof out);
    if (fam == 2 /* AF_INET */ && tt_mem_readable(sa, sizeof(sockaddr_in))) {
        sockaddr_in a;
        if (!tt_probe_peek_copy(&a, sa, sizeof a)) return false;
        a.sin_family = AF_INET;
        if (!a.sin_port) a.sin_port = htons(def_port);
        memcpy(&out, &a, sizeof a);
        out_len = sizeof a;
        return true;
    }
    if (fam == 23 /* WS_AF_INET6 */ && tt_mem_readable(sa, sizeof(sockaddr_in6))) {
        sockaddr_in6 a;
        if (!tt_probe_peek_copy(&a, sa, sizeof a)) return false;
        a.sin6_family = AF_INET6;
        if (!a.sin6_port) a.sin6_port = htons(def_port);
        memcpy(&out, &a, sizeof a);
        out_len = sizeof a;
        return true;
    }
    return false;
}

void dns_sockaddr_to_win(const sockaddr_storage &ss, BYTE out[32])
{
    memset(out, 0, 32);
    if (ss.ss_family == AF_INET) {
        sockaddr_in a;
        memcpy(&a, &ss, sizeof a);
        a.sin_family = 2;
        memcpy(out, &a, sizeof a);
    } else if (ss.ss_family == AF_INET6) {
        sockaddr_in6 a;
        memcpy(&a, &ss, sizeof a);
        a.sin6_family = 23;
        memcpy(out, &a, sizeof a);
    }
}

bool dns_recv_all_timeout(int fd, BYTE *dst, size_t need, int timeout_ms)
{
    int64_t end = sd_now_ms() + timeout_ms;
    size_t got = 0;
    while (got < need) {
        int64_t left = end - sd_now_ms();
        if (left <= 0) return false;
        int pr = tt_poll_fd_eintr(fd, POLLIN, (int)left);
        if (pr <= 0) return false;
        ssize_t n;
        do n = recv(fd, dst + got, need - got, 0); while (n < 0 && errno == EINTR);
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

bool dns_send_all_timeout(int fd, const BYTE *src, size_t len, int timeout_ms)
{
    int64_t end = sd_now_ms() + timeout_ms;
    size_t sent = 0;
    while (sent < len) {
        int64_t left = end - sd_now_ms();
        if (left <= 0) return false;
        int pr = tt_poll_fd_eintr(fd, POLLOUT, (int)left);
        if (pr <= 0) return false;
        ssize_t n;
        do n = send(fd, src + sent, len - sent, MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

DWORD dns_wire_tcp_one(const sockaddr_storage &ss, const BYTE *q, size_t qlen, std::vector<BYTE> &reply, int timeout_ms)
{
    if (qlen < 12 || qlen > 65535) return ERROR_INVALID_PARAMETER;
    socklen_t sl = ss.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return ERROR_TIMEOUT_;
    int cr = connect(fd, (const sockaddr *)&ss, sl);
    if (cr < 0 && errno != EINPROGRESS && errno != EINTR) { close(fd); return ERROR_TIMEOUT_; }
    if (cr < 0) {
        int pr = tt_poll_fd_eintr(fd, POLLOUT, timeout_ms);
        if (pr <= 0) { close(fd); return ERROR_TIMEOUT_; }
        int soerr = 0; socklen_t sel = sizeof soerr;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sel) < 0 || soerr != 0) { close(fd); return ERROR_TIMEOUT_; }
    }
    BYTE len_hdr[2] = { (BYTE)(qlen >> 8), (BYTE)(qlen & 0xFF) };
    if (!dns_send_all_timeout(fd, len_hdr, 2, timeout_ms) || !dns_send_all_timeout(fd, q, qlen, timeout_ms)) {
        close(fd); return ERROR_TIMEOUT_;
    }
    BYTE rhdr[2] = {};
    if (!dns_recv_all_timeout(fd, rhdr, 2, timeout_ms)) { close(fd); return ERROR_TIMEOUT_; }
    WORD rlen = (WORD)((rhdr[0] << 8) | rhdr[1]);
    if (rlen < 12) { close(fd); return DNS_ERROR_BAD_PACKET_; }
    if (!tt::try_vec_grow(reply, rlen)) { close(fd); return ERROR_NOT_ENOUGH_MEMORY; }
    reply.resize(rlen);
    if (!dns_recv_all_timeout(fd, reply.data(), rlen, timeout_ms)) { reply.clear(); close(fd); return ERROR_TIMEOUT_; }
    close(fd);
    return 0;
}

DWORD dns_wire_udp_one(const sockaddr_storage &ss, const BYTE *q, size_t qlen, std::vector<BYTE> &reply, bool &truncated, int timeout_ms)
{
    truncated = false;
    if (qlen < 12 || qlen > 65535) return ERROR_INVALID_PARAMETER;
    socklen_t sl = ss.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    int fd = socket(ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return ERROR_TIMEOUT_;
    int cr;
    do cr = connect(fd, (const sockaddr *)&ss, sl); while (cr < 0 && errno == EINTR);
    if (cr < 0) { close(fd); return ERROR_TIMEOUT_; }
    WORD xid = 0;
    memcpy(&xid, q, 2);
    ssize_t sn;
    do sn = send(fd, q, qlen, MSG_NOSIGNAL); while (sn < 0 && errno == EINTR);
    if (sn < 0) { close(fd); return ERROR_TIMEOUT_; }
    tt::TryBuf buf;
    if (!buf.resize(4096)) { close(fd); return ERROR_NOT_ENOUGH_MEMORY; }
    int64_t end = sd_now_ms() + timeout_ms;
    DWORD st = ERROR_TIMEOUT_;
    while (true) {
        int64_t left = end - sd_now_ms();
        if (left <= 0) break;
        int pr = tt_poll_fd_eintr(fd, POLLIN, (int)left);
        if (pr <= 0) break;
        ssize_t rn;
        do rn = recv(fd, buf.bytes(), buf.size(), 0); while (rn < 0 && errno == EINTR);
        if (rn < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        if ((size_t)rn < 12) continue;
        const BYTE *bp = buf.bytes();
        WORD rxid = 0;
        memcpy(&rxid, bp, 2);
        if (rxid != xid || !(bp[2] & 0x80)) continue;
        truncated = (bp[2] & 0x02) != 0;
        if (!tt::try_vec_grow(reply, (size_t)rn)) { st = ERROR_NOT_ENOUGH_MEMORY; break; }
        reply.assign(bp, bp + rn);
        st = 0;
        break;
    }
    close(fd);
    return st;
}

void dns_default_servers(std::vector<sockaddr_storage> &out)
{
    struct __res_state st = {};
    if (res_ninit(&st) != 0) return;
    if (has_test_dns_server()) test_server(&st);
    for (int i = 0; i < st.nscount && i < MAXNS; i++) {
        sockaddr_storage ss = {};
        if (st.nsaddr_list[i].sin_family == AF_INET) {
            memcpy(&ss, &st.nsaddr_list[i], sizeof(sockaddr_in));
            out.push_back(ss);
        }
#ifdef _EXT
        else if (st._u._ext.nsaddrs[i] && st._u._ext.nsaddrs[i]->sin6_family == AF_INET6) {
            memcpy(&ss, st._u._ext.nsaddrs[i], sizeof(sockaddr_in6));
            out.push_back(ss);
        }
#endif
    }
    res_nclose(&st);
}

void raw_deliver(dns_raw_job *j, LONG status, const std::vector<BYTE> &reply, ULONG proto, const sockaddr_storage *src)
{
    auto *res = (DNS_QUERY_RAW_RESULT_ *)tt_DnsApiAllocZero(sizeof(DNS_QUERY_RAW_RESULT_));
    if (res) {
        res->version = j->results_ver;
        res->queryStatus = status;
        res->queryOptions = j->qopts;
        res->queryRawOptions = j->qraw_opts;
        res->protocol = proto;
        if (src) dns_sockaddr_to_win(*src, res->maxSa);
        if (!reply.empty()) {
            BYTE *raw_copy = (BYTE *)tt_DnsApiAllocZero((DWORD)reply.size());
            if (raw_copy) {
                memcpy(raw_copy, reply.data(), reply.size());
                res->queryRawResponse = raw_copy;
                res->queryRawResponseSize = (ULONG)reply.size();
            }
            DNS_RECORD_ *recs = nullptr;
            if (parse_answer(reply.data(), reply.size(), CS_UNICODE, &recs) == 0)
                res->queryRecords = recs;
        }
        tt::SysvScopedLock lk(g_raw_mu);
        if (tt::try_hash_insert_probe(g_raw_results)) g_raw_results.insert(res);
    }
    if (j->cb && tt_code_callable((const void *)j->cb)) {
        tt::AppCall app;
        j->cb(j->ctx, res);
    }
}

WINAPI DWORD raw_job_thread(void *p)
{
    dns_raw_job *j = (dns_raw_job *)p;
    tt::UnwindUndo rel_undo(j, raw_job_release_undo);
    auto finish_claim = [](dns_raw_job *job) -> bool {
        tt::SysvScopedLock lk(g_raw_mu);
        for (size_t i = 0; i < g_raw_jobs.size(); i++) {
            if (g_raw_jobs[i] == job) {
                g_raw_jobs.erase(g_raw_jobs.begin() + (long)i);
                raw_job_release(job); /* table ref; worker holds >=1 ref */
                break;
            }
        }
        int run = 0;
        return job->state.compare_exchange_strong(run, 1);
    };
    tt::BoxVec<BYTE> reply;
    if (!reply.v) {
        if (finish_claim(j)) {
            const std::vector<BYTE> empty;
            raw_deliver(j, (LONG)ERROR_NOT_ENOUGH_MEMORY, empty, 0, nullptr);
        }
        rel_undo.end();
        raw_job_release(j);
        return 0;
    }
    sockaddr_storage used_srv = {};
    bool have_srv = false;
    ULONG used_proto = (j->req_proto == 2 || (j->qopts & DNS_QUERY_USE_TCP_ONLY_)) ? 2u : 1u;
    DWORD st = ERROR_TIMEOUT_;
    bool force_tcp = (used_proto == 2u);
    for (const sockaddr_storage &ss : j->servers) {
        if (j->state.load(std::memory_order_acquire) != 0) { st = 1223 /* ERROR_CANCELLED */; break; }
        if (force_tcp) {
            st = dns_wire_tcp_one(ss, j->wire_q.data(), j->wire_q.size(), *reply.v, 2000);
            used_proto = 2u;
        } else {
            bool trunc = false;
            st = dns_wire_udp_one(ss, j->wire_q.data(), j->wire_q.size(), *reply.v, trunc, 2000);
            used_proto = 1u;
            if (st == 0 && trunc) {
                std::vector<BYTE> tcp_rep;
                if (dns_wire_tcp_one(ss, j->wire_q.data(), j->wire_q.size(), tcp_rep, 2000) == 0) {
                    *reply.v = std::move(tcp_rep);
                    used_proto = 2u;
                }
            }
        }
        if (st == 0) { used_srv = ss; have_srv = true; break; }
    }
    if (st == 0 && reply.v->size() >= 12) {
        int rc = (*reply.v)[3] & 0x0F;
        if (rc != 0) st = rcode_error(rc);
    }
    if (finish_claim(j))
        raw_deliver(j, (LONG)st, *reply.v, used_proto, have_srv ? &used_srv : nullptr);
    rel_undo.end();
    raw_job_release(j);
    return 0;
}

WINAPI DWORD raw_job_cancelled(void *p)
{
    dns_raw_job *j = (dns_raw_job *)p;
    tt::UnwindUndo rel_undo(j, raw_job_release_undo);
    std::vector<BYTE> empty;
    raw_deliver(j, 1223 /* ERROR_CANCELLED */, empty, 0, nullptr);
    rel_undo.end();
    raw_job_release(j);
    return 0;
}

LONG query_ex1_impl(void *req, int cs)
{
    if (!req || !tt_mem_writable(req, offsetof(DNS_QUERY_INFO_, pAnswerRecords) + sizeof(void *)))
        return ERROR_INVALID_PARAMETER;
    DNS_QUERY_INFO_ qi = {};
    size_t copy_sz = tt_mem_readable(req, sizeof qi) ? sizeof qi : (offsetof(DNS_QUERY_INFO_, pAnswerRecords) + sizeof(void *));
    if (!tt_probe_peek_copy(&qi, req, copy_sz)) return ERROR_INVALID_PARAMETER;
    if (!qi.pName) return ERROR_INVALID_PARAMETER;
    std::string name;
    bool oom = false;
    if (cs == CS_UNICODE) {
        std::u16string w;
        if (!tt_peek_guest_wstr((const WCHAR *)qi.pName, w, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        tt::U8 u((const WCHAR *)w.c_str());
        if (!u.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
        size_t ulen = strlen(u.c_str());
        if (!tt::try_str_reserve(name, ulen)) return ERROR_NOT_ENOUGH_MEMORY;
        name.assign(u.c_str(), ulen);
    } else if (cs == CS_ANSI) {
        std::string a;
        if (!tt_peek_guest_astr((const char *)qi.pName, a, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        tt::AU u(a.c_str());
        if (!u.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
        size_t ulen = strlen(u.c_str());
        if (!tt::try_str_reserve(name, ulen)) return ERROR_NOT_ENOUGH_MEMORY;
        name.assign(u.c_str(), ulen);
    } else {
        if (!tt_peek_guest_astr((const char *)qi.pName, name, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    }
    std::vector<sockaddr_storage> servers;
    if (copy_sz >= sizeof qi && qi.pServerList && !extract_ip4_servers(qi.pServerList, servers))
        return ERROR_INVALID_PARAMETER;
    DNS_RECORD_ *recs = nullptr;
    DWORD st = query(name.c_str(), qi.wType, qi.Flags, cs, &recs, servers.empty() ? nullptr : &servers);
    auto *out = (DNS_QUERY_INFO_ *)req;
    if (!tt_poke_copy(&out->Status, &st, sizeof st) || !tt_poke_copy(&out->pAnswerRecords, &recs, sizeof recs)) {
        free_list(recs);
        return ERROR_INVALID_PARAMETER;
    }
    if (copy_sz >= sizeof qi && tt_mem_writable(req, sizeof qi)) {
        DNS_RECORD_ *null_r = nullptr;
        (void)tt_poke_copy(&out->pAliasRecords, &null_r, sizeof null_r);
        (void)tt_poke_copy(&out->pAdditionalRecords, &null_r, sizeof null_r);
        (void)tt_poke_copy(&out->pAuthorityRecords, &null_r, sizeof null_r);
    }
    return (LONG)st;
}
} // namespace

static WINAPI LONG tt_DnsQueryExW(void *req) { return query_ex1_impl(req, CS_UNICODE); }
static WINAPI LONG tt_DnsQueryExA(void *req) { return query_ex1_impl(req, CS_ANSI); }
static WINAPI LONG tt_DnsQueryExUTF8(void *req) { return query_ex1_impl(req, CS_UTF8); }
static WINAPI LONG tt_DnsQueryRaw(const void *req, void *cancel)
{
    if (!req || !tt_mem_readable(req, sizeof(DNS_QUERY_RAW_REQUEST_))) return ERROR_INVALID_PARAMETER;
    if (cancel && !tt_mem_writable(cancel, 32)) return ERROR_INVALID_PARAMETER;
    DNS_QUERY_RAW_REQUEST_ rq = {};
    if (!tt_probe_peek_copy(&rq, req, sizeof rq)) return ERROR_INVALID_PARAMETER;
    if (rq.version != 1 || rq.resultsVersion != 1) return ERROR_INVALID_PARAMETER;
    if (!rq.queryCompletionCallback || !tt_code_callable((const void *)rq.queryCompletionCallback))
        return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> wire_q;
    if (rq.dnsQueryRaw && rq.dnsQueryRawSize > 0) {
        if (rq.dnsQueryRawSize < 12 || rq.dnsQueryRawSize > 65535 || !tt_mem_readable(rq.dnsQueryRaw, rq.dnsQueryRawSize))
            return ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(wire_q, rq.dnsQueryRawSize)) return ERROR_NOT_ENOUGH_MEMORY;
        wire_q.resize(rq.dnsQueryRawSize);
        if (!tt_probe_peek_copy(wire_q.data(), rq.dnsQueryRaw, rq.dnsQueryRawSize)) return ERROR_INVALID_PARAMETER;
    } else if (rq.dnsQueryName) {
        std::u16string w;
        bool oom = false;
        if (!tt_peek_guest_wstr(rq.dnsQueryName, w, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        if (w.empty()) return ERROR_INVALID_PARAMETER;
        tt::U8 nu((const WCHAR *)w.c_str());
        if (!nu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
        size_t nulen = strlen(nu.c_str());
        std::string nm;
        if (!tt::try_str_reserve(nm, nulen)) return ERROR_NOT_ENOUGH_MEMORY;
        nm.assign(nu.c_str(), nulen);
        BYTE qbuf[1472];
        DWORD qlen = sizeof qbuf;
        WORD xid = 0;
        if (!tt_getrandom_full(&xid, sizeof xid)) xid = g_dns_xid_seq.fetch_add(1, std::memory_order_relaxed);
        DWORD keep = tt_get_last_error();
        BOOL ok = write_question(qbuf, &qlen, nm, rq.dnsQueryType ? rq.dnsQueryType : (WORD)T_A_, xid, TRUE);
        tt_set_last_error(keep);
        if (!ok) return ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(wire_q, qlen)) return ERROR_NOT_ENOUGH_MEMORY;
        wire_q.assign(qbuf, qbuf + qlen);
    } else {
        return ERROR_INVALID_PARAMETER;
    }
    std::vector<sockaddr_storage> servers;
    if (rq.customServersSize > 0) {
        size_t cbytes = 0;
        if (!rq.customServers || !tt::checked_mul((size_t)rq.customServersSize, sizeof(DNS_CUSTOM_SERVER_), &cbytes) ||
            !tt_mem_readable(rq.customServers, cbytes))
            return ERROR_INVALID_PARAMETER;
        for (ULONG i = 0; i < rq.customServersSize; i++) {
            DNS_CUSTOM_SERVER_ cs = {};
            if (!tt_probe_peek_copy(&cs, &rq.customServers[i], sizeof cs)) return ERROR_INVALID_PARAMETER;
            sockaddr_storage ss = {};
            socklen_t sl = 0;
            if (!dns_sockaddr_from_win(cs.MaxSa, ss, sl, 53)) return ERROR_INVALID_PARAMETER;
            if (!tt::try_vec_grow(servers, servers.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
            servers.push_back(ss);
        }
        if (servers.empty()) return ERROR_INVALID_PARAMETER;
    } else {
        dns_default_servers(servers);
    }
    auto *job = new (std::nothrow) dns_raw_job;
    if (!job) return ERROR_NOT_ENOUGH_MEMORY;
    uint64_t jid = g_raw_next_id.fetch_add(1, std::memory_order_relaxed);
    job->id = jid;
    job->wire_q = std::move(wire_q);
    job->servers = std::move(servers);
    job->results_ver = rq.resultsVersion;
    job->qopts = rq.queryOptions;
    job->qraw_opts = rq.queryRawOptions;
    job->req_proto = rq.protocol;
    job->cb = rq.queryCompletionCallback;
    job->ctx = rq.queryContext;
    if (!spawn(raw_job_thread, job)) {
        delete job;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    bool drop_ref = false;
    {
        tt::SysvScopedLock lk(g_raw_mu);
        if (job->state.load(std::memory_order_acquire) == 0 && tt::try_vec_grow(g_raw_jobs, g_raw_jobs.size() + 1))
            g_raw_jobs.push_back(job);
        else
            drop_ref = true;
    }
    if (drop_ref) raw_job_release(job);
    if (cancel) {
        BYTE cbuf[32] = {};
        memcpy(cbuf, &RAW_CANCEL_MAGIC, 4);
        memcpy(cbuf + 8, &jid, 8);
        (void)tt_probe_poke_copy(cancel, cbuf, 32);
    }
    return DNS_REQUEST_PENDING_;
}
static WINAPI LONG tt_DnsCancelQueryRaw(void *cancel)
{
    BYTE cbuf[32] = {};
    if (!cancel || !tt_probe_peek_copy(cbuf, cancel, 32)) return ERROR_INVALID_PARAMETER;
    uint32_t magic = 0; uint64_t id = 0;
    memcpy(&magic, cbuf, 4); memcpy(&id, cbuf + 8, 8);
    if (magic != RAW_CANCEL_MAGIC) return 0;
    dns_raw_job *job = nullptr;
    bool won = false;
    {
        tt::SysvScopedLock lk(g_raw_mu);
        for (size_t i = 0; i < g_raw_jobs.size(); i++) {
            if (g_raw_jobs[i]->id == id) {
                job = g_raw_jobs[i];
                g_raw_jobs.erase(g_raw_jobs.begin() + (long)i);
                int run = 0;
                won = job->state.compare_exchange_strong(run, 1);
                break;
            }
        }
    }
    if (!job) return 0;
    if (!won) { raw_job_release(job); return 0; }
    if (!spawn(raw_job_cancelled, job)) raw_job_cancelled(job);
    return 0;
}
static WINAPI void tt_DnsQueryRawResultFree(void *res)
{
    if (!res) return;
    bool is_raw = false;
    {
        tt::SysvScopedLock lk(g_raw_mu);
        is_raw = g_raw_results.erase(res) > 0;
    }
    if (is_raw) {
        auto *r = (DNS_QUERY_RAW_RESULT_ *)res;
        if (r->queryRawResponse) tt_DnsApiFree(r->queryRawResponse);
        if (r->queryRecords) free_list(r->queryRecords);
    }
    tt_DnsApiFree(res);
}
static WINAPI DWORD tt_DnsGetDdrInfo(const void *req, void *res, void *cancel)
{
    (void)req; (void)res;
    if (cancel && tt_mem_writable(cancel, 32)) memset(cancel, 0, 32);
    return DNS_INFO_NO_RECORDS_;
}
static WINAPI DWORD tt_DnsGetDdrInfoInternal(const void *req, void *res, void *cancel) { return tt_DnsGetDdrInfo(req, res, cancel); }
static WINAPI DWORD tt_DnsGetDdrInfoCancel(void *cancel) { return cancel ? 0 : ERROR_INVALID_PARAMETER; }
static WINAPI BOOL tt_DnsGetCacheDataTableEx(DWORD flags, DNS_CACHE_ENTRY_ **out, void *extra) { (void)flags; (void)extra; return tt_DnsGetCacheDataTable(out); }
static WINAPI DWORD tt_DnsGetCacheRecords(const WCHAR *name, WORD type, DNS_RECORD_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    *out = nullptr;
    return (DWORD)tt_DnsQuery_W(name, type, DNS_QUERY_NO_WIRE_QUERY_, nullptr, out, nullptr);
}
/* DnsValidateServerStatus: asks the server (port 53 unless the SOCKADDR names one) over UDP for the SOA of `query`
 * and puts the verdict in *status (DNS_VALSVR_ERROR_*); the return value is about the call itself.
 * shortcut: the TCP check (DNS_VALSVR_ERROR_NO_TCP) is not made, add it when a program reports on it */
enum : DWORD { VALSVR_OK_ = 0, VALSVR_INVALID_ADDR_ = 1, VALSVR_INVALID_NAME_ = 2, VALSVR_UNREACHABLE_ = 3,
               VALSVR_NO_RESPONSE_ = 4, VALSVR_NO_AUTH_ = 5, VALSVR_REFUSED_ = 6, VALSVR_UNKNOWN_ = 0xFF };
static DWORD validate_server_probe(const sockaddr_storage &ss, socklen_t sl, const BYTE *q, DWORD qlen)
{
    int fd = socket(ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);   /* a readiness poll may still find nothing to read */
    if (fd < 0) return VALSVR_UNKNOWN_;
    DWORD verdict = VALSVR_NO_RESPONSE_;
    WORD xid = 0;
    memcpy(&xid, q, sizeof xid);
    /* connected: an ICMP port or host unreachable comes back as the socket's error */
    int cr;
    do cr = connect(fd, (const sockaddr *)&ss, sl); while (cr < 0 && errno == EINTR);
    if (cr < 0) verdict = VALSVR_UNREACHABLE_;
    for (int attempt = 0; attempt < 2 && verdict == VALSVR_NO_RESPONSE_; attempt++) {
        ssize_t sent;
        do sent = send(fd, q, qlen, MSG_NOSIGNAL); while (sent < 0 && errno == EINTR);
        if (sent < 0) { verdict = VALSVR_UNREACHABLE_; break; }
        for (int64_t end = sd_now_ms() + 1500; verdict == VALSVR_NO_RESPONSE_;) {
            int64_t left = end - sd_now_ms();
            if (left <= 0) break;
            int pr = tt_poll_fd_eintr(fd, POLLIN, (int)left);
            if (pr <= 0) break;
            BYTE r[1472];
            ssize_t n = recv(fd, r, sizeof r, 0);
            if (n < 0) {
                if (errno == ECONNREFUSED || errno == EHOSTUNREACH || errno == ENETUNREACH) verdict = VALSVR_UNREACHABLE_;
                else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) verdict = VALSVR_UNKNOWN_;
                continue;
            }
            DNS_HEADER_ h;
            if ((size_t)n < sizeof h) continue;
            memcpy(&h, r, sizeof h);
            if (h.Xid != xid || !(h.Flags1 & 0x80)) continue;   /* not the answer to this query */
            int rc = h.Flags2 & 0x0F;
            verdict = rc == 5 ? VALSVR_REFUSED_ : rc != 0 && rc != 3 ? VALSVR_UNKNOWN_
                    : (h.AnswerCount || h.NameServerCount) ? VALSVR_OK_ : VALSVR_NO_AUTH_;   /* no SOA: not serving the zone */
        }
    }
    close(fd);
    return verdict;
}
static WINAPI DWORD tt_DnsValidateServerStatus(const void *sa, const WCHAR *query, DWORD *status)
{
    std::u16string qw;
    bool oom = false;
    if (!sa || !query || !status || !tt_mem_writable(status, sizeof *status) || !tt_mem_readable(sa, sizeof(WORD)))
        return ERROR_INVALID_PARAMETER;
    if (!tt_peek_guest_wstr(query, qw, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    WORD fam = 0;
    if (!tt_probe_peek_copy(&fam, sa, sizeof fam)) return ERROR_INVALID_PARAMETER;
    sockaddr_storage ss = {};
    socklen_t sl = 0;
    DWORD st = VALSVR_INVALID_ADDR_;
    if (fam == 2 /* AF_INET */ && tt_mem_readable(sa, sizeof(sockaddr_in))) {
        sockaddr_in a;
        if (!tt_probe_peek_copy(&a, sa, sizeof a)) return ERROR_INVALID_PARAMETER;
        uint32_t ip = ntohl(a.sin_addr.s_addr);
        a.sin_family = AF_INET;
        if (!a.sin_port) a.sin_port = htons(53);
        if (ip == 0xFFFFFFFFu) {
            /* Win11 26100: INADDR_BROADCAST is accepted as an address and fails with DNS_VALSVR_ERROR_NO_RESPONSE (4). */
            st = VALSVR_NO_RESPONSE_;
        } else if (ip && (ip >> 28) != 0xE) { memcpy(&ss, &a, sizeof a); sl = sizeof a; st = VALSVR_OK_; }
    } else if (fam == 23 /* AF_INET6 (Windows) */ && tt_mem_readable(sa, sizeof(sockaddr_in6))) {
        sockaddr_in6 a;
        if (!tt_probe_peek_copy(&a, sa, sizeof a)) return ERROR_INVALID_PARAMETER;
        a.sin6_family = AF_INET6;
        if (!a.sin6_port) a.sin6_port = htons(53);
        if (!IN6_IS_ADDR_UNSPECIFIED(&a.sin6_addr) && !IN6_IS_ADDR_MULTICAST(&a.sin6_addr)) { memcpy(&ss, &a, sizeof a); sl = sizeof a; st = VALSVR_OK_; }
    }
    BYTE q[1472];
    DWORD qlen = sizeof q;
    WORD xid = 0;
    if (!tt_getrandom_full(&xid, sizeof xid)) xid = g_dns_xid_seq.fetch_add(1, std::memory_order_relaxed);
    if (!st) {
        DWORD keep = tt_get_last_error();   /* write_question's failures are a status here, not the caller's last error */
        if (qw.empty()) {
            st = VALSVR_INVALID_NAME_;
        } else {
            tt::U8 nu((const WCHAR *)qw.c_str());
            if (!nu.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
            size_t nulen = strlen(nu.c_str());
            std::string name;
            if (!tt::try_str_reserve(name, nulen)) return ERROR_NOT_ENOUGH_MEMORY;
            name.assign(nu.c_str(), nulen);
            if (name.empty() || !write_question(q, &qlen, name, T_SOA_, xid, TRUE)) st = VALSVR_INVALID_NAME_;
        }
        tt_set_last_error(keep);
    }
    if (!st) st = validate_server_probe(ss, sl, q, qlen);
    if (!tt_probe_poke_copy(status, &st, sizeof st)) return ERROR_INVALID_PARAMETER;
    return 0;
}
/* the old IP4 forms: their argument checks only */
static DWORD validate_server_ip4(const DWORD *ip, DWORD *status)
{
    DWORD z = 0;
    if (status && (!tt_mem_writable(status, sizeof *status) || !tt_probe_poke_copy(status, &z, sizeof z))) return ERROR_INVALID_PARAMETER;
    return ip && tt_mem_readable(ip, 4) ? 0 : ERROR_INVALID_PARAMETER;
}
static WINAPI TT_NOSP DWORD tt_DnsValidateServer_W(const DWORD *ip, const WCHAR *query, DWORD *status) { (void)query; return validate_server_ip4(ip, status); }
static WINAPI DWORD tt_DnsValidateServer_A(const DWORD *ip, const char *query, DWORD *status) { (void)query; return validate_server_ip4(ip, status); }
static DWORD validate_server_array_u8(DWORD cnt, const DWORD *ips, const std::string *query_u8)
{
    size_t bytes = 0;
    if (!cnt || !ips || !tt::checked_mul((size_t)cnt, sizeof(DWORD), &bytes) || !tt_mem_readable(ips, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    BYTE q[1472];
    DWORD qlen = sizeof q;
    bool do_probe = query_u8 && !query_u8->empty();
    if (do_probe) {
        WORD xid = 0;
        if (!tt_getrandom_full(&xid, sizeof xid)) xid = g_dns_xid_seq.fetch_add(1, std::memory_order_relaxed);
        DWORD keep = tt_get_last_error();
        BOOL ok = write_question(q, &qlen, *query_u8, T_SOA_, xid, TRUE);
        tt_set_last_error(keep);
        if (!ok) return VALSVR_INVALID_NAME_;
    }
    for (DWORD i = 0; i < cnt; i++) {
        DWORD ip_net = 0;
        if (!tt_peek_copy(&ip_net, ips + i, sizeof ip_net)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return ERROR_INVALID_PARAMETER;
        }
        uint32_t ip = ntohl(ip_net);
        if (ip == 0 || (ip >> 28) == 0xE) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return ERROR_INVALID_PARAMETER;
        }
        if (ip == 0xFFFFFFFFu) return VALSVR_NO_RESPONSE_;
        if (do_probe) {
            sockaddr_storage ss = {};
            sockaddr_in a = {};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = ip_net;
            a.sin_port = htons(53);
            memcpy(&ss, &a, sizeof a);
            DWORD st = validate_server_probe(ss, sizeof a, q, qlen);
            if (st != VALSVR_OK_) return st;
        }
    }
    return 0;
}
static WINAPI DWORD tt_DnsValidateServerArray_W(DWORD cnt, const DWORD *ips, const WCHAR *query)
{
    std::u16string w;
    bool oom = false;
    if (!query || !tt_peek_guest_wstr(query, w, false, &oom)) {
        DWORD err = oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        tt_set_last_error(err);
        return err;
    }
    std::string q8;
    if (!w.empty()) {
        tt::U8 nu((const WCHAR *)w.c_str());
        if (!nu.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
        size_t nulen = strlen(nu.c_str());
        if (!tt::try_str_reserve(q8, nulen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
        q8.assign(nu.c_str(), nulen);
    }
    return validate_server_array_u8(cnt, ips, &q8);
}
static WINAPI DWORD tt_DnsValidateServerArray_A(DWORD cnt, const DWORD *ips, const char *query)
{
    std::string q8;
    bool oom = false;
    if (!query || !tt_peek_guest_astr(query, q8, false, &oom)) {
        DWORD err = oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        tt_set_last_error(err);
        return err;
    }
    return validate_server_array_u8(cnt, ips, &q8);
}
static WINAPI DWORD tt_DnsResolverOp(DWORD op, void *in, void *out) { (void)op; (void)in; (void)out; return 0; }
static WINAPI DWORD tt_DnsResolverQueryHvsi(const WCHAR *name, WORD type, DWORD opts, DNS_RECORD_ **out,
                                            void *a5, void *a6, void *a7, void *a8)
{ (void)a5; (void)a6; (void)a7; (void)a8; return (DWORD)tt_DnsQuery_W(name, type, opts, nullptr, out, nullptr); }
static WINAPI DWORD tt_DnsNotifyResolverEx(DWORD id, DWORD flags, DWORD cookie, void *res) { (void)id; (void)flags; (void)cookie; (void)res; return 0; }
static WINAPI DWORD tt_DnsNotifyResolverClusterIp(const void *addr, BOOL add) { (void)addr; (void)add; return 0; }
static WINAPI DWORD tt_DnsApiOnNetworkChange(void *a1, void *a2) { (void)a1; (void)a2; g_dns_net_ver.fetch_add(1, std::memory_order_acq_rel); return 0; }
static WINAPI void tt_DnsCleanupTcpConnections(void *p) { (void)p; }
static WINAPI DWORD tt_DnsUpdateCaptivePortalPresence(BOOL present) { (void)present; return 0; }
static WINAPI DWORD tt_DnsUpdateMachinePresence(void) { return 0; }
static WINAPI void tt_DnsLogEvent(DWORD id, WORD cnt, const void *strs, DWORD err)
{ (void)id; (void)cnt; (void)strs; (void)err; }
static WINAPI void tt_DnsTraceServerConfig(const void *cfg, void *a2, void *a3) { (void)cfg; (void)a2; (void)a3; }

/* 3. Config, Settings, Servers, Retry Timeouts (28) */
static WINAPI DWORD tt_DnsQueryConfigDword(DWORD flag, const WCHAR *adapter)
{
    (void)adapter;
    pthread_mutex_lock(&g_dns26_mu);
    DWORD v = (g_dns_cfg_dwords && g_dns_cfg_dwords->count(flag)) ? (*g_dns_cfg_dwords)[flag] : 0u;
    pthread_mutex_unlock(&g_dns26_mu);
    return v;
}
static WINAPI TT_NOSP void *tt_DnsQueryConfigAllocEx(DWORD config, const WCHAR *adapter, BOOL local)
{
    (void)local;
    DWORD len = 0;
    tt_DnsQueryConfig(config, 0, adapter, nullptr, nullptr, &len);
    if (!len) len = 64;
    void *p = nullptr;
    auto r = tt_sized_read(len, ERROR_MORE_DATA_, [&](DWORD &n) {
        if (p) tt_DnsApiFree(p);
        p = tt_DnsApiAllocZero(n);
        return p ? (DWORD)tt_DnsQueryConfig(config, 0, adapter, nullptr, p, &n) : (DWORD)ERROR_NOT_ENOUGH_MEMORY;
    });
    if (r && p) { tt_DnsApiFree(p); return nullptr; }
    return p;
}
static WINAPI DWORD tt_DnsSetConfigDword(DWORD flag, const WCHAR *adapter, DWORD val)
{
    (void)adapter;
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_cfg_dwords) g_dns_cfg_dwords = new (std::nothrow) std::unordered_map<DWORD, DWORD>;
    if (!g_dns_cfg_dwords || !tt::try_hash_insert_probe(*g_dns_cfg_dwords)) { pthread_mutex_unlock(&g_dns26_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    (*g_dns_cfg_dwords)[flag] = val;
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsSetConfigValue(DWORD flag, const WCHAR *adapter, const BYTE *data, DWORD len, DWORD extra)
{
    (void)extra;
    if (len && (!data || !tt_mem_readable(data, len))) return ERROR_INVALID_PARAMETER;
    std::u16string a;
    if (adapter && !dns26_wstr(adapter, a, 256)) return ERROR_INVALID_PARAMETER;
    std::string key = std::to_string(flag) + ":" + dns26_u16_to_u8(a);
    tt::TryBuf copy;
    if (len) {
        DWORD pe = peek_try_buf(data, len, copy);
        if (pe) return pe;
    }
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_cfg_vals) g_dns_cfg_vals = new (std::nothrow) std::unordered_map<std::string, tt::TryBuf>;
    if (!g_dns_cfg_vals || (len && !tt::try_hash_insert_probe(*g_dns_cfg_vals, key.size()))) { pthread_mutex_unlock(&g_dns26_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    if (len) (*g_dns_cfg_vals)[key] = std::move(copy);
    else g_dns_cfg_vals->erase(key);
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsGetSettings(void *s)
{
    typedef DWORD (WINAPI *fn_t)(void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "iphlpapi", "GetDnsSettings");
    return fn ? fn(s) : ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_DnsSetSettings(const void *s)
{
    typedef DWORD (WINAPI *fn_t)(const void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "iphlpapi", "SetDnsSettings");
    return fn ? fn(s) : ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_DnsDeleteSettings(void *s, void *a2) { (void)s; (void)a2; return 0; }
static WINAPI DWORD tt_DnsGetInterfaceSettings(DnsGuid_ guid, void *s)
{
    typedef DWORD (WINAPI *fn_t)(DnsGuid_, void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "iphlpapi", "GetInterfaceDnsSettings");
    if (fn) return fn(guid, s);
    if (!s || !tt_mem_writable(s, 32)) return ERROR_INVALID_PARAMETER;
    memset(s, 0, 32);
    DWORD ver = 1; memcpy(s, &ver, 4);
    return 0;
}
static WINAPI DWORD tt_DnsGetInterfaceSettingsInProc(DnsGuid_ guid, void *s)
{
    return tt_DnsGetInterfaceSettings(guid, s);
}
static WINAPI DWORD tt_DnsSetInterfaceSettings(DnsGuid_ guid, const void *s)
{
    typedef DWORD (WINAPI *fn_t)(DnsGuid_, const void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "iphlpapi", "SetInterfaceDnsSettings");
    if (fn) return fn(guid, s);
    return ERROR_ACCESS_DENIED;
}
static WINAPI void tt_DnsFreeCustomServers(DWORD *cnt, void **servers)
{
    if (servers && tt_mem_writable(servers, sizeof *servers)) { tt_DnsApiFree(*servers); *servers = nullptr; }
    if (cnt && tt_mem_writable(cnt, sizeof *cnt)) *cnt = 0;
}
static WINAPI DWORD tt_DnsGetApplicationIdentifier(const WCHAR *app, WCHAR **id_out, DWORD *len_out)
{
    DWORD zero_len = 0;
    if (len_out && tt_mem_writable(len_out, sizeof *len_out)) (void)tt_poke_copy(len_out, &zero_len, sizeof zero_len);
    if (!id_out || !tt_mem_writable(id_out, sizeof *id_out)) return ERROR_INVALID_PARAMETER;
    WCHAR *zero_id = nullptr;
    if (!tt_poke_copy(id_out, &zero_id, sizeof zero_id)) return ERROR_INVALID_PARAMETER;
    std::u16string a;
    if (!app || !dns26_wstr(app, a, 1024) || a.empty()) return ERROR_INVALID_PARAMETER;
    WCHAR *dup = dns26_wdup(a);
    if (!dup) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke_copy(id_out, &dup, sizeof dup)) {
        tt_DnsApiFree(dup);
        return ERROR_INVALID_PARAMETER;
    }
    DWORD len = (DWORD)a.size();
    if (len_out && tt_mem_writable(len_out, sizeof *len_out)) (void)tt_poke_copy(len_out, &len, sizeof len);
    return 0;
}
static WINAPI DWORD tt_DnsGetApplicationSettings(DWORD *cnt, void **servers, void *settings)
{
    if (cnt && tt_mem_writable(cnt, sizeof *cnt)) *cnt = 0;
    if (servers && tt_mem_writable(servers, sizeof *servers)) *servers = nullptr;
    if (settings && tt_mem_writable(settings, 16)) memset(settings, 0, 16);
    return 0;
}
static WINAPI DWORD tt_DnsSetApplicationSettings(DWORD cnt, const void *servers, const void *settings)
{
    if (cnt && (!servers || !tt_mem_readable(servers, sizeof(void *)))) return ERROR_INVALID_PARAMETER;
    if (settings && !tt_mem_readable(settings, 8)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI TT_NOSP DWORD tt_DnsGetNetworkServers(DWORD *cnt, void **servers, void *a3, void *a4, void *a5, void *a6)
{
    (void)a3; (void)a4; (void)a5; (void)a6;
    if (!cnt || !tt_mem_writable(cnt, sizeof *cnt) || !servers || !tt_mem_writable(servers, sizeof *servers))
        return ERROR_INVALID_PARAMETER;
    *cnt = 0; *servers = nullptr;
    DWORD *ips = nullptr;
    DWORD n = tt_DnsGetDnsServerList(&ips);
    if (n && ips) { *cnt = n; *servers = ips; }
    else if (ips) tt_DnsApiFree(ips);
    return 0;
}
static WINAPI void tt_DnsFreeNetworkServers(DWORD cnt, void *servers) { (void)cnt; tt_DnsApiFree(servers); }
static WINAPI DWORD tt_DnsGetAdaptersInfo(void **info, void *a2, void *a3, void *a4, void *a5, void *a6)
{
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    if (!info || !tt_mem_writable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    DNS_NETWORK_INFORMATION_ *ni = tt_DnsGetNetworkInformation();
    if (!ni) { (void)tt_poke(info, (void *)nullptr); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(info, (void *)ni)) { tt_DnsFreeNetworkInformation(ni); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI void tt_DnsFreeAdaptersInfo(void *info, void *a2)
{ (void)a2; if (info) tt_DnsFreeNetworkInformation((DNS_NETWORK_INFORMATION_ *)info); }
static WINAPI void tt_DnsFreeConfigStructure(void *p, DWORD config) { (void)config; tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetWellKnownServers(DWORD *cnt, void **servers, void *a3, void *a4)
{
    (void)a3; (void)a4;
    if (!cnt || !tt_mem_writable(cnt, sizeof *cnt) || !servers || !tt_mem_writable(servers, sizeof *servers))
        return ERROR_INVALID_PARAMETER;
    *cnt = 0; *servers = nullptr;
    return 0;
}
static WINAPI void tt_DnsFreeWellKnownServers(DWORD cnt, void *servers) { (void)cnt; tt_DnsApiFree(servers); }
static WINAPI DWORD tt_DnsGetWellKnownServerProperty(const WCHAR *srv, DWORD prop_id, void **out)
{
    void *zero = nullptr;
    if (!out || !tt_poke_copy(out, &zero, sizeof zero)) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!srv || !dns26_wstr(srv, s, 256) || s.empty()) return ERROR_INVALID_PARAMETER;
    std::string k = dns26_u16_to_u8(s) + ":" + std::to_string(prop_id);
    pthread_mutex_lock(&g_dns26_mu);
    tt::TryBuf val;
    bool hit = false, oom = false;
    if (g_dns_wk_props) {
        auto it = g_dns_wk_props->find(k);
        if (it != g_dns_wk_props->end()) {
            hit = true;
            if (it->second.size() && !val.append(it->second.data(), it->second.size())) oom = true;
        }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    if (!hit) return 1168u /* ERROR_NOT_FOUND */;
    if (val.size() > 0x7FFFFFFFu) return ERROR_NOT_ENOUGH_MEMORY;
    void *p = tt_DnsApiAllocZero((DWORD)std::max<size_t>(val.size(), 1));
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    if (val.size()) memcpy(p, val.data(), val.size());
    if (!tt_poke_copy(out, &p, sizeof p)) {
        tt_DnsApiFree(p);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_DnsSetWellKnownServerProperty(const WCHAR *srv, DWORD prop_id, const void *data)
{
    std::u16string s;
    if (!srv || !dns26_wstr(srv, s, 256) || s.empty()) return ERROR_INVALID_PARAMETER;
    if (data && !tt_mem_readable(data, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::string k = dns26_u16_to_u8(s) + ":" + std::to_string(prop_id);
    tt::TryBuf copy;
    if (data) {
        DWORD pe = peek_try_buf(data, sizeof(DWORD), copy);
        if (pe) return pe;
    }
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_wk_props) g_dns_wk_props = new (std::nothrow) std::unordered_map<std::string, tt::TryBuf>;
    if (!g_dns_wk_props || !tt::try_hash_insert_probe(*g_dns_wk_props, k.size())) { pthread_mutex_unlock(&g_dns26_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    (*g_dns_wk_props)[k] = std::move(copy);
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsDeleteWellKnownServerProperty(const WCHAR *srv, DWORD prop_id)
{
    std::u16string s;
    if (!srv || !dns26_wstr(srv, s, 256) || s.empty()) return ERROR_INVALID_PARAMETER;
    std::string k = dns26_u16_to_u8(s) + ":" + std::to_string(prop_id);
    pthread_mutex_lock(&g_dns26_mu);
    bool ok = g_dns_wk_props && g_dns_wk_props->erase(k) > 0;
    pthread_mutex_unlock(&g_dns26_mu);
    return ok ? 0 : 1168u;
}
static WINAPI void tt_DnsFreeWellKnownServerProperty(void *p) { tt_DnsApiFree(p); }
static WINAPI void tt_DnsFreeWellKnownServerPropertyEx(void *p, DWORD flags) { (void)flags; tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetQueryRetryTimeouts(DWORD *cnt, DWORD **timeouts, void *a3, void *a4, void *a5, void *a6)
{
    (void)a3; (void)a4; (void)a5; (void)a6;
    if (!cnt || !tt_mem_writable(cnt, sizeof *cnt) || !timeouts || !tt_mem_writable(timeouts, sizeof *timeouts))
        return ERROR_INVALID_PARAMETER;
    static const DWORD def_to[5] = { 1, 1, 2, 4, 4 };
    tt::TryBuf snap;
    bool oom = false;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_retry_timeouts && g_dns_retry_timeouts->size()) {
        if (!snap.append(g_dns_retry_timeouts->data(), g_dns_retry_timeouts->size())) oom = true;
    } else {
        if (!snap.append(def_to, sizeof def_to)) oom = true;
    }
    pthread_mutex_unlock(&g_dns26_mu);
    if (oom || snap.size() > 0x7FFFFFFFu) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD *arr = (DWORD *)tt_DnsApiAllocZero((DWORD)snap.size());
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(arr, snap.data(), snap.size());
    *cnt = (DWORD)(snap.size() / sizeof(DWORD)); *timeouts = arr;
    return 0;
}
static WINAPI DWORD tt_DnsSetQueryRetryTimeouts(DWORD cnt, const DWORD *timeouts, void *a3, void *a4, void *a5, void *a6)
{
    (void)a3; (void)a4; (void)a5; (void)a6;
    size_t bytes = 0;
    if (!cnt || !timeouts || !tt::checked_mul((size_t)cnt, sizeof(DWORD), &bytes) || !tt_mem_readable(timeouts, bytes))
        return ERROR_INVALID_PARAMETER;
    tt::TryBuf copy;
    DWORD pe = peek_try_buf(timeouts, bytes, copy);
    if (pe) return pe;
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_retry_timeouts) g_dns_retry_timeouts = new (std::nothrow) tt::TryBuf;
    if (!g_dns_retry_timeouts) { pthread_mutex_unlock(&g_dns26_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    *g_dns_retry_timeouts = std::move(copy);
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsResetQueryRetryTimeouts(void *a1, void *a2, void *a3, void *a4)
{
    (void)a1; (void)a2; (void)a3; (void)a4;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_retry_timeouts) g_dns_retry_timeouts->drop_front(g_dns_retry_timeouts->size());
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}

/* 4. Connection Proxy & Policy (22) */
struct DnsConnProxyInfo_ {
    DWORD version;
    WCHAR *friendly_name;
    DWORD flags;
    DWORD sw; /* 0=CONFIG, 1=SCRIPT, 2=WPAD */
    union {
        struct {
            WCHAR *server;
            WCHAR *user;
            WCHAR *pass;
            WCHAR *excep;
            WCHAR *extra;
            WORD port;
        } config;
        struct {
            WCHAR *script;
            WCHAR *user;
            WCHAR *pass;
        } script;
    };
};
struct DnsConnProxyInfoEx_ {
    DnsConnProxyInfo_ proxy_info;
    DWORD if_index;
    WCHAR *conn_name;
    BOOL direct_cfg;
    HANDLE h_conn;
};
struct DnsConnName_ { WCHAR wszName[65]; };
struct DnsConnNameList_ { DWORD count; DnsConnName_ *names; };
struct DnsConnProxyElement_ { DWORD type; DnsConnProxyInfo_ info; };
struct DnsConnProxyList_ { DWORD count; DnsConnProxyElement_ *proxies; };
struct DnsProxyInfo_ {
    DWORD version;
    DWORD proxy_type;
    WCHAR *proxy_name;
};
static_assert(sizeof(DnsProxyInfo_) == (TT_64 ? 16 : 12), "DNS_PROXY_INFORMATION size");

static WINAPI DWORD tt_DnsConnectionSetProxyInfo(const WCHAR *conn, DWORD type, const DnsConnProxyInfo_ *info)
{
    std::u16string c;
    if (!dns26_wstr(conn, c, 260) || !info || !tt_mem_readable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    DnsConnProxyInfo_ snap{};
    memcpy(&snap, info, sizeof snap);
    DnsConnProxyStore st;
    st.type = type; st.flags = snap.flags; st.sw = snap.sw;
    std::u16string tmp;
    if (snap.friendly_name) { if (!dns26_wstr(snap.friendly_name, tmp, 1024)) return ERROR_INVALID_PARAMETER; st.friendly = dns26_u16_to_u8(tmp); }
    if (snap.sw == 1u) {
        if (snap.script.script) { if (!dns26_wstr(snap.script.script, tmp, 4096)) return ERROR_INVALID_PARAMETER; st.script = dns26_u16_to_u8(tmp); }
        if (snap.script.user) { if (!dns26_wstr(snap.script.user, tmp, 1024)) return ERROR_INVALID_PARAMETER; st.user = dns26_u16_to_u8(tmp); }
        if (snap.script.pass) { if (!dns26_wstr(snap.script.pass, tmp, 1024)) return ERROR_INVALID_PARAMETER; st.pass = dns26_u16_to_u8(tmp); }
    } else if (snap.sw == 0u) {
        st.port = snap.config.port;
        if (snap.config.server) { if (!dns26_wstr(snap.config.server, tmp, 4096)) return ERROR_INVALID_PARAMETER; st.server = dns26_u16_to_u8(tmp); }
        if (snap.config.user) { if (!dns26_wstr(snap.config.user, tmp, 1024)) return ERROR_INVALID_PARAMETER; st.user = dns26_u16_to_u8(tmp); }
        if (snap.config.pass) { if (!dns26_wstr(snap.config.pass, tmp, 1024)) return ERROR_INVALID_PARAMETER; st.pass = dns26_u16_to_u8(tmp); }
        if (snap.config.excep) { if (!dns26_wstr(snap.config.excep, tmp, 4096)) return ERROR_INVALID_PARAMETER; st.excep = dns26_u16_to_u8(tmp); }
        if (snap.config.extra) { if (!dns26_wstr(snap.config.extra, tmp, 4096)) return ERROR_INVALID_PARAMETER; st.extra = dns26_u16_to_u8(tmp); }
    }
    std::string ck = dns26_u16_to_u8(c);
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_conn_proxy) g_dns_conn_proxy = new (std::nothrow) std::unordered_map<std::string, DnsConnProxyStore>;
    if (!g_dns_conn_proxy || !tt::try_hash_insert_probe(*g_dns_conn_proxy, ck.size() + sizeof(DnsConnProxyStore))) { pthread_mutex_unlock(&g_dns26_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    (*g_dns_conn_proxy)[ck] = std::move(st);
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsConnectionGetProxyInfo(const WCHAR *conn, DWORD type, DnsConnProxyInfo_ *info)
{
    (void)type;
    std::u16string c;
    if (!dns26_wstr(conn, c, 260) || !info || !tt_mem_writable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    memset(info, 0, sizeof *info);
    std::string key = dns26_u16_to_u8(c);
    DnsConnProxyStore snap;
    bool hit = false;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_conn_proxy) {
        auto it = g_dns_conn_proxy->find(key);
        if (it != g_dns_conn_proxy->end()) { snap = it->second; hit = true; }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    if (!hit) return ERROR_FILE_NOT_FOUND;
    info->version = 1; info->flags = snap.flags; info->sw = snap.sw;
    if (!snap.friendly.empty()) info->friendly_name = dns26_wdup_a(snap.friendly.c_str());
    if (snap.sw == 1u) {
        if (!snap.script.empty()) info->script.script = dns26_wdup_a(snap.script.c_str());
        if (!snap.user.empty()) info->script.user = dns26_wdup_a(snap.user.c_str());
        if (!snap.pass.empty()) info->script.pass = dns26_wdup_a(snap.pass.c_str());
    } else if (snap.sw == 0u) {
        info->config.port = snap.port;
        if (!snap.server.empty()) info->config.server = dns26_wdup_a(snap.server.c_str());
        if (!snap.user.empty()) info->config.user = dns26_wdup_a(snap.user.c_str());
        if (!snap.pass.empty()) info->config.pass = dns26_wdup_a(snap.pass.c_str());
        if (!snap.excep.empty()) info->config.excep = dns26_wdup_a(snap.excep.c_str());
        if (!snap.extra.empty()) info->config.extra = dns26_wdup_a(snap.extra.c_str());
    }
    return 0;
}
static WINAPI DWORD tt_DnsConnectionDeleteProxyInfo(const WCHAR *conn, DWORD type)
{
    (void)type;
    std::u16string c;
    if (!dns26_wstr(conn, c, 260)) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_dns26_mu);
    bool ok = g_dns_conn_proxy && g_dns_conn_proxy->erase(dns26_u16_to_u8(c)) > 0;
    pthread_mutex_unlock(&g_dns26_mu);
    return ok ? 0 : ERROR_FILE_NOT_FOUND;
}
static WINAPI TT_NOSP void tt_DnsConnectionFreeProxyInfo(DnsConnProxyInfo_ *info)
{
    DnsConnProxyInfo_ snap = {};
    if (!info || !tt_mem_writable(info, sizeof *info) || !tt_peek_copy(&snap, info, sizeof snap)) return;
    tt_DnsApiFree(snap.friendly_name);
    if (snap.sw == 1u) {
        tt_DnsApiFree(snap.script.script); tt_DnsApiFree(snap.script.user); tt_DnsApiFree(snap.script.pass);
    } else if (snap.sw == 0u) {
        tt_DnsApiFree(snap.config.server); tt_DnsApiFree(snap.config.user); tt_DnsApiFree(snap.config.pass);
        tt_DnsApiFree(snap.config.excep); tt_DnsApiFree(snap.config.extra);
    }
    tt_poke_zero(info, sizeof *info);
}
static WINAPI TT_NOSP void tt_DnsConnectionFreeProxyInfoEx(DnsConnProxyInfoEx_ *info)
{
    DnsConnProxyInfoEx_ snap = {};
    if (!info || !tt_mem_writable(info, sizeof *info) || !tt_peek_copy(&snap, info, sizeof snap)) return;
    tt_DnsConnectionFreeProxyInfo(&info->proxy_info);
    tt_DnsApiFree(snap.conn_name);
    tt_poke_zero(info, sizeof *info);
}
static WINAPI DWORD tt_DnsConnectionGetNameList(DnsConnNameList_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return ERROR_INVALID_PARAMETER;
    list->count = 0; list->names = nullptr;
    std::vector<std::string> keys;
    bool oom = false;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_conn_proxy) {
        if (!tt::try_vec_grow(keys, g_dns_conn_proxy->size())) oom = true;
        else {
            for (const auto &kv : *g_dns_conn_proxy) {
                if (kv.first.empty()) continue;
                if (!tt::try_alloc_probe(kv.first.size() + 32)) { oom = true; break; }
                keys.push_back(kv.first);
            }
        }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    if (keys.empty()) return 0;
    auto *arr = (DnsConnName_ *)tt_DnsApiAllocZero((DWORD)(keys.size() * sizeof(DnsConnName_)));
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < keys.size(); i++) {
        std::u16string w = to16(keys[i].c_str(), CS_UTF8);
        size_t n = std::min<size_t>(w.size(), 64);
        if (n) memcpy(arr[i].wszName, w.data(), n * sizeof(WCHAR));
        arr[i].wszName[n] = 0;
    }
    list->count = (DWORD)keys.size(); list->names = arr;
    return 0;
}
static WINAPI TT_NOSP void tt_DnsConnectionFreeNameList(DnsConnNameList_ *list)
{
    DnsConnNameList_ snap = {};
    if (!list || !tt_mem_writable(list, sizeof *list) || !tt_peek_copy(&snap, list, sizeof snap)) return;
    tt_DnsApiFree(snap.names);
    tt_poke_zero(list, sizeof *list);
}
static WINAPI TT_NOSP DWORD tt_DnsConnectionGetProxyList(const WCHAR *conn, DnsConnProxyList_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return ERROR_INVALID_PARAMETER;
    list->count = 0; list->proxies = nullptr;
    DnsConnProxyInfo_ single = {};
    DWORD err = tt_DnsConnectionGetProxyInfo(conn, 0, &single);
    if (err) return err == ERROR_FILE_NOT_FOUND ? 0 : err;
    auto *arr = (DnsConnProxyElement_ *)tt_DnsApiAllocZero(sizeof(DnsConnProxyElement_));
    if (!arr) { tt_DnsConnectionFreeProxyInfo(&single); return ERROR_NOT_ENOUGH_MEMORY; }
    arr->type = 0; arr->info = single;
    list->count = 1; list->proxies = arr;
    return 0;
}
static WINAPI TT_NOSP void tt_DnsConnectionFreeProxyList(DnsConnProxyList_ *list)
{
    DnsConnProxyList_ snap = {};
    if (!list || !tt_mem_writable(list, sizeof *list) || !tt_peek_copy(&snap, list, sizeof snap)) return;
    if (snap.proxies) {
        size_t bytes = 0;
        if (snap.count && !__builtin_mul_overflow((size_t)snap.count, sizeof(DnsConnProxyElement_), &bytes) && tt_mem_writable(snap.proxies, bytes))
            for (DWORD i = 0; i < snap.count; i++) tt_DnsConnectionFreeProxyInfo(&snap.proxies[i].info);
        tt_DnsApiFree(snap.proxies);
    }
    tt_poke_zero(list, sizeof *list);
}
static WINAPI DWORD tt_DnsConnectionGetProxyInfoForHostUrl(const WCHAR *url, const BYTE *sid, DWORD sid_len, DWORD flags, DnsConnProxyInfoEx_ *info)
{
    (void)sid; (void)sid_len; (void)flags;
    std::u16string u;
    if (!url || !dns26_wstr(url, u, 4096) || !info || !tt_mem_writable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    memset(info, 0, sizeof *info);
    return ERROR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_DnsConnectionGetProxyInfoForHostUrlEx(const WCHAR *url, const BYTE *sid, DWORD sid_len, DWORD flags, const WCHAR *conn, DnsConnProxyInfoEx_ *info)
{
    (void)conn;
    return tt_DnsConnectionGetProxyInfoForHostUrl(url, sid, sid_len, flags, info);
}
static WINAPI DWORD tt_DnsConnectionGetHandleForHostUrlPrivate(const WCHAR *url, DWORD flags, HANDLE *out, void *a4, void *a5, void *a6)
{
    (void)flags; (void)a4; (void)a5; (void)a6;
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    *out = nullptr;
    std::u16string u;
    if (!url || !dns26_wstr(url, u, 4096)) return ERROR_INVALID_PARAMETER;
    return ERROR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_DnsConnectionSetPolicyEntries(DWORD tag, const void *list)
{
    if (!list || !tt_mem_readable(list, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::string tk = std::to_string(tag);
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_conn_policy) g_dns_conn_policy = new (std::nothrow) std::unordered_map<std::string, std::vector<BYTE>>;
    if (!g_dns_conn_policy || !tt::try_hash_insert_probe(*g_dns_conn_policy, tk.size())) { pthread_mutex_unlock(&g_dns26_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    (*g_dns_conn_policy)[tk] = {};
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsConnectionSetPolicyEntriesPrivate(DWORD tag, const void *list, DWORD extra)
{ (void)extra; return tt_DnsConnectionSetPolicyEntries(tag, list); }
static WINAPI DWORD tt_DnsConnectionDeletePolicyEntries(DWORD tag)
{
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_conn_policy) g_dns_conn_policy->erase(std::to_string(tag));
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsConnectionDeletePolicyEntriesPrivate(DWORD tag, DWORD extra)
{ (void)extra; return tt_DnsConnectionDeletePolicyEntries(tag); }
static WINAPI DWORD tt_DnsConnectionUpdateIfIndexTable(void *entries) { (void)entries; return 0; }
static WINAPI DWORD tt_DnsGetProxyInformation(const WCHAR *host, DnsProxyInfo_ *info, DnsProxyInfo_ *def_info, void *cb, void *ctx)
{
    (void)def_info; (void)cb; (void)ctx;
    std::u16string h;
    if (!host || !dns26_wstr(host, h, 2048) || !info || !tt_mem_writable(info, sizeof *info)) return ERROR_INVALID_PARAMETER;
    memset(info, 0, sizeof *info);
    info->version = 1;
    return 0;
}
static WINAPI DWORD tt_DnsGetProxyInformationEx(const WCHAR *host, DnsProxyInfo_ *info, DnsProxyInfo_ *def_info, void *cb, void *ctx, DWORD flags, void *a7)
{ (void)flags; (void)a7; return tt_DnsGetProxyInformation(host, info, def_info, cb, ctx); }
static WINAPI DWORD tt_DnsGetProxyInfoPrivate(const WCHAR *host, DnsProxyInfo_ *info, void *a3, void *a4)
{ (void)a3; (void)a4; return tt_DnsGetProxyInformation(host, info, nullptr, nullptr, nullptr); }
static WINAPI void tt_DnsFreeProxyName(WCHAR *name) { tt_DnsApiFree(name); }
static WINAPI DWORD tt_DnsNotifyProxyConfigChangePrivate(void) { return 0; }

/* 5. NRPT & Policy Table (14) */
static WINAPI DWORD tt_DnsSetNrptRule(const void *rule, const WCHAR *name, BOOL verify)
{
    (void)verify;
    std::u16string nm;
    if (!rule || !tt_mem_readable(rule, 16) || !name || !dns26_wstr(name, nm, 256) || nm.empty())
        return ERROR_INVALID_PARAMETER;
    BYTE raw[16];
    if (!tt_probe_peek_copy(raw, rule, 16)) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> vraw;
    if (!tt::try_vec_grow(vraw, 16)) return ERROR_NOT_ENOUGH_MEMORY;
    vraw.assign(raw, raw + 16);
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_nrpt_rules) g_dns_nrpt_rules = new (std::nothrow) std::unordered_map<std::u16string, std::vector<BYTE>>;
    if (!g_dns_nrpt_rules || !tt::try_hash_insert_probe(*g_dns_nrpt_rules, nm.size() * 2)) { pthread_mutex_unlock(&g_dns26_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    (*g_dns_nrpt_rules)[nm] = std::move(vraw);
    pthread_mutex_unlock(&g_dns26_mu);
    return 0;
}
static WINAPI DWORD tt_DnsSetNrptRules(DWORD cnt, const void *rules, BOOL verify, DWORD extra)
{
    (void)verify; (void)extra;
    if (cnt && (!rules || !tt_mem_readable(rules, sizeof(void *)))) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_DnsGetNrptRule(const WCHAR *name, void **rule_out)
{
    if (!rule_out || !tt_mem_writable(rule_out, sizeof *rule_out)) return ERROR_INVALID_PARAMETER;
    *rule_out = nullptr;
    std::u16string nm;
    if (!name || !dns26_wstr(name, nm, 256) || nm.empty()) return ERROR_INVALID_PARAMETER;
    bool hit = false, oom = false;
    std::vector<BYTE> raw;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_nrpt_rules) {
        auto it = g_dns_nrpt_rules->find(nm);
        if (it != g_dns_nrpt_rules->end()) {
            hit = true;
            if (!it->second.empty()) {
                if (!tt::try_vec_grow(raw, it->second.size())) oom = true;
                else raw.assign(it->second.begin(), it->second.end());
            }
        }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    if (!hit) return ERROR_FILE_NOT_FOUND;
    void *p = tt_DnsApiAllocZero((DWORD)std::max<size_t>(raw.size(), 16));
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    if (!raw.empty()) memcpy(p, raw.data(), raw.size());
    *rule_out = p;
    return 0;
}
static WINAPI DWORD tt_DnsRemoveNrptRule(const WCHAR *name)
{
    std::u16string nm;
    if (!name || !dns26_wstr(name, nm, 256) || nm.empty()) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_dns26_mu);
    bool ok = g_dns_nrpt_rules && g_dns_nrpt_rules->erase(nm) > 0;
    pthread_mutex_unlock(&g_dns26_mu);
    return ok ? 0 : ERROR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_DnsGetNrptRuleNamesList(WCHAR ***list, DWORD *cnt)
{
    if (!list || !tt_mem_writable(list, sizeof *list) || !cnt || !tt_mem_writable(cnt, sizeof *cnt))
        return ERROR_INVALID_PARAMETER;
    *list = nullptr; *cnt = 0;
    std::vector<std::u16string> names;
    bool oom = false;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_nrpt_rules) {
        if (!tt::try_vec_grow(names, g_dns_nrpt_rules->size())) oom = true;
        else {
            for (const auto &kv : *g_dns_nrpt_rules) {
                if (!tt::try_alloc_probe(kv.first.size() * 2 + 32)) { oom = true; break; }
                names.push_back(kv.first);
            }
        }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    if (names.empty()) return 0;
    WCHAR **arr = (WCHAR **)tt_DnsApiAllocZero((DWORD)(names.size() * sizeof(WCHAR *)));
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < names.size(); i++) arr[i] = dns26_wdup(names[i]);
    *list = arr; *cnt = (DWORD)names.size();
    return 0;
}
static WINAPI void tt_DnsFreeNrptRule(void *rule) { tt_DnsApiFree(rule); }
static WINAPI TT_NOSP void tt_DnsFreeNrptRuleNamesList(WCHAR **list, DWORD cnt)
{
    if (!list) return;
    size_t bytes = 0;
    if (cnt && !__builtin_mul_overflow((size_t)cnt, sizeof(WCHAR *), &bytes) && tt_mem_readable(list, bytes)) {
        for (DWORD i = 0; i < cnt; i++) {
            WCHAR *item = nullptr;
            if (tt_peek_copy(&item, &list[i], sizeof item)) tt_DnsApiFree(item);
        }
    }
    tt_DnsApiFree(list);
}
static WINAPI DWORD tt_DnsCheckNrptRuleIntegrity(const void *rule) { return (rule && tt_mem_readable(rule, 8)) ? 0 : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_DnsCheckNrptRules(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return 0; }
static WINAPI DWORD tt_WriteDnsNrptRulesToRegistry(DWORD cnt, const void *rules, void *a3, void *a4)
{ (void)cnt; (void)rules; (void)a3; (void)a4; return 0; }
static WINAPI DWORD tt_DnsGetPolicyTableInfo(const WCHAR *name, void **cfg_out, void **table_out, void *a4)
{
    (void)a4;
    if (cfg_out && tt_mem_writable(cfg_out, sizeof *cfg_out)) *cfg_out = nullptr;
    if (table_out && tt_mem_writable(table_out, sizeof *table_out)) *table_out = nullptr;
    std::u16string nm;
    if (name && !dns26_wstr(name, nm, 512)) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_DnsGetPolicyTableInfoPrivate(const WCHAR *name, void **cfg_out, void **table_out, void *a4)
{ return tt_DnsGetPolicyTableInfo(name, cfg_out, table_out, a4); }
static WINAPI void tt_DnsFreePolicyConfig(void *cfg) { tt_DnsApiFree(cfg); }
static WINAPI DWORD tt_FlushDnsPolicyUnreachableStatus(void) { return 0; }

/* 6. Zero-Trust DNS (19) */
static WINAPI BOOL tt_DnsIsZtEnabled(void) { return g_dns_zt_enabled.load(std::memory_order_acquire) ? TRUE : FALSE; }
static WINAPI DWORD tt_DnsGetZtSettings(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    void *p = tt_DnsApiAllocZero(32);
    if (!p) { (void)tt_poke(out, (void *)nullptr); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(out, p)) { tt_DnsApiFree(p); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI DWORD tt_DnsSetZtSettings(const void *in, void *a2, void *a3)
{
    (void)a2; (void)a3;
    if (!in || !tt_mem_readable(in, 4)) return ERROR_INVALID_PARAMETER;
    DWORD v = 0; memcpy(&v, in, 4);
    g_dns_zt_enabled.store(v ? 1 : 0, std::memory_order_release);
    return 0;
}
static WINAPI void tt_DnsFreeZtSettings(void *p) { tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetZtConfig(void **out, void *a2, void *a3) { (void)a2; (void)a3; return tt_DnsGetZtSettings(out); }
static WINAPI void tt_DnsFreeZtConfig(void *p) { tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetZtRules(void **out, DWORD *cnt, void *a3, void *a4, void *a5, void *a6)
{
    (void)a3; (void)a4; (void)a5; (void)a6;
    if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr;
    if (cnt && tt_mem_writable(cnt, sizeof *cnt)) *cnt = 0;
    return 0;
}
static WINAPI void tt_DnsFreeZtRules(DWORD cnt, void *p) { (void)cnt; tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetZtClientCertConfig(void **out, void *a2, void *a3, void *a4) { (void)a2; (void)a3; (void)a4; return tt_DnsGetZtSettings(out); }
static WINAPI void tt_DnsFreeZtClientCertConfig(void *p) { tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetZtTrustedCa(void **out, DWORD *cnt, void *a3, void *a4, void *a5) { return tt_DnsGetZtRules(out, cnt, a3, a4, a5, nullptr); }
static WINAPI void tt_DnsFreeZtTrustedCa(void *p) { tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetZtTrustedServers(void **out, DWORD *cnt, void *a3, void *a4, void *a5, void *a6) { return tt_DnsGetZtRules(out, cnt, a3, a4, a5, a6); }
static WINAPI void tt_DnsFreeZtTrustedServers(DWORD cnt, void *p) { (void)cnt; tt_DnsApiFree(p); }
static WINAPI DWORD tt_DnsGetZtFilterIds(void **out, DWORD *cnt) { return tt_DnsGetZtRules(out, cnt, nullptr, nullptr, nullptr, nullptr); }
static WINAPI DWORD tt_DnsZtHelperGetSettings(void **out, void *a2, void *a3, void *a4, void *a5, void *a6) { (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; return tt_DnsGetZtSettings(out); }
static WINAPI DWORD tt_DnsZtHelperProcessClientCerts(void *cfg, void *a2) { (void)cfg; (void)a2; return 0; }
static WINAPI DWORD tt_DnsZtHelperPromoteConfig(void *cfg) { (void)cfg; return 0; }
static WINAPI DWORD tt_DnsZtNotifyDnscache(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return 0; }

/* 7. DHCP / Local Registration, FAZ & Update (20) */
static WINAPI DWORD tt_DnsRegisterLocal(const DNS_RECORD_ *rec, DWORD flags, void *a3, void *a4)
{
    (void)flags; (void)a3; (void)a4;
    if (!rec || !tt_mem_readable(rec, offsetof(DNS_RECORD_, Data))) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_DnsDeRegisterLocal(const DNS_RECORD_ *rec, DWORD flags)
{
    (void)flags;
    if (!rec || !tt_mem_readable(rec, offsetof(DNS_RECORD_, Data))) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_DnsAsyncRegisterHostAddrs(const WCHAR *adapter, const WCHAR *host, const void *addrs, DWORD cnt,
                                                 const void *servers, DWORD scnt, const WCHAR *domain, const void *cb, DWORD flags, void *a10)
{
    (void)adapter; (void)host; (void)addrs; (void)cnt; (void)servers; (void)scnt; (void)domain; (void)cb; (void)flags; (void)a10;
    return 0;
}
static WINAPI DWORD tt_DnsScreenLocalAddrsForRegistration(void *addrs, DWORD cnt, DWORD flags)
{ (void)addrs; (void)cnt; (void)flags; return 0; }
static WINAPI DWORD tt_DnsGetLastFailedUpdateInfo(void *info)
{
    if (!info || !tt_mem_writable(info, 32)) return ERROR_INVALID_PARAMETER;
    memset(info, 0, 32);
    return 0;
}
static WINAPI DWORD tt_DnsDhcpRegisterInit(void) { return 0; }
static WINAPI DWORD tt_DnsDhcpRegisterTerm(void) { return 0; }
static WINAPI DWORD tt_DnsDhcpRegisterAddrs(const void *p) { (void)p; return 0; }
static WINAPI DWORD tt_DnsDhcpRegisterHostAddrs(const WCHAR *a, const WCHAR *h, const void *ad, DWORD n, const void *s, DWORD sn, const WCHAR *d, const void *cb, DWORD fl, void *a10)
{ return tt_DnsAsyncRegisterHostAddrs(a, h, ad, n, s, sn, d, cb, fl, a10); }
static WINAPI DWORD tt_DnsDhcpRemoveRegistrations(void) { return 0; }
static WINAPI DWORD tt_DnsDhcpSrvRegisterInitialize(void *p) { (void)p; return 0; }
static WINAPI DWORD tt_DnsDhcpSrvRegisterInitEx(void *p, DWORD flags, void *a3) { (void)p; (void)flags; (void)a3; return 0; }
static WINAPI DWORD tt_DnsDhcpSrvRegisterHostAddr(const void *p) { (void)p; return 0; }
static WINAPI DWORD tt_DnsDhcpSrvRegisterHostAddrEx(const void *p) { (void)p; return 0; }
static WINAPI DWORD tt_DnsDhcpSrvRegisterHostName(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6,
                                                  void *a7, void *a8, void *a9, void *a10, void *a11, void *a12)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; (void)a11; (void)a12; return 0; }
static WINAPI DWORD tt_DnsDhcpSrvRegisterHostNameEx(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6,
                                                    void *a7, void *a8, void *a9, void *a10, void *a11, void *a12,
                                                    void *a13, void *a14, void *a15)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; (void)a11; (void)a12; (void)a13; (void)a14; (void)a15; return 0; }
static WINAPI void *tt_DnsNetworkInfo_CreateFromFAZ(const char *name, DWORD flags, const void *servers, DNS_RECORD_ **rec_out, void *a5)
{
    (void)name; (void)flags; (void)servers; (void)a5;
    if (rec_out && tt_mem_writable(rec_out, sizeof *rec_out)) *rec_out = nullptr;
    return tt_DnsGetNetworkInformation();
}
static WINAPI void *tt_DnsNetworkInformation_CreateFromFAZ(const char *name, DWORD flags, const void *servers, DNS_RECORD_ **rec_out)
{ return tt_DnsNetworkInfo_CreateFromFAZ(name, flags, servers, rec_out, nullptr); }
static WINAPI BOOL tt_Faz_AreServerListsInSameNameSpace(const char *name, const void *s1, const void *s2)
{ (void)name; (void)s1; (void)s2; return TRUE; }
static WINAPI DWORD tt_Update_ReplaceAddressRecordsW(const WCHAR *name, DWORD cnt, const DWORD *ips, DWORD ttl, DWORD flags)
{ (void)name; (void)cnt; (void)ips; (void)ttl; (void)flags; return 0; }

/* 8. Internal Dns_* Wire Packet, Message, Socket & Service Lib (38) */
static WINAPI DnsMsgBuf_ *tt_Dns_AllocateMsgBuf(WORD len)
{
    WORD use_len = len > 512 ? len : 512;
    size_t sz = offsetof(DnsMsgBuf_, MessageBody) + use_len;
    auto *m = (DnsMsgBuf_ *)tt_DnsApiAllocZero((DWORD)sz);
    if (!m) return nullptr;
    m->BufferLength = use_len;
    m->Socket = -1;
    return m;
}
static WINAPI void tt_Dns_FreeMsgBuf(DnsMsgBuf_ *m) { tt_DnsApiFree(m); }
static WINAPI TT_NOSP void tt_Dns_InitializeMsgBuf(DnsMsgBuf_ *m)
{
    if (!m || !tt_mem_writable(m, offsetof(DnsMsgBuf_, MessageBody))) return;
    WORD zero_len = 0;
    BYTE zero_sw = 0;
    (void)tt_probe_poke_copy(&m->MessageLength, &zero_len, sizeof zero_len);
    (void)tt_probe_poke_copy(&m->fSwapped, &zero_sw, sizeof zero_sw);
    (void)tt_poke_zero(m->MessageHead, sizeof m->MessageHead);
}
static WINAPI void tt_Dns_InitializeMsgRemoteSockaddr(DnsMsgBuf_ *m, const void *sa)
{
    uint8_t sa_snap[16];
    if (!m || !sa || !tt_mem_writable(m->RemoteAddr, 32) || !tt_probe_peek_copy(sa_snap, sa, sizeof sa_snap)) return;
    (void)tt_probe_poke_copy(m->RemoteAddr, sa_snap, sizeof sa_snap);
}
/* a random transaction ID: a predictable one lets an off-path attacker forge answers (DNS spoofing) */
static WINAPI WORD tt_Dns_GetRandomXid(void *arg)
{
    (void)arg;
    WORD x = 0;
    return tt_getrandom_full(&x, sizeof x) ? x : g_dns_xid_seq.fetch_add(0x9E37u, std::memory_order_relaxed);
}
static WINAPI BYTE *tt_Dns_SkipPacketName(const BYTE *p, const BYTE *end)
{
    if (!p || !end || p >= end) return nullptr;
    while (p < end) {
        if (!tt_mem_readable(p, 1)) return nullptr;
        BYTE len = *p;
        if (len == 0) return (BYTE *)(p + 1);
        if ((len & 0xC0u) == 0xC0u) return ((size_t)(end - p) >= 2u && tt_mem_readable(p, 2)) ? (BYTE *)(p + 2) : nullptr;
        if (len & 0xC0u) return nullptr; /* reject reserved label types 0x40..0xBF */
        if ((size_t)(end - p) < 1u + (size_t)len) return nullptr;
        p += 1u + (size_t)len;
    }
    return nullptr;
}
static WINAPI BYTE *tt_Dns_ReadPacketName(char *out, WORD *out_len, const BYTE *pos, const BYTE *hdr, const BYTE *end)
{
    if (!pos || !hdr || !end || pos < hdr || pos >= end) return nullptr;
    std::string name;
    const BYTE *cur = pos;
    const BYTE *ret = nullptr;
    bool done = false;
    int jumps = 0;
    while (cur < end) {
        if (!tt_mem_readable(cur, 1)) return nullptr;
        BYTE len = *cur;
        if (len == 0) { if (!ret) ret = cur + 1; done = true; break; }
        if ((len & 0xC0u) == 0xC0u) {
            if (++jumps > 32) return nullptr;
            if ((size_t)(end - cur) < 2u || !tt_mem_readable(cur, 2)) return nullptr;
            if (!ret) ret = cur + 2;
            WORD off = (WORD)(((len & 0x3Fu) << 8) | cur[1]);
            if ((size_t)off >= (size_t)(end - hdr)) return nullptr;
            cur = hdr + off;
            continue;
        }
        if (len & 0xC0u) return nullptr; /* reject reserved label types 0x40..0xBF */
        if ((size_t)(end - cur) < 1u + (size_t)len || !tt_mem_readable(cur + 1, len)) return nullptr;
        if (name.size() + 1u + (size_t)len > 255u) return nullptr;
        if (!name.empty()) name.push_back('.');
        name.append((const char *)(cur + 1), len);
        cur += 1u + (size_t)len;
    }
    if (!done || !ret) return nullptr;
    if (out_len && tt_mem_writable(out_len, sizeof *out_len)) {
        WORD cap = *out_len;
        *out_len = (WORD)name.size();
        if (out && cap > name.size() && tt_mem_writable(out, name.size() + 1)) {
            memcpy(out, name.data(), name.size()); out[name.size()] = 0;
        }
    }
    return (BYTE *)ret;
}
static WINAPI BYTE *tt_Dns_ReadPacketNameAllocate(char **out, WORD *out_len, const BYTE *pos, const BYTE *hdr, const BYTE *end)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return nullptr;
    *out = nullptr;
    char tmp[512] = {}; WORD len = sizeof tmp;
    BYTE *next = tt_Dns_ReadPacketName(tmp, &len, pos, hdr, end);
    if (!next || len >= sizeof tmp) return nullptr;
    char *cp = (char *)tt_DnsApiAllocZero((DWORD)(len + 1));
    if (!cp) return nullptr;
    memcpy(cp, tmp, len); cp[len] = 0;
    *out = cp;
    if (out_len && tt_mem_writable(out_len, sizeof *out_len)) *out_len = len;
    return next;
}
static WINAPI BYTE *tt_Dns_WriteDottedNameToPacket(BYTE *pos, const BYTE *end, const char *name, const char *dom)
{
    (void)dom;
    if (!pos || !end || !name || pos >= end) return nullptr;
    std::string snap;
    if (!tt_peek_guest_astr(name, snap)) return nullptr;
    BYTE wire[256];
    size_t wlen = 0;
    const char *s = snap.data(), *se = s + snap.size();
    while (s < se) {
        const char *dot = s;
        while (dot < se && *dot != '.') dot++;
        size_t ll = (size_t)(dot - s);
        if (ll > 63 || (ll > 0 && wlen + 1u + ll > 254u)) return nullptr;
        if (ll > 0) {
            wire[wlen++] = (BYTE)ll;
            memcpy(wire + wlen, s, ll);
            wlen += ll;
        }
        s = (dot < se) ? (dot + 1) : se;
    }
    wire[wlen++] = 0;
    if (wlen > (size_t)(end - pos) || !tt_poke_copy(pos, wire, wlen)) return nullptr;
    return pos + wlen;
}
static WINAPI TT_NOSP BOOL tt_Dns_WriteQuestionToMessage(DnsMsgBuf_ *m, const char *name, WORD type, BOOL unicode)
{
    (void)unicode;
    if (!m || !name || !tt_mem_writable(m, offsetof(DnsMsgBuf_, MessageBody))) return FALSE;
    WORD buf_len = 0;
    if (!tt_probe_peek_copy(&buf_len, &m->BufferLength, sizeof buf_len) ||
        buf_len == 0 || buf_len > (WORD)(0xFFFFu - sizeof(m->MessageHead)) ||
        !tt_mem_writable(m->MessageBody, buf_len))
        return FALSE;
    BYTE *end = m->MessageBody + buf_len;
    BYTE *p = tt_Dns_WriteDottedNameToPacket(m->MessageBody, end, name, nullptr);
    if (!p || p > end || (size_t)(end - p) < 4u) return FALSE;
    WORD q[2] = { htons(type), htons(1) };
    if (!tt_probe_poke_copy(p, q, sizeof q)) return FALSE;
    p += 4;
    WORD qd = htons(1);
    WORD mlen = (WORD)(p - m->MessageHead);
    if (!tt_probe_poke_copy(m->MessageHead + 4, &qd, sizeof qd) || !tt_probe_poke_copy(&m->MessageLength, &mlen, sizeof mlen)) return FALSE;
    return TRUE;
}
static WINAPI BYTE *tt_Dns_SkipToRecord(const BYTE *hdr, const BYTE *end, DWORD idx)
{
    if (!hdr || !end || hdr >= end || (size_t)(end - hdr) < 12u) return nullptr;
    const BYTE *p = hdr + 12;
    p = tt_Dns_SkipPacketName(p, end);
    if (!p || p > end || (size_t)(end - p) < 4u) return nullptr;
    p += 4;
    for (DWORD i = 0; i < idx; i++) {
        if (p >= end) return nullptr;
        p = tt_Dns_SkipPacketName(p, end);
        if (!p || p > end || (size_t)(end - p) < 10u || !tt_mem_readable(p, 10)) return nullptr;
        WORD rdlen = (WORD)((p[8] << 8) | p[9]);
        if ((size_t)rdlen > (size_t)(end - p) - 10u) return nullptr;
        p += 10u + (size_t)rdlen;
    }
    return (BYTE *)p;
}
static WINAPI BYTE *tt_Dns_ReadRecordStructureFromPacket(const BYTE *pos, const BYTE *end, void *rr)
{
    if (!pos || !end || pos > end || (size_t)(end - pos) < 10u || !rr) return nullptr;
    BYTE tmp[10];
    if (!tt_probe_peek_copy(tmp, pos, 10) || !tt_probe_poke_copy(rr, tmp, 10)) return nullptr;
    return (BYTE *)(pos + 10);
}
static WINAPI BYTE *tt_Dns_WriteRecordStructureToPacketEx(BYTE *pos, WORD type, WORD cls, DWORD ttl, WORD rdlen)
{
    if (!pos) return nullptr;
    BYTE tmp[10];
    WORD t = htons(type), c = htons(cls), l = htons(rdlen);
    DWORD tt_be = htonl(ttl);
    memcpy(tmp, &t, 2); memcpy(tmp + 2, &c, 2); memcpy(tmp + 4, &tt_be, 4); memcpy(tmp + 8, &l, 2);
    if (!tt_probe_poke_copy(pos, tmp, 10)) return nullptr;
    return pos + 10;
}
static WINAPI DWORD tt_Dns_ParsePacketRecord(const BYTE *hdr, const BYTE *pos, void *rr)
{
    if (!hdr || !pos || !rr || pos < hdr || !tt_mem_readable(hdr, 12) || !tt_mem_writable(rr, sizeof(DNS_RECORD_ *)))
        return ERROR_INVALID_PARAMETER;
    *(DNS_RECORD_ **)rr = nullptr;
    /* Determine readable span up to max DNS UDP/TCP packet size (65535) without faulting */
    size_t off = (size_t)(pos - hdr);
    if (off >= 65535) return DNS_ERROR_BAD_PACKET_;
    const BYTE *scan = pos;
    size_t limit = 65535 - off;
    size_t name_len = 0;
    /* Walk owner name wire length */
    while (name_len < limit) {
        BYTE b = 0;
        if (!tt_peek_copy(&b, scan + name_len, 1)) return DNS_ERROR_BAD_PACKET_;
        if (b == 0) { name_len++; break; }
        if ((b & 0xC0u) == 0xC0u) {
            if (name_len + 2 > limit) return DNS_ERROR_BAD_PACKET_;
            name_len += 2;
            break;
        }
        if (b & 0xC0u) return DNS_ERROR_BAD_PACKET_;
        name_len += 1u + b;
    }
    if (name_len > limit || limit - name_len < 10u) return DNS_ERROR_BAD_PACKET_;
    BYTE rh[10] = {};
    if (!tt_peek_copy(rh, scan + name_len, 10)) return DNS_ERROR_BAD_PACKET_;
    WORD type = get16(rh), cls = get16(rh + 2);
    DWORD ttl = get32(rh + 4);
    WORD rdlen = get16(rh + 8);
    size_t pkt_len = off + name_len + 10u + (size_t)rdlen;
    if (pkt_len > 65535) return DNS_ERROR_BAD_PACKET_;
    std::vector<BYTE> pkt_snap;
    if (!tt::try_vec_grow(pkt_snap, pkt_len)) return ERROR_NOT_ENOUGH_MEMORY;
    pkt_snap.resize(pkt_len);
    if (!tt_probe_peek_copy(pkt_snap.data(), hdr, pkt_len)) return DNS_ERROR_BAD_PACKET_;
    wire w{ pkt_snap.data(), pkt_len };
    std::string owner;
    int gn = get_name(w, off, owner);
    if (gn < 0) return DNS_ERROR_BAD_PACKET_;
    DNS_RECORD_ *rec = cls == 1 ? wire_record(CS_UNICODE, w, owner, type, ttl, off + name_len + 10u, rdlen, true) : nullptr;
    if (!rec) return DNS_ERROR_BAD_PACKET_;
    if (!tt_poke_copy(rr, &rec, sizeof rec)) { free_list(rec); return ERROR_INVALID_PARAMETER; }
    return 0;
}
static WINAPI TT_NOSP DWORD tt_Dns_ExtractRecordsFromMessage(DnsMsgBuf_ *m, DWORD cs, DNS_RECORD_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out) || !tt_poke(out, (DNS_RECORD_ *)nullptr)) return ERROR_INVALID_PARAMETER;
    if (!m || !tt_mem_readable(m, offsetof(DnsMsgBuf_, MessageBody))) return ERROR_INVALID_PARAMETER;
    WORD msg_len = 0;
    if (!tt_probe_peek_copy(&msg_len, &m->MessageLength, sizeof msg_len) || msg_len < 12)
        return ERROR_INVALID_PARAMETER;
    return (DWORD)extract(m->MessageHead, msg_len, cs ? (int)cs : CS_UNICODE, out);
}
static WINAPI DWORD tt_Dns_ParseMessage(DNS_RECORD_ **out, DnsMsgBuf_ *m, WORD type, DWORD flags, void *a5)
{ (void)type; (void)flags; (void)a5; return tt_Dns_ExtractRecordsFromMessage(m, CS_UNICODE, out); }
static WINAPI BOOL tt_Dns_BuildPacket(DnsMsgBuf_ *m, const char *name, WORD type, DWORD flags, void *a5, void *a6, void *a7)
{ (void)flags; (void)a5; (void)a6; (void)a7; return tt_Dns_WriteQuestionToMessage(m, name, type, FALSE); }
static WINAPI DWORD tt_Dns_AddRecordsToMessage(DnsMsgBuf_ *m, const DNS_RECORD_ *rec, BOOL update)
{
    if (!m || !rec || !tt_mem_writable(m, offsetof(DnsMsgBuf_, MessageBody)))
        return ERROR_INVALID_PARAMETER;
    WORD buf_len = 0, msg_len = 0;
    if (!tt_probe_peek_copy(&buf_len, &m->BufferLength, sizeof buf_len) ||
        !tt_probe_peek_copy(&msg_len, &m->MessageLength, sizeof msg_len) ||
        buf_len == 0 || buf_len > 0xFFFFu - 12u || msg_len < 12 || msg_len > 12u + buf_len ||
        !tt_mem_writable(m->MessageHead, 12u + buf_len))
        return ERROR_INVALID_PARAMETER;
    BYTE *end = m->MessageBody + buf_len;
    BYTE *cur = m->MessageHead + msg_len;
    DWORD add_cnt[3] = { 0, 0, 0 }; /* offsets 6 (AN), 8 (NS), 10 (AR) */
    for (const DNS_RECORD_ *r = rec; r; ) {
        DNS_RECORD_ rh{};
        if (!tt_probe_peek_copy(&rh, r, offsetof(DNS_RECORD_, Data))) return ERROR_INVALID_PARAMETER;
        int cs = (int)((rh.Flags >> 3) & 3u);
        if (cs < CS_UNICODE || cs > CS_ANSI) cs = CS_UNICODE;
        std::string owner;
        if (rh.pName) {
            std::u16string w;
            if (!safe_to16(rh.pName, cs, w)) return ERROR_INVALID_PARAMETER;
            owner = dns26_u16_to_u8(w);
        }
        std::vector<BYTE> rd;
        auto enc_name_field = [&](const void *p) -> bool {
            if (!p) return false;
            std::u16string w;
            if (!safe_to16(p, cs, w)) return false;
            return encode_wire_name(rd, dns26_u16_to_u8(w));
        };
        WORD t = rh.wType;
        if (t == T_A_) {
            BYTE a4[4];
            if (!tt_probe_peek_copy(a4, &r->Data.A, 4)) return ERROR_INVALID_PARAMETER;
            rd.insert(rd.end(), a4, a4 + 4);
        } else if (t == T_AAAA_) {
            BYTE a16[16];
            if (!tt_probe_peek_copy(a16, r->Data.AAAA, 16)) return ERROR_INVALID_PARAMETER;
            rd.insert(rd.end(), a16, a16 + 16);
        } else if (t == T_PTR_ || t == T_CNAME_ || t == T_NS_) {
            decltype(r->Data.PTR) ptr_snap{};
            if (!tt_probe_peek_copy(&ptr_snap, &r->Data.PTR, sizeof ptr_snap) || !enc_name_field(ptr_snap.pNameHost))
                return ERROR_INVALID_PARAMETER;
        } else if (t == T_MX_) {
            decltype(r->Data.MX) mx_snap{};
            if (!tt_probe_peek_copy(&mx_snap, &r->Data.MX, sizeof mx_snap)) return ERROR_INVALID_PARAMETER;
            WORD pref = htons(mx_snap.wPreference);
            rd.push_back((BYTE)(pref & 0xFF)); rd.push_back((BYTE)(pref >> 8));
            if (!enc_name_field(mx_snap.pNameExchange)) return ERROR_INVALID_PARAMETER;
        } else if (t == T_TXT_) {
            DWORD sc = 0;
            if (!tt_probe_peek_copy(&sc, &r->Data.TXT.dwStringCount, sizeof sc)) return ERROR_INVALID_PARAMETER;
            size_t arr_bytes = 0;
            if (sc > 0 && !tt::checked_mul((size_t)sc, sizeof(void *), &arr_bytes))
                return ERROR_INVALID_PARAMETER;
            std::vector<void *> ptrs;
            if (sc > 0) {
                if (!tt::try_vec_grow(ptrs, sc)) return ERROR_NOT_ENOUGH_MEMORY;
                ptrs.resize(sc);
                if (!tt_probe_peek_copy(ptrs.data(), r->Data.TXT.pStringArray, arr_bytes))
                    return ERROR_INVALID_PARAMETER;
            }
            for (DWORD i = 0; i < sc; i++) {
                std::u16string w;
                if (!safe_to16(ptrs[i], cs, w)) return ERROR_INVALID_PARAMETER;
                std::string s = dns26_u16_to_u8(w);
                if (s.size() > 255) return ERROR_INVALID_PARAMETER;
                rd.push_back((BYTE)s.size());
                rd.insert(rd.end(), s.begin(), s.end());
            }
        } else if (rh.wDataLength > 0) {
            if (!tt::try_vec_grow(rd, rh.wDataLength)) return ERROR_NOT_ENOUGH_MEMORY;
            rd.resize(rh.wDataLength);
            if (!tt_probe_peek_copy(rd.data(), r->Data.raw, rh.wDataLength)) return ERROR_INVALID_PARAMETER;
        }
        if (rd.size() > 65535) return ERROR_MORE_DATA_;
        BYTE *after_name = tt_Dns_WriteDottedNameToPacket(cur, end, owner.c_str(), nullptr);
        if (!after_name || (size_t)(end - after_name) < 10u + rd.size()) return ERROR_MORE_DATA_;
        BYTE *after_hdr = tt_Dns_WriteRecordStructureToPacketEx(after_name, t, 1 /* IN */, rh.dwTtl, (WORD)rd.size());
        if (!after_hdr) return ERROR_MORE_DATA_;
        if (!rd.empty() && !tt_probe_poke_copy(after_hdr, rd.data(), rd.size())) return ERROR_INVALID_PARAMETER;
        cur = after_hdr + rd.size();
        DWORD sec = rh.Flags & 3u;
        size_t idx = (update || sec == 2) ? 1u : (sec == 3 ? 2u : 0u);
        add_cnt[idx]++;
        r = rh.pNext;
    }
    BYTE hdr_cnts[6];
    if (!tt_probe_peek_copy(hdr_cnts, m->MessageHead + 6, sizeof hdr_cnts)) return ERROR_INVALID_PARAMETER;
    for (size_t i = 0; i < 3; i++) {
        if (!add_cnt[i]) continue;
        DWORD cur_cnt = get16(hdr_cnts + i * 2);
        if (cur_cnt + add_cnt[i] > 0xFFFFu) return ERROR_MORE_DATA_;
        WORD be_cnt = htons((WORD)(cur_cnt + add_cnt[i]));
        memcpy(hdr_cnts + i * 2, &be_cnt, 2);
    }
    WORD new_mlen = (WORD)(cur - m->MessageHead);
    if (!tt_probe_poke_copy(m->MessageHead + 6, hdr_cnts, sizeof hdr_cnts) || !tt_probe_poke_copy(&m->MessageLength, &new_mlen, sizeof new_mlen))
        return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_Dns_InitializeWinsock(void) { return 0; }
static WINAPI void tt_Dns_CleanupWinsock(void) {}
static WINAPI int tt_Dns_CreateSocketEx(int af, int type, const void *sa, DWORD flags, void *a5)
{
    (void)sa; (void)flags; (void)a5;
    int host_af = (af == 23 || af == AF_INET6) ? AF_INET6 : AF_INET;
    int host_ty = (type == SOCK_STREAM) ? SOCK_STREAM : SOCK_DGRAM;
    int s = socket(host_af, host_ty | SOCK_CLOEXEC, 0);
    if (s >= 0) {
        pthread_mutex_lock(&g_dns26_mu);
        if (!g_dns_sockets) g_dns_sockets = new (std::nothrow) std::unordered_set<int>;
        if (g_dns_sockets && tt::try_hash_insert_probe(*g_dns_sockets)) g_dns_sockets->insert(s);
        else { close(s); s = -1; }
        pthread_mutex_unlock(&g_dns26_mu);
    }
    return s;
}
static WINAPI int tt_Dns_CreateSocket(int type, DWORD ip4, WORD port)
{ (void)ip4; (void)port; return tt_Dns_CreateSocketEx(AF_INET, type, nullptr, 0, nullptr); }
static WINAPI int tt_Dns_CreateMulticastSocket(int type, DWORD ip4, WORD port, BOOL reuse, BOOL loop)
{ (void)ip4; (void)port; (void)reuse; (void)loop; return tt_Dns_CreateSocketEx(AF_INET, type ? type : SOCK_DGRAM, nullptr, 0, nullptr); }
static WINAPI void tt_Dns_CloseSocket(int s)
{
    if (s < 0) return;
    bool owned = false;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_sockets && g_dns_sockets->erase(s) > 0) owned = true;
    pthread_mutex_unlock(&g_dns26_mu);
    if (owned) close(s);
}
static WINAPI void tt_Dns_CloseConnection(int s) { tt_Dns_CloseSocket(s); }
static bool dns26_sock_owned(int s);
static WINAPI DWORD tt_Dns_SendEx(DnsMsgBuf_ *m, const void *sa, BOOL udp)
{
    if (!m) return ERROR_INVALID_PARAMETER;
    DnsMsgBuf_ ms{};
    if (!tt_probe_peek_copy(&ms, m, offsetof(DnsMsgBuf_, MessageBody))) return ERROR_INVALID_PARAMETER;
    WORD mlen = ms.MessageLength;
    if (mlen < 12) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> msg_snap;
    if (!tt::try_vec_grow(msg_snap, mlen)) return ERROR_NOT_ENOUGH_MEMORY;
    msg_snap.resize(mlen);
    if (!tt_probe_peek_copy(msg_snap.data(), m->MessageHead, mlen)) return ERROR_INVALID_PARAMETER;
    sockaddr_storage ss = {}; socklen_t sl = 0;
    const void *target = sa ? sa : (const void *)m->RemoteAddr;
    bool has_addr = dns_sockaddr_from_win(target, ss, sl, 53);
    int fd = ms.Socket;
    bool temp = false;
    if (!dns26_sock_owned(fd)) {
        if (!has_addr) return ERROR_INVALID_PARAMETER;
        fd = socket(ss.ss_family, (udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) return ERROR_TIMEOUT_;
        temp = true;
        if (!udp) {
            int cr = connect(fd, (const sockaddr *)&ss, sl);
            if (cr < 0 && errno != EINPROGRESS && errno != EINTR) { close(fd); return ERROR_TIMEOUT_; }
            if (cr < 0) {
                int pr = tt_poll_fd_eintr(fd, POLLOUT, 2000);
                int soerr = 0; socklen_t sel = sizeof soerr;
                if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sel) < 0 || soerr != 0) { close(fd); return ERROR_TIMEOUT_; }
            }
        }
    }
    DWORD st = 0;
    if (udp && !ms.fTcp) {
        ssize_t sn;
        do {
            sn = has_addr ? sendto(fd, msg_snap.data(), mlen, MSG_NOSIGNAL, (const sockaddr *)&ss, sl)
                          : send(fd, msg_snap.data(), mlen, MSG_NOSIGNAL);
        } while (sn < 0 && errno == EINTR);
        if (sn < 0) st = ERROR_TIMEOUT_;
    } else {
        BYTE lh[2] = { (BYTE)(mlen >> 8), (BYTE)(mlen & 0xFF) };
        if (!dns_send_all_timeout(fd, lh, 2, 2000) || !dns_send_all_timeout(fd, msg_snap.data(), mlen, 2000))
            st = ERROR_TIMEOUT_;
    }
    if (temp) close(fd);
    return st;
}
static WINAPI DWORD tt_Dns_RecvTcp(DnsMsgBuf_ *m)
{
    if (!m || !tt_mem_writable(m, offsetof(DnsMsgBuf_, MessageBody))) return ERROR_INVALID_PARAMETER;
    DnsMsgBuf_ ms{};
    if (!tt_probe_peek_copy(&ms, m, offsetof(DnsMsgBuf_, MessageBody))) return ERROR_INVALID_PARAMETER;
    if (!dns26_sock_owned(ms.Socket)) return ERROR_INVALID_PARAMETER;
    WORD cap = ms.BufferLength;
    if (cap == 0 || !tt_mem_writable(m->MessageHead, 12u + cap)) return ERROR_INVALID_PARAMETER;
    BYTE lh[2] = {};
    if (!dns_recv_all_timeout(ms.Socket, lh, 2, 2000)) return ERROR_TIMEOUT_;
    WORD rlen = (WORD)((lh[0] << 8) | lh[1]);
    if (rlen < 12) return DNS_ERROR_BAD_PACKET_;
    if (rlen > 12u + cap) return ERROR_MORE_DATA_;
    std::vector<BYTE> rbuf;
    if (!tt::try_vec_grow(rbuf, rlen)) return ERROR_NOT_ENOUGH_MEMORY;
    rbuf.resize(rlen);
    if (!dns_recv_all_timeout(ms.Socket, rbuf.data(), rlen, 2000)) return ERROR_TIMEOUT_;
    if (!tt_probe_poke_copy(m->MessageHead, rbuf.data(), rlen) || !tt_probe_poke_copy(&m->MessageLength, &rlen, sizeof rlen))
        return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_Dns_OpenTcpConnectionAndSend(DnsMsgBuf_ *m, const void *sa, BOOL block)
{
    (void)block;
    if (!m || !tt_mem_writable(m, offsetof(DnsMsgBuf_, MessageBody))) return ERROR_INVALID_PARAMETER;
    WORD mlen = m->MessageLength;
    if (mlen < 12 || !tt_mem_readable(m->MessageHead, mlen)) return ERROR_INVALID_PARAMETER;
    sockaddr_storage ss = {}; socklen_t sl = 0;
    if (!dns_sockaddr_from_win(sa ? sa : (const void *)m->RemoteAddr, ss, sl, 53)) return ERROR_INVALID_PARAMETER;
    int s = tt_Dns_CreateSocketEx(ss.ss_family == AF_INET6 ? 23 : AF_INET, SOCK_STREAM, nullptr, 0, nullptr);
    if (s < 0) return ERROR_TIMEOUT_;
    fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
    int cr = connect(s, (const sockaddr *)&ss, sl);
    if (cr < 0 && errno != EINPROGRESS && errno != EINTR) { tt_Dns_CloseSocket(s); return ERROR_TIMEOUT_; }
    if (cr < 0) {
        int pr = tt_poll_fd_eintr(s, POLLOUT, 2000);
        int soerr = 0; socklen_t sel = sizeof soerr;
        if (pr <= 0 || getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &sel) < 0 || soerr != 0) {
            tt_Dns_CloseSocket(s); return ERROR_TIMEOUT_;
        }
    }
    BYTE lh[2] = { (BYTE)(mlen >> 8), (BYTE)(mlen & 0xFF) };
    if (!dns_send_all_timeout(s, lh, 2, 2000) || !dns_send_all_timeout(s, m->MessageHead, mlen, 2000)) {
        tt_Dns_CloseSocket(s);
        return ERROR_TIMEOUT_;
    }
    m->Socket = s;
    m->fTcp = 1;
    return 0;
}
static WINAPI DWORD tt_Dns_SendAndRecvUdp(DnsMsgBuf_ *send_m, DnsMsgBuf_ *recv_m, DWORD flags, const void *servers, void *info)
{
    (void)flags; (void)info;
    if (!send_m || !recv_m || !tt_mem_readable(send_m, offsetof(DnsMsgBuf_, MessageBody)) ||
        !tt_mem_writable(recv_m, offsetof(DnsMsgBuf_, MessageBody)))
        return ERROR_INVALID_PARAMETER;
    WORD mlen = send_m->MessageLength;
    WORD rcap = recv_m->BufferLength;
    if (mlen < 12 || !tt_mem_readable(send_m->MessageHead, mlen) || !rcap || !tt_mem_writable(recv_m->MessageHead, 12u + rcap))
        return ERROR_INVALID_PARAMETER;
    std::vector<sockaddr_storage> list;
    if (servers) {
        if (!extract_dns_addr_servers(servers, list)) {
            sockaddr_storage ss = {}; socklen_t sl = 0;
            if (dns_sockaddr_from_win(servers, ss, sl, 53)) list.push_back(ss);
            else extract_ip4_servers(servers, list);
        }
    }
    if (list.empty()) {
        sockaddr_storage ss = {}; socklen_t sl = 0;
        if (dns_sockaddr_from_win(send_m->RemoteAddr, ss, sl, 53)) list.push_back(ss);
        else dns_default_servers(list);
    }
    std::vector<BYTE> reply;
    for (const sockaddr_storage &ss : list) {
        bool trunc = false;
        if (dns_wire_udp_one(ss, send_m->MessageHead, mlen, reply, trunc, 2000) == 0) {
            if (reply.size() > 12u + rcap) return ERROR_MORE_DATA_;
            memcpy(recv_m->MessageHead, reply.data(), reply.size());
            recv_m->MessageLength = (WORD)reply.size();
            return 0;
        }
    }
    return ERROR_TIMEOUT_;
}
static WINAPI DWORD tt_Dns_PingAdapterServers(const void *adapter) { (void)adapter; return 0; }
static WINAPI DWORD tt_Dns_CacheServiceInit(void) { return 0; }
static WINAPI DWORD tt_Dns_CacheServiceInitEx(DWORD flags, void *a2, void *a3) { (void)flags; (void)a2; (void)a3; return 0; }
static WINAPI BOOL tt_Dns_CacheServiceStopIssued(void) { return FALSE; }
static WINAPI void tt_Dns_CacheServiceCleanup(void) {}
static WINAPI DWORD tt_Dns_FindAuthoritativeZoneLib(const char *name, DWORD flags, const void *servers, void **net_out)
{ (void)name; (void)flags; (void)servers; if (net_out && tt_mem_writable(net_out, sizeof *net_out)) *net_out = nullptr; return DNS_INFO_NO_RECORDS_; }
static WINAPI void tt_Dns_ResetNetworkInfo(void *ni) { (void)ni; }
static WINAPI DWORD tt_Dns_UpdateLib(DNS_RECORD_ *rec, DWORD flags, void *net, void *creds, void *msg)
{ (void)rec; (void)flags; (void)net; (void)creds; (void)msg; return 0; }
static WINAPI DWORD tt_Dns_UpdateLibEx(DNS_RECORD_ *rec, DWORD flags, const WCHAR *zone, void *net, void *creds, void *msg, void *a7)
{ (void)zone; (void)a7; return tt_Dns_UpdateLib(rec, flags, net, creds, msg); }

/* 9. Internal HostsFile_*, NetInfo_*, Socket_*, Query_*, Send_*, Reg_*, Blob*, Util_* (63) */
static void hosts_entry_release(HostsFileEntry_ *e)
{
    if (!e) return;
    bool destroy = false;
    pthread_mutex_lock(&g_dns26_mu);
    if (--e->refs <= 0) destroy = true;
    pthread_mutex_unlock(&g_dns26_mu);
    if (destroy) delete e;
}
static WINAPI BOOL tt_HostsFile_Open(HostsFileCtx_ *ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof *ctx)) return FALSE;
    ctx->magic = 0x54534F48u;
    ctx->handle = 0;
    hosts_cache_ensure();
    bool exists = false;
    size_t lines = 0;
    {
        tt::SysvScopedLock l(g_hosts_cache.lock);
        exists = g_hosts_cache.has_file;
        lines = g_hosts_cache.line_count;
    }
    if (!exists) return FALSE;
    auto *e = new (std::nothrow) HostsFileEntry_{ 0, lines, 1 };
    if (!e) return FALSE;
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_hosts_map) g_dns_hosts_map = new (std::nothrow) std::unordered_map<uintptr_t, HostsFileEntry_ *>;
    if (!g_dns_hosts_map || !tt::try_hash_insert_probe(*g_dns_hosts_map)) {
        pthread_mutex_unlock(&g_dns26_mu);
        delete e;
        return FALSE;
    }
    uintptr_t id = g_dns26_next_h; g_dns26_next_h += 4u;
    (*g_dns_hosts_map)[id] = e;
    pthread_mutex_unlock(&g_dns26_mu);
    ctx->handle = id;
    return TRUE;
}
static WINAPI BOOL tt_HostsFile_ReadLine(HostsFileCtx_ *ctx)
{
    HostsFileCtx_ snap = {};
    if (!ctx || !tt_mem_readable(ctx, sizeof *ctx) || !tt_peek_copy(&snap, ctx, sizeof snap) ||
        snap.magic != 0x54534F48u || !snap.handle)
        return FALSE;
    BOOL ok = FALSE;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_hosts_map) {
        auto it = g_dns_hosts_map->find(snap.handle);
        if (it != g_dns_hosts_map->end() && it->second->line_idx < it->second->line_count) {
            it->second->line_idx++;
            ok = TRUE;
        }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    return ok;
}
static WINAPI void tt_HostsFile_Close(HostsFileCtx_ *ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof *ctx) || ctx->magic != 0x54534F48u) return;
    uintptr_t id = ctx->handle;
    ctx->handle = 0;
    ctx->magic = 0;
    if (!id) return;
    HostsFileEntry_ *e = nullptr;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_hosts_map) {
        auto it = g_dns_hosts_map->find(id);
        if (it != g_dns_hosts_map->end()) { e = it->second; g_dns_hosts_map->erase(it); }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    hosts_entry_release(e);
}

static WINAPI void *tt_NetInfo_Build(DWORD flags, void *a2) { (void)flags; (void)a2; return tt_DnsGetNetworkInformation(); }
static WINAPI void *tt_NetInfo_BuildEx(DWORD flags, DWORD idx, void *a3) { (void)idx; (void)a3; return tt_NetInfo_Build(flags, nullptr); }
static WINAPI void tt_NetInfo_Clean(void *ni, DWORD level) { (void)ni; (void)level; }
static WINAPI void *tt_NetInfo_Copy(const void *ni) { (void)ni; return tt_DnsGetNetworkInformation(); }
static WINAPI void *tt_NetInfo_CopyNetworkIndex(const void *ni, DWORD idx) { (void)ni; (void)idx; return tt_DnsGetNetworkInformation(); }
static WINAPI void *tt_NetInfo_CreatePerNetworkNetinfo(const void *ni, DWORD idx) { (void)ni; (void)idx; return tt_DnsGetNetworkInformation(); }
static WINAPI void tt_NetInfo_Free(void *ni) { if (ni) tt_DnsFreeNetworkInformation((DNS_NETWORK_INFORMATION_ *)ni); }
static WINAPI void *tt_NetInfo_GetAdapterByAddress(const void *ni, const void *addr, DWORD flags) { (void)ni; (void)addr; (void)flags; return nullptr; }
static WINAPI void *tt_NetInfo_GetAdapterByInterfaceIndex(const void *ni, DWORD idx, DWORD flags) { (void)ni; (void)idx; (void)flags; return nullptr; }
static WINAPI void *tt_NetInfo_GetAdapterByName(const void *ni, const char *name) { (void)ni; (void)name; return nullptr; }
static WINAPI BOOL tt_NetInfo_IsAddrConfig(const void *ni, WORD type) { (void)ni; return (type == T_A_ || type == T_AAAA_) ? TRUE : FALSE; }
static WINAPI BOOL tt_NetInfo_IsForUpdate(const void *ni) { (void)ni; return FALSE; }
static WINAPI BOOL tt_NetInfo_IsTcpipConfigChange(const void *ni) { (void)ni; return FALSE; }
static WINAPI void tt_NetInfo_ResetServerPriorities(void *ni, BOOL reset) { (void)ni; (void)reset; }
static WINAPI DWORD tt_NetInfo_UpdateDnsInterfaceConfigChange(void *ni) { (void)ni; return 0; }
static WINAPI DWORD tt_NetInfo_UpdateNetworkProperties(void *ni, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7)
{ (void)ni; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return 0; }
static WINAPI DWORD tt_NetInfo_UpdateServerReachability(void *ni, const void *addr, BOOL reach) { (void)ni; (void)addr; (void)reach; return 0; }

static WINAPI DWORD tt_Socket_InitWinsock(void *wsa) { (void)wsa; return 0; }
static WINAPI void tt_Socket_CleanupWinsock(void) {}
static WINAPI DWORD tt_Socket_CacheInit(DWORD max_cnt) { (void)max_cnt; return 0; }
static WINAPI void tt_Socket_CacheCleanup(void) {}
static WINAPI int tt_Socket_Create(int af, int type, const void *sa, WORD port, DWORD flags)
{ (void)sa; (void)port; (void)flags; return tt_Dns_CreateSocketEx(af, type, nullptr, 0, nullptr); }
static WINAPI int tt_Socket_CreateMulticast(DWORD ip4, WORD port, BOOL reuse, BOOL loop, void *a5)
{ (void)a5; return tt_Dns_CreateMulticastSocket(SOCK_DGRAM, ip4, port, reuse, loop); }
static WINAPI void tt_Socket_CloseEx(int s, BOOL shutdown_first) { (void)shutdown_first; tt_Dns_CloseSocket(s); }
static bool dns26_sock_owned(int s)
{
    if (s < 0) return false;
    pthread_mutex_lock(&g_dns26_mu);
    bool ok = g_dns_sockets && g_dns_sockets->count(s) > 0;
    pthread_mutex_unlock(&g_dns26_mu);
    return ok;
}
static WINAPI void tt_Socket_CloseMessageSockets(DnsMsgBuf_ *m)
{ if (m && tt_mem_writable(m, offsetof(DnsMsgBuf_, MessageBody)) && m->Socket >= 0) { tt_Dns_CloseSocket(m->Socket); m->Socket = -1; } }
static WINAPI void tt_Socket_ClearMessageSockets(DnsMsgBuf_ *m)
{ if (m && tt_mem_writable(m, offsetof(DnsMsgBuf_, MessageBody))) m->Socket = -1; }
static WINAPI DWORD tt_Socket_JoinMulticast(int s, const void *addr, DWORD if_idx, void *a4, void *a5)
{ (void)s; (void)addr; (void)if_idx; (void)a4; (void)a5; return 0; }
static WINAPI int tt_Socket_RecvFrom(int s, void *buf, int len, void *sa, int *salen, void *a6, void *a7, void *a8, void *a9, void *a10)
{
    (void)a6; (void)a7; (void)a8; (void)a9; (void)a10;
    if (!dns26_sock_owned(s) || !buf || len <= 0 || !tt_mem_writable(buf, (size_t)len)) return -1;
    int sl_in = (salen && tt_mem_readable(salen, sizeof *salen)) ? *salen : 0;
    if (sl_in < 0) return -1;
    socklen_t sl = (socklen_t)sl_in;
    if (sa && sl && !tt_mem_writable(sa, sl)) return -1;
    ssize_t r;
    do {
        sl = (socklen_t)sl_in;
        r = recvfrom(s, buf, (size_t)len, 0, (struct sockaddr *)sa, sa && salen ? &sl : nullptr);
    } while (r < 0 && errno == EINTR);
    if (salen) {
        int out_sl = (int)sl;
        if (!tt_poke_copy(salen, &out_sl, sizeof out_sl)) return -1;
    }
    return (int)r;
}
static WINAPI DWORD tt_Socket_SetMulticastInterface(int s, const void *addr, DWORD if_idx, void *a4)
{ (void)s; (void)addr; (void)if_idx; (void)a4; return 0; }
static WINAPI DWORD tt_Socket_SetMulticastLoopBack(int s, BOOL enable, int af)
{
    (void)af;
    if (!dns26_sock_owned(s)) return ERROR_INVALID_PARAMETER;
    int v = enable ? 1 : 0;
    return setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &v, sizeof v) == 0 ? 0 : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_Socket_SetTtl(int s, int ttl, int af, void *a4, void *a5)
{
    (void)af; (void)a4; (void)a5;
    if (!dns26_sock_owned(s)) return ERROR_INVALID_PARAMETER;
    return setsockopt(s, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) == 0 ? 0 : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_Socket_TcpListen(int s)
{
    if (!dns26_sock_owned(s)) return ERROR_INVALID_PARAMETER;
    return listen(s, 5) == 0 ? 0 : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_Query_Main(void *blob) { (void)blob; return DNS_INFO_NO_RECORDS_; }
static WINAPI DWORD tt_Query_Cancel(void *blob, void *a2, void *a3) { (void)blob; (void)a2; (void)a3; return 0; }
static WINAPI DWORD tt_Query_InProcSetCompletion(void *blob) { (void)blob; return 0; }
static WINAPI DWORD tt_QueryDirectEx(void *msg, DNS_RECORD_ **out, const WCHAR *name, WORD type, const void *servers, DWORD flags,
                                     void *a7, void *a8, void *a9, void *a10)
{ (void)msg; (void)servers; (void)a7; (void)a8; (void)a9; (void)a10; return (DWORD)tt_DnsQuery_W(name, type, flags, nullptr, out, nullptr); }
static WINAPI DWORD tt_Send_MessagePrivate(DnsMsgBuf_ *m, const void *sa, BOOL udp) { return tt_Dns_SendEx(m, sa, udp); }
static WINAPI DWORD tt_Send_MessagePrivateEx(DnsMsgBuf_ *m, const void *sa, BOOL udp, DWORD flags) { (void)flags; return tt_Dns_SendEx(m, sa, udp); }
static WINAPI DWORD tt_Send_AndRecvUdpWithParam(void *param) { (void)param; return ERROR_TIMEOUT_; }
static WINAPI DWORD tt_Send_OpenTcpConnectionAndSend(DnsMsgBuf_ *m, const void *sa, BOOL b)
{ return tt_Dns_OpenTcpConnectionAndSend(m, sa, b); }
static WINAPI DWORD tt_Local_GetRecordsForLocalName(void *a1, void *a2) { (void)a1; (void)a2; return DNS_INFO_NO_RECORDS_; }
static WINAPI DWORD tt_Local_GetRecordsForLocalNameEx(const WCHAR *name, WORD type, DWORD flags, void *extra, DNS_RECORD_ **out)
{
    (void)extra;
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERROR_INVALID_PARAMETER;
    *out = nullptr;
    return (DWORD)tt_DnsQuery_W(name, type, flags | DNS_QUERY_NO_WIRE_QUERY_, nullptr, out, nullptr);
}

static WINAPI void tt_AddRefQueryBlobEx(void *bh, const char *fn, int line, const char *file)
{
    (void)fn; (void)line; (void)file;
    if (!bh) return;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_blobs) {
        auto it = g_dns_blobs->find((uintptr_t)bh);
        if (it != g_dns_blobs->end()) it->second->refs++;
    }
    pthread_mutex_unlock(&g_dns26_mu);
}
static WINAPI void tt_DeRefQueryBlobEx(void *bh, const char *fn, int line, const char *file)
{
    (void)fn; (void)line; (void)file;
    if (!bh) return;
    DnsQueryBlob_ *dead = nullptr;
    pthread_mutex_lock(&g_dns26_mu);
    if (g_dns_blobs) {
        auto it = g_dns_blobs->find((uintptr_t)bh);
        if (it != g_dns_blobs->end() && --it->second->refs <= 0) {
            dead = it->second;
            g_dns_blobs->erase(it);
        }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    delete dead;
}
static WINAPI void *tt_CreateSendBlob(void *param)
{
    (void)param;
    auto *b = new (std::nothrow) DnsQueryBlob_;
    if (!b) return nullptr;
    pthread_mutex_lock(&g_dns26_mu);
    if (!g_dns_blobs) g_dns_blobs = new (std::nothrow) std::unordered_map<uintptr_t, DnsQueryBlob_ *>;
    if (!g_dns_blobs) { pthread_mutex_unlock(&g_dns26_mu); delete b; return nullptr; }
    uintptr_t id = g_dns26_next_h; g_dns26_next_h += 4u;
    (*g_dns_blobs)[id] = b;
    pthread_mutex_unlock(&g_dns26_mu);
    return (void *)id;
}
static WINAPI DWORD tt_BreakRecordsIntoBlob(void *bh, DNS_RECORD_ *recs, DWORD flags)
{
    (void)flags;
    if (!bh) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_dns26_mu);
    bool ok = false;
    if (g_dns_blobs) {
        auto it = g_dns_blobs->find((uintptr_t)bh);
        if (it != g_dns_blobs->end()) { it->second->records = recs; ok = true; }
    }
    pthread_mutex_unlock(&g_dns26_mu);
    return ok ? 0 : ERROR_INVALID_PARAMETER;
}
static WINAPI DNS_RECORD_ *tt_CombineRecordsInBlob(void *bh, void *a2)
{
    (void)a2;
    if (!bh) return nullptr;
    pthread_mutex_lock(&g_dns26_mu);
    DNS_RECORD_ *r = nullptr;
    if (g_dns_blobs) {
        auto it = g_dns_blobs->find((uintptr_t)bh);
        if (it != g_dns_blobs->end()) r = it->second->records;
    }
    pthread_mutex_unlock(&g_dns26_mu);
    return r;
}
static WINAPI void tt_ExtraInfo_Init(void *ei, DWORD id) { if (ei && tt_mem_writable(ei, 16)) { memset(ei, 0, 16); memcpy((BYTE *)ei + 8, &id, 4); } }
static WINAPI DWORD tt_AdaptiveTimeout_ClearInterfaceSpecificConfiguration(void) { return 0; }
static WINAPI void tt_AdaptiveTimeout_ResetAdaptiveTimeout(void) {}
static WINAPI void tt_Coalesce_UpdateNetVersion(void) { g_dns_net_ver.fetch_add(1, std::memory_order_acq_rel); }
static WINAPI DWORD tt_DelaySortDAServerlist(void *list) { (void)list; return 0; }
static WINAPI DWORD tt_Reg_GetValueEx(void *sess, HANDLE hkey, const WCHAR *adapter, DWORD id, DWORD flags, BYTE **out, void *a7)
{ (void)sess; (void)hkey; (void)adapter; (void)id; (void)flags; (void)a7; if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; return ERROR_FILE_NOT_FOUND; }
static WINAPI DWORD tt_Reg_ReadGlobalsEx(DWORD flags, void *out) { (void)flags; (void)out; return 0; }
static WINAPI DWORD tt_Reg_ReadUpdateInfo(const WCHAR *adapter, void *out) { (void)adapter; (void)out; return 0; }
static WINAPI void tt_Reg_FreeUpdateInfo(void *info, BOOL free_self) { if (free_self) tt_DnsApiFree(info); }
static WINAPI DWORD tt_Security_ContextListTimeout(void *p) { (void)p; return 0; }
static WINAPI BOOL tt_IpHelp_IsAddrOnLink(const void *addr) { (void)addr; return TRUE; }
static WINAPI DWORD tt_ThreadPool_QueueWork(void (WINAPI *cb)(void *), void *ctx)
{ if (!cb || !tt_code_callable((const void *)cb)) return ERROR_INVALID_PARAMETER; { tt::AppCall app; cb(ctx); } return 0; }
static WINAPI void tt_Trace_Reset(void) {}
static WINAPI BOOL tt_Util_IsIp6Running(void) { return TRUE; }
static WINAPI BOOL tt_Util_IsRunningOnXboxOne(void) { return FALSE; }


TT_EXPORTS("dnsapi", dnsapi, TT_X(DnsValidateUtf8Byte), TT_X(DnsRecordBuild_UTF8), TT_X(DnsRecordBuild_W),
    TT_X(DnsQuery_W), TT_X(DnsQuery_A), TT_X(DnsQuery_UTF8), TT_X(DnsFree), TT_X(DnsRecordListFree),
    TT_X(DnsQueryEx), TT_X(DnsCancelQuery), TT_X(DnsValidateName_W), TT_X(DnsValidateName_A), TT_X(DnsValidateName_UTF8),
    TT_X(DnsNameCompare_W), TT_X(DnsNameCompare_A), TT_X(DnsNameCompare_UTF8),
    TT_X(DnsFlushResolverCache), TT_X(DnsFlushResolverCacheEntry_A),
    TT_X(DnsFlushResolverCacheEntry_UTF8), TT_X(DnsFlushResolverCacheEntry_W), TT_X(DnsGetCacheDataTable),
    TT_X(DnsRecordCopyEx), TT_X(DnsRecordSetCopyEx), TT_X(DnsRecordSetDetach),
    TT_X(DnsExtractRecordsFromMessage_W), TT_X(DnsExtractRecordsFromMessage_UTF8), TT_X(DnsWriteQuestionToBuffer_W), TT_X(DnsWriteQuestionToBuffer_UTF8),
    TT_X(DnsRecordCompare), TT_X(DnsRecordSetCompare), TT_X(DnsAcquireContextHandle_W), TT_X(DnsAcquireContextHandle_A), TT_X(DnsAcquireContextHandle_UTF8),
    TT_X(DnsReleaseContextHandle), TT_X(DnsQueryConfig), TT_X(DnsServiceConstructInstance), TT_X(DnsServiceCopyInstance), TT_X(DnsServiceFreeInstance),
    TT_X(DnsServiceBrowse), TT_X(DnsServiceBrowseCancel),
    TT_X(DnsServiceRegister), TT_X(DnsServiceRegisterCancel), TT_X(DnsServiceDeRegister),
    TT_X(DnsServiceResolve), TT_X(DnsServiceResolveCancel),
    TT_X(DnsStartMulticastQuery), TT_X(DnsStopMulticastQuery),
    TT_X(DnsModifyRecordsInSet_A), TT_X(DnsModifyRecordsInSet_W), TT_X(DnsModifyRecordsInSet_UTF8),
    TT_X(DnsReplaceRecordSetA), TT_X(DnsReplaceRecordSetW), TT_X(DnsReplaceRecordSetUTF8),
    TT_X(DnsReplaceRecordSet_A), TT_X(DnsReplaceRecordSet_W), TT_X(DnsReplaceRecordSet_UTF8),
    TT_X(DnsApiAlloc), TT_X(DnsApiAllocZero), TT_X(DnsApiRealloc), TT_X(DnsApiFree), TT_X(DnsApiHeapReset), TT_X(DnsAllocateRecord),
    TT_X(DnsCopyStringEx), TT_X(DnsCreateStringCopy), TT_X(DnsStringCopyAllocateEx), TT_X(DnsCreateStandardDnsNameCopy),
    TT_X(DnsNameCopy), TT_X(DnsNameCopyAllocate), TT_X(DnsGetBufferLengthForStringCopy), TT_X(DnsDowncaseDnsNameLabel),
    TT_X(DnsCreateReverseNameStringForIpAddress), TT_X(DnsWriteReverseNameStringForIpAddress),
    TT_X(DnsIpv6AddressToString), TT_X(DnsIpv6StringToAddress),
    TT_X(DnsIsAMailboxType), TT_X(DnsIsStatusRcode), TT_X(DnsIsStringCountValidForTextType), TT_X(DnsMapRcodeToStatus), TT_X(DnsStatusString),
    TT_X(DnsNameCompareEx_A), TT_X(DnsNameCompareEx_W), TT_X(DnsNameCompareEx_UTF8),
    TT_X(DnsRelationalCompare_W), TT_X(DnsRelationalCompare_UTF8), TT_X(DnsValidateNameOrIp_TempW),
    TT_X(DnsRecordStringForType), TT_X(DnsRecordStringForWritableType), TT_X(DnsRecordTypeForName),
    TT_X(DnsWinsRecordFlagForString), TT_X(DnsWinsRecordFlagString), TT_X(GetCurrentTimeInSeconds),
    TT_X(DnsGetHostName_A), TT_X(DnsGetHostName_W), TT_X(DnsGetHostName_UTF8),
    TT_X(DnsGetPrimaryDomainName_A), TT_X(DnsGetPrimaryDomainName_W), TT_X(DnsGetPrimaryDomainName_UTF8), TT_X(DnsGetDomainName),
    TT_X(DnsGetDnsServerList), TT_X(DnsGetIpAddressList), TT_X(DnsGetIpAddressInfoList),
    TT_X(DnsGetNetworkInformation), TT_X(DnsFreeNetworkInformation),
    TT_X(DnsGetSearchInformation), TT_X(DnsFreeSearchInformation), TT_X(DnsFreeAdapterInformation),
    TT_X(DnsGetLastServerUpdateIP), TT_X(DnsGetMaxNumberOfAddressesToRegister), TT_X(DnsSetMaxNumberOfAddressesToRegister),
    TT_X(DnsFindAuthoritativeZone),
    TT_X(DnsAddRecordSet_A), TT_X(DnsAddRecordSet_W), TT_X(DnsAddRecordSet_UTF8),
    TT_X(DnsModifyRecordSet_A), TT_X(DnsModifyRecordSet_W), TT_X(DnsModifyRecordSet_UTF8),
    TT_X(DnsCheckNameCollision_A), TT_X(DnsCheckNameCollision_W), TT_X(DnsCheckNameCollision_UTF8),
    TT_X(DnsAsyncRegisterInit), TT_X(DnsAsyncRegisterTerm),
    TT_X(DnsAsyncRegisterHostAddrs_A), TT_X(DnsAsyncRegisterHostAddrs_W), TT_X(DnsAsyncRegisterHostAddrs_UTF8),
    TT_X(DnsDhcpSrvRegisterInit), TT_X(DnsDhcpSrvRegisterTerm), TT_X(DnsDhcpSrvRegisterHostName_W),
    TT_X(DnsEnableDynamicRegistration), TT_X(DnsDisableDynamicRegistration), TT_X(DnsIsDynamicRegistrationEnabled),
    TT_X(DnsEnableAdapterDomainNameRegistration), TT_X(DnsDisableAdapterDomainNameRegistration), TT_X(DnsIsAdapterDomainNameRegistrationEnabled),
    TT_X(DnsEnableBNodeResolverThread), TT_X(DnsDisableBNodeResolverThread),
    TT_X(DnsRemoveRegistrations), TT_X(DnsNotifyResolver), TT_X(DnsUpdate),
    TT_X(DnsUpdateTest_A), TT_X(DnsUpdateTest_W), TT_X(DnsUpdateTest_UTF8),
#ifdef __x86_64__
    { "DnsGlobals", (void *)tt_DnsGlobals },
#endif
    TT_X(DnsIsZtEnabled), TT_X(AdaptiveTimeout_ClearInterfaceSpecificConfiguration), TT_X(AdaptiveTimeout_ResetAdaptiveTimeout),
    TT_X(AddRefQueryBlobEx), TT_X(BreakRecordsIntoBlob), TT_X(Coalesce_UpdateNetVersion), TT_X(CombineRecordsInBlob),
    TT_X(CreateSendBlob), TT_X(DeRefQueryBlobEx), TT_X(DelaySortDAServerlist), TT_X(DnsAddrArrayAddAddr),
    TT_X(DnsAddrArrayAddIp4), TT_X(DnsAddrArrayCreate), TT_X(DnsAddrBuildFromDnsRecord), TT_X(DnsApiOnNetworkChange),
    TT_X(DnsApiSetDebugGlobals), TT_X(DnsAsyncRegisterHostAddrs), TT_X(DnsBuildDotHost), TT_X(DnsCancelQueryRaw),
    TT_X(DnsCheckNrptRuleIntegrity), TT_X(DnsCheckNrptRules), TT_X(DnsCleanupTcpConnections),
    TT_X(DnsConnectionDeletePolicyEntries), TT_X(DnsConnectionDeletePolicyEntriesPrivate),
    TT_X(DnsConnectionDeleteProxyInfo), TT_X(DnsConnectionFreeNameList), TT_X(DnsConnectionFreeProxyInfo),
    TT_X(DnsConnectionFreeProxyInfoEx), TT_X(DnsConnectionFreeProxyList), TT_X(DnsConnectionGetHandleForHostUrlPrivate),
    TT_X(DnsConnectionGetNameList), TT_X(DnsConnectionGetProxyInfo), TT_X(DnsConnectionGetProxyInfoForHostUrl),
    TT_X(DnsConnectionGetProxyInfoForHostUrlEx), TT_X(DnsConnectionGetProxyList), TT_X(DnsConnectionSetPolicyEntries),
    TT_X(DnsConnectionSetPolicyEntriesPrivate), TT_X(DnsConnectionSetProxyInfo), TT_X(DnsConnectionUpdateIfIndexTable),
    TT_X(DnsDeRegisterLocal), TT_X(DnsDeleteSettings), TT_X(DnsDeleteWellKnownServerProperty), TT_X(DnsDhcpRegisterAddrs),
    TT_X(DnsDhcpRegisterHostAddrs), TT_X(DnsDhcpRegisterInit), TT_X(DnsDhcpRegisterTerm), TT_X(DnsDhcpRemoveRegistrations),
    TT_X(DnsDhcpSrvRegisterHostAddr), TT_X(DnsDhcpSrvRegisterHostAddrEx), TT_X(DnsDhcpSrvRegisterHostName),
    TT_X(DnsDhcpSrvRegisterHostNameEx), TT_X(DnsDhcpSrvRegisterInitEx), TT_X(DnsDhcpSrvRegisterInitialize),
    TT_X(DnsDisableIdnEncoding), TT_X(DnsFreeAdaptersInfo), TT_X(DnsFreeConfigStructure), TT_X(DnsFreeCustomServers),
    TT_X(DnsFreeNetworkServers), TT_X(DnsFreeNrptRule), TT_X(DnsFreeNrptRuleNamesList), TT_X(DnsFreePolicyConfig),
    TT_X(DnsFreeProxyName), TT_X(DnsFreeWellKnownServerProperty), TT_X(DnsFreeWellKnownServerPropertyEx),
    TT_X(DnsFreeWellKnownServers), TT_X(DnsFreeZtClientCertConfig), TT_X(DnsFreeZtConfig), TT_X(DnsFreeZtRules),
    TT_X(DnsFreeZtSettings), TT_X(DnsFreeZtTrustedCa), TT_X(DnsFreeZtTrustedServers), TT_X(DnsGetAdaptersInfo),
    TT_X(DnsGetApplicationIdentifier), TT_X(DnsGetApplicationSettings), TT_X(DnsGetCacheDataTableEx),
    TT_X(DnsGetCacheRecords), TT_X(DnsGetDdrInfo), TT_X(DnsGetDdrInfoCancel), TT_X(DnsGetDdrInfoInternal),
    TT_X(DnsGetInterfaceSettings), TT_X(DnsGetInterfaceSettingsInProc), TT_X(DnsGetLastFailedUpdateInfo),
    TT_X(DnsGetNetworkServers), TT_X(DnsGetNrptRule), TT_X(DnsGetNrptRuleNamesList), TT_X(DnsGetPolicyTableInfo),
    TT_X(DnsGetPolicyTableInfoPrivate), TT_X(DnsGetProxyInfoPrivate), TT_X(DnsGetProxyInformation),
    TT_X(DnsGetProxyInformationEx), TT_X(DnsGetQueryRetryTimeouts), TT_X(DnsGetSettings),
    TT_X(DnsGetWellKnownServerProperty), TT_X(DnsGetWellKnownServers), TT_X(DnsGetZtClientCertConfig),
    TT_X(DnsGetZtConfig), TT_X(DnsGetZtFilterIds), TT_X(DnsGetZtRules), TT_X(DnsGetZtTrustedCa),
    TT_X(DnsGetZtTrustedServers), TT_X(DnsIp6AddressToReverseNameW), TT_X(DnsIp6ReverseNameToAddressW),
    TT_X(DnsIsFlatRecord), TT_X(DnsIsNSECType), TT_X(DnsLogEvent), TT_X(DnsNetworkInfo_CreateFromFAZ),
    TT_X(DnsNetworkInformation_CreateFromFAZ), TT_X(DnsNotifyProxyConfigChangePrivate), TT_X(DnsNotifyResolverClusterIp),
    TT_X(DnsNotifyResolverEx), TT_X(DnsQueryConfigAllocEx), TT_X(DnsQueryConfigDword), TT_X(DnsQueryExA),
    TT_X(DnsQueryExUTF8), TT_X(DnsQueryExW), TT_X(DnsQueryRaw), TT_X(DnsQueryRawResultFree),
    TT_X(DnsRecordListUnmapV4MappedAAAAInPlace), TT_X(DnsRegisterLocal), TT_X(DnsRemoveNrptRule),
    TT_X(DnsResetQueryRetryTimeouts), TT_X(DnsResolverOp), TT_X(DnsResolverQueryHvsi),
    TT_X(DnsScreenLocalAddrsForRegistration), TT_X(DnsSetApplicationSettings), TT_X(DnsSetConfigDword),
    TT_X(DnsSetConfigValue), TT_X(DnsSetInterfaceSettings), TT_X(DnsSetNrptRule), TT_X(DnsSetNrptRules),
    TT_X(DnsSetQueryRetryTimeouts), TT_X(DnsSetSettings), TT_X(DnsSetWellKnownServerProperty), TT_X(DnsSetZtSettings),
    TT_X(DnsSplitDotHost), TT_X(DnsStringToAddress), TT_X(DnsTraceServerConfig), TT_X(DnsUnicodeToUtf8),
    TT_X(DnsUpdateCaptivePortalPresence), TT_X(DnsUpdateMachinePresence), TT_X(DnsUtf8ToUnicode),
    TT_X(DnsValidateServerArray_A), TT_X(DnsValidateServerArray_W), TT_X(DnsValidateServerStatus),
    TT_X(DnsValidateServer_A), TT_X(DnsValidateServer_W), TT_X(DnsWriteReverseNameStringForIpAddressW),
    TT_X(DnsZtHelperGetSettings), TT_X(DnsZtHelperProcessClientCerts), TT_X(DnsZtHelperPromoteConfig),
    TT_X(DnsZtNotifyDnscache), TT_X(Dns_AddRecordsToMessage), TT_X(Dns_AllocateMsgBuf), TT_X(Dns_BuildPacket),
    TT_X(Dns_CacheServiceCleanup), TT_X(Dns_CacheServiceInit), TT_X(Dns_CacheServiceInitEx),
    TT_X(Dns_CacheServiceStopIssued), TT_X(Dns_CleanupWinsock), TT_X(Dns_CloseConnection), TT_X(Dns_CloseSocket),
    TT_X(Dns_CreateMulticastSocket), TT_X(Dns_CreateSocket), TT_X(Dns_CreateSocketEx),
    TT_X(Dns_ExtractRecordsFromMessage), TT_X(Dns_FindAuthoritativeZoneLib), TT_X(Dns_FreeMsgBuf),
    TT_X(Dns_GetRandomXid), TT_X(Dns_InitializeMsgBuf), TT_X(Dns_InitializeMsgRemoteSockaddr),
    TT_X(Dns_InitializeWinsock), TT_X(Dns_OpenTcpConnectionAndSend), TT_X(Dns_ParseMessage),
    TT_X(Dns_ParsePacketRecord), TT_X(Dns_PingAdapterServers), TT_X(Dns_ReadPacketName),
    TT_X(Dns_ReadPacketNameAllocate), TT_X(Dns_ReadRecordStructureFromPacket), TT_X(Dns_RecvTcp),
    TT_X(Dns_ResetNetworkInfo), TT_X(Dns_SendAndRecvUdp), TT_X(Dns_SendEx), TT_X(Dns_SetRecordDatalength),
    TT_X(Dns_SetRecordsScopeId), TT_X(Dns_SetRecordsSection), TT_X(Dns_SetRecordsTtl), TT_X(Dns_SkipPacketName),
    TT_X(Dns_SkipToRecord), TT_X(Dns_UpdateLib), TT_X(Dns_UpdateLibEx), TT_X(Dns_WriteDottedNameToPacket),
    TT_X(Dns_WriteQuestionToMessage), TT_X(Dns_WriteRecordStructureToPacketEx), TT_X(ExtraInfo_Init),
    TT_X(Faz_AreServerListsInSameNameSpace), TT_X(FlushDnsPolicyUnreachableStatus), TT_X(HostsFile_Close),
    TT_X(HostsFile_Open), TT_X(HostsFile_ReadLine), TT_X(IpHelp_IsAddrOnLink), TT_X(Local_GetRecordsForLocalName),
    TT_X(Local_GetRecordsForLocalNameEx), TT_X(NetInfo_Build), TT_X(NetInfo_BuildEx), TT_X(NetInfo_Clean),
    TT_X(NetInfo_Copy), TT_X(NetInfo_CopyNetworkIndex), TT_X(NetInfo_CreatePerNetworkNetinfo), TT_X(NetInfo_Free),
    TT_X(NetInfo_GetAdapterByAddress), TT_X(NetInfo_GetAdapterByInterfaceIndex), TT_X(NetInfo_GetAdapterByName),
    TT_X(NetInfo_IsAddrConfig), TT_X(NetInfo_IsForUpdate), TT_X(NetInfo_IsTcpipConfigChange),
    TT_X(NetInfo_ResetServerPriorities), TT_X(NetInfo_UpdateDnsInterfaceConfigChange), TT_X(NetInfo_UpdateNetworkProperties),
    TT_X(NetInfo_UpdateServerReachability), TT_X(QueryDirectEx), TT_X(Query_Cancel), TT_X(Query_InProcSetCompletion),
    TT_X(Query_Main), TT_X(Reg_FreeUpdateInfo), TT_X(Reg_GetValueEx), TT_X(Reg_ReadGlobalsEx), TT_X(Reg_ReadUpdateInfo),
    TT_X(Security_ContextListTimeout), TT_X(Send_AndRecvUdpWithParam), TT_X(Send_MessagePrivate),
    TT_X(Send_MessagePrivateEx), TT_X(Send_OpenTcpConnectionAndSend), TT_X(Socket_CacheCleanup), TT_X(Socket_CacheInit),
    TT_X(Socket_CleanupWinsock), TT_X(Socket_ClearMessageSockets), TT_X(Socket_CloseEx),
    TT_X(Socket_CloseMessageSockets), TT_X(Socket_Create), TT_X(Socket_CreateMulticast), TT_X(Socket_InitWinsock),
    TT_X(Socket_JoinMulticast), TT_X(Socket_RecvFrom), TT_X(Socket_SetMulticastInterface),
    TT_X(Socket_SetMulticastLoopBack), TT_X(Socket_SetTtl), TT_X(Socket_TcpListen), TT_X(ThreadPool_QueueWork),
    TT_X(Trace_Reset), TT_X(Update_ReplaceAddressRecordsW), TT_X(Util_IsIp6Running), TT_X(Util_IsRunningOnXboxOne),
    TT_X(WriteDnsNrptRulesToRegistry))

#ifndef __x86_64__
static tt_export dnsapi_data_exp[1];
static tt_export_table dnsapi_data_tab = { "dnsapi", dnsapi_data_exp, 1, NULL };
__attribute__((constructor)) static void dnsapi_data_init(void)
{
    BYTE *g = dns_globals_ptr();
    if (!g) return;
    dnsapi_data_exp[0] = { "DnsGlobals", (void *)g };
    tt_register_exports(&dnsapi_data_tab);
}
#endif

bool tt_mdns_resolve_local(const char *name, bool want_v4, bool want_v6,
                           std::vector<uint32_t> &v4_out, std::vector<std::array<uint8_t, 16>> &v6_out)
{
    if (!name || !*name) return false;
    std::string nm(name);
    if (nm.size() > 1 && nm.back() == '.') nm.pop_back();
    if (!is_dot_local_name(nm)) return false;
    std::vector<DWORD> d4;
    bool ok = mdns_resolve_local_name(nm.c_str(), want_v4, want_v6, true, d4, v6_out);
    v4_out.assign(d4.begin(), d4.end());
    return ok;
}
