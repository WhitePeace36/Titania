/*
 * libFuzzer harness for src/dnsapi.cpp:
 *   - DNS wire-packet parsers: DnsExtractRecordsFromMessage_UTF8 / _W, parse_answer, wire_record, get_name
 *   - RFC 6762 mDNS wire-packet parser: parse_mdns_packet, rec_from_mdns_rr, encode_wire_name
 *   - DNS name validation / comparison / question builder / DNS-SD normalizers:
 *     DnsValidateName_{UTF8,A,W}, DnsNameCompare_{A,W}, DnsWriteQuestionToBuffer_{UTF8,W},
 *     normalize_wire_name, normalize_browse_name, extract_service_type
 *   - Record manipulation: DnsRecordCopyEx, DnsRecordSetCopyEx, DnsRecordSetDetach,
 *     DnsRecordCompare, DnsRecordSetCompare, DnsRecordListFree, DnsFree
 *
 * Byte 0 selects the fuzz mode (0..8). Every wire buffer is placed in an exact-sized heap allocation
 * so ASan catches any 1-byte overread, and dns_list_nodes.empty() is asserted after every iteration
 * to catch memory leaks on both success and error paths.
 */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "dnsapi.cpp"
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

/* Provide tt_u2a / tt_a2u (not in fuzz_stubs.cpp) so CS_ANSI conversions work cleanly. */
char *tt_u2a(const char *s, int len, unsigned cp)
{
    WCHAR *w = tt_u2w(s, len);
    if (!w) return nullptr;
    char *a = tt_w2a(w, -1, cp);
    free(w);
    return a;
}
char *tt_a2u(const char *s, int len, unsigned cp)
{
    WCHAR *w = tt_a2w(s, len, cp);
    if (!w) return nullptr;
    char *u = tt_w2u(w, -1);
    free(w);
    return u;
}

namespace {

/* Touch every string pointer in a DNS_RECORD_ list so ASan validates all pointers & NUL-terminators. */
size_t touch_str(const void *p, int cs)
{
    if (!p) return 0;
    if (cs == CS_UNICODE) {
        const WCHAR *w = (const WCHAR *)p;
        size_t n = 0;
        while (w[n]) n++;
        return n;
    }
    return strlen((const char *)p);
}

void touch_records(const DNS_RECORD_ *r)
{
    size_t sink = 0;
    for (; r; r = r->pNext) {
        int cs = cs_of(r);
        sink += touch_str(r->pName, cs);
        switch (r->wType) {
        case T_PTR_: case T_CNAME_: case T_NS_: case 3: case 4: case 7: case 8: case 9: case 39:
            sink += touch_str(r->Data.PTR.pNameHost, cs);
            break;
        case T_MX_: case 18: case 21:
            sink += touch_str(r->Data.MX.pNameExchange, cs);
            break;
        case T_SRV_:
            sink += touch_str(r->Data.SRV.pNameTarget, cs);
            break;
        case T_SOA_:
            sink += touch_str(r->Data.SOA.pNamePrimaryServer, cs);
            sink += touch_str(r->Data.SOA.pNameAdministrator, cs);
            break;
        case 14: case 17:
            sink += touch_str(r->Data.MINFO.pNameMailbox, cs);
            sink += touch_str(r->Data.MINFO.pNameErrorsMailbox, cs);
            break;
        case T_TXT_: case 13: case 19: case 20: {
            size_t expected_dl = offsetof(decltype(DNS_RECORD_::Data.TXT), pStringArray)
                + sizeof(void *) * (r->Data.TXT.dwStringCount ? r->Data.TXT.dwStringCount : 1);
            if (r->wDataLength != expected_dl) __builtin_trap();
            for (DWORD i = 0; i < r->Data.TXT.dwStringCount; i++)
                sink += touch_str(r->Data.TXT.pStringArray[i], cs);
            break;
        }
        default: {
            const uint8_t *raw = (const uint8_t *)&r->Data;
            for (WORD i = 0; i < r->wDataLength; i++) sink += raw[i];
            break;
        }
        }
    }
    (void)sink;
}

void exercise_record_ops(DNS_RECORD_ *recs, int src_cs, uint8_t sel)
{
    if (!recs) return;
    touch_records(recs);

    int dst_cs = (sel % 3) + 1; /* CS_UNICODE=1, CS_UTF8=2, CS_ANSI=3 */
    DNS_RECORD_ *one = tt_DnsRecordCopyEx(recs, src_cs, dst_cs);
    if (one) {
        touch_records(one);
        (void)tt_DnsRecordCompare(recs, one);
        (void)tt_DnsRecordCompare(one, recs);
        tt_DnsRecordListFree(one, 1);
    }

    DNS_RECORD_ *set_copy = tt_DnsRecordSetCopyEx(recs, src_cs, dst_cs);
    if (set_copy) {
        touch_records(set_copy);
        DNS_RECORD_ *d1 = nullptr, *d2 = nullptr;
        (void)tt_DnsRecordSetCompare(recs, set_copy, &d1, &d2);
        if (d1) { touch_records(d1); tt_DnsRecordListFree(d1, 1); }
        if (d2) { touch_records(d2); tt_DnsFree(d2, 1); }

        DNS_RECORD_ *rest = tt_DnsRecordSetDetach(set_copy);
        if (rest) tt_DnsRecordListFree(rest, 1);
        tt_DnsRecordListFree(set_copy, 1);
    }
}

uint8_t *exact_copy(const uint8_t *p, size_t n)
{
    uint8_t *b = (uint8_t *)malloc(n ? n : 1);
    if (b && n) memcpy(b, p, n);
    return b;
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > 65536) return 0;
    fuzz_input f{ data, size };
    uint8_t mode = f.byte() % 9;
    uint8_t sub = f.byte();

    switch (mode) {
    case 0:
    case 1: {
        /* DnsExtractRecordsFromMessage_UTF8 (mode 0) / _W (mode 1) */
        size_t len = f.n > 65535 ? 65535 : f.n;
        uint8_t *buf = exact_copy(f.p, len);
        DNS_RECORD_ *recs = nullptr;
        LONG rc = (mode == 0)
            ? tt_DnsExtractRecordsFromMessage_UTF8(buf, (WORD)len, &recs)
            : tt_DnsExtractRecordsFromMessage_W(buf, (WORD)len, &recs);
        if (rc == 0 && recs) {
            exercise_record_ops(recs, mode == 0 ? CS_UTF8 : CS_UNICODE, sub);
            tt_DnsRecordListFree(recs, 1);
        } else if (recs) {
            tt_DnsRecordListFree(recs, 1);
        }
        free(buf);
        break;
    }
    case 2: {
        /* parse_answer (network-order DNS response) */
        int cs = (sub % 3) + 1;
        uint8_t *buf = exact_copy(f.p, f.n);
        DNS_RECORD_ *recs = nullptr;
        DWORD rc = parse_answer(buf, f.n, cs, &recs);
        if (rc == 0 && recs) {
            exercise_record_ops(recs, cs, sub >> 2);
            tt_DnsRecordListFree(recs, 1);
        } else if (recs) {
            tt_DnsRecordListFree(recs, 1);
        }
        free(buf);
        break;
    }
    case 3: {
        /* RFC 6762 mDNS wire parser + record conversion + wire name encoder */
        uint8_t *buf = exact_copy(f.p, f.n);
        parsed_mdns_pkt pkt;
        if (parse_mdns_packet(buf, f.n, pkt)) {
            for (const auto &rr : pkt.rrs) {
                DNS_RECORD_ *r = rec_from_mdns_rr(rr, (sub & 3));
                if (r) {
                    exercise_record_ops(r, CS_UNICODE, sub >> 2);
                    tt_DnsRecordListFree(r, 1);
                }
            }
            for (const auto &q : pkt.questions) {
                std::vector<BYTE> enc;
                (void)encode_wire_name(enc, q.name);
                auto qp = build_mdns_query_pkt(q.name, q.type);
                (void)qp;
            }
        }
        free(buf);
        break;
    }
    case 4: {
        /* DnsValidateName_{UTF8,A,W} and DnsNameCompare_{A,W} */
        int fmt = sub & 7;
        size_t split = f.n / 2;
        for (size_t i = 0; i < f.n; i++) {
            if (f.p[i] == 0) { split = i; break; }
        }
        std::string s1((const char *)f.p, split);
        std::string s2 = (split + 1 < f.n) ? std::string((const char *)f.p + split + 1, f.n - split - 1) : s1;
        (void)tt_DnsValidateName_UTF8(s1.c_str(), fmt);
        (void)tt_DnsValidateName_A(s1.c_str(), fmt);
        (void)tt_DnsNameCompare_A(s1.c_str(), s2.c_str());
        (void)tt_DnsNameCompare_A(s1.c_str(), s1.c_str());

        /* Also interpret raw bytes as UTF-16LE WCHAR strings (exact heap buffers). */
        size_t w1n = split / 2;
        WCHAR *w1 = (WCHAR *)malloc((w1n + 1) * sizeof(WCHAR));
        if (w1n) memcpy(w1, f.p, w1n * sizeof(WCHAR));
        w1[w1n] = 0;
        size_t w2n = (f.n - split) / 2;
        WCHAR *w2 = (WCHAR *)malloc((w2n + 1) * sizeof(WCHAR));
        if (w2n) memcpy(w2, f.p + split, w2n * sizeof(WCHAR));
        w2[w2n] = 0;
        (void)tt_DnsValidateName_W(w1, fmt);
        (void)tt_DnsNameCompare_W(w1, w2);
        (void)tt_DnsNameCompare_W(w1, w1);
        free(w1);
        free(w2);
        break;
    }
    case 5: {
        /* DnsWriteQuestionToBuffer_{UTF8,W} -> DnsExtractRecordsFromMessage round-trip */
        if (f.n < 4) break;
        WORD qtype = (WORD)(f.p[0] | (f.p[1] << 8));
        WORD xid = (WORD)(f.p[2] | (f.p[3] << 8));
        std::string nm((const char *)f.p + 4, f.n - 4);
        DWORD sz = 0;
        tt_DnsWriteQuestionToBuffer_UTF8(nullptr, &sz, nm.c_str(), qtype, xid, sub & 1);
        if (sz > 0 && sz <= 4096) {
            uint8_t *qbuf = (uint8_t *)malloc(sz);
            DWORD sz2 = sz;
            if (tt_DnsWriteQuestionToBuffer_UTF8(qbuf, &sz2, nm.c_str(), qtype, xid, sub & 1)) {
                DNS_RECORD_ *recs = nullptr;
                tt_DnsExtractRecordsFromMessage_UTF8(qbuf, (WORD)sz2, &recs);
                if (recs) tt_DnsRecordListFree(recs, 1);
            }
            free(qbuf);
        }
        std::u16string wnm = to16(nm.c_str(), CS_UTF8);
        DWORD wsz = 0;
        tt_DnsWriteQuestionToBuffer_W(nullptr, &wsz, (const WCHAR *)wnm.c_str(), qtype, xid, sub & 1);
        if (wsz > 0 && wsz <= 4096) {
            uint8_t *qbuf = (uint8_t *)malloc(wsz);
            DWORD wsz2 = wsz;
            if (tt_DnsWriteQuestionToBuffer_W(qbuf, &wsz2, (const WCHAR *)wnm.c_str(), qtype, xid, sub & 1)) {
                DNS_RECORD_ *recs = nullptr;
                tt_DnsExtractRecordsFromMessage_W(qbuf, (WORD)wsz2, &recs);
                if (recs) tt_DnsRecordListFree(recs, 1);
            }
            free(qbuf);
        }
        break;
    }
    case 6: {
        /* Direct wire_record + get_name fuzzer across all RR types and rdoff/rdlen boundaries */
        static const WORD interesting_types[] = {
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
            24, 25, 28, 30, 33, 34, 35, 39, 41, 43, 46, 47, 48, 52, 99, 249, 250, 255, 0xFF01, 0xFF02
        };
        if (f.n < 3) break;
        uint8_t tsel = f.byte();
        uint8_t off_b = f.byte();
        uint8_t len_b = f.byte();
        WORD rrtype = (tsel < sizeof(interesting_types) / sizeof(interesting_types[0]))
            ? interesting_types[tsel]
            : (WORD)tsel;
        int cs = (sub % 3) + 1;
        uint8_t *buf = exact_copy(f.p, f.n);
        wire w{ buf, f.n };
        std::string owner;
        if (get_name(w, 0, owner) < 0) owner = "fuzz.example";
        size_t rdoff = f.n ? ((size_t)off_b % f.n) : 0;
        unsigned rdlen = (unsigned)((sub & 0x80) ? (f.n - rdoff) : ((size_t)len_b <= (f.n - rdoff) ? (size_t)len_b : (f.n - rdoff)));
        DNS_RECORD_ *r = wire_record(cs, w, owner, rrtype, 300, rdoff, rdlen);
        if (r) {
            /* RDATA name-bearing types must never succeed when RDATA length is too small to hold even a root label. */
            if ((rrtype == T_PTR_ || rrtype == T_CNAME_ || rrtype == T_NS_ || rrtype == 39) && rdlen == 0) __builtin_trap();
            if ((rrtype == T_MX_ || rrtype == 18 || rrtype == 21) && rdlen < 3) __builtin_trap();
            if (rrtype == T_SRV_ && rdlen < 7) __builtin_trap();
            if (rrtype == T_SOA_ && rdlen < 22) __builtin_trap();
            exercise_record_ops(r, cs, sub >> 2);
            tt_DnsRecordListFree(r, 1);
        }
        free(buf);
        break;
    }
    case 7: {
        /* DNS-SD / mDNS name normalizers and wire encoder */
        std::string raw((const char *)f.p, f.n);
        std::string out;
        (void)normalize_wire_name(raw, out, (sub & 1) != 0);
        (void)normalize_browse_name(raw, out);
        (void)extract_service_type(raw);
        (void)canon_dns_name(raw);
        std::vector<BYTE> wire_out;
        (void)encode_wire_name(wire_out, raw);
        break;
    }
    case 8: {
        /* Two-message DnsExtractRecordsFromMessage + DnsRecordSetCompare diff paths */
        size_t half = f.n / 2;
        if (half > 65535) half = 65535;
        size_t rest = f.n - half;
        if (rest > 65535) rest = 65535;
        uint8_t *b1 = exact_copy(f.p, half);
        uint8_t *b2 = exact_copy(f.p + half, rest);
        DNS_RECORD_ *r1 = nullptr, *r2 = nullptr;
        if (sub & 1) tt_DnsExtractRecordsFromMessage_W(b1, (WORD)half, &r1);
        else tt_DnsExtractRecordsFromMessage_UTF8(b1, (WORD)half, &r1);
        if (sub & 2) tt_DnsExtractRecordsFromMessage_W(b2, (WORD)rest, &r2);
        else tt_DnsExtractRecordsFromMessage_UTF8(b2, (WORD)rest, &r2);
        DNS_RECORD_ *d1 = nullptr, *d2 = nullptr;
        (void)tt_DnsRecordSetCompare(r1, r2, &d1, &d2);
        if (d1) { touch_records(d1); tt_DnsRecordListFree(d1, 1); }
        if (d2) { touch_records(d2); tt_DnsRecordListFree(d2, 1); }
        if (r1) tt_DnsRecordListFree(r1, 1);
        if (r2) tt_DnsRecordListFree(r2, 1);
        free(b1);
        free(b2);
        break;
    }
    }

    /* Every DNS_RECORD_ allocated during this iteration must be freed cleanly. */
    if (!dns_list_nodes.empty()) __builtin_trap();
    return 0;
}
