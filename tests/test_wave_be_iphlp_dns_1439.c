/*
 * Wave BE (1439) regression tests for Win11 26100 iphlpapi & dnsapi parity:
 *   1. IcmpSendEcho(..., timeout=0) reliably receives loopback reply (never IP_REQ_TIMED_OUT).
 *   2. GetBestInterfaceEx(AF_INET) rejects 0.x.y.z with ERROR_NETWORK_UNREACHABLE (matching GetBestInterface).
 *   3. GetBestRoute2 validates InterfaceIndex (ERROR_FILE_NOT_FOUND) before SourceAddress when InterfaceLuid == NULL,
 *      while ignoring InterfaceIndex when InterfaceLuid != NULL (and valid SourceAddress overrides InterfaceLuid).
 *   4. GetBestRoute2 attributes own local addresses on non-loopback interfaces to their owning interface (not lo),
 *      and selects global IPv6 source (scope_id == 0) for :: default route rather than link-local.
 *   5. DnsQuery_W reports fixed struct wDataLength for CNAME/MX/SRV (sizeof(DNS_PTR/MX/SRV_DATAW)), while
 *      DnsExtractRecordsFromMessage_UTF8 includes trailing target string bytes (Win11 26100 parity for both).
 *   6. DnsQuery_W resolves the local computer hostname (DnsConfigHostName_W) for A and AAAA locally
 *      (including under DNS_QUERY_NO_WIRE_QUERY, and skipped under DNS_QUERY_WIRE_ONLY).
 *   7. DnsQueryConfig(DnsConfigDnsServers{Unspec,Ipv4,Ipv6}) leaves DNS_ADDR_ARRAY::Family == 0 (Win11 26100).
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>
#include <windns.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

/* ---- 1. IcmpSendEcho timeout=0 ---- */
static void test_icmp_timeout_zero(void)
{
    HANDLE h = IcmpCreateFile();
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    char req[16] = "wave_be_1439_p!";
    BYTE reply[sizeof(ICMP_ECHO_REPLY) + sizeof(req) + 64];
    for (int i = 0; i < 5; i++) {
        memset(reply, 0xcc, sizeof(reply));
        SetLastError(0xdeadbeef);
        DWORD n = IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, (WORD)sizeof(req), NULL, reply, (DWORD)sizeof(reply), 0);
        DWORD gle = GetLastError();
        if (!n && gle == ERROR_ACCESS_DENIED) {
            /* bwrap --unshare-net resets net.ipv4.ping_group_range to 1 0 */
            break;
        }
        CHECK(n == 1 && gle == 0);
        if (n == 1) {
            ICMP_ECHO_REPLY *r = (ICMP_ECHO_REPLY *)reply;
            CHECK(r->Status == IP_SUCCESS && r->DataSize == sizeof(req) && !memcmp(r->Data, req, sizeof(req)));
        }
    }
    CHECK(IcmpCloseHandle(h));
}

/* ---- 2, 3, 4. GetBestInterfaceEx & GetBestRoute2 ---- */
static void test_best_interface_and_route2(void)
{
    /* 2. IPv4 0.x.y.z (non-zero) returns ERROR_NETWORK_UNREACHABLE in both GetBestInterface and GetBestInterfaceEx */
    DWORD idx = 0xdeadbeef;
    DWORD addr_0123 = htonl(0x00010203u);
    CHECK(GetBestInterface(addr_0123, &idx) == ERROR_NETWORK_UNREACHABLE);
    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    sa4.sin_addr.s_addr = addr_0123;
    CHECK(GetBestInterfaceEx((struct sockaddr *)&sa4, &idx) == ERROR_NETWORK_UNREACHABLE);

    /* 3. GetBestRoute2: !luid && invalid index -> ERROR_FILE_NOT_FOUND BEFORE checking SourceAddress */
    SOCKADDR_INET dst4, bad_src4, lo_src4, dst6, bad_src6, lo_src6, best;
    MIB_IPFORWARD_ROW2 fwd;
    memset(&dst4, 0, sizeof(dst4));
    dst4.Ipv4.sin_family = AF_INET;
    dst4.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    memset(&bad_src4, 0, sizeof(bad_src4));
    bad_src4.Ipv4.sin_family = AF_INET;
    bad_src4.Ipv4.sin_addr.s_addr = htonl(0xC6336499u); /* 198.51.100.153, not on host */

    lo_src4 = dst4;

    memset(&fwd, 0xcc, sizeof(fwd));
    memset(&best, 0xcc, sizeof(best));
    CHECK(GetBestRoute2(NULL, 0xdeadbeef, &bad_src4, &dst4, 0, &fwd, &best) == ERROR_FILE_NOT_FOUND);
    CHECK(fwd.InterfaceIndex == 0 && best.si_family == 0);

    memset(&dst6, 0, sizeof(dst6));
    dst6.Ipv6.sin6_family = AF_INET6;
    dst6.Ipv6.sin6_addr.u.Byte[15] = 1; /* ::1 */

    memset(&bad_src6, 0, sizeof(bad_src6));
    bad_src6.Ipv6.sin6_family = AF_INET6;
    bad_src6.Ipv6.sin6_addr.u.Byte[0] = 0xde;
    bad_src6.Ipv6.sin6_addr.u.Byte[1] = 0xad;
    bad_src6.Ipv6.sin6_addr.u.Byte[15] = 0xef;

    lo_src6 = dst6;

    memset(&fwd, 0xcc, sizeof(fwd));
    memset(&best, 0xcc, sizeof(best));
    CHECK(GetBestRoute2(NULL, 0xdeadbeef, &bad_src6, &dst6, 0, &fwd, &best) == ERROR_FILE_NOT_FOUND);
    CHECK(fwd.InterfaceIndex == 0 && best.si_family == 0);

    /* Non-NULL LUID ignores InterfaceIndex; valid SourceAddress overrides bad LUID; NULL source fails with ERROR_NOT_FOUND */
    NET_LUID bad_luid;
    bad_luid.Value = 0xdeadbeefULL;
    CHECK(GetBestRoute2(&bad_luid, 0xdeadbeef, &lo_src4, &dst4, 0, &fwd, &best) == NO_ERROR);
    CHECK(GetBestRoute2(&bad_luid, 0xdeadbeef, &lo_src6, &dst6, 0, &fwd, &best) == NO_ERROR);
    CHECK(GetBestRoute2(&bad_luid, 0xdeadbeef, NULL, &dst4, 0, &fwd, &best) == ERROR_NOT_FOUND);
    CHECK(GetBestRoute2(&bad_luid, 0xdeadbeef, NULL, &dst6, 0, &fwd, &best) == ERROR_NOT_FOUND);

    /* 4a. Own local addresses on every interface resolve to their owning interface (not redirected to lo) */
    PMIB_UNICASTIPADDRESS_TABLE ut = NULL;
    CHECK(GetUnicastIpAddressTable(AF_UNSPEC, &ut) == NO_ERROR && ut != NULL);
    if (ut) {
        for (ULONG i = 0; i < ut->NumEntries; i++) {
            MIB_UNICASTIPADDRESS_ROW *u = &ut->Table[i];
            memset(&fwd, 0xcc, sizeof(fwd));
            memset(&best, 0xcc, sizeof(best));
            DWORD err = GetBestRoute2(NULL, u->InterfaceIndex, NULL, &u->Address, 0, &fwd, &best);
            CHECK(err == NO_ERROR);
            if (err == NO_ERROR) {
                CHECK(fwd.InterfaceIndex == u->InterfaceIndex);
                CHECK(fwd.InterfaceLuid.Value == u->InterfaceLuid.Value);
                MIB_UNICASTIPADDRESS_ROW check_row;
                memset(&check_row, 0, sizeof(check_row));
                check_row.InterfaceIndex = fwd.InterfaceIndex;
                check_row.Address = best;
                CHECK(GetUnicastIpAddressEntry(&check_row) == NO_ERROR);
            }
        }
        FreeMibTable(ut);
    }

    /* 4b. Global IPv6 default route (if reachable): :: selects global source (scope_id == 0), not link-local */
    SOCKADDR_INET g6, unspec6, best_g6, best_u6;
    memset(&g6, 0, sizeof(g6));
    g6.Ipv6.sin6_family = AF_INET6;
    g6.Ipv6.sin6_addr.u.Byte[0] = 0x2e;
    g6.Ipv6.sin6_addr.u.Byte[1] = 0xad;
    g6.Ipv6.sin6_addr.u.Byte[15] = 0x01;
    if (GetBestRoute2(NULL, 0, NULL, &g6, 0, &fwd, &best_g6) == NO_ERROR) {
        DWORD def_idx = fwd.InterfaceIndex;
        memset(&unspec6, 0, sizeof(unspec6));
        unspec6.Ipv6.sin6_family = AF_INET6;
        memset(&fwd, 0xcc, sizeof(fwd));
        memset(&best_u6, 0xcc, sizeof(best_u6));
        CHECK(GetBestRoute2(NULL, 0, NULL, &unspec6, 0, &fwd, &best_u6) == NO_ERROR);
        CHECK(fwd.InterfaceIndex == def_idx);
        CHECK(best_u6.Ipv6.sin6_scope_id == 0);
        CHECK(!memcmp(&best_g6, &best_u6, sizeof(best_u6)));
    }
}

/* ---- 5. Loopback UDP DNS responder for DnsQuery_W wDataLength (CNAME/MX/SRV) ---- */
static SOCKET g_dns_sock = INVALID_SOCKET;
static volatile LONG g_dns_stop;

static size_t enc_qname(BYTE *dst, const char *name)
{
    BYTE *p = dst;
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t len = dot ? (size_t)(dot - name) : strlen(name);
        *p++ = (BYTE)len;
        memcpy(p, name, len);
        p += len;
        name += len + (dot ? 1 : 0);
    }
    *p++ = 0;
    return (size_t)(p - dst);
}

static DWORD WINAPI dns_responder_thread(void *arg)
{
    (void)arg;
    BYTE buf[1024], rep[1024];
    while (!InterlockedCompareExchange(&g_dns_stop, 0, 0)) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(g_dns_sock, &fds);
        struct timeval tv = { 0, 100000 };
        if (select(0, &fds, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in from;
        int fromlen = sizeof(from);
        int n = recvfrom(g_dns_sock, (char *)buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
        if (n < 17) continue;

        /* Decode QNAME */
        char qname[256] = { 0 };
        int pos = 12, qp = 0;
        while (pos < n && buf[pos] != 0) {
            int l = buf[pos++];
            if (pos + l > n || qp + l + 2 >= (int)sizeof(qname)) { pos = n; break; }
            if (qp) qname[qp++] = '.';
            memcpy(qname + qp, buf + pos, (size_t)l);
            qp += l;
            pos += l;
        }
        if (pos + 5 > n) continue;
        pos++; /* NUL label */
        WORD qtype = (WORD)((buf[pos] << 8) | buf[pos + 1]);
        int qend = pos + 4;

        memset(rep, 0, sizeof(rep));
        rep[0] = buf[0]; rep[1] = buf[1];
        rep[2] = 0x81; rep[3] = 0x80; /* QR=1 RD=1 RA=1 RCODE=0 */
        rep[4] = 0; rep[5] = 1;       /* QDCOUNT=1 */
        memcpy(rep + 12, buf + 12, (size_t)(qend - 12));
        BYTE *w = rep + qend;
        WORD ancount = 0;

        if (!_stricmp(qname, "cname-be.example") && qtype == DNS_TYPE_A) {
            BYTE rdata[128];
            size_t rlen = enc_qname(rdata, "target-be.example");
            w += enc_qname(w, "cname-be.example");
            *w++ = 0; *w++ = DNS_TYPE_CNAME; *w++ = 0; *w++ = 1;
            *w++ = 0; *w++ = 0; *w++ = 1; *w++ = 0x2c;
            *w++ = (BYTE)(rlen >> 8); *w++ = (BYTE)rlen;
            memcpy(w, rdata, rlen); w += rlen;

            w += enc_qname(w, "target-be.example");
            *w++ = 0; *w++ = DNS_TYPE_A; *w++ = 0; *w++ = 1;
            *w++ = 0; *w++ = 0; *w++ = 1; *w++ = 0x2c;
            *w++ = 0; *w++ = 4;
            *w++ = 192; *w++ = 0; *w++ = 2; *w++ = 42;
            ancount = 2;
        } else if (!_stricmp(qname, "mx-be.example") && qtype == DNS_TYPE_MX) {
            BYTE rdata[128];
            rdata[0] = 0; rdata[1] = 10;
            size_t rlen = 2 + enc_qname(rdata + 2, "mail-be.example");
            w += enc_qname(w, "mx-be.example");
            *w++ = 0; *w++ = DNS_TYPE_MX; *w++ = 0; *w++ = 1;
            *w++ = 0; *w++ = 0; *w++ = 1; *w++ = 0x2c;
            *w++ = (BYTE)(rlen >> 8); *w++ = (BYTE)rlen;
            memcpy(w, rdata, rlen); w += rlen;
            ancount = 1;
        } else if (!_stricmp(qname, "_svc._tcp.be.example") && qtype == DNS_TYPE_SRV) {
            BYTE rdata[128];
            rdata[0] = 0; rdata[1] = 1; /* priority */
            rdata[2] = 0; rdata[3] = 5; /* weight */
            rdata[4] = 0x01; rdata[5] = 0xbb; /* port 443 */
            size_t rlen = 6 + enc_qname(rdata + 6, "srv-target.example");
            w += enc_qname(w, "_svc._tcp.be.example");
            *w++ = 0; *w++ = DNS_TYPE_SRV; *w++ = 0; *w++ = 1;
            *w++ = 0; *w++ = 0; *w++ = 1; *w++ = 0x2c;
            *w++ = (BYTE)(rlen >> 8); *w++ = (BYTE)rlen;
            memcpy(w, rdata, rlen); w += rlen;
            ancount = 1;
        } else {
            rep[3] = 0x83; /* NXDOMAIN */
        }
        rep[6] = (BYTE)(ancount >> 8); rep[7] = (BYTE)ancount;
        sendto(g_dns_sock, (const char *)rep, (int)(w - rep), 0, (struct sockaddr *)&from, fromlen);
    }
    return 0;
}

static void test_dns_query_and_extract_wdatalength(void)
{
    HMODULE mod = LoadLibraryA("dnsapi.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    typedef DNS_STATUS (WINAPI *fn_extract_utf8)(PDNS_MESSAGE_BUFFER, WORD, PDNS_RECORDA *);
    fn_extract_utf8 pExtract = (fn_extract_utf8)GetProcAddress(mod, "DnsExtractRecordsFromMessage_UTF8");
    CHECK(pExtract != NULL);

    /* 5a. DnsQuery_W over loopback UDP responder: fixed struct wDataLength (no trailing string bytes) */
    g_dns_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(g_dns_sock != INVALID_SOCKET);
    if (g_dns_sock != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(g_dns_sock, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        int slen = sizeof(sa);
        CHECK(getsockname(g_dns_sock, (struct sockaddr *)&sa, &slen) == 0);
        char envval[64];
        snprintf(envval, sizeof(envval), "127.0.0.1:%u", (unsigned)ntohs(sa.sin_port));
        SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", envval);

        InterlockedExchange(&g_dns_stop, 0);
        HANDLE th = CreateThread(NULL, 0, dns_responder_thread, NULL, 0, NULL);
        CHECK(th != NULL);

        DNS_RECORDW *rec = NULL;
        DNS_STATUS st = DnsQuery_W(L"cname-be.example", DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, (PDNS_RECORD *)&rec, NULL);
        CHECK(st == ERROR_SUCCESS && rec != NULL);
        if (st == ERROR_SUCCESS && rec) {
            CHECK(rec->wType == DNS_TYPE_CNAME);
            CHECK(rec->wDataLength == sizeof(DNS_PTR_DATAW));
            CHECK(!wcscmp(rec->Data.CNAME.pNameHost, L"target-be.example"));
            CHECK(rec->pNext != NULL && rec->pNext->wType == DNS_TYPE_A && rec->pNext->wDataLength == sizeof(DNS_A_DATA));
            DnsRecordListFree((PDNS_RECORD)rec, DnsFreeRecordList);
        }

        rec = NULL;
        st = DnsQuery_W(L"mx-be.example", DNS_TYPE_MX, DNS_QUERY_STANDARD, NULL, (PDNS_RECORD *)&rec, NULL);
        CHECK(st == ERROR_SUCCESS && rec != NULL);
        if (st == ERROR_SUCCESS && rec) {
            CHECK(rec->wType == DNS_TYPE_MX);
            CHECK(rec->wDataLength == sizeof(DNS_MX_DATAW));
            CHECK(rec->Data.MX.wPreference == 10 && !wcscmp(rec->Data.MX.pNameExchange, L"mail-be.example"));
            DnsRecordListFree((PDNS_RECORD)rec, DnsFreeRecordList);
        }

        rec = NULL;
        st = DnsQuery_W(L"_svc._tcp.be.example", DNS_TYPE_SRV, DNS_QUERY_STANDARD, NULL, (PDNS_RECORD *)&rec, NULL);
        CHECK(st == ERROR_SUCCESS && rec != NULL);
        if (st == ERROR_SUCCESS && rec) {
            CHECK(rec->wType == DNS_TYPE_SRV);
            CHECK(rec->wDataLength == sizeof(DNS_SRV_DATAW));
            CHECK(rec->Data.SRV.wPriority == 1 && rec->Data.SRV.wWeight == 5 && rec->Data.SRV.wPort == 443);
            CHECK(!wcscmp(rec->Data.SRV.pNameTarget, L"srv-target.example"));
            DnsRecordListFree((PDNS_RECORD)rec, DnsFreeRecordList);
        }

        /* 6. Local hostname resolution works locally (including NO_WIRE_QUERY), skipped on WIRE_ONLY */
        WCHAR host[256] = { 0 };
        DWORD hsz = sizeof(host);
        CHECK(DnsQueryConfig(DnsConfigHostName_W, 0, NULL, NULL, host, &hsz) == ERROR_SUCCESS && host[0] != 0);
        if (host[0]) {
            rec = NULL;
            st = DnsQuery_W(host, DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, (PDNS_RECORD *)&rec, NULL);
            CHECK(st == ERROR_SUCCESS && rec != NULL);
            if (st == ERROR_SUCCESS && rec) {
                CHECK(rec->wType == DNS_TYPE_A && rec->wDataLength == sizeof(DNS_A_DATA));
                CHECK(!_wcsicmp(rec->pName, host) && rec->Data.A.IpAddress != 0);
                DnsRecordListFree((PDNS_RECORD)rec, DnsFreeRecordList);
            }

            rec = NULL;
            st = DnsQuery_W(host, DNS_TYPE_AAAA, DNS_QUERY_NO_WIRE_QUERY, NULL, (PDNS_RECORD *)&rec, NULL);
            CHECK(st == ERROR_SUCCESS && rec != NULL);
            if (st == ERROR_SUCCESS && rec) {
                CHECK(rec->wType == DNS_TYPE_AAAA && rec->wDataLength == sizeof(DNS_AAAA_DATA));
                CHECK(!_wcsicmp(rec->pName, host));
                DnsRecordListFree((PDNS_RECORD)rec, DnsFreeRecordList);
            }

            /* WIRE_ONLY / NO_LOCAL_NAME bypass local hostname synthesis */
            rec = NULL;
            st = DnsQuery_W(host, DNS_TYPE_A, DNS_QUERY_WIRE_ONLY, NULL, (PDNS_RECORD *)&rec, NULL);
            CHECK(st == DNS_ERROR_RCODE_NAME_ERROR && rec == NULL);

            rec = NULL;
            st = DnsQuery_W(host, DNS_TYPE_A, DNS_QUERY_NO_LOCAL_NAME, NULL, (PDNS_RECORD *)&rec, NULL);
            CHECK(st == DNS_ERROR_RCODE_NAME_ERROR && rec == NULL);

            rec = NULL;
            st = DnsQuery_W(host, DNS_TYPE_A, DNS_QUERY_NO_LOCAL_NAME | DNS_QUERY_NO_WIRE_QUERY, NULL, (PDNS_RECORD *)&rec, NULL);
            CHECK(st == DNS_ERROR_RECORD_DOES_NOT_EXIST && rec == NULL);
        }

        InterlockedExchange(&g_dns_stop, 1);
        if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
        closesocket(g_dns_sock);
        g_dns_sock = INVALID_SOCKET;
        SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", NULL);
    }

    /* 5b. DnsExtractRecordsFromMessage_UTF8 includes trailing target string bytes in wDataLength */
    if (pExtract) {
        BYTE msg[256];
        memset(msg, 0, sizeof(msg));
        /* MessageHead (12 bytes): AnswerCount=3 (big-endian in wire msg passed to Extract after host swap:
         * DNS_MESSAGE_BUFFER starts with 12-byte header with host-endian counts in Windows/Wine) */
        DNS_MESSAGE_BUFFER *mb = (DNS_MESSAGE_BUFFER *)msg;
        mb->MessageHead.AnswerCount = 3;
        BYTE *w = (BYTE *)mb->MessageBody;

        /* Record 1: CNAME -> "a.b" */
        BYTE r1[16]; size_t r1l = enc_qname(r1, "a.b");
        w += enc_qname(w, "ex.test");
        *w++ = 0; *w++ = DNS_TYPE_CNAME; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 60;
        *w++ = (BYTE)(r1l >> 8); *w++ = (BYTE)r1l;
        memcpy(w, r1, r1l); w += r1l;

        /* Record 2: MX -> "c.d" */
        BYTE r2[16]; r2[0] = 0; r2[1] = 5; size_t r2l = 2 + enc_qname(r2 + 2, "c.d");
        w += enc_qname(w, "ex.test");
        *w++ = 0; *w++ = DNS_TYPE_MX; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 60;
        *w++ = (BYTE)(r2l >> 8); *w++ = (BYTE)r2l;
        memcpy(w, r2, r2l); w += r2l;

        /* Record 3: SRV -> "s.e" */
        BYTE r3[32]; r3[0] = 0; r3[1] = 1; r3[2] = 0; r3[3] = 2; r3[4] = 0; r3[5] = 80;
        size_t r3l = 6 + enc_qname(r3 + 6, "s.e");
        w += enc_qname(w, "ex.test");
        *w++ = 0; *w++ = DNS_TYPE_SRV; *w++ = 0; *w++ = 1;
        *w++ = 0; *w++ = 0; *w++ = 0; *w++ = 60;
        *w++ = (BYTE)(r3l >> 8); *w++ = (BYTE)r3l;
        memcpy(w, r3, r3l); w += r3l;

        DNS_RECORDA *erec = NULL;
        DNS_STATUS st = pExtract(mb, (WORD)(w - msg), &erec);
        CHECK(st == ERROR_SUCCESS && erec != NULL);
        if (st == ERROR_SUCCESS && erec) {
            DNS_RECORDA *p = erec;
            CHECK(p->wType == DNS_TYPE_CNAME && p->wDataLength == sizeof(DNS_PTR_DATAA) + 4);
            p = p->pNext;
            CHECK(p != NULL && p->wType == DNS_TYPE_MX && p->wDataLength == sizeof(DNS_MX_DATAA) + 4);
            p = p ? p->pNext : NULL;
            CHECK(p != NULL && p->wType == DNS_TYPE_SRV && p->wDataLength == sizeof(DNS_SRV_DATAA) + 4);
            DnsRecordListFree((PDNS_RECORD)erec, DnsFreeRecordList);
        }
    }

    /* 7. DnsQueryConfig(DnsConfigDnsServers{Unspec,Ipv4,Ipv6}): Family == 0 on Win11 26100 */
    {
        struct my_dns_addr { BYTE MaxSa[32]; DWORD DnsAddrUserDword[8]; };
        struct my_dns_addr_array {
            DWORD MaxCount, AddrCount, Tag;
            WORD Family, WordReserved;
            DWORD Flags, MatchFlag, Reserved1, Reserved2;
            struct my_dns_addr AddrArray[1];
        };
        const struct { DNS_CONFIG_TYPE cfg; WORD efam; } cases[3] = {
            { (DNS_CONFIG_TYPE)4144, AF_UNSPEC },
            { (DNS_CONFIG_TYPE)4145, AF_INET },
            { (DNS_CONFIG_TYPE)4146, AF_INET6 },
        };
        for (int i = 0; i < 3; i++) {
            DWORD sz = 0;
            DNS_STATUS st = DnsQueryConfig(cases[i].cfg, 0, NULL, NULL, NULL, &sz);
            if (st == ERROR_SUCCESS && sz > 0) {
                struct my_dns_addr_array *arr = (struct my_dns_addr_array *)calloc(1, sz);
                CHECK(arr != NULL);
                if (arr) {
                    CHECK(DnsQueryConfig(cases[i].cfg, 0, NULL, NULL, arr, &sz) == ERROR_SUCCESS);
                    CHECK(arr->AddrCount >= 1 && arr->AddrCount == arr->MaxCount);
                    CHECK(arr->Family == 0 && arr->Tag == 0 && arr->WordReserved == 0);
                    for (DWORD k = 0; k < arr->AddrCount; k++) {
                        WORD f = *(const WORD *)arr->AddrArray[k].MaxSa;
                        if (cases[i].efam == AF_UNSPEC) CHECK(f == AF_INET || f == AF_INET6);
                        else CHECK(f == cases[i].efam);
                        CHECK(arr->AddrArray[k].DnsAddrUserDword[0] == (f == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6)));
                    }
                    free(arr);
                }
            } else {
                CHECK(st == 9852 /* DNS_ERROR_NO_DNS_SERVERS */);
            }
        }
    }
    /* 8. NSI_IP_NEIGHBOUR_TABLE (AF_INET) entry count matches GetIpNetTable2(AF_INET) */
    {
        HMODULE nsi = LoadLibraryA("nsi.dll");
        CHECK(nsi != NULL);
        if (nsi) {
            typedef DWORD (WINAPI *fn_nsi_alloc)(DWORD, const void *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, DWORD *, DWORD);
            typedef void (WINAPI *fn_nsi_free)(void *, void *, void *, void *);
            fn_nsi_alloc pAlloc = (fn_nsi_alloc)GetProcAddress(nsi, "NsiAllocateAndGetTable");
            fn_nsi_free pFree = (fn_nsi_free)GetProcAddress(nsi, "NsiFreeTable");
            CHECK(pAlloc && pFree);
            if (pAlloc && pFree) {
                /* NPI_MS_IPV4_MODULEID: Length=24, Type=MIT_GUID(1), Guid={eb004a00-9b1a-11d4-9123-0050047759bc} */
                struct { DWORD Length; DWORD Type; GUID Guid; } ipv4_mod = {
                    24, 1, { 0xeb004a00u, 0x9b1au, 0x11d4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
                };
                void *kt = NULL, *dt = NULL;
                DWORD nsi_cnt = 0;
                DWORD err = pAlloc(1, &ipv4_mod, 11 /* NSI_IP_NEIGHBOUR_TABLE */, &kt, 24, NULL, 0, &dt, 16, NULL, 0, &nsi_cnt, 0);
                PMIB_IPNET_TABLE2 nt = NULL;
                DWORD err2 = GetIpNetTable2(AF_INET, &nt);
                CHECK(err == NO_ERROR && err2 == NO_ERROR && nt != NULL);
                if (err == NO_ERROR && err2 == NO_ERROR && nt) {
                    CHECK(nsi_cnt == nt->NumEntries);
                }
                if (nt) FreeMibTable(nt);
                if (err == NO_ERROR) pFree(kt, NULL, dt, NULL);
            }
        }
    }
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    test_icmp_timeout_zero();
    test_best_interface_and_route2();
    test_dns_query_and_extract_wdatalength();
    WSACleanup();
    if (fails) {
        printf("TEST_WAVE_BE_IPHLP_DNS_1439 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_BE_IPHLP_DNS_1439 OK\n");
    return 0;
}
