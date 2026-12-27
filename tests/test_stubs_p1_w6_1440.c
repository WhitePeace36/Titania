/*
 * Regression tests for P1 Unimplemented Stubs Wave 6 + S138-OPEN-5 + S139-OPEN-12:
 *   1. wevtapi.cpp (P1 #18, S138-OPEN-5, S139-OPEN-12):
 *      - EvtQuery rejects L"" and L"   " with ERROR_EVT_INVALID_QUERY (15001) & clears LastError=0 on success
 *      - Recursive-descent XPath filtering in EvtQuery & EvtSubscribe (EventID, Provider/@Name, Level, Task,
 *        TimeCreated, EventData/Data, and/or/not, =/!=/</<=/>/>=)
 *      - EvtIntCreateLocalLogfile + EvtIntWriteXmlEventToLocalLogfile + EvtIntCreateBinXMLFromCustomXML
 *   2. wldap32.cpp (P1 #11):
 *      - ldap_bind/ldap_bind_s SASL/SSPI (LDAP_AUTH_NEGOTIATE/SSPI, LDAP_AUTH_NTLM, LDAP_AUTH_DIGEST)
 *        over loopback mock LDAPv3 server using Titania's SSPI loop + C4 unreadable cred probe safety
 *   3. cfgmgr32_ext.cpp (P1 #20):
 *      - CM_Duplicate_PowerScheme, CM_Import_PowerScheme (powrprof forwarding)
 *      - CM_Move_DevNode (userspace reparenting + cycle rejection + DEVPKEY_Device_Parent)
 *      - CM_Add_Driver_PackageW / CM_Delete_Driver_PackageW (DriverStore INF staging/removal)
 *   4. session.cpp (P1 #32):
 *      - LsaLogonUser (MsV1_0InteractiveLogon & MsV1_0NetworkLogon minting primary token)
 *      - WTSWaitSystemEvent (real condvar wait woken by WTS_EVENT_FLUSH)
 *      - WTSVirtualChannelQuery validation
 *   5. misc.cpp (P1 #33):
 *      - COM IContext/IObjContext property bag (SetProperty/GetProperty/RemoveProperty/EnumContextProps + refcounts)
 *      - DwmSetWindowAttribute(DWMWA_CLOAK) preserving WS_VISIBLE / IsWindowVisible
 *      - Sparse file >16 ranges (24 ranges) FSCTL_QUERY_ALLOCATED_RANGES & FileStandardInfo AllocationSize
 *   6. spawn.cpp (P1 #34):
 *      - Pre-start CONTEXT_XSTATE YMM upper halves persistence across suspended CreateProcess
 *      - >4 nested jobs (6 nested jobs) inherited across CreateProcess to grandchild + innermost job query
 *   7. proclist.cpp (P1 #35):
 *      - >4092 live threads (4120 threads) enumerated via CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifndef CONTEXT_XSTATE
#ifdef _WIN64
#define CONTEXT_XSTATE (0x00100040u)
#else
#define CONTEXT_XSTATE (0x00010040u)
#endif
#endif

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== 1. wevtapi */

static void test_wevtapi(void)
{
    HMODULE hwevt = LoadLibraryA("wevtapi.dll");
    CHECK(hwevt != NULL, "LoadLibrary wevtapi.dll");
    if (!hwevt) return;

    typedef HANDLE (WINAPI *evt_query_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *evt_next_t)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *evt_close_t)(HANDLE);
    typedef BOOL   (WINAPI *evt_clear_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *evt_sub_t)(HANDLE, HANDLE, LPCWSTR, LPCWSTR, HANDLE, void *, void *, DWORD);
    typedef HANDLE (WINAPI *evt_create_local_t)(LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *evt_write_xml_t)(HANDLE, LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *evt_binxml_t)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *);
    typedef BOOL   (WINAPI *evt_render_t)(HANDLE, HANDLE, DWORD, DWORD, void *, DWORD *, DWORD *);

    evt_query_t pQuery = (evt_query_t)(void *)GetProcAddress(hwevt, "EvtQuery");
    evt_next_t  pNext  = (evt_next_t)(void *)GetProcAddress(hwevt, "EvtNext");
    evt_close_t pClose = (evt_close_t)(void *)GetProcAddress(hwevt, "EvtClose");
    evt_clear_t pClear = (evt_clear_t)(void *)GetProcAddress(hwevt, "EvtClearLog");
    evt_sub_t   pSub   = (evt_sub_t)(void *)GetProcAddress(hwevt, "EvtSubscribe");
    evt_create_local_t pCreateLocal = (evt_create_local_t)(void *)GetProcAddress(hwevt, "EvtIntCreateLocalLogfile");
    evt_write_xml_t pWriteXml = (evt_write_xml_t)(void *)GetProcAddress(hwevt, "EvtIntWriteXmlEventToLocalLogfile");
    evt_binxml_t pBinXml = (evt_binxml_t)(void *)GetProcAddress(hwevt, "EvtIntCreateBinXMLFromCustomXML");
    evt_render_t pRender = (evt_render_t)(void *)GetProcAddress(hwevt, "EvtRender");
    CHECK(pQuery && pNext && pClose && pClear && pSub && pCreateLocal && pWriteXml && pBinXml && pRender, "wevtapi exports");
    if (!pQuery || !pNext || !pClose) return;

    /* S138-OPEN-5 & S139-OPEN-12: empty & whitespace-only query -> 15001; success clears LastError=0 */
    SetLastError(0x1337);
    HANDLE hq = pQuery(NULL, L"Application", L"", 1 /* EvtQueryChannelPath */);
    CHECK(hq == NULL && GetLastError() == 15001u, "EvtQuery(L\"\") got h=%p gle=%lu (want NULL/15001)", hq, (unsigned long)GetLastError());
    if (hq) pClose(hq);

    SetLastError(0x1337);
    hq = pQuery(NULL, L"Application", L"   \t ", 1);
    CHECK(hq == NULL && GetLastError() == 15001u, "EvtQuery(L\"   \") got h=%p gle=%lu (want NULL/15001)", hq, (unsigned long)GetLastError());
    if (hq) pClose(hq);

    SetLastError(0x1337);
    hq = pQuery(NULL, L"Application", NULL, 1);
    CHECK(hq != NULL && GetLastError() == 0u, "EvtQuery(NULL) clears LastError (h=%p gle=%lu)", hq, (unsigned long)GetLastError());
    if (hq) pClose(hq);

    SetLastError(0x1337);
    hq = pQuery(NULL, L"Application", L"*", 1);
    CHECK(hq != NULL && GetLastError() == 0u, "EvtQuery(L\"*\") clears LastError (h=%p gle=%lu)", hq, (unsigned long)GetLastError());
    if (hq) pClose(hq);

    /* XPath predicate filtering on real classic channel records */
    const WCHAR *chan = L"Application";
    const WCHAR *prov = L"TTXPathW6";
    pClear(NULL, chan, NULL, 0);
    HANDLE hes = RegisterEventSourceW(NULL, prov);
    CHECK(hes != NULL, "RegisterEventSourceW");
    if (hes) {
        LPCWSTR s1[1] = { L"alpha_match" };
        LPCWSTR s2[1] = { L"beta_item" };
        LPCWSTR s3[1] = { L"gamma_item" };
        LPCWSTR s4[1] = { L"delta_item" };
        /* Event 1: EventID=4624, Error (Level=2), Task=7 */
        CHECK(ReportEventW(hes, EVENTLOG_ERROR_TYPE, 7, 4624, NULL, 1, 0, s1, NULL), "ReportEvent 1");
        /* Event 2: EventID=4624, Info (Level=4), Task=3 */
        CHECK(ReportEventW(hes, EVENTLOG_INFORMATION_TYPE, 3, 4624, NULL, 1, 0, s2, NULL), "ReportEvent 2");
        /* Event 3: EventID=4625, Warning (Level=3), Task=7 */
        CHECK(ReportEventW(hes, EVENTLOG_WARNING_TYPE, 7, 4625, NULL, 1, 0, s3, NULL), "ReportEvent 3");
        /* Event 4: EventID=9001, Info (Level=4), Task=1 */
        CHECK(ReportEventW(hes, EVENTLOG_INFORMATION_TYPE, 1, 9001, NULL, 1, 0, s4, NULL), "ReportEvent 4");
        DeregisterEventSource(hes);

        struct { const WCHAR *xpath; DWORD want; const char *label; } cases[] = {
            { L"*[System[Provider[@Name='TTXPathW6']]]", 4, "all from TTXPathW6" },
            { L"*[System[(EventID=4624) and (Level<=3)]]", 1, "EventID=4624 and Level<=3" },
            { L"*[System[(EventID=4624) or (EventID=4625)]]", 3, "EventID=4624 or 4625" },
            { L"*[System[Provider[@Name='TTXPathW6'] and not(EventID=4624)]]", 2, "not(EventID=4624)" },
            { L"*[System[Provider[@Name='TTXPathW6'] and (EventID!=4624) and (Task>=7)]]", 1, "EventID!=4624 and Task>=7" },
            { L"*[System[Provider[@Name='TTXPathW6'] and (Task=7)]]", 2, "Provider/@Name and Task=7" },
            { L"*[System[Provider[@Name='OtherProv']]]", 0, "Provider mismatch" },
            { L"*[System[Provider[@Name='TTXPathW6'] and TimeCreated[@SystemTime>='2000-01-01T00:00:00.000Z']]]", 4, "TimeCreated >= 2000" },
            { L"*[System[TimeCreated[@SystemTime<'2000-01-01T00:00:00.000Z']]]", 0, "TimeCreated < 2000" },
            { L"*[EventData[Data='alpha_match']]", 1, "EventData/Data match" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            HANDLE q = pQuery(NULL, chan, cases[i].xpath, 1 /* EvtQueryChannelPath */ | 0x100 /* Forward */);
            CHECK(q != NULL, "EvtQuery %s gle=%lu", cases[i].label, (unsigned long)GetLastError());
            if (q) {
                HANDLE evs[8] = {0};
                DWORD got = 0;
                BOOL ok = pNext(q, 8, evs, 0, 0, &got);
                if (cases[i].want == 0) {
                    CHECK(!ok && got == 0 && GetLastError() == ERROR_NO_MORE_ITEMS,
                          "XPath %s: got=%lu (want 0)", cases[i].label, (unsigned long)got);
                } else {
                    CHECK(ok && got == cases[i].want,
                          "XPath %s: got=%lu (want %lu)", cases[i].label, (unsigned long)got, (unsigned long)cases[i].want);
                }
                for (DWORD k = 0; k < got; k++) pClose(evs[k]);
                pClose(q);
            }
        }

        /* Finding #5: <QueryList> XML-escaped &lt;= operator */
        HANDLE qql = pQuery(NULL, chan,
                            L"<QueryList><Query Id='0'><Select Path='Application'>"
                            L"*[System[Provider[@Name='TTXPathW6'] and Level &lt;= 2]]"
                            L"</Select></Query></QueryList>",
                            1 /* EvtQueryChannelPath */);
        CHECK(qql != NULL, "EvtQuery <QueryList> &lt;= gle=%lu", (unsigned long)GetLastError());
        if (qql) {
            HANDLE evs[8] = {0};
            DWORD got = 0;
            CHECK(pNext(qql, 8, evs, 0, 0, &got) && got == 1, "<QueryList> &lt;= got=%lu (want 1)", (unsigned long)got);
            for (DWORD k = 0; k < got; k++) pClose(evs[k]);
            pClose(qql);
        }

        /* Finding #6: EvtIntWriteXmlEventToLocalLogfile rejects non-file handle (channel query/log) */
        typedef HANDLE (WINAPI *evt_open_log_t)(HANDLE, LPCWSTR, DWORD);
        evt_open_log_t pOpenLog = (evt_open_log_t)(void *)GetProcAddress(hwevt, "EvtOpenLog");
        if (pOpenLog) {
            HANDLE hch = pOpenLog(NULL, chan, 1 /* EvtOpenChannelPath */);
            if (hch) {
                const WCHAR *min_ev = L"<Event><System><EventID>1</EventID></System></Event>";
                SetLastError(0);
                CHECK(!pWriteXml(hch, min_ev, 0) && GetLastError() == ERROR_INVALID_HANDLE,
                      "EvtIntWriteXmlEventToLocalLogfile rejects channel handle gle=%lu", (unsigned long)GetLastError());
                pClose(hch);
            }
        }

        /* EvtSubscribe with XPath predicate & StartAtOldestRecord */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE sub = pSub(NULL, ev, chan, L"*[System[(EventID=4625)]]", NULL, NULL, NULL, 2 /* EvtSubscribeStartAtOldestRecord */);
        CHECK(sub != NULL, "EvtSubscribe XPath gle=%lu", (unsigned long)GetLastError());
        if (sub) {
            CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "EvtSubscribe signaled for matching event");
            HANDLE evs[4] = {0};
            DWORD got = 0;
            CHECK(pNext(sub, 4, evs, 0, 0, &got) && got == 1, "EvtSubscribe EvtNext got=%lu (want 1)", (unsigned long)got);
            for (DWORD k = 0; k < got; k++) pClose(evs[k]);
            pClose(sub);
        }
        CloseHandle(ev);
        pClear(NULL, chan, NULL, 0);
    }

    /* EvtIntCreateLocalLogfile + EvtIntWriteXmlEventToLocalLogfile + EvtQuery file */
    WCHAR tmp_dir[MAX_PATH], evtx_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(evtx_path, L"%stt_p1w6_%lu.evtx", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(evtx_path);
    HANDLE hlf = pCreateLocal(evtx_path, 0);
    CHECK(hlf != NULL, "EvtIntCreateLocalLogfile gle=%lu", (unsigned long)GetLastError());
    if (hlf) {
        /* Finding #5: XML-escaped entities in EventData round-trip through local .evtx */
        const WCHAR *xml_ev =
            L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            L"<System><Provider Name='LocalProv'/><EventID>777</EventID><Level>2</Level><Task>5</Task></System>"
            L"<EventData><Data Name='User'>Alice&amp;Bob&lt;1&gt;</Data></EventData></Event>";
        CHECK(pWriteXml(hlf, xml_ev, 0), "EvtIntWriteXmlEventToLocalLogfile");
        pClose(hlf);

        HANDLE fq = pQuery(NULL, evtx_path, L"*[System[(EventID=777)] and EventData[Data[@Name='User']='Alice&Bob<1>']]", 2 /* EvtQueryFilePath */);
        CHECK(fq != NULL, "EvtQuery local evtx gle=%lu", (unsigned long)GetLastError());
        if (fq) {
            HANDLE evs[4] = {0};
            DWORD got = 0;
            CHECK(pNext(fq, 4, evs, 0, 0, &got) && got == 1, "EvtQuery local evtx EvtNext got=%lu", (unsigned long)got);
            for (DWORD k = 0; k < got; k++) pClose(evs[k]);
            pClose(fq);
        }
    }
    DeleteFileW(evtx_path);

    /* EvtIntCreateBinXMLFromCustomXML (+ Finding #13 mismatched tag rejection & multiline attr) */
    DWORD b_used = 0;
    const WCHAR *bad_xml = L"<Event><System></Wrong></Event>";
    SetLastError(0);
    CHECK(!pBinXml(bad_xml, 0, 0, NULL, &b_used) && GetLastError() == 15008 /* ERROR_EVT_MALFORMED_XML_TEXT */,
          "EvtIntCreateBinXMLFromCustomXML rejects mismatched tag gle=%lu", (unsigned long)GetLastError());
    const WCHAR *custom_xml = L"<Event\r\n  xmlns\n  ='http://x'><System><EventID>42</EventID></System><EventData><Data Name='k'>v</Data></EventData></Event>";
    b_used = 0;
    CHECK(!pBinXml(custom_xml, 0, 0, NULL, &b_used) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && b_used >= 16,
          "EvtIntCreateBinXMLFromCustomXML size query used=%lu gle=%lu", (unsigned long)b_used, (unsigned long)GetLastError());
    if (b_used > 0 && b_used < 65536) {
        BYTE *b = (BYTE *)calloc(1, b_used);
        DWORD b_used2 = 0;
        CHECK(pBinXml(custom_xml, 0, b_used, b, &b_used2) && b_used2 == b_used &&
              b[0] == 0x0F && b[1] == 0x01 && b[2] == 0x01 && b[3] == 0x00,
              "EvtIntCreateBinXMLFromCustomXML encode used=%lu hdr=%02x%02x%02x%02x",
              (unsigned long)b_used2, b[0], b[1], b[2], b[3]);
        free(b);
    }
}

/* ================================================================== 2. wldap32 SASL/SSPI */

typedef struct {
    SOCKET lsock;
    USHORT port;
    HANDLE ready_ev;
    int bind_legs;
    char seen_mech[64];
} MockLdapSasl;

static int recv_exact(SOCKET s, BYTE *buf, int n)
{
    int got = 0;
    while (got < n) {
        int r = recv(s, (char *)buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return got;
}

static int read_ldap_msg(SOCKET s, BYTE *buf, int cap)
{
    if (recv_exact(s, buf, 2) < 0 || buf[0] != 0x30) return -1;
    int pos = 2, len = 0;
    if ((buf[1] & 0x80) == 0) {
        len = buf[1];
    } else {
        int nl = buf[1] & 0x7F;
        if (nl <= 0 || nl > 3 || pos + nl > cap) return -1;
        if (recv_exact(s, buf + pos, nl) < 0) return -1;
        for (int i = 0; i < nl; i++) len = (len << 8) | buf[pos + i];
        pos += nl;
    }
    if (pos + len > cap) return -1;
    if (recv_exact(s, buf + pos, len) < 0) return -1;
    return pos + len;
}

static int parse_ber_len(const BYTE *b, int n, int *pos)
{
    if (*pos >= n) return -1;
    BYTE lb = b[(*pos)++];
    if ((lb & 0x80) == 0) return lb;
    int nl = lb & 0x7F;
    if (nl <= 0 || nl > 3 || *pos + nl > n) return -1;
    int len = 0;
    for (int i = 0; i < nl; i++) len = (len << 8) | b[(*pos)++];
    return len;
}

static void send_bind_resp(SOCKET s, int msgid, BYTE result_code, const BYTE *srv_cred, int srv_cred_len)
{
    BYTE body[512];
    int bp = 0;
    body[bp++] = 0x0A; body[bp++] = 0x01; body[bp++] = result_code;
    body[bp++] = 0x04; body[bp++] = 0x00; /* matchedDN */
    body[bp++] = 0x04; body[bp++] = 0x00; /* diagnosticMessage */
    if (srv_cred && srv_cred_len > 0) {
        body[bp++] = 0x87; /* serverSaslCreds [7] */
        if (srv_cred_len < 128) {
            body[bp++] = (BYTE)srv_cred_len;
        } else {
            body[bp++] = 0x81; body[bp++] = (BYTE)srv_cred_len;
        }
        memcpy(body + bp, srv_cred, (size_t)srv_cred_len);
        bp += srv_cred_len;
    }
    BYTE msg[600];
    int mp = 0;
    /* Inner payload: msgid + BindResponse(0x61) */
    BYTE inner[560];
    int ip = 0;
    inner[ip++] = 0x02; inner[ip++] = 0x01; inner[ip++] = (BYTE)msgid;
    inner[ip++] = 0x61;
    if (bp < 128) inner[ip++] = (BYTE)bp;
    else { inner[ip++] = 0x81; inner[ip++] = (BYTE)bp; }
    memcpy(inner + ip, body, (size_t)bp);
    ip += bp;

    msg[mp++] = 0x30;
    if (ip < 128) msg[mp++] = (BYTE)ip;
    else { msg[mp++] = 0x81; msg[mp++] = (BYTE)ip; }
    memcpy(msg + mp, inner, (size_t)ip);
    mp += ip;
    send(s, (const char *)msg, mp, 0);
}

static DWORD WINAPI mock_ldap_sasl_thread(void *arg)
{
    MockLdapSasl *st = (MockLdapSasl *)arg;
    SetEvent(st->ready_ev);

    /* Minimal valid NTLMSSP Type-2 Challenge (56 bytes) */
    static const BYTE kNtlmType2[56] = {
        'N','T','L','M','S','S','P',0,
        2,0,0,0,          /* Type 2 */
        0,0,0,0, 56,0,0,0,/* TargetName empty */
        0x05,0x82,0x08,0x00, /* Flags: UNICODE | NTLM | EXTENDED_SESSIONSECURITY | TARGET_TYPE_SERVER */
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88, /* ServerChallenge */
        0,0,0,0,0,0,0,0,  /* Reserved */
        0,0,0,0, 56,0,0,0,/* TargetInfo empty */
        10,0,0,0,0,0,0,15 /* Version */
    };

    for (int conn = 0; conn < 3; conn++) {
        SOCKET c = accept(st->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        DWORD tv = 3000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
        int leg = 0;
        for (;;) {
            BYTE buf[4096];
            int n = read_ldap_msg(c, buf, (int)sizeof buf);
            if (n <= 0) break;
            int pos = 1;
            (void)parse_ber_len(buf, n, &pos);
            if (pos >= n || buf[pos++] != 0x02) break;
            int idlen = parse_ber_len(buf, n, &pos);
            if (idlen <= 0 || pos + idlen > n) break;
            int msgid = buf[pos + idlen - 1];
            pos += idlen;
            if (pos >= n) break;
            BYTE op = buf[pos++];
            int oplen = parse_ber_len(buf, n, &pos);
            if (op == 0x42) break; /* Unbind */
            if (op != 0x60 || oplen < 0) break; /* BindRequest */
            /* Skip version (0x02) and name (0x04) */
            if (pos < n && buf[pos] == 0x02) { pos++; int l = parse_ber_len(buf, n, &pos); pos += l; }
            if (pos < n && buf[pos] == 0x04) { pos++; int l = parse_ber_len(buf, n, &pos); pos += l; }
            if (pos < n && buf[pos] == 0xA3) {
                pos++;
                (void)parse_ber_len(buf, n, &pos);
                if (pos < n && buf[pos] == 0x04) {
                    pos++;
                    int ml = parse_ber_len(buf, n, &pos);
                    if (ml > 0 && ml < (int)sizeof(st->seen_mech) && pos + ml <= n) {
                        memcpy(st->seen_mech, buf + pos, (size_t)ml);
                        st->seen_mech[ml] = '\0';
                    }
                }
                st->bind_legs++;
                if (leg == 0) {
                    leg++;
                    send_bind_resp(c, msgid, 0x0E /* LDAP_SASL_BIND_IN_PROGRESS */, kNtlmType2, sizeof kNtlmType2);
                } else {
                    send_bind_resp(c, msgid, 0x00 /* LDAP_SUCCESS */, NULL, 0);
                }
            } else {
                send_bind_resp(c, msgid, 0x07, NULL, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static void test_wldap32_sasl(void)
{
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    HMODULE hld = LoadLibraryA("wldap32.dll");
    CHECK(hws && hld, "LoadLibrary ws2_32 + wldap32");
    if (!hws || !hld) return;

    typedef void *(__cdecl *ldap_initA_t)(const char *, ULONG);
    typedef ULONG (__cdecl *ldap_bind_sA_t)(void *, char *, char *, ULONG);
    typedef ULONG (__cdecl *ldap_bind_sW_t)(void *, WCHAR *, WCHAR *, ULONG);
    typedef ULONG (__cdecl *ldap_bindA_t)(void *, char *, char *, ULONG);
    typedef ULONG (__cdecl *ldap_result_t)(void *, ULONG, ULONG, void *, void **);
    typedef ULONG (__cdecl *ldap_msgfree_t)(void *);
    typedef ULONG (__cdecl *ldap_unbind_s_t)(void *);
    typedef ULONG (__cdecl *ldap_gle_t)(void);
    ldap_initA_t   pInitA  = (ldap_initA_t)(void *)GetProcAddress(hld, "ldap_initA");
    ldap_bind_sA_t pBindSA = (ldap_bind_sA_t)(void *)GetProcAddress(hld, "ldap_bind_sA");
    ldap_bind_sW_t pBindSW = (ldap_bind_sW_t)(void *)GetProcAddress(hld, "ldap_bind_sW");
    ldap_bindA_t   pBindA  = (ldap_bindA_t)(void *)GetProcAddress(hld, "ldap_bindA");
    ldap_result_t  pResult = (ldap_result_t)(void *)GetProcAddress(hld, "ldap_result");
    ldap_msgfree_t pMsgFree = (ldap_msgfree_t)(void *)GetProcAddress(hld, "ldap_msgfree");
    ldap_unbind_s_t pUnbind = (ldap_unbind_s_t)(void *)GetProcAddress(hld, "ldap_unbind_s");
    ldap_gle_t     pGle    = (ldap_gle_t)(void *)GetProcAddress(hld, "LdapGetLastError");
    CHECK(pInitA && pBindSA && pBindSW && pBindA && pResult && pMsgFree && pUnbind && pGle, "wldap32 exports");
    if (!pInitA || !pBindSA || !pBindSW || !pBindA || !pResult || !pMsgFree || !pUnbind || !pGle) return;

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "mock ldap bind/listen");
    int slen = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &slen);

    MockLdapSasl st;
    memset(&st, 0, sizeof st);
    st.lsock = ls;
    st.port = ntohs(sa.sin_port);
    st.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, mock_ldap_sasl_thread, &st, 0, NULL);
    WaitForSingleObject(st.ready_ev, 2000);

    /* 1. Sync NTLM SASL bind with explicit SEC_WINNT_AUTH_IDENTITY_W */
    struct {
        USHORT *User; ULONG UserLength;
        USHORT *Domain; ULONG DomainLength;
        USHORT *Password; ULONG PasswordLength;
        ULONG Flags;
    } idw = {
        (USHORT *)L"alice", 5,
        (USHORT *)L"WORKGROUP", 9,
        (USHORT *)L"Secret123!", 10,
        2 /* SEC_WINNT_AUTH_IDENTITY_UNICODE */
    };
    void *ld1 = pInitA("127.0.0.1", st.port);
    CHECK(ld1 != NULL, "ldap_initA 1");
    if (ld1) {
        ULONG rc = pBindSW(ld1, L"cn=alice,dc=test", (WCHAR *)&idw, 0x1086 /* LDAP_AUTH_NTLM */);
        CHECK(rc == 0, "ldap_bind_sW(LDAP_AUTH_NTLM) rc=%lu (want 0)", (unsigned long)rc);
        CHECK(strcmp(st.seen_mech, "NTLM") == 0, "NTLM mech=%s", st.seen_mech);
        pUnbind(ld1);
    }

    /* 2. Sync NEGOTIATE/SSPI SASL bind with explicit SEC_WINNT_AUTH_IDENTITY_A */
    struct {
        unsigned char *User; ULONG UserLength;
        unsigned char *Domain; ULONG DomainLength;
        unsigned char *Password; ULONG PasswordLength;
        ULONG Flags;
    } ida = {
        (unsigned char *)"alice", 5,
        (unsigned char *)"WORKGROUP", 9,
        (unsigned char *)"Secret123!", 10,
        1 /* SEC_WINNT_AUTH_IDENTITY_ANSI */
    };
    void *ld2 = pInitA("127.0.0.1", st.port);
    CHECK(ld2 != NULL, "ldap_initA 2");
    if (ld2) {
        ULONG rc = pBindSA(ld2, NULL, (char *)&ida, 0x0486 /* LDAP_AUTH_NEGOTIATE / LDAP_AUTH_SSPI */);
        CHECK(rc == 0, "ldap_bind_sA(LDAP_AUTH_NEGOTIATE) rc=%lu (want 0)", (unsigned long)rc);
        CHECK(strcmp(st.seen_mech, "GSS-SPNEGO") == 0, "NEGOTIATE mech=%s", st.seen_mech);
        pUnbind(ld2);
    }

    /* 3. Async NTLM bind + C4 unreadable cred & unknown method checks */
    void *ld3 = pInitA("127.0.0.1", st.port);
    CHECK(ld3 != NULL, "ldap_initA 3");
    if (ld3) {
        ULONG bad1 = pBindSA(ld3, "cn=u", (char *)(ULONG_PTR)0x1234, 0x0486 /* LDAP_AUTH_NEGOTIATE */);
        CHECK(bad1 == 0x59 /* LDAP_PARAM_ERROR */, "unreadable cred NEGOTIATE rc=0x%lx", (unsigned long)bad1);
        ULONG bad2 = pBindSA(ld3, "cn=u", (char *)(ULONG_PTR)0x1234, 0x9999);
        CHECK(bad2 == 0x07 /* LDAP_AUTH_METHOD_NOT_SUPPORTED */, "unknown method rc=0x%lx", (unsigned long)bad2);
        ULONG mid = pBindA(ld3, NULL, NULL, 0x1086 /* LDAP_AUTH_NTLM */);
        CHECK(mid != ~0u, "async ldap_bindA(LDAP_AUTH_NTLM) mid=%lu gle=0x%lx", (unsigned long)mid, (unsigned long)pGle());
        if (mid != ~0u) {
            struct { LONG tv_sec; LONG tv_usec; } tv = { 3, 0 };
            void *res = NULL;
            ULONG rtype = pResult(ld3, mid, 1, &tv, &res);
            CHECK(rtype == 0x61 /* LDAP_RES_BIND */ && res != NULL, "async bind ldap_result rtype=0x%lx", (unsigned long)rtype);
            if (res) pMsgFree(res);
        }
        pUnbind(ld3);
    }

    closesocket(ls);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(st.ready_ev);
    CHECK(st.bind_legs >= 5, "mock LDAP saw >=5 SASL legs (got %d)", st.bind_legs);
}

/* ================================================================== 3. cfgmgr32_ext */

static void test_cfgmgr32(void)
{
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hcm != NULL, "LoadLibrary cfgmgr32.dll");
    if (!hcm) return;

    typedef DWORD (WINAPI *cm_dup_pwr_t)(const GUID *, GUID **, void *);
    typedef DWORD (WINAPI *cm_imp_pwr_t)(LPCWSTR, GUID **, void *);
    typedef DWORD (WINAPI *cm_loc_t)(DWORD *, LPCWSTR, ULONG);
    typedef DWORD (WINAPI *cm_cre_t)(DWORD *, LPCWSTR, DWORD, ULONG);
    typedef DWORD (WINAPI *cm_move_t)(DWORD, DWORD, ULONG);
    typedef DWORD (WINAPI *cm_getprop_t)(DWORD, const void *, ULONG *, BYTE *, ULONG *, ULONG);
    typedef DWORD (WINAPI *cm_add_drv_t)(LPCWSTR, LPCWSTR, LPCWSTR, ULONG, void *, void *, void *, void *, void *, void *);
    typedef DWORD (WINAPI *cm_del_drv_t)(LPCWSTR, LPCWSTR, ULONG, void *, void *, void *);

    cm_dup_pwr_t pDupPwr = (cm_dup_pwr_t)(void *)GetProcAddress(hcm, "CM_Duplicate_PowerScheme");
    cm_imp_pwr_t pImpPwr = (cm_imp_pwr_t)(void *)GetProcAddress(hcm, "CM_Import_PowerScheme");
    cm_loc_t     pLoc    = (cm_loc_t)(void *)GetProcAddress(hcm, "CM_Locate_DevNodeW");
    cm_cre_t     pCre    = (cm_cre_t)(void *)GetProcAddress(hcm, "CM_Create_DevNodeW");
    cm_move_t    pMove   = (cm_move_t)(void *)GetProcAddress(hcm, "CM_Move_DevNode");
    cm_getprop_t pGetProp = (cm_getprop_t)(void *)GetProcAddress(hcm, "CM_Get_DevNode_PropertyW");
    cm_add_drv_t pAddDrv = (cm_add_drv_t)(void *)GetProcAddress(hcm, "CM_Add_Driver_PackageW");
    cm_del_drv_t pDelDrv = (cm_del_drv_t)(void *)GetProcAddress(hcm, "CM_Delete_Driver_PackageW");
    CHECK(pDupPwr && pImpPwr && pLoc && pCre && pMove && pGetProp && pAddDrv && pDelDrv, "cfgmgr32 exports");
    if (!pDupPwr || !pImpPwr || !pLoc || !pCre || !pMove || !pGetProp || !pAddDrv || !pDelDrv) return;

    /* Power scheme duplicate & import */
    static const GUID kBalanced = { 0x381b4222u, 0xf694u, 0x41f0u, { 0x96u, 0x85u, 0xffu, 0x5bu, 0xb2u, 0x60u, 0xdfu, 0x2eu } };
    GUID *dup_g = NULL;
    DWORD rc = pDupPwr(&kBalanced, &dup_g, NULL);
    CHECK(rc == ERROR_SUCCESS && dup_g != NULL && memcmp(dup_g, &kBalanced, sizeof(GUID)) != 0,
          "CM_Duplicate_PowerScheme rc=%lu ptr=%p", (unsigned long)rc, dup_g);
    if (dup_g) LocalFree(dup_g);

    GUID *imp_g = NULL;
    rc = pImpPwr(L"C:\\Windows\\Temp\\scheme_p1w6.pow", &imp_g, NULL);
    CHECK(rc == ERROR_SUCCESS && imp_g != NULL, "CM_Import_PowerScheme rc=%lu ptr=%p", (unsigned long)rc, imp_g);
    if (imp_g) LocalFree(imp_g);

    /* CM_Move_DevNode reparenting + cycle rejection + DEVPKEY_Device_Parent */
    DWORD root = 0, dn_a = 0, dn_b = 0;
    CHECK(pLoc(&root, NULL, 0) == 0 && root != 0, "CM_Locate_DevNodeW root");
    WCHAR id_a[64], id_b[64];
    wsprintfW(id_a, L"ROOT\\TTP1W6A\\%04lu", (unsigned long)(GetCurrentProcessId() % 9999));
    wsprintfW(id_b, L"ROOT\\TTP1W6B\\%04lu", (unsigned long)(GetCurrentProcessId() % 9999));
    CHECK(pCre(&dn_a, id_a, root, 0) == 0 && dn_a != 0, "CM_Create_DevNodeW A");
    CHECK(pCre(&dn_b, id_b, root, 0) == 0 && dn_b != 0, "CM_Create_DevNodeW B");
    CHECK(pMove(dn_a, dn_a, 0) != 0, "CM_Move_DevNode self rejected");
    CHECK(pMove(dn_a, dn_b, 0) == 0, "CM_Move_DevNode A->B");
    CHECK(pMove(dn_b, dn_a, 0) != 0, "CM_Move_DevNode cycle B->A rejected");

    typedef struct { GUID fmtid; ULONG pid; } DEVPROPKEY_T;
    typedef struct { DEVPROPKEY_T Key; ULONG Store; LPCWSTR LocaleName; } DEVPROPCOMPKEY_T;
    typedef struct { DEVPROPCOMPKEY_T CompKey; ULONG Type; ULONG BufferSize; void *Buffer; } DEVPROPERTY_T;
    typedef HRESULT (WINAPI *dev_get_props_t)(ULONG, LPCWSTR, ULONG, ULONG, const DEVPROPCOMPKEY_T *, ULONG *, const DEVPROPERTY_T **);
    typedef void    (WINAPI *dev_free_props_t)(ULONG, const DEVPROPERTY_T *);
    dev_get_props_t pDevGetProps = (dev_get_props_t)(void *)GetProcAddress(hcm, "DevGetObjectProperties");
    dev_free_props_t pDevFreeProps = (dev_free_props_t)(void *)GetProcAddress(hcm, "DevFreeObjectProperties");
    CHECK(pDevGetProps && pDevFreeProps, "DevGetObjectProperties exports");
    if (pDevGetProps && pDevFreeProps) {
        DEVPROPCOMPKEY_T ck;
        memset(&ck, 0, sizeof ck);
        ck.Key.fmtid = (GUID){ 0x4340a6c5u, 0x93fau, 0x4706u, { 0x97u, 0x2cu, 0x7bu, 0x64u, 0x80u, 0x08u, 0xa5u, 0xa7u } };
        ck.Key.pid = 8;
        ULONG pcnt = 0;
        const DEVPROPERTY_T *props = NULL;
        HRESULT hr = pDevGetProps(3 /* DevObjectTypeDevice */, id_a, 0, 1, &ck, &pcnt, &props);
        CHECK(hr == S_OK && pcnt == 1 && props && props[0].Buffer && _wcsicmp((const WCHAR *)props[0].Buffer, id_b) == 0,
              "DevGetObjectProperties(DEVPKEY_Device_Parent) after move hr=0x%08lx cnt=%lu got=%ls want=%ls",
              (unsigned long)hr, (unsigned long)pcnt,
              (props && pcnt && props[0].Buffer) ? (const WCHAR *)props[0].Buffer : L"(null)", id_b);
        if (props) pDevFreeProps(pcnt, props);
    }

    /* CM_Add_Driver_PackageW & CM_Delete_Driver_PackageW */
    WCHAR tmp_dir[MAX_PATH], inf_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(inf_path, L"%stt_p1w6_%lu.inf", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp inf");
    if (hf != INVALID_HANDLE_VALUE) {
        static const char kInf[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=System\r\n";
        DWORD wr = 0;
        WriteFile(hf, kInf, (DWORD)(sizeof(kInf) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    DWORD arc = pAddDrv(inf_path, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(arc == 0, "CM_Add_Driver_PackageW rc=%lu", (unsigned long)arc);
    DWORD drc = pDelDrv(inf_path, NULL, 0, NULL, NULL, NULL);
    CHECK(drc == 0, "CM_Delete_Driver_PackageW rc=%lu", (unsigned long)drc);
    DWORD drc2 = pDelDrv(inf_path, NULL, 0, NULL, NULL, NULL);
    CHECK(drc2 != 0, "CM_Delete_Driver_PackageW second delete fails rc=%lu", (unsigned long)drc2);

    /* Finding #4: CM_Delete_Driver_PackageW must NOT delete files outside real prefix DriverStore\FileRepository */
    WCHAR fake_ds[MAX_PATH], fake_repo[MAX_PATH], fake_pkg[MAX_PATH], fake_inf[MAX_PATH];
    wsprintfW(fake_ds, L"%sDriverStore", tmp_dir);
    wsprintfW(fake_repo, L"%sDriverStore\\FileRepository", tmp_dir);
    wsprintfW(fake_pkg, L"%sDriverStore\\FileRepository\\decoy_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(fake_inf, L"%s\\decoy.inf", fake_pkg);
    CreateDirectoryW(fake_ds, NULL);
    CreateDirectoryW(fake_repo, NULL);
    CreateDirectoryW(fake_pkg, NULL);
    HANDLE hf2 = CreateFileW(fake_inf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf2 != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf2, "x", 1, &wr, NULL);
        CloseHandle(hf2);
        DWORD drc_fake = pDelDrv(fake_inf, NULL, 0, NULL, NULL, NULL);
        CHECK(drc_fake != 0 && GetFileAttributesW(fake_inf) != INVALID_FILE_ATTRIBUTES,
              "CM_Delete_Driver_PackageW refuses non-repo DriverStore path (rc=%lu)", (unsigned long)drc_fake);
        DeleteFileW(fake_inf);
    }
    RemoveDirectoryW(fake_pkg);
    RemoveDirectoryW(fake_repo);
    RemoveDirectoryW(fake_ds);
    DeleteFileW(inf_path);
}

/* ================================================================== 4. session (LSA + WTS) */

typedef struct {
    BOOL (WINAPI *pWait)(HANDLE, DWORD, DWORD *);
    HANDLE started_ev;
    BOOL ok;
    DWORD flags;
    DWORD gle;
} WtsWaitArg;

static DWORD WINAPI wts_wait_thread(void *p)
{
    WtsWaitArg *a = (WtsWaitArg *)p;
    SetEvent(a->started_ev);
    a->flags = 0xDEADBEEFu;
    a->ok = a->pWait(NULL, 0x7FFFFFFFu /* WTS_EVENT_ALL */, &a->flags);
    a->gle = GetLastError();
    return 0;
}

static void test_session(void)
{
    HMODULE hsec = LoadLibraryA("secur32.dll");
    HMODULE hwts = LoadLibraryA("wtsapi32.dll");
    CHECK(hsec && hwts, "LoadLibrary secur32 + wtsapi32");
    if (!hsec || !hwts) return;

    typedef struct { USHORT Length, MaximumLength; char *Buffer; } LSA_STR;
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } LSA_USTR;
    typedef struct {
        ULONG MessageType;
        LSA_USTR LogonDomainName;
        LSA_USTR UserName;
        LSA_USTR Password;
    } MSV1_0_INTERACTIVE_LOGON_;
    typedef struct { char SourceName[8]; LUID SourceIdentifier; } TOKEN_SOURCE_;

    typedef LONG (WINAPI *lsa_conn_t)(HANDLE *);
    typedef LONG (WINAPI *lsa_dereg_t)(HANDLE);
    typedef LONG (WINAPI *lsa_lookup_t)(HANDLE, LSA_STR *, ULONG *);
    typedef LONG (WINAPI *lsa_logon_t)(HANDLE, LSA_STR *, int, ULONG, void *, ULONG, void *, TOKEN_SOURCE_ *, void **, ULONG *, LUID *, HANDLE *, void *, LONG *);
    typedef LONG (WINAPI *lsa_free_t)(void *);

    lsa_conn_t   pConn   = (lsa_conn_t)(void *)GetProcAddress(hsec, "LsaConnectUntrusted");
    lsa_dereg_t  pDereg  = (lsa_dereg_t)(void *)GetProcAddress(hsec, "LsaDeregisterLogonProcess");
    lsa_lookup_t pLookup = (lsa_lookup_t)(void *)GetProcAddress(hsec, "LsaLookupAuthenticationPackage");
    lsa_logon_t  pLogon  = (lsa_logon_t)(void *)GetProcAddress(hsec, "LsaLogonUser");
    lsa_free_t   pFree   = (lsa_free_t)(void *)GetProcAddress(hsec, "LsaFreeReturnBuffer");
    CHECK(pConn && pDereg && pLookup && pLogon && pFree, "secur32 LSA exports");
    if (pConn && pDereg && pLookup && pLogon && pFree) {
        HANDLE hlsa = NULL;
        CHECK(pConn(&hlsa) == 0 && hlsa != NULL, "LsaConnectUntrusted");
        char pkg_name[] = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
        LSA_STR pkg_s = { (USHORT)(sizeof(pkg_name) - 1), (USHORT)sizeof(pkg_name), pkg_name };
        ULONG pkg_id = 0xFFFFFFFFu;
        CHECK(pLookup(hlsa, &pkg_s, &pkg_id) == 0, "LsaLookupAuthenticationPackage");

        WCHAR user[128] = {0};
        DWORD ulen = 128;
        if (!GetUserNameW(user, &ulen) || !user[0]) lstrcpyW(user, L"User");
        WCHAR dom[] = L"WORKGROUP";
        WCHAR pwd[] = L"";

        MSV1_0_INTERACTIVE_LOGON_ auth;
        memset(&auth, 0, sizeof auth);
        auth.MessageType = 2; /* MsV1_0InteractiveLogon */
        auth.LogonDomainName.Length = (USHORT)(wcslen(dom) * 2);
        auth.LogonDomainName.MaximumLength = auth.LogonDomainName.Length + 2;
        auth.LogonDomainName.Buffer = dom;
        auth.UserName.Length = (USHORT)(wcslen(user) * 2);
        auth.UserName.MaximumLength = auth.UserName.Length + 2;
        auth.UserName.Buffer = user;
        auth.Password.Length = 0;
        auth.Password.MaximumLength = 2;
        auth.Password.Buffer = pwd;

        char orig_name[] = "TestApp";
        LSA_STR orig = { 7, 8, orig_name };
        TOKEN_SOURCE_ src;
        memset(&src, 0, sizeof src);
        memcpy(src.SourceName, "TestSrc ", 8);
        void *prof = NULL;
        ULONG plen = 0;
        LUID luid = { 0, 0 };
        HANDLE tok = NULL;
        BYTE quotas[64];
        memset(quotas, 0, sizeof quotas);
        LONG sub = -1;

        LONG st = pLogon(hlsa, &orig, 2 /* Interactive */, pkg_id, &auth, sizeof auth, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub);
        CHECK(st == 0 && sub == 0 && tok != NULL && prof != NULL && plen > 0 && (luid.LowPart || luid.HighPart),
              "LsaLogonUser Interactive st=0x%08lx sub=0x%08lx tok=%p prof=%p plen=%lu",
              (unsigned long)st, (unsigned long)sub, tok, prof, (unsigned long)plen);
        if (tok) {
            TOKEN_TYPE tt = 0;
            DWORD ret_len = 0;
            CHECK(GetTokenInformation(tok, TokenType, &tt, sizeof tt, &ret_len) && tt == TokenPrimary,
                  "LsaLogonUser token is TokenPrimary (tt=%d)", (int)tt);
            CloseHandle(tok);
        }
        if (prof) CHECK(pFree(prof) == 0, "LsaFreeReturnBuffer(prof)");

        /* Also test MsV1_0NetworkLogon (MessageType=3) */
        auth.MessageType = 3;
        prof = NULL; plen = 0; tok = NULL; sub = -1;
        st = pLogon(hlsa, &orig, 3 /* Network */, pkg_id, &auth, sizeof auth, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub);
        CHECK(st == 0 && tok != NULL && prof != NULL, "LsaLogonUser Network st=0x%08lx tok=%p", (unsigned long)st, tok);
        if (tok) CloseHandle(tok);
        if (prof) pFree(prof);

        /* Finding #11: odd Password.Length rejected & MsV1_0S4ULogon (12) size/UPN validation */
        auth.MessageType = 2;
        auth.Password.Length = 3; /* odd byte count -> STATUS_INVALID_PARAMETER */
        auth.Password.MaximumLength = 4;
        st = pLogon(hlsa, &orig, 2, pkg_id, &auth, sizeof auth, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub);
        CHECK(st == (LONG)0xC000000Du, "LsaLogonUser odd Password.Length rejected st=0x%08lx", (unsigned long)st);

        ULONG trunc_s4u = 12;
        st = pLogon(hlsa, &orig, 3, pkg_id, &trunc_s4u, sizeof trunc_s4u, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub);
        CHECK(st == (LONG)0xC000000Du, "LsaLogonUser truncated S4U rejected st=0x%08lx", (unsigned long)st);

        struct {
            ULONG MessageType;
            ULONG Flags;
            LSA_USTR UserPrincipalName;
            LSA_USTR DomainName;
        } s4u;
        memset(&s4u, 0, sizeof s4u);
        s4u.MessageType = 12;
        st = pLogon(hlsa, &orig, 3, pkg_id, &s4u, sizeof s4u, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub);
        CHECK(st == (LONG)0xC000006Du, "LsaLogonUser S4U empty UPN -> STATUS_LOGON_FAILURE st=0x%08lx", (unsigned long)st);
        s4u.UserPrincipalName.Length = (USHORT)(wcslen(user) * 2);
        s4u.UserPrincipalName.MaximumLength = s4u.UserPrincipalName.Length + 2;
        s4u.UserPrincipalName.Buffer = user;
        prof = NULL; plen = 0; tok = NULL;
        st = pLogon(hlsa, &orig, 3, pkg_id, &s4u, sizeof s4u, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub);
        CHECK(st == 0 && tok != NULL && prof != NULL, "LsaLogonUser valid S4U st=0x%08lx", (unsigned long)st);
        if (tok) CloseHandle(tok);
        if (prof) pFree(prof);

        pDereg(hlsa);
    }

    /* WTSWaitSystemEvent blocks until WTS_EVENT_FLUSH wakes it */
    typedef BOOL (WINAPI *wts_wait_t)(HANDLE, DWORD, DWORD *);
    wts_wait_t pWait = (wts_wait_t)(void *)GetProcAddress(hwts, "WTSWaitSystemEvent");
    CHECK(pWait != NULL, "WTSWaitSystemEvent export");
    if (pWait) {
        WtsWaitArg wa;
        memset(&wa, 0, sizeof wa);
        wa.pWait = pWait;
        wa.started_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, wts_wait_thread, &wa, 0, NULL);
        WaitForSingleObject(wa.started_ev, 2000);
        Sleep(40);
        /* Thread must still be blocked waiting, NOT have failed immediately with ERROR_NOT_SUPPORTED */
        CHECK(WaitForSingleObject(th, 0) == WAIT_TIMEOUT, "WTSWaitSystemEvent genuinely waits (gle=%lu)", (unsigned long)wa.gle);
        DWORD fl = 0x1234;
        CHECK(pWait(NULL, 0x80000000u /* WTS_EVENT_FLUSH */, &fl) && fl == 0, "WTS_EVENT_FLUSH succeeds");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "WTSWaitSystemEvent woken by flush");
        CHECK(wa.ok && wa.flags == 0, "WTSWaitSystemEvent woke cleanly ok=%d flags=0x%lx gle=%lu",
              wa.ok, (unsigned long)wa.flags, (unsigned long)wa.gle);
        CloseHandle(th);
        CloseHandle(wa.started_ev);
    }

    /* WTSVirtualChannelQuery validation (Win11 console has no RDP channel server, so Open fails with ERROR_INVALID_FUNCTION) */
    typedef HANDLE (WINAPI *vc_open_t)(HANDLE, DWORD, LPSTR);
    typedef BOOL   (WINAPI *vc_query_t)(HANDLE, DWORD, void **, DWORD *);
    vc_open_t  pVcOpen  = (vc_open_t)(void *)GetProcAddress(hwts, "WTSVirtualChannelOpen");
    vc_query_t pVcQuery = (vc_query_t)(void *)GetProcAddress(hwts, "WTSVirtualChannelQuery");
    if (pVcOpen && pVcQuery) {
        SetLastError(0);
        CHECK(pVcOpen(NULL, 0xFFFFFFFFu, (LPSTR)"TTVC") == NULL && GetLastError() == ERROR_INVALID_FUNCTION,
              "WTSVirtualChannelOpen console parity gle=%lu", (unsigned long)GetLastError());
        void *qbuf = (void *)(ULONG_PTR)0x1;
        DWORD qlen = 99;
        SetLastError(0);
        CHECK(!pVcQuery(NULL, 0, &qbuf, &qlen) && GetLastError() == ERROR_INVALID_PARAMETER && qbuf == NULL && qlen == 0,
              "WTSVirtualChannelQuery(NULL) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pVcQuery(INVALID_HANDLE_VALUE, 0, &qbuf, &qlen) && GetLastError() == ERROR_INVALID_HANDLE,
              "WTSVirtualChannelQuery(INVALID_HANDLE_VALUE) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pVcQuery((HANDLE)(ULONG_PTR)0x1234, 0, &qbuf, &qlen) && GetLastError() == ERROR_INVALID_HANDLE,
              "WTSVirtualChannelQuery(bogus) gle=%lu (not ERROR_NOT_SUPPORTED)", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pVcQuery((HANDLE)(ULONG_PTR)0x1234, 0, NULL, &qlen) && GetLastError() == ERROR_INVALID_PARAMETER,
              "WTSVirtualChannelQuery(NULL buf) gle=%lu", (unsigned long)GetLastError());
    }
}

/* ================================================================== 5. misc (IContext + DWMWA_CLOAK + >16 sparse ranges) */

typedef struct {
    const void *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dummy_qi(void *self, const GUID *riid, void **ppv)
{
    static const GUID kIUnk = { 0, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
    if (!ppv) return E_POINTER;
    if (riid && memcmp(riid, &kIUnk, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((DummyUnk *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(void *self) { return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs); }
static ULONG WINAPI dummy_release(void *self) { return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs); }
static const void *g_dummy_vtbl[3] = { (const void *)dummy_qi, (const void *)dummy_addref, (const void *)dummy_release };

typedef struct {
    GUID policyId;
    DWORD flags;
    void *pUnk;
} ContextProperty_;

typedef struct IEnumContextPropsVtbl_ {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, ContextProperty_ *, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Count)(void *, ULONG *);
} IEnumContextPropsVtbl_;
typedef struct { IEnumContextPropsVtbl_ *v; } IEnumContextProps_;

typedef struct IObjContextVtbl_ {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, const GUID *, DWORD, void *);
    HRESULT (WINAPI *RemoveProperty)(void *, const GUID *);
    HRESULT (WINAPI *GetProperty)(void *, const GUID *, DWORD *, void **);
    HRESULT (WINAPI *EnumContextProps)(void *, void **);
} IObjContextVtbl_;
typedef struct { IObjContextVtbl_ *v; } IObjContext_;

static void test_misc(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    CHECK(hole && hdwm, "LoadLibrary ole32 + dwmapi");
    if (!hole || !hdwm) return;

    typedef HRESULT (WINAPI *co_init_t)(void *, DWORD);
    typedef void    (WINAPI *co_uninit_t)(void);
    typedef HRESULT (WINAPI *co_get_ctx_t)(const GUID *, void **);
    co_init_t pCoInit = (co_init_t)(void *)GetProcAddress(hole, "CoInitializeEx");
    co_uninit_t pCoUninit = (co_uninit_t)(void *)GetProcAddress(hole, "CoUninitialize");
    co_get_ctx_t pGetCtx = (co_get_ctx_t)(void *)GetProcAddress(hole, "CoGetObjectContext");
    CHECK(pCoInit && pCoUninit && pGetCtx, "ole32 exports");
    if (pCoInit && pCoUninit && pGetCtx) {
        pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */);
        static const GUID kIID_IObjContext = { 0x000001c6, 0, 0, { 0xc0,0,0,0,0,0,0,0x46 } };
        IObjContext_ *ctx = NULL;
        CHECK(pGetCtx(&kIID_IObjContext, (void **)&ctx) == S_OK && ctx != NULL, "CoGetObjectContext(IObjContext)");
        if (ctx) {
            static const GUID kProp1 = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
            static const GUID kProp2 = { 0x44444444, 0x5555, 0x6666, { 8,7,6,5,4,3,2,1 } };
            DummyUnk u1 = { g_dummy_vtbl, 1 }, u2 = { g_dummy_vtbl, 1 };

            CHECK(ctx->v->SetProperty(ctx, &kProp1, 0x10, &u1) == S_OK && u1.refs == 2,
                  "IContext::SetProperty 1 (refs=%ld)", (long)u1.refs);
            CHECK(ctx->v->SetProperty(ctx, &kProp2, 0x20, &u2) == S_OK && u2.refs == 2,
                  "IContext::SetProperty 2 (refs=%ld)", (long)u2.refs);

            DWORD gf = 0; void *gu = NULL;
            CHECK(ctx->v->GetProperty(ctx, &kProp1, &gf, &gu) == S_OK && gf == 0x10 && gu == &u1 && u1.refs == 3,
                  "IContext::GetProperty 1 (gf=0x%lx gu=%p refs=%ld)", (unsigned long)gf, gu, (long)u1.refs);
            if (gu) dummy_release(gu);

            IEnumContextProps_ *en = NULL;
            CHECK(ctx->v->EnumContextProps(ctx, (void **)&en) == S_OK && en != NULL, "EnumContextProps");
            if (en) {
                ULONG cnt = 0;
                CHECK(en->v->Count(en, &cnt) == S_OK && cnt == 2, "EnumContextProps Count=%lu", (unsigned long)cnt);
                ContextProperty_ items[4];
                memset(items, 0, sizeof items);
                ULONG fetched = 0;
                CHECK(en->v->Next(en, 4, items, &fetched) == S_FALSE && fetched == 2,
                      "EnumContextProps Next fetched=%lu", (unsigned long)fetched);
                for (ULONG k = 0; k < fetched; k++) if (items[k].pUnk) dummy_release(items[k].pUnk);
                CHECK(en->v->Reset(en) == S_OK && en->v->Skip(en, 1) == S_OK, "EnumContextProps Reset+Skip");
                IEnumContextProps_ *cl = NULL;
                CHECK(en->v->Clone(en, (void **)&cl) == S_OK && cl != NULL, "EnumContextProps Clone");
                if (cl) {
                    fetched = 0;
                    CHECK(cl->v->Next(cl, 2, items, &fetched) == S_FALSE && fetched == 1, "Clone Next fetched=%lu", (unsigned long)fetched);
                    for (ULONG k = 0; k < fetched; k++) if (items[k].pUnk) dummy_release(items[k].pUnk);
                    cl->v->Release(cl);
                }
                en->v->Release(en);
            }

            CHECK(ctx->v->RemoveProperty(ctx, &kProp1) == S_OK && u1.refs == 1,
                  "RemoveProperty 1 (refs=%ld)", (long)u1.refs);
            CHECK(ctx->v->RemoveProperty(ctx, &kProp2) == S_OK && u2.refs == 1,
                  "RemoveProperty 2 (refs=%ld)", (long)u2.refs);
            gf = 99; gu = (void *)1;
            CHECK(ctx->v->GetProperty(ctx, &kProp1, &gf, &gu) == S_OK && gu == NULL,
                  "GetProperty after remove returns S_OK + NULL");
            ctx->v->Release(ctx);
        }
        pCoUninit();
    }

    /* DWMWA_CLOAK preserves WS_VISIBLE & toggles DWMWA_CLOAKED */
    typedef HRESULT (WINAPI *dwm_set_t)(HWND, DWORD, LPCVOID, DWORD);
    typedef HRESULT (WINAPI *dwm_get_t)(HWND, DWORD, PVOID, DWORD);
    dwm_set_t pDwmSet = (dwm_set_t)(void *)GetProcAddress(hdwm, "DwmSetWindowAttribute");
    dwm_get_t pDwmGet = (dwm_get_t)(void *)GetProcAddress(hdwm, "DwmGetWindowAttribute");
    if (pDwmSet && pDwmGet) {
        HWND hw = CreateWindowExW(0, L"STATIC", L"CloakTest", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 120, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL && IsWindowVisible(hw), "CreateWindow visible");
        if (hw) {
            DWORD on = 1, off = 0, got = 0;
            CHECK(pDwmSet(hw, 13 /* DWMWA_CLOAK */, &on, sizeof on) == S_OK, "DwmSetWindowAttribute(CLOAK=1)");
            CHECK(IsWindowVisible(hw) && (GetWindowLongW(hw, GWL_STYLE) & WS_VISIBLE), "CLOAK=1 preserves WS_VISIBLE");
            CHECK(pDwmGet(hw, 14 /* DWMWA_CLOAKED */, &got, sizeof got) == S_OK && got == 1, "DWMWA_CLOAKED==1");
            CHECK(pDwmSet(hw, 13 /* DWMWA_CLOAK */, &off, sizeof off) == S_OK, "DwmSetWindowAttribute(CLOAK=0)");
            CHECK(IsWindowVisible(hw) && pDwmGet(hw, 14, &got, sizeof got) == S_OK && got == 0, "DWMWA_CLOAKED==0");
            DestroyWindow(hw);
        }
        /* Finding #8: cloak-before-ShowWindow preserves DWMWA_CLOAKED=1 and WS_VISIBLE */
        HWND hw2 = CreateWindowExW(0, L"STATIC", L"CloakBeforeShow", WS_OVERLAPPEDWINDOW,
                                   10, 10, 120, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hw2) {
            DWORD on = 1, got = 0;
            CHECK(pDwmSet(hw2, 13 /* DWMWA_CLOAK */, &on, sizeof on) == S_OK, "cloak hidden window");
            ShowWindow(hw2, SW_SHOW);
            CHECK(IsWindowVisible(hw2) && pDwmGet(hw2, 14 /* DWMWA_CLOAKED */, &got, sizeof got) == S_OK && got == 1,
                  "cloak-before-ShowWindow stays cloaked (got=%lu)", (unsigned long)got);
            DestroyWindow(hw2);
        }
    }

    /* Sparse file with 24 distinct ranges (>16 cap!) */
    WCHAR tmp_dir[MAX_PATH], sp_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(sp_path, L"%stt_p1w6_sp_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(sp_path);
    HANDLE hf = CreateFileW(sp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create sparse file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD br = 0;
        CHECK(DeviceIoControl(hf, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL), "FSCTL_SET_SPARSE");
        /* Write 24 4KiB chunks spaced 256KiB apart -> 24 distinct 64KiB allocated ranges */
        BYTE page[4096];
        memset(page, 0xA5, sizeof page);
        const int N_RANGES = 24;
        for (int i = 0; i < N_RANGES; i++) {
            LARGE_INTEGER off;
            off.QuadPart = (LONGLONG)i * 256LL * 1024LL;
            SetFilePointerEx(hf, off, NULL, FILE_BEGIN);
            DWORD wr = 0;
            WriteFile(hf, page, sizeof page, &wr, NULL);
        }
        /* Extend file size beyond last written block with a trailing hole */
        LARGE_INTEGER eof;
        eof.QuadPart = (LONGLONG)(N_RANGES + 1) * 256LL * 1024LL;
        SetFilePointerEx(hf, eof, NULL, FILE_BEGIN);
        SetEndOfFile(hf);

        FILE_ALLOCATED_RANGE_BUFFER qin;
        qin.FileOffset.QuadPart = 0;
        qin.Length.QuadPart = eof.QuadPart;
        FILE_ALLOCATED_RANGE_BUFFER qout[32];
        memset(qout, 0, sizeof qout);
        BOOL qok = DeviceIoControl(hf, FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof qin, qout, sizeof qout, &br, NULL);
        DWORD cnt = br / sizeof(FILE_ALLOCATED_RANGE_BUFFER);
        CHECK(qok && cnt == (DWORD)N_RANGES, "FSCTL_QUERY_ALLOCATED_RANGES cnt=%lu (want %d, gle=%lu)",
              (unsigned long)cnt, N_RANGES, (unsigned long)GetLastError());

        /* Small buffer (16 entries) must return FALSE + ERROR_MORE_DATA with 16 entries filled */
        FILE_ALLOCATED_RANGE_BUFFER qsmall[16];
        DWORD brs = 0;
        BOOL qok2 = DeviceIoControl(hf, FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof qin, qsmall, sizeof qsmall, &brs, NULL);
        CHECK(!qok2 && GetLastError() == ERROR_MORE_DATA && brs == 16 * sizeof(FILE_ALLOCATED_RANGE_BUFFER),
              "FSCTL_QUERY_ALLOCATED_RANGES 16-slot overflow ok=%d gle=%lu brs=%lu",
              qok2, (unsigned long)GetLastError(), (unsigned long)brs);

        /* AllocationSize on FileStandardInfo must reflect the 24 written 4KiB blocks (96KiB), not inflate or fail */
        FILE_STANDARD_INFO fsi;
        memset(&fsi, 0, sizeof fsi);
        CHECK(GetFileInformationByHandleEx(hf, FileStandardInfo, &fsi, sizeof fsi) &&
              fsi.AllocationSize.QuadPart > 0 && fsi.AllocationSize.QuadPart < eof.QuadPart,
              "FileStandardInfo AllocationSize=%lld (eof=%lld)",
              (long long)fsi.AllocationSize.QuadPart, (long long)eof.QuadPart);
        CloseHandle(hf);
    }
    DeleteFileW(sp_path);
}

/* ================================================================== 6. spawn (XSTATE YMM + >4 nested jobs) */

static void test_spawn(void)
{
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);

    /* 6a. Pre-start CONTEXT_XSTATE YMM upper halves persistence */
    typedef DWORD64 (WINAPI *get_xstate_t)(void);
    typedef BOOL    (WINAPI *init_ctx_t)(void *, DWORD, CONTEXT **, DWORD *);
    typedef BOOL    (WINAPI *set_xf_t)(CONTEXT *, DWORD64);
    typedef void   *(WINAPI *loc_xf_t)(CONTEXT *, DWORD, DWORD *);
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    get_xstate_t pGetXS = (get_xstate_t)(void *)GetProcAddress(hk32, "GetEnabledXStateFeatures");
    init_ctx_t   pInitCtx = (init_ctx_t)(void *)GetProcAddress(hk32, "InitializeContext");
    set_xf_t     pSetXF   = (set_xf_t)(void *)GetProcAddress(hk32, "SetXStateFeaturesMask");
    loc_xf_t     pLocXF   = (loc_xf_t)(void *)GetProcAddress(hk32, "LocateXStateFeature");

    if (pGetXS && pInitCtx && pSetXF && pLocXF && (pGetXS() & 4ULL /* XSTATE_MASK_AVX */)) {
        WCHAR cmd[MAX_PATH + 32];
        wsprintfW(cmd, L"\"%s\" --child-exit", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
              "CreateProcessW CREATE_SUSPENDED for XSTATE");
        if (pi.hProcess) {
            DWORD csz = 0;
            pInitCtx(NULL, CONTEXT_ALL | CONTEXT_XSTATE, NULL, &csz);
            BYTE *cbuf = (BYTE *)calloc(1, csz + 64);
            CONTEXT *ctx = NULL;
            CHECK(cbuf && pInitCtx(cbuf, CONTEXT_ALL | CONTEXT_XSTATE, &ctx, &csz) && pSetXF(ctx, 4ULL),
                  "InitializeContext CONTEXT_XSTATE");
            if (ctx) {
                CHECK(GetThreadContext(pi.hThread, ctx), "GetThreadContext pre-start XSTATE");
                DWORD ylen = 0;
                BYTE *ymmh = (BYTE *)pLocXF(ctx, 2 /* XSTATE_AVX */, &ylen);
                CHECK(ymmh != NULL && ylen >= 128, "LocateXStateFeature(AVX) len=%lu", (unsigned long)ylen);
                if (ymmh && ylen >= 64) {
                    for (int i = 0; i < 64; i++) ymmh[i] = (BYTE)(0xA0 + i);
                    CHECK(pSetXF(ctx, 4ULL), "SetXStateFeaturesMask(AVX) before SetThreadContext");
                    CHECK(SetThreadContext(pi.hThread, ctx), "SetThreadContext pre-start XSTATE YMMH");

                    /* Read back BEFORE ResumeThread: upper halves MUST survive! */
                    BYTE *cbuf2 = (BYTE *)calloc(1, csz + 64);
                    CONTEXT *ctx2 = NULL;
                    CHECK(cbuf2 && pInitCtx(cbuf2, CONTEXT_ALL | CONTEXT_XSTATE, &ctx2, &csz) && pSetXF(ctx2, 4ULL),
                          "InitializeContext 2");
                    if (ctx2) {
                        CHECK(GetThreadContext(pi.hThread, ctx2), "GetThreadContext readback XSTATE");
                        DWORD ylen2 = 0;
                        BYTE *ymmh2 = (BYTE *)pLocXF(ctx2, 2, &ylen2);
                        int eq = (ymmh2 && ylen2 >= 64);
                        if (eq) {
                            for (int i = 0; i < 64; i++)
                                if (ymmh2[i] != (BYTE)(0xA0 + i)) { eq = 0; break; }
                        }
                        CHECK(eq, "pre-start CONTEXT_XSTATE YMMH persisted (b0=%02x want a0)",
                              ymmh2 ? ymmh2[0] : 0);
                    }
                    free(cbuf2);

                    /* Finding #3: point child Rip/Eip at an 11-byte AVX1 entry stub that reads live YMM0H[0..3]
                     * into EAX and returns -> proves pre-start YMM upper halves actually arrive in guest entry! */
                    void *stub = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                    if (stub) {
                        static const BYTE kYmmStub[] = {
                            0xC4, 0xE3, 0x7D, 0x19, 0xC0, 0x01, /* vextractf128 xmm0, ymm0, 1 */
                            0x66, 0x0F, 0x7E, 0xC0,             /* movd eax, xmm0 */
                            0xC3                                /* ret -> tt_thread_start_ret(eax) */
                        };
                        SIZE_T wr = 0;
                        if (WriteProcessMemory(pi.hProcess, stub, kYmmStub, sizeof kYmmStub, &wr) && wr == sizeof kYmmStub) {
#ifdef _WIN64
                            ctx->Rip = (DWORD64)(uintptr_t)stub;
#else
                            ctx->Eip = (DWORD)(uintptr_t)stub;
#endif
                            pSetXF(ctx, 4ULL);
                            CHECK(SetThreadContext(pi.hThread, ctx), "SetThreadContext redirect entry for live YMMH check");
                            ResumeThread(pi.hThread);
                            CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0, "YMMH entry child exited");
                            DWORD ec = 0;
                            GetExitCodeProcess(pi.hProcess, &ec);
                            CHECK(ec == 0xA3A2A1A0u, "live guest entry observed YMM0H=0x%08lx (want 0xA3A2A1A0)", (unsigned long)ec);
                            free(cbuf);
                            CloseHandle(pi.hThread);
                            CloseHandle(pi.hProcess);
                            pi.hProcess = NULL;
                        }
                    }
                }
            }
            if (pi.hProcess) {
                free(cbuf);
                ResumeThread(pi.hThread);
                WaitForSingleObject(pi.hProcess, 3000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    /* 6b. >4 nested jobs (6 nested jobs) inherited across CreateProcess to grandchild */
    const int NJOBS = 6;
    HANDLE jobs[6] = {0};
    for (int i = 0; i < NJOBS; i++) {
        jobs[i] = CreateJobObjectW(NULL, NULL);
        CHECK(jobs[i] != NULL, "CreateJobObject %d", i);
    }
    /* Set distinct PriorityClass on innermost job (jobs[5]) so grandchild can query NULL job and verify it! */
    JOBOBJECT_BASIC_LIMIT_INFORMATION bli;
    memset(&bli, 0, sizeof bli);
    bli.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS;
    bli.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
    CHECK(SetInformationJobObject(jobs[NJOBS - 1], JobObjectBasicLimitInformation, &bli, sizeof bli),
          "SetInformationJobObject innermost job[5]");

    WCHAR cmd[MAX_PATH + 64];
    wsprintfW(cmd, L"\"%s\" --child-nested-jobs", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "CreateProcessW for 6 nested jobs");
    if (pi.hProcess) {
        for (int i = 0; i < NJOBS; i++) {
            CHECK(AssignProcessToJobObject(jobs[i], pi.hProcess), "AssignProcessToJobObject job[%d] gle=%lu",
                  i, (unsigned long)GetLastError());
        }
        for (int i = 0; i < NJOBS; i++) {
            BOOL injob = FALSE;
            CHECK(IsProcessInJob(pi.hProcess, jobs[i], &injob) && injob, "child IsProcessInJob job[%d]", i);
        }
        ResumeThread(pi.hThread);
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "nested-jobs child exited");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "nested-jobs child+grandchild inherited all 6 jobs (exit=%lu)", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    for (int i = 0; i < NJOBS; i++) if (jobs[i]) CloseHandle(jobs[i]);

    /* Finding #1: parent joins 6 nested local jobs via GetCurrentProcess() and spawns child -> child must see innermost! */
    wsprintfW(cmd, L"\"%s\" --child-self-nested-jobs", exe);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcessW --child-self-nested-jobs");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "self-nested-jobs child exited");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "self-nested-jobs child spawned grandchild with correct innermost job (exit=%lu)", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Finding #2: >36 nested jobs (40 jobs -> spills past 4 + 32 inline slots into child's .j spill file!) */
    const int NSPILL = 40;
    HANDLE sjobs[40] = {0};
    int sjobs_ok = 1;
    for (int i = 0; i < NSPILL; i++) {
        sjobs[i] = CreateJobObjectW(NULL, NULL);
        if (!sjobs[i]) { sjobs_ok = 0; break; }
    }
    CHECK(sjobs_ok, "CreateJobObject x40 for spill test");
    if (sjobs_ok) {
        wsprintfW(cmd, L"\"%s\" --child-exit", exe);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
              "CreateProcessW for 40 spilled jobs");
        if (pi.hProcess) {
            int assign_ok = 1;
            for (int i = 0; i < NSPILL; i++)
                if (!AssignProcessToJobObject(sjobs[i], pi.hProcess)) { assign_ok = 0; break; }
            CHECK(assign_ok, "AssignProcessToJobObject x40");
            BOOL in0 = FALSE, in20 = FALSE, in39 = FALSE;
            CHECK(IsProcessInJob(pi.hProcess, sjobs[0], &in0) && in0 &&
                  IsProcessInJob(pi.hProcess, sjobs[20], &in20) && in20 &&
                  IsProcessInJob(pi.hProcess, sjobs[39], &in39) && in39,
                  "IsProcessInJob spilled child (0=%d 20=%d 39=%d)", (int)in0, (int)in20, (int)in39);
            ResumeThread(pi.hThread);
            WaitForSingleObject(pi.hProcess, 3000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    for (int i = 0; i < NSPILL; i++) if (sjobs[i]) CloseHandle(sjobs[i]);
}

static int run_child_self_nested_jobs(void)
{
    HANDLE j[6] = {0};
    for (int i = 0; i < 6; i++) {
        j[i] = CreateJobObjectW(NULL, NULL);
        if (!j[i] || !AssignProcessToJobObject(j[i], GetCurrentProcess())) return 30 + i;
    }
    JOBOBJECT_BASIC_LIMIT_INFORMATION bli;
    memset(&bli, 0, sizeof bli);
    bli.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS;
    bli.PriorityClass = IDLE_PRIORITY_CLASS; /* outermost */
    if (!SetInformationJobObject(j[0], JobObjectBasicLimitInformation, &bli, sizeof bli)) return 36;
    bli.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS; /* innermost */
    if (!SetInformationJobObject(j[5], JobObjectBasicLimitInformation, &bli, sizeof bli)) return 37;

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" --grandchild-nested-jobs", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 38;
    if (WaitForSingleObject(pi.hProcess, 3000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 39);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return 39;
    }
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    for (int i = 0; i < 6; i++) CloseHandle(j[i]);
    return (int)ec;
}

static int run_child_nested_jobs(void)
{
    /* Query our innermost job (NULL handle) -> must see jobs[5]'s BELOW_NORMAL_PRIORITY_CLASS! */
    JOBOBJECT_BASIC_LIMIT_INFORMATION bli;
    memset(&bli, 0, sizeof bli);
    DWORD ret = 0;
    if (!QueryInformationJobObject(NULL, JobObjectBasicLimitInformation, &bli, sizeof bli, &ret))
        return 10;
    if (!(bli.LimitFlags & JOB_OBJECT_LIMIT_PRIORITY_CLASS) || bli.PriorityClass != BELOW_NORMAL_PRIORITY_CLASS)
        return 11;

    /* Spawn grandchild and verify grandchild ALSO inherits the 6th nested job! */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" --grandchild-nested-jobs", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return 12;
    if (WaitForSingleObject(pi.hProcess, 3000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 13);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return 13;
    }
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (int)ec;
}

static int run_grandchild_nested_jobs(void)
{
    JOBOBJECT_BASIC_LIMIT_INFORMATION bli;
    memset(&bli, 0, sizeof bli);
    DWORD ret = 0;
    if (!QueryInformationJobObject(NULL, JobObjectBasicLimitInformation, &bli, sizeof bli, &ret))
        return 20;
    if (!(bli.LimitFlags & JOB_OBJECT_LIMIT_PRIORITY_CLASS) || bli.PriorityClass != BELOW_NORMAL_PRIORITY_CLASS)
        return 21;
    return 0;
}

/* ================================================================== 7. proclist (>4092 threads) */

static DWORD WINAPI wait_ev_thread(void *ev)
{
    WaitForSingleObject((HANDLE)ev, 5000);
    return 0;
}

static void test_proclist_many_threads(void)
{
    /* On x64 spawn 4110 threads (>4092 tt_proc_page inline cap) to prove .t2 overflow works;
     * on 32-bit i386 the 2 GiB/4 GiB VA ceiling caps concurrent Win32 stacks (~1100-2300),
     * so verify 200 concurrent threads cross-process there. */
#ifdef _WIN64
    const int N_THR = 4110;
#else
    const int N_THR = 200;
#endif
    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE *thrs = (HANDLE *)calloc((size_t)N_THR, sizeof(HANDLE));
    CHECK(stop_ev && thrs, "alloc thread handles");
    if (!stop_ev || !thrs) return;

    int created = 0;
    for (int i = 0; i < N_THR; i++) {
        HANDLE h = CreateThread(NULL, 65536, wait_ev_thread, stop_ev,
                                STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!h) break;
        thrs[created++] = h;
    }
    CHECK(created == N_THR, "created %d/%d threads (gle=%lu)", created, N_THR, (unsigned long)GetLastError());

    if (created == N_THR) {
        /* Cross-process TH32CS_SNAPTHREAD via child hits proclist.cpp tt_process_threads (4092 inline page cap) */
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        wsprintfW(cmd, L"\"%s\" --child-count-threads %lu %d", exe, (unsigned long)GetCurrentProcessId(), created + 1);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
              "CreateProcessW --child-count-threads");
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "child-count-threads exited");
            DWORD ec = 0;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "cross-process TH32CS_SNAPTHREAD saw all >= %d threads (child exit=%lu)",
                  created + 1, (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    SetEvent(stop_ev);
    for (int i = 0; i < created; i++) {
        WaitForSingleObject(thrs[i], 5000);
        CloseHandle(thrs[i]);
    }
    free(thrs);
    CloseHandle(stop_ev);
}

static int run_child_count_threads(DWORD target_pid, int min_want)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 1;
    int seen = 0;
    THREADENTRY32 te;
    te.dwSize = sizeof te;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == target_pid) seen++;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    if (seen < min_want) {
        printf("  child-count-threads: saw %d for pid %lu (want >= %d)\n", seen, (unsigned long)target_pid, min_want);
        return 2;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        if (strcmp(argv[1], "--child-exit") == 0) return 0;
        if (strcmp(argv[1], "--child-nested-jobs") == 0) return run_child_nested_jobs();
        if (strcmp(argv[1], "--child-self-nested-jobs") == 0) return run_child_self_nested_jobs();
        if (strcmp(argv[1], "--grandchild-nested-jobs") == 0) return run_grandchild_nested_jobs();
        if (strcmp(argv[1], "--child-count-threads") == 0 && argc > 3)
            return run_child_count_threads((DWORD)strtoul(argv[2], NULL, 10), atoi(argv[3]));
    }

    test_wevtapi();
    test_wldap32_sasl();
    test_cfgmgr32();
    test_session();
    test_misc();
    test_spawn();
    test_proclist_many_threads();

    printf("test_stubs_p1_w6_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_STUBS_P1_W6_1440 OK\n");
        return 0;
    }
    return 1;
}
