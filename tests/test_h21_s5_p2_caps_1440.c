/*
 * Bug Hunt 21 Slice 5 P2 Caps & O(N^2) Regression Tests (Sections 19-27, excl. wininet.cpp):
 *   1. H21-S5-26 (wevtapi.cpp):    EvtCreateRenderContext >1024 paths & >4096-char XPath,
 *                                  classic .evt >4096 records & >64 MiB sparse file
 *   2. H21-S5-27 (wldap32.cpp):    ldap_parse_resultW on >65536-entry search chain + cycle check
 *   3. H21-S5-28 (rasapi32_pbk):   RasSetEapUserDataW / RasGetEapUserDataW large EAP round-trip
 *   4. H21-S5-29 (samlib.cpp):     SamLookupIdsInDomain, SamLookupNamesInDomain,
 *                                  SamAdd/RemoveMultipleMembersFromAlias, SamGetAliasMembership >65536
 *   5. H21-S5-30 (winscard.cpp):   SCardGetStatusChangeW & SCardLocateCardsW >4096 readers
 *   6. H21-S5-31 (dhcpcsvc.cpp):   DhcpSetMSFTVendorSpecificOptions (>65536 opts, >4096 vendor)
 *                                  & Dhcpv6SetUserClass (>65536 class)
 *   7. H21-S5-32 (netapi32_ext):   NetAuditWrite (>1024 records, >65536 data),
 *                                  NetErrorLogWrite (>32 strings, >1024-char string, >1024 records, >65536 data),
 *                                  NetpSetConfigTStrArray (>65536 WCHARs)
 *   8. H21-S5-33 (setupapi_inf):   SetupInstallLogCreateEventGroup & pSetupCreateTextLogSectionW >4096 live handles
 *   9. H21-S5-34 (msi_package):    DrLocator O(N) leading-slash strip (150k slashes)
 *  10. H21-S5-35 (p2_security_ext): DsCrackNamesW O(N) leading-space strip (150k spaces)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ============================================================================
 * 1. H21-S5-26: wevtapi.cpp (render context >1024 / >4096, classic .evt >4096 / >64 MiB)
 * ============================================================================ */
static void write_minimal_evt_file(const WCHAR *win_path, DWORD num_records, ULONGLONG pad_file_size)
{
    HANDLE hf = CreateFileW(win_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(%ls) gle=%lu", win_path, (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    /* Minimal classic EVENTLOGRECORD: 56-byte header + L"S\0" (4B) + L"C\0" (4B) + 4-byte tail = 68 bytes (4-byte aligned) */
    const DWORD rec_len = 68;
    const DWORD total_rec_bytes = num_records * rec_len;
    const DWORD end_off = 48u + total_rec_bytes;
    const DWORD buf_sz = end_off + 40u;

    BYTE *buf = (BYTE *)calloc(1, buf_sz);
    CHECK(buf != NULL, "calloc evt buf");
    if (buf) {
        /* 48-byte ELF header */
        uint32_t hdr[12] = { 0 };
        hdr[0] = 48;
        hdr[1] = 0x654c664cu; /* "LfLe" */
        hdr[2] = 1;
        hdr[3] = 1;
        hdr[4] = 48;          /* StartOffset */
        hdr[5] = end_off;     /* EndOffset */
        hdr[6] = 1u + num_records; /* CurrentRecordNumber */
        hdr[7] = 1u;          /* OldestRecordNumber */
        hdr[8] = 0x10000000u; /* MaxSize */
        hdr[11] = 48;
        memcpy(buf, hdr, sizeof(hdr));

        for (DWORD i = 0; i < num_records; i++) {
            BYTE *r = buf + 48u + i * rec_len;
            uint32_t rh[14] = { 0 };
            rh[0] = rec_len;
            rh[1] = 0x654c664cu;
            rh[2] = 1u + i;
            rh[3] = 1700000000u + i;
            rh[4] = 1700000000u + i;
            rh[5] = 100u + (i & 0xFFu);
            memcpy(r, rh, sizeof(rh));
            uint16_t ev_type = 4; /* INFORMATION */
            memcpy(r + 24, &ev_type, 2);
            WCHAR src_comp[4] = { L'S', 0, L'C', 0 };
            memcpy(r + 56, src_comp, sizeof(src_comp));
            memcpy(r + rec_len - 4, &rec_len, 4);
        }

        /* 40-byte ELF EOF record */
        uint32_t eof[10] = {
            40, 0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u,
            48u, end_off, 1u + num_records, 1u, 40
        };
        memcpy(buf + end_off, eof, sizeof(eof));

        DWORD wr = 0;
        CHECK(WriteFile(hf, buf, buf_sz, &wr, NULL) && wr == buf_sz, "WriteFile evt");
        free(buf);
    }

    if (pad_file_size > buf_sz) {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)pad_file_size;
        CHECK(SetFilePointerEx(hf, li, NULL, FILE_BEGIN) && SetEndOfFile(hf),
              "SetEndOfFile sparse 65MiB gle=%lu", (unsigned long)GetLastError());
    }
    CloseHandle(hf);
}

static void test_wevtapi_caps(void)
{
    HMODULE h = LoadLibraryA("wevtapi.dll");
    CHECK(h != NULL, "LoadLibrary(wevtapi.dll)");
    if (!h) return;

    typedef HANDLE (WINAPI *pEvtCreateRC)(DWORD, const WCHAR **, DWORD);
    typedef HANDLE (WINAPI *pEvtQuery)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL   (WINAPI *pEvtNext)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *pEvtRender)(HANDLE, HANDLE, DWORD, DWORD, void *, DWORD *, DWORD *);
    typedef BOOL   (WINAPI *pEvtClearLog)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL   (WINAPI *pEvtClose)(HANDLE);

    pEvtCreateRC fnCreateRC = (pEvtCreateRC)(void *)GetProcAddress(h, "EvtCreateRenderContext");
    pEvtQuery    fnQuery    = (pEvtQuery)(void *)GetProcAddress(h, "EvtQuery");
    pEvtNext     fnNext     = (pEvtNext)(void *)GetProcAddress(h, "EvtNext");
    pEvtRender   fnRender   = (pEvtRender)(void *)GetProcAddress(h, "EvtRender");
    pEvtClearLog fnClear    = (pEvtClearLog)(void *)GetProcAddress(h, "EvtClearLog");
    pEvtClose    fnClose    = (pEvtClose)(void *)GetProcAddress(h, "EvtClose");
    CHECK(fnCreateRC && fnQuery && fnNext && fnRender && fnClear && fnClose, "wevtapi exports");
    if (!fnCreateRC || !fnQuery || !fnNext || !fnRender || !fnClear || !fnClose) { FreeLibrary(h); return; }

    /* 1a. EvtCreateRenderContext with 1025 value paths (> 1024 cap) */
    const DWORD npaths = 1025;
    const WCHAR **paths = (const WCHAR **)calloc(npaths, sizeof(const WCHAR *));
    CHECK(paths != NULL, "alloc 1025 paths");
    if (paths) {
        for (DWORD i = 0; i < npaths; i++) paths[i] = L"Event/System/EventID";
        SetLastError(0);
        HANDLE rc = fnCreateRC(npaths, paths, 0 /* EvtRenderContextValues */);
        CHECK(rc != NULL, "H21-S5-26: EvtCreateRenderContext(1025 paths) gle=%lu", (unsigned long)GetLastError());
        if (rc) fnClose(rc);
        free(paths);
    }

    /* 1b. EvtCreateRenderContext with > 4096-char XPath */
    const size_t xlen = 4200;
    WCHAR *long_xpath = (WCHAR *)calloc(xlen + 1, sizeof(WCHAR));
    CHECK(long_xpath != NULL, "alloc long xpath");
    if (long_xpath) {
        const WCHAR *pfx = L"Event/EventData/Data[@Name='";
        size_t plen = wcslen(pfx);
        memcpy(long_xpath, pfx, plen * sizeof(WCHAR));
        for (size_t i = plen; i < xlen - 2; i++) long_xpath[i] = L'A';
        long_xpath[xlen - 2] = L'\'';
        long_xpath[xlen - 1] = L']';
        long_xpath[xlen] = 0;
        const WCHAR *one[1] = { long_xpath };
        SetLastError(0);
        HANDLE rc = fnCreateRC(1, one, 0 /* EvtRenderContextValues */);
        CHECK(rc != NULL, "H21-S5-26: EvtCreateRenderContext(4200-char XPath) gle=%lu", (unsigned long)GetLastError());
        if (rc) fnClose(rc);
        free(long_xpath);
    }

    /* 1c. Classic .evt log loader: >4096 records AND >64 MiB sparse file */
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    typedef char *(CDECL *pWineGetUnix)(const WCHAR *);
    pWineGetUnix fnUnix = hK32 ? (pWineGetUnix)(void *)GetProcAddress(hK32, "wine_get_unix_file_name") : NULL;
    CHECK(fnUnix != NULL, "wine_get_unix_file_name");
    if (fnUnix) {
        /* Ensure eventlog/ directory exists by touching Application log */
        HANDLE hel = OpenEventLogW(NULL, L"Application");
        if (hel) CloseEventLog(hel);

        char *c_unix = fnUnix(L"C:\\");
        CHECK(c_unix != NULL, "wine_get_unix_file_name(C:\\)");
        if (c_unix) {
            char *dc = strstr(c_unix, "/drive_c");
            CHECK(dc != NULL, "prefix from %s", c_unix);
            if (dc) {
                *dc = '\0';
                WCHAR evt_path[MAX_PATH * 2];
                int n = swprintf(evt_path, sizeof(evt_path) / sizeof(evt_path[0]),
                                 L"Z:%hs\\eventlog\\Application.evt", c_unix);
                for (int i = 2; i < n; i++) if (evt_path[i] == L'/') evt_path[i] = L'\\';

                /* 4,105 records (> 4,096 truncation cap) */
                write_minimal_evt_file(evt_path, 4105, 0);
                HANDLE q = fnQuery(NULL, L"Application", L"*", 1 /* EvtQueryChannelPath */ | 0x100 /* Forward */);
                CHECK(q != NULL, "EvtQuery(4105 records) gle=%lu", (unsigned long)GetLastError());
                if (q) {
                    DWORD total = 0;
                    HANDLE batch[64];
                    for (;;) {
                        DWORD got = 0;
                        if (!fnNext(q, 64, batch, 0, 0, &got)) break;
                        for (DWORD i = 0; i < got; i++) fnClose(batch[i]);
                        total += got;
                    }
                    CHECK(total == 4105, "H21-S5-26: classic .evt loaded %lu records (want 4105)", (unsigned long)total);
                    fnClose(q);
                }

                /* Sparse 65 MiB .evt file (> 64 MiB cap) with 2 valid records */
                write_minimal_evt_file(evt_path, 2, 65ULL * 1024ULL * 1024ULL);
                q = fnQuery(NULL, L"Application", L"*", 1 | 0x100);
                CHECK(q != NULL, "EvtQuery(65MiB evt) gle=%lu", (unsigned long)GetLastError());
                if (q) {
                    HANDLE batch[8];
                    DWORD got = 0;
                    BOOL ok = fnNext(q, 8, batch, 0, 0, &got);
                    CHECK(ok && got == 2, "H21-S5-26: 65MiB classic .evt loaded ok=%d got=%lu (want 2)",
                          ok, (unsigned long)got);
                    for (DWORD i = 0; i < got; i++) fnClose(batch[i]);
                    fnClose(q);
                }

                /* R1 #2 pin: growing-size multi-record .evt + XML-escaped provider/computer name */
                {
                    HANDLE hf = CreateFileW(evt_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW growing .evt");
                    if (hf != INVALID_HANDLE_VALUE) {
                        const WCHAR *p0 = L"P", *c0 = L"C";
                        const WCHAR *p1 = L"Prov<&>\"'Grow1234567890", *c1 = L"Comp<&>\"'Host";
                        DWORD l0 = ((56u + (DWORD)((wcslen(p0) + 1 + wcslen(c0) + 1) * 2) + 4u) + 3u) & ~3u;
                        DWORD l1 = ((56u + (DWORD)((wcslen(p1) + 1 + wcslen(c1) + 1) * 2) + 4u) + 3u) & ~3u;
                        DWORD end_off = 48u + l0 + l1;
                        DWORD tot = end_off + 40u;
                        BYTE *eb = (BYTE *)calloc(1, tot);
                        if (eb) {
                            uint32_t hdr[12] = { 48, 0x654c664cu, 1, 1, 48, end_off, 3, 1, 0x10000000u, 0, 0, 48 };
                            memcpy(eb, hdr, sizeof(hdr));
                            /* Record 0 (small) */
                            uint32_t rh0[14] = { l0, 0x654c664cu, 1, 1700000001u, 1700000001u, 77 };
                            memcpy(eb + 48, rh0, sizeof(rh0));
                            memcpy(eb + 48 + 56, p0, (wcslen(p0) + 1) * 2);
                            memcpy(eb + 48 + 56 + (wcslen(p0) + 1) * 2, c0, (wcslen(c0) + 1) * 2);
                            memcpy(eb + 48 + l0 - 4, &l0, 4);
                            /* Record 1 (larger + XML special chars) */
                            uint32_t rh1[14] = { l1, 0x654c664cu, 2, 1700000002u, 1700000002u, 88 };
                            memcpy(eb + 48 + l0, rh1, sizeof(rh1));
                            memcpy(eb + 48 + l0 + 56, p1, (wcslen(p1) + 1) * 2);
                            memcpy(eb + 48 + l0 + 56 + (wcslen(p1) + 1) * 2, c1, (wcslen(c1) + 1) * 2);
                            memcpy(eb + 48 + l0 + l1 - 4, &l1, 4);
                            uint32_t eof[10] = { 40, 0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u, 48, end_off, 3, 1, 40 };
                            memcpy(eb + end_off, eof, sizeof(eof));
                            DWORD wr = 0;
                            CHECK(WriteFile(hf, eb, tot, &wr, NULL) && wr == tot, "WriteFile growing .evt");
                            free(eb);
                        }
                        CloseHandle(hf);
                        q = fnQuery(NULL, L"Application", L"*", 1 | 0x100);
                        CHECK(q != NULL, "EvtQuery(growing .evt)");
                        if (q) {
                            HANDLE batch[4];
                            DWORD got = 0;
                            CHECK(fnNext(q, 4, batch, 0, 0, &got) && got == 2,
                                  "R1 #2: growing .evt loaded got=%lu (want 2)", (unsigned long)got);
                            if (got == 2) {
                                WCHAR xbuf[2048];
                                DWORD used = 0, pcnt = 0;
                                BOOL rok = fnRender(NULL, batch[1], 1 /* EvtRenderEventXml */, sizeof(xbuf), xbuf, &used, &pcnt);
                                CHECK(rok && wcsstr(xbuf, L"Prov&lt;&amp;&gt;&quot;&apos;Grow1234567890") != NULL &&
                                      wcsstr(xbuf, L"<Computer>Comp&lt;&amp;&gt;&quot;&apos;Host</Computer>") != NULL,
                                      "R1 #2: build_event_xml escaping rok=%d", rok);
                            }
                            for (DWORD i = 0; i < got; i++) fnClose(batch[i]);
                            fnClose(q);
                        }
                    }
                }

                fnClear(NULL, L"Application", NULL, 0);
            }
            HeapFree(GetProcessHeap(), 0, c_unix);
        }
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 2. H21-S5-27: wldap32.cpp (ldap_parse_result >65536 chain entries + cycle)
 * ============================================================================ */
typedef struct TT_LDAPMessage {
    ULONG lm_msgid;
    ULONG lm_msgtype;
    void *lm_ber;
    struct TT_LDAPMessage *lm_chain;
    struct TT_LDAPMessage *lm_next;
    ULONG lm_time;
    void *Connection;
    void *Request;
    ULONG lm_returncode;
    USHORT lm_referral;
    BOOLEAN lm_chased;
    BOOLEAN lm_eom;
    BOOLEAN ConnectionReferenced;
} TT_LDAPMessage;

typedef struct {
    volatile USHORT port;
    HANDLE ready_ev;
    DWORD entry_count;
} LdapLongSrv;

static int send_all(SOCKET s, const char *buf, int len)
{
    int sent = 0;
    while (sent < len) {
        int r = send(s, buf + sent, len - sent, 0);
        if (r <= 0) return -1;
        sent += r;
    }
    return 0;
}

static DWORD WINAPI ldap_long_srv_thread(LPVOID p)
{
    LdapLongSrv *s = (LdapLongSrv *)p;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls == INVALID_SOCKET) { SetEvent(s->ready_ev); return 1; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) {
        closesocket(ls);
        SetEvent(s->ready_ev);
        return 1;
    }
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    s->port = ntohs(sa.sin_port);
    SetEvent(s->ready_ev);

    SOCKET cs = accept(ls, NULL, NULL);
    closesocket(ls);
    if (cs == INVALID_SOCKET) return 1;
    DWORD tv = 5000;
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    unsigned char buf[256];
    int n = recv(cs, (char *)buf, sizeof(buf), 0);
    if (n >= 5) {
        unsigned char msgid = buf[4];
        /* Minimal 11-byte SearchResultEntry: empty DN, empty attrs */
        unsigned char entry[] = { 0x30, 0x09, 0x02, 0x01, msgid, 0x64, 0x04, 0x04, 0x00, 0x30, 0x00 };
        unsigned char done[]  = { 0x30, 0x0c, 0x02, 0x01, msgid, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00 };
        /* Pack chunks of 4096 entries (45 KiB) for fast loopback streaming */
        const DWORD chunk_n = 4096;
        unsigned char *chunk = (unsigned char *)malloc(chunk_n * sizeof(entry));
        if (chunk) {
            for (DWORD i = 0; i < chunk_n; i++) memcpy(chunk + i * sizeof(entry), entry, sizeof(entry));
            DWORD rem = s->entry_count;
            while (rem > 0) {
                DWORD take = rem < chunk_n ? rem : chunk_n;
                if (send_all(cs, (const char *)chunk, (int)(take * sizeof(entry))) != 0) break;
                rem -= take;
            }
            free(chunk);
        }
        send_all(cs, (const char *)done, (int)sizeof(done));
        recv(cs, (char *)buf, sizeof(buf), 0);
    }
    closesocket(cs);
    return 0;
}

static void test_wldap32_chain(void)
{
    HMODULE mod = LoadLibraryA("wldap32.dll");
    CHECK(mod != NULL, "LoadLibrary(wldap32.dll)");
    if (!mod) return;

    typedef void *(__cdecl *pInitW)(WCHAR *, ULONG);
    typedef ULONG (__cdecl *pUnbind)(void *);
    typedef ULONG (__cdecl *pSearchSW)(void *, WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG, TT_LDAPMessage **);
    typedef ULONG (__cdecl *pParseW)(void *, TT_LDAPMessage *, ULONG *, WCHAR **, WCHAR **, WCHAR ***, void ***, BOOLEAN);
    typedef ULONG (__cdecl *pMsgFree)(TT_LDAPMessage *);

    pInitW    fnInit   = (pInitW)(void *)GetProcAddress(mod, "ldap_initW");
    pUnbind   fnUnbind = (pUnbind)(void *)GetProcAddress(mod, "ldap_unbind");
    pSearchSW fnSearch = (pSearchSW)(void *)GetProcAddress(mod, "ldap_search_sW");
    pParseW   fnParseW = (pParseW)(void *)GetProcAddress(mod, "ldap_parse_resultW");
    pMsgFree  fnFree   = (pMsgFree)(void *)GetProcAddress(mod, "ldap_msgfree");
    CHECK(fnInit && fnUnbind && fnSearch && fnParseW && fnFree, "wldap32 exports");
    if (!fnInit || !fnUnbind || !fnSearch || !fnParseW || !fnFree) { FreeLibrary(mod); return; }

    LdapLongSrv srv;
    srv.port = 0;
    srv.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    srv.entry_count = 65538u; /* > 65536 artificial steps cap */
    HANDLE th = CreateThread(NULL, 0, ldap_long_srv_thread, &srv, 0, NULL);
    WaitForSingleObject(srv.ready_ev, 2000);
    CloseHandle(srv.ready_ev);

    if (srv.port) {
        void *ld = fnInit(L"127.0.0.1", srv.port);
        CHECK(ld != NULL, "ldap_initW");
        if (ld) {
            TT_LDAPMessage *res = NULL;
            ULONG rc = fnSearch(ld, L"dc=test", 2, L"(objectClass=*)", NULL, 0, &res);
            CHECK(rc == 0 && res != NULL, "ldap_search_sW(65538 entries) rc=0x%lx", (unsigned long)rc);
            if (rc == 0 && res) {
                ULONG retc = 99;
                ULONG pr = fnParseW(ld, res, &retc, NULL, NULL, NULL, NULL, FALSE);
                CHECK(pr == 0 && retc == 0,
                      "H21-S5-27: ldap_parse_resultW(65538 entries) pr=0x%lx retc=0x%lx (want 0/0)",
                      (unsigned long)pr, (unsigned long)retc);

                /* Floyd cycle detection must still reject a self-loop cleanly */
                TT_LDAPMessage *saved = res->lm_chain;
                res->lm_chain = res;
                ULONG cpr = fnParseW(ld, res, &retc, NULL, NULL, NULL, NULL, FALSE);
                CHECK(cpr == 0x54u, "H21-S5-27: cycle detection pr=0x%lx (want 0x54)", (unsigned long)cpr);
                res->lm_chain = saved;
                fnFree(res);
            }
            fnUnbind(ld);
        }
    }
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    FreeLibrary(mod);
}

/* ============================================================================
 * 3. H21-S5-28: rasapi32_pbk.cpp (secret_put / secret_get round-trip)
 * ============================================================================ */
static void test_rasapi32_secret(void)
{
    HMODULE h = LoadLibraryA("rasapi32.dll");
    CHECK(h != NULL, "LoadLibrary(rasapi32.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *pSetEntryW)(LPCWSTR, LPCWSTR, void *, DWORD, BYTE *, DWORD);
    typedef DWORD (WINAPI *pDelEntryW)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *pSetEapW)(HANDLE, LPCWSTR, LPCWSTR, BYTE *, DWORD);
    typedef DWORD (WINAPI *pGetEapW)(HANDLE, LPCWSTR, LPCWSTR, BYTE *, DWORD *);

    pSetEntryW fnSetEntry = (pSetEntryW)(void *)GetProcAddress(h, "RasSetEntryPropertiesW");
    pDelEntryW fnDelEntry = (pDelEntryW)(void *)GetProcAddress(h, "RasDeleteEntryW");
    pSetEapW   fnSetEap   = (pSetEapW)(void *)GetProcAddress(h, "RasSetEapUserDataW");
    pGetEapW   fnGetEap   = (pGetEapW)(void *)GetProcAddress(h, "RasGetEapUserDataW");
    CHECK(fnSetEntry && fnDelEntry && fnSetEap && fnGetEap, "rasapi32 exports");
    if (!fnSetEntry || !fnDelEntry || !fnSetEap || !fnGetEap) { FreeLibrary(h); return; }

    DWORD entry_sz = 0;
    typedef DWORD (WINAPI *pGetEntryW)(LPCWSTR, LPCWSTR, void *, DWORD *, BYTE *, DWORD *);
    pGetEntryW fnGetEntry = (pGetEntryW)(void *)GetProcAddress(h, "RasGetEntryPropertiesW");
    if (fnGetEntry) fnGetEntry(NULL, NULL, NULL, &entry_sz, NULL, NULL);
    CHECK(entry_sz >= 1024, "RasGetEntryPropertiesW default size=%lu", (unsigned long)entry_sz);
    BYTE *ent = entry_sz ? (BYTE *)calloc(1, entry_sz) : NULL;
    if (ent && fnGetEntry) {
        *(DWORD *)ent = entry_sz;
        DWORD cb_def = entry_sz;
        CHECK(fnGetEntry(NULL, L"", ent, &cb_def, NULL, NULL) == 0, "RasGetEntryPropertiesW default template");
        DWORD r = fnSetEntry(NULL, L"H21S5VPN", ent, entry_sz, NULL, 0);
        CHECK(r == 0, "RasSetEntryPropertiesW r=%lu", (unsigned long)r);
        if (r == 0) {
            const DWORD eap_sz = 512u * 1024u; /* 512 KiB EAP secret round-trip */
            BYTE *blob = (BYTE *)malloc(eap_sz);
            BYTE *got  = (BYTE *)malloc(eap_sz);
            CHECK(blob && got, "alloc 512KiB EAP buffers");
            if (blob && got) {
                for (DWORD i = 0; i < eap_sz; i++) blob[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
                r = fnSetEap(NULL, NULL, L"H21S5VPN", blob, eap_sz);
                CHECK(r == 0, "H21-S5-28: RasSetEapUserDataW(512KiB) r=%lu", (unsigned long)r);
                DWORD cb = eap_sz;
                r = fnGetEap(NULL, NULL, L"H21S5VPN", got, &cb);
                CHECK(r == 0 && cb == eap_sz && memcmp(got, blob, eap_sz) == 0,
                      "H21-S5-28: RasGetEapUserDataW(512KiB) r=%lu cb=%lu", (unsigned long)r, (unsigned long)cb);
                fnSetEap(NULL, NULL, L"H21S5VPN", NULL, 0);
            }
            free(blob);
            free(got);
            fnDelEntry(NULL, L"H21S5VPN");
        }
        free(ent);
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 4. H21-S5-29: samlib.cpp (5 batch APIs >65536)
 * ============================================================================ */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } SAM_USTR;

static void test_samlib_uncapped(void)
{
    HMODULE h = LoadLibraryA("samlib.dll");
    CHECK(h != NULL, "LoadLibrary(samlib.dll)");
    if (!h) return;

    typedef LONG (WINAPI *pSamConnect)(SAM_USTR *, HANDLE *, ULONG, void *);
    typedef LONG (WINAPI *pSamClose)(HANDLE);
    typedef LONG (WINAPI *pSamFree)(void *);
    typedef LONG (WINAPI *pSamLookupDom)(HANDLE, SAM_USTR *, void **);
    typedef LONG (WINAPI *pSamOpenDom)(HANDLE, ULONG, void *, HANDLE *);
    typedef LONG (WINAPI *pSamLookupIds)(HANDLE, ULONG, ULONG *, SAM_USTR **, ULONG **);
    typedef LONG (WINAPI *pSamLookupNms)(HANDLE, ULONG, SAM_USTR *, ULONG **, ULONG **);
    typedef LONG (WINAPI *pSamCreateAlias)(HANDLE, SAM_USTR *, ULONG, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pSamDelAlias)(HANDLE);
    typedef LONG (WINAPI *pSamAddMulti)(HANDLE, void **, ULONG);
    typedef LONG (WINAPI *pSamRemMulti)(HANDLE, void **, ULONG);
    typedef LONG (WINAPI *pSamGetAliasMem)(HANDLE, ULONG, void **, ULONG *, ULONG **);
    typedef LONG (WINAPI *pSamRidToSid)(HANDLE, ULONG, void **);

    pSamConnect     fnConnect = (pSamConnect)(void *)GetProcAddress(h, "SamConnect");
    pSamClose       fnClose   = (pSamClose)(void *)GetProcAddress(h, "SamCloseHandle");
    pSamFree        fnFree    = (pSamFree)(void *)GetProcAddress(h, "SamFreeMemory");
    pSamLookupDom   fnLookDom = (pSamLookupDom)(void *)GetProcAddress(h, "SamLookupDomainInSamServer");
    pSamOpenDom     fnOpenDom = (pSamOpenDom)(void *)GetProcAddress(h, "SamOpenDomain");
    pSamLookupIds   fnLookIds = (pSamLookupIds)(void *)GetProcAddress(h, "SamLookupIdsInDomain");
    pSamLookupNms   fnLookNms = (pSamLookupNms)(void *)GetProcAddress(h, "SamLookupNamesInDomain");
    pSamCreateAlias fnCrAlias = (pSamCreateAlias)(void *)GetProcAddress(h, "SamCreateAliasInDomain");
    pSamDelAlias    fnDlAlias = (pSamDelAlias)(void *)GetProcAddress(h, "SamDeleteAlias");
    pSamAddMulti    fnAddM    = (pSamAddMulti)(void *)GetProcAddress(h, "SamAddMultipleMembersToAlias");
    pSamRemMulti    fnRemM    = (pSamRemMulti)(void *)GetProcAddress(h, "SamRemoveMultipleMembersFromAlias");
    pSamGetAliasMem fnGetMem  = (pSamGetAliasMem)(void *)GetProcAddress(h, "SamGetAliasMembership");
    pSamRidToSid    fnRidSid  = (pSamRidToSid)(void *)GetProcAddress(h, "SamRidToSid");
    CHECK(fnConnect && fnClose && fnFree && fnLookDom && fnOpenDom && fnLookIds &&
          fnLookNms && fnCrAlias && fnDlAlias && fnAddM && fnRemM && fnGetMem && fnRidSid, "samlib exports");
    if (!fnConnect || !fnOpenDom || !fnLookIds || !fnLookNms || !fnCrAlias || !fnAddM || !fnRemM || !fnGetMem) {
        FreeLibrary(h);
        return;
    }

    HANDLE hSrv = NULL, hDom = NULL;
    void *domSid = NULL;
    CHECK(fnConnect(NULL, &hSrv, 0x000F003Fu, NULL) == 0 && hSrv, "SamConnect");
    WCHAR builtin_w[] = L"Builtin";
    SAM_USTR uBuilt = { (USHORT)(7 * 2), (USHORT)(8 * 2), builtin_w };
    CHECK(fnLookDom(hSrv, &uBuilt, &domSid) == 0 && domSid, "SamLookupDomain");
    CHECK(fnOpenDom(hSrv, 0x000F07FFu, domSid, &hDom) == 0 && hDom, "SamOpenDomain");
    if (domSid) fnFree(domSid);

    const ULONG N = 65537u;
    if (hDom) {
        ULONG *rids = (ULONG *)calloc(N, sizeof(ULONG));
        SAM_USTR *unms = (SAM_USTR *)calloc(N, sizeof(SAM_USTR));
        void **sids = (void **)calloc(N, sizeof(void *));
        CHECK(rids && unms && sids, "alloc 65537 SAM arrays");
        if (rids && unms && sids) {
            rids[0] = 544u; /* Administrators */
            SAM_USTR *names = NULL;
            ULONG *uses = NULL, *out_rids = NULL;
            LONG st = fnLookIds(hDom, N, rids, &names, &uses);
            CHECK(st == 0x00000107L /* STATUS_SOME_NOT_MAPPED */ && names && uses && uses[0] == 4,
                  "H21-S5-29: SamLookupIdsInDomain(65537) st=0x%08lx", (unsigned long)st);
            if (names) {
                unms[0] = names[0];
                LONG st2 = fnLookNms(hDom, N, unms, &out_rids, &uses);
                CHECK(st2 == 0x00000107L && out_rids && uses && out_rids[0] == 544u,
                      "H21-S5-29: SamLookupNamesInDomain(65537) st=0x%08lx", (unsigned long)st2);
                if (out_rids) fnFree(out_rids);
                if (uses) fnFree(uses);
                fnFree(names);
            }

            WCHAR aname[] = L"H21S5Alias1440";
            SAM_USTR uAlias = { (USHORT)(wcslen(aname) * 2), (USHORT)((wcslen(aname) + 1) * 2), aname };
            HANDLE hAlias = NULL;
            ULONG arid = 0;
            st = fnCrAlias(hDom, &uAlias, 0x000F001Fu, &hAlias, &arid);
            CHECK(st == 0 && hAlias, "SamCreateAliasInDomain st=0x%08lx", (unsigned long)st);
            if (hAlias) {
                void *tsid = NULL;
                if (fnRidSid(hDom, arid, &tsid) == 0 && tsid) {
                    for (ULONG i = 0; i < N; i++) sids[i] = tsid;
                    st = fnAddM(hAlias, sids, N);
                    CHECK(st == 0, "H21-S5-29: SamAddMultipleMembersToAlias(65537) st=0x%08lx", (unsigned long)st);

                    ULONG mcnt = 0, *aliases = NULL;
                    st = fnGetMem(hDom, N, sids, &mcnt, &aliases);
                    CHECK(st == 0 && mcnt >= 1 && aliases,
                          "H21-S5-29: SamGetAliasMembership(65537) st=0x%08lx mcnt=%lu",
                          (unsigned long)st, (unsigned long)mcnt);
                    if (aliases) fnFree(aliases);

                    st = fnRemM(hAlias, sids, N);
                    CHECK(st == 0, "H21-S5-29: SamRemoveMultipleMembersFromAlias(65537) st=0x%08lx", (unsigned long)st);
                    fnFree(tsid);
                }
                fnDlAlias(hAlias);
            }

            /* Overflow count must still reject cleanly */
            names = NULL; uses = NULL;
            st = fnLookIds(hDom, 0x40000001u, rids, &names, &uses);
            CHECK(st == (LONG)0xC000000Du /* STATUS_INVALID_PARAMETER */,
                  "H21-S5-29: SamLookupIdsInDomain(overflow) st=0x%08lx", (unsigned long)st);
        }
        free(rids);
        free(unms);
        free(sids);
        fnClose(hDom);
    }
    if (hSrv) fnClose(hSrv);
    FreeLibrary(h);
}

/* ============================================================================
 * 5. H21-S5-30: winscard.cpp (SCardGetStatusChangeW & SCardLocateCardsW >4096)
 * ============================================================================ */
typedef struct {
    LPCWSTR szReader;
    LPVOID  pvUserData;
    DWORD   dwCurrentState;
    DWORD   dwEventState;
    DWORD   cbAtr;
    BYTE    rgbAtr[36];
} TT_SCARD_READERSTATEW;

static void test_winscard_uncapped(void)
{
    HMODULE h = LoadLibraryA("winscard.dll");
    CHECK(h != NULL, "LoadLibrary(winscard.dll)");
    if (!h) return;

    typedef LONG (WINAPI *pEst)(DWORD, const void *, const void *, ULONG_PTR *);
    typedef LONG (WINAPI *pRel)(ULONG_PTR);
    typedef LONG (WINAPI *pGetStW)(ULONG_PTR, DWORD, TT_SCARD_READERSTATEW *, DWORD);
    typedef LONG (WINAPI *pLocW)(ULONG_PTR, LPCWSTR, TT_SCARD_READERSTATEW *, DWORD);

    pEst    fnEst = (pEst)(void *)GetProcAddress(h, "SCardEstablishContext");
    pRel    fnRel = (pRel)(void *)GetProcAddress(h, "SCardReleaseContext");
    pGetStW fnGsc = (pGetStW)(void *)GetProcAddress(h, "SCardGetStatusChangeW");
    pLocW   fnLoc = (pLocW)(void *)GetProcAddress(h, "SCardLocateCardsW");
    CHECK(fnEst && fnRel && fnGsc && fnLoc, "winscard exports");
    if (!fnEst || !fnRel || !fnGsc || !fnLoc) { FreeLibrary(h); return; }

    ULONG_PTR ctx = 0;
    CHECK(fnEst(0, NULL, NULL, &ctx) == 0 && ctx, "SCardEstablishContext");
    if (ctx) {
        const DWORD N = 4097u;
        TT_SCARD_READERSTATEW *st = (TT_SCARD_READERSTATEW *)calloc(N, sizeof(*st));
        CHECK(st != NULL, "alloc 4097 SCARD_READERSTATEW");
        if (st) {
            for (DWORD i = 0; i < N; i++) {
                st[i].szReader = L"NonExistentReader1440";
                st[i].dwCurrentState = (i + 1 == N) ? 0u /* UNAWARE */ : 1u /* IGNORE */;
            }
            LONG r1 = fnGsc(ctx, 0, st, N);
            CHECK(r1 == 0 && (st[N - 1].dwEventState & 0x0004u /* UNKNOWN */),
                  "H21-S5-30: SCardGetStatusChangeW(4097) r=0x%lx ev=0x%lx",
                  (unsigned long)r1, (unsigned long)st[N - 1].dwEventState);

            st[N - 1].dwEventState = 0;
            LONG r2 = fnLoc(ctx, L"TestCard\0", st, N);
            CHECK(r2 == 0 && (st[N - 1].dwEventState & 0x0004u /* UNKNOWN */),
                  "H21-S5-30: SCardLocateCardsW(4097) r=0x%lx ev=0x%lx",
                  (unsigned long)r2, (unsigned long)st[N - 1].dwEventState);
            free(st);
        }
        fnRel(ctx);
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 6. H21-S5-31: dhcpcsvc.cpp (MSFT vendor >65536/>4096 & DHCPv6 user class >65536)
 * ============================================================================ */
typedef struct {
    ULONG Flags;
    ULONG OptionId;
    BOOL  IsVendor;
    LPBYTE Data;
    DWORD nBytesData;
} TT_DHCPCAPI_PARAMS;

typedef struct {
    ULONG nParams;
    TT_DHCPCAPI_PARAMS *Params;
} TT_DHCPCAPI_PARAMS_ARRAY;

static void test_dhcpcsvc_uncapped(void)
{
    /* Find loopback adapter alias via GetIfTable2 */
    PMIB_IF_TABLE2 tbl = NULL;
    CHECK(GetIfTable2(&tbl) == NO_ERROR && tbl && tbl->NumEntries > 0, "GetIfTable2");
    if (!tbl || tbl->NumEntries == 0) return;
    WCHAR alias[256] = { 0 };
    for (ULONG i = 0; i < tbl->NumEntries; i++) {
        if (tbl->Table[i].Type == IF_TYPE_SOFTWARE_LOOPBACK) {
            wcsncpy(alias, tbl->Table[i].Alias, 255);
            break;
        }
    }
    if (!alias[0]) wcsncpy(alias, tbl->Table[0].Alias, 255);
    FreeMibTable(tbl);

    HMODULE h4 = LoadLibraryA("dhcpcsvc.dll");
    HMODULE h6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(h4 && h6, "LoadLibrary dhcpcsvc/dhcpcsvc6");
    if (!h4 || !h6) { if (h4) FreeLibrary(h4); if (h6) FreeLibrary(h6); return; }

    typedef DWORD (WINAPI *pSetMsft)(WCHAR *, BYTE *, DWORD, DWORD, BYTE *, DWORD);
    typedef DWORD (WINAPI *pReqParams)(DWORD, void *, WCHAR *, void *, TT_DHCPCAPI_PARAMS_ARRAY, TT_DHCPCAPI_PARAMS_ARRAY, BYTE *, DWORD *, WCHAR *);
    typedef DWORD (WINAPI *pV6SetUC)(WCHAR *, DWORD, BYTE *);
    typedef DWORD (WINAPI *pV6GetUC)(DWORD, WCHAR *, DWORD *, BYTE *);

    pSetMsft   fnSetMsft = (pSetMsft)(void *)GetProcAddress(h4, "DhcpSetMSFTVendorSpecificOptions");
    pReqParams fnReqP    = (pReqParams)(void *)GetProcAddress(h4, "DhcpRequestParams");
    pV6SetUC   fnV6Set   = (pV6SetUC)(void *)GetProcAddress(h6, "Dhcpv6SetUserClass");
    pV6GetUC   fnV6Get   = (pV6GetUC)(void *)GetProcAddress(h6, "Dhcpv6GetUserClasses");
    CHECK(fnSetMsft && fnReqP && fnV6Set && fnV6Get, "dhcpcsvc exports");

    const DWORD big_sz = 70000u; /* > 65536 */
    const DWORD vcls_sz = 5000u; /* > 4096 */
    BYTE *big = (BYTE *)malloc(big_sz);
    BYTE *vcls = (BYTE *)malloc(vcls_sz);
    BYTE *out = (BYTE *)malloc(big_sz + 1024u);
    if (big && vcls && out && fnSetMsft && fnReqP && fnV6Set && fnV6Get) {
        for (DWORD i = 0; i < big_sz; i++) big[i] = (BYTE)((i * 13u + 5u) & 0xFFu);
        memset(vcls, 'V', vcls_sz);

        DWORD r = fnSetMsft(alias, big, big_sz, vcls_sz, vcls, 0);
        CHECK(r == 0, "H21-S5-31: DhcpSetMSFTVendorSpecificOptions(70000, 5000) r=%lu", (unsigned long)r);

        TT_DHCPCAPI_PARAMS vp = { 0, 1, TRUE, NULL, 0 };
        TT_DHCPCAPI_PARAMS_ARRAY sa = { 0, NULL }, ra = { 1, &vp };
        DWORD osz = big_sz + 1024u;
        r = fnReqP(2 /* SYNCHRONOUS */, NULL, alias, NULL, sa, ra, out, &osz, NULL);
        CHECK(r == 0 && vp.nBytesData == big_sz && vp.Data && memcmp(vp.Data, big, big_sz) == 0,
              "H21-S5-31: DhcpRequestParams(IsVendor) round-trip r=%lu n=%lu", (unsigned long)r, (unsigned long)vp.nBytesData);
        fnSetMsft(alias, NULL, 0, 0, NULL, 0);

        r = fnV6Set(alias, big_sz, big);
        CHECK(r == 0, "H21-S5-31: Dhcpv6SetUserClass(70000) r=%lu", (unsigned long)r);
        /* R1 #3b pin: size-only & small-buffer queries return ERROR_MORE_DATA with exact length */
        osz = 0;
        r = fnV6Get(0, alias, &osz, NULL);
        CHECK(r == ERROR_MORE_DATA && osz == big_sz,
              "R1 #3b: Dhcpv6GetUserClasses(NULL) r=%lu osz=%lu (want 234/%lu)",
              (unsigned long)r, (unsigned long)osz, (unsigned long)big_sz);
        osz = 16;
        r = fnV6Get(0, alias, &osz, out);
        CHECK(r == ERROR_MORE_DATA && osz == big_sz,
              "R1 #3b: Dhcpv6GetUserClasses(small) r=%lu osz=%lu (want 234/%lu)",
              (unsigned long)r, (unsigned long)osz, (unsigned long)big_sz);
        osz = big_sz + 1024u;
        r = fnV6Get(0, alias, &osz, out);
        CHECK(r == 0 && osz == big_sz && memcmp(out, big, big_sz) == 0,
              "H21-S5-31: Dhcpv6GetUserClasses(70000) r=%lu osz=%lu", (unsigned long)r, (unsigned long)osz);
        fnV6Set(alias, 0, NULL);
    }
    free(big);
    free(vcls);
    free(out);
    FreeLibrary(h4);
    FreeLibrary(h6);
}

/* ============================================================================
 * 7. H21-S5-32: netapi32_ext.cpp (Audit, ErrorLog, NetpSetConfigTStrArray)
 * ============================================================================ */
typedef struct { DWORD time, last_flags, offset, rec_offset; } TT_HLOG;
typedef struct { DWORD ae_len, ae_reserved, ae_time, ae_type, ae_data_offset, ae_data_size; } TT_AUDIT_ENTRY;
typedef struct {
    DWORD el_len, el_reserved, el_time, el_error;
    LPWSTR el_name, el_text;
    LPBYTE el_data;
    DWORD el_data_size, el_nstrings;
} TT_ERROR_LOG;

static void test_netapi32_uncapped(void)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "LoadLibrary(netapi32.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *pBufFree)(LPVOID);
    typedef DWORD (WINAPI *pAudClr)(LPCWSTR, LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *pAudWr)(DWORD, LPBYTE, DWORD, LPCWSTR, LPBYTE);
    typedef DWORD (WINAPI *pAudRd)(LPCWSTR, LPCWSTR, TT_HLOG *, DWORD, LPDWORD, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *pErrClr)(LPCWSTR, LPCWSTR, LPBYTE);
    typedef DWORD (WINAPI *pErrWr)(LPBYTE, DWORD, LPCWSTR, LPBYTE, DWORD, LPBYTE, DWORD, LPBYTE);
    typedef DWORD (WINAPI *pErrRd)(LPCWSTR, LPWSTR, TT_HLOG *, DWORD, LPDWORD, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *pCfgOpen)(LPVOID *, LPCWSTR, LPCWSTR, BOOL);
    typedef DWORD (WINAPI *pCfgClose)(LPVOID);
    typedef DWORD (WINAPI *pSetArr)(LPVOID, LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *pGetArr)(LPVOID, LPCWSTR, LPWSTR *);

    pBufFree  fnFree   = (pBufFree)(void *)GetProcAddress(h, "NetApiBufferFree");
    pAudClr   fnAudClr = (pAudClr)(void *)GetProcAddress(h, "NetAuditClear");
    pAudWr    fnAudWr  = (pAudWr)(void *)GetProcAddress(h, "NetAuditWrite");
    pAudRd    fnAudRd  = (pAudRd)(void *)GetProcAddress(h, "NetAuditRead");
    pErrClr   fnErrClr = (pErrClr)(void *)GetProcAddress(h, "NetErrorLogClear");
    pErrWr    fnErrWr  = (pErrWr)(void *)GetProcAddress(h, "NetErrorLogWrite");
    pErrRd    fnErrRd  = (pErrRd)(void *)GetProcAddress(h, "NetErrorLogRead");
    pCfgOpen  fnCfgOp  = (pCfgOpen)(void *)GetProcAddress(h, "NetpOpenConfigData");
    pCfgClose fnCfgCl  = (pCfgClose)(void *)GetProcAddress(h, "NetpCloseConfigData");
    pSetArr   fnSetArr = (pSetArr)(void *)GetProcAddress(h, "NetpSetConfigTStrArray");
    pGetArr   fnGetArr = (pGetArr)(void *)GetProcAddress(h, "NetpGetConfigTStrArray");
    CHECK(fnFree && fnAudClr && fnAudWr && fnAudRd && fnErrClr && fnErrWr && fnErrRd &&
          fnCfgOp && fnCfgCl && fnSetArr && fnGetArr, "netapi32 exports");
    if (!fnFree || !fnAudClr || !fnAudWr || !fnAudRd || !fnErrClr || !fnErrWr || !fnErrRd ||
        !fnCfgOp || !fnCfgCl || !fnSetArr || !fnGetArr) { FreeLibrary(h); return; }

    /* 7a. NetAuditWrite: >1024 records AND >65536-byte payload */
    const DWORD big_sz = 70000u;
    BYTE *big = (BYTE *)malloc(big_sz);
    CHECK(big != NULL, "alloc 70KB netapi payload");
    if (big) {
        memset(big, 0x5A, big_sz);
        fnAudClr(NULL, NULL, L"H21S5Aud");
        CHECK(fnAudWr(1001u, big, big_sz, L"H21S5Aud", NULL) == 0, "NetAuditWrite(0, 70KB)");
        BYTE tiny[4] = { 1, 2, 3, 4 };
        for (DWORD i = 1; i < 1030u; i++) {
            DWORD r = fnAudWr(1001u + i, tiny, 4, L"H21S5Aud", NULL);
            if (r != 0) { CHECK(0, "NetAuditWrite(%lu) r=%lu", (unsigned long)i, (unsigned long)r); break; }
        }
        TT_HLOG hlog = { 0 };
        LPBYTE rbuf = NULL;
        DWORD bread = 0, avail = 0;
        DWORD rr = fnAudRd(NULL, L"H21S5Aud", &hlog, 0, NULL, 0, 1, &rbuf, 0xFFFFFFFFu, &bread, &avail);
        CHECK(rr == 0 && rbuf && bread > big_sz, "NetAuditRead r=%lu bread=%lu", (unsigned long)rr, (unsigned long)bread);
        if (rbuf) {
            DWORD cnt = 0;
            DWORD first_type = 0, first_dsz = 0;
            BYTE *p = rbuf, *end = rbuf + bread;
            while (p + sizeof(TT_AUDIT_ENTRY) <= end) {
                TT_AUDIT_ENTRY *ae = (TT_AUDIT_ENTRY *)p;
                if (ae->ae_len < sizeof(TT_AUDIT_ENTRY) || p + ae->ae_len > end) break;
                if (cnt == 0) { first_type = ae->ae_type; first_dsz = ae->ae_data_size; }
                cnt++;
                p += ae->ae_len;
            }
            CHECK(cnt == 1030u && first_type == 1001u && first_dsz == big_sz,
                  "H21-S5-32: NetAuditRead cnt=%lu (want 1030) first_type=%lu first_dsz=%lu (want %lu)",
                  (unsigned long)cnt, (unsigned long)first_type, (unsigned long)first_dsz, (unsigned long)big_sz);
            fnFree(rbuf);
        }
        fnAudClr(NULL, NULL, L"H21S5Aud");

        /* 7b. NetErrorLogWrite: 40 insertion strings (>32), one >1100 chars, >65536 data, >1024 records */
        fnErrClr(NULL, NULL, NULL);
        const DWORD nstrs = 40u;
        WCHAR *msgbuf = (WCHAR *)calloc(4096, sizeof(WCHAR));
        if (msgbuf) {
            WCHAR *wp = msgbuf;
            for (DWORD i = 0; i < nstrs; i++) {
                if (i == 0) {
                    for (int k = 0; k < 1100; k++) *wp++ = L'E';
                    *wp++ = 0;
                } else {
                    int l = swprintf(wp, 32, L"s%lu", (unsigned long)i);
                    wp += l + 1;
                }
            }
            CHECK(fnErrWr(NULL, 5001u, L"H21S5Comp", big, big_sz, (LPBYTE)msgbuf, nstrs, NULL) == 0,
                  "NetErrorLogWrite(0, 40 strs, 70KB)");
            free(msgbuf);
        }
        for (DWORD i = 1; i < 1030u; i++) {
            DWORD r = fnErrWr(NULL, 5001u + i, L"H21S5Comp", tiny, 4, NULL, 0, NULL);
            if (r != 0) { CHECK(0, "NetErrorLogWrite(%lu) r=%lu", (unsigned long)i, (unsigned long)r); break; }
        }
        memset(&hlog, 0, sizeof(hlog));
        rbuf = NULL; bread = 0; avail = 0;
        rr = fnErrRd(NULL, NULL, &hlog, 0, NULL, 0, 1, &rbuf, 0xFFFFFFFFu, &bread, &avail);
        CHECK(rr == 0 && rbuf, "NetErrorLogRead r=%lu", (unsigned long)rr);
        if (rbuf) {
            TT_ERROR_LOG *arr = (TT_ERROR_LOG *)rbuf;
            CHECK(bread >= 1030u * sizeof(TT_ERROR_LOG) + big_sz,
                  "H21-S5-32: NetErrorLogRead bread=%lu (want >= %lu)",
                  (unsigned long)bread, (unsigned long)(1030u * sizeof(TT_ERROR_LOG) + big_sz));
            CHECK(arr[0].el_error == 5001u && arr[0].el_nstrings == 40u && arr[0].el_data_size == big_sz,
                  "H21-S5-32: NetErrorLogRead[0] err=%lu nstrs=%lu (want 40) dsz=%lu (want %lu)",
                  (unsigned long)arr[0].el_error, (unsigned long)arr[0].el_nstrings,
                  (unsigned long)arr[0].el_data_size, (unsigned long)big_sz);
            /* R1 #3a pin: verify direct-written multi-string el_text contents & trailing double-NUL */
            if (arr[0].el_text) {
                CHECK(wcslen(arr[0].el_text) == 1100 && arr[0].el_text[0] == L'E' &&
                      wcscmp(arr[0].el_text + 1101, L"s1") == 0,
                      "R1 #3a: NetErrorLogRead[0] el_text multi-string preserved");
            }
            if (bread >= 1030u * sizeof(TT_ERROR_LOG)) {
                CHECK(arr[1029].el_error == 5001u + 1029u,
                      "H21-S5-32: NetErrorLogRead[1029] err=%lu (want 6030)", (unsigned long)arr[1029].el_error);
            }
            fnFree(rbuf);
        }
        /* R1 #1/#3a pin: bounded prefmaxlen returns ERROR_MORE_DATA and tiny prefmaxlen returns NERR_BufTooSmall (2123) */
        memset(&hlog, 0, sizeof(hlog));
        rbuf = NULL; bread = 0; avail = 0;
        rr = fnErrRd(NULL, NULL, &hlog, 0, NULL, 0, 1, &rbuf, 4, &bread, &avail);
        CHECK(rr == 2123u && !rbuf && avail >= big_sz,
              "R1 #1: NetErrorLogRead(prefmaxlen=4) r=%lu avail=%lu", (unsigned long)rr, (unsigned long)avail);
        rbuf = NULL; bread = 0; avail = 0;
        rr = fnErrRd(NULL, NULL, &hlog, 0, NULL, 0, 1, &rbuf, big_sz + 8192u, &bread, &avail);
        CHECK(rr == ERROR_MORE_DATA && rbuf && bread <= big_sz + 8192u && avail > bread,
              "R1 #1: NetErrorLogRead(partial prefmaxlen) r=%lu bread=%lu avail=%lu",
              (unsigned long)rr, (unsigned long)bread, (unsigned long)avail);
        if (rbuf) fnFree(rbuf);
        fnErrClr(NULL, NULL, NULL);
        free(big);
    }

    /* 7c. NetpSetConfigTStrArray > 65536 WCHARs */
    LPVOID ch = NULL;
    CHECK(fnCfgOp(&ch, NULL, L"H21S5Cfg", FALSE) == 0 && ch, "NetpOpenConfigData");
    if (ch) {
        const size_t total_w = 70000;
        WCHAR *msz = (WCHAR *)calloc(total_w + 4, sizeof(WCHAR));
        if (msz) {
            /* 70 strings of 999 chars + NUL = 70,000 WCHARs + final NUL */
            WCHAR *wp = msz;
            for (int i = 0; i < 70; i++) {
                for (int k = 0; k < 999; k++) *wp++ = (WCHAR)(L'A' + (i % 26));
                *wp++ = 0;
            }
            *wp++ = 0;
            DWORD sr = fnSetArr(ch, L"BigMulti", msz);
            CHECK(sr == 0, "H21-S5-32: NetpSetConfigTStrArray(70000 WCHARs) r=%lu", (unsigned long)sr);
            LPWSTR got = NULL;
            DWORD gr = fnGetArr(ch, L"BigMulti", &got);
            CHECK(gr == 0 && got != NULL && memcmp(got, msz, (total_w + 1) * sizeof(WCHAR)) == 0,
                  "H21-S5-32: NetpGetConfigTStrArray(70000 WCHARs) r=%lu", (unsigned long)gr);
            if (got) fnFree(got);
            free(msz);
        }
        fnCfgCl(ch);
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 8. H21-S5-33: setupapi_inf.cpp (>4096 live event groups & text log sections)
 * ============================================================================ */
static void test_setupapi_handles(void)
{
    HMODULE h = LoadLibraryA("setupapi.dll");
    CHECK(h != NULL, "LoadLibrary(setupapi.dll)");
    if (!h) return;

    typedef BOOL  (WINAPI *pCrGrp)(uint64_t, DWORD, DWORD, uint64_t *);
    typedef BOOL  (WINAPI *pClGrp)(uint64_t, DWORD);
    typedef DWORD (WINAPI *pCrSecW)(const WCHAR *, DWORD, const WCHAR *, uint64_t *);
    typedef DWORD (WINAPI *pClSec)(uint64_t, DWORD);

    pCrGrp  fnCrGrp = (pCrGrp)(void *)GetProcAddress(h, "SetupInstallLogCreateEventGroup");
    pClGrp  fnClGrp = (pClGrp)(void *)GetProcAddress(h, "SetupInstallLogCloseEventGroup");
    pCrSecW fnCrSec = (pCrSecW)(void *)GetProcAddress(h, "pSetupCreateTextLogSectionW");
    pClSec  fnClSec = (pClSec)(void *)GetProcAddress(h, "pSetupCloseTextLogSection");
    CHECK(fnCrGrp && fnClGrp && fnCrSec && fnClSec, "setupapi log exports");
    if (!fnCrGrp || !fnClGrp || !fnCrSec || !fnClSec) { FreeLibrary(h); return; }

    const DWORD N = 4100u;
    uint64_t *ids = (uint64_t *)calloc(N, sizeof(uint64_t));
    if (ids) {
        for (DWORD i = 0; i < N; i++) {
            if (!fnCrGrp(0, 0, 0, &ids[i])) {
                CHECK(0, "SetupInstallLogCreateEventGroup(%lu) failed", (unsigned long)i);
                break;
            }
        }
        BOOL ok0 = fnClGrp(ids[0], 0);
        CHECK(ok0, "H21-S5-33: oldest event group still live after 4100 creates (gle=%lu)", (unsigned long)GetLastError());
        for (DWORD i = 1; i < N; i++) if (ids[i]) fnClGrp(ids[i], 0);

        memset(ids, 0, N * sizeof(uint64_t));
        for (DWORD i = 0; i < N; i++) {
            if (!fnCrSec(L"sec", 1, NULL, &ids[i])) {
                CHECK(0, "pSetupCreateTextLogSectionW(%lu) failed", (unsigned long)i);
                break;
            }
        }
        DWORD sok0 = fnClSec(ids[0], 0);
        CHECK(sok0 != 0, "H21-S5-33: oldest text log section still live after 4100 creates");
        for (DWORD i = 1; i < N; i++) if (ids[i]) fnClSec(ids[i], 0);
        free(ids);
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 9. H21-S5-34: msi_package.cpp (DrLocator O(N) leading-slash strip)
 * ============================================================================ */
static void test_msi_drlocator_linear(void)
{
    HMODULE h = LoadLibraryA("msi.dll");
    CHECK(h != NULL, "LoadLibrary(msi.dll)");
    if (!h) return;

    typedef UINT (WINAPI *pOpenDbW)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pOpenViewW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pViewExec)(DWORD, DWORD);
    typedef UINT (WINAPI *pDbCommit)(DWORD);
    typedef UINT (WINAPI *pCloseH)(DWORD);
    typedef UINT (WINAPI *pOpenPkgW)(LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pSetPropW)(DWORD, LPCWSTR, LPCWSTR);
    typedef UINT (WINAPI *pGetPropW)(DWORD, LPCWSTR, LPWSTR, DWORD *);
    typedef UINT (WINAPI *pDoActW)(DWORD, LPCWSTR);

    pOpenDbW   fnOpenDb = (pOpenDbW)(void *)GetProcAddress(h, "MsiOpenDatabaseW");
    pOpenViewW fnView   = (pOpenViewW)(void *)GetProcAddress(h, "MsiDatabaseOpenViewW");
    pViewExec  fnExec   = (pViewExec)(void *)GetProcAddress(h, "MsiViewExecute");
    pDbCommit  fnCommit = (pDbCommit)(void *)GetProcAddress(h, "MsiDatabaseCommit");
    pCloseH    fnClose  = (pCloseH)(void *)GetProcAddress(h, "MsiCloseHandle");
    pOpenPkgW  fnPkg    = (pOpenPkgW)(void *)GetProcAddress(h, "MsiOpenPackageW");
    pSetPropW  fnSetP   = (pSetPropW)(void *)GetProcAddress(h, "MsiSetPropertyW");
    pGetPropW  fnGetP   = (pGetPropW)(void *)GetProcAddress(h, "MsiGetPropertyW");
    pDoActW    fnDoAct  = (pDoActW)(void *)GetProcAddress(h, "MsiDoActionW");
    CHECK(fnOpenDb && fnView && fnExec && fnCommit && fnClose && fnPkg && fnSetP && fnGetP && fnDoAct, "msi exports");
    if (!fnOpenDb || !fnView || !fnExec || !fnCommit || !fnClose || !fnPkg || !fnSetP || !fnGetP || !fnDoAct) {
        FreeLibrary(h);
        return;
    }

    WCHAR tmp_dir[MAX_PATH], msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(msi_path, MAX_PATH, L"%ls\\h21_s5_drl_%lu.msi", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(msi_path);

    DWORD db = 0;
    UINT r = fnOpenDb(msi_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == 0 && db, "MsiOpenDatabaseW r=%u", r);
    if (r == 0 && db) {
        const WCHAR *stmts[] = {
            L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
            L"CREATE TABLE `AppSearch` (`Property` CHAR(72) NOT NULL, `Signature_` CHAR(72) NOT NULL PRIMARY KEY `Property`, `Signature_`)",
            L"CREATE TABLE `DrLocator` (`Signature_` CHAR(72) NOT NULL, `Parent` CHAR(72), `Path` CHAR(255), `Depth` SHORT PRIMARY KEY `Signature_`, `Parent`, `Path`)",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H21S5')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0')",
            L"INSERT INTO `AppSearch` (`Property`, `Signature_`) VALUES ('FOUND_WIN', 'sig_win')",
            L"INSERT INTO `AppSearch` (`Property`, `Signature_`) VALUES ('FOUND_ROOT', 'sig_root')",
            L"INSERT INTO `DrLocator` (`Signature_`, `Path`, `Depth`) VALUES ('sig_win', '[LONG_WIN]', 0)",
            L"INSERT INTO `DrLocator` (`Signature_`, `Path`, `Depth`) VALUES ('sig_root', '[LONG_ROOT]', 0)",
        };
        for (size_t i = 0; i < sizeof(stmts) / sizeof(stmts[0]); i++) {
            DWORD vw = 0;
            UINT vr = fnView(db, stmts[i], &vw);
            if (vr == 0) { vr = fnExec(vw, 0); fnClose(vw); }
            CHECK(vr == 0, "MSI SQL[%zu] r=%u", i, vr);
        }
        {
            typedef UINT (WINAPI *pGetSiW)(DWORD, LPCWSTR, UINT, DWORD *);
            typedef UINT (WINAPI *pSetSiW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
            typedef UINT (WINAPI *pPersSi)(DWORD);
            pGetSiW fnGetSi = (pGetSiW)(void *)GetProcAddress(h, "MsiGetSummaryInformationW");
            pSetSiW fnSetSi = (pSetSiW)(void *)GetProcAddress(h, "MsiSummaryInfoSetPropertyW");
            pPersSi fnPersSi = (pPersSi)(void *)GetProcAddress(h, "MsiSummaryInfoPersist");
            DWORD si = 0;
            if (fnGetSi && fnSetSi && fnPersSi && fnGetSi(db, NULL, 4, &si) == 0 && si) {
                fnSetSi(si, 9, 30, 0, NULL, L"{11111111-2222-3333-4444-555555552105}");
                fnSetSi(si, 14, 3, 200, NULL, NULL);
                fnPersSi(si);
                fnClose(si);
            }
        }
        CHECK(fnCommit(db) == 0, "MsiDatabaseCommit");
        fnClose(db);

        DWORD pkg = 0;
        r = fnPkg(msi_path, &pkg);
        CHECK(r == 0 && pkg, "MsiOpenPackageW r=%u", r);
        if (r == 0 && pkg) {
            const size_t nslash = 160000;
            WCHAR *p_win = (WCHAR *)malloc((nslash + 16) * sizeof(WCHAR));
            WCHAR *p_root = (WCHAR *)malloc((nslash + 2) * sizeof(WCHAR));
            if (p_win && p_root) {
                for (size_t i = 0; i < nslash; i++) {
                    p_win[i] = (i & 1) ? L'/' : L'\\';
                    p_root[i] = L'\\';
                }
                wcscpy(p_win + nslash, L"Windows");
                p_root[nslash] = 0;
                fnSetP(pkg, L"LONG_WIN", p_win);
                fnSetP(pkg, L"LONG_ROOT", p_root);

                ULONGLONG t0 = GetTickCount64();
                UINT ar = fnDoAct(pkg, L"AppSearch");
                ULONGLONG dt = GetTickCount64() - t0;

                WCHAR v1[64] = { 0 }, v2[64] = { 0 };
                DWORD l1 = 64, l2 = 64;
                fnGetP(pkg, L"FOUND_WIN", v1, &l1);
                fnGetP(pkg, L"FOUND_ROOT", v2, &l2);
                CHECK(ar == 0 && _wcsicmp(v1, L"C:\\Windows\\") == 0 && _wcsicmp(v2, L"C:\\") == 0,
                      "H21-S5-34: DrLocator ar=%u v1='%ls' v2='%ls'", ar, v1, v2);
                CHECK(dt < 300, "H21-S5-34: DrLocator 160k leading slashes took %llu ms (O(N^2) regression if >= 300ms)",
                      (unsigned long long)dt);
            }
            free(p_win);
            free(p_root);
            fnClose(pkg);
        }
        DeleteFileW(msi_path);
    }
    FreeLibrary(h);
}

/* ============================================================================
 * 10. H21-S5-35: p2_security_ext.cpp (DsCrackNamesW O(N) leading-space strip)
 * ============================================================================ */
typedef struct { DWORD status; LPWSTR pDomain; LPWSTR pName; } TT_DS_ITEM_W;
typedef struct { DWORD cItems; TT_DS_ITEM_W *rItems; } TT_DS_RES_W;

typedef struct { DWORD status; LPSTR pDomain; LPSTR pName; } TT_DS_ITEM_A;
typedef struct { DWORD cItems; TT_DS_ITEM_A *rItems; } TT_DS_RES_A;

static void test_dscracknames_linear(void)
{
    HMODULE h = LoadLibraryA("ntdsapi.dll");
    CHECK(h != NULL, "LoadLibrary(ntdsapi.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *pCrackW)(HANDLE, DWORD, DWORD, DWORD, DWORD, LPCWSTR *, TT_DS_RES_W **);
    typedef void  (WINAPI *pFreeW)(TT_DS_RES_W *);
    typedef DWORD (WINAPI *pCrackA)(HANDLE, DWORD, DWORD, DWORD, DWORD, LPCSTR *, TT_DS_RES_A **);
    typedef void  (WINAPI *pFreeA)(TT_DS_RES_A *);
    pCrackW fnCrack  = (pCrackW)(void *)GetProcAddress(h, "DsCrackNamesW");
    pFreeW  fnFree   = (pFreeW)(void *)GetProcAddress(h, "DsFreeNameResultW");
    pCrackA fnCrackA = (pCrackA)(void *)GetProcAddress(h, "DsCrackNamesA");
    pFreeA  fnFreeA  = (pFreeA)(void *)GetProcAddress(h, "DsFreeNameResultA");
    CHECK(fnCrack && fnFree && fnCrackA && fnFreeA, "ntdsapi exports");
    if (!fnCrack || !fnFree || !fnCrackA || !fnFreeA) { FreeLibrary(h); return; }

    const size_t nsp = 160000;
    const WCHAR *tail = L"CN=Alice,   OU=Users,   DC=corp,   DC=local";
    WCHAR *dn = (WCHAR *)malloc((nsp + wcslen(tail) + 1) * sizeof(WCHAR));
    if (dn) {
        for (size_t i = 0; i < nsp; i++) dn[i] = L' ';
        wcscpy(dn + nsp, tail);
        LPCWSTR arr[1] = { dn };
        TT_DS_RES_W *res = NULL;

        ULONGLONG t0 = GetTickCount64();
        DWORD r = fnCrack(NULL, 1 /* SYNTACTICAL */, 1 /* FQDN */, 7 /* CANONICAL */, 1, arr, &res);
        ULONGLONG dt = GetTickCount64() - t0;

        CHECK(r == 0 && res && res->cItems == 1 && res->rItems[0].status == 0 &&
              res->rItems[0].pName && wcscmp(res->rItems[0].pName, L"corp.local/Users/Alice") == 0,
              "H21-S5-35: DsCrackNamesW r=%lu name='%ls'",
              (unsigned long)r, (res && res->cItems && res->rItems[0].pName) ? res->rItems[0].pName : L"(null)");
        CHECK(dt < 300, "H21-S5-35: DsCrackNamesW 160k leading spaces took %llu ms (O(N^2) regression if >= 300ms)",
              (unsigned long long)dt);
        if (res) fnFree(res);
        free(dn);
    }

    const char *tailA = "CN=Bob,   DC=corp,   DC=local";
    char *dnA = (char *)malloc(nsp + strlen(tailA) + 1);
    if (dnA) {
        memset(dnA, ' ', nsp);
        strcpy(dnA + nsp, tailA);
        LPCSTR arrA[1] = { dnA };
        TT_DS_RES_A *resA = NULL;
        ULONGLONG t0 = GetTickCount64();
        DWORD rA = fnCrackA(NULL, 1, 1, 7, 1, arrA, &resA);
        ULONGLONG dtA = GetTickCount64() - t0;
        CHECK(rA == 0 && resA && resA->cItems == 1 && resA->rItems[0].status == 0 &&
              resA->rItems[0].pName && strcmp(resA->rItems[0].pName, "corp.local/Bob") == 0,
              "H21-S5-35: DsCrackNamesA r=%lu", (unsigned long)rA);
        CHECK(dtA < 300, "H21-S5-35: DsCrackNamesA 160k leading spaces took %llu ms", (unsigned long long)dtA);
        if (resA) fnFreeA(resA);
        free(dnA);
    }

    /* R1 #4 pin: u16string_view DN/CanonicalEx/domain-only, NT4<->UPN, and identity branches */
    {
        LPCWSTR cases_ex[2] = { L"CN=Alice, OU=Users, DC=corp, DC=local", L"DC=corp, DC=local" };
        TT_DS_RES_W *r1 = NULL;
        CHECK(fnCrack(NULL, 1, 1 /* FQDN */, 9 /* CANONICAL_EX */, 2, cases_ex, &r1) == 0 && r1 && r1->cItems == 2 &&
              r1->rItems[0].status == 0 && r1->rItems[0].pName && wcscmp(r1->rItems[0].pName, L"corp.local/Users\nAlice") == 0 &&
              r1->rItems[1].status == 0 && r1->rItems[1].pName && wcscmp(r1->rItems[1].pName, L"corp.local/") == 0,
              "R1 #4: DsCrackNamesW CANONICAL_EX & domain-only DN");
        if (r1) fnFree(r1);

        LPCWSTR nt4[1] = { L"CORP\\alice" };
        TT_DS_RES_W *r2 = NULL;
        CHECK(fnCrack(NULL, 1, 2 /* NT4 */, 8 /* UPN */, 1, nt4, &r2) == 0 && r2 && r2->cItems == 1 &&
              r2->rItems[0].status == 0 && r2->rItems[0].pDomain && wcscmp(r2->rItems[0].pDomain, L"CORP") == 0 &&
              r2->rItems[0].pName && wcscmp(r2->rItems[0].pName, L"alice@CORP") == 0,
              "R1 #4: DsCrackNamesW NT4->UPN");
        if (r2) fnFree(r2);

        LPCWSTR upn[1] = { L"alice@CORP" };
        TT_DS_RES_W *r3 = NULL;
        CHECK(fnCrack(NULL, 1, 8 /* UPN */, 2 /* NT4 */, 1, upn, &r3) == 0 && r3 && r3->cItems == 1 &&
              r3->rItems[0].status == 0 && r3->rItems[0].pDomain && wcscmp(r3->rItems[0].pDomain, L"CORP") == 0 &&
              r3->rItems[0].pName && wcscmp(r3->rItems[0].pName, L"CORP\\alice") == 0,
              "R1 #4: DsCrackNamesW UPN->NT4");
        if (r3) fnFree(r3);

        TT_DS_RES_W *r4 = NULL;
        CHECK(fnCrack(NULL, 1, 2 /* NT4 */, 2 /* NT4 */, 1, nt4, &r4) == 0 && r4 && r4->cItems == 1 &&
              r4->rItems[0].status == 0 && r4->rItems[0].pName && wcscmp(r4->rItems[0].pName, L"CORP\\alice") == 0,
              "R1 #4: DsCrackNamesW identity");
        if (r4) fnFree(r4);
    }
    FreeLibrary(h);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    test_wevtapi_caps();
    test_wldap32_chain();
    test_rasapi32_secret();
    test_samlib_uncapped();
    test_winscard_uncapped();
    test_dhcpcsvc_uncapped();
    test_netapi32_uncapped();
    test_setupapi_handles();
    test_msi_drlocator_linear();
    test_dscracknames_linear();

    WSACleanup();
    if (g_fail == 0) {
        printf("TEST_H21_S5_P2_CAPS_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H21_S5_P2_CAPS_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
