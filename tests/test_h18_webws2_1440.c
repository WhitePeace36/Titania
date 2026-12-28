/*
 * Regression test for Bug Hunt 18 H18D-10 (ws2_32_ext, ws2_32_afd) &
 * H18F-14 (jsproxy, p2_web_*, p3_nobuiltin_b/c, p4_com_classes,
 * p4_doc_satellites, p4_tail_w2) artificial cap removals.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *get_wsa_ext(SOCKET s, GUID g)
{
    void *fn = NULL;
    DWORD cb = 0;
    if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof(g),
                 &fn, sizeof(fn), &cb, NULL, NULL) != 0)
        return NULL;
    return fn;
}

typedef struct {
    SOCKET srv;
    size_t want;
    size_t got;
    int ok;
} RecvCtx;

static DWORD WINAPI recv_drain_thread(void *arg)
{
    RecvCtx *c = (RecvCtx *)arg;
    SOCKET a = accept(c->srv, NULL, NULL);
    if (a == INVALID_SOCKET) { c->ok = 0; return 1; }
    char *buf = (char *)malloc(65536);
    if (!buf) { closesocket(a); c->ok = 0; return 1; }
    size_t total = 0;
    while (total < c->want) {
        int r = recv(a, buf, 65536, 0);
        if (r <= 0) break;
        total += (size_t)r;
    }
    free(buf);
    closesocket(a);
    c->got = total;
    c->ok = (total == c->want);
    return 0;
}

static SOCKET make_loopback_listener(struct sockaddr_in *out_addr)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(s, 4) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int alen = sizeof(*out_addr);
    if (getsockname(s, (struct sockaddr *)out_addr, &alen) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

/* 1. ws2_32_ext.cpp: TransmitPackets > 65536 elements & ConnectEx > 64 MiB sendlen */
static void test_ws2_ext(void)
{
    struct sockaddr_in la;
    SOCKET lis = make_loopback_listener(&la);
    CHECK(lis != INVALID_SOCKET, "ws2_ext listener");
    if (lis == INVALID_SOCKET) return;

    /* 1A: TransmitPackets with 65537 elements (> MAX_TP_ELS = 65536) */
    {
        const DWORD cnt = 65537u;
        RecvCtx rc = { lis, cnt, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, recv_drain_thread, &rc, 0, NULL);
        SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&la, sizeof(la)) == 0,
              "ws2_ext tp connect");
        GUID gtp = WSAID_TRANSMITPACKETS;
        LPFN_TRANSMITPACKETS pTP = (LPFN_TRANSMITPACKETS)get_wsa_ext(cli, gtp);
        CHECK(pTP != NULL, "ws2_ext get TransmitPackets");
        static char one_byte = 'A';
        TRANSMIT_PACKETS_ELEMENT *els = (TRANSMIT_PACKETS_ELEMENT *)calloc(cnt, sizeof(*els));
        if (pTP && els) {
            for (DWORD i = 0; i < cnt; i++) {
                els[i].dwElFlags = TP_ELEMENT_MEMORY;
                els[i].cLength = 1;
                els[i].pBuffer = &one_byte;
            }
            BOOL ok = pTP(cli, els, cnt, 0, NULL, 0);
            CHECK(ok != FALSE, "ws2_ext TransmitPackets(65537) failed wsa=%d", WSAGetLastError());
        }
        free(els);
        shutdown(cli, SD_SEND);
        if (th) { WaitForSingleObject(th, 15000); CloseHandle(th); }
        closesocket(cli);
        CHECK(rc.ok && rc.got == cnt, "ws2_ext TransmitPackets(65537) got=%zu", rc.got);
    }

    /* 1B: ConnectEx with sendlen = 64 MiB + 4096 (> 64 MiB cap) */
    {
        const DWORD big_len = (64u << 20) + 4096u;
        char *big_buf = (char *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big_buf != NULL, "ws2_ext VirtualAlloc 64MiB+4K");
        if (big_buf) {
            big_buf[0] = 'X';
            big_buf[big_len - 1] = 'Y';
            RecvCtx rc = { lis, big_len, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, recv_drain_thread, &rc, 0, NULL);
            SOCKET cli = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
            struct sockaddr_in ba;
            memset(&ba, 0, sizeof(ba));
            ba.sin_family = AF_INET;
            ba.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            CHECK(cli != INVALID_SOCKET && bind(cli, (struct sockaddr *)&ba, sizeof(ba)) == 0,
                  "ws2_ext ConnectEx bind");
            GUID gce = WSAID_CONNECTEX;
            LPFN_CONNECTEX pCE = (LPFN_CONNECTEX)get_wsa_ext(cli, gce);
            CHECK(pCE != NULL, "ws2_ext get ConnectEx");
            BOOL ce_started = FALSE;
            if (pCE) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                DWORD sent = 0;
                BOOL ok = pCE(cli, (struct sockaddr *)&la, sizeof(la), big_buf, big_len, &sent, &ov);
                int werr = ok ? 0 : WSAGetLastError();
                CHECK(ok || werr == WSA_IO_PENDING, "ws2_ext ConnectEx(64MiB+4K) ok=%d wsa=%d", ok, werr);
                ce_started = (ok || werr == WSA_IO_PENDING);
                if (!ok && werr == WSA_IO_PENDING) {
                    DWORD wr = WaitForSingleObject(ov.hEvent, 15000);
                    DWORD fl = 0;
                    CHECK(wr == WAIT_OBJECT_0 && WSAGetOverlappedResult(cli, &ov, &sent, FALSE, &fl),
                          "ws2_ext ConnectEx(64MiB+4K) complete wr=%lu wsa=%d", wr, WSAGetLastError());
                }
                CHECK(sent == big_len, "ws2_ext ConnectEx sent=%lu want=%lu", sent, big_len);
                CloseHandle(ov.hEvent);
            }
            if (!ce_started) closesocket(lis);
            shutdown(cli, SD_SEND);
            if (th) { WaitForSingleObject(th, 15000); CloseHandle(th); }
            closesocket(cli);
            CHECK(rc.ok && rc.got == big_len, "ws2_ext ConnectEx(64MiB+4K) peer got=%zu", rc.got);
            VirtualFree(big_buf, 0, MEM_RELEASE);
            if (!ce_started) return;
        }
    }

    closesocket(lis);
}

/* 2. ws2_32_afd.cpp: IOCTL_AFD_POLL count > 65536 & IOCTL_AFD_SEND x.n > 65536 */
#pragma pack(push, 4)
typedef struct { ULONG_PTR socket; int flags; int status; } AFD_POLL_SOCK_T;
typedef struct { int64_t timeout; ULONG count; BYTE exclusive; BYTE pad[3]; } AFD_POLL_HEAD_T;
#pragma pack(pop)
typedef struct { WSABUF *bufs; ULONG n; ULONG afd; ULONG tdi; } AFD_RW_PARAMS_T;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IO_SB_T;
typedef LONG (WINAPI *pfn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_SB_T *, ULONG, void *, ULONG, void *, ULONG);

static void test_ws2_afd(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_NtDeviceIoControlFile pIoctl = ntdll ? (pfn_NtDeviceIoControlFile)(void *)GetProcAddress(ntdll, "NtDeviceIoControlFile") : NULL;
    CHECK(pIoctl != NULL, "ntdll NtDeviceIoControlFile");
    if (!pIoctl) return;

    struct sockaddr_in la;
    SOCKET lis = make_loopback_listener(&la);
    CHECK(lis != INVALID_SOCKET, "ws2_afd listener");
    if (lis == INVALID_SOCKET) return;

    const ULONG cnt = 65537u;
    RecvCtx rc = { lis, cnt, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, recv_drain_thread, &rc, 0, NULL);
    SOCKET cli = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&la, sizeof(la)) == 0, "ws2_afd connect");

    /* 2A: IOCTL_AFD_POLL with 65537 sockets (timeout=0 immediate) */
    {
        size_t sz = sizeof(AFD_POLL_HEAD_T) + (size_t)cnt * sizeof(AFD_POLL_SOCK_T);
        BYTE *in_b = (BYTE *)calloc(1, sz);
        BYTE *out_b = (BYTE *)calloc(1, sz);
        if (in_b && out_b) {
            AFD_POLL_HEAD_T *hd = (AFD_POLL_HEAD_T *)in_b;
            hd->timeout = 0;
            hd->count = cnt;
            AFD_POLL_SOCK_T *ps = (AFD_POLL_SOCK_T *)(in_b + sizeof(AFD_POLL_HEAD_T));
            for (ULONG i = 0; i < cnt; i++) {
                ps[i].socket = (ULONG_PTR)cli;
                ps[i].flags = 4 /* AFD_POLL_SEND */;
            }
            IO_SB_T iosb = { { 0 }, 0 };
            LONG st = pIoctl((HANDLE)cli, NULL, NULL, NULL, &iosb, 0x00012024u /* IOCTL_AFD_POLL */,
                             in_b, (ULONG)sz, out_b, (ULONG)sz);
            AFD_POLL_HEAD_T *oh = (AFD_POLL_HEAD_T *)out_b;
            CHECK(st == 0 && oh->count == cnt, "ws2_afd IOCTL_AFD_POLL(65537) st=0x%lx out_cnt=%lu",
                  (unsigned long)st, oh->count);
        }
        free(in_b);
        free(out_b);
    }

    /* 2B: IOCTL_AFD_SEND with 65537 WSABUFs */
    {
        static char byte_b = 'B';
        WSABUF *bufs = (WSABUF *)calloc(cnt, sizeof(WSABUF));
        if (bufs) {
            for (ULONG i = 0; i < cnt; i++) { bufs[i].len = 1; bufs[i].buf = &byte_b; }
            AFD_RW_PARAMS_T xp = { bufs, cnt, 2u /* AFD_OVERLAPPED */, 0 };
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            IO_SB_T iosb = { { 0 }, 0 };
            LONG st = pIoctl((HANDLE)cli, ev, NULL, NULL, &iosb, 0x0001201Fu /* IOCTL_AFD_SEND */,
                             &xp, sizeof(xp), NULL, 0);
            if (st == 0x103 /* STATUS_PENDING */) {
                WaitForSingleObject(ev, 15000);
                st = iosb.Status;
            }
            CHECK(st == 0 && iosb.Information == cnt, "ws2_afd IOCTL_AFD_SEND(65537) st=0x%lx info=%lu",
                  (unsigned long)st, (unsigned long)iosb.Information);
            CloseHandle(ev);
        }
        free(bufs);
    }

    shutdown(cli, SD_SEND);
    if (th) { WaitForSingleObject(th, 15000); CloseHandle(th); }
    closesocket(cli);
    closesocket(lis);
    CHECK(rc.ok && rc.got == cnt, "ws2_afd send(65537) peer got=%zu", rc.got);
}

/* 3. jsproxy.cpp: >1 MiB PAC script, >64 KiB JS string concat, >64 KiB URL, >4 KiB host */
typedef struct {
    DWORD dwStructSize;
    char *lpszScriptBuffer;
    DWORD dwScriptBufferSize;
} AUTOPROXY_BUF_T;

static void test_jsproxy(void)
{
    HMODULE h = LoadLibraryA("jsproxy.dll");
    CHECK(h != NULL, "LoadLibrary(jsproxy.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *pfn_init)(DWORD, char *, char *, void *, AUTOPROXY_BUF_T *);
    typedef BOOL (WINAPI *pfn_deinit)(char *, DWORD);
    typedef BOOL (WINAPI *pfn_info)(const char *, DWORD, char *, DWORD, char **, DWORD *);
    pfn_init pInit = (pfn_init)(void *)GetProcAddress(h, "InternetInitializeAutoProxyDllEx");
    pfn_deinit pDeinit = (pfn_deinit)(void *)GetProcAddress(h, "InternetDeInitializeAutoProxyDllEx");
    pfn_info pInfo = (pfn_info)(void *)GetProcAddress(h, "InternetGetProxyInfoEx");
    CHECK(pInit && pDeinit && pInfo, "jsproxy exports");
    if (!pInit || !pDeinit || !pInfo) { FreeLibrary(h); return; }

    /* Build >1 MiB PAC script that also concatenates >64 KiB JS strings */
    const size_t pad = (1u << 20) + 4096u;
    const char *body =
        "\nfunction FindProxyForURL(url, host) {\n"
        "  var s = url + host;\n"
        "  if (s.length > 70000) return \"PROXY 10.20.30.40:8080\";\n"
        "  return \"DIRECT\";\n"
        "}\n";
    size_t body_len = strlen(body);
    char *script = (char *)malloc(pad + body_len + 1);
    if (script) {
        script[0] = '/'; script[1] = '*';
        memset(script + 2, 'p', pad - 4);
        script[pad - 2] = '*'; script[pad - 1] = '/';
        memcpy(script + pad, body, body_len + 1);
        AUTOPROXY_BUF_T ab = { sizeof(ab), script, (DWORD)(pad + body_len + 1) };
        BOOL ok = pInit(0, NULL, NULL, NULL, &ab);
        CHECK(ok != FALSE, "jsproxy Init(>1MiB PAC) gle=%lu", GetLastError());
        if (ok) {
            const size_t ulen = 66000u, hlen = 5000u;
            char *url = (char *)malloc(ulen + 1);
            char *host = (char *)malloc(hlen + 1);
            if (url && host) {
                memcpy(url, "http://example.com/", 19);
                memset(url + 19, 'a', ulen - 19);
                url[ulen] = 0;
                memset(host, 'h', hlen);
                host[hlen] = 0;
                char *out_p = NULL;
                DWORD out_l = 0;
                BOOL gok = pInfo(url, (DWORD)ulen, host, (DWORD)hlen, &out_p, &out_l);
                CHECK(gok != FALSE && out_p && strstr(out_p, "10.20.30.40:8080") != NULL,
                      "jsproxy GetProxyInfo(>64K url, >4K host, >64K concat) ok=%d gle=%lu out=%s",
                      gok, GetLastError(), out_p ? out_p : "(null)");
                if (out_p) GlobalFree(out_p);
            }
            free(url);
            free(host);
            pDeinit(NULL, 0);
        }
        free(script);
    }

    /* Regression: while (true) s += s; must abort cleanly via watchdog/fallible alloc in <1s without OOM */
    {
        const char *grow_pac =
            "function FindProxyForURL(u, h) {\n"
            "  var s = \"aaaaaaaaaaaaaaaa\";\n"
            "  while (true) s += s;\n"
            "  return s;\n"
            "}\n";
        AUTOPROXY_BUF_T ab = { sizeof(ab), (char *)grow_pac, (DWORD)strlen(grow_pac) + 1 };
        CHECK(pInit(0, NULL, NULL, NULL, &ab) != FALSE, "jsproxy Init(while s+=s)");
        char *out_p = NULL;
        DWORD out_l = 0;
        ULONGLONG t0 = GetTickCount64();
        SetLastError(0);
        BOOL gok = pInfo("http://x/", 9, (char *)"x", 1, &out_p, &out_l);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(!gok && GetLastError() == ERROR_CAN_NOT_COMPLETE && dt < 1000 && out_p == NULL,
              "jsproxy while(true) s+=s ok=%d gle=%lu dt=%llu out=%p",
              gok, GetLastError(), (unsigned long long)dt, (void *)out_p);
        if (out_p) GlobalFree(out_p);
        pDeinit(NULL, 0);
    }

    /* Regression: pure infinite loop while (true) {} must abort via watchdog in <1s */
    {
        const char *spin_pac =
            "function FindProxyForURL(u, h) {\n"
            "  while (true) {}\n"
            "  return \"DIRECT\";\n"
            "}\n";
        AUTOPROXY_BUF_T ab = { sizeof(ab), (char *)spin_pac, (DWORD)strlen(spin_pac) + 1 };
        CHECK(pInit(0, NULL, NULL, NULL, &ab) != FALSE, "jsproxy Init(while true)");
        char *out_p = NULL;
        DWORD out_l = 0;
        ULONGLONG t0 = GetTickCount64();
        SetLastError(0);
        BOOL gok = pInfo("http://x/", 9, (char *)"x", 1, &out_p, &out_l);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(!gok && GetLastError() == ERROR_CAN_NOT_COMPLETE && dt < 1000 && out_p == NULL,
              "jsproxy while(true){} ok=%d gle=%lu dt=%llu",
              gok, GetLastError(), (unsigned long long)dt);
        if (out_p) GlobalFree(out_p);
        pDeinit(NULL, 0);
    }

    /* Regression: catastrophic backtracking regex finishes cleanly in <1s (NFA) and huge NFA regex hits watchdog in <1s */
    {
        const char *redos_pac =
            "function FindProxyForURL(u, h) {\n"
            "  if (/a+a+a+a+a+a+a+a+a+a+a+a+a+a+a+a+b/.test(\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac\")) return \"PROXY bad:1\";\n"
            "  return \"DIRECT\";\n"
            "}\n";
        AUTOPROXY_BUF_T ab = { sizeof(ab), (char *)redos_pac, (DWORD)strlen(redos_pac) + 1 };
        CHECK(pInit(0, NULL, NULL, NULL, &ab) != FALSE, "jsproxy Init(ReDoS)");
        char *out_p = NULL;
        DWORD out_l = 0;
        ULONGLONG t0 = GetTickCount64();
        BOOL gok = pInfo("http://x/", 9, (char *)"x", 1, &out_p, &out_l);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(gok != FALSE && out_p && strcmp(out_p, "DIRECT") == 0 && dt < 1000,
              "jsproxy ReDoS NFA ok=%d dt=%llu out=%s",
              gok, (unsigned long long)dt, out_p ? out_p : "(null)");
        if (out_p) GlobalFree(out_p);
        pDeinit(NULL, 0);

        /* Huge M*N regex (4096 atoms x 262144-char text) must abort cleanly via watchdog in <1s */
        const size_t pat_atoms = 4096u;
        const size_t text_len = 262144u;
        char *huge_pac = (char *)malloc(pat_atoms * 2u + 128u);
        char *huge_url = (char *)malloc(text_len + 2u);
        if (huge_pac && huge_url) {
            size_t p = (size_t)sprintf(huge_pac, "function FindProxyForURL(u, h) { if (/^");
            for (size_t k = 0; k < pat_atoms; k++) { huge_pac[p++] = 'a'; huge_pac[p++] = '+'; }
            p += (size_t)sprintf(huge_pac + p, "b/.test(u)) return \"PROXY bad:2\"; return \"DIRECT\"; }");
            memset(huge_url, 'a', text_len);
            huge_url[text_len] = 'c';
            huge_url[text_len + 1] = '\0';
            AUTOPROXY_BUF_T ab2 = { sizeof(ab2), huge_pac, (DWORD)(p + 1) };
            CHECK(pInit(0, NULL, NULL, NULL, &ab2) != FALSE, "jsproxy Init(huge NFA)");
            out_p = NULL; out_l = 0;
            t0 = GetTickCount64();
            SetLastError(0);
            gok = pInfo(huge_url, (DWORD)(text_len + 1), (char *)"x", 1, &out_p, &out_l);
            dt = GetTickCount64() - t0;
            CHECK(!gok && GetLastError() == ERROR_CAN_NOT_COMPLETE && dt < 1000 && out_p == NULL,
                  "jsproxy huge NFA watchdog ok=%d gle=%lu dt=%llu",
                  gok, GetLastError(), (unsigned long long)dt);
            if (out_p) GlobalFree(out_p);
            pDeinit(NULL, 0);
        }
        free(huge_pac);
        free(huge_url);
    }
    FreeLibrary(h);
}

/* 4. p2_web_ext.cpp: npmshtml npp_write > 16 MiB */
typedef struct { void *pdata; void *ndata; } NPP_T;
typedef struct {
    uint16_t size;
    uint16_t version;
    int16_t (__cdecl *newp)(char *, NPP_T *, uint16_t, int16_t, char **, char **, void *);
    int16_t (__cdecl *destroy)(NPP_T *, void **);
    void *setwindow, *newstream, *destroystream, *asfile, *writeready;
    int32_t (__cdecl *write)(NPP_T *, void *, int32_t, int32_t, void *);
    void *print, *event, *urlnotify, *javaClass, *getvalue, *setvalue, *gotfocus, *lostfocus;
} NP_FUNCS_T;

static void test_p2_web_ext(void)
{
    HMODULE h = LoadLibraryA("npmshtml.dll");
    CHECK(h != NULL, "LoadLibrary(npmshtml.dll)");
    if (!h) return;
    typedef int16_t (WINAPI *pfn_getep)(NP_FUNCS_T *);
    pfn_getep pGet = (pfn_getep)(void *)GetProcAddress(h, "NP_GetEntryPoints");
    CHECK(pGet != NULL, "npmshtml NP_GetEntryPoints");
    if (pGet) {
        NP_FUNCS_T f;
        memset(&f, 0, sizeof(f));
        f.size = sizeof(f);
        CHECK(pGet(&f) == 0 && f.newp && f.write && f.destroy, "npmshtml entry points");
        if (f.newp && f.write && f.destroy) {
            /* Also test read_guest_astr_web > 128 KiB via pluginType */
            size_t mlen = 0x20000u + 128u;
            char *big_mime = (char *)malloc(mlen + 1);
            if (big_mime) {
                memset(big_mime, 'm', mlen);
                big_mime[mlen] = 0;
                NPP_T inst = { NULL, NULL };
                CHECK(f.newp(big_mime, &inst, 1, 0, NULL, NULL, NULL) == 0, "npp_new(>128K mime)");
                const int32_t wlen = (16 << 20) + 4096;
                void *wbuf = VirtualAlloc(NULL, (SIZE_T)wlen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (wbuf) {
                    int32_t r = f.write(&inst, NULL, 0, wlen, wbuf);
                    CHECK(r == wlen, "npp_write(16MiB+4K) got=%d", r);
                    VirtualFree(wbuf, 0, MEM_RELEASE);
                }
                f.destroy(&inst, NULL);
                free(big_mime);
            }
        }
    }
    FreeLibrary(h);
}

/* 5 & 6. p2_web_script_classes.cpp & p2_web_ifaces.cpp: RegExp >4096 pattern, TextStream WriteBlankLines >65536 */
typedef struct IRegExp2_T IRegExp2_T;
typedef struct {
    HRESULT (WINAPI *QI)(IRegExp2_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRegExp2_T *);
    ULONG   (WINAPI *Release)(IRegExp2_T *);
    void   *GetTypeInfoCount, *GetTypeInfo, *GetIDsOfNames, *Invoke;
    HRESULT (WINAPI *get_Pattern)(IRegExp2_T *, BSTR *);
    HRESULT (WINAPI *put_Pattern)(IRegExp2_T *, BSTR);
    void   *get_IC, *put_IC, *get_G, *put_G, *get_M, *put_M, *Execute;
    HRESULT (WINAPI *Test)(IRegExp2_T *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *Replace)(IRegExp2_T *, BSTR, VARIANT, BSTR *);
} IRegExp2_Vtbl;
struct IRegExp2_T { IRegExp2_Vtbl *lpVtbl; };

typedef struct ISoftDistExt_T ISoftDistExt_T;
typedef struct {
    HRESULT (WINAPI *QI)(ISoftDistExt_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISoftDistExt_T *);
    ULONG   (WINAPI *Release)(ISoftDistExt_T *);
    HRESULT (WINAPI *ProcessSoftDist)(ISoftDistExt_T *, const WCHAR *, IUnknown *, void *);
} ISoftDistExt_Vtbl;
struct ISoftDistExt_T { ISoftDistExt_Vtbl *lpVtbl; };

static void test_p2_web_script_and_ifaces(void)
{
    /* 5: p2_web_script_classes RegExp pattern > 4096 chars */
    static const GUID CLSID_VBScriptRegExp = { 0x3F4DACA4, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };
    static const GUID IID_IRegExp2         = { 0x3F4DACB0, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };
    IRegExp2_T *re = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VBScriptRegExp, NULL, CLSCTX_INPROC_SERVER, &IID_IRegExp2, (void **)&re);
    CHECK(SUCCEEDED(hr) && re != NULL, "CoCreateInstance VBScript.RegExp hr=0x%lx", (unsigned long)hr);
    if (re) {
        const UINT plen = 5000u;
        WCHAR *pat = (WCHAR *)malloc((plen + 1) * sizeof(WCHAR));
        if (pat) {
            for (UINT i = 0; i < plen; i++) pat[i] = L'a';
            pat[plen] = 0;
            BSTR bpat = SysAllocStringLen(pat, plen);
            BSTR bsrc = SysAllocStringLen(pat, plen);
            hr = re->lpVtbl->put_Pattern(re, bpat);
            VARIANT_BOOL matched = VARIANT_FALSE;
            if (SUCCEEDED(hr)) hr = re->lpVtbl->Test(re, bsrc, &matched);
            CHECK(SUCCEEDED(hr) && matched == VARIANT_TRUE,
                  "p2_web_script RegExp.Test(5000-char pat) hr=0x%lx matched=%d", (unsigned long)hr, (int)matched);
            SysFreeString(bpat);
            SysFreeString(bsrc);
            free(pat);
        }
        re->lpVtbl->Release(re);
    }

    /* 5B: FSO nested folder depth 35 (> old 32 cap) CopyFolder + DeleteFolder */
    {
        static const GUID CLSID_FSO = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };
        IDispatch *fso = NULL;
        hr = CoCreateInstance(&CLSID_FSO, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&fso);
        CHECK(SUCCEEDED(hr) && fso != NULL, "CoCreateInstance FSO hr=0x%lx", (unsigned long)hr);
        if (fso) {
            WCHAR tmpdir[MAX_PATH];
            DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
            if (tlen > 0 && tlen < MAX_PATH - 40) {
                WCHAR root_src[MAX_PATH], root_dst[MAX_PATH], cur[1024];
                swprintf(root_src, MAX_PATH, L"%sh18fso_s_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
                swprintf(root_dst, MAX_PATH, L"%sh18fso_d_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
                CreateDirectoryW(root_src, NULL);
                wcscpy(cur, root_src);
                for (int d = 0; d < 35; d++) {
                    wcscat(cur, L"\\d");
                    CreateDirectoryW(cur, NULL);
                }
                LPOLESTR nm_cp = L"CopyFolder", nm_del = L"DeleteFolder";
                DISPID did_cp = 0, did_del = 0;
                CHECK(SUCCEEDED(fso->lpVtbl->GetIDsOfNames(fso, &IID_NULL, &nm_cp, 1, 0, &did_cp)), "FSO GetIDsOfNames CopyFolder");
                CHECK(SUCCEEDED(fso->lpVtbl->GetIDsOfNames(fso, &IID_NULL, &nm_del, 1, 0, &did_del)), "FSO GetIDsOfNames DeleteFolder");
                VARIANT args[2], res;
                VariantInit(&args[0]); VariantInit(&args[1]); VariantInit(&res);
                args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(root_src);
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(root_dst);
                DISPPARAMS dp = { args, NULL, 2, 0 };
                hr = fso->lpVtbl->Invoke(fso, did_cp, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                CHECK(SUCCEEDED(hr), "p2_web_script FSO CopyFolder depth 35 hr=0x%lx", (unsigned long)hr);
                VariantClear(&res);
                DISPPARAMS dp1 = { &args[1], NULL, 1, 0 };
                hr = fso->lpVtbl->Invoke(fso, did_del, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res, NULL, NULL);
                CHECK(SUCCEEDED(hr), "p2_web_script FSO DeleteFolder(src) depth 35 hr=0x%lx", (unsigned long)hr);
                VariantClear(&res);
                DISPPARAMS dp2 = { &args[0], NULL, 1, 0 };
                hr = fso->lpVtbl->Invoke(fso, did_del, &IID_NULL, 0, DISPATCH_METHOD, &dp2, &res, NULL, NULL);
                CHECK(SUCCEEDED(hr), "p2_web_script FSO DeleteFolder(dst) depth 35 hr=0x%lx", (unsigned long)hr);
                VariantClear(&args[0]); VariantClear(&args[1]); VariantClear(&res);
            }
            fso->lpVtbl->Release(fso);
        }
    }

    /* 5C: IScriptControl::Run with 260 VARIANT args (> old 256 cap; msscript.ocx is 32-bit-only on Win11) */
#ifndef _WIN64
    {
        static const GUID CLSID_ScriptControl = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
        static const GUID IID_IScriptControl_T = { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
        typedef struct IScriptControl_TVtbl {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void   *disp_pad[4];
            HRESULT (WINAPI *get_Language)(void *, BSTR *);
            HRESULT (WINAPI *put_Language)(void *, BSTR);
            void   *mid_pad[17];
            HRESULT (WINAPI *AddCode)(void *, BSTR);
            HRESULT (WINAPI *Eval)(void *, BSTR, VARIANT *);
            HRESULT (WINAPI *ExecuteStatement)(void *, BSTR);
            HRESULT (WINAPI *Run)(void *, BSTR, SAFEARRAY **, VARIANT *);
        } IScriptControl_TVtbl;
        typedef struct { const IScriptControl_TVtbl *lpVtbl; } IScriptControl_T;
        IScriptControl_T *sc = NULL;
        hr = CoCreateInstance(&CLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &IID_IScriptControl_T, (void **)&sc);
        CHECK(SUCCEEDED(hr) && sc != NULL, "CoCreateInstance ScriptControl hr=0x%lx", (unsigned long)hr);
        if (sc) {
            BSTR blang = SysAllocString(L"JScript");
            BSTR bcode = SysAllocString(L"function count_args() { return arguments.length; }");
            BSTR bname = SysAllocString(L"count_args");
            hr = sc->lpVtbl->put_Language(sc, blang);
            if (SUCCEEDED(hr)) hr = sc->lpVtbl->AddCode(sc, bcode);
            SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 260);
            CHECK(SUCCEEDED(hr) && sa != NULL, "ScriptControl setup hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && sa) {
                VARIANT *elems = NULL;
                if (SUCCEEDED(SafeArrayAccessData(sa, (void **)&elems))) {
                    for (LONG i = 0; i < 260; i++) { VariantInit(&elems[i]); elems[i].vt = VT_I4; elems[i].lVal = i; }
                    SafeArrayUnaccessData(sa);
                }
                VARIANT rres; VariantInit(&rres);
                hr = sc->lpVtbl->Run(sc, bname, &sa, &rres);
                CHECK(SUCCEEDED(hr) && (rres.vt == VT_I4 || rres.vt == VT_R8) &&
                      ((rres.vt == VT_I4 && rres.lVal == 260) || (rres.vt == VT_R8 && rres.dblVal == 260.0)),
                      "p2_web_script ScriptControl::Run(260 args) hr=0x%lx vt=%u", (unsigned long)hr, rres.vt);
                VariantClear(&rres);
                SafeArrayDestroy(sa);
            }
            SysFreeString(blang); SysFreeString(bcode); SysFreeString(bname);
            sc->lpVtbl->Release(sc);
        }
    }
#endif

    /* 6: p2_web_ifaces ISoftDistExt with >1M WCHAR string (was rejected at kMaxWstrChars=1<<20) */
    static const GUID CLSID_SoftDistExt = { 0xB15B8DC0, 0xC7E1, 0x11D0, { 0x86, 0x80, 0x00, 0xAA, 0x00, 0xBD, 0xCB, 0x71 } };
    static const GUID IID_ISoftDistExt  = { 0xB15B8DC1, 0xC7E1, 0x11D0, { 0x86, 0x80, 0x00, 0xAA, 0x00, 0xBD, 0xCB, 0x71 } };
    ISoftDistExt_T *sd = NULL;
    hr = CoCreateInstance(&CLSID_SoftDistExt, NULL, CLSCTX_INPROC_SERVER, &IID_ISoftDistExt, (void **)&sd);
    CHECK(SUCCEEDED(hr) && sd != NULL, "CoCreateInstance SoftDistExt hr=0x%lx", (unsigned long)hr);
    if (sd) {
        const size_t wlen = (1u << 20) + 64u;
        WCHAR *big_url = (WCHAR *)VirtualAlloc(NULL, (wlen + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (big_url) {
            const WCHAR pfx[] = L"http://example.com/";
            memcpy(big_url, pfx, 19 * sizeof(WCHAR));
            for (size_t i = 19; i < wlen; i++) big_url[i] = L'x';
            big_url[wlen] = 0;
            hr = sd->lpVtbl->ProcessSoftDist(sd, big_url, NULL, NULL);
            CHECK(SUCCEEDED(hr), "p2_web_ifaces ProcessSoftDist(>1M WCHAR) hr=0x%lx", (unsigned long)hr);
            VirtualFree(big_url, 0, MEM_RELEASE);
        }
        sd->lpVtbl->Release(sd);
    }
}

/* 7. p3_nobuiltin_b.cpp: slbcsp CPAcquireContext >32768 container name & CPHashData >64 MiB */
static void test_p3_nobuiltin_b(void)
{
    HMODULE h = LoadLibraryA("slbcsp.dll");
    CHECK(h != NULL, "LoadLibrary(slbcsp.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *pfn_acq)(ULONG_PTR *, const char *, DWORD, void *);
    typedef BOOL (WINAPI *pfn_rel)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *pfn_ch)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_hd)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *pfn_dh)(ULONG_PTR, ULONG_PTR);
    pfn_acq pAcq = (pfn_acq)(void *)GetProcAddress(h, "CPAcquireContext");
    pfn_rel pRel = (pfn_rel)(void *)GetProcAddress(h, "CPReleaseContext");
    pfn_ch  pCh  = (pfn_ch)(void *)GetProcAddress(h, "CPCreateHash");
    pfn_hd  pHd  = (pfn_hd)(void *)GetProcAddress(h, "CPHashData");
    pfn_dh  pDh  = (pfn_dh)(void *)GetProcAddress(h, "CPDestroyHash");
    CHECK(pAcq && pRel && pCh && pHd && pDh, "slbcsp exports");
    if (pAcq && pRel && pCh && pHd && pDh) {
        const size_t nlen = 33000u;
        char *cname = (char *)malloc(nlen + 1);
        if (cname) {
            memset(cname, 'k', nlen);
            cname[nlen] = '\0';
            ULONG_PTR prov = 0;
            BOOL ok = pAcq(&prov, cname, 0xF0000000u /* CRYPT_VERIFYCONTEXT */, NULL);
            CHECK(ok && prov != 0, "p3_nobuiltin_b CPAcquireContext(>32768 name) gle=%lu", GetLastError());
            if (ok && prov) {
                ULONG_PTR hh = 0;
                if (pCh(prov, 0x0000800Cu /* CALG_SHA_256 */, 0, 0, &hh)) {
                    const DWORD big_sz = (64u << 20) + 64u;
                    BYTE *buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (buf) {
                        BOOL hok = pHd(prov, hh, buf, big_sz, 0);
                        CHECK(hok != FALSE, "p3_nobuiltin_b CPHashData(64MiB+64) gle=%lu", GetLastError());
                        VirtualFree(buf, 0, MEM_RELEASE);
                    }
                    pDh(prov, hh);
                }
                pRel(prov, 0);
            }
            free(cname);
        }
    }
    FreeLibrary(h);
}

/* 8. p3_nobuiltin_c.cpp: chakra JsCreateArray(>1048576), JsCreateArrayBuffer(>64 MiB), npptools FindOneOf(>65536) */
static void test_p3_nobuiltin_c(void)
{
    HMODULE hc = LoadLibraryA("chakra.dll");
    CHECK(hc != NULL, "LoadLibrary(chakra.dll)");
    if (hc) {
        typedef uint32_t (WINAPI *pfn_crt_rt)(uint32_t, void *, void **);
        typedef uint32_t (WINAPI *pfn_disp_rt)(void *);
        typedef uint32_t (WINAPI *pfn_crt_ctx)(void *, void **);
        typedef uint32_t (WINAPI *pfn_set_ctx)(void *);
        typedef uint32_t (WINAPI *pfn_crt_arr)(uint32_t, void **);
        typedef uint32_t (WINAPI *pfn_crt_ab)(uint32_t, void **);
        typedef uint32_t (WINAPI *pfn_int_val)(int, void **);
        typedef uint32_t (WINAPI *pfn_val_int)(void *, int *);
        typedef uint32_t (WINAPI *pfn_set_idx)(void *, void *, void *);
        typedef uint32_t (WINAPI *pfn_get_idx)(void *, void *, void **);
        pfn_crt_rt  fCrtRt  = (pfn_crt_rt)(void *)GetProcAddress(hc, "JsCreateRuntime");
        pfn_disp_rt fDispRt = (pfn_disp_rt)(void *)GetProcAddress(hc, "JsDisposeRuntime");
        pfn_crt_ctx fCrtCtx = (pfn_crt_ctx)(void *)GetProcAddress(hc, "JsCreateContext");
        pfn_set_ctx fSetCtx = (pfn_set_ctx)(void *)GetProcAddress(hc, "JsSetCurrentContext");
        pfn_crt_arr fCrtArr = (pfn_crt_arr)(void *)GetProcAddress(hc, "JsCreateArray");
        pfn_crt_ab  fCrtAb  = (pfn_crt_ab)(void *)GetProcAddress(hc, "JsCreateArrayBuffer");
        pfn_int_val fI2V    = (pfn_int_val)(void *)GetProcAddress(hc, "JsIntToNumber");
        pfn_val_int fV2I    = (pfn_val_int)(void *)GetProcAddress(hc, "JsNumberToInt");
        pfn_set_idx fSetIdx = (pfn_set_idx)(void *)GetProcAddress(hc, "JsSetIndexedProperty");
        pfn_get_idx fGetIdx = (pfn_get_idx)(void *)GetProcAddress(hc, "JsGetIndexedProperty");
        if (fCrtRt && fDispRt && fCrtCtx && fSetCtx && fCrtArr && fCrtAb && fI2V && fV2I && fSetIdx && fGetIdx) {
            void *rt = NULL, *ctx = NULL;
            if (fCrtRt(0, NULL, &rt) == 0 && fCrtCtx(rt, &ctx) == 0 && fSetCtx(ctx) == 0) {
                void *arr = NULL;
                uint32_t e = fCrtArr(1048577u, &arr);
                CHECK(e == 0 && arr != NULL, "p3_nobuiltin_c JsCreateArray(1048577) err=0x%x", e);
                if (e == 0 && arr) {
                    void *idx = NULL, *val = NULL, *got = NULL;
                    fI2V(1048576, &idx);
                    fI2V(42, &val);
                    CHECK(fSetIdx(arr, idx, val) == 0, "p3_nobuiltin_c JsSetIndexedProperty(1048576)");
                    int out_v = 0;
                    CHECK(fGetIdx(arr, idx, &got) == 0 && fV2I(got, &out_v) == 0 && out_v == 42,
                          "p3_nobuiltin_c JsGetIndexedProperty(1048576) out=%d", out_v);
                }
                if (sizeof(void *) == 4) {
                    typedef uint32_t (WINAPI *pfn_c2s)(void *, void **);
                    pfn_c2s fC2S = (pfn_c2s)(void *)GetProcAddress(hc, "JsConvertValueToString");
                    void *huge_arr = NULL, *huge_str = NULL;
                    if (fC2S && fCrtArr(0x80000001u, &huge_arr) == 0 && huge_arr) {
                        uint32_t se = fC2S(huge_arr, &huge_str);
                        CHECK(se == 0x20001u /* JsErrorOutOfMemory */,
                              "p3_nobuiltin_c sparse huge JsArray ToString OOM clean err=0x%x", se);
                    }
                }
                void *ab = NULL;
                e = fCrtAb((64u << 20) + 4096u, &ab);
                CHECK(e == 0 && ab != NULL, "p3_nobuiltin_c JsCreateArrayBuffer(64MiB+4K) err=0x%x", e);
                fSetCtx(NULL);
            }
            if (rt) fDispRt(rt);
        }
        FreeLibrary(hc);
    }

    HMODULE hn = LoadLibraryA("npptools.dll");
    CHECK(hn != NULL, "LoadLibrary(npptools.dll)");
    if (hn) {
        typedef const char *(WINAPI *pfn_find)(const char *, const char *);
        pfn_find pFind = (pfn_find)(void *)GetProcAddress(hn, "FindOneOf");
        if (pFind) {
            const size_t slen = 70000u;
            char *s = (char *)malloc(slen + 1);
            if (s) {
                memset(s, 'a', slen);
                s[69990] = 'Z';
                s[slen] = 0;
                const char *r = pFind(s, "Z");
                CHECK(r == s + 69990, "p3_nobuiltin_c npptools FindOneOf(>65536)");
                free(s);
            }
        }
        FreeLibrary(hn);
    }
}

/* 9. p4_com_classes.cpp: ID3DX8 CreateMesh(>65536) & CreateBuffer(>64 MiB) */
typedef struct ID3DX8_T ID3DX8_T;
typedef struct {
    HRESULT (WINAPI *QI)(ID3DX8_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ID3DX8_T *);
    ULONG   (WINAPI *Release)(ID3DX8_T *);
    void   *m0[3]; /* CreateFont, DrawText, GetFVFVertexSize */
    HRESULT (WINAPI *AssembleShaderFromFile)(ID3DX8_T *, BSTR, LONG, BSTR *, IUnknown **, IUnknown **);
    void   *m1[28]; /* 28 methods between AssembleShaderFromFile and CreateMesh */
    HRESULT (WINAPI *CreateMesh)(ID3DX8_T *, LONG, LONG, LONG, void *, IUnknown *, IUnknown **);
    void   *m2[9]; /* 9 methods between CreateMesh and CreateBuffer */
    HRESULT (WINAPI *CreateBuffer)(ID3DX8_T *, LONG, IUnknown **);
} ID3DX8_Vtbl;
struct ID3DX8_T { ID3DX8_Vtbl *lpVtbl; };

static void test_p4_com_classes(void)
{
    static const GUID CLSID_D3DX8 = { 0x58356C5D, 0x0BFD, 0x48ED, { 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE } };
    static const GUID IID_ID3DX8  = { 0x3AC50043, 0xCF82, 0x4C44, { 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01 } };
    ID3DX8_T *dx = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_D3DX8, NULL, CLSCTX_INPROC_SERVER, &IID_ID3DX8, (void **)&dx);
    CHECK(SUCCEEDED(hr) && dx != NULL, "CoCreateInstance D3DX8 hr=0x%lx", (unsigned long)hr);
    if (dx) {
        IUnknown *mesh = NULL;
        hr = dx->lpVtbl->CreateMesh(dx, 65537, 65537, 0, NULL, NULL, &mesh);
        CHECK(SUCCEEDED(hr) && mesh != NULL, "p4_com_classes D3DX8::CreateMesh(65537) hr=0x%lx", (unsigned long)hr);
        if (mesh) mesh->lpVtbl->Release(mesh);

        IUnknown *buf = NULL;
        hr = dx->lpVtbl->CreateBuffer(dx, (64 << 20) + 4096, &buf);
        CHECK(SUCCEEDED(hr) && buf != NULL, "p4_com_classes D3DX8::CreateBuffer(64MiB+4K) hr=0x%lx", (unsigned long)hr);
        if (buf) buf->lpVtbl->Release(buf);

        dx->lpVtbl->Release(dx);
    }
}

/* 10. p4_doc_satellites.cpp: msdrm DRMCreateRight(>65536 WCHARs) */
static void test_p4_doc_satellites(void)
{
    HMODULE h = LoadLibraryA("msdrm.dll");
    CHECK(h != NULL, "LoadLibrary(msdrm.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *pfn_cr)(WCHAR *, void *, void *, UINT, WCHAR **, WCHAR **, ULONG *);
    typedef HRESULT (WINAPI *pfn_ch)(ULONG);
    typedef HRESULT (WINAPI *pfn_cc)(UINT, WCHAR **, UINT *, WCHAR *);
    typedef HRESULT (WINAPI *pfn_gc)(WCHAR *, UINT *);
    pfn_cr pCr = (pfn_cr)(void *)GetProcAddress(h, "DRMCreateRight");
    pfn_ch pCh = (pfn_ch)(void *)GetProcAddress(h, "DRMClosePubHandle");
    pfn_cc pCc = (pfn_cc)(void *)GetProcAddress(h, "DRMConstructCertificateChain");
    pfn_gc pGc = (pfn_gc)(void *)GetProcAddress(h, "DRMGetCertificateChainCount");
    CHECK(pCr && pCh && pCc && pGc, "msdrm exports");
    if (pCr && pCh && pCc && pGc) {
        const size_t rlen = 70000u;
        WCHAR *rname = (WCHAR *)malloc((rlen + 1) * sizeof(WCHAR));
        if (rname) {
            for (size_t i = 0; i < rlen; i++) rname[i] = L'R';
            rname[rlen] = 0;
            ULONG hrgt = 0;
            HRESULT hr = pCr(rname, NULL, NULL, 0, NULL, NULL, &hrgt);
            CHECK(SUCCEEDED(hr) && hrgt != 0, "p4_doc_satellites DRMCreateRight(70000) hr=0x%lx", (unsigned long)hr);
            if (hrgt) pCh(hrgt);
            free(rname);
        }
        /* DRMConstructCertificateChain with 65 certs (> old 64 cap) */
        WCHAR *certs[65];
        for (int i = 0; i < 65; i++) certs[i] = L"cert";
        UINT need = 0;
        HRESULT hr = pCc(65, certs, &need, NULL);
        CHECK(SUCCEEDED(hr) && need > 0, "p4_doc_satellites DRMConstructCertificateChain(65) size hr=0x%lx need=%u", (unsigned long)hr, need);
        if (SUCCEEDED(hr) && need > 0) {
            WCHAR *chain = (WCHAR *)malloc(need * sizeof(WCHAR));
            if (chain) {
                UINT len = need;
                hr = pCc(65, certs, &len, chain);
                UINT cnt = 0;
                CHECK(SUCCEEDED(hr) && SUCCEEDED(pGc(chain, &cnt)) && cnt == 65u,
                      "p4_doc_satellites DRMConstructCertificateChain(65) hr=0x%lx cnt=%u", (unsigned long)hr, cnt);
                free(chain);
            }
        }
    }
    FreeLibrary(h);
}

/* 11. p4_tail_w2.cpp: connect RegisterPageWithPage(>256), ntprint PSetupInstallMonitor(>256), inetcpl GetAddSitesDisplayUrl(>4096) */
static void test_p4_tail_w2(void)
{
    /* 11A: connect.dll RegisterPageWithPage 260 distinct GUID pairs */
    HMODULE hc = LoadLibraryA("connect.dll");
    CHECK(hc != NULL, "LoadLibrary(connect.dll)");
    if (hc) {
        typedef HRESULT (WINAPI *pfn_reg)(const GUID *, const GUID *, LPCWSTR, LPCWSTR, DWORD, DWORD, LPCWSTR);
        typedef HRESULT (WINAPI *pfn_unreg)(const GUID *, const GUID *);
        pfn_reg pReg = (pfn_reg)(void *)GetProcAddress(hc, "RegisterPageWithPage");
        pfn_unreg pUnreg = (pfn_unreg)(void *)GetProcAddress(hc, "UnregisterPagesLink");
        if (pReg && pUnreg) {
            GUID parent = { 0x11111111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            int ok_cnt = 0;
            for (int i = 0; i < 260; i++) {
                GUID child = parent;
                child.Data1 = (DWORD)(0x20000000u + (DWORD)i);
                if (SUCCEEDED(pReg(&parent, &child, L"mod.dll", L"Friendly", 0, 0, NULL)))
                    ok_cnt++;
            }
            CHECK(ok_cnt == 260, "p4_tail_w2 RegisterPageWithPage(260) ok=%d", ok_cnt);
            for (int i = 0; i < 260; i++) {
                GUID child = parent;
                child.Data1 = (DWORD)(0x20000000u + (DWORD)i);
                pUnreg(&parent, &child);
            }
        }
        FreeLibrary(hc);
    }

    /* 11B: ntprint.dll PSetupInstallMonitor > 256 monitors */
    HMODULE hnp = LoadLibraryA("ntprint.dll");
    CHECK(hnp != NULL, "LoadLibrary(ntprint.dll)");
    if (hnp) {
        typedef BOOL (WINAPI *pfn_inst)(HWND, LPCWSTR, LPCWSTR);
        typedef BOOL (WINAPI *pfn_is)(LPCWSTR, LPCWSTR);
        pfn_inst pInst = (pfn_inst)(void *)GetProcAddress(hnp, "PSetupInstallMonitor");
        pfn_is   pIs   = (pfn_is)(void *)GetProcAddress(hnp, "PSetupIsMonitorInstalled");
        if (pInst && pIs) {
            WCHAR mname[64];
            for (int i = 0; i < 260; i++) {
                swprintf(mname, 64, L"TitaniaMon_%d", i);
                pInst(NULL, NULL, mname);
            }
            CHECK(pIs(NULL, L"TitaniaMon_259") != FALSE, "p4_tail_w2 PSetupInstallMonitor #260 retained");
        }
        FreeLibrary(hnp);
    }

    /* 11C: inetcpl.cpl GetAddSitesDisplayUrl with >4096-char URL */
    HMODULE hi = LoadLibraryA("inetcpl.cpl");
    CHECK(hi != NULL, "LoadLibrary(inetcpl.cpl)");
    if (hi) {
        typedef HRESULT (WINAPI *pfn_disp)(LPCWSTR, LPWSTR, DWORD *);
        pfn_disp pDisp = (pfn_disp)(void *)GetProcAddress(hi, "GetAddSitesDisplayUrl");
        if (pDisp) {
            const size_t ulen = 5000u;
            WCHAR *url = (WCHAR *)malloc((ulen + 1) * sizeof(WCHAR));
            if (url) {
                const WCHAR pfx[] = L"https://Example.COM/";
                memcpy(url, pfx, 20 * sizeof(WCHAR));
                for (size_t i = 20; i < ulen; i++) url[i] = L'p';
                url[ulen] = 0;
                WCHAR out[64];
                DWORD cch = 64;
                HRESULT hr = pDisp(url, out, &cch);
                CHECK(SUCCEEDED(hr) && wcscmp(out, L"https://example.com") == 0,
                      "p4_tail_w2 GetAddSitesDisplayUrl(5000) hr=0x%lx", (unsigned long)hr);
                free(url);
            }
        }
        FreeLibrary(hi);
    }
}

/* 12. P138-DROP-WEBWS2-TIMEOUT: FIFO non-blocking open in npptools, p4_com_classes (D3DX8), ntprint */
static void test_fifo_nohang(const char *fifo_dir)
{
    if (!fifo_dir || !fifo_dir[0]) return;

    char fifo_a[512];
    snprintf(fifo_a, sizeof(fifo_a), "%s\\test.fifo", fifo_dir);
    CHECK(GetFileAttributesA(fifo_a) != INVALID_FILE_ATTRIBUTES, "fifo missing: %s", fifo_a);

    WCHAR fifo_w[512];
    int n = MultiByteToWideChar(CP_UTF8, 0, fifo_a, -1, fifo_w, 512);
    CHECK(n > 0, "MultiByteToWideChar fifo path");

    /* 12A: npptools!ReadBlobFromFile */
    HMODULE hn = LoadLibraryA("npptools.dll");
    CHECK(hn != NULL, "LoadLibrary(npptools.dll) fifo");
    if (hn) {
        typedef DWORD (WINAPI *pfn_read)(void **, const char *);
        pfn_read pRead = (pfn_read)(void *)GetProcAddress(hn, "ReadBlobFromFile");
        if (pRead) {
            void *hblob = (void *)(uintptr_t)0xdead;
            DWORD r = pRead(&hblob, fifo_a);
            CHECK(r != 0 && hblob == NULL, "ReadBlobFromFile(FIFO) expected error got %lu", (unsigned long)r);
        }
        FreeLibrary(hn);
    }

    /* 12B: p4_com_classes ID3DX8::AssembleShaderFromFile (read_regular_file_try) */
    {
        static const GUID CLSID_D3DX8 = { 0x58356C5D, 0x0BFD, 0x48ED, { 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE } };
        static const GUID IID_ID3DX8  = { 0x3AC50043, 0xCF82, 0x4C44, { 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01 } };
        ID3DX8_T *dx = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_D3DX8, NULL, CLSCTX_INPROC_SERVER, &IID_ID3DX8, (void **)&dx);
        CHECK(SUCCEEDED(hr) && dx != NULL, "CoCreateInstance D3DX8 fifo hr=0x%lx", (unsigned long)hr);
        if (dx) {
            BSTR bpath = SysAllocString(fifo_w);
            IUnknown *sh = (IUnknown *)(uintptr_t)0xdead;
            hr = dx->lpVtbl->AssembleShaderFromFile(dx, bpath, 0, NULL, NULL, &sh);
            CHECK(hr == (HRESULT)0x80070002u && sh == NULL,
                  "D3DX8::AssembleShaderFromFile(FIFO) expected 0x80070002 got 0x%lx", (unsigned long)hr);
            SysFreeString(bpath);
            dx->lpVtbl->Release(dx);
        }
    }

    /* 12C: ntprint!PSetupBuildDriversFromPath */
    HMODULE hnp = LoadLibraryA("ntprint.dll");
    CHECK(hnp != NULL, "LoadLibrary(ntprint.dll) fifo");
    if (hnp) {
        typedef HANDLE (WINAPI *pfn_cre)(HWND);
        typedef BOOL   (WINAPI *pfn_bld)(HANDLE, LPCWSTR, BOOL);
        typedef BOOL   (WINAPI *pfn_des)(HANDLE);
        pfn_cre pCre = (pfn_cre)(void *)GetProcAddress(hnp, "PSetupCreatePrinterDeviceInfoList");
        pfn_bld pBld = (pfn_bld)(void *)GetProcAddress(hnp, "PSetupBuildDriversFromPath");
        pfn_des pDes = (pfn_des)(void *)GetProcAddress(hnp, "PSetupDestroyPrinterDeviceInfoList");
        if (pCre && pBld && pDes) {
            HANDLE lst = pCre(NULL);
            CHECK(lst != NULL, "PSetupCreatePrinterDeviceInfoList fifo");
            if (lst) {
                CHECK(pBld(lst, fifo_w, TRUE), "PSetupBuildDriversFromPath(FIFO) returned FALSE");
                CHECK(pDes(lst), "PSetupDestroyPrinterDeviceInfoList fifo");
            }
        }
        FreeLibrary(hnp);
    }
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_ws2_ext();
    test_ws2_afd();
    test_jsproxy();
    test_p2_web_ext();
    test_p2_web_script_and_ifaces();
    test_p3_nobuiltin_b();
    test_p3_nobuiltin_c();
    test_p4_com_classes();
    test_p4_doc_satellites();
    test_p4_tail_w2();
    if (argc >= 2) test_fifo_nohang(argv[1]);

    CoUninitialize();
    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "TEST_H18_WEBWS2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H18_WEBWS2_1440 OK\n");
    return 0;
}
