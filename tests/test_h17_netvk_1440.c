/*
 * Hunt-17 P3B Networking + Vulkan Handle-Resurrection Regression Test:
 *   - H17F-1 (ws2_32_ext.cpp): ProcessSocketNotifications persistent level-triggered socket dequeued at index >= 64
 *   - H17F-2 (ws2_32_ext.cpp): ProcessSocketNotifications regs[] snapshot / concurrent VirtualProtect safety
 *   - SIB-H17HR-3 (ws2_32_ext.cpp): WSADuplicateSocketW same-process handle-resurrection TOCTOU
 *   - H17F-3 (wininet.cpp): InternetSetStatusCallbackW delivers UTF-16 WCHAR* (guest-staged) for string statuses
 *   - H17F-4 (winhttp.cpp): WinHttpQueryAuthSchemes comma-separated multi-scheme headers + out-pointer probes
 *   - H17F-8 (winhttp.cpp): WinHttpQueryDataAvailable/ReadData post-block tt_poke safety
 *   - H17F-5 (iphlpapi.cpp): synchronous NotifyAddrChange(NULL, NULL) Suspend/TerminateThread & ExitProcess bailout
 *   - H17F-6 (dnsapi.cpp): DnsStopMulticastQuery ExitProcess / DLL_PROCESS_DETACH bailout
 *   - H17F-9 (dnsapi.cpp): DnsGetCacheDataTable / DnsFree cache-entry traversal
 *   - H17F-7 / H17F-11 / SIB-H17HR-8 (pipe.cpp): xpw cancel, misaligned FSCTL_PIPE_WAIT, atomic OBJ_INHERIT
 *   - SIB-H17HR-4 / SIB-H17HR-10 (vulkan.cpp): named NT export close + re-export without handle resurrection + inherit
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;

/* ================================================================== Local HTTP server */
static volatile LONG g_srv_stop = 0;
static volatile USHORT g_srv_port = 0;
static SOCKET g_srv_ls = INVALID_SOCKET;
static HANDLE g_srv_slow_ev = NULL;

static DWORD WINAPI http_server_thread(LPVOID arg)
{
    (void)arg;
    for (;;) {
        if (InterlockedCompareExchange(&g_srv_stop, 0, 0)) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(g_srv_ls, &rfds);
        struct timeval tv = { 0, 50000 };
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;
        SOCKET cs = accept(g_srv_ls, NULL, NULL);
        if (cs == INVALID_SOCKET) continue;
        char req[2048];
        int n = recv(cs, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            if (strstr(req, "GET /redir ")) {
                resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (strstr(req, "GET /redir-long ")) {
                static char long_resp[512];
                char path[320];
                memcpy(path, "/final-", 7);
                memset(path + 7, 'a', 290);
                path[297] = '\0';
                snprintf(long_resp, sizeof(long_resp),
                         "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", path);
                resp = long_resp;
            } else if (strstr(req, "GET /final")) {
                resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nFINAL";
            } else if (strstr(req, "GET /auth-multi ")) {
                resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate, NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (strstr(req, "GET /auth-quoted ")) {
                resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"My, Realm \\\"Quoted\\\"\", Digest realm=\"foo\", qop=\"auth,auth-int\", NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (strstr(req, "GET /auth-proxy ")) {
                resp = "HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Digest realm=\"p, 1\", Basic realm=\"p2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (strstr(req, "GET /slow ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
                send(cs, hdr, (int)strlen(hdr), 0);
                if (g_srv_slow_ev) WaitForSingleObject(g_srv_slow_ev, 1500);
                send(cs, "BODY", 4, 0);
                closesocket(cs);
                continue;
            }
            send(cs, resp, (int)strlen(resp), 0);
        }
        closesocket(cs);
    }
    return 0;
}

static HANDLE start_http_server(void)
{
    g_srv_ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_srv_ls == INVALID_SOCKET) return NULL;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(g_srv_ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(g_srv_ls, 16) != 0) {
        closesocket(g_srv_ls);
        g_srv_ls = INVALID_SOCKET;
        return NULL;
    }
    int alen = sizeof(sa);
    getsockname(g_srv_ls, (struct sockaddr *)&sa, &alen);
    g_srv_port = ntohs(sa.sin_port);
    g_srv_slow_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    return CreateThread(NULL, 0, http_server_thread, NULL, 0, NULL);
}

static void stop_http_server(HANDLE th)
{
    InterlockedExchange(&g_srv_stop, 1);
    if (g_srv_slow_ev) SetEvent(g_srv_slow_ev);
    if (g_srv_ls != INVALID_SOCKET) { closesocket(g_srv_ls); g_srv_ls = INVALID_SOCKET; }
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    if (g_srv_slow_ev) { CloseHandle(g_srv_slow_ev); g_srv_slow_ev = NULL; }
}

/* ================================================================== 1. H17F-1, H17F-2, SIB-H17HR-3 (ws2_32_ext) */
typedef struct {
    SOCKET Socket;
    PVOID CompletionKey;
    UINT16 EventFilter;
    UINT8 Operation;
    UINT8 TriggerFlags;
    DWORD RegistrationResult;
} SOCK_NOTIFY_REG_;

typedef DWORD (WINAPI *pfn_ProcessSocketNotifications)(HANDLE, UINT32, SOCK_NOTIFY_REG_ *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);

static int make_tcp_pair(SOCKET *s1, SOCKET *s2)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) { closesocket(ls); return 0; }
    int alen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &alen);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET || connect(c, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        if (c != INVALID_SOCKET) closesocket(c);
        closesocket(ls);
        return 0;
    }
    SOCKET a = accept(ls, NULL, NULL);
    closesocket(ls);
    if (a == INVALID_SOCKET) { closesocket(c); return 0; }
    *s1 = c;
    *s2 = a;
    return 1;
}

typedef struct {
    void *page;
    volatile LONG stop;
} prot_ctx_;

static DWORD WINAPI prot_flip_thread(LPVOID arg)
{
    prot_ctx_ *c = (prot_ctx_ *)arg;
    DWORD oldp = 0;
    for (int i = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && i < 2000; i++) {
        VirtualProtect(c->page, 4096, (i & 1) ? PAGE_NOACCESS : PAGE_READWRITE, &oldp);
        Sleep(0);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

typedef struct {
    volatile SOCKET sock;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile LONG stop;
} dup_race_ctx_;

static DWORD WINAPI dup_closer_thread(LPVOID arg)
{
    dup_race_ctx_ *c = (dup_race_ctx_ *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (WaitForSingleObject(c->go_ev, 50) != WAIT_OBJECT_0) continue;
        ResetEvent(c->go_ev);
        SOCKET s = c->sock;
        if (s != INVALID_SOCKET) closesocket(s);
        SetEvent(c->done_ev);
    }
    return 0;
}

static void test_ws2_ext(void)
{
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    pfn_ProcessSocketNotifications pPSN = ws2 ? (pfn_ProcessSocketNotifications)(void *)GetProcAddress(ws2, "ProcessSocketNotifications") : NULL;
    CHECK(pPSN != NULL, "ProcessSocketNotifications export missing");
    if (pPSN) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        CHECK(iocp != NULL, "CreateIoCompletionPort");
        SOCKET s1 = INVALID_SOCKET, s2 = INVALID_SOCKET;
        CHECK(make_tcp_pair(&s1, &s2), "make_tcp_pair");

        /* H17F-2 R1: huge reg_cnt with NULL/overflow must fail immediately with ERROR_INVALID_PARAMETER (no multi-GB alloc) */
        if (iocp) {
            DWORD rc_null = pPSN(iocp, 0x20000000u, NULL, 0, 0, NULL, NULL);
            CHECK(rc_null == ERROR_INVALID_PARAMETER, "H17F-2 huge reg_cnt NULL rc=%lu want 87", (unsigned long)rc_null);
            DWORD rc_ovf = pPSN(iocp, 0xFFFFFFFFu, (SOCK_NOTIFY_REG_ *)(uintptr_t)0x10000, 0, 0, NULL, NULL);
            CHECK(rc_ovf == ERROR_INVALID_PARAMETER, "H17F-2 overflow reg_cnt rc=%lu want 87", (unsigned long)rc_ovf);
        }

        /* H17F-2: PAGE_READONLY regs[] must fail with ERROR_INVALID_PARAMETER without crashing */
        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc regs page");
        if (pg && iocp && s2 != INVALID_SOCKET) {
            SOCK_NOTIFY_REG_ *reg = (SOCK_NOTIFY_REG_ *)pg;
            memset(reg, 0, sizeof(*reg));
            reg->Socket = s2;
            reg->CompletionKey = (PVOID)(uintptr_t)0x5172;
            reg->EventFilter = 0x01;   /* SOCK_NOTIFY_EVENT_IN */
            reg->Operation = 0x01;     /* ENABLE */
            reg->TriggerFlags = 0x02 | 0x04; /* PERSISTENT | LEVEL */
            DWORD oldp = 0;
            VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
            DWORD rc = pPSN(iocp, 1, reg, 0, 0, NULL, NULL);
            CHECK(rc == ERROR_INVALID_PARAMETER, "H17F-2 RO regs rc=%lu want 87", (unsigned long)rc);
            VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);

            /* Concurrent VirtualProtect on regs[] while calling ProcessSocketNotifications must not fatal-fault */
            prot_ctx_ pc = { pg, 0 };
            HANDLE pt = CreateThread(NULL, 0, prot_flip_thread, &pc, 0, NULL);
            for (int i = 0; i < 400; i++) {
                DWORD r2 = pPSN(iocp, 1, reg, 0, 0, NULL, NULL);
                if (r2 != 0 && r2 != ERROR_INVALID_PARAMETER && r2 != WSAENOTSOCK && r2 != WSAEINVAL) {
                    CHECK(0, "H17F-2 unexpected rc=%lu", (unsigned long)r2);
                    break;
                }
            }
            InterlockedExchange(&pc.stop, 1);
            if (pt) { WaitForSingleObject(pt, 2000); CloseHandle(pt); }
            VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
            /* Remove any active registration before H17F-1 */
            reg->Operation = 0x04;
            pPSN(iocp, 1, reg, 0, 0, NULL, NULL);
            OVERLAPPED_ENTRY drain[16];
            ULONG dn = 0;
            while (GetQueuedCompletionStatusEx(iocp, drain, 16, &dn, 0, FALSE) && dn > 0) {}
        }

#ifdef _WIN64
        /* H17F-1: persistent level-triggered socket dequeued at index 70 (> 64) must not stall permanently */
        if (iocp && s1 != INVALID_SOCKET && s2 != INVALID_SOCKET) {
            CHECK(send(s1, "X", 1, 0) == 1, "H17F-1 send 1 byte");
            Sleep(10);
            for (int i = 0; i < 70; i++) {
                CHECK(PostQueuedCompletionStatus(iocp, 0, (ULONG_PTR)(0x1000 + i), NULL), "post dummy %d", i);
            }
            SOCK_NOTIFY_REG_ reg;
            memset(&reg, 0, sizeof(reg));
            reg.Socket = s2;
            reg.CompletionKey = (PVOID)(uintptr_t)0x5171;
            reg.EventFilter = 0x01;          /* SN_IN */
            reg.Operation = 0x01;            /* ENABLE */
            reg.TriggerFlags = 0x02 | 0x04;  /* PERSISTENT | LEVEL */
            DWORD rc = pPSN(iocp, 1, &reg, 0, 0, NULL, NULL);
            CHECK(rc == 0 && reg.RegistrationResult == 0, "H17F-1 enable rc=%lu rr=%lu",
                  (unsigned long)rc, (unsigned long)reg.RegistrationResult);

            OVERLAPPED_ENTRY entries[128];
            ULONG total_removed = 0;
            int found_psn = 0;
            while (total_removed < 71) {
                ULONG removed = 0;
                BOOL ok = GetQueuedCompletionStatusEx(iocp, entries, 128, &removed, 500, FALSE);
                if (!ok || removed == 0) break;
                for (ULONG i = 0; i < removed; i++) {
                    if (entries[i].lpCompletionKey == (ULONG_PTR)0x5171 && entries[i].lpOverlapped == NULL)
                        found_psn = 1;
                }
                total_removed += removed;
            }
            CHECK(total_removed == 71 && found_psn, "H17F-1 drain total=%lu found_psn=%d want 71/1",
                  (unsigned long)total_removed, found_psn);

            /* Unread byte still in s2: persistent level-triggered socket MUST re-fire immediately! */
            UINT32 got = 0;
            OVERLAPPED_ENTRY e2[8];
            DWORD rc2 = pPSN(iocp, 0, NULL, 250, 8, e2, &got);
            CHECK(rc2 == 0 && got >= 1 && e2[0].lpCompletionKey == (ULONG_PTR)0x5171 && (e2[0].dwNumberOfBytesTransferred & 0x01),
                  "H17F-1 persistent level socket stalled after >64 queue drain: rc2=%lu got=%lu",
                  (unsigned long)rc2, (unsigned long)got);

            reg.Operation = 0x04; /* REMOVE */
            pPSN(iocp, 1, &reg, 0, 0, NULL, NULL);
        }
#endif
        if (pg) VirtualFree(pg, 0, MEM_RELEASE);
        if (s1 != INVALID_SOCKET) closesocket(s1);
        if (s2 != INVALID_SOCKET) closesocket(s2);
        if (iocp) CloseHandle(iocp);
    }

    /* SIB-H17HR-3: WSADuplicateSocketW same-process normal + concurrent closesocket race */
    {
        SOCKET s1 = INVALID_SOCKET, s2 = INVALID_SOCKET;
        CHECK(make_tcp_pair(&s1, &s2), "SIB-H17HR-3 pair");
        if (s1 != INVALID_SOCKET && s2 != INVALID_SOCKET) {
            WSAPROTOCOL_INFOW pi;
            memset(&pi, 0, sizeof(pi));
            CHECK(WSADuplicateSocketW(s1, GetCurrentProcessId(), &pi) == 0, "SIB-H17HR-3 dup err=%d", WSAGetLastError());
            SOCKET dup_s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, 0);
            CHECK(dup_s != INVALID_SOCKET, "SIB-H17HR-3 WSASocketW err=%d", WSAGetLastError());
            closesocket(s1);
            if (dup_s != INVALID_SOCKET) {
                char ch = 0;
                CHECK(send(dup_s, "Z", 1, 0) == 1 && recv(s2, &ch, 1, 0) == 1 && ch == 'Z', "SIB-H17HR-3 dup I/O");
                closesocket(dup_s);
            }
            closesocket(s2);
        }
        dup_race_ctx_ rc;
        memset(&rc, 0, sizeof(rc));
        rc.sock = INVALID_SOCKET;
        rc.go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        rc.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ct = CreateThread(NULL, 0, dup_closer_thread, &rc, 0, NULL);
        for (int i = 0; i < 150; i++) {
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) break;
            rc.sock = s;
            ResetEvent(rc.done_ev);
            SetEvent(rc.go_ev);
            WSAPROTOCOL_INFOW pi;
            memset(&pi, 0, sizeof(pi));
            int dr = WSADuplicateSocketW(s, GetCurrentProcessId(), &pi);
            WaitForSingleObject(rc.done_ev, 1000);
            if (dr == 0) {
                SOCKET d = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, 0);
                CHECK(d != INVALID_SOCKET, "SIB-H17HR-3 race WSASocketW failed after dup ok");
                if (d != INVALID_SOCKET) {
                    int stype = 0, slen = sizeof(stype);
                    CHECK(getsockopt(d, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) == 0 && stype == SOCK_STREAM,
                          "SIB-H17HR-3 resurrected closed socket err=%d", WSAGetLastError());
                    closesocket(d);
                }
            }
        }
        InterlockedExchange(&rc.stop, 1);
        SetEvent(rc.go_ev);
        if (ct) { WaitForSingleObject(ct, 2000); CloseHandle(ct); }
        if (rc.go_ev) CloseHandle(rc.go_ev);
        if (rc.done_ev) CloseHandle(rc.done_ev);
    }
}

/* ================================================================== 2. H17F-3 (wininet) */
typedef void (CALLBACK *inet_cb_t)(HANDLE, DWORD_PTR, DWORD, LPVOID, DWORD);
typedef HANDLE (WINAPI *pfn_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *pfn_InternetOpenA)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
typedef HANDLE (WINAPI *pfn_InternetConnectW)(HANDLE, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HANDLE (WINAPI *pfn_InternetConnectA)(HANDLE, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
typedef HANDLE (WINAPI *pfn_HttpOpenRequestW)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
typedef HANDLE (WINAPI *pfn_HttpOpenRequestA)(HANDLE, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfn_HttpSendRequestW)(HANDLE, LPCWSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *pfn_HttpSendRequestA)(HANDLE, LPCSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *pfn_InternetSetOptionA)(HANDLE, DWORD, LPVOID, DWORD);
typedef inet_cb_t (WINAPI *pfn_InternetSetStatusCallbackW)(HANDLE, inet_cb_t);
typedef inet_cb_t (WINAPI *pfn_InternetSetStatusCallbackA)(HANDLE, inet_cb_t);
typedef BOOL (WINAPI *pfn_InternetCloseHandle)(HANDLE);

typedef struct {
    int resolving_ok, resolved_ok, connecting_ok, connected_ok, redirect_ok, long_redirect_ok;
    int bad_str, bad_len, bad_addr;
    int unwind_on_resolve;
    jmp_buf *jb;
} wi_wide_state_;

static void CALLBACK wi_wide_cb(HANDLE h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h;
    wi_wide_state_ *st = (wi_wide_state_ *)ctx;
    if (!st) return;
    if (status == 10 || status == 11 || status == 20 || status == 21 || status == 110) {
        if (!info || IsBadReadPtr(info, sizeof(WCHAR))) { st->bad_addr++; return; }
        const WCHAR *ws = (const WCHAR *)info;
        size_t wlen = wcsnlen(ws, 512);
        if (len != (DWORD)(wlen + 1)) st->bad_len++;
        if (status == 10) {
            if (wcscmp(ws, L"127.0.0.1") == 0) st->resolving_ok++; else st->bad_str++;
            if (st->unwind_on_resolve && st->jb) longjmp(*st->jb, 1);
        } else if (status == 11) {
            if (wcscmp(ws, L"127.0.0.1") == 0) st->resolved_ok++; else st->bad_str++;
        } else if (status == 20) {
            if (wcscmp(ws, L"127.0.0.1") == 0) st->connecting_ok++; else st->bad_str++;
        } else if (status == 21) {
            if (wcscmp(ws, L"127.0.0.1") == 0) st->connected_ok++; else st->bad_str++;
        } else if (status == 110) {
            if (wcsstr(ws, L"/final-") != NULL && wlen > 280) st->long_redirect_ok++;
            else if (wcsstr(ws, L"/final") != NULL) st->redirect_ok++;
            else st->bad_str++;
        }
        /* Mutating callback buffer must not corrupt internal host/URL strings */
        *(WCHAR *)info = 0;
    }
}

static void CALLBACK wi_ansi_cb(HANDLE h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h;
    wi_wide_state_ *st = (wi_wide_state_ *)ctx;
    if (!st) return;
    if (status == 10 || status == 11 || status == 20 || status == 21 || status == 110) {
        if (!info || IsBadReadPtr(info, 1)) { st->bad_addr++; return; }
        const char *as = (const char *)info;
        size_t alen = strnlen(as, 512);
        if (len != (DWORD)(alen + 1)) st->bad_len++;
        if (status == 10 && strcmp(as, "127.0.0.1") == 0) st->resolving_ok++;
        else if (status == 11 && strcmp(as, "127.0.0.1") == 0) st->resolved_ok++;
        else if (status == 20 && strcmp(as, "127.0.0.1") == 0) st->connecting_ok++;
        else if (status == 21 && strcmp(as, "127.0.0.1") == 0) st->connected_ok++;
        else if (status == 110 && strstr(as, "/final") != NULL) st->redirect_ok++;
        else st->bad_str++;
    }
}

static void test_wininet_cb(void)
{
    HMODULE m = LoadLibraryA("wininet.dll");
    CHECK(m != NULL, "LoadLibrary(wininet)");
    if (!m) return;
    pfn_InternetOpenW pOpenW = (pfn_InternetOpenW)(void *)GetProcAddress(m, "InternetOpenW");
    pfn_InternetOpenA pOpenA = (pfn_InternetOpenA)(void *)GetProcAddress(m, "InternetOpenA");
    pfn_InternetConnectW pConnW = (pfn_InternetConnectW)(void *)GetProcAddress(m, "InternetConnectW");
    pfn_InternetConnectA pConnA = (pfn_InternetConnectA)(void *)GetProcAddress(m, "InternetConnectA");
    pfn_HttpOpenRequestW pReqW = (pfn_HttpOpenRequestW)(void *)GetProcAddress(m, "HttpOpenRequestW");
    pfn_HttpOpenRequestA pReqA = (pfn_HttpOpenRequestA)(void *)GetProcAddress(m, "HttpOpenRequestA");
    pfn_HttpSendRequestW pSendW = (pfn_HttpSendRequestW)(void *)GetProcAddress(m, "HttpSendRequestW");
    pfn_HttpSendRequestA pSendA = (pfn_HttpSendRequestA)(void *)GetProcAddress(m, "HttpSendRequestA");
    pfn_InternetSetOptionA pSetOptA = (pfn_InternetSetOptionA)(void *)GetProcAddress(m, "InternetSetOptionA");
    pfn_InternetSetStatusCallbackW pSetCbW = (pfn_InternetSetStatusCallbackW)(void *)GetProcAddress(m, "InternetSetStatusCallbackW");
    pfn_InternetSetStatusCallbackA pSetCbA = (pfn_InternetSetStatusCallbackA)(void *)GetProcAddress(m, "InternetSetStatusCallbackA");
    pfn_InternetCloseHandle pClose = (pfn_InternetCloseHandle)(void *)GetProcAddress(m, "InternetCloseHandle");

    /* Wide callback: must receive UTF-16 WCHAR* with wcslen+1 for all 5 string statuses */
    pSetOptA(NULL, 39 /* INTERNET_OPTION_SETTINGS_CHANGED */, NULL, 0);
    HANDLE ses = pOpenW(L"H17Test", 1 /* DIRECT */, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenW");
    if (ses) {
        pSetCbW(ses, wi_wide_cb);
        wi_wide_state_ st;
        memset(&st, 0, sizeof(st));
        HANDLE con = pConnW(ses, L"127.0.0.1", g_srv_port, NULL, NULL, 3 /* HTTP */, 0, (DWORD_PTR)&st);
        HANDLE req = pReqW(con, L"GET", L"/redir", NULL, NULL, NULL, 0, (DWORD_PTR)&st);
        CHECK(con && req && pSendW(req, NULL, 0, NULL, 0), "H17F-3 HttpSendRequestW /redir gle=%lu", (unsigned long)GetLastError());
        CHECK(st.resolving_ok == 1 && st.resolved_ok == 1 && st.connecting_ok >= 1 && st.connected_ok >= 1 && st.redirect_ok == 1,
              "H17F-3 wide cb res=%d/%d conn=%d/%d redir=%d bad_str=%d bad_len=%d bad_addr=%d",
              st.resolving_ok, st.resolved_ok, st.connecting_ok, st.connected_ok, st.redirect_ok,
              st.bad_str, st.bad_len, st.bad_addr);
        CHECK(st.bad_str == 0 && st.bad_len == 0 && st.bad_addr == 0,
              "H17F-3 wide cb errors str=%d len=%d addr=%d", st.bad_str, st.bad_len, st.bad_addr);
        if (req) pClose(req);

        /* H17F-3 R1: >256-char UTF-16 redirect URL */
        wi_wide_state_ stL;
        memset(&stL, 0, sizeof(stL));
        HANDLE reqL = pReqW(con, L"GET", L"/redir-long", NULL, NULL, NULL, 0, (DWORD_PTR)&stL);
        CHECK(reqL && pSendW(reqL, NULL, 0, NULL, 0), "H17F-3 long redir send");
        CHECK(stL.long_redirect_ok == 1 && stL.bad_str == 0 && stL.bad_len == 0 && stL.bad_addr == 0,
              "H17F-3 long redir ok=%d str=%d len=%d addr=%d",
              stL.long_redirect_ok, stL.bad_str, stL.bad_len, stL.bad_addr);
        if (reqL) pClose(reqL);

        /* H17F-3 R1: longjmp/unwind out of wide status callback must cleanly release staged buffer */
        pSetOptA(NULL, 39, NULL, 0);
        jmp_buf jb;
        wi_wide_state_ stU;
        memset(&stU, 0, sizeof(stU));
        stU.unwind_on_resolve = 1;
        stU.jb = &jb;
        HANDLE reqU = pReqW(con, L"GET", L"/final", NULL, NULL, NULL, 0, (DWORD_PTR)&stU);
        int jumped = 0;
        if (reqU) {
            if (setjmp(jb) == 0) {
                pSendW(reqU, NULL, 0, NULL, 0);
            } else {
                jumped = 1;
            }
            pClose(reqU);
        }
        CHECK(jumped == 1 && stU.resolving_ok == 1, "H17F-3 wide cb unwind jumped=%d res=%d", jumped, stU.resolving_ok);

        if (con) pClose(con);
        pClose(ses);
    }

    /* ANSI callback: must still receive narrow char* with strlen+1 */
    pSetOptA(NULL, 39, NULL, 0);
    HANDLE sesA = pOpenA("H17TestA", 1, NULL, NULL, 0);
    if (sesA) {
        pSetCbA(sesA, wi_ansi_cb);
        wi_wide_state_ stA;
        memset(&stA, 0, sizeof(stA));
        HANDLE conA = pConnA(sesA, "127.0.0.1", g_srv_port, NULL, NULL, 3, 0, (DWORD_PTR)&stA);
        HANDLE reqA = pReqA(conA, "GET", "/redir", NULL, NULL, NULL, 0, (DWORD_PTR)&stA);
        CHECK(conA && reqA && pSendA(reqA, NULL, 0, NULL, 0), "H17F-3 HttpSendRequestA /redir");
        CHECK(stA.resolving_ok == 1 && stA.resolved_ok == 1 && stA.redirect_ok == 1 && stA.bad_str == 0 && stA.bad_len == 0,
              "H17F-3 ansi cb res=%d/%d redir=%d bad_str=%d bad_len=%d",
              stA.resolving_ok, stA.resolved_ok, stA.redirect_ok, stA.bad_str, stA.bad_len);
        if (reqA) pClose(reqA);
        if (conA) pClose(conA);
        pClose(sesA);
    }
}

/* ================================================================== 3. H17F-4 & H17F-8 (winhttp) */
typedef HANDLE (WINAPI *pfn_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *pfn_WinHttpConnect)(HANDLE, LPCWSTR, WORD, DWORD);
typedef HANDLE (WINAPI *pfn_WinHttpOpenRequest)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL (WINAPI *pfn_WinHttpSendRequest)(HANDLE, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfn_WinHttpReceiveResponse)(HANDLE, LPVOID);
typedef BOOL (WINAPI *pfn_WinHttpQueryAuthSchemes)(HANDLE, LPDWORD, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_WinHttpQueryDataAvailable)(HANDLE, LPDWORD);
typedef BOOL (WINAPI *pfn_WinHttpReadData)(HANDLE, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_WinHttpCloseHandle)(HANDLE);

typedef struct {
    void *page;
    HANDLE slow_ev;
} slow_unmap_ctx_;

static DWORD WINAPI slow_protect_thread(LPVOID arg)
{
    slow_unmap_ctx_ *c = (slow_unmap_ctx_ *)arg;
    Sleep(40);
    DWORD oldp = 0;
    VirtualProtect(c->page, 4096, PAGE_READONLY, &oldp);
    SetEvent(c->slow_ev);
    return 0;
}

static void test_winhttp(void)
{
    HMODULE m = LoadLibraryA("winhttp.dll");
    CHECK(m != NULL, "LoadLibrary(winhttp)");
    if (!m) return;
    pfn_WinHttpOpen pOpen = (pfn_WinHttpOpen)(void *)GetProcAddress(m, "WinHttpOpen");
    pfn_WinHttpConnect pConn = (pfn_WinHttpConnect)(void *)GetProcAddress(m, "WinHttpConnect");
    pfn_WinHttpOpenRequest pReq = (pfn_WinHttpOpenRequest)(void *)GetProcAddress(m, "WinHttpOpenRequest");
    pfn_WinHttpSendRequest pSend = (pfn_WinHttpSendRequest)(void *)GetProcAddress(m, "WinHttpSendRequest");
    pfn_WinHttpReceiveResponse pRecv = (pfn_WinHttpReceiveResponse)(void *)GetProcAddress(m, "WinHttpReceiveResponse");
    pfn_WinHttpQueryAuthSchemes pQAuth = (pfn_WinHttpQueryAuthSchemes)(void *)GetProcAddress(m, "WinHttpQueryAuthSchemes");
    pfn_WinHttpQueryDataAvailable pQDA = (pfn_WinHttpQueryDataAvailable)(void *)GetProcAddress(m, "WinHttpQueryDataAvailable");
    pfn_WinHttpReadData pRead = (pfn_WinHttpReadData)(void *)GetProcAddress(m, "WinHttpReadData");
    pfn_WinHttpCloseHandle pClose = (pfn_WinHttpCloseHandle)(void *)GetProcAddress(m, "WinHttpCloseHandle");

    HANDLE ses = pOpen(L"H17WH", 1 /* NO_PROXY */, NULL, NULL, 0);
    HANDLE con = ses ? pConn(ses, L"127.0.0.1", g_srv_port, 0) : NULL;
    CHECK(ses && con, "WinHttpOpen/Connect");
    if (!con) { if (ses) pClose(ses); return; }

    /* H17F-4a: Negotiate, NTLM */
    {
        HANDLE r = pReq(con, L"GET", L"/auth-multi", NULL, NULL, NULL, 0);
        CHECK(r && pSend(r, NULL, 0, NULL, 0, 0, 0) && pRecv(r, NULL), "H17F-4a send/recv");
        DWORD sup = 0, fst = 0, tgt = 99;
        BOOL ok = pQAuth(r, &sup, &fst, &tgt);
        CHECK(ok && sup == (16u | 2u) && fst == 16u && tgt == 0u,
              "H17F-4a multi ok=%d sup=%#lx fst=%#lx tgt=%lu gle=%lu",
              ok, (unsigned long)sup, (unsigned long)fst, (unsigned long)tgt, (unsigned long)GetLastError());

        /* Out-pointer writability probe: PAGE_READONLY must fail with ERROR_INVALID_PARAMETER, no AV */
        DWORD *ro = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            SetLastError(0);
            BOOL ok2 = pQAuth(r, ro, &fst, &tgt);
            CHECK(!ok2 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H17F-4 RO supported ok=%d gle=%lu", ok2, (unsigned long)GetLastError());
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        pClose(r);
    }

    /* H17F-4b: Basic realm="My, Realm \"Quoted\"", Digest realm="foo", qop="auth,auth-int", NTLM */
    {
        HANDLE r = pReq(con, L"GET", L"/auth-quoted", NULL, NULL, NULL, 0);
        CHECK(r && pSend(r, NULL, 0, NULL, 0, 0, 0) && pRecv(r, NULL), "H17F-4b send/recv");
        DWORD sup = 0, fst = 0, tgt = 99;
        BOOL ok = pQAuth(r, &sup, &fst, &tgt);
        CHECK(ok && sup == (1u | 8u | 2u) && fst == 1u && tgt == 0u,
              "H17F-4b quoted ok=%d sup=%#lx fst=%#lx tgt=%lu gle=%lu",
              ok, (unsigned long)sup, (unsigned long)fst, (unsigned long)tgt, (unsigned long)GetLastError());
        pClose(r);
    }

    /* H17F-4c: 407 Proxy-Authenticate: Digest realm="p, 1", Basic realm="p2" */
    {
        HANDLE r = pReq(con, L"GET", L"/auth-proxy", NULL, NULL, NULL, 0);
        CHECK(r && pSend(r, NULL, 0, NULL, 0, 0, 0) && pRecv(r, NULL), "H17F-4c send/recv");
        DWORD sup = 0, fst = 0, tgt = 99;
        BOOL ok = pQAuth(r, &sup, &fst, &tgt);
        CHECK(ok && sup == (8u | 1u) && fst == 8u && tgt == 1u,
              "H17F-4c proxy ok=%d sup=%#lx fst=%#lx tgt=%lu gle=%lu",
              ok, (unsigned long)sup, (unsigned long)fst, (unsigned long)tgt, (unsigned long)GetLastError());
        pClose(r);
    }

    /* H17F-8: post-block WinHttpReadData with *got turned PAGE_READONLY while blocked must fail cleanly (no AV/leak) */
    {
        ResetEvent(g_srv_slow_ev);
        HANDLE r = pReq(con, L"GET", L"/slow", NULL, NULL, NULL, 0);
        CHECK(r && pSend(r, NULL, 0, NULL, 0, 0, 0) && pRecv(r, NULL), "H17F-8 slow send/recv");
        DWORD *got_pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        char body[16] = { 0 };
        if (r && got_pg) {
            slow_unmap_ctx_ sc = { got_pg, g_srv_slow_ev };
            HANDLE pt = CreateThread(NULL, 0, slow_protect_thread, &sc, 0, NULL);
            SetLastError(0);
            BOOL ok = pRead(r, body, 4, got_pg);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H17F-8 post-block RO *got ok=%d gle=%lu", ok, (unsigned long)GetLastError());
            if (pt) { WaitForSingleObject(pt, 2000); CloseHandle(pt); }
            VirtualFree(got_pg, 0, MEM_RELEASE);
        }
        /* Also check WinHttpQueryDataAvailable post-block RO *avail */
        if (r) pClose(r);
        ResetEvent(g_srv_slow_ev);
        r = pReq(con, L"GET", L"/slow", NULL, NULL, NULL, 0);
        CHECK(r && pSend(r, NULL, 0, NULL, 0, 0, 0) && pRecv(r, NULL), "H17F-8 QDA slow send/recv");
        DWORD *av_pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (r && av_pg) {
            slow_unmap_ctx_ sc = { av_pg, g_srv_slow_ev };
            HANDLE pt = CreateThread(NULL, 0, slow_protect_thread, &sc, 0, NULL);
            SetLastError(0);
            BOOL ok = pQDA(r, av_pg);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H17F-8 post-block RO *avail ok=%d gle=%lu", ok, (unsigned long)GetLastError());
            if (pt) { WaitForSingleObject(pt, 2000); CloseHandle(pt); }
            VirtualFree(av_pg, 0, MEM_RELEASE);
        }
        if (r) pClose(r);
    }

    pClose(con);
    pClose(ses);
}

/* ================================================================== 4. H17F-5 (iphlpapi) & H17F-6/H17F-9 (dnsapi) */
typedef DWORD (WINAPI *pfn_NotifyAddrChange)(HANDLE *, LPOVERLAPPED);

static DWORD WINAPI iphlp_sync_wait_thread(LPVOID arg)
{
    pfn_NotifyAddrChange fn = (pfn_NotifyAddrChange)arg;
    fn(NULL, NULL);
    return 0;
}

static int run_child_iphlp_exit(void)
{
    HMODULE m = LoadLibraryA("iphlpapi.dll");
    pfn_NotifyAddrChange fn = m ? (pfn_NotifyAddrChange)(void *)GetProcAddress(m, "NotifyAddrChange") : NULL;
    if (!fn) return 2;
    HANDLE t1 = CreateThread(NULL, 0, iphlp_sync_wait_thread, (LPVOID)fn, 0, NULL);
    if (!t1) return 3;
    Sleep(80);
    /* Suspend + Resume + TerminateThread on parked NotifyAddrChange(NULL, NULL) must work */
    if (SuspendThread(t1) == (DWORD)-1) return 4;
    if (ResumeThread(t1) == (DWORD)-1) return 5;
    if (!TerminateThread(t1, 1)) return 6;
    if (WaitForSingleObject(t1, 1000) != WAIT_OBJECT_0) return 7;
    CloseHandle(t1);
    /* Park a second thread in NotifyAddrChange(NULL, NULL) and call ExitProcess(0): must NOT hang! */
    HANDLE t2 = CreateThread(NULL, 0, iphlp_sync_wait_thread, (LPVOID)fn, 0, NULL);
    if (!t2) return 8;
    Sleep(80);
    ExitProcess(0);
}

typedef struct {
    ULONG Version;
    ULONG QueryOptions;
    PCWSTR QueryName;
    WORD QueryType;
    ULONG64 QueryOptions64;
    ULONG InterfaceIndex;
    PVOID pQueryCallback;
    PVOID pQueryContext;
    BOOL fAnswerReceived;
    ULONG ulResendCount;
} MDNS_QUERY_REQUEST_;

typedef struct {
    WCHAR nameBuf[256];
    ULONG stateNameData[2];
    PVOID pSubscription;
    PVOID pReserved;
} MDNS_QUERY_HANDLE_;

typedef LONG (WINAPI *pfn_DnsStartMulticastQuery)(MDNS_QUERY_REQUEST_ *, MDNS_QUERY_HANDLE_ *);
typedef LONG (WINAPI *pfn_DnsStopMulticastQuery)(MDNS_QUERY_HANDLE_ *);
typedef BOOL (WINAPI *pfn_DnsGetCacheDataTable)(PVOID *);
typedef void (WINAPI *pfn_DnsFree)(PVOID, int);

static MDNS_QUERY_HANDLE_ g_mdns_h;
static pfn_DnsStopMulticastQuery g_mdns_stop_fn = NULL;
static HANDLE g_mdns_cb_entered = NULL;
static HANDLE g_mdns_cb_block = NULL;

static void WINAPI mdns_blocking_cb(PVOID ctx, MDNS_QUERY_HANDLE_ *h, PVOID qr)
{
    (void)ctx; (void)h; (void)qr;
    if (g_mdns_cb_entered) SetEvent(g_mdns_cb_entered);
    if (g_mdns_cb_block) WaitForSingleObject(g_mdns_cb_block, 10000);
}

static void dns_atexit_stop(void)
{
    if (g_mdns_stop_fn) g_mdns_stop_fn(&g_mdns_h);
}

static int run_child_dns_exit(void)
{
    HMODULE m = LoadLibraryA("dnsapi.dll");
    pfn_DnsStartMulticastQuery pStart = m ? (pfn_DnsStartMulticastQuery)(void *)GetProcAddress(m, "DnsStartMulticastQuery") : NULL;
    g_mdns_stop_fn = m ? (pfn_DnsStopMulticastQuery)(void *)GetProcAddress(m, "DnsStopMulticastQuery") : NULL;
    if (!pStart || !g_mdns_stop_fn) return 2;

    g_mdns_cb_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_mdns_cb_block = CreateEventA(NULL, TRUE, FALSE, NULL);
    memset(&g_mdns_h, 0, sizeof(g_mdns_h));
    MDNS_QUERY_REQUEST_ req;
    memset(&req, 0, sizeof(req));
    req.Version = 1;
    req.QueryName = L"h17test.local";
    req.QueryType = 1; /* A */
    req.pQueryCallback = (PVOID)mdns_blocking_cb;
    if (pStart(&req, &g_mdns_h) != 0) return 3;

    /* Trigger a local mDNS response packet to our test loopback port so mdns_blocking_cb is in-flight */
    char pstr[32] = { 0 };
    if (GetEnvironmentVariableA("TITANIA_TEST_MDNS_PORT", pstr, sizeof(pstr)) > 0) {
        int port = atoi(pstr);
        if (port > 0) {
            WSADATA wd;
            WSAStartup(MAKEWORD(2, 2), &wd);
            SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (us != INVALID_SOCKET) {
                /* Minimal mDNS response for h17test.local A 127.0.0.1 */
                static const unsigned char pkt[] = {
                    0x00,0x00, 0x84,0x00, 0x00,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00,
                    7,'h','1','7','t','e','s','t', 5,'l','o','c','a','l', 0,
                    0x00,0x01, 0x00,0x01, 0x00,0x00,0x00,0x3c, 0x00,0x04, 127,0,0,1
                };
                struct sockaddr_in dst;
                memset(&dst, 0, sizeof(dst));
                dst.sin_family = AF_INET;
                dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                dst.sin_port = htons((USHORT)port);
                for (int k = 0; k < 5; k++) {
                    sendto(us, (const char *)pkt, sizeof(pkt), 0, (struct sockaddr *)&dst, sizeof(dst));
                    if (WaitForSingleObject(g_mdns_cb_entered, 80) == WAIT_OBJECT_0) break;
                }
                closesocket(us);
            }
        }
    }
    atexit(dns_atexit_stop);
    ExitProcess(0);
}

static void test_iphlp_and_dns(const char *self_exe)
{
    /* H17F-5 child: NotifyAddrChange(NULL, NULL) suspend/terminate/ExitProcess must finish < 2.5s */
    {
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-iphlp-exit", self_exe);
        STARTUPINFOA si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "H17F-5 spawn child");
        if (ok) {
            DWORD t0 = GetTickCount();
            DWORD wr = WaitForSingleObject(pi.hProcess, 2500);
            DWORD dt = GetTickCount() - t0;
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "H17F-5 child wr=%lu ec=%lu dt=%lums",
                  (unsigned long)wr, (unsigned long)ec, (unsigned long)dt);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* H17F-6 child: DnsStopMulticastQuery during ExitProcess with blocked callback must finish < 2.5s */
    {
        SetEnvironmentVariableA("TITANIA_TEST_MDNS_PORT", "45353");
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-dns-exit", self_exe);
        STARTUPINFOA si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        SetEnvironmentVariableA("TITANIA_TEST_MDNS_PORT", NULL);
        CHECK(ok, "H17F-6 spawn child");
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 2500);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "H17F-6 child wr=%lu ec=%lu",
                  (unsigned long)wr, (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* H17F-9: DnsGetCacheDataTable + DnsFree */
    {
        HMODULE m = LoadLibraryA("dnsapi.dll");
        pfn_DnsGetCacheDataTable pTab = m ? (pfn_DnsGetCacheDataTable)(void *)GetProcAddress(m, "DnsGetCacheDataTable") : NULL;
        pfn_DnsFree pFree = m ? (pfn_DnsFree)(void *)GetProcAddress(m, "DnsFree") : NULL;
        if (pTab && pFree) {
            PVOID entry = NULL;
            if (pTab(&entry) && entry) pFree(entry, 1 /* DnsFreeRecordList */);
        }
    }
}

/* ================================================================== 5. H17F-7, H17F-11, SIB-H17HR-8 (pipe.cpp) */
typedef NTSTATUS (WINAPI *pfn_NtCreateFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtFsControlFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, ULONG, PVOID, ULONG, PVOID, ULONG);

static void test_pipe(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateFile pNtCreateFile = (pfn_NtCreateFile)(void *)GetProcAddress(nt, "NtCreateFile");
    pfn_NtFsControlFile pNtFsControlFile = (pfn_NtFsControlFile)(void *)GetProcAddress(nt, "NtFsControlFile");

    WCHAR pname[128], pshort[64];
    swprintf(pshort, 64, L"h17_pipe_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(pname, 128, L"\\\\.\\pipe\\%ls", pshort);

    /* SIB-H17HR-8: CreateNamedPipeW with bInheritHandle=TRUE publishes HANDLE_FLAG_INHERIT atomically */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 1000, &sa);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW gle=%lu", (unsigned long)GetLastError());
    DWORD hflags = 0;
    CHECK(srv != INVALID_HANDLE_VALUE && GetHandleInformation(srv, &hflags) && (hflags & HANDLE_FLAG_INHERIT),
          "SIB-H17HR-8 CreateNamedPipeW inherit flags=%#lx", (unsigned long)hflags);

    /* SIB-H17HR-8 + H17F-11: Open \Device\NamedPipe\ with OBJ_INHERIT + misaligned FSCTL_PIPE_WAIT */
    if (pNtCreateFile && pNtFsControlFile && srv != INVALID_HANDLE_VALUE) {
        WCHAR dev[] = L"\\Device\\NamedPipe\\";
        UNICODE_STRING_ us = { (USHORT)(wcslen(dev) * sizeof(WCHAR)), (USHORT)((wcslen(dev) + 1) * sizeof(WCHAR)), dev };
        OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x42 /* OBJ_CASE_INSENSITIVE | OBJ_INHERIT */, NULL, NULL };
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        HANDLE dir = NULL;
        NTSTATUS st = pNtCreateFile(&dir, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x20 /* SYNCHRONOUS_IO_NONALERT */, NULL, 0);
        CHECK(st == 0 && dir != NULL, "NtCreateFile(\\Device\\NamedPipe\\) st=%#lx", (unsigned long)st);
        if (st == 0 && dir) {
            hflags = 0;
            CHECK(GetHandleInformation(dir, &hflags) && (hflags & HANDLE_FLAG_INHERIT),
                  "SIB-H17HR-8 pipe_open_dir inherit flags=%#lx", (unsigned long)hflags);

            /* Deliberately 1-byte misaligned FILE_PIPE_WAIT_FOR_BUFFER */
            unsigned char raw[256];
            memset(raw, 0, sizeof(raw));
            unsigned char *buf = raw + 1;
            int64_t tmo = -1000000LL; /* 100ms */
            ULONG nbytes = (ULONG)(wcslen(pshort) * sizeof(WCHAR));
            memcpy(buf, &tmo, 8);
            memcpy(buf + 8, &nbytes, 4);
            buf[12] = 1;
            memcpy(buf + 14, pshort, nbytes);
            NTSTATUS wst = pNtFsControlFile(dir, NULL, NULL, NULL, &iosb, 0x110018 /* FSCTL_PIPE_WAIT */,
                                            buf, 14 + nbytes, NULL, 0);
            CHECK(wst == 0, "H17F-11 misaligned FSCTL_PIPE_WAIT st=%#lx", (unsigned long)wst);
            CloseHandle(dir);
        }
    }

    /* H17F-7: CancelIoEx on overlapped named pipe write completes cleanly */
    if (srv != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "H17F-7 pipe client gle=%lu", (unsigned long)GetLastError());
        if (cli != INVALID_HANDLE_VALUE) {
            /* Oversized write (512 KiB) so it pends and hits cancel path cleanly */
            size_t big_sz = 512 * 1024;
            char *big = (char *)malloc(big_sz);
            if (big) {
                memset(big, 'A', big_sz);
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                DWORD wr = 0;
                BOOL ok = WriteFile(cli, big, (DWORD)big_sz, &wr, &ov);
                if (!ok && GetLastError() == ERROR_IO_PENDING) {
                    CancelIoEx(cli, &ov);
                    DWORD got = 0;
                    GetOverlappedResult(cli, &ov, &got, TRUE);
                }
                CloseHandle(ov.hEvent);
                free(big);
            }
            CloseHandle(cli);
        }
        CloseHandle(srv);
    }
}

/* ================================================================== 6. SIB-H17HR-4 & SIB-H17HR-10 (vulkan.cpp) */
typedef struct {
    DWORD DesiredAccess;
    OBJECT_ATTRIBUTES_ *ObjectAttributes;
    HANDLE hNtHandle;
} KMT_OPENNTHANDLEFROMNAME_;

typedef NTSTATUS (WINAPI *pfn_D3DKMTOpenNtHandleFromName)(KMT_OPENNTHANDLEFROMNAME_ *);
typedef BOOL (WINAPI *pfn_CompareObjectHandles)(HANDLE, HANDLE);

static NTSTATUS open_kmt_by_name(pfn_D3DKMTOpenNtHandleFromName fn, const WCHAR *obj_name, HANDLE *out_h)
{
    WCHAR full[160];
    swprintf(full, 160, L"\\Sessions\\1\\BaseNamedObjects\\%ls", obj_name);
    UNICODE_STRING_ us = { (USHORT)(wcslen(full) * sizeof(WCHAR)), (USHORT)((wcslen(full) + 1) * sizeof(WCHAR)), full };
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x80 /* OBJ_OPENIF */, NULL, NULL };
    KMT_OPENNTHANDLEFROMNAME_ op = { GENERIC_ALL, &oa, NULL };
    NTSTATUS st = fn(&op);
    if (out_h) *out_h = op.hNtHandle;
    else if (op.hNtHandle) CloseHandle(op.hNtHandle);
    return st;
}

static void test_vulkan_named_nt(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    pfn_D3DKMTOpenNtHandleFromName fn_on = gdi ? (pfn_D3DKMTOpenNtHandleFromName)(void *)GetProcAddress(gdi, "D3DKMTOpenNtHandleFromName") : NULL;
    pfn_CompareObjectHandles fn_cmp = kb ? (pfn_CompareObjectHandles)(void *)GetProcAddress(kb, "CompareObjectHandles") : NULL;
    if (!vk || !fn_on) return;

    PFN_vkGetInstanceProcAddr fn_gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    if (!fn_gipa) return;
    PFN_vkCreateInstance fn_ci = (PFN_vkCreateInstance)fn_gipa(VK_NULL_HANDLE, "vkCreateInstance");
    if (!fn_ci) return;

    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h17", 1, "h17", 1, VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (fn_ci(&ici, NULL, &inst) != VK_SUCCESS || !inst) return;

    PFN_vkDestroyInstance fn_di = (PFN_vkDestroyInstance)fn_gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices fn_epd = (PFN_vkEnumeratePhysicalDevices)fn_gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkCreateDevice fn_cdev = (PFN_vkCreateDevice)fn_gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr fn_gdpa = (PFN_vkGetDeviceProcAddr)fn_gipa(inst, "vkGetDeviceProcAddr");

    uint32_t pd_cnt = 1;
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    if (!fn_epd || fn_epd(inst, &pd_cnt, &pd) < 0 || pd_cnt == 0 || !pd) {
        if (fn_di) fn_di(inst, NULL);
        return;
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *exts[] = {
        "VK_KHR_external_memory", "VK_KHR_external_memory_win32",
        "VK_KHR_external_semaphore", "VK_KHR_external_semaphore_win32",
        "VK_KHR_external_fence", "VK_KHR_external_fence_win32"
    };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 6, exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (!fn_cdev || !fn_gdpa || fn_cdev(pd, &dci, NULL, &dev) != VK_SUCCESS || !dev) {
        if (fn_di) fn_di(inst, NULL);
        return;
    }

    typedef VkResult (VKAPI_PTR *pGetH)(VkDevice, const void *, HANDLE *);
    typedef VkResult (VKAPI_PTR *pImpH)(VkDevice, const void *);
    PFN_vkDestroyDevice fn_ddev = (PFN_vkDestroyDevice)fn_gdpa(dev, "vkDestroyDevice");
    PFN_vkAllocateMemory fn_amem = (PFN_vkAllocateMemory)fn_gdpa(dev, "vkAllocateMemory");
    PFN_vkFreeMemory fn_fmem = (PFN_vkFreeMemory)fn_gdpa(dev, "vkFreeMemory");
    PFN_vkCreateSemaphore fn_csem = (PFN_vkCreateSemaphore)fn_gdpa(dev, "vkCreateSemaphore");
    PFN_vkDestroySemaphore fn_dsem = (PFN_vkDestroySemaphore)fn_gdpa(dev, "vkDestroySemaphore");
    PFN_vkCreateFence fn_cfen = (PFN_vkCreateFence)fn_gdpa(dev, "vkCreateFence");
    PFN_vkDestroyFence fn_dfen = (PFN_vkDestroyFence)fn_gdpa(dev, "vkDestroyFence");
    pGetH fn_gmh = (pGetH)fn_gdpa(dev, "vkGetMemoryWin32HandleKHR");
    pGetH fn_gsh = (pGetH)fn_gdpa(dev, "vkGetSemaphoreWin32HandleKHR");
    pImpH fn_ish = (pImpH)fn_gdpa(dev, "vkImportSemaphoreWin32HandleKHR");
    pGetH fn_gfh = (pGetH)fn_gdpa(dev, "vkGetFenceWin32HandleKHR");
    pImpH fn_ifh = (pImpH)fn_gdpa(dev, "vkImportFenceWin32HandleKHR");

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };

    /* 1. Named VkDeviceMemory: export -> dup while open -> close all -> re-export must NOT resurrect evicted nt_obj */
    if (fn_amem && fn_fmem && fn_gmh) {
        WCHAR mname[64];
        swprintf(mname, 64, L"__h17hr4_mem_%lu", (unsigned long)GetCurrentProcessId());
        VkExportMemoryAllocateInfo emai = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        struct { VkStructureType sType; const void *pNext; const SECURITY_ATTRIBUTES *pAttr; DWORD dwAccess; LPCWSTR name; } emwh =
            { (VkStructureType)1000073001, &emai, &sa, GENERIC_ALL, mname };
        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &emwh, 4096, 0 };
        VkDeviceMemory mem = VK_NULL_HANDLE;
        CHECK(fn_amem(dev, &mai, NULL, &mem) == VK_SUCCESS && mem, "SIB-H17HR-4 vkAllocateMemory");
        if (mem) {
            struct { VkStructureType sType; const void *pNext; VkDeviceMemory mem; VkExternalMemoryHandleTypeFlagBits ht; } gi =
                { (VkStructureType)1000073004, NULL, mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            HANDLE h1 = NULL, h2 = NULL, h3 = NULL, oh = NULL;
            CHECK(fn_gmh(dev, &gi, &h1) == VK_SUCCESS && h1 != NULL, "SIB-H17HR-4 mem export h1");
            CHECK(fn_gmh(dev, &gi, &h2) == VK_SUCCESS && h2 != NULL, "SIB-H17HR-4 mem export h2");
            DWORD fl = 0;
            CHECK(h2 && GetHandleInformation(h2, &fl) && (fl & HANDLE_FLAG_INHERIT), "SIB-H17HR-10 mem dup inherit");
            if (fn_cmp && h1 && h2) CHECK(fn_cmp(h1, h2), "SIB-H17HR-4 mem h1/h2 same object");
            if (h1) CloseHandle(h1);
            if (h2) CloseHandle(h2);
            NTSTATUS st0 = open_kmt_by_name(fn_on, mname, NULL);
            CHECK(st0 == (NTSTATUS)0xC0000034, "SIB-H17HR-4 mem name gone after close st=%#lx", (unsigned long)st0);
            /* Re-export after all handles closed: must create live named object, NOT resurrect evicted nt_obj! */
            CHECK(fn_gmh(dev, &gi, &h3) == VK_SUCCESS && h3 != NULL, "SIB-H17HR-4 mem re-export h3");
            NTSTATUS st1 = open_kmt_by_name(fn_on, mname, &oh);
            CHECK(st1 == 0 && oh != NULL, "SIB-H17HR-4 mem OpenNtHandleFromName after re-export st=%#lx", (unsigned long)st1);
            if (oh) CloseHandle(oh);
            if (h3) CloseHandle(h3);
            fn_fmem(dev, mem, NULL);
        }
    }

    /* 2. Named VkSemaphore: export -> close -> re-export -> import by name must succeed */
    if (fn_csem && fn_dsem && fn_gsh && fn_ish) {
        WCHAR sname[64];
        swprintf(sname, 64, L"__h17hr4_sem_%lu", (unsigned long)GetCurrentProcessId());
        VkExportSemaphoreCreateInfo esci = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        struct { VkStructureType sType; const void *pNext; const SECURITY_ATTRIBUTES *pAttr; DWORD dwAccess; LPCWSTR name; } eswh =
            { (VkStructureType)1000078001, &esci, &sa, GENERIC_ALL, sname };
        VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &eswh, 0 };
        VkSemaphore sem = VK_NULL_HANDLE, sem2 = VK_NULL_HANDLE;
        if (fn_csem(dev, &sci, NULL, &sem) == VK_SUCCESS && sem) {
            struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkExternalSemaphoreHandleTypeFlagBits ht; } gi =
                { (VkStructureType)1000078004, NULL, sem, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            HANDLE h1 = NULL, h2 = NULL;
            CHECK(fn_gsh(dev, &gi, &h1) == VK_SUCCESS && h1 != NULL, "SIB-H17HR-4 sem export h1");
            if (h1) CloseHandle(h1);
            CHECK(fn_gsh(dev, &gi, &h2) == VK_SUCCESS && h2 != NULL, "SIB-H17HR-4 sem re-export h2");
            VkSemaphoreCreateInfo sci2 = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
            if (fn_csem(dev, &sci2, NULL, &sem2) == VK_SUCCESS && sem2) {
                struct { VkStructureType sType; const void *pNext; VkSemaphore sem; VkSemaphoreImportFlags flags; VkExternalSemaphoreHandleTypeFlagBits ht; HANDLE h; LPCWSTR name; } ii =
                    { (VkStructureType)1000078000, NULL, sem2, 0, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, sname };
                VkResult ir = fn_ish(dev, &ii);
                CHECK(ir == VK_SUCCESS, "SIB-H17HR-4 sem import by name after re-export vr=%d", (int)ir);
                fn_dsem(dev, sem2, NULL);
            }
            if (h2) CloseHandle(h2);
            fn_dsem(dev, sem, NULL);
        }
    }

    /* 3. Named VkFence: export -> close -> re-export -> import by name must succeed */
    if (fn_cfen && fn_dfen && fn_gfh && fn_ifh) {
        WCHAR fname[64];
        swprintf(fname, 64, L"__h17hr4_fen_%lu", (unsigned long)GetCurrentProcessId());
        VkExportFenceCreateInfo efci = { VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO, NULL, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        struct { VkStructureType sType; const void *pNext; const SECURITY_ATTRIBUTES *pAttr; DWORD dwAccess; LPCWSTR name; } efwh =
            { (VkStructureType)1000114001, &efci, &sa, GENERIC_ALL, fname };
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, &efwh, 0 };
        VkFence fen = VK_NULL_HANDLE, fen2 = VK_NULL_HANDLE;
        if (fn_cfen(dev, &fci, NULL, &fen) == VK_SUCCESS && fen) {
            struct { VkStructureType sType; const void *pNext; VkFence fen; VkExternalFenceHandleTypeFlagBits ht; } gi =
                { (VkStructureType)1000114004, NULL, fen, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT };
            HANDLE h1 = NULL, h2 = NULL;
            CHECK(fn_gfh(dev, &gi, &h1) == VK_SUCCESS && h1 != NULL, "SIB-H17HR-4 fen export h1");
            if (h1) CloseHandle(h1);
            CHECK(fn_gfh(dev, &gi, &h2) == VK_SUCCESS && h2 != NULL, "SIB-H17HR-4 fen re-export h2");
            VkFenceCreateInfo fci2 = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
            if (fn_cfen(dev, &fci2, NULL, &fen2) == VK_SUCCESS && fen2) {
                struct { VkStructureType sType; const void *pNext; VkFence fen; VkFenceImportFlags flags; VkExternalFenceHandleTypeFlagBits ht; HANDLE h; LPCWSTR name; } ii =
                    { (VkStructureType)1000114000, NULL, fen2, 0, VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_WIN32_BIT, NULL, fname };
                VkResult ir = fn_ifh(dev, &ii);
                CHECK(ir == VK_SUCCESS, "SIB-H17HR-4 fen import by name after re-export vr=%d", (int)ir);
                fn_dfen(dev, fen2, NULL);
            }
            if (h2) CloseHandle(h2);
            fn_dfen(dev, fen, NULL);
        }
    }

    if (fn_ddev) fn_ddev(dev, NULL);
    if (fn_di) fn_di(inst, NULL);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-iphlp-exit") == 0) return run_child_iphlp_exit();
    if (argc >= 2 && strcmp(argv[1], "--child-dns-exit") == 0) return run_child_dns_exit();

    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    HANDLE srv_th = start_http_server();
    CHECK(srv_th != NULL && g_srv_port != 0, "start_http_server");

    test_ws2_ext();
    if (g_srv_port) {
        test_wininet_cb();
        test_winhttp();
    }
    test_iphlp_and_dns(argv[0]);
    test_pipe();
    test_vulkan_named_nt();

    stop_http_server(srv_th);
    WSACleanup();

    if (g_fails == 0) {
        printf("TEST_H17_NETVK_1440 OK\n");
        return 0;
    }
    printf("TEST_H17_NETVK_1440 FAILED (%d)\n", g_fails);
    return 1;
}
