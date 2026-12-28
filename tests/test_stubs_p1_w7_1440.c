/*
 * Regression test for W3 TEB Heap/IO/Reg siblings + P1 Stubs Wave 7:
 *  1. ws2_32.cpp (P1 #12): > IOV_MAX datagram WSASend/WSASendTo/WSARecv/WSARecvFrom
 *     coalescing (sync + overlapped + error probe) & > 64 AF_UNIX bound sockets
 *  2. W3 TEB live-stack bounds: kernel32_heap.cpp (glibc_chunk), registry.cpp (on_thread_stack),
 *     ws2_32.cpp + iocp.cpp (SyncIo/sio_stack & pins_drop_below on live TEB)
 *  3. dbgeng.cpp (P1 #30): DebugConnect/Wide, IDebugSymbols (GetNameByOffset/GetOffsetByName/
 *     GetLineByOffset/GetSymbolPath/SetSymbolPath), IDebugControl (GetStackTrace/
 *     GetContextStackTrace/Evaluate/Disassemble), IDebugDataSpaces (ReadVirtual/WriteVirtual
 *     variants + IDebugDataSpaces2/4), IDebugAdvanced (GetThreadContext/SetThreadContext)
 *  4. reg_exe.cpp (P1 #36): reg compare (0/2/1), reg flags (QUERY/SET), reg load/unload/restore
 *  5. coremessaging.cpp (P1 #37): CoreUICreate, CoreUICreateEx, CoreUIOpenExisting,
 *     CoreUICreateAnonymousStream, CoreUICall* backed by CoreDispatcher message queue
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- TEB helpers (live guest TEB direct access) ---- */
static BYTE *cur_teb(void)
{
#ifdef _WIN64
    return (BYTE *)__readgsqword(0x30);
#else
    return (BYTE *)__readfsdword(0x18);
#endif
}

static void teb_get_stack(void **base, void **limit, void **dealloc)
{
    BYTE *t = cur_teb();
#ifdef _WIN64
    if (base) *base = *(void **)(t + 0x008);
    if (limit) *limit = *(void **)(t + 0x010);
    if (dealloc) *dealloc = *(void **)(t + 0x1478);
#else
    if (base) *base = *(void **)(t + 0x004);
    if (limit) *limit = *(void **)(t + 0x008);
    if (dealloc) *dealloc = *(void **)(t + 0x0E0C);
#endif
}

static void teb_set_stack(void *base, void *limit, void *dealloc)
{
    BYTE *t = cur_teb();
#ifdef _WIN64
    *(void **)(t + 0x008) = base;
    *(void **)(t + 0x010) = limit;
    if (dealloc) *(void **)(t + 0x1478) = dealloc;
#else
    *(void **)(t + 0x004) = base;
    *(void **)(t + 0x008) = limit;
    if (dealloc) *(void **)(t + 0x0E0C) = dealloc;
#endif
}

/* ================================================================== 1. ws2_32 P1 #12 */

typedef struct {
    unsigned short sun_family;
    char sun_path[108];
} SOCKADDR_UN_;

static void test_ws2_iov_and_afunix(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* 1a. Datagram WSASendTo / WSARecvFrom with > IOV_MAX (1200) buffers (sync + overlapped) */
    enum { NBUFS = 1200 };
    SOCKET srv = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET cli = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(srv != INVALID_SOCKET && cli != INVALID_SOCKET, "UDP sockets");
    if (srv != INVALID_SOCKET && cli != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "bind srv");
        int salen = sizeof sa;
        CHECK(getsockname(srv, (struct sockaddr *)&sa, &salen) == 0, "getsockname srv");

        BYTE *tx_data = (BYTE *)malloc(NBUFS * 2);
        BYTE *rx_data = (BYTE *)malloc(NBUFS * 2);
        WSABUF *tx_bufs = (WSABUF *)malloc(NBUFS * sizeof(WSABUF));
        WSABUF *rx_bufs = (WSABUF *)malloc(NBUFS * sizeof(WSABUF));
        CHECK(tx_data && rx_data && tx_bufs && rx_bufs, "alloc 1200 bufs");
        if (tx_data && rx_data && tx_bufs && rx_bufs) {
            for (int i = 0; i < NBUFS; i++) {
                tx_data[i * 2] = (BYTE)(i & 0xFF);
                tx_data[i * 2 + 1] = (BYTE)((i * 7 + 3) & 0xFF);
                tx_bufs[i].buf = (char *)(tx_data + i * 2);
                tx_bufs[i].len = 2;
                rx_bufs[i].buf = (char *)(rx_data + i * 2);
                rx_bufs[i].len = 2;
            }
            DWORD sent = 0, got = 0, flags = 0;
            struct sockaddr_in from;
            int fromlen = sizeof from;
            memset(rx_data, 0xCC, NBUFS * 2);

            int rc = WSASendTo(cli, tx_bufs, NBUFS, &sent, 0, (struct sockaddr *)&sa, sizeof sa, NULL, NULL);
            CHECK(rc == 0 && sent == NBUFS * 2, "sync WSASendTo(>IOV_MAX) rc=%d sent=%lu wsa=%d",
                  rc, (unsigned long)sent, WSAGetLastError());
            rc = WSARecvFrom(srv, rx_bufs, NBUFS, &got, &flags, (struct sockaddr *)&from, &fromlen, NULL, NULL);
            CHECK(rc == 0 && got == NBUFS * 2 && memcmp(tx_data, rx_data, NBUFS * 2) == 0,
                  "sync WSARecvFrom(>IOV_MAX) rc=%d got=%lu wsa=%d", rc, (unsigned long)got, WSAGetLastError());

            /* Overlapped WSASend + WSARecv on connected UDP with > IOV_MAX buffers */
            CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect UDP cli");
            memset(rx_data, 0x55, NBUFS * 2);
            WSAOVERLAPPED rov = { 0 }, sov = { 0 };
            rov.hEvent = WSACreateEvent();
            sov.hEvent = WSACreateEvent();
            flags = 0; got = 0; sent = 0;
            int rrc = WSARecv(srv, rx_bufs, NBUFS, &got, &flags, &rov, NULL);
            int rwsa = rrc ? WSAGetLastError() : 0;
            CHECK(rrc == 0 || rwsa == WSA_IO_PENDING, "ov WSARecv(>IOV_MAX) rrc=%d wsa=%d", rrc, rwsa);

            int src = WSASend(cli, tx_bufs, NBUFS, &sent, 0, &sov, NULL);
            int swsa = src ? WSAGetLastError() : 0;
            CHECK(src == 0 || swsa == WSA_IO_PENDING, "ov WSASend(>IOV_MAX) src=%d wsa=%d", src, swsa);
            if (src != 0 && swsa == WSA_IO_PENDING) {
                DWORD sfl = 0;
                CHECK(WSAGetOverlappedResult(cli, &sov, &sent, TRUE, &sfl) && sent == NBUFS * 2,
                      "ov WSASend result sent=%lu", (unsigned long)sent);
            }
            if (rrc != 0 && rwsa == WSA_IO_PENDING) {
                DWORD rfl = 0;
                CHECK(WaitForSingleObject(rov.hEvent, 3000) == WAIT_OBJECT_0, "ov WSARecv event wait");
                CHECK(WSAGetOverlappedResult(srv, &rov, &got, TRUE, &rfl) && got == NBUFS * 2,
                      "ov WSARecv result got=%lu wsa=%d", (unsigned long)got, WSAGetLastError());
            }
            CHECK(memcmp(tx_data, rx_data, NBUFS * 2) == 0, "ov UDP >IOV_MAX payload match");

            /* Error case: unreadable element #1100 fails cleanly with WSAEFAULT */
            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            if (noacc) {
                char *saved = tx_bufs[1100].buf;
                tx_bufs[1100].buf = (char *)noacc;
                sent = 0;
                rc = WSASend(cli, tx_bufs, NBUFS, &sent, 0, NULL, NULL);
                CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "bad elem >IOV_MAX rc=%d wsa=%d", rc, WSAGetLastError());
                tx_bufs[1100].buf = saved;
                /* MSG_PEEK on empty non-blocking >IOV_MAX socket with bad buffer -> WSAEFAULT (not WSAEWOULDBLOCK) */
                u_long nb = 1;
                ioctlsocket(srv, FIONBIO, &nb);
                char *rsaved = rx_bufs[1100].buf;
                rx_bufs[1100].buf = (char *)noacc;
                DWORD pgot = 0, pfl = MSG_PEEK;
                int prc = WSARecv(srv, rx_bufs, NBUFS, &pgot, &pfl, NULL, NULL);
                CHECK(prc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "MSG_PEEK empty nonblock bad >IOV_MAX rc=%d wsa=%d", prc, WSAGetLastError());
                rx_bufs[1100].buf = rsaved;
                nb = 0;
                ioctlsocket(srv, FIONBIO, &nb);
                VirtualFree(noacc, 0, MEM_RELEASE);
            }
            WSACloseEvent(rov.hEvent);
            WSACloseEvent(sov.hEvent);
        }
        free(tx_data); free(rx_data); free(tx_bufs); free(rx_bufs);
        closesocket(cli);
        closesocket(srv);
    }

    /* 1b. > 64 AF_UNIX bound sockets keep their Windows paths without FIFO eviction */
    enum { NUNIX = 72 };
    char sub[MAX_PATH];
    /* Prefer Z:\tmp so the translated host sun_path stays < 107 bytes even in deeply nested WINEPREFIXes */
    snprintf(sub, sizeof sub, "Z:\\tmp\\ttw7u_%lu", (unsigned long)GetCurrentProcessId());
    if (!CreateDirectoryA(sub, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        char tmpdir[MAX_PATH];
        DWORD tlen = GetTempPathA(sizeof tmpdir, tmpdir);
        CHECK(tlen > 0 && tlen < sizeof tmpdir - 40, "GetTempPathA");
        snprintf(sub, sizeof sub, "%sttw7u_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(sub, NULL);
    }

    /* Bind a client AF_UNIX socket FIRST (entry #0), then bind 72 server AF_UNIX sockets
     * so the old 64-slot FIFO deque evicts client #0's host->win mapping. Then connect
     * client #0 to server #71 and call getpeername() on the accepted socket (which has
     * no own un_peer record and must look up client #0 in the global bound-name map). */
    SOCKET c0 = socket(AF_UNIX, SOCK_STREAM, 0);
    char c0path[108];
    snprintf(c0path, sizeof c0path, "%s\\c0.s", sub);
    DeleteFileA(c0path);
    SOCKADDR_UN_ c0a;
    memset(&c0a, 0, sizeof c0a);
    c0a.sun_family = AF_UNIX;
    strncpy(c0a.sun_path, c0path, sizeof c0a.sun_path - 1);
    CHECK(c0 != INVALID_SOCKET && bind(c0, (struct sockaddr *)&c0a, (int)(2 + strlen(c0a.sun_path) + 1)) == 0,
          "bind AF_UNIX c0 wsa=%d", WSAGetLastError());

    SOCKET us[NUNIX];
    char paths[NUNIX][108];
    int bound = 0;
    for (int i = 0; i < NUNIX; i++) {
        us[i] = socket(AF_UNIX, SOCK_STREAM, 0);
        if (us[i] == INVALID_SOCKET) break;
        snprintf(paths[i], sizeof paths[i], "%s\\s%d.s", sub, i);
        DeleteFileA(paths[i]);
        SOCKADDR_UN_ ua;
        memset(&ua, 0, sizeof ua);
        ua.sun_family = AF_UNIX;
        strncpy(ua.sun_path, paths[i], sizeof ua.sun_path - 1);
        if (bind(us[i], (struct sockaddr *)&ua, (int)(2 + strlen(ua.sun_path) + 1)) != 0 || listen(us[i], 2) != 0)
            break;
        bound++;
    }
    CHECK(bound == NUNIX, "bound %d/%d AF_UNIX sockets", bound, NUNIX);
    if (bound == NUNIX && c0 != INVALID_SOCKET) {
        SOCKADDR_UN_ dst;
        memset(&dst, 0, sizeof dst);
        dst.sun_family = AF_UNIX;
        strncpy(dst.sun_path, paths[NUNIX - 1], sizeof dst.sun_path - 1);
        CHECK(connect(c0, (struct sockaddr *)&dst, (int)(2 + strlen(dst.sun_path) + 1)) == 0,
              "connect c0 -> s71 wsa=%d", WSAGetLastError());
        SOCKET acc = accept(us[NUNIX - 1], NULL, NULL);
        CHECK(acc != INVALID_SOCKET, "accept on s71 wsa=%d", WSAGetLastError());
        if (acc != INVALID_SOCKET) {
            SOCKADDR_UN_ peer_sa;
            int pl = sizeof peer_sa;
            memset(&peer_sa, 0, sizeof peer_sa);
            CHECK(getpeername(acc, (struct sockaddr *)&peer_sa, &pl) == 0 && strcmp(peer_sa.sun_path, c0path) == 0,
                  "AF_UNIX >64 bound getpeername='%s' want='%s'", peer_sa.sun_path, c0path);
            closesocket(acc);
        }
    }
    if (c0 != INVALID_SOCKET) closesocket(c0);
    DeleteFileA(c0path);
    for (int i = 0; i < bound; i++) { closesocket(us[i]); DeleteFileA(paths[i]); }
    RemoveDirectoryA(sub);
    WSACleanup();
}

/* ================================================================== 2. W3 TEB live-stack bounds */

typedef LONG (WINAPI *pNtNotifyChangeKey_t)(HANDLE, HANDLE, void *, void *, void *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);

typedef struct {
    HANDLE key;
    HANDLE ev;
    HANDLE ready_ev;
    void *custom_stack;
    size_t custom_size;
    void *iosb_ptr;
} RegTebCtx;

static DWORD WINAPI reg_teb_worker(void *arg)
{
    RegTebCtx *c = (RegTebCtx *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtNotifyChangeKey_t pNotify = (pNtNotifyChangeKey_t)GetProcAddress(nt, "NtNotifyChangeKey");
    if (!pNotify) return 1;

    /* Point live TEB stack bounds at custom_stack (leaving host shadow unchanged) */
    BYTE *lo = (BYTE *)c->custom_stack;
    BYTE *hi = lo + c->custom_size;
    teb_set_stack(hi, lo, lo);

    /* Place IO_STATUS_BLOCK inside custom_stack */
    ULONG_PTR *iosb = (ULONG_PTR *)(lo + 0x2000);
    iosb[0] = 0x103; /* STATUS_PENDING */
    iosb[1] = 0x1234;
    c->iosb_ptr = iosb;

    LONG st = pNotify(c->key, c->ev, NULL, NULL, iosb, 1 /* REG_NOTIFY_CHANGE_NAME */, FALSE, NULL, 0, TRUE);
    if (st != 0x103 /* STATUS_PENDING */) return 2;
    /* Set sentinel in iosb[1] AFTER NtNotifyChangeKey returns STATUS_PENDING (it zeroes Information on registration) */
    iosb[1] = 0x1234;
    SetEvent(c->ready_ev);
    /* Wait to be terminated while live TEB still points to custom_stack; tt_reg_thread_exit
     * (via TerminateThread -> thread_let_go) must recognize iosb is on the live TEB stack! */
    Sleep(5000);
    return 0;
}

typedef struct {
    SOCKET s;
    HANDLE ready_ev;
    void *custom_stack;
    size_t custom_size;
    int recv_rc;
    int recv_wsa;
} SockTebCtx;

static DWORD WINAPI sock_teb_worker(void *arg)
{
    SockTebCtx *c = (SockTebCtx *)arg;
    void *orig_base = NULL, *orig_lim = NULL, *orig_dealloc = NULL;
    teb_get_stack(&orig_base, &orig_lim, &orig_dealloc);
    BYTE *lo = (BYTE *)c->custom_stack;
    BYTE *hi = lo + c->custom_size;
    teb_set_stack(hi, lo, lo);
    SetEvent(c->ready_ev);
    char b[16];
    c->recv_rc = recv(c->s, b, sizeof b, 0);
    c->recv_wsa = WSAGetLastError();
    teb_set_stack(orig_base, orig_lim, orig_dealloc);
    return 0;
}

static void test_w3_teb_siblings(void)
{
    /* 2a. kernel32_heap.cpp:3767 glibc_chunk respects live TEB StackLimit/StackBase */
    BYTE *blk = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(blk != NULL, "VirtualAlloc heap TEB test");
    if (blk) {
        const size_t SZ = sizeof(size_t);
        /* Craft a plausible glibc chunk header so fake_p = hdr + 2 is 16-byte aligned on x64 and i386 */
        size_t *hdr = (size_t *)(blk + 4096 + 16 - 2 * SZ);
        hdr[0] = 0;
        hdr[1] = 0x40 | 1; /* size = 64, PREV_INUSE */
        size_t *next = (size_t *)((BYTE *)hdr + 0x40);
        next[0] = 0;
        next[1] = 0x20 | 1; /* next chunk PREV_INUSE */
        void *fake_p = (void *)(hdr + 2);

        /* Before TEB points to blk, HeapSize classifies it via glibc_chunk */
        SIZE_T sz_before = HeapSize(GetProcessHeap(), 0, fake_p);
        CHECK(sz_before != (SIZE_T)-1, "baseline fake glibc chunk recognized sz=%zu", (size_t)sz_before);

        /* Now point live TEB stack bounds at blk: glibc_chunk MUST reject fake_p as on-stack */
        void *orig_base = NULL, *orig_lim = NULL, *orig_dealloc = NULL;
        teb_get_stack(&orig_base, &orig_lim, &orig_dealloc);
        teb_set_stack(blk + 65536, blk, NULL);
        SetLastError(0);
        SIZE_T sz_in_teb = HeapSize(GetProcessHeap(), 0, fake_p);
        DWORD err_in_teb = GetLastError();
        teb_set_stack(orig_base, orig_lim, orig_dealloc);

        CHECK(sz_in_teb == (SIZE_T)-1 && err_in_teb == ERROR_INVALID_PARAMETER,
              "glibc_chunk live TEB stack check: sz=%zu err=%lu", (size_t)sz_in_teb, (unsigned long)err_in_teb);
        VirtualFree(blk, 0, MEM_RELEASE);
    }

    /* 2b. registry.cpp:9540 on_thread_stack respects live TEB StackBase/StackLimit */
    HKEY hk = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaW7TebReg");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaW7TebReg", 0, NULL, 0,
                          KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create reg key");
    if (hk) {
        BYTE *cstack = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(cstack && ev && ready, "alloc reg TEB ctx");
        if (cstack && ev && ready) {
            RegTebCtx rctx = { hk, ev, ready, cstack, 65536, NULL };
            HANDLE th = CreateThread(NULL, 256 * 1024, reg_teb_worker, &rctx, 0, NULL);
            CHECK(th != NULL, "CreateThread reg_teb_worker");
            if (th) {
                CHECK(WaitForSingleObject(ready, 3000) == WAIT_OBJECT_0, "reg_teb_worker ready");
                CHECK(TerminateThread(th, 0), "TerminateThread reg_teb_worker");
                CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "wait reg_teb_worker");
                CloseHandle(th);
                CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "reg notify event signaled on exit");
                ULONG_PTR *iosb = (ULONG_PTR *)rctx.iosb_ptr;
                CHECK(iosb && iosb[0] == 0x103 && iosb[1] == 0x1234,
                      "on_thread_stack live TEB: iosb must NOT be overwritten (got 0x%llx, 0x%llx)",
                      iosb ? (unsigned long long)iosb[0] : 0ULL,
                      iosb ? (unsigned long long)iosb[1] : 0ULL);
            }
        }
        if (ready) CloseHandle(ready);
        if (ev) CloseHandle(ev);
        if (cstack) VirtualFree(cstack, 0, MEM_RELEASE);
        RegCloseKey(hk);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaW7TebReg");
    }

    /* 2c. ws2_32.cpp + iocp.cpp SyncIo live TEB stack base + CancelSynchronousIo */
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        SOCKET s = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0 /* synchronous socket */);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (s != INVALID_SOCKET && bind(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
            BYTE *cstack = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (cstack && ev) {
                SockTebCtx sctx = { s, ev, cstack, 65536, 0, 0 };
                HANDLE th = CreateThread(NULL, 256 * 1024, sock_teb_worker, &sctx, 0, NULL);
                if (th) {
                    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "sock_teb_worker ready");
                    /* Wait briefly for thread to enter blocking recv, then cancel via CancelSynchronousIo */
                    BOOL canceled = FALSE;
                    for (int i = 0; i < 40 && !canceled; i++) {
                        Sleep(10);
                        canceled = CancelSynchronousIo(th);
                    }
                    CHECK(canceled, "CancelSynchronousIo on live-TEB thread");
                    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "sock_teb_worker exited");
                    CHECK(sctx.recv_rc == SOCKET_ERROR && sctx.recv_wsa == WSA_OPERATION_ABORTED,
                          "sock_teb_worker recv rc=%d wsa=%d", sctx.recv_rc, sctx.recv_wsa);
                    CloseHandle(th);
                }
            }
            if (ev) CloseHandle(ev);
            if (cstack) VirtualFree(cstack, 0, MEM_RELEASE);
        }
        if (s != INVALID_SOCKET) closesocket(s);
        WSACleanup();
    }
}

/* ================================================================== 3. dbgeng.cpp P1 #30 */

typedef struct {
    ULONG64 InstructionOffset;
    ULONG64 ReturnOffset;
    ULONG64 FrameOffset;
    ULONG64 StackOffset;
    ULONG64 FuncTableEntry;
    ULONG64 Params[4];
    ULONG64 Reserved[6];
    BOOL Virtual;
    ULONG FrameNumber;
} DEBUG_STACK_FRAME_;

typedef struct {
    union {
        UCHAR I8;
        USHORT I16;
        ULONG I32;
        struct { ULONG64 I64; BOOL Nat; };
        float F32;
        double F64;
        UCHAR RawBytes[24];
    };
    ULONG TailOfRawBytes;
    ULONG Type;
} DEBUG_VALUE_;

static void test_dbgeng_p1(void)
{
    static const GUID IID_IDebugClient_      = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
    static const GUID IID_IDebugDataSpaces_  = { 0x88f7dfab, 0x3ea7, 0x4c3a, { 0xae,0xfb,0xc4,0xe8,0x10,0x61,0x73,0xaa } };
    static const GUID IID_IDebugDataSpaces2_ = { 0x7a5e852f, 0x96e9, 0x468f, { 0xac,0x1b,0x0b,0x3a,0xdd,0xc4,0xa0,0x49 } };
    static const GUID IID_IDebugDataSpaces4_ = { 0xd98ada1f, 0x29e9, 0x4ef5, { 0xa6,0xc0,0xe5,0x33,0x49,0x88,0x32,0x12 } };
    static const GUID IID_IDebugSymbols3_    = { 0xf02fbecc, 0x50ac, 0x4f36, { 0x9a,0xd9,0xc9,0x75,0xe8,0xf3,0x2f,0xf8 } };
    static const GUID IID_IDebugControl4_    = { 0x94e60ce9, 0x9b41, 0x4b19, { 0x9f,0xc0,0x6d,0x9e,0xb3,0x52,0x72,0xb3 } };
    static const GUID IID_IDebugAdvanced_    = { 0xf2df5f53, 0x071f, 0x47bd, { 0x9d,0xe6,0x57,0x34,0xc3,0xfe,0xd6,0x89 } };

    HMODULE m = LoadLibraryA("dbgeng.dll");
    CHECK(m != NULL, "LoadLibraryA(dbgeng.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *dc_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *dcon_t)(const char *, const GUID *, void **);
    typedef HRESULT (WINAPI *dconw_t)(const WCHAR *, const GUID *, void **);
    dc_t pCreate = (dc_t)GetProcAddress(m, "DebugCreate");
    dcon_t pConnect = (dcon_t)GetProcAddress(m, "DebugConnect");
    dconw_t pConnectW = (dconw_t)GetProcAddress(m, "DebugConnectWide");
    CHECK(pCreate && pConnect && pConnectW, "dbgeng exports");
    if (!pCreate || !pConnect || !pConnectW) return;

    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG (WINAPI *rel_t)(void *);

    /* 3a. DebugConnect / DebugConnectWide ("local") */
    void *c_local = NULL, *c_localw = NULL;
    HRESULT hr = pConnect("local", &IID_IDebugClient_, &c_local);
    CHECK(hr == S_OK && c_local != NULL, "DebugConnect(local) hr=0x%08lx", (unsigned long)hr);
    if (c_local) ((rel_t)(*(void ***)c_local)[2])(c_local);
    hr = pConnectW(L"local", &IID_IDebugClient_, &c_localw);
    CHECK(hr == S_OK && c_localw != NULL, "DebugConnectWide(local) hr=0x%08lx", (unsigned long)hr);
    if (c_localw) ((rel_t)(*(void ***)c_localw)[2])(c_localw);

    /* Create client & check S140-OPEN-8 Win11 defaults before attaching */
    void *client = NULL;
    CHECK(pCreate(&IID_IDebugClient_, &client) == S_OK && client, "DebugCreate");
    if (!client) return;
    void **cv = *(void ***)client;
    {
        typedef HRESULT (WINAPI *gom_t)(void *, ULONG *);
        typedef HRESULT (WINAPI *eval_t)(void *, const char *, ULONG, DEBUG_VALUE_ *, ULONG *);
        ULONG om = 0;
        CHECK(((gom_t)cv[35])(client, &om) == S_OK && om == 0x3F7,
              "S140-OPEN-8 default GetOutputMask == 0x3F7 (got 0x%lx)", (unsigned long)om);
        void *ctl0 = NULL;
        CHECK(((qi_t)cv[0])(client, &IID_IDebugControl4_, &ctl0) == S_OK && ctl0, "QI IDebugControl4 unattached");
        if (ctl0) {
            void **cv0 = *(void ***)ctl0;
            DEBUG_VALUE_ dv0;
            memset(&dv0, 0, sizeof dv0);
            HRESULT hr1 = ((eval_t)cv0[63])(ctl0, "1+1", 4, &dv0, NULL);
            HRESULT hr2 = ((eval_t)cv0[63])(ctl0, NULL, 4, &dv0, NULL);
            CHECK(hr1 == (HRESULT)0x8000FFFF && hr2 == (HRESULT)0x8000FFFF,
                  "S140-OPEN-8 unattached Evaluate -> E_UNEXPECTED (got 0x%08lx, 0x%08lx)",
                  (unsigned long)hr1, (unsigned long)hr2);
            ((rel_t)cv0[2])(ctl0);
        }
    }
    /* StartServer before AttachProcess stays reachable via DebugConnect */
    {
        typedef HRESULT (WINAPI *ssrv_t)(void *, const char *);
        CHECK(((ssrv_t)cv[22])(client, "tcp:port=19876") == S_OK, "StartServer before AttachProcess");
    }
    typedef HRESULT (WINAPI *attach_t)(void *, ULONG64, ULONG, ULONG);
    CHECK(((attach_t)cv[12])(client, 0, GetCurrentProcessId(), 1 /* NONINVASIVE */) == S_OK, "AttachProcess(self)");
    {
        void *c_srv = NULL;
        HRESULT hrs = pConnect("tcp:port=19876", &IID_IDebugClient_, &c_srv);
        CHECK(hrs == S_OK && c_srv != NULL, "DebugConnect after StartServer+AttachProcess hr=0x%08lx", (unsigned long)hrs);
        if (c_srv) ((rel_t)(*(void ***)c_srv)[2])(c_srv);
    }

    /* 3b. IDebugSymbols: GetNameByOffset, GetOffsetByName, GetLineByOffset, SymbolPath */
    void *sym = NULL;
    CHECK(((qi_t)cv[0])(client, &IID_IDebugSymbols3_, &sym) == S_OK && sym, "QI IDebugSymbols3");
    if (sym) {
        void **sv = *(void ***)sym;
        typedef HRESULT (WINAPI *setp_t)(void *, const char *);
        typedef HRESULT (WINAPI *getp_t)(void *, char *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *gobo_t)(void *, const char *, ULONG64 *);
        typedef HRESULT (WINAPI *gnbo_t)(void *, ULONG64, char *, ULONG, ULONG *, ULONG64 *);
        typedef HRESULT (WINAPI *glbo_t)(void *, ULONG64, ULONG *, char *, ULONG, ULONG *, ULONG64 *);

        CHECK(((setp_t)sv[41])(sym, "C:\\Symbols") == S_OK, "SetSymbolPath");
        char sp[128] = { 0 }; ULONG spsz = 0;
        CHECK(((getp_t)sv[40])(sym, sp, sizeof sp, &spsz) == S_OK && strcmp(sp, "C:\\Symbols") == 0,
              "GetSymbolPath='%s'", sp);

        FARPROC gpid = GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId");
        ULONG64 off = 0;
        hr = ((gobo_t)sv[8])(sym, "kernel32!GetCurrentProcessId", &off);
        CHECK(hr == S_OK && off == (ULONG64)(uintptr_t)gpid,
              "GetOffsetByName(kernel32!GetCurrentProcessId) hr=0x%08lx off=0x%llx want=0x%llx",
              (unsigned long)hr, (unsigned long long)off, (unsigned long long)(uintptr_t)gpid);

        char nbuf[256] = { 0 }; ULONG nsz = 0; ULONG64 disp = 999;
        hr = ((gnbo_t)sv[7])(sym, (ULONG64)(uintptr_t)gpid + 4, nbuf, sizeof nbuf, &nsz, &disp);
        CHECK(hr == S_OK && strstr(nbuf, "GetCurrentProcessId") != NULL && disp == 4,
              "GetNameByOffset hr=0x%08lx name='%s' disp=%llu", (unsigned long)hr, nbuf, (unsigned long long)disp);

        /* GetLineByOffset must not return E_NOTIMPL */
        ULONG line = 0, fsz = 0; ULONG64 ldisp = 0; char fbuf[256] = { 0 };
        hr = ((glbo_t)sv[10])(sym, (ULONG64)(uintptr_t)gpid, &line, fbuf, sizeof fbuf, &fsz, &ldisp);
        CHECK(hr != E_NOTIMPL, "GetLineByOffset not E_NOTIMPL (hr=0x%08lx)", (unsigned long)hr);

        ((rel_t)sv[2])(sym);
    }

    /* 3c. IDebugControl: GetStackTrace, GetContextStackTrace, Evaluate, Disassemble */
    void *ctl = NULL;
    CHECK(((qi_t)cv[0])(client, &IID_IDebugControl4_, &ctl) == S_OK && ctl, "QI IDebugControl4");
    if (ctl) {
        void **ctlv = *(void ***)ctl;
        typedef HRESULT (WINAPI *gst_t)(void *, ULONG64, ULONG64, ULONG64, DEBUG_STACK_FRAME_ *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *gcst_t)(void *, void *, ULONG, DEBUG_STACK_FRAME_ *, ULONG, void *, ULONG, ULONG, ULONG *);
        typedef HRESULT (WINAPI *eval_t)(void *, const char *, ULONG, DEBUG_VALUE_ *, ULONG *);
        typedef HRESULT (WINAPI *dis_t)(void *, ULONG64, ULONG, char *, ULONG, ULONG *, ULONG64 *);
        typedef HRESULT (WINAPI *wfe_t)(void *, ULONG, ULONG);

        DEBUG_STACK_FRAME_ frames[16];
        memset(frames, 0, sizeof frames);
        ULONG filled = 0;
        hr = ((gst_t)ctlv[31])(ctl, 0, 0, 0, frames, 16, &filled);
        CHECK(hr == S_OK && filled >= 1 && frames[0].InstructionOffset != 0,
              "GetStackTrace hr=0x%08lx filled=%lu ip0=0x%llx",
              (unsigned long)hr, (unsigned long)filled, (unsigned long long)frames[0].InstructionOffset);

        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        RtlCaptureContext(&ctx);
        memset(frames, 0, sizeof frames);
        filled = 0;
        hr = ((gcst_t)ctlv[163])(ctl, &ctx, sizeof ctx, frames, 16, NULL, 0, 0, &filled);
        CHECK(hr == S_OK && filled >= 1 && frames[0].InstructionOffset != 0,
              "GetContextStackTrace hr=0x%08lx filled=%lu", (unsigned long)hr, (unsigned long)filled);

        DEBUG_VALUE_ val;
        memset(&val, 0, sizeof val);
        ULONG rem = 999;
        hr = ((eval_t)ctlv[63])(ctl, "0x10 + 0x20 * 2", 4 /* DEBUG_VALUE_INT64 */, &val, &rem);
        CHECK(hr == S_OK && val.Type == 4 && val.I64 == 0x50,
              "Evaluate(0x10+0x20*2) hr=0x%08lx type=%lu val=0x%llx",
              (unsigned long)hr, (unsigned long)val.Type, (unsigned long long)val.I64);

        /* Deeply nested expression hits tt_stack_ends guard cleanly without SIGSEGV */
        {
            const size_t N = 20000;
            char *deep = (char *)malloc(N * 2 + 2);
            if (deep) {
                memset(deep, '(', N);
                deep[N] = '1';
                memset(deep + N + 1, ')', N);
                deep[N * 2 + 1] = '\0';
                HRESULT dhr = ((eval_t)ctlv[63])(ctl, deep, 4, &val, NULL);
                CHECK(FAILED(dhr), "Evaluate deep nesting cleanly fails hr=0x%08lx", (unsigned long)dhr);
                free(deep);
            }
        }

        BYTE code[4] = { 0x90, 0xC3, 0xCC, 0x90 }; /* nop; ret; int3; nop */
        char dbuf[128] = { 0 };
        ULONG dsz = 0;
        ULONG64 end_off = 0;
        /* Win11 26100 (#79): Disassemble requires WaitForEvent after AttachProcess(NONINVASIVE) */
        hr = ((dis_t)ctlv[26])(ctl, (ULONG64)(uintptr_t)code, 0, dbuf, sizeof dbuf, &dsz, &end_off);
        CHECK(hr == (HRESULT)0x8000FFFFu, "Disassemble before WaitForEvent -> E_UNEXPECTED, got hr=0x%08lx", (unsigned long)hr);
        hr = ((wfe_t)ctlv[93])(ctl, 0, 0);
        CHECK(hr == S_OK, "WaitForEvent hr=0x%08lx", (unsigned long)hr);
        hr = ((dis_t)ctlv[26])(ctl, (ULONG64)(uintptr_t)code, 0, dbuf, sizeof dbuf, &dsz, &end_off);
        CHECK(hr == S_OK && end_off == (ULONG64)(uintptr_t)(code + 1) && strstr(dbuf, "nop") != NULL,
              "Disassemble(nop) hr=0x%08lx end=+%lld txt='%s'",
              (unsigned long)hr, (long long)(end_off - (ULONG64)(uintptr_t)code), dbuf);
        hr = ((dis_t)ctlv[26])(ctl, end_off, 0, dbuf, sizeof dbuf, &dsz, &end_off);
        CHECK(hr == S_OK && end_off == (ULONG64)(uintptr_t)(code + 2) && strstr(dbuf, "ret") != NULL,
              "Disassemble(ret) hr=0x%08lx end=+%lld txt='%s'",
              (unsigned long)hr, (long long)(end_off - (ULONG64)(uintptr_t)code), dbuf);

        ((rel_t)ctlv[2])(ctl);
    }

    /* 3d. IDebugDataSpaces4: ReadVirtualUncached/WriteVirtualUncached/FillVirtual/QueryVirtual/ReadMultiByteStringVirtual */
    void *ds4 = NULL;
    CHECK(((qi_t)cv[0])(client, &IID_IDebugDataSpaces4_, &ds4) == S_OK && ds4, "QI IDebugDataSpaces4");
    if (ds4) {
        void **dv = *(void ***)ds4;
        typedef HRESULT (WINAPI *fill_t)(void *, ULONG64, ULONG, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *qv_t)(void *, ULONG64, MEMORY_BASIC_INFORMATION64 *);
        typedef HRESULT (WINAPI *rmbs_t)(void *, ULONG64, ULONG, char *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *ruw_t)(void *, ULONG64, ULONG, WCHAR *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *rnth_t)(void *, ULONG64, void *);
        typedef HRESULT (WINAPI *rtag_t)(void *, const GUID *, ULONG, void *, ULONG, ULONG *);
        BYTE target[16] = { 0 };
        ULONG filled = 0;
        BYTE pat[2] = { 0xAB, 0xCD };
        hr = ((fill_t)dv[26])(ds4, (ULONG64)(uintptr_t)target, sizeof target, pat, sizeof pat, &filled);
        CHECK(hr == S_OK && filled == sizeof target && target[0] == 0xAB && target[15] == 0xCD,
              "FillVirtual hr=0x%08lx filled=%lu", (unsigned long)hr, (unsigned long)filled);
        MEMORY_BASIC_INFORMATION64 mbi;
        memset(&mbi, 0, sizeof mbi);
        hr = ((qv_t)dv[28])(ds4, (ULONG64)(uintptr_t)target, &mbi);
        CHECK(hr == S_OK && mbi.RegionSize >= 4096, "QueryVirtual hr=0x%08lx sz=%llu",
              (unsigned long)hr, (unsigned long long)mbi.RegionSize);
        /* ReadTagged slot 30: exact 6-DWORD i386 stdcall arity */
        {
            ULONG got_t = 0;
            CHECK(((rtag_t)dv[30])(ds4, &IID_IDebugClient_, 0, target, sizeof target, &got_t) == E_NOTIMPL,
                  "ReadTagged slot 30 == E_NOTIMPL");
        }
        /* ReadImageNtHeaders PE32 -> IMAGE_NT_HEADERS64 promotion + page-end string reads */
        {
            BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pg) {
                DWORD oldp = 0;
                VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp);
                /* Synthetic PE32 header ending right at the page boundary (4096 - 248) */
                memset(pg, 0, 4096);
                pg[0] = 'M'; pg[1] = 'Z';
                DWORD lfa = 4096 - 248;
                memcpy(pg + 0x3C, &lfa, 4);
                BYTE *pe32 = pg + lfa;
                memcpy(pe32, "PE\0\0", 4);
                WORD magic32 = 0x010B;
                memcpy(pe32 + 24, &magic32, 2);
                DWORD ib32 = 0x10000000u, sr32 = 0x00100000u, nrva = 16u;
                memcpy(pe32 + 52, &ib32, 4);
                memcpy(pe32 + 96, &sr32, 4);
                memcpy(pe32 + 116, &nrva, 4);
                BYTE out64[264] = { 0 };
                hr = ((rnth_t)dv[29])(ds4, (ULONG64)(uintptr_t)pg, out64);
                ULONGLONG ib64 = 0, sr64 = 0; DWORD nrva64 = 0;
                memcpy(&ib64, out64 + 48, 8);
                memcpy(&sr64, out64 + 96, 8);
                memcpy(&nrva64, out64 + 132, 4);
                CHECK(hr == S_OK && ib64 == 0x10000000ULL && sr64 == 0x00100000ULL && nrva64 == 16u,
                      "ReadImageNtHeaders PE32 promotion hr=0x%08lx ib=0x%llx sr=0x%llx rva=%lu",
                      (unsigned long)hr, (unsigned long long)ib64, (unsigned long long)sr64, (unsigned long)nrva64);

                /* Short ANSI + UTF-16 strings < 256 bytes before PAGE_NOACCESS */
                char *astr = (char *)(pg + 4096 - 16);
                strcpy(astr, "edge_ansi");
                char abuf[32] = { 0 }; ULONG ab = 0;
                hr = ((rmbs_t)dv[38])(ds4, (ULONG64)(uintptr_t)astr, 0, abuf, sizeof abuf, &ab);
                CHECK(hr == S_OK && strcmp(abuf, "edge_ansi") == 0,
                      "ReadMultiByteStringVirtual page-edge hr=0x%08lx s='%s'", (unsigned long)hr, abuf);

                WCHAR *wstr = (WCHAR *)(pg + 4096 - 16);
                const WCHAR srcw[] = L"edge_w";
                memcpy(wstr, srcw, sizeof srcw);
                WCHAR wbuf[32] = { 0 }; ULONG wb = 0;
                hr = ((ruw_t)dv[41])(ds4, (ULONG64)(uintptr_t)wstr, 0, wbuf, 32, &wb);
                CHECK(hr == S_OK && wcscmp(wbuf, L"edge_w") == 0,
                      "ReadUnicodeStringVirtualWide page-edge hr=0x%08lx", (unsigned long)hr);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
        const char *hello = "hello_dbgeng";
        char sbuf[32] = { 0 }; ULONG sbytes = 0;
        hr = ((rmbs_t)dv[38])(ds4, (ULONG64)(uintptr_t)hello, 64, sbuf, sizeof sbuf, &sbytes);
        CHECK(hr == S_OK && strcmp(sbuf, hello) == 0, "ReadMultiByteStringVirtual hr=0x%08lx s='%s'",
              (unsigned long)hr, sbuf);
        ((rel_t)dv[2])(ds4);
    }

    /* 3e. IDebugAdvanced: GetThreadContext / SetThreadContext */
    void *adv = NULL;
    CHECK(((qi_t)cv[0])(client, &IID_IDebugAdvanced_, &adv) == S_OK && adv, "QI IDebugAdvanced");
    if (adv) {
        void **av = *(void ***)adv;
        typedef HRESULT (WINAPI *ctx_t)(void *, void *, ULONG);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        hr = ((ctx_t)av[3])(adv, &ctx, sizeof ctx);
#ifdef _WIN64
        CHECK(hr == S_OK && ctx.Rsp != 0 && ctx.Rip != 0, "GetThreadContext hr=0x%08lx", (unsigned long)hr);
#else
        CHECK(hr == S_OK && ctx.Esp != 0 && ctx.Eip != 0, "GetThreadContext hr=0x%08lx", (unsigned long)hr);
#endif
        CHECK(((ctx_t)av[3])(adv, NULL, sizeof ctx) == E_INVALIDARG, "GetThreadContext NULL");
        hr = ((ctx_t)av[4])(adv, &ctx, sizeof ctx);
        CHECK(hr == S_OK, "SetThreadContext hr=0x%08lx", (unsigned long)hr);
        CHECK(((ctx_t)av[4])(adv, NULL, sizeof ctx) == E_INVALIDARG, "SetThreadContext NULL");
        ((rel_t)av[2])(adv);
    }

    ((rel_t)cv[2])(client);
}

/* ================================================================== 4. reg_exe.cpp P1 #36 */

static DWORD run_reg(const char *args, char *out_buf, size_t out_cap)
{
    if (out_buf && out_cap) out_buf[0] = 0;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 999;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    char cmd[1024];
    snprintf(cmd, sizeof cmd, "reg.exe %s", args);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return 998; }

    size_t pos = 0;
    char tmp[256];
    DWORD got = 0;
    while (ReadFile(rd, tmp, sizeof tmp, &got, NULL) && got > 0) {
        if (out_buf && pos + 1 < out_cap) {
            size_t take = (got < out_cap - 1 - pos) ? got : (out_cap - 1 - pos);
            memcpy(out_buf + pos, tmp, take);
            pos += take;
            out_buf[pos] = 0;
        }
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 997;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return ec;
}

static BOOL enable_priv(const WCHAR *name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    TOKEN_PRIVILEGES tp;
    memset(&tp, 0, sizeof tp);
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL) &&
              GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static void test_reg_exe_p1(void)
{
    char out[4096];
    const char *k1 = "HKCU\\Software\\TitaniaW7CmpA";
    const char *k2 = "HKCU\\Software\\TitaniaW7CmpB";
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaW7CmpA");
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaW7CmpB");

    /* Populate identical trees */
    CHECK(run_reg("add HKCU\\Software\\TitaniaW7CmpA /v V1 /t REG_SZ /d hello /f", out, sizeof out) == 0, "add A V1");
    CHECK(run_reg("add HKCU\\Software\\TitaniaW7CmpA\\Sub /v N /t REG_DWORD /d 42 /f", out, sizeof out) == 0, "add A Sub");
    CHECK(run_reg("add HKCU\\Software\\TitaniaW7CmpB /v V1 /t REG_SZ /d hello /f", out, sizeof out) == 0, "add B V1");
    CHECK(run_reg("add HKCU\\Software\\TitaniaW7CmpB\\Sub /v N /t REG_DWORD /d 42 /f", out, sizeof out) == 0, "add B Sub");

    /* 4a. reg compare: 0=identical, 2=different, 1=error */
    DWORD rc = run_reg("compare HKCU\\Software\\TitaniaW7CmpA HKCU\\Software\\TitaniaW7CmpB /s", out, sizeof out);
    CHECK(rc == 0 && strstr(out, "Identical") != NULL, "reg compare identical rc=%lu out='%s'", (unsigned long)rc, out);

    CHECK(run_reg("add HKCU\\Software\\TitaniaW7CmpB\\Sub /v N /t REG_DWORD /d 99 /f", out, sizeof out) == 0, "mod B Sub");
    rc = run_reg("compare HKCU\\Software\\TitaniaW7CmpA HKCU\\Software\\TitaniaW7CmpB /s", out, sizeof out);
    CHECK(rc == 2 && strstr(out, "Different") != NULL, "reg compare diff subkey rc=%lu out='%s'", (unsigned long)rc, out);

    /* Without /s, top-level values are identical */
    rc = run_reg("compare HKCU\\Software\\TitaniaW7CmpA HKCU\\Software\\TitaniaW7CmpB /v V1", out, sizeof out);
    CHECK(rc == 0, "reg compare /v identical rc=%lu", (unsigned long)rc);

    /* Missing key -> exit code 1 */
    rc = run_reg("compare HKCU\\Software\\TitaniaW7CmpA HKCU\\Software\\TitaniaW7NoSuchKey", out, sizeof out);
    CHECK(rc == 1, "reg compare missing key rc=%lu", (unsigned long)rc);

    /* 4b. reg flags: SET + QUERY */
    rc = run_reg("flags HKCU\\Software\\TitaniaW7CmpA SET DONT_VIRTUALIZE DONT_SILENT_FAIL", out, sizeof out);
    CHECK(rc == 0, "reg flags SET rc=%lu out='%s'", (unsigned long)rc, out);
    rc = run_reg("flags HKCU\\Software\\TitaniaW7CmpA QUERY", out, sizeof out);
    CHECK(rc == 0 && strstr(out, "DONT_VIRTUALIZE") != NULL && strstr(out, "SET") != NULL,
          "reg flags QUERY rc=%lu out='%s'", (unsigned long)rc, out);

    /* 4c. reg load / unload / restore using a saved regf hive */
    char tmpdir[MAX_PATH], hive[MAX_PATH], cmd[512];
    GetTempPathA(sizeof tmpdir, tmpdir);
    snprintf(hive, sizeof hive, "%sttw7_%lu.hiv", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileA(hive);
    enable_priv(L"SeBackupPrivilege");
    enable_priv(L"SeRestorePrivilege");
    HKEY src_k = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaW7CmpA", 0, KEY_READ, &src_k) == ERROR_SUCCESS) {
        LONG sr = RegSaveKeyExA(src_k, hive, NULL, REG_STANDARD_FORMAT);
        RegCloseKey(src_k);
        CHECK(sr == ERROR_SUCCESS, "RegSaveKeyExA=%ld", (long)sr);
        if (sr == ERROR_SUCCESS) {
            snprintf(cmd, sizeof cmd, "load HKU\\TitaniaW7Loaded \"%s\"", hive);
            rc = run_reg(cmd, out, sizeof out);
            CHECK(rc == 0, "reg load rc=%lu out='%s'", (unsigned long)rc, out);

            HKEY lk = NULL;
            char vbuf[64] = { 0 }; DWORD vlen = sizeof vbuf, vtype = 0;
            CHECK(RegOpenKeyExA(HKEY_USERS, "TitaniaW7Loaded", 0, KEY_READ, &lk) == ERROR_SUCCESS, "open loaded hive");
            if (lk) {
                CHECK(RegQueryValueExA(lk, "V1", NULL, &vtype, (BYTE *)vbuf, &vlen) == ERROR_SUCCESS && strcmp(vbuf, "hello") == 0,
                      "loaded hive V1='%s'", vbuf);
                RegCloseKey(lk);
            }

            rc = run_reg("unload HKU\\TitaniaW7Loaded", out, sizeof out);
            CHECK(rc == 0, "reg unload rc=%lu out='%s'", (unsigned long)rc, out);
            CHECK(RegOpenKeyExA(HKEY_USERS, "TitaniaW7Loaded", 0, KEY_READ, &lk) != ERROR_SUCCESS, "hive unloaded");

            /* reg restore into a target key */
            RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaW7Restored");
            CHECK(run_reg("add HKCU\\Software\\TitaniaW7Restored /v Old /d old /f", out, sizeof out) == 0, "prep restore target");
            snprintf(cmd, sizeof cmd, "restore HKCU\\Software\\TitaniaW7Restored \"%s\"", hive);
            rc = run_reg(cmd, out, sizeof out);
            CHECK(rc == 0, "reg restore rc=%lu out='%s'", (unsigned long)rc, out);
            if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaW7Restored", 0, KEY_READ, &lk) == ERROR_SUCCESS) {
                vlen = sizeof vbuf; vbuf[0] = 0;
                CHECK(RegQueryValueExA(lk, "V1", NULL, &vtype, (BYTE *)vbuf, &vlen) == ERROR_SUCCESS && strcmp(vbuf, "hello") == 0,
                      "restored hive V1='%s'", vbuf);
                RegCloseKey(lk);
            }
            RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaW7Restored");
        }
    }
    DeleteFileA(hive);
    (void)k1; (void)k2;
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaW7CmpA");
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaW7CmpB");
}

/* ================================================================== 5. coremessaging.cpp P1 #37 */

static void test_coremessaging_p1(void)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "LoadLibraryA(coremessaging.dll)");
    if (!cm) return;

    typedef HRESULT (WINAPI *cu_create_t)(void **);
    typedef HRESULT (WINAPI *cu_create_ex_t)(DWORD, void **);
    typedef HRESULT (WINAPI *cu_open_t)(void **);
    typedef HRESULT (WINAPI *cu_stream_t)(void **);
    typedef HRESULT (__cdecl *cu_max_t)(void *, DWORD, DWORD *);
    typedef HRESULT (__cdecl *cu_mkep_t)(void *, void **);
    typedef HRESULT (__cdecl *cu_mkep_prio_t)(void *, DWORD, void **);
    typedef HRESULT (__cdecl *cu_mkconv_t)(void *, void **);
    typedef HRESULT (__cdecl *cu_addr_t)(void *, DWORD, void **);
    typedef HRESULT (__cdecl *cu_send_t)(void *, const void *, DWORD);
    typedef HRESULT (__cdecl *cu_recv_t)(void *, void *, DWORD, DWORD *);

    cu_create_t pCreate = (cu_create_t)GetProcAddress(cm, "CoreUICreate");
    cu_create_ex_t pCreateEx = (cu_create_ex_t)GetProcAddress(cm, "CoreUICreateEx");
    cu_open_t pOpen = (cu_open_t)GetProcAddress(cm, "CoreUIOpenExisting");
    cu_stream_t pStream = (cu_stream_t)GetProcAddress(cm, "CoreUICreateAnonymousStream");
    cu_max_t pMax = (cu_max_t)GetProcAddress(cm, "CoreUICallComputeMaximumMessageSize");
    cu_mkep_t pMkEp = (cu_mkep_t)GetProcAddress(cm, "CoreUICallCreateEndpointHost");
    cu_mkep_prio_t pMkEpPrio = (cu_mkep_prio_t)GetProcAddress(cm, "CoreUICallCreateEndpointHostWithSendPriority");
    cu_mkconv_t pMkConv = (cu_mkconv_t)GetProcAddress(cm, "CoreUICallCreateConversationHost");
    cu_addr_t pAddr = (cu_addr_t)GetProcAddress(cm, "CoreUICallGetAddressOfParameterInBuffer");
    cu_send_t pSend = (cu_send_t)GetProcAddress(cm, "CoreUICallSend");
    cu_recv_t pRecv = (cu_recv_t)GetProcAddress(cm, "CoreUICallReceive");

    CHECK(pCreate && pCreateEx && pOpen && pStream && pMax && pMkEp && pMkEpPrio && pMkConv && pAddr && pSend && pRecv,
          "CoreUI exports present");
    if (!pCreate || !pCreateEx || !pOpen || !pStream) return;

    /* Before creation, CoreUIOpenExisting succeeds on Win11 26100 (S148-RP-13) */
    IUnknown *s0 = NULL;
    CHECK(pOpen((void **)&s0) == S_OK && s0 != NULL, "CoreUIOpenExisting before create");
    if (s0) s0->lpVtbl->Release(s0);

    /* CoreUICreate -> S_OK, CoreUIOpenExisting -> S_OK */
    IUnknown *sess = NULL, *sess2 = NULL;
    HRESULT hr = pCreate((void **)&sess);
    CHECK(hr == S_OK && sess != NULL, "CoreUICreate hr=0x%08lx", (unsigned long)hr);
    hr = pOpen((void **)&sess2);
    CHECK(hr == S_OK && sess2 != NULL, "CoreUIOpenExisting hr=0x%08lx", (unsigned long)hr);
    if (sess2) sess2->lpVtbl->Release(sess2);

    /* CoreUICreateEx (current thread + dedicated thread clean shutdown) */
    IUnknown *sess_ex = NULL, *sess_ded = NULL;
    hr = pCreateEx(0, (void **)&sess_ex);
    CHECK(hr == S_OK && sess_ex != NULL, "CoreUICreateEx(0) hr=0x%08lx", (unsigned long)hr);
    hr = pCreateEx(1, (void **)&sess_ded);
    CHECK(hr == S_OK && sess_ded != NULL, "CoreUICreateEx(1 dedicated) hr=0x%08lx", (unsigned long)hr);
    CHECK(pCreateEx(0x80000000u, (void **)&sess2) == E_INVALIDARG, "CoreUICreateEx bad flags");
    if (sess_ded) sess_ded->lpVtbl->Release(sess_ded);
    if (sess_ex) sess_ex->lpVtbl->Release(sess_ex);

    /* CoreUICreateAnonymousStream -> working IStream */
    IStream *stm = NULL;
    hr = pStream((void **)&stm);
    CHECK(hr == S_OK && stm != NULL, "CoreUICreateAnonymousStream hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        ULONG wr = 0, rd = 0;
        const char msg[] = "coreui_stream";
        char rbuf[32] = { 0 };
        LARGE_INTEGER zero = { { 0, 0 } };
        CHECK(stm->lpVtbl->Write(stm, msg, (ULONG)sizeof msg, &wr) == S_OK && wr == sizeof msg, "IStream Write");
        CHECK(stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "IStream Seek");
        CHECK(stm->lpVtbl->Read(stm, rbuf, (ULONG)sizeof msg, &rd) == S_OK && rd == sizeof msg && strcmp(rbuf, msg) == 0,
              "IStream Read");
        stm->lpVtbl->Release(stm);
    }

    /* CoreUICall* endpoint/conversation + send/receive roundtrip */
    if (sess) {
        IUnknown *ep = NULL, *ep2 = NULL, *conv = NULL;
        hr = pMkEp(sess, (void **)&ep);
        CHECK(hr == S_OK && ep != NULL, "CoreUICallCreateEndpointHost hr=0x%08lx", (unsigned long)hr);
        hr = pMkEpPrio(sess, 1, (void **)&ep2);
        CHECK(hr == S_OK && ep2 != NULL, "CoreUICallCreateEndpointHostWithSendPriority hr=0x%08lx", (unsigned long)hr);
        hr = pMkConv(sess, (void **)&conv);
        CHECK(hr == S_OK && conv != NULL, "CoreUICallCreateConversationHost hr=0x%08lx", (unsigned long)hr);

        DWORD max_sz = 0;
        hr = pMax(ep, 64, &max_sz);
        CHECK(hr == S_OK && max_sz >= 64, "CoreUICallComputeMaximumMessageSize hr=0x%08lx max=%lu",
              (unsigned long)hr, (unsigned long)max_sz);

        BYTE param_buf[32] = { 0 };
        void *param_ptr = NULL;
        hr = pAddr(param_buf, 8, &param_ptr);
        CHECK(hr == S_OK && param_ptr == param_buf + 8, "CoreUICallGetAddressOfParameterInBuffer hr=0x%08lx", (unsigned long)hr);

        const char payload[] = "CoreUI_Msg_42";
        hr = pSend(ep, payload, (DWORD)sizeof payload);
        CHECK(hr == S_OK, "CoreUICallSend hr=0x%08lx", (unsigned long)hr);

        char rx[64] = { 0 };
        DWORD rx_got = 0;
        hr = pRecv(ep, rx, sizeof rx, &rx_got);
        CHECK(hr == S_OK && rx_got == sizeof payload && strcmp(rx, payload) == 0,
              "CoreUICallReceive hr=0x%08lx got=%lu rx='%s'", (unsigned long)hr, (unsigned long)rx_got, rx);

        /* NULL endpoint returns E_INVALIDARG on Win11 26100 */
        CHECK(pSend(NULL, payload, 4) == E_INVALIDARG, "CoreUICallSend(NULL) == E_INVALIDARG");

        if (conv) conv->lpVtbl->Release(conv);
        if (ep2) ep2->lpVtbl->Release(ep2);
        if (ep) ep->lpVtbl->Release(ep);
        sess->lpVtbl->Release(sess);
    }
}

int main(void)
{
    test_ws2_iov_and_afunix();
    test_w3_teb_siblings();
    test_dbgeng_p1();
    test_reg_exe_p1();
    test_coremessaging_p1();
    if (!g_fails) printf("TEST_STUBS_P1_W7_1440 OK\n");
    else fprintf(stderr, "TEST_STUBS_P1_W7_1440 FAILED (%d failures)\n", g_fails);
    return g_fails != 0;
}
