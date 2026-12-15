/*
 * sweep29_oracle.c - Sweep Pack 29: Async / Overlapped / IOCP / Cancel / Wait
 *                    State Machine Contracts
 *
 * Strictly OFFLINE, headless, and CI-safe. Probes live Windows 11 10.0.26100
 * state transitions across File overlapped + SetFileCompletionNotificationModes,
 * Named Pipe overlapped + CancelIo/CancelIoEx, Winsock overlapped + IOCP +
 * CancelIoEx/closesocket, WaitForMultipleObjects/SignalObjectAndWait/APC/
 * RegisterWaitForSingleObject, and ReadDirectoryChangesW + CancelIoEx.
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define GLE_SENTINEL 0x55AA1234u

typedef UINT_PTR SW_SOCKET;
#define SW_INVALID_SOCKET ((SW_SOCKET)(~((SW_SOCKET)0)))
typedef struct { uint16_t sin_family, sin_port; uint32_t sin_addr; char sin_zero[8]; } SW_SOCKADDR_IN;
typedef struct { ULONG len; char *buf; } SW_WSABUF;
typedef struct {
    WORD wVersion, wHighVersion;
#ifdef _WIN64
    unsigned short iMaxSockets, iMaxUdpDg; char *lpVendorInfo;
    char szDescription[257], szSystemStatus[129];
#else
    char szDescription[257], szSystemStatus[129];
    unsigned short iMaxSockets, iMaxUdpDg; char *lpVendorInfo;
#endif
} SW_WSADATA;

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *k, const char *r, const char *g, const char *ex)
{
    printf("%s\t%s\t%s\t%s\n", k, r, g, (ex && ex[0]) ? ex : "-");
}

static void emit_int(const char *k, long long v, DWORD gle, const char *ex)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(k, rb, gb, ex);
}

static void emit_u32(const char *k, DWORD v, DWORD gle, const char *ex)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(k, rb, gb, ex);
}

static WCHAR g_tmpdir_w[MAX_PATH], g_tmpfile_w[MAX_PATH];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH], raw[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(raw, MAX_PATH, L"%stitania_sw29_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(raw, NULL);
    DWORD ln = GetLongPathNameW(raw, g_tmpdir_w, MAX_PATH);
    if (!ln || ln >= MAX_PATH) wcscpy(g_tmpdir_w, raw);
    swprintf(g_tmpfile_w, MAX_PATH, L"%s\\async29.bin", g_tmpdir_w);
    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "0123456789ABCDEF", 16, &w, NULL); CloseHandle(hf); }
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH]; WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else { SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL); DeleteFileW(child); }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * 1. File Overlapped + IOCP + SetFileCompletionNotificationModes
 * ========================================================================= */
typedef BOOL (WINAPI *fn_SFCNM)(HANDLE, UCHAR);
typedef BOOL (WINAPI *fn_CancelIoEx)(HANDLE, LPOVERLAPPED);
typedef BOOL (WINAPI *fn_GOREx)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);

static void probe_sec1_file_iocp(void)
{
    fn_SFCNM pSFCNM = (fn_SFCNM)gpa(L"kernel32.dll", "SetFileCompletionNotificationModes");
    fn_GOREx pGOREx = (fn_GOREx)gpa(L"kernel32.dll", "GetOverlappedResultEx");

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED, NULL);
    if (!iocp || hf == INVALID_HANDLE_VALUE) {
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        if (iocp) CloseHandle(iocp);
        return;
    }
    CreateIoCompletionPort(hf, iocp, (ULONG_PTR)0xCAFE, 0);

    /* 1A: Default mode: sync-completing overlapped read posts IOCP packet + sets event */
    {
        char buf[8]; OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD rd = 0;
        BOOL ok = ReadFile(hf, buf, 4, &rd, &ov);
        DWORD g = ok ? 0 : GetLastError();
        DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 1000);
        DWORD ev_st = WaitForSingleObject(ov.hEvent, 0);
        DWORD gor_nb = 0;
        BOOL gor = GetOverlappedResult(hf, &ov, &gor_nb, FALSE);
        char ex[96];
        snprintf(ex, sizeof(ex), "ok=%d,g=%lu,gq=%d,nb=%lu,key=%d,ov=%d,ev=%lu,gor=%d:%lu,int=%lx,hi=%lu",
                 ok ? 1 : 0, (unsigned long)g, gq ? 1 : 0, (unsigned long)nb,
                 key == 0xCAFE ? 1 : 0, out_ov == &ov ? 1 : 0, (unsigned long)ev_st,
                 gor ? 1 : 0, (unsigned long)gor_nb, (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
        emit("file.ov.default_iocp", gq ? "PKT" : "NOPKT", "-", ex);
        CloseHandle(ov.hEvent);
    }

    /* 1B: Low-bit hEvent | 1 skips IOCP posting even in default mode */
    {
        char buf[8]; OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ov.hEvent = (HANDLE)((uintptr_t)ev | 1u);
        DWORD rd = 0;
        BOOL ok = ReadFile(hf, buf, 4, &rd, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) WaitForSingleObject(ev, 1000);
        DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 30);
        char ex[48];
        snprintf(ex, sizeof(ex), "gq=%d,ev=%lu", gq ? 1 : 0, (unsigned long)WaitForSingleObject(ev, 0));
        emit("file.ov.event_lowbit1", gq ? "PKT" : "NOPKT", "-", ex);
        CloseHandle(ev);
    }

    /* 1C: FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (1) */
    if (pSFCNM) {
        BOOL mok = pSFCNM(hf, 1 /*FILE_SKIP_COMPLETION_PORT_ON_SUCCESS*/);
        emit_int("file.ov.set_skip_mode", mok ? 1 : 0, GLE_SENTINEL, "-");
        char buf[8]; OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD rd = 0;
        BOOL ok = ReadFile(hf, buf, 4, &rd, &ov);
        DWORD g = ok ? 0 : GetLastError();
        if (!ok && g == ERROR_IO_PENDING) WaitForSingleObject(ov.hEvent, 1000);
        DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 30);
        char ex[64];
        snprintf(ex, sizeof(ex), "sync=%d,gq=%d,hi=%lu", ok ? 1 : 0, gq ? 1 : 0, (unsigned long)ov.InternalHigh);
        emit("file.ov.skip_on_success", (ok && !gq) ? "SKIPPED" : (gq ? "PKT" : "OTHER"), "-", ex);
        CloseHandle(ov.hEvent);
    }

    /* 1D: GetOverlappedResultEx on EOF */
    if (pGOREx) {
        char buf[8]; OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        ov.Offset = 4096;
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD rd = 0;
        BOOL ok = ReadFile(hf, buf, 4, &rd, &ov);
        DWORD g = ok ? 0 : GetLastError();
        DWORD nb = 99;
        SetLastError(GLE_SENTINEL);
        BOOL gor = pGOREx(hf, &ov, &nb, 1000, FALSE);
        DWORD gg = GetLastError();
        char ex[64];
        snprintf(ex, sizeof(ex), "rf=%d:%lu,nb=%lu,int=0x%08lx", ok ? 1 : 0, (unsigned long)g,
                 (unsigned long)nb, (unsigned long)ov.Internal);
        emit_int("file.ov.eof_gorex", gor ? 1 : 0, gg, ex);
        CloseHandle(ov.hEvent);
    }

    CloseHandle(hf);
    CloseHandle(iocp);
}

/* =========================================================================
 * 2. Named Pipe Overlapped + CancelIo / CancelIoEx + IOCP
 * ========================================================================= */
static void probe_sec2_pipe_cancel(void)
{
    fn_CancelIoEx pCancelEx = (fn_CancelIoEx)gpa(L"kernel32.dll", "CancelIoEx");
    WCHAR pn[128]; swprintf(pn, 128, L"\\\\.\\pipe\\titania_sw29_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE ps = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 1024, 1024, 0, NULL);
    if (!iocp || ps == INVALID_HANDLE_VALUE) {
        if (ps != INVALID_HANDLE_VALUE) CloseHandle(ps);
        if (iocp) CloseHandle(iocp);
        return;
    }
    CreateIoCompletionPort(ps, iocp, (ULONG_PTR)0xBEEF, 0);

    /* 2A: Pending ConnectNamedPipe cancelled via CancelIoEx(ps, &ov) */
    {
        OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL ok = ConnectNamedPipe(ps, &ov);
        DWORD g = ok ? 0 : GetLastError();
        BOOL cok = pCancelEx ? pCancelEx(ps, &ov) : CancelIo(ps);
        DWORD nb = 99; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 1000);
        DWORD gq_g = gq ? 0 : GetLastError();
        DWORD gor_nb = 99;
        SetLastError(GLE_SENTINEL);
        BOOL gor = GetOverlappedResult(ps, &ov, &gor_nb, TRUE);
        DWORD gor_g = GetLastError();
        char ex[96];
        snprintf(ex, sizeof(ex), "conn_g=%lu,cok=%d,gq=%d:%lu,ov=%d,ev=%lu,int=0x%08lx",
                 (unsigned long)g, cok ? 1 : 0, gq ? 1 : 0, (unsigned long)gq_g,
                 out_ov == &ov ? 1 : 0, (unsigned long)WaitForSingleObject(ov.hEvent, 0),
                 (unsigned long)ov.Internal);
        emit_int("pipe.cancel_connect", gor ? 1 : 0, gor_g, ex);
        CloseHandle(ov.hEvent);
    }

    /* 2B: Connected pipe pending ReadFile cancelled via CancelIoEx(ps, NULL) */
    {
        OVERLAPPED cov; memset(&cov, 0, sizeof(cov));
        cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ConnectNamedPipe(ps, &cov);
        HANDLE pc = CreateFileW(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (pc != INVALID_HANDLE_VALUE) {
            DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
            GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 1000); /* drain connect pkt */

            char rbuf[16]; OVERLAPPED rov; memset(&rov, 0, sizeof(rov));
            rov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD rd = 0;
            BOOL rok = ReadFile(ps, rbuf, 16, &rd, &rov);
            DWORD rg = rok ? 0 : GetLastError();
            BOOL cok = pCancelEx ? pCancelEx(ps, NULL) : CancelIo(ps);
            BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 1000);
            DWORD gq_g = gq ? 0 : GetLastError();
            DWORD gor_nb = 99;
            SetLastError(GLE_SENTINEL);
            BOOL gor = GetOverlappedResult(ps, &rov, &gor_nb, TRUE);
            DWORD gor_g = GetLastError();
            char ex[96];
            snprintf(ex, sizeof(ex), "rg=%lu,cok=%d,gq=%d:%lu,ov=%d,ev=%lu,int=0x%08lx",
                     (unsigned long)rg, cok ? 1 : 0, gq ? 1 : 0, (unsigned long)gq_g,
                     out_ov == &rov ? 1 : 0, (unsigned long)WaitForSingleObject(rov.hEvent, 0),
                     (unsigned long)rov.Internal);
            emit_int("pipe.cancel_read", gor ? 1 : 0, gor_g, ex);

            /* CancelIoEx when nothing pending -> FALSE + ERROR_NOT_FOUND (1168) */
            if (pCancelEx) {
                SetLastError(GLE_SENTINEL);
                BOOL c2 = pCancelEx(ps, NULL);
                emit_int("pipe.cancel_idle", c2 ? 1 : 0, GetLastError(), "-");
            }
            CloseHandle(rov.hEvent);
            CloseHandle(pc);
        }
        CloseHandle(cov.hEvent);
    }

    CloseHandle(ps);
    CloseHandle(iocp);
}

/* =========================================================================
 * 3. Winsock Overlapped WSARecv + IOCP + CancelIoEx / closesocket
 * ========================================================================= */
static void probe_sec3_ws2_cancel(void)
{
    typedef int (WINAPI *fn_WS)(WORD, SW_WSADATA *);
    typedef int (WINAPI *fn_WC)(void);
    typedef int (WINAPI *fn_WLE)(void);
    typedef SW_SOCKET (WINAPI *fn_sock)(int, int, int);
    typedef int (WINAPI *fn_cls)(SW_SOCKET);
    typedef int (WINAPI *fn_bind)(SW_SOCKET, const void *, int);
    typedef int (WINAPI *fn_gsn)(SW_SOCKET, void *, int *);
    typedef int (WINAPI *fn_lsn)(SW_SOCKET, int);
    typedef SW_SOCKET (WINAPI *fn_acc)(SW_SOCKET, void *, int *);
    typedef int (WINAPI *fn_con)(SW_SOCKET, const void *, int);
    typedef int (WINAPI *fn_wrecv)(SW_SOCKET, SW_WSABUF *, DWORD, DWORD *, DWORD *, OVERLAPPED *, void *);
    typedef BOOL (WINAPI *fn_wgor)(SW_SOCKET, OVERLAPPED *, DWORD *, BOOL, DWORD *);
    fn_CancelIoEx pCancelEx = (fn_CancelIoEx)gpa(L"kernel32.dll", "CancelIoEx");

    fn_WS pWS = (fn_WS)gpa(L"ws2_32.dll", "WSAStartup");
    fn_WC pWC = (fn_WC)gpa(L"ws2_32.dll", "WSACleanup");
    fn_WLE pWLE = (fn_WLE)gpa(L"ws2_32.dll", "WSAGetLastError");
    fn_sock pSock = (fn_sock)gpa(L"ws2_32.dll", "socket");
    fn_cls pCls = (fn_cls)gpa(L"ws2_32.dll", "closesocket");
    fn_bind pBind = (fn_bind)gpa(L"ws2_32.dll", "bind");
    fn_gsn pGSN = (fn_gsn)gpa(L"ws2_32.dll", "getsockname");
    fn_lsn pLsn = (fn_lsn)gpa(L"ws2_32.dll", "listen");
    fn_acc pAcc = (fn_acc)gpa(L"ws2_32.dll", "accept");
    fn_con pCon = (fn_con)gpa(L"ws2_32.dll", "connect");
    fn_wrecv pWRecv = (fn_wrecv)gpa(L"ws2_32.dll", "WSARecv");
    fn_wgor pWGOR = (fn_wgor)gpa(L"ws2_32.dll", "WSAGetOverlappedResult");
    if (!pWS || !pWC || !pSock || !pCls || !pBind || !pGSN || !pLsn || !pAcc || !pCon || !pWRecv || !pWGOR) return;

    SW_WSADATA wd;
    if (pWS(0x0202, &wd) != 0) return;

    SW_SOCKET srv = pSock(2, 1, 6);
    SW_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa)); sa.sin_family = 2; sa.sin_addr = 0x0100007Fu;
    int sl = sizeof(sa);
    if (srv != SW_INVALID_SOCKET && pBind(srv, &sa, sl) == 0 && pGSN(srv, &sa, &sl) == 0 && pLsn(srv, 1) == 0) {
        SW_SOCKET cli = pSock(2, 1, 6);
        if (cli != SW_INVALID_SOCKET && pCon(cli, &sa, sl) == 0) {
            SW_SOCKET peer = pAcc(srv, NULL, NULL);
            if (peer != SW_INVALID_SOCKET) {
                HANDLE iocp = CreateIoCompletionPort((HANDLE)cli, NULL, (ULONG_PTR)0x50C4, 1);
                if (iocp) {
                    /* 3A: CancelIoEx on pending WSARecv */
                    char rbuf[16]; SW_WSABUF wb = { 16, rbuf };
                    OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
                    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    DWORD rec = 0, fl = 0;
                    int rr = pWRecv(cli, &wb, 1, &rec, &fl, &ov, NULL);
                    int rerr = rr ? (pWLE ? pWLE() : -1) : 0;
                    BOOL cok = pCancelEx ? pCancelEx((HANDLE)cli, &ov) : CancelIo((HANDLE)cli);
                    DWORD nb = 99; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
                    BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 1000);
                    DWORD gq_g = gq ? 0 : GetLastError();
                    DWORD xfer = 99, ofl = 0;
                    BOOL gor = pWGOR(cli, &ov, &xfer, TRUE, &ofl);
                    int wgor_e = gor ? 0 : (pWLE ? pWLE() : -1);
                    char ex[96];
                    snprintf(ex, sizeof(ex), "rerr=%d,cok=%d,gq=%d:%lu,ov=%d,wgor_e=%d,int=0x%08lx",
                             rerr, cok ? 1 : 0, gq ? 1 : 0, (unsigned long)gq_g,
                             out_ov == &ov ? 1 : 0, wgor_e, (unsigned long)ov.Internal);
                    emit_int("ws2.cancel_recv_iocp", gor ? 1 : 0, GLE_SENTINEL, ex);
                    CloseHandle(ov.hEvent);

                    /* 3B: closesocket cancelling pending WSARecv */
                    memset(&ov, 0, sizeof(ov));
                    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    fl = 0;
                    pWRecv(cli, &wb, 1, &rec, &fl, &ov, NULL);
                    pCls(cli); cli = SW_INVALID_SOCKET;
                    gq = GetQueuedCompletionStatus(iocp, &nb, &key, &out_ov, 1000);
                    gq_g = gq ? 0 : GetLastError();
                    snprintf(ex, sizeof(ex), "gq=%d:%lu,ov=%d,ev=%lu,int=0x%08lx",
                             gq ? 1 : 0, (unsigned long)gq_g, out_ov == &ov ? 1 : 0,
                             (unsigned long)WaitForSingleObject(ov.hEvent, 0), (unsigned long)ov.Internal);
                    emit("ws2.close_cancels_recv", (!gq && out_ov == &ov) ? "ABORTED" : "OTHER", "-", ex);
                    CloseHandle(ov.hEvent);
                    CloseHandle(iocp);
                }
                pCls(peer);
            }
            if (cli != SW_INVALID_SOCKET) pCls(cli);
        } else if (cli != SW_INVALID_SOCKET) pCls(cli);
        pCls(srv);
    } else if (srv != SW_INVALID_SOCKET) pCls(srv);
    pWC();
}

/* =========================================================================
 * 4. Wait, SignalObjectAndWait, QueueUserAPC, RegisterWaitForSingleObject
 * ========================================================================= */
static volatile LONG g_apc_ran = 0;
static void CALLBACK sw29_apc(ULONG_PTR arg) { InterlockedExchangeAdd(&g_apc_ran, (LONG)arg); }

static volatile LONG g_wt_ran = 0;
static HANDLE g_wt_done = NULL;
static void CALLBACK sw29_wait_cb(PVOID ctx, BOOLEAN timed_out)
{
    (void)ctx;
    InterlockedExchange(&g_wt_ran, timed_out ? 2 : 1);
    if (g_wt_done) SetEvent(g_wt_done);
}

static void probe_sec4_wait_apc_rwfso(void)
{
    HANDLE e1 = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE e2 = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (e1 && e2) {
        /* WFMO lowest-index preference */
        HANDLE hs[2] = { e1, e2 };
        emit_u32("wait.wfmo.lowest_idx", WaitForMultipleObjects(2, hs, FALSE, 0), GLE_SENTINEL, "-");

        /* WFMO duplicate handles with bWaitAll=TRUE -> WAIT_FAILED + ERROR_INVALID_PARAMETER */
        HANDLE dup[2] = { e1, e1 };
        SetLastError(GLE_SENTINEL);
        DWORD wr = WaitForMultipleObjects(2, dup, TRUE, 0);
        emit_u32("wait.wfmo.dup_waitall", wr, GetLastError(), "-");

        /* WFMO nCount=0 -> WAIT_FAILED + ERROR_INVALID_PARAMETER */
        SetLastError(GLE_SENTINEL);
        wr = WaitForMultipleObjects(0, hs, FALSE, 0);
        emit_u32("wait.wfmo.count0", wr, GetLastError(), "-");

        /* SignalObjectAndWait(e1, e2) */
        ResetEvent(e1);
        SetLastError(GLE_SENTINEL);
        wr = SignalObjectAndWait(e1, e2, 0, FALSE);
        char ex[32];
        snprintf(ex, sizeof(ex), "e1_sig=%d", WaitForSingleObject(e1, 0) == WAIT_OBJECT_0 ? 1 : 0);
        emit_u32("wait.signal_and_wait.ev", wr, GetLastError(), ex);
    }
    if (e1) CloseHandle(e1);
    if (e2) CloseHandle(e2);

    /* QueueUserAPC + SleepEx(0, TRUE) + WaitForSingleObjectEx(ev, 0, TRUE) */
    g_apc_ran = 0;
    DWORD qok = QueueUserAPC(sw29_apc, GetCurrentThread(), 7);
    DWORD sr = SleepEx(0, TRUE);
    char ex[32];
    snprintf(ex, sizeof(ex), "q=%lu,ran=%ld", (unsigned long)qok, (long)g_apc_ran);
    emit_u32("wait.apc.sleepex0", sr, GLE_SENTINEL, ex);

    HANDLE unsig = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (unsig) {
        g_apc_ran = 0;
        QueueUserAPC(sw29_apc, GetCurrentThread(), 11);
        DWORD wr = WaitForSingleObjectEx(unsig, 100, TRUE);
        snprintf(ex, sizeof(ex), "ran=%ld", (long)g_apc_ran);
        emit_u32("wait.apc.wfsoex", wr, GLE_SENTINEL, ex);
        CloseHandle(unsig);
    }

    /* RegisterWaitForSingleObject one-shot */
    HANDLE wev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_wt_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_wt_ran = 0;
    HANDLE wh = NULL;
    if (wev && g_wt_done && RegisterWaitForSingleObject(&wh, wev, sw29_wait_cb, NULL, 2000, WT_EXECUTEONLYONCE)) {
        SetEvent(wev);
        DWORD wd = WaitForSingleObject(g_wt_done, 2000);
        BOOL unreg = UnregisterWaitEx(wh, INVALID_HANDLE_VALUE);
        snprintf(ex, sizeof(ex), "wd=%lu,ran=%ld,unreg=%d", (unsigned long)wd, (long)g_wt_ran, unreg ? 1 : 0);
        emit_int("wait.rwfso.oneshot", (wd == WAIT_OBJECT_0 && g_wt_ran == 1) ? 1 : 0, GLE_SENTINEL, ex);
    }
    if (wev) CloseHandle(wev);
    if (g_wt_done) { CloseHandle(g_wt_done); g_wt_done = NULL; }
}

/* =========================================================================
 * 5. ReadDirectoryChangesW Overlapped + Event + CancelIoEx
 * ========================================================================= */
static void probe_sec5_dirwatch(void)
{
    fn_CancelIoEx pCancelEx = (fn_CancelIoEx)gpa(L"kernel32.dll", "CancelIoEx");
    HANDLE hd = CreateFileW(g_tmpdir_w, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (hd == INVALID_HANDLE_VALUE) return;

    BYTE buf[1024]; DWORD retb = 0;
    OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &retb, &ov, NULL);
    if (ok) {
        WCHAR nf[MAX_PATH]; swprintf(nf, MAX_PATH, L"%s\\trigger29.tmp", g_tmpdir_w);
        HANDLE f = CreateFileW(nf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        DWORD w = WaitForSingleObject(ov.hEvent, 2000);
        DWORD nb = 0;
        BOOL gor = GetOverlappedResult(hd, &ov, &nb, FALSE);
        char ex[48];
        snprintf(ex, sizeof(ex), "w=%lu,nb_nz=%d", (unsigned long)w, nb > 0 ? 1 : 0);
        emit_int("dir.rdcw.notify", (w == WAIT_OBJECT_0 && gor && nb > 0) ? 1 : 0, GLE_SENTINEL, ex);
    }

    /* Post second watch and cancel with CancelIoEx */
    ResetEvent(ov.hEvent);
    ok = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &retb, &ov, NULL);
    if (ok) {
        BOOL cok = pCancelEx ? pCancelEx(hd, &ov) : CancelIo(hd);
        DWORD nb = 99;
        SetLastError(GLE_SENTINEL);
        BOOL gor = GetOverlappedResult(hd, &ov, &nb, TRUE);
        DWORD g = GetLastError();
        char ex[64];
        snprintf(ex, sizeof(ex), "cok=%d,int=0x%08lx", cok ? 1 : 0, (unsigned long)ov.Internal);
        emit_int("dir.rdcw.cancel", gor ? 1 : 0, g, ex);
    }

    CloseHandle(ov.hEvent);
    CloseHandle(hd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_file_iocp();
    probe_sec2_pipe_cancel();
    probe_sec3_ws2_cancel();
    probe_sec4_wait_apc_rwfso();
    probe_sec5_dirwatch();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
