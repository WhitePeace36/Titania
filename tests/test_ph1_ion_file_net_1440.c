/*
 * PerfHunt 1 File I/O, Winsock/AFD, io_uring, HTTP, DirWatch, Pipes, IOCP, Net regression test:
 *   - PH1-ION-03: has_streams() symlink fast-false, ADS preservation on symlink delete, Target ADS purge on
 *                 CREATE_ALWAYS through symlink, and concurrent single-flight directory scan.
 *   - PH1-ION-04: FindFirstFile literal symlink fast path, FindNextFile dirfd-relative statx + concurrent
 *                 enumeration, and ~ short-name wildcard parity (collision + direct ~ filename).
 *   - PH1-ION-05: TCP IOCP without MSG_PEEK, WSAEventSelect FD_READ/FD_CLOSE parity, IOCTL_AFD_POLL
 *                 single-socket fast path + multi-socket synthetic/level-triggered wakeup + cancel.
 *   - PH1-ION-06: sock_op freelist reuse, IOCP untracked issuer fast path, non-IOCP O(1) issuer shard
 *                 tracking + CancelIo + thread-exit cancellation.
 *   - PH1-ION-07: io_uring dedicated poll ring vs file rings concurrency + batched CancelIoEx (>64 ops).
 *   - PH1-ION-09: WinHTTP MultiMux concurrent GETs + 64 KiB read chunks + cancel + HostSlots fast/slow paths.
 *   - PH1-ION-10: DirWatch per-path flush reports watched dir create/remove without stalling on unrelated dirs.
 *   - PH1-ION-11: Named pipes local slot_alive (64 instances), WaitNamedPipeW gated bump wake + server-close
 *                 wake, and contended byte-pipe ds->wr_lock prompt wake on DisconnectNamedPipe.
 *   - PH1-ION-12: IOCP O(1) reactor cancel inbox, announced futex wake, and CloseHandle abandonment.
 *   - PH1-ION-13: Concurrent IPHelper interfaces_shared() + Winsock DNS O(1) index & single-flight.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <winhttp.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef NTSTATUS (WINAPI *pfn_NtOpenFile)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef ULONG (WINAPI *pfn_GetAdaptersAddresses)(ULONG, ULONG, PVOID, PVOID, PULONG);
typedef DWORD (WINAPI *pfn_GetAdaptersInfo)(PVOID, PULONG);
typedef DWORD (WINAPI *pfn_GetIfTable2)(PVOID *);
typedef VOID  (WINAPI *pfn_FreeMibTable)(PVOID);
typedef DWORD (WINAPI *pfn_GetIpAddrTable)(PVOID, PULONG, BOOL);
typedef DWORD (WINAPI *pfn_GetNumberOfInterfaces)(PDWORD);

static void make_temp_dir(WCHAR *out, size_t cap, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(out, cap, L"%lsph1_ion_%ls_%lu_%lu", tmp, tag, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    CreateDirectoryW(out, NULL);
}

static void write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, data, len, &wr, NULL);
        CloseHandle(h);
    }
}

/* ---------------- 1. PH1-ION-03: has_streams() symlink + single-flight ---------------- */
typedef struct { WCHAR dir[MAX_PATH]; int tid; } DelCtx;
static DWORD WINAPI del_worker(LPVOID arg)
{
    DelCtx *c = (DelCtx *)arg;
    for (int i = c->tid; i < 120; i += 4) {
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%ls\\f_%03d.dat", c->dir, i);
        DeleteFileW(p);
    }
    return 0;
}

static void test_ph1_ion_03_streams(void)
{
    WCHAR dir[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"ads");

    WCHAR tgt[MAX_PATH], ads[MAX_PATH], lnk[MAX_PATH];
    _snwprintf(tgt, MAX_PATH, L"%ls\\target.txt", dir);
    _snwprintf(ads, MAX_PATH, L"%ls\\target.txt:myads", dir);
    _snwprintf(lnk, MAX_PATH, L"%ls\\sym_link.txt", dir);
    write_file_bytes(tgt, "base", 4);
    write_file_bytes(ads, "streamdata", 10);

    BOOL sym_ok = CreateSymbolicLinkW(lnk, tgt, 0);
    if (sym_ok) {
        /* Deleting symlink must NOT delete target's ADS */
        CHECK(DeleteFileW(lnk), "DeleteFileW on symlink succeeded");
        HANDLE ha = CreateFileW(ads, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ha != INVALID_HANDLE_VALUE, "target ADS preserved after deleting symlink");
        if (ha != INVALID_HANDLE_VALUE) {
            char buf[32] = {0}; DWORD rd = 0;
            CHECK(ReadFile(ha, buf, sizeof(buf), &rd, NULL) && rd == 10 && memcmp(buf, "streamdata", 10) == 0, "ADS content intact");
            CloseHandle(ha);
        }
        /* CREATE_ALWAYS through symlink MUST purge target's ADS */
        CHECK(CreateSymbolicLinkW(lnk, tgt, 0), "recreate symlink");
        HANDLE ho = CreateFileW(lnk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(ho != INVALID_HANDLE_VALUE, "CREATE_ALWAYS via symlink succeeded");
        if (ho != INVALID_HANDLE_VALUE) CloseHandle(ho);
        HANDLE ha2 = CreateFileW(ads, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ha2 == INVALID_HANDLE_VALUE, "CREATE_ALWAYS via symlink purged target ADS");
        if (ha2 != INVALID_HANDLE_VALUE) CloseHandle(ha2);
        DeleteFileW(lnk);
    }
    DeleteFileW(tgt);

    /* Concurrent deletes in a fresh 120-file dir (single-flight in has_streams) */
    WCHAR dir2[MAX_PATH];
    make_temp_dir(dir2, MAX_PATH, L"ads_sf");
    for (int i = 0; i < 120; i++) {
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%ls\\f_%03d.dat", dir2, i);
        write_file_bytes(p, "x", 1);
    }
    WCHAR a1[MAX_PATH];
    _snwprintf(a1, MAX_PATH, L"%ls\\f_005.dat:s1", dir2);
    write_file_bytes(a1, "s", 1);

    HANDLE ths[4];
    DelCtx ctxs[4];
    for (int i = 0; i < 4; i++) {
        wcscpy(ctxs[i].dir, dir2);
        ctxs[i].tid = i;
        ths[i] = CreateThread(NULL, 0, del_worker, &ctxs[i], 0, NULL);
    }
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    HANDLE ha3 = CreateFileW(a1, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ha3 == INVALID_HANDLE_VALUE, "ADS removed when base file deleted concurrently");
    if (ha3 != INVALID_HANDLE_VALUE) CloseHandle(ha3);
    RemoveDirectoryW(dir2);
    RemoveDirectoryW(dir);
}

/* ---------------- 2. PH1-ION-04: FindFirstFile symlink, dfd, ~ short names ---------------- */
typedef struct { HANDLE hfind; volatile LONG count; } FindCtx;
static DWORD WINAPI find_next_worker(LPVOID arg)
{
    FindCtx *c = (FindCtx *)arg;
    WIN32_FIND_DATAW fd;
    while (FindNextFileW(c->hfind, &fd)) {
        if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0)
            InterlockedIncrement(&c->count);
    }
    return 0;
}

static void test_ph1_ion_04_find(void)
{
    WCHAR dir[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"find");

    WCHAR tgt[MAX_PATH], lnk[MAX_PATH];
    _snwprintf(tgt, MAX_PATH, L"%ls\\real_target_file.txt", dir);
    _snwprintf(lnk, MAX_PATH, L"%ls\\exact_symlink.txt", dir);
    write_file_bytes(tgt, "hello_world", 11);
    BOOL sym_ok = CreateSymbolicLinkW(lnk, tgt, 0);

    for (int i = 0; i < 20; i++) {
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%ls\\longfilename_alpha_%02d.txt", dir, i);
        write_file_bytes(p, "ab", 2);
    }
    WCHAR tilde_file[MAX_PATH];
    _snwprintf(tilde_file, MAX_PATH, L"%ls\\longfilename_alpha~direct.txt", dir);
    write_file_bytes(tilde_file, "cd", 2);

    if (sym_ok) {
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(lnk, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE, "literal FindFirstFileW on symlink succeeded");
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(_wcsicmp(fd.cFileName, L"exact_symlink.txt") == 0, "literal symlink filename matches");
            CHECK((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0, "literal symlink has REPARSE_POINT");
            FindClose(hf);
        }
    }

    /* Short-name ~ wildcard: LONGFI~2.TXT must match exactly 1 file */
    {
        WCHAR pat[MAX_PATH];
        _snwprintf(pat, MAX_PATH, L"%ls\\LONGFI~2.TXT", dir);
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW LONGFI~2.TXT found");
        if (hf != INVALID_HANDLE_VALUE) {
            int cnt = 1;
            while (FindNextFileW(hf, &fd)) cnt++;
            CHECK(cnt == 1, "LONGFI~2.TXT matched exactly 1 file (got %d)", cnt);
            FindClose(hf);
        }
    }
    /* Broad *~* wildcard must match direct ~ file + colliding short names cleanly without duplicates */
    {
        WCHAR pat[MAX_PATH];
        _snwprintf(pat, MAX_PATH, L"%ls\\*~*", dir);
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW *~* found");
        int cnt = 0, found_direct = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                cnt++;
                if (_wcsicmp(fd.cFileName, L"longfilename_alpha~direct.txt") == 0) found_direct++;
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        CHECK(found_direct == 1, "direct ~ file matched exactly once (got %d)", found_direct);
        CHECK(cnt >= 21, "*~* matched all long files + direct ~ file (got %d)", cnt);
    }

    /* Concurrent FindNextFileW across 2 threads (verifies dfd + stack path_buf thread safety) */
    {
        WCHAR pat[MAX_PATH];
        _snwprintf(pat, MAX_PATH, L"%ls\\*", dir);
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW * succeeded");
        if (hf != INVALID_HANDLE_VALUE) {
            FindCtx fc = { hf, 0 };
            if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) fc.count = 1;
            HANDLE t1 = CreateThread(NULL, 0, find_next_worker, &fc, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, find_next_worker, &fc, 0, NULL);
            WaitForSingleObject(t1, 10000);
            WaitForSingleObject(t2, 10000);
            CloseHandle(t1); CloseHandle(t2);
            FindClose(hf);
            int expected = 22 + (sym_ok ? 1 : 0);
            CHECK(fc.count == expected, "concurrent FindNextFileW saw all %d entries (got %ld)", expected, (long)fc.count);
        }
    }

    /* Cleanup */
    if (sym_ok) DeleteFileW(lnk);
    DeleteFileW(tgt);
    DeleteFileW(tilde_file);
    for (int i = 0; i < 20; i++) {
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%ls\\longfilename_alpha_%02d.txt", dir, i);
        DeleteFileW(p);
    }
    RemoveDirectoryW(dir);
}

/* ---------------- 3. PH1-ION-05 & PH1-ION-06: Winsock IOCP, AFD, sock_op pool ---------------- */
static void make_tcp_pair(SOCKET *s1, SOCKET *s2)
{
    SOCKET ls = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    bind(ls, (struct sockaddr *)&sa, sizeof(sa));
    listen(ls, 4);
    int sl = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &sl);

    SOCKET c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    connect(c, (struct sockaddr *)&sa, sizeof(sa));
    SOCKET a = accept(ls, NULL, NULL);
    closesocket(ls);
    *s1 = c;
    *s2 = a;
}

typedef struct { SOCKET socks[16]; HANDLE ready_ev; } IssuerExitCtx;
static DWORD WINAPI issuer_exit_worker(LPVOID arg)
{
    IssuerExitCtx *c = (IssuerExitCtx *)arg;
    static WSAOVERLAPPED ovs[16];
    static char bufs[16][16];
    for (int i = 0; i < 16; i++) {
        memset(&ovs[i], 0, sizeof(ovs[i]));
        WSABUF wb = { sizeof(bufs[i]), bufs[i] };
        DWORD flags = 0, got = 0;
        WSARecv(c->socks[i], &wb, 1, &got, &flags, &ovs[i], NULL);
    }
    SetEvent(c->ready_ev);
    Sleep(15);
    return 0; /* thread exit must cancel non-IOCP pending WSARecvs via g_issuer_shards */
}

#define AFD_POLL_RECEIVE       0x0001
#define AFD_POLL_DISCONNECT    0x0008
#define IOCTL_AFD_POLL         0x00012024

#pragma pack(push, 8)
typedef struct {
    ULONG_PTR Handle;
    ULONG Events;
    NTSTATUS Status;
} AFD_POLL_HANDLE_INFO_;
typedef struct {
    LARGE_INTEGER Timeout;
    ULONG NumberOfHandles;
    ULONG Exclusive;
    AFD_POLL_HANDLE_INFO_ Handles[2];
} AFD_POLL_INFO_2_;
#pragma pack(pop)

static void test_ph1_ion_05_06_winsock_afd(void)
{
    /* 1. IOCP TCP round-trips (sock_op pool + untracked issuer + skipped MSG_PEEK) */
    SOCKET c = INVALID_SOCKET, a = INVALID_SOCKET;
    make_tcp_pair(&c, &a);
    CHECK(c != INVALID_SOCKET && a != INVALID_SOCKET, "TCP pair created");
    HANDLE iocp = CreateIoCompletionPort((HANDLE)a, NULL, 0x1234, 0);
    CHECK(iocp != NULL, "socket bound to IOCP");

    for (int i = 0; i < 100; i++) {
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        char rbuf[32] = {0}, sbuf[16];
        int slen = sprintf(sbuf, "pkt_%03d", i);
        WSABUF wb = { sizeof(rbuf), rbuf };
        DWORD flags = 0, got = 0;
        int rc = WSARecv(a, &wb, 1, &got, &flags, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv pended (%d)", i);
        CHECK(send(c, sbuf, slen, 0) == slen, "send ok");
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &out_ov, 5000), "IOCP got recv completion");
        CHECK(key == 0x1234 && out_ov == &ov && (int)bytes == slen && memcmp(rbuf, sbuf, slen) == 0, "IOCP recv payload matches");
    }
    CloseHandle(iocp);
    closesocket(c);
    closesocket(a);

    /* 2. WSAEventSelect FD_READ + FD_CLOSE still works (selected(s) == true) */
    make_tcp_pair(&c, &a);
    WSAEVENT wev = WSACreateEvent();
    CHECK(WSAEventSelect(a, wev, FD_READ | FD_CLOSE) == 0, "WSAEventSelect ok");
    CHECK(send(c, "hi", 2, 0) == 2, "send for WSAEventSelect");
    CHECK(WaitForSingleObject(wev, 5000) == WAIT_OBJECT_0, "FD_READ signaled");
    WSANETWORKEVENTS ne;
    CHECK(WSAEnumNetworkEvents(a, wev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "FD_READ recorded");
    char tmp[8];
    CHECK(recv(a, tmp, sizeof(tmp), 0) == 2, "recv drained");
    shutdown(c, SD_SEND);
    CHECK(WaitForSingleObject(wev, 5000) == WAIT_OBJECT_0, "FD_CLOSE signaled");
    CHECK(WSAEnumNetworkEvents(a, wev, &ne) == 0 && (ne.lNetworkEvents & FD_CLOSE), "FD_CLOSE recorded");
    WSACloseEvent(wev);
    closesocket(c);
    closesocket(a);

    /* 3. Non-IOCP 16-socket issuer shard tracking + thread-exit cancellation */
    IssuerExitCtx ic;
    SOCKET peers[16];
    for (int i = 0; i < 16; i++) make_tcp_pair(&ic.socks[i], &peers[i]);
    ic.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, issuer_exit_worker, &ic, 0, NULL);
    WaitForSingleObject(ic.ready_ev, 5000);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "issuer exit worker finished cleanly");
    CloseHandle(th);
    CloseHandle(ic.ready_ev);
    for (int i = 0; i < 16; i++) { closesocket(ic.socks[i]); closesocket(peers[i]); }

    /* 4. IOCTL_AFD_POLL single-socket fast path (count==1) + multi-socket (count==2) + cancel */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_NtOpenFile pNtOpenFile = (pfn_NtOpenFile)GetProcAddress(ntdll, "NtOpenFile");
    pfn_NtDeviceIoControlFile pNtDevIo = (pfn_NtDeviceIoControlFile)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    if (pNtOpenFile && pNtDevIo) {
        WCHAR afd_name[] = L"\\Device\\Afd\\TitaniaTest";
        UNICODE_STRING_ us = { (USHORT)(wcslen(afd_name) * sizeof(WCHAR)), (USHORT)((wcslen(afd_name) + 1) * sizeof(WCHAR)), afd_name };
        OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
        IO_STATUS_BLOCK_ iosb = {0};
        HANDLE afd = NULL;
        NTSTATUS st = pNtOpenFile(&afd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
        CHECK(st == 0 && afd != NULL, "NtOpenFile(\\Device\\Afd) succeeded (st=0x%lx)", (unsigned long)st);
        if (st == 0 && afd) {
            SOCKET c1, a1, c2, a2;
            make_tcp_pair(&c1, &a1);
            make_tcp_pair(&c2, &a2);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);

            /* count == 1 pending -> woken by TCP data */
            AFD_POLL_INFO_2_ pi;
            memset(&pi, 0, sizeof(pi));
            pi.Timeout.QuadPart = -50000000LL; /* 5s */
            pi.NumberOfHandles = 1;
            pi.Handles[0].Handle = (ULONG_PTR)a1;
            pi.Handles[0].Events = AFD_POLL_RECEIVE | AFD_POLL_DISCONNECT;
            IO_STATUS_BLOCK_ iosb1 = {0};
            ULONG sz1 = (ULONG)(offsetof(AFD_POLL_INFO_2_, Handles) + sizeof(AFD_POLL_HANDLE_INFO_));
            st = pNtDevIo(afd, ev, NULL, NULL, &iosb1, IOCTL_AFD_POLL, &pi, sz1, &pi, sz1);
            CHECK(st == 0x103 /* STATUS_PENDING */, "AFD_POLL(1) pended (st=0x%lx)", (unsigned long)st);
            send(c1, "Z", 1, 0);
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "AFD_POLL(1) woken by TCP send");
            CHECK(iosb1.Status == 0 && pi.NumberOfHandles == 1 && (pi.Handles[0].Events & AFD_POLL_RECEIVE), "AFD_POLL(1) reported RECEIVE");
            char z = 0; recv(a1, &z, 1, 0);

            /* count == 1 pending -> woken by FIN (P_HUP) */
            ResetEvent(ev);
            memset(&pi, 0, sizeof(pi));
            pi.Timeout.QuadPart = -50000000LL;
            pi.NumberOfHandles = 1;
            pi.Handles[0].Handle = (ULONG_PTR)a1;
            pi.Handles[0].Events = AFD_POLL_RECEIVE | AFD_POLL_DISCONNECT;
            st = pNtDevIo(afd, ev, NULL, NULL, &iosb1, IOCTL_AFD_POLL, &pi, sz1, &pi, sz1);
            CHECK(st == 0x103, "AFD_POLL(1) for FIN pended");
            shutdown(c1, SD_SEND);
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "AFD_POLL(1) woken by FIN");
            CHECK(iosb1.Status == 0 && (pi.Handles[0].Events & AFD_POLL_DISCONNECT), "AFD_POLL(1) reported DISCONNECT");

            /* count == 2 pending -> woken by second socket data */
            ResetEvent(ev);
            memset(&pi, 0, sizeof(pi));
            pi.Timeout.QuadPart = -50000000LL;
            pi.NumberOfHandles = 2;
            pi.Handles[0].Handle = (ULONG_PTR)a1;
            pi.Handles[0].Events = AFD_POLL_RECEIVE;
            pi.Handles[1].Handle = (ULONG_PTR)a2;
            pi.Handles[1].Events = AFD_POLL_RECEIVE;
            ULONG sz2 = (ULONG)sizeof(AFD_POLL_INFO_2_);
            st = pNtDevIo(afd, ev, NULL, NULL, &iosb1, IOCTL_AFD_POLL, &pi, sz2, &pi, sz2);
            CHECK(st == 0x103, "AFD_POLL(2) pended");
            send(c2, "Q", 1, 0);
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "AFD_POLL(2) woken by sock 2");
            CHECK(iosb1.Status == 0 && pi.NumberOfHandles == 1 && pi.Handles[0].Handle == (ULONG_PTR)a2 && (pi.Handles[0].Events & AFD_POLL_RECEIVE),
                  "AFD_POLL(2) reported sock 2 RECEIVE");
            recv(a2, &z, 1, 0);

            /* count == 1 pending -> cancelled via CancelIoEx */
            ResetEvent(ev);
            memset(&pi, 0, sizeof(pi));
            pi.Timeout.QuadPart = -50000000LL;
            pi.NumberOfHandles = 1;
            pi.Handles[0].Handle = (ULONG_PTR)a2;
            pi.Handles[0].Events = AFD_POLL_RECEIVE;
            st = pNtDevIo(afd, ev, NULL, NULL, &iosb1, IOCTL_AFD_POLL, &pi, sz1, &pi, sz1);
            CHECK(st == 0x103, "AFD_POLL(1) cancel test pended");
            CHECK(CancelIoEx(afd, NULL), "CancelIoEx(afd) succeeded");
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "AFD_POLL(1) cancel completed");

            CloseHandle(ev);
            closesocket(c1); closesocket(a1);
            closesocket(c2); closesocket(a2);
            CloseHandle(afd);
        }
    }
}

/* ---------------- 4. PH1-ION-07: io_uring dedicated rings + batched cancel (>64 ops) ---------------- */
typedef struct { WCHAR path[MAX_PATH]; int ok; } UringFileCtx;
static DWORD WINAPI uring_file_worker(LPVOID arg)
{
    UringFileCtx *c = (UringFileCtx *)arg;
    HANDLE h = CreateFileW(c->path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    HANDLE iocp = CreateIoCompletionPort(h, NULL, 77, 0);
    OVERLAPPED ovs[32];
    char bufs[32][4096];
    int queued = 0;
    for (int i = 0; i < 32; i++) {
        memset(&ovs[i], 0, sizeof(ovs[i]));
        ovs[i].Offset = (DWORD)(i * 4096);
        DWORD rd = 0;
        if (ReadFile(h, bufs[i], 4096, &rd, &ovs[i]) || GetLastError() == ERROR_IO_PENDING) queued++;
    }
    int done = 0;
    while (done < queued) {
        DWORD n = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = NULL;
        if (!GetQueuedCompletionStatus(iocp, &n, &k, &ov, 10000)) break;
        if (n == 4096 && k == 77) done++;
    }
    c->ok = (done == 32);
    CloseHandle(iocp);
    CloseHandle(h);
    return 0;
}

static void test_ph1_ion_07_uring(void)
{
    WCHAR dir[MAX_PATH], fpath[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"uring");
    _snwprintf(fpath, MAX_PATH, L"%ls\\blob.bin", dir);
    char *blob = (char *)malloc(128 * 1024);
    memset(blob, 0x5A, 128 * 1024);
    write_file_bytes(fpath, blob, 128 * 1024);
    free(blob);

    /* 4 threads x 32 overlapped file reads across rings[1..4] */
    HANDLE ths[4];
    UringFileCtx ctxs[4];
    for (int i = 0; i < 4; i++) {
        wcscpy(ctxs[i].path, fpath);
        ctxs[i].ok = 0;
        ths[i] = CreateThread(NULL, 0, uring_file_worker, &ctxs[i], 0, NULL);
    }
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(ths[i]);
        CHECK(ctxs[i].ok, "uring file worker %d completed all 32 async reads", i);
    }

    /* Batched CancelIoEx with 80 (> BATCH_MAX=64) pending overlapped pipe reads */
    WCHAR pname[128];
    _snwprintf(pname, 128, L"\\\\.\\pipe\\ph1_uring_cancel_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "pipe for uring cancel batch created");
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
        OVERLAPPED ovs[80];
        char rbufs[80][16];
        HANDLE evs[80];
        int pended = 0;
        for (int i = 0; i < 80; i++) {
            memset(&ovs[i], 0, sizeof(ovs[i]));
            evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
            ovs[i].hEvent = evs[i];
            DWORD got = 0;
            if (!ReadFile(srv, rbufs[i], 16, &got, &ovs[i]) && GetLastError() == ERROR_IO_PENDING) pended++;
        }
        CHECK(pended == 80, "all 80 overlapped reads pended (got %d)", pended);
        CHECK(CancelIoEx(srv, NULL), "batched CancelIoEx(80 ops) succeeded");
        int aborted = 0;
        for (int i = 0; i < 80; i++) {
            DWORD tr = 0;
            if (!GetOverlappedResult(srv, &ovs[i], &tr, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED) aborted++;
            CloseHandle(evs[i]);
        }
        CHECK(aborted == 80, "all 80 cancelled ops reported ERROR_OPERATION_ABORTED (got %d)", aborted);
    }
    if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
    DeleteFileW(fpath);
    RemoveDirectoryW(dir);
}

/* ---------------- 5. PH1-ION-09: HTTP MultiMux, HostSlots, 64 KiB read chunks ---------------- */
typedef struct { SOCKET ls; volatile LONG stop; volatile LONG ka_open; } HttpSrvCtx;
typedef struct { SOCKET s; HttpSrvCtx *srv; } HttpConnArg;
static DWORD WINAPI http_mock_conn(LPVOID arg)
{
    HttpConnArg *ca = (HttpConnArg *)arg;
    SOCKET s = ca->s;
    HttpSrvCtx *srv = ca->srv;
    free(ca);
    char req[1024];
    int n = recv(s, req, sizeof(req) - 1, 0);
    if (n > 0) {
        req[n] = '\0';
        if (strstr(req, "GET /ka ")) {
            InterlockedIncrement(&srv->ka_open);
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nKA";
            send(s, resp, (int)strlen(resp), 0);
            /* Hold open until client closes keep-alive socket */
            while (recv(s, req, sizeof(req), 0) > 0) {}
            InterlockedDecrement(&srv->ka_open);
        } else if (strstr(req, "GET /big ")) {
            const int body_len = 131072; /* 128 KiB (> 64 KiB chunk) */
            char hdr[256];
            int hl = sprintf(hdr, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", body_len);
            send(s, hdr, hl, 0);
            char *buf = (char *)malloc(body_len);
            for (int i = 0; i < body_len; i++) buf[i] = (char)('A' + (i % 26));
            int sent = 0;
            while (sent < body_len) {
                int k = send(s, buf + sent, body_len - sent, 0);
                if (k <= 0) break;
                sent += k;
            }
            free(buf);
        } else if (strstr(req, "GET /slow ")) {
            Sleep(60);
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSLOW";
            send(s, resp, (int)strlen(resp), 0);
        } else {
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            send(s, resp, (int)strlen(resp), 0);
        }
    }
    closesocket(s);
    return 0;
}

static DWORD WINAPI http_mock_server(LPVOID arg)
{
    HttpSrvCtx *c = (HttpSrvCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(c->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) > 0) {
            SOCKET a = accept(c->ls, NULL, NULL);
            if (a != INVALID_SOCKET) {
                HttpConnArg *ca = (HttpConnArg *)malloc(sizeof(*ca));
                if (ca) {
                    ca->s = a; ca->srv = c;
                    HANDLE t = CreateThread(NULL, 0, http_mock_conn, ca, 0, NULL);
                    if (t) CloseHandle(t); else { free(ca); closesocket(a); }
                } else {
                    closesocket(a);
                }
            }
        }
    }
    return 0;
}

typedef struct { HINTERNET hSession; USHORT port; const WCHAR *path; int expect_len; int ok; } HttpCliCtx;
static DWORD WINAPI http_cli_worker(LPVOID arg)
{
    HttpCliCtx *c = (HttpCliCtx *)arg;
    HINTERNET hConn = WinHttpConnect(c->hSession, L"127.0.0.1", c->port, 0);
    if (!hConn) return 0;
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", c->path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hReq) { WinHttpCloseHandle(hConn); return 0; }
    if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, NULL)) {
        char buf[81920];
        int total = 0, bad = 0;
        for (;;) {
            DWORD rd = 0;
            if (!WinHttpReadData(hReq, buf, sizeof(buf), &rd)) { bad = 1; break; }
            if (rd == 0) break;
            if (c->expect_len == 131072) {
                for (DWORD i = 0; i < rd; i++) {
                    if (buf[i] != (char)('A' + ((total + (int)i) % 26))) { bad = 1; break; }
                }
            }
            total += (int)rd;
        }
        if (!bad && total == c->expect_len) c->ok = 1;
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    return 0;
}

static void test_ph1_ion_09_http(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    bind(ls, (struct sockaddr *)&sa, sizeof(sa));
    listen(ls, 64);
    int sl = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &sl);
    USHORT port = ntohs(sa.sin_port);

    HttpSrvCtx sctx = { ls, 0, 0 };
    HANDLE sth = CreateThread(NULL, 0, http_mock_server, &sctx, 0, NULL);

    /* 1. MultiMux: 12 concurrent GETs + 128 KiB body read (>64 KiB chunk) on shared session */
    HINTERNET hSess = WinHttpOpen(L"PH1Test/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    CHECK(hSess != NULL, "WinHttpOpen succeeded");
    if (hSess) {
        HANDLE ths[12];
        HttpCliCtx cctx[12];
        for (int i = 0; i < 12; i++) {
            cctx[i].hSession = hSess;
            cctx[i].port = port;
            cctx[i].path = (i < 2) ? L"/big" : L"/ok";
            cctx[i].expect_len = (i < 2) ? 131072 : 2;
            cctx[i].ok = 0;
            ths[i] = CreateThread(NULL, 0, http_cli_worker, &cctx[i], 0, NULL);
        }
        WaitForMultipleObjects(12, ths, TRUE, 15000);
        int passed = 0;
        for (int i = 0; i < 12; i++) { CloseHandle(ths[i]); passed += cctx[i].ok; }
        CHECK(passed == 12, "all 12 concurrent MultiMux WinHTTP requests passed (got %d)", passed);

        /* 2. HostSlots fast + contended path (MAX_CONNS_PER_SERVER = 2, 6 concurrent /slow requests) */
        DWORD mc = 2;
        CHECK(WinHttpSetOption(hSess, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, &mc, sizeof(mc)), "set MAX_CONNS_PER_SERVER=2");
        for (int i = 0; i < 6; i++) {
            cctx[i].hSession = hSess;
            cctx[i].port = port;
            cctx[i].path = L"/slow";
            cctx[i].expect_len = 4;
            cctx[i].ok = 0;
            ths[i] = CreateThread(NULL, 0, http_cli_worker, &cctx[i], 0, NULL);
        }
        WaitForMultipleObjects(6, ths, TRUE, 15000);
        passed = 0;
        for (int i = 0; i < 6; i++) { CloseHandle(ths[i]); passed += cctx[i].ok; }
        CHECK(passed == 6, "all 6 HostSlots-limited WinHTTP requests passed (got %d)", passed);

        WinHttpCloseHandle(hSess);
    }

    /* 3. MultiMux idle keep-alive socket closes promptly when session closes */
    HINTERNET hSessKa = WinHttpOpen(L"PH1TestKA/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    CHECK(hSessKa != NULL, "WinHttpOpen (KA) succeeded");
    if (hSessKa) {
        HttpCliCtx ka = { hSessKa, port, L"/ka", 2, 0 };
        http_cli_worker(&ka);
        CHECK(ka.ok == 1, "MultiMux keep-alive GET /ka succeeded");
        WinHttpCloseHandle(hSessKa);
        for (int i = 0; i < 200 && InterlockedCompareExchange(&sctx.ka_open, 0, 0) > 0; i++) Sleep(10);
        CHECK(InterlockedCompareExchange(&sctx.ka_open, 0, 0) == 0,
              "MultiMux idle keep-alive sockets closed promptly after WinHttpCloseHandle(session) (open=%ld)",
              (long)sctx.ka_open);
    }

    InterlockedExchange(&sctx.stop, 1);
    WaitForSingleObject(sth, 5000);
    CloseHandle(sth);
    closesocket(ls);
}

/* ---------------- 6. PH1-ION-10: DirWatch per-path flush ---------------- */
static void test_ph1_ion_10_dirwatch(void)
{
    WCHAR dirA[MAX_PATH], dirB[MAX_PATH];
    make_temp_dir(dirA, MAX_PATH, L"dwA");
    make_temp_dir(dirB, MAX_PATH, L"dwB");

    HANDLE hA = CreateFileW(dirA, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hA != INVALID_HANDLE_VALUE, "open watched dir A");
    if (hA != INVALID_HANDLE_VALUE) {
        BYTE buf[4096];
        OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD got = 0;
        CHECK(ReadDirectoryChangesW(hA, buf, sizeof(buf), TRUE, FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_FILE_NAME, &got, &ov, NULL),
              "ReadDirectoryChangesW armed");

        /* Unrelated dir B operations must not trigger A */
        for (int i = 0; i < 8; i++) {
            WCHAR subB[MAX_PATH];
            _snwprintf(subB, MAX_PATH, L"%ls\\sub_%d", dirB, i);
            CreateDirectoryW(subB, NULL);
            RemoveDirectoryW(subB);
        }
        CHECK(WaitForSingleObject(ov.hEvent, 20) == WAIT_TIMEOUT, "unrelated dir B ops did not trigger dir A watch");

        /* Watched dir A CreateDirectory + RemoveDirectory (incl. trailing backslash) must be reported promptly */
        WCHAR subA[MAX_PATH], subTrail[MAX_PATH];
        _snwprintf(subA, MAX_PATH, L"%ls\\childA", dirA);
        _snwprintf(subTrail, MAX_PATH, L"%ls\\childTrail\\", dirA);
        CHECK(CreateDirectoryW(subA, NULL), "CreateDirectoryW inside watched dir A");
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "dir A watch notified on CreateDirectoryW");
        DWORD bytes = 0;
        CHECK(GetOverlappedResult(hA, &ov, &bytes, FALSE) && bytes > 0, "dir A watch returned notification bytes");
        RemoveDirectoryW(subA);
        ResetEvent(ov.hEvent);
        CHECK(ReadDirectoryChangesW(hA, buf, sizeof(buf), TRUE, FILE_NOTIFY_CHANGE_DIR_NAME, &got, &ov, NULL),
              "ReadDirectoryChangesW re-armed for trailing-slash check");
        CHECK(CreateDirectoryW(subTrail, NULL), "CreateDirectoryW with trailing backslash");
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "dir A watch notified on trailing-slash CreateDirectoryW");
        CHECK(GetOverlappedResult(hA, &ov, &bytes, FALSE) && bytes > 0, "trailing-slash CreateDirectoryW returned bytes");
        ResetEvent(ov.hEvent);
        CHECK(ReadDirectoryChangesW(hA, buf, sizeof(buf), TRUE, FILE_NOTIFY_CHANGE_DIR_NAME, &got, &ov, NULL),
              "ReadDirectoryChangesW re-armed for trailing-slash RemoveDirectoryW");
        CHECK(RemoveDirectoryW(subTrail), "RemoveDirectoryW with trailing backslash");
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "dir A watch notified on trailing-slash RemoveDirectoryW");
        CHECK(GetOverlappedResult(hA, &ov, &bytes, FALSE) && bytes > 0, "trailing-slash RemoveDirectoryW returned bytes");
        CloseHandle(ov.hEvent);
        CloseHandle(hA);
    }
    RemoveDirectoryW(dirA);
    RemoveDirectoryW(dirB);
}

/* ---------------- 7. PH1-ION-11: Named Pipes ---------------- */
typedef struct { HANDLE h; const char *data; DWORD len; DWORD err; } PipeWrCtx;
static DWORD WINAPI pipe_wr_worker(LPVOID arg)
{
    PipeWrCtx *c = (PipeWrCtx *)arg;
    DWORD wr = 0;
    if (WriteFile(c->h, c->data, c->len, &wr, NULL)) c->err = 0;
    else c->err = GetLastError();
    return 0;
}

typedef struct { WCHAR name[128]; BOOL ok; DWORD err; } WaitPipeCtx;
static DWORD WINAPI wait_pipe_worker(LPVOID arg)
{
    WaitPipeCtx *c = (WaitPipeCtx *)arg;
    c->ok = WaitNamedPipeW(c->name, 5000);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

static void test_ph1_ion_11_pipes(void)
{
    /* 1. 64 local instances + WaitNamedPipeW gated bump wake */
    WCHAR pname[128];
    _snwprintf(pname, 128, L"\\\\.\\pipe\\ph1_pipe64_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srvs[64];
    int made = 0;
    for (int i = 0; i < 64; i++) {
        srvs[i] = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 64, 4096, 4096, 0, NULL);
        if (srvs[i] != INVALID_HANDLE_VALUE) made++;
    }
    CHECK(made == 64, "created 64 local pipe instances (got %d)", made);
    CHECK(WaitNamedPipeW(pname, 500), "WaitNamedPipeW immediate TRUE when listening slot exists");
    for (int i = 0; i < 64; i++) if (srvs[i] != INVALID_HANDLE_VALUE) CloseHandle(srvs[i]);

    /* 2. WaitNamedPipeW wakes promptly when server disconnects/closes */
    WCHAR pname2[128];
    _snwprintf(pname2, 128, L"\\\\.\\pipe\\ph1_wait_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE s = CreateNamedPipeW(pname2, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE c = CreateFileW(pname2, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "single-instance pipe connected");
    WaitPipeCtx wctx; wcscpy(wctx.name, pname2); wctx.ok = FALSE; wctx.err = 0;
    HANDLE wt = CreateThread(NULL, 0, wait_pipe_worker, &wctx, 0, NULL);
    Sleep(30);
    CloseHandle(c);
    CloseHandle(s);
    CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "WaitNamedPipeW woke on server close");
    CHECK(!wctx.ok && wctx.err == ERROR_FILE_NOT_FOUND, "WaitNamedPipeW returned ERROR_FILE_NOT_FOUND (ok=%d err=%lu)", wctx.ok, (unsigned long)wctx.err);
    CloseHandle(wt);

    /* 3. Contended byte-pipe ds->wr_lock wakes promptly on DisconnectNamedPipe */
    WCHAR pname3[128];
    _snwprintf(pname3, 128, L"\\\\.\\pipe\\ph1_wrlk_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE s3 = CreateNamedPipeW(pname3, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE c3 = CreateFileW(pname3, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    char *big = (char *)malloc(512 * 1024);
    memset(big, 'W', 512 * 1024);
    PipeWrCtx w1 = { c3, big, 512 * 1024, 0 }, w2 = { c3, "tail", 4, 0 };
    HANDLE t1 = CreateThread(NULL, 0, pipe_wr_worker, &w1, 0, NULL);
    Sleep(30); /* let w1 acquire ds->wr_lock and block on full socket */
    HANDLE t2 = CreateThread(NULL, 0, pipe_wr_worker, &w2, 0, NULL);
    Sleep(30); /* let w2 block waiting on ds->wr_lock */
    DWORD t0 = GetTickCount();
    CHECK(DisconnectNamedPipe(s3), "DisconnectNamedPipe succeeded");
    CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "writer 1 woke on disconnect");
    CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "writer 2 (ds->wr_lock waiter) woke on disconnect");
    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 1000, "contended writers woke promptly (%lu ms)", (unsigned long)dt);
    CHECK(w2.err != 0, "writer 2 failed after disconnect (err=%lu)", (unsigned long)w2.err);
    CloseHandle(t1); CloseHandle(t2);
    CloseHandle(c3); CloseHandle(s3);

    /* 4. Opposite direction: CloseHandle(client) (end_disconnect) wakes contended server writers on ds[0] promptly */
    WCHAR pname4[128];
    _snwprintf(pname4, 128, L"\\\\.\\pipe\\ph1_wrlk_srv_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE s4 = CreateNamedPipeW(pname4, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE c4 = CreateFileW(pname4, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(s4 != INVALID_HANDLE_VALUE && c4 != INVALID_HANDLE_VALUE, "server-writer pipe connected");
    PipeWrCtx sw1 = { s4, big, 512 * 1024, 0 }, sw2 = { s4, "tail", 4, 0 };
    HANDLE st1 = CreateThread(NULL, 0, pipe_wr_worker, &sw1, 0, NULL);
    Sleep(30);
    HANDLE st2 = CreateThread(NULL, 0, pipe_wr_worker, &sw2, 0, NULL);
    Sleep(30);
    DWORD t0s = GetTickCount();
    CloseHandle(c4);
    CHECK(WaitForSingleObject(st1, 5000) == WAIT_OBJECT_0, "server writer 1 woke on client CloseHandle");
    CHECK(WaitForSingleObject(st2, 5000) == WAIT_OBJECT_0, "server writer 2 (ds[0]->wr_lock waiter) woke on client CloseHandle");
    DWORD dts = GetTickCount() - t0s;
    CHECK(dts < 1000, "contended server writers woke promptly on client CloseHandle (%lu ms)", (unsigned long)dts);
    CHECK(sw2.err != 0, "server writer 2 failed after client close (err=%lu)", (unsigned long)sw2.err);
    CloseHandle(st1); CloseHandle(st2);
    CloseHandle(s4);
    free(big);

    /* 5. Multiple WaitNamedPipeW waiters wake when server re-arms listening slot (bump wake-all) */
    WCHAR pname5[128];
    _snwprintf(pname5, 128, L"\\\\.\\pipe\\ph1_waitall_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE s5 = CreateNamedPipeW(pname5, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE c5 = CreateFileW(pname5, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(s5 != INVALID_HANDLE_VALUE && c5 != INVALID_HANDLE_VALUE, "waitall pipe connected");
    WaitPipeCtx wa1, wa2;
    wcscpy(wa1.name, pname5); wa1.ok = FALSE; wa1.err = 0;
    wcscpy(wa2.name, pname5); wa2.ok = FALSE; wa2.err = 0;
    HANDLE wt1 = CreateThread(NULL, 0, wait_pipe_worker, &wa1, 0, NULL);
    HANDLE wt2 = CreateThread(NULL, 0, wait_pipe_worker, &wa2, 0, NULL);
    Sleep(30);
    CloseHandle(c5);
    CHECK(DisconnectNamedPipe(s5), "DisconnectNamedPipe for waitall");
    OVERLAPPED co5; memset(&co5, 0, sizeof(co5));
    co5.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ConnectNamedPipe(s5, &co5) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe re-armed for waitall");
    CHECK(WaitForSingleObject(wt1, 5000) == WAIT_OBJECT_0, "waitall waiter 1 woke promptly");
    CHECK(WaitForSingleObject(wt2, 5000) == WAIT_OBJECT_0, "waitall waiter 2 woke promptly");
    CHECK(wa1.ok && wa2.ok, "both WaitNamedPipeW waiters succeeded (ok=%d,%d err=%lu,%lu)", wa1.ok, wa2.ok, (unsigned long)wa1.err, (unsigned long)wa2.err);
    CancelIoEx(s5, &co5);
    WaitForSingleObject(co5.hEvent, 5000);
    CloseHandle(co5.hEvent);
    CloseHandle(wt1); CloseHandle(wt2);
    CloseHandle(s5);
}

/* ---------------- 8. PH1-ION-12: IOCP cancel inbox + announced wake + abandonment ---------------- */
typedef struct { HANDLE iocp; DWORD err; } IocpWaitCtx;
static DWORD WINAPI iocp_abandon_worker(LPVOID arg)
{
    IocpWaitCtx *c = (IocpWaitCtx *)arg;
    DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
    BOOL ok = GetQueuedCompletionStatus(c->iocp, &bytes, &key, &ov, 5000);
    c->err = ok ? 0 : GetLastError();
    return 0;
}

static void test_ph1_ion_12_iocp(void)
{
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "IOCP created");
    for (int i = 0; i < 200; i++) {
        CHECK(PostQueuedCompletionStatus(iocp, (DWORD)i, (ULONG_PTR)(0x100 + i), NULL), "PQCS ok");
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 5000) && bytes == (DWORD)i && key == (ULONG_PTR)(0x100 + i), "GQCS ok");
    }
    IocpWaitCtx wc = { iocp, 0 };
    HANDLE th = CreateThread(NULL, 0, iocp_abandon_worker, &wc, 0, NULL);
    Sleep(20);
    CloseHandle(iocp);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "IOCP waiter woke on CloseHandle");
    CHECK(wc.err == ERROR_ABANDONED_WAIT_0, "IOCP CloseHandle returned ERROR_ABANDONED_WAIT_0 (got %lu)", (unsigned long)wc.err);
    CloseHandle(th);

    /* Concurrent announced completions + timeout-0 polling (ms_announced_wait ordering) */
    HANDLE iocp2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp2 != NULL, "IOCP2 created");
    WCHAR aname[128];
    _snwprintf(aname, 128, L"\\\\.\\pipe\\ph1_ann_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE asrv = CreateNamedPipeW(aname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE acli = CreateFileW(aname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(asrv != INVALID_HANDLE_VALUE && acli != INVALID_HANDLE_VALUE, "announced IOCP pipe created");
    CHECK(CreateIoCompletionPort(asrv, iocp2, 0x55AA, 0) == iocp2, "pipe bound to IOCP2");
    OVERLAPPED ro[8];
    char rbufs[8][16];
    for (int i = 0; i < 8; i++) {
        memset(&ro[i], 0, sizeof(ro[i]));
        DWORD nr = 0;
        BOOL ok = ReadFile(asrv, rbufs[i], 4, &nr, &ro[i]);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING, "announced ReadFile[%d] armed", i);
    }
    DWORD t_ann0 = GetTickCount();
    for (int i = 0; i < 8; i++) {
        DWORD nw = 0;
        OVERLAPPED wo; memset(&wo, 0, sizeof(wo));
        wo.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!WriteFile(acli, "DATA", 4, &nw, &wo) && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(acli, &wo, &nw, TRUE);
        CloseHandle(wo.hEvent);
    }
    int got_pkts = 0;
    while (got_pkts < 8 && GetTickCount() - t_ann0 < 3000) {
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        if (GetQueuedCompletionStatus(iocp2, &bytes, &key, &ov, 0)) {
            if (key == 0x55AA && bytes == 4) got_pkts++;
        } else {
            Sleep(1);
        }
    }
    CHECK(got_pkts == 8, "all 8 announced IOCP completions dequeued via timeout-0 polling (got %d)", got_pkts);
    CloseHandle(acli);
    CloseHandle(asrv);
    CloseHandle(iocp2);

    /* Reactor cancel inbox (bucket_of(cfd) lookup): pending ConnectNamedPipe + ReadFile cancelled via CancelIoEx/DisconnectNamedPipe */
    WCHAR cname[128];
    _snwprintf(cname, 128, L"\\\\.\\pipe\\ph1_rcan_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ps = CreateNamedPipeW(cname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(ps != INVALID_HANDLE_VALUE, "reactor cancel pipe created");
    OVERLAPPED co; memset(&co, 0, sizeof(co));
    co.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!ConnectNamedPipe(ps, &co) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe pending");
    CHECK(CancelIoEx(ps, &co), "CancelIoEx(ConnectNamedPipe) succeeded");
    CHECK(WaitForSingleObject(co.hEvent, 5000) == WAIT_OBJECT_0, "cancelled ConnectNamedPipe completed promptly");
    DWORD nb = 0;
    CHECK(!GetOverlappedResult(ps, &co, &nb, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED, "ConnectNamedPipe got ERROR_OPERATION_ABORTED");
    HANDLE rev = co.hEvent;
    ResetEvent(rev);
    memset(&co, 0, sizeof(co));
    co.hEvent = rev;
    HANDLE pc = CreateFileW(cname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(pc != INVALID_HANDLE_VALUE, "reactor cancel client connected");
    char rbuf[16];
    CHECK(!ReadFile(ps, rbuf, sizeof(rbuf), &nb, &co) && GetLastError() == ERROR_IO_PENDING, "overlapped ReadFile pending");
    CHECK(CancelIoEx(ps, &co), "CancelIoEx(ReadFile) succeeded");
    CHECK(WaitForSingleObject(co.hEvent, 5000) == WAIT_OBJECT_0, "cancelled ReadFile completed promptly");
    CHECK(!GetOverlappedResult(ps, &co, &nb, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED, "ReadFile got ERROR_OPERATION_ABORTED");
    CloseHandle(co.hEvent);
    CloseHandle(pc);
    CloseHandle(ps);
}

/* ---------------- 9. PH1-ION-13: IPHelper interfaces_shared + DNS O(1) & single-flight ---------------- */
static pfn_GetAdaptersAddresses pGetAdaptersAddresses;
static pfn_GetAdaptersInfo pGetAdaptersInfo;
static pfn_GetIfTable2 pGetIfTable2;
static pfn_FreeMibTable pFreeMibTable;
static pfn_GetIpAddrTable pGetIpAddrTable;
static pfn_GetNumberOfInterfaces pGetNumberOfInterfaces;

static DWORD WINAPI iph_dns_worker(LPVOID arg)
{
    int *ok = (int *)arg;
    int good = 1;
    for (int iter = 0; iter < 8; iter++) {
        DWORD n = 0;
        if (pGetNumberOfInterfaces && pGetNumberOfInterfaces(&n) != NO_ERROR) good = 0;
        if (n == 0) good = 0;
        if (pGetIfTable2 && pFreeMibTable) {
            void *tbl = NULL;
            if (pGetIfTable2(&tbl) == NO_ERROR && tbl) pFreeMibTable(tbl);
            else good = 0;
        }
        if (pGetIpAddrTable) {
            ULONG sz = 0;
            pGetIpAddrTable(NULL, &sz, TRUE);
            if (sz > 0) {
                void *b = malloc(sz);
                if (!b || pGetIpAddrTable(b, &sz, TRUE) != NO_ERROR) good = 0;
                free(b);
            }
        }
        if (pGetAdaptersAddresses) {
            ULONG sz = 0;
            pGetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &sz);
            if (sz > 0) {
                void *b = malloc(sz);
                if (!b || pGetAdaptersAddresses(AF_UNSPEC, 0, NULL, b, &sz) != NO_ERROR) good = 0;
                free(b);
            }
        }
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo("localhost", "80", &hints, &res) != 0 || !res) good = 0;
        if (res) freeaddrinfo(res);
    }
    *ok = good;
    return 0;
}

static void test_ph1_ion_13_iphlpapi_dns(void)
{
    HMODULE hiph = LoadLibraryW(L"iphlpapi.dll");
    CHECK(hiph != NULL, "LoadLibrary(iphlpapi.dll) succeeded");
    if (hiph) {
        pGetAdaptersAddresses = (pfn_GetAdaptersAddresses)GetProcAddress(hiph, "GetAdaptersAddresses");
        pGetAdaptersInfo = (pfn_GetAdaptersInfo)GetProcAddress(hiph, "GetAdaptersInfo");
        pGetIfTable2 = (pfn_GetIfTable2)GetProcAddress(hiph, "GetIfTable2");
        pFreeMibTable = (pfn_FreeMibTable)GetProcAddress(hiph, "FreeMibTable");
        pGetIpAddrTable = (pfn_GetIpAddrTable)GetProcAddress(hiph, "GetIpAddrTable");
        pGetNumberOfInterfaces = (pfn_GetNumberOfInterfaces)GetProcAddress(hiph, "GetNumberOfInterfaces");
    }
    HANDLE ths[8];
    int oks[8] = {0};
    for (int i = 0; i < 8; i++) ths[i] = CreateThread(NULL, 0, iph_dns_worker, &oks[i], 0, NULL);
    WaitForMultipleObjects(8, ths, TRUE, 15000);
    for (int i = 0; i < 8; i++) {
        CloseHandle(ths[i]);
        CHECK(oks[i], "concurrent iphlpapi + dns worker %d passed", i);
    }
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup ok");

    test_ph1_ion_03_streams();
    test_ph1_ion_04_find();
    test_ph1_ion_05_06_winsock_afd();
    test_ph1_ion_07_uring();
    test_ph1_ion_09_http();
    test_ph1_ion_10_dirwatch();
    test_ph1_ion_11_pipes();
    test_ph1_ion_12_iocp();
    test_ph1_ion_13_iphlpapi_dns();

    WSACleanup();
    if (g_fails) {
        printf("TEST_PH1_ION_FILE_NET_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_ION_FILE_NET_1440 OK\n");
    return 0;
}
