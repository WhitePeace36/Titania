/* Wave 1150: Go 1.27.5 stdlib AF_UNIX AcceptEx, pipe dir GetFileInformationByHandle,
 * trailing-slash junction OPEN_REPARSE_POINT, FSCTL_SET_REPARSE_POINT \\?\ targets,
 * FindFirstFileW on \\?\Volume{GUID}\<entry>, and ws2_32 lock-held guard-page safety. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif
#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4u
#endif
#ifndef FSCTL_GET_REPARSE_POINT
#define FSCTL_GET_REPARSE_POINT 0x000900A8u
#endif
#ifndef SO_UPDATE_ACCEPT_CONTEXT
#define SO_UPDATE_ACCEPT_CONTEXT 0x700B
#endif

typedef struct {
    unsigned short sun_family;
    char sun_path[108];
} SOCKADDR_UN_;

typedef struct {
    DWORD ReparseTag;
    WORD  ReparseDataLength;
    WORD  Reserved;
    WORD  SubstituteNameOffset;
    WORD  SubstituteNameLength;
    WORD  PrintNameOffset;
    WORD  PrintNameLength;
    DWORD Flags;
    WCHAR PathBuffer[1];
} SYMLINK_RDB_;

typedef struct {
    DWORD ReparseTag;
    WORD  ReparseDataLength;
    WORD  Reserved;
    WORD  SubstituteNameOffset;
    WORD  SubstituteNameLength;
    WORD  PrintNameOffset;
    WORD  PrintNameLength;
    WCHAR PathBuffer[1];
} MOUNT_RDB_;

static void make_base_dir(WCHAR *base, size_t cap)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    if (n > 0 && tmp[n - 1] == L'\\')
        swprintf(base, cap, L"%lstt_w1150_%lu", tmp, (unsigned long)GetCurrentProcessId());
    else
        swprintf(base, cap, L"%ls\\tt_w1150_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(base, NULL) || GetLastError() == ERROR_ALREADY_EXISTS,
          "CreateDirectoryW base failed (%lu)", GetLastError());
}

static BOOL make_junction_win(const WCHAR *link, const WCHAR *sub_prefix, const WCHAR *target)
{
    if (!CreateDirectoryW(link, NULL)) return FALSE;
    HANDLE h = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) { RemoveDirectoryW(link); return FALSE; }
    WCHAR sub[MAX_PATH + 64];
    swprintf(sub, MAX_PATH + 64, L"%ls%ls", sub_prefix, target);
    WORD sl = (WORD)(wcslen(sub) * 2), pl = (WORD)(wcslen(target) * 2);
    WORD dlen = (WORD)(8 + sl + 2 + pl + 2);
    BYTE buf[2048];
    memset(buf, 0, sizeof buf);
    MOUNT_RDB_ *r = (MOUNT_RDB_ *)buf;
    r->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    r->ReparseDataLength = dlen;
    r->SubstituteNameOffset = 0;
    r->SubstituteNameLength = sl;
    r->PrintNameOffset = (WORD)(sl + 2);
    r->PrintNameLength = pl;
    memcpy(buf + 16, sub, sl);
    memcpy(buf + 16 + sl + 2, target, pl);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf, 8 + dlen, NULL, 0, &ret, NULL);
    CloseHandle(h);
    if (!ok) RemoveDirectoryW(link);
    return ok;
}

static void test_afunix_acceptex(const WCHAR *base)
{
    WCHAR spathw[MAX_PATH + 64];
    swprintf(spathw, MAX_PATH + 64, L"%ls\\ax.sock", base);
    char spatha[MAX_PATH + 64];
    WideCharToMultiByte(CP_UTF8, 0, spathw, -1, spatha, sizeof spatha, NULL, NULL);

    SOCKET ls = WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(ls != INVALID_SOCKET, "WSASocketW(AF_UNIX) listener failed (%d)", WSAGetLastError());
    if (ls == INVALID_SOCKET) return;

    GUID ga = WSAID_ACCEPTEX, gsa = WSAID_GETACCEPTEXSOCKADDRS, gce = WSAID_CONNECTEX;
    LPFN_ACCEPTEX pAcceptEx = NULL;
    LPFN_GETACCEPTEXSOCKADDRS pGetAddrs = NULL;
    LPFN_CONNECTEX pConnectEx = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(ls, SIO_GET_EXTENSION_FUNCTION_POINTER, &ga, sizeof ga, &pAcceptEx, sizeof pAcceptEx, &cb, NULL, NULL) == 0 && pAcceptEx,
          "get AcceptEx failed (%d)", WSAGetLastError());
    CHECK(WSAIoctl(ls, SIO_GET_EXTENSION_FUNCTION_POINTER, &gsa, sizeof gsa, &pGetAddrs, sizeof pGetAddrs, &cb, NULL, NULL) == 0 && pGetAddrs,
          "get GetAcceptExSockaddrs failed (%d)", WSAGetLastError());
    CHECK(WSAIoctl(ls, SIO_GET_EXTENSION_FUNCTION_POINTER, &gce, sizeof gce, &pConnectEx, sizeof pConnectEx, &cb, NULL, NULL) == 0 && pConnectEx,
          "get ConnectEx failed (%d)", WSAGetLastError());

    SOCKADDR_UN_ sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    CHECK(strlen(spatha) < sizeof sa.sun_path, "AF_UNIX path too long");
    strcpy(sa.sun_path, spatha);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0, "bind(AF_UNIX) failed (%d)", WSAGetLastError());
    CHECK(listen(ls, 8) == 0, "listen(AF_UNIX) failed (%d)", WSAGetLastError());

    /* Bound AF_UNIX accept socket must still fail AcceptEx with WSAEINVAL */
    SOCKET bound_as = WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (bound_as != INVALID_SOCKET) {
        WCHAR bpathw[MAX_PATH + 64];
        swprintf(bpathw, MAX_PATH + 64, L"%ls\\bound_as.sock", base);
        char bpatha[MAX_PATH + 64];
        WideCharToMultiByte(CP_UTF8, 0, bpathw, -1, bpatha, sizeof bpatha, NULL, NULL);
        SOCKADDR_UN_ bsa;
        memset(&bsa, 0, sizeof bsa);
        bsa.sun_family = AF_UNIX;
        strcpy(bsa.sun_path, bpatha);
        if (bind(bound_as, (struct sockaddr *)&bsa, sizeof bsa) == 0 && pAcceptEx) {
            BYTE tmp[256];
            WSAOVERLAPPED ovb;
            memset(&ovb, 0, sizeof ovb);
            DWORD gotb = 0;
            BOOL okb = pAcceptEx(ls, bound_as, tmp, 0, 112, 112, &gotb, &ovb);
            CHECK(!okb && WSAGetLastError() == WSAEINVAL,
                  "AcceptEx with bound AF_UNIX socket: ok=%d err=%d (want WSAEINVAL)", okb, WSAGetLastError());
        }
        closesocket(bound_as);
        DeleteFileW(bpathw);
    }

    /* Unbound AF_UNIX socket must fail ConnectEx with WSAEINVAL */
    SOCKET unbound_cs = WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (unbound_cs != INVALID_SOCKET && pConnectEx) {
        WSAOVERLAPPED ovc;
        memset(&ovc, 0, sizeof ovc);
        BOOL okc = pConnectEx(unbound_cs, (struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, &ovc);
        CHECK(!okc && WSAGetLastError() == WSAEINVAL,
              "ConnectEx with unbound AF_UNIX socket: ok=%d err=%d (want WSAEINVAL)", okc, WSAGetLastError());
        closesocket(unbound_cs);
    }

    /* Fresh unbound AF_UNIX accept socket: AcceptEx with Go's exact [2]RawSockaddrAny size (112+112)
     * and non-zeroed buffer (0xAA) to verify remote sun_path is NUL-terminated. */
    SOCKET as = WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(as != INVALID_SOCKET, "WSASocketW(AF_UNIX) accept socket failed (%d)", WSAGetLastError());
    if (as != INVALID_SOCKET && pAcceptEx && pGetAddrs) {
        BYTE abuf[224];
        memset(abuf, 0xAA, sizeof abuf);
        WSAOVERLAPPED aov;
        memset(&aov, 0, sizeof aov);
        aov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD got = 0;
        BOOL ok = pAcceptEx(ls, as, abuf, 0, 112, 112, &got, &aov);
        int err = ok ? 0 : WSAGetLastError();
        CHECK(ok || err == ERROR_IO_PENDING, "AcceptEx(AF_UNIX) failed: ok=%d err=%d", ok, err);

        SOCKET cs = WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
        CHECK(cs != INVALID_SOCKET, "WSASocketW(AF_UNIX) client failed (%d)", WSAGetLastError());
        if (cs != INVALID_SOCKET) {
            CHECK(connect(cs, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(AF_UNIX) failed (%d)", WSAGetLastError());
            DWORD xfer = 0;
            CHECK(GetOverlappedResult((HANDLE)ls, &aov, &xfer, TRUE), "AcceptEx GetOverlappedResult failed (%lu)", GetLastError());

            struct sockaddr *la = NULL, *ra = NULL;
            int ll = 0, rl = 0;
            pGetAddrs(abuf, 0, 112, 112, &la, &ll, &ra, &rl);
            CHECK(la != NULL && ll >= 2 && la->sa_family == AF_UNIX, "GetAcceptExSockaddrs local la=%p ll=%d fam=%u",
                  (void *)la, ll, la ? (unsigned)la->sa_family : 0u);
            if (la && ll > 2) {
                const SOCKADDR_UN_ *lun = (const SOCKADDR_UN_ *)la;
                CHECK(strcmp(lun->sun_path, spatha) == 0, "local sun_path='%s' want='%s'", lun->sun_path, spatha);
            }
            CHECK(ra != NULL && rl >= 4 && ra->sa_family == AF_UNIX, "GetAcceptExSockaddrs remote ra=%p rl=%d fam=%u",
                  (void *)ra, rl, ra ? (unsigned)ra->sa_family : 0u);
            if (ra && rl >= 4) {
                const SOCKADDR_UN_ *run = (const SOCKADDR_UN_ *)ra;
                CHECK(run->sun_path[0] == 0 && run->sun_path[1] == 0,
                      "unnamed remote sun_path not NUL-cleared: %02x %02x",
                      (unsigned char)run->sun_path[0], (unsigned char)run->sun_path[1]);
            }

            CHECK(setsockopt(as, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (const char *)&ls, sizeof ls) == 0,
                  "SO_UPDATE_ACCEPT_CONTEXT(AF_UNIX) failed (%d)", WSAGetLastError());

            /* Verify data transfer, 0-byte WSARecv, and CloseWrite (shutdown SD_SEND -> EOF) */
            const char msg[] = "ping_afunix";
            CHECK(send(cs, msg, (int)sizeof msg - 1, 0) == (int)sizeof msg - 1, "send failed (%d)", WSAGetLastError());
            char rbuf[32] = { 0 };
            int rn = recv(as, rbuf, sizeof rbuf - 1, 0);
            CHECK(rn == (int)sizeof msg - 1 && memcmp(rbuf, msg, sizeof msg - 1) == 0,
                  "recv got %d '%s'", rn, rbuf);

            /* CloseWrite: client shuts down write side -> server reads 0 (EOF) */
            CHECK(shutdown(cs, SD_SEND) == 0, "shutdown(SD_SEND) failed (%d)", WSAGetLastError());
            WSABUF zb = { 0, NULL };
            DWORD zgot = 99, zflags = 0;
            int zr = WSARecv(as, &zb, 1, &zgot, &zflags, NULL, NULL);
            CHECK(zr == 0 && zgot == 0, "0-byte WSARecv after CloseWrite: r=%d got=%lu err=%d", zr, zgot, WSAGetLastError());
            int eof_n = recv(as, rbuf, sizeof rbuf, 0);
            CHECK(eof_n == 0, "recv after CloseWrite got %d (want 0 EOF)", eof_n);

            closesocket(cs);
        }
        CloseHandle(aov.hEvent);
        closesocket(as);
    }
    closesocket(ls);
    DeleteFileW(spathw);
}

/* GetFileInformationByHandle's exception, 0: none */
static void *finfo_jb[5];
static volatile DWORD finfo_exc;
static LONG CALLBACK finfo_veh(EXCEPTION_POINTERS *ep)
{
    finfo_exc = ep->ExceptionRecord->ExceptionCode;
    __builtin_longjmp(finfo_jb, 1);
    return 0;
}
static __attribute__((noinline)) DWORD finfo_raises(HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    finfo_exc = 0;
    void *veh = AddVectoredExceptionHandler(1, finfo_veh);
    if (!__builtin_setjmp(finfo_jb)) GetFileInformationByHandle(h, fi);
    RemoveVectoredExceptionHandler(veh);
    return finfo_exc;
}
static void test_pipe_dir_getfileinfo(void)
{
    HANDLE h = CreateFileW(L"\\\\.\\pipe\\", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(\\\\.\\pipe\\) failed (%lu)", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    BY_HANDLE_FILE_INFORMATION fi;
    memset(&fi, 0xCC, sizeof fi);
    CHECK(GetFileInformationByHandle(h, &fi), "GetFileInformationByHandle(\\\\.\\pipe\\) failed (%lu)", GetLastError());
    CHECK((fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && fi.nNumberOfLinks == 1,
          "pipe dir attrs=%#lx nlinks=%lu", fi.dwFileAttributes, fi.nNumberOfLinks);

    /* a bad buffer raises (sweep130 pipedir.wave_1150.CreateFileW.trailing_backslash.null, .readonly) */
    DWORD exc = finfo_raises(h, NULL);
    CHECK(exc == 0xC0000005, "GetFileInformationByHandle(pipe dir, NULL) exc=%lx", exc);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        exc = finfo_raises(h, (BY_HANDLE_FILE_INFORMATION *)ro);
        CHECK(exc == 0xC0000005, "GetFileInformationByHandle(pipe dir, RO) exc=%lx", exc);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    CloseHandle(h);
}

static void test_trailing_slash_junction_open_reparse(const WCHAR *base)
{
    WCHAR filep[MAX_PATH + 64], abs_tgt[MAX_PATH + 64];
    WCHAR jf[MAX_PATH + 64], jf_sl[MAX_PATH + 64], ja[MAX_PATH + 64], ja_sl[MAX_PATH + 64];
    WCHAR flnk[MAX_PATH + 64], flnk_sl[MAX_PATH + 64];
    swprintf(filep, MAX_PATH + 64, L"%ls\\j_file_tgt.txt", base);
    swprintf(abs_tgt, MAX_PATH + 64, L"%ls\\j_no_such_tgt", base);
    swprintf(jf, MAX_PATH + 64, L"%ls\\j_to_file", base);
    swprintf(jf_sl, MAX_PATH + 64, L"%ls\\j_to_file\\", base);
    swprintf(ja, MAX_PATH + 64, L"%ls\\j_to_absent", base);
    swprintf(ja_sl, MAX_PATH + 64, L"%ls\\j_to_absent\\", base);
    swprintf(flnk, MAX_PATH + 64, L"%ls\\f_dangling", base);
    swprintf(flnk_sl, MAX_PATH + 64, L"%ls\\f_dangling\\", base);

    HANDLE hf = CreateFileW(filep, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create j_file_tgt failed");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    CHECK(make_junction_win(jf, L"\\??\\", filep), "make_junction j_to_file failed (%lu)", GetLastError());
    CHECK(make_junction_win(ja, L"\\??\\", abs_tgt), "make_junction j_to_absent failed (%lu)", GetLastError());
    CHECK(CreateSymbolicLinkW(flnk, L"no_such_file", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE),
          "CreateSymbolicLinkW f_dangling failed (%lu)", GetLastError());

    /* Opening junction/ with FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS must succeed even when target is absent or a regular file */
    const WCHAR *jpaths[2] = { jf_sl, ja_sl };
    for (int i = 0; i < 2; i++) {
        HANDLE h = CreateFileW(jpaths[i], 0, 0, NULL, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(%ls, OPEN_REPARSE_POINT) failed (%lu)", jpaths[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            BYTE buf[2048];
            DWORD got = 0;
            CHECK(DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, buf, sizeof buf, &got, NULL),
                  "FSCTL_GET_REPARSE_POINT(%ls) failed (%lu)", jpaths[i], GetLastError());
            MOUNT_RDB_ *r = (MOUNT_RDB_ *)buf;
            CHECK(r->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT, "junction %ls tag=%#lx", jpaths[i], r->ReparseTag);
            CloseHandle(h);
        }
    }

    /* Dangling FILE symlink with trailing slash must still fail even with OPEN_REPARSE_POINT */
    HANDLE hfl = CreateFileW(flnk_sl, 0, 0, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hfl == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY, "CreateFileW(f_dangling/, OPEN_REPARSE_POINT) unexpectedly succeeded");
    if (hfl != INVALID_HANDLE_VALUE) CloseHandle(hfl);

    DeleteFileW(flnk);
    RemoveDirectoryW(ja);
    RemoveDirectoryW(jf);
    DeleteFileW(filep);
}

static void test_fsctl_question_prefix_symlink(const WCHAR *base)
{
    WCHAR p[MAX_PATH + 64], jbad[MAX_PATH + 64];
    swprintf(p, MAX_PATH + 64, L"%ls\\qpref_at", base);
    swprintf(jbad, MAX_PATH + 64, L"%ls\\junc_bad_pfx", base);

    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create qpref_at failed (%lu)", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        const WCHAR *sub = L"\\\\?\\foo";
        WORD sl = (WORD)(wcslen(sub) * 2);
        WORD dlen = (WORD)(12 + sl + sl);
        BYTE buf[2048];
        memset(buf, 0, sizeof buf);
        SYMLINK_RDB_ *r = (SYMLINK_RDB_ *)buf;
        r->ReparseTag = IO_REPARSE_TAG_SYMLINK;
        r->ReparseDataLength = dlen;
        r->SubstituteNameOffset = 0;
        r->SubstituteNameLength = sl;
        r->PrintNameOffset = sl;
        r->PrintNameLength = sl;
        r->Flags = 0;
        memcpy(buf + 20, sub, sl);
        memcpy(buf + 20 + sl, sub, sl);
        DWORD ret = 0;
        CHECK(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf, 8 + dlen, NULL, 0, &ret, NULL),
              "FSCTL_SET_REPARSE_POINT(\\\\?\\foo) failed (%lu)", GetLastError());
        CloseHandle(h);

        HANDLE hr = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hr != INVALID_HANDLE_VALUE, "reopen qpref_at failed (%lu)", GetLastError());
        if (hr != INVALID_HANDLE_VALUE) {
            BYTE obuf[2048];
            DWORD got = 0;
            CHECK(DeviceIoControl(hr, FSCTL_GET_REPARSE_POINT, NULL, 0, obuf, sizeof obuf, &got, NULL),
                  "FSCTL_GET_REPARSE_POINT(qpref_at) failed (%lu)", GetLastError());
            SYMLINK_RDB_ *ro = (SYMLINK_RDB_ *)obuf;
            WCHAR got_sub[128] = { 0 };
            size_t n = ro->SubstituteNameLength / 2;
            if (n >= 128) n = 127;
            memcpy(got_sub, (BYTE *)ro->PathBuffer + ro->SubstituteNameOffset, n * 2);
            CHECK(ro->ReparseTag == IO_REPARSE_TAG_SYMLINK && ro->Flags == 0 && wcscmp(got_sub, sub) == 0,
                  "qpref_at readback tag=%#lx flags=%#lx sub=%ls", ro->ReparseTag, ro->Flags, got_sub);
            CloseHandle(hr);
        }
        DeleteFileW(p);
    }

    /* a junction with \\?\ (not \??\) can be made, but leads nowhere (sweep130 reparse.junction_target.win32_prefix.*) */
    CHECK(make_junction_win(jbad, L"\\\\?\\", L"C:\\"), "junction with \\\\?\\ failed (%lu)", GetLastError());
    CHECK(GetFileAttributesW(jbad) == (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT), "its attributes %lx", GetFileAttributesW(jbad));
    WIN32_FIND_DATAW fd;
    WCHAR list[MAX_PATH + 70];
    swprintf(list, MAX_PATH + 70, L"%ls\\*", jbad);
    HANDLE hl = FindFirstFileW(list, &fd);
    CHECK(hl == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME, "listing it (%lu)", GetLastError());
    CHECK(RemoveDirectoryW(jbad), "removing it (%lu)", GetLastError());
}

static void test_findfirst_volume_guid_root(void)
{
    WCHAR vol[128] = { 0 };
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 128) && wcslen(vol) == 49 && vol[48] == L'\\',
          "GetVolumeNameForVolumeMountPointW(C:\\) failed (%lu) '%ls'", GetLastError(), vol);
    if (wcslen(vol) == 49) {
        WCHAR pat[256];
        swprintf(pat, 256, L"%lswindows", vol);
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE && _wcsicmp(fd.cFileName, L"windows") == 0,
              "FindFirstFileW(%ls) failed (%lu) name='%ls'", pat, GetLastError(), hf != INVALID_HANDLE_VALUE ? fd.cFileName : L"");
        if (hf != INVALID_HANDLE_VALUE) FindClose(hf);
    }
    WIN32_FIND_DATAW fd2;
    HANDLE hf2 = FindFirstFileW(L"\\\\?\\C:\\windows", &fd2);
    CHECK(hf2 != INVALID_HANDLE_VALUE && _wcsicmp(fd2.cFileName, L"windows") == 0,
          "FindFirstFileW(\\\\?\\C:\\windows) failed (%lu)", GetLastError());
    if (hf2 != INVALID_HANDLE_VALUE) FindClose(hf2);
}

static void test_ws2_guardpage_safety(void)
{
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(na != NULL && ro != NULL, "VirtualAlloc guard pages failed");
    if (!na || !ro) {
        if (na) VirtualFree(na, 0, MEM_RELEASE);
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        return;
    }

    HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
    typedef int (WINAPI *pGetAddrInfoExCancel)(HANDLE *);
    pGetAddrInfoExCancel fnCancel = (pGetAddrInfoExCancel)(void *)GetProcAddress(ws2, "GetAddrInfoExCancel");
    if (fnCancel) {
        int r = fnCancel((HANDLE *)na);
        CHECK(r == WSAEFAULT || r == 6, "GetAddrInfoExCancel(NOACCESS) = %d", r);
    }

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s != INVALID_SOCKET) {
        int r = WSAEnumNetworkEvents(s, NULL, (WSANETWORKEVENTS *)ro);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "WSAEnumNetworkEvents(RO) r=%d err=%d", r, WSAGetLastError());
        WSANETWORKEVENTS ne;
        memset(&ne, 0, sizeof ne);
        CHECK(WSAEnumNetworkEvents(s, NULL, &ne) == 0, "WSAEnumNetworkEvents(valid) failed (%d)", WSAGetLastError());
        closesocket(s);
    }

    typedef DWORD (WINAPI *pWahCreate)(void **);
    typedef DWORD (WINAPI *pWahDestroy)(void *);
    typedef void *(WINAPI *pWahInsert)(void *, void *);
    typedef DWORD (WINAPI *pWahRemove)(void *, void *);
    pWahCreate fnWahCreate = (pWahCreate)(void *)GetProcAddress(ws2, "WahCreateHandleContextTable");
    pWahDestroy fnWahDestroy = (pWahDestroy)(void *)GetProcAddress(ws2, "WahDestroyHandleContextTable");
    pWahInsert fnWahInsert = (pWahInsert)(void *)GetProcAddress(ws2, "WahInsertHandleContext");
    pWahRemove fnWahRemove = (pWahRemove)(void *)GetProcAddress(ws2, "WahRemoveHandleContext");
    if (fnWahCreate && fnWahDestroy && fnWahInsert && fnWahRemove) {
        void *tbl = NULL;
        CHECK(fnWahCreate(&tbl) == 0 && tbl != NULL, "WahCreateHandleContextTable failed");
        if (tbl) {
            CHECK(fnWahInsert(tbl, na) == NULL, "WahInsertHandleContext(NOACCESS) non-NULL");
            CHECK(fnWahRemove(tbl, na) == WSAEINVAL, "WahRemoveHandleContext(NOACCESS) != WSAEINVAL");
            struct { HANDLE h; LONG ref; } ctx = { (HANDLE)(ULONG_PTR)0x1234, 1 };
            CHECK(fnWahInsert(tbl, &ctx) == &ctx, "WahInsertHandleContext(valid) failed");
            CHECK(fnWahRemove(tbl, &ctx) == 0, "WahRemoveHandleContext(valid) failed");
            CHECK(fnWahDestroy(tbl) == 0, "WahDestroyHandleContextTable failed");
        }
    }

    typedef int (WINAPI *pAdv)(const GUID *, const void *);
    typedef int (WINAPI *pUnadv)(const GUID *);
    pAdv fnAdv = (pAdv)(void *)GetProcAddress(ws2, "WSAAdvertiseProvider");
    pUnadv fnUnadv = (pUnadv)(void *)GetProcAddress(ws2, "WSAUnadvertiseProvider");
    if (fnAdv && fnUnadv) {
        DWORD dummy = 1;
        CHECK(fnAdv((const GUID *)na, &dummy) == SOCKET_ERROR, "WSAAdvertiseProvider(NOACCESS) succeeded");
        CHECK(fnUnadv((const GUID *)na) == SOCKET_ERROR, "WSAUnadvertiseProvider(NOACCESS) succeeded");
        GUID g = { 0x11501150, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(fnAdv(&g, &dummy) == 0, "WSAAdvertiseProvider(valid) failed (%d)", WSAGetLastError());
        CHECK(fnUnadv(&g) == 0, "WSAUnadvertiseProvider(valid) failed (%d)", WSAGetLastError());
    }

    VirtualFree(na, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* a full AF_UNIX backlog fails a connect at once with WSAENOBUFS, blocking or not (Win11 26100, sweep115
 * backlog.unix.listen_1; bug: WSAEWOULDBLOCK, then select's except and SO_ERROR 0, which looks connected) */
static void test_afunix_full_backlog(const WCHAR *base)
{
    enum { MAX_C = 64 };
    SOCKADDR_UN_ sa = { 0 }, none = { 0 };
    SOCKET ls = socket(AF_UNIX, SOCK_STREAM, 0), c[MAX_C], x;
    WCHAR pathw[MAX_PATH + 64];
    sa.sun_family = none.sun_family = AF_UNIX;
    swprintf(pathw, MAX_PATH + 64, L"%ls\\bl.sock", base);
    CHECK(WideCharToMultiByte(CP_UTF8, 0, pathw, -1, sa.sun_path, sizeof sa.sun_path, NULL, NULL) > 0, "backlog: path");
    CHECK(!bind(ls, (struct sockaddr *)&sa, sizeof sa) && !listen(ls, 1), "backlog: listen (%d)", WSAGetLastError());
    int n = 0, rc = 0, err = 0; u_long nb = 1;
    while (n < MAX_C && !rc) {
        c[n] = socket(AF_UNIX, SOCK_STREAM, 0);
        ioctlsocket(c[n], FIONBIO, &nb);
        rc = connect(c[n], (struct sockaddr *)&sa, sizeof sa); err = WSAGetLastError();
        n++;
    }
    CHECK(n == 6 /* listen(1) holds 5 */ && rc == SOCKET_ERROR && err == WSAENOBUFS, "backlog: non-blocking connect %d: rc %d err %d", n, rc, err);
    fd_set wr, ex; FD_ZERO(&wr); FD_ZERO(&ex); FD_SET(c[n - 1], &wr); FD_SET(c[n - 1], &ex);
    struct timeval tv = { 1, 0 };
    int r = select(0, NULL, &wr, &ex, &tv);
    CHECK(r == 1 && !wr.fd_count && ex.fd_count == 1, "backlog: select %d write %u except %u", r, wr.fd_count, ex.fd_count);
    int so = -1, sl = sizeof so;
    CHECK(!getsockopt(c[n - 1], SOL_SOCKET, SO_ERROR, (char *)&so, &sl) && so == 0, "backlog: SO_ERROR %d", so);

    x = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(x, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAENOBUFS, "backlog: blocking connect err %d", WSAGetLastError());
    closesocket(x);

    GUID g = WSAID_CONNECTEX; LPFN_CONNECTEX pConnectEx = NULL; DWORD cb = 0;
    x = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(!WSAIoctl(x, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &pConnectEx, sizeof pConnectEx, &cb, NULL, NULL), "backlog: get ConnectEx");
    CHECK(!bind(x, (struct sockaddr *)&none, sizeof none), "backlog: bind for ConnectEx (%d)", WSAGetLastError());
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (pConnectEx) {
        BOOL ok = pConnectEx(x, (struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, &ov); err = WSAGetLastError();
        CHECK(!ok && err == WSAENOBUFS, "backlog: ConnectEx %d err %d", ok, err);
    }
    closesocket(x); CloseHandle(ov.hEvent);

    /* room again: the next connect succeeds */
    SOCKET a = accept(ls, NULL, NULL);
    x = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(a != INVALID_SOCKET && !connect(x, (struct sockaddr *)&sa, sizeof sa), "backlog: connect after accept (%d)", WSAGetLastError());
    closesocket(a); closesocket(x); closesocket(ls);
    while (n) closesocket(c[--n]);
    DeleteFileW(pathw);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    WCHAR base[MAX_PATH + 64];
    make_base_dir(base, MAX_PATH + 64);

    test_afunix_acceptex(base);
    test_afunix_full_backlog(base);
    test_pipe_dir_getfileinfo();
    test_trailing_slash_junction_open_reparse(base);
    test_fsctl_question_prefix_symlink(base);
    test_findfirst_volume_guid_root();
    test_ws2_guardpage_safety();

    RemoveDirectoryW(base);
    WSACleanup();

    if (fails) {
        fprintf(stderr, "WAVE_1150 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1150 OK\n");
    return 0;
}
