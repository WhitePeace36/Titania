/*
 * Dual-arch regression test for Bug Hunt 49 Wave 8:
 *   - H49-PRF-07 (file.cpp, ws2_32_sock.cpp, user32_misc.cpp, user32_input.cpp, winmm_wave.cpp)
 *   - H49-COM-02/03/05 & H49-UNI-03/04 (combase_winrt_co_ext.cpp, p123_com_classes.cpp,
 *     shcore_ext.cpp, wmi.cpp, mfplay.cpp, mfreader.cpp, mfsource.cpp, mfwriter.cpp, mfplat.cpp)
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <mmsystem.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Chained-SEH VEH + setjmp/longjmp harness (x86_64 + i386) ---- */
#define EXC_H49_1 0xE0490001u
#define EXC_H49_2 0xE0490002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H49_1 && code != EXC_H49_2) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ============================================================================
 * 1. H49-PRF-07: user32_misc + user32_input
 * ============================================================================ */
static void test_user32_prf07(void)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "LoadLibrary(user32)");
    if (!u32) return;

    typedef HWINSTA (WINAPI *gpws_t)(void);
    typedef BOOL (WINAPI *spws_t)(HWINSTA);
    typedef HDWP (WINAPI *bdwp_t)(int);
    typedef HDWP (WINAPI *dwp_t)(HDWP, HWND, HWND, int, int, int, int, UINT);
    typedef BOOL (WINAPI *edwp_t)(HDWP);
    typedef int  (WINAPI *sc_t)(BOOL);
    typedef BOOL (WINAPI *spcp_t)(int, int);

    gpws_t pGetProcessWindowStation = (gpws_t)GetProcAddress(u32, "GetProcessWindowStation");
    spws_t pSetProcessWindowStation = (spws_t)GetProcAddress(u32, "SetProcessWindowStation");
    bdwp_t pBeginDeferWindowPos = (bdwp_t)GetProcAddress(u32, "BeginDeferWindowPos");
    dwp_t  pDeferWindowPos = (dwp_t)GetProcAddress(u32, "DeferWindowPos");
    edwp_t pEndDeferWindowPos = (edwp_t)GetProcAddress(u32, "EndDeferWindowPos");
    sc_t   pShowCursor = (sc_t)GetProcAddress(u32, "ShowCursor");
    spcp_t pSetPhysicalCursorPos = (spcp_t)GetProcAddress(u32, "SetPhysicalCursorPos");

    HWINSTA ws1 = pGetProcessWindowStation();
    HWINSTA ws2 = pGetProcessWindowStation();
    CHECK(ws1 != NULL && ws1 == ws2, "GetProcessWindowStation stable: %p vs %p", ws1, ws2);
    CHECK(pSetProcessWindowStation(ws1), "SetProcessWindowStation roundtrip");
    CHECK(pGetProcessWindowStation() == ws1, "GetProcessWindowStation after set");

    SetLastError(0);
    CHECK(pBeginDeferWindowPos(-1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "BeginDeferWindowPos(-1) invalid param");
    SetLastError(0);
    CHECK(pDeferWindowPos(NULL, NULL, NULL, 0, 0, 10, 10, 0) == NULL, "DeferWindowPos(NULL) fails");
    SetLastError(0);
    CHECK(!pEndDeferWindowPos(NULL), "EndDeferWindowPos(NULL) fails");
    HDWP hd = pBeginDeferWindowPos(2);
    CHECK(hd != NULL, "BeginDeferWindowPos(2) succeeded");
    if (hd) CHECK(pEndDeferWindowPos(hd), "EndDeferWindowPos empty batch succeeded");

    int c1 = pShowCursor(TRUE);
    int c2 = pShowCursor(FALSE);
    CHECK(c2 == c1 - 1, "ShowCursor balance: %d -> %d", c1, c2);

    CHECK(pSetPhysicalCursorPos(120, 140), "SetPhysicalCursorPos");
}

/* ============================================================================
 * 2. H49-PRF-07: winmm_wave
 * ============================================================================ */
static void test_winmm_prf07(void)
{
    HMODULE mm = LoadLibraryA("winmm.dll");
    CHECK(mm != NULL, "LoadLibrary(winmm)");
    if (!mm) return;

    typedef UINT (WINAPI *gnd_t)(void);
    typedef MMRESULT (WINAPI *gid_t)(HANDLE, UINT *);
    typedef MMRESULT (WINAPI *ph_t)(HANDLE, LPWAVEHDR, UINT);
    typedef MMRESULT (WINAPI *gp_t)(HANDLE, LPMMTIME, UINT);
    typedef MMRESULT (WINAPI *simple_t)(HANDLE);
    typedef MMRESULT (WINAPI *pitch_g_t)(HANDLE, LPDWORD);
    typedef MMRESULT (WINAPI *pitch_s_t)(HANDLE, DWORD);

    gnd_t pOutNum = (gnd_t)GetProcAddress(mm, "waveOutGetNumDevs");
    gnd_t pInNum  = (gnd_t)GetProcAddress(mm, "waveInGetNumDevs");
    gid_t pOutID  = (gid_t)GetProcAddress(mm, "waveOutGetID");
    gid_t pInID   = (gid_t)GetProcAddress(mm, "waveInGetID");
    ph_t  pOutPrep = (ph_t)GetProcAddress(mm, "waveOutPrepareHeader");
    ph_t  pOutUnp  = (ph_t)GetProcAddress(mm, "waveOutUnprepareHeader");
    ph_t  pOutWr   = (ph_t)GetProcAddress(mm, "waveOutWrite");
    ph_t  pInPrep  = (ph_t)GetProcAddress(mm, "waveInPrepareHeader");
    ph_t  pInAdd   = (ph_t)GetProcAddress(mm, "waveInAddBuffer");
    gp_t  pOutPos  = (gp_t)GetProcAddress(mm, "waveOutGetPosition");
    gp_t  pInPos   = (gp_t)GetProcAddress(mm, "waveInGetPosition");
    simple_t pOutPause = (simple_t)GetProcAddress(mm, "waveOutPause");
    simple_t pOutRest  = (simple_t)GetProcAddress(mm, "waveOutRestart");
    simple_t pOutBrk   = (simple_t)GetProcAddress(mm, "waveOutBreakLoop");
    simple_t pInStart  = (simple_t)GetProcAddress(mm, "waveInStart");
    pitch_g_t pGetPitch = (pitch_g_t)GetProcAddress(mm, "waveOutGetPitch");
    pitch_s_t pSetPitch = (pitch_s_t)GetProcAddress(mm, "waveOutSetPitch");

    (void)pOutNum();
    (void)pInNum();

    UINT id = 0;
    HANDLE bad = (HANDLE)(uintptr_t)0x12340;
    CHECK(pOutID(bad, NULL) == MMSYSERR_INVALPARAM, "waveOutGetID NULL param precedence");
    CHECK(pOutID(bad, &id) == MMSYSERR_INVALHANDLE, "waveOutGetID invalid handle");
    CHECK(pInID(bad, NULL) == MMSYSERR_INVALPARAM, "waveInGetID NULL param precedence");
    CHECK(pInID(bad, &id) == MMSYSERR_INVALHANDLE, "waveInGetID invalid handle");

    WAVEHDR hdr;
    memset(&hdr, 0, sizeof(hdr));
    CHECK(pOutPrep(bad, &hdr, sizeof(hdr)) == MMSYSERR_INVALHANDLE, "waveOutPrepareHeader bad handle");
    CHECK(pOutUnp(bad, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "waveOutUnprepareHeader unprepared");
    CHECK(pOutWr(bad, &hdr, sizeof(hdr)) == WAVERR_UNPREPARED, "waveOutWrite unprepared");
    CHECK(pInPrep(bad, &hdr, sizeof(hdr)) == MMSYSERR_INVALHANDLE, "waveInPrepareHeader bad handle");
    CHECK(pInAdd(bad, &hdr, sizeof(hdr)) == WAVERR_UNPREPARED, "waveInAddBuffer unprepared");

    MMTIME mt;
    memset(&mt, 0, sizeof(mt));
    mt.wType = TIME_BYTES;
    CHECK(pOutPos(bad, &mt, sizeof(mt)) == MMSYSERR_INVALHANDLE, "waveOutGetPosition bad handle");
    CHECK(pInPos(bad, &mt, sizeof(mt)) == MMSYSERR_INVALHANDLE, "waveInGetPosition bad handle");
    CHECK(pOutPause(bad) == MMSYSERR_INVALHANDLE, "waveOutPause bad handle");
    CHECK(pOutRest(bad) == MMSYSERR_INVALHANDLE, "waveOutRestart bad handle");
    CHECK(pOutBrk(bad) == MMSYSERR_INVALHANDLE, "waveOutBreakLoop bad handle");
    CHECK(pInStart(bad) == MMSYSERR_INVALHANDLE, "waveInStart bad handle");
    DWORD pitch = 0;
    CHECK(pGetPitch(bad, &pitch) == MMSYSERR_INVALHANDLE, "waveOutGetPitch bad handle");
    CHECK(pSetPitch(bad, 0x10000) == MMSYSERR_INVALHANDLE, "waveOutSetPitch bad handle");
}

/* ============================================================================
 * 3. H49-PRF-07: file.cpp (11 hot exports)
 * ============================================================================ */
static volatile LONG g_apc_done = 0;
static volatile DWORD g_apc_bytes = 0;
static void CALLBACK file_apc_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    if (err == 0) {
        g_apc_bytes = bytes;
        InterlockedIncrement(&g_apc_done);
    }
}

static void test_file_prf07(void)
{
    char tmp_dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(sizeof(tmp_dir), tmp_dir) > 0, "GetTempPathA");
    CHECK(GetTempFileNameA(tmp_dir, "h49", 0, path) != 0, "GetTempFileNameA");

    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA temp");
    if (h == INVALID_HANDLE_VALUE) return;

    char wbuf[64] = "hello-h49-prf07-file-exports";
    DWORD wr = 0;
    CHECK(WriteFile(h, wbuf, 28, &wr, NULL) && wr == 28, "WriteFile");
    CHECK(FlushFileBuffers(h), "FlushFileBuffers");

    BY_HANDLE_FILE_INFORMATION bhfi;
    memset(&bhfi, 0, sizeof(bhfi));
    CHECK(GetFileInformationByHandle(h, &bhfi) && bhfi.nFileSizeLow == 28,
          "GetFileInformationByHandle size=%lu", (unsigned long)bhfi.nFileSizeLow);

    FILETIME ftc, fta, ftw;
    CHECK(GetFileTime(h, &ftc, &fta, &ftw), "GetFileTime");
    CHECK(SetFileTime(h, &ftc, &fta, &ftw), "SetFileTime");

    FILE_STANDARD_INFO fsi;
    memset(&fsi, 0, sizeof(fsi));
    CHECK(GetFileInformationByHandleEx(h, FileStandardInfo, &fsi, sizeof(fsi)) && fsi.EndOfFile.QuadPart == 28,
          "GetFileInformationByHandleEx(FileStandardInfo)");

    FILE_BASIC_INFO fbi;
    memset(&fbi, 0, sizeof(fbi));
    CHECK(GetFileInformationByHandleEx(h, FileBasicInfo, &fbi, sizeof(fbi)),
          "GetFileInformationByHandleEx(FileBasicInfo)");
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &fbi, sizeof(fbi)),
          "SetFileInformationByHandle(FileBasicInfo)");

    LARGE_INTEGER pos;
    pos.QuadPart = 16;
    CHECK(SetFilePointerEx(h, pos, NULL, FILE_BEGIN) && SetEndOfFile(h), "SetEndOfFile");
    CHECK(GetFileInformationByHandle(h, &bhfi) && bhfi.nFileSizeLow == 16,
          "size after SetEndOfFile=%lu", (unsigned long)bhfi.nFileSizeLow);
    CloseHandle(h);

    /* Overlapped ReadFileEx / WriteFileEx + ReadFileScatter / WriteFileGather */
    HANDLE hov = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                             FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    CHECK(hov != INVALID_HANDLE_VALUE, "CreateFileA overlapped+nobuf");
    if (hov != INVALID_HANDLE_VALUE) {
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc 4KiB");
        if (page) {
            memset(page, 0x5A, 4096);
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            g_apc_done = 0; g_apc_bytes = 0;
            CHECK(WriteFileEx(hov, page, 4096, &ov, file_apc_cb), "WriteFileEx");
            SleepEx(50, TRUE);
            CHECK(g_apc_done == 1 && g_apc_bytes == 4096, "WriteFileEx APC delivered");

            memset(page, 0, 4096);
            memset(&ov, 0, sizeof(ov));
            g_apc_done = 0; g_apc_bytes = 0;
            CHECK(ReadFileEx(hov, page, 4096, &ov, file_apc_cb), "ReadFileEx");
            SleepEx(50, TRUE);
            CHECK(g_apc_done == 1 && g_apc_bytes == 4096 && page[0] == 0x5A && page[4095] == 0x5A,
                  "ReadFileEx APC delivered and data matches");

            /* WriteFileGather / ReadFileScatter */
            memset(page, 0xA5, 4096);
            FILE_SEGMENT_ELEMENT segs[2];
            memset(segs, 0, sizeof(segs));
            segs[0].Buffer = (PVOID64)(uintptr_t)page;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BOOL wg = WriteFileGather(hov, segs, 4096, NULL, &ov);
            DWORD wge = GetLastError();
            CHECK(wg || wge == ERROR_IO_PENDING, "WriteFileGather ok/pending (%d/%lu)", wg, (unsigned long)wge);
            DWORD xfer = 0;
            CHECK(GetOverlappedResult(hov, &ov, &xfer, TRUE) && xfer == 4096, "WriteFileGather result=%lu", (unsigned long)xfer);

            memset(page, 0, 4096);
            ResetEvent(ov.hEvent);
            BOOL rs = ReadFileScatter(hov, segs, 4096, NULL, &ov);
            DWORD rse = GetLastError();
            CHECK(rs || rse == ERROR_IO_PENDING, "ReadFileScatter ok/pending (%d/%lu)", rs, (unsigned long)rse);
            xfer = 0;
            CHECK(GetOverlappedResult(hov, &ov, &xfer, TRUE) && xfer == 4096 && page[0] == 0xA5 && page[4095] == 0xA5,
                  "ReadFileScatter result=%lu data=0x%02x", (unsigned long)xfer, page[0]);
            CloseHandle(ov.hEvent);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        CloseHandle(hov);
    }
    DeleteFileA(path);
}

/* ============================================================================
 * 4. H49-PRF-07: ws2_32_sock (9 hot exports incl. getsockname/getpeername fast paths)
 * ============================================================================ */
static void test_ws2_prf07(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibrary(ws2_32)");
    if (!ws2) return;

    typedef int (WSAAPI *wsastartup_t)(WORD, LPWSADATA);
    typedef int (WSAAPI *wsacleanup_t)(void);
    typedef SOCKET (WSAAPI *socket_t)(int, int, int);
    typedef int (WSAAPI *bind_t)(SOCKET, const struct sockaddr *, int);
    typedef int (WSAAPI *listen_t)(SOCKET, int);
    typedef int (WSAAPI *connect_t)(SOCKET, const struct sockaddr *, int);
    typedef SOCKET (WSAAPI *accept_t)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *gsn_t)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *gpn_t)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *shut_t)(SOCKET, int);
    typedef int (WSAAPI *cls_t)(SOCKET);
    typedef int (WSAAPI *wsaioctl_t)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    typedef int (WSAAPI *wsasendmsg_t)(SOCKET, LPWSAMSG, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    typedef int (WSAAPI *wsagle_t)(void);

    wsastartup_t pStartup = (wsastartup_t)GetProcAddress(ws2, "WSAStartup");
    wsacleanup_t pCleanup = (wsacleanup_t)GetProcAddress(ws2, "WSACleanup");
    socket_t pSocket = (socket_t)GetProcAddress(ws2, "socket");
    bind_t pBind = (bind_t)GetProcAddress(ws2, "bind");
    listen_t pListen = (listen_t)GetProcAddress(ws2, "listen");
    connect_t pConnect = (connect_t)GetProcAddress(ws2, "connect");
    accept_t pAccept = (accept_t)GetProcAddress(ws2, "accept");
    gsn_t pGetsockname = (gsn_t)GetProcAddress(ws2, "getsockname");
    gpn_t pGetpeername = (gpn_t)GetProcAddress(ws2, "getpeername");
    shut_t pShutdown = (shut_t)GetProcAddress(ws2, "shutdown");
    cls_t pClosesocket = (cls_t)GetProcAddress(ws2, "closesocket");
    wsaioctl_t pWSAIoctl = (wsaioctl_t)GetProcAddress(ws2, "WSAIoctl");
    wsasendmsg_t pWSASendMsg = (wsasendmsg_t)GetProcAddress(ws2, "WSASendMsg");
    wsagle_t pWSAGLE = (wsagle_t)GetProcAddress(ws2, "WSAGetLastError");

    WSADATA wd;
    CHECK(pStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    CHECK(pClosesocket(INVALID_SOCKET) == SOCKET_ERROR && pWSAGLE() == WSAENOTSOCK,
          "closesocket(INVALID_SOCKET) -> WSAENOTSOCK");

    SOCKET srv = pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv != INVALID_SOCKET, "TCP server socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(pBind(srv, (const struct sockaddr *)&sa, sizeof(sa)) == 0, "bind TCP loopback");

    struct sockaddr_in bound;
    int blen = sizeof(bound);
    memset(&bound, 0, sizeof(bound));
    CHECK(pGetsockname(srv, (struct sockaddr *)&bound, &blen) == 0 &&
          blen == (int)sizeof(bound) && bound.sin_family == AF_INET && bound.sin_port != 0,
          "getsockname fast path port=%u", (unsigned)ntohs(bound.sin_port));

    CHECK(pListen(srv, 4) == 0, "listen");

    SOCKET cli = pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET, "TCP client socket");
    CHECK(pConnect(cli, (const struct sockaddr *)&bound, sizeof(bound)) == 0, "connect");

    SOCKET acc = pAccept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "accept");

    struct sockaddr_in peer;
    int plen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    CHECK(pGetpeername(cli, (struct sockaddr *)&peer, &plen) == 0 &&
          plen == (int)sizeof(peer) && peer.sin_family == AF_INET && peer.sin_port == bound.sin_port,
          "getpeername fast path port=%u", (unsigned)ntohs(peer.sin_port));

    /* PAGE_GUARD parity: getsockname & getpeername MUST fail with WSAEFAULT instead of stripping guard and succeeding in *_slow */
    {
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(gp != NULL, "VirtualAlloc PAGE_GUARD page");
        if (gp) {
            DWORD oldp = 0;
            int gl = sizeof(struct sockaddr_in);
            CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD getsockname");
            CHECK(pGetsockname(srv, (struct sockaddr *)gp, &gl) == SOCKET_ERROR && pWSAGLE() == WSAEFAULT,
                  "getsockname on PAGE_GUARD -> WSAEFAULT (got %d)", pWSAGLE());
            gl = sizeof(struct sockaddr_in);
            CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD getpeername");
            CHECK(pGetpeername(cli, (struct sockaddr *)gp, &gl) == SOCKET_ERROR && pWSAGLE() == WSAEFAULT,
                  "getpeername on PAGE_GUARD -> WSAEFAULT (got %d)", pWSAGLE());

            /* Unconnected socket getpeername must NOT strip PAGE_GUARD on a/len */
            SOCKET unconn = pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (unconn != INVALID_SOCKET) {
                gl = sizeof(struct sockaddr_in);
                CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD unconn");
                CHECK(pGetpeername(unconn, (struct sockaddr *)gp, &gl) == SOCKET_ERROR && pWSAGLE() == WSAENOTCONN,
                      "unconnected getpeername -> WSAENOTCONN (got %d)", pWSAGLE());
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                CHECK(VirtualQuery(gp, &mbi, sizeof(mbi)) && (mbi.Protect & PAGE_GUARD) != 0,
                      "unconnected getpeername preserved PAGE_GUARD (prot=0x%lx)", (unsigned long)mbi.Protect);
                pClosesocket(unconn);
            }
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    CHECK(pShutdown(cli, SD_BOTH) == 0, "shutdown");
    CHECK(pClosesocket(acc) == 0, "closesocket(acc)");
    CHECK(pClosesocket(cli) == 0, "closesocket(cli)");
    CHECK(pClosesocket(srv) == 0, "closesocket(srv)");

    /* UDP WSASendMsg + WSARecvMsg */
    SOCKET u1 = pSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET u2 = pSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (u1 != INVALID_SOCKET && u2 != INVALID_SOCKET) {
        struct sockaddr_in ua;
        memset(&ua, 0, sizeof(ua));
        ua.sin_family = AF_INET;
        ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(pBind(u1, (const struct sockaddr *)&ua, sizeof(ua)) == 0, "UDP bind");
        int ualen = sizeof(ua);
        CHECK(pGetsockname(u1, (struct sockaddr *)&ua, &ualen) == 0 && ua.sin_port != 0, "UDP getsockname");

        GUID g_recvmsg = WSAID_WSARECVMSG;
        LPFN_WSARECVMSG pWSARecvMsg = NULL;
        DWORD cb = 0;
        CHECK(pWSAIoctl(u1, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_recvmsg, sizeof(g_recvmsg),
                        &pWSARecvMsg, sizeof(pWSARecvMsg), &cb, NULL, NULL) == 0 && pWSARecvMsg != NULL,
              "WSAIoctl(WSAID_WSARECVMSG)");

        if (pWSASendMsg && pWSARecvMsg) {
            char msg_tx[16] = "H49_WSAMSG_OK";
            WSABUF wtx = { 13, msg_tx };
            WSAMSG wm_tx;
            memset(&wm_tx, 0, sizeof(wm_tx));
            wm_tx.name = (LPSOCKADDR)&ua;
            wm_tx.namelen = sizeof(ua);
            wm_tx.lpBuffers = &wtx;
            wm_tx.dwBufferCount = 1;
            DWORD sent = 0;
            CHECK(pWSASendMsg(u2, &wm_tx, 0, &sent, NULL, NULL) == 0 && sent == 13, "WSASendMsg");

            char msg_rx[32] = {0};
            WSABUF wrx = { sizeof(msg_rx), msg_rx };
            struct sockaddr_in from;
            memset(&from, 0, sizeof(from));
            WSAMSG wm_rx;
            memset(&wm_rx, 0, sizeof(wm_rx));
            wm_rx.name = (LPSOCKADDR)&from;
            wm_rx.namelen = sizeof(from);
            wm_rx.lpBuffers = &wrx;
            wm_rx.dwBufferCount = 1;
            DWORD recvd = 0;
            CHECK(pWSARecvMsg(u1, &wm_rx, &recvd, NULL, NULL) == 0 && recvd == 13 &&
                  memcmp(msg_rx, "H49_WSAMSG_OK", 13) == 0, "WSARecvMsg roundtrip");
            CHECK(pWSARecvMsg(u1, NULL, &recvd, NULL, NULL) == SOCKET_ERROR && pWSAGLE() == WSAEFAULT,
                  "WSARecvMsg(NULL) -> WSAEFAULT");
        }
        pClosesocket(u1);
        pClosesocket(u2);
    }
    pCleanup();
}

/* ============================================================================
 * 5. H49-UNI-03: p123_com_classes NewMoniker > 8 KiB ProgID + partial guest IStream
 * ============================================================================ */
static const GUID CLSID_NewMoniker_t = { 0xECABAFC6, 0x7F19, 0x11D2, { 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A } };

typedef struct ChunkStream {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    BYTE *data;
    size_t size;
    size_t cap;
    size_t pos;
    ULONG max_chunk;
} ChunkStream;

static HRESULT WINAPI cs_qi(IStream *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = iface;
        iface->lpVtbl->AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cs_addref(IStream *iface) { return (ULONG)InterlockedIncrement(&((ChunkStream *)iface)->refs); }
static ULONG WINAPI cs_release(IStream *iface)
{
    ChunkStream *s = (ChunkStream *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) { free(s->data); free(s); }
    return (ULONG)r;
}
static HRESULT WINAPI cs_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    ChunkStream *s = (ChunkStream *)iface;
    size_t avail = s->pos < s->size ? s->size - s->pos : 0;
    ULONG take = cb;
    if (take > s->max_chunk) take = s->max_chunk;
    if (take > avail) take = (ULONG)avail;
    if (take) { memcpy(pv, s->data + s->pos, take); s->pos += take; }
    if (pcbRead) *pcbRead = take;
    return (take == cb || s->pos < s->size) ? S_OK : S_FALSE;
}
static HRESULT WINAPI cs_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ChunkStream *s = (ChunkStream *)iface;
    ULONG put = cb > s->max_chunk ? s->max_chunk : cb;
    if (s->pos + put > s->cap) {
        size_t nc = (s->pos + put) * 2 + 64;
        BYTE *nb = (BYTE *)realloc(s->data, nc);
        if (!nb) return E_OUTOFMEMORY;
        s->data = nb;
        s->cap = nc;
    }
    if (put) { memcpy(s->data + s->pos, pv, put); s->pos += put; }
    if (s->pos > s->size) s->size = s->pos;
    if (pcbWritten) *pcbWritten = put;
    return S_OK;
}
static HRESULT WINAPI cs_seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)i; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI cs_setsize(IStream *i, ULARGE_INTEGER n) { (void)i; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI cs_copyto(IStream *i, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI cs_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI cs_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI cs_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI cs_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI cs_stat(IStream *i, STATSTG *p, DWORD f) { (void)i; (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI cs_clone(IStream *i, IStream **pp) { (void)i; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_cs_vtbl = {
    cs_qi, cs_addref, cs_release, cs_read, cs_write, cs_seek, cs_setsize,
    cs_copyto, cs_commit, cs_revert, cs_lock, cs_unlock, cs_stat, cs_clone
};

static void test_p123_newmoniker_uni03(void)
{
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NewMoniker_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "CoCreateInstance(CLSID_NewMoniker, IPersistStream) hr=0x%lx", (unsigned long)hr);
    if (!ps) return;

    /* Build persisted NewMoniker payload with > 8 KiB ProgID (12288 bytes = 6144 WCHARs) */
    const DWORD plen = 12288;
    const size_t total = sizeof(GUID) + sizeof(DWORD) + plen + sizeof(DWORD);
    ChunkStream *in = (ChunkStream *)calloc(1, sizeof(*in));
    in->lpVtbl = &g_cs_vtbl;
    in->refs = 1;
    in->data = (BYTE *)calloc(1, total);
    in->size = total;
    in->cap = total;
    in->max_chunk = 7; /* force partial reads across every header & payload field */

    GUID target = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    memcpy(in->data, &target, sizeof(target));
    memcpy(in->data + sizeof(GUID), &plen, sizeof(plen));
    WCHAR *wp = (WCHAR *)(in->data + sizeof(GUID) + sizeof(DWORD));
    for (DWORD i = 0; i < plen / 2; i++) wp[i] = (WCHAR)(L'A' + (i % 26));
    DWORD term = 0;
    memcpy(in->data + sizeof(GUID) + sizeof(DWORD) + plen, &term, sizeof(term));

    hr = IPersistStream_Load(ps, (IStream *)in);
    CHECK(hr == S_OK, "NewMoniker::Load >8KiB ProgID with 7B partial reads hr=0x%lx", (unsigned long)hr);

    ChunkStream *out = (ChunkStream *)calloc(1, sizeof(*out));
    out->lpVtbl = &g_cs_vtbl;
    out->refs = 1;
    out->max_chunk = 11; /* force partial writes */
    hr = IPersistStream_Save(ps, (IStream *)out, FALSE);
    CHECK(hr == S_OK && out->size == total && memcmp(out->data, in->data, total) == 0,
          "NewMoniker::Save >8KiB ProgID roundtrip hr=0x%lx sz=%zu/%zu", (unsigned long)hr, out->size, total);

    IStream_Release((IStream *)out);
    IStream_Release((IStream *)in);
    IPersistStream_Release(ps);
}

/* ============================================================================
 * 6. H49-COM-02 + H49-COM-03 + H49-UNI-04: combase_winrt_co_ext SEH tests
 * ============================================================================ */
static volatile LONG g_cmc_released = 0;
static volatile LONG g_cancel_parent_throw = 0;

typedef struct MockCancelObj {
    const void *lpVtbl;
    volatile LONG refs;
    int is_child;
} MockCancelObj;

static MockCancelObj g_mock_cmc;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockCancelObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockCancelObj *);
    ULONG   (WINAPI *Release)(MockCancelObj *);
    HRESULT (WINAPI *Cancel)(MockCancelObj *, ULONG);
    HRESULT (WINAPI *TestCancel)(MockCancelObj *);
} MockCancelVtbl;

static HRESULT WINAPI mc_qi(MockCancelObj *self, REFIID riid, void **out)
{
    (void)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_ICancelMethodCalls)) {
        InterlockedIncrement(&g_mock_cmc.refs);
        *out = &g_mock_cmc;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mc_addref(MockCancelObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mc_release(MockCancelObj *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (self->is_child) {
        InterlockedIncrement(&g_cmc_released);
    } else if (InterlockedCompareExchange(&g_cancel_parent_throw, 0, 1) == 1) {
        RaiseException(EXC_H49_1, 0, 0, NULL);
    }
    return (ULONG)(r > 0 ? r : 0);
}
static HRESULT WINAPI mc_cancel(MockCancelObj *s, ULONG t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI mc_test(MockCancelObj *s) { (void)s; return RPC_S_CALLPENDING; }

static const MockCancelVtbl g_mc_vtbl = { mc_qi, mc_addref, mc_release, mc_cancel, mc_test };

static void test_combase_com02_03(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    if (!cb) cb = LoadLibraryA("ole32.dll");
    CHECK(cb != NULL, "LoadLibrary(combase/ole32)");
    if (!cb) return;

    typedef HRESULT (WINAPI *reg_cancel_t)(IUnknown *, ULONG *);
    typedef HRESULT (WINAPI *unreg_cancel_t)(ULONG);
    typedef HRESULT (WINAPI *test_cancel_t)(void);
    typedef HRESULT (WINAPI *cancel_call_t)(DWORD, ULONG);
    typedef HRESULT (WINAPI *disc_ctx_t)(DWORD);
    typedef HRESULT (WINAPI *clsid_progid_t)(LPCOLESTR, LPCLSID);

    reg_cancel_t   pCoEnableCallCancellation = (reg_cancel_t)GetProcAddress(cb, "CoEnableCallCancellation");
    unreg_cancel_t pCoDisableCallCancellation = (unreg_cancel_t)GetProcAddress(cb, "CoDisableCallCancellation");
    (void)pCoEnableCallCancellation;
    (void)pCoDisableCallCancellation;

    typedef HRESULT (WINAPI *set_cancel_t)(IUnknown *);
    set_cancel_t pCoSetCancelObject = (set_cancel_t)GetProcAddress(cb, "CoSetCancelObject");
    test_cancel_t pCoTestCancel = (test_cancel_t)GetProcAddress(cb, "CoTestCancel");
    cancel_call_t pCoCancelCall = (cancel_call_t)GetProcAddress(cb, "CoCancelCall");
    disc_ctx_t pCoDisconnectContext = (disc_ctx_t)GetProcAddress(cb, "CoDisconnectContext");
    clsid_progid_t pCLSIDFromProgID = (clsid_progid_t)GetProcAddress(cb, "CLSIDFromProgID");

    if (pCoSetCancelObject && pCoTestCancel && pCoCancelCall) {
        MockCancelObj parent = { &g_mc_vtbl, 1, 0 };
        g_mock_cmc.lpVtbl = &g_mc_vtbl;
        g_mock_cmc.refs = 1;
        g_mock_cmc.is_child = 1;
        g_cmc_released = 0;

        HRESULT hr = pCoSetCancelObject((IUnknown *)&parent);
        CHECK(SUCCEEDED(hr), "CoSetCancelObject hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            int caught = 0;
            g_cancel_parent_throw = 1;
            RUN_CATCH(caught, pCoTestCancel());
            CHECK(caught == 1 && g_cmc_released == 1,
                  "CoTestCancel SEH in obj->Release still released cmc (caught=%d rel=%ld)",
                  caught, (long)g_cmc_released);

            g_cmc_released = 0;
            g_cancel_parent_throw = 1;
            RUN_CATCH(caught, pCoCancelCall(GetCurrentThreadId(), 0));
            CHECK(caught == 1 && g_cmc_released == 1,
                  "CoCancelCall SEH in obj->Release still released cmc (caught=%d rel=%ld)",
                  caught, (long)g_cmc_released);

            pCoSetCancelObject(NULL);
        }
    }

    if (pCoDisconnectContext) {
        CHECK(SUCCEEDED(pCoDisconnectContext(0)), "CoDisconnectContext(0)");
    }
    if (pCLSIDFromProgID) {
        CLSID clsid;
        HRESULT hr = pCLSIDFromProgID(L"new", &clsid);
        CHECK(SUCCEEDED(hr) && IsEqualCLSID(&clsid, &CLSID_NewMoniker_t),
              "CLSIDFromProgID(new) hr=0x%lx", (unsigned long)hr);
    }
}

/* ============================================================================
 * 7. H49-COM-02 + H49-COM-05: shcore_ext + mfplat + mfsource + mfplay/mfreader/mfwriter/wmi
 * ============================================================================ */
static volatile LONG g_mf_rel1 = 0, g_mf_rel2 = 0;

typedef struct ThrowCom {
    const void *lpVtbl;
    volatile LONG refs;
    int throw_on_rel;
    volatile LONG *rel_counter;
} ThrowCom;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ThrowCom *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowCom *);
    ULONG   (WINAPI *Release)(ThrowCom *);
    /* Extra dummy slots so tt_probe_com_iface(3..16) passes for IMFMediaEvent / IMFByteStream */
    void *pad[36];
} ThrowComVtbl;

static HRESULT WINAPI tc_qi(ThrowCom *self, REFIID riid, void **out)
{
    (void)self; (void)riid;
    if (!out) return E_POINTER;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tc_addref(ThrowCom *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI tc_release(ThrowCom *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    if (self->rel_counter) InterlockedIncrement(self->rel_counter);
    if (self->throw_on_rel) {
        self->throw_on_rel = 0;
        RaiseException(EXC_H49_2, 0, 0, NULL);
    }
    return (ULONG)(r > 0 ? r : 0);
}
static HRESULT WINAPI tc_stub(void) { return E_NOTIMPL; }

static ThrowComVtbl g_tc_vtbl;

static void init_tc_vtbl(void)
{
    g_tc_vtbl.QueryInterface = tc_qi;
    g_tc_vtbl.AddRef = tc_addref;
    g_tc_vtbl.Release = tc_release;
    for (int i = 0; i < 36; i++) g_tc_vtbl.pad[i] = (void *)tc_stub;
}

/* Mock IMFByteStream that also returns a throwing IMFAttributes on QI for ByteStreamWrapper test */
static ThrowCom g_bsw_attrs;
static ThrowCom g_bsw_stream;
static ThrowComVtbl g_bsw_vtbl;
static const GUID IID_IMFAttributes_t = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID IID_IMFMediaEventQueue_t = { 0x36f846fc, 0x2256, 0x48b6, { 0xb5, 0x8e, 0xe2, 0xb6, 0x38, 0x31, 0x65, 0x81 } };

static HRESULT WINAPI bsw_qi(ThrowCom *self, REFIID riid, void **out)
{
    (void)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IMFAttributes_t)) {
        InterlockedIncrement(&g_bsw_attrs.refs);
        *out = &g_bsw_attrs;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

/* Mock IStream for shcore CreateRandomAccessStreamOverStream + CloneStream SEH */
static volatile LONG g_sh_cloned_rel = 0;
static volatile LONG g_sh_parent_throw = 0;
typedef struct ShStream {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    int is_child;
} ShStream;
static ShStream g_sh_child;

static HRESULT WINAPI sh_qi(IStream *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        *o = i; i->lpVtbl->AddRef(i); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sh_addref(IStream *i) { return (ULONG)InterlockedIncrement(&((ShStream *)i)->refs); }
static ULONG WINAPI sh_release(IStream *i)
{
    ShStream *s = (ShStream *)i;
    LONG r = InterlockedDecrement(&s->refs);
    if (s->is_child) {
        InterlockedIncrement(&g_sh_cloned_rel);
    } else if (InterlockedCompareExchange(&g_sh_parent_throw, 0, 1) == 1) {
        RaiseException(EXC_H49_1, 0, 0, NULL);
    }
    return (ULONG)(r > 0 ? r : 0);
}
static HRESULT WINAPI sh_clone(IStream *i, IStream **pp)
{
    (void)i;
    InterlockedIncrement(&g_sh_child.refs);
    *pp = (IStream *)&g_sh_child;
    return S_OK;
}
static const IStreamVtbl g_sh_vtbl = {
    sh_qi, sh_addref, sh_release, cs_read, cs_write, cs_seek, cs_setsize,
    cs_copyto, cs_commit, cs_revert, cs_lock, cs_unlock, cs_stat, sh_clone
};

static const GUID IID_IRandomAccessStream_t = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };

typedef struct IRandomAccessStream_minVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Size)(void *, UINT64 *);
    HRESULT (WINAPI *put_Size)(void *, UINT64);
    HRESULT (WINAPI *GetInputStreamAt)(void *, UINT64, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(void *, UINT64, void **);
    HRESULT (WINAPI *get_Position)(void *, UINT64 *);
    HRESULT (WINAPI *Seek)(void *, UINT64);
    HRESULT (WINAPI *CloneStream)(void *, void **);
} IRandomAccessStream_minVtbl;

typedef struct { const IRandomAccessStream_minVtbl *lpVtbl; } IRandomAccessStream_min;

typedef struct IMFMediaEventQueue_minVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetEvent)(void *, DWORD, void **);
    HRESULT (WINAPI *BeginGetEvent)(void *, void *, IUnknown *);
    HRESULT (WINAPI *EndGetEvent)(void *, void *, void **);
    HRESULT (WINAPI *QueueEvent)(void *, void *);
} IMFMediaEventQueue_minVtbl;

typedef struct { const IMFMediaEventQueue_minVtbl *lpVtbl; } IMFMediaEventQueue_min;

static void test_shcore_and_mf_seh(void)
{
    init_tc_vtbl();

    /* 1. shcore_ext: CloneStream SEH in parent Release() must still release cloned stream */
    HMODULE shc = LoadLibraryA("shcore.dll");
    if (shc) {
        typedef HRESULT (WINAPI *cras_t)(IStream *, DWORD, REFIID, void **);
        cras_t pCreateRAS = (cras_t)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
        if (pCreateRAS) {
            ShStream parent = { &g_sh_vtbl, 1, 0 };
            g_sh_child.lpVtbl = &g_sh_vtbl;
            g_sh_child.refs = 1;
            g_sh_child.is_child = 1;
            g_sh_cloned_rel = 0;

            IRandomAccessStream_min *ras = NULL;
            HRESULT hr = pCreateRAS((IStream *)&parent, 0, &IID_IRandomAccessStream_t, (void **)&ras);
            CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRandomAccessStreamOverStream hr=0x%lx", (unsigned long)hr);
            if (ras) {
                void *cloned_ras = NULL;
                int caught = 0;
                g_sh_parent_throw = 1;
                RUN_CATCH(caught, ras->lpVtbl->CloneStream(ras, &cloned_ras));
                CHECK(caught == 1 && g_sh_cloned_rel == 1,
                      "shcore CloneStream SEH in s->Release still released cloned (caught=%d rel=%ld)",
                      caught, (long)g_sh_cloned_rel);
                ras->lpVtbl->Release(ras);
            }
        }
    }

    /* 2. mfplat + mfsource: chained-SEH re-arming destructors (EventQueue, MediaType, ByteStreamWrapper) */
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary(mfplat)");
    if (mfp) {
        typedef HRESULT (WINAPI *mfstart_t)(ULONG, DWORD);
        typedef HRESULT (WINAPI *mfshut_t)(void);
        typedef HRESULT (WINAPI *mfeq_t)(void **);
        typedef HRESULT (WINAPI *mfmt_t)(void **);
        typedef HRESULT (WINAPI *mfbsw_t)(void *, void **);

        mfstart_t pMFStartup = (mfstart_t)GetProcAddress(mfp, "MFStartup");
        mfshut_t  pMFShutdown = (mfshut_t)GetProcAddress(mfp, "MFShutdown");
        mfeq_t    pMFCreateEventQueue = (mfeq_t)GetProcAddress(mfp, "MFCreateEventQueue");
        mfmt_t    pMFCreateMediaType = (mfmt_t)GetProcAddress(mfp, "MFCreateMediaType");
        mfbsw_t   pMFCreateBSW = (mfbsw_t)GetProcAddress(mfp, "MFCreateMFByteStreamWrapper");

        CHECK(pMFStartup && SUCCEEDED(pMFStartup(0x00020070, 0)), "MFStartup");

        /* EventQueue chained-SEH dtor test: queue 2 events, back event throws in Release(), front must still release */
        if (pMFCreateEventQueue) {
            IMFMediaEventQueue_min *eq = NULL;
            HRESULT hr = pMFCreateEventQueue((void **)&eq);
            CHECK(SUCCEEDED(hr) && eq != NULL, "MFCreateEventQueue hr=0x%lx", (unsigned long)hr);
            if (eq) {
                g_mf_rel1 = 0; g_mf_rel2 = 0;
                ThrowCom ev1 = { &g_tc_vtbl, 1, 0, &g_mf_rel1 };
                ThrowCom ev2 = { &g_tc_vtbl, 1, 1, &g_mf_rel2 }; /* popped first from back, throws! */
                eq->lpVtbl->QueueEvent(eq, &ev1);
                eq->lpVtbl->QueueEvent(eq, &ev2);
                int caught = 0;
                RUN_CATCH(caught, eq->lpVtbl->Release(eq));
                CHECK(caught == 1 && g_mf_rel2 == 1 && g_mf_rel1 == 1,
                      "EventQueue::destroy_cb chained-SEH drained all events (caught=%d r2=%ld r1=%ld)",
                      caught, (long)g_mf_rel2, (long)g_mf_rel1);
            }
        }

        /* MediaType create + release smoke */
        if (pMFCreateMediaType) {
            IUnknown *mt = NULL;
            CHECK(SUCCEEDED(pMFCreateMediaType((void **)&mt)) && mt != NULL, "MFCreateMediaType");
            if (mt) IUnknown_Release(mt);
        }

        /* ByteStreamWrapper chained-SEH dtor test: attrs_->Release() throws, stream_->Release() must still run */
        if (pMFCreateBSW) {
            g_bsw_vtbl = g_tc_vtbl;
            g_bsw_vtbl.QueryInterface = bsw_qi;
            g_mf_rel1 = 0; g_mf_rel2 = 0;
            g_bsw_attrs.lpVtbl = &g_tc_vtbl;
            g_bsw_attrs.refs = 1;
            g_bsw_attrs.throw_on_rel = 1;
            g_bsw_attrs.rel_counter = &g_mf_rel1;
            g_bsw_stream.lpVtbl = &g_bsw_vtbl;
            g_bsw_stream.refs = 1;
            g_bsw_stream.throw_on_rel = 0;
            g_bsw_stream.rel_counter = &g_mf_rel2;

            IUnknown *wrap = NULL;
            HRESULT hr = pMFCreateBSW(&g_bsw_stream, (void **)&wrap);
            CHECK(SUCCEEDED(hr) && wrap != NULL, "MFCreateMFByteStreamWrapper hr=0x%lx", (unsigned long)hr);
            if (wrap) {
                int caught = 0;
                RUN_CATCH(caught, IUnknown_Release(wrap));
                CHECK(caught == 1 && g_mf_rel1 == 1 && g_mf_rel2 == 1,
                      "ByteStreamWrapper::destroy_cb chained-SEH released stream after attrs SEH (caught=%d a=%ld s=%ld)",
                      caught, (long)g_mf_rel1, (long)g_mf_rel2);
            }
        }

        /* mfplay smoke */
        HMODULE mfplay = LoadLibraryA("mfplay.dll");
        if (mfplay) {
            typedef HRESULT (WINAPI *mfp_create_t)(LPCWSTR, BOOL, DWORD, void *, HWND, void **);
            mfp_create_t pCreate = (mfp_create_t)GetProcAddress(mfplay, "MFPCreateMediaPlayer");
            if (pCreate) {
                IUnknown *pl = NULL;
                HRESULT hr = pCreate(NULL, FALSE, 0, NULL, NULL, (void **)&pl);
                CHECK(SUCCEEDED(hr) && pl != NULL, "MFPCreateMediaPlayer smoke hr=0x%lx", (unsigned long)hr);
                if (pl) IUnknown_Release(pl);
            }
        }

        /* mfreadwrite (mfreader / mfwriter) smoke */
        HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
        if (mfrw) {
            typedef HRESULT (WINAPI *sr_bs_t)(void *, void *, void **);
            sr_bs_t pSR = (sr_bs_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream");
            if (pSR) {
                void *sr = NULL;
                HRESULT hr = pSR(NULL, NULL, &sr);
                CHECK(FAILED(hr), "MFCreateSourceReaderFromByteStream(NULL) fails cleanly");
            }
            typedef HRESULT (WINAPI *sw_url_t)(LPCWSTR, void *, void *, void **);
            sw_url_t pSW = (sw_url_t)GetProcAddress(mfrw, "MFCreateSinkWriterFromURL");
            if (pSW) {
                void *sw = NULL;
                HRESULT hr = pSW(NULL, NULL, NULL, &sw);
                CHECK(FAILED(hr), "MFCreateSinkWriterFromURL(NULL) fails cleanly");
            }
        }

        if (pMFShutdown) pMFShutdown();
    }

    /* 3. wmi Refresher smoke */
    static const GUID CLSID_WbemRefresher_t = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
    IUnknown *wref = NULL;
    HRESULT whr = CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&wref);
    CHECK(SUCCEEDED(whr) && wref != NULL, "CoCreateInstance(CLSID_WbemRefresher) hr=0x%lx", (unsigned long)whr);
    if (wref) IUnknown_Release(wref);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h49_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT chr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(chr), "CoInitializeEx hr=0x%lx", (unsigned long)chr);

    test_user32_prf07();
    test_winmm_prf07();
    test_file_prf07();
    test_ws2_prf07();
    test_p123_newmoniker_uni03();
    test_combase_com02_03();
    test_shcore_and_mf_seh();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0) {
        printf("TEST_H49_P1_PRF7_COM2_4_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H49_P1_PRF7_COM2_4_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
    return 1;
}
