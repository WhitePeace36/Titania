/*
 * Focused dual-arch regression test for Bug Hunt 90 P2+P3 Hot-Path Perf Batch 3:
 *   - H90-PRF-07 (ws2_32_ext): tt_WSAIoctl 0-spill sync fast paths (FIONBIO, FIONREAD,
 *     SIOCATMARK, SIO_BASE_HANDLE, SIO_BSP_HANDLE, SIO_GET_EXTENSION_FUNCTION_POINTER),
 *     error/precedence/ret-preservation parity, and overlapped slow path.
 *   - H90-PRF-09 (winmm_wave): tt_waveOutWrite & tt_waveInAddBuffer 0-spill fast paths,
 *     WaveRing inline capacity + >16 dynamic growth + reset/reuse, and error/probe parity.
 *   - H90-PRF-10 (user32_rawinput): GetRawInputDeviceList cached joystick ID list
 *     two-call polling & error parity + GetRawInputDeviceInfoW/A RIDI_DEVICENAME & RIDI_DEVICEINFO.
 *   - H90-PRF-12 (msvcrt_str): msvcrt & ucrtbase getenv / _wgetenv 0-spill fast paths,
 *     case-insensitive lookup, missing/deleted var, non-ASCII wide lookup.
 *   - H90-PRF-16 (sync): QueueUserAPC 0-spill TLS-pooled local fast path, FIFO ordering,
 *     error parity (invalid handle, ACCESS_DENIED, exited thread ERROR_GEN_FAILURE).
 *   - H90-PRF-17 (dcomp): cached TITANIA_DCOMP handling across repeated calls (on + off).
 *   - x64 XMM6-15 callee-saved register preservation across every fast and slow path.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <unknwn.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static xmm128_t g_xmm_s[10];
#define XMM_GUARD_BEGIN() load_xmm_canary(g_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(g_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* ---- H90-PRF-07: WSAIoctl ---- */
static void test_wsaioctl(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibrary ws2_32");
    if (!ws2) return;

    typedef int (WINAPI *pfn_WSAStartup)(WORD, LPWSADATA);
    typedef int (WINAPI *pfn_WSACleanup)(void);
    typedef int (WINAPI *pfn_WSAGetLastError)(void);
    typedef SOCKET (WINAPI *pfn_socket)(int, int, int);
    typedef int (WINAPI *pfn_bind)(SOCKET, const struct sockaddr *, int);
    typedef int (WINAPI *pfn_listen)(SOCKET, int);
    typedef int (WINAPI *pfn_getsockname)(SOCKET, struct sockaddr *, int *);
    typedef int (WINAPI *pfn_connect)(SOCKET, const struct sockaddr *, int);
    typedef SOCKET (WINAPI *pfn_accept)(SOCKET, struct sockaddr *, int *);
    typedef int (WINAPI *pfn_send)(SOCKET, const char *, int, int);
    typedef int (WINAPI *pfn_closesocket)(SOCKET);
    typedef int (WINAPI *pfn_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    typedef int (WINAPI *pfn_WSAEventSelect)(SOCKET, WSAEVENT, long);
    typedef WSAEVENT (WINAPI *pfn_WSACreateEvent)(void);
    typedef BOOL (WINAPI *pfn_WSACloseEvent)(WSAEVENT);

    pfn_WSAStartup fn_WSAStartup = (pfn_WSAStartup)GetProcAddress(ws2, "WSAStartup");
    pfn_WSACleanup fn_WSACleanup = (pfn_WSACleanup)GetProcAddress(ws2, "WSACleanup");
    pfn_WSAGetLastError fn_WSAGetLastError = (pfn_WSAGetLastError)GetProcAddress(ws2, "WSAGetLastError");
    pfn_socket fn_socket = (pfn_socket)GetProcAddress(ws2, "socket");
    pfn_bind fn_bind = (pfn_bind)GetProcAddress(ws2, "bind");
    pfn_listen fn_listen = (pfn_listen)GetProcAddress(ws2, "listen");
    pfn_getsockname fn_getsockname = (pfn_getsockname)GetProcAddress(ws2, "getsockname");
    pfn_connect fn_connect = (pfn_connect)GetProcAddress(ws2, "connect");
    pfn_accept fn_accept = (pfn_accept)GetProcAddress(ws2, "accept");
    pfn_send fn_send = (pfn_send)GetProcAddress(ws2, "send");
    pfn_closesocket fn_closesocket = (pfn_closesocket)GetProcAddress(ws2, "closesocket");
    pfn_WSAIoctl fn_WSAIoctl = (pfn_WSAIoctl)GetProcAddress(ws2, "WSAIoctl");
    pfn_WSAEventSelect fn_WSAEventSelect = (pfn_WSAEventSelect)GetProcAddress(ws2, "WSAEventSelect");
    pfn_WSACreateEvent fn_WSACreateEvent = (pfn_WSACreateEvent)GetProcAddress(ws2, "WSACreateEvent");
    pfn_WSACloseEvent fn_WSACloseEvent = (pfn_WSACloseEvent)GetProcAddress(ws2, "WSACloseEvent");

    WSADATA wd;
    CHECK(fn_WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET ls = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET cs = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET && cs != INVALID_SOCKET, "create tcp sockets");

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(fn_bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind loopback");
    int sal = sizeof(sa);
    CHECK(fn_getsockname(ls, (struct sockaddr *)&sa, &sal) == 0, "getsockname");
    CHECK(fn_listen(ls, 4) == 0, "listen");
    CHECK(fn_connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect");
    SOCKET as = fn_accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "accept");

    /* Precedence: invalid socket + NULL ret -> WSAENOTSOCK */
    {
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(INVALID_SOCKET, FIONREAD, NULL, 0, NULL, 0, NULL, NULL, NULL);
        XMM_GUARD_END("WSAIoctl invalid sock");
        CHECK(rc == SOCKET_ERROR && fn_WSAGetLastError() == WSAENOTSOCK, "invalid sock precedence");
    }

    /* Valid socket + NULL ret -> WSAEFAULT */
    {
        ULONG v = 0;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, FIONREAD, NULL, 0, &v, sizeof(v), NULL, NULL, NULL);
        XMM_GUARD_END("WSAIoctl null ret");
        CHECK(rc == SOCKET_ERROR && fn_WSAGetLastError() == WSAEFAULT, "null ret -> WSAEFAULT");
    }

    /* FIONBIO fast path: enable + disable + short inl preserves *ret */
    for (int i = 0; i < 4; i++) {
        ULONG nb = (i & 1) ? 0u : 1u;
        DWORD ret = 0x5555u;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, FIONBIO, &nb, sizeof(nb), NULL, 0, &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl FIONBIO");
        CHECK(rc == 0 && ret == 0 && fn_WSAGetLastError() == 0, "FIONBIO=%lu rc=%d ret=%lu", (unsigned long)nb, rc, (unsigned long)ret);
    }
    {
        ULONG nb = 1;
        DWORD ret = 0x1234u;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, FIONBIO, &nb, 2, NULL, 0, &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl FIONBIO short");
        CHECK(rc == SOCKET_ERROR && fn_WSAGetLastError() == WSAEFAULT && ret == 0x1234u, "FIONBIO short preserves *ret");
    }

    /* FIONREAD fast path: 0 then exact payload size after send */
    {
        ULONG avail = 999;
        DWORD ret = 0x7777u;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, FIONREAD, NULL, 0, &avail, sizeof(avail), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl FIONREAD 0");
        CHECK(rc == 0 && ret == 4 && avail == 0 && fn_WSAGetLastError() == 0, "FIONREAD empty avail=%lu", (unsigned long)avail);
    }
    const char payload[] = "h90-perf3-wsaioctl-data";
    CHECK(fn_send(cs, payload, (int)sizeof(payload), 0) == (int)sizeof(payload), "send payload");
    Sleep(15);
    {
        ULONG avail = 0;
        DWORD ret = 0;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, FIONREAD, NULL, 0, &avail, sizeof(avail), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl FIONREAD data");
        CHECK(rc == 0 && ret == 4 && avail == (ULONG)sizeof(payload), "FIONREAD data avail=%lu want=%lu", (unsigned long)avail, (unsigned long)sizeof(payload));
    }
    {
        ULONG avail = 0;
        DWORD ret = 0x2468u;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, FIONREAD, NULL, 0, &avail, 2, &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl FIONREAD short");
        CHECK(rc == SOCKET_ERROR && fn_WSAGetLastError() == WSAEFAULT && ret == 0x2468u, "FIONREAD short preserves *ret");
    }

    /* SIOCATMARK fast path */
    {
        ULONG atmark = 0;
        DWORD ret = 0;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, SIOCATMARK, NULL, 0, &atmark, sizeof(atmark), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl SIOCATMARK");
        CHECK(rc == 0 && ret == 4 && atmark == 1, "SIOCATMARK atmark=%lu ret=%lu", (unsigned long)atmark, (unsigned long)ret);
    }

    /* SIO_BASE_HANDLE (0x48000022) & SIO_BSP_HANDLE (0x4800001B) fast path + short out zeroes *ret */
    {
        SOCKET base = INVALID_SOCKET;
        DWORD ret = 0x9999u;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, 0x48000022u, NULL, 0, &base, sizeof(base), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl SIO_BASE_HANDLE");
        CHECK(rc == 0 && base == as && ret == sizeof(SOCKET), "SIO_BASE_HANDLE");

        base = INVALID_SOCKET;
        ret = 0x8888u;
        XMM_GUARD_BEGIN();
        rc = fn_WSAIoctl(as, 0x4800001Bu, NULL, 0, &base, sizeof(base), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl SIO_BSP_HANDLE");
        CHECK(rc == 0 && base == as && ret == sizeof(SOCKET), "SIO_BSP_HANDLE");

        ret = 0x4321u;
        XMM_GUARD_BEGIN();
        rc = fn_WSAIoctl(as, 0x48000022u, NULL, 0, &base, 2, &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl SIO_BASE_HANDLE short");
        CHECK(rc == SOCKET_ERROR && fn_WSAGetLastError() == WSAEFAULT && ret == 0, "SIO_BASE_HANDLE short zeroes *ret");
    }

    /* SIO_GET_EXTENSION_FUNCTION_POINTER (0xC8000006): known GUIDs + unknown GUID + short buf */
    {
        static const GUID guid_acceptex = { 0xb5367df1, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } };
        static const GUID guid_connectex = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } };
        static const GUID guid_unknown = { 0xdeadbeef, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        void *fn = NULL;
        DWORD ret = 0;
        XMM_GUARD_BEGIN();
        int rc = fn_WSAIoctl(as, 0xC8000006u, (void *)&guid_acceptex, sizeof(guid_acceptex), &fn, sizeof(fn), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl AcceptEx GUID");
        CHECK(rc == 0 && fn != NULL && ret == sizeof(void *), "AcceptEx lookup");

        void *fn2 = NULL;
        ret = 0;
        XMM_GUARD_BEGIN();
        rc = fn_WSAIoctl(as, 0xC8000006u, (void *)&guid_connectex, sizeof(guid_connectex), &fn2, sizeof(fn2), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl ConnectEx GUID");
        CHECK(rc == 0 && fn2 != NULL && fn2 != fn && ret == sizeof(void *), "ConnectEx lookup");

        ret = 0x5150u;
        XMM_GUARD_BEGIN();
        rc = fn_WSAIoctl(as, 0xC8000006u, (void *)&guid_unknown, sizeof(guid_unknown), &fn, sizeof(fn), &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl unknown GUID");
        CHECK(rc == SOCKET_ERROR && fn_WSAGetLastError() == WSAEINVAL && ret == 0x5150u, "unknown GUID preserves *ret");

        /* Slow path with OVERLAPPED != NULL still works and preserves XMM6-15 */
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = fn_WSACreateEvent();
        fn = NULL; ret = 0;
        XMM_GUARD_BEGIN();
        rc = fn_WSAIoctl(as, 0xC8000006u, (void *)&guid_acceptex, sizeof(guid_acceptex), &fn, sizeof(fn), &ret, &ov, NULL);
        XMM_GUARD_END("WSAIoctl overlapped slow");
        CHECK(rc == 0 && fn != NULL && ret == sizeof(void *), "overlapped ext fn slow path");

        /* WSAEventSelect + FIONBIO=0 -> WSAEINVAL and *ret=0 */
        CHECK(fn_WSAEventSelect(as, ov.hEvent, FD_READ) == 0, "WSAEventSelect");
        ULONG nb0 = 0;
        ret = 0x7777u;
        XMM_GUARD_BEGIN();
        rc = fn_WSAIoctl(as, FIONBIO, &nb0, sizeof(nb0), NULL, 0, &ret, NULL, NULL);
        XMM_GUARD_END("WSAIoctl FIONBIO=0 selected");
        CHECK(rc == SOCKET_ERROR && fn_WSAGetLastError() == WSAEINVAL && ret == 0, "FIONBIO=0 with WSAEventSelect -> WSAEINVAL, ret=0");

        fn_WSACloseEvent(ov.hEvent);
    }

    fn_closesocket(as);
    fn_closesocket(cs);
    fn_closesocket(ls);
    fn_WSACleanup();
}

/* ---- H90-PRF-09: waveOutWrite & waveInAddBuffer ---- */
static void test_winmm_wave(void)
{
    HMODULE wmm = LoadLibraryA("winmm.dll");
    CHECK(wmm != NULL, "LoadLibrary winmm");
    if (!wmm) return;

    typedef MMRESULT (WINAPI *pfn_waveOutOpen)(LPHWAVEOUT, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *pfn_waveOutClose)(HWAVEOUT);
    typedef MMRESULT (WINAPI *pfn_waveOutPrepareHeader)(HWAVEOUT, LPWAVEHDR, UINT);
    typedef MMRESULT (WINAPI *pfn_waveOutUnprepareHeader)(HWAVEOUT, LPWAVEHDR, UINT);
    typedef MMRESULT (WINAPI *pfn_waveOutWrite)(HWAVEOUT, LPWAVEHDR, UINT);
    typedef MMRESULT (WINAPI *pfn_waveOutPause)(HWAVEOUT);
    typedef MMRESULT (WINAPI *pfn_waveOutReset)(HWAVEOUT);
    typedef UINT (WINAPI *pfn_waveInGetNumDevs)(void);
    typedef MMRESULT (WINAPI *pfn_waveInAddBuffer)(HWAVEIN, LPWAVEHDR, UINT);

    pfn_waveOutOpen fn_open = (pfn_waveOutOpen)GetProcAddress(wmm, "waveOutOpen");
    pfn_waveOutClose fn_close = (pfn_waveOutClose)GetProcAddress(wmm, "waveOutClose");
    pfn_waveOutPrepareHeader fn_prep = (pfn_waveOutPrepareHeader)GetProcAddress(wmm, "waveOutPrepareHeader");
    pfn_waveOutUnprepareHeader fn_unprep = (pfn_waveOutUnprepareHeader)GetProcAddress(wmm, "waveOutUnprepareHeader");
    pfn_waveOutWrite fn_write = (pfn_waveOutWrite)GetProcAddress(wmm, "waveOutWrite");
    pfn_waveOutPause fn_pause = (pfn_waveOutPause)GetProcAddress(wmm, "waveOutPause");
    pfn_waveOutReset fn_reset = (pfn_waveOutReset)GetProcAddress(wmm, "waveOutReset");
    pfn_waveInGetNumDevs fn_in_num = (pfn_waveInGetNumDevs)GetProcAddress(wmm, "waveInGetNumDevs");
    pfn_waveInAddBuffer fn_in_add = (pfn_waveInAddBuffer)GetProcAddress(wmm, "waveInAddBuffer");

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 44100;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 44100 * 4;

    HWAVEOUT hwo = NULL;
    MMRESULT mr = fn_open(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen mr=%u", mr);
    if (mr == MMSYSERR_NOERROR && hwo) {
        CHECK(fn_pause(hwo) == MMSYSERR_NOERROR, "waveOutPause");

        /* Error parity checks under XMM guard */
        WAVEHDR bad;
        memset(&bad, 0, sizeof(bad));
        {
            XMM_GUARD_BEGIN();
            MMRESULT r1 = fn_write(hwo, NULL, sizeof(WAVEHDR));
            MMRESULT r2 = fn_write(hwo, &bad, sizeof(WAVEHDR) - 1);
            MMRESULT r3 = fn_write(hwo, &bad, sizeof(WAVEHDR));
            XMM_GUARD_END("waveOutWrite errors");
            CHECK(r1 == MMSYSERR_INVALPARAM, "waveOutWrite NULL hdr=%u", r1);
            CHECK(r2 == MMSYSERR_INVALPARAM, "waveOutWrite small sz=%u", r2);
            CHECK(r3 == WAVERR_UNPREPARED, "waveOutWrite unprepared=%u", r3);
        }

        /* Invalid handle + prepared header */
        static char pcm[24][256];
        WAVEHDR hdrs[24];
        memset(hdrs, 0, sizeof(hdrs));
        for (int i = 0; i < 24; i++) {
            hdrs[i].lpData = pcm[i];
            hdrs[i].dwBufferLength = sizeof(pcm[i]);
            CHECK(fn_prep(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "prep %d", i);
        }
        {
            XMM_GUARD_BEGIN();
            MMRESULT r_inv = fn_write((HWAVEOUT)(ULONG_PTR)0x123456, &hdrs[0], sizeof(WAVEHDR));
            XMM_GUARD_END("waveOutWrite invalid handle");
            CHECK(r_inv == MMSYSERR_INVALHANDLE, "waveOutWrite invalid handle=%u", r_inv);
        }

        /* Unmapped lpData -> MMSYSERR_INVALPARAM */
        {
            WAVEHDR bad_data;
            memset(&bad_data, 0, sizeof(bad_data));
            bad_data.lpData = (LPSTR)(ULONG_PTR)0x10000;
            bad_data.dwBufferLength = 64;
            CHECK(fn_prep(hwo, &bad_data, sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "prep bad_data");
            XMM_GUARD_BEGIN();
            MMRESULT r_bd = fn_write(hwo, &bad_data, sizeof(WAVEHDR));
            XMM_GUARD_END("waveOutWrite bad lpData");
            CHECK(r_bd == MMSYSERR_INVALPARAM, "waveOutWrite bad lpData=%u", r_bd);
            CHECK(fn_unprep(hwo, &bad_data, sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "unprep bad_data");
        }

        /* Queue 24 headers (> WaveRing::INLINE_CAP=16) to exercise inline + grow_slow */
        for (int i = 0; i < 24; i++) {
            XMM_GUARD_BEGIN();
            MMRESULT rw = fn_write(hwo, &hdrs[i], sizeof(WAVEHDR));
            XMM_GUARD_END("waveOutWrite queued");
            CHECK(rw == MMSYSERR_NOERROR, "waveOutWrite[%d]=%u", i, rw);
            CHECK((hdrs[i].dwFlags & WHDR_INQUEUE) != 0, "hdr[%d] INQUEUE", i);
        }
        /* Re-submitting in-queue header -> WAVERR_STILLPLAYING */
        {
            XMM_GUARD_BEGIN();
            MMRESULT rd = fn_write(hwo, &hdrs[0], sizeof(WAVEHDR));
            XMM_GUARD_END("waveOutWrite duplicate");
            CHECK(rd == WAVERR_STILLPLAYING, "waveOutWrite dup=%u", rd);
        }

        /* Reset drains all 24 headers cleanly */
        CHECK(fn_reset(hwo) == MMSYSERR_NOERROR, "waveOutReset");
        for (int i = 0; i < 24; i++) {
            CHECK((hdrs[i].dwFlags & (WHDR_DONE | WHDR_INQUEUE)) == WHDR_DONE, "hdr[%d] DONE after reset flags=%#lx", i, (unsigned long)hdrs[i].dwFlags);
        }

        /* Reuse ring after reset */
        CHECK(fn_pause(hwo) == MMSYSERR_NOERROR, "waveOutPause 2");
        {
            XMM_GUARD_BEGIN();
            MMRESULT rw2 = fn_write(hwo, &hdrs[0], sizeof(WAVEHDR));
            XMM_GUARD_END("waveOutWrite after reset");
            CHECK(rw2 == MMSYSERR_NOERROR, "waveOutWrite after reset=%u", rw2);
        }
        CHECK(fn_reset(hwo) == MMSYSERR_NOERROR, "waveOutReset 2");
        for (int i = 0; i < 24; i++) {
            CHECK(fn_unprep(hwo, &hdrs[i], sizeof(WAVEHDR)) == MMSYSERR_NOERROR, "unprep %d", i);
        }
        CHECK(fn_close(hwo) == MMSYSERR_NOERROR, "waveOutClose");
    }

    /* waveInAddBuffer error/probe parity + XMM6-15 preservation */
    {
        WAVEHDR inh;
        memset(&inh, 0, sizeof(inh));
        XMM_GUARD_BEGIN();
        MMRESULT r1 = fn_in_add(NULL, NULL, sizeof(WAVEHDR));
        MMRESULT r2 = fn_in_add(NULL, &inh, sizeof(WAVEHDR));
        inh.dwFlags = WHDR_PREPARED;
        MMRESULT r3 = fn_in_add((HWAVEIN)(ULONG_PTR)0x234567, &inh, sizeof(WAVEHDR));
        XMM_GUARD_END("waveInAddBuffer errors");
        CHECK(r1 == MMSYSERR_INVALPARAM, "waveInAddBuffer NULL=%u", r1);
        CHECK(r2 == WAVERR_UNPREPARED, "waveInAddBuffer unprep=%u", r2);
        CHECK(r3 == MMSYSERR_INVALHANDLE, "waveInAddBuffer invhandle=%u", r3);
        (void)fn_in_num();
    }
}

/* ---- H90-PRF-10: GetRawInputDeviceList & GetRawInputDeviceInfo ---- */
static void test_rawinput(void)
{
    UINT num = 0;
    SetLastError(0);
    {
        XMM_GUARD_BEGIN();
        UINT r_bad_sz = GetRawInputDeviceList(NULL, &num, sizeof(RAWINPUTDEVICELIST) - 1);
        XMM_GUARD_END("GetRawInputDeviceList bad sz");
        CHECK(r_bad_sz == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "bad cbSize");
    }
    SetLastError(0);
    {
        XMM_GUARD_BEGIN();
        UINT r_null = GetRawInputDeviceList(NULL, NULL, sizeof(RAWINPUTDEVICELIST));
        XMM_GUARD_END("GetRawInputDeviceList null n");
        CHECK(r_null == (UINT)-1 && GetLastError() == ERROR_NOACCESS, "null n");
    }

    /* Two-call steady-state polling loop (hits cached joystick ID list, 0 allocs) */
    RAWINPUTDEVICELIST list[64];
    UINT total = 0;
    for (int iter = 0; iter < 32; iter++) {
        UINT n = 0;
        XMM_GUARD_BEGIN();
        UINT rc1 = GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST));
        XMM_GUARD_END("GetRawInputDeviceList query");
        CHECK(rc1 == 0 && n >= 2, "query iter=%d rc=%u n=%u", iter, rc1, n);

        UINT cap = n < 64 ? n : 64;
        XMM_GUARD_BEGIN();
        UINT rc2 = GetRawInputDeviceList(list, &cap, sizeof(RAWINPUTDEVICELIST));
        XMM_GUARD_END("GetRawInputDeviceList fill");
        CHECK(rc2 == n, "fill iter=%d rc=%u want=%u", iter, rc2, n);
        total = rc2;
    }

    /* Insufficient buffer reports needed count and ERROR_INSUFFICIENT_BUFFER */
    {
        UINT small = 1;
        SetLastError(0);
        XMM_GUARD_BEGIN();
        UINT rc = GetRawInputDeviceList(list, &small, sizeof(RAWINPUTDEVICELIST));
        XMM_GUARD_END("GetRawInputDeviceList small");
        CHECK(rc == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small == total,
              "small buf rc=%u gle=%lu small=%u total=%u", rc, (unsigned long)GetLastError(), small, total);
    }

    int saw_mouse = 0, saw_kbd = 0;
    for (UINT i = 0; i < total && i < 64; i++) {
        if (list[i].dwType == RIM_TYPEMOUSE) saw_mouse++;
        if (list[i].dwType == RIM_TYPEKEYBOARD) saw_kbd++;

        UINT wlen = 0;
        XMM_GUARD_BEGIN();
        UINT rq = GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, NULL, &wlen);
        XMM_GUARD_END("GetRawInputDeviceInfoW name size");
        CHECK(rq == 0 && wlen > 4 && wlen < 256, "RIDI_DEVICENAME W size dev=%p rq=%u wlen=%u", list[i].hDevice, rq, wlen);

        WCHAR wname[256];
        UINT capw = 256;
        XMM_GUARD_BEGIN();
        UINT rf = GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, wname, &capw);
        XMM_GUARD_END("GetRawInputDeviceInfoW name fill");
        CHECK(rf == wlen && wname[0] == L'\\' && wname[1] == L'\\', "RIDI_DEVICENAME W fill");

        char aname[256];
        UINT capa = 256;
        XMM_GUARD_BEGIN();
        UINT rfa = GetRawInputDeviceInfoA(list[i].hDevice, RIDI_DEVICENAME, aname, &capa);
        XMM_GUARD_END("GetRawInputDeviceInfoA name fill");
        CHECK(rfa == wlen && aname[0] == '\\' && aname[1] == '\\', "RIDI_DEVICENAME A fill");

        RID_DEVICE_INFO info;
        memset(&info, 0, sizeof(info));
        info.cbSize = sizeof(info);
        UINT isz = sizeof(info);
        XMM_GUARD_BEGIN();
        UINT ri = GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICEINFO, &info, &isz);
        XMM_GUARD_END("GetRawInputDeviceInfoW info");
        CHECK(ri == sizeof(info) && info.dwType == list[i].dwType, "RIDI_DEVICEINFO type match");
    }
    CHECK(saw_mouse == 1 && saw_kbd == 1, "saw mouse=%d kbd=%d", saw_mouse, saw_kbd);

    /* Invalid device handle */
    {
        UINT sz = 64;
        WCHAR buf[64];
        SetLastError(0);
        XMM_GUARD_BEGIN();
        UINT rinv = GetRawInputDeviceInfoW((HANDLE)(ULONG_PTR)0x99999, RIDI_DEVICENAME, buf, &sz);
        XMM_GUARD_END("GetRawInputDeviceInfoW invalid");
        CHECK(rinv == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE, "invalid raw dev");
    }
}

/* ---- H90-PRF-12: msvcrt & ucrtbase getenv / _wgetenv ---- */
static void test_crt_getenv(void)
{
    typedef char *(__cdecl *pfn_getenv)(const char *);
    typedef WCHAR *(__cdecl *pfn_wgetenv)(const WCHAR *);
    typedef int (__cdecl *pfn_putenv)(const char *);
    typedef int (__cdecl *pfn_wputenv)(const WCHAR *);

    const char *dlls[2] = { "msvcrt.dll", "ucrtbase.dll" };
    for (int d = 0; d < 2; d++) {
        HMODULE m = LoadLibraryA(dlls[d]);
        CHECK(m != NULL, "LoadLibrary %s", dlls[d]);
        if (!m) continue;
        pfn_getenv fn_g = (pfn_getenv)GetProcAddress(m, "getenv");
        pfn_wgetenv fn_wg = (pfn_wgetenv)GetProcAddress(m, "_wgetenv");
        pfn_putenv fn_p = (pfn_putenv)GetProcAddress(m, "_putenv");
        pfn_wputenv fn_wp = (pfn_wputenv)GetProcAddress(m, "_wputenv");
        CHECK(fn_g && fn_wg && fn_p && fn_wp, "resolved env fns in %s", dlls[d]);
        if (!fn_g || !fn_wg || !fn_p || !fn_wp) continue;

        CHECK(fn_p("H90_PERF3_ENV=val_1440_ok") == 0, "%s _putenv", dlls[d]);
        CHECK(fn_wp(L"H90_PERF3_WENV=wval_1440_ok") == 0, "%s _wputenv", dlls[d]);

        for (int i = 0; i < 8; i++) {
            XMM_GUARD_BEGIN();
            char *v1 = fn_g("H90_PERF3_ENV");
            char *v2 = fn_g("h90_perf3_env");
            char *v3 = fn_g("H90_PERF3_MISSING_VAR_XYZ");
            WCHAR *w1 = fn_wg(L"H90_PERF3_WENV");
            WCHAR *w2 = fn_wg(L"h90_perf3_wenv");
            WCHAR *w3 = fn_wg(L"H90_PERF3_MISSING_WVAR_XYZ");
            XMM_GUARD_END("getenv/_wgetenv fast");
            CHECK(v1 && strcmp(v1, "val_1440_ok") == 0, "%s getenv exact", dlls[d]);
            CHECK(v2 && strcmp(v2, "val_1440_ok") == 0, "%s getenv case-insensitive", dlls[d]);
            CHECK(v3 == NULL, "%s getenv missing", dlls[d]);
            CHECK(w1 && wcscmp(w1, L"wval_1440_ok") == 0, "%s _wgetenv exact", dlls[d]);
            CHECK(w2 && wcscmp(w2, L"wval_1440_ok") == 0, "%s _wgetenv case-insensitive", dlls[d]);
            CHECK(w3 == NULL, "%s _wgetenv missing", dlls[d]);
        }

        /* Non-ASCII wide lookup exercises env_up_nonascii_ms cold path */
        {
            const WCHAR na_set[] = { L'H', L'9', L'0', L'_', 0x00C4, L'=', L'o', L'k', 0 };
            const WCHAR na_get[] = { L'h', L'9', L'0', L'_', 0x00E4, 0 };
            CHECK(fn_wp(na_set) == 0, "%s _wputenv non-ascii", dlls[d]);
            XMM_GUARD_BEGIN();
            WCHAR *wn = fn_wg(na_get);
            XMM_GUARD_END("_wgetenv non-ascii");
            CHECK(wn && wcscmp(wn, L"ok") == 0, "%s _wgetenv non-ascii casefold", dlls[d]);
        }

        /* Delete & verify NULL */
        CHECK(fn_p("H90_PERF3_ENV=") == 0, "%s _putenv delete", dlls[d]);
        XMM_GUARD_BEGIN();
        char *vd = fn_g("H90_PERF3_ENV");
        XMM_GUARD_END("getenv after delete");
        CHECK(vd == NULL, "%s getenv deleted", dlls[d]);
    }
}

/* ---- H90-PRF-16: QueueUserAPC ---- */
static LONG g_apc_log[64];
static LONG g_apc_cnt = 0;
static void CALLBACK apc_cb(ULONG_PTR arg)
{
    LONG idx = InterlockedIncrement(&g_apc_cnt) - 1;
    if (idx >= 0 && idx < 64) g_apc_log[idx] = (LONG)arg;
}
static DWORD WINAPI noop_thread(LPVOID p) { (void)p; return 0; }

static void test_queue_user_apc(void)
{
    HANDLE cur = GetCurrentThread();
    /* Wave 1 (cold TLS pool -> apc_alloc_slow_ms) + Wave 2 (hot TLS pool) */
    for (int wave = 0; wave < 2; wave++) {
        g_apc_cnt = 0;
        memset(g_apc_log, 0, sizeof(g_apc_log));
        for (int i = 0; i < 32; i++) {
            XMM_GUARD_BEGIN();
            DWORD r = QueueUserAPC(apc_cb, cur, (ULONG_PTR)(wave * 100 + i + 1));
            XMM_GUARD_END("QueueUserAPC self");
            CHECK(r != 0, "QueueUserAPC wave=%d i=%d", wave, i);
        }
        DWORD sr = SleepEx(0, TRUE);
        CHECK(sr == WAIT_IO_COMPLETION && g_apc_cnt == 32, "SleepEx drain wave=%d sr=%lu cnt=%ld", wave, (unsigned long)sr, (long)g_apc_cnt);
        for (int i = 0; i < 32; i++) {
            CHECK(g_apc_log[i] == wave * 100 + i + 1, "APC FIFO wave=%d i=%d got=%ld", wave, i, (long)g_apc_log[i]);
        }
    }

    /* Real handle with THREAD_SET_CONTEXT */
    HANDLE h_ok = OpenThread(THREAD_SET_CONTEXT, FALSE, GetCurrentThreadId());
    CHECK(h_ok != NULL, "OpenThread THREAD_SET_CONTEXT");
    if (h_ok) {
        g_apc_cnt = 0;
        XMM_GUARD_BEGIN();
        DWORD r = QueueUserAPC(apc_cb, h_ok, 777);
        XMM_GUARD_END("QueueUserAPC real handle");
        CHECK(r != 0, "QueueUserAPC real handle");
        CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && g_apc_cnt == 1 && g_apc_log[0] == 777, "real handle APC ran");
        CloseHandle(h_ok);
    }

    /* Handle without THREAD_SET_CONTEXT -> ERROR_ACCESS_DENIED */
    HANDLE h_ro = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(h_ro != NULL, "OpenThread limited");
    if (h_ro) {
        SetLastError(0);
        XMM_GUARD_BEGIN();
        DWORD r = QueueUserAPC(apc_cb, h_ro, 1);
        XMM_GUARD_END("QueueUserAPC access denied");
        CHECK(r == 0 && GetLastError() == ERROR_ACCESS_DENIED, "ACCESS_DENIED");
        CloseHandle(h_ro);
    }

    /* Invalid handle -> ERROR_INVALID_HANDLE */
    {
        SetLastError(0);
        XMM_GUARD_BEGIN();
        DWORD r = QueueUserAPC(apc_cb, (HANDLE)(ULONG_PTR)0xbad00, 1);
        XMM_GUARD_END("QueueUserAPC invalid handle");
        CHECK(r == 0 && GetLastError() == ERROR_INVALID_HANDLE, "INVALID_HANDLE");
    }

    /* Exited thread -> ERROR_GEN_FAILURE (31) */
    HANDLE ht = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
    CHECK(ht != NULL, "CreateThread noop");
    if (ht) {
        CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "wait noop");
        SetLastError(0);
        XMM_GUARD_BEGIN();
        DWORD r = QueueUserAPC(apc_cb, ht, 1);
        XMM_GUARD_END("QueueUserAPC exited thread");
        CHECK(r == 0 && GetLastError() == ERROR_GEN_FAILURE, "exited thread gle=%lu", (unsigned long)GetLastError());
        CloseHandle(ht);
    }
}

/* ---- H90-PRF-17: dcomp cached TITANIA_DCOMP ---- */
static void test_dcomp(int expect_off)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibrary dcomp");
    if (!dc) return;

    typedef HRESULT (WINAPI *pfn_DCompCreateDevice)(IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_DCompCreateSurfaceHandle)(DWORD, SECURITY_ATTRIBUTES *, HANDLE *);
    pfn_DCompCreateDevice fn_dev = (pfn_DCompCreateDevice)GetProcAddress(dc, "DCompositionCreateDevice");
    pfn_DCompCreateSurfaceHandle fn_surf = (pfn_DCompCreateSurfaceHandle)GetProcAddress(dc, "DCompositionCreateSurfaceHandle");
    CHECK(fn_dev != NULL && fn_surf != NULL, "resolved dcomp exports");
    if (!fn_dev || !fn_surf) return;

    /* IID_IDCompositionDevice = {C37EA93A-E7AA-450D-B16F-9746CB0407F3} */
    static const GUID iid_dcomp = { 0xC37EA93A, 0xE7AA, 0x450D, { 0xB1, 0x6F, 0x97, 0x46, 0xCB, 0x04, 0x07, 0xF3 } };
    for (int i = 0; i < 4; i++) {
        void *obj = NULL;
        HRESULT hr = fn_dev(NULL, &iid_dcomp, &obj);
        if (expect_off) {
            CHECK(hr == E_NOTIMPL && obj == NULL, "dcomp off iter=%d hr=%#lx", i, (unsigned long)hr);
        } else {
            CHECK(hr == S_OK && obj != NULL, "dcomp on iter=%d hr=%#lx", i, (unsigned long)hr);
            if (obj) {
                IUnknown *unk = (IUnknown *)obj;
                unk->lpVtbl->Release(unk);
            }
        }
        HANDLE sh = NULL;
        HRESULT shr = fn_surf(0x0001u | 0x0002u, NULL, &sh);
        CHECK(shr == S_OK && sh != NULL, "DCompositionCreateSurfaceHandle iter=%d hr=%#lx", i, (unsigned long)shr);
        if (sh) CloseHandle(sh);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "dcomp_off") == 0) {
        test_dcomp(1);
        if (g_fails == 0) {
            printf("TEST_H90_P1_PERF3_1440 DCOMP_OFF OK (%ld checks)\n", (long)g_checks);
            return 0;
        }
        printf("TEST_H90_P1_PERF3_1440 DCOMP_OFF FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
        return 1;
    }

    test_wsaioctl();
    test_winmm_wave();
    test_rawinput();
    test_crt_getenv();
    test_queue_user_apc();
    test_dcomp(0);

    if (g_fails == 0) {
        printf("TEST_H90_P1_PERF3_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    printf("TEST_H90_P1_PERF3_1440 FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
    return 1;
}
