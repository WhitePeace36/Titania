/*
 * Phase 7 Wave 7.2 Part 2: Differential Multi-Stage Stateful Sequence Fuzzer
 * (Secondary High-Impact Subsystems — self-contained, dual-arch x86_64/i386 & Win11 native)
 *
 * Pools:
 *   0 (winhttp) : WinHTTP (sync + async status callbacks + close-inside-callback) & WinINet
 *                 against an in-process loopback HTTP/1.1 server thread.
 *   1 (advapi)  : Registry (keys/values/enum/delete-tree/async notify), SCM, Security/SDDL/ACL/
 *                 Tokens/AccessCheck, BCrypt (hash/dup/AES), NCrypt (KSP keys), Crypt32 (memory
 *                 stores/certs/dup/free/close), DPAPI (CryptProtectData/UnprotectData),
 *                 Schannel (AcquireCredentialsHandle), WinTrust (WinVerifyTrust).
 *   2 (gdi)     : GDI32 (DC/Bitmap/Pen/Brush/Rgn/Font, DeleteObject while selected, SaveDC/RestoreDC,
 *                 BitBlt, CombineRgn), Direct2D (Factory/PathGeometry/Sink/WIC RenderTarget),
 *                 DirectWrite (Factory/TextFormat/TextLayout/HitTest), ComCtl32 (ImageList/
 *                 ListView/TreeView/Tab/Toolbar), Shell32 (KnownFolder/PIDL/IShellItem/SHFileOp).
 *   3 (media)   : Media Foundation (Attributes/MediaType/Sample/Buffer/Topology/SourceResolver),
 *                 DirectShow (FilterGraph/BaseFilter/MediaControl), WASAPI (IMMDeviceEnumerator/
 *                 IMMDevice/IAudioClient/IAudioClient3/ISpatialAudioClient + IMMNotificationClient
 *                 register/unregister churn), DirectInput8, XInput, HID (HidD_* / HidP_*).
 *
 * CLI:
 *   --seed <N>       Run single seed N (or starting seed if --seeds > 1)
 *   --seeds <K>      Number of seeds per pool (default 32; --heavy sets 200)
 *   --steps <M>      Fixed step count per seed (default deterministic PRNG in [15, 50])
 *   --pool <name|id> Run only one pool (0|winhttp, 1|advapi, 2|gdi, 3|media)
 *   --heavy          Run 200 seeds per pool
 *   --diff-log       Emit canonical normalized (seed, step, op, ret, gle, state) lines
 *   --verbose        Print per-seed progress
 */
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#define COBJMACROS
#define INITGUID
#define SECURITY_WIN32
#define DIRECTINPUT_VERSION 0x0800

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <sddl.h>
#include <schannel.h>
#include <sspi.h>
#include <wintrust.h>
#include <softpub.h>
#include <commctrl.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <shellapi.h>
#include <wincodec.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <strmif.h>
#include <control.h>
#include <uuids.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <spatialaudioclient.h>
#include <dinput.h>
#include <xinput.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <d2d1.h>
#include <dwrite.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>

/* =========================================================================
 * Global configuration, assertions & deterministic xorshift64* PRNG
 * ========================================================================= */
static int g_fails = 0;
static int g_diff_log = 0;
static int g_verbose = 0;
static int g_fixed_steps = 0;
static int g_seeds_per_pool = 32;
static int g_pool_filter = -1;
static uint64_t g_base_seed = 1;
static unsigned long g_total_steps = 0;

static void fail_msg(int line, const char *fmt, ...)
{
    va_list ap;
    g_fails++;
    printf("FAIL line %d: ", line);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

#define CHECK(cond, ...) do { if (!(cond)) fail_msg(__LINE__, __VA_ARGS__); } while (0)

typedef struct Rng {
    uint64_t s;
} Rng;

static void rng_init(Rng *r, uint64_t seed)
{
    /* SplitMix64 avalanche so adjacent seeds 1, 2, 3 diverge immediately */
    uint64_t z = seed + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z = z ^ (z >> 31);
    r->s = z ? z : 0x2545f4914f6cdd1dULL;
}

static uint64_t rng_next(Rng *r)
{
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545f4914f6cdd1dULL;
}

static uint32_t rng_u32(Rng *r, uint32_t bound)
{
    return bound ? (uint32_t)(rng_next(r) % bound) : 0;
}

/* 80% of the time pick a live non-NULL slot so multi-stage chains run deep;
 * 20% pick any slot (including NULL) to keep fuzzing invalid/NULL handle paths. */
static int pick_live_slot(const void *base, size_t elem_sz, int n, Rng *rng)
{
    if (rng_u32(rng, 5) != 0) {
        int live[8], cnt = 0;
        const unsigned char *p = (const unsigned char *)base;
        for (int i = 0; i < n && i < 8; i++) {
            int nz = 0;
            for (size_t b = 0; b < elem_sz; b++) if (p[(size_t)i * elem_sz + b]) { nz = 1; break; }
            if (nz) live[cnt++] = i;
        }
        if (cnt > 0) return live[rng_u32(rng, (uint32_t)cnt)];
    }
    return (int)rng_u32(rng, (uint32_t)n);
}

/* 75% of the time pick an empty slot when creating so pools fill with live objects. */
static int pick_free_slot(const void *base, size_t elem_sz, int n, Rng *rng)
{
    if (rng_u32(rng, 4) != 0) {
        int empty[8], cnt = 0;
        const unsigned char *p = (const unsigned char *)base;
        for (int i = 0; i < n && i < 8; i++) {
            int nz = 0;
            for (size_t b = 0; b < elem_sz; b++) if (p[(size_t)i * elem_sz + b]) { nz = 1; break; }
            if (!nz) empty[cnt++] = i;
        }
        if (cnt > 0) return empty[rng_u32(rng, (uint32_t)cnt)];
    }
    return (int)rng_u32(rng, (uint32_t)n);
}

#define PICK_LIVE(arr, n, rng) pick_live_slot((arr), sizeof((arr)[0]), (n), (rng))
#define PICK_FREE(arr, n, rng) pick_free_slot((arr), sizeof((arr)[0]), (n), (rng))

static int seed_steps(Rng *r)
{
    if (g_fixed_steps > 0) return g_fixed_steps;
    return 15 + (int)rng_u32(r, 36); /* [15, 50] */
}

static void diff_emit(const char *pool, uint64_t seed, int step, const char *op,
                      long ret, unsigned long gle, unsigned long state)
{
    g_total_steps++;
    if (!g_diff_log) return;
    printf("DIFF seed=%lu pool=%s step=%d op=%s ret=%ld gle=%lu state=%08lx\n",
           (unsigned long)seed, pool, step, op, ret, gle, state);
    fflush(stdout);
}

static void diff_emit_hr(const char *pool, uint64_t seed, int step, const char *op,
                         HRESULT hr, unsigned long state)
{
    /* Normalize HRESULT to signed 32-bit long and gle=0 for cross-arch parity */
    diff_emit(pool, seed, step, op, (long)(int32_t)hr, 0UL, state);
}

/* =========================================================================
 * Self-contained X.509 v3 self-signed test certificate (DER, 835 bytes)
 * ========================================================================= */
static const BYTE k_test_cert_der[835] = {
    0x30,0x82,0x03,0x3f,0x30,0x82,0x02,0x27,0xa0,0x03,0x02,0x01,0x02,0x02,0x01,0x01,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,
    0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x30,0x40,0x31,0x0b,0x30,0x09,0x06,0x03,0x55,0x04,0x06,0x13,0x02,0x44,0x45,0x31,0x15,
    0x30,0x13,0x06,0x03,0x55,0x04,0x0a,0x0c,0x0c,0x54,0x69,0x74,0x61,0x6e,0x69,0x61,0x20,0x54,0x65,0x73,0x74,0x31,0x1a,0x30,
    0x18,0x06,0x03,0x55,0x04,0x03,0x0c,0x11,0x54,0x69,0x74,0x61,0x6e,0x69,0x61,0x20,0x54,0x65,0x73,0x74,0x20,0x52,0x6f,0x6f,
    0x74,0x30,0x20,0x17,0x0d,0x32,0x36,0x31,0x31,0x33,0x30,0x31,0x37,0x33,0x31,0x35,0x36,0x5a,0x18,0x0f,0x32,0x31,0x32,0x36,
    0x31,0x31,0x30,0x36,0x31,0x37,0x33,0x31,0x35,0x36,0x5a,0x30,0x40,0x31,0x0b,0x30,0x09,0x06,0x03,0x55,0x04,0x06,0x13,0x02,
    0x44,0x45,0x31,0x15,0x30,0x13,0x06,0x03,0x55,0x04,0x0a,0x0c,0x0c,0x54,0x69,0x74,0x61,0x6e,0x69,0x61,0x20,0x54,0x65,0x73,
    0x74,0x31,0x1a,0x30,0x18,0x06,0x03,0x55,0x04,0x03,0x0c,0x11,0x54,0x69,0x74,0x61,0x6e,0x69,0x61,0x20,0x54,0x65,0x73,0x74,
    0x20,0x52,0x6f,0x6f,0x74,0x30,0x82,0x01,0x22,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,
    0x03,0x82,0x01,0x0f,0x00,0x30,0x82,0x01,0x0a,0x02,0x82,0x01,0x01,0x00,0xdb,0x38,0x9e,0xa7,0xc0,0x02,0x13,0x0e,0xbb,0x12,
    0x83,0xd4,0xda,0x59,0xd4,0xf7,0x92,0x4b,0x83,0xa2,0xc2,0xa1,0x44,0x06,0xf1,0x9b,0x66,0x45,0x69,0x55,0x5f,0x74,0xc9,0x04,
    0x17,0x3b,0xd8,0x42,0x8a,0x46,0x2c,0xa2,0x7f,0x7c,0xb4,0x5b,0x75,0x56,0xac,0xac,0xd7,0x1e,0x0f,0x12,0x08,0x25,0xef,0x56,
    0xe9,0x95,0x07,0xaa,0xc6,0x72,0xd2,0x67,0xb8,0xe6,0x4f,0x1a,0xb0,0x34,0x9a,0x6b,0x5d,0x8d,0xf3,0x47,0x37,0xfc,0x04,0x5e,
    0x27,0xbf,0x57,0xdc,0xdb,0xcf,0x4c,0xc2,0x63,0x5a,0xe2,0xc0,0x81,0xe7,0xc3,0x89,0x6d,0x47,0x0b,0xc6,0x11,0x70,0x70,0xbf,
    0x6f,0x53,0x9c,0xc5,0x80,0xd5,0x90,0x87,0x18,0x5a,0x0d,0x24,0xf8,0x2c,0xc0,0x26,0xcb,0xd2,0xdf,0x93,0x4b,0xf5,0x8c,0x65,
    0x92,0xce,0x36,0x54,0xc9,0xce,0x8d,0x30,0x0a,0xb9,0x60,0x6f,0x4f,0x38,0x55,0x24,0x82,0x67,0x38,0x7f,0xdf,0xfe,0xf6,0xe1,
    0x04,0xfb,0xff,0x74,0xbc,0x6d,0xa2,0xf3,0x38,0x7a,0xe3,0xfd,0x9b,0xa6,0xee,0x8d,0x67,0x45,0xd5,0x0f,0x3c,0x3f,0x56,0x92,
    0xbb,0x7e,0xdd,0xf0,0x84,0x31,0x54,0xaa,0x2d,0x66,0x8b,0x1c,0x86,0x3f,0x4d,0x6e,0x5c,0x8e,0xfd,0x34,0x6c,0xa4,0x5f,0x4e,
    0x0e,0x63,0x2e,0xb4,0x77,0x79,0x2c,0xf0,0xe9,0x5f,0x42,0xb4,0xfc,0xa1,0xbb,0x46,0x5e,0xd8,0x4f,0xb4,0xbd,0xe7,0xe1,0x6d,
    0x4c,0x95,0x13,0x41,0x4d,0x34,0xe9,0x8e,0xeb,0x0c,0x81,0x13,0x4e,0x45,0x7c,0x9c,0x59,0x32,0x9f,0x6d,0xb9,0x5b,0xb4,0x70,
    0xa4,0x36,0x9e,0x14,0xbe,0xbb,0x02,0x03,0x01,0x00,0x01,0xa3,0x42,0x30,0x40,0x30,0x0f,0x06,0x03,0x55,0x1d,0x13,0x01,0x01,
    0xff,0x04,0x05,0x30,0x03,0x01,0x01,0xff,0x30,0x0e,0x06,0x03,0x55,0x1d,0x0f,0x01,0x01,0xff,0x04,0x04,0x03,0x02,0x01,0x06,
    0x30,0x1d,0x06,0x03,0x55,0x1d,0x0e,0x04,0x16,0x04,0x14,0x77,0x5e,0x42,0x57,0xab,0x58,0xe4,0x0c,0x5d,0xf8,0x4c,0xe5,0xcd,
    0x8d,0xf4,0x71,0x08,0x58,0xf2,0x6e,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x03,0x82,
    0x01,0x01,0x00,0x57,0x20,0x4f,0xbd,0x0e,0xec,0x4f,0x22,0x95,0x04,0x39,0x64,0xd9,0x1f,0xe4,0x41,0x58,0x82,0x13,0xaf,0x35,
    0x48,0xab,0x44,0x05,0xe5,0x37,0xe5,0xea,0x9e,0x1e,0xaa,0x96,0xda,0xf9,0x05,0x9e,0x69,0xd2,0x25,0x7e,0xaf,0x5d,0xd4,0xfb,
    0xcc,0xb0,0x47,0x8c,0x8d,0xb4,0x52,0x66,0x8c,0x69,0x99,0x0e,0xb4,0x7e,0xc5,0x81,0x01,0xca,0x28,0x66,0xfd,0xce,0xdf,0xcb,
    0xa9,0xe1,0x0e,0x5b,0xfd,0x45,0x74,0x55,0x31,0x68,0x1c,0xda,0x9b,0x3a,0xcb,0xd5,0x35,0x8d,0x2e,0xb9,0x50,0x9f,0x43,0x09,
    0x62,0x69,0xac,0xc5,0x6f,0x2b,0x89,0x9d,0xc0,0x92,0x1e,0x22,0x03,0x9f,0x4a,0x0e,0x5b,0x84,0x3d,0x71,0x8e,0xab,0x20,0xe5,
    0x0a,0x9a,0x59,0x4b,0x2b,0x01,0xaa,0x26,0x9d,0x20,0x32,0xa7,0x59,0x1d,0x96,0xa3,0x79,0x18,0x74,0x5c,0x50,0xe2,0x74,0xea,
    0xc3,0x94,0x63,0xd6,0x55,0xc8,0x52,0x35,0x45,0xa2,0x2f,0xd5,0x20,0x49,0x7f,0x76,0xfa,0x4a,0x78,0x26,0xaf,0x45,0x94,0x10,
    0x82,0xc1,0x71,0x7e,0x1f,0x16,0xa8,0x16,0xec,0x1e,0xd4,0x40,0x7d,0xff,0xb3,0x74,0x88,0x0d,0xee,0xac,0x7e,0x1c,0x53,0xa1,
    0x60,0xda,0x65,0xf0,0x34,0xfe,0x90,0xbf,0xfa,0x66,0xaa,0xec,0x29,0x9e,0xa8,0x35,0x20,0xcb,0xa7,0xdc,0x07,0x47,0x51,0x42,
    0xa9,0xdf,0x55,0x5f,0x99,0x0d,0x43,0xf9,0x41,0x43,0xed,0x0f,0x58,0x65,0xba,0xf5,0x81,0xb8,0xd0,0xdb,0xa3,0xb9,0xcd,0x00,
    0x6f,0xa7,0x68,0x82,0x0f,0xda,0xe1,0x3d,0x95,0x40,0x13,0x03,0x3e,0xc1,0x7b,0x85,0x2d,0xb1,0x1a,
};

/* =========================================================================
 * POOL 0: WinHTTP (sync + async + close-inside-callback) & WinINet
 * ========================================================================= */

/* WinINet function pointers loaded dynamically to avoid winhttp.h/wininet.h header clash */
typedef HINTERNET (WINAPI *pfn_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HINTERNET (WINAPI *pfn_InternetConnectW)(HINTERNET, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI *pfn_HttpOpenRequestW)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfn_HttpAddRequestHeadersW)(HINTERNET, LPCWSTR, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_HttpSendRequestW)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *pfn_HttpQueryInfoW)(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_InternetQueryDataAvailable)(HINTERNET, LPDWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfn_InternetReadFile)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_InternetCloseHandle)(HINTERNET);
typedef void (CALLBACK *PFN_INET_STATUS_CB)(HINTERNET, DWORD_PTR, DWORD, LPVOID, DWORD);
typedef PFN_INET_STATUS_CB (WINAPI *pfn_InternetSetStatusCallbackW)(HINTERNET, PFN_INET_STATUS_CB);

static struct WinInetApi {
    HMODULE mod;
    pfn_InternetOpenW InternetOpenW;
    pfn_InternetConnectW InternetConnectW;
    pfn_HttpOpenRequestW HttpOpenRequestW;
    pfn_HttpAddRequestHeadersW HttpAddRequestHeadersW;
    pfn_HttpSendRequestW HttpSendRequestW;
    pfn_HttpQueryInfoW HttpQueryInfoW;
    pfn_InternetQueryDataAvailable InternetQueryDataAvailable;
    pfn_InternetReadFile InternetReadFile;
    pfn_InternetCloseHandle InternetCloseHandle;
    pfn_InternetSetStatusCallbackW InternetSetStatusCallbackW;
} g_inet;

static void init_wininet_api(void)
{
    if (g_inet.mod) return;
    g_inet.mod = LoadLibraryA("wininet.dll");
    if (!g_inet.mod) return;
    g_inet.InternetOpenW = (pfn_InternetOpenW)(void *)GetProcAddress(g_inet.mod, "InternetOpenW");
    g_inet.InternetConnectW = (pfn_InternetConnectW)(void *)GetProcAddress(g_inet.mod, "InternetConnectW");
    g_inet.HttpOpenRequestW = (pfn_HttpOpenRequestW)(void *)GetProcAddress(g_inet.mod, "HttpOpenRequestW");
    g_inet.HttpAddRequestHeadersW = (pfn_HttpAddRequestHeadersW)(void *)GetProcAddress(g_inet.mod, "HttpAddRequestHeadersW");
    g_inet.HttpSendRequestW = (pfn_HttpSendRequestW)(void *)GetProcAddress(g_inet.mod, "HttpSendRequestW");
    g_inet.HttpQueryInfoW = (pfn_HttpQueryInfoW)(void *)GetProcAddress(g_inet.mod, "HttpQueryInfoW");
    g_inet.InternetQueryDataAvailable = (pfn_InternetQueryDataAvailable)(void *)GetProcAddress(g_inet.mod, "InternetQueryDataAvailable");
    g_inet.InternetReadFile = (pfn_InternetReadFile)(void *)GetProcAddress(g_inet.mod, "InternetReadFile");
    g_inet.InternetCloseHandle = (pfn_InternetCloseHandle)(void *)GetProcAddress(g_inet.mod, "InternetCloseHandle");
    g_inet.InternetSetStatusCallbackW = (pfn_InternetSetStatusCallbackW)(void *)GetProcAddress(g_inet.mod, "InternetSetStatusCallbackW");
}

/* Loopback HTTP/1.1 test server */
typedef struct HttpSrv {
    SOCKET listen_sock;
    INTERNET_PORT port;
    volatile LONG stop;
    HANDLE thread;
} HttpSrv;

static void send_all(SOCKET s, const char *buf, int len)
{
    int sent = 0;
    while (sent < len) {
        int n = send(s, buf + sent, len - sent, 0);
        if (n <= 0) break;
        sent += n;
    }
}

static DWORD WINAPI http_srv_proc(LPVOID arg)
{
    HttpSrv *srv = (HttpSrv *)arg;
    while (!InterlockedCompareExchange(&srv->stop, 0, 0)) {
        fd_set fds;
        struct timeval tv;
        FD_ZERO(&fds);
        FD_SET(srv->listen_sock, &fds);
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
        int sr = select(0, &fds, NULL, NULL, &tv);
        if (sr <= 0) continue;
        SOCKET c = accept(srv->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        if (InterlockedCompareExchange(&srv->stop, 0, 0)) { closesocket(c); break; }

        DWORD rcv_to = 500;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rcv_to, sizeof(rcv_to));
        char req[2048];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            if (strstr(req, " /close ")) {
                /* Abrupt peer reset/EOF */
            } else if (strstr(req, " /chunked ")) {
                static const char resp[] =
                    "HTTP/1.1 200 OK\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "X-Fuzz: chunked\r\n"
                    "Connection: close\r\n\r\n"
                    "5\r\nhello\r\n"
                    "6\r\n world\r\n"
                    "0\r\n\r\n";
                send_all(c, resp, (int)sizeof(resp) - 1);
            } else if (strstr(req, " /redirect ")) {
                static const char resp[] =
                    "HTTP/1.1 302 Found\r\n"
                    "Location: /ok\r\n"
                    "Content-Length: 0\r\n"
                    "Connection: close\r\n\r\n";
                send_all(c, resp, (int)sizeof(resp) - 1);
            } else if (strstr(req, " /404 ")) {
                static const char resp[] =
                    "HTTP/1.1 404 Not Found\r\n"
                    "Content-Length: 9\r\n"
                    "Connection: close\r\n\r\n"
                    "not found";
                send_all(c, resp, (int)sizeof(resp) - 1);
            } else if (strstr(req, " /headers ")) {
                static const char resp[] =
                    "HTTP/1.1 200 OK\r\n"
                    "X-Custom-A: alpha\r\n"
                    "X-Custom-B: beta-1234567890\r\n"
                    "Content-Length: 4\r\n"
                    "Connection: close\r\n\r\n"
                    "HDRS";
                send_all(c, resp, (int)sizeof(resp) - 1);
            } else if (strncmp(req, "HEAD ", 5) == 0) {
                static const char resp[] =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Length: 16\r\n"
                    "Connection: close\r\n\r\n";
                send_all(c, resp, (int)sizeof(resp) - 1);
            } else {
                static const char resp[] =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain\r\n"
                    "Content-Length: 14\r\n"
                    "Connection: close\r\n\r\n"
                    "FUZZ_OK_BODY_!";
                send_all(c, resp, (int)sizeof(resp) - 1);
            }
        }
        closesocket(c);
    }
    return 0;
}

static int http_srv_start(HttpSrv *srv)
{
    memset(srv, 0, sizeof(*srv));
    srv->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv->listen_sock == INVALID_SOCKET) return 0;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(srv->listen_sock, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        listen(srv->listen_sock, 32) != 0) {
        closesocket(srv->listen_sock);
        srv->listen_sock = INVALID_SOCKET;
        return 0;
    }
    int alen = (int)sizeof(a);
    getsockname(srv->listen_sock, (struct sockaddr *)&a, &alen);
    srv->port = ntohs(a.sin_port);
    srv->thread = CreateThread(NULL, 0, http_srv_proc, srv, 0, NULL);
    return srv->thread != NULL;
}

static void http_srv_stop(HttpSrv *srv)
{
    if (!srv->thread) return;
    InterlockedExchange(&srv->stop, 1);
    SOCKET wake = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (wake != INVALID_SOCKET) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(srv->port);
        connect(wake, (struct sockaddr *)&a, sizeof(a));
        closesocket(wake);
    }
    WaitForSingleObject(srv->thread, 3000);
    CloseHandle(srv->thread);
    srv->thread = NULL;
    if (srv->listen_sock != INVALID_SOCKET) {
        closesocket(srv->listen_sock);
        srv->listen_sock = INVALID_SOCKET;
    }
}

/* Ref-counted async callback context so callback never UAFs test-side state */
typedef struct WhReqCtx {
    volatile LONG refs;
    volatile LONG closed_flag;
    volatile LONG cb_count;
    volatile LONG close_in_cb_done;
    volatile LONG cb_installed;
    DWORD close_on_mask;     /* Bitmask of statuses where callback calls WinHttpCloseHandle! */
    DWORD chain_ops;         /* Whether callback triggers ReceiveResponse/QueryData/ReadData */
    HINTERNET volatile hreq;
    HANDLE ev_done;
    HANDLE ev_closing;
    char read_buf[64];
} WhReqCtx;

static int g_wh_opened_once = 0;

static void wh_ctx_release(WhReqCtx *c)
{
    if (!c) return;
    if (InterlockedDecrement(&c->refs) == 0) {
        if (c->ev_done) CloseHandle(c->ev_done);
        if (c->ev_closing) CloseHandle(c->ev_closing);
        HeapFree(GetProcessHeap(), 0, c);
    }
}

static void CALLBACK wh_async_cb(HINTERNET hInternet, DWORD_PTR dwContext,
                                 DWORD dwStatus, LPVOID lpvStatusInfo, DWORD dwInfoLen)
{
    (void)lpvStatusInfo;
    (void)dwInfoLen;
    if (!dwContext) return;
    WhReqCtx *c = (WhReqCtx *)dwContext;
    InterlockedIncrement(&c->cb_count);

    if (dwStatus == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        HANDLE ev_cl = c->ev_closing;
        InterlockedExchange(&c->closed_flag, 1);
        SetEvent(c->ev_done);
        SetEvent(ev_cl);
        return;
    }

    /* Core stress: close handle directly INSIDE the async status callback! */
    if ((c->close_on_mask & dwStatus) != 0) {
        if (InterlockedExchange(&c->closed_flag, 1) == 0) {
            InterlockedExchangePointer((PVOID volatile *)&c->hreq, NULL);
            InterlockedExchange(&c->close_in_cb_done, 1);
            WinHttpCloseHandle(hInternet);
            SetEvent(c->ev_done);
        }
        return;
    }

    if (dwStatus == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) {
        if (c->chain_ops && !InterlockedCompareExchange(&c->closed_flag, 0, 0)) {
            if (!WinHttpReceiveResponse(hInternet, NULL))
                SetEvent(c->ev_done);
        } else {
            SetEvent(c->ev_done);
        }
    } else if (dwStatus == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) {
        DWORD sc = 0, sz = sizeof(sc);
        WinHttpQueryHeaders(hInternet, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sz, WINHTTP_NO_HEADER_INDEX);
        if (c->chain_ops && !InterlockedCompareExchange(&c->closed_flag, 0, 0)) {
            if (!WinHttpQueryDataAvailable(hInternet, NULL))
                SetEvent(c->ev_done);
        } else {
            SetEvent(c->ev_done);
        }
    } else if (dwStatus == WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE) {
        DWORD avail = lpvStatusInfo ? *(DWORD *)lpvStatusInfo : 0;
        if (avail > 0 && c->chain_ops && !InterlockedCompareExchange(&c->closed_flag, 0, 0)) {
            DWORD want = avail > sizeof(c->read_buf) ? (DWORD)sizeof(c->read_buf) : avail;
            if (!WinHttpReadData(hInternet, c->read_buf, want, NULL))
                SetEvent(c->ev_done);
        } else {
            SetEvent(c->ev_done);
        }
    } else if (dwStatus == WINHTTP_CALLBACK_STATUS_READ_COMPLETE ||
               dwStatus == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
        SetEvent(c->ev_done);
    }
}

static volatile LONG g_inet_cb_hits = 0;
static void CALLBACK inet_status_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)status; (void)info; (void)len;
    InterlockedIncrement(&g_inet_cb_hits);
}

#define WH_SESS_MAX 4
#define WH_CONN_MAX 4
#define WH_REQ_MAX  6
#define IN_MAX      4

static void run_pool_winhttp(uint64_t seed, HttpSrv *srv)
{
    Rng rng;
    rng_init(&rng, seed ^ 0x10000001ULL);
    int steps = seed_steps(&rng);

    HINTERNET wh_sess[WH_SESS_MAX];
    int wh_sess_async[WH_SESS_MAX];
    HINTERNET wh_conn[WH_CONN_MAX];
    int wh_conn_async[WH_CONN_MAX];
    HINTERNET wh_req[WH_REQ_MAX];
    int wh_req_async[WH_REQ_MAX];
    WhReqCtx *wh_ctx[WH_REQ_MAX];

    HINTERNET in_sess[IN_MAX];
    HINTERNET in_conn[IN_MAX];
    HINTERNET in_req[IN_MAX];

    memset(wh_sess, 0, sizeof(wh_sess));
    memset(wh_sess_async, 0, sizeof(wh_sess_async));
    memset(wh_conn, 0, sizeof(wh_conn));
    memset(wh_conn_async, 0, sizeof(wh_conn_async));
    memset(wh_req, 0, sizeof(wh_req));
    memset(wh_req_async, 0, sizeof(wh_req_async));
    memset(wh_ctx, 0, sizeof(wh_ctx));
    memset(in_sess, 0, sizeof(in_sess));
    memset(in_conn, 0, sizeof(in_conn));
    memset(in_req, 0, sizeof(in_req));

    static const LPCWSTR paths[] = { L"/ok", L"/chunked", L"/redirect", L"/404", L"/headers", L"/close" };
    static const LPCWSTR verbs[] = { L"GET", L"POST", L"HEAD" };
    static const DWORD close_masks[] = {
        0,
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE,
        WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE,
        WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE,
        WINHTTP_CALLBACK_STATUS_READ_COMPLETE,
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE | WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE
    };

    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 22);
        unsigned long st = 0;
        for (int i = 0; i < WH_SESS_MAX; i++) if (wh_sess[i]) st |= (1UL << i);
        for (int i = 0; i < WH_CONN_MAX; i++) if (wh_conn[i]) st |= (1UL << (4 + i));
        for (int i = 0; i < WH_REQ_MAX; i++) if (wh_req[i]) st |= (1UL << (8 + i));
        for (int i = 0; i < IN_MAX; i++) if (in_sess[i]) st |= (1UL << (16 + i));
        for (int i = 0; i < IN_MAX; i++) if (in_req[i]) st |= (1UL << (20 + i));

        SetLastError(0);
        switch (op) {
        case 0: { /* WinHttpOpen (sync or async) */
            int idx = PICK_FREE(wh_sess, WH_SESS_MAX, &rng);
            int async_mode = (int)rng_u32(&rng, 2);
            if (wh_sess[idx]) { WinHttpCloseHandle(wh_sess[idx]); wh_sess[idx] = NULL; }
            DWORD flags = async_mode ? WINHTTP_FLAG_ASYNC : 0;
            HINTERNET h = WinHttpOpen(L"TitaniaFuzz/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, flags);
            DWORD gle = GetLastError();
            if (h) {
                g_wh_opened_once = 1;
                WinHttpSetTimeouts(h, 1500, 1500, 1500, 1500);
                wh_sess[idx] = h;
                wh_sess_async[idx] = async_mode;
            }
            diff_emit("winhttp", seed, step, async_mode ? "WhOpenAsync" : "WhOpenSync",
                      h != NULL, gle, st);
            break;
        }
        case 1: { /* WinHttpConnect */
            int s = PICK_LIVE(wh_sess, WH_SESS_MAX, &rng);
            int c = PICK_FREE(wh_conn, WH_CONN_MAX, &rng);
            if (wh_conn[c]) { WinHttpCloseHandle(wh_conn[c]); wh_conn[c] = NULL; }
            HINTERNET h = WinHttpConnect(wh_sess[s], L"127.0.0.1", srv->port, 0);
            DWORD gle = GetLastError();
            if (h) { wh_conn[c] = h; wh_conn_async[c] = wh_sess_async[s]; }
            diff_emit("winhttp", seed, step, "WhConnect", h != NULL, gle, st);
            break;
        }
        case 2: { /* WinHttpOpenRequest */
            int c = PICK_LIVE(wh_conn, WH_CONN_MAX, &rng);
            int r = PICK_FREE(wh_req, WH_REQ_MAX, &rng);
            int v = (int)rng_u32(&rng, 3);
            int p = (int)rng_u32(&rng, 6);
            if (wh_req[r]) {
                WhReqCtx *old = wh_ctx[r];
                if (old && InterlockedExchange(&old->closed_flag, 1) == 0)
                    WinHttpCloseHandle(wh_req[r]);
                else if (!old)
                    WinHttpCloseHandle(wh_req[r]);
                if (old) {
                    if (InterlockedCompareExchange(&old->cb_installed, 0, 0))
                        WaitForSingleObject(old->ev_closing, 1000);
                    wh_ctx_release(old);
                    wh_ctx[r] = NULL;
                }
                wh_req[r] = NULL;
            }
            HINTERNET h = WinHttpOpenRequest(wh_conn[c], verbs[v], paths[p], NULL,
                                             WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
            DWORD gle = GetLastError();
            if (h) {
                wh_req[r] = h;
                wh_req_async[r] = wh_conn_async[c];
            }
            diff_emit("winhttp", seed, step, "WhOpenReq", h != NULL, gle, st);
            break;
        }
        case 3: { /* WinHttpSetStatusCallback (with close-inside-callback mask!) */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            int m = (int)rng_u32(&rng, 6);
            int chain = (int)rng_u32(&rng, 2);
            int clear_cb = (rng_u32(&rng, 5) == 0);
            if (!wh_req[r]) {
                WINHTTP_STATUS_CALLBACK prev = WinHttpSetStatusCallback(NULL, wh_async_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
                diff_emit("winhttp", seed, step, "WhSetCbNull", prev == WINHTTP_INVALID_STATUS_CALLBACK ? -1 : 0, GetLastError(), st);
                break;
            }
            if (clear_cb) {
                WINHTTP_STATUS_CALLBACK prev = WinHttpSetStatusCallback(wh_req[r], NULL, 0, 0);
                if (prev != WINHTTP_INVALID_STATUS_CALLBACK && wh_ctx[r])
                    InterlockedExchange(&wh_ctx[r]->cb_installed, 0);
                diff_emit("winhttp", seed, step, "WhClearCb", prev != WINHTTP_INVALID_STATUS_CALLBACK, GetLastError(), st);
            } else {
                if (!wh_ctx[r]) {
                    WhReqCtx *ctx = (WhReqCtx *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WhReqCtx));
                    if (ctx) {
                        ctx->refs = 1;
                        ctx->hreq = wh_req[r];
                        ctx->ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
                        ctx->ev_closing = CreateEventW(NULL, TRUE, FALSE, NULL);
                        wh_ctx[r] = ctx;
                    }
                }
                if (wh_ctx[r]) {
                    wh_ctx[r]->close_on_mask = close_masks[m];
                    wh_ctx[r]->chain_ops = (DWORD)chain;
                    ResetEvent(wh_ctx[r]->ev_done);
                    DWORD_PTR cval = (DWORD_PTR)wh_ctx[r];
                    WinHttpSetOption(wh_req[r], WINHTTP_OPTION_CONTEXT_VALUE, &cval, sizeof(cval));
                }
                WINHTTP_STATUS_CALLBACK prev = WinHttpSetStatusCallback(
                    wh_req[r], wh_async_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
                if (prev != WINHTTP_INVALID_STATUS_CALLBACK && wh_ctx[r])
                    InterlockedExchange(&wh_ctx[r]->cb_installed, 1);
                diff_emit("winhttp", seed, step, "WhSetCb", prev != WINHTTP_INVALID_STATUS_CALLBACK, GetLastError(), st);
            }
            break;
        }
        case 4: { /* WinHttpAddRequestHeaders */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            BOOL ok = WinHttpAddRequestHeaders(wh_req[r], L"X-Fuzz-Step: 1\r\n", (DWORD)-1,
                                               WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
            diff_emit("winhttp", seed, step, "WhAddHdr", ok != 0, GetLastError(), st);
            break;
        }
        case 5: { /* WinHttpSendRequest (sync or async + potential close-inside-callback) */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            int with_body = (int)rng_u32(&rng, 2);
            static char post_body[] = "hello=fuzz";
            DWORD_PTR ctx_ptr = wh_ctx[r] ? (DWORD_PTR)wh_ctx[r] : 0;
            if (wh_ctx[r]) ResetEvent(wh_ctx[r]->ev_done);
            BOOL ok = WinHttpSendRequest(wh_req[r], WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                         with_body ? post_body : WINHTTP_NO_REQUEST_DATA,
                                         with_body ? (DWORD)(sizeof(post_body) - 1) : 0,
                                         with_body ? (DWORD)(sizeof(post_body) - 1) : 0,
                                         ctx_ptr);
            DWORD gle = GetLastError();
            if (ok && wh_req[r] && wh_req_async[r] && wh_ctx[r] &&
                InterlockedCompareExchange(&wh_ctx[r]->cb_installed, 0, 0)) {
                /* In diff-log mode or even seeds, wait for async chain/close-in-cb to finish cleanly;
                 * on odd seeds without diff-log, allow racing subsequent calls against live async worker! */
                if (g_diff_log || (seed & 1) == 0) {
                    DWORD w = WaitForSingleObject(wh_ctx[r]->ev_done, 2500);
                    CHECK(w == WAIT_OBJECT_0, "winhttp seed=%lu step=%d async SendRequest hang (w=%lu)",
                          (unsigned long)seed, step, (unsigned long)w);
                }
                if (InterlockedCompareExchange(&wh_ctx[r]->closed_flag, 0, 0)) {
                    WaitForSingleObject(wh_ctx[r]->ev_closing, 2000);
                    wh_req[r] = NULL;
                }
            }
            diff_emit("winhttp", seed, step, "WhSend", ok != 0, gle, st);
            break;
        }
        case 6: { /* WinHttpReceiveResponse */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            if (wh_ctx[r]) ResetEvent(wh_ctx[r]->ev_done);
            BOOL ok = WinHttpReceiveResponse(wh_req[r], NULL);
            DWORD gle = GetLastError();
            if (ok && wh_req[r] && wh_req_async[r] && wh_ctx[r] &&
                InterlockedCompareExchange(&wh_ctx[r]->cb_installed, 0, 0)) {
                if (g_diff_log || (seed & 1) == 0) {
                    DWORD w = WaitForSingleObject(wh_ctx[r]->ev_done, 2500);
                    CHECK(w == WAIT_OBJECT_0, "winhttp seed=%lu step=%d async RecvResp hang", (unsigned long)seed, step);
                }
                if (InterlockedCompareExchange(&wh_ctx[r]->closed_flag, 0, 0)) {
                    WaitForSingleObject(wh_ctx[r]->ev_closing, 2000);
                    wh_req[r] = NULL;
                }
            }
            diff_emit("winhttp", seed, step, "WhRecvResp", ok != 0, gle, st);
            break;
        }
        case 7: { /* WinHttpQueryHeaders (status code / NULL buffer size query) */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            int mode = (int)rng_u32(&rng, 3);
            BOOL ok;
            if (mode == 0) {
                DWORD sc = 0, len = sizeof(sc);
                ok = WinHttpQueryHeaders(wh_req[r], WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                         WINHTTP_HEADER_NAME_BY_INDEX, &sc, &len, WINHTTP_NO_HEADER_INDEX);
            } else if (mode == 1) {
                DWORD len = 0;
                ok = WinHttpQueryHeaders(wh_req[r], WINHTTP_QUERY_RAW_HEADERS_CRLF,
                                         WINHTTP_HEADER_NAME_BY_INDEX, NULL, &len, WINHTTP_NO_HEADER_INDEX);
            } else {
                WCHAR buf[16];
                DWORD len = sizeof(buf);
                ok = WinHttpQueryHeaders(wh_req[r], WINHTTP_QUERY_RAW_HEADERS_CRLF,
                                         WINHTTP_HEADER_NAME_BY_INDEX, buf, &len, WINHTTP_NO_HEADER_INDEX);
            }
            diff_emit("winhttp", seed, step, "WhQueryHdr", ok != 0, GetLastError(), st);
            break;
        }
        case 8: { /* WinHttpQueryDataAvailable + WinHttpReadData */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            char buf[64];
            DWORD avail = 0, got = 0;
            BOOL ok;
            if (wh_req[r] && wh_req_async[r] && wh_ctx[r]) {
                ResetEvent(wh_ctx[r]->ev_done);
                ok = WinHttpReadData(wh_req[r], wh_ctx[r]->read_buf, 32, NULL);
                if (ok && InterlockedCompareExchange(&wh_ctx[r]->cb_installed, 0, 0) &&
                    (g_diff_log || (seed & 1) == 0)) {
                    WaitForSingleObject(wh_ctx[r]->ev_done, 2500);
                }
                if (InterlockedCompareExchange(&wh_ctx[r]->closed_flag, 0, 0)) {
                    if (InterlockedCompareExchange(&wh_ctx[r]->cb_installed, 0, 0))
                        WaitForSingleObject(wh_ctx[r]->ev_closing, 2000);
                    wh_req[r] = NULL;
                }
            } else {
                ok = WinHttpQueryDataAvailable(wh_req[r], &avail);
                if (ok && avail > 0) {
                    DWORD want = avail > sizeof(buf) ? (DWORD)sizeof(buf) : avail;
                    ok = WinHttpReadData(wh_req[r], buf, want, &got);
                }
            }
            diff_emit("winhttp", seed, step, "WhRead", ok != 0, GetLastError(), st);
            break;
        }
        case 9: { /* WinHttpQueryOption / SetOption */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            DWORD val = 0, len = sizeof(val);
            BOOL ok = WinHttpQueryOption(wh_req[r], WINHTTP_OPTION_CONNECT_TIMEOUT, &val, &len);
            g_wh_opened_once = 1; /* Win11 26100: WinHttpQueryOption runs GlobalDataInitialize() */
            if (rng_u32(&rng, 2) == 0 && wh_req[r]) {
                DWORD pol = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
                WinHttpSetOption(wh_req[r], WINHTTP_OPTION_REDIRECT_POLICY, &pol, sizeof(pol));
            }
            diff_emit("winhttp", seed, step, "WhOption", ok != 0, GetLastError(), st);
            break;
        }
        case 10: { /* WinHttpCloseHandle request */
            int r = PICK_LIVE(wh_req, WH_REQ_MAX, &rng);
            HINTERNET h = wh_req[r];
            wh_req[r] = NULL;
            BOOL ok = FALSE;
            if (wh_ctx[r]) {
                if (InterlockedExchange(&wh_ctx[r]->closed_flag, 1) == 0 && h) {
                    ok = WinHttpCloseHandle(h);
                }
                if (h && wh_req_async[r] && InterlockedCompareExchange(&wh_ctx[r]->cb_installed, 0, 0))
                    WaitForSingleObject(wh_ctx[r]->ev_closing, 2000);
                wh_ctx_release(wh_ctx[r]);
                wh_ctx[r] = NULL;
            } else {
                ok = WinHttpCloseHandle(h);
            }
            diff_emit("winhttp", seed, step, "WhCloseReq", ok != 0, GetLastError(), st);
            break;
        }
        case 11: { /* WinHttpCloseHandle connection (possibly with live child requests!) */
            int c = PICK_LIVE(wh_conn, WH_CONN_MAX, &rng);
            HINTERNET h = wh_conn[c];
            wh_conn[c] = NULL;
            BOOL ok = WinHttpCloseHandle(h);
            diff_emit("winhttp", seed, step, "WhCloseConn", ok != 0, GetLastError(), st);
            break;
        }
        case 12: { /* WinHttpCloseHandle session (parent before child!) */
            int s = PICK_LIVE(wh_sess, WH_SESS_MAX, &rng);
            HINTERNET h = wh_sess[s];
            wh_sess[s] = NULL;
            BOOL ok = WinHttpCloseHandle(h);
            diff_emit("winhttp", seed, step, "WhCloseSess", ok != 0, GetLastError(), st);
            break;
        }
        case 13: { /* WinHttpCrackUrl / CreateUrl */
            URL_COMPONENTSW uc;
            WCHAR host[64], path[64], out[256];
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszHostName = host; uc.dwHostNameLength = 64;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
            BOOL ok = WinHttpCrackUrl(L"http://127.0.0.1:8080/ok?a=1", 0, 0, &uc);
            if (ok) {
                DWORD outlen = 256;
                WinHttpCreateUrl(&uc, 0, out, &outlen);
            }
            diff_emit("winhttp", seed, step, "WhUrl", ok != 0, GetLastError(), st);
            break;
        }
        case 14: { /* WinINet InternetOpenW */
            int i = PICK_FREE(in_sess, IN_MAX, &rng);
            if (!g_inet.InternetOpenW) break;
            if (in_sess[i]) { g_inet.InternetCloseHandle(in_sess[i]); in_sess[i] = NULL; }
            HINTERNET h = g_inet.InternetOpenW(L"TitaniaFuzzInet/1.0", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
            DWORD gle = GetLastError();
            if (h) in_sess[i] = h;
            diff_emit("winhttp", seed, step, "InetOpen", h != NULL, gle, st);
            break;
        }
        case 15: { /* WinINet InternetConnectW */
            int s = PICK_LIVE(in_sess, IN_MAX, &rng);
            int c = PICK_FREE(in_conn, IN_MAX, &rng);
            if (!g_inet.InternetConnectW) break;
            if (in_conn[c]) { g_inet.InternetCloseHandle(in_conn[c]); in_conn[c] = NULL; }
            HINTERNET h = g_inet.InternetConnectW(in_sess[s], L"127.0.0.1", srv->port,
                                                  NULL, NULL, 3 /* INTERNET_SERVICE_HTTP */, 0, 0);
            DWORD gle = GetLastError();
            if (h) in_conn[c] = h;
            diff_emit("winhttp", seed, step, "InetConn", h != NULL, gle, st);
            break;
        }
        case 16: { /* WinINet HttpOpenRequestW */
            int c = PICK_LIVE(in_conn, IN_MAX, &rng);
            int r = PICK_FREE(in_req, IN_MAX, &rng);
            int p = (int)rng_u32(&rng, 6);
            if (!g_inet.HttpOpenRequestW) break;
            if (in_req[r]) { g_inet.InternetCloseHandle(in_req[r]); in_req[r] = NULL; }
            HINTERNET h = g_inet.HttpOpenRequestW(in_conn[c], verbs[rng_u32(&rng, 3)], paths[p],
                                                  NULL, NULL, NULL,
                                                  0x84000000UL /* RELOAD | NO_CACHE_WRITE */, 0);
            DWORD gle = GetLastError();
            if (h) in_req[r] = h;
            diff_emit("winhttp", seed, step, "InetOpenReq", h != NULL, gle, st);
            break;
        }
        case 17: { /* WinINet InternetSetStatusCallbackW */
            int r = PICK_LIVE(in_req, IN_MAX, &rng);
            if (!g_inet.InternetSetStatusCallbackW) break;
            PFN_INET_STATUS_CB cb = rng_u32(&rng, 2) ? inet_status_cb : NULL;
            PFN_INET_STATUS_CB prev = g_inet.InternetSetStatusCallbackW(in_req[r], cb);
            diff_emit("winhttp", seed, step, "InetSetCb", prev != (PFN_INET_STATUS_CB)(INT_PTR)-1, GetLastError(), st);
            break;
        }
        case 18: { /* WinINet HttpSendRequestW */
            int r = PICK_LIVE(in_req, IN_MAX, &rng);
            if (!g_inet.HttpSendRequestW) break;
            if (in_req[r] && g_inet.HttpAddRequestHeadersW && rng_u32(&rng, 2))
                g_inet.HttpAddRequestHeadersW(in_req[r], L"X-Inet: 1\r\n", (DWORD)-1, 0x20000000UL);
            BOOL ok = g_inet.HttpSendRequestW(in_req[r], NULL, 0, NULL, 0);
            diff_emit("winhttp", seed, step, "InetSend", ok != 0, GetLastError(), st);
            break;
        }
        case 19: { /* WinINet HttpQueryInfoW + InternetReadFile */
            int r = PICK_LIVE(in_req, IN_MAX, &rng);
            if (!g_inet.HttpQueryInfoW || !g_inet.InternetReadFile) break;
            DWORD sc = 0, len = sizeof(sc);
            BOOL ok = g_inet.HttpQueryInfoW(in_req[r], 19 | 0x20000000UL /* STATUS_CODE|NUMBER */, &sc, &len, NULL);
            char buf[64];
            DWORD got = 0;
            if (ok) g_inet.InternetReadFile(in_req[r], buf, sizeof(buf), &got);
            diff_emit("winhttp", seed, step, "InetQueryRead", ok != 0, GetLastError(), st);
            break;
        }
        case 20: { /* WinINet InternetCloseHandle (req/conn/sess) */
            int kind = (int)rng_u32(&rng, 3);
            if (!g_inet.InternetCloseHandle) break;
            HINTERNET h = NULL;
            if (kind == 0) { int i = PICK_LIVE(in_req, IN_MAX, &rng); h = in_req[i]; in_req[i] = NULL; }
            else if (kind == 1) { int i = PICK_LIVE(in_conn, IN_MAX, &rng); h = in_conn[i]; in_conn[i] = NULL; }
            else { int i = PICK_LIVE(in_sess, IN_MAX, &rng); h = in_sess[i]; in_sess[i] = NULL; }
            BOOL ok = g_inet.InternetCloseHandle(h);
            diff_emit("winhttp", seed, step, "InetClose", ok != 0, GetLastError(), st);
            break;
        }
        case 21: { /* Invalid/NULL handle error-path probe (Win11 26100: 5023 before first WinHttpOpen, 6 after) */
            BOOL ok1 = WinHttpCloseHandle(NULL);
            DWORD gle = GetLastError();
            DWORD exp_gle = g_wh_opened_once ? ERROR_INVALID_HANDLE : ERROR_INVALID_STATE;
            CHECK(!ok1 && gle == exp_gle,
                  "WinHttpCloseHandle(NULL) ok=%d gle=%lu exp=%lu",
                  ok1, (unsigned long)gle, (unsigned long)exp_gle);
            diff_emit("winhttp", seed, step, "WhCloseNull", ok1 != 0, gle, st);
            break;
        }
        }
    }

    /* Deterministic teardown & async drain */
    for (int i = 0; i < WH_REQ_MAX; i++) {
        if (wh_req[i]) {
            if (wh_ctx[i]) {
                if (InterlockedExchange(&wh_ctx[i]->closed_flag, 1) == 0)
                    WinHttpCloseHandle(wh_req[i]);
                if (wh_req_async[i] && InterlockedCompareExchange(&wh_ctx[i]->cb_installed, 0, 0))
                    WaitForSingleObject(wh_ctx[i]->ev_closing, 2000);
            } else {
                WinHttpCloseHandle(wh_req[i]);
            }
            wh_req[i] = NULL;
        }
        if (wh_ctx[i]) {
            wh_ctx_release(wh_ctx[i]);
            wh_ctx[i] = NULL;
        }
    }
    for (int i = 0; i < WH_CONN_MAX; i++) if (wh_conn[i]) WinHttpCloseHandle(wh_conn[i]);
    for (int i = 0; i < WH_SESS_MAX; i++) if (wh_sess[i]) WinHttpCloseHandle(wh_sess[i]);
    if (g_inet.InternetCloseHandle) {
        for (int i = 0; i < IN_MAX; i++) if (in_req[i]) g_inet.InternetCloseHandle(in_req[i]);
        for (int i = 0; i < IN_MAX; i++) if (in_conn[i]) g_inet.InternetCloseHandle(in_conn[i]);
        for (int i = 0; i < IN_MAX; i++) if (in_sess[i]) g_inet.InternetCloseHandle(in_sess[i]);
    }
}

/* =========================================================================
 * POOL 1: advapi32 (Registry/SCM/Security/ACL/Token) + Crypto
 *         (BCrypt / NCrypt / Crypt32 / DPAPI / Schannel / WinTrust)
 * ========================================================================= */
static void run_pool_advapi(uint64_t seed)
{
    Rng rng;
    rng_init(&rng, seed ^ 0x20000002ULL);
    int steps = seed_steps(&rng);

    WCHAR root_sub[128];
    wsprintfW(root_sub, L"Software\\TitaniaFuzzSec1440_%lu", (unsigned long)(seed & 0xffffffffUL));
    RegDeleteTreeW(HKEY_CURRENT_USER, root_sub);

    HKEY hroot = NULL;
    LSTATUS rrc = RegCreateKeyExW(HKEY_CURRENT_USER, root_sub, 0, NULL, REG_OPTION_VOLATILE,
                                  KEY_ALL_ACCESS, NULL, &hroot, NULL);
    CHECK(rrc == ERROR_SUCCESS && hroot != NULL, "RegCreateKeyExW root failed (%ld)", (long)rrc);
    if (!hroot) return;

    HKEY reg_keys[6];
    HANDLE reg_ev[3];
    SC_HANDLE scm_pool[2];
    SC_HANDLE svc_pool[2];
    PSECURITY_DESCRIPTOR sd_pool[3];
    HANDLE tok_pool[3];
    BCRYPT_ALG_HANDLE balg[4];
    int balg_kind[4]; /* 0=none, 1=SHA256, 2=AES, 3=HMAC-SHA256, 4=RNG */
    BCRYPT_HASH_HANDLE bhash[4];
    BCRYPT_KEY_HANDLE bkey[3];
    NCRYPT_PROV_HANDLE nprov = 0;
    NCRYPT_KEY_HANDLE nkey[2];
    HCERTSTORE cstore[3];
    PCCERT_CONTEXT cctx[4];
    CredHandle sch_cred[2];
    int sch_valid[2];

    memset(reg_keys, 0, sizeof(reg_keys));
    memset(reg_ev, 0, sizeof(reg_ev));
    memset(scm_pool, 0, sizeof(scm_pool));
    memset(svc_pool, 0, sizeof(svc_pool));
    memset(sd_pool, 0, sizeof(sd_pool));
    memset(tok_pool, 0, sizeof(tok_pool));
    memset(balg, 0, sizeof(balg));
    memset(balg_kind, 0, sizeof(balg_kind));
    memset(bhash, 0, sizeof(bhash));
    memset(bkey, 0, sizeof(bkey));
    memset(nkey, 0, sizeof(nkey));
    memset(cstore, 0, sizeof(cstore));
    memset(cctx, 0, sizeof(cctx));
    memset(sch_cred, 0, sizeof(sch_cred));
    memset(sch_valid, 0, sizeof(sch_valid));

    static const LPCWSTR subnames[] = { L"SubA", L"SubB", L"SubA\\Leaf", L"SubC" };
    static const LPCWSTR valnames[] = { L"Val0", L"Val1", L"Val2", L"" };
    static const LPCWSTR sddls[] = {
        L"O:BAG:BAD:(A;;GA;;;WD)",
        L"O:BAG:BAD:(A;;FR;;;WD)(D;;FW;;;AN)",
        L"O:SYG:SYD:(A;OICI;GA;;;BA)(A;;GRGX;;;WD)",
        L"INVALID_SDDL_STRING"
    };

    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 28);
        unsigned long st = 0;
        for (int i = 0; i < 6; i++) if (reg_keys[i]) st |= (1UL << i);
        for (int i = 0; i < 3; i++) if (sd_pool[i]) st |= (1UL << (6 + i));
        for (int i = 0; i < 3; i++) if (tok_pool[i]) st |= (1UL << (9 + i));
        for (int i = 0; i < 4; i++) if (balg[i]) st |= (1UL << (12 + i));
        for (int i = 0; i < 4; i++) if (bhash[i]) st |= (1UL << (16 + i));
        for (int i = 0; i < 3; i++) if (cstore[i]) st |= (1UL << (20 + i));
        for (int i = 0; i < 4; i++) if (cctx[i]) st |= (1UL << (23 + i));
        if (nprov) st |= (1UL << 28);

        SetLastError(0);
        switch (op) {
        case 0: { /* RegCreateKeyExW */
            int k = (int)rng_u32(&rng, 6);
            int s = (int)rng_u32(&rng, 4);
            if (reg_keys[k]) { RegCloseKey(reg_keys[k]); reg_keys[k] = NULL; }
            DWORD disp = 0;
            REGSAM sam = rng_u32(&rng, 3) ? KEY_ALL_ACCESS : KEY_READ;
            LSTATUS rc = RegCreateKeyExW(hroot, subnames[s], 0, NULL, REG_OPTION_VOLATILE,
                                         sam, NULL, &reg_keys[k], &disp);
            diff_emit("advapi", seed, step, "RegCreate", (long)rc, 0, st);
            break;
        }
        case 1: { /* RegSetValueExW */
            int k = (int)rng_u32(&rng, 6);
            int v = (int)rng_u32(&rng, 4);
            int t = (int)rng_u32(&rng, 3);
            HKEY hk = reg_keys[k] ? reg_keys[k] : hroot;
            LSTATUS rc;
            if (t == 0) {
                DWORD d = (DWORD)(seed + (uint64_t)step);
                rc = RegSetValueExW(hk, valnames[v], 0, REG_DWORD, (const BYTE *)&d, sizeof(d));
            } else if (t == 1) {
                WCHAR sbuf[32];
                wsprintfW(sbuf, L"val_%d", step);
                rc = RegSetValueExW(hk, valnames[v], 0, REG_SZ, (const BYTE *)sbuf,
                                    (DWORD)((wcslen(sbuf) + 1) * sizeof(WCHAR)));
            } else {
                BYTE bin[16];
                for (int b = 0; b < 16; b++) bin[b] = (BYTE)(step + b);
                rc = RegSetValueExW(hk, valnames[v], 0, REG_BINARY, bin, sizeof(bin));
            }
            diff_emit("advapi", seed, step, "RegSetVal", (long)rc, 0, st);
            break;
        }
        case 2: { /* RegQueryValueExW (NULL size query / small buffer / exact) */
            int k = (int)rng_u32(&rng, 6);
            int v = (int)rng_u32(&rng, 4);
            int mode = (int)rng_u32(&rng, 3);
            HKEY hk = reg_keys[k] ? reg_keys[k] : hroot;
            DWORD ty = 0, cb = 0;
            BYTE buf[64];
            LSTATUS rc;
            if (mode == 0) {
                rc = RegQueryValueExW(hk, valnames[v], NULL, &ty, NULL, &cb);
            } else if (mode == 1) {
                cb = 2;
                rc = RegQueryValueExW(hk, valnames[v], NULL, &ty, buf, &cb);
            } else {
                cb = sizeof(buf);
                rc = RegQueryValueExW(hk, valnames[v], NULL, &ty, buf, &cb);
            }
            diff_emit("advapi", seed, step, "RegQueryVal", (long)rc, 0, st);
            break;
        }
        case 3: { /* RegEnumValueW & RegQueryInfoKeyW */
            int k = (int)rng_u32(&rng, 6);
            HKEY hk = reg_keys[k] ? reg_keys[k] : hroot;
            WCHAR name[64];
            DWORD nlen = 64, ty = 0, dlen = 32;
            BYTE data[32];
            LSTATUS rc = RegEnumValueW(hk, rng_u32(&rng, 3), name, &nlen, NULL, &ty, data, &dlen);
            DWORD nsub = 0, nval = 0;
            RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL);
            diff_emit("advapi", seed, step, "RegEnum", (long)rc, 0, st);
            break;
        }
        case 4: { /* RegNotifyChangeKeyValue (async) */
            int k = (int)rng_u32(&rng, 6);
            int e = (int)rng_u32(&rng, 3);
            if (!reg_ev[e]) reg_ev[e] = CreateEventW(NULL, TRUE, FALSE, NULL);
            ResetEvent(reg_ev[e]);
            HKEY hk = reg_keys[k] ? reg_keys[k] : hroot;
            LSTATUS rc = RegNotifyChangeKeyValue(hk, TRUE,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, reg_ev[e], TRUE);
            diff_emit("advapi", seed, step, "RegNotify", (long)rc, 0, st);
            break;
        }
        case 5: { /* RegDeleteTreeW / RegCloseKey (including deleting while sibling handles open!) */
            if (rng_u32(&rng, 2) == 0) {
                int s = (int)rng_u32(&rng, 4);
                LSTATUS rc = RegDeleteTreeW(hroot, subnames[s]);
                diff_emit("advapi", seed, step, "RegDelTree", (long)rc, 0, st);
            } else {
                int k = (int)rng_u32(&rng, 6);
                LSTATUS rc = reg_keys[k] ? RegCloseKey(reg_keys[k]) : ERROR_INVALID_HANDLE;
                reg_keys[k] = NULL;
                diff_emit("advapi", seed, step, "RegClose", (long)rc, 0, st);
            }
            break;
        }
        case 6: { /* SCM OpenSCManagerW / OpenServiceW / Query / Close */
            int subop = (int)rng_u32(&rng, 4);
            if (subop == 0) {
                int s = PICK_FREE(scm_pool, 2, &rng);
                if (scm_pool[s]) CloseServiceHandle(scm_pool[s]);
                scm_pool[s] = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
                diff_emit("advapi", seed, step, "ScmOpen", scm_pool[s] != NULL, GetLastError(), st);
            } else if (subop == 1) {
                int sc = PICK_LIVE(scm_pool, 2, &rng);
                int s = PICK_FREE(svc_pool, 2, &rng);
                if (svc_pool[s]) CloseServiceHandle(svc_pool[s]);
                LPCWSTR sn = rng_u32(&rng, 2) ? L"EventLog" : L"NonExistentFuzzSvc_1440";
                svc_pool[s] = OpenServiceW(scm_pool[sc], sn, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
                diff_emit("advapi", seed, step, "SvcOpen", svc_pool[s] != NULL, GetLastError(), st);
            } else if (subop == 2) {
                int s = PICK_LIVE(svc_pool, 2, &rng);
                SERVICE_STATUS_PROCESS ssp;
                DWORD need = 0;
                BOOL ok = QueryServiceStatusEx(svc_pool[s], SC_STATUS_PROCESS_INFO,
                                               (LPBYTE)&ssp, sizeof(ssp), &need);
                diff_emit("advapi", seed, step, "SvcQuery", ok != 0, GetLastError(), st);
            } else {
                int s = PICK_LIVE(svc_pool, 2, &rng);
                BOOL ok = svc_pool[s] ? CloseServiceHandle(svc_pool[s]) : FALSE;
                svc_pool[s] = NULL;
                diff_emit("advapi", seed, step, "SvcClose", ok != 0, GetLastError(), st);
            }
            break;
        }
        case 7: { /* ConvertStringSecurityDescriptorToSecurityDescriptorW */
            int i = PICK_FREE(sd_pool, 3, &rng);
            int si = (int)rng_u32(&rng, 4);
            if (sd_pool[i]) { LocalFree(sd_pool[i]); sd_pool[i] = NULL; }
            ULONG sdlen = 0;
            BOOL ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddls[si], SDDL_REVISION_1, &sd_pool[i], &sdlen);
            DWORD gle = GetLastError();
            if (ok && sd_pool[i]) {
                LPWSTR back = NULL;
                ULONG blen = 0;
                if (ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sd_pool[i], SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &back, &blen) && back)
                    LocalFree(back);
            }
            diff_emit("advapi", seed, step, "SddlToSd", ok != 0, gle, st);
            break;
        }
        case 8: { /* OpenProcessToken / DuplicateTokenEx */
            int t = PICK_FREE(tok_pool, 3, &rng);
            if (tok_pool[t]) { CloseHandle(tok_pool[t]); tok_pool[t] = NULL; }
            HANDLE hpt = NULL;
            BOOL ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hpt);
            DWORD gle = GetLastError();
            if (ok && hpt) {
                TOKEN_TYPE tt = rng_u32(&rng, 3) ? TokenImpersonation : TokenPrimary;
                ok = DuplicateTokenEx(hpt, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, NULL,
                                      SecurityImpersonation, tt, &tok_pool[t]);
                gle = GetLastError();
                CloseHandle(hpt);
            }
            diff_emit("advapi", seed, step, "TokDup", ok != 0, gle, st);
            break;
        }
        case 9: { /* AccessCheck + GetTokenInformation */
            int s = PICK_LIVE(sd_pool, 3, &rng);
            int t = PICK_LIVE(tok_pool, 3, &rng);
            GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
            PRIVILEGE_SET ps;
            DWORD pslen = sizeof(ps), granted = 0;
            BOOL access_status = FALSE;
            BOOL ok = AccessCheck(sd_pool[s], tok_pool[t], FILE_GENERIC_READ, &gm,
                                  &ps, &pslen, &granted, &access_status);
            DWORD gle = GetLastError();
            if (tok_pool[t]) {
                DWORD need = 0;
                GetTokenInformation(tok_pool[t], TokenUser, NULL, 0, &need);
            }
            diff_emit("advapi", seed, step, "AccessChk", ok ? (access_status ? 2 : 1) : 0, gle, st);
            break;
        }
        case 10: { /* Free SD or close Token */
            if (rng_u32(&rng, 2)) {
                int s = PICK_LIVE(sd_pool, 3, &rng);
                if (sd_pool[s]) { LocalFree(sd_pool[s]); sd_pool[s] = NULL; }
                diff_emit("advapi", seed, step, "SdFree", 1, 0, st);
            } else {
                int t = PICK_LIVE(tok_pool, 3, &rng);
                BOOL ok = tok_pool[t] ? CloseHandle(tok_pool[t]) : FALSE;
                tok_pool[t] = NULL;
                diff_emit("advapi", seed, step, "TokClose", ok != 0, GetLastError(), st);
            }
            break;
        }
        case 11: { /* BCryptOpenAlgorithmProvider */
            int a = PICK_FREE(balg, 4, &rng);
            int kind = 1 + (int)rng_u32(&rng, 4);
            if (balg[a]) { BCryptCloseAlgorithmProvider(balg[a], 0); balg[a] = NULL; balg_kind[a] = 0; }
            LPCWSTR id = (kind == 1 || kind == 3) ? BCRYPT_SHA256_ALGORITHM :
                         (kind == 2 ? BCRYPT_AES_ALGORITHM : BCRYPT_RNG_ALGORITHM);
            ULONG flags = (kind == 3) ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0;
            NTSTATUS ns = BCryptOpenAlgorithmProvider(&balg[a], id, NULL, flags);
            if (ns == 0) balg_kind[a] = kind;
            diff_emit_hr("advapi", seed, step, "BCryptOpenAlg", (HRESULT)ns, st);
            break;
        }
        case 12: { /* BCryptCreateHash */
            int a = PICK_LIVE(balg, 4, &rng);
            int h = PICK_FREE(bhash, 4, &rng);
            if (bhash[h]) { BCryptDestroyHash(bhash[h]); bhash[h] = NULL; }
            BYTE secret[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            int is_hmac = (balg_kind[a] == 3);
            NTSTATUS ns = BCryptCreateHash(balg[a], &bhash[h], NULL, 0,
                                           is_hmac ? secret : NULL, is_hmac ? 16 : 0, 0);
            diff_emit_hr("advapi", seed, step, "BCryptNewHash", (HRESULT)ns, st);
            break;
        }
        case 13: { /* BCryptHashData / DuplicateHash / FinishHash */
            int h = PICK_LIVE(bhash, 4, &rng);
            int subop = (int)rng_u32(&rng, 3);
            NTSTATUS ns;
            if (subop == 0) {
                BYTE msg[12] = "fuzz_digest";
                ns = BCryptHashData(bhash[h], msg, sizeof(msg), 0);
                diff_emit_hr("advapi", seed, step, "BCryptHashData", (HRESULT)ns, st);
            } else if (subop == 1) {
                int dst = PICK_FREE(bhash, 4, &rng);
                if (dst != h && bhash[dst]) { BCryptDestroyHash(bhash[dst]); bhash[dst] = NULL; }
                BCRYPT_HASH_HANDLE nh = NULL;
                ns = BCryptDuplicateHash(bhash[h], &nh, NULL, 0, 0);
                if (ns == 0) {
                    if (bhash[dst]) BCryptDestroyHash(bhash[dst]);
                    bhash[dst] = nh;
                }
                diff_emit_hr("advapi", seed, step, "BCryptDupHash", (HRESULT)ns, st);
            } else {
                BYTE out[32];
                ns = BCryptFinishHash(bhash[h], out, sizeof(out), 0);
                diff_emit_hr("advapi", seed, step, "BCryptFinHash", (HRESULT)ns, st);
            }
            break;
        }
        case 14: { /* BCryptGenerateSymmetricKey */
            int a = PICK_LIVE(balg, 4, &rng);
            int k = PICK_FREE(bkey, 3, &rng);
            if (bkey[k]) { BCryptDestroyKey(bkey[k]); bkey[k] = NULL; }
            BYTE raw[16] = { 0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,0x98,0xa9,0xba,0xcb,0xdc,0xed,0xfe,0x0f };
            NTSTATUS ns = BCryptGenerateSymmetricKey(balg[a], &bkey[k], NULL, 0, raw, sizeof(raw), 0);
            diff_emit_hr("advapi", seed, step, "BCryptGenKey", (HRESULT)ns, st);
            break;
        }
        case 15: { /* BCryptEncrypt + BCryptDecrypt round-trip */
            int k = PICK_LIVE(bkey, 3, &rng);
            BYTE pt[16] = "0123456789ABCDEF";
            BYTE ct[32], dec[32];
            BYTE iv1[16], iv2[16];
            memset(iv1, 0x5A, sizeof(iv1));
            memset(iv2, 0x5A, sizeof(iv2));
            ULONG ctlen = 0, declen = 0;
            NTSTATUS ns = BCryptEncrypt(bkey[k], pt, sizeof(pt), NULL, iv1, sizeof(iv1),
                                        ct, sizeof(ct), &ctlen, BCRYPT_BLOCK_PADDING);
            if (ns == 0 && bkey[k]) {
                NTSTATUS ns2 = BCryptDecrypt(bkey[k], ct, ctlen, NULL, iv2, sizeof(iv2),
                                             dec, sizeof(dec), &declen, BCRYPT_BLOCK_PADDING);
                CHECK(ns2 == 0 && declen == sizeof(pt) && memcmp(pt, dec, sizeof(pt)) == 0,
                      "BCrypt AES CBC round-trip mismatch seed=%lu step=%d ns2=%#lx declen=%lu",
                      (unsigned long)seed, step, (unsigned long)ns2, (unsigned long)declen);
            }
            diff_emit_hr("advapi", seed, step, "BCryptEncDec", (HRESULT)ns, st);
            break;
        }
        case 16: { /* BCryptCloseAlgorithmProvider (even while hash/key alive!) / DestroyHash / DestroyKey */
            int kind = (int)rng_u32(&rng, 3);
            NTSTATUS ns;
            if (kind == 0) {
                int a = (int)rng_u32(&rng, 4);
                ns = BCryptCloseAlgorithmProvider(balg[a], 0);
                balg[a] = NULL; balg_kind[a] = 0;
                diff_emit_hr("advapi", seed, step, "BCryptCloseAlg", (HRESULT)ns, st);
            } else if (kind == 1) {
                int h = (int)rng_u32(&rng, 4);
                ns = BCryptDestroyHash(bhash[h]);
                bhash[h] = NULL;
                diff_emit_hr("advapi", seed, step, "BCryptDelHash", (HRESULT)ns, st);
            } else {
                int k = (int)rng_u32(&rng, 3);
                ns = BCryptDestroyKey(bkey[k]);
                bkey[k] = NULL;
                diff_emit_hr("advapi", seed, step, "BCryptDelKey", (HRESULT)ns, st);
            }
            break;
        }
        case 17: { /* NCryptOpenStorageProvider */
            if (nprov) { NCryptFreeObject(nprov); nprov = 0; }
            SECURITY_STATUS ss = NCryptOpenStorageProvider(&nprov, MS_KEY_STORAGE_PROVIDER, 0);
            diff_emit_hr("advapi", seed, step, "NCryptOpenProv", (HRESULT)ss, st);
            break;
        }
        case 18: { /* NCryptCreatePersistedKey (ephemeral NULL name so zero disk pollution) */
            int k = (int)rng_u32(&rng, 2);
            if (nkey[k]) { NCryptFreeObject(nkey[k]); nkey[k] = 0; }
            LPCWSTR alg = rng_u32(&rng, 2) ? BCRYPT_ECDSA_P256_ALGORITHM : BCRYPT_RSA_ALGORITHM;
            SECURITY_STATUS ss = NCryptCreatePersistedKey(nprov, &nkey[k], alg, NULL, 0, 0);
            diff_emit_hr("advapi", seed, step, "NCryptNewKey", (HRESULT)ss, st);
            break;
        }
        case 19: { /* NCryptGetProperty / FinalizeKey / FreeObject */
            int k = PICK_LIVE(nkey, 2, &rng);
            int sub = (int)rng_u32(&rng, 3);
            SECURITY_STATUS ss;
            if (sub == 0) {
                DWORD res = 0;
                WCHAR namebuf[64];
                ss = NCryptGetProperty(nkey[k], NCRYPT_ALGORITHM_PROPERTY,
                                       (PBYTE)namebuf, sizeof(namebuf), &res, 0);
                diff_emit_hr("advapi", seed, step, "NCryptGetProp", (HRESULT)ss, st);
            } else if (sub == 1) {
                ss = NCryptFinalizeKey(nkey[k], 0);
                diff_emit_hr("advapi", seed, step, "NCryptFinalKey", (HRESULT)ss, st);
            } else {
                ss = NCryptFreeObject(nkey[k]);
                nkey[k] = 0;
                diff_emit_hr("advapi", seed, step, "NCryptFreeKey", (HRESULT)ss, st);
            }
            break;
        }
        case 20: { /* CertOpenStore (memory) */
            int s = PICK_FREE(cstore, 3, &rng);
            if (cstore[s]) { CertCloseStore(cstore[s], 0); cstore[s] = NULL; }
            cstore[s] = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
            diff_emit("advapi", seed, step, "CertOpenStore", cstore[s] != NULL, GetLastError(), st);
            break;
        }
        case 21: { /* CertAddEncodedCertificateToStore (valid DER or truncated) */
            int s = PICK_LIVE(cstore, 3, &rng);
            int c = PICK_FREE(cctx, 4, &rng);
            int bad = (rng_u32(&rng, 5) == 0);
            if (cctx[c]) { CertFreeCertificateContext(cctx[c]); cctx[c] = NULL; }
            DWORD disp = rng_u32(&rng, 2) ? CERT_STORE_ADD_REPLACE_EXISTING : CERT_STORE_ADD_USE_EXISTING;
            BOOL ok = CertAddEncodedCertificateToStore(cstore[s], X509_ASN_ENCODING,
                k_test_cert_der, bad ? 12 : (DWORD)sizeof(k_test_cert_der), disp, &cctx[c]);
            diff_emit("advapi", seed, step, bad ? "CertAddBad" : "CertAdd", ok != 0, GetLastError(), st);
            break;
        }
        case 22: { /* CertDuplicateCertificateContext / CertGetNameStringW / Enum */
            int c = PICK_LIVE(cctx, 4, &rng);
            int dst = PICK_FREE(cctx, 4, &rng);
            PCCERT_CONTEXT dup = CertDuplicateCertificateContext(cctx[c]);
            if (dup) {
                WCHAR cname[64];
                CertGetNameStringW(dup, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, cname, 64);
                if (dst != c) {
                    if (cctx[dst]) CertFreeCertificateContext(cctx[dst]);
                    cctx[dst] = dup;
                } else {
                    CertFreeCertificateContext(dup);
                }
            }
            diff_emit("advapi", seed, step, "CertDup", dup != NULL, GetLastError(), st);
            break;
        }
        case 23: { /* CertFreeCertificateContext / CertCloseStore (including store before cert!) */
            if (rng_u32(&rng, 2)) {
                int c = (int)rng_u32(&rng, 4);
                BOOL ok = CertFreeCertificateContext(cctx[c]);
                cctx[c] = NULL;
                diff_emit("advapi", seed, step, "CertFree", ok != 0, GetLastError(), st);
            } else {
                int s = (int)rng_u32(&rng, 3);
                DWORD fl = rng_u32(&rng, 2) ? CERT_CLOSE_STORE_CHECK_FLAG : 0;
                BOOL ok = cstore[s] ? CertCloseStore(cstore[s], fl) : FALSE;
                cstore[s] = NULL;
                diff_emit("advapi", seed, step, "CertCloseStore", ok != 0, GetLastError(), st);
            }
            break;
        }
        case 24: { /* DPAPI CryptProtectData / CryptUnprotectData round-trip */
            BYTE plain[20];
            for (int b = 0; b < 20; b++) plain[b] = (BYTE)((seed + step + b) & 0xff);
            DATA_BLOB in_b = { sizeof(plain), plain };
            DATA_BLOB ent_b = { 4, (BYTE *)"SALT" };
            DATA_BLOB enc_b = { 0, NULL }, dec_b = { 0, NULL };
            int use_ent = (int)rng_u32(&rng, 2);
            BOOL ok = CryptProtectData(&in_b, L"fuzz", use_ent ? &ent_b : NULL, NULL, NULL,
                                       CRYPTPROTECT_UI_FORBIDDEN, &enc_b);
            DWORD gle = GetLastError();
            if (ok) {
                LPWSTR desc = NULL;
                BOOL ok2 = CryptUnprotectData(&enc_b, &desc, use_ent ? &ent_b : NULL, NULL, NULL,
                                              CRYPTPROTECT_UI_FORBIDDEN, &dec_b);
                CHECK(ok2 && dec_b.cbData == sizeof(plain) && memcmp(dec_b.pbData, plain, sizeof(plain)) == 0,
                      "DPAPI round-trip failed seed=%lu step=%d ok2=%d gle=%lu",
                      (unsigned long)seed, step, ok2, (unsigned long)GetLastError());
                if (desc) LocalFree(desc);
                if (dec_b.pbData) LocalFree(dec_b.pbData);
                if (enc_b.pbData) LocalFree(enc_b.pbData);
            }
            diff_emit("advapi", seed, step, "DpapiRoundTrip", ok != 0, gle, st);
            break;
        }
        case 25: { /* Schannel AcquireCredentialsHandleW / Query / Free */
            int i = (int)rng_u32(&rng, 2);
            if (!sch_valid[i]) {
                SCHANNEL_CRED sc;
                memset(&sc, 0, sizeof(sc));
                sc.dwVersion = SCHANNEL_CRED_VERSION;
                TimeStamp ts;
                SECURITY_STATUS ss = AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W,
                    SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &sch_cred[i], &ts);
                if (ss == SEC_E_OK) sch_valid[i] = 1;
                diff_emit_hr("advapi", seed, step, "SchAcqCred", (HRESULT)ss, st);
            } else {
                SecPkgCred_SupportedProtocols sp;
                memset(&sp, 0, sizeof(sp));
                QueryCredentialsAttributesW(&sch_cred[i], SECPKG_ATTR_SUPPORTED_PROTOCOLS, &sp);
                SECURITY_STATUS ss = FreeCredentialsHandle(&sch_cred[i]);
                sch_valid[i] = 0;
                diff_emit_hr("advapi", seed, step, "SchFreeCred", (HRESULT)ss, st);
            }
            break;
        }
        case 26: { /* WinVerifyTrust on missing file (error path + WTD_STATEACTION_CLOSE) */
            WINTRUST_FILE_INFO fi;
            WINTRUST_DATA wd;
            GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            memset(&fi, 0, sizeof(fi));
            fi.cbStruct = sizeof(fi);
            fi.pcwszFilePath = L"C:\\titania_nonexistent_fuzz_1440.exe";
            memset(&wd, 0, sizeof(wd));
            wd.cbStruct = sizeof(wd);
            wd.dwUIChoice = WTD_UI_NONE;
            wd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wd.dwUnionChoice = WTD_CHOICE_FILE;
            wd.pFile = &fi;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            LONG wvt = WinVerifyTrust(NULL, &action, &wd);
            wd.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(NULL, &action, &wd);
            diff_emit_hr("advapi", seed, step, "WinVerifyTrust", (HRESULT)wvt, st);
            break;
        }
        case 27: { /* CertEnumCertificatesInStore */
            int s = (int)rng_u32(&rng, 3);
            int cnt = 0;
            if (cstore[s]) {
                PCCERT_CONTEXT p = NULL;
                while ((p = CertEnumCertificatesInStore(cstore[s], p)) != NULL) {
                    cnt++;
                    if (cnt > 16) { CertFreeCertificateContext(p); break; }
                }
            }
            diff_emit("advapi", seed, step, "CertEnum", cnt, 0, st);
            break;
        }
        }
    }

    /* Cleanup */
    for (int i = 0; i < 2; i++) if (sch_valid[i]) FreeCredentialsHandle(&sch_cred[i]);
    for (int i = 0; i < 4; i++) if (cctx[i]) CertFreeCertificateContext(cctx[i]);
    for (int i = 0; i < 3; i++) if (cstore[i]) CertCloseStore(cstore[i], 0);
    for (int i = 0; i < 2; i++) if (nkey[i]) NCryptFreeObject(nkey[i]);
    if (nprov) NCryptFreeObject(nprov);
    for (int i = 0; i < 3; i++) if (bkey[i]) BCryptDestroyKey(bkey[i]);
    for (int i = 0; i < 4; i++) if (bhash[i]) BCryptDestroyHash(bhash[i]);
    for (int i = 0; i < 4; i++) if (balg[i]) BCryptCloseAlgorithmProvider(balg[i], 0);
    for (int i = 0; i < 3; i++) if (tok_pool[i]) CloseHandle(tok_pool[i]);
    for (int i = 0; i < 3; i++) if (sd_pool[i]) LocalFree(sd_pool[i]);
    for (int i = 0; i < 2; i++) if (svc_pool[i]) CloseServiceHandle(svc_pool[i]);
    for (int i = 0; i < 2; i++) if (scm_pool[i]) CloseServiceHandle(scm_pool[i]);
    for (int i = 0; i < 6; i++) if (reg_keys[i]) RegCloseKey(reg_keys[i]);
    for (int i = 0; i < 3; i++) if (reg_ev[i]) CloseHandle(reg_ev[i]);
    RegCloseKey(hroot);
    RegDeleteTreeW(HKEY_CURRENT_USER, root_sub);
}

/* =========================================================================
 * POOL 2: GDI32 / Direct2D / DirectWrite / ComCtl32 / Shell32
 * ========================================================================= */
static const IID k_IID_ID2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
static const IID k_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
static const CLSID k_CLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const IID k_IID_IWICImagingFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID k_GUID_WICPixelFormat32bppPBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x10 } };
static const IID k_IID_IShellItem = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55,0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };

static const KNOWNFOLDERID *k_known_folders[4] = {
    &FOLDERID_Profile, &FOLDERID_LocalAppData, &FOLDERID_Documents, &FOLDERID_Desktop
};

static int g_cc_inited = 0;
static void ensure_comctl(void)
{
    if (g_cc_inited) return;
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);
    g_cc_inited = 1;
}

static void clean_temp_dir(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], sub[MAX_PATH];
    WIN32_FIND_DATAW fd;
    wsprintfW(pat, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            wsprintfW(sub, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                clean_temp_dir(sub);
            else
                DeleteFileW(sub);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

static void run_pool_gdi(uint64_t seed)
{
    ensure_comctl();
    Rng rng;
    rng_init(&rng, seed ^ 0x30000003ULL);
    int steps = seed_steps(&rng);

    WCHAR tmp_base[MAX_PATH], sh_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    wsprintfW(sh_dir, L"%stitania_p7f2_sh_%lu", tmp_base, (unsigned long)(seed & 0xffffffffUL));
    clean_temp_dir(sh_dir);
    CreateDirectoryW(sh_dir, NULL);

    HDC dcs[4];
    HBITMAP bmps[4];
    HPEN pens[3];
    HBRUSH brushes[3];
    HRGN rgns[4];
    HFONT fonts[3];
    int saved_lvl[4];

    ID2D1Factory *d2d_fac = NULL;
    IWICImagingFactory *wic_fac = NULL;
    IWICBitmap *wic_bmp = NULL;
    ID2D1RenderTarget *d2d_rt = NULL;
    int rt_in_draw = 0;
    ID2D1PathGeometry *d2d_path[3];
    ID2D1GeometrySink *d2d_sink[3];

    IDWriteFactory *dw_fac = NULL;
    IDWriteTextFormat *dw_fmt[3];
    IDWriteTextLayout *dw_lay[3];

    HIMAGELIST imls[3];
    HWND host_wnd = NULL;
    HWND ctrls[4]; /* 0=LV, 1=TV, 2=Tab, 3=Toolbar */
    LPITEMIDLIST pidls[3];
    IShellItem *shitems[3];

    memset(dcs, 0, sizeof(dcs));
    memset(bmps, 0, sizeof(bmps));
    memset(pens, 0, sizeof(pens));
    memset(brushes, 0, sizeof(brushes));
    memset(rgns, 0, sizeof(rgns));
    memset(fonts, 0, sizeof(fonts));
    memset(saved_lvl, 0, sizeof(saved_lvl));
    memset(d2d_path, 0, sizeof(d2d_path));
    memset(d2d_sink, 0, sizeof(d2d_sink));
    memset(dw_fmt, 0, sizeof(dw_fmt));
    memset(dw_lay, 0, sizeof(dw_lay));
    memset(imls, 0, sizeof(imls));
    memset(ctrls, 0, sizeof(ctrls));
    memset(pidls, 0, sizeof(pidls));
    memset(shitems, 0, sizeof(shitems));

    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 28);
        unsigned long st = 0;
        for (int i = 0; i < 4; i++) if (dcs[i]) st |= (1UL << i);
        for (int i = 0; i < 4; i++) if (bmps[i]) st |= (1UL << (4 + i));
        for (int i = 0; i < 4; i++) if (rgns[i]) st |= (1UL << (8 + i));
        if (d2d_fac) st |= (1UL << 12);
        if (d2d_rt) st |= (1UL << 13);
        if (dw_fac) st |= (1UL << 14);
        for (int i = 0; i < 4; i++) if (ctrls[i]) st |= (1UL << (16 + i));
        for (int i = 0; i < 3; i++) if (pidls[i]) st |= (1UL << (20 + i));

        SetLastError(0);
        switch (op) {
        case 0: { /* CreateCompatibleDC / DeleteDC (possibly with non-stock objs selected!) */
            int i = (int)rng_u32(&rng, 4);
            if (!dcs[i]) {
                dcs[i] = CreateCompatibleDC(NULL);
                saved_lvl[i] = 0;
                diff_emit("gdi", seed, step, "GdiNewDC", dcs[i] != NULL, GetLastError(), st);
            } else {
                BOOL ok = DeleteDC(dcs[i]);
                dcs[i] = NULL; saved_lvl[i] = 0;
                diff_emit("gdi", seed, step, "GdiDelDC", ok != 0, GetLastError(), st);
            }
            break;
        }
        case 1: { /* CreateCompatibleBitmap / CreateDIBSection */
            int i = (int)rng_u32(&rng, 4);
            if (bmps[i]) { DeleteObject(bmps[i]); bmps[i] = NULL; }
            if (rng_u32(&rng, 2)) {
                BITMAPINFO bmi;
                memset(&bmi, 0, sizeof(bmi));
                bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bmi.bmiHeader.biWidth = 16 + (int)rng_u32(&rng, 49);
                bmi.bmiHeader.biHeight = -(16 + (int)rng_u32(&rng, 49));
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;
                void *bits = NULL;
                bmps[i] = CreateDIBSection(dcs[0], &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
            } else {
                HDC ref = dcs[0];
                bmps[i] = ref ? CreateCompatibleBitmap(ref, 32, 32) : CreateBitmap(32, 32, 1, 32, NULL);
            }
            diff_emit("gdi", seed, step, "GdiNewBmp", bmps[i] != NULL, GetLastError(), st);
            break;
        }
        case 2: { /* CreatePen / CreateSolidBrush / CreateFontW */
            int kind = (int)rng_u32(&rng, 3);
            int i = (int)rng_u32(&rng, 3);
            if (kind == 0) {
                if (pens[i]) DeleteObject(pens[i]);
                pens[i] = CreatePen(PS_SOLID, 1 + (int)rng_u32(&rng, 3), RGB(step * 7, 80, 200));
                diff_emit("gdi", seed, step, "GdiNewPen", pens[i] != NULL, GetLastError(), st);
            } else if (kind == 1) {
                if (brushes[i]) DeleteObject(brushes[i]);
                brushes[i] = CreateSolidBrush(RGB(100, step * 5, 40));
                diff_emit("gdi", seed, step, "GdiNewBrush", brushes[i] != NULL, GetLastError(), st);
            } else {
                if (fonts[i]) DeleteObject(fonts[i]);
                fonts[i] = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY,
                                       DEFAULT_PITCH, L"Arial");
                diff_emit("gdi", seed, step, "GdiNewFont", fonts[i] != NULL, GetLastError(), st);
            }
            break;
        }
        case 3: { /* SelectObject (bitmap/pen/brush/font) */
            int d = PICK_LIVE(dcs, 4, &rng);
            int kind = (int)rng_u32(&rng, 4);
            HGDIOBJ obj = NULL;
            if (kind == 0) obj = bmps[PICK_LIVE(bmps, 4, &rng)];
            else if (kind == 1) obj = pens[PICK_LIVE(pens, 3, &rng)];
            else if (kind == 2) obj = brushes[PICK_LIVE(brushes, 3, &rng)];
            else obj = fonts[PICK_LIVE(fonts, 3, &rng)];
            HGDIOBJ prev = SelectObject(dcs[d], obj);
            diff_emit("gdi", seed, step, "GdiSelObj", prev != NULL && prev != HGDI_ERROR, GetLastError(), st);
            break;
        }
        case 4: { /* DeleteObject WHILE POTENTIALLY SELECTED INTO A DC! */
            int kind = (int)rng_u32(&rng, 4);
            BOOL ok = FALSE;
            if (kind == 0) { int i = PICK_LIVE(bmps, 4, &rng); ok = DeleteObject(bmps[i]); bmps[i] = NULL; }
            else if (kind == 1) { int i = PICK_LIVE(pens, 3, &rng); ok = DeleteObject(pens[i]); pens[i] = NULL; }
            else if (kind == 2) { int i = PICK_LIVE(brushes, 3, &rng); ok = DeleteObject(brushes[i]); brushes[i] = NULL; }
            else { int i = PICK_LIVE(fonts, 3, &rng); ok = DeleteObject(fonts[i]); fonts[i] = NULL; }
            diff_emit("gdi", seed, step, "GdiDelObj", ok != 0, GetLastError(), st);
            break;
        }
        case 5: { /* SaveDC / RestoreDC */
            int d = PICK_LIVE(dcs, 4, &rng);
            if (rng_u32(&rng, 2)) {
                int lv = SaveDC(dcs[d]);
                if (lv > 0) saved_lvl[d] = lv;
                diff_emit("gdi", seed, step, "GdiSaveDC", lv > 0, GetLastError(), st);
            } else {
                int target = rng_u32(&rng, 2) ? -1 : (saved_lvl[d] ? saved_lvl[d] : 1);
                BOOL ok = RestoreDC(dcs[d], target);
                if (ok) saved_lvl[d] = 0;
                diff_emit("gdi", seed, step, "GdiRestDC", ok != 0, GetLastError(), st);
            }
            break;
        }
        case 6: { /* CreateRectRgn / CombineRgn / SelectClipRgn */
            int sub = (int)rng_u32(&rng, 3);
            if (sub == 0) {
                int i = PICK_FREE(rgns, 4, &rng);
                if (rgns[i]) DeleteObject(rgns[i]);
                rgns[i] = CreateRectRgn(0, 0, 10 + (int)rng_u32(&rng, 30), 10 + (int)rng_u32(&rng, 30));
                diff_emit("gdi", seed, step, "GdiNewRgn", rgns[i] != NULL, GetLastError(), st);
            } else if (sub == 1) {
                int a = PICK_LIVE(rgns, 4, &rng), b = PICK_LIVE(rgns, 4, &rng), c = PICK_LIVE(rgns, 4, &rng);
                static const int modes[5] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY };
                int rc = CombineRgn(rgns[a], rgns[b], rgns[c], modes[rng_u32(&rng, 5)]);
                diff_emit("gdi", seed, step, "GdiCombRgn", rc, 0, st);
            } else {
                int d = PICK_LIVE(dcs, 4, &rng), r = PICK_LIVE(rgns, 4, &rng);
                int rc = SelectClipRgn(dcs[d], rgns[r]);
                diff_emit("gdi", seed, step, "GdiClipRgn", rc, 0, st);
            }
            break;
        }
        case 7: { /* BitBlt / PatBlt / SetPixel */
            int dst = PICK_LIVE(dcs, 4, &rng), src = PICK_LIVE(dcs, 4, &rng);
            BOOL ok = BitBlt(dcs[dst], 0, 0, 16, 16, dcs[src], 0, 0, SRCCOPY);
            if (dcs[dst]) SetPixel(dcs[dst], 2, 2, RGB(12, 34, 56));
            diff_emit("gdi", seed, step, "GdiBitBlt", ok != 0, GetLastError(), st);
            break;
        }
        case 8: { /* D2D1CreateFactory + WIC RenderTarget */
            HRESULT hr = S_OK;
            if (!d2d_fac) {
                D2D1_FACTORY_TYPE ft = rng_u32(&rng, 2) ? D2D1_FACTORY_TYPE_MULTI_THREADED : D2D1_FACTORY_TYPE_SINGLE_THREADED;
                hr = D2D1CreateFactory(ft, &k_IID_ID2D1Factory, NULL, (void **)&d2d_fac);
            } else if (!d2d_rt) {
                if (!wic_fac)
                    CoCreateInstance(&k_CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                     &k_IID_IWICImagingFactory, (void **)&wic_fac);
                if (wic_fac && !wic_bmp)
                    IWICImagingFactory_CreateBitmap(wic_fac, 64, 64, &k_GUID_WICPixelFormat32bppPBGRA,
                                                    WICBitmapCacheOnLoad, &wic_bmp);
                if (wic_bmp) {
                    D2D1_RENDER_TARGET_PROPERTIES props;
                    memset(&props, 0, sizeof(props));
                    props.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
                    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                    hr = ID2D1Factory_CreateWicBitmapRenderTarget(d2d_fac, wic_bmp, &props, &d2d_rt);
                }
            }
            diff_emit_hr("gdi", seed, step, "D2DInit", hr, st);
            break;
        }
        case 9: { /* ID2D1PathGeometry Create & Open Sink */
            int i = (int)rng_u32(&rng, 3);
            HRESULT hr = E_FAIL;
            if (d2d_fac) {
                if (d2d_sink[i]) { ID2D1GeometrySink_Release(d2d_sink[i]); d2d_sink[i] = NULL; }
                if (d2d_path[i]) { ID2D1PathGeometry_Release(d2d_path[i]); d2d_path[i] = NULL; }
                hr = ID2D1Factory_CreatePathGeometry(d2d_fac, &d2d_path[i]);
                if (SUCCEEDED(hr) && d2d_path[i]) {
                    hr = ID2D1PathGeometry_Open(d2d_path[i], &d2d_sink[i]);
                }
            }
            diff_emit_hr("gdi", seed, step, "D2DNewPath", hr, st);
            break;
        }
        case 10: { /* ID2D1GeometrySink BeginFigure/AddLine/EndFigure/Close */
            int i = PICK_LIVE(d2d_sink, 3, &rng);
            HRESULT hr = E_FAIL;
            if (d2d_sink[i]) {
                D2D1_POINT_2F p0 = { 2.0f, 2.0f };
                D2D1_POINT_2F p1 = { 30.0f, 5.0f };
                D2D1_POINT_2F p2 = { 15.0f, 28.0f };
                ID2D1GeometrySink_BeginFigure(d2d_sink[i], p0, D2D1_FIGURE_BEGIN_FILLED);
                ID2D1GeometrySink_AddLine(d2d_sink[i], p1);
                ID2D1GeometrySink_AddLine(d2d_sink[i], p2);
                ID2D1GeometrySink_EndFigure(d2d_sink[i], D2D1_FIGURE_END_CLOSED);
                hr = ID2D1GeometrySink_Close(d2d_sink[i]);
                if (rng_u32(&rng, 2)) {
                    ID2D1GeometrySink_Release(d2d_sink[i]);
                    d2d_sink[i] = NULL;
                }
            }
            diff_emit_hr("gdi", seed, step, "D2DSinkFill", hr, st);
            break;
        }
        case 11: { /* ID2D1PathGeometry GetBounds / FillContainsPoint */
            int i = PICK_LIVE(d2d_path, 3, &rng);
            HRESULT hr = E_FAIL;
            if (d2d_path[i]) {
                D2D1_RECT_F rc;
                hr = ID2D1PathGeometry_GetBounds(d2d_path[i], NULL, &rc);
                BOOL inside = FALSE;
                D2D1_POINT_2F pt = { 15.0f, 10.0f };
                ID2D1PathGeometry_FillContainsPoint(d2d_path[i], pt, NULL, 0.25f, &inside);
            }
            diff_emit_hr("gdi", seed, step, "D2DGeomQuery", hr, st);
            break;
        }
        case 12: { /* ID2D1RenderTarget BeginDraw / Clear / DrawGeometry / PushClip / EndDraw */
            HRESULT hr = E_FAIL;
            if (d2d_rt) {
                int sub = (int)rng_u32(&rng, 4);
                if (sub == 0 && !rt_in_draw) {
                    ID2D1RenderTarget_BeginDraw(d2d_rt);
                    rt_in_draw = 1;
                    hr = S_OK;
                } else if (sub == 1 && rt_in_draw) {
                    D2D1_COLOR_F col = { 0.1f, 0.2f, 0.3f, 1.0f };
                    ID2D1RenderTarget_Clear(d2d_rt, &col);
                    D2D1_RECT_F clip = { 0.0f, 0.0f, 40.0f, 40.0f };
                    ID2D1RenderTarget_PushAxisAlignedClip(d2d_rt, &clip, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
                    ID2D1RenderTarget_PopAxisAlignedClip(d2d_rt);
                    hr = S_OK;
                } else if (sub == 2) {
                    hr = ID2D1RenderTarget_EndDraw(d2d_rt, NULL, NULL);
                    rt_in_draw = 0;
                } else {
                    if (rt_in_draw) { ID2D1RenderTarget_EndDraw(d2d_rt, NULL, NULL); rt_in_draw = 0; }
                    ID2D1RenderTarget_Release(d2d_rt);
                    d2d_rt = NULL;
                    hr = S_OK;
                }
            }
            diff_emit_hr("gdi", seed, step, "D2DRtOp", hr, st);
            break;
        }
        case 13: { /* IDWriteFactory + CreateTextFormat */
            int i = (int)rng_u32(&rng, 3);
            HRESULT hr = S_OK;
            if (!dw_fac) {
                DWRITE_FACTORY_TYPE ft = rng_u32(&rng, 2) ? DWRITE_FACTORY_TYPE_SHARED : DWRITE_FACTORY_TYPE_ISOLATED;
                hr = DWriteCreateFactory(ft, &k_IID_IDWriteFactory, (IUnknown **)&dw_fac);
            }
            if (dw_fac) {
                if (dw_fmt[i]) { IDWriteTextFormat_Release(dw_fmt[i]); dw_fmt[i] = NULL; }
                LPCWSTR fam = rng_u32(&rng, 2) ? L"Segoe UI" : L"NonExistentFont1440";
                hr = IDWriteFactory_CreateTextFormat(dw_fac, fam, NULL, DWRITE_FONT_WEIGHT_NORMAL,
                    DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 14.0f + (float)rng_u32(&rng, 10),
                    L"en-US", &dw_fmt[i]);
            }
            diff_emit_hr("gdi", seed, step, "DWriteFmt", hr, st);
            break;
        }
        case 14: { /* IDWriteFactory::CreateTextLayout + metrics/hittest */
            int f = PICK_LIVE(dw_fmt, 3, &rng);
            int l = PICK_FREE(dw_lay, 3, &rng);
            HRESULT hr = E_FAIL;
            if (dw_fac && dw_fmt[f]) {
                if (dw_lay[l]) { IDWriteTextLayout_Release(dw_lay[l]); dw_lay[l] = NULL; }
                static const LPCWSTR texts[] = { L"Hello Titania!", L"Line 1\nLine 2\nLine 3", L"" };
                LPCWSTR txt = texts[rng_u32(&rng, 3)];
                hr = IDWriteFactory_CreateTextLayout(dw_fac, txt, (UINT32)wcslen(txt),
                                                     dw_fmt[f], 200.0f, 100.0f, &dw_lay[l]);
                if (SUCCEEDED(hr) && dw_lay[l]) {
                    DWRITE_TEXT_METRICS tm;
                    IDWriteTextLayout_GetMetrics(dw_lay[l], &tm);
                    BOOL trail = FALSE, inside = FALSE;
                    DWRITE_HIT_TEST_METRICS htm;
                    IDWriteTextLayout_HitTestPoint(dw_lay[l], 10.0f, 5.0f, &trail, &inside, &htm);
                }
            }
            diff_emit_hr("gdi", seed, step, "DWriteLay", hr, st);
            break;
        }
        case 15: { /* Release DWrite Format while Layout may still reference it */
            int i = (int)rng_u32(&rng, 3);
            int did = 0;
            if (rng_u32(&rng, 2) && dw_fmt[i]) {
                IDWriteTextFormat_Release(dw_fmt[i]); dw_fmt[i] = NULL; did = 1;
            } else if (dw_lay[i]) {
                IDWriteTextLayout_Release(dw_lay[i]); dw_lay[i] = NULL; did = 2;
            }
            diff_emit("gdi", seed, step, "DWriteRel", did, 0, st);
            break;
        }
        case 16: { /* ComCtl32 ImageList Create / Add / Remove / Destroy */
            int i = (int)rng_u32(&rng, 3);
            int sub = (int)rng_u32(&rng, 4);
            long res = 0;
            if (sub == 0) {
                if (imls[i]) ImageList_Destroy(imls[i]);
                imls[i] = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 4, 4);
                res = imls[i] != NULL;
            } else if (sub == 1 && imls[i]) {
                HBITMAP hb = CreateBitmap(16, 16, 1, 32, NULL);
                res = hb ? ImageList_Add(imls[i], hb, NULL) : -1;
                if (hb) DeleteObject(hb);
            } else if (sub == 2 && imls[i]) {
                res = ImageList_Remove(imls[i], 0);
            } else if (imls[i]) {
                res = ImageList_Destroy(imls[i]);
                imls[i] = NULL;
            }
            diff_emit("gdi", seed, step, "ImgList", res, 0, st);
            break;
        }
        case 17: { /* Create/Destroy host window + ComCtl32 controls */
            int c = (int)rng_u32(&rng, 4);
            if (!host_wnd) {
                host_wnd = CreateWindowExW(0, L"STATIC", L"FuzzHost", WS_POPUP,
                                           0, 0, 240, 180, NULL, NULL, GetModuleHandleW(NULL), NULL);
            }
            if (!ctrls[c] && host_wnd) {
                static const LPCWSTR cls[4] = { WC_LISTVIEWW, WC_TREEVIEWW, WC_TABCONTROLW, TOOLBARCLASSNAMEW };
                DWORD style = WS_CHILD | (c == 0 ? LVS_REPORT : 0);
                ctrls[c] = CreateWindowExW(0, cls[c], L"", style, 0, 0, 200, 140,
                                           host_wnd, NULL, GetModuleHandleW(NULL), NULL);
                if (c == 3 && ctrls[c])
                    SendMessageW(ctrls[c], TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
                diff_emit("gdi", seed, step, "CtrlCreate", ctrls[c] != NULL, GetLastError(), st);
            } else if (ctrls[c]) {
                BOOL ok = DestroyWindow(ctrls[c]);
                ctrls[c] = NULL;
                diff_emit("gdi", seed, step, "CtrlDestroy", ok != 0, GetLastError(), st);
            } else {
                diff_emit("gdi", seed, step, "CtrlNone", 0, 0, st);
            }
            break;
        }
        case 18: { /* ListView insert/delete/count */
            long res = -1;
            if (ctrls[0]) {
                int sub = (int)rng_u32(&rng, 4);
                if (sub == 0) {
                    LVCOLUMNW col;
                    memset(&col, 0, sizeof(col));
                    col.mask = LVCF_TEXT | LVCF_WIDTH;
                    col.cx = 80;
                    col.pszText = (LPWSTR)L"Col";
                    res = (long)SendMessageW(ctrls[0], LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
                } else if (sub == 1) {
                    LVITEMW it;
                    memset(&it, 0, sizeof(it));
                    it.mask = LVIF_TEXT;
                    it.pszText = (LPWSTR)L"Row";
                    res = (long)SendMessageW(ctrls[0], LVM_INSERTITEMW, 0, (LPARAM)&it);
                } else if (sub == 2) {
                    res = (long)SendMessageW(ctrls[0], LVM_DELETEITEM, 0, 0);
                } else {
                    res = (long)SendMessageW(ctrls[0], LVM_GETITEMCOUNT, 0, 0);
                }
            }
            diff_emit("gdi", seed, step, "ListViewOp", res, 0, st);
            break;
        }
        case 19: { /* TreeView insert/delete/count */
            long res = -1;
            if (ctrls[1]) {
                int sub = (int)rng_u32(&rng, 3);
                if (sub == 0) {
                    TVINSERTSTRUCTW tvi;
                    memset(&tvi, 0, sizeof(tvi));
                    tvi.hParent = TVI_ROOT;
                    tvi.hInsertAfter = TVI_LAST;
                    tvi.item.mask = TVIF_TEXT;
                    tvi.item.pszText = (LPWSTR)L"Node";
                    HTREEITEM hi = (HTREEITEM)SendMessageW(ctrls[1], TVM_INSERTITEMW, 0, (LPARAM)&tvi);
                    res = hi != NULL;
                } else if (sub == 1) {
                    HTREEITEM hi = (HTREEITEM)SendMessageW(ctrls[1], TVM_GETNEXTITEM, TVGN_ROOT, 0);
                    res = hi ? (long)SendMessageW(ctrls[1], TVM_DELETEITEM, 0, (LPARAM)hi) : 0;
                } else {
                    res = (long)SendMessageW(ctrls[1], TVM_GETCOUNT, 0, 0);
                }
            }
            diff_emit("gdi", seed, step, "TreeViewOp", res, 0, st);
            break;
        }
        case 20: { /* Tab / Toolbar churn */
            long res = -1;
            if (rng_u32(&rng, 2) && ctrls[2]) {
                TCITEMW ti;
                memset(&ti, 0, sizeof(ti));
                ti.mask = TCIF_TEXT;
                ti.pszText = (LPWSTR)L"Tab";
                if (rng_u32(&rng, 2))
                    res = (long)SendMessageW(ctrls[2], TCM_INSERTITEMW, 0, (LPARAM)&ti);
                else
                    res = (long)SendMessageW(ctrls[2], TCM_DELETEITEM, 0, 0);
            } else if (ctrls[3]) {
                TBBUTTON tb;
                memset(&tb, 0, sizeof(tb));
                tb.idCommand = 100 + step;
                tb.fsState = TBSTATE_ENABLED;
                tb.fsStyle = BTNS_BUTTON;
                if (rng_u32(&rng, 2))
                    res = (long)SendMessageW(ctrls[3], TB_ADDBUTTONSW, 1, (LPARAM)&tb);
                else
                    res = (long)SendMessageW(ctrls[3], TB_DELETEBUTTON, 0, 0);
            }
            diff_emit("gdi", seed, step, "TabTbOp", res, 0, st);
            break;
        }
        case 21: { /* Destroy parent host_wnd while children alive */
            BOOL ok = FALSE;
            if (host_wnd) {
                ok = DestroyWindow(host_wnd);
                host_wnd = NULL;
                memset(ctrls, 0, sizeof(ctrls));
            }
            diff_emit("gdi", seed, step, "HostDestroy", ok != 0, GetLastError(), st);
            break;
        }
        case 22: { /* Shell32 SHGetKnownFolderPath */
            int f = (int)rng_u32(&rng, 4);
            PWSTR path = NULL;
            HRESULT hr = SHGetKnownFolderPath(k_known_folders[f], 0, NULL, &path);
            if (SUCCEEDED(hr) && path) CoTaskMemFree(path);
            diff_emit_hr("gdi", seed, step, "ShKnownDir", hr, st);
            break;
        }
        case 23: { /* Shell32 ILCreateFromPathW / ILClone / ILIsEqual */
            int i = (int)rng_u32(&rng, 3);
            if (pidls[i]) { ILFree(pidls[i]); pidls[i] = NULL; }
            pidls[i] = ILCreateFromPathW(sh_dir);
            if (pidls[i]) {
                UINT sz = ILGetSize(pidls[i]);
                LPITEMIDLIST cl = ILClone(pidls[i]);
                CHECK(sz > 0 && cl != NULL && ILIsEqual(pidls[i], cl),
                      "PIDL clone/equal mismatch seed=%lu step=%d", (unsigned long)seed, step);
                if (cl) ILFree(cl);
            }
            diff_emit("gdi", seed, step, "ShPidl", pidls[i] != NULL, 0, st);
            break;
        }
        case 24: { /* Shell32 SHCreateItemFromIDList + IShellItem::GetDisplayName */
            int p = (int)rng_u32(&rng, 3);
            int s = (int)rng_u32(&rng, 3);
            HRESULT hr = E_INVALIDARG;
            if (shitems[s]) { IShellItem_Release(shitems[s]); shitems[s] = NULL; }
            if (pidls[p]) {
                hr = SHCreateItemFromIDList(pidls[p], &k_IID_IShellItem, (void **)&shitems[s]);
                if (SUCCEEDED(hr) && shitems[s]) {
                    LPWSTR dn = NULL;
                    if (SUCCEEDED(IShellItem_GetDisplayName(shitems[s], SIGDN_NORMALDISPLAY, &dn)) && dn)
                        CoTaskMemFree(dn);
                }
            }
            diff_emit_hr("gdi", seed, step, "ShItem", hr, st);
            break;
        }
        case 25: { /* Shell32 SHFileOperationW (copy/rename/delete strictly inside sh_dir!) */
            WCHAR fsrc[MAX_PATH], fdst[MAX_PATH];
            memset(fsrc, 0, sizeof(fsrc));
            memset(fdst, 0, sizeof(fdst));
            wsprintfW(fsrc, L"%s\\a.txt", sh_dir);
            wsprintfW(fdst, L"%s\\b.txt", sh_dir);
            int sub = (int)rng_u32(&rng, 3);
            if (sub == 0) {
                HANDLE hf = CreateFileW(fsrc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hf, "fuzz", 4, &w, NULL);
                    CloseHandle(hf);
                }
                SHFILEOPSTRUCTW fo;
                memset(&fo, 0, sizeof(fo));
                fo.wFunc = FO_COPY;
                fo.pFrom = fsrc;
                fo.pTo = fdst;
                fo.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR;
                int rc = SHFileOperationW(&fo);
                diff_emit("gdi", seed, step, "ShCopy", rc, 0, st);
            } else if (sub == 1) {
                SHFILEOPSTRUCTW fo;
                memset(&fo, 0, sizeof(fo));
                fo.wFunc = FO_RENAME;
                fo.pFrom = fdst;
                fo.pTo = fsrc;
                fo.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
                int rc = SHFileOperationW(&fo);
                diff_emit("gdi", seed, step, "ShRename", rc != 0 ? 1 : 0, 0, st);
            } else {
                SHFILEOPSTRUCTW fo;
                memset(&fo, 0, sizeof(fo));
                fo.wFunc = FO_DELETE;
                fo.pFrom = fsrc;
                fo.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
                int rc = SHFileOperationW(&fo);
                diff_emit("gdi", seed, step, "ShDelete", rc != 0 ? 1 : 0, 0, st);
            }
            break;
        }
        case 26: { /* ILFree / IShellItem Release */
            int i = (int)rng_u32(&rng, 3);
            if (pidls[i]) { ILFree(pidls[i]); pidls[i] = NULL; }
            if (shitems[i]) { IShellItem_Release(shitems[i]); shitems[i] = NULL; }
            diff_emit("gdi", seed, step, "ShFree", 1, 0, st);
            break;
        }
        case 27: { /* GetObjectW + GetRgnBox */
            int b = (int)rng_u32(&rng, 4);
            int r = (int)rng_u32(&rng, 4);
            BITMAP bm;
            int got = GetObjectW(bmps[b], sizeof(bm), &bm);
            RECT rrc;
            int rty = GetRgnBox(rgns[r], &rrc);
            diff_emit("gdi", seed, step, "GdiQuery", (got > 0 ? 1 : 0) | (rty > 0 ? 2 : 0), 0, st);
            break;
        }
        }
    }

    /* Cleanup */
    for (int i = 0; i < 3; i++) if (shitems[i]) IShellItem_Release(shitems[i]);
    for (int i = 0; i < 3; i++) if (pidls[i]) ILFree(pidls[i]);
    if (host_wnd) DestroyWindow(host_wnd);
    for (int i = 0; i < 3; i++) if (imls[i]) ImageList_Destroy(imls[i]);
    for (int i = 0; i < 3; i++) if (dw_lay[i]) IDWriteTextLayout_Release(dw_lay[i]);
    for (int i = 0; i < 3; i++) if (dw_fmt[i]) IDWriteTextFormat_Release(dw_fmt[i]);
    if (dw_fac) IDWriteFactory_Release(dw_fac);
    for (int i = 0; i < 3; i++) if (d2d_sink[i]) ID2D1GeometrySink_Release(d2d_sink[i]);
    for (int i = 0; i < 3; i++) if (d2d_path[i]) ID2D1PathGeometry_Release(d2d_path[i]);
    if (d2d_rt) {
        if (rt_in_draw) ID2D1RenderTarget_EndDraw(d2d_rt, NULL, NULL);
        ID2D1RenderTarget_Release(d2d_rt);
    }
    if (wic_bmp) IWICBitmap_Release(wic_bmp);
    if (wic_fac) IWICImagingFactory_Release(wic_fac);
    if (d2d_fac) ID2D1Factory_Release(d2d_fac);
    for (int i = 0; i < 4; i++) if (dcs[i]) DeleteDC(dcs[i]);
    for (int i = 0; i < 4; i++) if (bmps[i]) DeleteObject(bmps[i]);
    for (int i = 0; i < 3; i++) if (pens[i]) DeleteObject(pens[i]);
    for (int i = 0; i < 3; i++) if (brushes[i]) DeleteObject(brushes[i]);
    for (int i = 0; i < 4; i++) if (rgns[i]) DeleteObject(rgns[i]);
    for (int i = 0; i < 3; i++) if (fonts[i]) DeleteObject(fonts[i]);
    clean_temp_dir(sh_dir);
}

/* =========================================================================
 * POOL 3: Media / Audio / Input (MF / DShow / WASAPI / DInput / XInput / HID)
 * ========================================================================= */
static const CLSID k_CLSID_NullRenderer = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const IID k_IID_IAudioClient3 = { 0x7ed4ee07, 0x8e67, 0x4cd4, { 0x8c,0x1a,0x2b,0x7a,0x59,0x87,0xad,0x42 } };
static const IID k_IID_ISpatialAudioClient = { 0xbbf8e066, 0xaaaa, 0x49be, { 0x9a,0x4d,0xfd,0x2a,0x85,0x8e,0xa2,0x7f } };
static const IID k_IID_IAudioRenderClient = { 0xf294acfc, 0x3146, 0x4483, { 0xa7,0xbf,0xad,0xdc,0xa7,0xc2,0x60,0xe2 } };

typedef struct FuzzMMNotif {
    IMMNotificationClient iface;
    LONG refs;
    LONG events;
} FuzzMMNotif;

static HRESULT WINAPI mmn_qi(IMMNotificationClient *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMMNotificationClient)) {
        *out = self;
        InterlockedIncrement(&((FuzzMMNotif *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mmn_addref(IMMNotificationClient *self) { return (ULONG)InterlockedIncrement(&((FuzzMMNotif *)self)->refs); }
static ULONG WINAPI mmn_release(IMMNotificationClient *self) { return (ULONG)InterlockedDecrement(&((FuzzMMNotif *)self)->refs); }
static HRESULT WINAPI mmn_state(IMMNotificationClient *s, LPCWSTR id, DWORD st) { (void)id; (void)st; InterlockedIncrement(&((FuzzMMNotif *)s)->events); return S_OK; }
static HRESULT WINAPI mmn_added(IMMNotificationClient *s, LPCWSTR id) { (void)id; InterlockedIncrement(&((FuzzMMNotif *)s)->events); return S_OK; }
static HRESULT WINAPI mmn_removed(IMMNotificationClient *s, LPCWSTR id) { (void)id; InterlockedIncrement(&((FuzzMMNotif *)s)->events); return S_OK; }
static HRESULT WINAPI mmn_def(IMMNotificationClient *s, EDataFlow f, ERole r, LPCWSTR id) { (void)f; (void)r; (void)id; InterlockedIncrement(&((FuzzMMNotif *)s)->events); return S_OK; }
static HRESULT WINAPI mmn_prop(IMMNotificationClient *s, LPCWSTR id, const PROPERTYKEY k) { (void)id; (void)k; InterlockedIncrement(&((FuzzMMNotif *)s)->events); return S_OK; }

static IMMNotificationClientVtbl g_mmn_vtbl = {
    mmn_qi, mmn_addref, mmn_release, mmn_state, mmn_added, mmn_removed, mmn_def, mmn_prop
};

typedef struct FuzzMFCallback {
    IMFAsyncCallback iface;
    LONG refs;
    LONG hits;
    IMFSourceResolver *resolver;
} FuzzMFCallback;

static HRESULT WINAPI mfcb_qi(IMFAsyncCallback *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = self;
        InterlockedIncrement(&((FuzzMFCallback *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfcb_addref(IMFAsyncCallback *self) { return (ULONG)InterlockedIncrement(&((FuzzMFCallback *)self)->refs); }
static ULONG WINAPI mfcb_release(IMFAsyncCallback *self)
{
    FuzzMFCallback *cb = (FuzzMFCallback *)self;
    LONG r = InterlockedDecrement(&cb->refs);
    if (r == 0) {
        if (cb->resolver) IMFSourceResolver_Release(cb->resolver);
        HeapFree(GetProcessHeap(), 0, cb);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mfcb_params(IMFAsyncCallback *s, DWORD *fl, DWORD *q) { (void)s; if (fl) *fl = 0; if (q) *q = MFASYNC_CALLBACK_QUEUE_MULTITHREADED; return S_OK; }
static HRESULT WINAPI mfcb_invoke(IMFAsyncCallback *s, IMFAsyncResult *r)
{
    FuzzMFCallback *cb = (FuzzMFCallback *)s;
    InterlockedIncrement(&cb->hits);
    if (cb->resolver && r) {
        MF_OBJECT_TYPE oty = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        if (SUCCEEDED(IMFSourceResolver_EndCreateObjectFromURL(cb->resolver, r, &oty, &unk)) && unk)
            IUnknown_Release(unk);
    }
    return S_OK;
}
static IMFAsyncCallbackVtbl g_mfcb_vtbl = { mfcb_qi, mfcb_addref, mfcb_release, mfcb_params, mfcb_invoke };

static BOOL CALLBACK di_enum_cb(LPCDIDEVICEINSTANCEW inst, LPVOID ctx)
{
    (void)inst;
    int *cnt = (int *)ctx;
    (*cnt)++;
    return (*cnt < 8) ? DIENUM_CONTINUE : DIENUM_STOP;
}

typedef DWORD (WINAPI *pfn_XInputGetState)(DWORD, XINPUT_STATE *);
typedef DWORD (WINAPI *pfn_XInputSetState)(DWORD, XINPUT_VIBRATION *);
typedef DWORD (WINAPI *pfn_XInputGetCapabilities)(DWORD, DWORD, XINPUT_CAPABILITIES *);

static struct XInputApi {
    HMODULE mod;
    pfn_XInputGetState GetState;
    pfn_XInputSetState SetState;
    pfn_XInputGetCapabilities GetCapabilities;
} g_xi;

static void init_xinput_api(void)
{
    if (g_xi.mod) return;
    g_xi.mod = LoadLibraryA("xinput1_4.dll");
    if (!g_xi.mod) g_xi.mod = LoadLibraryA("xinput9_1_0.dll");
    if (!g_xi.mod) return;
    g_xi.GetState = (pfn_XInputGetState)(void *)GetProcAddress(g_xi.mod, "XInputGetState");
    g_xi.SetState = (pfn_XInputSetState)(void *)GetProcAddress(g_xi.mod, "XInputSetState");
    g_xi.GetCapabilities = (pfn_XInputGetCapabilities)(void *)GetProcAddress(g_xi.mod, "XInputGetCapabilities");
}

static void run_pool_media(uint64_t seed)
{
    init_xinput_api();
    Rng rng;
    rng_init(&rng, seed ^ 0x40000004ULL);
    int steps = seed_steps(&rng);

    HRESULT mf_up = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    IMFAttributes *attrs[3];
    IMFMediaType *mtypes[3];
    IMFSample *samples[3];
    IMFMediaBuffer *bufs[3];
    IMFTopology *topos[2];
    IMFSourceResolver *resolvers[2];

    IGraphBuilder *graphs[2];
    IBaseFilter *filters[3];
    IMediaControl *mctrls[2];

    IMMDeviceEnumerator *mmenum = NULL;
    IMMDevice *mmdevs[2];
    IAudioClient *ac[2];
    IAudioClient3 *ac3[2];
    ISpatialAudioClient *sac[2];
    FuzzMMNotif notifs[3];
    int notif_reg[3];

    LPDIRECTINPUT8W di8 = NULL;
    LPDIRECTINPUTDEVICE8W didev[2];

    memset(attrs, 0, sizeof(attrs));
    memset(mtypes, 0, sizeof(mtypes));
    memset(samples, 0, sizeof(samples));
    memset(bufs, 0, sizeof(bufs));
    memset(topos, 0, sizeof(topos));
    memset(resolvers, 0, sizeof(resolvers));
    memset(graphs, 0, sizeof(graphs));
    memset(filters, 0, sizeof(filters));
    memset(mctrls, 0, sizeof(mctrls));
    memset(mmdevs, 0, sizeof(mmdevs));
    memset(ac, 0, sizeof(ac));
    memset(ac3, 0, sizeof(ac3));
    memset(sac, 0, sizeof(sac));
    memset(notif_reg, 0, sizeof(notif_reg));
    memset(didev, 0, sizeof(didev));
    for (int i = 0; i < 3; i++) {
        notifs[i].iface.lpVtbl = &g_mmn_vtbl;
        notifs[i].refs = 1;
        notifs[i].events = 0;
    }

    for (int step = 0; step < steps; step++) {
        uint32_t op = rng_u32(&rng, 26);
        unsigned long st = 0;
        for (int i = 0; i < 3; i++) if (attrs[i]) st |= (1UL << i);
        for (int i = 0; i < 3; i++) if (mtypes[i]) st |= (1UL << (3 + i));
        for (int i = 0; i < 3; i++) if (samples[i]) st |= (1UL << (6 + i));
        for (int i = 0; i < 3; i++) if (bufs[i]) st |= (1UL << (9 + i));
        for (int i = 0; i < 2; i++) if (graphs[i]) st |= (1UL << (12 + i));
        if (mmenum) st |= (1UL << 14);
        for (int i = 0; i < 2; i++) if (ac[i]) st |= (1UL << (15 + i));
        for (int i = 0; i < 3; i++) if (notif_reg[i]) st |= (1UL << (18 + i));
        if (di8) st |= (1UL << 21);

        SetLastError(0);
        switch (op) {
        case 0: { /* IMFAttributes Create/Set/Get/Copy/Lock/Delete */
            int i = (int)rng_u32(&rng, 3);
            HRESULT hr;
            if (!attrs[i]) {
                hr = MFCreateAttributes(&attrs[i], 4);
            } else {
                int sub = (int)rng_u32(&rng, 4);
                if (sub == 0) {
                    hr = IMFAttributes_SetUINT32(attrs[i], &MF_MT_ALL_SAMPLES_INDEPENDENT, (UINT32)step);
                    UINT32 v = 0;
                    IMFAttributes_GetUINT32(attrs[i], &MF_MT_ALL_SAMPLES_INDEPENDENT, &v);
                } else if (sub == 1) {
                    IMFAttributes_LockStore(attrs[i]);
                    hr = IMFAttributes_SetString(attrs[i], &MF_MT_USER_DATA, L"fuzz_val");
                    IMFAttributes_UnlockStore(attrs[i]);
                } else if (sub == 2) {
                    int dst = (int)rng_u32(&rng, 3);
                    /* Win11 mfplat IMFAttributes::CopyAllItems(self, self) deadlocks on its internal lock */
                    if (dst == i) dst = (i + 1) % 3;
                    hr = attrs[dst] ? IMFAttributes_CopyAllItems(attrs[i], attrs[dst]) : E_POINTER;
                } else {
                    IMFAttributes_Release(attrs[i]); attrs[i] = NULL; hr = S_OK;
                }
            }
            diff_emit_hr("media", seed, step, "MFAttr", hr, st);
            break;
        }
        case 1: { /* IMFMediaType Create/Configure/IsEqual/Release */
            int i = (int)rng_u32(&rng, 3);
            HRESULT hr;
            if (!mtypes[i]) {
                hr = MFCreateMediaType(&mtypes[i]);
                if (SUCCEEDED(hr) && mtypes[i]) {
                    IMFMediaType_SetGUID(mtypes[i], &MF_MT_MAJOR_TYPE,
                                         rng_u32(&rng, 2) ? &MFMediaType_Video : &MFMediaType_Audio);
                    IMFMediaType_SetGUID(mtypes[i], &MF_MT_SUBTYPE,
                                         rng_u32(&rng, 2) ? &MFVideoFormat_NV12 : &MFAudioFormat_PCM);
                }
            } else if (rng_u32(&rng, 2)) {
                int o = (int)rng_u32(&rng, 3);
                DWORD fl = 0;
                hr = mtypes[o] ? IMFMediaType_IsEqual(mtypes[i], mtypes[o], &fl) : E_POINTER;
            } else {
                IMFMediaType_Release(mtypes[i]); mtypes[i] = NULL; hr = S_OK;
            }
            diff_emit_hr("media", seed, step, "MFType", hr, st);
            break;
        }
        case 2: { /* IMFMediaBuffer Create/Lock/Unlock/Release */
            int i = (int)rng_u32(&rng, 3);
            HRESULT hr;
            if (!bufs[i]) {
                hr = MFCreateMemoryBuffer(64 + rng_u32(&rng, 256), &bufs[i]);
            } else if (rng_u32(&rng, 2)) {
                BYTE *p = NULL;
                DWORD maxl = 0, curl = 0;
                hr = IMFMediaBuffer_Lock(bufs[i], &p, &maxl, &curl);
                if (SUCCEEDED(hr) && p) {
                    if (maxl >= 8) memset(p, (int)(step & 0xff), 8);
                    IMFMediaBuffer_Unlock(bufs[i]);
                    IMFMediaBuffer_SetCurrentLength(bufs[i], maxl >= 8 ? 8 : maxl);
                }
            } else {
                IMFMediaBuffer_Release(bufs[i]); bufs[i] = NULL; hr = S_OK;
            }
            diff_emit_hr("media", seed, step, "MFBuf", hr, st);
            break;
        }
        case 3: { /* IMFSample Create/AddBuffer/ConvertToContiguous/Remove/Release */
            int i = (int)rng_u32(&rng, 3);
            HRESULT hr;
            if (!samples[i]) {
                hr = MFCreateSample(&samples[i]);
                if (SUCCEEDED(hr) && samples[i]) {
                    IMFSample_SetSampleTime(samples[i], (LONGLONG)step * 10000);
                    IMFSample_SetSampleDuration(samples[i], 333333);
                }
            } else {
                int sub = (int)rng_u32(&rng, 4);
                if (sub == 0) {
                    int b = (int)rng_u32(&rng, 3);
                    hr = bufs[b] ? IMFSample_AddBuffer(samples[i], bufs[b]) : E_POINTER;
                } else if (sub == 1) {
                    IMFMediaBuffer *cb = NULL;
                    hr = IMFSample_ConvertToContiguousBuffer(samples[i], &cb);
                    if (cb) IMFMediaBuffer_Release(cb);
                } else if (sub == 2) {
                    hr = IMFSample_RemoveAllBuffers(samples[i]);
                } else {
                    IMFSample_Release(samples[i]); samples[i] = NULL; hr = S_OK;
                }
            }
            diff_emit_hr("media", seed, step, "MFSample", hr, st);
            break;
        }
        case 4: { /* IMFTopology Create/AddNode/Connect/Clear/Release */
            int i = (int)rng_u32(&rng, 2);
            HRESULT hr;
            if (!topos[i]) {
                hr = MFCreateTopology(&topos[i]);
            } else {
                int sub = (int)rng_u32(&rng, 3);
                if (sub == 0) {
                    IMFTopologyNode *n1 = NULL, *n2 = NULL;
                    hr = MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &n1);
                    if (SUCCEEDED(hr)) hr = MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n2);
                    if (SUCCEEDED(hr)) {
                        IMFTopology_AddNode(topos[i], n1);
                        IMFTopology_AddNode(topos[i], n2);
                        hr = IMFTopologyNode_ConnectOutput(n1, 0, n2, 0);
                    }
                    if (n1) IMFTopologyNode_Release(n1);
                    if (n2) IMFTopologyNode_Release(n2);
                } else if (sub == 1) {
                    hr = IMFTopology_Clear(topos[i]);
                } else {
                    IMFTopology_Release(topos[i]); topos[i] = NULL; hr = S_OK;
                }
            }
            diff_emit_hr("media", seed, step, "MFTopo", hr, st);
            break;
        }
        case 5: { /* IMFSourceResolver Create / CreateObjectFromURL (error) / Begin+Cancel */
            int i = (int)rng_u32(&rng, 2);
            HRESULT hr;
            if (!resolvers[i]) {
                hr = MFCreateSourceResolver(&resolvers[i]);
            } else if (rng_u32(&rng, 2)) {
                MF_OBJECT_TYPE oty = MF_OBJECT_INVALID;
                IUnknown *unk = NULL;
                hr = IMFSourceResolver_CreateObjectFromURL(resolvers[i],
                    L"C:\\titania_nonexistent_1440.mp4", MF_RESOLUTION_MEDIASOURCE,
                    NULL, &oty, &unk);
                if (unk) IUnknown_Release(unk);
            } else {
                FuzzMFCallback *cb = (FuzzMFCallback *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(FuzzMFCallback));
                if (cb) {
                    cb->iface.lpVtbl = &g_mfcb_vtbl;
                    cb->refs = 1;
                    cb->resolver = resolvers[i];
                    IMFSourceResolver_AddRef(cb->resolver);
                    IUnknown *cancel_cookie = NULL;
                    hr = IMFSourceResolver_BeginCreateObjectFromURL(resolvers[i],
                        L"C:\\titania_nonexistent_1440.mp4", MF_RESOLUTION_MEDIASOURCE,
                        NULL, &cancel_cookie, &cb->iface, NULL);
                    if (SUCCEEDED(hr) && cancel_cookie) {
                        IMFSourceResolver_CancelObjectCreation(resolvers[i], cancel_cookie);
                        IUnknown_Release(cancel_cookie);
                    }
                    IMFAsyncCallback_Release(&cb->iface);
                } else {
                    hr = E_OUTOFMEMORY;
                }
            }
            diff_emit_hr("media", seed, step, "MFResolvr", hr, st);
            break;
        }
        case 6: { /* DirectShow IGraphBuilder Create / Release */
            int i = (int)rng_u32(&rng, 2);
            HRESULT hr;
            if (!graphs[i]) {
                hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IGraphBuilder, (void **)&graphs[i]);
            } else {
                IGraphBuilder_Release(graphs[i]); graphs[i] = NULL; hr = S_OK;
            }
            diff_emit_hr("media", seed, step, "DSGraph", hr, st);
            break;
        }
        case 7: { /* DirectShow IBaseFilter Create / AddFilter / RemoveFilter / EnumFilters */
            int g = (int)rng_u32(&rng, 2);
            int f = (int)rng_u32(&rng, 3);
            HRESULT hr = E_FAIL;
            if (!filters[f]) {
                hr = CoCreateInstance(&k_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IBaseFilter, (void **)&filters[f]);
            } else if (graphs[g]) {
                int sub = (int)rng_u32(&rng, 3);
                if (sub == 0) {
                    WCHAR nm[32];
                    wsprintfW(nm, L"F_%d", f);
                    hr = IGraphBuilder_AddFilter(graphs[g], filters[f], nm);
                } else if (sub == 1) {
                    hr = IGraphBuilder_RemoveFilter(graphs[g], filters[f]);
                } else {
                    IEnumFilters *ef = NULL;
                    hr = IGraphBuilder_EnumFilters(graphs[g], &ef);
                    if (ef) IEnumFilters_Release(ef);
                }
            } else {
                IBaseFilter_Release(filters[f]); filters[f] = NULL; hr = S_OK;
            }
            diff_emit_hr("media", seed, step, "DSFilter", hr, st);
            break;
        }
        case 8: { /* DirectShow IMediaControl QI / Run / Pause / Stop / Release */
            int g = (int)rng_u32(&rng, 2);
            HRESULT hr = E_FAIL;
            if (!mctrls[g] && graphs[g]) {
                hr = IGraphBuilder_QueryInterface(graphs[g], &IID_IMediaControl, (void **)&mctrls[g]);
            } else if (mctrls[g]) {
                int sub = (int)rng_u32(&rng, 4);
                if (sub == 0) hr = IMediaControl_Run(mctrls[g]);
                else if (sub == 1) hr = IMediaControl_Pause(mctrls[g]);
                else if (sub == 2) hr = IMediaControl_Stop(mctrls[g]);
                else { IMediaControl_Release(mctrls[g]); mctrls[g] = NULL; hr = S_OK; }
            }
            diff_emit_hr("media", seed, step, "DSCtrl", hr, st);
            break;
        }
        case 9: { /* WASAPI IMMDeviceEnumerator Create / Release */
            HRESULT hr;
            if (!mmenum) {
                hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                                      &IID_IMMDeviceEnumerator, (void **)&mmenum);
            } else if (rng_u32(&rng, 4) == 0) {
                for (int n = 0; n < 3; n++) {
                    if (notif_reg[n]) {
                        IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(mmenum, &notifs[n].iface);
                        notif_reg[n] = 0;
                    }
                }
                IMMDeviceEnumerator_Release(mmenum); mmenum = NULL; hr = S_OK;
            } else {
                IMMDeviceCollection *col = NULL;
                hr = IMMDeviceEnumerator_EnumAudioEndpoints(mmenum, eAll, DEVICE_STATE_ACTIVE, &col);
                if (col) IMMDeviceCollection_Release(col);
            }
            diff_emit_hr("media", seed, step, "MMEnum", hr, st);
            break;
        }
        case 10: { /* WASAPI IMMNotificationClient Register / Unregister churn! */
            int n = (int)rng_u32(&rng, 3);
            HRESULT hr = E_FAIL;
            if (mmenum) {
                if (rng_u32(&rng, 2)) {
                    hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(mmenum, &notifs[n].iface);
                    if (SUCCEEDED(hr)) notif_reg[n]++;
                } else {
                    hr = IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(mmenum, &notifs[n].iface);
                    if (SUCCEEDED(hr) && notif_reg[n] > 0) notif_reg[n]--;
                }
            }
            diff_emit_hr("media", seed, step, "MMNotif", hr, st);
            break;
        }
        case 11: { /* WASAPI GetDefaultAudioEndpoint */
            int d = PICK_FREE(mmdevs, 2, &rng);
            HRESULT hr = E_FAIL;
            if (mmenum) {
                EDataFlow fl = rng_u32(&rng, 3) ? eRender : eCapture;
                ERole rl = (ERole)rng_u32(&rng, 3);
                IMMDevice *tmp = NULL;
                hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(mmenum, fl, rl, &tmp);
                if (SUCCEEDED(hr) && tmp) {
                    if (mmdevs[d]) IMMDevice_Release(mmdevs[d]);
                    mmdevs[d] = tmp;
                }
            }
            diff_emit_hr("media", seed, step, "MMDefDev", hr, st);
            break;
        }
        case 12: { /* WASAPI Activate IAudioClient */
            int d = PICK_LIVE(mmdevs, 2, &rng);
            HRESULT hr = E_FAIL;
            if (mmdevs[d]) {
                if (ac[d]) { IAudioClient_Release(ac[d]); ac[d] = NULL; }
                hr = IMMDevice_Activate(mmdevs[d], &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac[d]);
            }
            diff_emit_hr("media", seed, step, "ACActivate", hr, st);
            break;
        }
        case 13: { /* IAudioClient Initialize / GetMixFormat / GetBufferSize */
            int d = PICK_LIVE(ac, 2, &rng);
            HRESULT hr = E_FAIL;
            if (ac[d]) {
                WAVEFORMATEX *mix = NULL;
                hr = IAudioClient_GetMixFormat(ac[d], &mix);
                if (SUCCEEDED(hr) && mix) {
                    hr = IAudioClient_Initialize(ac[d], AUDCLNT_SHAREMODE_SHARED, 0,
                                                 200000, 0, mix, NULL);
                    UINT32 bsz = 0;
                    IAudioClient_GetBufferSize(ac[d], &bsz);
                    CoTaskMemFree(mix);
                }
            }
            diff_emit_hr("media", seed, step, "ACInit", hr, st);
            break;
        }
        case 14: { /* IAudioClient Start / Stop / Reset / GetService / Release (out-of-order!) */
            int d = PICK_LIVE(ac, 2, &rng);
            HRESULT hr = E_FAIL;
            if (ac[d]) {
                int sub = (int)rng_u32(&rng, 5);
                if (sub == 0) hr = IAudioClient_Start(ac[d]);
                else if (sub == 1) hr = IAudioClient_Stop(ac[d]);
                else if (sub == 2) hr = IAudioClient_Reset(ac[d]);
                else if (sub == 3) {
                    IAudioRenderClient *rc = NULL;
                    hr = IAudioClient_GetService(ac[d], &k_IID_IAudioRenderClient, (void **)&rc);
                    if (rc) IAudioRenderClient_Release(rc);
                } else {
                    IAudioClient_Release(ac[d]); ac[d] = NULL; hr = S_OK;
                }
            }
            diff_emit_hr("media", seed, step, "ACState", hr, st);
            break;
        }
        case 15: { /* IAudioClient3 Activate / GetSharedModeEnginePeriod / InitializeSharedAudioStream */
            int d = ac3[0] || ac3[1] ? PICK_LIVE(ac3, 2, &rng) : PICK_LIVE(mmdevs, 2, &rng);
            HRESULT hr = E_FAIL;
            if (!ac3[d] && mmdevs[d]) {
                hr = IMMDevice_Activate(mmdevs[d], &k_IID_IAudioClient3, CLSCTX_ALL, NULL, (void **)&ac3[d]);
            } else if (ac3[d]) {
                WAVEFORMATEX *mix = NULL;
                hr = IAudioClient3_GetMixFormat(ac3[d], &mix);
                if (SUCCEEDED(hr) && mix) {
                    UINT32 dp = 0, fp = 0, minp = 0, maxp = 0;
                    hr = IAudioClient3_GetSharedModeEnginePeriod(ac3[d], mix, &dp, &fp, &minp, &maxp);
                    if (SUCCEEDED(hr) && minp > 0)
                        IAudioClient3_InitializeSharedAudioStream(ac3[d], 0, minp, mix, NULL);
                    CoTaskMemFree(mix);
                }
                if (rng_u32(&rng, 2)) { IAudioClient3_Release(ac3[d]); ac3[d] = NULL; }
            }
            diff_emit_hr("media", seed, step, "AC3Op", hr, st);
            break;
        }
        case 16: { /* ISpatialAudioClient Activate / Query / EnumFormats / Release */
            int d = sac[0] || sac[1] ? PICK_LIVE(sac, 2, &rng) : PICK_LIVE(mmdevs, 2, &rng);
            HRESULT hr = E_FAIL;
            if (!sac[d] && mmdevs[d]) {
                hr = IMMDevice_Activate(mmdevs[d], &k_IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac[d]);
            } else if (sac[d]) {
                UINT32 maxd = 0;
                hr = ISpatialAudioClient_GetMaxDynamicObjectCount(sac[d], &maxd);
                IAudioFormatEnumerator *fe = NULL;
                if (SUCCEEDED(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac[d], &fe)) && fe) {
                    UINT32 cnt = 0;
                    IAudioFormatEnumerator_GetCount(fe, &cnt);
                    if (cnt > 0) {
                        WAVEFORMATEX *fmt = NULL;
                        if (SUCCEEDED(IAudioFormatEnumerator_GetFormat(fe, 0, &fmt)) && fmt)
                            ISpatialAudioClient_IsAudioObjectFormatSupported(sac[d], fmt);
                    }
                    IAudioFormatEnumerator_Release(fe);
                }
                if (rng_u32(&rng, 2)) { ISpatialAudioClient_Release(sac[d]); sac[d] = NULL; }
            }
            diff_emit_hr("media", seed, step, "SpatialAC", hr, st);
            break;
        }
        case 17: { /* DirectInput8Create / EnumDevices / Release */
            HRESULT hr;
            if (!di8) {
                hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                        &IID_IDirectInput8W, (void **)&di8, NULL);
            } else if (rng_u32(&rng, 3) != 0) {
                int cnt = 0;
                hr = IDirectInput8_EnumDevices(di8, DI8DEVCLASS_ALL, di_enum_cb, &cnt, DIEDFL_ALLDEVICES);
            } else {
                IDirectInput8_Release(di8); di8 = NULL; hr = S_OK;
            }
            diff_emit_hr("media", seed, step, "DI8Op", hr, st);
            break;
        }
        case 18: { /* DirectInput8 CreateDevice / SetDataFormat / Acquire / Poll / GetDeviceState */
            int d = (int)rng_u32(&rng, 2);
            HRESULT hr = E_FAIL;
            if (!didev[d] && di8) {
                const GUID *gid = (d == 0) ? &GUID_SysKeyboard : &GUID_SysMouse;
                hr = IDirectInput8_CreateDevice(di8, gid, &didev[d], NULL);
            } else if (didev[d]) {
                int sub = (int)rng_u32(&rng, 5);
                if (sub == 0) {
                    hr = IDirectInputDevice8_SetDataFormat(didev[d], d == 0 ? &c_dfDIKeyboard : &c_dfDIMouse);
                } else if (sub == 1) {
                    hr = IDirectInputDevice8_Acquire(didev[d]);
                } else if (sub == 2) {
                    BYTE state[256];
                    memset(state, 0, sizeof(state));
                    hr = IDirectInputDevice8_GetDeviceState(didev[d], d == 0 ? 256 : (DWORD)sizeof(DIMOUSESTATE), state);
                } else if (sub == 3) {
                    hr = IDirectInputDevice8_Unacquire(didev[d]);
                } else {
                    IDirectInputDevice8_Release(didev[d]); didev[d] = NULL; hr = S_OK;
                }
            }
            diff_emit_hr("media", seed, step, "DIDevOp", hr, st);
            break;
        }
        case 19: { /* XInputGetState / GetCapabilities / SetState (indices 0..4!) */
            DWORD uid = (DWORD)rng_u32(&rng, 5);
            DWORD rc = ERROR_DEVICE_NOT_CONNECTED;
            if (g_xi.GetState) {
                int sub = (int)rng_u32(&rng, 3);
                if (sub == 0) {
                    XINPUT_STATE xs;
                    memset(&xs, 0, sizeof(xs));
                    rc = g_xi.GetState(uid, &xs);
                } else if (sub == 1 && g_xi.GetCapabilities) {
                    XINPUT_CAPABILITIES xc;
                    memset(&xc, 0, sizeof(xc));
                    rc = g_xi.GetCapabilities(uid, XINPUT_FLAG_GAMEPAD, &xc);
                } else if (g_xi.SetState) {
                    XINPUT_VIBRATION xv = { 0, 0 };
                    rc = g_xi.SetState(uid, &xv);
                }
            }
            diff_emit("media", seed, step, "XInput", (long)rc, 0, st);
            break;
        }
        case 20: { /* HidD_GetHidGuid + HidD_GetAttributes / GetPreparsedData on invalid handle */
            GUID hg;
            memset(&hg, 0, sizeof(hg));
            HidD_GetHidGuid(&hg);
            HIDD_ATTRIBUTES ha;
            ha.Size = sizeof(ha);
            BOOL ok = HidD_GetAttributes(INVALID_HANDLE_VALUE, &ha);
            PHIDP_PREPARSED_DATA ppd = NULL;
            if (rng_u32(&rng, 2)) HidD_GetPreparsedData(INVALID_HANDLE_VALUE, &ppd);
            diff_emit("media", seed, step, "HidD", ok != 0, GetLastError(), st);
            break;
        }
        case 21: { /* HidP_GetCaps / GetButtonCaps / GetValueCaps on fuzz/malformed preparsed blob */
            BYTE fake_ppd[64];
            for (int b = 0; b < 64; b++) fake_ppd[b] = (BYTE)((seed + step * 13 + b) & 0xff);
            HIDP_CAPS caps;
            memset(&caps, 0, sizeof(caps));
            NTSTATUS ns = HidP_GetCaps((PHIDP_PREPARSED_DATA)fake_ppd, &caps);
            USHORT nb = 2;
            HIDP_BUTTON_CAPS bc[2];
            HidP_GetButtonCaps(HidP_Input, bc, &nb, (PHIDP_PREPARSED_DATA)fake_ppd);
            diff_emit_hr("media", seed, step, "HidP", (HRESULT)ns, st);
            break;
        }
        case 22: { /* Release IMMDevice while IAudioClient/ISpatialAudioClient still alive */
            int d = (int)rng_u32(&rng, 2);
            int had = 0;
            if (mmdevs[d]) { IMMDevice_Release(mmdevs[d]); mmdevs[d] = NULL; had = 1; }
            diff_emit("media", seed, step, "MMRelDev", had, 0, st);
            break;
        }
        case 23: { /* DirectShow RenderFile error path */
            int g = (int)rng_u32(&rng, 2);
            HRESULT hr = graphs[g] ? IGraphBuilder_RenderFile(graphs[g], L"C:\\titania_no_such_1440.avi", NULL) : E_POINTER;
            diff_emit_hr("media", seed, step, "DSRenderErr", hr, st);
            break;
        }
        case 24: { /* DirectInput8 SetProperty (DIPROP_BUFFERSIZE) + GetDeviceData */
            int d = (int)rng_u32(&rng, 2);
            HRESULT hr = E_FAIL;
            if (didev[d]) {
                DIPROPDWORD dp;
                dp.diph.dwSize = sizeof(dp);
                dp.diph.dwHeaderSize = sizeof(DIPROPHEADER);
                dp.diph.dwObj = 0;
                dp.diph.dwHow = DIPH_DEVICE;
                dp.dwData = 16;
                hr = IDirectInputDevice8_SetProperty(didev[d], DIPROP_BUFFERSIZE, &dp.diph);
                DIDEVICEOBJECTDATA od[4];
                DWORD cnt = 4;
                IDirectInputDevice8_GetDeviceData(didev[d], sizeof(DIDEVICEOBJECTDATA), od, &cnt, 0);
            }
            diff_emit_hr("media", seed, step, "DIBufData", hr, st);
            break;
        }
        case 25: { /* Nested MFStartup / MFShutdown balance */
            HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
            if (SUCCEEDED(hr)) MFShutdown();
            diff_emit_hr("media", seed, step, "MFNestStart", hr, st);
            break;
        }
        }
    }

    /* Cleanup */
    for (int i = 0; i < 2; i++) if (didev[i]) IDirectInputDevice8_Release(didev[i]);
    if (di8) IDirectInput8_Release(di8);
    for (int i = 0; i < 2; i++) if (sac[i]) ISpatialAudioClient_Release(sac[i]);
    for (int i = 0; i < 2; i++) if (ac3[i]) IAudioClient3_Release(ac3[i]);
    for (int i = 0; i < 2; i++) if (ac[i]) IAudioClient_Release(ac[i]);
    for (int i = 0; i < 2; i++) if (mmdevs[i]) IMMDevice_Release(mmdevs[i]);
    if (mmenum) {
        for (int n = 0; n < 3; n++) {
            while (notif_reg[n] > 0) {
                IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(mmenum, &notifs[n].iface);
                notif_reg[n]--;
            }
        }
        IMMDeviceEnumerator_Release(mmenum);
    }
    for (int i = 0; i < 2; i++) if (mctrls[i]) { IMediaControl_Stop(mctrls[i]); IMediaControl_Release(mctrls[i]); }
    for (int i = 0; i < 3; i++) if (filters[i]) IBaseFilter_Release(filters[i]);
    for (int i = 0; i < 2; i++) if (graphs[i]) IGraphBuilder_Release(graphs[i]);
    for (int i = 0; i < 2; i++) if (resolvers[i]) IMFSourceResolver_Release(resolvers[i]);
    for (int i = 0; i < 2; i++) if (topos[i]) IMFTopology_Release(topos[i]);
    for (int i = 0; i < 3; i++) if (samples[i]) IMFSample_Release(samples[i]);
    for (int i = 0; i < 3; i++) if (bufs[i]) IMFMediaBuffer_Release(bufs[i]);
    for (int i = 0; i < 3; i++) if (mtypes[i]) IMFMediaType_Release(mtypes[i]);
    for (int i = 0; i < 3; i++) if (attrs[i]) IMFAttributes_Release(attrs[i]);
    if (SUCCEEDED(mf_up)) MFShutdown();
}

/* =========================================================================
 * Deterministic Regression Checks (pinned from discovered bugs)
 * ========================================================================= */
static void run_pinned_regressions(HttpSrv *srv)
{
    /* Regression: WinHTTP close-inside-callback across SENDREQUEST_COMPLETE,
     * HEADERS_AVAILABLE, and DATA_AVAILABLE must neither deadlock nor crash. */
    static const DWORD masks[3] = {
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE,
        WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE,
        WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE
    };
    for (int i = 0; i < 3; i++) {
        HINTERNET s = WinHttpOpen(L"TitaniaReg/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
        CHECK(s != NULL, "reg winhttp open[%d]", i);
        if (!s) continue;
        WinHttpSetTimeouts(s, 2000, 2000, 2000, 2000);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", srv->port, 0);
        HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", L"/ok", NULL, WINHTTP_NO_REFERER,
                                             WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
        WhReqCtx *ctx = (WhReqCtx *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WhReqCtx));
        if (r && ctx) {
            ctx->refs = 1;
            ctx->hreq = r;
            ctx->close_on_mask = masks[i];
            ctx->chain_ops = 1;
            ctx->ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
            ctx->ev_closing = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD_PTR cp = (DWORD_PTR)ctx;
            WinHttpSetOption(r, WINHTTP_OPTION_CONTEXT_VALUE, &cp, sizeof(cp));
            WinHttpSetStatusCallback(r, wh_async_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
            BOOL ok = WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, cp);
            CHECK(ok, "reg winhttp send[%d] gle=%lu", i, (unsigned long)GetLastError());
            DWORD w1 = WaitForSingleObject(ctx->ev_done, 3000);
            DWORD w2 = WaitForSingleObject(ctx->ev_closing, 3000);
            CHECK(w1 == WAIT_OBJECT_0 && w2 == WAIT_OBJECT_0 && ctx->close_in_cb_done == 1,
                  "reg winhttp close-in-cb[%d] w1=%lu w2=%lu done=%ld",
                  i, (unsigned long)w1, (unsigned long)w2, (long)ctx->close_in_cb_done);
            if (InterlockedExchange(&ctx->closed_flag, 1) == 0)
                WinHttpCloseHandle(r);
        }
        if (ctx) wh_ctx_release(ctx);
        if (c) WinHttpCloseHandle(c);
        WinHttpCloseHandle(s);
    }

    /* Regression: WinHttpCloseHandle(NULL) after WinHttpOpen returns FALSE + ERROR_INVALID_HANDLE. */
    SetLastError(0);
    BOOL wh_null = WinHttpCloseHandle(NULL);
    DWORD wh_gle = GetLastError();
    CHECK(!wh_null && wh_gle == ERROR_INVALID_HANDLE,
          "reg WinHttpCloseHandle(NULL) post-open ok=%d gle=%lu", wh_null, (unsigned long)wh_gle);

    /* Regression: RestoreDC out-of-range level sets ERROR_INVALID_PARAMETER on x64, preserves GLE on i386/WOW64. */
    HDC rdc = CreateCompatibleDC(NULL);
    CHECK(rdc != NULL, "reg CreateCompatibleDC failed");
    if (rdc) {
        SetLastError(0);
        BOOL rok = RestoreDC(rdc, 1);
        DWORD rgle = GetLastError();
#if defined(_WIN64)
        DWORD exp_rgle = ERROR_INVALID_PARAMETER;
#else
        DWORD exp_rgle = 0;
#endif
        CHECK(!rok && rgle == exp_rgle,
              "reg RestoreDC(out-of-range) ok=%d gle=%lu exp=%lu",
              rok, (unsigned long)rgle, (unsigned long)exp_rgle);
        DeleteDC(rdc);
    }
}

static int parse_pool_arg(const char *s)
{
    if (!strcmp(s, "0") || !strcmp(s, "winhttp")) return 0;
    if (!strcmp(s, "1") || !strcmp(s, "advapi")) return 1;
    if (!strcmp(s, "2") || !strcmp(s, "gdi")) return 2;
    if (!strcmp(s, "3") || !strcmp(s, "media")) return 3;
    return -1;
}

int main(int argc, char **argv)
{
    int single_seed = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) {
            g_base_seed = (uint64_t)strtoul(argv[++i], NULL, 0);
            single_seed = 1;
        } else if (!strcmp(argv[i], "--seeds") && i + 1 < argc) {
            g_seeds_per_pool = atoi(argv[++i]);
            single_seed = 0;
        } else if (!strcmp(argv[i], "--steps") && i + 1 < argc) {
            g_fixed_steps = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--pool") && i + 1 < argc) {
            g_pool_filter = parse_pool_arg(argv[++i]);
        } else if (!strcmp(argv[i], "--heavy")) {
            g_seeds_per_pool = 200;
            single_seed = 0;
        } else if (!strcmp(argv[i], "--diff-log")) {
            g_diff_log = 1;
        } else if (!strcmp(argv[i], "--verbose")) {
            g_verbose = 1;
        }
    }
    if (single_seed) g_seeds_per_pool = 1;
    if (g_seeds_per_pool < 1) g_seeds_per_pool = 1;

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_wininet_api();

    HttpSrv srv;
    int srv_ok = 0;
    if (g_pool_filter == -1 || g_pool_filter == 0) {
        srv_ok = http_srv_start(&srv);
        CHECK(srv_ok, "loopback HTTP server failed to start");
    }

    if (g_pool_filter == -1 || g_pool_filter == 0) {
        if (srv_ok) {
            for (int i = 0; i < g_seeds_per_pool; i++) {
                uint64_t sd = g_base_seed + (uint64_t)i;
                if (g_verbose) printf("[pool 0 winhttp] seed=%lu\n", (unsigned long)sd);
                run_pool_winhttp(sd, &srv);
            }
            if (!g_diff_log) run_pinned_regressions(&srv);
        }
    }
    if (g_pool_filter == -1 || g_pool_filter == 1) {
        for (int i = 0; i < g_seeds_per_pool; i++) {
            uint64_t sd = g_base_seed + (uint64_t)i;
            if (g_verbose) printf("[pool 1 advapi] seed=%lu\n", (unsigned long)sd);
            run_pool_advapi(sd);
        }
    }
    if (g_pool_filter == -1 || g_pool_filter == 2) {
        for (int i = 0; i < g_seeds_per_pool; i++) {
            uint64_t sd = g_base_seed + (uint64_t)i;
            if (g_verbose) printf("[pool 2 gdi] seed=%lu\n", (unsigned long)sd);
            run_pool_gdi(sd);
        }
    }
    if (g_pool_filter == -1 || g_pool_filter == 3) {
        /* Hold one outer MFStartup across seeds so per-seed MFStartup/MFShutdown tests nested
         * refcounting without triggering Win11 mfplat 1->0->1 work-queue teardown deadlocks. */
        HRESULT mf_outer = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
        for (int i = 0; i < g_seeds_per_pool; i++) {
            uint64_t sd = g_base_seed + (uint64_t)i;
            if (g_verbose) printf("[pool 3 media] seed=%lu\n", (unsigned long)sd);
            run_pool_media(sd);
        }
        if (SUCCEEDED(mf_outer)) MFShutdown();
    }

    if (srv_ok) http_srv_stop(&srv);
    if (SUCCEEDED(co)) CoUninitialize();
    WSACleanup();

    if (g_fails) {
        printf("TEST_P7F2_SEQ_FUZZ_SEC_1440 FAILED (%d failures, %lu steps)\n", g_fails, g_total_steps);
        return 1;
    }
    printf("TEST_P7F2_SEQ_FUZZ_SEC_1440 OK (%d seeds/pool, %lu steps)\n", g_seeds_per_pool, g_total_steps);
    return 0;
}
