/*
 * Focused dual-arch regression test for Bug Hunt 91 P2 perf5:
 *   - H91-PRF-07 (src/ws2_32_dns.cpp, src/rtl.cpp):
 *     WSAHtons / WSANtohs, inet_addr, inet_ntoa, inet_pton / InetPtonW,
 *     inet_ntop / InetNtopW (stack SBO, >63-char & non-ASCII slow paths,
 *     page-boundary NUL without over-read, inline IPv4 formatting, TLS cache,
 *     error-code parity, XMM6-15 preservation).
 *   - H91-PRF-09 (src/ntdll_obj.cpp):
 *     NtCreateEvent / NtCreateMutant / NtCreateSemaphore / NtCreateTimer
 *     (unnamed NULL OA & valid unnamed OA fast paths incl. OBJ_INHERIT,
 *     named OBJ_OPENIF/collision, probe-before-arg & error-code parity,
 *     LastError preservation, XMM6-15 preservation).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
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
#define XMM_GUARD_BEGIN() xmm128_t _xmm_saved[10]; load_xmm_canary(_xmm_saved)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_saved), "XMM6-15 clobbered in %s", (tag))
#else
#define XMM_GUARD_BEGIN() do {} while (0)
#define XMM_GUARD_END(tag) do { (void)(tag); } while (0)
#endif

/* ---- Winsock minimal defs (loaded dynamically from ws2_32.dll) ---- */
typedef UINT_PTR WS_SOCKET;
#define WS_INVALID_SOCKET (~(WS_SOCKET)0)
#define WS_SOCKET_ERROR   (-1)
#define WS_AF_INET        2
#define WS_AF_INET6       23
#define WS_SOCK_DGRAM     2
#define WS_IPPROTO_UDP    17
#define WS_WSAEFAULT      10014
#define WS_WSAEINVAL      10022
#define WS_WSAENOTSOCK    10038
#define WS_WSAEAFNOSUPPORT 10047

typedef struct { uint32_t s_addr; } ws_in_addr;
typedef struct {
    WORD wVersion, wHighVersion;
#ifdef __x86_64__
    unsigned short iMaxSockets, iMaxUdpDg;
    char *lpVendorInfo;
    char szDescription[257];
    char szSystemStatus[129];
#else
    char szDescription[257];
    char szSystemStatus[129];
    unsigned short iMaxSockets, iMaxUdpDg;
    char *lpVendorInfo;
#endif
} WS_WSADATA;

typedef int (WINAPI *pfn_WSAStartup)(WORD, WS_WSADATA *);
typedef int (WINAPI *pfn_WSACleanup)(void);
typedef int (WINAPI *pfn_WSAGetLastError)(void);
typedef void (WINAPI *pfn_WSASetLastError)(int);
typedef WS_SOCKET (WINAPI *pfn_socket)(int, int, int);
typedef int (WINAPI *pfn_closesocket)(WS_SOCKET);
typedef int (WINAPI *pfn_WSAHtons)(WS_SOCKET, USHORT, USHORT *);
typedef int (WINAPI *pfn_WSANtohs)(WS_SOCKET, USHORT, USHORT *);
typedef ULONG (WINAPI *pfn_inet_addr)(const char *);
typedef char *(WINAPI *pfn_inet_ntoa)(ws_in_addr);
typedef int (WINAPI *pfn_inet_pton)(int, const char *, void *);
typedef int (WINAPI *pfn_InetPtonW)(int, LPCWSTR, void *);
typedef const char *(WINAPI *pfn_inet_ntop)(int, const void *, char *, size_t);
typedef LPCWSTR (WINAPI *pfn_InetNtopW)(int, const void *, LPWSTR, size_t);

static pfn_inet_ntoa g_inet_ntoa = NULL;
static pfn_WSAGetLastError g_wsa_gle = NULL;

static DWORD WINAPI ntoa_thread_proc(LPVOID arg)
{
    (void)arg;
    ws_in_addr a;
    a.s_addr = 0xFF00690Au; /* 10.105.0.255 */
    char *s = g_inet_ntoa(a);
    CHECK(s != NULL && strcmp(s, "10.105.0.255") == 0, "worker thread inet_ntoa got '%s'", s ? s : "(null)");
    CHECK(g_wsa_gle() == 0, "worker thread inet_ntoa cleared WSA error");
    return 0;
}

static void test_ws2_32_dns(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibraryA(ws2_32.dll)");
    if (!ws2) return;

    pfn_WSAStartup pWSAStartup = (pfn_WSAStartup)GetProcAddress(ws2, "WSAStartup");
    pfn_WSACleanup pWSACleanup = (pfn_WSACleanup)GetProcAddress(ws2, "WSACleanup");
    pfn_WSAGetLastError pWSAGetLastError = (pfn_WSAGetLastError)GetProcAddress(ws2, "WSAGetLastError");
    pfn_WSASetLastError pWSASetLastError = (pfn_WSASetLastError)GetProcAddress(ws2, "WSASetLastError");
    pfn_socket psocket = (pfn_socket)GetProcAddress(ws2, "socket");
    pfn_closesocket pclosesocket = (pfn_closesocket)GetProcAddress(ws2, "closesocket");
    pfn_WSAHtons pWSAHtons = (pfn_WSAHtons)GetProcAddress(ws2, "WSAHtons");
    pfn_WSANtohs pWSANtohs = (pfn_WSANtohs)GetProcAddress(ws2, "WSANtohs");
    pfn_inet_addr pinet_addr = (pfn_inet_addr)GetProcAddress(ws2, "inet_addr");
    pfn_inet_ntoa pinet_ntoa = (pfn_inet_ntoa)GetProcAddress(ws2, "inet_ntoa");
    pfn_inet_pton pinet_pton = (pfn_inet_pton)GetProcAddress(ws2, "inet_pton");
    pfn_InetPtonW pInetPtonW = (pfn_InetPtonW)GetProcAddress(ws2, "InetPtonW");
    pfn_inet_ntop pinet_ntop = (pfn_inet_ntop)GetProcAddress(ws2, "inet_ntop");
    pfn_InetNtopW pInetNtopW = (pfn_InetNtopW)GetProcAddress(ws2, "InetNtopW");
    g_inet_ntoa = pinet_ntoa;
    g_wsa_gle = pWSAGetLastError;

    WS_WSADATA wd;
    memset(&wd, 0, sizeof(wd));
    CHECK(pWSAStartup(0x0202, &wd) == 0, "WSAStartup");

    /* Guarded 2-page region: page 0 = RW (or RO), page 1 = NOACCESS */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(guard != NULL && ro_page != NULL, "VirtualAlloc guard/ro");
    DWORD old_prot = 0;
    CHECK(VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect NOACCESS");
    void *noacc = guard + 4096;

    /* ---- WSAHtons / WSANtohs ---- */
    WS_SOCKET sk = psocket(WS_AF_INET, WS_SOCK_DGRAM, WS_IPPROTO_UDP);
    CHECK(sk != WS_INVALID_SOCKET, "socket(UDP)");
    {
        USHORT out = 0;
        XMM_GUARD_BEGIN();
        int r1 = pWSAHtons(sk, 0x1234, &out);
        int r2 = pWSANtohs(sk, out, &out);
        XMM_GUARD_END("WSAHtons/WSANtohs");
        CHECK(r1 == 0 && r2 == 0 && out == 0x1234, "WSAHtons/WSANtohs roundtrip got r1=%d r2=%d out=0x%x", r1, r2, out);

        CHECK(pWSAHtons(sk, 0xABCD, &out) == 0 && out == 0xCDAB, "WSAHtons 0xABCD -> 0x%x", out);
        CHECK(pWSAHtons(WS_INVALID_SOCKET, 1, &out) == WS_SOCKET_ERROR && pWSAGetLastError() == WS_WSAENOTSOCK, "WSAHtons invalid sock");
        CHECK(pWSANtohs(WS_INVALID_SOCKET, 1, &out) == WS_SOCKET_ERROR && pWSAGetLastError() == WS_WSAENOTSOCK, "WSANtohs invalid sock");
        CHECK(pWSAHtons(sk, 1, NULL) == WS_SOCKET_ERROR && pWSAGetLastError() == WS_WSAEFAULT, "WSAHtons NULL out");
        CHECK(pWSANtohs(sk, 1, (USHORT *)ro_page) == WS_SOCKET_ERROR && pWSAGetLastError() == WS_WSAEFAULT, "WSANtohs RO out");
    }
    pclosesocket(sk);

    /* ---- inet_addr ---- */
    {
        XMM_GUARD_BEGIN();
        ULONG a1 = pinet_addr("127.0.0.1");
        ULONG a2 = pinet_addr("192.168.1.254");
        ULONG a3 = pinet_addr("0.0.0.0");
        ULONG a4 = pinet_addr(" ");
        XMM_GUARD_END("inet_addr");
        CHECK(a1 == 0x0100007Fu, "inet_addr 127.0.0.1 got 0x%lx", (unsigned long)a1);
        CHECK(a2 == 0xFE01A8C0u, "inet_addr 192.168.1.254 got 0x%lx", (unsigned long)a2);
        CHECK(a3 == 0x00000000u, "inet_addr 0.0.0.0");
        CHECK(a4 == 0x00000000u, "inet_addr lone space");

        CHECK(pinet_addr("255.255.255.255") == 0xFFFFFFFFu, "inet_addr 255.255.255.255");
        CHECK(pinet_addr("1.2.3 .4") == 0x03000201u, "inet_addr trailing space");
        CHECK(pinet_addr("0x7f000001") == 0x0100007Fu, "inet_addr hex");
        CHECK(pinet_addr(" 1.2.3.4") == 0xFFFFFFFFu, "inet_addr leading space rejected");
        CHECK(pinet_addr("1.2.3.4x") == 0xFFFFFFFFu, "inet_addr trailing garbage rejected");
        CHECK(pinet_addr("") == 0xFFFFFFFFu, "inet_addr empty");

        /* SBO boundary: exact 63 chars and >63 chars slow path */
        char s63[64], s90[91];
        memcpy(s63, "1.2.3.4", 7); memset(s63 + 7, ' ', 56); s63[63] = '\0';
        memcpy(s90, "1.2.3.4", 7); memset(s90 + 7, ' ', 83); s90[90] = '\0';
        CHECK(pinet_addr(s63) == 0x04030201u, "inet_addr 63-char SBO boundary");
        CHECK(pinet_addr(s90) == 0x04030201u, "inet_addr 90-char slow fallback");
        memset(s90, 'z', 90); s90[90] = '\0';
        CHECK(pinet_addr(s90) == 0xFFFFFFFFu, "inet_addr 90-char invalid");

        /* Page-boundary NUL right before NOACCESS page */
        char *edge_a = (char *)(guard + 4096 - 10);
        memcpy(edge_a, "10.20.3.4", 10);
        CHECK(pinet_addr(edge_a) == 0x0403140Au, "inet_addr page-edge string");

        /* NULL / NOACCESS */
        pWSASetLastError(0);
        CHECK(pinet_addr(NULL) == 0xFFFFFFFFu && pWSAGetLastError() == WS_WSAEFAULT, "inet_addr NULL");
        pWSASetLastError(0);
        CHECK(pinet_addr((const char *)noacc) == 0xFFFFFFFFu && pWSAGetLastError() == WS_WSAEFAULT, "inet_addr NOACCESS");
    }

    /* ---- inet_ntoa ---- */
    {
        /* Warm TLS cache once, then check XMM6-15 on hot calls */
        ws_in_addr a0 = { 0x0100007Fu };
        char *s0 = pinet_ntoa(a0);
        CHECK(s0 != NULL && strcmp(s0, "127.0.0.1") == 0, "inet_ntoa warmup '%s'", s0 ? s0 : "(null)");

        pWSASetLastError(WS_WSAEINVAL);
        ws_in_addr a1 = { 0xFF690900u }; /* 0.9.105.255 */
        ws_in_addr a2 = { 0xC864630Au }; /* 10.99.100.200 */
        XMM_GUARD_BEGIN();
        char *s1 = pinet_ntoa(a1);
        int eq1 = s1 != NULL && strcmp(s1, "0.9.105.255") == 0;
        char *s2 = pinet_ntoa(a2);
        int eq2 = s2 != NULL && strcmp(s2, "10.99.100.200") == 0;
        XMM_GUARD_END("inet_ntoa");
        CHECK(eq1, "inet_ntoa 0.9.105.255");
        CHECK(eq2, "inet_ntoa 10.99.100.200");
        CHECK(pWSAGetLastError() == 0, "inet_ntoa clears WSA error");

        HANDLE th = CreateThread(NULL, 0, ntoa_thread_proc, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread inet_ntoa");
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }

    /* ---- inet_pton / InetPtonW ---- */
    {
        uint8_t b4[4] = {0}, b6[16] = {0};
        XMM_GUARD_BEGIN();
        int r4 = pinet_pton(WS_AF_INET, "192.0.2.128", b4);
        int r6 = pinet_pton(WS_AF_INET6, "2001:db8::1", b6);
        XMM_GUARD_END("inet_pton");
        CHECK(r4 == 1 && b4[0] == 192 && b4[1] == 0 && b4[2] == 2 && b4[3] == 128, "inet_pton IPv4");
        static const uint8_t exp_v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        CHECK(r6 == 1 && memcmp(b6, exp_v6, 16) == 0, "inet_pton IPv6");

        /* Partial parse on trailing char writes parsed IPv4, returns 0, preserves WSA error in A */
        memset(b4, 0xAA, 4);
        pWSASetLastError(WS_WSAENOTSOCK);
        CHECK(pinet_pton(WS_AF_INET, "1.1.1.0a", b4) == 0, "inet_pton partial ret 0");
        CHECK(b4[0] == 1 && b4[1] == 1 && b4[2] == 1 && b4[3] == 0, "inet_pton partial wrote 1.1.1.0");
        CHECK(pWSAGetLastError() == WS_WSAENOTSOCK, "inet_pton does not overwrite WSA error on 0");

        /* Long (>63 chars) slow path for inet_pton */
        char long_a[80];
        memcpy(long_a, "10.20.30.40", 11);
        memset(long_a + 11, 'x', 68);
        long_a[79] = '\0';
        memset(b4, 0, 4);
        CHECK(pinet_pton(WS_AF_INET, long_a, b4) == 0 && b4[0] == 10 && b4[3] == 40, "inet_pton long slow fallback");

        /* InetPtonW fast path (ASCII) + XMM6-15 */
        memset(b4, 0, 4);
        memset(b6, 0, 16);
        int w4, w6;
        {
            XMM_GUARD_BEGIN();
            w4 = pInetPtonW(WS_AF_INET, L"172.16.254.1", b4);
            w6 = pInetPtonW(WS_AF_INET6, L"::ffff:192.0.2.128", b6);
            XMM_GUARD_END("InetPtonW");
        }
        CHECK(w4 == 1 && b4[0] == 172 && b4[1] == 16 && b4[2] == 254 && b4[3] == 1, "InetPtonW IPv4");
        static const uint8_t exp_mapped[16] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 192,0,2,128 };
        CHECK(w6 == 1 && memcmp(b6, exp_mapped, 16) == 0, "InetPtonW IPv6 mapped");

        /* InetPtonW invalid sets WSAEINVAL */
        pWSASetLastError(0);
        memset(b4, 0, 4);
        CHECK(pInetPtonW(WS_AF_INET, L"5.6.7.8z", b4) == 0 && pWSAGetLastError() == WS_WSAEINVAL, "InetPtonW invalid sets WSAEINVAL");
        CHECK(b4[0] == 5 && b4[1] == 6 && b4[2] == 7 && b4[3] == 8, "InetPtonW partial wrote 5.6.7.8");

        /* InetPtonW non-ASCII slow path */
        pWSASetLastError(0);
        memset(b4, 0, 4);
        static const WCHAR non_ascii[] = { '9', '.', '8', '.', '7', '.', '6', 0x00E9, 0 };
        CHECK(pInetPtonW(WS_AF_INET, non_ascii, b4) == 0 && pWSAGetLastError() == WS_WSAEINVAL, "InetPtonW non-ASCII slow path");
        CHECK(b4[0] == 9 && b4[1] == 8 && b4[2] == 7 && b4[3] == 6, "InetPtonW non-ASCII partial wrote 9.8.7.6");

        /* InetPtonW >63 chars slow path */
        WCHAR long_w[80];
        for (int i = 0; i < 79; i++) long_w[i] = L'x';
        long_w[0] = L'4'; long_w[1] = L'.'; long_w[2] = L'3'; long_w[3] = L'.';
        long_w[4] = L'2'; long_w[5] = L'.'; long_w[6] = L'1';
        long_w[79] = 0;
        pWSASetLastError(0);
        memset(b4, 0, 4);
        CHECK(pInetPtonW(WS_AF_INET, long_w, b4) == 0 && pWSAGetLastError() == WS_WSAEINVAL && b4[0] == 4 && b4[3] == 1,
              "InetPtonW long slow path");

        /* InetPtonW page-boundary WCHAR string */
        WCHAR *edge_w = (WCHAR *)(guard + 4096 - 8 * sizeof(WCHAR));
        memcpy(edge_w, L"1.2.3.4", 8 * sizeof(WCHAR));
        memset(b4, 0, 4);
        CHECK(pInetPtonW(WS_AF_INET, edge_w, b4) == 1 && b4[0] == 1 && b4[3] == 4, "InetPtonW page-edge string");

        /* Fault / NULL / bad AF / RO dst */
        CHECK(pinet_pton(WS_AF_INET, NULL, b4) == -1 && pWSAGetLastError() == WS_WSAEFAULT, "inet_pton NULL src");
        CHECK(pinet_pton(WS_AF_INET, "1.2.3.4", NULL) == -1 && pWSAGetLastError() == WS_WSAEFAULT, "inet_pton NULL dst");
        CHECK(pinet_pton(99, "1.2.3.4", b4) == -1 && pWSAGetLastError() == WS_WSAEAFNOSUPPORT, "inet_pton bad af");
        CHECK(pinet_pton(WS_AF_INET, (const char *)noacc, b4) == -1 && pWSAGetLastError() == WS_WSAEFAULT, "inet_pton NOACCESS src");
        CHECK(pinet_pton(WS_AF_INET, "1.2.3.4", ro_page) == -1 && pWSAGetLastError() == WS_WSAEFAULT, "inet_pton RO dst");
        CHECK(pInetPtonW(WS_AF_INET, NULL, b4) == -1 && pWSAGetLastError() == WS_WSAEFAULT, "InetPtonW NULL src");
        CHECK(pInetPtonW(99, L"1.2.3.4", b4) == -1 && pWSAGetLastError() == WS_WSAEAFNOSUPPORT, "InetPtonW bad af");
        CHECK(pInetPtonW(WS_AF_INET, (LPCWSTR)noacc, b4) == -1 && pWSAGetLastError() == WS_WSAEFAULT, "InetPtonW NOACCESS src");
        CHECK(pInetPtonW(WS_AF_INET, L"1.2.3.4", ro_page) == -1 && pWSAGetLastError() == WS_WSAEFAULT, "InetPtonW RO dst");
    }

    /* ---- inet_ntop / InetNtopW ---- */
    {
        uint8_t v4[4] = { 10, 99, 100, 255 };
        uint8_t v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
        uint8_t isatap[16] = { 0,0,0,0, 0,0,0,0, 0,0, 0x5e,0xfe, 1,2,3,4 };
        char abuf[64] = {0}, abuf6[64] = {0};
        WCHAR wbuf[64] = {0}, wbuf6[64] = {0};

        XMM_GUARD_BEGIN();
        const char *na4 = pinet_ntop(WS_AF_INET, v4, abuf, sizeof(abuf));
        const char *na6 = pinet_ntop(WS_AF_INET6, v6, abuf6, sizeof(abuf6));
        LPCWSTR nw4 = pInetNtopW(WS_AF_INET, v4, wbuf, 64);
        LPCWSTR nw6 = pInetNtopW(WS_AF_INET6, isatap, wbuf6, 64);
        XMM_GUARD_END("inet_ntop/InetNtopW");

        CHECK(na4 == abuf && strcmp(abuf, "10.99.100.255") == 0, "inet_ntop IPv4 got '%s'", abuf);
        CHECK(na6 == abuf6 && strcmp(abuf6, "2001:db8::1") == 0, "inet_ntop IPv6 got '%s'", abuf6);
        CHECK(nw4 == wbuf && wcscmp(wbuf, L"10.99.100.255") == 0, "InetNtopW IPv4");
        CHECK(nw6 == wbuf6 && wcscmp(wbuf6, L"::5efe:1.2.3.4") == 0, "InetNtopW ISATAP");

        /* Exact length succeeds; length - 1 fails with WSAEINVAL and leaves dst untouched */
        char exact[14];
        CHECK(pinet_ntop(WS_AF_INET, v4, exact, 14) == exact && strcmp(exact, "10.99.100.255") == 0, "inet_ntop exact len");
        memset(exact, 'Z', sizeof(exact));
        CHECK(pinet_ntop(WS_AF_INET, v4, exact, 13) == NULL && pWSAGetLastError() == WS_WSAEINVAL && exact[0] == 'Z', "inet_ntop too small");

        WCHAR wexact[14];
        CHECK(pInetNtopW(WS_AF_INET, v4, wexact, 14) == wexact && wcscmp(wexact, L"10.99.100.255") == 0, "InetNtopW exact len");
        wexact[0] = L'Q';
        CHECK(pInetNtopW(WS_AF_INET, v4, wexact, 13) == NULL && pWSAGetLastError() == WS_WSAEINVAL && wexact[0] == L'Q', "InetNtopW too small");

        /* NULL / bad af / NOACCESS / RO */
        CHECK(pinet_ntop(WS_AF_INET, NULL, abuf, 64) == NULL && pWSAGetLastError() == WS_WSAEINVAL, "inet_ntop NULL src");
        CHECK(pinet_ntop(WS_AF_INET, v4, NULL, 64) == NULL && pWSAGetLastError() == WS_WSAEINVAL, "inet_ntop NULL dst");
        CHECK(pinet_ntop(99, v4, abuf, 64) == NULL && pWSAGetLastError() == WS_WSAEAFNOSUPPORT, "inet_ntop bad af");
        CHECK(pinet_ntop(WS_AF_INET, noacc, abuf, 64) == NULL && pWSAGetLastError() == WS_WSAEINVAL, "inet_ntop NOACCESS src");
        CHECK(pinet_ntop(WS_AF_INET, v4, (char *)ro_page, 64) == NULL && pWSAGetLastError() == WS_WSAEINVAL, "inet_ntop RO dst");
        CHECK(pInetNtopW(WS_AF_INET, NULL, wbuf, 64) == NULL && pWSAGetLastError() == WS_WSAEINVAL, "InetNtopW NULL src");
        CHECK(pInetNtopW(WS_AF_INET, v4, (LPWSTR)ro_page, 64) == NULL && pWSAGetLastError() == WS_WSAEINVAL, "InetNtopW RO dst");
    }

    VirtualFree(guard, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    pWSACleanup();
}

/* ---- NT sync creation (H91-PRF-09) ---- */
typedef LONG NTST;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} TT_UNICODE_STRING;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

#define TT_OBJ_INHERIT          0x00000002u
#define TT_OBJ_PERMANENT        0x00000010u
#define TT_OBJ_CASE_INSENSITIVE 0x00000040u
#define TT_OBJ_OPENIF           0x00000080u

#define TT_STATUS_SUCCESS               ((NTST)0x00000000)
#define TT_STATUS_OBJECT_NAME_EXISTS    ((NTST)0x40000000)
#define TT_STATUS_DATATYPE_MISALIGNMENT ((NTST)0x80000002)
#define TT_STATUS_ACCESS_VIOLATION      ((NTST)0xC0000005)
#define TT_STATUS_INVALID_PARAMETER     ((NTST)0xC000000D)
#define TT_STATUS_OBJECT_NAME_INVALID   ((NTST)0xC0000033)
#define TT_STATUS_OBJECT_NAME_COLLISION ((NTST)0xC0000035)
#define TT_STATUS_PRIVILEGE_NOT_HELD    ((NTST)0xC0000061)
#define TT_STATUS_INVALID_PARAMETER_4   ((NTST)0xC00000F2)

typedef NTST (WINAPI *pfn_NtCreateEvent)(HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *, int, BOOLEAN);
typedef NTST (WINAPI *pfn_NtCreateMutant)(HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *, BOOLEAN);
typedef NTST (WINAPI *pfn_NtCreateSemaphore)(HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *, LONG, LONG);
typedef NTST (WINAPI *pfn_NtCreateTimer)(HANDLE *, ACCESS_MASK, const TT_OBJECT_ATTRIBUTES *, int);
typedef NTST (WINAPI *pfn_NtClose)(HANDLE);

static void test_ntdll_create_sync(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;

    pfn_NtCreateEvent pCreateEvent = (pfn_NtCreateEvent)GetProcAddress(nt, "NtCreateEvent");
    pfn_NtCreateMutant pCreateMutant = (pfn_NtCreateMutant)GetProcAddress(nt, "NtCreateMutant");
    pfn_NtCreateSemaphore pCreateSemaphore = (pfn_NtCreateSemaphore)GetProcAddress(nt, "NtCreateSemaphore");
    pfn_NtCreateTimer pCreateTimer = (pfn_NtCreateTimer)GetProcAddress(nt, "NtCreateTimer");
    pfn_NtClose pClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");
    CHECK(pCreateEvent && pCreateMutant && pCreateSemaphore && pCreateTimer && pClose, "resolve NtCreate*");

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc != NULL, "VirtualAlloc ro/noacc");

    /* 1. Unnamed fast path with oa == NULL + LastError & XMM6-15 preservation */
    {
        HANDLE he = NULL, hm = NULL, hs = NULL, ht = NULL;
        SetLastError(0x12345);
        XMM_GUARD_BEGIN();
        NTST se = pCreateEvent(&he, EVENT_ALL_ACCESS, NULL, 0 /* NotificationEvent */, 1);
        NTST sm = pCreateMutant(&hm, MUTANT_ALL_ACCESS, NULL, 1);
        NTST ss = pCreateSemaphore(&hs, SEMAPHORE_ALL_ACCESS, NULL, 2, 5);
        NTST st = pCreateTimer(&ht, TIMER_ALL_ACCESS, NULL, 0 /* NotificationTimer */);
        XMM_GUARD_END("NtCreate{Event,Mutant,Semaphore,Timer}(NULL oa)");
        CHECK(GetLastError() == 0x12345, "LastError preserved across unnamed NtCreate* (got 0x%lx)", (unsigned long)GetLastError());
        CHECK(se == TT_STATUS_SUCCESS && he != NULL, "NtCreateEvent(NULL oa) st=0x%lx", (unsigned long)se);
        CHECK(sm == TT_STATUS_SUCCESS && hm != NULL, "NtCreateMutant(NULL oa) st=0x%lx", (unsigned long)sm);
        CHECK(ss == TT_STATUS_SUCCESS && hs != NULL, "NtCreateSemaphore(NULL oa) st=0x%lx", (unsigned long)ss);
        CHECK(st == TT_STATUS_SUCCESS && ht != NULL, "NtCreateTimer(NULL oa) st=0x%lx", (unsigned long)st);

        /* Behavioral checks */
        CHECK(WaitForSingleObject(he, 0) == WAIT_OBJECT_0 && WaitForSingleObject(he, 0) == WAIT_OBJECT_0, "NotificationEvent initial=1");
        CHECK(ReleaseMutex(hm), "Mutant initialOwner=1 releasable");
        CHECK(WaitForSingleObject(hs, 0) == WAIT_OBJECT_0 && WaitForSingleObject(hs, 0) == WAIT_OBJECT_0 &&
              WaitForSingleObject(hs, 0) == WAIT_TIMEOUT, "Semaphore init=2 max=5");
        CHECK(WaitForSingleObject(ht, 0) == WAIT_TIMEOUT, "Timer initially unsignaled");

        pClose(he); pClose(hm); pClose(hs); pClose(ht);
    }

    /* 2. Unnamed fast path with valid OA (OBJ_INHERIT + no name/SD) */
    {
        TT_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.Attributes = TT_OBJ_INHERIT;
        HANDLE he = NULL, hm = NULL, hs = NULL, ht = NULL;
        SetLastError(0x54321);
        XMM_GUARD_BEGIN();
        NTST se = pCreateEvent(&he, EVENT_ALL_ACCESS, &oa, 1 /* SynchronizationEvent */, 0);
        NTST sm = pCreateMutant(&hm, MUTANT_ALL_ACCESS, &oa, 0);
        NTST ss = pCreateSemaphore(&hs, SEMAPHORE_ALL_ACCESS, &oa, 1, 1);
        NTST st = pCreateTimer(&ht, TIMER_ALL_ACCESS, &oa, 1 /* SynchronizationTimer */);
        XMM_GUARD_END("NtCreate*(unnamed OA)");
        CHECK(GetLastError() == 0x54321, "LastError preserved across unnamed OA NtCreate*");
        CHECK(se == TT_STATUS_SUCCESS && sm == TT_STATUS_SUCCESS && ss == TT_STATUS_SUCCESS && st == TT_STATUS_SUCCESS,
              "unnamed OA creates succeeded");
        DWORD fl = 0;
        CHECK(GetHandleInformation(he, &fl) && (fl & HANDLE_FLAG_INHERIT), "Event OBJ_INHERIT propagated");
        CHECK(GetHandleInformation(hm, &fl) && (fl & HANDLE_FLAG_INHERIT), "Mutant OBJ_INHERIT propagated");
        CHECK(GetHandleInformation(hs, &fl) && (fl & HANDLE_FLAG_INHERIT), "Semaphore OBJ_INHERIT propagated");
        CHECK(GetHandleInformation(ht, &fl) && (fl & HANDLE_FLAG_INHERIT), "Timer OBJ_INHERIT propagated");
        pClose(he); pClose(hm); pClose(hs); pClose(ht);
    }

    /* 3. Named slow path: create, collision, OBJ_OPENIF */
    {
        WCHAR ev_name[128], mu_name[128], sm_name[128], tm_name[128];
        DWORD pid = GetCurrentProcessId();
        swprintf(ev_name, 128, L"\\BaseNamedObjects\\test_h91_p2_perf5_ev_%lu", (unsigned long)pid);
        swprintf(mu_name, 128, L"\\BaseNamedObjects\\test_h91_p2_perf5_mu_%lu", (unsigned long)pid);
        swprintf(sm_name, 128, L"\\BaseNamedObjects\\test_h91_p2_perf5_sm_%lu", (unsigned long)pid);
        swprintf(tm_name, 128, L"\\BaseNamedObjects\\test_h91_p2_perf5_tm_%lu", (unsigned long)pid);

        const WCHAR *names[4] = { ev_name, mu_name, sm_name, tm_name };
        for (int k = 0; k < 4; k++) {
            TT_UNICODE_STRING us;
            us.Length = (USHORT)(wcslen(names[k]) * sizeof(WCHAR));
            us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
            us.Buffer = (PWSTR)names[k];
            TT_OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.ObjectName = &us;
            oa.Attributes = TT_OBJ_CASE_INSENSITIVE;

            HANDLE h1 = NULL, h2 = NULL, h3 = NULL;
            NTST s1, s2, s3;
            if (k == 0) {
                s1 = pCreateEvent(&h1, EVENT_ALL_ACCESS, &oa, 0, 0);
                s2 = pCreateEvent(&h2, EVENT_ALL_ACCESS, &oa, 0, 0);
                oa.Attributes |= TT_OBJ_OPENIF;
                s3 = pCreateEvent(&h3, EVENT_ALL_ACCESS, &oa, 0, 0);
            } else if (k == 1) {
                s1 = pCreateMutant(&h1, MUTANT_ALL_ACCESS, &oa, 0);
                s2 = pCreateMutant(&h2, MUTANT_ALL_ACCESS, &oa, 0);
                oa.Attributes |= TT_OBJ_OPENIF;
                s3 = pCreateMutant(&h3, MUTANT_ALL_ACCESS, &oa, 0);
            } else if (k == 2) {
                s1 = pCreateSemaphore(&h1, SEMAPHORE_ALL_ACCESS, &oa, 1, 2);
                s2 = pCreateSemaphore(&h2, SEMAPHORE_ALL_ACCESS, &oa, 1, 2);
                oa.Attributes |= TT_OBJ_OPENIF;
                s3 = pCreateSemaphore(&h3, SEMAPHORE_ALL_ACCESS, &oa, 1, 2);
            } else {
                s1 = pCreateTimer(&h1, TIMER_ALL_ACCESS, &oa, 0);
                s2 = pCreateTimer(&h2, TIMER_ALL_ACCESS, &oa, 0);
                oa.Attributes |= TT_OBJ_OPENIF;
                s3 = pCreateTimer(&h3, TIMER_ALL_ACCESS, &oa, 0);
            }
            CHECK(s1 == TT_STATUS_SUCCESS && h1 != NULL, "named kind=%d create st=0x%lx", k, (unsigned long)s1);
            CHECK(s2 == TT_STATUS_OBJECT_NAME_COLLISION && h2 == NULL, "named kind=%d collision st=0x%lx", k, (unsigned long)s2);
            CHECK(s3 == TT_STATUS_OBJECT_NAME_EXISTS && h3 != NULL, "named kind=%d OPENIF st=0x%lx", k, (unsigned long)s3);
            if (h1) pClose(h1);
            if (h3) pClose(h3);
        }
    }

    /* 4. Probe-before-arg & invalid OA / parameter / SD / privilege error-code parity */
    {
        HANDLE h = NULL;
        /* NULL / RO out probed BEFORE invalid type/max/OA */
        CHECK(pCreateEvent(NULL, EVENT_ALL_ACCESS, NULL, 99, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateEvent NULL out before bad type");
        CHECK(pCreateEvent((HANDLE *)ro_page, EVENT_ALL_ACCESS, NULL, 99, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateEvent RO out");
        CHECK(pCreateMutant(NULL, MUTANT_ALL_ACCESS, NULL, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateMutant NULL out");
        CHECK(pCreateSemaphore(NULL, SEMAPHORE_ALL_ACCESS, NULL, 5, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateSemaphore NULL out before bad max");
        CHECK(pCreateTimer(NULL, TIMER_ALL_ACCESS, NULL, 99) == TT_STATUS_ACCESS_VIOLATION, "NtCreateTimer NULL out before bad type");

        /* Arg validation errors (probed before bad OA) */
        CHECK(pCreateEvent(&h, EVENT_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 2, 0) == TT_STATUS_INVALID_PARAMETER, "NtCreateEvent bad type");
        CHECK(pCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 0, 0) == TT_STATUS_INVALID_PARAMETER, "NtCreateSemaphore max=0");
        CHECK(pCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, -1, 2) == TT_STATUS_INVALID_PARAMETER, "NtCreateSemaphore init<0");
        CHECK(pCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 3, 2) == TT_STATUS_INVALID_PARAMETER, "NtCreateSemaphore init>max");
        CHECK(pCreateTimer(&h, TIMER_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 2) == TT_STATUS_INVALID_PARAMETER_4, "NtCreateTimer bad type -> INVALID_PARAMETER_4");

        /* Bad OA pointer / Length / RootDirectory without ObjectName / OBJ_PERMANENT / bad SD */
        CHECK(pCreateEvent(&h, EVENT_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 0, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateEvent NOACCESS OA");
        CHECK(pCreateMutant(&h, MUTANT_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateMutant NOACCESS OA");
        CHECK(pCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 0, 1) == TT_STATUS_ACCESS_VIOLATION, "NtCreateSemaphore NOACCESS OA");
        CHECK(pCreateTimer(&h, TIMER_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)noacc, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateTimer NOACCESS OA");

        TT_OBJECT_ATTRIBUTES bad_len;
        memset(&bad_len, 0, sizeof(bad_len));
        bad_len.Length = 4;
        CHECK(pCreateEvent(&h, EVENT_ALL_ACCESS, &bad_len, 0, 0) == TT_STATUS_INVALID_PARAMETER, "NtCreateEvent bad OA.Length");
        CHECK(pCreateMutant(&h, MUTANT_ALL_ACCESS, &bad_len, 0) == TT_STATUS_INVALID_PARAMETER, "NtCreateMutant bad OA.Length");

        TT_OBJECT_ATTRIBUTES root_no_name;
        memset(&root_no_name, 0, sizeof(root_no_name));
        root_no_name.Length = sizeof(root_no_name);
        root_no_name.RootDirectory = (HANDLE)(ULONG_PTR)0x1234;
        CHECK(pCreateEvent(&h, EVENT_ALL_ACCESS, &root_no_name, 0, 0) == TT_STATUS_OBJECT_NAME_INVALID, "NtCreateEvent RootDirectory without ObjectName");

        TT_OBJECT_ATTRIBUTES perm_oa;
        memset(&perm_oa, 0, sizeof(perm_oa));
        perm_oa.Length = sizeof(perm_oa);
        perm_oa.Attributes = TT_OBJ_PERMANENT;
        CHECK(pCreateEvent(&h, EVENT_ALL_ACCESS, &perm_oa, 0, 0) == TT_STATUS_PRIVILEGE_NOT_HELD, "NtCreateEvent OBJ_PERMANENT");

        TT_OBJECT_ATTRIBUTES bad_sd;
        memset(&bad_sd, 0, sizeof(bad_sd));
        bad_sd.Length = sizeof(bad_sd);
        bad_sd.SecurityDescriptor = noacc;
        CHECK(pCreateTimer(&h, TIMER_ALL_ACCESS, &bad_sd, 0) == TT_STATUS_ACCESS_VIOLATION, "NtCreateTimer NOACCESS SD");

#ifdef __x86_64__
        BYTE unaligned_buf[sizeof(TT_OBJECT_ATTRIBUTES) + 8];
        memset(unaligned_buf, 0, sizeof(unaligned_buf));
        CHECK(pCreateEvent(&h, EVENT_ALL_ACCESS, (const TT_OBJECT_ATTRIBUTES *)(unaligned_buf + 1), 0, 0) == TT_STATUS_DATATYPE_MISALIGNMENT,
              "NtCreateEvent misaligned OA on x64");
#endif
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
}

int main(void)
{
    test_ws2_32_dns();
    test_ntdll_create_sync();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H91_P2_PERF5_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H91_P2_PERF5_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
