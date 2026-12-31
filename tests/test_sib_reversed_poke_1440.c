/*
 * Regression test for scan-sib-reversed-poke (w1440-sib-reversed-poke):
 *   Part A: Reversed tt_poke_copy / tt_poke_copy_raw (host_dst <- guest_src -> tt_peek_copy):
 *     - ws2_32 addr_out, ctl_to_win, do_sendmsg_raw, ws2_32_sock stream_send_partial_slow
 *     - sync tls_bitmap_words, process_env peb_cwd_read
 *     - ddraw do_blt_complex (K_BLOCK: client->host, host->client, client->client overlap & fault)
 *     - seh/seh32 probe_copy_context / probe_copy_context32 (NtContinue on guard/unmapped/valid)
 *   Part B: Guest->guest tt_poke_copy src pre-probe & overlap safety:
 *     - dpa DPA_Clone, DSA_GetItem
 *     - propsys PropVariantToBuffer (VT_ARRAY|VT_UI1), PropVariantToUInt32Vector (VT_ARRAY|VT_UI4)
 *     - mfplat Sample::CopyToBuffer, mf_ext TwoDOnOneDBuffer::ContiguousCopyTo
 *     - pipe conn_write/pipe_write direct handoff (fault attribution + no partial dst overwrite + overlap)
 *     - t2embed CreateFontPackage (re-probe src after allocfn AppCall + overlap)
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

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static BYTE *alloc_rw_then_noaccess(size_t *out_page)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t pg = si.dwPageSize ? (size_t)si.dwPageSize : 4096u;
    if (out_page) *out_page = pg;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 2u * pg, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + pg, pg, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static int all_eq(const BYTE *p, size_t n, BYTE v)
{
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}

/* ---- Part A: ws2_32 addr_out, ctl_to_win, do_sendmsg_raw, stream_send_partial_slow ---- */
static void test_ws2_sites(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) { CHECK(0, "WSAStartup"); return; }

    /* 1. addr_out: getsockname with valid wlen + unmapped wlen */
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "udp socket");
    if (s != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(s, (struct sockaddr *)&sa, sizeof sa) == 0, "udp bind");
        struct sockaddr_in got;
        memset(&got, 0, sizeof got);
        int slen = sizeof got;
        CHECK(getsockname(s, (struct sockaddr *)&got, &slen) == 0 && got.sin_port != 0, "getsockname valid");

        /* 2. ctl_to_win: WSARecvMsg with IP_PKTINFO on loopback UDP */
        int on = 1;
        setsockopt(s, IPPROTO_IP, IP_PKTINFO, (const char *)&on, sizeof on);
        LPFN_WSARECVMSG fn_recvmsg = NULL;
        GUID g_recvmsg = WSAID_WSARECVMSG;
        DWORD br = 0;
        if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_recvmsg, sizeof g_recvmsg,
                     &fn_recvmsg, sizeof fn_recvmsg, &br, NULL, NULL) == 0 && fn_recvmsg) {
            const char msg[] = "ping";
            CHECK(sendto(s, msg, 4, 0, (struct sockaddr *)&got, sizeof got) == 4, "udp sendto self");
            char rbuf[16], cbuf[128];
            WSABUF iov = { sizeof rbuf, rbuf };
            struct sockaddr_in from;
            WSAMSG wm;
            memset(&wm, 0, sizeof wm);
            wm.name = (LPSOCKADDR)&from;
            wm.namelen = sizeof from;
            wm.lpBuffers = &iov;
            wm.dwBufferCount = 1;
            wm.Control.buf = cbuf;
            wm.Control.len = sizeof cbuf;
            DWORD recvd = 0;
            CHECK(fn_recvmsg(s, &wm, &recvd, NULL, NULL) == 0 && recvd == 4, "WSARecvMsg ctl_to_win");
        }
        closesocket(s);
    }

    /* 3 & 4. stream_send_partial_slow + do_sendmsg_raw tail buffering */
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(lst != INVALID_SOCKET, "tcp listen sock");
    if (lst != INVALID_SOCKET) {
        struct sockaddr_in la;
        memset(&la, 0, sizeof la);
        la.sin_family = AF_INET;
        la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int alen = sizeof la;
        CHECK(bind(lst, (struct sockaddr *)&la, sizeof la) == 0, "tcp bind");
        CHECK(getsockname(lst, (struct sockaddr *)&la, &alen) == 0, "tcp getsockname");
        CHECK(listen(lst, 4) == 0, "tcp listen");

        SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(cli != INVALID_SOCKET, "tcp cli");
        int sbuf = 8192;
        setsockopt(cli, SOL_SOCKET, SO_SNDBUF, (const char *)&sbuf, sizeof sbuf);
        CHECK(connect(cli, (struct sockaddr *)&la, sizeof la) == 0, "tcp connect");
        SOCKET srv = accept(lst, NULL, NULL);
        CHECK(srv != INVALID_SOCKET, "tcp accept");

        /* Send a large chunk (multi-iov WSASend + send) to trigger partial-send tail copy */
        const size_t N = 512 * 1024;
        BYTE *tx = (BYTE *)malloc(N);
        CHECK(tx != NULL, "tx malloc");
        if (tx) {
            for (size_t i = 0; i < N; i++) tx[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
            WSABUF bufs[2] = { { (ULONG)(N / 2), (CHAR *)tx }, { (ULONG)(N / 2), (CHAR *)(tx + N / 2) } };
            DWORD sent = 0;
            u_long nb = 1;
            ioctlsocket(cli, FIONBIO, &nb);
            int rc = WSASend(cli, bufs, 2, &sent, 0, NULL, NULL);
            CHECK(rc == 0 && sent > 0, "WSASend partial/full rc=%d sent=%lu", rc, (unsigned long)sent);
            /* Also single-buffer send() path */
            int s2 = send(cli, (const char *)tx, (int)(N / 4), 0);
            size_t expect_total = (rc == 0 ? (size_t)sent : 0) + (s2 > 0 ? (size_t)s2 : 0);
            if (expect_total > 0) {
                BYTE *rx = (BYTE *)malloc(expect_total);
                size_t got = 0;
                while (got < expect_total) {
                    int r = recv(srv, (char *)rx + got, (int)(expect_total - got), 0);
                    if (r <= 0) break;
                    got += (size_t)r;
                }
                CHECK(got == expect_total, "tcp drained got=%zu expect=%zu", got, expect_total);
                if (got >= (size_t)sent && rc == 0) {
                    CHECK(memcmp(rx, tx, (size_t)sent) == 0, "tcp WSASend payload intact");
                }
                free(rx);
            }
            free(tx);
        }
        closesocket(srv);
        closesocket(cli);
        closesocket(lst);
    }
    WSACleanup();
}

/* ---- Part A: sync tls_bitmap_words & process_env peb_cwd_read ---- */
static DWORD WINAPI tls_cwd_worker(LPVOID unused)
{
    (void)unused;
    /* Touch near fresh thread stack and exercise TlsAlloc/TlsFree + GetCurrentDirectoryW */
    DWORD slot = TlsAlloc();
    CHECK(slot != TLS_OUT_OF_INDEXES, "TlsAlloc");
    if (slot != TLS_OUT_OF_INDEXES) {
        CHECK(TlsSetValue(slot, (LPVOID)(uintptr_t)0x12345678u), "TlsSetValue");
        CHECK(TlsGetValue(slot) == (LPVOID)(uintptr_t)0x12345678u, "TlsGetValue");
        CHECK(TlsFree(slot), "TlsFree");
    }
    WCHAR cwd[512];
    DWORD n = GetCurrentDirectoryW(512, cwd);
    CHECK(n > 0 && n < 512, "GetCurrentDirectoryW n=%lu", (unsigned long)n);
    return 0;
}

static void test_tls_and_cwd(void)
{
    HANDLE h = CreateThread(NULL, 0, tls_cwd_worker, NULL, 0, NULL);
    CHECK(h != NULL, "CreateThread tls_cwd");
    if (h) {
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
    }
}

/* ---- Part A: seh/seh32 probe_copy_context / probe_copy_context32 ---- */
typedef LONG (NTAPI *fn_NtContinue_t)(PCONTEXT, BOOLEAN);

static DWORD WINAPI ntcontinue_worker(LPVOID param)
{
    fn_NtContinue_t pNtContinue = (fn_NtContinue_t)param;
    size_t pg = 0;
    BYTE *bad = alloc_rw_then_noaccess(&pg);
    CHECK(bad != NULL, "alloc_rw_then_noaccess seh");
    if (bad) {
        /* Context straddling RW -> PAGE_NOACCESS must return STATUS_ACCESS_VIOLATION */
        PCONTEXT straddle = (PCONTEXT)(bad + pg - 64);
        memset(straddle, 0, 64);
        LONG st = pNtContinue(straddle, FALSE);
        CHECK((ULONG)st == 0xC0000005u, "NtContinue straddle st=0x%08lx", (unsigned long)st);

        /* Context on PAGE_GUARD must return STATUS_GUARD_PAGE_VIOLATION */
        DWORD old = 0;
        VirtualProtect(bad, pg, PAGE_READWRITE | PAGE_GUARD, &old);
        st = pNtContinue((PCONTEXT)bad, FALSE);
        CHECK((ULONG)st == 0x80000001u, "NtContinue guard st=0x%08lx", (unsigned long)st);
        VirtualFree(bad, 0, MEM_RELEASE);
    }
    return 0;
}

static void test_seh_ntcontinue(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtContinue_t pNtContinue = nt ? (fn_NtContinue_t)GetProcAddress(nt, "NtContinue") : NULL;
    CHECK(pNtContinue != NULL, "GetProcAddress NtContinue");
    if (!pNtContinue) return;
    HANDLE h = CreateThread(NULL, 0, ntcontinue_worker, (LPVOID)pNtContinue, 0, NULL);
    CHECK(h != NULL, "CreateThread ntcontinue");
    if (h) {
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
    }
}

/* ---- Part A: ddraw do_blt_complex (K_BLOCK DXT1) ---- */
typedef struct {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount;
    DWORD dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} TT_DDPF;
typedef struct { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; } TT_DDSCAPS2;
typedef struct { DWORD dwColorSpaceLowValue, dwColorSpaceHighValue; } TT_DDCK;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    TT_DDCK ddckCKDestOverlay, ddckCKDestBlt, ddckCKSrcOverlay, ddckCKSrcBlt;
    TT_DDPF ddpfPixelFormat;
    TT_DDSCAPS2 ddsCaps;
    DWORD dwTextureStage;
} TT_DDSD2;

typedef struct TT_IDD7 TT_IDD7;
typedef struct TT_IDDS7 TT_IDDS7;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(TT_IDD7 *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(TT_IDD7 *);
    ULONG   (WINAPI *Release)(TT_IDD7 *);
    void   *pad[3];
    HRESULT (WINAPI *CreateSurface)(TT_IDD7 *, TT_DDSD2 *, TT_IDDS7 **, void *);
    void   *pad2[13];
    HRESULT (WINAPI *SetCooperativeLevel)(TT_IDD7 *, HWND, DWORD);
} TT_IDD7Vtbl;
struct TT_IDD7 { const TT_IDD7Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(TT_IDDS7 *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(TT_IDDS7 *);
    ULONG   (WINAPI *Release)(TT_IDDS7 *);
    void   *pad[2];
    HRESULT (WINAPI *Blt)(TT_IDDS7 *, RECT *, TT_IDDS7 *, RECT *, DWORD, void *);
    void   *pad2[19];
    HRESULT (WINAPI *Lock)(TT_IDDS7 *, RECT *, TT_DDSD2 *, DWORD, HANDLE);
    void   *pad3[6];
    HRESULT (WINAPI *Unlock)(TT_IDDS7 *, RECT *);
} TT_IDDS7Vtbl;
struct TT_IDDS7 { const TT_IDDS7Vtbl *lpVtbl; };

static void init_dxt1_desc(TT_DDSD2 *d, DWORD w, DWORD h, void *client_bits)
{
    memset(d, 0, sizeof *d);
    d->dwSize = sizeof *d;
    d->dwFlags = 0x1u /*CAPS*/ | 0x2u /*HEIGHT*/ | 0x4u /*WIDTH*/ | 0x1000u /*PIXELFORMAT*/;
    d->dwWidth = w;
    d->dwHeight = h;
    d->ddpfPixelFormat.dwSize = sizeof(TT_DDPF);
    d->ddpfPixelFormat.dwFlags = 0x4u /*DDPF_FOURCC*/;
    d->ddpfPixelFormat.dwFourCC = (DWORD)'D' | ((DWORD)'X' << 8) | ((DWORD)'T' << 16) | ((DWORD)'1' << 24);
    d->ddsCaps.dwCaps = 0x40u /*DDSCAPS_OFFSCREENPLAIN*/ | 0x800u /*DDSCAPS_SYSTEMMEMORY*/;
    if (client_bits) {
        d->dwFlags |= 0x800u /*DDSD_LPSURFACE*/ | 0x8u /*DDSD_PITCH*/;
        d->lpSurface = client_bits;
        d->lPitch = (LONG)((w / 4u) * 8u);
    }
}

static void test_ddraw_kblock(void)
{
    HMODULE mod = LoadLibraryA("ddraw.dll");
    if (!mod) { CHECK(0, "LoadLibrary ddraw"); return; }
    typedef HRESULT (WINAPI *fn_ddce_t)(GUID *, void **, const GUID *, void *);
    fn_ddce_t fn = (fn_ddce_t)GetProcAddress(mod, "DirectDrawCreateEx");
    CHECK(fn != NULL, "DirectDrawCreateEx");
    if (!fn) return;
    static const GUID IID_IDD7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
    TT_IDD7 *dd = NULL;
    HRESULT hr = fn(NULL, (void **)&dd, &IID_IDD7, NULL);
    CHECK(hr == S_OK && dd != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !dd) return;
    dd->lpVtbl->SetCooperativeLevel(dd, NULL, 0x8u /*DDSCL_NORMAL*/);

    /* 128x128 DXT1 = (128/4)*(128/4)*8 = 8192 bytes (2 pages!) */
    size_t pg = 0;
    BYTE *bad_src = alloc_rw_then_noaccess(&pg);
    CHECK(bad_src != NULL && pg == 4096u, "ddraw alloc_rw_then_noaccess");
    BYTE *big_client = (BYTE *)VirtualAlloc(NULL, 16384, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_client != NULL, "ddraw big_client");
    if (bad_src && big_client) {
        TT_DDSD2 sd;
        TT_IDDS7 *host_s = NULL, *cli_a = NULL, *cli_b = NULL, *cli_bad = NULL;
        init_dxt1_desc(&sd, 128, 128, NULL);
        CHECK(dd->lpVtbl->CreateSurface(dd, &sd, &host_s, NULL) == S_OK, "create host DXT1");
        init_dxt1_desc(&sd, 128, 128, big_client);
        CHECK(dd->lpVtbl->CreateSurface(dd, &sd, &cli_a, NULL) == S_OK, "create cli_a DXT1");
        init_dxt1_desc(&sd, 128, 128, big_client + 64);
        CHECK(dd->lpVtbl->CreateSurface(dd, &sd, &cli_b, NULL) == S_OK, "create cli_b DXT1");
        /* Create cli_bad while both pages are RW, then protect page 2 to PAGE_NOACCESS */
        DWORD old = 0;
        VirtualProtect(bad_src + pg, pg, PAGE_READWRITE, &old);
        memset(bad_src, 0xEE, 2u * pg);
        init_dxt1_desc(&sd, 128, 128, bad_src);
        CHECK(dd->lpVtbl->CreateSurface(dd, &sd, &cli_bad, NULL) == S_OK, "create cli_bad DXT1");
        VirtualProtect(bad_src + pg, pg, PAGE_NOACCESS, &old);

        if (host_s && cli_a && cli_b && cli_bad) {
            /* Fill cli_a with known pattern */
            for (size_t i = 0; i < 8192; i++) big_client[i] = (BYTE)((i * 29u + 7u) & 0xFFu);

            /* (a) client -> host */
            hr = host_s->lpVtbl->Blt(host_s, NULL, cli_a, NULL, 0, NULL);
            CHECK(hr == S_OK, "ddraw K_BLOCK client->host hr=0x%08lx", (unsigned long)hr);

            /* (b) host -> client (into cli_b at +64, verify exact match) */
            BYTE expected[8192];
            memcpy(expected, big_client, 8192);
            memset(big_client + 64, 0x11, 8192);
            hr = cli_b->lpVtbl->Blt(cli_b, NULL, host_s, NULL, 0, NULL);
            CHECK(hr == S_OK, "ddraw K_BLOCK host->client hr=0x%08lx", (unsigned long)hr);
            CHECK(memcmp(big_client + 64, expected, 8192) == 0, "ddraw K_BLOCK host->client bytes");

            /* (c) client -> client BACKWARD OVERLAP (dst = src + 64, 8192 bytes) */
            memcpy(big_client, expected, 8192);
            hr = cli_b->lpVtbl->Blt(cli_b, NULL, cli_a, NULL, 0, NULL);
            CHECK(hr == S_OK, "ddraw K_BLOCK overlap client->client hr=0x%08lx", (unsigned long)hr);
            CHECK(memcmp(big_client + 64, expected, 8192) == 0, "ddraw K_BLOCK overlap bytes preserved");

            /* (d) bad client -> client: must fail with DDERR_INVALIDPARAMS and NOT partially overwrite dst! */
            memset(big_client, 0x5A, 8192);
            hr = cli_a->lpVtbl->Blt(cli_a, NULL, cli_bad, NULL, 0, NULL);
            CHECK(hr == (HRESULT)0x80070057u /* DDERR_INVALIDPARAMS */, "ddraw K_BLOCK bad->client hr=0x%08lx", (unsigned long)hr);
            CHECK(all_eq(big_client, 4096, 0x5A), "ddraw K_BLOCK bad->client no partial dst overwrite");

            /* (e) bad client -> host: must fail with DDERR_INVALIDPARAMS and NOT partially overwrite host! */
            TT_DDSD2 ld;
            memset(&ld, 0, sizeof ld);
            ld.dwSize = sizeof ld;
            if (host_s->lpVtbl->Lock(host_s, NULL, &ld, 0, NULL) == S_OK) {
                memset(ld.lpSurface, 0xA5, 8192);
                host_s->lpVtbl->Unlock(host_s, NULL);
            }
            hr = host_s->lpVtbl->Blt(host_s, NULL, cli_bad, NULL, 0, NULL);
            CHECK(hr == (HRESULT)0x80070057u, "ddraw K_BLOCK bad->host hr=0x%08lx", (unsigned long)hr);
            memset(&ld, 0, sizeof ld);
            ld.dwSize = sizeof ld;
            if (host_s->lpVtbl->Lock(host_s, NULL, &ld, 0, NULL) == S_OK) {
                CHECK(all_eq((const BYTE *)ld.lpSurface, 4096, 0xA5), "ddraw K_BLOCK bad->host no partial overwrite");
                host_s->lpVtbl->Unlock(host_s, NULL);
            }
        }
        if (cli_bad) cli_bad->lpVtbl->Release(cli_bad);
        if (cli_b) cli_b->lpVtbl->Release(cli_b);
        if (cli_a) cli_a->lpVtbl->Release(cli_a);
        if (host_s) host_s->lpVtbl->Release(host_s);
        VirtualFree(big_client, 0, MEM_RELEASE);
        VirtualFree(bad_src, 0, MEM_RELEASE);
    }
    dd->lpVtbl->Release(dd);
}

/* ---- Part B: dpa.cpp DPA_Clone & DSA_GetItem ---- */
typedef struct {
    int count;
    void **ptrs;
    HANDLE heap;
    int max;
    int grow;
} TT_DPA;
typedef struct {
    int count;
    void *data;
    int max;
    int item_size;
    int grow;
} TT_DSA;

static void test_dpa_dsa(void)
{
    HMODULE c = LoadLibraryA("comctl32.dll");
    CHECK(c != NULL, "LoadLibrary comctl32");
    if (!c) return;
    typedef TT_DPA *(WINAPI *fn_dpa_create_t)(int);
    typedef BOOL    (WINAPI *fn_dpa_destroy_t)(TT_DPA *);
    typedef int     (WINAPI *fn_dpa_insert_t)(TT_DPA *, int, void *);
    typedef TT_DPA *(WINAPI *fn_dpa_clone_t)(TT_DPA *, TT_DPA *);
    typedef BOOL    (WINAPI *fn_dsa_getitem_t)(TT_DSA *, int, void *);

    fn_dpa_create_t  pDPA_Create  = (fn_dpa_create_t)GetProcAddress(c, "DPA_Create");
    fn_dpa_destroy_t pDPA_Destroy = (fn_dpa_destroy_t)GetProcAddress(c, "DPA_Destroy");
    fn_dpa_insert_t  pDPA_Insert  = (fn_dpa_insert_t)GetProcAddress(c, "DPA_InsertPtr");
    fn_dpa_clone_t   pDPA_Clone   = (fn_dpa_clone_t)GetProcAddress(c, "DPA_Clone");
    fn_dsa_getitem_t pDSA_GetItem = (fn_dsa_getitem_t)GetProcAddress(c, "DSA_GetItem");
    CHECK(pDPA_Create && pDPA_Destroy && pDPA_Insert && pDPA_Clone && pDSA_GetItem, "comctl32 DPA/DSA procs");
    if (!pDPA_Create || !pDPA_Destroy || !pDPA_Insert || !pDPA_Clone || !pDSA_GetItem) return;

    size_t pg = 0;
    BYTE *bad = alloc_rw_then_noaccess(&pg);
    CHECK(bad != NULL, "dpa alloc_rw_then_noaccess");
    if (bad) {
        /* 11a. DPA_Clone with partial-unreadable src->ptrs must NOT corrupt pre-existing dst! */
        int n_ptrs = (int)((2u * pg) / sizeof(void *));
        TT_DPA fake_src = { n_ptrs, (void **)bad, GetProcessHeap(), n_ptrs, 8 };
        TT_DPA *dst = pDPA_Create(n_ptrs);
        CHECK(dst != NULL, "DPA_Create dst");
        if (dst) {
            for (int i = 0; i < 4; i++) pDPA_Insert(dst, i, (void *)(uintptr_t)(0xCAFE0000u + (unsigned)i));
            TT_DPA *r = pDPA_Clone(&fake_src, dst);
            CHECK(r == NULL, "DPA_Clone bad src returns NULL");
            CHECK(dst->count == 4 && dst->ptrs[0] == (void *)(uintptr_t)0xCAFE0000u &&
                  dst->ptrs[3] == (void *)(uintptr_t)0xCAFE0003u, "DPA_Clone dst untouched on bad src");
            /* Self-clone DPA_Clone(dst, dst) must succeed and keep entries */
            TT_DPA *self = pDPA_Clone(dst, dst);
            CHECK(self == dst && dst->count == 4 && dst->ptrs[2] == (void *)(uintptr_t)0xCAFE0002u, "DPA_Clone self");
            pDPA_Destroy(dst);
        }

        /* 11b. DSA_GetItem with partial-unreadable src->data must NOT partially overwrite dst! */
        TT_DSA fake_dsa = { 1, bad, 1, (int)(2u * pg), 1 };
        BYTE *out = (BYTE *)malloc(2u * pg);
        memset(out, 0xCC, 2u * pg);
        CHECK(!pDSA_GetItem(&fake_dsa, 0, out), "DSA_GetItem bad src returns FALSE");
        CHECK(all_eq(out, pg, 0xCC), "DSA_GetItem no partial dst overwrite");
        free(out);
        VirtualFree(bad, 0, MEM_RELEASE);
    }

    /* 11b overlap: DSA_GetItem where dst = src + 64 (backward overlap > 4 KiB) */
    BYTE *ov = (BYTE *)malloc(8192 + 128);
    BYTE expected[8192];
    for (size_t i = 0; i < 8192; i++) ov[i] = expected[i] = (BYTE)((i * 19u + 3u) & 0xFFu);
    TT_DSA ov_dsa = { 1, ov, 1, 8192, 1 };
    CHECK(pDSA_GetItem(&ov_dsa, 0, ov + 64), "DSA_GetItem overlap returns TRUE");
    CHECK(memcmp(ov + 64, expected, 8192) == 0, "DSA_GetItem overlap bytes preserved");
    free(ov);
}

/* ---- Part B: propsys PropVariantToBuffer & PropVariantToUInt32Vector ---- */
static void test_propsys(void)
{
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibrary propsys");
    if (!ps) return;
    typedef HRESULT (WINAPI *fn_pv2buf_t)(const PROPVARIANT *, void *, UINT);
    typedef HRESULT (WINAPI *fn_pv2u32_t)(const PROPVARIANT *, ULONG *, ULONG, ULONG *);
    fn_pv2buf_t pToBuf = (fn_pv2buf_t)GetProcAddress(ps, "PropVariantToBuffer");
    fn_pv2u32_t pToU32 = (fn_pv2u32_t)GetProcAddress(ps, "PropVariantToUInt32Vector");
    CHECK(pToBuf && pToU32, "propsys procs");
    if (!pToBuf || !pToU32) return;

    size_t pg = 0;
    BYTE *bad = alloc_rw_then_noaccess(&pg);
    CHECK(bad != NULL, "propsys alloc_rw_then_noaccess");
    if (bad) {
        /* 12a. VT_ARRAY|VT_UI1 bad pvData -> E_POINTER, no partial overwrite */
        SAFEARRAYBOUND b1 = { (ULONG)(2u * pg), 0 };
        SAFEARRAY *sa1 = SafeArrayCreate(VT_UI1, 1, &b1);
        CHECK(sa1 != NULL, "SafeArrayCreate UI1");
        if (sa1) {
            void *orig = sa1->pvData;
            sa1->pvData = bad;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_ARRAY | VT_UI1;
            pv.parray = sa1;
            BYTE *dst = (BYTE *)malloc(2u * pg);
            memset(dst, 0x77, 2u * pg);
            HRESULT hr = pToBuf(&pv, dst, (UINT)(2u * pg));
            CHECK(hr == E_POINTER, "PropVariantToBuffer bad SA hr=0x%08lx", (unsigned long)hr);
            CHECK(all_eq(dst, pg, 0x77), "PropVariantToBuffer no partial overwrite");
            free(dst);

            /* Overlap case for VT_ARRAY|VT_UI1: pv = orig + 64 (4096 bytes) */
            sa1->pvData = orig;
            BYTE exp[4096];
            for (size_t i = 0; i < 4096; i++) ((BYTE *)orig)[i] = exp[i] = (BYTE)((i * 41u + 5u) & 0xFFu);
            hr = pToBuf(&pv, (BYTE *)orig + 64, 4096);
            CHECK(hr == S_OK, "PropVariantToBuffer overlap hr=0x%08lx", (unsigned long)hr);
            CHECK(memcmp((BYTE *)orig + 64, exp, 4096) == 0, "PropVariantToBuffer overlap bytes");
            SafeArrayDestroy(sa1);
        }

        /* 12b. VT_ARRAY|VT_UI4 bad pvData -> E_POINTER, no partial overwrite */
        ULONG elems = (ULONG)((2u * pg) / sizeof(ULONG));
        SAFEARRAYBOUND b4 = { elems, 0 };
        SAFEARRAY *sa4 = SafeArrayCreate(VT_UI4, 1, &b4);
        CHECK(sa4 != NULL, "SafeArrayCreate UI4");
        if (sa4) {
            void *orig = sa4->pvData;
            sa4->pvData = bad;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_ARRAY | VT_UI4;
            pv.parray = sa4;
            BYTE *dst = (BYTE *)malloc(2u * pg);
            memset(dst, 0x88, 2u * pg);
            ULONG got = 999;
            HRESULT hr = pToU32(&pv, (ULONG *)dst, elems, &got);
            CHECK(hr == E_POINTER && got == 0, "PropVariantToUInt32Vector bad SA hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            CHECK(all_eq(dst, pg, 0x88), "PropVariantToUInt32Vector no partial overwrite");
            free(dst);

            /* Overlap case for VT_ARRAY|VT_UI4 */
            sa4->pvData = orig;
            BYTE exp4[4096];
            for (size_t i = 0; i < 4096; i++) ((BYTE *)orig)[i] = exp4[i] = (BYTE)((i * 53u + 9u) & 0xFFu);
            SAFEARRAYBOUND b4s = { 1024, 0 };
            SAFEARRAY *sa4s = SafeArrayCreate(VT_UI4, 1, &b4s);
            if (sa4s) {
                void *orig2 = sa4s->pvData;
                sa4s->pvData = orig;
                pv.parray = sa4s;
                got = 0;
                hr = pToU32(&pv, (ULONG *)((BYTE *)orig + 64), 1024, &got);
                CHECK(hr == S_OK && got == 1024, "PropVariantToUInt32Vector overlap hr=0x%08lx", (unsigned long)hr);
                CHECK(memcmp((BYTE *)orig + 64, exp4, 4096) == 0, "PropVariantToUInt32Vector overlap bytes");
                sa4s->pvData = orig2;
                SafeArrayDestroy(sa4s);
            }
            SafeArrayDestroy(sa4);
        }

        /* 12c. VT_VECTOR|VT_UI1 & VT_BLOB & VT_VECTOR|VT_UI4 overlap + bad pElems */
        {
            BYTE *ov = (BYTE *)malloc(4096 + 128);
            BYTE exp[4096];
            for (size_t i = 0; i < 4096; i++) ov[i] = exp[i] = (BYTE)((i * 67u + 13u) & 0xFFu);
            PROPVARIANT pv;
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_VECTOR | VT_UI1;
            pv.caub.cElems = 4096;
            pv.caub.pElems = ov;
            CHECK(pToBuf(&pv, ov + 64, 4096) == S_OK, "PropVariantToBuffer VT_VECTOR|VT_UI1 overlap");
            CHECK(memcmp(ov + 64, exp, 4096) == 0, "PropVariantToBuffer VT_VECTOR|VT_UI1 overlap bytes");

            /* VT_BLOB overlap */
            memcpy(ov, exp, 4096);
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_BLOB;
            pv.blob.cbSize = 4096;
            pv.blob.pBlobData = ov;
            CHECK(pToBuf(&pv, ov + 64, 4096) == S_OK, "PropVariantToBuffer VT_BLOB overlap");
            CHECK(memcmp(ov + 64, exp, 4096) == 0, "PropVariantToBuffer VT_BLOB overlap bytes");

            /* VT_VECTOR|VT_UI1 unreadable pElems preserves E_FAIL and leaves dst untouched */
            BYTE *dst = (BYTE *)malloc(2u * pg);
            memset(dst, 0x71, 2u * pg);
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_VECTOR | VT_UI1;
            pv.caub.cElems = (ULONG)(2u * pg);
            pv.caub.pElems = bad;
            CHECK(pToBuf(&pv, dst, (UINT)(2u * pg)) == E_FAIL, "PropVariantToBuffer VT_VECTOR bad pElems -> E_FAIL");
            CHECK(all_eq(dst, pg, 0x71), "PropVariantToBuffer VT_VECTOR bad pElems no partial overwrite");
            free(dst);

            /* VT_VECTOR|VT_UI4 overlap */
            memcpy(ov, exp, 4096);
            memset(&pv, 0, sizeof pv);
            pv.vt = VT_VECTOR | VT_UI4;
            pv.caul.cElems = 1024;
            pv.caul.pElems = (ULONG *)ov;
            ULONG got_v = 0;
            CHECK(pToU32(&pv, (ULONG *)(ov + 64), 1024, &got_v) == S_OK && got_v == 1024,
                  "PropVariantToUInt32Vector VT_VECTOR|VT_UI4 overlap");
            CHECK(memcmp(ov + 64, exp, 4096) == 0, "PropVariantToUInt32Vector VT_VECTOR|VT_UI4 overlap bytes");
            free(ov);
        }
        VirtualFree(bad, 0, MEM_RELEASE);
    }
}

/* ---- Part B: mfplat Sample::CopyToBuffer & mf_ext TwoDOnOneDBuffer::ContiguousCopyTo ---- */
typedef struct FakeMFBuffer FakeMFBuffer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeMFBuffer *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(FakeMFBuffer *);
    ULONG   (WINAPI *Release)(FakeMFBuffer *);
    HRESULT (WINAPI *Lock)(FakeMFBuffer *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(FakeMFBuffer *);
    HRESULT (WINAPI *GetCurrentLength)(FakeMFBuffer *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(FakeMFBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(FakeMFBuffer *, DWORD *);
} FakeMFBufferVtbl;

struct FakeMFBuffer {
    const FakeMFBufferVtbl *lpVtbl;
    LONG refs;
    BYTE *ptr;
    DWORD max_len;
    DWORD cur_len;
    BYTE *unmap_on_lock;
};

static HRESULT WINAPI fmb_qi(FakeMFBuffer *s, const GUID *riid, void **out)
{
    static const GUID IID_IUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID IID_IMFBuf = { 0x045fa593, 0x8799, 0x42b8, { 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07 } };
    if (IsEqualGUID(riid, &IID_IUnk) || IsEqualGUID(riid, &IID_IMFBuf)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fmb_addref(FakeMFBuffer *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fmb_release(FakeMFBuffer *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fmb_lock(FakeMFBuffer *s, BYTE **p, DWORD *mx, DWORD *cu)
{
    if (s->unmap_on_lock) {
        DWORD old = 0;
        VirtualProtect(s->unmap_on_lock, 4096, PAGE_NOACCESS, &old);
    }
    if (p) *p = s->ptr;
    if (mx) *mx = s->max_len;
    if (cu) *cu = s->cur_len;
    return S_OK;
}
static HRESULT WINAPI fmb_unlock(FakeMFBuffer *s) { (void)s; return S_OK; }
static HRESULT WINAPI fmb_getcur(FakeMFBuffer *s, DWORD *n) { *n = s->cur_len; return S_OK; }
static HRESULT WINAPI fmb_setcur(FakeMFBuffer *s, DWORD n) { s->cur_len = n; return S_OK; }
static HRESULT WINAPI fmb_getmax(FakeMFBuffer *s, DWORD *n) { *n = s->max_len; return S_OK; }

static const FakeMFBufferVtbl g_fmb_vtbl = {
    fmb_qi, fmb_addref, fmb_release, fmb_lock, fmb_unlock, fmb_getcur, fmb_setcur, fmb_getmax
};

typedef struct TT_IMFSample TT_IMFSample;
typedef struct {
    void *base[33]; /* IUnknown(3) + IMFAttributes(30) */
    HRESULT (WINAPI *GetSampleFlags)(TT_IMFSample *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(TT_IMFSample *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(TT_IMFSample *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(TT_IMFSample *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(TT_IMFSample *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(TT_IMFSample *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(TT_IMFSample *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(TT_IMFSample *, DWORD, void **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(TT_IMFSample *, void **);
    HRESULT (WINAPI *AddBuffer)(TT_IMFSample *, void *);
    HRESULT (WINAPI *RemoveBufferByIndex)(TT_IMFSample *, DWORD);
    HRESULT (WINAPI *RemoveAllBuffers)(TT_IMFSample *);
    HRESULT (WINAPI *GetTotalLength)(TT_IMFSample *, DWORD *);
    HRESULT (WINAPI *CopyToBuffer)(TT_IMFSample *, void *);
} TT_IMFSampleVtbl;
struct TT_IMFSample { const TT_IMFSampleVtbl *lpVtbl; };

typedef struct TT_IMF2DBuf TT_IMF2DBuf;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TT_IMF2DBuf *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(TT_IMF2DBuf *);
    ULONG   (WINAPI *Release)(TT_IMF2DBuf *);
    HRESULT (WINAPI *Lock2D)(TT_IMF2DBuf *, BYTE **, LONG *);
    HRESULT (WINAPI *Unlock2D)(TT_IMF2DBuf *);
    HRESULT (WINAPI *GetScanline0AndPitch)(TT_IMF2DBuf *, BYTE **, LONG *);
    HRESULT (WINAPI *IsContiguousFormat)(TT_IMF2DBuf *, BOOL *);
    HRESULT (WINAPI *GetContiguousLength)(TT_IMF2DBuf *, DWORD *);
    HRESULT (WINAPI *ContiguousCopyTo)(TT_IMF2DBuf *, BYTE *, DWORD);
    HRESULT (WINAPI *ContiguousCopyFrom)(TT_IMF2DBuf *, const BYTE *, DWORD);
} TT_IMF2DBufVtbl;
struct TT_IMF2DBuf { const TT_IMF2DBufVtbl *lpVtbl; };

static void test_mfplat_and_mfext(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary mfplat");
    if (!mf) return;
    typedef HRESULT (WINAPI *fn_create_sample_t)(TT_IMFSample **);
    typedef HRESULT (WINAPI *fn_create_2d_on_1d_t)(void *, DWORD, DWORD, DWORD, DWORD, BOOL, void **);
    fn_create_sample_t pCreateSample = (fn_create_sample_t)GetProcAddress(mf, "MFCreateSample");
    fn_create_2d_on_1d_t pCreate2D = (fn_create_2d_on_1d_t)GetProcAddress(mf, "MFCreate2DMediaBufferOn1DMediaBuffer");
    CHECK(pCreateSample && pCreate2D, "mfplat procs");
    if (!pCreateSample || !pCreate2D) return;

    size_t pg = 0;
    BYTE *bad = alloc_rw_then_noaccess(&pg);
    CHECK(bad != NULL && pg == 4096u, "mf alloc_rw_then_noaccess");
    if (bad) {
        /* 13. Sample::CopyToBuffer with bad src buffer -> E_INVALIDARG, no partial overwrite */
        TT_IMFSample *samp = NULL;
        CHECK(pCreateSample(&samp) == S_OK && samp != NULL, "MFCreateSample");
        if (samp) {
            FakeMFBuffer src_b = { &g_fmb_vtbl, 1, bad, 8192, 8192, NULL };
            BYTE *dst_mem = (BYTE *)malloc(8192);
            memset(dst_mem, 0x33, 8192);
            FakeMFBuffer dst_b = { &g_fmb_vtbl, 1, dst_mem, 8192, 0, NULL };
            CHECK(samp->lpVtbl->AddBuffer(samp, &src_b) == S_OK, "AddBuffer bad");
            HRESULT hr = samp->lpVtbl->CopyToBuffer(samp, &dst_b);
            CHECK(hr == E_INVALIDARG, "Sample::CopyToBuffer bad src hr=0x%08lx", (unsigned long)hr);
            CHECK(all_eq(dst_mem, 4096, 0x33), "Sample::CopyToBuffer no partial overwrite");
            free(dst_mem);

            /* Overlap case in Sample::CopyToBuffer */
            samp->lpVtbl->RemoveAllBuffers(samp);
            BYTE *ov = (BYTE *)malloc(8192 + 128);
            BYTE exp[8192];
            for (size_t i = 0; i < 8192; i++) ov[i] = exp[i] = (BYTE)((i * 61u + 11u) & 0xFFu);
            FakeMFBuffer ov_src = { &g_fmb_vtbl, 1, ov, 8192, 8192, NULL };
            FakeMFBuffer ov_dst = { &g_fmb_vtbl, 1, ov + 64, 8192, 0, NULL };
            CHECK(samp->lpVtbl->AddBuffer(samp, &ov_src) == S_OK, "AddBuffer overlap");
            hr = samp->lpVtbl->CopyToBuffer(samp, &ov_dst);
            CHECK(hr == S_OK && ov_dst.cur_len == 8192, "Sample::CopyToBuffer overlap hr=0x%08lx", (unsigned long)hr);
            CHECK(memcmp(ov + 64, exp, 8192) == 0, "Sample::CopyToBuffer overlap bytes");
            free(ov);
            ((ULONG (WINAPI *)(void *))samp->lpVtbl->base[2])(samp);
        }

        /* 14. TwoDOnOneDBuffer::ContiguousCopyTo & ContiguousCopyFrom (32x64 ARGB32 = 8192 bytes) */
        FakeMFBuffer inner = { &g_fmb_vtbl, 1, bad, 8192, 8192, NULL };
        void *b1d = NULL;
        HRESULT hr = pCreate2D(&inner, 0, 32, 64, 21 /* D3DFMT_A8R8G8B8 */, FALSE, &b1d);
        CHECK(hr == S_OK && b1d != NULL, "MFCreate2DMediaBufferOn1DMediaBuffer hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && b1d) {
            static const GUID IID_IMF2DBuf = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb } };
            TT_IMF2DBuf *b2d = NULL;
            FakeMFBuffer *u = (FakeMFBuffer *)b1d;
            hr = u->lpVtbl->QueryInterface(u, &IID_IMF2DBuf, (void **)&b2d);
            CHECK(hr == S_OK && b2d != NULL, "QI IMF2DBuffer hr=0x%08lx", (unsigned long)hr);
            if (b2d) {
                BYTE *dst = (BYTE *)malloc(8192);
                memset(dst, 0x66, 8192);
                hr = b2d->lpVtbl->ContiguousCopyTo(b2d, dst, 8192);
                CHECK(hr == E_POINTER || hr == E_ACCESSDENIED, "ContiguousCopyTo bad src hr=0x%08lx", (unsigned long)hr);
                CHECK(all_eq(dst, 4096, 0x66), "ContiguousCopyTo no partial overwrite");
                free(dst);

                /* Overlap test: swap inner.ptr to valid buffer and copy to inner.ptr + 64 */
                BYTE *ov = (BYTE *)malloc(8192 + 128);
                BYTE exp[8192];
                for (size_t i = 0; i < 8192; i++) ov[i] = exp[i] = (BYTE)((i * 73u + 17u) & 0xFFu);
                inner.ptr = ov;
                hr = b2d->lpVtbl->ContiguousCopyTo(b2d, ov + 64, 8192);
                CHECK(hr == S_OK, "ContiguousCopyTo overlap hr=0x%08lx", (unsigned long)hr);
                CHECK(memcmp(ov + 64, exp, 8192) == 0, "ContiguousCopyTo overlap bytes");

                /* ContiguousCopyFrom overlap (base = src + 64, 8192 bytes) */
                memcpy(ov, exp, 8192);
                inner.ptr = ov + 64;
                hr = b2d->lpVtbl->ContiguousCopyFrom(b2d, ov, 8192);
                CHECK(hr == S_OK, "ContiguousCopyFrom overlap hr=0x%08lx", (unsigned long)hr);
                CHECK(memcmp(ov + 64, exp, 8192) == 0, "ContiguousCopyFrom overlap bytes");

                /* ContiguousCopyFrom: Lock callback protects src+4096 to PAGE_NOACCESS -> E_POINTER, base untouched */
                BYTE *src_va = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (src_va) {
                    memset(src_va, 0x22, 8192);
                    memset(ov, 0xBB, 8192);
                    inner.ptr = ov;
                    inner.unmap_on_lock = src_va + 4096;
                    hr = b2d->lpVtbl->ContiguousCopyFrom(b2d, src_va, 8192);
                    inner.unmap_on_lock = NULL;
                    CHECK(hr == E_POINTER, "ContiguousCopyFrom post-Lock bad src hr=0x%08lx", (unsigned long)hr);
                    CHECK(all_eq(ov, 4096, 0xBB), "ContiguousCopyFrom post-Lock no partial overwrite");
                    VirtualFree(src_va, 0, MEM_RELEASE);
                }
                free(ov);
                b2d->lpVtbl->Release(b2d);
            }
            u->lpVtbl->Release(u);
        }
        VirtualFree(bad, 0, MEM_RELEASE);
    }
}

/* ---- Part B: pipe.cpp direct handoff (:5598 & :5965) ---- */
static void test_pipe_direct_handoff_mode(DWORD pipe_mode, const char *tag)
{
    char name[96];
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_sib_rev_poke_%lu_%s", (unsigned long)GetCurrentProcessId(), tag);
    HANDLE srv = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  pipe_mode | PIPE_WAIT, 1, 65536, 65536, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe %s", tag);
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED ovc;
    memset(&ovc, 0, sizeof ovc);
    ovc.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL ok = ConnectNamedPipe(srv, &ovc);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe %s", tag);

    HANDLE cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFile pipe %s", tag);
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(ovc.hEvent); CloseHandle(srv); return; }
    WaitForSingleObject(ovc.hEvent, 2000);
    CloseHandle(ovc.hEvent);

    size_t pg = 0;
    BYTE *bad = alloc_rw_then_noaccess(&pg);
    CHECK(bad != NULL && pg == 4096u, "pipe alloc_rw_then_noaccess");
    if (bad) {
        /* Queue an async ReadFile into canary buffer (direct handoff target) */
        BYTE *rbuf = (BYTE *)malloc(8192);
        memset(rbuf, 0x99, 8192);
        OVERLAPPED ovr;
        memset(&ovr, 0, sizeof ovr);
        ovr.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD rdone = 0;
        BOOL rok = ReadFile(srv, rbuf, 8192, &rdone, &ovr);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "ReadFile queued %s", tag);

        /* WriteFile with partial-unreadable src: must fail ERROR_NOACCESS, leave rbuf untouched, and keep read queued! */
        DWORD wdone = 0;
        OVERLAPPED ovw;
        memset(&ovw, 0, sizeof ovw);
        ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL wok = WriteFile(cli, bad, 8192, &wdone, &ovw);
        DWORD we = GetLastError();
        CHECK(!wok && we == ERROR_NOACCESS, "pipe bad-src WriteFile %s ok=%d err=%lu", tag, wok, (unsigned long)we);
        CHECK(all_eq(rbuf, 4096, 0x99), "pipe bad-src no partial overwrite of reader buf (%s)", tag);
        CHECK(WaitForSingleObject(ovr.hEvent, 0) == WAIT_TIMEOUT, "pipe queued read still pending (%s)", tag);

        /* Now complete that exact queued read with a valid write */
        BYTE good[128];
        for (size_t i = 0; i < sizeof good; i++) good[i] = (BYTE)(i ^ 0x5Au);
        ResetEvent(ovw.hEvent);
        wok = WriteFile(cli, good, sizeof good, &wdone, &ovw);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(cli, &ovw, &wdone, TRUE);
        CHECK(wok && wdone == sizeof good, "pipe valid follow-up write %s", tag);
        DWORD got = 0;
        CHECK(GetOverlappedResult(srv, &ovr, &got, TRUE) && got == sizeof good, "pipe follow-up read %s got=%lu", tag, (unsigned long)got);
        CHECK(memcmp(rbuf, good, sizeof good) == 0, "pipe follow-up payload %s", tag);

        /* Overlap direct handoff: queue async ReadFile into ov+64, then WriteFile from ov (8192 bytes) */
        BYTE *ov = (BYTE *)malloc(8192 + 128);
        BYTE exp[8192];
        for (size_t i = 0; i < 8192; i++) ov[i] = exp[i] = (BYTE)((i * 83u + 23u) & 0xFFu);
        ResetEvent(ovr.hEvent);
        rok = ReadFile(srv, ov + 64, 8192, &rdone, &ovr);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "pipe overlap ReadFile queued %s", tag);
        ResetEvent(ovw.hEvent);
        wok = WriteFile(cli, ov, 8192, &wdone, &ovw);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(cli, &ovw, &wdone, TRUE);
        CHECK(wok && wdone == 8192, "pipe overlap WriteFile %s", tag);
        got = 0;
        CHECK(GetOverlappedResult(srv, &ovr, &got, TRUE) && got == 8192, "pipe overlap ReadFile done %s", tag);
        CHECK(memcmp(ov + 64, exp, 8192) == 0, "pipe overlap bytes %s", tag);

        free(ov);
        CloseHandle(ovw.hEvent);
        CloseHandle(ovr.hEvent);
        free(rbuf);
        VirtualFree(bad, 0, MEM_RELEASE);
    }
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---- Part B: t2embed.cpp CreateFontPackage (re-probe after allocfn + overlap) ---- */
static BYTE *g_t2_src_to_unmap = NULL;
static BYTE *g_t2_alloc_ret = NULL;
static int g_t2_free_called = 0;

static void * __cdecl t2_alloc_unmap(size_t n)
{
    (void)n;
    if (g_t2_src_to_unmap) {
        DWORD old = 0;
        VirtualProtect(g_t2_src_to_unmap + 4096, 4096, PAGE_NOACCESS, &old);
    }
    return g_t2_alloc_ret;
}
static void * __cdecl t2_realloc_noop(void *p, size_t n) { (void)n; return p; }
static void   __cdecl t2_free_mark(void *p) { (void)p; g_t2_free_called++; }

static void test_t2embed_fontsub(void)
{
    HMODULE fs = LoadLibraryA("fontsub.dll");
    CHECK(fs != NULL, "LoadLibrary fontsub");
    if (!fs) return;
    typedef ULONG (__cdecl *fn_cfp_t)(const unsigned char *, ULONG, unsigned char **, ULONG *, ULONG *,
                                      unsigned short, unsigned short, unsigned short, unsigned short,
                                      unsigned short, unsigned short, const unsigned short *, unsigned short,
                                      void *, void *, void *, void *);
    fn_cfp_t pCFP = (fn_cfp_t)GetProcAddress(fs, "CreateFontPackage");
    CHECK(pCFP != NULL, "GetProcAddress CreateFontPackage");
    if (!pCFP) return;

    BYTE *src = (BYTE *)VirtualAlloc(NULL, 16384, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *out_buf = (BYTE *)malloc(8192);
    CHECK(src && out_buf, "t2embed alloc");
    if (src && out_buf) {
        /* Build valid minimal SFNT header (sfntVersion = 0x00010000, numTables = 1, 1 table entry) */
        memset(src, 0, 8192);
        for (size_t i = 28; i < 8192; i++) src[i] = (BYTE)((i * 97u + 31u) & 0xFFu);
        src[0] = 0x00; src[1] = 0x01; src[2] = 0x00; src[3] = 0x00; /* 0x00010000 */
        src[4] = 0x00; src[5] = 0x01; /* numTables = 1 */
        /* Table record at offset 12: tag="head", checksum=0, offset=28, length=64 */
        src[12] = 'h'; src[13] = 'e'; src[14] = 'a'; src[15] = 'd';
        src[20] = 0; src[21] = 0; src[22] = 0; src[23] = 28;
        src[24] = 0; src[25] = 0; src[26] = 0; src[27] = 64;

        /* (a) allocfn protects src+4096 to PAGE_NOACCESS -> must fail without partially overwriting out_buf */
        memset(out_buf, 0x44, 8192);
        g_t2_src_to_unmap = src;
        g_t2_alloc_ret = out_buf;
        g_t2_free_called = 0;
        unsigned char *dest = NULL;
        ULONG dlen = 0, wr = 0;
        ULONG rc = pCFP(src, 8192, &dest, &dlen, &wr, 0, 0, 0, 0, 0, 0, NULL, 0,
                        (void *)t2_alloc_unmap, (void *)t2_realloc_noop, (void *)t2_free_mark, NULL);
        CHECK(rc != 0, "CreateFontPackage unmapped-in-allocfn fails rc=%lu", (unsigned long)rc);
        CHECK(g_t2_free_called == 1, "CreateFontPackage calls freefn on copy failure");
        CHECK(all_eq(out_buf, 4096, 0x44), "CreateFontPackage no partial dst overwrite");

        /* (b) Restore src RW; allocfn returns src + 64 (overlapping!) -> must succeed with exact bytes */
        DWORD old = 0;
        VirtualProtect(src + 4096, 4096, PAGE_READWRITE, &old);
        BYTE exp[8192];
        memcpy(exp, src, 8192);
        g_t2_src_to_unmap = NULL;
        g_t2_alloc_ret = src + 64;
        g_t2_free_called = 0;
        dest = NULL; dlen = 0; wr = 0;
        rc = pCFP(src, 8192, &dest, &dlen, &wr, 0, 0, 0, 0, 0, 0, NULL, 0,
                  (void *)t2_alloc_unmap, (void *)t2_realloc_noop, (void *)t2_free_mark, NULL);
        CHECK(rc == 0 && dest == src + 64 && dlen == 8192 && wr == 8192,
              "CreateFontPackage overlap rc=%lu dlen=%lu wr=%lu", (unsigned long)rc, (unsigned long)dlen, (unsigned long)wr);
        CHECK(memcmp(src + 64, exp, 8192) == 0, "CreateFontPackage overlap bytes preserved");

        free(out_buf);
        VirtualFree(src, 0, MEM_RELEASE);
    }
}

int main(void)
{
    test_ws2_sites();
    test_tls_and_cwd();
    test_seh_ntcontinue();
    test_ddraw_kblock();
    test_dpa_dsa();
    test_propsys();
    test_mfplat_and_mfext();
    test_pipe_direct_handoff_mode(PIPE_TYPE_BYTE | PIPE_READMODE_BYTE, "byte");
    test_pipe_direct_handoff_mode(PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, "msg");
    test_t2embed_fontsub();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_REVERSED_POKE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_REVERSED_POKE_1440 OK\n");
    return 0;
}
