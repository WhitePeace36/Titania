/*
 * sweep59_oracle.c - Sweep Pack 59: SEH/Winsock/OLEAut/CRT/WMI Fuzzer #25
 *
 * 5 stateful domains x 200 steps = 1,000 deterministic transitions:
 *   1. fuzz.seh_ctx    : Add/RemoveVectoredExceptionHandler (first=1/0 ordering), Add/RemoveVectored-
 *                        ContinueHandler, continuable RaiseException (handlers edit ExceptionInformation),
 *                        PAGE_GUARD one-shot read/write faults resumed by a VEH, RtlCaptureContext,
 *                        RtlCaptureStackBackTrace, suspended-thread Get/SetThreadContext (CONTEXT_INTEGER),
 *                        IsBadReadPtr/IsBadWritePtr/IsBadStringPtrW on valid/NULL/NOACCESS/READONLY pages
 *   2. fuzz.ws2_io     : ws2_32 loopback TCP/UDP (WSASocketW, bind/listen/connect/accept, WSAEventSelect/
 *                        WSAEnumNetworkEvents, WSAPoll, overlapped WSASend/WSARecv + WSAGetOverlappedResult,
 *                        IOCP, get/setsockopt, shutdown, getpeername/getsockname)
 *   3. fuzz.oleaut_var : VariantCopy/VariantChangeTypeEx, VarAdd/Sub/Mul/Div/Cmp, SafeArray*, SysAlloc*
 *   4. fuzz.crt_fmt    : ucrtbase (fallback msvcrt) _vsnprintf_s/_snwprintf_s, strtod/wcstod/strtoll/
 *                        _strtoi64, qsort_s/bsearch_s, _fsopen sharing + _chsize_s/_filelengthi64
 *   5. fuzz.wmi_q      : WbemLocator -> ROOT\CIMV2 ExecQuery/GetObject schema checks (GetNames/Get/CIMTYPE)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Logs only status/HRESULT/error codes/booleans/payload hashes: never pointers, ports, PIDs or host strings.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef TCP_NODELAY
#define TCP_NODELAY 0x0001
#endif

static uint64_t g_rng = 0x544954414E494159ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t fnv32(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = 0x811C9DC5u;
    for (size_t i = 0; i < len; i++) { h ^= p[i]; h *= 0x01000193u; }
    return h;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
/* void (*)(void) is the generic function pointer type: no -Wcast-function-type noise on the final cast. */
#define GPA(h, n) ((void (*)(void))GetProcAddress((h), (n)))

/* =========================================================================
 * DOMAIN 1: Vectored exception handling, guard pages, thread contexts (200 steps)
 * ========================================================================= */
#define SW_CODE 0xE0590059u

static volatile LONG g_seq, g_stop, g_cont, g_guard, g_info;
static BYTE *g_gpage;
static CONTEXT g_ctx;

static LONG veh_slot(PEXCEPTION_POINTERS ep, LONG id)
{
    PEXCEPTION_RECORD r = ep->ExceptionRecord;
    if (r->ExceptionCode != SW_CODE) return EXCEPTION_CONTINUE_SEARCH;
    g_seq = g_seq * 10 + id;
    if (r->NumberParameters > 0) { r->ExceptionInformation[0] += (ULONG_PTR)id; g_info = (LONG)r->ExceptionInformation[0]; }
    return g_stop == id ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_s1(PEXCEPTION_POINTERS ep) { return veh_slot(ep, 1); }
static LONG CALLBACK veh_s2(PEXCEPTION_POINTERS ep) { return veh_slot(ep, 2); }
static LONG CALLBACK veh_s3(PEXCEPTION_POINTERS ep) { return veh_slot(ep, 3); }
static LONG CALLBACK veh_s4(PEXCEPTION_POINTERS ep) { return veh_slot(ep, 4); }

static int is_our_guard(PEXCEPTION_RECORD r)
{
    return r->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION && g_gpage && r->NumberParameters >= 2 &&
           r->ExceptionInformation[1] >= (ULONG_PTR)g_gpage && r->ExceptionInformation[1] < (ULONG_PTR)g_gpage + 4096;
}

/* Safety net: registered once (first=0) and resumes every exception this domain raises. */
static LONG CALLBACK veh_net(PEXCEPTION_POINTERS ep)
{
    PEXCEPTION_RECORD r = ep->ExceptionRecord;
    if (r->ExceptionCode == SW_CODE) {
        g_seq = g_seq * 10 + 9;
        g_info = r->NumberParameters > 0 ? (LONG)r->ExceptionInformation[0] : -1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (is_our_guard(r)) { g_guard++; return EXCEPTION_CONTINUE_EXECUTION; }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK vch_count(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == SW_CODE || is_our_guard(ep->ExceptionRecord)) g_cont++;
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI thr_ret59(LPVOID p) { (void)p; return 0x59; }

static int in_exe(ULONG_PTR a)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((LPCVOID)a, &mbi, sizeof(mbi))) return 0;
    return mbi.AllocationBase == (PVOID)GetModuleHandleA(NULL);
}

static void fuzz_seh_ctx(void)
{
    typedef VOID (WINAPI *PFN_RtlCapCtx)(PCONTEXT);
    typedef USHORT (WINAPI *PFN_RtlCapBT)(ULONG, ULONG, PVOID *, PULONG);
    static PVECTORED_EXCEPTION_HANDLER const kSlotFn[4] = { veh_s1, veh_s2, veh_s3, veh_s4 };
    static const WCHAR kRoStr[] = L"RO";
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    HMODULE hn = GetModuleHandleA("ntdll.dll");
    PFN_RtlCapCtx pCap = (PFN_RtlCapCtx)GPA(hn ? hn : hk, "RtlCaptureContext");
    PFN_RtlCapBT pBT = (PFN_RtlCapBT)GPA(hn ? hn : hk, "RtlCaptureStackBackTrace");
    PVOID slot[4] = { NULL, NULL, NULL, NULL };
    PVOID vch = NULL;
    BYTE rwbuf[64];
    DWORD old = 0;

    g_rng = 0x5345485F435458ULL;
    g_gpage = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro) { memcpy(ro, kRoStr, sizeof(kRoStr)); VirtualProtect(ro, 4096, PAGE_READONLY, &old); }
    PVOID net = AddVectoredExceptionHandler(0, veh_net);
    memset(rwbuf, 0x5A, sizeof(rwbuf));

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[128];
        snprintf(k, sizeof(k), "fuzz.seh_ctx.%03d", step);
        uint32_t op = rng_u32(9);
        uint32_t sl = rng_u32(4);
        if (!net || !g_gpage || !noacc || !ro) { emit(k, "skip", "0", "-"); continue; }

        if (op == 0) {
            uint32_t first = rng_u32(2);
            ULONG rr = 2;
            if (slot[sl]) { rr = RemoveVectoredExceptionHandler(slot[sl]); slot[sl] = NULL; }
            slot[sl] = AddVectoredExceptionHandler(first, kSlotFn[sl]);
            snprintf(val, sizeof(val), "addveh:%u:%u:%d", sl, first, slot[sl] != NULL);
            snprintf(ex, sizeof(ex), "rm=%lu", (unsigned long)(rr == 2 ? 2 : (rr != 0)));
            emit(k, val, "0", ex);
        } else if (op == 1) {
            ULONG r1, r2;
            if (slot[sl]) {
                r1 = RemoveVectoredExceptionHandler(slot[sl]);
                r2 = RemoveVectoredExceptionHandler(slot[sl]);
                slot[sl] = NULL;
            } else {
                r1 = RemoveVectoredExceptionHandler(NULL);
                r2 = RemoveVectoredExceptionHandler((PVOID)(ULONG_PTR)0x5900);
            }
            snprintf(val, sizeof(val), "rmveh:%u:%d:%d", sl, r1 != 0, r2 != 0);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            uint32_t stop = rng_u32(5);
            uint32_t base = rng_u32(1000);
            ULONG_PTR arg = base;
            LONG c0 = g_cont;
            g_seq = 0; g_info = 0; g_stop = (LONG)stop;
            RaiseException(SW_CODE, 0, 1, &arg);
            snprintf(val, sizeof(val), "raise:%u:%ld", stop, (long)g_seq);
            snprintf(ex, sizeof(ex), "info=%ld:cont=%ld", (long)(g_info - (LONG)base), (long)(g_cont - c0));
            emit(k, val, "0", ex);
        } else if (op == 3) {
            uint32_t first = rng_u32(2);
            if (vch) {
                ULONG r1 = RemoveVectoredContinueHandler(vch);
                ULONG r2 = RemoveVectoredContinueHandler(vch);
                vch = NULL;
                snprintf(val, sizeof(val), "rmvch:%d:%d", r1 != 0, r2 != 0);
            } else {
                vch = AddVectoredContinueHandler(first, vch_count);
                snprintf(val, sizeof(val), "addvch:%u:%d", first, vch != NULL);
            }
            emit(k, val, "0", "-");
        } else if (op == 4) {
            uint32_t wr = rng_u32(2);
            uint32_t off = rng_u32(4096);
            uint32_t bv = rng_u32(256);
            MEMORY_BASIC_INFORMATION m1, m2;
            BOOL p = VirtualProtect(g_gpage, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
            VirtualQuery(g_gpage, &m1, sizeof(m1));
            LONG g0 = g_guard, c0 = g_cont;
            volatile BYTE *vp = g_gpage + off;
            BYTE rd = 0;
            if (wr) *vp = (BYTE)bv; else rd = *vp;
            LONG g1 = g_guard - g0;
            if (wr) rd = *vp; else *vp = (BYTE)bv;
            LONG g2 = g_guard - g0;
            VirtualQuery(g_gpage, &m2, sizeof(m2));
            snprintf(val, sizeof(val), "guard:%u:%d:%ld:%ld", wr, p, (long)g1, (long)g2);
            snprintf(ex, sizeof(ex), "pr=%lX>%lX:old=%lX:rd=%d:cont=%ld", (unsigned long)m1.Protect,
                     (unsigned long)m2.Protect, (unsigned long)old, wr ? rd == (BYTE)bv : 1, (long)(g_cont - c0));
            emit(k, val, "0", ex);
        } else if (op == 5) {
#ifdef _WIN64
            memset(&g_ctx, 0, sizeof(g_ctx));
            if (pCap) pCap(&g_ctx);
            ULONG_PTR ip = (ULONG_PTR)g_ctx.Rip, sp = (ULONG_PTR)g_ctx.Rsp;
            snprintf(val, sizeof(val), "capctx:%d:%lX", pCap != NULL, (unsigned long)g_ctx.ContextFlags);
            snprintf(ex, sizeof(ex), "ip_exe=%d:sp=%d", in_exe(ip), sp != 0);
#else
            /* x86 RtlCaptureContext reads the caller's EBP frame, which MSVC /O2 (/Oy) does not build */
            snprintf(val, sizeof(val), "capctx:%d:x86_skip", pCap != NULL);
            snprintf(ex, sizeof(ex), "-");
#endif
            emit(k, val, "0", ex);
        } else if (op == 6) {
            PVOID fr[8];
            ULONG h = 0;
            uint32_t want = 1 + rng_u32(8);
            memset(fr, 0, sizeof(fr));
            USHORT n = pBT ? pBT(0, want, fr, &h) : 0;
            USHORT nz = pBT ? pBT(1000, 4, fr + 4, NULL) : 0;
            snprintf(val, sizeof(val), "bt:%d:%d:%d", pBT != NULL, n >= 1 && n <= want, (int)nz);
            snprintf(ex, sizeof(ex), "f0_exe=%d", n ? in_exe((ULONG_PTR)fr[0]) : 0);
            emit(k, val, "0", ex);
        } else if (op == 7) {
            uint32_t mark = rng_u32(0x10000);
            DWORD tid = 0, code = 0;
            HANDLE th = CreateThread(NULL, 0, thr_ret59, NULL, CREATE_SUSPENDED, &tid);
            DWORD sc = th ? SuspendThread(th) : (DWORD)-2;
            memset(&g_ctx, 0, sizeof(g_ctx));
            g_ctx.ContextFlags = CONTEXT_INTEGER;
            BOOL g1 = th ? GetThreadContext(th, &g_ctx) : FALSE;
            ULONG_PTR v = (ULONG_PTR)0x59590000u + mark;
#ifdef _WIN64
            g_ctx.R12 = v;
#else
            g_ctx.Esi = (DWORD)v;
#endif
            BOOL s1 = th ? SetThreadContext(th, &g_ctx) : FALSE;
            memset(&g_ctx, 0, sizeof(g_ctx));
            g_ctx.ContextFlags = CONTEXT_INTEGER;
            BOOL g2 = th ? GetThreadContext(th, &g_ctx) : FALSE;
#ifdef _WIN64
            int eq = g_ctx.R12 == v;
#else
            int eq = g_ctx.Esi == (DWORD)v;
#endif
            DWORD r1 = th ? ResumeThread(th) : (DWORD)-2;
            DWORD r2 = th ? ResumeThread(th) : (DWORD)-2;
            DWORD w = th ? WaitForSingleObject(th, 5000) : (DWORD)-2;
            if (th) { GetExitCodeThread(th, &code); CloseHandle(th); }
            SetLastError(0);
            memset(&g_ctx, 0, sizeof(g_ctx));
            g_ctx.ContextFlags = CONTEXT_INTEGER;
            BOOL bad = GetThreadContext(NULL, &g_ctx);
            DWORD gle = GetLastError();
            snprintf(val, sizeof(val), "thctx:%lu:%d:%d:%d:%d", (unsigned long)sc, g1, s1, g2, eq);
            snprintf(ex, sizeof(ex), "res=%lu,%lu:w=%lu:exit=%lX:null=%d", (unsigned long)r1, (unsigned long)r2,
                     (unsigned long)w, (unsigned long)code, bad);
            char e[16]; snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            emit(k, val, e, ex);
        } else {
            uint32_t kind = rng_u32(5);
            uint32_t fn = rng_u32(3);
            uint32_t si = rng_u32(4);
            static const UINT_PTR kSz[4] = { 0, 1, 16, 4096 };
            UINT_PTR sz = kSz[si];
            BYTE *p = kind == 0 ? rwbuf : kind == 1 ? NULL : kind == 2 ? noacc : kind == 3 ? ro : (BYTE *)L"str";
            if (kind == 0 && sz > sizeof(rwbuf)) sz = sizeof(rwbuf);
            if (kind == 4 && sz > sizeof(L"str")) sz = sizeof(L"str"); /* past the literal is compiler-specific layout */
            BOOL r = fn == 0 ? IsBadReadPtr(p, sz) : fn == 1 ? IsBadWritePtr(p, sz) : IsBadStringPtrW((LPCWSTR)p, sz);
            snprintf(val, sizeof(val), "isbad:%u:%u:%u:%d", fn, kind, si, r);
            emit(k, val, "0", "-");
        }
    }

    for (int i = 0; i < 4; i++) if (slot[i]) RemoveVectoredExceptionHandler(slot[i]);
    if (vch) RemoveVectoredContinueHandler(vch);
    if (net) RemoveVectoredExceptionHandler(net);
    if (g_gpage) VirtualFree(g_gpage, 0, MEM_RELEASE);
    g_gpage = NULL;
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* =========================================================================
 * DOMAIN 2: Winsock loopback TCP/UDP (200 steps)
 * ========================================================================= */
static struct {
    int (WSAAPI *Startup)(WORD, LPWSADATA);
    int (WSAAPI *Cleanup)(void);
    int (WSAAPI *GetLastErr)(void);
    SOCKET (WSAAPI *SocketW)(int, int, int, LPWSAPROTOCOL_INFOW, GROUP, DWORD);
    SOCKET (WSAAPI *Socket)(int, int, int);
    int (WSAAPI *Bind)(SOCKET, const struct sockaddr *, int);
    int (WSAAPI *Listen)(SOCKET, int);
    int (WSAAPI *Connect)(SOCKET, const struct sockaddr *, int);
    SOCKET (WSAAPI *Accept)(SOCKET, struct sockaddr *, int *);
    int (WSAAPI *Close)(SOCKET);
    int (WSAAPI *Send)(SOCKET, const char *, int, int);
    int (WSAAPI *Recv)(SOCKET, char *, int, int);
    int (WSAAPI *SendTo)(SOCKET, const char *, int, int, const struct sockaddr *, int);
    int (WSAAPI *RecvFrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
    int (WSAAPI *SetOpt)(SOCKET, int, int, const char *, int);
    int (WSAAPI *GetOpt)(SOCKET, int, int, char *, int *);
    int (WSAAPI *Shutdown)(SOCKET, int);
    int (WSAAPI *PeerName)(SOCKET, struct sockaddr *, int *);
    int (WSAAPI *SockName)(SOCKET, struct sockaddr *, int *);
    int (WSAAPI *Ioctl)(SOCKET, long, u_long *);
    int (WSAAPI *EvSelect)(SOCKET, HANDLE, long);
    int (WSAAPI *EnumEv)(SOCKET, HANDLE, LPWSANETWORKEVENTS);
    int (WSAAPI *Poll)(LPWSAPOLLFD, ULONG, INT);
    int (WSAAPI *WSend)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    int (WSAAPI *WRecv)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    BOOL (WSAAPI *GetOvl)(SOCKET, LPWSAOVERLAPPED, LPDWORD, BOOL, LPDWORD);
} W;

static SOCKET g_c = INVALID_SOCKET, g_s = INVALID_SOCKET, g_u1 = INVALID_SOCKET, g_u2 = INVALID_SOCKET;
static WSAOVERLAPPED g_ov;
static BYTE g_tx[2048], g_rx[2048];

static void lo_addr(struct sockaddr_in *a)
{
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    ((u_char *)&a->sin_addr)[0] = 127;
    ((u_char *)&a->sin_addr)[3] = 1;
}

static void set_rcvtimeo(SOCKET s)
{
    DWORD to = 3000;
    W.SetOpt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof(to));
}

static void close_sock(SOCKET *s) { if (*s != INVALID_SOCKET) W.Close(*s); *s = INVALID_SOCKET; }

static SOCKET tcp_sock(void) { return W.SocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED); }

/* Connected loopback TCP pair; returns a bitmask of the failed stages (0 = ok). */
static int mk_pair(SOCKET *c, SOCKET *s)
{
    struct sockaddr_in a;
    int al = sizeof(a), bad = 0;
    SOCKET l = tcp_sock();
    *c = tcp_sock();
    *s = INVALID_SOCKET;
    lo_addr(&a);
    if (l == INVALID_SOCKET || *c == INVALID_SOCKET) bad |= 1;
    else if (W.Bind(l, (struct sockaddr *)&a, sizeof(a)) || W.Listen(l, 4) || W.SockName(l, (struct sockaddr *)&a, &al)) bad |= 2;
    else if (W.Connect(*c, (struct sockaddr *)&a, sizeof(a))) bad |= 4;
    else if ((*s = W.Accept(l, NULL, NULL)) == INVALID_SOCKET) bad |= 8;
    close_sock(&l);
    if (bad) { close_sock(c); close_sock(s); return bad; }
    set_rcvtimeo(*c);
    set_rcvtimeo(*s);
    return 0;
}

static int ensure_pair(void)
{
    if (g_c != INVALID_SOCKET) return 0;
    return mk_pair(&g_c, &g_s);
}

static void drop_pair(void) { close_sock(&g_c); close_sock(&g_s); }

static int ensure_udp(struct sockaddr_in *a1)
{
    int al = sizeof(*a1);
    if (g_u1 == INVALID_SOCKET) {
        struct sockaddr_in a;
        lo_addr(&a);
        g_u1 = W.Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        g_u2 = W.Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (g_u1 == INVALID_SOCKET || g_u2 == INVALID_SOCKET ||
            W.Bind(g_u1, (struct sockaddr *)&a, sizeof(a)) || W.Bind(g_u2, (struct sockaddr *)&a, sizeof(a))) {
            close_sock(&g_u1); close_sock(&g_u2);
            return 1;
        }
        set_rcvtimeo(g_u1);
        set_rcvtimeo(g_u2);
    }
    return W.SockName(g_u1, (struct sockaddr *)a1, &al) ? 2 : 0;
}

static int recv_all(SOCKET s, BYTE *buf, int n)
{
    int got = 0;
    while (got < n) {
        int r = W.Recv(s, (char *)buf + got, n - got, 0);
        if (r <= 0) break;
        got += r;
    }
    return got;
}

/* Wait until n bytes are queued on s (MSG_PEEK), so readiness checks see a settled state. */
static int wait_avail(SOCKET s, int n)
{
    for (int i = 0; i < 300; i++) {
        int r = W.Recv(s, (char *)g_rx, n, MSG_PEEK);
        if (r >= n) return 1;
        if (r < 0 && W.GetLastErr() != WSAEWOULDBLOCK) return 0;
        Sleep(10);
    }
    return 0;
}

static void fill_tx(int n)
{
    for (int i = 0; i < n; i++) {
        uint32_t b = rng_u32(256);
        g_tx[i] = (BYTE)b;
    }
}

static void fuzz_ws2_io(void)
{
    g_rng = 0x5753325F494FULL;
    HMODULE h = LoadLibraryA("ws2_32.dll");
    int ok = 0;
    if (h) {
#define WSYM(f, n) do { FARPROC p_ = GetProcAddress(h, n); memcpy(&W.f, &p_, sizeof(p_)); } while (0)
        WSYM(Startup, "WSAStartup"); WSYM(Cleanup, "WSACleanup"); WSYM(GetLastErr, "WSAGetLastError");
        WSYM(SocketW, "WSASocketW"); WSYM(Socket, "socket"); WSYM(Bind, "bind"); WSYM(Listen, "listen");
        WSYM(Connect, "connect"); WSYM(Accept, "accept"); WSYM(Close, "closesocket"); WSYM(Send, "send");
        WSYM(Recv, "recv"); WSYM(SendTo, "sendto"); WSYM(RecvFrom, "recvfrom"); WSYM(SetOpt, "setsockopt");
        WSYM(GetOpt, "getsockopt"); WSYM(Shutdown, "shutdown"); WSYM(PeerName, "getpeername");
        WSYM(SockName, "getsockname"); WSYM(Ioctl, "ioctlsocket"); WSYM(EvSelect, "WSAEventSelect");
        WSYM(EnumEv, "WSAEnumNetworkEvents"); WSYM(Poll, "WSAPoll"); WSYM(WSend, "WSASend");
        WSYM(WRecv, "WSARecv"); WSYM(GetOvl, "WSAGetOverlappedResult");
#undef WSYM
        ok = W.Startup && W.Cleanup && W.GetLastErr && W.SocketW && W.Socket && W.Bind && W.Listen && W.Connect &&
             W.Accept && W.Close && W.Send && W.Recv && W.SendTo && W.RecvFrom && W.SetOpt && W.GetOpt &&
             W.Shutdown && W.PeerName && W.SockName && W.Ioctl && W.EvSelect && W.EnumEv && W.Poll && W.WSend &&
             W.WRecv && W.GetOvl;
    }
    WSADATA wd;
    if (ok && W.Startup(MAKEWORD(2, 2), &wd) != 0) ok = 0;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[128];
        snprintf(k, sizeof(k), "fuzz.ws2_io.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t n = 1 + rng_u32(1024);
        if (!ok || !ev) { emit(k, "skip", "0", "-"); continue; }
        snprintf(e, sizeof(e), "0");
        snprintf(ex, sizeof(ex), "-");

        if (op == 0) {
            /* TCP send/recv in a random direction */
            uint32_t dir = rng_u32(2);
            int mk = ensure_pair();
            fill_tx((int)n);
            int sent = -1, got = -1;
            if (!mk) {
                SOCKET a = dir ? g_s : g_c, b = dir ? g_c : g_s;
                sent = W.Send(a, (const char *)g_tx, (int)n, 0);
                got = recv_all(b, g_rx, (int)n);
            }
            snprintf(val, sizeof(val), "tcp:%d:%u:%d:%d", mk, dir, sent == (int)n, got == (int)n);
            snprintf(ex, sizeof(ex), "h=%08X:eq=%d", got > 0 ? fnv32(g_rx, (size_t)got) : 0,
                     got == (int)n && !memcmp(g_tx, g_rx, n));
        } else if (op == 1) {
            /* UDP datagram, sometimes into a too-small buffer (WSAEMSGSIZE) */
            uint32_t is_small = rng_u32(4);
            struct sockaddr_in a1, from, a2;
            int fl = sizeof(from), l2 = sizeof(a2);
            uint32_t len = n > 512 ? n / 2 : n;
            int mk = ensure_udp(&a1);
            fill_tx((int)len);
            int cap = (is_small == 0 && len >= 2) ? (int)len / 2 : (int)len;
            int sent = -1, got = -1, err = 0;
            memset(&from, 0, sizeof(from));
            if (!mk) {
                sent = W.SendTo(g_u2, (const char *)g_tx, (int)len, 0, (struct sockaddr *)&a1, sizeof(a1));
                got = W.RecvFrom(g_u1, (char *)g_rx, cap, 0, (struct sockaddr *)&from, &fl);
                err = got < 0 ? W.GetLastErr() : 0;
                W.SockName(g_u2, (struct sockaddr *)&a2, &l2);
            }
            int chk = got < 0 && err == WSAEMSGSIZE ? cap : got;
            snprintf(val, sizeof(val), "udp:%d:%d:%d:%d", mk, sent == (int)len, cap < (int)len, got == (int)len);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "h=%08X:from=%d", chk > 0 ? fnv32(g_rx, (size_t)chk) : 0,
                     !mk && from.sin_port == a2.sin_port && from.sin_addr.s_addr == a1.sin_addr.s_addr);
        } else if (op == 2) {
            /* WSAEventSelect + WSAEnumNetworkEvents with settled pending data */
            uint32_t len = 1 + n % 64;
            int mk = ensure_pair();
            fill_tx((int)len);
            WSANETWORKEVENTS n1, n2;
            memset(&n1, 0, sizeof(n1)); memset(&n2, 0, sizeof(n2));
            int r0 = -1, r1 = -1, r2 = -1, got = -1, av = 0;
            DWORD w = 99;
            if (!mk) {
                W.Send(g_c, (const char *)g_tx, (int)len, 0);
                av = wait_avail(g_s, (int)len);
                ResetEvent(ev);
                r0 = W.EvSelect(g_s, ev, FD_READ | FD_WRITE | FD_CLOSE);
                w = WaitForSingleObject(ev, 3000);
                r1 = W.EnumEv(g_s, ev, &n1);
                got = W.Recv(g_s, (char *)g_rx, (int)len, 0);
                r2 = W.EnumEv(g_s, ev, &n2);
                u_long zero = 0;
                W.EvSelect(g_s, NULL, 0);
                W.Ioctl(g_s, FIONBIO, &zero);
            }
            snprintf(val, sizeof(val), "evsel:%d:%d:%d:%lu:%d", mk, av, r0, (unsigned long)w, r1);
            snprintf(ex, sizeof(ex), "ev1=%lX:ev2=%lX:r2=%d:got=%d:h=%08X", (unsigned long)n1.lNetworkEvents,
                     (unsigned long)n2.lNetworkEvents, r2, got == (int)len, got > 0 ? fnv32(g_rx, (size_t)got) : 0);
        } else if (op == 3) {
            /* WSAPoll: idle, pending data, invalid socket, empty set */
            uint32_t mode = rng_u32(4);
            int mk = ensure_pair();
            WSAPOLLFD pf;
            memset(&pf, 0, sizeof(pf));
            pf.fd = mode == 2 ? INVALID_SOCKET : g_s;
            pf.events = POLLRDNORM | POLLWRNORM;
            int r = -1, err = 0, got = 0;
            uint32_t len = 1 + n % 128;
            if (!mk) {
                if (mode == 1) { fill_tx((int)len); W.Send(g_c, (const char *)g_tx, (int)len, 0); wait_avail(g_s, (int)len); }
                r = mode == 3 ? W.Poll(NULL, 0, 0) : W.Poll(&pf, 1, 0);
                err = r < 0 ? W.GetLastErr() : 0;
                if (mode == 1) got = recv_all(g_s, g_rx, (int)len);
            }
            snprintf(val, sizeof(val), "poll:%d:%u:%d:%X", mk, mode, r, (unsigned)(USHORT)pf.revents);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "got=%d", mode == 1 ? got == (int)len : -1);
        } else if (op == 4) {
            /* overlapped WSARecv (pending) + WSASend, then overlapped WSASend back */
            int mk = ensure_pair();
            fill_tx((int)n);
            DWORD got = 0, fl = 0, bytes = 0, fl2 = 0, w = 99;
            int r = -1, err = 0, sr = -1, gr = 0, tot = 0;
            if (!mk) {
                WSABUF rb, sb;
                rb.len = n; rb.buf = (char *)g_rx;
                sb.len = n; sb.buf = (char *)g_tx;
                memset(&g_ov, 0, sizeof(g_ov));
                ResetEvent(ev);
                g_ov.hEvent = ev;
                r = W.WRecv(g_s, &rb, 1, &got, &fl, &g_ov, NULL);
                err = r ? W.GetLastErr() : 0;
                DWORD sent = 0;
                sr = W.WSend(g_c, &sb, 1, &sent, 0, NULL, NULL);
                w = WaitForSingleObject(ev, 3000);
                if (w != WAIT_OBJECT_0) {
                    drop_pair();
                    WaitForSingleObject(ev, 1000);
                } else {
                    gr = W.GetOvl(g_s, &g_ov, &bytes, FALSE, &fl2);
                    tot = (int)bytes + recv_all(g_s, g_rx + bytes, (int)(n - bytes));
                }
            }
            snprintf(val, sizeof(val), "ovl:%d:%d:%lu:%d", mk, r, (unsigned long)w, gr);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "send=%d:tot=%d:h=%08X", sr, tot == (int)n,
                     tot > 0 ? fnv32(g_rx, (size_t)tot) : 0);
        } else if (op == 5) {
            /* IOCP completion of an overlapped WSARecv on a fresh pair + PostQueuedCompletionStatus */
            SOCKET c2, s2;
            int mk = mk_pair(&c2, &s2);
            fill_tx((int)n);
            int r = -1, err = 0, g1 = 0, g2 = 0, g3 = 0, kok = 0, ook = 0, pok = 0;
            DWORD bytes = 0, gle2 = 0;
            HANDLE port = NULL;
            if (!mk) {
                port = CreateIoCompletionPort((HANDLE)s2, NULL, 0x59, 0);
                WSABUF rb, sb;
                DWORD got = 0, fl = 0, sent = 0;
                rb.len = n; rb.buf = (char *)g_rx;
                sb.len = n; sb.buf = (char *)g_tx;
                memset(&g_ov, 0, sizeof(g_ov));
                r = W.WRecv(s2, &rb, 1, &got, &fl, &g_ov, NULL);
                err = r ? W.GetLastErr() : 0;
                W.WSend(c2, &sb, 1, &sent, 0, NULL, NULL);
                ULONG_PTR key = 0;
                LPOVERLAPPED po = NULL;
                if (port) {
                    g1 = GetQueuedCompletionStatus(port, &bytes, &key, &po, 3000);
                    kok = key == 0x59; ook = po == (LPOVERLAPPED)&g_ov;
                    g2 = GetQueuedCompletionStatus(port, &got, &key, &po, 0);
                    gle2 = GetLastError();
                    PostQueuedCompletionStatus(port, 7, 0x60, NULL);
                    g3 = GetQueuedCompletionStatus(port, &got, &key, &po, 1000);
                    pok = got == 7 && key == 0x60 && po == NULL;
                }
            }
            close_sock(&c2); close_sock(&s2);
            if (port) CloseHandle(port);
            snprintf(val, sizeof(val), "iocp:%d:%d:%d:%d:%d", mk, port != NULL, r, g1, bytes == n);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "key=%d:ov=%d:g2=%d/%lu:post=%d/%d:h=%08X", kok, ook, g2, (unsigned long)gle2,
                     g3, pok, bytes ? fnv32(g_rx, bytes) : 0);
        } else if (op == 6) {
            /* setsockopt/getsockopt round trips and misuse */
            uint32_t tgt = rng_u32(3);
            uint32_t opt = rng_u32(9);
            uint32_t vi = rng_u32(4);
            static const int kBuf[4] = { 4096, 8192, 16384, 65536 };
            struct sockaddr_in a1;
            int mk = tgt == 1 ? ensure_udp(&a1) : ensure_pair();
            SOCKET fresh = tgt == 2 ? tcp_sock() : INVALID_SOCKET;
            SOCKET s = tgt == 0 ? g_c : tgt == 1 ? g_u1 : fresh;
            int sr = 0, se = 0, gr = -1, ge = 0, gl = 0;
            int v = 0;
            char raw[16];
            memset(raw, 0, sizeof(raw));
            if (!mk && s != INVALID_SOCKET) {
                int lvl = SOL_SOCKET, name = SO_RCVBUF, slen = sizeof(int), glen = sizeof(int), set = 1;
                const char *sp = (const char *)&v;
                LINGER lg;
                lg.l_onoff = (u_short)(vi & 1); lg.l_linger = (u_short)(vi * 3);
                v = kBuf[vi];
                if (opt == 1) name = SO_SNDBUF;
                else if (opt == 2) { lvl = IPPROTO_TCP; name = TCP_NODELAY; v = (int)(vi & 1); }
                else if (opt == 3) { name = SO_REUSEADDR; v = (int)(vi & 1); }
                else if (opt == 4) { name = SO_LINGER; sp = (const char *)&lg; slen = glen = sizeof(lg); }
                else if (opt == 5) { name = SO_ERROR; set = 0; }
                else if (opt == 6) name = 0x7777;
                else if (opt == 7) slen = glen = 1;
                else if (opt == 8) { name = SO_TYPE; set = 0; }
                if (set) { sr = W.SetOpt(s, lvl, name, sp, slen); se = sr ? W.GetLastErr() : 0; }
                gl = glen;
                gr = W.GetOpt(s, lvl, name, raw, &gl);
                ge = gr ? W.GetLastErr() : 0;
            }
            close_sock(&fresh);
            int gv = 0;
            memcpy(&gv, raw, sizeof(gv));
            snprintf(val, sizeof(val), "opt:%d:%u:%u:%d:%d", mk, tgt, opt, sr, gr);
            snprintf(e, sizeof(e), "%d/%d", se, ge);
            snprintf(ex, sizeof(ex), "len=%d:v=%d", gl, (opt == 0 || opt == 1) ? gv == v : gv);
        } else if (op == 7) {
            /* shutdown semantics; the pair is torn down afterwards */
            uint32_t how = rng_u32(3);
            int mk = ensure_pair();
            int r = -1, r0 = 0, e0 = 0, s1 = 0, e1 = 0, rr = 0, re = 0;
            if (!mk) {
                r = W.Shutdown(g_c, (int)how);
                if (how != SD_RECEIVE) {
                    r0 = W.Recv(g_s, (char *)g_rx, 16, 0);
                    e0 = r0 < 0 ? W.GetLastErr() : 0;
                    s1 = W.Send(g_c, "x", 1, 0);
                    e1 = s1 < 0 ? W.GetLastErr() : 0;
                }
                if (how != SD_SEND) { rr = W.Recv(g_c, (char *)g_rx, 16, 0); re = rr < 0 ? W.GetLastErr() : 0; }
            }
            drop_pair();
            SOCKET fresh = tcp_sock();
            int fr = W.Shutdown(fresh, SD_BOTH);
            int fe = fr ? W.GetLastErr() : 0;
            close_sock(&fresh);
            snprintf(val, sizeof(val), "shut:%d:%u:%d", mk, how, r);
            snprintf(ex, sizeof(ex), "peer=%d/%d:send=%d/%d:recv=%d/%d:fresh=%d/%d", r0, e0, s1, e1, rr, re, fr, fe);
        } else if (op == 8) {
            /* getsockname/getpeername on connected/unconnected/unbound sockets */
            uint32_t which = rng_u32(5);
            int mk = ensure_pair();
            struct sockaddr_in a, b;
            int al = sizeof(a), bl = sizeof(b), r1 = -1, r2 = -1, e1 = 0, e2 = 0, cross = 0;
            memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
            SOCKET fresh = tcp_sock();
            if (!mk) {
                if (which == 0) { r1 = W.SockName(g_s, (struct sockaddr *)&a, &al); r2 = W.PeerName(g_c, (struct sockaddr *)&b, &bl); }
                else if (which == 1) { r1 = W.SockName(g_c, (struct sockaddr *)&a, &al); r2 = W.PeerName(g_s, (struct sockaddr *)&b, &bl); }
                else if (which == 2) { r1 = W.SockName(fresh, (struct sockaddr *)&a, &al); r2 = W.PeerName(fresh, (struct sockaddr *)&b, &bl); }
                else if (which == 3) {
                    struct sockaddr_in lo;
                    lo_addr(&lo);
                    W.Bind(fresh, (struct sockaddr *)&lo, sizeof(lo));
                    r1 = W.SockName(fresh, (struct sockaddr *)&a, &al); r2 = W.PeerName(fresh, (struct sockaddr *)&b, &bl);
                } else { al = 4; bl = 4; r1 = W.SockName(g_c, (struct sockaddr *)&a, &al); r2 = W.PeerName(g_c, (struct sockaddr *)&b, &bl); }
                e1 = r1 ? W.GetLastErr() : 0;
                if (r2) e2 = W.GetLastErr();
                cross = !r1 && !r2 && a.sin_port == b.sin_port && a.sin_addr.s_addr == b.sin_addr.s_addr;
            }
            close_sock(&fresh);
            snprintf(val, sizeof(val), "names:%d:%u:%d:%d", mk, which, r1, r2);
            snprintf(e, sizeof(e), "%d/%d", e1, e2);
            snprintf(ex, sizeof(ex), "fam=%d:lo=%d:port=%d:cross=%d:len=%d/%d", a.sin_family,
                     ((u_char *)&a.sin_addr)[0] == 127, a.sin_port != 0, cross, al, bl);
        } else {
            /* misuse: invalid socket, unconnected recv, listen on UDP, accept on non-listener, double bind */
            uint32_t mis = rng_u32(5);
            struct sockaddr_in lo;
            lo_addr(&lo);
            SOCKET t = mis == 2 ? W.Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) : tcp_sock();
            int r = 0;
            if (mis == 0) r = W.Send(INVALID_SOCKET, "x", 1, 0);
            else if (mis == 1) r = W.Recv(t, (char *)g_rx, 4, 0);
            else if (mis == 2) r = W.Listen(t, 1);
            else if (mis == 3) r = (int)(W.Accept(t, NULL, NULL) == INVALID_SOCKET ? -1 : 0);
            else { W.Bind(t, (struct sockaddr *)&lo, sizeof(lo)); r = W.Bind(t, (struct sockaddr *)&lo, sizeof(lo)); }
            int err = r ? W.GetLastErr() : 0;
            int cr = W.Close(INVALID_SOCKET);
            int ce = W.GetLastErr();
            close_sock(&t);
            snprintf(val, sizeof(val), "misuse:%u:%d", mis, r);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "close_inv=%d/%d", cr, ce);
        }
        emit(k, val, e, ex);
    }

    if (ok) {
        drop_pair();
        close_sock(&g_u1); close_sock(&g_u2);
        W.Cleanup();
    }
    if (ev) CloseHandle(ev);
}

/* =========================================================================
 * DOMAIN 3: OLE Automation VARIANT arithmetic/conversion, SAFEARRAY, BSTR (200 steps)
 * ========================================================================= */
static struct {
    void (WINAPI *VInit)(VARIANTARG *);
    HRESULT (WINAPI *VClear)(VARIANTARG *);
    HRESULT (WINAPI *VCopy)(VARIANTARG *, const VARIANTARG *);
    HRESULT (WINAPI *VChgEx)(VARIANTARG *, const VARIANTARG *, LCID, USHORT, VARTYPE);
    HRESULT (WINAPI *Bin[4])(LPVARIANT, LPVARIANT, LPVARIANT);
    HRESULT (WINAPI *VCmp)(LPVARIANT, LPVARIANT, LCID, ULONG);
    SAFEARRAY *(WINAPI *SACreate)(VARTYPE, UINT, SAFEARRAYBOUND *);
    HRESULT (WINAPI *SADestroy)(SAFEARRAY *);
    HRESULT (WINAPI *SAAccess)(SAFEARRAY *, void **);
    HRESULT (WINAPI *SAUnaccess)(SAFEARRAY *);
    HRESULT (WINAPI *SARedim)(SAFEARRAY *, SAFEARRAYBOUND *);
    HRESULT (WINAPI *SACopy)(SAFEARRAY *, SAFEARRAY **);
    HRESULT (WINAPI *SAGet)(SAFEARRAY *, LONG *, void *);
    HRESULT (WINAPI *SAPut)(SAFEARRAY *, LONG *, void *);
    HRESULT (WINAPI *SALBound)(SAFEARRAY *, UINT, LONG *);
    HRESULT (WINAPI *SAUBound)(SAFEARRAY *, UINT, LONG *);
    UINT (WINAPI *SADim)(SAFEARRAY *);
    UINT (WINAPI *SAElem)(SAFEARRAY *);
    BSTR (WINAPI *AllocBL)(LPCSTR, UINT);
    BSTR (WINAPI *Alloc)(const OLECHAR *);
    UINT (WINAPI *ByteLen)(BSTR);
    UINT (WINAPI *Len)(BSTR);
    INT (WINAPI *ReAllocLen)(BSTR *, const OLECHAR *, UINT);
    void (WINAPI *Free)(BSTR);
} O;

static const VARTYPE kVts[17] = { VT_I1, VT_I2, VT_I4, VT_I8, VT_UI1, VT_UI2, VT_UI4, VT_R4, VT_R8, VT_CY,
                                  VT_DATE, VT_BSTR, VT_BOOL, VT_DECIMAL, VT_EMPTY, VT_NULL, VT_ERROR };
static const WCHAR *const kVStr[10] = { L"42", L"-7.25", L"abc", L"1e3", L"True", L"", L"12/25/2020",
                                        L"&H10", L" 5 ", L"3.4028235e39" };

static uint32_t hash_var(const VARIANT *v)
{
    uint32_t h = fnv32(&v->vt, sizeof(VARTYPE));
    switch (v->vt) {
    case VT_I1: case VT_UI1: return h ^ fnv32(&v->bVal, 1);
    case VT_I2: case VT_UI2: case VT_BOOL: return h ^ fnv32(&v->iVal, 2);
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: return h ^ fnv32(&v->lVal, 4);
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: return h ^ fnv32(&v->llVal, 8);
    case VT_DECIMAL: return h ^ fnv32((const BYTE *)&v->decVal + 2, sizeof(DECIMAL) - 2);
    case VT_BSTR: return h ^ (v->bstrVal ? fnv32(v->bstrVal, O.ByteLen(v->bstrVal)) : 0x5A5A5A5Au);
    default: return h;
    }
}

static void gen_var(VARIANT *v)
{
    uint32_t t = rng_u32(17);
    uint32_t r = rng_u32(2000);
    int32_t s = (int32_t)r - 1000;
    O.VClear(v);
    switch (kVts[t]) {
    case VT_I1: v->cVal = (CHAR)(s % 128); break;
    case VT_I2: v->iVal = (SHORT)(s * 30); break;
    case VT_I4: v->lVal = s * 100000; break;
    case VT_I8: v->llVal = (LONGLONG)s * 1000000000000LL; break;
    case VT_UI1: v->bVal = (BYTE)r; break;
    case VT_UI2: v->uiVal = (USHORT)(r * 30); break;
    case VT_UI4: v->ulVal = r * 3000000u; break;
    case VT_R4: v->fltVal = (float)s / 8.0f; break;
    case VT_R8: v->dblVal = (double)s / 16.0; break;
    case VT_CY: v->cyVal.int64 = (LONGLONG)s * 2500; break;
    case VT_DATE: v->date = 40000.0 + (double)s / 4.0; break;
    case VT_BSTR: v->bstrVal = O.Alloc(kVStr[r % 10]); break;
    case VT_BOOL: v->boolVal = (r & 1) ? VARIANT_TRUE : VARIANT_FALSE; break;
    case VT_DECIMAL:
        memset(&v->decVal, 0, sizeof(DECIMAL));
        v->decVal.scale = (BYTE)(r % 5);
        v->decVal.sign = (BYTE)(s < 0 ? DECIMAL_NEG : 0);
        v->decVal.Lo64 = (ULONGLONG)r * 123457u;
        break;
    case VT_ERROR: v->scode = (SCODE)(0x80020000u + r % 16); break;
    default: break;
    }
    v->vt = kVts[t];
}

static uint32_t hash_sa(SAFEARRAY *sa)
{
    if (!sa) return 0;
    UINT dims = O.SADim(sa);
    LONG lb[2] = { 0, 0 }, ub[2] = { -1, -1 }, ix[2];
    uint32_t h = dims;
    VARTYPE vt = 0;
    /* rgIndices[0] is the rightmost dimension (nDim == cDims) */
    for (UINT d = 0; d < dims && d < 2; d++) { O.SALBound(sa, dims - d, &lb[d]); O.SAUBound(sa, dims - d, &ub[d]); h = h * 31 + (uint32_t)lb[d] * 7 + (uint32_t)ub[d]; }
    if (dims == 1) { lb[1] = 0; ub[1] = 0; }
    vt = (sa->fFeatures & FADF_BSTR) ? VT_BSTR : (sa->fFeatures & FADF_VARIANT) ? VT_VARIANT : VT_EMPTY;
    for (ix[1] = lb[1]; ix[1] <= ub[1]; ix[1]++) {
        for (ix[0] = lb[0]; ix[0] <= ub[0]; ix[0]++) {
            if (vt == VT_BSTR) {
                BSTR b = NULL;
                HRESULT hr = O.SAGet(sa, ix, &b);
                h = h * 31 + (uint32_t)hr + (b ? fnv32(b, O.ByteLen(b)) : 1u);
                if (b) O.Free(b);
            } else if (vt == VT_VARIANT) {
                VARIANT v;
                O.VInit(&v);
                HRESULT hr = O.SAGet(sa, ix, &v);
                h = h * 31 + (uint32_t)hr + hash_var(&v);
                O.VClear(&v);
            } else {
                BYTE buf[16];
                memset(buf, 0, sizeof(buf));
                HRESULT hr = O.SAGet(sa, ix, buf);
                h = h * 31 + (uint32_t)hr + fnv32(buf, O.SAElem(sa) <= 16 ? O.SAElem(sa) : 16);
            }
        }
    }
    return h;
}

static void fuzz_oleaut_var(void)
{
    g_rng = 0x4F4C4541555456ULL;
    HMODULE h = LoadLibraryA("oleaut32.dll");
    int ok = 0;
    if (h) {
#define OSYM(f, n) do { FARPROC p_ = GetProcAddress(h, n); memcpy(&O.f, &p_, sizeof(p_)); } while (0)
        OSYM(VInit, "VariantInit"); OSYM(VClear, "VariantClear"); OSYM(VCopy, "VariantCopy");
        OSYM(VChgEx, "VariantChangeTypeEx"); OSYM(Bin[0], "VarAdd"); OSYM(Bin[1], "VarSub");
        OSYM(Bin[2], "VarMul"); OSYM(Bin[3], "VarDiv"); OSYM(VCmp, "VarCmp");
        OSYM(SACreate, "SafeArrayCreate"); OSYM(SADestroy, "SafeArrayDestroy"); OSYM(SAAccess, "SafeArrayAccessData");
        OSYM(SAUnaccess, "SafeArrayUnaccessData"); OSYM(SARedim, "SafeArrayRedim"); OSYM(SACopy, "SafeArrayCopy");
        OSYM(SAGet, "SafeArrayGetElement"); OSYM(SAPut, "SafeArrayPutElement"); OSYM(SALBound, "SafeArrayGetLBound");
        OSYM(SAUBound, "SafeArrayGetUBound"); OSYM(SADim, "SafeArrayGetDim"); OSYM(SAElem, "SafeArrayGetElemsize");
        OSYM(AllocBL, "SysAllocStringByteLen"); OSYM(Alloc, "SysAllocString"); OSYM(ByteLen, "SysStringByteLen");
        OSYM(Len, "SysStringLen"); OSYM(ReAllocLen, "SysReAllocStringLen"); OSYM(Free, "SysFreeString");
#undef OSYM
        ok = O.VInit && O.VClear && O.VCopy && O.VChgEx && O.Bin[0] && O.Bin[1] && O.Bin[2] && O.Bin[3] && O.VCmp &&
             O.SACreate && O.SADestroy && O.SAAccess && O.SAUnaccess && O.SARedim && O.SACopy && O.SAGet && O.SAPut &&
             O.SALBound && O.SAUBound && O.SADim && O.SAElem && O.AllocBL && O.Alloc && O.ByteLen && O.Len &&
             O.ReAllocLen && O.Free;
    }
    VARIANT slot[4];
    SAFEARRAY *sa[2] = { NULL, NULL };
    int locks[2] = { 0, 0 };
    BSTR bs[2] = { NULL, NULL };
    if (ok) for (int i = 0; i < 4; i++) O.VInit(&slot[i]);

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[128];
        snprintf(k, sizeof(k), "fuzz.oleaut_var.%03d", step);
        uint32_t op = rng_u32(12);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(4);
        if (!ok) { emit(k, "skip", "0", "-"); continue; }
        snprintf(e, sizeof(e), "0");
        snprintf(ex, sizeof(ex), "-");

        if (op == 0 || op >= 10) {
            gen_var(&slot[a]);
            snprintf(val, sizeof(val), "set:%u:%u", a, (unsigned)slot[a].vt);
            snprintf(ex, sizeof(ex), "h=%08X", hash_var(&slot[a]));
        } else if (op == 1) {
            HRESULT hr = O.VCopy(&slot[b], &slot[a]);
            snprintf(val, sizeof(val), "copy:%u>%u:%u", a, b, (unsigned)slot[b].vt);
            snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "eq=%d:h=%08X", hash_var(&slot[a]) == hash_var(&slot[b]), hash_var(&slot[b]));
        } else if (op == 2) {
            uint32_t ti = rng_u32(17);
            uint32_t fl = rng_u32(2);
            uint32_t inplace = rng_u32(4);
            VARIANT out;
            O.VInit(&out);
            HRESULT hr = inplace == 0 ? O.VChgEx(&slot[a], &slot[a], 0x0409, (USHORT)(fl ? VARIANT_ALPHABOOL : 0), kVts[ti])
                                      : O.VChgEx(&out, &slot[a], 0x0409, (USHORT)(fl ? VARIANT_ALPHABOOL : 0), kVts[ti]);
            VARIANT *r = inplace == 0 ? &slot[a] : &out;
            snprintf(val, sizeof(val), "chg:%u:%u:%u:%u:%u", a, (unsigned)kVts[ti], fl, inplace == 0, (unsigned)r->vt);
            snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "h=%08X", hash_var(r));
            O.VClear(&out);
        } else if (op >= 3 && op <= 6) {
            VARIANT out;
            O.VInit(&out);
            HRESULT hr = O.Bin[op - 3](&slot[a], &slot[b], &out);
            snprintf(val, sizeof(val), "bin%u:%u,%u:%u,%u:%u", op - 3, (unsigned)slot[a].vt, (unsigned)slot[b].vt, a, b,
                     (unsigned)out.vt);
            snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "h=%08X", hash_var(&out));
            O.VClear(&out);
        } else if (op == 7) {
            uint32_t fl = rng_u32(2);
            HRESULT hr = O.VCmp(&slot[a], &slot[b], 0x0409, fl ? 1u /* NORM_IGNORECASE */ : 0u);
            snprintf(val, sizeof(val), "cmp:%u,%u:%u", (unsigned)slot[a].vt, (unsigned)slot[b].vt, fl);
            snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
        } else if (op == 8) {
            uint32_t sub = rng_u32(7);
            uint32_t i = a & 1;
            HRESULT hr = S_OK;
            if (sub == 0 || !sa[i]) {
                static const VARTYPE kSaVt[5] = { VT_I4, VT_R8, VT_BSTR, VT_VARIANT, VT_UI1 };
                uint32_t vi = rng_u32(5);
                uint32_t dims = 1 + rng_u32(2);
                SAFEARRAYBOUND bd[2];
                for (uint32_t d = 0; d < 2; d++) {
                    uint32_t ce = rng_u32(6);
                    uint32_t lb = rng_u32(5);
                    bd[d].cElements = ce;
                    bd[d].lLbound = (LONG)lb - 2;
                }
                while (locks[i] > 0) { O.SAUnaccess(sa[i]); locks[i]--; }
                if (sa[i]) O.SADestroy(sa[i]);
                sa[i] = O.SACreate(kSaVt[vi], dims, bd);
                snprintf(val, sizeof(val), "sa_new:%u:%u:%u:%d", i, (unsigned)kSaVt[vi], dims, sa[i] != NULL);
                snprintf(ex, sizeof(ex), "dim=%u:esz=%u:h=%08X", sa[i] ? O.SADim(sa[i]) : 0, sa[i] ? O.SAElem(sa[i]) : 0,
                         hash_sa(sa[i]));
            } else if (sub == 1 || sub == 2) {
                uint32_t i0 = rng_u32(9);
                uint32_t i1 = rng_u32(9);
                uint32_t pv = rng_u32(100000);
                LONG ix[2];
                LONG lb = 0;
                /* rgIndices[0] is the rightmost dimension (nDim == cDims) */
                O.SALBound(sa[i], O.SADim(sa[i]), &lb);
                ix[0] = lb + (LONG)i0 - 2;
                O.SALBound(sa[i], 1, &lb);
                ix[1] = lb + (LONG)i1 - 2;
                if (O.SADim(sa[i]) == 1) ix[1] = 0;
                VARTYPE vt = (sa[i]->fFeatures & FADF_BSTR) ? VT_BSTR : (sa[i]->fFeatures & FADF_VARIANT) ? VT_VARIANT : VT_EMPTY;
                uint32_t eh = 0;
                if (sub == 1) {
                    if (vt == VT_BSTR) { BSTR s = O.Alloc(kVStr[pv % 10]); hr = O.SAPut(sa[i], ix, s); O.Free(s); }
                    else if (vt == VT_VARIANT) { VARIANT v; v.vt = VT_I4; v.lVal = (LONG)pv; hr = O.SAPut(sa[i], ix, &v); }
                    else { double d = (double)pv / 4.0; LONG l = (LONG)pv; hr = O.SAPut(sa[i], ix, O.SAElem(sa[i]) == 8 ? (void *)&d : (void *)&l); }
                } else {
                    if (vt == VT_BSTR) { BSTR s = NULL; hr = O.SAGet(sa[i], ix, &s); eh = s ? fnv32(s, O.ByteLen(s)) : 1; if (s) O.Free(s); }
                    else if (vt == VT_VARIANT) { VARIANT v; O.VInit(&v); hr = O.SAGet(sa[i], ix, &v); eh = hash_var(&v); O.VClear(&v); }
                    else { BYTE buf[16]; memset(buf, 0, sizeof(buf)); hr = O.SAGet(sa[i], ix, buf); eh = fnv32(buf, O.SAElem(sa[i]) <= 16 ? O.SAElem(sa[i]) : 16); }
                }
                snprintf(val, sizeof(val), "sa_%s:%u:%ld,%ld", sub == 1 ? "put" : "get", i, (long)((LONG)i0 - 2), (long)((LONG)i1 - 2));
                snprintf(ex, sizeof(ex), "eh=%08X:h=%08X", eh, hash_sa(sa[i]));
            } else if (sub == 3) {
                void *pd = NULL;
                if (locks[i] < 3) { hr = O.SAAccess(sa[i], &pd); if (SUCCEEDED(hr)) locks[i]++; }
                else { hr = O.SAUnaccess(sa[i]); if (SUCCEEDED(hr)) locks[i]--; }
                snprintf(val, sizeof(val), "sa_lock:%u:%d:%d", i, locks[i], pd != NULL);
                snprintf(ex, sizeof(ex), "same=%d", pd == NULL || pd == sa[i]->pvData);
            } else if (sub == 4) {
                hr = O.SAUnaccess(sa[i]);
                if (SUCCEEDED(hr) && locks[i] > 0) locks[i]--;
                snprintf(val, sizeof(val), "sa_unlock:%u:%d", i, locks[i]);
            } else if (sub == 5) {
                uint32_t ce = rng_u32(6);
                uint32_t lb = rng_u32(5);
                SAFEARRAYBOUND nb;
                nb.cElements = ce; nb.lLbound = (LONG)lb - 2;
                hr = O.SARedim(sa[i], &nb);
                snprintf(val, sizeof(val), "sa_redim:%u:%u:%ld:%d", i, ce, (long)nb.lLbound, locks[i]);
                snprintf(ex, sizeof(ex), "h=%08X", hash_sa(sa[i]));
            } else {
                uint32_t destroy = rng_u32(2);
                if (destroy) {
                    hr = O.SADestroy(sa[i]);
                    if (SUCCEEDED(hr)) { sa[i] = NULL; locks[i] = 0; }
                    snprintf(val, sizeof(val), "sa_destroy:%u:%d", i, sa[i] == NULL);
                } else {
                    SAFEARRAY *cp = NULL;
                    hr = O.SACopy(sa[i], &cp);
                    uint32_t h1 = hash_sa(sa[i]), h2 = hash_sa(cp);
                    snprintf(val, sizeof(val), "sa_copy:%u:%d:%d", i, cp != NULL, h1 == h2);
                    snprintf(ex, sizeof(ex), "h=%08X:lk=%u", h2, cp ? (unsigned)cp->cLocks : 99u);
                    if (cp) O.SADestroy(cp);
                }
            }
            snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
        } else if (op == 9) {
            uint32_t sub = rng_u32(3);
            uint32_t len = rng_u32(40);
            uint32_t src = rng_u32(2);
            uint32_t i = a & 1;
            static const char kBytes[48] = "Titania sweep59 BSTR payload 0123456789abcdef";
            static const WCHAR kW[24] = L"wide-realloc-source-xyz";
            if (sub == 0) {
                if (bs[i]) O.Free(bs[i]);
                bs[i] = O.AllocBL(src ? kBytes : NULL, len);
                int term = bs[i] && ((BYTE *)bs[i])[len] == 0 && ((BYTE *)bs[i])[len + 1] == 0;
                snprintf(val, sizeof(val), "allocbl:%u:%u:%u:%u", i, src, O.ByteLen(bs[i]), O.Len(bs[i]));
                snprintf(ex, sizeof(ex), "term=%d:h=%08X", term, (src && bs[i]) ? fnv32(bs[i], len) : 0);
            } else if (sub == 1) {
                uint32_t wl = len % 23;
                INT r = O.ReAllocLen(&bs[i], src ? kW : NULL, wl);
                snprintf(val, sizeof(val), "realloc:%u:%u:%d:%u", i, src, r != 0, O.Len(bs[i]));
                snprintf(ex, sizeof(ex), "bl=%u:h=%08X", O.ByteLen(bs[i]), (src && bs[i]) ? fnv32(bs[i], wl * 2) : 0);
            } else {
                BSTR t = O.AllocBL("abc", 3);
                snprintf(val, sizeof(val), "odd:%u:%u:%u", O.ByteLen(t), O.Len(t), O.ByteLen(NULL));
                snprintf(ex, sizeof(ex), "len_null=%u", O.Len(NULL));
                O.Free(t);
            }
        }
        emit(k, val, e, ex);
    }

    if (ok) {
        for (int i = 0; i < 4; i++) O.VClear(&slot[i]);
        for (int i = 0; i < 2; i++) {
            while (locks[i] > 0) { O.SAUnaccess(sa[i]); locks[i]--; }
            if (sa[i]) O.SADestroy(sa[i]);
            if (bs[i]) O.Free(bs[i]);
        }
    }
}

/* =========================================================================
 * DOMAIN 4: CRT formatted I/O, conversions, sorting, shared file opens (200 steps)
 * ========================================================================= */
typedef void (__cdecl *PFN_InvParam)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
static struct {
    int (__cdecl *UcrtFmt)(unsigned __int64, char *, size_t, size_t, const char *, void *, va_list);
    int (__cdecl *UcrtFmtW)(unsigned __int64, wchar_t *, size_t, size_t, const wchar_t *, void *, va_list);
    int (__cdecl *MsFmt)(char *, size_t, size_t, const char *, va_list);
    int (__cdecl *MsFmtW)(wchar_t *, size_t, size_t, const wchar_t *, va_list);
    double (__cdecl *StrToD)(const char *, char **);
    double (__cdecl *WcsToD)(const wchar_t *, wchar_t **);
    long long (__cdecl *StrToLL)(const char *, char **, int);
    __int64 (__cdecl *StrToI64)(const char *, char **, int);
    void (__cdecl *QSortS)(void *, size_t, size_t, int (__cdecl *)(void *, const void *, const void *), void *);
    void *(__cdecl *BSearchS)(const void *, const void *, size_t, size_t, int (__cdecl *)(void *, const void *, const void *), void *);
    FILE *(__cdecl *FsOpen)(const char *, const char *, int);
    int (__cdecl *FClose)(FILE *);
    size_t (__cdecl *FWrite)(const void *, size_t, size_t, FILE *);
    int (__cdecl *FFlush)(FILE *);
    int (__cdecl *FileNo)(FILE *);
    int (__cdecl *ChSizeS)(int, __int64);
    __int64 (__cdecl *FileLen)(int);
    int *(__cdecl *Errno)(void);
    PFN_InvParam (__cdecl *SetInv)(PFN_InvParam);
} C;

static void __cdecl inv_param_noop(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static int fmt_a(char *buf, size_t sz, size_t cnt, const char *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = C.UcrtFmt ? C.UcrtFmt(0, buf, sz, cnt, fmt, NULL, ap) : C.MsFmt(buf, sz, cnt, fmt, ap);
    va_end(ap);
    return r;
}

static int fmt_w(wchar_t *buf, size_t sz, size_t cnt, const wchar_t *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = C.UcrtFmtW ? C.UcrtFmtW(4 /* LEGACY_WIDE_SPECIFIERS */, buf, sz, cnt, fmt, NULL, ap) : C.MsFmtW(buf, sz, cnt, fmt, ap);
    va_end(ap);
    return r;
}

static int g_cmp_ctx_ok;
static int __cdecl cmp_ctx(void *ctx, const void *a, const void *b)
{
    int x, y;
    if (ctx != (void *)&g_cmp_ctx_ok) g_cmp_ctx_ok = 0;
    memcpy(&x, a, sizeof(x));
    memcpy(&y, b, sizeof(y));
    return x < y ? -1 : x > y;
}

static void fuzz_crt_fmt(void)
{
    g_rng = 0x4352545F464D54ULL;
    HMODULE h = LoadLibraryA("ucrtbase.dll");
    int ucrt = h != NULL;
    if (!h) h = LoadLibraryA("msvcrt.dll");
    if (h) {
#define CSYM(f, n) do { FARPROC p_ = GetProcAddress(h, n); memcpy(&C.f, &p_, sizeof(p_)); } while (0)
        if (ucrt) { CSYM(UcrtFmt, "__stdio_common_vsnprintf_s"); CSYM(UcrtFmtW, "__stdio_common_vsnwprintf_s"); }
        else { CSYM(MsFmt, "_vsnprintf_s"); CSYM(MsFmtW, "_vsnwprintf_s"); }
        CSYM(StrToD, "strtod"); CSYM(WcsToD, "wcstod"); CSYM(StrToLL, "strtoll"); CSYM(StrToI64, "_strtoi64");
        CSYM(QSortS, "qsort_s"); CSYM(BSearchS, "bsearch_s"); CSYM(FsOpen, "_fsopen"); CSYM(FClose, "fclose");
        CSYM(FWrite, "fwrite"); CSYM(FFlush, "fflush"); CSYM(FileNo, "_fileno"); CSYM(ChSizeS, "_chsize_s");
        CSYM(FileLen, "_filelengthi64"); CSYM(Errno, "_errno"); CSYM(SetInv, "_set_invalid_parameter_handler");
#undef CSYM
    }
    int ok = (C.UcrtFmt || C.MsFmt) && (C.UcrtFmtW || C.MsFmtW) && C.StrToD && C.WcsToD && C.StrToI64 && C.QSortS &&
             C.BSearchS && C.FsOpen && C.FClose && C.FWrite && C.FFlush && C.FileNo && C.ChSizeS && C.FileLen &&
             C.Errno && C.SetInv;
    PFN_InvParam prev = ok ? C.SetInv(inv_param_noop) : NULL;
    char path[MAX_PATH + 32];
    DWORD tl = GetTempPathA(MAX_PATH, path);
    if (!tl || tl > MAX_PATH) ok = 0;
    else strcat(path, "tt_sweep59_crt.tmp");

    static const char *const kFmt[12] = { "%#x", "%+08d", "%.4g", "%lld", "%-6s|", "%05.1f", "%e", "%#o", "%x%%",
                                          "%10.3s|", "%I64d", "[%5d]" };
    static const wchar_t *const kFmtW[12] = { L"%#x", L"%+08d", L"%.4g", L"%lld", L"%-6ls|", L"%05.1f", L"%e",
                                              L"%#o", L"%x%%", L"%10.3ls|", L"%I64d", L"[%5d]" };
    static const char kKind[12] = { 'i', 'i', 'd', 'L', 's', 'd', 'd', 'i', 'i', 's', 'L', 'i' };
    static const int kInt[6] = { 0, -1, 42, 2147483647, (-2147483647 - 1), 255 };
    static const double kDbl[7] = { 0.0, -1.5, 3.14159, 1e300, 1e-5, 123456.789, -0.0 };
    static const long long kLL[4] = { 0, -1, 9223372036854775807LL, (-9223372036854775807LL - 1) };
    static const char *const kStr[4] = { "", "a", "hello", "truncate-me" };
    static const wchar_t *const kStrW[4] = { L"", L"a", L"hello", L"truncate-me" };
    static const size_t kSz[5] = { 0, 1, 4, 8, 32 };
    static const char *const kNum[14] = { "1e400", "1e-400", "0x1.8p3", "nan", "-inf", "infinity", "  42abc", "",
                                          "0x", "1.5e", "4.9e-324", "9223372036854775807", "9223372036854775808",
                                          "-0x7fffZ" };
    static const wchar_t *const kNumW[8] = { L"1e400", L"1e-400", L"0x1.8p3", L"nan", L"-inf", L"  42abc", L"", L"1.5e" };
    static const int kBase[9] = { 0, 2, 8, 10, 16, 36, 1, 37, -1 };
    static const int kSh[3] = { 0x10 /* _SH_DENYRW */, 0x20 /* _SH_DENYWR */, 0x40 /* _SH_DENYNO */ };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[128];
        snprintf(k, sizeof(k), "fuzz.crt_fmt.%03d", step);
        uint32_t op = rng_u32(7);
        uint32_t fi = rng_u32(12);
        uint32_t ai = rng_u32(7);
        if (!ok) { emit(k, "skip", "0", "-"); continue; }
        snprintf(ex, sizeof(ex), "-");
        *C.Errno() = 0;

        if (op == 0 || op == 1) {
            uint32_t si = rng_u32(5);
            uint32_t ci = rng_u32(4);
            uint32_t nullfmt = rng_u32(20);
            size_t sz = kSz[si];
            size_t cnt = ci == 0 ? (size_t)-1 : ci == 1 ? (sz ? sz - 1 : 0) : ci == 2 ? sz : sz + 5;
            int r;
            uint32_t hh;
            if (op == 0) {
                char buf[64];
                memset(buf, 'Z', sizeof(buf));
                const char *f = nullfmt == 0 ? NULL : kFmt[fi];
                switch (kKind[fi]) {
                case 'i': r = fmt_a(buf, sz, cnt, f, kInt[ai % 6]); break;
                case 'd': r = fmt_a(buf, sz, cnt, f, kDbl[ai]); break;
                case 'L': r = fmt_a(buf, sz, cnt, f, kLL[ai % 4]); break;
                default: r = fmt_a(buf, sz, cnt, f, kStr[ai % 4]); break;
                }
                size_t n = 0;
                while (n < sz && buf[n]) n++;
                hh = fnv32(buf, n) ^ (uint32_t)(n == sz ? 0x100 : 0);
            } else {
                wchar_t buf[64];
                for (int i = 0; i < 64; i++) buf[i] = L'Z';
                const wchar_t *f = nullfmt == 0 ? NULL : kFmtW[fi];
                switch (kKind[fi]) {
                case 'i': r = fmt_w(buf, sz, cnt, f, kInt[ai % 6]); break;
                case 'd': r = fmt_w(buf, sz, cnt, f, kDbl[ai]); break;
                case 'L': r = fmt_w(buf, sz, cnt, f, kLL[ai % 4]); break;
                default: r = fmt_w(buf, sz, cnt, f, kStrW[ai % 4]); break;
                }
                size_t n = 0;
                while (n < sz && buf[n]) n++;
                hh = fnv32(buf, n * sizeof(wchar_t)) ^ (uint32_t)(n == sz ? 0x100 : 0);
            }
            snprintf(val, sizeof(val), "%s:%u:%u:%u:%u:%d", op ? "fmtw" : "fmta", fi, ai, si, ci, r);
            snprintf(ex, sizeof(ex), "h=%08X:nullfmt=%d", hh, nullfmt == 0);
        } else if (op == 2) {
            uint32_t ni = rng_u32(14);
            uint32_t wide = rng_u32(2);
            double d;
            ptrdiff_t off;
            if (wide) { wchar_t *end = NULL; d = C.WcsToD(kNumW[ni % 8], &end); off = end ? end - kNumW[ni % 8] : -1; }
            else { char *end = NULL; d = C.StrToD(kNum[ni], &end); off = end ? end - kNum[ni] : -1; }
            uint64_t bits;
            memcpy(&bits, &d, sizeof(bits));
            snprintf(val, sizeof(val), "%s:%u:%08X%08X", wide ? "wcstod" : "strtod", wide ? ni % 8 : ni,
                     (unsigned)(bits >> 32), (unsigned)bits);
            snprintf(ex, sizeof(ex), "end=%d", (int)off);
        } else if (op == 3) {
            uint32_t ni = rng_u32(14);
            uint32_t bi = rng_u32(9);
            uint32_t which = rng_u32(2);
            char *end = NULL;
            long long v = 0;
            int has = which ? 1 : C.StrToLL != NULL;
            if (which) v = C.StrToI64(kNum[ni], &end, kBase[bi]);
            else if (C.StrToLL) v = C.StrToLL(kNum[ni], &end, kBase[bi]);
            snprintf(val, sizeof(val), "%s:%u:%d:%08X%08X", which ? "strtoi64" : "strtoll", ni, kBase[bi],
                     (unsigned)((unsigned long long)v >> 32), (unsigned)v);
            snprintf(ex, sizeof(ex), "end=%d:fn=%d", end ? (int)(end - kNum[ni]) : -1, has);
        } else if (op == 4) {
            int arr[16];
            uint32_t kind = rng_u32(5);
            uint32_t probe = rng_u32(16);
            uint32_t absent = rng_u32(2);
            for (int i = 0; i < 16; i++) arr[i] = i;
            for (int i = 15; i > 0; i--) {
                uint32_t j = rng_u32((uint32_t)i + 1);
                int t = arr[i]; arr[i] = arr[j]; arr[j] = t;
            }
            for (int i = 0; i < 16; i++) arr[i] = arr[i] * 37 - 200;
            g_cmp_ctx_ok = 1;
            void *hit = NULL;
            int key = (int)probe * 37 - 200 + (absent ? 1 : 0);
            if (kind == 0) C.QSortS(NULL, 5, sizeof(int), cmp_ctx, &g_cmp_ctx_ok);
            else if (kind == 1) C.QSortS(arr, 5, 0, cmp_ctx, &g_cmp_ctx_ok);
            else if (kind == 2) hit = C.BSearchS(&key, NULL, 5, sizeof(int), cmp_ctx, &g_cmp_ctx_ok);
            else {
                C.QSortS(arr, 16, sizeof(int), cmp_ctx, &g_cmp_ctx_ok);
                hit = C.BSearchS(&key, arr, 16, sizeof(int), cmp_ctx, &g_cmp_ctx_ok);
            }
            int idx = hit ? (int)((int *)hit - arr) : -1;
            snprintf(val, sizeof(val), "sort:%u:%d:%d", kind, g_cmp_ctx_ok, idx);
            snprintf(ex, sizeof(ex), "h=%08X", fnv32(arr, sizeof(arr)));
        } else {
            uint32_t s1 = rng_u32(3);
            uint32_t s2 = rng_u32(3);
            uint32_t m2 = rng_u32(2);
            uint32_t n = 1 + rng_u32(512);
            uint32_t nsz = rng_u32(1024);
            BYTE data[512];
            for (uint32_t i = 0; i < n; i++) { uint32_t bv = rng_u32(256); data[i] = (BYTE)bv; }
            FILE *f1 = C.FsOpen(path, "w+b", kSh[s1]);
            int e1 = *C.Errno();
            size_t wr = 0;
            int e2 = 0, cs = -1, cbad = -1;
            __int64 fl0 = -1, fl1 = -1;
            FILE *f2 = NULL;
            if (f1) {
                wr = C.FWrite(data, 1, n, f1);
                C.FFlush(f1);
                *C.Errno() = 0;
                f2 = C.FsOpen(path, m2 ? "r+b" : "rb", kSh[s2]);
                e2 = *C.Errno();
                if (f2) C.FClose(f2);
                int fd = C.FileNo(f1);
                fl0 = C.FileLen(fd);
                cs = C.ChSizeS(fd, (__int64)nsz);
                fl1 = C.FileLen(fd);
                cbad = C.ChSizeS(fd, -1);
                C.FClose(f1);
            }
            DeleteFileA(path);
            snprintf(val, sizeof(val), "fsopen:%u:%u:%u:%d:%d", s1, s2, m2, f1 != NULL, f2 != NULL);
            snprintf(ex, sizeof(ex), "e=%d/%d:wr=%d:len=%d:chs=%d:len2=%d:bad=%d", e1, e2, wr == n, fl0 == (__int64)n,
                     cs, fl1 == (__int64)nsz, cbad);
            *C.Errno() = 0; /* errno after successful calls is unspecified: the per-call values are in extra */
        }
        snprintf(e, sizeof(e), "%d", *C.Errno());
        emit(k, val, e, ex);
    }
    if (ok) { C.SetInv(prev); DeleteFileA(path); }
}

/* =========================================================================
 * DOMAIN 5: WMI ROOT\CIMV2 queries and class schema (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_WbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID SW_IID_IWbemLocator  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };

static const WCHAR *const kWClass[5] = { L"Win32_OperatingSystem", L"Win32_Processor", L"Win32_ComputerSystem",
                                         L"Win32_Process", L"Win32_LogicalDisk" };
static const WCHAR *const kWSuper[5] = { L"CIM_OperatingSystem", L"CIM_Processor", L"CIM_UnitaryComputerSystem",
                                         L"CIM_Process", L"CIM_LogicalDisk" };
static const WCHAR *const kWProp[5][3] = {
    { L"Caption", L"Version", L"BuildNumber" },
    { L"Name", L"NumberOfCores", L"Architecture" },
    { L"Name", L"TotalPhysicalMemory", L"NumberOfProcessors" },
    { L"Name", L"ProcessId", L"HandleCount" },
    { L"DeviceID", L"Size", L"FreeSpace" },
};

static void fuzz_wmi_q(void)
{
    typedef HRESULT (WINAPI *PFN_CCI)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *PFN_Blanket)(void *, DWORD, DWORD, OLECHAR *, DWORD, DWORD, void *, DWORD);
    typedef BSTR (WINAPI *PFN_Alloc)(const OLECHAR *);
    typedef void (WINAPI *PFN_Free)(BSTR);
    typedef HRESULT (WINAPI *PFN_VClear)(VARIANTARG *);
    typedef HRESULT (WINAPI *PFN_SADestroy)(SAFEARRAY *);
    typedef HRESULT (WINAPI *PFN_SABound)(SAFEARRAY *, UINT, LONG *);
    typedef HRESULT (WINAPI *PFN_SAGet)(SAFEARRAY *, LONG *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Connect)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetObj)(void *, BSTR, LONG, void *, void **, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Exec)(void *, BSTR, BSTR, LONG, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Next)(void *, LONG, ULONG, void **, ULONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Get)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Names)(void *, LPCWSTR, LONG, VARIANT *, SAFEARRAY **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Inh)(void *, LPCWSTR);

    g_rng = 0x574D495F51ULL;
    HMODULE ho = LoadLibraryA("ole32.dll"), ha = LoadLibraryA("oleaut32.dll");
    PFN_CCI pCCI = ho ? (PFN_CCI)GPA(ho, "CoCreateInstance") : NULL;
    PFN_Blanket pBl = ho ? (PFN_Blanket)GPA(ho, "CoSetProxyBlanket") : NULL;
    PFN_Alloc pAlloc = ha ? (PFN_Alloc)GPA(ha, "SysAllocString") : NULL;
    PFN_Free pFree = ha ? (PFN_Free)GPA(ha, "SysFreeString") : NULL;
    PFN_VClear pVClr = ha ? (PFN_VClear)GPA(ha, "VariantClear") : NULL;
    PFN_SADestroy pSAD = ha ? (PFN_SADestroy)GPA(ha, "SafeArrayDestroy") : NULL;
    PFN_SABound pLB = ha ? (PFN_SABound)GPA(ha, "SafeArrayGetLBound") : NULL;
    PFN_SABound pUB = ha ? (PFN_SABound)GPA(ha, "SafeArrayGetUBound") : NULL;
    PFN_SAGet pSAG = ha ? (PFN_SAGet)GPA(ha, "SafeArrayGetElement") : NULL;
    void *loc = NULL, *svc = NULL;
    HRESULT hs = E_NOINTERFACE;
    if (pCCI && pAlloc && pFree && pVClr && pSAD && pLB && pUB && pSAG) {
        hs = pCCI(&SW_CLSID_WbemLocator, NULL, 1 /* CLSCTX_INPROC_SERVER */, &SW_IID_IWbemLocator, &loc);
        if (SUCCEEDED(hs) && loc) {
            BSTR ns = pAlloc(L"ROOT\\CIMV2");
            hs = VCALL(loc, 3, PFN_Connect)(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
            pFree(ns);
            if (SUCCEEDED(hs) && svc && pBl) pBl(svc, 10, 0, NULL, 3, 3, NULL, 0);
        }
    }
    BSTR wql = pAlloc ? pAlloc(L"WQL") : NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], e[16], ex[160];
        snprintf(k, sizeof(k), "fuzz.wmi_q.%03d", step);
        uint32_t op = rng_u32(6);
        uint32_t ci = rng_u32(5);
        uint32_t pi = rng_u32(3);
        if (!svc || !wql) { snprintf(e, sizeof(e), "%08lX", (unsigned long)hs); emit(k, "skip", e, "-"); continue; }
        snprintf(ex, sizeof(ex), "-");
        HRESULT hr = S_OK;

        if (op == 0) {
            WCHAR q[160];
            if (ci == 3) swprintf(q, 160, L"SELECT Name,ProcessId,HandleCount FROM Win32_Process WHERE ProcessId = %lu",
                                  (unsigned long)GetCurrentProcessId());
            else swprintf(q, 160, L"SELECT * FROM %ls", kWClass[ci]);
            BSTR bq = pAlloc(q);
            void *en = NULL, *obj = NULL;
            ULONG got = 0;
            hr = VCALL(svc, 20, PFN_Exec)(svc, wql, bq, 0x20 /* FORWARD_ONLY */, NULL, &en);
            HRESULT hn = E_FAIL, hc = E_FAIL, hp = E_FAIL;
            LONG ct = -1;
            int cls_eq = 0, pid_eq = -1;
            if (SUCCEEDED(hr) && en) {
                hn = VCALL(en, 4, PFN_Next)(en, 10000, 1, &obj, &got);
                if (obj) {
                    VARIANT v;
                    memset(&v, 0, sizeof(v));
                    hc = VCALL(obj, 4, PFN_Get)(obj, L"__CLASS", 0, &v, NULL, NULL);
                    cls_eq = SUCCEEDED(hc) && v.vt == VT_BSTR && v.bstrVal && !lstrcmpiW(v.bstrVal, kWClass[ci]);
                    pVClr(&v);
                    hp = VCALL(obj, 4, PFN_Get)(obj, kWProp[ci][pi], 0, &v, &ct, NULL);
                    if (ci == 3 && pi == 1) pid_eq = v.vt == VT_I4 && (DWORD)v.lVal == GetCurrentProcessId();
                    pVClr(&v);
                }
            }
            com_rel(obj);
            com_rel(en);
            pFree(bq);
            snprintf(val, sizeof(val), "query:%u:%u:%08lX:%d", ci, pi, (unsigned long)hn, got >= 1);
            snprintf(ex, sizeof(ex), "cls=%08lX/%d:prop=%08lX:cim=%ld:pid=%d", (unsigned long)hc, cls_eq,
                     (unsigned long)hp, (long)ct, pid_eq);
        } else if (op == 1) {
            static const WCHAR *const kBad[6] = { L"SELEC * FROM Win32_Process", L"SELECT * FROM Win32_NoSuchClass",
                                                  L"SELECT * FROM Win32_Process WHERE", L"SELECT FROM",
                                                  L"SELECT * FROM Win32_Process WHERE NoSuchProp = 1", L"SQL" };
            uint32_t bi = rng_u32(6);
            void *en = NULL;
            BSTR bq = pAlloc(bi == 5 ? L"SELECT * FROM Win32_Process" : kBad[bi]);
            BSTR lang = pAlloc(bi == 5 ? L"SQL" : L"WQL");
            hr = VCALL(svc, 20, PFN_Exec)(svc, lang, bq, 0x20, NULL, &en);
            HRESULT hn = S_OK;
            void *obj = NULL;
            ULONG got = 0;
            if (SUCCEEDED(hr) && en) hn = VCALL(en, 4, PFN_Next)(en, 10000, 1, &obj, &got);
            com_rel(obj);
            com_rel(en);
            pFree(bq); pFree(lang);
            snprintf(val, sizeof(val), "badq:%u:%d", bi, en != NULL);
            snprintf(ex, sizeof(ex), "next=%08lX", (unsigned long)hn);
        } else if (op == 2) {
            BSTR bc = pAlloc(kWClass[ci]);
            void *cls = NULL;
            SAFEARRAY *names = NULL;
            hr = VCALL(svc, 6, PFN_GetObj)(svc, bc, 0, NULL, &cls, NULL);
            HRESULT hn = E_FAIL;
            int has[3] = { 0, 0, 0 }, sys = 0;
            if (cls) {
                hn = VCALL(cls, 7, PFN_Names)(cls, NULL, 0x40 /* NONSYSTEM_ONLY */, NULL, &names);
                if (SUCCEEDED(hn) && names) {
                    LONG lb = 0, ub = -1;
                    pLB(names, 1, &lb); pUB(names, 1, &ub);
                    for (LONG i = lb; i <= ub; i++) {
                        BSTR nm = NULL;
                        if (FAILED(pSAG(names, &i, &nm)) || !nm) continue;
                        for (int j = 0; j < 3; j++) if (!lstrcmpiW(nm, kWProp[ci][j])) has[j] = 1;
                        if (nm[0] == L'_' && nm[1] == L'_') sys = 1;
                        pFree(nm);
                    }
                    pSAD(names);
                }
            }
            com_rel(cls);
            pFree(bc);
            snprintf(val, sizeof(val), "names:%u:%08lX", ci, (unsigned long)hn);
            snprintf(ex, sizeof(ex), "has=%d%d%d:sys=%d", has[0], has[1], has[2], sys);
        } else if (op == 3) {
            static const WCHAR *const kBadObj[4] = { L"Win32_NoSuchClass", L"Win32_Process.Handle=",
                                                     L"Win32_Process.NoKey=\"1\"", L"\\\\.\\ROOT\\NOSUCHNS:Win32_Process" };
            uint32_t bi = rng_u32(4);
            BSTR bc = pAlloc(kBadObj[bi]);
            void *cls = NULL;
            hr = VCALL(svc, 6, PFN_GetObj)(svc, bc, 0, NULL, &cls, NULL);
            com_rel(cls);
            pFree(bc);
            snprintf(val, sizeof(val), "badobj:%u:%d", bi, cls != NULL);
        } else if (op == 4) {
            uint32_t missing = rng_u32(4);
            BSTR bc = pAlloc(kWClass[ci]);
            void *cls = NULL;
            hr = VCALL(svc, 6, PFN_GetObj)(svc, bc, 0, NULL, &cls, NULL);
            HRESULT hg = E_FAIL;
            LONG ct = -1, fl = -1;
            VARIANT v;
            memset(&v, 0, sizeof(v));
            if (cls) hg = VCALL(cls, 4, PFN_Get)(cls, missing == 0 ? L"NoSuchProperty59" : kWProp[ci][pi], 0, &v, &ct, &fl);
            snprintf(val, sizeof(val), "get:%u:%u:%d:%08lX", ci, pi, missing == 0, (unsigned long)hg);
            snprintf(ex, sizeof(ex), "cim=%ld:vt=%u:flav=%lX", (long)ct, (unsigned)v.vt, (unsigned long)fl);
            pVClr(&v);
            com_rel(cls);
            pFree(bc);
        } else {
            uint32_t other = rng_u32(5);
            BSTR bc = pAlloc(kWClass[ci]);
            void *cls = NULL;
            hr = VCALL(svc, 6, PFN_GetObj)(svc, bc, 0, NULL, &cls, NULL);
            HRESULT hi = E_FAIL, hs2 = E_FAIL;
            int sup_eq = 0;
            if (cls) {
                VARIANT v;
                memset(&v, 0, sizeof(v));
                hi = VCALL(cls, 18, PFN_Inh)(cls, kWSuper[other]);
                hs2 = VCALL(cls, 4, PFN_Get)(cls, L"__SUPERCLASS", 0, &v, NULL, NULL);
                sup_eq = SUCCEEDED(hs2) && v.vt == VT_BSTR && v.bstrVal && !lstrcmpiW(v.bstrVal, kWSuper[ci]);
                pVClr(&v);
            }
            com_rel(cls);
            pFree(bc);
            snprintf(val, sizeof(val), "inherit:%u:%u:%08lX", ci, other, (unsigned long)hi);
            snprintf(ex, sizeof(ex), "super=%08lX/%d", (unsigned long)hs2, sup_eq);
        }
        snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
        emit(k, val, e, ex);
    }
    if (wql) pFree(wql);
    com_rel(svc);
    com_rel(loc);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
    typedef HRESULT (WINAPI *PFN_CoInitSec)(void *, LONG, void *, void *, DWORD, DWORD, void *, DWORD, void *);
    typedef void (WINAPI *PFN_CoUninit)(void);
    HMODULE hOle = LoadLibraryA("ole32.dll");
    PFN_CoInitEx pCI = hOle ? (PFN_CoInitEx)GPA(hOle, "CoInitializeEx") : NULL;
    PFN_CoInitSec pCS = hOle ? (PFN_CoInitSec)GPA(hOle, "CoInitializeSecurity") : NULL;
    PFN_CoUninit pCU = hOle ? (PFN_CoUninit)GPA(hOle, "CoUninitialize") : NULL;
    if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    if (pCS) pCS(NULL, -1, NULL, NULL, 0 /* AUTHN_LEVEL_DEFAULT */, 3 /* IMP_LEVEL_IMPERSONATE */, NULL, 0, NULL);

    printf("# sweep59_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_seh_ctx();
    fuzz_ws2_io();
    fuzz_oleaut_var();
    fuzz_crt_fmt();
    fuzz_wmi_q();
    fflush(stdout);

    if (pCU) pCU();
    return 0;
}
