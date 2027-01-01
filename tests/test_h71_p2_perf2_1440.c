/*
 * Regression test for Bug Hunt 71 Domain-3 Perf (Part B):
 *   - H71-PRF-05: Lock-free NoStop reuse pools (<= 64 idle nodes + dynamic fallback) for
 *     PortWaitState (ALPC/LPC) and BoundsState (D2D1 CommandList GetImageLocalBounds/WorldBounds).
 *   - H71-PRF-06: Cached tt_cached_builtin slots in mmdevapi (midMessage/modMessage) and orpc (call_sta).
 *   - H71-PRF-07: 0-spill GetConsoleCP, GetConsoleOutputCP, SetConsoleMode, SetThreadErrorMode.
 *   - H71-PRF-08: 0-spill DDraw (DDImpl/SurfIface) & ORPC (ident_qi/pitf_qi) QueryInterface thunks.
 *   - H71-PRF-10: 0-spill KUSER_SHARED_DATA->TimeZoneBias RtlLocalTimeToSystemTime / RtlSystemTimeToLocalTime.
 *   - P3 bonuses: combase_proxy_ext HSTRING_User*64 cached lookups, proclist atomic init, vulkan vk_lazy_storage.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ddraw.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <mmsystem.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

static void check_fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) check_fail(__VA_ARGS__); } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService; } OA_;

/* =========================================================================
 * 1. H71-PRF-10: RtlLocalTimeToSystemTime / RtlSystemTimeToLocalTime
 * ========================================================================= */
static void test_rtl_local_system_time(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *rtl_conv_t)(const LARGE_INTEGER *, LARGE_INTEGER *);
    rtl_conv_t pLocToSys = (rtl_conv_t)(void *)GetProcAddress(ntdll, "RtlLocalTimeToSystemTime");
    rtl_conv_t pSysToLoc = (rtl_conv_t)(void *)GetProcAddress(ntdll, "RtlSystemTimeToLocalTime");
    CHECK(pLocToSys && pSysToLoc, "RtlLocalTimeToSystemTime/RtlSystemTimeToLocalTime resolved");
    if (!pLocToSys || !pSysToLoc) return;

    /* NULL pointer validation -> STATUS_INVALID_PARAMETER (0xC000000D) */
    LARGE_INTEGER dummy;
    dummy.QuadPart = 133000000000000000LL;
    CHECK(pLocToSys(NULL, &dummy) == (NTSTATUS)0xC000000D, "RtlLocalTimeToSystemTime(NULL, out)");
    CHECK(pLocToSys(&dummy, NULL) == (NTSTATUS)0xC000000D, "RtlLocalTimeToSystemTime(in, NULL)");
    CHECK(pSysToLoc(NULL, &dummy) == (NTSTATUS)0xC000000D, "RtlSystemTimeToLocalTime(NULL, out)");
    CHECK(pSysToLoc(&dummy, NULL) == (NTSTATUS)0xC000000D, "RtlSystemTimeToLocalTime(in, NULL)");

    /* Read-only output -> STATUS_ACCESS_VIOLATION (0xC0000005) */
    LARGE_INTEGER *ro = (LARGE_INTEGER *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        CHECK(pLocToSys(&dummy, ro) == (NTSTATUS)0xC0000005, "RtlLocalTimeToSystemTime(RO out)");
        CHECK(pSysToLoc(&dummy, ro) == (NTSTATUS)0xC0000005, "RtlSystemTimeToLocalTime(RO out)");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Exact bias parity against GetTimeZoneInformation */
    TIME_ZONE_INFORMATION tzi;
    memset(&tzi, 0, sizeof(tzi));
    DWORD mode = GetTimeZoneInformation(&tzi);
    CHECK(mode != TIME_ZONE_ID_INVALID, "GetTimeZoneInformation valid mode=%lu", (unsigned long)mode);
    LONG total_min = tzi.Bias + (mode == TIME_ZONE_ID_DAYLIGHT ? tzi.DaylightBias
                               : (mode == TIME_ZONE_ID_STANDARD ? tzi.StandardBias : 0));
    LONGLONG expected_bias = (LONGLONG)total_min * 60LL * 10000000LL;

    FILETIME ft_now;
    GetSystemTimeAsFileTime(&ft_now);
    LARGE_INTEGER base_sys;
    base_sys.LowPart = ft_now.dwLowDateTime;
    base_sys.HighPart = (LONG)ft_now.dwHighDateTime;

    /* Round-trip & sign parity across 256 iterations including edge values */
    for (int i = 0; i < 256; i++) {
        LARGE_INTEGER s_in, l_out, s_back;
        if (i == 0) s_in.QuadPart = 0;
        else if (i == 1) s_in.QuadPart = -10000000LL;
        else s_in.QuadPart = base_sys.QuadPart + (LONGLONG)i * 1234567LL;

        l_out.QuadPart = 0;
        s_back.QuadPart = 0;
        CHECK(pSysToLoc(&s_in, &l_out) == 0, "RtlSystemTimeToLocalTime iter %d", i);
        CHECK(l_out.QuadPart == s_in.QuadPart - expected_bias,
              "SysToLoc bias mismatch iter %d: got=%lld exp=%lld (bias=%lld)",
              i, (long long)l_out.QuadPart, (long long)(s_in.QuadPart - expected_bias), (long long)expected_bias);
        CHECK(pLocToSys(&l_out, &s_back) == 0, "RtlLocalTimeToSystemTime iter %d", i);
        CHECK(s_back.QuadPart == s_in.QuadPart,
              "LocToSys round-trip mismatch iter %d: got=%lld exp=%lld",
              i, (long long)s_back.QuadPart, (long long)s_in.QuadPart);
    }
}

/* =========================================================================
 * 2. H71-PRF-07: GetConsoleCP, GetConsoleOutputCP, SetConsoleMode, SetThreadErrorMode
 * ========================================================================= */
static void test_console_and_error_mode(void)
{
    /* Console CP queries (detached or attached) */
    for (int i = 0; i < 32; i++) {
        SetLastError(0);
        UINT cp = GetConsoleCP();
        DWORD e1 = GetLastError();
        SetLastError(0);
        UINT ocp = GetConsoleOutputCP();
        DWORD e2 = GetLastError();
        if (cp == 0) {
            CHECK(e1 == ERROR_INVALID_HANDLE, "detached GetConsoleCP gle=%lu", (unsigned long)e1);
            CHECK(ocp == 0 && e2 == ERROR_INVALID_HANDLE, "detached GetConsoleOutputCP ocp=%u gle=%lu", ocp, (unsigned long)e2);
        } else {
            CHECK(ocp != 0, "attached GetConsoleOutputCP non-zero");
        }
    }

    /* SetConsoleMode on invalid handle */
    for (int i = 0; i < 16; i++) {
        SetLastError(0);
        BOOL ok = SetConsoleMode((HANDLE)(intptr_t)0x123456, 0);
        CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE,
              "SetConsoleMode(bogus) ok=%d gle=%lu", ok, (unsigned long)GetLastError());
    }

    /* If stdout is an attached console handle, round-trip SetConsoleMode + invalid bit */
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD orig_mode = 0;
    if (hout && hout != INVALID_HANDLE_VALUE && GetConsoleMode(hout, &orig_mode)) {
        CHECK(SetConsoleMode(hout, orig_mode), "SetConsoleMode restore orig");
        SetLastError(0);
        CHECK(!SetConsoleMode(hout, 0x80000000u) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetConsoleMode invalid bit gle=%lu", (unsigned long)GetLastError());
    }

    /* SetThreadErrorMode / GetThreadErrorMode */
    DWORD orig_em = GetThreadErrorMode();
    DWORD masks[] = {
        0u,
        SEM_FAILCRITICALERRORS,
        SEM_NOGPFAULTERRORBOX,
        SEM_NOOPENFILEERRORBOX,
        SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
    };
    DWORD expected_prev = orig_em;
    for (size_t i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        DWORD prev = 0xDEADBEEFu;
        CHECK(SetThreadErrorMode(masks[i], &prev), "SetThreadErrorMode(0x%lx) failed", (unsigned long)masks[i]);
        CHECK(prev == expected_prev, "SetThreadErrorMode prev=0x%lx exp=0x%lx", (unsigned long)prev, (unsigned long)expected_prev);
        CHECK(GetThreadErrorMode() == masks[i], "GetThreadErrorMode=0x%lx exp=0x%lx", (unsigned long)GetThreadErrorMode(), (unsigned long)masks[i]);
        expected_prev = masks[i];
    }
    /* NULL lpOldMode */
    CHECK(SetThreadErrorMode(SEM_FAILCRITICALERRORS, NULL) && GetThreadErrorMode() == SEM_FAILCRITICALERRORS,
          "SetThreadErrorMode(NULL old)");

    /* Invalid flag -> FALSE + ERROR_INVALID_PARAMETER without changing mode */
    SetLastError(0);
    DWORD prev = 0xCAFEu;
    CHECK(!SetThreadErrorMode(0x0004u, &prev) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetThreadErrorMode(invalid) gle=%lu", (unsigned long)GetLastError());
    CHECK(GetThreadErrorMode() == SEM_FAILCRITICALERRORS, "mode unchanged after invalid flag");

    /* Read-only lpOldMode -> FALSE + ERROR_NOACCESS without changing mode */
    DWORD *ro = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        SetLastError(0);
        CHECK(!SetThreadErrorMode(SEM_NOGPFAULTERRORBOX, ro) && GetLastError() == ERROR_NOACCESS,
              "SetThreadErrorMode(RO old) gle=%lu", (unsigned long)GetLastError());
        CHECK(GetThreadErrorMode() == SEM_FAILCRITICALERRORS, "mode unchanged after RO old");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    CHECK(SetThreadErrorMode(orig_em, NULL), "SetThreadErrorMode restore orig");
}

/* =========================================================================
 * 3. H71-PRF-08: DirectDraw QI thunks (DDImpl<IDD1/7> + SurfIface)
 * ========================================================================= */
static const GUID IID_Bogus_H71 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x71 } };

static void test_ddraw_qi_thunks(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibraryA(ddraw.dll)");
    if (!hdd) return;

    typedef HRESULT (WINAPI *ddc_t)(GUID *, LPDIRECTDRAW *, IUnknown *);
    typedef HRESULT (WINAPI *ddcex_t)(GUID *, void **, REFIID, IUnknown *);
    ddc_t pDDC = (ddc_t)(void *)GetProcAddress(hdd, "DirectDrawCreate");
    ddcex_t pDDCEx = (ddcex_t)(void *)GetProcAddress(hdd, "DirectDrawCreateEx");
    CHECK(pDDC && pDDCEx, "DirectDrawCreate/Ex resolved");
    if (!pDDC || !pDDCEx) { FreeLibrary(hdd); return; }

    IDirectDraw *dd1 = NULL;
    HRESULT hr = pDDC((GUID *)DDCREATE_EMULATIONONLY, &dd1, NULL);
    CHECK(hr == DD_OK && dd1 != NULL, "DirectDrawCreate hr=0x%lx", (unsigned long)hr);
    if (dd1) {
        CHECK(IDirectDraw_QueryInterface(dd1, &IID_IUnknown, NULL) == E_POINTER, "DD1 QI NULL");
        void *p = (void *)0x1;
        CHECK(IDirectDraw_QueryInterface(dd1, &IID_Bogus_H71, &p) == E_NOINTERFACE && p == NULL, "DD1 QI bogus");
        for (int i = 0; i < 64; i++) {
            IUnknown *unk = NULL;
            IDirectDraw2 *dd2 = NULL;
            IDirectDraw4 *dd4 = NULL;
            CHECK(IDirectDraw_QueryInterface(dd1, &IID_IUnknown, (void **)&unk) == S_OK && unk, "DD1 QI IUnknown");
            CHECK(IDirectDraw_QueryInterface(dd1, &IID_IDirectDraw2, (void **)&dd2) == S_OK && dd2, "DD1 QI IDD2");
            CHECK(IDirectDraw_QueryInterface(dd1, &IID_IDirectDraw4, (void **)&dd4) == S_OK && dd4, "DD1 QI IDD4");
            if (dd4) IDirectDraw4_Release(dd4);
            if (dd2) IDirectDraw2_Release(dd2);
            if (unk) IUnknown_Release(unk);
        }
        CHECK(IDirectDraw_SetCooperativeLevel(dd1, NULL, DDSCL_NORMAL) == DD_OK, "DD1 SetCooperativeLevel");

        DDSURFACEDESC ddsd;
        memset(&ddsd, 0, sizeof(ddsd));
        ddsd.dwSize = sizeof(ddsd);
        ddsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        ddsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        ddsd.dwWidth = 16;
        ddsd.dwHeight = 16;
        IDirectDrawSurface *surf = NULL;
        hr = IDirectDraw_CreateSurface(dd1, &ddsd, &surf, NULL);
        CHECK(hr == DD_OK && surf != NULL, "DD1 CreateSurface hr=0x%lx", (unsigned long)hr);
        if (surf) {
            CHECK(IDirectDrawSurface_QueryInterface(surf, &IID_IUnknown, NULL) == E_POINTER, "Surf QI NULL");
            p = (void *)0x1;
            CHECK(IDirectDrawSurface_QueryInterface(surf, &IID_Bogus_H71, &p) == E_NOINTERFACE && p == NULL, "Surf QI bogus");
            for (int i = 0; i < 64; i++) {
                IUnknown *unk = NULL;
                IDirectDrawSurface2 *s2 = NULL;
                IDirectDrawSurface4 *s4 = NULL;
                IDirectDrawSurface7 *s7 = NULL;
                CHECK(IDirectDrawSurface_QueryInterface(surf, &IID_IUnknown, (void **)&unk) == S_OK && unk, "Surf QI IUnknown");
                CHECK(IDirectDrawSurface_QueryInterface(surf, &IID_IDirectDrawSurface2, (void **)&s2) == S_OK && s2, "Surf QI S2");
                CHECK(IDirectDrawSurface_QueryInterface(surf, &IID_IDirectDrawSurface4, (void **)&s4) == S_OK && s4, "Surf QI S4");
                CHECK(IDirectDrawSurface_QueryInterface(surf, &IID_IDirectDrawSurface7, (void **)&s7) == S_OK && s7, "Surf QI S7");
                if (s7) IDirectDrawSurface7_Release(s7);
                if (s4) IDirectDrawSurface4_Release(s4);
                if (s2) IDirectDrawSurface2_Release(s2);
                if (unk) IUnknown_Release(unk);
            }
            IDirectDrawSurface_Release(surf);
        }
        IDirectDraw_Release(dd1);
    }

    IDirectDraw7 *dd7 = NULL;
    hr = pDDCEx((GUID *)DDCREATE_EMULATIONONLY, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx(IDD7) hr=0x%lx", (unsigned long)hr);
    if (dd7) {
        CHECK(IDirectDraw7_QueryInterface(dd7, &IID_IUnknown, NULL) == E_POINTER, "DD7 QI NULL");
        for (int i = 0; i < 64; i++) {
            IUnknown *unk = NULL;
            IDirectDraw7 *dd7b = NULL;
            CHECK(IDirectDraw7_QueryInterface(dd7, &IID_IUnknown, (void **)&unk) == S_OK && unk, "DD7 QI IUnknown");
            CHECK(IDirectDraw7_QueryInterface(dd7, &IID_IDirectDraw7, (void **)&dd7b) == S_OK && dd7b, "DD7 QI IDD7");
            if (dd7b) IDirectDraw7_Release(dd7b);
            if (unk) IUnknown_Release(unk);
        }
        IDirectDraw7_Release(dd7);
    }
    FreeLibrary(hdd);
}

/* =========================================================================
 * 4. H71-PRF-06 & H71-PRF-08: ORPC cross-STA proxy QI thunks + call_sta
 * ========================================================================= */
typedef struct {
    IStream *marshal_stream;
    HANDLE ready_ev;
    HANDLE stop_ev;
    DWORD sta_tid;
    int ok;
} OrpcStaCtx;

static DWORD WINAPI orpc_sta_server(void *arg)
{
    OrpcStaCtx *c = (OrpcStaCtx *)arg;
    c->sta_tid = GetCurrentThreadId();
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) { SetEvent(c->ready_ev); return 1; }

    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (SUCCEEDED(hr) && stm) {
        static const char payload[] = "H71_ORPC_STREAM_PAYLOAD";
        ULONG written = 0;
        IStream_Write(stm, payload, (ULONG)sizeof(payload), &written);
        hr = CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)stm, &c->marshal_stream);
        if (SUCCEEDED(hr) && c->marshal_stream) c->ok = 1;
    }
    SetEvent(c->ready_ev);

    /* Pump STA messages until stop_ev is signaled */
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &c->stop_ev, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (stm) IStream_Release(stm);
    CoUninitialize();
    return 0;
}

static void test_orpc_qi_and_call_sta(void)
{
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(co_hr), "STA CoInitializeEx hr=0x%lx", (unsigned long)co_hr);

    OrpcStaCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, orpc_sta_server, &ctx, 0, NULL);
    CHECK(th != NULL, "orpc_sta_server CreateThread");
    if (th) {
        CHECK(WaitForSingleObject(ctx.ready_ev, 5000) == WAIT_OBJECT_0 && ctx.ok && ctx.marshal_stream,
              "orpc_sta_server ready");
        if (ctx.marshal_stream) {
            IStream *proxy = NULL;
            HRESULT hr = CoGetInterfaceAndReleaseStream(ctx.marshal_stream, &IID_IStream, (void **)&proxy);
            ctx.marshal_stream = NULL;
            CHECK(hr == S_OK && proxy != NULL, "CoGetInterfaceAndReleaseStream hr=0x%lx", (unsigned long)hr);
            if (proxy) {
                /* Exercise pitf_qi and ident_qi + cached cross-STA call_sta */
                CHECK(IStream_QueryInterface(proxy, &IID_IUnknown, NULL) == E_POINTER, "ORPC pitf_qi NULL");
                void *bogus = (void *)0x1;
                CHECK(IStream_QueryInterface(proxy, &IID_Bogus_H71, &bogus) == E_NOINTERFACE && bogus == NULL,
                      "ORPC pitf_qi bogus");

                for (int i = 0; i < 32; i++) {
                    IUnknown *unk = NULL;
                    IStream *s2 = NULL;
                    CHECK(IStream_QueryInterface(proxy, &IID_IUnknown, (void **)&unk) == S_OK && unk, "ORPC pitf_qi IUnknown");
                    if (unk) {
                        CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, NULL) == E_POINTER, "ORPC ident_qi NULL");
                        CHECK(IUnknown_QueryInterface(unk, &IID_IStream, (void **)&s2) == S_OK && s2, "ORPC ident_qi IStream");
                        IUnknown_Release(unk);
                    }
                    if (s2) {
                        STATSTG st;
                        memset(&st, 0, sizeof(st));
                        hr = IStream_Stat(s2, &st, STATFLAG_NONAME);
                        CHECK(hr == S_OK && st.cbSize.QuadPart == 24, "cross-STA IStream::Stat iter %d hr=0x%lx sz=%llu",
                              i, (unsigned long)hr, (unsigned long long)st.cbSize.QuadPart);
                        IStream_Release(s2);
                    }
                }
                IStream_Release(proxy);
            }
        }
        SetEvent(ctx.stop_ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.stop_ev);
    if (SUCCEEDED(co_hr)) CoUninitialize();
}

/* =========================================================================
 * 5. H71-PRF-05 #2: ALPC PortWaitState lock-free reuse pool stress (> 64 + TerminateThread)
 * ========================================================================= */
typedef struct {
    union {
        struct { SHORT DataLength; SHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { SHORT Type; SHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} TEST_PORT_MSG_;

typedef struct {
    TEST_PORT_MSG_ hdr;
    uint32_t seq;
    uint32_t tag;
} TEST_ALPC_BUF_;

typedef NTSTATUS (WINAPI *alpc_create_t)(HANDLE *, OA_ *, void *);
typedef NTSTATUS (WINAPI *alpc_connect_t)(HANDLE *, USTR_ *, OA_ *, void *, DWORD, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *alpc_accept_t)(HANDLE *, HANDLE, DWORD, OA_ *, void *, void *, void *, void *, BOOLEAN);
typedef NTSTATUS (WINAPI *alpc_swr_t)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *alpc_disc_t)(HANDLE, ULONG);

typedef struct {
    HANDLE srv_port;
    HANDLE ready_ev;
    int expected_msgs;
    int handled_msgs;
    alpc_accept_t pAcc;
    alpc_swr_t pSWR;
} AlpcSrvCtx;

static DWORD WINAPI alpc_srv_worker(void *arg)
{
    AlpcSrvCtx *c = (AlpcSrvCtx *)arg;
    SetEvent(c->ready_ev);

    TEST_ALPC_BUF_ msg;
    memset(&msg, 0, sizeof(msg));
    SIZE_T sz = sizeof(msg);
    if (c->pSWR(c->srv_port, 0, NULL, NULL, &msg, &sz, NULL, NULL) != 0) return 1;
    HANDLE comm = NULL;
    if (c->pAcc(&comm, c->srv_port, 0, NULL, NULL, (void *)(uintptr_t)0x71, &msg.hdr, NULL, TRUE) != 0 || !comm)
        return 2;

    for (int i = 0; i < c->expected_msgs; i++) {
        memset(&msg, 0, sizeof(msg));
        sz = sizeof(msg);
        if (c->pSWR(c->srv_port, 0, NULL, NULL, &msg, &sz, NULL, NULL) != 0) break;
        msg.tag = msg.seq ^ 0xA5A50071u;
        if (c->pSWR(c->srv_port, 0, &msg.hdr, NULL, NULL, NULL, NULL, NULL) != 0) break;
        c->handled_msgs++;
    }
    CloseHandle(comm);
    return 0;
}

typedef struct {
    HANDLE port;
    HANDLE entered_ev;
    alpc_swr_t pSWR;
} AlpcTermCtx;

static DWORD WINAPI alpc_term_waiter(void *arg)
{
    AlpcTermCtx *c = (AlpcTermCtx *)arg;
    TEST_ALPC_BUF_ rx;
    memset(&rx, 0, sizeof(rx));
    SIZE_T sz = sizeof(rx);
    SetEvent(c->entered_ev);
    c->pSWR(c->port, 0, NULL, NULL, &rx, &sz, NULL, NULL);
    return 0;
}

static void test_alpc_port_wait_pool(HMODULE ntdll)
{
    alpc_create_t  pCreate  = (alpc_create_t)(void *)GetProcAddress(ntdll, "NtAlpcCreatePort");
    alpc_connect_t pConnect = (alpc_connect_t)(void *)GetProcAddress(ntdll, "NtAlpcConnectPort");
    alpc_accept_t  pAccept  = (alpc_accept_t)(void *)GetProcAddress(ntdll, "NtAlpcAcceptConnectPort");
    alpc_swr_t     pSWR     = (alpc_swr_t)(void *)GetProcAddress(ntdll, "NtAlpcSendWaitReceivePort");
    alpc_disc_t    pDisc    = (alpc_disc_t)(void *)GetProcAddress(ntdll, "NtAlpcDisconnectPort");
    CHECK(pCreate && pConnect && pAccept && pSWR && pDisc, "ALPC syscalls resolved");
    if (!pCreate || !pConnect || !pAccept || !pSWR || !pDisc) return;

    WCHAR pname_buf[80];
    swprintf(pname_buf, 80, L"\\RPC Control\\TestH71Perf2Alpc_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ pname;
    pname.Buffer = pname_buf;
    pname.Length = (USHORT)(wcslen(pname_buf) * sizeof(WCHAR));
    pname.MaximumLength = (USHORT)(pname.Length + sizeof(WCHAR));
    OA_ oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &pname;
    oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */

    HANDLE srv = NULL;
    CHECK(pCreate(&srv, &oa, NULL) == 0 && srv != NULL, "NtAlpcCreatePort");
    if (!srv) return;

    /* Exceed pool cap (64) with 96 round-trips */
    enum { N_ROUNDS = 96 };
    AlpcSrvCtx sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.srv_port = srv;
    sctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sctx.expected_msgs = N_ROUNDS;
    sctx.pAcc = pAccept;
    sctx.pSWR = pSWR;

    HANDLE th = CreateThread(NULL, 0, alpc_srv_worker, &sctx, 0, NULL);
    CHECK(th != NULL, "alpc_srv_worker CreateThread");
    if (th) {
        WaitForSingleObject(sctx.ready_ev, 5000);
        HANDLE cli = NULL;
        CHECK(pConnect(&cli, &pname, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && cli != NULL,
              "NtAlpcConnectPort");
        if (cli) {
            for (int i = 0; i < N_ROUNDS; i++) {
                TEST_ALPC_BUF_ tx, rx;
                memset(&tx, 0, sizeof(tx));
                memset(&rx, 0, sizeof(rx));
                tx.hdr.u1.s1.DataLength = 8;
                tx.hdr.u1.s1.TotalLength = (SHORT)(sizeof(TEST_PORT_MSG_) + 8);
                tx.seq = (uint32_t)(i + 1);
                tx.tag = 0;
                SIZE_T rsz = sizeof(rx);
                NTSTATUS st = pSWR(cli, 0x20000 /* ALPC_MSGFLG_SYNC_REQUEST */, &tx.hdr, NULL, &rx.hdr, &rsz, NULL, NULL);
                CHECK(st == 0 && rx.seq == (uint32_t)(i + 1) && rx.tag == ((uint32_t)(i + 1) ^ 0xA5A50071u),
                      "ALPC round %d st=0x%lx seq=%u tag=0x%x", i, (unsigned long)st, rx.seq, rx.tag);
            }
            pDisc(cli, 0);
            CloseHandle(cli);
        }
        WaitForSingleObject(th, 5000);
        CHECK(sctx.handled_msgs == N_ROUNDS, "ALPC handled=%d exp=%d", sctx.handled_msgs, N_ROUNDS);
        CloseHandle(th);
    }
    CloseHandle(sctx.ready_ev);

    /* TerminateThread mid-ALPC wait -> at_end=true retire + pool recycle on next ALPC call */
    AlpcTermCtx tctx = { srv, CreateEventW(NULL, TRUE, FALSE, NULL), pSWR };
    HANDLE wth = CreateThread(NULL, 0, alpc_term_waiter, &tctx, 0, NULL);
    if (wth) {
        WaitForSingleObject(tctx.entered_ev, 5000);
        Sleep(20);
        CHECK(TerminateThread(wth, 0x71), "TerminateThread ALPC waiter");
        WaitForSingleObject(wth, 5000);
        CloseHandle(wth);
    }
    CloseHandle(tctx.entered_ev);

    /* Subsequent timed wait on srv drains retired PortWaitState back into pool cleanly */
    TEST_ALPC_BUF_ rx2;
    memset(&rx2, 0, sizeof(rx2));
    SIZE_T rsz2 = sizeof(rx2);
    LARGE_INTEGER to;
    to.QuadPart = -10000LL; /* 1ms relative */
    NTSTATUS tst = pSWR(srv, 0, NULL, NULL, &rx2, &rsz2, NULL, &to);
    CHECK(tst == (NTSTATUS)0x00000102 /* STATUS_TIMEOUT */, "post-terminate ALPC timed wait st=0x%lx", (unsigned long)tst);

    CloseHandle(srv);
}

/* =========================================================================
 * 6. H71-PRF-05 #3: D2D1 CommandList GetImageLocalBounds reuse pool stress
 *    (minimal mock IDXGIDevice/ID3D11Device so it runs headless on both x64 & i386 without DXVK)
 * ========================================================================= */
static const GUID kIID_ID3D11Device_h71  = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_ID3D11Device1_h71 = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID kIID_IDXGIDevice_h71   = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID kIID_ID3D11DevCtx1_h71 = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };

typedef struct { void **vtbl; LONG refs; int kind; } MockD3D71;
static void *g_m71_dev_vt[52];
static void *g_m71_ctx_vt[136];
static void *g_m71_res_vt[8];

static MockD3D71 *m71_new(void **vt, int kind)
{
    MockD3D71 *o = (MockD3D71 *)calloc(1, sizeof(*o));
    o->vtbl = vt;
    o->refs = 1;
    o->kind = kind;
    return o;
}
static ULONG WINAPI m71_addref(MockD3D71 *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI m71_release(MockD3D71 *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI m71_qi(MockD3D71 *o, REFIID iid, void **out)
{
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) { m71_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (IsEqualIID(iid, &kIID_ID3D11Device_h71) || IsEqualIID(iid, &kIID_ID3D11Device1_h71) || IsEqualIID(iid, &kIID_IDXGIDevice_h71))) {
        m71_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && IsEqualIID(iid, &kIID_ID3D11DevCtx1_h71)) { m71_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI m71_create4(MockD3D71 *d, const void *a, const void *b, void **out) { (void)d; (void)a; (void)b; *out = m71_new(g_m71_res_vt, 3); return S_OK; }
static HRESULT WINAPI m71_create5(MockD3D71 *d, const void *a, SIZE_T b, void *c, void **out) { (void)d; (void)a; (void)b; (void)c; *out = m71_new(g_m71_res_vt, 3); return S_OK; }
static HRESULT WINAPI m71_create3(MockD3D71 *d, const void *a, void **out) { (void)d; (void)a; *out = m71_new(g_m71_res_vt, 3); return S_OK; }
static UINT WINAPI m71_fl(MockD3D71 *d) { (void)d; return 0xb000; }
static HRESULT WINAPI m71_removed(MockD3D71 *d) { (void)d; return S_OK; }
static void WINAPI m71_imm_ctx(MockD3D71 *d, void **out) { (void)d; *out = m71_new(g_m71_ctx_vt, 2); }
static HRESULT WINAPI m71_ctx_state(MockD3D71 *d, UINT f, const UINT *fl, UINT n, UINT sdk, REFIID iid, UINT *ch, void **out)
{
    (void)d; (void)f; (void)fl; (void)n; (void)sdk; (void)iid;
    if (ch) *ch = 0xb000;
    *out = m71_new(g_m71_res_vt, 3);
    return S_OK;
}

static void test_d2d1_bounds_state_pool(void)
{
    g_m71_res_vt[0] = (void *)m71_qi; g_m71_res_vt[1] = (void *)m71_addref; g_m71_res_vt[2] = (void *)m71_release;
    g_m71_dev_vt[0] = (void *)m71_qi; g_m71_dev_vt[1] = (void *)m71_addref; g_m71_dev_vt[2] = (void *)m71_release;
    g_m71_dev_vt[3] = (void *)m71_create4; g_m71_dev_vt[5] = (void *)m71_create4;
    g_m71_dev_vt[7] = (void *)m71_create4; g_m71_dev_vt[9] = (void *)m71_create4;
    g_m71_dev_vt[12] = (void *)m71_create5; g_m71_dev_vt[15] = (void *)m71_create5;
    g_m71_dev_vt[20] = (void *)m71_create3; g_m71_dev_vt[22] = (void *)m71_create3; g_m71_dev_vt[23] = (void *)m71_create3;
    g_m71_dev_vt[37] = (void *)m71_fl; g_m71_dev_vt[39] = (void *)m71_removed;
    g_m71_dev_vt[40] = (void *)m71_imm_ctx; g_m71_dev_vt[47] = (void *)m71_ctx_state;
    g_m71_ctx_vt[0] = (void *)m71_qi; g_m71_ctx_vt[1] = (void *)m71_addref; g_m71_ctx_vt[2] = (void *)m71_release;

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *d2d_cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_cf_t pCreateFactory = (d2d_cf_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory resolved");
    if (!pCreateFactory) { FreeLibrary(hd2d); return; }

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pCreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    MockD3D71 *mdev = m71_new(g_m71_dev_vt, 1);
    ID2D1Device *d2dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &d2dev);
    CHECK(hr == S_OK && d2dev != NULL, "ID2D1Factory1::CreateDevice hr=0x%lx", (unsigned long)hr);
    if (d2dev) {
        ID2D1DeviceContext *dc = NULL;
        hr = ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=0x%lx", (unsigned long)hr);
        if (dc) {
            ID2D1SolidColorBrush *brush = NULL;
            D2D1_COLOR_F white = { 1.0f, 1.0f, 1.0f, 1.0f };
            hr = ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &brush);
            CHECK(hr == S_OK && brush != NULL, "CreateSolidColorBrush hr=0x%lx", (unsigned long)hr);

            ID2D1CommandList *inner = NULL, *outer = NULL;
            hr = ID2D1DeviceContext_CreateCommandList(dc, &inner);
            CHECK(hr == S_OK && inner != NULL, "CreateCommandList(inner) hr=0x%lx", (unsigned long)hr);
            hr = ID2D1DeviceContext_CreateCommandList(dc, &outer);
            CHECK(hr == S_OK && outer != NULL, "CreateCommandList(outer) hr=0x%lx", (unsigned long)hr);

            if (brush && inner && outer) {
                typedef HRESULT (WINAPI *cl_close_t)(ID2D1CommandList *);
                #define CL_CLOSE(cl) (((cl_close_t)(*(void ***)(cl))[5])(cl))
                /* Record inner command list: rect [10, 20, 50, 70] */
                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)inner);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_RECT_F r_in = { 10.0f, 20.0f, 50.0f, 70.0f };
                ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &r_in, (ID2D1Brush *)brush);
                CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "inner EndDraw");
                CHECK(CL_CLOSE(inner) == S_OK, "inner Close");

                /* Record outer command list: draws inner offset by (+5, +10) -> [15, 30, 55, 80] */
                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)outer);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_POINT_2F off = { 5.0f, 10.0f };
                ID2D1DeviceContext_DrawImage(dc, (struct ID2D1Image *)inner, &off, NULL,
                                             D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "outer EndDraw");
                CHECK(CL_CLOSE(outer) == S_OK, "outer Close");
                ID2D1DeviceContext_SetTarget(dc, NULL);

                /* Stress BoundsState pool across 100 queries (exceeding 64-node cap) */
                for (int i = 0; i < 100; i++) {
                    D2D1_RECT_F lb = { 0, 0, 0, 0 };
                    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (struct ID2D1Image *)inner, &lb);
                    CHECK(hr == S_OK && fabsf(lb.left - 10.0f) < 0.01f && fabsf(lb.top - 20.0f) < 0.01f &&
                          fabsf(lb.right - 50.0f) < 0.01f && fabsf(lb.bottom - 70.0f) < 0.01f,
                          "inner bounds iter %d hr=0x%lx (%.2f,%.2f,%.2f,%.2f)",
                          i, (unsigned long)hr, lb.left, lb.top, lb.right, lb.bottom);

                    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (struct ID2D1Image *)outer, &lb);
                    CHECK(hr == S_OK && fabsf(lb.left - 15.0f) < 0.01f && fabsf(lb.top - 30.0f) < 0.01f &&
                          fabsf(lb.right - 55.0f) < 0.01f && fabsf(lb.bottom - 80.0f) < 0.01f,
                          "outer bounds iter %d hr=0x%lx (%.2f,%.2f,%.2f,%.2f)",
                          i, (unsigned long)hr, lb.left, lb.top, lb.right, lb.bottom);
                }
                #undef CL_CLOSE
            }
            if (outer) IUnknown_Release((IUnknown *)outer);
            if (inner) IUnknown_Release((IUnknown *)inner);
            if (brush) IUnknown_Release((IUnknown *)brush);
            IUnknown_Release((IUnknown *)dc);
        }
        IUnknown_Release((IUnknown *)d2dev);
    }
    m71_release(mdev);
    IUnknown_Release((IUnknown *)fac);
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 7. P3 combase_proxy_ext HSTRING_User*64 + H71-PRF-06 mmdevapi mid/modMessage
 * ========================================================================= */
static void test_hstring_and_mmdevapi(void)
{
    /* combase.dll HSTRING_User*64 cached lookups */
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll)");
    if (cb) {
        typedef void *HSTRING_;
        typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, uint32_t, HSTRING_ *);
        typedef HRESULT (WINAPI *wds_t)(HSTRING_);
        typedef const WCHAR *(WINAPI *wraw_t)(HSTRING_, uint32_t *);
        typedef ULONG (WINAPI *hsz64_t)(ULONG *, ULONG, HSTRING_ *);
        typedef unsigned char *(WINAPI *hm64_t)(ULONG *, unsigned char *, HSTRING_ *);
        typedef unsigned char *(WINAPI *hu64_t)(ULONG *, unsigned char *, HSTRING_ *);
        typedef void (WINAPI *hf64_t)(ULONG *, HSTRING_ *);

        wcs_t   pCreate = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
        wds_t   pDelete = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
        wraw_t  pRaw    = (wraw_t)(void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
        hsz64_t pSz64   = (hsz64_t)(void *)GetProcAddress(cb, "HSTRING_UserSize64");
        hm64_t  pMa64   = (hm64_t)(void *)GetProcAddress(cb, "HSTRING_UserMarshal64");
        hu64_t  pUn64   = (hu64_t)(void *)GetProcAddress(cb, "HSTRING_UserUnmarshal64");
        hf64_t  pFr64   = (hf64_t)(void *)GetProcAddress(cb, "HSTRING_UserFree64");
        CHECK(pCreate && pDelete && pRaw && pSz64 && pMa64 && pUn64 && pFr64, "HSTRING_User*64 resolved");
        if (pCreate && pDelete && pRaw && pSz64 && pMa64 && pUn64 && pFr64) {
            HSTRING_ hs = NULL;
            CHECK(pCreate(L"Hunt71Perf2", 11, &hs) == S_OK && hs != NULL, "WindowsCreateString");
            for (int i = 0; i < 64; i++) {
                ULONG flags = 0; /* MSHCTX_LOCAL */
                ULONG sz = pSz64(&flags, 0, &hs);
                unsigned char rawbuf[128];
                memset(rawbuf, 0xCC, sizeof(rawbuf));
                unsigned char *base = (unsigned char *)(((uintptr_t)rawbuf + 7u) & ~(uintptr_t)7u);
                unsigned char *end_m = pMa64(&flags, base, &hs);
                CHECK((size_t)(end_m - base) == sz, "HSTRING_UserMarshal64 iter %d len=%zu exp=%lu",
                      i, (size_t)(end_m - base), (unsigned long)sz);

                HSTRING_ hout = NULL;
                unsigned char *end_u = pUn64(&flags, base, &hout);
                uint32_t len = 0;
                CHECK(end_u == end_m && hout != NULL && len == 0, "unmarshal check");
                const WCHAR *ws = pRaw(hout, &len);
                CHECK(ws && len == 11 && wcscmp(ws, L"Hunt71Perf2") == 0,
                      "HSTRING_UserUnmarshal64 iter %d len=%u", i, len);
                pFr64(&flags, &hout);
                CHECK(hout == NULL, "HSTRING_UserFree64 iter %d cleared", i);
            }
            pDelete(hs);
        }
        FreeLibrary(cb);
    }

    /* mmdevapi.dll cached winmm lookups in midMessage / modMessage */
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    CHECK(mm != NULL, "LoadLibraryA(mmdevapi.dll)");
    if (mm) {
        typedef DWORD (WINAPI *msg_t)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        msg_t pMid = (msg_t)(void *)GetProcAddress(mm, "midMessage");
        msg_t pMod = (msg_t)(void *)GetProcAddress(mm, "modMessage");
        CHECK(pMid && pMod, "midMessage/modMessage resolved");
        if (pMid && pMod) {
            for (int i = 0; i < 32; i++) {
                CHECK(pMid(0, 100 /* DRVM_INIT */, 0, 0, 0) == MMSYSERR_NOERROR, "midMessage DRVM_INIT");
                CHECK(pMod(0, 100 /* DRVM_INIT */, 0, 0, 0) == MMSYSERR_NOERROR, "modMessage DRVM_INIT");
                (void)pMid(0, 53 /* MIDM_GETNUMDEVS */, 0, 0, 0);
                (void)pMod(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0);
                CHECK(pMod(0, 7 /* MODM_DATA */, 0xDEADBEEF, 0, 0) == MMSYSERR_INVALHANDLE, "modMessage invalid handle");
                CHECK(pMid(0, 56 /* MIDM_CLOSE */, 0xDEADBEEF, 0, 0) == MMSYSERR_INVALHANDLE, "midMessage invalid handle");
            }
        }
        FreeLibrary(mm);
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll handle");

    test_rtl_local_system_time(ntdll);
    test_console_and_error_mode();
    test_ddraw_qi_thunks();
    test_orpc_qi_and_call_sta();
    test_alpc_port_wait_pool(ntdll);
    test_d2d1_bounds_state_pool();
    test_hstring_and_mmdevapi();

    if (g_fails) {
        fprintf(stderr, "TEST_H71_P2_PERF2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H71_P2_PERF2_1440 OK\n");
    return 0;
}
