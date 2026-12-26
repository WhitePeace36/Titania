/*
 * Hunt-14 sibling regression test (LT-C1-09, LT-C1-10, LT-C1-11, LT-C1-12, LT-C2-07):
 *   1. LT-C2-07 (combase_winrt_co_ext.cpp): WindowsInspectString, WindowsInspectString2,
 *      RoInspectCapturedStackBackTrace, RoInspectThreadErrorInfo reject non-executable RW callbacks.
 *   2. LT-C2-07 (shcore_ext.cpp): SHCreateThreadWithHandle rejects non-executable proc/sync
 *      (including CTF_INSIST) and runs valid proc+sync cleanly.
 *   3. LT-C1-12 (ole32_ole1.cpp): OleConvertOLESTREAMToIStorageEx snapshots lpstbl & Get via
 *      tt_peek_copy + tt_code_callable (rejects NX Get and survives concurrent lpstbl/Get swaps).
 *   4. LT-C1-09 (dhcpcsvc.cpp): Dhcpv6RequestPrefix, Dhcpv6RenewPrefix, McastGenUID snapshot
 *      nPrefixes, prefixArray, ClientUID before probing/looping.
 *   5. LT-C1-10 (listview.cpp, shell_ext.cpp, shell_fileop.cpp): HDM_LAYOUT, BeginBufferedPaint,
 *      SHFileOperationA snapshot nested guest pointers/flags once.
 *   6. LT-C1-11 (dnsapi.cpp, rpcrt4_ext.cpp, dshow_base.cpp): Dns_ExtractRecordsFromMessage,
 *      TowerExplode, DirectShow mt_bih snapshot lengths/pointers before probing/reading.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <shellapi.h>
#include <iphlpapi.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

static void *alloc_nx_code_page(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) {
        p[0] = 0xC3; /* ret */
        p[1] = 0x90;
    }
    return p;
}

static BYTE *alloc_guard_pair(void)
{
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(base + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

/* ---------------- 1. LT-C2-07: combase_winrt_co_ext.cpp ---------------- */

typedef HRESULT (WINAPI *PINSPECT_CB)(void *ctx, UINT_PTR addr, UINT32 len, BYTE *buf);
typedef HRESULT (WINAPI *PINSPECT_CB2)(void *ctx, uint64_t addr, UINT32 len, BYTE *buf);
typedef HRESULT (WINAPI *fn_WindowsInspectString)(UINT_PTR, USHORT, PINSPECT_CB, void *, UINT32 *, UINT_PTR *);
typedef HRESULT (WINAPI *fn_WindowsInspectString2)(uint64_t, USHORT, PINSPECT_CB2, void *, UINT32 *, uint64_t *);
typedef HRESULT (WINAPI *fn_RoInspectCapturedStackBackTrace)(UINT_PTR, USHORT, PINSPECT_CB, void *, UINT32 *, UINT_PTR *);
typedef HRESULT (WINAPI *fn_RoInspectThreadErrorInfo)(UINT_PTR, USHORT, PINSPECT_CB, void *, UINT_PTR *);

static HRESULT WINAPI good_inspect_cb(void *ctx, UINT_PTR addr, UINT32 len, BYTE *buf)
{
    (void)ctx; (void)addr;
    if (len < 20) return E_INVALIDARG;
    memset(buf, 0, len);
    uint32_t slen = 5;
    memcpy(buf + 4, &slen, 4);
    if (len >= 24) {
        uint64_t ptr64 = 0x12345678u;
        memcpy(buf + 16, &ptr64, 8);
    } else {
        uint32_t ptr32 = 0x12345678u;
        memcpy(buf + 16, &ptr32, 4);
    }
    return S_OK;
}

static HRESULT WINAPI good_inspect_cb2(void *ctx, uint64_t addr, UINT32 len, BYTE *buf)
{
    return good_inspect_cb(ctx, (UINT_PTR)addr, len, buf);
}

static void test_combase_nx_callbacks(void *nx_page)
{
    HMODULE mod = LoadLibraryA("combase.dll");
    CHECK(mod != NULL, "LoadLibrary(combase.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    fn_WindowsInspectString pWIS = (fn_WindowsInspectString)GetProcAddress(mod, "WindowsInspectString");
    fn_WindowsInspectString2 pWIS2 = (fn_WindowsInspectString2)GetProcAddress(mod, "WindowsInspectString2");
    fn_RoInspectCapturedStackBackTrace pRoStack =
        (fn_RoInspectCapturedStackBackTrace)GetProcAddress(mod, "RoInspectCapturedStackBackTrace");
    fn_RoInspectThreadErrorInfo pRoTeb =
        (fn_RoInspectThreadErrorInfo)GetProcAddress(mod, "RoInspectThreadErrorInfo");
    CHECK(pWIS && pWIS2 && pRoStack && pRoTeb, "combase inspect exports missing");
    if (!pWIS || !pWIS2 || !pRoStack || !pRoTeb) return;

    USHORT mach = (sizeof(void *) == 8) ? 0x8664u : 0x014Cu;
    UINT32 len = 99;
    UINT_PTR addr = 99;
    uint64_t addr64 = 99;

    HRESULT hr = pWIS((UINT_PTR)0x1234, mach, (PINSPECT_CB)nx_page, NULL, &len, &addr);
    CHECK(hr == E_INVALIDARG && len == 0 && addr == 0,
          "WindowsInspectString(NX) hr=0x%08lx len=%u", (unsigned long)hr, (unsigned)len);

    len = 99; addr64 = 99;
    hr = pWIS2(0x1234, mach, (PINSPECT_CB2)nx_page, NULL, &len, &addr64);
    CHECK(hr == E_INVALIDARG && len == 0 && addr64 == 0,
          "WindowsInspectString2(NX) hr=0x%08lx len=%u", (unsigned long)hr, (unsigned)len);

    UINT32 fc = 99; UINT_PTR bt = 99;
    hr = pRoStack((UINT_PTR)0x1234, mach, (PINSPECT_CB)nx_page, NULL, &fc, &bt);
    CHECK(hr == E_INVALIDARG && fc == 0 && bt == 0,
          "RoInspectCapturedStackBackTrace(NX) hr=0x%08lx", (unsigned long)hr);

    UINT_PTR ei = 99;
    hr = pRoTeb((UINT_PTR)0x1234, mach, (PINSPECT_CB)nx_page, NULL, &ei);
    CHECK(hr == E_INVALIDARG && ei == 0,
          "RoInspectThreadErrorInfo(NX) hr=0x%08lx", (unsigned long)hr);

    /* Positive sanity: valid executable callbacks still work */
    len = 0; addr = 0;
    hr = pWIS((UINT_PTR)0x1234, mach, good_inspect_cb, NULL, &len, &addr);
    CHECK(hr == S_OK && len == 5 && addr == (UINT_PTR)0x12345678u,
          "WindowsInspectString(valid) hr=0x%08lx len=%u", (unsigned long)hr, (unsigned)len);

    len = 0; addr64 = 0;
    hr = pWIS2(0x1234, mach, good_inspect_cb2, NULL, &len, &addr64);
    CHECK(hr == S_OK && len == 5 && addr64 == 0x12345678ull,
          "WindowsInspectString2(valid) hr=0x%08lx len=%u", (unsigned long)hr, (unsigned)len);
}

/* ---------------- 2. LT-C2-07: shcore_ext.cpp ---------------- */

typedef BOOL (WINAPI *fn_SHCreateThreadWithHandle)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);

static volatile LONG g_sh_sync_ran = 0;
static volatile LONG g_sh_proc_ran = 0;

static DWORD WINAPI sh_valid_sync(void *p)
{
    (void)p;
    InterlockedIncrement(&g_sh_sync_ran);
    return 0;
}

static DWORD WINAPI sh_valid_proc(void *p)
{
    (void)p;
    InterlockedIncrement(&g_sh_proc_ran);
    return 42;
}

static void test_shcore_nx_callbacks(void *nx_page)
{
    HMODULE mod = LoadLibraryA("shcore.dll");
    CHECK(mod != NULL, "LoadLibrary(shcore.dll) failed");
    if (!mod) return;
    fn_SHCreateThreadWithHandle pSHC =
        (fn_SHCreateThreadWithHandle)GetProcAddress(mod, "SHCreateThreadWithHandle");
    CHECK(pSHC != NULL, "SHCreateThreadWithHandle missing");
    if (!pSHC) return;

    HANDLE h = (HANDLE)(uintptr_t)0xdead;
    BOOL ok = pSHC((LPTHREAD_START_ROUTINE)nx_page, NULL, 0, NULL, &h);
    CHECK(!ok && h == NULL, "SHCreateThreadWithHandle(NX proc) ok=%d h=%p", ok, h);

    ok = pSHC((LPTHREAD_START_ROUTINE)nx_page, NULL, 0x1 /* CTF_INSIST */, NULL, &h);
    CHECK(!ok && h == NULL, "SHCreateThreadWithHandle(NX proc, CTF_INSIST) ok=%d", ok);

    g_sh_proc_ran = 0;
    h = (HANDLE)(uintptr_t)0xdead;
    ok = pSHC(sh_valid_proc, NULL, 0, (LPTHREAD_START_ROUTINE)nx_page, &h);
    CHECK(!ok && h == NULL && g_sh_proc_ran == 0,
          "SHCreateThreadWithHandle(NX sync) ok=%d ran=%ld", ok, (long)g_sh_proc_ran);

    /* Positive sanity: valid proc + sync */
    g_sh_sync_ran = 0;
    g_sh_proc_ran = 0;
    h = NULL;
    ok = pSHC(sh_valid_proc, NULL, 0, sh_valid_sync, &h);
    CHECK(ok && h != NULL && g_sh_sync_ran == 1,
          "SHCreateThreadWithHandle(valid) ok=%d h=%p sync=%ld", ok, h, (long)g_sh_sync_ran);
    if (h) {
        DWORD w = WaitForSingleObject(h, 3000);
        DWORD ec = 0;
        GetExitCodeThread(h, &ec);
        CloseHandle(h);
        CHECK(w == WAIT_OBJECT_0 && ec == 42 && g_sh_proc_ran == 1,
              "SHCreateThreadWithHandle(valid) wait=%lu ec=%lu proc=%ld", w, ec, (long)g_sh_proc_ran);
    }
}

/* ---------------- 3. LT-C1-12: ole32_ole1.cpp ---------------- */

struct test_olestream;
typedef struct {
    DWORD (WINAPI *Get)(struct test_olestream *, void *, DWORD);
    DWORD (WINAPI *Put)(struct test_olestream *, const void *, DWORD);
} test_olestream_vtbl;
typedef struct test_olestream {
    test_olestream_vtbl *lpstbl;
} test_olestream;

typedef HRESULT (WINAPI *fn_OleConvertOLESTREAMToIStorageEx)(
    void *, IStorage *, WORD *, LONG *, LONG *, DWORD *, STGMEDIUM *);

typedef struct {
    volatile LONG stop;
    volatile LONG active;
    volatile LONG in_step;
    test_olestream *os;
    test_olestream_vtbl *good_vtbl;
    test_olestream_vtbl *bad_vtbl;
    void *nx_page;
} ole1_race_ctx;

typedef struct {
    test_olestream base;
    DWORD call_idx;
    DWORD swap_at_call;
    void *nx_page;
    ole1_race_ctx *rctx;
} test_olestream_ex;

/* Serve 6 zero DWORDs so ole32_ext!OleConvertOLESTREAMToIStorage finishes S_OK,
 * then serve presentation fields ("DIB", w=1, h=1, n=16) so ole32_ole1!os_get runs many calls. */
static DWORD WINAPI ole1_get_stream(test_olestream *os, void *p, DWORD n)
{
    test_olestream_ex *ex = (test_olestream_ex *)os;
    DWORD idx = ex->call_idx++;
    if (idx == 5 && ex->rctx) {
        /* Hand off to racer for ole32_ole1!os_get presentation reads */
        InterlockedExchange(&ex->rctx->active, 1);
    }
    if (ex->swap_at_call && idx == ex->swap_at_call) {
        ex->base.lpstbl->Get = (DWORD (WINAPI *)(test_olestream *, void *, DWORD))ex->nx_page;
    }
    if (idx < 6) {
        memset(p, 0, n);
        return n;
    }
    /* Presentation header in ole32_ole1.cpp: ver=0x501, format_id=5, cls="DIB", w=1, h=1, n=16, 16B data */
    if (idx == 6 && n == 4) { DWORD v = 0x0501u; memcpy(p, &v, 4); return 4; }
    if (idx == 7 && n == 4) { DWORD v = 5u; memcpy(p, &v, 4); return 4; }
    if (idx == 8 && n == 4) { DWORD v = 4u; memcpy(p, &v, 4); return 4; }
    if (idx == 9 && n == 4) { memcpy(p, "DIB", 4); return 4; }
    if (idx == 10 && n == 4) { DWORD v = 1u; memcpy(p, &v, 4); return 4; }
    if (idx == 11 && n == 4) { DWORD v = 1u; memcpy(p, &v, 4); return 4; }
    if (idx == 12 && n == 4) { DWORD v = 16u; memcpy(p, &v, 4); return 4; }
    if (idx == 13 && n == 16) { memset(p, 0x5A, 16); return 16; }
    return 0;
}

static DWORD WINAPI ole1_racer(void *arg)
{
    ole1_race_ctx *c = (ole1_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&c->active, 0, 0)) continue;
        InterlockedExchange(&c->in_step, 1);
        if (InterlockedCompareExchange(&c->active, 0, 0)) {
            switch (k++ & 3u) {
            case 0: c->os->lpstbl = c->good_vtbl; c->good_vtbl->Get = ole1_get_stream; break;
            case 1: c->os->lpstbl = c->bad_vtbl; break;
            case 2: c->os->lpstbl = NULL; break;
            case 3: c->good_vtbl->Get = (DWORD (WINAPI *)(test_olestream *, void *, DWORD))c->nx_page; break;
            }
        }
        InterlockedExchange(&c->in_step, 0);
    }
    return 0;
}

static void test_ole1_toctou(void *nx_page)
{
    HMODULE mod = LoadLibraryA("ole32.dll");
    CHECK(mod != NULL, "LoadLibrary(ole32.dll) failed");
    if (!mod) return;
    fn_OleConvertOLESTREAMToIStorageEx pConv =
        (fn_OleConvertOLESTREAMToIStorageEx)GetProcAddress(mod, "OleConvertOLESTREAMToIStorageEx");
    CHECK(pConv != NULL, "OleConvertOLESTREAMToIStorageEx missing");
    if (!pConv) return;

    ILockBytes *ilb = NULL;
    IStorage *stg = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &ilb);
    CHECK(SUCCEEDED(hr) && ilb != NULL, "CreateILockBytesOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ilb) {
        hr = StgCreateDocfileOnILockBytes(ilb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
    }
    if (!stg) { if (ilb) ILockBytes_Release(ilb); return; }

    test_olestream_vtbl bad_vtbl = { (DWORD (WINAPI *)(test_olestream *, void *, DWORD))nx_page, NULL };
    test_olestream_vtbl good_vtbl = { ole1_get_stream, NULL };
    test_olestream_ex os;
    memset(&os, 0, sizeof(os));
    os.base.lpstbl = &bad_vtbl;

    WORD cf = 0; LONG w = 0, h = 0; DWORD sz = 0;
    STGMEDIUM med;
    memset(&med, 0, sizeof(med));

    /* Deterministic NX Get rejection at entry */
    hr = pConv(&os.base, stg, &cf, &w, &h, &sz, &med);
    CHECK(hr == E_INVALIDARG, "OleConvertOLESTREAMToIStorageEx(NX entry) hr=0x%08lx", (unsigned long)hr);

    /* Deterministic valid presentation read + mid-stream NX swap inside ole32_ole1!os_get */
    os.base.lpstbl = &good_vtbl;
    os.call_idx = 0;
    os.swap_at_call = 0;
    memset(&med, 0, sizeof(med));
    hr = pConv(&os.base, stg, &cf, &w, &h, &sz, &med);
    CHECK(hr == S_OK && cf == 8 && sz == 16 && med.tymed == TYMED_HGLOBAL,
          "OleConvertOLESTREAMToIStorageEx(valid pres) hr=0x%08lx cf=%u sz=%lu", (unsigned long)hr, cf, sz);
    if (med.tymed == TYMED_HGLOBAL && med.hGlobal) GlobalFree(med.hGlobal);

    os.call_idx = 0;
    os.swap_at_call = 7; /* swap Get -> nx_page during presentation header read */
    os.nx_page = nx_page;
    good_vtbl.Get = ole1_get_stream;
    memset(&med, 0, sizeof(med));
    hr = pConv(&os.base, stg, &cf, &w, &h, &sz, &med);
    CHECK(hr == (HRESULT)0x800401C0u, "OleConvertOLESTREAMToIStorageEx(mid-stream NX) hr=0x%08lx", (unsigned long)hr);
    good_vtbl.Get = ole1_get_stream;

    /* Concurrent lpstbl / Get TOCTOU race during ole32_ole1!os_get presentation reads */
    ole1_race_ctx ctx = { 0, 0, 0, &os.base, &good_vtbl, &bad_vtbl, nx_page };
    os.swap_at_call = 0;
    os.rctx = &ctx;
    HANDLE th = CreateThread(NULL, 0, ole1_racer, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread(ole1_racer) failed");
    if (th) {
        DWORD t0 = GetTickCount();
        int iters = 0;
        while (GetTickCount() - t0 < 50 || iters < 200) {
            InterlockedExchange(&ctx.active, 0);
            while (InterlockedCompareExchange(&ctx.in_step, 0, 0)) Sleep(0);
            good_vtbl.Get = ole1_get_stream;
            os.base.lpstbl = &good_vtbl;
            os.call_idx = 0;
            memset(&med, 0, sizeof(med));
            hr = pConv(&os.base, stg, &cf, &w, &h, &sz, &med);
            if (hr == S_OK && med.tymed == TYMED_HGLOBAL && med.hGlobal) GlobalFree(med.hGlobal);
            iters++;
        }
        InterlockedExchange(&ctx.active, 0);
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(iters >= 200, "ole1 race iterations=%d", iters);
    }

    IStorage_Release(stg);
    ILockBytes_Release(ilb);
}

/* ---------------- 4. LT-C1-09: dhcpcsvc.cpp ---------------- */

typedef struct {
    BYTE *ClientUID;
    DWORD ClientUIDLength;
} test_mcast_uid;

typedef struct {
    BYTE prefix[16];
    DWORD prefixLength;
    DWORD preferredLifeTime;
    DWORD validLifeTime;
    DWORD status;
} test_v6_prefix;
_Static_assert(sizeof(test_v6_prefix) == 32, "DHCPV6Prefix size");

typedef struct {
    DWORD nPrefixes;
    test_v6_prefix *prefixArray;
    DWORD iaid;
    int64_t T1;
    int64_t T2;
    int64_t MaxLeaseExpirationTime;
    int64_t LastRenewalTime;
    DWORD status;
    BYTE *ServerId;
    DWORD ServerIdLen;
} test_v6_lease;
_Static_assert(sizeof(test_v6_lease) == (sizeof(void *) == 8 ? 80 : 64), "DHCPV6PrefixLeaseInformation size");

typedef DWORD (WINAPI *fn_McastGenUID)(test_mcast_uid *);
typedef DWORD (WINAPI *fn_Dhcpv6RequestPrefix)(WCHAR *, void *, test_v6_lease *, DWORD *, DWORD);
typedef DWORD (WINAPI *fn_Dhcpv6RenewPrefix)(WCHAR *, void *, test_v6_lease *, DWORD *, DWORD, DWORD);

typedef struct {
    volatile LONG stop;
    test_mcast_uid *uid;
    BYTE *good_buf;
} mcast_race_ctx;

static DWORD WINAPI mcast_racer(void *arg)
{
    mcast_race_ctx *c = (mcast_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if ((k++ & 1u) == 0) {
            c->uid->ClientUID = c->good_buf;
            c->uid->ClientUIDLength = 17;
        } else {
            c->uid->ClientUID = (BYTE *)(uintptr_t)0x1000u;
            c->uid->ClientUIDLength = 17;
        }
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    test_v6_lease *lease;
    test_v6_prefix *edge_arr;
} dhcpv6_race_ctx;

static DWORD WINAPI dhcpv6_racer(void *arg)
{
    dhcpv6_race_ctx *c = (dhcpv6_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        switch (k++ & 3u) {
        case 0: c->lease->nPrefixes = 1; c->lease->prefixArray = c->edge_arr; break;
        case 1: c->lease->nPrefixes = 64; break;
        case 2: c->lease->prefixArray = (test_v6_prefix *)(uintptr_t)0x1000u; break;
        case 3: c->lease->nPrefixes = 1; c->lease->prefixArray = c->edge_arr; break;
        }
    }
    return 0;
}

static void find_live_adapter_w(WCHAR *out, size_t cap)
{
    out[0] = 0;
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    if (iph) {
        typedef ULONG (WINAPI *fn_GAA)(ULONG, ULONG, void *, IP_ADAPTER_ADDRESSES *, ULONG *);
        fn_GAA pGAA = (fn_GAA)GetProcAddress(iph, "GetAdaptersAddresses");
        if (pGAA) {
            ULONG sz = 16384;
            IP_ADAPTER_ADDRESSES *buf = (IP_ADAPTER_ADDRESSES *)HeapAlloc(GetProcessHeap(), 0, sz);
            if (buf && pGAA(AF_UNSPEC, 0, NULL, buf, &sz) == ERROR_SUCCESS && buf->AdapterName) {
                MultiByteToWideChar(CP_UTF8, 0, buf->AdapterName, -1, out, (int)cap);
            }
            if (buf) HeapFree(GetProcessHeap(), 0, buf);
        }
    }
    if (!out[0]) lstrcpynW(out, L"lo", (int)cap);
}

static void test_dhcpcsvc_toctou(void)
{
    HMODULE m4 = LoadLibraryA("dhcpcsvc.dll");
    HMODULE m6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(m4 != NULL && m6 != NULL, "LoadLibrary dhcpcsvc/dhcpcsvc6 failed");
    if (!m4 || !m6) return;

    fn_McastGenUID pMcast = (fn_McastGenUID)GetProcAddress(m4, "McastGenUID");
    fn_Dhcpv6RequestPrefix pReq = (fn_Dhcpv6RequestPrefix)GetProcAddress(m6, "Dhcpv6RequestPrefix");
    fn_Dhcpv6RenewPrefix pRen = (fn_Dhcpv6RenewPrefix)GetProcAddress(m6, "Dhcpv6RenewPrefix");
    CHECK(pMcast && pReq && pRen, "dhcpcsvc exports missing");
    if (!pMcast || !pReq || !pRen) return;

    /* 4a. McastGenUID functional + TOCTOU */
    BYTE uid_buf[32];
    test_mcast_uid uid = { uid_buf, 17 };
    DWORD r = pMcast(&uid);
    CHECK(r == 0 && uid.ClientUIDLength == 17, "McastGenUID(valid) r=%lu len=%lu", r, uid.ClientUIDLength);

    mcast_race_ctx mctx = { 0, &uid, uid_buf };
    HANDLE th = CreateThread(NULL, 0, mcast_racer, &mctx, 0, NULL);
    CHECK(th != NULL, "CreateThread(mcast_racer) failed");
    if (th) {
        DWORD t0 = GetTickCount();
        int iters = 0;
        while (GetTickCount() - t0 < 50 || iters < 300) {
            (void)pMcast(&uid);
            iters++;
        }
        InterlockedExchange(&mctx.stop, 1);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(iters >= 300, "McastGenUID race iters=%d", iters);
    }

    /* 4b. Dhcpv6RequestPrefix + Dhcpv6RenewPrefix guard-page TOCTOU */
    BYTE *pair = alloc_guard_pair();
    CHECK(pair != NULL, "alloc_guard_pair failed");
    if (!pair) return;

    /* Exactly 1 DHCPV6Prefix (32B) right before PAGE_NOACCESS -> k>=1 faults! */
    test_v6_prefix *edge = (test_v6_prefix *)(pair + 4096 - sizeof(test_v6_prefix));
    memset(edge, 0, sizeof(*edge));
    WCHAR adapter[128];
    find_live_adapter_w(adapter, 128);

    test_v6_lease lease;
    memset(&lease, 0, sizeof(lease));
    lease.nPrefixes = 1;
    lease.prefixArray = edge;
    lease.iaid = 0x1440u;
    DWORD ttw = 0;
    r = pReq(adapter, NULL, &lease, &ttw, 0);
    CHECK(r == 0 && edge->validLifeTime == 7200, "Dhcpv6RequestPrefix(valid, %ls) r=%lu", adapter, r);

    dhcpv6_race_ctx dctx = { 0, &lease, edge };
    th = CreateThread(NULL, 0, dhcpv6_racer, &dctx, 0, NULL);
    CHECK(th != NULL, "CreateThread(dhcpv6_racer) failed");
    if (th) {
        DWORD t0 = GetTickCount();
        int iters = 0;
        while (GetTickCount() - t0 < 60 || iters < 100) {
            (void)pReq(adapter, NULL, &lease, &ttw, 0);
            (void)pRen(adapter, NULL, &lease, &ttw, 0, 0);
            iters++;
        }
        InterlockedExchange(&dctx.stop, 1);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(iters >= 100, "Dhcpv6 race iters=%d", iters);
    }

    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ---------------- 5. LT-C1-10: listview.cpp, shell_ext.cpp, shell_fileop.cpp ---------------- */

typedef struct {
    volatile LONG stop;
    HDLAYOUT *hdl;
    RECT *good_rc;
    WINDOWPOS *good_wp;
} hdm_race_ctx;

static DWORD WINAPI hdm_racer(void *arg)
{
    hdm_race_ctx *c = (hdm_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if ((k++ & 1u) == 0) {
            c->hdl->prc = c->good_rc;
            c->hdl->pwpos = c->good_wp;
        } else {
            c->hdl->prc = (RECT *)(uintptr_t)0x1000u;
            c->hdl->pwpos = (WINDOWPOS *)(uintptr_t)0x1000u;
        }
    }
    return 0;
}

typedef struct {
    DWORD cbSize;
    DWORD dwFlags;
    const RECT *prcExclude;
    const BLENDFUNCTION *pBlendFunction;
} test_bp_params;

typedef struct {
    volatile LONG stop;
    test_bp_params *pp;
    RECT *rc;
    const RECT *good_exc;
    const BLENDFUNCTION *good_bf;
} bp_race_ctx;

static DWORD WINAPI bp_racer(void *arg)
{
    bp_race_ctx *c = (bp_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if ((k++ & 1u) == 0) {
            c->pp->prcExclude = c->good_exc;
            c->pp->pBlendFunction = c->good_bf;
            c->pp->dwFlags = 1;
        } else {
            c->pp->prcExclude = (const RECT *)(uintptr_t)0x1000u;
            c->pp->pBlendFunction = (const BLENDFUNCTION *)(uintptr_t)0x1000u;
            c->pp->dwFlags = 0;
        }
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    SHFILEOPSTRUCTA *op;
    const char *good_from;
} fileop_race_ctx;

static DWORD WINAPI fileop_racer(void *arg)
{
    fileop_race_ctx *c = (fileop_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if ((k++ & 1u) == 0) {
            c->op->pFrom = c->good_from;
            c->op->fFlags = FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMATION;
        } else {
            c->op->pFrom = (const char *)(uintptr_t)0x1000u;
            c->op->fFlags = FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMATION | FOF_WANTMAPPINGHANDLE;
        }
    }
    return 0;
}

static void test_ui_shell_toctou(void)
{
    /* 5a. listview.cpp: HDM_LAYOUT */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    if (cc) {
        typedef BOOL (WINAPI *fn_ICCE)(const INITCOMMONCONTROLSEX *);
        fn_ICCE pICCE = (fn_ICCE)GetProcAddress(cc, "InitCommonControlsEx");
        if (pICCE) {
            INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
            pICCE(&icc);
        }
    }
    HWND hdr = CreateWindowExW(0, L"SysHeader32", L"", 0, 0, 0, 200, 30, NULL, NULL, NULL, NULL);
    CHECK(hdr != NULL, "CreateWindowExW(SysHeader32) failed (%lu)", GetLastError());
    if (hdr) {
        RECT rc = { 0, 0, 200, 100 };
        WINDOWPOS wp;
        memset(&wp, 0, sizeof(wp));
        HDLAYOUT hdl = { &rc, &wp };
        LRESULT res = SendMessageW(hdr, HDM_LAYOUT, 0, (LPARAM)&hdl);
        CHECK(res != 0 && wp.cx == 200 && rc.top > 0, "HDM_LAYOUT(valid) res=%ld cx=%d top=%ld",
              (long)res, wp.cx, rc.top);

        hdm_race_ctx ctx = { 0, &hdl, &rc, &wp };
        HANDLE th = CreateThread(NULL, 0, hdm_racer, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread(hdm_racer) failed");
        if (th) {
            DWORD t0 = GetTickCount();
            int iters = 0;
            while (GetTickCount() - t0 < 50 || iters < 300) {
                rc.left = 0; rc.top = 0; rc.right = 200; rc.bottom = 100;
                SendMessageW(hdr, HDM_LAYOUT, 0, (LPARAM)&hdl);
                iters++;
            }
            InterlockedExchange(&ctx.stop, 1);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            CHECK(iters >= 300, "HDM_LAYOUT race iters=%d", iters);
        }
        DestroyWindow(hdr);
    }

    /* 5b. shell_ext.cpp: BeginBufferedPaint */
    HMODULE uxt = LoadLibraryA("uxtheme.dll");
    CHECK(uxt != NULL, "LoadLibrary(uxtheme.dll) failed");
    if (uxt) {
        typedef HRESULT (WINAPI *fn_BPInit)(void);
        typedef HANDLE (WINAPI *fn_BeginBP)(HDC, const RECT *, int, const test_bp_params *, HDC *);
        typedef HRESULT (WINAPI *fn_EndBP)(HANDLE, BOOL);
        fn_BPInit pInit = (fn_BPInit)GetProcAddress(uxt, "BufferedPaintInit");
        fn_BeginBP pBegin = (fn_BeginBP)GetProcAddress(uxt, "BeginBufferedPaint");
        fn_EndBP pEnd = (fn_EndBP)GetProcAddress(uxt, "EndBufferedPaint");
        CHECK(pInit && pBegin && pEnd, "uxtheme BufferedPaint exports missing");
        if (pInit && pBegin && pEnd) {
            pInit();
            HDC dc = CreateCompatibleDC(NULL);
            HBITMAP bmp = CreateCompatibleBitmap(dc, 16, 16);
            HGDIOBJ old = SelectObject(dc, bmp);
            RECT rc = { 0, 0, 16, 16 };
            RECT exc = { 2, 2, 6, 6 };
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 200, AC_SRC_ALPHA };
            test_bp_params pp = { sizeof(pp), 1, &exc, &bf };
            HDC out = NULL;
            HANDLE hb = pBegin(dc, &rc, 0, &pp, &out);
            CHECK(hb != NULL && out != NULL, "BeginBufferedPaint(valid) hb=%p out=%p", hb, out);
            if (hb) pEnd(hb, FALSE);

            bp_race_ctx bctx = { 0, &pp, &rc, &exc, &bf };
            HANDLE th = CreateThread(NULL, 0, bp_racer, &bctx, 0, NULL);
            CHECK(th != NULL, "CreateThread(bp_racer) failed");
            if (th) {
                DWORD t0 = GetTickCount();
                int iters = 0;
                while (GetTickCount() - t0 < 50 || iters < 100) {
                    out = NULL;
                    hb = pBegin(dc, &rc, 0, &pp, &out);
                    if (hb) pEnd(hb, FALSE);
                    iters++;
                }
                InterlockedExchange(&bctx.stop, 1);
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
                CHECK(iters >= 100, "BeginBufferedPaint race iters=%d", iters);
            }
            SelectObject(dc, old);
            DeleteObject(bmp);
            DeleteDC(dc);
        }
    }

    /* 5c. shell_fileop.cpp: SHFileOperationA */
    static const char kNoFile[] = "C:\\__titania_no_such_1440_toctou__\0";
    SHFILEOPSTRUCTA op;
    memset(&op, 0, sizeof(op));
    op.wFunc = FO_DELETE;
    op.pFrom = kNoFile;
    op.fFlags = FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMATION;
    int r = SHFileOperationA(&op);
    CHECK(r != 0, "SHFileOperationA(nonexistent) r=%d", r);

    fileop_race_ctx fctx = { 0, &op, kNoFile };
    HANDLE th = CreateThread(NULL, 0, fileop_racer, &fctx, 0, NULL);
    CHECK(th != NULL, "CreateThread(fileop_racer) failed");
    if (th) {
        DWORD t0 = GetTickCount();
        int iters = 0;
        while (GetTickCount() - t0 < 50 || iters < 100) {
            (void)SHFileOperationA(&op);
            iters++;
        }
        InterlockedExchange(&fctx.stop, 1);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(iters >= 100, "SHFileOperationA race iters=%d", iters);
    }
}

/* ---------------- 6. LT-C1-11: dnsapi.cpp, rpcrt4_ext.cpp, dshow_base.cpp ---------------- */

typedef struct {
    void *pNext;
    WORD BufferLength;
    WORD MessageLength;
    DWORD fTcp;
    DWORD fSwapped;
    int Socket;
    BYTE RemoteAddr[32];
    BYTE MessageHead[12];
    BYTE MessageBody[512];
} test_dns_msgbuf;

typedef struct {
    volatile LONG stop;
    test_dns_msgbuf *m;
} dns_race_ctx;

static DWORD WINAPI dns_racer(void *arg)
{
    dns_race_ctx *c = (dns_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->m->MessageLength = (k++ & 1u) ? 4096u : 12u;
    }
    return 0;
}

typedef struct {
    ULONG tower_length;
    uint8_t tower_octet_string[1];
} test_twr;

typedef struct {
    volatile LONG stop;
    test_twr *t;
} twr_race_ctx;

static DWORD WINAPI twr_racer(void *arg)
{
    twr_race_ctx *c = (twr_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->t->tower_length = (k++ & 1u) ? 65536u : 12u;
    }
    return 0;
}

/* Minimal DirectShow types for VideoRenderer IPin::QueryAccept -> mt_bih */
typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} test_am_media_type;

typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} test_videoinfoheader;

typedef struct {
    volatile LONG stop;
    test_am_media_type *mt;
    BYTE *good_fmt;
} ds_race_ctx;

static DWORD WINAPI ds_racer(void *arg)
{
    ds_race_ctx *c = (ds_race_ctx *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if ((k++ & 1u) == 0) {
            c->mt->pbFormat = c->good_fmt;
            c->mt->cbFormat = sizeof(test_videoinfoheader);
        } else {
            c->mt->pbFormat = (BYTE *)(uintptr_t)0x1000u;
            c->mt->cbFormat = 0;
        }
    }
    return 0;
}

static void test_dns_rpc_dshow_toctou(void)
{
    /* 6a. dnsapi.cpp: Dns_ExtractRecordsFromMessage */
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "LoadLibrary(dnsapi.dll) failed");
    if (dns) {
        typedef DWORD (WINAPI *fn_Extract)(test_dns_msgbuf *, DWORD, void **);
        typedef void (WINAPI *fn_Free)(void *, int);
        fn_Extract pExt = (fn_Extract)GetProcAddress(dns, "Dns_ExtractRecordsFromMessage");
        fn_Free pFree = (fn_Free)GetProcAddress(dns, "DnsRecordListFree");
        CHECK(pExt != NULL, "Dns_ExtractRecordsFromMessage missing");
        if (pExt) {
            BYTE *pair = alloc_guard_pair();
            CHECK(pair != NULL, "alloc_guard_pair(dns) failed");
            if (pair) {
                /* Place MessageBody right at the PAGE_NOACCESS boundary: only 12B MessageHead valid */
                size_t hdr_off = offsetof(test_dns_msgbuf, MessageBody);
                test_dns_msgbuf *m = (test_dns_msgbuf *)(pair + 4096 - hdr_off);
                memset(m, 0, hdr_off);
                m->BufferLength = 12;
                m->MessageLength = 12;
                void *rec = NULL;
                (void)pExt(m, 1, &rec);
                if (rec && pFree) pFree(rec, 1);

                dns_race_ctx dctx = { 0, m };
                HANDLE th = CreateThread(NULL, 0, dns_racer, &dctx, 0, NULL);
                CHECK(th != NULL, "CreateThread(dns_racer) failed");
                if (th) {
                    DWORD t0 = GetTickCount();
                    int iters = 0;
                    while (GetTickCount() - t0 < 50 || iters < 300) {
                        rec = NULL;
                        (void)pExt(m, 1, &rec);
                        if (rec && pFree) pFree(rec, 1);
                        iters++;
                    }
                    InterlockedExchange(&dctx.stop, 1);
                    WaitForSingleObject(th, 3000);
                    CloseHandle(th);
                    CHECK(iters >= 300, "Dns_ExtractRecordsFromMessage race iters=%d", iters);
                }
                VirtualFree(pair, 0, MEM_RELEASE);
            }
        }
    }

    /* 6b. rpcrt4_ext.cpp: TowerExplode */
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4.dll) failed");
    if (rpc) {
        typedef LONG (WINAPI *fn_TowerExplode)(const test_twr *, void *, void *, char **, char **, char **);
        fn_TowerExplode pTE = (fn_TowerExplode)GetProcAddress(rpc, "TowerExplode");
        CHECK(pTE != NULL, "TowerExplode missing");
        if (pTE) {
            BYTE *pair = alloc_guard_pair();
            CHECK(pair != NULL, "alloc_guard_pair(rpc) failed");
            if (pair) {
                /* Place TWR so only 16 bytes (4B length + 12B payload) sit before PAGE_NOACCESS */
                test_twr *t = (test_twr *)(pair + 4096 - 16);
                memset(t, 0, 16);
                t->tower_length = 12;
                /* Set floors=4 so TowerExplode parses past header if length grows */
                t->tower_octet_string[0] = 4;
                t->tower_octet_string[1] = 0;
                char *ps = NULL, *ep = NULL, *ad = NULL;
                LONG r = pTE(t, NULL, NULL, &ps, &ep, &ad);
                CHECK(r != 0, "TowerExplode(truncated) r=%ld", r);

                twr_race_ctx tctx = { 0, t };
                HANDLE th = CreateThread(NULL, 0, twr_racer, &tctx, 0, NULL);
                CHECK(th != NULL, "CreateThread(twr_racer) failed");
                if (th) {
                    DWORD t0 = GetTickCount();
                    int iters = 0;
                    while (GetTickCount() - t0 < 50 || iters < 300) {
                        (void)pTE(t, NULL, NULL, &ps, &ep, &ad);
                        iters++;
                    }
                    InterlockedExchange(&tctx.stop, 1);
                    WaitForSingleObject(th, 3000);
                    CloseHandle(th);
                    CHECK(iters >= 300, "TowerExplode race iters=%d", iters);
                }
                VirtualFree(pair, 0, MEM_RELEASE);
            }
        }
    }

    /* 6c. dshow_base.cpp: mt_bih via VideoRenderer IPin::QueryAccept */
    static const GUID CLSID_VR = { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
    static const GUID IID_IBaseFilter_ = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const GUID MEDIATYPE_Video_ = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static const GUID MEDIASUBTYPE_RGB32_ = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const GUID FORMAT_VideoInfo_ = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

    void *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VR, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, &flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(VideoRenderer) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && flt) {
        /* IBaseFilter::EnumPins is vtable slot 10; IEnumPins::Next is slot 3; IPin::QueryAccept is slot 11 */
        typedef HRESULT (WINAPI *fn_EnumPins)(void *, void **);
        typedef HRESULT (WINAPI *fn_Next)(void *, ULONG, void **, ULONG *);
        typedef HRESULT (WINAPI *fn_QueryAccept)(void *, const test_am_media_type *);
        typedef ULONG (WINAPI *fn_Release)(void *);
        void **fvt = *(void ***)flt;
        void *ep = NULL;
        hr = ((fn_EnumPins)fvt[10])(flt, &ep);
        CHECK(SUCCEEDED(hr) && ep != NULL, "IBaseFilter::EnumPins hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ep) {
            void **evt = *(void ***)ep;
            void *pin = NULL;
            ULONG got = 0;
            hr = ((fn_Next)evt[3])(ep, 1, &pin, &got);
            CHECK(hr == S_OK && pin != NULL, "IEnumPins::Next hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && pin) {
                void **pvt = *(void ***)pin;
                test_videoinfoheader vih;
                memset(&vih, 0, sizeof(vih));
                vih.AvgTimePerFrame = 333333;
                vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                vih.bmiHeader.biWidth = 64;
                vih.bmiHeader.biHeight = 64;
                vih.bmiHeader.biPlanes = 1;
                vih.bmiHeader.biBitCount = 32;

                test_am_media_type mt;
                memset(&mt, 0, sizeof(mt));
                mt.majortype = MEDIATYPE_Video_;
                mt.subtype = MEDIASUBTYPE_RGB32_;
                mt.formattype = FORMAT_VideoInfo_;
                mt.cbFormat = sizeof(vih);
                mt.pbFormat = (BYTE *)&vih;

                hr = ((fn_QueryAccept)pvt[11])(pin, &mt);
                CHECK(hr == S_OK, "IPin::QueryAccept(valid) hr=0x%08lx", (unsigned long)hr);

                ds_race_ctx dsctx = { 0, &mt, (BYTE *)&vih };
                HANDLE th = CreateThread(NULL, 0, ds_racer, &dsctx, 0, NULL);
                CHECK(th != NULL, "CreateThread(ds_racer) failed");
                if (th) {
                    DWORD t0 = GetTickCount();
                    int iters = 0;
                    while (GetTickCount() - t0 < 50 || iters < 300) {
                        (void)((fn_QueryAccept)pvt[11])(pin, &mt);
                        iters++;
                    }
                    InterlockedExchange(&dsctx.stop, 1);
                    WaitForSingleObject(th, 3000);
                    CloseHandle(th);
                    CHECK(iters >= 300, "dshow QueryAccept race iters=%d", iters);
                }
                ((fn_Release)pvt[2])(pin);
            }
            ((fn_Release)evt[2])(ep);
        }
        ((fn_Release)fvt[2])(flt);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *nx_page = alloc_nx_code_page();
    CHECK(nx_page != NULL, "alloc_nx_code_page failed");
    if (nx_page) {
        test_combase_nx_callbacks(nx_page);
        test_shcore_nx_callbacks(nx_page);
        test_ole1_toctou(nx_page);
        test_dhcpcsvc_toctou();
        test_ui_shell_toctou();
        test_dns_rpc_dshow_toctou();
        VirtualFree(nx_page, 0, MEM_RELEASE);
    }
    CoUninitialize();

    if (g_fail) {
        printf("TEST_H14_TOCTOU_1440 FAIL (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H14_TOCTOU_1440 OK (%d checks)\n", g_pass);
    return 0;
}
