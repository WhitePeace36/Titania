/*
 * Hunt 68 / Hunt 63 P3 regression test:
 * 1. coremessaging.cpp: fault-safe QueryInterface (tt_com_qi_begin / tt_com_qi_publish_ref)
 *    across all 9 COM/WinRT classes + tear-offs + activation factories, including NULL,
 *    PAGE_READONLY, PAGE_NOACCESS, page-straddling out/iid, and concurrent VirtualProtect
 *    TOCTOU stress verifying zero crashes and zero refcount leaks on publish rollback.
 * 2. ws2_32_ext.cpp: ConnectEx sendbuf read via tt_peek_copy (PAGE_READONLY succeeds and
 *    delivers payload; PAGE_NOACCESS fails with WSAEFAULT without crashing).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

static void check(int cond, const char *msg, unsigned long got, unsigned long want)
{
    if (!cond) {
        printf("FAIL: %s (got=0x%lx want=0x%lx)\n", msg, got, want);
        fflush(stdout);
        g_fail++;
    }
}

typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQOptions;

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *pfn_DllGetActivationFactory)(HSTRING_, void **);
typedef HRESULT (WINAPI *pfn_CreateDispatcherQueueController)(DQOptions, void **);
typedef HRESULT (WINAPI *pfn_CoreUICreate)(void **);
typedef HRESULT (__cdecl *pfn_CoreUICallCreateEndpointHost)(void *, ...);

static const GUID kIID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IInspectable =
    { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID kIID_IAgileObject =
    { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90 } };
static const GUID kIID_IActivationFactory =
    { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IAsyncInfo =
    { 0x00000036, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IAsyncAction =
    { 0x5A648006, 0x843A, 0x4DA9, { 0x86, 0x5B, 0x9D, 0x26, 0xE5, 0xDF, 0xAD, 0x7B } };
static const GUID kIID_IDispatcherQueue =
    { 0x603E88E4, 0xA338, 0x4FFE, { 0xA4, 0x57, 0xA5, 0xCF, 0xB9, 0xCE, 0xB8, 0x99 } };
static const GUID kIID_IDispatcherQueue2 =
    { 0xC822C647, 0x30EF, 0x506E, { 0xBD, 0x1E, 0xA6, 0x47, 0xAE, 0x66, 0x75, 0xFF } };
static const GUID kIID_IDispatcherQueueController =
    { 0x22F34E66, 0x50DB, 0x4E36, { 0xA9, 0x8D, 0x61, 0xC0, 0x1B, 0x38, 0x4D, 0x20 } };
static const GUID kIID_IDispatcherQueueTimer =
    { 0x5FEABB1D, 0xA31C, 0x4727, { 0xB1, 0xAC, 0x37, 0x45, 0x46, 0x49, 0xD5, 0x6A } };
static const GUID kIID_IDispatcherQueueStatics =
    { 0xA96D83D7, 0x9371, 0x4517, { 0x92, 0x45, 0xD0, 0x82, 0x4A, 0xC1, 0x2C, 0x74 } };
static const GUID kIID_IDispatcherQueueControllerStatics =
    { 0x0A6C98E0, 0x5198, 0x49A2, { 0xA3, 0x13, 0x3F, 0x70, 0xD1, 0xF1, 0x3C, 0x27 } };
static const GUID kIID_IDeferral =
    { 0xD6269732, 0x3B7F, 0x46A7, { 0xB4, 0x0B, 0x4F, 0xDC, 0xA2, 0xA2, 0xC6, 0x93 } };
static const GUID kIID_IClosable =
    { 0x30D5A829, 0x7FA4, 0x4026, { 0x83, 0xBB, 0xD7, 0x5B, 0xAE, 0x4E, 0xA9, 0x9E } };
static const GUID kIID_Bogus =
    { 0x12345678, 0x9ABC, 0xDEF0, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

typedef HRESULT (WINAPI *pfn_QI)(void *, const GUID *, void **);
typedef ULONG (WINAPI *pfn_AddRef)(void *);
typedef ULONG (WINAPI *pfn_Release)(void *);
typedef HRESULT (WINAPI *pfn_GetDQ)(void *, void **);
typedef HRESULT (WINAPI *pfn_ShutdownAsync)(void *, void **);
typedef HRESULT (WINAPI *pfn_CreateTimer)(void *, void **);
typedef HRESULT (WINAPI *pfn_AddShutdownStarting)(void *, void *, int64_t *);
typedef HRESULT (WINAPI *pfn_GetDeferral)(void *, void **);
typedef HRESULT (WINAPI *pfn_Complete)(void *);

static HRESULT com_qi(void *obj, const GUID *iid, void **out)
{
    void **vtbl = *(void ***)obj;
    return ((pfn_QI)vtbl[0])(obj, iid, out);
}

static ULONG com_addref(void *obj)
{
    void **vtbl = *(void ***)obj;
    return ((pfn_AddRef)vtbl[1])(obj);
}

static ULONG com_release(void *obj)
{
    void **vtbl = *(void ***)obj;
    return ((pfn_Release)vtbl[2])(obj);
}

typedef struct {
    void **vtbl;
    LONG refs;
} ShutdownHandler;

static HANDLE g_def_evt = NULL;
static void *g_deferral = NULL;

static HRESULT WINAPI sh_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (memcmp(iid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
                memcmp(iid, &kIID_IAgileObject, sizeof(GUID)) == 0)) {
        *out = self;
        InterlockedIncrement(&((ShutdownHandler *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI sh_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((ShutdownHandler *)self)->refs);
}

static ULONG WINAPI sh_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((ShutdownHandler *)self)->refs);
}

static HRESULT WINAPI sh_invoke(void *self, void *sender, void *args)
{
    (void)self;
    (void)sender;
    if (args) {
        void **vtbl = *(void ***)args;
        void *def = NULL;
        HRESULT hr = ((pfn_GetDeferral)vtbl[6])(args, &def);
        if (hr == S_OK && def) {
            g_deferral = def;
            SetEvent(g_def_evt);
        }
    }
    return S_OK;
}

static void *g_sh_vtbl[4] = {
    (void *)sh_qi, (void *)sh_addref, (void *)sh_release, (void *)sh_invoke
};
static ShutdownHandler g_sh = { g_sh_vtbl, 1 };

typedef struct {
    char *rw_guard;   /* 2 pages: [0] RW, [1] NOACCESS */
    char *ro_page;    /* 1 page: PAGE_READONLY */
    char *na_page;    /* 1 page: PAGE_NOACCESS */
    DWORD page_sz;
} FaultPages;

static void init_fault_pages(FaultPages *fp)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    fp->page_sz = si.dwPageSize ? si.dwPageSize : 4096;
    fp->rw_guard = (char *)VirtualAlloc(NULL, fp->page_sz * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(fp->rw_guard + fp->page_sz, fp->page_sz, PAGE_NOACCESS, &oldp);
    fp->ro_page = (char *)VirtualAlloc(NULL, fp->page_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(fp->ro_page, &kIID_IUnknown, sizeof(GUID));
    VirtualProtect(fp->ro_page, fp->page_sz, PAGE_READONLY, &oldp);
    fp->na_page = (char *)VirtualAlloc(NULL, fp->page_sz, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

static void free_fault_pages(FaultPages *fp)
{
    if (fp->rw_guard) VirtualFree(fp->rw_guard, 0, MEM_RELEASE);
    if (fp->ro_page) VirtualFree(fp->ro_page, 0, MEM_RELEASE);
    if (fp->na_page) VirtualFree(fp->na_page, 0, MEM_RELEASE);
}

static void test_qi_fault_safety(const char *tag, void *obj, const GUID *primary_iid,
                                 const GUID *tearoff_iid, const FaultPages *fp)
{
    void *p = (void *)(uintptr_t)0xDEADBEEF;
    HRESULT hr;

    /* Valid primary IID */
    hr = com_qi(obj, primary_iid, &p);
    check(hr == S_OK && p != NULL, tag, (unsigned long)hr, S_OK);
    if (hr == S_OK && p) com_release(p);

    /* Valid tear-off IID if present (and QI back through tear-off) */
    if (tearoff_iid) {
        void *tp = NULL;
        hr = com_qi(obj, tearoff_iid, &tp);
        check(hr == S_OK && tp != NULL, tag, (unsigned long)hr, S_OK);
        if (hr == S_OK && tp) {
            void *back = NULL;
            hr = com_qi(tp, primary_iid, &back);
            check(hr == S_OK && back != NULL, tag, (unsigned long)hr, S_OK);
            if (hr == S_OK && back) com_release(back);
            /* Fault-safe QI via tear-off */
            hr = com_qi(tp, (const GUID *)fp->na_page, &back);
            check(hr == E_POINTER && back == NULL, tag, (unsigned long)hr, (unsigned long)E_POINTER);
            com_release(tp);
        }
    }

    /* Unknown IID -> E_NOINTERFACE and *out == NULL */
    p = (void *)(uintptr_t)0x12345678;
    hr = com_qi(obj, &kIID_Bogus, &p);
    check(hr == E_NOINTERFACE && p == NULL, tag, (unsigned long)hr, (unsigned long)E_NOINTERFACE);

    /* out == NULL */
    hr = com_qi(obj, primary_iid, NULL);
    check(hr == E_POINTER, tag, (unsigned long)hr, (unsigned long)E_POINTER);

    /* out in PAGE_READONLY */
    hr = com_qi(obj, primary_iid, (void **)fp->ro_page);
    check(hr == E_POINTER, tag, (unsigned long)hr, (unsigned long)E_POINTER);

    /* out in PAGE_NOACCESS */
    hr = com_qi(obj, primary_iid, (void **)fp->na_page);
    check(hr == E_POINTER, tag, (unsigned long)hr, (unsigned long)E_POINTER);

    /* out straddling writable page into PAGE_NOACCESS */
    void **straddle_out = (void **)(fp->rw_guard + fp->page_sz - 1);
    hr = com_qi(obj, primary_iid, straddle_out);
    check(hr == E_POINTER, tag, (unsigned long)hr, (unsigned long)E_POINTER);

    /* iid == NULL -> E_POINTER and *out cleared */
    p = (void *)(uintptr_t)0xCAFEBABE;
    hr = com_qi(obj, NULL, &p);
    check(hr == E_POINTER && p == NULL, tag, (unsigned long)hr, (unsigned long)E_POINTER);

    /* iid in PAGE_NOACCESS -> E_POINTER and *out cleared */
    p = (void *)(uintptr_t)0xCAFEBABE;
    hr = com_qi(obj, (const GUID *)fp->na_page, &p);
    check(hr == E_POINTER && p == NULL, tag, (unsigned long)hr, (unsigned long)E_POINTER);

    /* iid straddling last 8 bytes of readable page into PAGE_NOACCESS */
    char *straddle_iid = fp->rw_guard + fp->page_sz - 8;
    memcpy(straddle_iid, primary_iid, 8);
    p = (void *)(uintptr_t)0xCAFEBABE;
    hr = com_qi(obj, (const GUID *)straddle_iid, &p);
    check(hr == E_POINTER && p == NULL, tag, (unsigned long)hr, (unsigned long)E_POINTER);
}

typedef struct {
    volatile LONG stop;
    void *out_page;
    void *iid_page;
    DWORD page_sz;
} RaceCtx;

static DWORD WINAPI protect_racer(LPVOID arg)
{
    RaceCtx *rc = (RaceCtx *)arg;
    DWORD oldp = 0;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        VirtualProtect(rc->out_page, rc->page_sz, (n & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
        VirtualProtect(rc->iid_page, rc->page_sz, (n & 2) ? PAGE_NOACCESS : PAGE_READONLY, &oldp);
        n++;
    }
    VirtualProtect(rc->out_page, rc->page_sz, PAGE_READWRITE, &oldp);
    VirtualProtect(rc->iid_page, rc->page_sz, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_qi_toctou_race(const char *tag, void *obj, const GUID *iid, int check_ref_leak)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD psz = si.dwPageSize ? si.dwPageSize : 4096;
    void *out_page = VirtualAlloc(NULL, psz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *iid_page = VirtualAlloc(NULL, psz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(iid_page, iid, sizeof(GUID));

    /* Snapshot baseline refcount via AddRef/Release */
    ULONG base_ref = com_addref(obj) - 1;
    com_release(obj);

    RaceCtx rc = { 0, out_page, iid_page, psz };
    HANDLE th = CreateThread(NULL, 0, protect_racer, &rc, 0, NULL);
    int bad_hr = 0;
    for (int i = 0; i < 1500; i++) {
        HRESULT hr = com_qi(obj, (const GUID *)iid_page, (void **)out_page);
        if (hr == S_OK) {
            void *got = *(void *volatile *)out_page;
            if (!got) bad_hr++;
            else com_release(got);
        } else if (hr != E_POINTER) {
            bad_hr++;
        }
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    check(bad_hr == 0, tag, (unsigned long)bad_hr, 0);

    if (check_ref_leak) {
        ULONG after_ref = com_addref(obj) - 1;
        com_release(obj);
        check(after_ref == base_ref, tag, after_ref, base_ref);
    }

    VirtualFree(out_page, 0, MEM_RELEASE);
    VirtualFree(iid_page, 0, MEM_RELEASE);
}

static void test_connectex_peek_copy(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    check(ws2 != NULL, "load ws2_32", (unsigned long)(uintptr_t)ws2, 1);
    if (!ws2) return;

    typedef int (WSAAPI *pfn_WSAStartup)(WORD, LPWSADATA);
    typedef int (WSAAPI *pfn_WSACleanup)(void);
    typedef int (WSAAPI *pfn_WSAGetLastError)(void);
    typedef SOCKET (WSAAPI *pfn_socket)(int, int, int);
    typedef int (WSAAPI *pfn_bind)(SOCKET, const struct sockaddr *, int);
    typedef int (WSAAPI *pfn_listen)(SOCKET, int);
    typedef SOCKET (WSAAPI *pfn_accept)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *pfn_getsockname)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *pfn_recv)(SOCKET, char *, int, int);
    typedef int (WSAAPI *pfn_closesocket)(SOCKET);
    typedef int (WSAAPI *pfn_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    typedef BOOL (WSAAPI *pfn_WSAGetOverlappedResult)(SOCKET, LPWSAOVERLAPPED, LPDWORD, BOOL, LPDWORD);

    pfn_WSAStartup fn_startup = (pfn_WSAStartup)GetProcAddress(ws2, "WSAStartup");
    pfn_WSACleanup fn_cleanup = (pfn_WSACleanup)GetProcAddress(ws2, "WSACleanup");
    pfn_WSAGetLastError fn_gle = (pfn_WSAGetLastError)GetProcAddress(ws2, "WSAGetLastError");
    pfn_socket fn_socket = (pfn_socket)GetProcAddress(ws2, "socket");
    pfn_bind fn_bind = (pfn_bind)GetProcAddress(ws2, "bind");
    pfn_listen fn_listen = (pfn_listen)GetProcAddress(ws2, "listen");
    pfn_accept fn_accept = (pfn_accept)GetProcAddress(ws2, "accept");
    pfn_getsockname fn_gsn = (pfn_getsockname)GetProcAddress(ws2, "getsockname");
    pfn_recv fn_recv = (pfn_recv)GetProcAddress(ws2, "recv");
    pfn_closesocket fn_close = (pfn_closesocket)GetProcAddress(ws2, "closesocket");
    pfn_WSAIoctl fn_ioctl = (pfn_WSAIoctl)GetProcAddress(ws2, "WSAIoctl");
    pfn_WSAGetOverlappedResult fn_gor = (pfn_WSAGetOverlappedResult)GetProcAddress(ws2, "WSAGetOverlappedResult");

    WSADATA wd;
    check(fn_startup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup", 0, 0);

    SOCKET ls = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    check(fn_bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind listener", 0, 0);
    int slen = sizeof(sa);
    check(fn_gsn(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname", 0, 0);
    check(fn_listen(ls, 4) == 0, "listen", 0, 0);

    SOCKET cs = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in ca;
    memset(&ca, 0, sizeof(ca));
    ca.sin_family = AF_INET;
    ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ca.sin_port = 0;
    check(fn_bind(cs, (struct sockaddr *)&ca, sizeof(ca)) == 0, "bind client", 0, 0);

    GUID guid_cex = WSAID_CONNECTEX;
    LPFN_CONNECTEX fn_cex = NULL;
    DWORD cb = 0;
    check(fn_ioctl(cs, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_cex, sizeof(guid_cex),
                   &fn_cex, sizeof(fn_cex), &cb, NULL, NULL) == 0 && fn_cex != NULL,
          "get ConnectEx", 0, 0);

    if (fn_cex) {
        /* 1. PAGE_NOACCESS sendbuf -> FALSE + WSAEFAULT */
        char *na = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD sent = 0;
        BOOL ok = fn_cex(cs, (struct sockaddr *)&sa, sizeof(sa), na, 16, &sent, &ov);
        int err = fn_gle();
        check(!ok && err == WSAEFAULT, "ConnectEx PAGE_NOACCESS sendbuf", (unsigned long)err, WSAEFAULT);
        VirtualFree(na, 0, MEM_RELEASE);

        /* 2. PAGE_READONLY sendbuf -> succeeds via tt_peek_copy and delivers exact payload */
        char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const char msg[] = "H63_CONNECTEX_OK";
        memcpy(ro, msg, sizeof(msg) - 1);
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

        ResetEvent(ov.hEvent);
        sent = 0;
        ok = fn_cex(cs, (struct sockaddr *)&sa, sizeof(sa), ro, (DWORD)(sizeof(msg) - 1), &sent, &ov);
        err = ok ? 0 : fn_gle();
        check(ok || err == WSA_IO_PENDING, "ConnectEx PAGE_READONLY sendbuf", (unsigned long)err, WSA_IO_PENDING);

        SOCKET as = fn_accept(ls, NULL, NULL);
        check(as != INVALID_SOCKET, "accept", (unsigned long)as, 0);
        if (!ok && err == WSA_IO_PENDING) {
            DWORD xfer = 0, fl = 0;
            check(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "ConnectEx wait", 0, 0);
            check(fn_gor(cs, &ov, &xfer, TRUE, &fl) && xfer == sizeof(msg) - 1,
                  "ConnectEx overlapped result", xfer, (unsigned long)(sizeof(msg) - 1));
        }
        char rx[32];
        memset(rx, 0, sizeof(rx));
        int got = 0;
        while (got < (int)(sizeof(msg) - 1)) {
            int n = fn_recv(as, rx + got, (int)(sizeof(msg) - 1) - got, 0);
            if (n <= 0) break;
            got += n;
        }
        check(got == (int)(sizeof(msg) - 1) && memcmp(rx, msg, sizeof(msg) - 1) == 0,
              "ConnectEx payload integrity", (unsigned long)got, (unsigned long)(sizeof(msg) - 1));

        fn_close(as);
        CloseHandle(ov.hEvent);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    fn_close(cs);
    fn_close(ls);
    fn_cleanup();
}

int main(void)
{
    FaultPages fp;
    init_fault_pages(&fp);

    HMODULE cm = LoadLibraryA("coremessaging.dll");
    HMODULE cb = LoadLibraryA("combase.dll");
    check(cm != NULL && cb != NULL, "load coremessaging/combase", 0, 0);
    if (!cm || !cb) return 1;

    pfn_WindowsCreateString fn_wcs = (pfn_WindowsCreateString)GetProcAddress(cb, "WindowsCreateString");
    pfn_WindowsDeleteString fn_wds = (pfn_WindowsDeleteString)GetProcAddress(cb, "WindowsDeleteString");
    pfn_DllGetActivationFactory fn_dgaf = (pfn_DllGetActivationFactory)GetProcAddress(cm, "DllGetActivationFactory");
    pfn_CreateDispatcherQueueController fn_cdqc =
        (pfn_CreateDispatcherQueueController)GetProcAddress(cm, "CreateDispatcherQueueController");
    pfn_CoreUICreate fn_cuic = (pfn_CoreUICreate)GetProcAddress(cm, "CoreUICreate");
    pfn_CoreUICallCreateEndpointHost fn_ep =
        (pfn_CoreUICallCreateEndpointHost)GetProcAddress(cm, "CoreUICallCreateEndpointHost");

    check(fn_wcs && fn_wds && fn_dgaf && fn_cdqc && fn_cuic && fn_ep, "resolve exports", 0, 0);

    /* 1 & 2: DispatcherQueueFactory & DispatcherQueueControllerFactory (+ Statics tear-offs) */
    HSTRING_ hs_dq = NULL, hs_dqc = NULL;
    const WCHAR w_dq[] = L"Windows.System.DispatcherQueue";
    const WCHAR w_dqc[] = L"Windows.System.DispatcherQueueController";
    fn_wcs(w_dq, (UINT32)(sizeof(w_dq) / sizeof(WCHAR) - 1), &hs_dq);
    fn_wcs(w_dqc, (UINT32)(sizeof(w_dqc) / sizeof(WCHAR) - 1), &hs_dqc);

    /* Factory bad out checks (dq_factory / dqc_factory tt_com_qi_publish) */
    check(fn_dgaf(hs_dq, NULL) == E_POINTER, "dq_factory NULL out", 0, (unsigned long)E_POINTER);
    check(fn_dgaf(hs_dq, (void **)fp.ro_page) == E_POINTER, "dq_factory RO out", 0, (unsigned long)E_POINTER);
    check(fn_dgaf(hs_dqc, (void **)fp.na_page) == E_POINTER, "dqc_factory NA out", 0, (unsigned long)E_POINTER);

    void *dq_fac = NULL, *dqc_fac = NULL;
    check(fn_dgaf(hs_dq, &dq_fac) == S_OK && dq_fac != NULL, "get dq_fac", 0, 0);
    check(fn_dgaf(hs_dqc, &dqc_fac) == S_OK && dqc_fac != NULL, "get dqc_fac", 0, 0);
    fn_wds(hs_dq);
    fn_wds(hs_dqc);

    if (dq_fac) {
        test_qi_fault_safety("DispatcherQueueFactory", dq_fac, &kIID_IActivationFactory, &kIID_IDispatcherQueueStatics, &fp);
        test_qi_toctou_race("DispatcherQueueFactory_race", dq_fac, &kIID_IDispatcherQueueStatics, 0);
        com_release(dq_fac);
    }
    if (dqc_fac) {
        test_qi_fault_safety("DispatcherQueueControllerFactory", dqc_fac, &kIID_IActivationFactory, &kIID_IDispatcherQueueControllerStatics, &fp);
        com_release(dqc_fac);
    }

    /* 3, 4, 5, 6, 7: Controller, DispatcherQueue(+DQ2), Timer, ShutdownDeferral(+Closable), ShutdownAsyncAction(+AsyncInfo) */
    g_def_evt = CreateEventA(NULL, TRUE, FALSE, NULL);
    DQOptions opts = { sizeof(DQOptions), 1 /* DEDICATED */, 1 /* ASTA */ };
    void *ctrl = NULL;
    HRESULT hr = fn_cdqc(opts, &ctrl);
    check(hr == S_OK && ctrl != NULL, "CreateDispatcherQueueController", (unsigned long)hr, S_OK);
    if (ctrl) {
        test_qi_fault_safety("DispatcherQueueControllerImpl", ctrl, &kIID_IDispatcherQueueController, NULL, &fp);

        void *dq = NULL;
        hr = ((pfn_GetDQ)(*(void ***)ctrl)[6])(ctrl, &dq);
        check(hr == S_OK && dq != NULL, "get_DispatcherQueue", (unsigned long)hr, S_OK);
        if (dq) {
            test_qi_fault_safety("DispatcherQueueImpl", dq, &kIID_IDispatcherQueue, &kIID_IDispatcherQueue2, &fp);
            test_qi_toctou_race("DispatcherQueueImpl_race", dq, &kIID_IDispatcherQueue2, 1);

            void *timer = NULL;
            hr = ((pfn_CreateTimer)(*(void ***)dq)[6])(dq, &timer);
            check(hr == S_OK && timer != NULL, "CreateTimer", (unsigned long)hr, S_OK);
            if (timer) {
                test_qi_fault_safety("DispatcherQueueTimerImpl", timer, &kIID_IDispatcherQueueTimer, NULL, &fp);
                com_release(timer);
            }

            int64_t tok = 0;
            hr = ((pfn_AddShutdownStarting)(*(void ***)dq)[9])(dq, &g_sh, &tok);
            check(hr == S_OK && tok != 0, "add_ShutdownStarting", (unsigned long)hr, S_OK);

            void *act = NULL;
            hr = ((pfn_ShutdownAsync)(*(void ***)ctrl)[7])(ctrl, &act);
            check(hr == S_OK && act != NULL, "ShutdownQueueAsync", (unsigned long)hr, S_OK);

            DWORD wr = WaitForSingleObject(g_def_evt, 5000);
            check(wr == WAIT_OBJECT_0 && g_deferral != NULL, "wait ShutdownDeferral", wr, WAIT_OBJECT_0);
            if (g_deferral) {
                test_qi_fault_safety("ShutdownDeferralObj", g_deferral, &kIID_IDeferral, &kIID_IClosable, &fp);
                test_qi_toctou_race("ShutdownDeferralObj_race", g_deferral, &kIID_IClosable, 1);
                ((pfn_Complete)(*(void ***)g_deferral)[6])(g_deferral);
                com_release(g_deferral);
                g_deferral = NULL;
            }
            if (act) {
                test_qi_fault_safety("ShutdownAsyncAction", act, &kIID_IAsyncAction, &kIID_IAsyncInfo, &fp);
                com_release(act);
            }
            com_release(dq);
        }
        com_release(ctrl);
    }
    CloseHandle(g_def_evt);

    /* 8 & 9: CoreUISessionImpl (including QI delegation to DQ/DQC) & CoreUIEndpointImpl */
    void *sess = NULL;
    hr = fn_cuic(&sess);
    check(hr == S_OK && sess != NULL, "CoreUICreate", (unsigned long)hr, S_OK);
    if (sess) {
        test_qi_fault_safety("CoreUISessionImpl", sess, &kIID_IUnknown, &kIID_IDispatcherQueue, &fp);
        test_qi_toctou_race("CoreUISessionImpl_race", sess, &kIID_IInspectable, 0);

        void *ep = NULL;
        hr = fn_ep(sess, &ep);
        check(hr == S_OK && ep != NULL, "CoreUICallCreateEndpointHost", (unsigned long)hr, S_OK);
        if (ep) {
            test_qi_fault_safety("CoreUIEndpointImpl", ep, &kIID_IUnknown, NULL, &fp);
            com_release(ep);
        }
        com_release(sess);
    }

    test_connectex_peek_copy();

    free_fault_pages(&fp);
    if (g_fail) {
        printf("TEST_H68_P3_MISC_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H68_P3_MISC_1440 OK\n");
    return 0;
}
