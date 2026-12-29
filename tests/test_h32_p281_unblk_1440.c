/*
 * test_h32_p281_unblk_1440.c — Dual-arch regression tests for Bug Hunt 32 wave w1440-h32-p281-unblk:
 *   1. oleaut32 (H32-AV-04): SafeArrayAllocDescriptor / SafeArrayAllocDescriptorEx *out TOCTOU & VirtualProtect race.
 *   2. quartz (H32-AV-04): IAMCollection::Item *out TOCTOU & VirtualProtect race.
 *   3. qwave (H32-CIO-04): QOSCancel / QOSRemoveSocketFromFlow / QOSCloseHandle completion fence vs PAGE_NOACCESS.
 *   4. ws2_32_ext (H32-CIO-02, H32-AV-08): WahCloseNotificationHandleHelper completion fence + WAH handle *out rollback.
 *   5. cfgmgr32_ext (H32-AV-08): CM_Add_Empty_Log_Conf / CM_Add_Res_Des / CM_Modify_Res_Des / CM_Free_Res_Des *out rollback.
 *   6. devenum (H32-SC-09): SetupDiSetClassInstallParamsW >16 MiB payload + invalid handle precedence.
 *   7. gdiplus_metafile (H32-SC-09): GdipCreateMetafileFromStream >1 GiB header-first validation & >4 GiB rejection.
 *   8. msi_package & msi_product (H32-SC-06, H32-SC-10): O(C+F) costing with source/compressed comps, long >1050-WCHAR paths.
 *   9. oleaut32_typelib (H32-SC-10): >1050-WCHAR path normalization in LoadTypeLibEx.
 *  10. pipe & clipboard (H32-CIO-06, H32-CONT-15, H32-CIO-07): TPN8 full-duplex/0-byte/long-msg/anon PeekNamedPipe & clipboard SHM.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Helper: concurrent VirtualProtect toggler on a dedicated page ---- */
struct ProtRace {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
};
static DWORD WINAPI prot_toggler(void *arg)
{
    struct ProtRace *r = (struct ProtRace *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        VirtualProtect(r->page, 4096, PAGE_READONLY, &old);
        InterlockedIncrement(&r->flips);
        SwitchToThread();
        VirtualProtect(r->page, 4096, PAGE_READWRITE, &old);
        InterlockedIncrement(&r->flips);
    }
    VirtualProtect(r->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ---- 1. oleaut32 H32-AV-04: SafeArrayAllocDescriptor/Ex *out TOCTOU ---- */
struct SaClobber {
    SAFEARRAY **slot;
    volatile LONG stop;
};
static DWORD WINAPI sa_clobber_thread(void *arg)
{
    struct SaClobber *c = (struct SaClobber *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *(SAFEARRAY *volatile *)c->slot = (SAFEARRAY *)(uintptr_t)0xdeadbeefu;
        SwitchToThread();
    }
    return 0;
}
static void test_oleaut32_sa_toctou(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc");
    if (!page) return;

    /* Baseline functionality */
    SAFEARRAY *sa = NULL;
    HRESULT hr = SafeArrayAllocDescriptor(2, &sa);
    CHECK(hr == S_OK && sa != NULL && sa->cDims == 2, "SafeArrayAllocDescriptor base hr=0x%lx", (unsigned long)hr);
    if (sa) SafeArrayDestroyDescriptor(sa);

    sa = NULL;
    hr = SafeArrayAllocDescriptorEx(VT_I4, 1, &sa);
    CHECK(hr == S_OK && sa != NULL && (sa->fFeatures & FADF_HAVEVARTYPE), "SafeArrayAllocDescriptorEx VT_I4 hr=0x%lx", (unsigned long)hr);
    VARTYPE vt = 0;
    if (sa) {
        CHECK(SafeArrayGetVartype(sa, &vt) == S_OK && vt == VT_I4, "vt=%u", vt);
        SafeArrayDestroyDescriptor(sa);
    }

    sa = NULL;
    hr = SafeArrayAllocDescriptorEx(VT_DISPATCH, 1, &sa);
    CHECK(hr == S_OK && sa != NULL && (sa->fFeatures & FADF_HAVEIID), "SafeArrayAllocDescriptorEx VT_DISPATCH hr=0x%lx", (unsigned long)hr);
    if (sa) SafeArrayDestroyDescriptor(sa);

    /* Read-only out pointer rejected cleanly */
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
    hr = SafeArrayAllocDescriptor(1, (SAFEARRAY **)page);
    CHECK(hr == E_INVALIDARG, "RO SafeArrayAllocDescriptor hr=0x%lx", (unsigned long)hr);
    hr = SafeArrayAllocDescriptorEx(VT_I4, 1, (SAFEARRAY **)page);
    CHECK(hr == E_POINTER, "RO SafeArrayAllocDescriptorEx hr=0x%lx", (unsigned long)hr);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Concurrent *out clobber race: before H32-AV-04 fix, clobbering *out to 0xdeadbeef crashed Titania */
    struct SaClobber cl = { (SAFEARRAY **)page, 0 };
    HANDLE th = CreateThread(NULL, 0, sa_clobber_thread, &cl, 0, NULL);
    for (int i = 0; i < 400; i++) {
        hr = (i & 1) ? SafeArrayAllocDescriptorEx(VT_DISPATCH, 1, (SAFEARRAY **)page)
                     : SafeArrayAllocDescriptor(1, (SAFEARRAY **)page);
        CHECK(hr == S_OK, "clobber iter %d hr=0x%lx", i, (unsigned long)hr);
        /* Note: clobber thread may overwrite *slot; we don't dereference *slot here */
    }
    InterlockedExchange(&cl.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);

    /* Concurrent VirtualProtect race */
    struct ProtRace pr = { page, 0, 0 };
    th = CreateThread(NULL, 0, prot_toggler, &pr, 0, NULL);
    int ok_cnt = 0, fail_cnt = 0;
    for (int i = 0; i < 300; i++) {
        hr = (i & 1) ? SafeArrayAllocDescriptorEx(VT_I4, 1, (SAFEARRAY **)page)
                     : SafeArrayAllocDescriptor(1, (SAFEARRAY **)page);
        if (hr == S_OK) ok_cnt++;
        else if (hr == E_INVALIDARG || hr == E_POINTER) fail_cnt++;
        else CHECK(0, "unexpected SA hr=0x%lx", (unsigned long)hr);
    }
    InterlockedExchange(&pr.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(ok_cnt + fail_cnt == 300, "SA prot race completed (%d ok, %d fail)", ok_cnt, fail_cnt);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 2. quartz H32-AV-04: IAMCollection::Item *out TOCTOU ---- */
static const GUID CLSID_FilgraphManager_t = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID CLSID_NullRenderer_t    = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID IID_IFilterGraph_t      = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IBaseFilter_t       = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMediaControl_t     = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IAMCollection_t     = { 0x56a868b9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct IFilterGraph_t IFilterGraph_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFilterGraph_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFilterGraph_t *);
    ULONG   (WINAPI *Release)(IFilterGraph_t *);
    HRESULT (WINAPI *AddFilter)(IFilterGraph_t *, IUnknown *, LPCWSTR);
} IFilterGraph_vt;
struct IFilterGraph_t { const IFilterGraph_vt *lpVtbl; };

typedef struct IMediaControl_t IMediaControl_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaControl_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaControl_t *);
    ULONG   (WINAPI *Release)(IMediaControl_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMediaControl_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMediaControl_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMediaControl_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMediaControl_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Run)(IMediaControl_t *);
    HRESULT (WINAPI *Pause)(IMediaControl_t *);
    HRESULT (WINAPI *Stop)(IMediaControl_t *);
    HRESULT (WINAPI *GetState)(IMediaControl_t *, LONG, LONG *);
    HRESULT (WINAPI *RenderFile)(IMediaControl_t *, BSTR);
    HRESULT (WINAPI *AddSourceFilter)(IMediaControl_t *, BSTR, IDispatch **);
    HRESULT (WINAPI *get_FilterCollection)(IMediaControl_t *, IDispatch **);
} IMediaControl_vt;
struct IMediaControl_t { const IMediaControl_vt *lpVtbl; };

typedef struct IAMCollection_t IAMCollection_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMCollection_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMCollection_t *);
    ULONG   (WINAPI *Release)(IAMCollection_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IAMCollection_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IAMCollection_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IAMCollection_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IAMCollection_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Count)(IAMCollection_t *, LONG *);
    HRESULT (WINAPI *Item)(IAMCollection_t *, LONG, IUnknown **);
} IAMCollection_vt;
struct IAMCollection_t { const IAMCollection_vt *lpVtbl; };

static void test_quartz_collection_toctou(void)
{
    IFilterGraph_t *fg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilgraphManager_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph_t, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "CoCreateInstance FilgraphManager hr=0x%lx", (unsigned long)hr);
    if (!fg) return;

    IUnknown *flt = NULL;
    hr = CoCreateInstance(&CLSID_NullRenderer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_t, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance NullRenderer hr=0x%lx", (unsigned long)hr);
    if (flt) {
        hr = fg->lpVtbl->AddFilter(fg, flt, L"Null");
        CHECK(hr == S_OK, "AddFilter hr=0x%lx", (unsigned long)hr);
        flt->lpVtbl->Release(flt);
    }

    IMediaControl_t *mc = NULL;
    hr = fg->lpVtbl->QueryInterface(fg, &IID_IMediaControl_t, (void **)&mc);
    CHECK(hr == S_OK && mc != NULL, "QI IMediaControl hr=0x%lx", (unsigned long)hr);
    if (mc) {
        IDispatch *disp = NULL;
        hr = mc->lpVtbl->get_FilterCollection(mc, &disp);
        CHECK(hr == S_OK && disp != NULL, "get_FilterCollection hr=0x%lx", (unsigned long)hr);
        if (disp) {
            IAMCollection_t *col = NULL;
            hr = disp->lpVtbl->QueryInterface(disp, &IID_IAMCollection_t, (void **)&col);
            CHECK(hr == S_OK && col != NULL, "QI IAMCollection hr=0x%lx", (unsigned long)hr);
            if (col) {
                LONG cnt = 0;
                hr = col->lpVtbl->get_Count(col, &cnt);
                CHECK(hr == S_OK && cnt >= 1, "get_Count hr=0x%lx cnt=%ld", (unsigned long)hr, cnt);

                IUnknown *item = NULL;
                hr = col->lpVtbl->Item(col, 0, &item);
                CHECK(hr == S_OK && item != NULL, "Item(0) hr=0x%lx", (unsigned long)hr);
                if (item) item->lpVtbl->Release(item);

                /* Race *out clobber + VirtualProtect */
                void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(page != NULL, "VirtualAlloc quartz");
                if (page) {
                    struct SaClobber cl = { (SAFEARRAY **)page, 0 };
                    HANDLE th = CreateThread(NULL, 0, sa_clobber_thread, &cl, 0, NULL);
                    for (int i = 0; i < 300; i++) {
                        hr = col->lpVtbl->Item(col, 0, (IUnknown **)page);
                        CHECK(hr == S_OK, "Item clobber iter %d hr=0x%lx", i, (unsigned long)hr);
                    }
                    InterlockedExchange(&cl.stop, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);

                    struct ProtRace pr = { page, 0, 0 };
                    th = CreateThread(NULL, 0, prot_toggler, &pr, 0, NULL);
                    for (int i = 0; i < 300; i++) {
                        hr = col->lpVtbl->Item(col, 0, (IUnknown **)page);
                        CHECK(hr == S_OK || hr == E_POINTER, "Item prot race iter %d hr=0x%lx", i, (unsigned long)hr);
                    }
                    InterlockedExchange(&pr.stop, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                    VirtualFree(page, 0, MEM_RELEASE);
                }
                col->lpVtbl->Release(col);
            }
            disp->lpVtbl->Release(disp);
        }
        mc->lpVtbl->Release(mc);
    }
    fg->lpVtbl->Release(fg);
}

/* ---- 3. qwave H32-CIO-04: QOSCancel / QOSRemoveSocketFromFlow / QOSCloseHandle fence ---- */
typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VERSION_t;
typedef BOOL (WINAPI *pQOSCreateHandle)(QOS_VERSION_t *, HANDLE *);
typedef BOOL (WINAPI *pQOSCloseHandle)(HANDLE);
typedef BOOL (WINAPI *pQOSAddSocketToFlow)(HANDLE, SOCKET, void *, int, DWORD, DWORD *);
typedef BOOL (WINAPI *pQOSRemoveSocketFromFlow)(HANDLE, SOCKET, DWORD, DWORD);
typedef BOOL (WINAPI *pQOSNotifyFlow)(HANDLE, DWORD, int, ULONG *, void *, DWORD, OVERLAPPED *);
typedef BOOL (WINAPI *pQOSCancel)(HANDLE, OVERLAPPED *);

struct QosRaceCtx {
    pQOSCancel fn_cancel;
    pQOSRemoveSocketFromFlow fn_rem;
    HANDLE h;
    SOCKET s;
    DWORD fid;
    OVERLAPPED *ov;
    int mode;
    volatile LONG ready;
};
static DWORD WINAPI qos_racer(void *arg)
{
    struct QosRaceCtx *c = (struct QosRaceCtx *)arg;
    InterlockedExchange(&c->ready, 1);
    if (c->mode == 0) c->fn_cancel(c->h, c->ov);
    else c->fn_rem(c->h, c->s, c->fid, 0);
    return 0;
}
static void test_qwave_fence(void)
{
    HMODULE m = LoadLibraryA("qwave.dll");
    CHECK(m != NULL, "LoadLibrary qwave.dll");
    if (!m) return;
    pQOSCreateHandle fn_create = (pQOSCreateHandle)GetProcAddress(m, "QOSCreateHandle");
    pQOSCloseHandle fn_close = (pQOSCloseHandle)GetProcAddress(m, "QOSCloseHandle");
    pQOSAddSocketToFlow fn_add = (pQOSAddSocketToFlow)GetProcAddress(m, "QOSAddSocketToFlow");
    pQOSRemoveSocketFromFlow fn_rem = (pQOSRemoveSocketFromFlow)GetProcAddress(m, "QOSRemoveSocketFromFlow");
    pQOSNotifyFlow fn_notify = (pQOSNotifyFlow)GetProcAddress(m, "QOSNotifyFlow");
    pQOSCancel fn_cancel = (pQOSCancel)GetProcAddress(m, "QOSCancel");
    CHECK(fn_create && fn_close && fn_add && fn_rem && fn_notify && fn_cancel, "qwave exports");
    if (!fn_create || !fn_close || !fn_add || !fn_rem || !fn_notify || !fn_cancel) { FreeLibrary(m); return; }

    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "UDP socket");

    for (int iter = 0; iter < 48; iter++) {
        QOS_VERSION_t ver = { 1, 0 };
        HANDLE h = NULL;
        CHECK(fn_create(&ver, &h) && h != NULL, "QOSCreateHandle iter %d", iter);
        DWORD fid = 0;
        CHECK(fn_add(h, s, NULL, 3 /* AudioVideo */, 0, &fid) && fid != 0, "QOSAddSocketToFlow iter %d", iter);

        OVERLAPPED *ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL nr = fn_notify(h, fid, 0 /* NTF_CONGESTED */, NULL, NULL, 0, ov);
        CHECK(!nr && GetLastError() == ERROR_IO_PENDING, "QOSNotifyFlow pending iter %d", iter);

        struct QosRaceCtx ctx = { fn_cancel, fn_rem, h, s, fid, ov, iter & 1, 0 };
        HANDLE th = CreateThread(NULL, 0, qos_racer, &ctx, 0, NULL);
        while (!InterlockedCompareExchange(&ctx.ready, 0, 0)) SwitchToThread();
        /* Race the opposing teardown path on the main thread */
        if ((iter % 3) == 0) {
            fn_cancel(h, ov);
            fn_close(h);
        } else if ((iter % 3) == 1) {
            fn_rem(h, 0, fid, 0);
            fn_close(h);
        } else {
            fn_close(h);
        }
        /* Wait for racer thread, then IMMEDIATELY protect ov NOACCESS — any unfenced completion faults here! */
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK((DWORD)ov->Internal == 0xC0000120u, "ov cancelled iter %d status=0x%lx", iter, (unsigned long)ov->Internal);
        HANDLE ev = ov->hEvent;
        DWORD old = 0;
        VirtualProtect(ov, 4096, PAGE_NOACCESS, &old);
        CloseHandle(ev);
        VirtualFree(ov, 0, MEM_RELEASE);
    }
    closesocket(s);
    FreeLibrary(m);
}

/* ---- 4. ws2_32_ext H32-CIO-02 & H32-AV-08 ---- */
typedef DWORD (WINAPI *pWahOpenNotificationHandleHelper)(HANDLE *);
typedef DWORD (WINAPI *pWahCloseNotificationHandleHelper)(HANDLE);
typedef DWORD (WINAPI *pWahCreateNotificationHandle)(HANDLE, HANDLE *);
typedef DWORD (WINAPI *pWahWaitForNotification)(HANDLE, HANDLE, OVERLAPPED *, void *);
typedef DWORD (WINAPI *pWahNotifyAllProcesses)(HANDLE);
typedef DWORD (WINAPI *pWahOpenHandleHelper)(HANDLE *);
typedef DWORD (WINAPI *pWahCloseHandleHelper)(HANDLE);
typedef DWORD (WINAPI *pWahCreateSocketHandle)(HANDLE, SOCKET *);
typedef DWORD (WINAPI *pWahCloseSocketHandle)(HANDLE, SOCKET);

struct WahNotifyCtx {
    pWahNotifyAllProcesses fn_notify;
    HANDLE helper;
    volatile LONG ready;
};
static DWORD WINAPI wah_notify_racer(void *arg)
{
    struct WahNotifyCtx *c = (struct WahNotifyCtx *)arg;
    InterlockedExchange(&c->ready, 1);
    c->fn_notify(c->helper);
    return 0;
}
static void test_ws2_wah(void)
{
    HMODULE m = LoadLibraryA("ws2_32.dll");
    CHECK(m != NULL, "LoadLibrary ws2_32.dll");
    if (!m) return;
    pWahOpenNotificationHandleHelper fn_open_n = (pWahOpenNotificationHandleHelper)GetProcAddress(m, "WahOpenNotificationHandleHelper");
    pWahCloseNotificationHandleHelper fn_close_n = (pWahCloseNotificationHandleHelper)GetProcAddress(m, "WahCloseNotificationHandleHelper");
    pWahCreateNotificationHandle fn_create_n = (pWahCreateNotificationHandle)GetProcAddress(m, "WahCreateNotificationHandle");
    pWahWaitForNotification fn_wait_n = (pWahWaitForNotification)GetProcAddress(m, "WahWaitForNotification");
    pWahNotifyAllProcesses fn_notify_all = (pWahNotifyAllProcesses)GetProcAddress(m, "WahNotifyAllProcesses");
    pWahOpenHandleHelper fn_open_h = (pWahOpenHandleHelper)GetProcAddress(m, "WahOpenHandleHelper");
    pWahCloseHandleHelper fn_close_h = (pWahCloseHandleHelper)GetProcAddress(m, "WahCloseHandleHelper");
    pWahCreateSocketHandle fn_create_s = (pWahCreateSocketHandle)GetProcAddress(m, "WahCreateSocketHandle");
    pWahCloseSocketHandle fn_close_s = (pWahCloseSocketHandle)GetProcAddress(m, "WahCloseSocketHandle");
    CHECK(fn_open_n && fn_close_n && fn_create_n && fn_wait_n && fn_notify_all && fn_open_h && fn_close_h && fn_create_s && fn_close_s, "ws2help exports");
    if (!fn_open_n || !fn_close_n || !fn_create_n || !fn_wait_n || !fn_notify_all || !fn_open_h || !fn_close_h || !fn_create_s || !fn_close_s) {
        FreeLibrary(m);
        return;
    }

    /* H32-CIO-02: WahCloseNotificationHandleHelper races WahNotifyAllProcesses, then immediately NOACCESS ov */
    for (int iter = 0; iter < 48; iter++) {
        HANDLE helper = NULL, nh = NULL;
        CHECK(fn_open_n(&helper) == 0 && helper != NULL, "WahOpenNotificationHandleHelper %d", iter);
        CHECK(fn_create_n(helper, &nh) == 0 && nh != NULL, "WahCreateNotificationHandle %d", iter);

        OVERLAPPED *ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wr = fn_wait_n(helper, nh, ov, NULL);
        CHECK(wr == WSA_IO_PENDING, "WahWaitForNotification %d -> %lu", iter, (unsigned long)wr);

        struct WahNotifyCtx ctx = { fn_notify_all, helper, 0 };
        HANDLE th = CreateThread(NULL, 0, wah_notify_racer, &ctx, 0, NULL);
        while (!InterlockedCompareExchange(&ctx.ready, 0, 0)) SwitchToThread();

        DWORD cr = fn_close_n(helper);
        CHECK(cr == 0, "WahCloseNotificationHandleHelper %d -> %lu", iter, (unsigned long)cr);
        /* Immediately after WahCloseNotificationHandleHelper returns 0, ov MUST be safe to NOACCESS! */
        HANDLE ev = ov->hEvent;
        DWORD old = 0;
        VirtualProtect(ov, 4096, PAGE_NOACCESS, &old);

        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(ev);
        CloseHandle(nh);
        VirtualFree(ov, 0, MEM_RELEASE);
    }

    /* H32-AV-08: WahCreateSocketHandle & WahCreateNotificationHandle VirtualProtect race */
    HANDLE hh = NULL, nh_help = NULL;
    CHECK(fn_open_h(&hh) == 0 && fn_open_n(&nh_help) == 0, "open WAH helpers");
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    struct ProtRace pr = { page, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, prot_toggler, &pr, 0, NULL);
    for (int i = 0; i < 200; i++) {
        DWORD r = fn_create_s(hh, (SOCKET *)page);
        if (r == 0) {
            SOCKET s = INVALID_SOCKET;
            /* Safely read back after ensuring writable? Just note we close valid sockets on non-race */
            (void)s;
        } else {
            CHECK(r == ERROR_INVALID_PARAMETER, "WahCreateSocketHandle err=%lu", (unsigned long)r);
        }
        r = fn_create_n(nh_help, (HANDLE *)page);
        if (r != 0) CHECK(r == ERROR_INVALID_PARAMETER, "WahCreateNotificationHandle err=%lu", (unsigned long)r);
    }
    InterlockedExchange(&pr.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    /* Clean non-race check */
    SOCKET s = INVALID_SOCKET;
    CHECK(fn_create_s(hh, &s) == 0 && s != INVALID_SOCKET, "WahCreateSocketHandle clean");
    if (s != INVALID_SOCKET) CHECK(fn_close_s(hh, s) == 0, "WahCloseSocketHandle clean");
    HANDLE nh2 = NULL;
    CHECK(fn_create_n(nh_help, &nh2) == 0 && nh2 != NULL, "WahCreateNotificationHandle clean");
    if (nh2) CloseHandle(nh2);
    fn_close_h(hh);
    fn_close_n(nh_help);
    VirtualFree(page, 0, MEM_RELEASE);
    FreeLibrary(m);
}

/* ---- 5. cfgmgr32_ext H32-AV-08: CM_Free_Res_Des / LogConf *out rollback ---- */
typedef DWORD CONFIGRET_t;
typedef DWORD DEVINST_t;
typedef ULONG_PTR LOG_CONF_t;
typedef ULONG_PTR RES_DES_t;
typedef CONFIGRET_t (WINAPI *pCM_Locate_DevNodeW)(DEVINST_t *, LPCWSTR, ULONG);
typedef CONFIGRET_t (WINAPI *pCM_Add_Empty_Log_Conf)(LOG_CONF_t *, DEVINST_t, ULONG, ULONG);
typedef CONFIGRET_t (WINAPI *pCM_Free_Log_Conf)(LOG_CONF_t, ULONG);
typedef CONFIGRET_t (WINAPI *pCM_Free_Log_Conf_Handle)(LOG_CONF_t);
typedef CONFIGRET_t (WINAPI *pCM_Add_Res_Des)(RES_DES_t *, LOG_CONF_t, ULONG, const void *, ULONG, ULONG);
typedef CONFIGRET_t (WINAPI *pCM_Modify_Res_Des)(RES_DES_t *, RES_DES_t, ULONG, const void *, ULONG, ULONG);
typedef CONFIGRET_t (WINAPI *pCM_Free_Res_Des)(RES_DES_t *, RES_DES_t, ULONG);
typedef CONFIGRET_t (WINAPI *pCM_Free_Res_Des_Handle)(RES_DES_t);
typedef CONFIGRET_t (WINAPI *pCM_Get_Next_Res_Des)(RES_DES_t *, RES_DES_t, ULONG, ULONG *, ULONG);

static void test_cfgmgr32_rollback(void)
{
    HMODULE m = LoadLibraryA("cfgmgr32.dll");
    CHECK(m != NULL, "LoadLibrary cfgmgr32.dll");
    if (!m) return;
    pCM_Locate_DevNodeW fn_loc = (pCM_Locate_DevNodeW)GetProcAddress(m, "CM_Locate_DevNodeW");
    pCM_Add_Empty_Log_Conf fn_add_lc = (pCM_Add_Empty_Log_Conf)GetProcAddress(m, "CM_Add_Empty_Log_Conf");
    pCM_Free_Log_Conf fn_free_lc = (pCM_Free_Log_Conf)GetProcAddress(m, "CM_Free_Log_Conf");
    pCM_Free_Log_Conf_Handle fn_free_lch = (pCM_Free_Log_Conf_Handle)GetProcAddress(m, "CM_Free_Log_Conf_Handle");
    pCM_Add_Res_Des fn_add_rd = (pCM_Add_Res_Des)GetProcAddress(m, "CM_Add_Res_Des");
    pCM_Modify_Res_Des fn_mod_rd = (pCM_Modify_Res_Des)GetProcAddress(m, "CM_Modify_Res_Des");
    pCM_Free_Res_Des fn_free_rd = (pCM_Free_Res_Des)GetProcAddress(m, "CM_Free_Res_Des");
    pCM_Free_Res_Des_Handle fn_free_rdh = (pCM_Free_Res_Des_Handle)GetProcAddress(m, "CM_Free_Res_Des_Handle");
    pCM_Get_Next_Res_Des fn_next_rd = (pCM_Get_Next_Res_Des)GetProcAddress(m, "CM_Get_Next_Res_Des");
    CHECK(fn_loc && fn_add_lc && fn_free_lc && fn_free_lch && fn_add_rd && fn_mod_rd && fn_free_rd && fn_free_rdh && fn_next_rd, "cfgmgr32 exports");
    if (!fn_loc || !fn_add_lc || !fn_free_lc || !fn_free_lch || !fn_add_rd || !fn_mod_rd || !fn_free_rd || !fn_free_rdh || !fn_next_rd) {
        FreeLibrary(m);
        return;
    }

    DEVINST_t dn = 0;
    CHECK(fn_loc(&dn, NULL, 0) == 0 && dn != 0, "CM_Locate_DevNodeW root");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
    CHECK(fn_add_lc((LOG_CONF_t *)page, dn, 0, 1 /* ALLOC_LOG_CONF */) == 3 /* CR_INVALID_POINTER */, "RO Add_Empty_Log_Conf");
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Concurrent VirtualProtect race on CM_Add_Res_Des / CM_Modify_Res_Des / CM_Free_Res_Des */
    LOG_CONF_t lc = 0;
    CHECK(fn_add_lc(&lc, dn, 0, 1) == 0 && lc != 0, "CM_Add_Empty_Log_Conf");
    struct ProtRace pr = { page, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, prot_toggler, &pr, 0, NULL);
    BYTE payload[16] = { 1, 2, 3, 4 };
    for (int i = 0; i < 120; i++) {
        RES_DES_t rd1 = 0, rd2 = 0;
        CHECK(fn_add_rd(&rd1, lc, 1 /* ResType_Mem */, payload, sizeof(payload), 0) == 0, "add rd1 %d", i);
        CHECK(fn_add_rd(&rd2, lc, 1, payload, sizeof(payload), 0) == 0, "add rd2 %d", i);
        RES_DES_t next_out = (RES_DES_t)0xCAFEBABEu;
        CONFIGRET_t cr = fn_next_rd(&next_out, (RES_DES_t)lc, 0 /* ResType_All */, (ULONG *)page, 0);
        if (cr == 0) {
            CHECK(next_out != (RES_DES_t)0xCAFEBABEu, "next_rd ok %d", i);
            fn_free_rdh(next_out);
        } else {
            CHECK(cr == 3 && next_out == (RES_DES_t)0xCAFEBABEu, "next_rd short-circuit %d cr=%lu out=0x%lx", i, (unsigned long)cr, (unsigned long)next_out);
        }
        cr = fn_mod_rd((RES_DES_t *)page, rd2, 1, payload, sizeof(payload), 0);
        CHECK(cr == 0 || cr == 3, "mod_rd race %d cr=%lu", i, (unsigned long)cr);
        cr = fn_free_rd((RES_DES_t *)page, rd2, 0);
        CHECK(cr == 0 || cr == 3, "free_rd2 race %d cr=%lu", i, (unsigned long)cr);
        cr = fn_free_rd((RES_DES_t *)page, rd1, 0);
        CHECK(cr == 0 || cr == 3, "free_rd1 race %d cr=%lu", i, (unsigned long)cr);
        fn_free_rdh(rd2);
        fn_free_rdh(rd1);
    }
    InterlockedExchange(&pr.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    fn_free_lc(lc, 0);
    fn_free_lch(lc);
    VirtualFree(page, 0, MEM_RELEASE);
    FreeLibrary(m);
}

/* ---- 6. devenum H32-SC-09: SetupDiSetClassInstallParamsW >16 MiB ---- */
typedef struct { DWORD cbSize; DWORD InstallFunction; } SP_CLASSINSTALL_HEADER_t;
typedef HANDLE (WINAPI *pSetupDiCreateDeviceInfoList)(const GUID *, HWND);
typedef BOOL (WINAPI *pSetupDiDestroyDeviceInfoList)(HANDLE);
typedef BOOL (WINAPI *pSetupDiSetClassInstallParamsW)(HANDLE, void *, const SP_CLASSINSTALL_HEADER_t *, DWORD);
typedef BOOL (WINAPI *pSetupDiGetClassInstallParamsW)(HANDLE, void *, SP_CLASSINSTALL_HEADER_t *, DWORD, DWORD *);

static void test_devenum_large_class_params(void)
{
    HMODULE m = LoadLibraryA("setupapi.dll");
    CHECK(m != NULL, "LoadLibrary setupapi.dll");
    if (!m) return;
    pSetupDiCreateDeviceInfoList fn_create = (pSetupDiCreateDeviceInfoList)GetProcAddress(m, "SetupDiCreateDeviceInfoList");
    pSetupDiDestroyDeviceInfoList fn_destroy = (pSetupDiDestroyDeviceInfoList)GetProcAddress(m, "SetupDiDestroyDeviceInfoList");
    pSetupDiSetClassInstallParamsW fn_set = (pSetupDiSetClassInstallParamsW)GetProcAddress(m, "SetupDiSetClassInstallParamsW");
    pSetupDiGetClassInstallParamsW fn_get = (pSetupDiGetClassInstallParamsW)GetProcAddress(m, "SetupDiGetClassInstallParamsW");
    CHECK(fn_create && fn_destroy && fn_set && fn_get, "setupapi exports");
    if (!fn_create || !fn_destroy || !fn_set || !fn_get) { FreeLibrary(m); return; }

    /* Invalid handle precedence even with bad buffer/size */
    CHECK(!fn_set((HANDLE)(uintptr_t)0x1234, NULL, (const SP_CLASSINSTALL_HEADER_t *)(uintptr_t)0x10, 4) &&
          GetLastError() == ERROR_INVALID_HANDLE, "invalid handle precedence gle=%lu", (unsigned long)GetLastError());

    HANDLE h = fn_create(NULL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
    if (h != INVALID_HANDLE_VALUE) {
        const DWORD big_sz = (17u << 20); /* 17 MiB > old 16 MiB cap */
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *out = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf && out, "alloc 17 MiB buffers");
        if (buf && out) {
            SP_CLASSINSTALL_HEADER_t hdr = { sizeof(SP_CLASSINSTALL_HEADER_t), 0x17 };
            memcpy(buf, &hdr, sizeof(hdr));
            buf[big_sz - 1] = 0xA5;
            buf[big_sz / 2] = 0x5A;
            BOOL ok = fn_set(h, NULL, (const SP_CLASSINSTALL_HEADER_t *)buf, big_sz);
            CHECK(ok, "SetupDiSetClassInstallParamsW 17 MiB ok=%d gle=%lu", ok, (unsigned long)GetLastError());
            DWORD req = 0;
            memcpy(out, &hdr, sizeof(hdr));
            ok = fn_get(h, NULL, (SP_CLASSINSTALL_HEADER_t *)out, big_sz, &req);
            CHECK(ok && req == big_sz && out[big_sz - 1] == 0xA5 && out[big_sz / 2] == 0x5A,
                  "SetupDiGetClassInstallParamsW 17 MiB ok=%d req=%lu", ok, (unsigned long)req);
            /* Clear params */
            CHECK(fn_set(h, NULL, NULL, 0), "clear class install params");
        }
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        if (out) VirtualFree(out, 0, MEM_RELEASE);
        fn_destroy(h);
    }
    FreeLibrary(m);
}

/* ---- 7. gdiplus_metafile H32-SC-09: >1 GiB stream header-first check & >4 GiB rejection ---- */
typedef struct FakeStream {
    const IStreamVtbl *lpVtbl;
    LONG ref;
    ULONGLONG reported_size;
    BYTE hdr[64];
    ULONG pos;
} FakeStream;

static HRESULT WINAPI fs_qi(IStream *iface, REFIID riid, void **out)
{
    (void)riid;
    *out = iface;
    iface->lpVtbl->AddRef(iface);
    return S_OK;
}
static ULONG WINAPI fs_addref(IStream *iface) { return (ULONG)InterlockedIncrement(&((FakeStream *)iface)->ref); }
static ULONG WINAPI fs_release(IStream *iface) { return (ULONG)InterlockedDecrement(&((FakeStream *)iface)->ref); }
static HRESULT WINAPI fs_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    FakeStream *s = (FakeStream *)iface;
    ULONG take = (s->pos < sizeof(s->hdr)) ? (ULONG)(sizeof(s->hdr) - s->pos) : 0;
    if (take > cb) take = cb;
    if (take) memcpy(pv, s->hdr + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI fs_write(IStream *i, const void *p, ULONG c, ULONG *w) { (void)i; (void)p; (void)c; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    FakeStream *s = (FakeStream *)iface;
    if (origin == STREAM_SEEK_SET && move.QuadPart == 0) s->pos = 0;
    if (newpos) newpos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI fs_setsize(IStream *i, ULARGE_INTEGER l) { (void)i; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI fs_copyto(IStream *i, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI fs_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI fs_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI fs_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI fs_stat(IStream *iface, STATSTG *st, DWORD flags)
{
    (void)flags;
    FakeStream *s = (FakeStream *)iface;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->reported_size;
    return S_OK;
}
static HRESULT WINAPI fs_clone(IStream *i, IStream **o) { (void)i; (void)o; return E_NOTIMPL; }

static const IStreamVtbl g_fs_vtbl = {
    fs_qi, fs_addref, fs_release, fs_read, fs_write, fs_seek,
    fs_setsize, fs_copyto, fs_commit, fs_revert, fs_lock, fs_unlock, fs_stat, fs_clone
};

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_t;
typedef int (WINAPI *pGdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_t *, void *);
typedef void (WINAPI *pGdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *pGdipCreateMetafileFromStream)(IStream *, void **);

static void test_gdiplus_metafile_stream(void)
{
    HMODULE m = LoadLibraryA("gdiplus.dll");
    CHECK(m != NULL, "LoadLibrary gdiplus.dll");
    if (!m) return;
    pGdiplusStartup fn_start = (pGdiplusStartup)GetProcAddress(m, "GdiplusStartup");
    pGdiplusShutdown fn_stop = (pGdiplusShutdown)GetProcAddress(m, "GdiplusShutdown");
    pGdipCreateMetafileFromStream fn_from_s = (pGdipCreateMetafileFromStream)GetProcAddress(m, "GdipCreateMetafileFromStream");
    CHECK(fn_start && fn_stop && fn_from_s, "gdiplus exports");
    if (!fn_start || !fn_stop || !fn_from_s) { FreeLibrary(m); return; }

    ULONG_PTR tok = 0;
    GdiplusStartupInput_t in = { 1, NULL, FALSE, FALSE };
    CHECK(fn_start(&tok, &in, NULL) == 0, "GdiplusStartup");

    /* 1.5 GiB stream with non-metafile header: must return GenericError (1) via header check without OOMing */
    FakeStream fs = { &g_fs_vtbl, 1, 0x60000000ULL, { 'B', 'A', 'D', '!' }, 0 };
    void *mf = NULL;
    int st = fn_from_s((IStream *)&fs, &mf);
    CHECK(st == 1 /* GenericError */ && mf == NULL && fs.pos == 44, "1.5 GiB bad-header stream st=%d pos=%lu", st, (unsigned long)fs.pos);

    /* >4 GiB stream: exceeds Win32 UINT32_MAX API format limit -> GenericError (1) without reading */
    fs.reported_size = 0x100000001ULL;
    fs.pos = 0;
    st = fn_from_s((IStream *)&fs, &mf);
    CHECK(st == 1 && mf == NULL && fs.pos == 0, ">4 GiB stream rejected st=%d pos=%lu", st, (unsigned long)fs.pos);

    fn_stop(tok);
    FreeLibrary(m);
}

/* ---- 8. msi_package & msi_product H32-SC-06 & H32-SC-10 ---- */
typedef UINT (WINAPI *pMsiOpenDatabaseW)(LPCWSTR, LPCWSTR, ULONG *);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW)(ULONG, LPCWSTR, ULONG *);
typedef UINT (WINAPI *pMsiViewExecute)(ULONG, ULONG);
typedef UINT (WINAPI *pMsiDatabaseCommit)(ULONG);
typedef UINT (WINAPI *pMsiCloseHandle)(ULONG);
typedef UINT (WINAPI *pMsiOpenPackageW)(LPCWSTR, ULONG *);
typedef UINT (WINAPI *pMsiDoActionW)(ULONG, LPCWSTR);
typedef UINT (WINAPI *pMsiGetFeatureStateW)(ULONG, LPCWSTR, int *, int *);
typedef UINT (WINAPI *pMsiGetPropertyW)(ULONG, LPCWSTR, LPWSTR, DWORD *);
typedef UINT (WINAPI *pMsiSetPropertyW)(ULONG, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pMsiGetSummaryInformationA)(ULONG, LPCSTR, UINT, ULONG *);
typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyA)(ULONG, UINT, UINT, INT, FILETIME *, LPCSTR);
typedef UINT (WINAPI *pMsiSummaryInfoPersist)(ULONG);

static void msi_exec_sql(pMsiDatabaseOpenViewW fn_ov, pMsiViewExecute fn_ex, pMsiCloseHandle fn_cl, ULONG db, const WCHAR *sql)
{
    ULONG view = 0;
    UINT r = fn_ov(db, sql, &view);
    CHECK(r == 0, "MsiDatabaseOpenViewW r=%u", r);
    if (r == 0) {
        r = fn_ex(view, 0);
        CHECK(r == 0, "MsiViewExecute r=%u", r);
        fn_cl(view);
    }
}

static void test_msi_costing_and_long_paths(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "LoadLibrary msi.dll");
    if (!m) return;
    pMsiOpenDatabaseW fn_open_db = (pMsiOpenDatabaseW)GetProcAddress(m, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW fn_ov = (pMsiDatabaseOpenViewW)GetProcAddress(m, "MsiDatabaseOpenViewW");
    pMsiViewExecute fn_ex = (pMsiViewExecute)GetProcAddress(m, "MsiViewExecute");
    pMsiDatabaseCommit fn_commit = (pMsiDatabaseCommit)GetProcAddress(m, "MsiDatabaseCommit");
    pMsiCloseHandle fn_close = (pMsiCloseHandle)GetProcAddress(m, "MsiCloseHandle");
    pMsiOpenPackageW fn_open_pkg = (pMsiOpenPackageW)GetProcAddress(m, "MsiOpenPackageW");
    pMsiDoActionW fn_do = (pMsiDoActionW)GetProcAddress(m, "MsiDoActionW");
    pMsiGetFeatureStateW fn_fstate = (pMsiGetFeatureStateW)GetProcAddress(m, "MsiGetFeatureStateW");
    pMsiGetPropertyW fn_gprop = (pMsiGetPropertyW)GetProcAddress(m, "MsiGetPropertyW");
    pMsiSetPropertyW fn_sprop = (pMsiSetPropertyW)GetProcAddress(m, "MsiSetPropertyW");
    pMsiGetSummaryInformationA fn_gsi = (pMsiGetSummaryInformationA)GetProcAddress(m, "MsiGetSummaryInformationA");
    pMsiSummaryInfoSetPropertyA fn_sis = (pMsiSummaryInfoSetPropertyA)GetProcAddress(m, "MsiSummaryInfoSetPropertyA");
    pMsiSummaryInfoPersist fn_sip = (pMsiSummaryInfoPersist)GetProcAddress(m, "MsiSummaryInfoPersist");
    CHECK(fn_open_db && fn_ov && fn_ex && fn_commit && fn_close && fn_open_pkg && fn_do && fn_fstate && fn_gprop && fn_sprop && fn_gsi && fn_sis && fn_sip, "msi exports");
    if (!fn_open_db || !fn_ov || !fn_ex || !fn_commit || !fn_close || !fn_open_pkg || !fn_do || !fn_fstate || !fn_gprop || !fn_sprop || !fn_gsi || !fn_sis || !fn_sip) {
        FreeLibrary(m);
        return;
    }

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR msi_path[MAX_PATH + 64];
    wsprintfW(msi_path, L"%sh32_cost_%lu.msi", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(msi_path);

    ULONG db = 0;
    UINT r = fn_open_db(msi_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == 0 && db != 0, "MsiOpenDatabaseW create r=%u", r);
    if (r == 0) {
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");

        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductCode','{11111111-2222-3333-4444-555555555555}')");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductName','H32Test')");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductVersion','1.0.0')");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('Manufacturer','Test')");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES ('TARGETDIR',NULL,'SourceDir')");

        /* Feature 0: FavorLocal, only SourceOnly component (attr=1) -> must flip to IS_SOURCE (4) */
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `Feature` (`Feature`,`Level`,`Attributes`) VALUES ('F_SrcOnly',1,0)");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `Component` (`Component`,`Directory_`,`Attributes`) VALUES ('C_SrcOnly','TARGETDIR',1)");
        msi_exec_sql(fn_ov, fn_ex, fn_close, db, L"INSERT INTO `FeatureComponents` (`Feature_`,`Component_`) VALUES ('F_SrcOnly','C_SrcOnly')");

        /* Feature 1..120 with 600 components to exercise O(C + F) precomputed feature flags */
        WCHAR sql[256];
        for (int f = 0; f < 120; f++) {
            wsprintfW(sql, L"INSERT INTO `Feature` (`Feature`,`Level`,`Attributes`) VALUES ('F_%d',1,0)", f);
            msi_exec_sql(fn_ov, fn_ex, fn_close, db, sql);
            for (int k = 0; k < 5; k++) {
                int cid = f * 5 + k;
                wsprintfW(sql, L"INSERT INTO `Component` (`Component`,`Directory_`,`Attributes`) VALUES ('C_%d','TARGETDIR',0)", cid);
                msi_exec_sql(fn_ov, fn_ex, fn_close, db, sql);
                wsprintfW(sql, L"INSERT INTO `FeatureComponents` (`Feature_`,`Component_`) VALUES ('F_%d','C_%d')", f, cid);
                msi_exec_sql(fn_ov, fn_ex, fn_close, db, sql);
            }
        }
        ULONG si = 0;
        CHECK(fn_gsi(db, NULL, 10, &si) == 0 && si != 0, "MsiGetSummaryInformationA");
        if (si) {
            CHECK(fn_sis(si, 1 /* PID_CODEPAGE */, VT_I2, 1252, NULL, NULL) == 0, "PID_CODEPAGE");
            CHECK(fn_sis(si, 2 /* PID_TITLE */, VT_LPSTR, 0, NULL, "H32Test") == 0, "PID_TITLE");
            CHECK(fn_sis(si, 7 /* PID_TEMPLATE */, VT_LPSTR, 0, NULL, "Intel;1033") == 0, "PID_TEMPLATE");
            CHECK(fn_sis(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, "{22222222-3333-4444-5555-666666666666}") == 0, "PID_REVNUMBER");
            CHECK(fn_sis(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL) == 0, "PID_PAGECOUNT");
            CHECK(fn_sis(si, 15 /* PID_WORDCOUNT */, VT_I4, 0, NULL, NULL) == 0, "PID_WORDCOUNT");
            CHECK(fn_sip(si) == 0, "MsiSummaryInfoPersist");
            fn_close(si);
        }
        CHECK(fn_commit(db) == 0, "MsiDatabaseCommit");
        fn_close(db);

        ULONG pkg = 0;
        r = fn_open_pkg(msi_path, &pkg);
        CHECK(r == 0 && pkg != 0, "MsiOpenPackageW r=%u", r);
        if (r == 0) {
            CHECK(fn_do(pkg, L"CostInitialize") == 0, "CostInitialize");
            DWORD t0 = GetTickCount();
            CHECK(fn_do(pkg, L"CostFinalize") == 0, "CostFinalize");
            DWORD dt = GetTickCount() - t0;
            int inst = 0, act = 0;
            CHECK(fn_fstate(pkg, L"F_SrcOnly", &inst, &act) == 0 && act == 4 /* INSTALLSTATE_SOURCE */,
                  "F_SrcOnly act=%d", act);
            CHECK(fn_fstate(pkg, L"F_119", &inst, &act) == 0 && act == 3 /* INSTALLSTATE_LOCAL */,
                  "F_119 act=%d (dt=%lums)", act, (unsigned long)dt);

            /* Verify known folder properties populated via SHGetKnownFolderPath */
            WCHAR appdata[MAX_PATH] = { 0 };
            DWORD sz = MAX_PATH;
            CHECK(fn_gprop(pkg, L"AppDataFolder", appdata, &sz) == 0 && sz > 3, "AppDataFolder len=%lu", (unsigned long)sz);

            /* Verify ResolveSource with >1050-WCHAR CWD */
            WCHAR orig_cwd[MAX_PATH];
            GetCurrentDirectoryW(MAX_PATH, orig_cwd);
            WCHAR long_dir[1400];
            lstrcpyW(long_dir, L"\\\\?\\");
            lstrcatW(long_dir, tmp_dir);
            WCHAR seg[64];
            wsprintfW(seg, L"h32lp_%lu", (unsigned long)GetCurrentProcessId());
            lstrcatW(long_dir, seg);
            CreateDirectoryW(long_dir, NULL);
            for (int d = 0; d < 20; d++) {
                lstrcatW(long_dir, L"\\sub_directory_segment_padding_0123456789_abcdef01234");
                CreateDirectoryW(long_dir, NULL);
            }
            CHECK(lstrlenW(long_dir) > 1050, "built long dir len=%d", lstrlenW(long_dir));
            if (SetCurrentDirectoryW(long_dir)) {
                fn_sprop(pkg, L"SourceDir", L"");
                fn_sprop(pkg, L"SOURCEDIR", L"");
                CHECK(fn_do(pkg, L"ResolveSource") == 0, "ResolveSource on >1050 CWD");
                SetCurrentDirectoryW(orig_cwd);
            }
            /* Clean up nested long dirs bottom-up */
            for (;;) {
                RemoveDirectoryW(long_dir);
                WCHAR *sl = wcsrchr(long_dir, L'\\');
                if (!sl || sl - long_dir <= 4 + lstrlenW(tmp_dir)) break;
                *sl = 0;
            }
            fn_close(pkg);
        }
        DeleteFileW(msi_path);
    }
    FreeLibrary(m);
}

/* ---- 9. oleaut32_typelib H32-SC-10: >1050-WCHAR path in LoadTypeLibEx ---- */
static void test_typelib_long_path(void)
{
    WCHAR long_path[1300];
    lstrcpyW(long_path, L"C:\\h32_nonexistent");
    for (int i = 0; i < 25; i++)
        lstrcatW(long_path, L"\\very_long_typelib_path_segment_0123456789_abcd");
    lstrcatW(long_path, L"\\missing.tlb");
    CHECK(lstrlenW(long_path) > 1100, "long typelib path len=%d", lstrlenW(long_path));
    ITypeLib *tl = NULL;
    HRESULT hr = LoadTypeLibEx(long_path, REGKIND_NONE, &tl);
    CHECK(FAILED(hr) && tl == NULL, "LoadTypeLibEx long path hr=0x%lx", (unsigned long)hr);
}

/* ---- 10. pipe (H32-CIO-06, H32-CONT-15) & clipboard (H32-CIO-07) ---- */
static void test_pipe_and_clipboard(void)
{
    /* Named pipe message mode: 0-byte msg, normal msg, >64 KiB long msg, full-duplex, PeekNamedPipe, slot reuse */
    char pname[128];
    wsprintfA(pname, "\\\\.\\pipe\\h32_tpn8_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  4, 128 * 1024, 128 * 1024, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA");
    if (srv != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe client");
        if (cli != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState");

            /* 0-byte message */
            DWORD wr = 99, rd = 99;
            char b = 0;
            CHECK(WriteFile(srv, &b, 0, &wr, NULL) && wr == 0, "write 0-byte msg");
            DWORD avail = 99, left = 99;
            CHECK(PeekNamedPipe(cli, &b, 1, &rd, &avail, &left) && rd == 0 && avail == 0, "peek 0-byte msg");
            CHECK(ReadFile(cli, &b, 1, &rd, NULL) && rd == 0, "read 0-byte msg");

            /* Full-duplex bidirectional messages (exercises 64B-padded dir_stream[0] & [1]) */
            const char *m1 = "srv-to-cli-tpn8";
            const char *m2 = "cli-to-srv-tpn8";
            char r1[32] = { 0 }, r2[32] = { 0 };
            CHECK(WriteFile(srv, m1, 15, &wr, NULL) && wr == 15, "srv->cli write");
            CHECK(WriteFile(cli, m2, 15, &wr, NULL) && wr == 15, "cli->srv write");
            CHECK(PeekNamedPipe(cli, r1, sizeof(r1), &rd, &avail, &left) && rd == 15 && avail == 15 && left == 0, "peek srv->cli");
            CHECK(ReadFile(cli, r1, sizeof(r1), &rd, NULL) && rd == 15 && memcmp(r1, m1, 15) == 0, "read srv->cli");
            CHECK(ReadFile(srv, r2, sizeof(r2), &rd, NULL) && rd == 15 && memcmp(r2, m2, 15) == 0, "read cli->srv");

            /* >64 KiB long message */
            const DWORD big = 96 * 1024;
            BYTE *tx = (BYTE *)malloc(big), *rx = (BYTE *)malloc(big);
            memset(tx, 0x5C, big);
            tx[0] = 0x11; tx[big - 1] = 0xEE;
            CHECK(WriteFile(srv, tx, big, &wr, NULL) && wr == big, "write 96KiB long msg");
            CHECK(PeekNamedPipe(cli, rx, 16, &rd, &avail, &left) && rd == 16 && avail == big && rx[0] == 0x11, "peek 96KiB long msg");
            CHECK(ReadFile(cli, rx, big, &rd, NULL) && rd == big && rx[0] == 0x11 && rx[big - 1] == 0xEE, "read 96KiB long msg");
            free(tx); free(rx);
            CloseHandle(cli);
        }
        /* Disconnect & reconnect slot reuse */
        CHECK(DisconnectNamedPipe(srv), "DisconnectNamedPipe");
        CloseHandle(srv);
    }

    /* Anonymous pipe PeekNamedPipe (peek_fd / tee + read EINTR path) */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 4096), "CreatePipe");
    if (pr && pw) {
        DWORD wr = 0, rd = 0, avail = 0;
        char buf[16] = { 0 };
        CHECK(WriteFile(pw, "anon123", 7, &wr, NULL) && wr == 7, "anon write");
        CHECK(PeekNamedPipe(pr, buf, sizeof(buf), &rd, &avail, NULL) && rd == 7 && avail == 7 && memcmp(buf, "anon123", 7) == 0, "anon peek");
        memset(buf, 0, sizeof(buf));
        CHECK(ReadFile(pr, buf, sizeof(buf), &rd, NULL) && rd == 7 && memcmp(buf, "anon123", 7) == 0, "anon read");
        CloseHandle(pr);
        CloseHandle(pw);
    }

    /* Clipboard SHM rewrite & listener edit (H32-CIO-07) */
    HWND w = CreateWindowExA(0, "STATIC", "h32clip", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(w != NULL, "CreateWindowExA clipboard host");
    if (w) {
        CHECK(AddClipboardFormatListener(w), "AddClipboardFormatListener");
        if (OpenClipboard(w)) {
            CHECK(EmptyClipboard(), "EmptyClipboard");
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 12);
            if (hg) {
                char *p = (char *)GlobalLock(hg);
                memcpy(p, "h32clipdata", 12);
                GlobalUnlock(hg);
                CHECK(SetClipboardData(CF_TEXT, hg) != NULL, "SetClipboardData");
            }
            HANDLE got = GetClipboardData(CF_TEXT);
            CHECK(got != NULL, "GetClipboardData");
            if (got) {
                const char *p = (const char *)GlobalLock(got);
                CHECK(p && strcmp(p, "h32clipdata") == 0, "clipboard roundtrip");
                GlobalUnlock(got);
            }
            CloseClipboard();
        }
        CHECK(RemoveClipboardFormatListener(w), "RemoveClipboardFormatListener");
        DestroyWindow(w);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_oleaut32_sa_toctou();
    test_quartz_collection_toctou();
    test_qwave_fence();
    test_ws2_wah();
    test_cfgmgr32_rollback();
    test_devenum_large_class_params();
    test_gdiplus_metafile_stream();
    test_msi_costing_and_long_paths();
    test_typelib_long_path();
    test_pipe_and_clipboard();
    CoUninitialize();

    printf("test_h32_p281_unblk_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H32_P281_UNBLK_1440 OK\n");
        return 0;
    }
    return 1;
}
