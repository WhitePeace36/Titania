/*
 * Regression test for Hunt 24 P1-4 (raw pthread_mutex_lock / pthread_cond_wait cluster across
 * COM / WinRT / Shell / MSI / WMI / OLE / CoreMessaging / MSHTML / Satellites) and P2-2
 * (comctl32.cpp tt_ImageList_Merge artificial 4096 cap -> Win11 32768 + overflow/OOM checks).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <ole2.h>
#include <shlobj.h>
#include <wbemidl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal IDataObject / IEnumFORMATETC for OleSetClipboard / OleGetClipboard ---- */
typedef struct {
    const IEnumFORMATETCVtbl *lpVtbl;
    LONG refs;
    int pos;
} MiniEnum;

static HRESULT WINAPI me_qi(IEnumFORMATETC *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) {
        InterlockedIncrement(&((MiniEnum *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI me_ar(IEnumFORMATETC *i) { return (ULONG)InterlockedIncrement(&((MiniEnum *)i)->refs); }
static ULONG WINAPI me_rl(IEnumFORMATETC *i)
{
    ULONG r = (ULONG)InterlockedDecrement(&((MiniEnum *)i)->refs);
    if (!r) free(i);
    return r;
}
static HRESULT WINAPI me_next(IEnumFORMATETC *i, ULONG c, FORMATETC *rg, ULONG *f)
{
    MiniEnum *e = (MiniEnum *)i;
    if (f) *f = 0;
    if (!c || e->pos > 0) return S_FALSE;
    FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    rg[0] = fe;
    e->pos = 1;
    if (f) *f = 1;
    return c == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI me_skip(IEnumFORMATETC *i, ULONG c) { ((MiniEnum *)i)->pos += (int)c; return S_OK; }
static HRESULT WINAPI me_reset(IEnumFORMATETC *i) { ((MiniEnum *)i)->pos = 0; return S_OK; }
static HRESULT WINAPI me_clone(IEnumFORMATETC *i, IEnumFORMATETC **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static const IEnumFORMATETCVtbl g_me_vtbl = { me_qi, me_ar, me_rl, me_next, me_skip, me_reset, me_clone };

typedef struct {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
} MiniDO;

static HRESULT WINAPI md_qi(IDataObject *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((MiniDO *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(IDataObject *i) { return (ULONG)InterlockedIncrement(&((MiniDO *)i)->refs); }
static ULONG WINAPI md_rl(IDataObject *i) { return (ULONG)InterlockedDecrement(&((MiniDO *)i)->refs); }
static HRESULT WINAPI md_gd(IDataObject *i, FORMATETC *f, STGMEDIUM *m)
{
    (void)i;
    if (!f || !m || f->cfFormat != CF_TEXT) return DV_E_FORMATETC;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 6);
    if (!hg) return E_OUTOFMEMORY;
    char *p = (char *)GlobalLock(hg);
    memcpy(p, "hello", 6);
    GlobalUnlock(hg);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = hg;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI md_gdh(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI md_qgd(IDataObject *i, FORMATETC *f) { (void)i; return (f && f->cfFormat == CF_TEXT) ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI md_gcfe(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i; (void)a; (void)b; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI md_sd(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI md_efe(IDataObject *i, DWORD d, IEnumFORMATETC **o)
{
    (void)i;
    if (d != DATADIR_GET) { *o = NULL; return E_NOTIMPL; }
    MiniEnum *e = (MiniEnum *)calloc(1, sizeof *e);
    if (!e) { *o = NULL; return E_OUTOFMEMORY; }
    e->lpVtbl = &g_me_vtbl;
    e->refs = 1;
    *o = (IEnumFORMATETC *)e;
    return S_OK;
}
static HRESULT WINAPI md_da(IDataObject *i, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)i; (void)f; (void)fl; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI md_du(IDataObject *i, DWORD c) { (void)i; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI md_eda(IDataObject *i, IEnumSTATDATA **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_md_vtbl = { md_qi, md_ar, md_rl, md_gd, md_gdh, md_qgd, md_gcfe, md_sd, md_efe, md_da, md_du, md_eda };

/* ---- 1. comctl32: ImageList_Merge > 4096 works, > 32768 & overflow cleanly rejected ---- */
static void test_imagelist_merge(void)
{
    HIMAGELIST h1 = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 1, 1);
    HIMAGELIST h2 = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 1, 1);
    CHECK(h1 && h2, "ImageList_Create failed");
    if (!h1 || !h2) return;

    HBITMAP b1 = CreateBitmap(16, 16, 1, 32, NULL);
    HBITMAP b2 = CreateBitmap(16, 16, 1, 32, NULL);
    CHECK(ImageList_Add(h1, b1, NULL) == 0, "ImageList_Add h1");
    CHECK(ImageList_Add(h2, b2, NULL) == 0, "ImageList_Add h2");

    /* Previously rejected by artificial w64 > 4096 || h64 > 4096 cap */
    HIMAGELIST hm_w = ImageList_Merge(h1, 0, h2, 0, 5000, 0);
    CHECK(hm_w != NULL, "ImageList_Merge width 5016 (>4096) must succeed");
    if (hm_w) {
        int cx = 0, cy = 0;
        CHECK(ImageList_GetIconSize(hm_w, &cx, &cy) && cx == 5016 && cy == 16,
              "merged wide size expected 5016x16 got %dx%d", cx, cy);
        CHECK(ImageList_GetImageCount(hm_w) == 1, "merged wide count");
        ImageList_Destroy(hm_w);
    }

    HIMAGELIST hm_h = ImageList_Merge(h1, 0, h2, 0, 0, 5000);
    CHECK(hm_h != NULL, "ImageList_Merge height 5016 (>4096) must succeed");
    if (hm_h) {
        int cx = 0, cy = 0;
        CHECK(ImageList_GetIconSize(hm_h, &cx, &cy) && cx == 16 && cy == 5016,
              "merged tall size expected 16x5016 got %dx%d", cx, cy);
        ImageList_Destroy(hm_h);
    }

    /* H49-UNI-08: artificial 32768 cap lifted; overflow / impossible size cleanly rejected */
    {
        HIMAGELIST hm_big = ImageList_Merge(h1, 0, h2, 0, 32768, 0);
        CHECK(hm_big != NULL, "ImageList_Merge width 32784 (>32768) accepted (H49-UNI-08)");
        if (hm_big) {
            int cx = 0, cy = 0;
            CHECK(ImageList_GetIconSize(hm_big, &cx, &cy) && cx == 32784 && cy == 16,
                  "merged >32768 size expected 32784x16 got %dx%d", cx, cy);
            ImageList_Destroy(hm_big);
        }
    }
    CHECK(ImageList_Merge(h1, 0, h2, 0, INT_MAX, 0) == NULL, "ImageList_Merge INT_MAX rejected");
    CHECK(ImageList_Merge(h1, 0, h2, 0, 0x10000000, 0x10000000) == NULL, "ImageList_Merge overflow rejected");

    DeleteObject(b1);
    DeleteObject(b2);
    ImageList_Destroy(h1);
    ImageList_Destroy(h2);
}

/* ---- 2. winrt_classes_ext: HolographicSpaceFactory::CreateForWindow off-lock prune + SuspendThread ---- */
typedef struct HSTRING__ *HSTRING_t;
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_t, REFIID, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_t);

typedef struct IHolographicSpaceInterop_t IHolographicSpaceInterop_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IHolographicSpaceInterop_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IHolographicSpaceInterop_t *);
    ULONG (WINAPI *Release)(IHolographicSpaceInterop_t *);
    HRESULT (WINAPI *GetIids)(IHolographicSpaceInterop_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IHolographicSpaceInterop_t *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(IHolographicSpaceInterop_t *, int *);
    HRESULT (WINAPI *CreateForWindow)(IHolographicSpaceInterop_t *, HWND, REFIID, void **);
} IHolographicSpaceInteropVtbl_t;
struct IHolographicSpaceInterop_t { const IHolographicSpaceInteropVtbl_t *lpVtbl; };

static const GUID kIID_IHolographicSpace = { 0x4380dba6, 0x5e78, 0x434f, { 0x80,0x7c,0x34,0x33,0xd1,0xef,0xe8,0xb7 } };
static const GUID kIID_IHolographicSpaceInterop = { 0x5c4ee536, 0x6a98, 0x4b86, { 0xa1,0x70,0x58,0x70,0x13,0xd6,0xfd,0x4b } };

typedef struct {
    IHolographicSpaceInterop_t *interop;
    volatile LONG done;
    int fails;
} HoloCtx;

static DWORD WINAPI holo_worker(void *arg)
{
    HoloCtx *c = (HoloCtx *)arg;
    for (int i = 0; i < 40; i++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"h", 0, 0, 0, 16, 16, HWND_MESSAGE, NULL, NULL, NULL);
        if (!w) { c->fails++; continue; }
        IUnknown *sp = NULL;
        HRESULT hr = c->interop->lpVtbl->CreateForWindow(c->interop, w, &kIID_IHolographicSpace, (void **)&sp);
        if (hr != S_OK || !sp) c->fails++;
        else sp->lpVtbl->Release(sp);
        /* duplicate on same live window must return E_INVALIDARG */
        IUnknown *sp2 = NULL;
        HRESULT hr2 = c->interop->lpVtbl->CreateForWindow(c->interop, w, &kIID_IHolographicSpace, (void **)&sp2);
        if (hr2 != E_INVALIDARG) c->fails++;
        if (sp2) sp2->lpVtbl->Release(sp2);
        DestroyWindow(w);
    }
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void stress_suspend_until_done(HANDLE th, volatile LONG *done, const char *label)
{
    DWORD t0 = GetTickCount();
    for (int k = 0; k < 25 && !InterlockedCompareExchange((LONG *)done, 0, 0); k++) {
        if (SuspendThread(th) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(th);
        }
        Sleep(1);
        if (GetTickCount() - t0 > 3000) break;
    }
    DWORD wr = WaitForSingleObject(th, 3000);
    CHECK(wr == WAIT_OBJECT_0, "%s worker timed out under SuspendThread (wr=%lu)", label, (unsigned long)wr);
}

static void test_holographic_space(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;
    pfn_RoGetActivationFactory pRo = (pfn_RoGetActivationFactory)GetProcAddress(cb, "RoGetActivationFactory");
    pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)GetProcAddress(cb, "WindowsCreateString");
    pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pRo && pWcs && pWds, "combase WinRT exports");
    if (!pRo || !pWcs || !pWds) return;

    const WCHAR *cls = L"Windows.Graphics.Holographic.HolographicSpace";
    HSTRING_t hs = NULL;
    CHECK(pWcs(cls, (UINT32)wcslen(cls), &hs) == S_OK, "WindowsCreateString");
    IHolographicSpaceInterop_t *interop = NULL;
    HRESULT hr = pRo(hs, &kIID_IHolographicSpaceInterop, (void **)&interop);
    pWds(hs);
    CHECK(hr == S_OK && interop != NULL, "RoGetActivationFactory HolographicSpace hr=0x%08lx", (unsigned long)hr);
    if (!interop) return;

    HoloCtx ctx = { interop, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, holo_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread holo_worker");
    if (th) {
        stress_suspend_until_done(th, &ctx.done, "HolographicSpace");
        CloseHandle(th);
    }
    CHECK(ctx.fails == 0, "HolographicSpace worker fails=%d", ctx.fails);
    interop->lpVtbl->Release(interop);
}

/* ---- 3. wmi: NotifEnumerator::Next tt_cond_wait_look timeout, SuspendThread, and ExitProcess ---- */
typedef struct {
    IEnumWbemClassObject *en;
    HANDLE started;
} WmiWaitCtx;

static DWORD WINAPI wmi_infinite_waiter(void *arg)
{
    WmiWaitCtx *c = (WmiWaitCtx *)arg;
    SetEvent(c->started);
    IWbemClassObject *obj = NULL;
    ULONG ret = 0;
    c->en->lpVtbl->Next(c->en, WBEM_INFINITE, 1, &obj, &ret);
    if (obj) obj->lpVtbl->Release(obj);
    return 0;
}

static int run_child_wmi_exit(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWbemLocator *loc = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) != S_OK || !loc)
        return 10;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    HRESULT hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    if (hr != S_OK || !svc) return 11;

    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
    IEnumWbemClassObject *en = NULL;
    hr = svc->lpVtbl->ExecNotificationQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    SysFreeString(lang);
    SysFreeString(q);
    if (hr != S_OK || !en) return 12;

    HANDLE started = CreateEventW(NULL, TRUE, FALSE, NULL);
    WmiWaitCtx ctx = { en, started };
    HANDLE th = CreateThread(NULL, 0, wmi_infinite_waiter, &ctx, 0, NULL);
    if (!th) return 13;
    WaitForSingleObject(started, 2000);
    Sleep(25);
    /* Suspend/resume thread blocked in tt_cond_wait_look(WBEM_INFINITE) -> must never deadlock */
    for (int i = 0; i < 8; i++) {
        if (SuspendThread(th) != (DWORD)-1) {
            Sleep(2);
            ResumeThread(th);
        }
    }
    /* ExitProcess while background thread is blocked in WBEM_INFINITE Next() -> must not hang */
    ExitProcess(0);
    return 14;
}

static void test_wmi_cond_wait_and_exit(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        BSTR lang = SysAllocString(L"WQL");
        BSTR q = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
        IEnumWbemClassObject *en = NULL;
        hr = svc->lpVtbl->ExecNotificationQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
        SysFreeString(lang);
        SysFreeString(q);
        CHECK(hr == S_OK && en != NULL, "ExecNotificationQuery hr=0x%08lx", (unsigned long)hr);
        if (en) {
            IWbemClassObject *obj = NULL;
            ULONG ret = 99;
            DWORD t0 = GetTickCount();
            hr = en->lpVtbl->Next(en, 60, 1, &obj, &ret);
            DWORD dt = GetTickCount() - t0;
            CHECK(hr == WBEM_S_TIMEDOUT && ret == 0 && dt >= 30 && dt < 2000,
                  "NotifEnumerator::Next(60ms) hr=0x%08lx ret=%lu dt=%lums", (unsigned long)hr, (unsigned long)ret, (unsigned long)dt);
            en->lpVtbl->Release(en);
        }
        svc->lpVtbl->Release(svc);
    }
    loc->lpVtbl->Release(loc);

    /* Spawn child that blocks in WBEM_INFINITE Next() and calls ExitProcess(0) */
    WCHAR exe[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 32];
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-wmi-exit", exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW --child-wmi-exit gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0,
              "child WMI WBEM_INFINITE ExitProcess wr=%lu ec=%lu", (unsigned long)wr, (unsigned long)ec);
        if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ---- 4. com_runtime: BindCtx ScopedLock under SuspendThread ---- */
typedef struct {
    volatile LONG done;
    int fails;
} StressCtx;

static DWORD WINAPI bindctx_worker(void *arg)
{
    StressCtx *c = (StressCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MiniDO obj = { &g_md_vtbl, 1 };
    for (int i = 0; i < 60; i++) {
        IBindCtx *bc = NULL;
        if (CreateBindCtx(0, &bc) != S_OK || !bc) { c->fails++; continue; }
        BIND_OPTS bo = { sizeof bo, 0, STGM_READWRITE, 123 };
        if (bc->lpVtbl->SetBindOptions(bc, &bo) != S_OK) c->fails++;
        BIND_OPTS bo2 = { sizeof bo2, 0, 0, 0 };
        if (bc->lpVtbl->GetBindOptions(bc, &bo2) != S_OK || bo2.dwTickCountDeadline != 123) c->fails++;
        if (bc->lpVtbl->RegisterObjectBound(bc, (IUnknown *)&obj) != S_OK) c->fails++;
        if (bc->lpVtbl->RevokeObjectBound(bc, (IUnknown *)&obj) != S_OK) c->fails++;
        if (bc->lpVtbl->RegisterObjectParam(bc, (LPOLESTR)L"k", (IUnknown *)&obj) != S_OK) c->fails++;
        IUnknown *got = NULL;
        if (bc->lpVtbl->GetObjectParam(bc, (LPOLESTR)L"k", &got) != S_OK || got != (IUnknown *)&obj) c->fails++;
        if (got) got->lpVtbl->Release(got);
        if (bc->lpVtbl->RevokeObjectParam(bc, (LPOLESTR)L"k") != S_OK) c->fails++;
        bc->lpVtbl->ReleaseBoundObjects(bc);
        bc->lpVtbl->Release(bc);
    }
    if (obj.refs != 1) c->fails++;
    CoUninitialize();
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_bindctx_suspend(void)
{
    StressCtx ctx = { 0, 0 };
    HANDLE th = CreateThread(NULL, 0, bindctx_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread bindctx_worker");
    if (th) {
        stress_suspend_until_done(th, &ctx.done, "BindCtx");
        CloseHandle(th);
    }
    CHECK(ctx.fails == 0, "BindCtx worker fails=%d", ctx.fails);
}

/* ---- 5. oleclip: ScopedLock + off-lock GetClipboardOwner under SuspendThread ---- */
static DWORD WINAPI oleclip_worker(void *arg)
{
    StressCtx *c = (StressCtx *)arg;
    if (OleInitialize(NULL) != S_OK) { c->fails++; InterlockedExchange(&c->done, 1); return 0; }
    MiniDO src = { &g_md_vtbl, 1 };
    for (int i = 0; i < 15; i++) {
        if (OleSetClipboard((IDataObject *)&src) != S_OK) { c->fails++; break; }
        if (OleIsCurrentClipboard((IDataObject *)&src) != S_OK) c->fails++;
        IDataObject *got = NULL;
        if (OleGetClipboard(&got) == S_OK && got) {
            IEnumFORMATETC *ef = NULL;
            if (got->lpVtbl->EnumFormatEtc(got, DATADIR_GET, &ef) == S_OK && ef) {
                FORMATETC fe;
                ULONG f = 0;
                ef->lpVtbl->Next(ef, 1, &fe, &f);
                ef->lpVtbl->Release(ef);
            }
            FORMATETC req = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM sm = {0};
            if (got->lpVtbl->GetData(got, &req, &sm) == S_OK) {
                ReleaseStgMedium(&sm);
            }
            got->lpVtbl->Release(got);
        } else {
            c->fails++;
        }
        if (OleFlushClipboard() != S_OK) c->fails++;
        if (OleSetClipboard(NULL) != S_OK) c->fails++;
    }
    OleUninitialize();
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_oleclip_suspend(void)
{
    StressCtx ctx = { 0, 0 };
    HANDLE th = CreateThread(NULL, 0, oleclip_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread oleclip_worker");
    if (th) {
        stress_suspend_until_done(th, &ctx.done, "OleClip");
        CloseHandle(th);
    }
    CHECK(ctx.fails == 0, "OleClip worker fails=%d", ctx.fails);
}

/* ---- 6. coremessaging, msi_ext DualDbLock, shell32_pidl TransferSource, mshtml ---- */
typedef struct {
    DWORD dwSize;
    DWORD threadType;
    DWORD apartmentType;
} DQOptions;
typedef HRESULT (WINAPI *pfn_CreateDQC)(DQOptions, IUnknown **);

typedef UINT (WINAPI *pfn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, ULONG *);
typedef UINT (WINAPI *pfn_MsiDatabaseMergeW)(ULONG, ULONG, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(ULONG);

static const GUID kBHID_Transfer = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4,0x03,0x45,0x74,0x80,0x0e,0x24,0x98 } };
static const GUID kIID_ITransferSource = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e,0x29,0xd0,0x9f,0x93,0x53,0xe1,0x08 } };
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };

typedef struct ITransferSource_t ITransferSource_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITransferSource_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ITransferSource_t *);
    ULONG (WINAPI *Release)(ITransferSource_t *);
    HRESULT (WINAPI *Advise)(ITransferSource_t *, IUnknown *, DWORD *);
    HRESULT (WINAPI *Unadvise)(ITransferSource_t *, DWORD);
    HRESULT (WINAPI *SetProperties)(ITransferSource_t *, IUnknown *);
} ITransferSourceVtbl_t;
struct ITransferSource_t { const ITransferSourceVtbl_t *lpVtbl; };

static void test_coremessaging_msi_shell_mshtml(void)
{
    /* coremessaging */
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "LoadLibrary coremessaging.dll");
    if (cm) {
        pfn_CreateDQC pCreate = (pfn_CreateDQC)GetProcAddress(cm, "CreateDispatcherQueueController");
        CHECK(pCreate != NULL, "CreateDispatcherQueueController export");
        if (pCreate) {
            DQOptions opt = { sizeof opt, 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
            IUnknown *dqc = NULL;
            HRESULT hr = pCreate(opt, &dqc);
            CHECK(hr == S_OK && dqc != NULL, "CreateDispatcherQueueController hr=0x%08lx", (unsigned long)hr);
            if (dqc) dqc->lpVtbl->Release(dqc);
        }
    }

    /* msi_ext DualDbLock: both d1 != d2 and d1 == d2 */
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "LoadLibrary msi.dll");
    if (msi) {
        pfn_MsiOpenDatabaseW pOpen = (pfn_MsiOpenDatabaseW)GetProcAddress(msi, "MsiOpenDatabaseW");
        pfn_MsiDatabaseMergeW pMerge = (pfn_MsiDatabaseMergeW)GetProcAddress(msi, "MsiDatabaseMergeW");
        pfn_MsiCloseHandle pClose = (pfn_MsiCloseHandle)GetProcAddress(msi, "MsiCloseHandle");
        CHECK(pOpen && pMerge && pClose, "msi exports");
        if (pOpen && pMerge && pClose) {
            WCHAR tmp[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp);
            _snwprintf(f1, MAX_PATH, L"%lsh24_db1_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
            _snwprintf(f2, MAX_PATH, L"%lsh24_db2_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
            ULONG h1 = 0, h2 = 0;
            UINT r1 = pOpen(f1, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &h1);
            UINT r2 = pOpen(f2, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &h2);
            CHECK(r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS && h1 && h2, "MsiOpenDatabaseW r1=%u r2=%u", r1, r2);
            if (h1 && h2) {
                UINT m12 = pMerge(h1, h2, NULL);
                UINT m11 = pMerge(h1, h1, NULL);
                CHECK(m12 == ERROR_SUCCESS, "MsiDatabaseMergeW(h1,h2) rc=%u", m12);
                CHECK(m11 == ERROR_SUCCESS || m11 == ERROR_FUNCTION_FAILED || m11 == ERROR_INVALID_PARAMETER,
                      "MsiDatabaseMergeW(h1,h1) rc=%u", m11);
            }
            if (h1) pClose(h1);
            if (h2) pClose(h2);
            DeleteFileW(f1);
            DeleteFileW(f2);
        }
    }

    /* shell32_pidl TransferStub_s32 */
    WCHAR sh_tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, sh_tmp);
    IShellItem *si = NULL;
    HRESULT hr = SHCreateItemFromParsingName(sh_tmp, NULL, &IID_IShellItem, (void **)&si);
    CHECK(hr == S_OK && si != NULL, "SHCreateItemFromParsingName hr=0x%08lx", (unsigned long)hr);
    if (si) {
        ITransferSource_t *ts = NULL;
        hr = si->lpVtbl->BindToHandler(si, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts);
        CHECK(hr == S_OK && ts != NULL, "BindToHandler(BHID_Transfer, ITransferSource) hr=0x%08lx", (unsigned long)hr);
        if (ts) {
            MiniDO sink = { &g_md_vtbl, 1 };
            DWORD cookie = 0;
            CHECK(ts->lpVtbl->Advise(ts, (IUnknown *)&sink, &cookie) == S_OK && cookie != 0, "ITransferSource::Advise");
            CHECK(ts->lpVtbl->SetProperties(ts, NULL) == S_OK, "ITransferSource::SetProperties");
            CHECK(ts->lpVtbl->Unadvise(ts, cookie) == S_OK, "ITransferSource::Unadvise");
            CHECK(sink.refs == 1, "ITransferSource sink refs=%ld", (long)sink.refs);
            ts->lpVtbl->Release(ts);
        }
        si->lpVtbl->Release(si);
    }

    /* p2_web_mshtml_classes HTMLDocument */
    IDispatch *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        LPOLESTR nm = (LPOLESTR)L"title";
        DISPID id = DISPID_UNKNOWN;
        hr = doc->lpVtbl->GetIDsOfNames(doc, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id);
        CHECK(hr == S_OK, "HTMLDocument GetIDsOfNames(title) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_BSTR;
            arg.bstrVal = SysAllocString(L"h24-title");
            DISPID put_id = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &arg, &put_id, 1, 1 };
            hr = doc->lpVtbl->Invoke(doc, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            VariantClear(&arg);
            CHECK(hr == S_OK, "HTMLDocument put_title hr=0x%08lx", (unsigned long)hr);

            DISPPARAMS dp_get = { NULL, NULL, 0, 0 };
            VARIANT out;
            VariantInit(&out);
            hr = doc->lpVtbl->Invoke(doc, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp_get, &out, NULL, NULL);
            CHECK(hr == S_OK && out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"h24-title") == 0,
                  "HTMLDocument get_title hr=0x%08lx vt=%u", (unsigned long)hr, out.vt);
            VariantClear(&out);
        }
        doc->lpVtbl->Release(doc);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-wmi-exit") == 0)
        return run_child_wmi_exit();

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_imagelist_merge();
    test_holographic_space();
    test_wmi_cond_wait_and_exit();
    test_bindctx_suspend();
    test_oleclip_suspend();
    test_coremessaging_msi_shell_mshtml();

    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H24_COM_P14_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H24_COM_P14_1440 OK\n");
    return 0;
}
