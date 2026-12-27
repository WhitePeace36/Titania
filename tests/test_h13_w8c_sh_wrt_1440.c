/*
 * Hunt-13 Wave 8C Regression Test (Shell32/Shlwapi & WinRT):
 *   - H13O-2:  shell32_folder.cpp PIDL TOCTOU (walk/last_item/below/CompareIDs/BindToObject),
 *              BindToObject bad riid, unprobed namespace-extension COM call, & SEH unwind leak.
 *   - H13O-6:  winrt_net.cpp GetSortedEndpointPairs bounded iteration + SEH unwind leaks,
 *              and ObjView::IndexOf target SEH unwind leak.
 *   - H13O-9:  shell32_fs.cpp ClassMoniker::BindToObject & SHPropStgCreate/ReadMultiple/WriteMultiple
 *              COM slot probes, AppCall, & SEH unwind leaks.
 *   - H13O-15: shell32_menu.cpp ContextMenu::folder() SEH unwind leak on IPersistFolder2::GetCurFolder.
 *   - H13O-16: shell32_menu.cpp & winrt.cpp NX callback probes (CDefFolderMenu_Create2,
 *              RoRegisterActivationFactories, RoGetParameterizedTypeInstanceIID).
 *   - H13O-17: winrt_classes_ext.cpp ObservableStringMapImpl smoke (+ dual-arch alignas(8) static_assert).
 *   - H13O-18: shlwapi_stream.cpp SHCreateStreamOnFileEx smoke (new (std::nothrow) FileStream).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE01308C0u

static jmp_buf g_jmp;
static volatile LONG g_catch_armed = 0;
static volatile DWORD g_catch_tid = 0;
static volatile DWORD g_caught_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        GetCurrentThreadId() == g_catch_tid &&
        (ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) &&
        InterlockedExchange(&g_catch_armed, 0)) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    volatile int caught_ = 1; \
    g_caught_code = 0; \
    g_catch_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_catch_armed, 1); \
    if (!setjmp(g_jmp)) { stmt; caught_ = 0; InterlockedExchange(&g_catch_armed, 0); } \
    caught_; \
})

/* ================================================================== H13O-2 (shell32_folder) */

DEFINE_GUID(CLSID_TestNsExt_1440, 0x91a7c4d2, 0x5f31, 0x4b12, 0x8a, 0x11, 0x44, 0x77, 0x88, 0x99, 0x14, 0x40);
DEFINE_GUID(CLSID_TestChild_1440, 0x91a7c4d3, 0x5f31, 0x4b12, 0x8a, 0x11, 0x44, 0x77, 0x88, 0x99, 0x14, 0x41);

typedef struct {
    IShellFolderVtbl *lpVtbl;
    LONG refs;
    int throw_bind;
} MockNsExtFolder;

static HRESULT WINAPI nsext_qi(IShellFolder *s, REFIID iid, void **out)
{
    MockNsExtFolder *m = (MockNsExtFolder *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IShellFolder)) {
        InterlockedIncrement(&m->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nsext_addref(IShellFolder *s) { return (ULONG)InterlockedIncrement(&((MockNsExtFolder *)s)->refs); }
static ULONG WINAPI nsext_release(IShellFolder *s) { return (ULONG)InterlockedDecrement(&((MockNsExtFolder *)s)->refs); }
static HRESULT WINAPI nsext_parse(IShellFolder *s, HWND h, IBindCtx *b, LPOLESTR n, ULONG *e, PIDLIST_RELATIVE *p, ULONG *a)
{ (void)s;(void)h;(void)b;(void)n;(void)e;(void)p;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI nsext_enum(IShellFolder *s, HWND h, SHCONTF f, IEnumIDList **e)
{ (void)s;(void)h;(void)f;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI nsext_bind(IShellFolder *s, PCUIDLIST_RELATIVE pidl, IBindCtx *pbc, REFIID riid, void **out)
{
    MockNsExtFolder *m = (MockNsExtFolder *)s;
    (void)pidl; (void)pbc; (void)riid; (void)out;
    if (m->throw_bind) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_NOTIMPL;
}

static IShellFolderVtbl g_nsext_vtbl_throw = {
    nsext_qi, nsext_addref, nsext_release, nsext_parse, nsext_enum, nsext_bind,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static IShellFolderVtbl g_nsext_vtbl_nullslot = {
    nsext_qi, nsext_addref, nsext_release, nsext_parse, nsext_enum, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct {
    IPersistFolderVtbl *lpVtbl;
    LONG refs;
    int throw_init;
    MockNsExtFolder *folder;
} MockNsExtPersist;

static HRESULT WINAPI nsp_qi(IPersistFolder *s, REFIID iid, void **out)
{
    MockNsExtPersist *p = (MockNsExtPersist *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist) || IsEqualIID(iid, &IID_IPersistFolder)) {
        InterlockedIncrement(&p->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IShellFolder) && p->folder) {
        InterlockedIncrement(&p->folder->refs);
        *out = p->folder;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nsp_addref(IPersistFolder *s) { return (ULONG)InterlockedIncrement(&((MockNsExtPersist *)s)->refs); }
static ULONG WINAPI nsp_release(IPersistFolder *s) { return (ULONG)InterlockedDecrement(&((MockNsExtPersist *)s)->refs); }
static HRESULT WINAPI nsp_clsid(IPersistFolder *s, CLSID *c) { (void)s; *c = CLSID_TestNsExt_1440; return S_OK; }
static HRESULT WINAPI nsp_init(IPersistFolder *s, PCIDLIST_ABSOLUTE pidl)
{
    MockNsExtPersist *p = (MockNsExtPersist *)s;
    (void)pidl;
    if (p->throw_init) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static IPersistFolderVtbl g_nsp_vtbl = { nsp_qi, nsp_addref, nsp_release, nsp_clsid, nsp_init };

typedef struct {
    IClassFactoryVtbl *lpVtbl;
    LONG refs;
    MockNsExtPersist *persist;
} MockNsExtCF;

static HRESULT WINAPI nscf_qi(IClassFactory *s, REFIID iid, void **out)
{
    MockNsExtCF *c = (MockNsExtCF *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&c->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nscf_addref(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((MockNsExtCF *)s)->refs); }
static ULONG WINAPI nscf_release(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((MockNsExtCF *)s)->refs); }
static HRESULT WINAPI nscf_create(IClassFactory *s, IUnknown *outer, REFIID iid, void **out)
{
    MockNsExtCF *c = (MockNsExtCF *)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return c->persist->lpVtbl->QueryInterface((IPersistFolder *)c->persist, iid, out);
}
static HRESULT WINAPI nscf_lock(IClassFactory *s, BOOL f) { (void)s;(void)f; return S_OK; }
static IClassFactoryVtbl g_nscf_vtbl = { nscf_qi, nscf_addref, nscf_release, nscf_create, nscf_lock };

static void make_reg_item(uint8_t *dst, const GUID *g)
{
    memset(dst, 0, 20);
    dst[0] = 20;
    dst[1] = 0;
    dst[2] = 0x1F;
    dst[3] = 0x50;
    memcpy(dst + 4, g, 16);
}

typedef struct {
    volatile LONG stop;
    volatile uint16_t *cb_ptr;
} PidlMutCtx;

static DWORD WINAPI pidl_mutator_thread(void *arg)
{
    PidlMutCtx *ctx = (PidlMutCtx *)arg;
    static const uint16_t vals[4] = { 20, 0, 1, 0xFFFF };
    unsigned i = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        *ctx->cb_ptr = vals[i & 3];
        i++;
    }
    *ctx->cb_ptr = 20;
    return 0;
}

typedef struct {
    volatile LONG done;
} WatchdogCtx;

static DWORD WINAPI toctou_watchdog_thread(void *arg)
{
    WatchdogCtx *w = (WatchdogCtx *)arg;
    for (int i = 0; i < 200; i++) {
        if (InterlockedCompareExchange(&w->done, 0, 0)) return 0;
        Sleep(10);
    }
    printf("FAIL: H13O-2 PIDL TOCTOU loop hung (>2s)\n");
    fflush(stdout);
    ExitProcess(1);
    return 0;
}

typedef struct {
    IFileSystemBindDataVtbl *lpVtbl;
    LONG refs;
} MockFsBindData;
static HRESULT WINAPI fsbd_qi(IFileSystemBindData *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI fsbd_addref(IFileSystemBindData *s) { return (ULONG)InterlockedIncrement(&((MockFsBindData *)s)->refs); }
static ULONG WINAPI fsbd_release(IFileSystemBindData *s) { return (ULONG)InterlockedDecrement(&((MockFsBindData *)s)->refs); }
static HRESULT WINAPI fsbd_set(IFileSystemBindData *s, const WIN32_FIND_DATAW *fd) { (void)s;(void)fd; return S_OK; }
static HRESULT WINAPI fsbd_get(IFileSystemBindData *s, WIN32_FIND_DATAW *fd) { (void)s; memset(fd, 0, sizeof(*fd)); return S_OK; }
static IFileSystemBindDataVtbl g_fsbd_vtbl = { fsbd_qi, fsbd_addref, fsbd_release, fsbd_set, fsbd_get };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    MockFsBindData *bd;
} MockBindUnkThrowRel;
static HRESULT WINAPI bdu_qi(IUnknown *s, REFIID i, void **o)
{
    MockBindUnkThrowRel *m = (MockBindUnkThrowRel *)s;
    if (IsEqualIID(i, &IID_IFileSystemBindData)) {
        InterlockedIncrement(&m->bd->refs);
        *o = m->bd;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bdu_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockBindUnkThrowRel *)s)->refs); }
static ULONG WINAPI bdu_release(IUnknown *s)
{
    InterlockedDecrement(&((MockBindUnkThrowRel *)s)->refs);
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return 0;
}
static IUnknownVtbl g_bdu_vtbl = { bdu_qi, bdu_addref, bdu_release };

typedef struct {
    IBindCtxVtbl *lpVtbl;
    MockBindUnkThrowRel *unk;
} MockBindCtx;
static HRESULT WINAPI bc_qi(IBindCtx *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI bc_addref(IBindCtx *s) { (void)s; return 1; }
static ULONG WINAPI bc_release(IBindCtx *s) { (void)s; return 1; }
static HRESULT WINAPI bc_getparam(IBindCtx *s, LPOLESTR key, IUnknown **out)
{
    MockBindCtx *m = (MockBindCtx *)s;
    (void)key;
    InterlockedIncrement(&m->unk->refs);
    *out = (IUnknown *)m->unk;
    return S_OK;
}
static IBindCtxVtbl g_bc_vtbl = { bc_qi, bc_addref, bc_release, NULL, NULL, NULL, NULL, NULL, NULL, NULL, bc_getparam, NULL, NULL };

static void test_h13o2_shell32_folder(void)
{
    IShellFolder *desktop = NULL;
    HRESULT hr = SHGetDesktopFolder(&desktop);
    CHECK(SUCCEEDED(hr) && desktop != NULL, "SHGetDesktopFolder hr=0x%lx", hr);
    if (!desktop) return;

    /* 0. CreateViewObject bad riid (review finding #2) + bind_find_data u->Release() SEH unwind (finding #4) */
    {
        void *vout = (void *)0x1;
        volatile HRESULT vhr = S_OK;
        int vcaught = CATCH_EXC(vhr = IShellFolder_CreateViewObject(desktop, NULL, (REFIID)(uintptr_t)0x1000, &vout));
        CHECK(!vcaught && vhr == E_POINTER && vout == NULL,
              "CreateViewObject bad riid caught=%d code=0x%lx hr=0x%lx out=%p", vcaught, g_caught_code, vhr, vout);

        MockFsBindData bd = { &g_fsbd_vtbl, 0 };
        MockBindUnkThrowRel bu = { &g_bdu_vtbl, 0, &bd };
        MockBindCtx bc = { &g_bc_vtbl, &bu };
        PIDLIST_RELATIVE dummy_pidl = NULL;
        WCHAR fake_path[] = L"C:\\h13o2_nonexistent_1440";
        vcaught = CATCH_EXC(IShellFolder_ParseDisplayName(desktop, NULL, (IBindCtx *)&bc, fake_path, NULL, &dummy_pidl, NULL));
        CHECK(vcaught && g_caught_code == TEST_EXC_CODE, "bind_find_data u->Release SEH caught=%d code=0x%lx", vcaught, g_caught_code);
        CHECK(bd.refs == 0 && bu.refs == 0, "bind_find_data d leaked on u->Release SEH: bd=%ld bu=%ld", bd.refs, bu.refs);
        if (dummy_pidl) CoTaskMemFree(dummy_pidl);
    }

    /* 1. BindToObject bad riid on a non-dir FS item (must not crash) */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h13", 0, tmp_file);
    PIDLIST_RELATIVE file_pidl = NULL;
    hr = IShellFolder_ParseDisplayName(desktop, NULL, NULL, tmp_file, NULL, &file_pidl, NULL);
    CHECK(SUCCEEDED(hr) && file_pidl != NULL, "ParseDisplayName temp file hr=0x%lx", hr);
    if (file_pidl) {
        void *out = (void *)0x1;
        volatile HRESULT bhr = S_OK;
        int caught = CATCH_EXC(bhr = IShellFolder_BindToObject(desktop, file_pidl, NULL, (REFIID)(uintptr_t)0x1000, &out));
        CHECK(!caught && bhr == E_POINTER && out == NULL,
              "BindToObject bad riid caught=%d code=0x%lx hr=0x%lx", caught, g_caught_code, bhr);
        CoTaskMemFree(file_pidl);
    }
    DeleteFileW(tmp_file);

    /* 2. Namespace extension: SEH throw in ext->BindToObject, null slot 5, and SEH throw in pf->Initialize */
    MockNsExtFolder ext_folder = { &g_nsext_vtbl_throw, 0, 1 };
    MockNsExtPersist ext_persist = { &g_nsp_vtbl, 0, 0, &ext_folder };
    MockNsExtCF ext_cf = { &g_nscf_vtbl, 1, &ext_persist };
    DWORD reg_cookie = 0;
    hr = CoRegisterClassObject(&CLSID_TestNsExt_1440, (IUnknown *)&ext_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject nsext hr=0x%lx", hr);
    if (SUCCEEDED(hr)) {
        uint8_t two_item[42];
        make_reg_item(two_item, &CLSID_TestNsExt_1440);
        make_reg_item(two_item + 20, &CLSID_TestChild_1440);
        two_item[40] = 0; two_item[41] = 0;

        /* 2a. ext->BindToObject raises SEH -> ext refcount must drop to 0 */
        void *out = NULL;
        int caught = CATCH_EXC(IShellFolder_BindToObject(desktop, (PCUIDLIST_RELATIVE)two_item, NULL, &IID_IShellFolder, &out));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "nsext SEH caught=%d code=0x%lx", caught, g_caught_code);
        CHECK(ext_folder.refs == 0, "H13O-2 ext_folder leaked on SEH unwind: refs=%ld", ext_folder.refs);
        CHECK(ext_persist.refs == 0, "H13O-2 ext_persist refs=%ld", ext_persist.refs);

        /* 2b. ext with NULL BindToObject slot 5 -> returns E_FAIL without crash and releases ext */
        ext_folder.lpVtbl = &g_nsext_vtbl_nullslot;
        ext_folder.refs = 0;
        volatile HRESULT bhr = S_OK;
        caught = CATCH_EXC(bhr = IShellFolder_BindToObject(desktop, (PCUIDLIST_RELATIVE)two_item, NULL, &IID_IShellFolder, &out));
        CHECK(!caught && FAILED(bhr), "H13O-2 null BindToObject slot caught=%d code=0x%lx hr=0x%lx", caught, g_caught_code, bhr);
        CHECK(ext_folder.refs == 0, "H13O-2 ext_folder leaked on null slot: refs=%ld", ext_folder.refs);

        /* 2c. pf->Initialize raises SEH -> pf refcount must drop to 0 */
        ext_persist.throw_init = 1;
        ext_persist.refs = 0;
        caught = CATCH_EXC(IShellFolder_BindToObject(desktop, (PCUIDLIST_RELATIVE)two_item, NULL, &IID_IShellFolder, &out));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-2 pf->Initialize SEH caught=%d code=0x%lx", caught, g_caught_code);
        CHECK(ext_persist.refs == 0, "H13O-2 ext_persist leaked on Initialize SEH: refs=%ld", ext_persist.refs);

        CoRevokeClassObject(reg_cookie);
    }

    /* 3. PIDL TOCTOU race with PAGE_NOACCESS guard page immediately after PIDL */
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        uint8_t *race_pidl = pages + 4096 - 42;
        make_reg_item(race_pidl, &CLSID_TestChild_1440);
        make_reg_item(race_pidl + 20, &CLSID_TestChild_1440);
        race_pidl[40] = 0; race_pidl[41] = 0;

        uint8_t stable_pidl[22];
        make_reg_item(stable_pidl, &CLSID_TestChild_1440);
        stable_pidl[20] = 0; stable_pidl[21] = 0;

        WatchdogCtx wctx = { 0 };
        HANDLE hwd = CreateThread(NULL, 0, toctou_watchdog_thread, &wctx, 0, NULL);
        PidlMutCtx mctx = { 0, (volatile uint16_t *)race_pidl };
        HANDLE hmut = CreateThread(NULL, 0, pidl_mutator_thread, &mctx, 0, NULL);

        int faulted = 0;
        for (int i = 0; i < 1500 && !faulted; i++) {
            STRRET sr;
            memset(&sr, 0, sizeof(sr));
            int c1 = CATCH_EXC({
                HRESULT r = IShellFolder_GetDisplayNameOf(desktop, (PCUITEMID_CHILD)race_pidl, SHGDN_NORMAL, &sr);
                if (SUCCEEDED(r) && sr.uType == STRRET_WSTR && sr.pOleStr) CoTaskMemFree(sr.pOleStr);
            });
            int c2 = CATCH_EXC(IShellFolder_CompareIDs(desktop, 0, (PCUIDLIST_RELATIVE)race_pidl, (PCUIDLIST_RELATIVE)stable_pidl));
            void *out = NULL;
            int c3 = CATCH_EXC({
                HRESULT r = IShellFolder_BindToObject(desktop, (PCUIDLIST_RELATIVE)race_pidl, NULL, &IID_IShellFolder, &out);
                if (SUCCEEDED(r) && out) IUnknown_Release((IUnknown *)out);
            });
            if (c1 || c2 || c3) faulted = 1;
        }
        InterlockedExchange(&mctx.stop, 1);
        WaitForSingleObject(hmut, 2000);
        CloseHandle(hmut);
        InterlockedExchange(&wctx.done, 1);
        WaitForSingleObject(hwd, 2000);
        CloseHandle(hwd);
        CHECK(!faulted, "H13O-2 PIDL TOCTOU faulted with code=0x%lx", g_caught_code);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    IShellFolder_Release(desktop);
}

/* ================================================================== H13O-6 (winrt_net) */

typedef void *HSTRING_;
typedef struct IInspectable_T IInspectable_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInspectable_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IInspectable_T *);
    ULONG (WINAPI *Release)(IInspectable_T *);
    HRESULT (WINAPI *GetIids)(IInspectable_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInspectable_T *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IInspectable_T *, int *);
} IInspectableVtbl_T;
struct IInspectable_T { IInspectableVtbl_T *lpVtbl; };

typedef struct IIterator_T IIterator_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IIterator_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IIterator_T *);
    ULONG (WINAPI *Release)(IIterator_T *);
    HRESULT (WINAPI *GetIids)(IIterator_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IIterator_T *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IIterator_T *, int *);
    HRESULT (WINAPI *get_Current)(IIterator_T *, IInspectable_T **);
    HRESULT (WINAPI *get_HasCurrent)(IIterator_T *, BYTE *);
    HRESULT (WINAPI *MoveNext)(IIterator_T *, BYTE *);
    HRESULT (WINAPI *GetMany)(IIterator_T *, UINT32, IInspectable_T **, UINT32 *);
} IIteratorVtbl_T;
struct IIterator_T { IIteratorVtbl_T *lpVtbl; };

typedef struct IIterable_T IIterable_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IIterable_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IIterable_T *);
    ULONG (WINAPI *Release)(IIterable_T *);
    HRESULT (WINAPI *GetIids)(IIterable_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IIterable_T *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IIterable_T *, int *);
    HRESULT (WINAPI *First)(IIterable_T *, IIterator_T **);
} IIterableVtbl_T;
struct IIterable_T { IIterableVtbl_T *lpVtbl; };

typedef struct IVectorView_T IVectorView_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVectorView_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IVectorView_T *);
    ULONG (WINAPI *Release)(IVectorView_T *);
    HRESULT (WINAPI *GetIids)(IVectorView_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IVectorView_T *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IVectorView_T *, int *);
    HRESULT (WINAPI *GetAt)(IVectorView_T *, UINT32, IInspectable_T **);
    HRESULT (WINAPI *get_Size)(IVectorView_T *, UINT32 *);
    HRESULT (WINAPI *IndexOf)(IVectorView_T *, IInspectable_T *, UINT32 *, BYTE *);
    HRESULT (WINAPI *GetMany)(IVectorView_T *, UINT32, UINT32, IInspectable_T **, UINT32 *);
} IVectorViewVtbl_T;
struct IVectorView_T { IVectorViewVtbl_T *lpVtbl; };

typedef struct INetworkInformationStatics_T INetworkInformationStatics_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INetworkInformationStatics_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(INetworkInformationStatics_T *);
    ULONG (WINAPI *Release)(INetworkInformationStatics_T *);
    HRESULT (WINAPI *GetIids)(INetworkInformationStatics_T *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(INetworkInformationStatics_T *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(INetworkInformationStatics_T *, int *);
    HRESULT (WINAPI *GetConnectionProfiles)(INetworkInformationStatics_T *, IVectorView_T **);
    HRESULT (WINAPI *GetInternetConnectionProfile)(INetworkInformationStatics_T *, void **);
    HRESULT (WINAPI *GetLanIdentifiers)(INetworkInformationStatics_T *, IVectorView_T **);
    HRESULT (WINAPI *GetHostNames)(INetworkInformationStatics_T *, IVectorView_T **);
    HRESULT (WINAPI *GetProxyConfigurationAsync)(INetworkInformationStatics_T *, IInspectable_T *, void **);
    HRESULT (WINAPI *GetSortedEndpointPairs)(INetworkInformationStatics_T *, IIterable_T *, UINT32, IVectorView_T **);
} INetworkInformationStaticsVtbl_T;
struct INetworkInformationStatics_T { INetworkInformationStaticsVtbl_T *lpVtbl; };

DEFINE_GUID(IID_INetworkInformationStatics_T, 0x5074f851, 0x950d, 0x4165, 0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea);

typedef struct {
    IInspectable_T iface;
    LONG refs;
    int throw_qi;
} MockEpItem;

static HRESULT WINAPI ep_qi(IInspectable_T *s, REFIID iid, void **out)
{
    MockEpItem *m = (MockEpItem *)s;
    if (m->throw_qi) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (IsEqualIID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&m->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ep_addref(IInspectable_T *s) { return (ULONG)InterlockedIncrement(&((MockEpItem *)s)->refs); }
static ULONG WINAPI ep_release(IInspectable_T *s) { return (ULONG)InterlockedDecrement(&((MockEpItem *)s)->refs); }
static HRESULT WINAPI ep_iids(IInspectable_T *s, ULONG *c, GUID **g) { (void)s;*c=0;*g=NULL; return S_OK; }
static HRESULT WINAPI ep_name(IInspectable_T *s, HSTRING_ *n) { (void)s;*n=NULL; return S_OK; }
static HRESULT WINAPI ep_trust(IInspectable_T *s, int *t) { (void)s;*t=0; return S_OK; }
static IInspectableVtbl_T g_ep_vtbl = { ep_qi, ep_addref, ep_release, ep_iids, ep_name, ep_trust };

typedef struct {
    IIterator_T iface;
    LONG refs;
    int mode; /* 0 = infinite item, 1 = infinite NULL, 2 = yield 1 then throw MoveNext, 3 = yield 1 then stop, 4 = yield 1 then E_FAIL + throw Release */
    int steps;
    int exceeded;
    MockEpItem *item;
} MockEpIter;

static HRESULT WINAPI it_qi(IIterator_T *s, REFIID iid, void **out) { (void)s;(void)iid;*out=NULL; return E_NOINTERFACE; }
static ULONG WINAPI it_addref(IIterator_T *s) { return (ULONG)InterlockedIncrement(&((MockEpIter *)s)->refs); }
static ULONG WINAPI it_release(IIterator_T *s)
{
    MockEpIter *m = (MockEpIter *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->mode == 4) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI it_iids(IIterator_T *s, ULONG *c, GUID **g) { (void)s;*c=0;*g=NULL; return S_OK; }
static HRESULT WINAPI it_name(IIterator_T *s, HSTRING_ *n) { (void)s;*n=NULL; return S_OK; }
static HRESULT WINAPI it_trust(IIterator_T *s, int *t) { (void)s;*t=0; return S_OK; }
static HRESULT WINAPI it_cur(IIterator_T *s, IInspectable_T **v)
{
    MockEpIter *m = (MockEpIter *)s;
    if (m->mode == 1) { *v = NULL; return S_OK; }
    InterlockedIncrement(&m->item->refs);
    *v = &m->item->iface;
    return S_OK;
}
static HRESULT WINAPI it_has(IIterator_T *s, BYTE *v)
{
    MockEpIter *m = (MockEpIter *)s;
    if (m->mode == 3 && m->steps >= 1) { *v = 0; return S_OK; }
    if ((m->mode == 0 || m->mode == 1) && m->steps >= 70000) { *v = 0; return S_OK; }
    *v = 1;
    return S_OK;
}
static HRESULT WINAPI it_next(IIterator_T *s, BYTE *v)
{
    MockEpIter *m = (MockEpIter *)s;
    m->steps++;
    if (m->mode == 2) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (m->mode == 4) { *v = 0; return E_FAIL; }
    if (m->mode == 3) { *v = 0; return S_OK; }
    if (m->steps >= 70000) {
        m->exceeded = 1;
        *v = 0;
        return S_OK;
    }
    *v = 1;
    return S_OK;
}
static HRESULT WINAPI it_many(IIterator_T *s, UINT32 c, IInspectable_T **i, UINT32 *a) { (void)s;(void)c;(void)i;*a=0; return S_OK; }
static IIteratorVtbl_T g_it_vtbl = { it_qi, it_addref, it_release, it_iids, it_name, it_trust, it_cur, it_has, it_next, it_many };

typedef struct {
    IIterable_T iface;
    MockEpIter *iter;
} MockEpIterable;

static HRESULT WINAPI ib_qi(IIterable_T *s, REFIID iid, void **out) { (void)s;(void)iid;*out=NULL; return E_NOINTERFACE; }
static ULONG WINAPI ib_addref(IIterable_T *s) { (void)s; return 1; }
static ULONG WINAPI ib_release(IIterable_T *s) { (void)s; return 1; }
static HRESULT WINAPI ib_iids(IIterable_T *s, ULONG *c, GUID **g) { (void)s;*c=0;*g=NULL; return S_OK; }
static HRESULT WINAPI ib_name(IIterable_T *s, HSTRING_ *n) { (void)s;*n=NULL; return S_OK; }
static HRESULT WINAPI ib_trust(IIterable_T *s, int *t) { (void)s;*t=0; return S_OK; }
static HRESULT WINAPI ib_first(IIterable_T *s, IIterator_T **out)
{
    MockEpIterable *m = (MockEpIterable *)s;
    InterlockedIncrement(&m->iter->refs);
    *out = &m->iter->iface;
    return S_OK;
}
static IIterableVtbl_T g_ib_vtbl = { ib_qi, ib_addref, ib_release, ib_iids, ib_name, ib_trust, ib_first };

typedef HRESULT (WINAPI *PFN_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *PFN_WindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *PFN_RoGetActivationFactory)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *PFN_RoActivateInstance)(HSTRING_, IInspectable_T **);
typedef HRESULT (WINAPI *PFN_RoRegisterActivationFactories)(HSTRING_ *, void **, UINT32, void **);
typedef HRESULT (WINAPI *PFN_RoRevokeActivationFactories)(void *);
typedef HRESULT (WINAPI *PFN_RoGetParameterizedTypeInstanceIID)(UINT32, const WCHAR **, const void *, GUID *, HANDLE *);

static void test_h13o6_winrt_net(HMODULE combase)
{
    PFN_WindowsCreateString pWCS = (PFN_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    PFN_WindowsDeleteString pWDS = (PFN_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    PFN_RoGetActivationFactory pGAF = (PFN_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    CHECK(pWCS && pWDS && pGAF, "combase WinRT exports");
    if (!pWCS || !pWDS || !pGAF) return;

    const WCHAR *cls = L"Windows.Networking.Connectivity.NetworkInformation";
    HSTRING_ hcls = NULL;
    HRESULT hr = pWCS(cls, (UINT32)wcslen(cls), &hcls);
    CHECK(SUCCEEDED(hr) && hcls, "WindowsCreateString NetInfo hr=0x%lx", hr);
    INetworkInformationStatics_T *ni = NULL;
    hr = pGAF(hcls, &IID_INetworkInformationStatics_T, (void **)&ni);
    pWDS(hcls);
    CHECK(SUCCEEDED(hr) && ni, "RoGetActivationFactory NetInfo hr=0x%lx", hr);
    if (!ni) return;

    /* 1. Large iterator (>65536 items): dynamic growth without artificial cap (3a07aefdb) */
    MockEpItem ep_item = { { &g_ep_vtbl }, 0, 0 };
    MockEpIter iter = { { &g_it_vtbl }, 0, 0, 0, 0, &ep_item };
    MockEpIterable iterable = { { &g_ib_vtbl }, &iter };
    IVectorView_T *view = NULL;
    hr = ni->lpVtbl->GetSortedEndpointPairs(ni, &iterable.iface, 0, &view);
    UINT32 vsz = 0;
    CHECK(hr == S_OK && iter.exceeded && iter.steps == 70000 && view != NULL,
          "H13O-6 large item iter: hr=0x%lx exceeded=%d steps=%d view=%p", hr, iter.exceeded, iter.steps, view);
    CHECK(view && view->lpVtbl->get_Size(view, &vsz) == S_OK && vsz == 70000,
          "H13O-6 large item view size: sz=%u", vsz);
    if (view) { view->lpVtbl->Release(view); view = NULL; }
    CHECK(iter.refs == 0 && ep_item.refs == 0, "H13O-6 large item refs: iter=%ld item=%ld", iter.refs, ep_item.refs);

    /* 2. Large iterator with NULL items (>65536 steps): skips NULLs without artificial cap */
    iter.refs = 0; iter.mode = 1; iter.steps = 0; iter.exceeded = 0;
    hr = ni->lpVtbl->GetSortedEndpointPairs(ni, &iterable.iface, 0, &view);
    vsz = 99;
    CHECK(hr == S_OK && iter.exceeded && iter.steps == 70000 && view != NULL &&
          view->lpVtbl->get_Size(view, &vsz) == S_OK && vsz == 0,
          "H13O-6 large NULL iter: hr=0x%lx exceeded=%d steps=%d sz=%u", hr, iter.exceeded, iter.steps, vsz);
    if (view) { view->lpVtbl->Release(view); view = NULL; }
    CHECK(iter.refs == 0, "H13O-6 large NULL iter refs=%ld", iter.refs);

    /* 3. SEH unwind inside MoveNext: must release both iter and already-collected ep_item */
    ep_item.refs = 0; iter.refs = 0; iter.mode = 2; iter.steps = 0; iter.exceeded = 0;
    int caught = CATCH_EXC(ni->lpVtbl->GetSortedEndpointPairs(ni, &iterable.iface, 0, &view));
    CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-6 MoveNext SEH caught=%d code=0x%lx", caught, g_caught_code);
    CHECK(iter.refs == 0 && ep_item.refs == 0, "H13O-6 MoveNext SEH leak: iter=%ld item=%ld", iter.refs, ep_item.refs);

    /* 3b. Error from MoveNext + SEH inside it->Release(): must still release view & collected ep_item (review finding #1) */
    ep_item.refs = 0; iter.refs = 0; iter.mode = 4; iter.steps = 0; iter.exceeded = 0;
    caught = CATCH_EXC(ni->lpVtbl->GetSortedEndpointPairs(ni, &iterable.iface, 0, &view));
    CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-6 it->Release SEH caught=%d code=0x%lx", caught, g_caught_code);
    CHECK(iter.refs == 0 && ep_item.refs == 0, "H13O-6 it->Release SEH view leak: iter=%ld item=%ld", iter.refs, ep_item.refs);

    /* 4. ObjView::IndexOf SEH unwind: must release target */
    ep_item.refs = 0; ep_item.throw_qi = 0;
    iter.refs = 0; iter.mode = 3; iter.steps = 0; iter.exceeded = 0;
    hr = ni->lpVtbl->GetSortedEndpointPairs(ni, &iterable.iface, 0, &view);
    CHECK(SUCCEEDED(hr) && view != NULL, "H13O-6 1-item GetSortedEndpointPairs hr=0x%lx", hr);
    if (view) {
        MockEpItem target = { { &g_ep_vtbl }, 1, 0 };
        ep_item.throw_qi = 1;
        UINT32 idx = 0;
        BYTE found = 0;
        caught = CATCH_EXC(view->lpVtbl->IndexOf(view, &target.iface, &idx, &found));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-6 IndexOf SEH caught=%d code=0x%lx", caught, g_caught_code);
        CHECK(target.refs == 1, "H13O-6 IndexOf target leaked on SEH: refs=%ld", target.refs);
        ep_item.throw_qi = 0;
        view->lpVtbl->Release(view);
        CHECK(ep_item.refs == 0, "H13O-6 view Release ep_item refs=%ld", ep_item.refs);
    }

    ni->lpVtbl->Release(ni);
}

/* ================================================================== H13O-9 (shell32_fs) */

typedef struct {
    IClassActivatorVtbl *lpVtbl;
    LONG refs;
    int throw_get;
} MockAct;

static HRESULT WINAPI act_qi(IClassActivator *s, REFIID iid, void **out) { (void)s;(void)iid;*out=NULL; return E_NOINTERFACE; }
static ULONG WINAPI act_addref(IClassActivator *s) { return (ULONG)InterlockedIncrement(&((MockAct *)s)->refs); }
static ULONG WINAPI act_release(IClassActivator *s) { return (ULONG)InterlockedDecrement(&((MockAct *)s)->refs); }
static HRESULT WINAPI act_get(IClassActivator *s, REFCLSID c, DWORD ctx, LCID l, REFIID r, void **out)
{
    MockAct *m = (MockAct *)s;
    (void)c;(void)ctx;(void)l;(void)r;(void)out;
    if (m->throw_get) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_NOINTERFACE;
}
static IClassActivatorVtbl g_act_vtbl_throw = { act_qi, act_addref, act_release, act_get };
static IClassActivatorVtbl g_act_vtbl_nullslot = { act_qi, act_addref, act_release, NULL };

typedef struct {
    IMonikerVtbl *lpVtbl;
    MockAct *act;
} MockLeftMk;

static HRESULT WINAPI lmk_qi(IMoniker *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI lmk_addref(IMoniker *s) { (void)s; return 1; }
static ULONG WINAPI lmk_release(IMoniker *s) { (void)s; return 1; }
static HRESULT WINAPI lmk_bind(IMoniker *s, IBindCtx *b, IMoniker *l, REFIID r, void **out)
{
    MockLeftMk *m = (MockLeftMk *)s;
    (void)b;(void)l;(void)r;
    InterlockedIncrement(&m->act->refs);
    *out = m->act;
    return S_OK;
}
static IMonikerVtbl g_lmk_vtbl = {
    lmk_qi, lmk_addref, lmk_release, NULL, NULL, NULL, NULL, NULL, lmk_bind,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct {
    IPropertyStorageVtbl *lpVtbl;
    LONG refs;
    int throw_read;
} MockPropStg;

static HRESULT WINAPI pstg_qi(IPropertyStorage *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI pstg_addref(IPropertyStorage *s) { return (ULONG)InterlockedIncrement(&((MockPropStg *)s)->refs); }
static ULONG WINAPI pstg_release(IPropertyStorage *s) { return (ULONG)InterlockedDecrement(&((MockPropStg *)s)->refs); }
static HRESULT WINAPI pstg_read(IPropertyStorage *s, ULONG c, const PROPSPEC *ps, PROPVARIANT *pv)
{
    MockPropStg *m = (MockPropStg *)s;
    (void)c;(void)ps;(void)pv;
    if (m->throw_read) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_FALSE;
}
static HRESULT WINAPI pstg_stat(IPropertyStorage *s, STATPROPSETSTG *st)
{ (void)s; memset(st, 0, sizeof(*st)); return S_OK; }
static IPropertyStorageVtbl g_pstg_vtbl = {
    pstg_qi, pstg_addref, pstg_release, pstg_read, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, pstg_stat
};

typedef struct {
    IPropertySetStorageVtbl *lpVtbl;
    MockPropStg *stg;
} MockPropSetStg;

static HRESULT WINAPI psstg_qi(IPropertySetStorage *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI psstg_addref(IPropertySetStorage *s) { (void)s; return 1; }
static ULONG WINAPI psstg_release(IPropertySetStorage *s) { (void)s; return 1; }
static HRESULT WINAPI psstg_create(IPropertySetStorage *s, REFFMTID f, const CLSID *c, DWORD fl, DWORD m, IPropertyStorage **out)
{ (void)s;(void)f;(void)c;(void)fl;(void)m;*out=NULL; return E_NOTIMPL; }
static HRESULT WINAPI psstg_open(IPropertySetStorage *s, REFFMTID f, DWORD m, IPropertyStorage **out)
{
    MockPropSetStg *p = (MockPropSetStg *)s;
    (void)f;(void)m;
    InterlockedIncrement(&p->stg->refs);
    *out = (IPropertyStorage *)p->stg;
    return S_OK;
}
static HRESULT WINAPI psstg_del(IPropertySetStorage *s, REFFMTID f) { (void)s;(void)f; return S_OK; }
static IPropertySetStorageVtbl g_psstg_vtbl = {
    psstg_qi, psstg_addref, psstg_release, psstg_create, psstg_open, psstg_del, NULL
};

typedef HRESULT (WINAPI *PFN_SHCreateQueryCancelAutoPlayMoniker)(IMoniker **);
typedef HRESULT (WINAPI *PFN_SHPropStgCreate)(IPropertySetStorage *, REFFMTID, const CLSID *, DWORD, DWORD, DWORD, IPropertyStorage **, UINT *);
typedef HRESULT (WINAPI *PFN_SHPropStgReadMultiple)(IPropertyStorage *, UINT, ULONG, const PROPSPEC *, PROPVARIANT *);
typedef HRESULT (WINAPI *PFN_SHPropStgWriteMultiple)(IPropertyStorage *, UINT *, ULONG, const PROPSPEC *, const PROPVARIANT *, PROPID);

static void test_h13o9_shell32_fs(HMODULE shell32)
{
    PFN_SHCreateQueryCancelAutoPlayMoniker pMk =
        (PFN_SHCreateQueryCancelAutoPlayMoniker)GetProcAddress(shell32, "SHCreateQueryCancelAutoPlayMoniker");
    PFN_SHPropStgCreate pCreate = (PFN_SHPropStgCreate)GetProcAddress(shell32, "SHPropStgCreate");
    PFN_SHPropStgReadMultiple pRead = (PFN_SHPropStgReadMultiple)GetProcAddress(shell32, "SHPropStgReadMultiple");
    PFN_SHPropStgWriteMultiple pWrite = (PFN_SHPropStgWriteMultiple)GetProcAddress(shell32, "SHPropStgWriteMultiple");
    CHECK(pMk && pCreate && pRead && pWrite, "shell32_fs exports");
    if (!pMk || !pCreate || !pRead || !pWrite) return;

    IMoniker *mk = NULL;
    HRESULT hr = pMk(&mk);
    CHECK(SUCCEEDED(hr) && mk != NULL, "SHCreateQueryCancelAutoPlayMoniker hr=0x%lx", hr);
    if (mk) {
        /* 1. Bad pmkToLeft with NULL vtable -> E_INVALIDARG without crash */
        void *null_vtbl_obj = NULL;
        void *out = NULL;
        volatile HRESULT bhr = S_OK;
        int caught = CATCH_EXC(bhr = IMoniker_BindToObject(mk, NULL, (IMoniker *)&null_vtbl_obj, &IID_IUnknown, &out));
        CHECK(!caught && bhr == E_INVALIDARG, "H13O-9 bad pmkToLeft caught=%d hr=0x%lx", caught, bhr);

        /* 2. Bad riid -> E_POINTER without crash */
        MockAct act = { &g_act_vtbl_throw, 0, 1 };
        MockLeftMk lmk = { &g_lmk_vtbl, &act };
        caught = CATCH_EXC(bhr = IMoniker_BindToObject(mk, NULL, (IMoniker *)&lmk, (REFIID)(uintptr_t)0x1000, &out));
        CHECK(!caught && FAILED(bhr), "H13O-9 bad riid caught=%d hr=0x%lx", caught, bhr);

        /* 3. Throwing act->GetClassObject -> act refcount drops to 0 */
        act.refs = 0; act.throw_get = 1;
        caught = CATCH_EXC(IMoniker_BindToObject(mk, NULL, (IMoniker *)&lmk, &IID_IUnknown, &out));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-9 act SEH caught=%d code=0x%lx", caught, g_caught_code);
        CHECK(act.refs == 0, "H13O-9 act leaked on SEH: refs=%ld", act.refs);

        /* 4. NULL slot 3 on act -> E_FAIL without crash and act released */
        act.lpVtbl = &g_act_vtbl_nullslot;
        act.refs = 0;
        caught = CATCH_EXC(bhr = IMoniker_BindToObject(mk, NULL, (IMoniker *)&lmk, &IID_IUnknown, &out));
        CHECK(!caught && FAILED(bhr), "H13O-9 null slot act caught=%d hr=0x%lx", caught, bhr);
        CHECK(act.refs == 0, "H13O-9 act leaked on null slot: refs=%ld", act.refs);

        IMoniker_Release(mk);
    }

    /* 5. SHPropStgReadMultiple / WriteMultiple / Create with NULL vtable object */
    void *bad_com = NULL;
    volatile HRESULT phr = S_OK;
    int caught = CATCH_EXC(phr = pRead((IPropertyStorage *)&bad_com, 1200, 0, NULL, NULL));
    CHECK(!caught && phr == E_INVALIDARG, "H13O-9 SHPropStgReadMultiple bad vtbl caught=%d hr=0x%lx", caught, phr);

    UINT cp = 1200;
    caught = CATCH_EXC(phr = pWrite((IPropertyStorage *)&bad_com, &cp, 0, NULL, NULL, 2));
    CHECK(!caught && phr == E_INVALIDARG, "H13O-9 SHPropStgWriteMultiple bad vtbl caught=%d hr=0x%lx", caught, phr);

    IPropertyStorage *out_stg = NULL;
    caught = CATCH_EXC(phr = pCreate((IPropertySetStorage *)&bad_com, &CLSID_TestNsExt_1440, NULL, 0, STGM_READ, OPEN_EXISTING, &out_stg, NULL));
    CHECK(!caught && phr == E_INVALIDARG, "H13O-9 SHPropStgCreate bad vtbl caught=%d hr=0x%lx", caught, phr);

    /* 6. SHPropStgCreate sibling: SEH in stg->ReadMultiple must release stg */
    MockPropStg mstg = { &g_pstg_vtbl, 0, 1 };
    MockPropSetStg mpsstg = { &g_psstg_vtbl, &mstg };
    out_stg = NULL;
    cp = 0;
    caught = CATCH_EXC(pCreate((IPropertySetStorage *)&mpsstg, &CLSID_TestNsExt_1440, NULL, 0, STGM_READ, OPEN_EXISTING, &out_stg, &cp));
    CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-9 SHPropStgCreate ReadMultiple SEH caught=%d", caught);
    CHECK(mstg.refs == 0 && out_stg == NULL, "H13O-9 SHPropStgCreate stg leak: refs=%ld out=%p", mstg.refs, out_stg);
}

/* ================================================================== H13O-15 & H13O-16 */

typedef struct {
    IPersistFolder2Vtbl *lpVtbl;
    LONG refs;
} MockPF2Throw;

static HRESULT WINAPI pf2_qi(IPersistFolder2 *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI pf2_addref(IPersistFolder2 *s) { return (ULONG)InterlockedIncrement(&((MockPF2Throw *)s)->refs); }
static ULONG WINAPI pf2_release(IPersistFolder2 *s) { return (ULONG)InterlockedDecrement(&((MockPF2Throw *)s)->refs); }
static HRESULT WINAPI pf2_clsid(IPersistFolder2 *s, CLSID *c) { (void)s;*c=CLSID_TestNsExt_1440; return S_OK; }
static HRESULT WINAPI pf2_init(IPersistFolder2 *s, PCIDLIST_ABSOLUTE p) { (void)s;(void)p; return S_OK; }
static HRESULT WINAPI pf2_getcur(IPersistFolder2 *s, PIDLIST_ABSOLUTE *p)
{ (void)s;(void)p; RaiseException(TEST_EXC_CODE, 0, 0, NULL); return E_FAIL; }
static IPersistFolder2Vtbl g_pf2_vtbl = { pf2_qi, pf2_addref, pf2_release, pf2_clsid, pf2_init, pf2_getcur };

typedef struct {
    IShellFolderVtbl *lpVtbl;
    LONG refs;
    MockPF2Throw *pf2;
} MockMenuSF;

static HRESULT WINAPI msf_qi(IShellFolder *s, REFIID i, void **o)
{
    MockMenuSF *m = (MockMenuSF *)s;
    if (IsEqualIID(i, &IID_IPersistFolder2)) {
        InterlockedIncrement(&m->pf2->refs);
        *o = m->pf2;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msf_addref(IShellFolder *s) { return (ULONG)InterlockedIncrement(&((MockMenuSF *)s)->refs); }
static ULONG WINAPI msf_release(IShellFolder *s) { return (ULONG)InterlockedDecrement(&((MockMenuSF *)s)->refs); }
static HRESULT WINAPI msf_attrs(IShellFolder *s, UINT c, PCUITEMID_CHILD_ARRAY a, SFGAOF *f)
{ (void)s;(void)c;(void)a;(void)f; return S_OK; }
static HRESULT WINAPI msf_uiobj(IShellFolder *s, HWND h, UINT c, PCUITEMID_CHILD_ARRAY a, REFIID r, UINT *res, void **o)
{ (void)s;(void)h;(void)c;(void)a;(void)r;(void)res;*o=NULL; return E_NOINTERFACE; }
static IShellFolderVtbl g_msf_vtbl = {
    msf_qi, msf_addref, msf_release, NULL, NULL, NULL, NULL, NULL, NULL, msf_attrs, msf_uiobj, NULL, NULL
};

typedef HRESULT (WINAPI *PFN_CDefFolderMenu_Create2)(PCIDLIST_ABSOLUTE, HWND, UINT, PCUITEMID_CHILD_ARRAY, IShellFolder *, void *, UINT, const HKEY *, IContextMenu **);

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int throw_qi;
} MockSiteThrow;
static HRESULT WINAPI site_qi(IUnknown *s, REFIID i, void **o)
{
    MockSiteThrow *m = (MockSiteThrow *)s;
    (void)i; *o = NULL;
    if (m->throw_qi) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI site_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockSiteThrow *)s)->refs); }
static ULONG WINAPI site_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockSiteThrow *)s)->refs); }
static IUnknownVtbl g_site_vtbl = { site_qi, site_addref, site_release };

typedef struct {
    void *Locate;
} BadRoLocatorVtbl;
typedef struct {
    BadRoLocatorVtbl *vt;
} BadRoLocator;

static void test_h13o15_16_menu_and_winrt(HMODULE shell32, HMODULE combase)
{
    PFN_CDefFolderMenu_Create2 pCreateMenu =
        (PFN_CDefFolderMenu_Create2)GetProcAddress(shell32, "CDefFolderMenu_Create2");
    PFN_WindowsCreateString pWCS = (PFN_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    PFN_WindowsDeleteString pWDS = (PFN_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    PFN_RoRegisterActivationFactories pReg = (PFN_RoRegisterActivationFactories)GetProcAddress(combase, "RoRegisterActivationFactories");
    PFN_RoRevokeActivationFactories pRev = (PFN_RoRevokeActivationFactories)GetProcAddress(combase, "RoRevokeActivationFactories");
    PFN_RoGetParameterizedTypeInstanceIID pParam =
        (PFN_RoGetParameterizedTypeInstanceIID)GetProcAddress(combase, "RoGetParameterizedTypeInstanceIID");
    CHECK(pCreateMenu && pWCS && pWDS && pReg && pRev && pParam, "menu/winrt exports");
    if (!pCreateMenu || !pWCS || !pWDS || !pReg || !pRev || !pParam) return;

    /* H13O-15: ContextMenu::folder() SEH unwind leak on IPersistFolder2::GetCurFolder */
    MockPF2Throw pf2 = { &g_pf2_vtbl, 0 };
    MockMenuSF msf = { &g_msf_vtbl, 1, &pf2 };
    IContextMenu *cm = NULL;
    HRESULT hr = pCreateMenu(NULL, NULL, 0, NULL, (IShellFolder *)&msf, NULL, 0, NULL, &cm);
    CHECK(SUCCEEDED(hr) && cm != NULL, "H13O-15 CDefFolderMenu_Create2 hr=0x%lx", hr);
    if (cm) {
        CMINVOKECOMMANDINFO ci;
        memset(&ci, 0, sizeof(ci));
        ci.cbSize = sizeof(ci);
        ci.lpVerb = "properties";
        int caught = CATCH_EXC(IContextMenu_InvokeCommand(cm, &ci));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-15 folder() SEH caught=%d code=0x%lx", caught, g_caught_code);
        CHECK(pf2.refs == 0, "H13O-15 pf2 leaked on GetCurFolder SEH: refs=%ld", pf2.refs);

        /* Review finding #3: Site::GetSite SEH unwind must not leak cur ComBoxNode / site refcount */
        IObjectWithSite *ows = NULL;
        hr = IContextMenu_QueryInterface(cm, &IID_IObjectWithSite, (void **)&ows);
        CHECK(SUCCEEDED(hr) && ows != NULL, "H13O-15 ContextMenu QI IObjectWithSite hr=0x%lx", hr);
        if (ows) {
            MockSiteThrow msite = { &g_site_vtbl, 1, 0 };
            hr = IObjectWithSite_SetSite(ows, (IUnknown *)&msite);
            CHECK(SUCCEEDED(hr) && msite.refs == 2, "H13O-15 SetSite hr=0x%lx refs=%ld", hr, msite.refs);
            msite.throw_qi = 1;
            void *sout = NULL;
            caught = CATCH_EXC(IObjectWithSite_GetSite(ows, &IID_IUnknown, &sout));
            CHECK(caught && g_caught_code == TEST_EXC_CODE, "H13O-15 GetSite SEH caught=%d code=0x%lx", caught, g_caught_code);
            CHECK(msite.refs == 2, "H13O-15 GetSite SEH leaked cur pin: refs=%ld", msite.refs);
            IObjectWithSite_SetSite(ows, NULL);
            CHECK(msite.refs == 1, "H13O-15 SetSite(NULL) refs=%ld", msite.refs);
            IObjectWithSite_Release(ows);
        }

        IContextMenu_Release(cm);
        CHECK(msf.refs == 1, "H13O-15 msf refs=%ld", msf.refs);
    }

    /* H13O-16: NX callback probes (non-executable RW buffer) */
    uint8_t *rw_buf = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_buf != NULL, "VirtualAlloc RW buf");
    if (rw_buf) {
        rw_buf[0] = 0xC3; /* RET opcode in non-executable page */

        /* 1. CDefFolderMenu_Create2 with non-executable callback */
        cm = NULL;
        hr = pCreateMenu(NULL, NULL, 0, NULL, NULL, (void *)rw_buf, 0, NULL, &cm);
        CHECK(hr == E_INVALIDARG && cm == NULL, "H13O-16 CDefFolderMenu_Create2 NX cb hr=0x%lx cm=%p", hr, cm);
        if (cm) IContextMenu_Release(cm);

        /* 2. RoRegisterActivationFactories with non-executable factory callback */
        const WCHAR *acid = L"Titania.Test.H13O16.NxFactory";
        HSTRING_ h = NULL;
        pWCS(acid, (UINT32)wcslen(acid), &h);
        void *bad_fn = (void *)rw_buf;
        void *cookie = NULL;
        hr = pReg(&h, &bad_fn, 1, &cookie);
        CHECK(hr == E_INVALIDARG && cookie == NULL, "H13O-16 RoRegisterActivationFactories NX hr=0x%lx cookie=%p", hr, cookie);
        if (SUCCEEDED(hr) && cookie) pRev(cookie);
        pWDS(h);

        /* 3. RoGetParameterizedTypeInstanceIID with non-executable Locate callback */
        BadRoLocatorVtbl bvt = { (void *)rw_buf };
        BadRoLocator bloc = { &bvt };
        const WCHAR *el = L"Windows.Foundation.IReference`1";
        GUID iid;
        memset(&iid, 0, sizeof(iid));
        volatile HRESULT phr = S_OK;
        int caught = CATCH_EXC(phr = pParam(1, &el, &bloc, &iid, NULL));
        CHECK(!caught && phr == E_INVALIDARG, "H13O-16 RoGetParameterizedTypeInstanceIID NX caught=%d code=0x%lx hr=0x%lx",
              caught, g_caught_code, phr);

        VirtualFree(rw_buf, 0, MEM_RELEASE);
    }
}

/* ================================================================== H13O-17 & H13O-18 smoke */

typedef HRESULT (WINAPI *PFN_SHCreateStreamOnFileEx)(LPCWSTR, DWORD, DWORD, BOOL, IStream *, IStream **);

static void test_h13o17_18_smoke(HMODULE combase, HMODULE shlwapi)
{
    /* H13O-17: ObservableStringMapImpl (Windows.Foundation.Collections.StringMap) smoke */
    PFN_WindowsCreateString pWCS = (PFN_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    PFN_WindowsDeleteString pWDS = (PFN_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    PFN_RoActivateInstance pAct = (PFN_RoActivateInstance)GetProcAddress(combase, "RoActivateInstance");
    if (pWCS && pWDS && pAct) {
        const WCHAR *sm = L"Windows.Foundation.Collections.StringMap";
        HSTRING_ h = NULL;
        pWCS(sm, (UINT32)wcslen(sm), &h);
        IInspectable_T *inst = NULL;
        HRESULT hr = pAct(h, &inst);
        pWDS(h);
        CHECK(SUCCEEDED(hr) && inst != NULL, "H13O-17 StringMap RoActivateInstance hr=0x%lx", hr);
        if (inst) inst->lpVtbl->Release(inst);
    }

    /* H13O-18: shlwapi SHCreateStreamOnFileEx smoke */
    PFN_SHCreateStreamOnFileEx pStream = (PFN_SHCreateStreamOnFileEx)GetProcAddress(shlwapi, "SHCreateStreamOnFileEx");
    CHECK(pStream != NULL, "SHCreateStreamOnFileEx export");
    if (pStream) {
        WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"h18", 0, tmp_file);
        IStream *stm = NULL;
        HRESULT hr = pStream(tmp_file, STGM_READWRITE | STGM_CREATE | STGM_SHARE_DENY_NONE, FILE_ATTRIBUTE_NORMAL, FALSE, NULL, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "H13O-18 SHCreateStreamOnFileEx hr=0x%lx", hr);
        if (stm) {
            const char msg[] = "h13o18";
            ULONG wr = 0, rd = 0;
            char buf[16] = { 0 };
            LARGE_INTEGER zero = { { 0, 0 } };
            CHECK(SUCCEEDED(IStream_Write(stm, msg, 6, &wr)) && wr == 6, "H13O-18 write");
            CHECK(SUCCEEDED(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL)), "H13O-18 seek");
            CHECK(SUCCEEDED(IStream_Read(stm, buf, 6, &rd)) && rd == 6 && memcmp(buf, msg, 6) == 0, "H13O-18 read");
            IStream_Release(stm);
        }
        DeleteFileW(tmp_file);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", hr);

    HMODULE shell32 = LoadLibraryA("shell32.dll");
    HMODULE combase = LoadLibraryA("combase.dll");
    HMODULE shlwapi = LoadLibraryA("shlwapi.dll");
    CHECK(shell32 && combase && shlwapi, "LoadLibrary shell32/combase/shlwapi");

    if (shell32 && combase && shlwapi) {
        test_h13o2_shell32_folder();
        test_h13o6_winrt_net(combase);
        test_h13o9_shell32_fs(shell32);
        test_h13o15_16_menu_and_winrt(shell32, combase);
        test_h13o17_18_smoke(combase, shlwapi);
    }

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H13_W8C_SH_WRT_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H13_W8C_SH_WRT_1440 OK (%d checks)\n", g_checks);
    return 0;
}
