/*
 * Regression tests for:
 *   1. H45-GGU-06 (src/shell32_pidl.cpp): TransferSourceImpl::{Move,Rename,Link,Create}Item,
 *      ApplyPropertiesToItem (>256 props), items_from_hdrop, ShellItemArray::BindToHandler
 *      (host-pointer helpers, wstr boxing across AppCall, no 256/260 caps, post-AppCall RO poke).
 *   2. H45-GGU-06 (src/shell32_ui.cpp): ShellViewImpl::GetItemObject(SVGIO_SELECTION/ALLVIEW)
 *      <2 GiB staging + OOM-guarded under-lock pidl copy.
 *   3. H45-GGU-06 (src/shlwapi_ext.cpp): SHLoadFromPropertyBag StackGuid off .rodata,
 *      SHPropertyBag_ReadStrAlloc <2 GiB VARIANT + chained-SEH UnwindUndo + no pre-clobber + tt_peek_copy,
 *      SHCoCreateInstanceAC no pre-clobber before failure checks,
 *      SHRunIndirectRegClientCommand <2 GiB staged SHRegGetValue.
 *   4. src/mshtml_dom.cpp: DomNode::insertBefore refChild standard COM QI unwrap + strict downcast
 *      (SEH unwind, bogus mock rejection, delegating wrapper success).
 *   5. src/dhcpcsvc.cpp: Dhcpv6QueryLeaseInfoArray & Dhcpv6GetTraceArray concurrent VirtualProtect
 *      RO<->RW race (tt_poke instead of raw write).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

#define VT(p) (*(void ***)(p))

/* VEH-based SEH helper (portable across MinGW x64 + i386) */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_want = 0;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_code = 0;
static volatile int g_seh_caught = 0;

static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_seh_want && GetCurrentThreadId() == g_seh_tid && code == g_seh_want) {
        g_seh_code = code;
        g_seh_caught = 1;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_seh(DWORD want_code, void (*fn)(void *), void *arg)
{
    g_seh_caught = 0;
    g_seh_code = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_want = want_code;
    if (setjmp(g_seh_jmp) == 0) {
        fn(arg);
    }
    g_seh_want = 0;
    g_seh_tid = 0;
    return g_seh_caught;
}

/* ================================================================== GUIDs */
static const GUID kIID_IShellItem_         = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55,0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };
static const GUID kIID_IShellItem2_        = { 0x7e9fb0d3, 0x919f, 0x4307, { 0xab,0x2e,0x9b,0x18,0x60,0x31,0x0c,0x93 } };
static const GUID kIID_IShellItemArray_    = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1,0x9c,0x48,0x15,0x9e,0xfa,0x85,0x8b } };
static const GUID kIID_IDataObject_        = { 0x0000010e, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPropertyStore_     = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };
static const GUID kIID_ITransferSource_    = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e,0x29,0xd0,0x9f,0x93,0x53,0xe1,0x08 } };
static const GUID kIID_ITransferDest_      = { 0x48addd32, 0x3ca5, 0x4124, { 0xab,0xe3,0xb5,0xa7,0x25,0x31,0xb2,0x07 } };
static const GUID kBHID_Transfer_          = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4,0x03,0x45,0x74,0x80,0x0e,0x24,0x98 } };
static const GUID kBHID_DataObject_        = { 0xb8c0bd9f, 0xed24, 0x455c, { 0x83,0xe6,0xd5,0x39,0x0c,0x4f,0xe8,0xc4 } };
static const GUID kIID_IShellFolderView_   = { 0x37a378c0, 0xf82d, 0x11ce, { 0xae,0x65,0x08,0x00,0x2b,0x2e,0x12,0x62 } };
static const GUID kIID_IPersistPropertyBag_= { 0x37d84f60, 0x42cb, 0x11ce, { 0x81,0x35,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID kCLSID_HTMLDocument_     = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };
static const GUID kIID_IHTMLDocument2_     = { 0x332c4425, 0x26cb, 0x11d0, { 0xb4,0x83,0x00,0xc0,0x4f,0xd9,0x01,0x19 } };
static const GUID kIID_IHTMLDOMNode_       = { 0x3050f5da, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };

/* ================================================================== 1. shell32_pidl */
typedef struct {
    void **vtbl;
    LONG refs;
    const WCHAR *path;
    void *flip_ro_page;
    DWORD throw_code;
} MockShellItem;

static HRESULT WINAPI msi_qi(void *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IShellItem_)) {
        InterlockedIncrement(&((MockShellItem *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msi_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockShellItem *)s)->refs); }
static ULONG WINAPI msi_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockShellItem *)s)->refs); }
static HRESULT WINAPI msi_bth(void *s, void *a, REFIID b, REFIID c, void **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI msi_par(void *s, void **a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI msi_gdn(void *s, DWORD sigdn, WCHAR **ppsz)
{
    MockShellItem *m = (MockShellItem *)s;
    (void)sigdn;
    if (m->throw_code) RaiseException(m->throw_code, 0, 0, NULL);
    if (m->flip_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(m->flip_ro_page, 4096, PAGE_READONLY, &oldp);
    }
    size_t n = wcslen(m->path) + 1;
    WCHAR *buf = (WCHAR *)CoTaskMemAlloc(n * sizeof(WCHAR));
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, m->path, n * sizeof(WCHAR));
    *ppsz = buf;
    return S_OK;
}
static void *g_msi_vtbl[8] = { msi_qi, msi_ar, msi_rl, msi_bth, msi_par, msi_gdn, NULL, NULL };

/* Mock IPropertyStore + IShellItem2 for >256 properties in ApplyPropertiesToItem */
typedef struct {
    void **vtbl;
    LONG refs;
    DWORD count;
    DWORD set_calls;
} ManyPropStore;

static HRESULT WINAPI mps_qi(void *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IPropertyStore_)) {
        InterlockedIncrement(&((ManyPropStore *)s)->refs); *p = s; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mps_ar(void *s) { return (ULONG)InterlockedIncrement(&((ManyPropStore *)s)->refs); }
static ULONG WINAPI mps_rl(void *s) { return (ULONG)InterlockedDecrement(&((ManyPropStore *)s)->refs); }
static HRESULT WINAPI mps_get_cnt(void *s, DWORD *c) { *c = ((ManyPropStore *)s)->count; return S_OK; }
static HRESULT WINAPI mps_get_at(void *s, DWORD i, PROPERTYKEY *k)
{
    if (i >= ((ManyPropStore *)s)->count) return E_INVALIDARG;
    memset(k, 0, sizeof(*k)); k->pid = i + 1; return S_OK;
}
static HRESULT WINAPI mps_get_val(void *s, const PROPERTYKEY *k, PROPVARIANT *v)
{
    (void)s; memset(v, 0, sizeof(*v)); v->vt = VT_UI4; v->ulVal = k->pid; return S_OK;
}
static HRESULT WINAPI mps_set_val(void *s, const PROPERTYKEY *k, const PROPVARIANT *v)
{
    (void)k;(void)v; ((ManyPropStore *)s)->set_calls++; return S_OK;
}
static HRESULT WINAPI mps_commit(void *s) { (void)s; return S_OK; }
static void *g_mps_vtbl[8] = { mps_qi, mps_ar, mps_rl, mps_get_cnt, mps_get_at, mps_get_val, mps_set_val, mps_commit };

typedef struct {
    void **vtbl;
    LONG refs;
    ManyPropStore *dst_ps;
} MockSI2;

static HRESULT WINAPI msi2_qi(void *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IShellItem_) || IsEqualIID(r, &kIID_IShellItem2_)) {
        InterlockedIncrement(&((MockSI2 *)s)->refs); *p = s; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msi2_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockSI2 *)s)->refs); }
static ULONG WINAPI msi2_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockSI2 *)s)->refs); }
static HRESULT WINAPI msi2_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI msi2_gps(void *s, int flags, REFIID r, void **p)
{
    (void)flags;(void)r;
    ManyPropStore *ps = ((MockSI2 *)s)->dst_ps;
    InterlockedIncrement(&ps->refs);
    *p = ps;
    return S_OK;
}
static void *g_msi2_vtbl[10] = { msi2_qi, msi2_ar, msi2_rl, msi2_stub, msi2_stub, msi2_stub, msi2_stub, msi2_stub, msi2_gps, msi2_stub };

/* Mock IDataObject returning CF_HDROP only (exercises items_from_hdrop) */
typedef struct {
    void **vtbl;
    LONG refs;
    const WCHAR *path;
} HdropDataObj;

static HRESULT WINAPI hdo_qi(void *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IDataObject_)) {
        InterlockedIncrement(&((HdropDataObj *)s)->refs); *p = s; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hdo_ar(void *s) { return (ULONG)InterlockedIncrement(&((HdropDataObj *)s)->refs); }
static ULONG WINAPI hdo_rl(void *s) { return (ULONG)InterlockedDecrement(&((HdropDataObj *)s)->refs); }
static HRESULT WINAPI hdo_getdata(void *s, FORMATETC *fmt, STGMEDIUM *med)
{
    HdropDataObj *d = (HdropDataObj *)s;
    if (fmt->cfFormat != CF_HDROP) return DV_E_FORMATETC;
    size_t len = wcslen(d->path);
    size_t bytes = sizeof(DROPFILES) + (len + 2) * sizeof(WCHAR);
    HGLOBAL hg = GlobalAlloc(GHND, bytes);
    if (!hg) return E_OUTOFMEMORY;
    DROPFILES *df = (DROPFILES *)GlobalLock(hg);
    df->pFiles = sizeof(DROPFILES);
    df->fWide = TRUE;
    memcpy((BYTE *)df + sizeof(DROPFILES), d->path, (len + 1) * sizeof(WCHAR));
    GlobalUnlock(hg);
    med->tymed = TYMED_HGLOBAL;
    med->hGlobal = hg;
    med->pUnkForRelease = NULL;
    return S_OK;
}
static void *g_hdo_vtbl[5] = { hdo_qi, hdo_ar, hdo_rl, hdo_getdata, NULL };

struct MoveSehArgs {
    void *ts;
    void *src;
    void *dst_par;
};
static void call_move_seh(void *p)
{
    struct MoveSehArgs *a = (struct MoveSehArgs *)p;
    typedef HRESULT (WINAPI *fn_move)(void *, void *, void *, const WCHAR *, DWORD, void **);
    void *out = NULL;
    ((fn_move)VT(a->ts)[7])(a->ts, a->src, a->dst_par, L"x.txt", 0, &out);
}
static void call_link_seh(void *p)
{
    struct MoveSehArgs *a = (struct MoveSehArgs *)p;
    typedef HRESULT (WINAPI *fn_link)(void *, void *, void *, const WCHAR *, DWORD, void **);
    void *out = NULL;
    ((fn_link)VT(a->ts)[11])(a->ts, a->src, a->dst_par, L"x.lnk", 0, &out);
}

static void test_shell32_pidl(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "load shell32.dll");
    if (!sh32) return;

    typedef HRESULT (WINAPI *fn_create_item)(const WCHAR *, void *, REFIID, void **);
    typedef HRESULT (WINAPI *fn_arr_from_do)(void *, REFIID, void **);
    fn_create_item pCreateItem = (fn_create_item)(void *)GetProcAddress(sh32, "SHCreateItemFromParsingName");
    fn_arr_from_do pArrFromDo  = (fn_arr_from_do)(void *)GetProcAddress(sh32, "SHCreateShellItemArrayFromDataObject");
    CHECK(pCreateItem && pArrFromDo, "shell32 exports");
    if (!pCreateItem || !pArrFromDo) return;

    WCHAR tmp[MAX_PATH], dir1[MAX_PATH], dir2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir1, L"%sh45_shl_%lu_a", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(dir2, L"%sh45_shl_%lu_b", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir1, NULL);
    CreateDirectoryW(dir2, NULL);

    void *si_dir1 = NULL, *si_dir2 = NULL;
    CHECK(SUCCEEDED(pCreateItem(dir1, NULL, &kIID_IShellItem_, &si_dir1)) && si_dir1, "CreateItem dir1");
    CHECK(SUCCEEDED(pCreateItem(dir2, NULL, &kIID_IShellItem_, &si_dir2)) && si_dir2, "CreateItem dir2");
    if (!si_dir1 || !si_dir2) goto cleanup_dirs;

    typedef HRESULT (WINAPI *fn_bth)(void *, void *, REFIID, REFIID, void **);
    typedef HRESULT (WINAPI *fn_enter)(void *, void *);
    typedef HRESULT (WINAPI *fn_create_it)(void *, const WCHAR *, DWORD, ULONGLONG, DWORD, REFIID, void **, REFIID, void **);
    typedef HRESULT (WINAPI *fn_move_it)(void *, void *, void *, const WCHAR *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_ren_it)(void *, void *, const WCHAR *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_link_it)(void *, void *, void *, const WCHAR *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_set_props)(void *, void *);
    typedef HRESULT (WINAPI *fn_apply_props)(void *, void *, void **);

    void *ts = NULL, *td = NULL;
    CHECK(SUCCEEDED(((fn_bth)VT(si_dir1)[3])(si_dir1, NULL, &kBHID_Transfer_, &kIID_ITransferSource_, &ts)) && ts, "BHID_Transfer TS");
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ts, &kIID_ITransferDest_, &td)) && td, "QI ITransferDestination");

    if (ts && td) {
        CHECK(SUCCEEDED(((fn_enter)VT(ts)[14])(ts, si_dir1)), "EnterFolder dir1");

        /* CreateItem returning IShellItem + IStream (no host-ptr rejection on non-LAA i386!) */
        void *f1 = NULL, *stm = NULL;
        HRESULT hr = ((fn_create_it)VT(td)[5])(td, L"f1.txt", FILE_ATTRIBUTE_NORMAL, 4, 2 /* OVERWRITE */,
                                                &kIID_IShellItem_, &f1, &IID_IStream, &stm);
        CHECK(hr == S_OK && f1 != NULL && stm != NULL, "CreateItem f1.txt hr=0x%08lx f1=%p stm=%p", (unsigned long)hr, f1, stm);
        if (stm) IUnknown_Release((IUnknown *)stm);

        /* >260-char filename must NOT be rejected early as E_INVALIDARG by old 260 cap */
        WCHAR long_name[280];
        for (int i = 0; i < 275; i++) long_name[i] = L'a';
        long_name[275] = 0;
        void *flong = NULL;
        hr = ((fn_create_it)VT(td)[5])(td, long_name, FILE_ATTRIBUTE_NORMAL, 0, 2, &kIID_IShellItem_, &flong, &IID_IStream, NULL);
        CHECK(hr != E_INVALIDARG, "CreateItem >260 name not rejected by old 260 cap: hr=0x%08lx", (unsigned long)hr);
        if (flong) IUnknown_Release((IUnknown *)flong);

        /* RenameItem -> f2.txt (returning IShellItem*) */
        void *f2 = NULL;
        if (f1) {
            hr = ((fn_ren_it)VT(ts)[10])(ts, f1, L"f2.txt", 2, &f2);
            CHECK(hr == S_OK && f2 != NULL, "RenameItem f2.txt hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)f1);
        }

        /* LinkItem -> dir2\f2_link.txt */
        void *f2_lnk = NULL;
        if (f2) {
            hr = ((fn_link_it)VT(ts)[11])(ts, f2, si_dir2, L"f2_link.txt", 2, &f2_lnk);
            CHECK(hr == S_OK && f2_lnk != NULL, "LinkItem f2_link.txt hr=0x%08lx", (unsigned long)hr);
            if (f2_lnk) IUnknown_Release((IUnknown *)f2_lnk);
        }

        /* MoveItem -> dir2\f3.txt */
        void *f3 = NULL;
        if (f2) {
            hr = ((fn_move_it)VT(ts)[7])(ts, f2, si_dir2, L"f3.txt", 2, &f3);
            CHECK(hr == S_OK && f3 != NULL, "MoveItem f3.txt hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)f2);
        }

        /* MoveItem post-AppCall RO out-pointer poke */
        if (f3) {
            void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            MockShellItem dst_flip = { g_msi_vtbl, 1, dir1, ro_page, 0 };
            hr = ((fn_move_it)VT(ts)[7])(ts, f3, &dst_flip, L"f4.txt", 2, (void **)ro_page);
            CHECK(hr == E_POINTER, "MoveItem post-AppCall RO poke hr=0x%08lx", (unsigned long)hr);
            VirtualFree(ro_page, 0, MEM_RELEASE);
            IUnknown_Release((IUnknown *)f3);
        }

        /* MoveItem & LinkItem wstr boxing across AppCall SEH unwind */
        {
            WCHAR big_src[128];
            wsprintfW(big_src, L"%s\\long_heap_allocated_source_path_name_for_wstr_box_test_0123456789.txt", dir1);
            MockShellItem msrc = { g_msi_vtbl, 1, big_src, NULL, 0 };
            MockShellItem mdst = { g_msi_vtbl, 1, dir2, NULL, 0xE0004501u };
            struct MoveSehArgs ma = { ts, &msrc, &mdst };
            CHECK(run_seh(0xE0004501u, call_move_seh, &ma) == 1, "MoveItem AppCall SEH caught");
            CHECK(run_seh(0xE0004501u, call_link_seh, &ma) == 1, "LinkItem AppCall SEH caught");
        }

        /* ApplyPropertiesToItem >256 properties (no artificial 256 cap) */
        {
            ManyPropStore src_ps = { g_mps_vtbl, 1, 265, 0 };
            ManyPropStore dst_ps = { g_mps_vtbl, 1, 0, 0 };
            MockSI2 si2 = { g_msi2_vtbl, 1, &dst_ps };
            CHECK(((fn_set_props)VT(ts)[5])(ts, &src_ps) == S_OK, "SetProperties");
            void *out_si = NULL;
            hr = ((fn_apply_props)VT(ts)[12])(ts, &si2, &out_si);
            CHECK(hr == S_OK && dst_ps.set_calls == 265, "ApplyPropertiesToItem 265 props hr=0x%08lx calls=%lu",
                  (unsigned long)hr, (unsigned long)dst_ps.set_calls);
            if (out_si) IUnknown_Release((IUnknown *)out_si);
            ((fn_set_props)VT(ts)[5])(ts, NULL);
        }

        /* items_from_hdrop + ShellItemArray::BindToHandler(BHID_DataObject) */
        {
            WCHAR f4_path[MAX_PATH];
            wsprintfW(f4_path, L"%s\\f4.txt", dir1);
            HdropDataObj hdo = { g_hdo_vtbl, 1, f4_path };
            void *arr = NULL;
            hr = pArrFromDo(&hdo, &kIID_IShellItemArray_, &arr);
            CHECK(hr == S_OK && arr != NULL, "SHCreateShellItemArrayFromDataObject(CF_HDROP) hr=0x%08lx", (unsigned long)hr);
            if (arr) {
                typedef HRESULT (WINAPI *fn_get_cnt)(void *, DWORD *);
                DWORD cnt = 0;
                CHECK(((fn_get_cnt)VT(arr)[7])(arr, &cnt) == S_OK && cnt == 1, "HDROP array count=%lu", (unsigned long)cnt);
                void *dto = NULL;
                hr = ((fn_bth)VT(arr)[3])(arr, NULL, &kBHID_DataObject_, &kIID_IDataObject_, &dto);
                CHECK(hr == S_OK && dto != NULL, "ShellItemArray::BindToHandler(BHID_DataObject) hr=0x%08lx", (unsigned long)hr);
                if (dto) IUnknown_Release((IUnknown *)dto);
                IUnknown_Release((IUnknown *)arr);
            }
        }
    }
    if (td) IUnknown_Release((IUnknown *)td);
    if (ts) IUnknown_Release((IUnknown *)ts);
    IUnknown_Release((IUnknown *)si_dir1);
    IUnknown_Release((IUnknown *)si_dir2);

cleanup_dirs:
    {
        WCHAR p[MAX_PATH];
        wsprintfW(p, L"%s\\f1.txt", dir1); DeleteFileW(p);
        wsprintfW(p, L"%s\\f2.txt", dir1); DeleteFileW(p);
        wsprintfW(p, L"%s\\f4.txt", dir1); DeleteFileW(p);
        wsprintfW(p, L"%s\\f2_link.txt", dir2); DeleteFileW(p);
        wsprintfW(p, L"%s\\f3.txt", dir2); DeleteFileW(p);
        RemoveDirectoryW(dir1);
        RemoveDirectoryW(dir2);
    }
}

/* ================================================================== 2. shell32_ui */
static void test_shell32_ui_getitemobject(void)
{
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (!desk) return;
    SFV_CREATE sfvc;
    memset(&sfvc, 0, sizeof(sfvc));
    sfvc.cbSize = sizeof(sfvc);
    sfvc.pshf = desk;
    IShellView *sv = NULL;
    CHECK(SHCreateShellFolderView(&sfvc, &sv) == S_OK && sv != NULL, "SHCreateShellFolderView");
    if (sv) {
        void *sfv = NULL;
        if (SUCCEEDED(IShellView_QueryInterface(sv, &kIID_IShellFolderView_, &sfv)) && sfv) {
            LPITEMIDLIST il1 = ILCreateFromPathW(L"C:\\Windows");
            LPITEMIDLIST il2 = ILCreateFromPathW(L"C:\\");
            if (il1 && il2) {
                typedef HRESULT (WINAPI *fn_add_obj)(void *, void *, UINT *);
                UINT idx = 0;
                ((fn_add_obj)VT(sfv)[8])(sfv, il1, &idx);
                ((fn_add_obj)VT(sfv)[8])(sfv, il2, &idx);
                IShellView_SelectItem(sv, il1, SVSI_SELECT);
                void *dto_sel = NULL, *dto_all = NULL;
                HRESULT h1 = IShellView_GetItemObject(sv, SVGIO_SELECTION, &kIID_IDataObject_, &dto_sel);
                HRESULT h2 = IShellView_GetItemObject(sv, SVGIO_ALLVIEW, &kIID_IDataObject_, &dto_all);
                CHECK(h1 == S_OK && dto_sel != NULL, "GetItemObject(SVGIO_SELECTION) hr=0x%08lx", (unsigned long)h1);
                CHECK(h2 == S_OK && dto_all != NULL, "GetItemObject(SVGIO_ALLVIEW) hr=0x%08lx", (unsigned long)h2);
                if (dto_sel) IUnknown_Release((IUnknown *)dto_sel);
                if (dto_all) IUnknown_Release((IUnknown *)dto_all);
            }
            if (il1) ILFree(il1);
            if (il2) ILFree(il2);
            IUnknown_Release((IUnknown *)sfv);
        }
        IShellView_Release(sv);
    }
    IShellFolder_Release(desk);
}

/* ================================================================== 3. shlwapi_ext */
typedef struct {
    void **vtbl;
    LONG refs;
    int riid_low;
    int loaded;
} MockPersistBag;

static HRESULT WINAPI mpb_qi(void *s, REFIID r, void **p)
{
    MockPersistBag *m = (MockPersistBag *)s;
    if (IsEqualIID(r, &kIID_IPersistPropertyBag_)) {
#if !defined(_WIN64)
        m->riid_low = ((uintptr_t)r < 0x80000000u) ? 1 : 0;
#else
        m->riid_low = 1;
#endif
        InterlockedIncrement(&m->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpb_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockPersistBag *)s)->refs); }
static ULONG WINAPI mpb_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockPersistBag *)s)->refs); }
static HRESULT WINAPI mpb_gcid(void *s, CLSID *c) { (void)s; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mpb_init(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mpb_load(void *s, void *bag, void *err) { (void)bag;(void)err; ((MockPersistBag *)s)->loaded = 1; return S_OK; }
static void *g_mpb_vtbl[6] = { mpb_qi, mpb_ar, mpb_rl, mpb_gcid, mpb_init, mpb_load };

/* Throwing Release IDispatch for chained-SEH VariantClear in SHPropertyBag_ReadStrAlloc */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
    DWORD rel_throw;
} ChainDisp;

static HRESULT WINAPI cd_qi(void *s, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((ChainDisp *)s)->refs); *p = s; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cd_ar(void *s) { return (ULONG)InterlockedIncrement(&((ChainDisp *)s)->refs); }
static ULONG WINAPI cd_rl(void *s)
{
    ChainDisp *d = (ChainDisp *)s;
    InterlockedIncrement(&d->releases);
    ULONG r = (ULONG)InterlockedDecrement(&d->refs);
    if (d->rel_throw) RaiseException(d->rel_throw, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI cd_tic(void *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI cd_ti(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s;(void)i;(void)l;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI cd_ids(void *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI cd_inv(void *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae;
    return DISP_E_MEMBERNOTFOUND;
}
static void *g_cd_vtbl[7] = { cd_qi, cd_ar, cd_rl, cd_tic, cd_ti, cd_ids, cd_inv };

typedef struct {
    void **vtbl;
    LONG refs;
    int var_low;
    int mode; /* 0=normal BSTR, 1=flip page RO, 2=return ChainDisp */
    void *flip_page;
    WCHAR **out_ptr_check;
    int sentinel_intact;
    ChainDisp *cdisp;
} TestBag;

static HRESULT WINAPI tb_qi(void *s, REFIID r, void **p) { (void)s;(void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tb_ar(void *s) { return (ULONG)InterlockedIncrement(&((TestBag *)s)->refs); }
static ULONG WINAPI tb_rl(void *s) { return (ULONG)InterlockedDecrement(&((TestBag *)s)->refs); }
static HRESULT WINAPI tb_read(void *s, const WCHAR *name, VARIANT *v, void *err)
{
    TestBag *b = (TestBag *)s;
    (void)name;(void)err;
#if !defined(_WIN64)
    b->var_low = ((uintptr_t)v < 0x80000000u) ? 1 : 0;
#else
    b->var_low = 1;
#endif
    if (b->out_ptr_check) {
        b->sentinel_intact = (*b->out_ptr_check == (WCHAR *)(uintptr_t)0xCAFEBABEu) ? 1 : 0;
    }
    if (b->mode == 0) {
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"h45_prop_ok");
        return S_OK;
    }
    if (b->mode == 1) {
        DWORD oldp = 0;
        VirtualProtect(b->flip_page, 4096, PAGE_READONLY, &oldp);
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"should_fail_ro");
        return S_OK;
    }
    if (b->mode == 2) {
        v->vt = VT_DISPATCH;
        InterlockedIncrement(&b->cdisp->refs);
        v->pdispVal = (IDispatch *)b->cdisp;
        return S_OK;
    }
    /* mode 3: populate VT_DISPATCH then return E_FAIL so normal-path VariantClear runs while drop_var is armed */
    v->vt = VT_DISPATCH;
    InterlockedIncrement(&b->cdisp->refs);
    v->pdispVal = (IDispatch *)b->cdisp;
    return E_FAIL;
}
static HRESULT WINAPI tb_write(void *s, const WCHAR *n, VARIANT *v) { (void)s;(void)n;(void)v; return S_OK; }
static void *g_tb_vtbl[5] = { tb_qi, tb_ar, tb_rl, tb_read, tb_write };

struct RsaSehArgs {
    HRESULT (WINAPI *fn)(void *, const WCHAR *, WCHAR **);
    void *bag;
    WCHAR **out;
};
static void call_rsa_seh(void *p)
{
    struct RsaSehArgs *a = (struct RsaSehArgs *)p;
    a->fn(a->bag, L"k", a->out);
}

static void test_shlwapi_ext(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "load shlwapi.dll");
    if (!shl) return;

    typedef HRESULT (WINAPI *fn_load_bag)(IUnknown *, void *);
    typedef HRESULT (WINAPI *fn_rsa)(void *, const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *fn_cocreate_ac)(const GUID *, IUnknown *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_run_ind)(HWND, const WCHAR *);

    fn_load_bag   pLoadBag = (fn_load_bag)(void *)GetProcAddress(shl, "SHLoadFromPropertyBag");
    fn_rsa        pRsa     = (fn_rsa)(void *)GetProcAddress(shl, "SHPropertyBag_ReadStrAlloc");
    fn_cocreate_ac pCoAC   = (fn_cocreate_ac)(void *)GetProcAddress(shl, "SHCoCreateInstanceAC");
    fn_run_ind    pRunInd  = (fn_run_ind)(void *)GetProcAddress(shl, "SHRunIndirectRegClientCommand");
    CHECK(pLoadBag && pRsa && pCoAC && pRunInd, "shlwapi_ext exports");
    if (!pLoadBag || !pRsa || !pCoAC || !pRunInd) return;

    /* 3a. SHLoadFromPropertyBag: StackGuid off .rodata */
    {
        MockPersistBag mpb = { g_mpb_vtbl, 1, 0, 0 };
        TestBag dummy_bag = { g_tb_vtbl, 1, 0, 0, NULL, NULL, 0, NULL };
        HRESULT hr = pLoadBag((IUnknown *)&mpb, &dummy_bag);
        CHECK(hr == S_OK && mpb.loaded == 1 && mpb.riid_low == 1,
              "SHLoadFromPropertyBag hr=0x%08lx loaded=%d riid_low=%d", (unsigned long)hr, mpb.loaded, mpb.riid_low);
    }

    /* 3b. SHPropertyBag_ReadStrAlloc: <2 GiB VARIANT, no pre-clobber, RO poke, chained SEH */
    {
        WCHAR *val = (WCHAR *)(uintptr_t)0xCAFEBABEu;
        TestBag tb = { g_tb_vtbl, 1, 0, 0, NULL, &val, 0, NULL };
        HRESULT hr = pRsa(&tb, L"k", &val);
        CHECK(hr == S_OK && tb.var_low == 1 && tb.sentinel_intact == 1 && val && wcscmp(val, L"h45_prop_ok") == 0,
              "ReadStrAlloc normal hr=0x%08lx var_low=%d sentinel=%d", (unsigned long)hr, tb.var_low, tb.sentinel_intact);
        if (hr == S_OK && val) CoTaskMemFree(val);

        /* Flip output page RO inside Read -> E_POINTER, no pre-clobber */
        void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        WCHAR **slot = (WCHAR **)pg;
        *slot = (WCHAR *)(uintptr_t)0xCAFEBABEu;
        TestBag tb_ro = { g_tb_vtbl, 1, 0, 1, pg, slot, 0, NULL };
        hr = pRsa(&tb_ro, L"k", slot);
        CHECK(hr == E_POINTER && tb_ro.sentinel_intact == 1 && *slot == (WCHAR *)(uintptr_t)0xCAFEBABEu,
              "ReadStrAlloc RO flip hr=0x%08lx sentinel=%d", (unsigned long)hr, tb_ro.sentinel_intact);
        VirtualFree(pg, 0, MEM_RELEASE);

        /* Chained SEH in VariantChangeType -> drop_var VariantClear (disp->Release throws) -> caught, refs balanced, no pre-clobber */
        ChainDisp cdisp = { g_cd_vtbl, 1, 0, 0xE0004502u };
        WCHAR *s2 = (WCHAR *)(uintptr_t)0xCAFEBABEu;
        TestBag tb_seh = { g_tb_vtbl, 1, 0, 2, NULL, &s2, 0, &cdisp };
        struct RsaSehArgs ra = { pRsa, &tb_seh, &s2 };
        int caught = run_seh(0xE0004502u, call_rsa_seh, &ra);
        CHECK(caught == 1 && cdisp.refs == 1 && tb_seh.sentinel_intact == 1 && s2 == (WCHAR *)(uintptr_t)0xCAFEBABEu,
              "ReadStrAlloc chained SEH caught=%d refs=%ld releases=%ld sentinel=%d", caught, (long)cdisp.refs, (long)cdisp.releases, tb_seh.sentinel_intact);

        /* Normal-path VariantClear throws while drop_var is still armed -> released ONCE (no double-release), var freed! */
        ChainDisp cdisp2 = { g_cd_vtbl, 1, 0, 0xE0004502u };
        WCHAR *s3 = (WCHAR *)(uintptr_t)0xCAFEBABEu;
        TestBag tb_seh2 = { g_tb_vtbl, 1, 0, 3, NULL, &s3, 0, &cdisp2 };
        struct RsaSehArgs ra2 = { pRsa, &tb_seh2, &s3 };
        caught = run_seh(0xE0004502u, call_rsa_seh, &ra2);
        CHECK(caught == 1 && cdisp2.releases == 1 && cdisp2.refs == 1 && tb_seh2.sentinel_intact == 1 && s3 == (WCHAR *)(uintptr_t)0xCAFEBABEu,
              "ReadStrAlloc normal-path VariantClear SEH caught=%d releases=%ld refs=%ld sentinel=%d",
              caught, (long)cdisp2.releases, (long)cdisp2.refs, tb_seh2.sentinel_intact);
    }

    /* 3c. SHCoCreateInstanceAC: no pre-clobber before checking rclsid/riid */
    {
        void *out = (void *)(uintptr_t)0xCAFEBABEu;
        HRESULT hr = pCoAC(NULL, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &out);
        CHECK(hr == E_INVALIDARG && out == (void *)(uintptr_t)0xCAFEBABEu,
              "SHCoCreateInstanceAC NULL clsid no pre-clobber hr=0x%08lx out=%p", (unsigned long)hr, out);
        hr = pCoAC(&kCLSID_HTMLDocument_, NULL, CLSCTX_INPROC_SERVER, NULL, &out);
        CHECK(hr == E_INVALIDARG && out == (void *)(uintptr_t)0xCAFEBABEu,
              "SHCoCreateInstanceAC NULL iid no pre-clobber hr=0x%08lx out=%p", (unsigned long)hr, out);
        void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        CHECK(pCoAC(&kCLSID_HTMLDocument_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)ro) == E_POINTER,
              "SHCoCreateInstanceAC RO ppv");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* 3d. SHRunIndirectRegClientCommand: reads HKCU client + command via <2 GiB staged SHRegGetValue */
    {
        HKEY hk1 = NULL, hk2 = NULL;
        const WCHAR *k1 = L"Software\\Clients\\H45TestClient1440";
        const WCHAR *k2 = L"Software\\Clients\\H45TestClient1440\\TestApp\\shell\\open\\command";
        if (RegCreateKeyExW(HKEY_CURRENT_USER, k1, 0, NULL, 0, KEY_WRITE, NULL, &hk1, NULL) == 0 &&
            RegCreateKeyExW(HKEY_CURRENT_USER, k2, 0, NULL, 0, KEY_WRITE, NULL, &hk2, NULL) == 0) {
            const WCHAR *app = L"TestApp";
            const WCHAR *cmd = L"Z:\\nonexistent_h45_test_1440_binary.exe";
            RegSetValueExW(hk1, NULL, 0, REG_SZ, (const BYTE *)app, (DWORD)((wcslen(app) + 1) * sizeof(WCHAR)));
            RegSetValueExW(hk2, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)((wcslen(cmd) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk1);
            RegCloseKey(hk2);

            HRESULT hr = pRunInd(NULL, L"H45TestClient1440");
            /* Must reach ShellExecuteW (E_FAIL for nonexistent exe), NOT 0x80070002 (FILE_NOT_FOUND from rejected >2GiB key!) */
            CHECK(hr == E_FAIL, "SHRunIndirectRegClientCommand reached ShellExecuteW hr=0x%08lx", (unsigned long)hr);

            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Clients\\H45TestClient1440\\TestApp\\shell\\open\\command");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Clients\\H45TestClient1440\\TestApp\\shell\\open");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Clients\\H45TestClient1440\\TestApp\\shell");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Clients\\H45TestClient1440\\TestApp");
            RegDeleteKeyW(HKEY_CURRENT_USER, k1);
        } else {
            if (hk1) RegCloseKey(hk1);
            if (hk2) RegCloseKey(hk2);
        }
    }
}

/* ================================================================== 4. mshtml_dom insertBefore */
typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0=throw SEH, 1=return bogus 0xDEAD, 2=delegate to target */
    IUnknown *target;
} RefWrap;

static HRESULT WINAPI rw_qi(void *s, REFIID r, void **p)
{
    RefWrap *w = (RefWrap *)s;
    if (w->mode == 0) RaiseException(0xE0004503u, 0, 0, NULL);
    if (w->mode == 1) { *p = (void *)(uintptr_t)0x0000DEADu; return S_OK; }
    if (w->mode == 2 && w->target) return IUnknown_QueryInterface(w->target, r, p);
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rw_ar(void *s) { return (ULONG)InterlockedIncrement(&((RefWrap *)s)->refs); }
static ULONG WINAPI rw_rl(void *s) { return (ULONG)InterlockedDecrement(&((RefWrap *)s)->refs); }
static void *g_rw_vtbl[3] = { rw_qi, rw_ar, rw_rl };

struct IbArgs {
    void *parent;
    void *nc;
    VARIANT ref;
};
static void call_ib_seh(void *p)
{
    struct IbArgs *a = (struct IbArgs *)p;
    typedef HRESULT (WINAPI *fn_ib)(void *, void *, VARIANT, void **);
    void *out = NULL;
    ((fn_ib)VT(a->parent)[12])(a->parent, a->nc, a->ref, &out);
    if (out) IUnknown_Release((IUnknown *)out);
}

static LONG get_refcnt(IUnknown *u)
{
    IUnknown_AddRef(u);
    return (LONG)IUnknown_Release(u);
}

static void test_mshtml_insertbefore(void)
{
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument_, NULL, CLSCTX_INPROC_SERVER, &kIID_IHTMLDocument2_, &doc);
    CHECK(SUCCEEDED(hr) && doc, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    IDispatch *disp = (IDispatch *)doc;
    LPOLESTR nm_ce = (LPOLESTR)L"createElement";
    DISPID id_ce = 0;
    CHECK(SUCCEEDED(IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm_ce, 1, 0, &id_ce)), "GetIDsOfNames createElement");
    VARIANT arg, r1, r2, r3;
    VariantInit(&arg); VariantInit(&r1); VariantInit(&r2); VariantInit(&r3);
    arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"div");
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    CHECK(SUCCEEDED(IDispatch_Invoke(disp, id_ce, &IID_NULL, 0, DISPATCH_METHOD, &dp, &r1, NULL, NULL)), "ce 1");
    CHECK(SUCCEEDED(IDispatch_Invoke(disp, id_ce, &IID_NULL, 0, DISPATCH_METHOD, &dp, &r2, NULL, NULL)), "ce 2");
    CHECK(SUCCEEDED(IDispatch_Invoke(disp, id_ce, &IID_NULL, 0, DISPATCH_METHOD, &dp, &r3, NULL, NULL)), "ce 3");
    SysFreeString(arg.bstrVal);

    void *n1 = NULL, *n2 = NULL, *n3 = NULL;
    if (r1.vt == VT_DISPATCH && r1.pdispVal) IUnknown_QueryInterface((IUnknown *)r1.pdispVal, &kIID_IHTMLDOMNode_, &n1);
    if (r2.vt == VT_DISPATCH && r2.pdispVal) IUnknown_QueryInterface((IUnknown *)r2.pdispVal, &kIID_IHTMLDOMNode_, &n2);
    if (r3.vt == VT_DISPATCH && r3.pdispVal) IUnknown_QueryInterface((IUnknown *)r3.pdispVal, &kIID_IHTMLDOMNode_, &n3);

    if (n1 && n2 && n3) {
        typedef HRESULT (WINAPI *fn_append)(void *, void *, void **);
        typedef HRESULT (WINAPI *fn_ib)(void *, void *, VARIANT, void **);
        void *out = NULL;
        CHECK(((fn_append)VT(n1)[19])(n1, n2, &out) == S_OK, "append n2 to n1");
        if (out) { IUnknown_Release((IUnknown *)out); out = NULL; }

        /* (a) SEH inside refChild QI unwinds nc cleanly without leak */
        RefWrap rw_seh = { g_rw_vtbl, 1, 0, NULL };
        struct IbArgs ia;
        ia.parent = n1; ia.nc = n3;
        VariantInit(&ia.ref); ia.ref.vt = VT_UNKNOWN; ia.ref.punkVal = (IUnknown *)&rw_seh;
        LONG base_n3 = get_refcnt((IUnknown *)n3);
        int caught = run_seh(0xE0004503u, call_ib_seh, &ia);
        CHECK(caught == 1 && get_refcnt((IUnknown *)n3) == base_n3,
              "insertBefore refChild SEH caught=%d refs=%ld vs %ld", caught, (long)get_refcnt((IUnknown *)n3), (long)base_n3);

        /* (b) Bogus refChild QI returning 0xDEAD is rejected cleanly without crash */
        RefWrap rw_bad = { g_rw_vtbl, 1, 1, NULL };
        ia.ref.punkVal = (IUnknown *)&rw_bad;
        hr = ((fn_ib)VT(n1)[12])(n1, n3, ia.ref, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "insertBefore bogus 0xDEAD refChild hr=0x%08lx", (unsigned long)hr);

        /* (c) Delegating guest wrapper returning real DomNode succeeds */
        RefWrap rw_ok = { g_rw_vtbl, 1, 2, (IUnknown *)n2 };
        ia.ref.punkVal = (IUnknown *)&rw_ok;
        hr = ((fn_ib)VT(n1)[12])(n1, n3, ia.ref, &out);
        CHECK(hr == S_OK && out != NULL, "insertBefore delegating wrapper refChild hr=0x%08lx", (unsigned long)hr);
        if (out) IUnknown_Release((IUnknown *)out);
    }

    if (n3) IUnknown_Release((IUnknown *)n3);
    if (n2) IUnknown_Release((IUnknown *)n2);
    if (n1) IUnknown_Release((IUnknown *)n1);
    VariantClear(&r3); VariantClear(&r2); VariantClear(&r1);
    IUnknown_Release((IUnknown *)doc);
}

/* ================================================================== 5. dhcpcsvc race */
struct DhcpFlipCtx {
    void *page;
    volatile LONG stop;
};
static DWORD WINAPI dhcp_flip_thread(void *arg)
{
    struct DhcpFlipCtx *fc = (struct DhcpFlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_dhcpv6_race(void)
{
    HMODULE d6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(d6 != NULL, "load dhcpcsvc6.dll");
    if (!d6) return;

    typedef DWORD (WINAPI *fn_qarr)(DWORD *, void **, DWORD *);
    typedef void  (WINAPI *fn_farr)(DWORD, void *);
    typedef DWORD (WINAPI *fn_trace)(void *);
    fn_qarr  pQarr  = (fn_qarr)(void *)GetProcAddress(d6, "Dhcpv6QueryLeaseInfoArray");
    fn_farr  pFarr  = (fn_farr)(void *)GetProcAddress(d6, "Dhcpv6FreeLeaseInfoArray");
    fn_trace pTrace = (fn_trace)(void *)GetProcAddress(d6, "Dhcpv6GetTraceArray");
    CHECK(pQarr && pFarr, "dhcpcsvc6 exports");
    if (!pQarr || !pFarr) return;

    struct DhcpFlipCtx fc;
    fc.page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    fc.stop = 0;
    HANDLE th = CreateThread(NULL, 0, dhcp_flip_thread, &fc, 0, NULL);
    CHECK(fc.page && th, "dhcp flip thread");
    if (fc.page && th) {
        DWORD *cslot = (DWORD *)fc.page;
        void **aslot = (void **)((BYTE *)fc.page + 64);
        void  *tslot = (BYTE *)fc.page + 128;
        for (int i = 0; i < 2000; i++) {
            DWORD r = pQarr(cslot, aslot, NULL);
            CHECK(r == 0 || r == ERROR_INVALID_PARAMETER, "race Dhcpv6QueryLeaseInfoArray rc=%lu", (unsigned long)r);
            if (r == 0 && *aslot) pFarr(*cslot, *aslot);
            if (pTrace) {
                r = pTrace(tslot);
                CHECK(r == 0 || r == ERROR_INVALID_PARAMETER, "race Dhcpv6GetTraceArray rc=%lu", (unsigned long)r);
            }
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (fc.page) VirtualFree(fc.page, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, seh_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_shell32_pidl();
    test_shell32_ui_getitemobject();
    test_shlwapi_ext();
    test_mshtml_insertbefore();
    test_dhcpv6_race();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        fprintf(stderr, "TEST_H45_P1_SHL_MSHTML_DHCP_1440 FAILED (%ld errors)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H45_P1_SHL_MSHTML_DHCP_1440 OK\n");
    return 0;
}
