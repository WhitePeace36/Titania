/*
 * Hunt-13 Wave 9B-4 regression test (H13W-10):
 *   - Unwind/refcount safety across ComBox::pin() / tt::AppCall sites in
 *     src/p2_launcher_ui_classes.cpp (IFileOperation, ACLMulti,
 *     EnumerableObjectCollection, ExplorerBrowser, TxtPreviewHandler,
 *     NameSpaceTreeControl).
 *   - VirtualShellFolderImpl (CLSID_FolderShortcut) delegating to a guest
 *     IShellFolder via IPersistPropertyBag::Load + ::{CLSID}: guest AV under
 *     AppCall (no tt_host_fault_fatal), SEH unwind refcount safety, and
 *     sparse/NULL vtable slot probing.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <shlobj.h>
#include <shobjidl.h>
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
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0139B04u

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

DEFINE_GUID(T_CLSID_FileOperation,              0x3ad05575, 0x8857, 0x4850, 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09);
DEFINE_GUID(T_CLSID_ACLMulti,                   0x00bb2765, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
DEFINE_GUID(T_CLSID_EnumerableObjectCollection, 0x2d3468c1, 0x36a7, 0x43b6, 0xac, 0x24, 0xd3, 0xf0, 0x2f, 0xd9, 0x60, 0x7a);
DEFINE_GUID(T_CLSID_ExplorerBrowser,            0x71f96385, 0xddd6, 0x48d3, 0xa0, 0xc1, 0xae, 0x06, 0xe8, 0xb0, 0x55, 0xfb);
DEFINE_GUID(T_CLSID_TxtPreviewHandler,          0x1531d583, 0x8375, 0x4d3f, 0xb5, 0xfb, 0xd2, 0x3b, 0xbd, 0x16, 0x9f, 0x22);
DEFINE_GUID(T_CLSID_NamespaceTreeControl,       0xae054212, 0x3535, 0x4430, 0x83, 0xed, 0xd5, 0x01, 0xaa, 0x66, 0x80, 0xe6);
DEFINE_GUID(T_CLSID_FolderShortcut,             0x0afaced1, 0xe828, 0x11d1, 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d);
DEFINE_GUID(T_CLSID_TestGuestSF,                0x139b0401, 0x1440, 0x4b94, 0x99, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01);

DEFINE_GUID(T_IID_IFileOperation,               0x947aab5f, 0x0a5c, 0x4c13, 0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8);
DEFINE_GUID(T_IID_IFileOperationProgressSink,   0x04b0f1a7, 0x9490, 0x44bc, 0x96, 0xe1, 0x42, 0x96, 0xa3, 0x12, 0x52, 0xe2);
DEFINE_GUID(T_IID_IOperationsProgressDialog,    0x0c9fb851, 0xe5c9, 0x43eb, 0xa3, 0x70, 0xf0, 0x67, 0x7b, 0x13, 0x87, 0x4c);
DEFINE_GUID(T_IID_IObjMgr,                      0x00bb2761, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
DEFINE_GUID(T_IID_IACList,                      0x77a130b0, 0x94fd, 0x11d0, 0xa5, 0x44, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
DEFINE_GUID(T_IID_IObjectArray,                 0x92ca9dcd, 0x5622, 0x4bba, 0xa8, 0x05, 0x5e, 0x9f, 0x54, 0x1b, 0xd8, 0xc9);
DEFINE_GUID(T_IID_IObjectCollection,            0x5632b1a4, 0xe38a, 0x400a, 0x92, 0x8a, 0xd4, 0xcd, 0x63, 0x23, 0x02, 0x95);
DEFINE_GUID(T_IID_IExplorerBrowser,             0xdfd3b6b5, 0xc10c, 0x4be9, 0x85, 0xf6, 0xa6, 0x69, 0x69, 0xf4, 0x02, 0xf6);
DEFINE_GUID(T_IID_IExplorerBrowserEvents,       0x361bbdc7, 0xe6ee, 0x4e13, 0xbe, 0x58, 0x58, 0xe2, 0x24, 0x0c, 0x81, 0x0f);
DEFINE_GUID(T_IID_IServiceProvider,             0x6d5140c1, 0x7436, 0x11ce, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa);
DEFINE_GUID(T_IID_IObjectWithSite,              0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
DEFINE_GUID(T_IID_IPreviewHandler,              0x8895b1c6, 0xb41f, 0x4c1c, 0xa5, 0x62, 0x0d, 0x56, 0x42, 0x50, 0x83, 0x6f);
DEFINE_GUID(T_IID_IPreviewHandlerFrame,         0xfec87aaf, 0x35f9, 0x447a, 0xad, 0xb7, 0x20, 0x23, 0x44, 0x91, 0x40, 0x1a);
DEFINE_GUID(T_IID_INameSpaceTreeControl,        0x028212a3, 0xb627, 0x47e9, 0x88, 0x56, 0xc1, 0x42, 0x65, 0x55, 0x4e, 0x4f);
DEFINE_GUID(T_IID_INameSpaceTreeControlEvents,  0x93d77985, 0xb3d8, 0x4484, 0x83, 0x18, 0x67, 0x2c, 0xdd, 0xa0, 0x02, 0xce);
DEFINE_GUID(T_IID_INameSpaceTreeControlDropH,   0xf9c665d6, 0xc2f2, 0x4c19, 0xbf, 0x33, 0x83, 0x22, 0xd7, 0x35, 0x2f, 0x51);
DEFINE_GUID(T_IID_IDropTarget,                  0x00000122, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(T_IID_IPersistPropertyBag,          0x37d84f60, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
DEFINE_GUID(T_IID_IShellFolder,                 0x000214e6, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(T_IID_IShellItem,                   0x43826d1e, 0xe718, 0x42ee, 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe);

/* =========================================================================
 * 1. Mock IShellItem (tracks refcount & optional throw in GetDisplayName)
 * ========================================================================= */
typedef struct {
    const IShellItemVtbl *lpVtbl;
    LONG refs;
    WCHAR path[MAX_PATH];
    int throw_display;
} MockShellItem;

static HRESULT WINAPI msi_qi(IShellItem *s, REFIID iid, void **ppv)
{
    MockShellItem *m = (MockShellItem *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IShellItem)) {
        InterlockedIncrement(&m->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msi_addref(IShellItem *s) { return (ULONG)InterlockedIncrement(&((MockShellItem *)s)->refs); }
static ULONG WINAPI msi_release(IShellItem *s) { return (ULONG)InterlockedDecrement(&((MockShellItem *)s)->refs); }
static HRESULT WINAPI msi_bind(IShellItem *s, IBindCtx *pbc, REFGUID bhid, REFIID riid, void **ppv)
{
    (void)s; (void)pbc; (void)bhid; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI msi_parent(IShellItem *s, IShellItem **ppsi) { (void)s; if (ppsi) *ppsi = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msi_name(IShellItem *s, SIGDN sigdn, LPWSTR *ppszName)
{
    MockShellItem *m = (MockShellItem *)s;
    (void)sigdn;
    if (m->throw_display) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    size_t len = wcslen(m->path) + 1;
    WCHAR *p = (WCHAR *)CoTaskMemAlloc(len * sizeof(WCHAR));
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, m->path, len * sizeof(WCHAR));
    *ppszName = p;
    return S_OK;
}
static HRESULT WINAPI msi_attrs(IShellItem *s, SFGAOF mask, SFGAOF *out) { (void)s; (void)mask; if (out) *out = 0; return S_OK; }
static HRESULT WINAPI msi_cmp(IShellItem *s, IShellItem *o, SICHINTF hint, int *order)
{
    (void)hint;
    if (order) *order = (s == o) ? 0 : 1;
    return (s == o) ? S_OK : S_FALSE;
}
static const IShellItemVtbl g_msi_vtbl = {
    msi_qi, msi_addref, msi_release, msi_bind, msi_parent, msi_name, msi_attrs, msi_cmp
};

static void init_mock_si(MockShellItem *m, const WCHAR *path, int throw_display)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = &g_msi_vtbl;
    m->refs = 1;
    lstrcpynW(m->path, path, MAX_PATH);
    m->throw_display = throw_display;
}

/* =========================================================================
 * 2. IFileOperation unwind tests (global sink, item sink, opd, dst_folder, MoveItems)
 * ========================================================================= */
typedef struct {
    const IFileOperationProgressSinkVtbl *lpVtbl;
    LONG refs;
    int throw_start;
    int throw_premove;
} MockFops;

static HRESULT WINAPI mfops_qi(IFileOperationProgressSink *s, REFIID iid, void **ppv)
{
    MockFops *m = (MockFops *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IFileOperationProgressSink)) {
        InterlockedIncrement(&m->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfops_addref(IFileOperationProgressSink *s) { return (ULONG)InterlockedIncrement(&((MockFops *)s)->refs); }
static ULONG WINAPI mfops_release(IFileOperationProgressSink *s) { return (ULONG)InterlockedDecrement(&((MockFops *)s)->refs); }
static HRESULT WINAPI mfops_start(IFileOperationProgressSink *s)
{
    if (((MockFops *)s)->throw_start) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mfops_finish(IFileOperationProgressSink *s, HRESULT hr) { (void)s; (void)hr; return S_OK; }
static HRESULT WINAPI mfops_prerename(IFileOperationProgressSink *s, DWORD f, IShellItem *i, LPCWSTR n) { (void)s;(void)f;(void)i;(void)n; return S_OK; }
static HRESULT WINAPI mfops_postrename(IFileOperationProgressSink *s, DWORD f, IShellItem *i, LPCWSTR n, HRESULT hr, IShellItem *c) { (void)s;(void)f;(void)i;(void)n;(void)hr;(void)c; return S_OK; }
static HRESULT WINAPI mfops_premove(IFileOperationProgressSink *s, DWORD f, IShellItem *i, IShellItem *d, LPCWSTR n)
{
    (void)f; (void)i; (void)d; (void)n;
    if (((MockFops *)s)->throw_premove) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mfops_postmove(IFileOperationProgressSink *s, DWORD f, IShellItem *i, IShellItem *d, LPCWSTR n, HRESULT hr, IShellItem *c) { (void)s;(void)f;(void)i;(void)d;(void)n;(void)hr;(void)c; return S_OK; }
static HRESULT WINAPI mfops_precopy(IFileOperationProgressSink *s, DWORD f, IShellItem *i, IShellItem *d, LPCWSTR n) { (void)s;(void)f;(void)i;(void)d;(void)n; return S_OK; }
static HRESULT WINAPI mfops_postcopy(IFileOperationProgressSink *s, DWORD f, IShellItem *i, IShellItem *d, LPCWSTR n, HRESULT hr, IShellItem *c) { (void)s;(void)f;(void)i;(void)d;(void)n;(void)hr;(void)c; return S_OK; }
static HRESULT WINAPI mfops_predelete(IFileOperationProgressSink *s, DWORD f, IShellItem *i) { (void)s;(void)f;(void)i; return S_OK; }
static HRESULT WINAPI mfops_postdelete(IFileOperationProgressSink *s, DWORD f, IShellItem *i, HRESULT hr, IShellItem *c) { (void)s;(void)f;(void)i;(void)hr;(void)c; return S_OK; }
static HRESULT WINAPI mfops_prenew(IFileOperationProgressSink *s, DWORD f, IShellItem *d, LPCWSTR n) { (void)s;(void)f;(void)d;(void)n; return S_OK; }
static HRESULT WINAPI mfops_postnew(IFileOperationProgressSink *s, DWORD f, IShellItem *d, LPCWSTR n, LPCWSTR t, DWORD a, HRESULT hr, IShellItem *c) { (void)s;(void)f;(void)d;(void)n;(void)t;(void)a;(void)hr;(void)c; return S_OK; }
static HRESULT WINAPI mfops_upd(IFileOperationProgressSink *s, UINT tot, UINT done) { (void)s;(void)tot;(void)done; return S_OK; }
static HRESULT WINAPI mfops_rst(IFileOperationProgressSink *s) { (void)s; return S_OK; }
static HRESULT WINAPI mfops_pause(IFileOperationProgressSink *s) { (void)s; return S_OK; }
static HRESULT WINAPI mfops_resume(IFileOperationProgressSink *s) { (void)s; return S_OK; }
static const IFileOperationProgressSinkVtbl g_mfops_vtbl = {
    mfops_qi, mfops_addref, mfops_release,
    mfops_start, mfops_finish,
    mfops_prerename, mfops_postrename,
    mfops_premove, mfops_postmove,
    mfops_precopy, mfops_postcopy,
    mfops_predelete, mfops_postdelete,
    mfops_prenew, mfops_postnew,
    mfops_upd, mfops_rst, mfops_pause, mfops_resume
};

typedef struct {
    const IOperationsProgressDialogVtbl *lpVtbl;
    LONG refs;
    IFileOperation *clear_on_qi; /* if set, QI clears progress dialog so pd_pin::unpin calls Release */
    int throw_on_release;
} MockOpd;

static HRESULT WINAPI mopd_qi(IOperationsProgressDialog *s, REFIID iid, void **ppv)
{
    MockOpd *m = (MockOpd *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IOperationsProgressDialog)) {
        InterlockedIncrement(&m->refs); *ppv = s;
        if (m->clear_on_qi) {
            IFileOperation *fo = m->clear_on_qi;
            m->clear_on_qi = NULL;
            IFileOperation_SetProgressDialog(fo, NULL);
        }
        return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mopd_addref(IOperationsProgressDialog *s) { return (ULONG)InterlockedIncrement(&((MockOpd *)s)->refs); }
static ULONG WINAPI mopd_release(IOperationsProgressDialog *s)
{
    MockOpd *m = (MockOpd *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mopd_start(IOperationsProgressDialog *s, HWND h, OPPROGDLGF f) { (void)s;(void)h;(void)f; return S_OK; }
static HRESULT WINAPI mopd_stop(IOperationsProgressDialog *s) { (void)s; return S_OK; }
static HRESULT WINAPI mopd_setop(IOperationsProgressDialog *s, SPACTION a) { (void)s;(void)a; return S_OK; }
static HRESULT WINAPI mopd_setmode(IOperationsProgressDialog *s, PDMODE m) { (void)s;(void)m; return S_OK; }
static HRESULT WINAPI mopd_upd(IOperationsProgressDialog *s, ULONGLONG a, ULONGLONG b, ULONGLONG c, ULONGLONG d, ULONGLONG e, ULONGLONG f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI mopd_locs(IOperationsProgressDialog *s, IShellItem *a, IShellItem *b, IShellItem *c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI mopd_rst(IOperationsProgressDialog *s) { (void)s; return S_OK; }
static HRESULT WINAPI mopd_pause(IOperationsProgressDialog *s) { (void)s; return S_OK; }
static HRESULT WINAPI mopd_resume(IOperationsProgressDialog *s) { (void)s; return S_OK; }
static HRESULT WINAPI mopd_milli(IOperationsProgressDialog *s, ULONGLONG *a, ULONGLONG *b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI mopd_status(IOperationsProgressDialog *s, PDOPSTATUS *st) { (void)s; if (st) *st = PDOPS_RUNNING; return S_OK; }
static const IOperationsProgressDialogVtbl g_mopd_vtbl = {
    mopd_qi, mopd_addref, mopd_release,
    mopd_start, mopd_stop, mopd_setop, mopd_setmode, mopd_upd,
    mopd_locs, mopd_rst, mopd_pause, mopd_resume, mopd_milli, mopd_status
};

typedef struct {
    const IObjectArrayVtbl *lpVtbl;
    LONG refs;
    IUnknown *item0;
    int throw_at_1;
    int throw_release;
} MockObjArray;

static HRESULT WINAPI moa_qi(IObjectArray *s, REFIID iid, void **ppv)
{
    MockObjArray *m = (MockObjArray *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IObjectArray)) {
        InterlockedIncrement(&m->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI moa_addref(IObjectArray *s) { return (ULONG)InterlockedIncrement(&((MockObjArray *)s)->refs); }
static ULONG WINAPI moa_release(IObjectArray *s)
{
    MockObjArray *m = (MockObjArray *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_release) {
        m->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI moa_count(IObjectArray *s, UINT *pc) { (void)s; *pc = 2; return S_OK; }
static HRESULT WINAPI moa_at(IObjectArray *s, UINT idx, REFIID iid, void **ppv)
{
    MockObjArray *m = (MockObjArray *)s;
    if (idx == 1 && m->throw_at_1) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return IUnknown_QueryInterface(m->item0, iid, ppv);
}
static const IObjectArrayVtbl g_moa_vtbl = { moa_qi, moa_addref, moa_release, moa_count, moa_at };

static void test_file_operation_unwind(void)
{
    WCHAR tmp[MAX_PATH], src_path[MAX_PATH], dst_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dst_dir, L"%sh13_w9b4_fop_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dst_dir, NULL);
    wsprintfW(src_path, L"%s\\src.txt", dst_dir);
    HANDLE hf = CreateFileW(src_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(hf, "hi", 2, &w, NULL); CloseHandle(hf); }

    /* Case 1a: throw in StartOperations; Case 1b: throw in PreMoveItem */
    for (int mode = 0; mode < 2; mode++) {
        IFileOperation *fo = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFileOperation, (void **)&fo);
        CHECK(hr == S_OK && fo, "FileOperation CoCreate hr=%#lx", (unsigned long)hr);
        if (!fo) continue;

        MockFops gsink = { &g_mfops_vtbl, 1, mode == 0, 0 };
        MockFops isink = { &g_mfops_vtbl, 1, 0, mode == 1 };
        MockOpd  opd   = { &g_mopd_vtbl, 1, NULL, 0 };
        MockShellItem src_si, dst_si;
        init_mock_si(&src_si, src_path, 0);
        init_mock_si(&dst_si, dst_dir, 0);

        DWORD cookie = 0;
        CHECK(IFileOperation_Advise(fo, (IFileOperationProgressSink *)&gsink, &cookie) == S_OK, "Advise");
        CHECK(IFileOperation_SetProgressDialog(fo, (IOperationsProgressDialog *)&opd) == S_OK, "SetProgressDialog");
        CHECK(IFileOperation_MoveItem(fo, (IShellItem *)&src_si, (IShellItem *)&dst_si, L"moved.txt",
                                      (IFileOperationProgressSink *)&isink) == S_OK, "MoveItem");

        int caught = CATCH_EXC(IFileOperation_PerformOperations(fo));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "FileOp mode=%d caught SEH (caught=%d code=%#lx)",
              mode, caught, (unsigned long)g_caught_code);

        IFileOperation_Release(fo);
        CHECK(gsink.refs == 1, "FileOp mode=%d global sink refs=%ld (expected 1)", mode, (long)gsink.refs);
        CHECK(isink.refs == 1, "FileOp mode=%d item sink refs=%ld (expected 1)", mode, (long)isink.refs);
        CHECK(opd.refs == 1, "FileOp mode=%d opd refs=%ld (expected 1)", mode, (long)opd.refs);
        CHECK(dst_si.refs == 1, "FileOp mode=%d dst_si refs=%ld (expected 1)", mode, (long)dst_si.refs);
        CHECK(src_si.refs == 1, "FileOp mode=%d src_si refs=%ld (expected 1)", mode, (long)src_si.refs);
    }

    /* Case 1c: MoveItems unwind mid-collect_items */
    {
        IFileOperation *fo = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFileOperation, (void **)&fo);
        CHECK(hr == S_OK && fo, "FileOperation 1c");
        if (fo) {
            MockShellItem src_si, dst_si;
            init_mock_si(&src_si, src_path, 0);
            init_mock_si(&dst_si, dst_dir, 0);
            MockObjArray oa = { &g_moa_vtbl, 1, (IUnknown *)&src_si, 1, 0 };
            int caught = CATCH_EXC(IFileOperation_MoveItems(fo, (IUnknown *)&oa, (IShellItem *)&dst_si));
            CHECK(caught && g_caught_code == TEST_EXC_CODE, "MoveItems caught SEH");
            IFileOperation_Release(fo);
            CHECK(src_si.refs == 1, "MoveItems item0 refs=%ld (expected 1)", (long)src_si.refs);
            CHECK(oa.refs == 1, "MoveItems oa refs=%ld (expected 1)", (long)oa.refs);
        }
    }

    /* Case 1d (review finding 1): collect_items unwind inside IObjectArray::Release must release all collected items */
    {
        IFileOperation *fo = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFileOperation, (void **)&fo);
        CHECK(hr == S_OK && fo, "FileOperation 1d");
        if (fo) {
            MockShellItem src_si, dst_si;
            init_mock_si(&src_si, src_path, 0);
            init_mock_si(&dst_si, dst_dir, 0);
            MockObjArray oa = { &g_moa_vtbl, 1, (IUnknown *)&src_si, 0, 1 };
            int caught = CATCH_EXC(IFileOperation_MoveItems(fo, (IUnknown *)&oa, (IShellItem *)&dst_si));
            CHECK(caught && g_caught_code == TEST_EXC_CODE, "MoveItems oa::Release caught SEH");
            IFileOperation_Release(fo);
            CHECK(src_si.refs == 1, "MoveItems oa::Release src_si refs=%ld (expected 1)", (long)src_si.refs);
            CHECK(oa.refs == 1, "MoveItems oa::Release oa refs=%ld (expected 1)", (long)oa.refs);
        }
    }

    /* Case 1e (review finding 2c): pd_pin unpin unwind after guest_qi(opd) must still release opd */
    {
        IFileOperation *fo = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFileOperation, (void **)&fo);
        CHECK(hr == S_OK && fo, "FileOperation 1e");
        if (fo) {
            MockShellItem src_si, dst_si;
            init_mock_si(&src_si, src_path, 0);
            init_mock_si(&dst_si, dst_dir, 0);
            MockOpd opd = { &g_mopd_vtbl, 1, fo, 1 };
            CHECK(IFileOperation_SetProgressDialog(fo, (IOperationsProgressDialog *)&opd) == S_OK, "1e SetProgressDialog");
            CHECK(IFileOperation_MoveItem(fo, (IShellItem *)&src_si, (IShellItem *)&dst_si, L"m1e.txt", NULL) == S_OK, "1e MoveItem");
            int caught = CATCH_EXC(IFileOperation_PerformOperations(fo));
            CHECK(caught && g_caught_code == TEST_EXC_CODE, "1e pd_pin unpin caught SEH");
            IFileOperation_Release(fo);
            CHECK(opd.refs == 1, "1e opd refs=%ld (expected 1)", (long)opd.refs);
            CHECK(dst_si.refs == 1, "1e dst_si refs=%ld (expected 1)", (long)dst_si.refs);
        }
    }

    DeleteFileW(src_path);
    RemoveDirectoryW(dst_dir);
}

/* =========================================================================
 * 3. ACLMulti unwind tests (Next, Reset, Expand)
 * ========================================================================= */
typedef struct MockAclItem MockAclItem;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Expand)(void *, LPCWSTR);
} MockACListVtbl;

struct MockAclItem {
    const IEnumStringVtbl *enum_vtbl;
    const MockACListVtbl  *acl_vtbl;
    LONG refs;
    int throw_next;
    int throw_reset;
    int throw_expand;
};

static HRESULT WINAPI macl_qi(MockAclItem *m, REFIID iid, void **ppv)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumString)) {
        InterlockedIncrement(&m->refs); *ppv = &m->enum_vtbl; return S_OK;
    }
    if (IsEqualIID(iid, &T_IID_IACList)) {
        InterlockedIncrement(&m->refs); *ppv = &m->acl_vtbl; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI macl_e_qi(IEnumString *s, REFIID iid, void **ppv) { return macl_qi((MockAclItem *)s, iid, ppv); }
static ULONG   WINAPI macl_e_ar(IEnumString *s) { return (ULONG)InterlockedIncrement(&((MockAclItem *)s)->refs); }
static ULONG   WINAPI macl_e_rl(IEnumString *s) { return (ULONG)InterlockedDecrement(&((MockAclItem *)s)->refs); }
static HRESULT WINAPI macl_e_next(IEnumString *s, ULONG celt, LPOLESTR *rg, ULONG *got)
{
    MockAclItem *m = (MockAclItem *)s;
    (void)celt; (void)rg;
    if (m->throw_next) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (got) *got = 0;
    return S_FALSE;
}
static HRESULT WINAPI macl_e_skip(IEnumString *s, ULONG c) { (void)s;(void)c; return S_FALSE; }
static HRESULT WINAPI macl_e_reset(IEnumString *s)
{
    if (((MockAclItem *)s)->throw_reset) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI macl_e_clone(IEnumString *s, IEnumString **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }
static const IEnumStringVtbl g_macl_e_vtbl = { macl_e_qi, macl_e_ar, macl_e_rl, macl_e_next, macl_e_skip, macl_e_reset, macl_e_clone };

#define ACL_FROM_SUB(p) ((MockAclItem *)((char *)(p) - offsetof(MockAclItem, acl_vtbl)))
static HRESULT WINAPI macl_a_qi(void *s, REFIID iid, void **ppv) { return macl_qi(ACL_FROM_SUB(s), iid, ppv); }
static ULONG   WINAPI macl_a_ar(void *s) { return (ULONG)InterlockedIncrement(&ACL_FROM_SUB(s)->refs); }
static ULONG   WINAPI macl_a_rl(void *s) { return (ULONG)InterlockedDecrement(&ACL_FROM_SUB(s)->refs); }
static HRESULT WINAPI macl_a_expand(void *s, LPCWSTR p)
{
    (void)p;
    if (ACL_FROM_SUB(s)->throw_expand) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static const MockACListVtbl g_macl_a_vtbl = { macl_a_qi, macl_a_ar, macl_a_rl, macl_a_expand };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Append)(void *, IUnknown *);
    HRESULT (WINAPI *Remove)(void *, IUnknown *);
} MyObjMgrVtbl;
typedef struct { const MyObjMgrVtbl *lpVtbl; } MyObjMgr;
typedef struct { const MockACListVtbl *lpVtbl; } MyACList;

static void test_aclmulti_unwind(void)
{
    for (int mode = 0; mode < 3; mode++) {
        IUnknown *unk = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_ACLMulti, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
        CHECK(hr == S_OK && unk, "ACLMulti CoCreate");
        if (!unk) continue;

        MyObjMgr *om = NULL;
        IEnumString *es = NULL;
        MyACList *acl = NULL;
        IUnknown_QueryInterface(unk, &T_IID_IObjMgr, (void **)&om);
        IUnknown_QueryInterface(unk, &IID_IEnumString, (void **)&es);
        IUnknown_QueryInterface(unk, &T_IID_IACList, (void **)&acl);
        CHECK(om && es && acl, "ACLMulti QIs");

        MockAclItem a1 = { &g_macl_e_vtbl, &g_macl_a_vtbl, 1, mode == 0, mode == 1, mode == 2 };
        MockAclItem a2 = { &g_macl_e_vtbl, &g_macl_a_vtbl, 1, 0, 0, 0 };
        CHECK(om->lpVtbl->Append(om, (IUnknown *)&a1) == S_OK, "Append a1");
        CHECK(om->lpVtbl->Append(om, (IUnknown *)&a2) == S_OK, "Append a2");

        int caught = 0;
        if (mode == 0) {
            LPOLESTR s = NULL; ULONG got = 0;
            caught = CATCH_EXC(IEnumString_Next(es, 1, &s, &got));
        } else if (mode == 1) {
            caught = CATCH_EXC(IEnumString_Reset(es));
        } else {
            caught = CATCH_EXC(acl->lpVtbl->Expand(acl, L"C:\\"));
        }
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "ACLMulti mode=%d caught SEH", mode);

        acl->lpVtbl->Release(acl);
        IEnumString_Release(es);
        om->lpVtbl->Release(om);
        IUnknown_Release(unk);
        CHECK(a1.refs == 1, "ACLMulti mode=%d a1 refs=%ld (expected 1)", mode, (long)a1.refs);
        CHECK(a2.refs == 1, "ACLMulti mode=%d a2 refs=%ld (expected 1)", mode, (long)a2.refs);
    }
}

/* =========================================================================
 * 4. EnumerableObjectCollection unwind tests (GetAt, IEnumUnknown::Next, AddFromArray)
 * ========================================================================= */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int throw_qi;
    int throw_addref_on; /* throw when refs reaches this before inc */
    int throw_release;
} MockUnk;

static HRESULT WINAPI munk_qi(IUnknown *s, REFIID iid, void **ppv)
{
    MockUnk *m = (MockUnk *)s;
    if (m->throw_qi) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&m->refs); *ppv = s; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI munk_ar(IUnknown *s)
{
    MockUnk *m = (MockUnk *)s;
    if (m->throw_addref_on && m->refs == m->throw_addref_on) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI munk_rl(IUnknown *s)
{
    MockUnk *m = (MockUnk *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_release) {
        m->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static const IUnknownVtbl g_munk_vtbl = { munk_qi, munk_ar, munk_rl };

static void test_objcoll_unwind(void)
{
    /* Case 3a: GetAt QI unwind; Case 3b: IEnumUnknown::Next AddRef unwind on 2nd item */
    {
        IObjectCollection *oc = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_EnumerableObjectCollection, NULL, CLSCTX_INPROC_SERVER,
                                      &T_IID_IObjectCollection, (void **)&oc);
        CHECK(hr == S_OK && oc, "ObjectCollection CoCreate");
        if (oc) {
            MockUnk u1 = { &g_munk_vtbl, 1, 1, 0, 0 };
            MockUnk u2 = { &g_munk_vtbl, 1, 0, 2, 0 }; /* throws on 2nd AddRef (inside Next) */
            CHECK(IObjectCollection_AddObject(oc, (IUnknown *)&u1) == S_OK, "AddObject u1");
            CHECK(IObjectCollection_AddObject(oc, (IUnknown *)&u2) == S_OK, "AddObject u2");

            IUnknown *out = NULL;
            int c1 = CATCH_EXC(IObjectCollection_GetAt(oc, 0, &IID_IUnknown, (void **)&out));
            CHECK(c1 && g_caught_code == TEST_EXC_CODE, "ObjectCollection GetAt caught SEH");

            IEnumUnknown *eu = NULL;
            CHECK(IObjectCollection_QueryInterface(oc, &IID_IEnumUnknown, (void **)&eu) == S_OK && eu, "QI IEnumUnknown");
            if (eu) {
                IUnknown *arr[2] = { NULL, NULL };
                ULONG got = 0;
                int c2 = CATCH_EXC(IEnumUnknown_Next(eu, 2, arr, &got));
                CHECK(c2 && g_caught_code == TEST_EXC_CODE, "ObjectCollection Next caught SEH");
                IEnumUnknown_Release(eu);
            }

            IObjectCollection_Release(oc);
            CHECK(u1.refs == 1, "ObjectCollection u1 refs=%ld (expected 1)", (long)u1.refs);
            CHECK(u2.refs == 1, "ObjectCollection u2 refs=%ld (expected 1)", (long)u2.refs);
        }
    }

    /* Case 3c: AddFromArray unwind on item 1 */
    {
        IObjectCollection *oc = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_EnumerableObjectCollection, NULL, CLSCTX_INPROC_SERVER,
                                      &T_IID_IObjectCollection, (void **)&oc);
        if (hr == S_OK && oc) {
            MockUnk u0 = { &g_munk_vtbl, 1, 0, 0, 0 };
            MockObjArray oa = { &g_moa_vtbl, 1, (IUnknown *)&u0, 1, 0 };
            int c3 = CATCH_EXC(IObjectCollection_AddFromArray(oc, (IObjectArray *)&oa));
            CHECK(c3 && g_caught_code == TEST_EXC_CODE, "AddFromArray caught SEH");
            IObjectCollection_Release(oc);
            CHECK(u0.refs == 1, "AddFromArray u0 refs=%ld (expected 1)", (long)u0.refs);
            CHECK(oa.refs == 1, "AddFromArray oa refs=%ld (expected 1)", (long)oa.refs);
        }
    }

    /* Case 3d (review finding 3): Clear() where item 0 Release() unwinds must still release item 1 */
    {
        IObjectCollection *oc = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_EnumerableObjectCollection, NULL, CLSCTX_INPROC_SERVER,
                                      &T_IID_IObjectCollection, (void **)&oc);
        if (hr == S_OK && oc) {
            MockUnk u1 = { &g_munk_vtbl, 1, 0, 0, 0 };
            MockUnk u2 = { &g_munk_vtbl, 1, 0, 0, 1 };
            CHECK(IObjectCollection_AddObject(oc, (IUnknown *)&u1) == S_OK, "3d AddObject u1");
            CHECK(IObjectCollection_AddObject(oc, (IUnknown *)&u2) == S_OK, "3d AddObject u2");
            int c4 = CATCH_EXC(IObjectCollection_Clear(oc));
            CHECK(c4 && g_caught_code == TEST_EXC_CODE, "3d Clear caught SEH");
            IObjectCollection_Release(oc);
            CHECK(u1.refs == 1, "3d Clear u1 refs=%ld (expected 1)", (long)u1.refs);
            CHECK(u2.refs == 1, "3d Clear u2 refs=%ld (expected 1)", (long)u2.refs);
        }
    }
}

/* =========================================================================
 * 5. ExplorerBrowser & TxtPreviewHandler unwind tests
 * ========================================================================= */
typedef struct {
    const IExplorerBrowserEventsVtbl *lpVtbl;
    LONG refs;
    int throw_pending;
} MockEbSink;

static HRESULT WINAPI mebs_qi(IExplorerBrowserEvents *s, REFIID iid, void **ppv)
{
    MockEbSink *m = (MockEbSink *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IExplorerBrowserEvents)) {
        InterlockedIncrement(&m->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mebs_ar(IExplorerBrowserEvents *s) { return (ULONG)InterlockedIncrement(&((MockEbSink *)s)->refs); }
static ULONG WINAPI mebs_rl(IExplorerBrowserEvents *s) { return (ULONG)InterlockedDecrement(&((MockEbSink *)s)->refs); }
static HRESULT WINAPI mebs_pend(IExplorerBrowserEvents *s, PCIDLIST_ABSOLUTE p)
{
    (void)p;
    if (((MockEbSink *)s)->throw_pending) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mebs_vc(IExplorerBrowserEvents *s, IShellView *v) { (void)s;(void)v; return S_OK; }
static HRESULT WINAPI mebs_nc(IExplorerBrowserEvents *s, PCIDLIST_ABSOLUTE p) { (void)s;(void)p; return S_OK; }
static HRESULT WINAPI mebs_nf(IExplorerBrowserEvents *s, PCIDLIST_ABSOLUTE p) { (void)s;(void)p; return S_OK; }
static const IExplorerBrowserEventsVtbl g_mebs_vtbl = { mebs_qi, mebs_ar, mebs_rl, mebs_pend, mebs_vc, mebs_nc, mebs_nf };

typedef struct {
    const IServiceProviderVtbl *lpVtbl;
    LONG refs;
    int throw_qs;
} MockSpSite;

static HRESULT WINAPI msp_qi(IServiceProvider *s, REFIID iid, void **ppv)
{
    MockSpSite *m = (MockSpSite *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IServiceProvider)) {
        InterlockedIncrement(&m->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msp_ar(IServiceProvider *s) { return (ULONG)InterlockedIncrement(&((MockSpSite *)s)->refs); }
static ULONG WINAPI msp_rl(IServiceProvider *s) { return (ULONG)InterlockedDecrement(&((MockSpSite *)s)->refs); }
static HRESULT WINAPI msp_qs(IServiceProvider *s, REFGUID svc, REFIID iid, void **ppv)
{
    (void)svc; (void)iid; (void)ppv;
    if (((MockSpSite *)s)->throw_qs) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return E_NOINTERFACE;
}
static const IServiceProviderVtbl g_msp_vtbl = { msp_qi, msp_ar, msp_rl, msp_qs };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetWindowContext)(void *, void *);
    HRESULT (WINAPI *TranslateAccelerator)(void *, MSG *);
} MockPhfVtbl;
typedef struct { const MockPhfVtbl *lpVtbl; LONG refs; } MockPhf;
static HRESULT WINAPI mphf_qi(void *s, REFIID iid, void **ppv)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IPreviewHandlerFrame)) {
        InterlockedIncrement(&((MockPhf *)s)->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mphf_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockPhf *)s)->refs); }
static ULONG WINAPI mphf_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockPhf *)s)->refs); }
static HRESULT WINAPI mphf_gwc(void *s, void *i) { (void)s;(void)i; return S_OK; }
static HRESULT WINAPI mphf_ta(void *s, MSG *m) { (void)s;(void)m; RaiseException(TEST_EXC_CODE, 0, 0, NULL); return S_OK; }
static const MockPhfVtbl g_phf_vtbl = { mphf_qi, mphf_ar, mphf_rl, mphf_gwc, mphf_ta };

static void test_eb_and_preview_unwind(void)
{
    /* ExplorerBrowser: BrowseToIDList sink unwind + QueryService site unwind */
    IExplorerBrowser *eb = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_ExplorerBrowser, NULL, CLSCTX_INPROC_SERVER, &T_IID_IExplorerBrowser, (void **)&eb);
    CHECK(hr == S_OK && eb, "ExplorerBrowser CoCreate");
    if (eb) {
        MockEbSink s1 = { &g_mebs_vtbl, 1, 1 };
        MockEbSink s2 = { &g_mebs_vtbl, 1, 0 };
        MockSpSite sp_site = { &g_msp_vtbl, 1, 1 };
        DWORD c1 = 0, c2 = 0;
        CHECK(IExplorerBrowser_Advise(eb, (IExplorerBrowserEvents *)&s1, &c1) == S_OK, "EB Advise s1");
        CHECK(IExplorerBrowser_Advise(eb, (IExplorerBrowserEvents *)&s2, &c2) == S_OK, "EB Advise s2");

        BYTE desk_pidl[2] = { 0, 0 };
        int caught1 = CATCH_EXC(IExplorerBrowser_BrowseToIDList(eb, (PCUIDLIST_RELATIVE)desk_pidl, 0));
        CHECK(caught1 && g_caught_code == TEST_EXC_CODE, "EB BrowseToIDList caught SEH");

        IObjectWithSite *ows = NULL;
        IServiceProvider *ebsp = NULL;
        IExplorerBrowser_QueryInterface(eb, &T_IID_IObjectWithSite, (void **)&ows);
        IExplorerBrowser_QueryInterface(eb, &T_IID_IServiceProvider, (void **)&ebsp);
        CHECK(ows && ebsp, "EB QIs ows/sp");
        if (ows && ebsp) {
            CHECK(IObjectWithSite_SetSite(ows, (IUnknown *)&sp_site) == S_OK, "EB SetSite");
            void *dummy = NULL;
            int caught2 = CATCH_EXC(IServiceProvider_QueryService(ebsp, &T_CLSID_TestGuestSF, &IID_IUnknown, &dummy));
            CHECK(caught2 && g_caught_code == TEST_EXC_CODE, "EB QueryService caught SEH");
        }
        if (ebsp) IServiceProvider_Release(ebsp);
        if (ows) IObjectWithSite_Release(ows);
        IExplorerBrowser_Release(eb);

        CHECK(s1.refs == 1, "EB s1 refs=%ld (expected 1)", (long)s1.refs);
        CHECK(s2.refs == 1, "EB s2 refs=%ld (expected 1)", (long)s2.refs);
        CHECK(sp_site.refs == 1, "EB site refs=%ld (expected 1)", (long)sp_site.refs);
    }

    /* TxtPreviewHandler: TranslateAccelerator unwind on IPreviewHandlerFrame site */
    MockPhf phf = { &g_phf_vtbl, 1 };

    IPreviewHandler *ph = NULL;
    hr = CoCreateInstance(&T_CLSID_TxtPreviewHandler, NULL, CLSCTX_INPROC_SERVER, &T_IID_IPreviewHandler, (void **)&ph);
    CHECK(hr == S_OK && ph, "TxtPreviewHandler CoCreate");
    if (ph) {
        IObjectWithSite *ows = NULL;
        IPreviewHandler_QueryInterface(ph, &T_IID_IObjectWithSite, (void **)&ows);
        if (ows) {
            CHECK(IObjectWithSite_SetSite(ows, (IUnknown *)&phf) == S_OK, "TxtPH SetSite");
            IObjectWithSite_Release(ows);
        }
        MSG msg = { 0 };
        int caught = CATCH_EXC(IPreviewHandler_TranslateAccelerator(ph, &msg));
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "TxtPH TranslateAccelerator caught SEH");
        IPreviewHandler_Release(ph);
        CHECK(phf.refs == 1, "TxtPH frame site refs=%ld (expected 1)", (long)phf.refs);
    }
}

/* =========================================================================
 * 6. NameSpaceTreeControl unwind tests (DropTarget, AppendRoot, RemoveAllRoots)
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnDragEnter)(void *, IShellItem *, IShellItemArray *, BOOL, DWORD, DWORD *);
    HRESULT (WINAPI *OnDragOver)(void *, IShellItem *, IShellItemArray *, DWORD, DWORD *);
    HRESULT (WINAPI *OnDragPosition)(void *, IShellItem *, IShellItemArray *, int, int);
    HRESULT (WINAPI *OnDrop)(void *, IShellItem *, IShellItemArray *, int, DWORD, DWORD *);
    HRESULT (WINAPI *OnDropPosition)(void *, IShellItem *, IShellItemArray *, int, int);
    HRESULT (WINAPI *OnDragLeave)(void *, IShellItem *);
} MockNstcDropVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *m[14])(void *);
} MockNstcEvVtbl;

typedef struct {
    const MockNstcEvVtbl   *ev_vtbl;
    const MockNstcDropVtbl *dh_vtbl;
    LONG refs;
    int throw_drag;
    int throw_deleted;
    int throw_ev_release;
} MockNstcHandler;

static HRESULT WINAPI mnstc_qi(MockNstcHandler *h, REFIID iid, void **ppv)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_INameSpaceTreeControlEvents)) {
        InterlockedIncrement(&h->refs); *ppv = &h->ev_vtbl; return S_OK;
    }
    if (IsEqualIID(iid, &T_IID_INameSpaceTreeControlDropH)) {
        InterlockedIncrement(&h->refs); *ppv = &h->dh_vtbl; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI mnstc_e_qi(void *s, REFIID iid, void **ppv) { return mnstc_qi((MockNstcHandler *)s, iid, ppv); }
static ULONG   WINAPI mnstc_e_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockNstcHandler *)s)->refs); }
static ULONG   WINAPI mnstc_e_rl(void *s)
{
    MockNstcHandler *h = (MockNstcHandler *)s;
    ULONG r = (ULONG)InterlockedDecrement(&h->refs);
    if (h->throw_ev_release) {
        h->throw_ev_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mnstc_e_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mnstc_e_deleted(void *s, IShellItem *psi, BOOL is_root)
{
    (void)psi; (void)is_root;
    if (((MockNstcHandler *)s)->throw_deleted) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
#define NSTC_FROM_DH(p) ((MockNstcHandler *)((char *)(p) - offsetof(MockNstcHandler, dh_vtbl)))
static HRESULT WINAPI mnstc_d_qi(void *s, REFIID iid, void **ppv) { return mnstc_qi(NSTC_FROM_DH(s), iid, ppv); }
static ULONG   WINAPI mnstc_d_ar(void *s) { return (ULONG)InterlockedIncrement(&NSTC_FROM_DH(s)->refs); }
static ULONG   WINAPI mnstc_d_rl(void *s) { return (ULONG)InterlockedDecrement(&NSTC_FROM_DH(s)->refs); }
static HRESULT WINAPI mnstc_d_enter(void *s, IShellItem *a, IShellItemArray *b, BOOL c, DWORD d, DWORD *e)
{
    (void)a;(void)b;(void)c;(void)d;(void)e;
    if (NSTC_FROM_DH(s)->throw_drag) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mnstc_d_over(void *s, IShellItem *a, IShellItemArray *b, DWORD c, DWORD *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI mnstc_d_pos(void *s, IShellItem *a, IShellItemArray *b, int c, int d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI mnstc_d_drop(void *s, IShellItem *a, IShellItemArray *b, int c, DWORD d, DWORD *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return S_OK; }
static HRESULT WINAPI mnstc_d_leave(void *s, IShellItem *a) { (void)s;(void)a; return S_OK; }

static void test_nstc_unwind(void)
{
    MockNstcEvVtbl ev_vtbl;
    ev_vtbl.QueryInterface = mnstc_e_qi;
    ev_vtbl.AddRef = mnstc_e_ar;
    ev_vtbl.Release = mnstc_e_rl;
    for (int i = 0; i < 14; i++) ev_vtbl.m[i] = mnstc_e_ok;
    /* Slot 16 = OnItemDeleted -> index 13 in m[0..13] (slots 3..16) */
    ev_vtbl.m[13] = (HRESULT (WINAPI *)(void *))(void *)mnstc_e_deleted;
    MockNstcDropVtbl dh_vtbl = {
        mnstc_d_qi, mnstc_d_ar, mnstc_d_rl,
        mnstc_d_enter, mnstc_d_over, mnstc_d_pos, mnstc_d_drop, mnstc_d_pos, mnstc_d_leave
    };

    HWND parent = CreateWindowW(L"STATIC", L"nstc_p", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "NSTC parent");
    INameSpaceTreeControl *nstc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_NamespaceTreeControl, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_INameSpaceTreeControl, (void **)&nstc);
    CHECK(hr == S_OK && nstc, "NSTC CoCreate");
    if (nstc && parent) {
        RECT rc = { 0, 0, 100, 100 };
        CHECK(INameSpaceTreeControl_Initialize(nstc, parent, &rc, 0) == S_OK, "NSTC Initialize");

        MockNstcHandler h = { &ev_vtbl, &dh_vtbl, 1, 1, 1, 0 };
        DWORD cookie = 0;
        CHECK(INameSpaceTreeControl_TreeAdvise(nstc, (IUnknown *)&h, &cookie) == S_OK, "NSTC TreeAdvise");

        /* Case 6a: DropTarget::DragEnter unwind */
        IDropTarget *dt = NULL;
        CHECK(INameSpaceTreeControl_QueryInterface(nstc, &T_IID_IDropTarget, (void **)&dt) == S_OK && dt, "NSTC QI IDropTarget");
        if (dt) {
            POINTL pt = { 0, 0 };
            DWORD eff = 0;
            int c1 = CATCH_EXC(IDropTarget_DragEnter(dt, NULL, 0, pt, &eff));
            CHECK(c1 && g_caught_code == TEST_EXC_CODE, "NSTC DragEnter caught SEH");
            IDropTarget_Release(dt);
        }

        /* Case 6b: AppendRoot unwind inside GetDisplayName */
        MockShellItem bad_root;
        init_mock_si(&bad_root, L"C:\\bad", 1);
        int c2 = CATCH_EXC(INameSpaceTreeControl_AppendRoot(nstc, (IShellItem *)&bad_root, 0, 0, NULL));
        CHECK(c2 && g_caught_code == TEST_EXC_CODE, "NSTC AppendRoot caught SEH");
        CHECK(bad_root.refs == 1, "NSTC bad_root refs=%ld (expected 1)", (long)bad_root.refs);

        /* Case 6c: RemoveAllRoots unwind inside OnItemDeleted */
        MockShellItem r1, r2;
        init_mock_si(&r1, L"C:\\r1", 0);
        init_mock_si(&r2, L"C:\\r2", 0);
        CHECK(INameSpaceTreeControl_AppendRoot(nstc, (IShellItem *)&r1, 0, 0, NULL) == S_OK, "AppendRoot r1");
        CHECK(INameSpaceTreeControl_AppendRoot(nstc, (IShellItem *)&r2, 0, 0, NULL) == S_OK, "AppendRoot r2");
        int c3 = CATCH_EXC(INameSpaceTreeControl_RemoveAllRoots(nstc));
        CHECK(c3 && g_caught_code == TEST_EXC_CODE, "NSTC RemoveAllRoots caught SEH");

        /* Case 6d (review finding 3): TreeUnadvise unwind in ev->Release() must still unpin drop_handler */
        h.throw_ev_release = 1;
        int c4 = CATCH_EXC(INameSpaceTreeControl_TreeUnadvise(nstc, cookie));
        CHECK(c4 && g_caught_code == TEST_EXC_CODE, "NSTC TreeUnadvise ev::Release caught SEH");
        INameSpaceTreeControl_Release(nstc);
        DestroyWindow(parent);

        CHECK(h.refs == 1, "NSTC handler refs=%ld (expected 1)", (long)h.refs);
        CHECK(r1.refs == 1, "NSTC r1 refs=%ld (expected 1)", (long)r1.refs);
        CHECK(r2.refs == 1, "NSTC r2 refs=%ld (expected 1)", (long)r2.refs);
    } else if (parent) {
        DestroyWindow(parent);
    }
}

/* =========================================================================
 * 7. VirtualShellFolderImpl (CLSID_FolderShortcut) guest IShellFolder tests
 * ========================================================================= */
typedef struct {
    IShellFolderVtbl vtbl; /* mutable per-instance copy so we can NULL a slot */
    LONG refs;
    int fault_parse;
    int throw_enum;
} MockGuestSF;

typedef struct {
    const IShellFolderVtbl *lpVtbl;
    const IPersistFolderVtbl *pf_vtbl;
    MockGuestSF *impl;
} MockGuestSFWrap;

static MockGuestSF g_guest_sf;
static MockGuestSFWrap g_guest_sf_wrap;

static HRESULT WINAPI mgsf_qi_impl(MockGuestSFWrap *w, REFIID iid, void **ppv)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IShellFolder)) {
        InterlockedIncrement(&w->impl->refs); *ppv = &w->lpVtbl; return S_OK;
    }
    if (IsEqualIID(iid, &IID_IPersist) || IsEqualIID(iid, &IID_IPersistFolder)) {
        InterlockedIncrement(&w->impl->refs); *ppv = &w->pf_vtbl; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI mgsf_qi(IShellFolder *s, REFIID iid, void **ppv) { return mgsf_qi_impl((MockGuestSFWrap *)s, iid, ppv); }
static ULONG WINAPI mgsf_ar(IShellFolder *s) { return (ULONG)InterlockedIncrement(&((MockGuestSFWrap *)s)->impl->refs); }
static ULONG WINAPI mgsf_rl(IShellFolder *s) { return (ULONG)InterlockedDecrement(&((MockGuestSFWrap *)s)->impl->refs); }

#define MGSF_FROM_PF(p) ((MockGuestSFWrap *)((char *)(p) - offsetof(MockGuestSFWrap, pf_vtbl)))
static HRESULT WINAPI mgpf_qi(IPersistFolder *s, REFIID iid, void **ppv) { return mgsf_qi_impl(MGSF_FROM_PF(s), iid, ppv); }
static ULONG   WINAPI mgpf_ar(IPersistFolder *s) { return (ULONG)InterlockedIncrement(&MGSF_FROM_PF(s)->impl->refs); }
static ULONG   WINAPI mgpf_rl(IPersistFolder *s) { return (ULONG)InterlockedDecrement(&MGSF_FROM_PF(s)->impl->refs); }
static HRESULT WINAPI mgpf_clsid(IPersistFolder *s, CLSID *c) { (void)s; *c = T_CLSID_TestGuestSF; return S_OK; }
static HRESULT WINAPI mgpf_init(IPersistFolder *s, PCIDLIST_ABSOLUTE p) { (void)s; (void)p; return S_OK; }
static const IPersistFolderVtbl g_mgpf_vtbl = { mgpf_qi, mgpf_ar, mgpf_rl, mgpf_clsid, mgpf_init };
static HRESULT WINAPI mgsf_parse(IShellFolder *s, HWND h, IBindCtx *b, LPWSTR n, ULONG *e, PIDLIST_RELATIVE *p, ULONG *a)
{
    MockGuestSF *m = ((MockGuestSFWrap *)s)->impl;
    (void)h;(void)b;(void)n;(void)e;(void)p;(void)a;
    if (m->fault_parse) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 42; /* real guest AV -> proves tt::AppCall (no tt_host_fault_fatal!) */
    }
    return E_NOTIMPL;
}
static HRESULT WINAPI mgsf_enum(IShellFolder *s, HWND h, SHCONTF f, IEnumIDList **pp)
{
    MockGuestSF *m = ((MockGuestSFWrap *)s)->impl;
    (void)h;(void)f;(void)pp;
    if (m->throw_enum) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_FALSE;
}
static HRESULT WINAPI mgsf_bind_obj(IShellFolder *s, PCUIDLIST_RELATIVE p, IBindCtx *b, REFIID r, void **o) { (void)s;(void)p;(void)b;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mgsf_bind_stg(IShellFolder *s, PCUIDLIST_RELATIVE p, IBindCtx *b, REFIID r, void **o) { (void)s;(void)p;(void)b;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mgsf_cmp(IShellFolder *s, LPARAM l, PCUIDLIST_RELATIVE a, PCUIDLIST_RELATIVE b) { (void)s;(void)l;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI mgsf_cvo(IShellFolder *s, HWND h, REFIID r, void **o) { (void)s;(void)h;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mgsf_attrs(IShellFolder *s, UINT n, PCUITEMID_CHILD_ARRAY a, SFGAOF *rgf) { (void)s;(void)n;(void)a; if (rgf) *rgf = 0; return S_OK; }
static HRESULT WINAPI mgsf_ui(IShellFolder *s, HWND h, UINT n, PCUITEMID_CHILD_ARRAY a, REFIID r, UINT *res, void **o) { (void)s;(void)h;(void)n;(void)a;(void)r;(void)res;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mgsf_name(IShellFolder *s, PCUITEMID_CHILD p, SHGDNF f, STRRET *o) { (void)s;(void)p;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mgsf_setname(IShellFolder *s, HWND h, PCUITEMID_CHILD p, LPCWSTR n, SHGDNF f, PITEMID_CHILD *o) { (void)s;(void)h;(void)p;(void)n;(void)f;(void)o; return E_NOTIMPL; }

typedef struct { const IClassFactoryVtbl *lpVtbl; LONG refs; } MockSfFactory;
static HRESULT WINAPI msff_qi(IClassFactory *s, REFIID iid, void **ppv)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&((MockSfFactory *)s)->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msff_ar(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((MockSfFactory *)s)->refs); }
static ULONG WINAPI msff_rl(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((MockSfFactory *)s)->refs); }
static HRESULT WINAPI msff_ci(IClassFactory *s, IUnknown *outer, REFIID iid, void **ppv)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return mgsf_qi((IShellFolder *)&g_guest_sf_wrap, iid, ppv);
}
static HRESULT WINAPI msff_ls(IClassFactory *s, BOOL l) { (void)s;(void)l; return S_OK; }
static const IClassFactoryVtbl g_msff_vtbl = { msff_qi, msff_ar, msff_rl, msff_ci, msff_ls };

typedef struct { const IPropertyBagVtbl *lpVtbl; LONG refs; const WCHAR *target; } MockPropBag;
static HRESULT WINAPI mpb_qi(IPropertyBag *s, REFIID iid, void **ppv)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyBag)) {
        InterlockedIncrement(&((MockPropBag *)s)->refs); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpb_ar(IPropertyBag *s) { return (ULONG)InterlockedIncrement(&((MockPropBag *)s)->refs); }
static ULONG WINAPI mpb_rl(IPropertyBag *s) { return (ULONG)InterlockedDecrement(&((MockPropBag *)s)->refs); }
static HRESULT WINAPI mpb_read(IPropertyBag *s, LPCOLESTR name, VARIANT *v, IErrorLog *e)
{
    MockPropBag *m = (MockPropBag *)s;
    (void)e;
    if (!name || lstrcmpiW(name, L"Target") != 0) return E_INVALIDARG;
    VariantInit(v);
    v->vt = VT_BSTR;
    v->bstrVal = SysAllocString(m->target);
    return v->bstrVal ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI mpb_write(IPropertyBag *s, LPCOLESTR name, VARIANT *v) { (void)s;(void)name;(void)v; return S_OK; }
static const IPropertyBagVtbl g_mpb_vtbl = { mpb_qi, mpb_ar, mpb_rl, mpb_read, mpb_write };

static void test_virtual_shell_folder(void)
{
    memset(&g_guest_sf, 0, sizeof(g_guest_sf));
    g_guest_sf.vtbl.QueryInterface   = mgsf_qi;
    g_guest_sf.vtbl.AddRef           = mgsf_ar;
    g_guest_sf.vtbl.Release          = mgsf_rl;
    g_guest_sf.vtbl.ParseDisplayName = mgsf_parse;
    g_guest_sf.vtbl.EnumObjects      = mgsf_enum;
    g_guest_sf.vtbl.BindToObject     = mgsf_bind_obj;
    g_guest_sf.vtbl.BindToStorage    = mgsf_bind_stg;
    g_guest_sf.vtbl.CompareIDs       = mgsf_cmp;
    g_guest_sf.vtbl.CreateViewObject = mgsf_cvo;
    g_guest_sf.vtbl.GetAttributesOf  = mgsf_attrs;
    g_guest_sf.vtbl.GetUIObjectOf    = mgsf_ui;
    g_guest_sf.vtbl.GetDisplayNameOf = mgsf_name;
    g_guest_sf.vtbl.SetNameOf        = mgsf_setname;
    g_guest_sf.refs = 1;
    g_guest_sf_wrap.lpVtbl = &g_guest_sf.vtbl;
    g_guest_sf_wrap.pf_vtbl = &g_mgpf_vtbl;
    g_guest_sf_wrap.impl = &g_guest_sf;

    MockSfFactory fac = { &g_msff_vtbl, 1 };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&T_CLSID_TestGuestSF, (IUnknown *)&fac,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=%#lx", (unsigned long)hr);

    static const WCHAR kNsKey[] =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\{139B0401-1440-4B94-9901-AABBCCDDEE01}";
    HKEY hns = NULL;
    LONG rrc = RegCreateKeyExW(HKEY_CURRENT_USER, kNsKey, 0, NULL, 0, KEY_WRITE, NULL, &hns, NULL);
    CHECK(rrc == ERROR_SUCCESS, "RegCreateKeyExW Desktop NameSpace rc=%ld", (long)rrc);
    if (hns) RegCloseKey(hns);

    IShellFolder *fs = NULL;
    hr = CoCreateInstance(&T_CLSID_FolderShortcut, NULL, CLSCTX_INPROC_SERVER, &T_IID_IShellFolder, (void **)&fs);
    CHECK(hr == S_OK && fs, "FolderShortcut CoCreate hr=%#lx", (unsigned long)hr);
    if (fs) {
        IPersistPropertyBag *ppb = NULL;
        hr = IShellFolder_QueryInterface(fs, &T_IID_IPersistPropertyBag, (void **)&ppb);
        CHECK(hr == S_OK && ppb, "FolderShortcut QI IPersistPropertyBag");
        if (ppb) {
            MockPropBag bag = { &g_mpb_vtbl, 1, L"::{139B0401-1440-4B94-9901-AABBCCDDEE01}" };
            hr = IPersistPropertyBag_Load(ppb, (IPropertyBag *)&bag, NULL);
            CHECK(hr == S_OK, "FolderShortcut Load hr=%#lx", (unsigned long)hr);
            IPersistPropertyBag_Release(ppb);
        }
        CHECK(g_guest_sf.refs == 2, "FolderShortcut holds target sf ref (got %ld)", (long)g_guest_sf.refs);

        /* Case 7a: real guest AV inside ParseDisplayName -> must be caught by VEH (NOT tt_host_fault_fatal) */
        g_guest_sf.fault_parse = 1;
        PIDLIST_RELATIVE pidl = NULL;
        int c_av = CATCH_EXC(IShellFolder_ParseDisplayName(fs, NULL, NULL, (LPWSTR)L"item", NULL, &pidl, NULL));
        CHECK(c_av && g_caught_code == EXCEPTION_ACCESS_VIOLATION,
              "FolderShortcut ParseDisplayName guest AV caught (c=%d code=%#lx)", c_av, (unsigned long)g_caught_code);
        CHECK(g_guest_sf.refs == 2, "FolderShortcut refs after ParseDisplayName AV=%ld (expected 2)", (long)g_guest_sf.refs);
        g_guest_sf.fault_parse = 0;

        /* Case 7b: RaiseException inside EnumObjects -> must release temporary tsf ref on unwind */
        g_guest_sf.throw_enum = 1;
        IEnumIDList *el = NULL;
        int c_ex = CATCH_EXC(IShellFolder_EnumObjects(fs, NULL, 0, &el));
        CHECK(c_ex && g_caught_code == TEST_EXC_CODE, "FolderShortcut EnumObjects SEH caught");
        CHECK(g_guest_sf.refs == 2, "FolderShortcut refs after EnumObjects unwind=%ld (expected 2)", (long)g_guest_sf.refs);
        g_guest_sf.throw_enum = 0;

        /* Case 7c: sparse/NULL vtable slot GetAttributesOf -> must return E_POINTER without crashing */
        g_guest_sf.vtbl.GetAttributesOf = NULL;
        SFGAOF rgf = 0;
        hr = IShellFolder_GetAttributesOf(fs, 0, NULL, &rgf);
        CHECK(hr == E_POINTER, "FolderShortcut NULL slot GetAttributesOf hr=%#lx (expected E_POINTER)", (unsigned long)hr);
        CHECK(g_guest_sf.refs == 2, "FolderShortcut refs after NULL slot=%ld (expected 2)", (long)g_guest_sf.refs);

        IShellFolder_Release(fs);
        CHECK(g_guest_sf.refs == 1, "FolderShortcut released target sf (refs=%ld, expected 1)", (long)g_guest_sf.refs);
    }

    RegDeleteKeyW(HKEY_CURRENT_USER, kNsKey);
    if (reg) CoRevokeClassObject(reg);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_file_operation_unwind();
    test_aclmulti_unwind();
    test_objcoll_unwind();
    test_eb_and_preview_unwind();
    test_nstc_unwind();
    test_virtual_shell_folder();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H13_W9B4_LNCH_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H13_W9B4_LNCH_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
