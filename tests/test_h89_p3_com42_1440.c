/*
 * Regression test for Bug Hunt 89 P3 COM42 (H84-AV-12 + H87-PRF-06 Wave 42):
 * Fault-safe COM/export out-parameter clears & publishes, multi-out non-clobber,
 * zero refcount/CoTaskMem leaks, guest input probing, unbounded strings (>1024),
 * SysvScopedLock sweep, happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/comdlg.cpp
 *   2. src/rpcproxy.cpp
 *   3. src/msvcirt.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <commdlg.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <rpc.h>
#include <rpcproxy.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ================================================================== 1. comdlg.cpp */

static const GUID kCLSID_FileOpenDialog = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } };
static const GUID kCLSID_FileSaveDialog = { 0xc0b4e2f3, 0xba21, 0x4773, { 0x8d, 0xba, 0x33, 0x5e, 0xc9, 0x46, 0xeb, 0x8b } };
static const GUID kIID_IFileDialog      = { 0x42f85136, 0xdb7e, 0x439c, { 0x85, 0xf1, 0xe4, 0x07, 0x5d, 0x13, 0x5f, 0xc8 } };
static const GUID kIID_IFileOpenDialog  = { 0xd57c7288, 0xd4ad, 0x4768, { 0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60 } };
static const GUID kIID_IFileSaveDialog  = { 0x84bccd23, 0x5fde, 0x4cdb, { 0xae, 0xa4, 0xaf, 0x64, 0xb8, 0x3d, 0x78, 0xab } };
static const GUID kIID_IFileDialogCust  = { 0xe6fdd21a, 0x163f, 0x4975, { 0x9c, 0x8c, 0xa6, 0x9f, 0x1b, 0xa3, 0x70, 0x34 } };
static const GUID kIID_IOleWindow       = { 0x00000114, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IServiceProvider = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const GUID kIID_ICommDlgBrowser3 = { 0xc8ad25a1, 0x3294, 0x41ee, { 0x81, 0x65, 0x71, 0x17, 0x4b, 0xd0, 0x1c, 0x57 } };
static const GUID kIID_ICommDlgBrowser  = { 0x000214f1, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IShellBrowser    = { 0x000214e2, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IShellView       = { 0x000214e3, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IFolderView2     = { 0x1af3a467, 0x214f, 0x4298, { 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9 } };
static const GUID kIID_IShellItem       = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };
static const GUID kIID_IShellItemArray  = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b } };
static const GUID kIID_IFileDialogEvents = { 0x973510db, 0x7d7f, 0x452b, { 0x89, 0x75, 0x74, 0xa8, 0x58, 0x28, 0xd3, 0x54 } };

typedef struct MockEvents {
    const IFileDialogEventsVtbl *lpVtbl;
    LONG refs;
} MockEvents;
static HRESULT WINAPI mev_qi(IFileDialogEvents *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IFileDialogEvents)) {
        *out = This;
        InterlockedIncrement(&((MockEvents *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mev_addref(IFileDialogEvents *This) { return (ULONG)InterlockedIncrement(&((MockEvents *)This)->refs); }
static ULONG WINAPI mev_release(IFileDialogEvents *This) { return (ULONG)InterlockedDecrement(&((MockEvents *)This)->refs); }
static HRESULT WINAPI mev_ok(IFileDialogEvents *This, IFileDialog *fd) { (void)This; (void)fd; return S_OK; }
static HRESULT WINAPI mev_fchg(IFileDialogEvents *This, IFileDialog *fd, IShellItem *si) { (void)This; (void)fd; (void)si; return S_OK; }
static HRESULT WINAPI mev_fchgd(IFileDialogEvents *This, IFileDialog *fd) { (void)This; (void)fd; return S_OK; }
static HRESULT WINAPI mev_sel(IFileDialogEvents *This, IFileDialog *fd) { (void)This; (void)fd; return S_OK; }
static HRESULT WINAPI mev_share(IFileDialogEvents *This, IFileDialog *fd, IShellItem *si, FDE_SHAREVIOLATION_RESPONSE *r) { (void)This; (void)fd; (void)si; (void)r; return S_OK; }
static HRESULT WINAPI mev_type(IFileDialogEvents *This, IFileDialog *fd) { (void)This; (void)fd; return S_OK; }
static HRESULT WINAPI mev_ovw(IFileDialogEvents *This, IFileDialog *fd, IShellItem *si, FDE_OVERWRITE_RESPONSE *r) { (void)This; (void)fd; (void)si; (void)r; return S_OK; }
static const IFileDialogEventsVtbl g_mev_vtbl = {
    mev_qi, mev_addref, mev_release, mev_ok, mev_fchg, mev_fchgd, mev_sel, mev_share, mev_type, mev_ovw
};

/* Minimal COM interfaces for MinShellBrowser_cd, MinShellView_cd, MinFolderView2_cd */
typedef struct T_IShellBrowserV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(void *, BOOL);
    HRESULT (WINAPI *InsertMenusSB)(void *, HMENU, void *);
    HRESULT (WINAPI *SetMenuSB)(void *, HMENU, HANDLE, HWND);
    HRESULT (WINAPI *RemoveMenusSB)(void *, HMENU);
    HRESULT (WINAPI *SetStatusTextSB)(void *, LPCWSTR);
    HRESULT (WINAPI *EnableModelessSB)(void *, BOOL);
    HRESULT (WINAPI *TranslateAcceleratorSB)(void *, void *, WORD);
    HRESULT (WINAPI *BrowseObject)(void *, const void *, UINT);
    HRESULT (WINAPI *GetViewStateStream)(void *, DWORD, void **);
    HRESULT (WINAPI *GetControlWindow)(void *, UINT, HWND *);
    HRESULT (WINAPI *SendControlMsg)(void *, UINT, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (WINAPI *QueryActiveShellView)(void *, void **);
    HRESULT (WINAPI *OnViewWindowActive)(void *, void *);
    HRESULT (WINAPI *SetToolbarItems)(void *, void *, UINT, UINT);
} T_IShellBrowserV;
typedef struct { const T_IShellBrowserV *lpVtbl; } T_IShellBrowser;

typedef struct T_IShellViewV {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(void *, BOOL);
    HRESULT (WINAPI *TranslateAcceleratorSV)(void *, void *);
    HRESULT (WINAPI *EnableModeless)(void *, BOOL);
    HRESULT (WINAPI *UIActivate)(void *, UINT);
    HRESULT (WINAPI *Refresh)(void *);
    HRESULT (WINAPI *CreateViewWindow)(void *, void *, const void *, void *, void *, HWND *);
    HRESULT (WINAPI *DestroyViewWindow)(void *);
    HRESULT (WINAPI *GetCurrentInfo)(void *, void *);
    HRESULT (WINAPI *AddPropertySheetPages)(void *, DWORD, void *, LPARAM);
    HRESULT (WINAPI *SaveViewState)(void *);
    HRESULT (WINAPI *SelectItem)(void *, const void *, UINT);
    HRESULT (WINAPI *GetItemObject)(void *, UINT, REFIID, void **);
} T_IShellViewV;
typedef struct { const T_IShellViewV *lpVtbl; } T_IShellView;

typedef struct { GUID fmtid; DWORD pid; } T_PKEY;
typedef struct { GUID fmtid; DWORD pid; int direction; } T_SORTCOL;
typedef struct T_IFolderView2V {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCurrentViewMode)(void *, UINT *);
    HRESULT (WINAPI *SetCurrentViewMode)(void *, UINT);
    HRESULT (WINAPI *GetFolder)(void *, REFIID, void **);
    HRESULT (WINAPI *Item)(void *, int, void **);
    HRESULT (WINAPI *ItemCount)(void *, UINT, int *);
    HRESULT (WINAPI *Items)(void *, UINT, REFIID, void **);
    HRESULT (WINAPI *GetSelectionMarkedItem)(void *, int *);
    HRESULT (WINAPI *GetFocusedItem)(void *, int *);
    HRESULT (WINAPI *GetItemPosition)(void *, const void *, POINT *);
    HRESULT (WINAPI *GetSpacing)(void *, POINT *);
    HRESULT (WINAPI *GetDefaultSpacing)(void *, POINT *);
    HRESULT (WINAPI *GetAutoArrange)(void *);
    HRESULT (WINAPI *SelectItem)(void *, int, DWORD);
    HRESULT (WINAPI *SelectAndPositionItems)(void *, UINT, const void **, void *, DWORD);
    HRESULT (WINAPI *SetGroupBy)(void *, const T_PKEY *, BOOL);
    HRESULT (WINAPI *GetGroupBy)(void *, T_PKEY *, BOOL *);
    HRESULT (WINAPI *SetViewProperty)(void *, const void *, const void *, const void *);
    HRESULT (WINAPI *GetViewProperty)(void *, const void *, const void *, void *);
    HRESULT (WINAPI *SetTileViewProperties)(void *, const void *, LPCWSTR);
    HRESULT (WINAPI *SetExtendedTileViewProperties)(void *, const void *, LPCWSTR);
    HRESULT (WINAPI *SetText)(void *, int, LPCWSTR);
    HRESULT (WINAPI *SetCurrentFolderFlags)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetCurrentFolderFlags)(void *, DWORD *);
    HRESULT (WINAPI *GetSortColumnCount)(void *, int *);
    HRESULT (WINAPI *SetSortColumns)(void *, const T_SORTCOL *, int);
    HRESULT (WINAPI *GetSortColumns)(void *, T_SORTCOL *, int);
    HRESULT (WINAPI *GetItem)(void *, int, REFIID, void **);
    HRESULT (WINAPI *GetVisibleItem)(void *, int, BOOL, int *);
    HRESULT (WINAPI *GetSelectedItem)(void *, int, int *);
    HRESULT (WINAPI *GetSelection)(void *, BOOL, void **);
    HRESULT (WINAPI *GetSelectionState)(void *, const void *, DWORD *);
    HRESULT (WINAPI *InvokeVerbOnSelection)(void *, const char *);
    HRESULT (WINAPI *SetViewModeAndIconSize)(void *, int, int);
    HRESULT (WINAPI *GetViewModeAndIconSize)(void *, int *, int *);
    HRESULT (WINAPI *SetGroupSubsetCount)(void *, UINT);
    HRESULT (WINAPI *GetGroupSubsetCount)(void *, UINT *);
    HRESULT (WINAPI *SetRedraw)(void *, BOOL);
    HRESULT (WINAPI *IsMoveInSameFolder)(void *);
    HRESULT (WINAPI *DoRename)(void *);
} T_IFolderView2V;
typedef struct { const T_IFolderView2V *lpVtbl; } T_IFolderView2;

typedef struct T_ICommDlgBrowser3V {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnDefaultCommand)(void *, IUnknown *);
    HRESULT (WINAPI *OnStateChange)(void *, IUnknown *, ULONG);
    HRESULT (WINAPI *IncludeObject)(void *, IUnknown *, const void *);
    HRESULT (WINAPI *Notify)(void *, IUnknown *, DWORD);
    HRESULT (WINAPI *GetDefaultMenuText)(void *, IUnknown *, WCHAR *, int);
    HRESULT (WINAPI *GetViewFlags)(void *, DWORD *);
    HRESULT (WINAPI *OnColumnClicked)(void *, IUnknown *, int);
    HRESULT (WINAPI *GetCurrentFilter)(void *, WCHAR *, int);
    HRESULT (WINAPI *OnPreViewCreated)(void *, IUnknown *);
} T_ICommDlgBrowser3V;
typedef struct { const T_ICommDlgBrowser3V *lpVtbl; } T_ICommDlgBrowser3;

static T_IShellBrowser *g_hook_sb = NULL;
static UINT_PTR CALLBACK ofn_capture_sb_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm && nm->code == (UINT)CDN_INITDONE) {
            HWND host = GetParent(hdlg);
            if (host) {
                g_hook_sb = (T_IShellBrowser *)(uintptr_t)SendMessageW(host, WM_USER + 7 /* WM_GETISHELLBROWSER */, 0, 0);
                PostMessageW(host, WM_COMMAND, IDCANCEL, 0);
            }
        }
    }
    return 0;
}

static void test_comdlg(void)
{
    HRESULT hr;

    /* 1a. Factory create with RO/NA out (CoCreateInstance -> E_INVALIDARG; IClassFactory -> E_POINTER) */
    hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOpenDialog, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "CoCreate FileOpenDialog(RO) hr=%#lx", (unsigned long)hr);
    hr = CoCreateInstance(&kCLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSaveDialog, (void **)g_na_page);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "CoCreate FileSaveDialog(NA) hr=%#lx", (unsigned long)hr);
    IClassFactory *cf_open = NULL, *cf_save = NULL;
    hr = CoGetClassObject(&kCLSID_FileOpenDialog, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf_open);
    CHECK(hr == S_OK && cf_open != NULL, "CoGetClassObject FileOpenDialog hr=%#lx", (unsigned long)hr);
    if (cf_open) {
        CHECK(IClassFactory_CreateInstance(cf_open, NULL, &kIID_IFileOpenDialog, (void **)g_ro_page) == E_POINTER, "CF Open(RO)");
        CHECK(IClassFactory_CreateInstance(cf_open, NULL, &kIID_IFileOpenDialog, (void **)g_na_page) == E_POINTER, "CF Open(NA)");
        IClassFactory_Release(cf_open);
    }
    hr = CoGetClassObject(&kCLSID_FileSaveDialog, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf_save);
    CHECK(hr == S_OK && cf_save != NULL, "CoGetClassObject FileSaveDialog hr=%#lx", (unsigned long)hr);
    if (cf_save) {
        CHECK(IClassFactory_CreateInstance(cf_save, NULL, &kIID_IFileSaveDialog, (void **)g_ro_page) == E_POINTER, "CF Save(RO)");
        CHECK(IClassFactory_CreateInstance(cf_save, NULL, &kIID_IFileSaveDialog, (void **)g_na_page) == E_POINTER, "CF Save(NA)");
        IClassFactory_Release(cf_save);
    }
    check_ro_untouched("CoCreate FileDialog");

    /* 1b. FileOpenDialog methods + fault-safe out-params + XMM preservation */
    IFileOpenDialog *fod = NULL;
    hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOpenDialog, (void **)&fod);
    CHECK(hr == S_OK && fod != NULL, "CoCreate FileOpenDialog hr=%#lx", (unsigned long)hr);
    if (!fod) return;

    ULONG rc0 = com_refcount((IUnknown *)fod);
    XMM_BEGIN();
    hr = IFileOpenDialog_QueryInterface(fod, &kIID_IFileDialog, (void **)g_ro_page);
    XMM_CHECK("FOD::QI(RO)");
    CHECK(hr == E_POINTER && com_refcount((IUnknown *)fod) == rc0, "FOD::QI(RO) hr=%#lx rc=%lu", (unsigned long)hr, (unsigned long)com_refcount((IUnknown *)fod));
    void *tmp_pv = (void *)(uintptr_t)0xdeadbeef;
    hr = IFileOpenDialog_QueryInterface(fod, (REFIID)g_na_page, &tmp_pv);
    CHECK(hr == E_INVALIDARG && tmp_pv == NULL, "FOD::QI(NA iid) hr=%#lx pv=%p", (unsigned long)hr, tmp_pv);

    /* GetFileTypeIndex, GetOptions, GetFolder, GetCurrentSelection, GetFileName, GetResult, GetResults */
    XMM_BEGIN();
    hr = IFileOpenDialog_GetFileTypeIndex(fod, (UINT *)g_ro_page);
    XMM_CHECK("FOD::GetFileTypeIndex(RO)");
    CHECK(hr == E_INVALIDARG, "GetFileTypeIndex(RO) hr=%#lx", (unsigned long)hr);
    UINT fti = 99;
    hr = IFileOpenDialog_GetFileTypeIndex(fod, &fti);
    CHECK(hr == S_OK && fti == 0, "GetFileTypeIndex hr=%#lx fti=%u", (unsigned long)hr, fti);

    hr = IFileOpenDialog_GetOptions(fod, (DWORD *)g_ro_page);
    CHECK(hr == E_INVALIDARG, "GetOptions(RO) hr=%#lx", (unsigned long)hr);
    DWORD opts = 0;
    hr = IFileOpenDialog_GetOptions(fod, &opts);
    CHECK(hr == S_OK && opts != 0, "GetOptions hr=%#lx opts=%#lx", (unsigned long)hr, (unsigned long)opts);

    hr = IFileOpenDialog_SetFileTypes(fod, 1, (const COMDLG_FILTERSPEC *)g_na_page);
    CHECK(hr == E_INVALIDARG, "SetFileTypes(NA) hr=%#lx", (unsigned long)hr);

    MockEvents ev = { &g_mev_vtbl, 1 };
    hr = IFileOpenDialog_Advise(fod, (IFileDialogEvents *)&ev, (DWORD *)g_ro_page);
    CHECK(hr == E_POINTER && ev.refs == 1, "Advise(RO cookie) hr=%#lx refs=%ld", (unsigned long)hr, ev.refs);
    DWORD cookie = 0;
    hr = IFileOpenDialog_Advise(fod, (IFileDialogEvents *)&ev, &cookie);
    CHECK(hr == S_OK && cookie != 0 && ev.refs == 2, "Advise hr=%#lx cookie=%lu refs=%ld", (unsigned long)hr, (unsigned long)cookie, ev.refs);
    hr = IFileOpenDialog_Unadvise(fod, cookie);
    CHECK(hr == S_OK && ev.refs == 1, "Unadvise hr=%#lx refs=%ld", (unsigned long)hr, ev.refs);

    hr = IFileOpenDialog_SetFileName(fod, L"hello.txt");
    CHECK(hr == S_OK, "SetFileName hr=%#lx", (unsigned long)hr);
    hr = IFileOpenDialog_GetFileName(fod, (LPWSTR *)g_ro_page);
    CHECK(hr == E_INVALIDARG, "GetFileName(RO) hr=%#lx", (unsigned long)hr);
    LPWSTR fn = NULL;
    hr = IFileOpenDialog_GetFileName(fod, &fn);
    CHECK(hr == S_OK && fn && wcscmp(fn, L"hello.txt") == 0, "GetFileName hr=%#lx", (unsigned long)hr);
    if (fn) CoTaskMemFree(fn);

    hr = IFileOpenDialog_GetFolder(fod, (IShellItem **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "GetFolder(RO) hr=%#lx", (unsigned long)hr);
    hr = IFileOpenDialog_GetCurrentSelection(fod, (IShellItem **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "GetCurrentSelection(RO) hr=%#lx", (unsigned long)hr);
    hr = IFileOpenDialog_GetResult(fod, (IShellItem **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "GetResult(RO) hr=%#lx", (unsigned long)hr);
    hr = IFileOpenDialog_GetResults(fod, (IShellItemArray **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "GetResults(RO) hr=%#lx", (unsigned long)hr);

    /* IFileDialogCustomize */
    IFileDialogCustomize *cust = NULL;
    hr = IFileOpenDialog_QueryInterface(fod, &kIID_IFileDialogCust, (void **)&cust);
    CHECK(hr == S_OK && cust != NULL, "QI IFileDialogCustomize hr=%#lx", (unsigned long)hr);
    if (cust) {
        CHECK(IFileDialogCustomize_AddCheckButton(cust, 10, L"Chk", TRUE) == S_OK, "AddCheckButton");
        CHECK(IFileDialogCustomize_AddEditBox(cust, 11, L"Initial") == S_OK, "AddEditBox");
        CHECK(IFileDialogCustomize_AddComboBox(cust, 12) == S_OK, "AddComboBox");
        CHECK(IFileDialogCustomize_AddControlItem(cust, 12, 100, L"ItemA") == S_OK, "AddControlItem");
        CHECK(IFileDialogCustomize_SetSelectedControlItem(cust, 12, 100) == S_OK, "SetSelectedControlItem");

        CHECK(IFileDialogCustomize_GetControlState(cust, 10, (CDCONTROLSTATEF *)g_ro_page) == E_POINTER, "GetControlState(RO)");
        CDCONTROLSTATEF st = 0;
        CHECK(IFileDialogCustomize_GetControlState(cust, 10, &st) == S_OK && st == 3, "GetControlState");
        CHECK(IFileDialogCustomize_GetCheckButtonState(cust, 10, (BOOL *)g_ro_page) == E_POINTER, "GetCheckButtonState(RO)");
        BOOL chk = FALSE;
        CHECK(IFileDialogCustomize_GetCheckButtonState(cust, 10, &chk) == S_OK && chk == TRUE, "GetCheckButtonState");
        CHECK(IFileDialogCustomize_GetEditBoxText(cust, 11, (WCHAR **)g_ro_page) == E_POINTER, "GetEditBoxText(RO)");
        WCHAR *eb = NULL;
        CHECK(IFileDialogCustomize_GetEditBoxText(cust, 11, &eb) == S_OK && eb && wcscmp(eb, L"Initial") == 0, "GetEditBoxText");
        if (eb) CoTaskMemFree(eb);
        CHECK(IFileDialogCustomize_GetControlItemState(cust, 12, 100, (CDCONTROLSTATEF *)g_ro_page) == E_POINTER, "GetControlItemState(RO)");
        CHECK(IFileDialogCustomize_GetSelectedControlItem(cust, 12, (DWORD *)g_ro_page) == E_POINTER, "GetSelectedControlItem(RO)");
        DWORD sel = 0;
        CHECK(IFileDialogCustomize_GetSelectedControlItem(cust, 12, &sel) == S_OK && sel == 100, "GetSelectedControlItem");
        IFileDialogCustomize_Release(cust);
    }

    /* IOleWindow */
    IOleWindow *ow = NULL;
    hr = IFileOpenDialog_QueryInterface(fod, &kIID_IOleWindow, (void **)&ow);
    CHECK(hr == S_OK && ow != NULL, "QI IOleWindow hr=%#lx", (unsigned long)hr);
    if (ow) {
        CHECK(IOleWindow_GetWindow(ow, (HWND *)g_ro_page) == E_INVALIDARG, "IOleWindow::GetWindow(RO)");
        HWND hw = (HWND)(uintptr_t)0x1234;
        CHECK(IOleWindow_GetWindow(ow, &hw) == S_OK && hw == NULL, "IOleWindow::GetWindow");
        IOleWindow_Release(ow);
    }

    /* IServiceProvider: bad guidService / bad riid / RO ppv */
    IServiceProvider *sp = NULL;
    hr = IFileOpenDialog_QueryInterface(fod, &kIID_IServiceProvider, (void **)&sp);
    CHECK(hr == S_OK && sp != NULL, "QI IServiceProvider hr=%#lx", (unsigned long)hr);
    if (sp) {
        CHECK(IServiceProvider_QueryService(sp, &kIID_ICommDlgBrowser, &kIID_ICommDlgBrowser3, (void **)g_ro_page) == E_POINTER, "QS(RO ppv)");
        void *qs_out = (void *)(uintptr_t)0x1;
        CHECK(IServiceProvider_QueryService(sp, (REFGUID)g_na_page, &kIID_ICommDlgBrowser3, &qs_out) == E_INVALIDARG && qs_out == NULL, "QS(NA svc)");
        qs_out = (void *)(uintptr_t)0x1;
        CHECK(IServiceProvider_QueryService(sp, &kIID_ICommDlgBrowser, (REFIID)g_na_page, &qs_out) == E_INVALIDARG && qs_out == NULL, "QS(NA riid)");
        T_ICommDlgBrowser3 *cdb = NULL;
        CHECK(IServiceProvider_QueryService(sp, &kIID_ICommDlgBrowser, &kIID_ICommDlgBrowser3, (void **)&cdb) == S_OK && cdb != NULL, "QS(ICommDlgBrowser3)");
        if (cdb) {
            CHECK(cdb->lpVtbl->GetViewFlags(cdb, (DWORD *)g_ro_page) == E_POINTER, "CDB3::GetViewFlags(RO)");
            DWORD vf = 77;
            CHECK(cdb->lpVtbl->GetViewFlags(cdb, &vf) == S_OK && vf == 0, "CDB3::GetViewFlags");
            CHECK(cdb->lpVtbl->GetCurrentFilter(cdb, (WCHAR *)g_ro_page, 8) == S_OK, "CDB3::GetCurrentFilter(RO)");
            cdb->lpVtbl->Release(cdb);
        }
        IServiceProvider_Release(sp);
    }
    IFileOpenDialog_Release(fod);

    /* 1c. MinShellBrowser_cd, MinShellView_cd, MinFolderView2_cd via headless OFN hook */
    HMODULE hcdlg = LoadLibraryA("comdlg32.dll");
    CHECK(hcdlg != NULL, "LoadLibrary comdlg32");
    typedef BOOL  (WINAPI *gofnw_t)(LPOPENFILENAMEW);
    typedef short (WINAPI *gftw_t)(LPCWSTR, LPWSTR, WORD);
    gofnw_t pGetOpenFileNameW = hcdlg ? (gofnw_t)(void *)GetProcAddress(hcdlg, "GetOpenFileNameW") : NULL;
    gftw_t  pGetFileTitleW    = hcdlg ? (gftw_t)(void *)GetProcAddress(hcdlg, "GetFileTitleW") : NULL;
    CHECK(pGetOpenFileNameW && pGetFileTitleW, "comdlg32 exports");

    g_hook_sb = NULL;
    WCHAR file_buf[260] = L"";
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = 260;
    ofn.Flags = OFN_EXPLORER | OFN_ENABLEHOOK;
    ofn.lpfnHook = ofn_capture_sb_hook;
    if (pGetOpenFileNameW) pGetOpenFileNameW(&ofn);
    CHECK(g_hook_sb != NULL, "Captured MinShellBrowser_cd via WM_GETISHELLBROWSER");
    if (g_hook_sb) {
        T_IShellBrowser *sb = g_hook_sb;
        CHECK(sb->lpVtbl->QueryInterface(sb, &kIID_IShellBrowser, (void **)g_ro_page) == E_POINTER, "SB::QI(RO)");
        CHECK(sb->lpVtbl->GetWindow(sb, (HWND *)g_ro_page) == E_POINTER, "SB::GetWindow(RO)");
        CHECK(sb->lpVtbl->GetControlWindow(sb, 1, (HWND *)g_ro_page) == E_POINTER, "SB::GetControlWindow(RO)");
        CHECK(sb->lpVtbl->SendControlMsg(sb, 1, 0, 0, 0, (LRESULT *)g_ro_page) == S_OK, "SB::SendControlMsg(RO)");
        CHECK(sb->lpVtbl->GetViewStateStream(sb, 0, (void **)g_ro_page) == E_POINTER, "SB::GetViewStateStream(RO)");
        IUnknown *vss = NULL;
        hr = sb->lpVtbl->GetViewStateStream(sb, 0, (void **)&vss);
        CHECK(hr == S_OK && vss != NULL, "SB::GetViewStateStream hr=%#lx", (unsigned long)hr);
        if (vss) IUnknown_Release(vss);

        /* Unbounded SetStatusTextSB (>1024 chars) + NA */
        WCHAR *long_txt = (WCHAR *)malloc(2100 * sizeof(WCHAR));
        CHECK(long_txt != NULL, "malloc long_txt");
        if (long_txt) {
            for (int i = 0; i < 2099; i++) long_txt[i] = L'A' + (i % 26);
            long_txt[2099] = 0;
            CHECK(sb->lpVtbl->SetStatusTextSB(sb, long_txt) == S_OK, "SB::SetStatusTextSB(2099 chars)");
        }
        CHECK(sb->lpVtbl->SetStatusTextSB(sb, (LPCWSTR)g_na_page) == S_OK, "SB::SetStatusTextSB(NA)");

        CHECK(sb->lpVtbl->QueryActiveShellView(sb, (void **)g_ro_page) == E_POINTER, "SB::QueryActiveShellView(RO)");
        T_IShellView *sv = NULL;
        hr = sb->lpVtbl->QueryActiveShellView(sb, (void **)&sv);
        CHECK(hr == S_OK && sv != NULL, "SB::QueryActiveShellView hr=%#lx", (unsigned long)hr);
        if (sv) {
            CHECK(sv->lpVtbl->GetWindow(sv, (HWND *)g_ro_page) == E_POINTER, "SV::GetWindow(RO)");
            UINT fs_in[2] = { 4, 0x20 };
            CHECK(sv->lpVtbl->CreateViewWindow(sv, NULL, fs_in, NULL, NULL, (HWND *)g_ro_page) == E_POINTER, "SV::CreateViewWindow(RO hwnd)");
            UINT fs_out[2] = { 99, 99 };
            CHECK(sv->lpVtbl->GetCurrentInfo(sv, fs_out) == S_OK && fs_out[0] == 1 && fs_out[1] == 0,
                  "SV::CreateViewWindow did not clobber state on RO hwnd (%u,%u)", fs_out[0], fs_out[1]);
            CHECK(sv->lpVtbl->GetCurrentInfo(sv, g_ro_page) == E_POINTER, "SV::GetCurrentInfo(RO)");
            CHECK(sv->lpVtbl->CreateViewWindow(sv, NULL, fs_in, NULL, NULL, NULL) == S_OK, "SV::CreateViewWindow valid");
            CHECK(sv->lpVtbl->GetCurrentInfo(sv, fs_out) == S_OK && fs_out[0] == 4 && fs_out[1] == 0x20, "SV::GetCurrentInfo updated");

            CHECK(sv->lpVtbl->GetItemObject(sv, 0, &kIID_IFolderView2, (void **)g_ro_page) == E_POINTER, "SV::GetItemObject(RO)");
            void *gio = (void *)(uintptr_t)0x1;
            CHECK(sv->lpVtbl->GetItemObject(sv, 0, (REFIID)g_na_page, &gio) == E_INVALIDARG && gio == NULL, "SV::GetItemObject(NA iid)");

            T_IFolderView2 *fv = NULL;
            hr = sv->lpVtbl->GetItemObject(sv, 0, &kIID_IFolderView2, (void **)&fv);
            CHECK(hr == S_OK && fv != NULL, "SV::GetItemObject(IFolderView2) hr=%#lx", (unsigned long)hr);
            if (fv) {
                XMM_BEGIN();
                CHECK(fv->lpVtbl->GetCurrentViewMode(fv, (UINT *)g_ro_page) == E_POINTER, "FV::GetCurrentViewMode(RO)");
                CHECK(fv->lpVtbl->GetCurrentFolderFlags(fv, (DWORD *)g_ro_page) == E_POINTER, "FV::GetCurrentFolderFlags(RO)");
                CHECK(fv->lpVtbl->GetSortColumnCount(fv, (int *)g_ro_page) == E_POINTER, "FV::GetSortColumnCount(RO)");
                CHECK(fv->lpVtbl->GetGroupSubsetCount(fv, (UINT *)g_ro_page) == E_POINTER, "FV::GetGroupSubsetCount(RO)");
                CHECK(fv->lpVtbl->GetSelectionState(fv, &fs_in, (DWORD *)g_ro_page) == E_POINTER, "FV::GetSelectionState(RO)");
                CHECK(fv->lpVtbl->GetSpacing(fv, (POINT *)g_ro_page) == E_POINTER, "FV::GetSpacing(RO)");
                CHECK(fv->lpVtbl->GetDefaultSpacing(fv, (POINT *)g_ro_page) == E_POINTER, "FV::GetDefaultSpacing(RO)");
                CHECK(fv->lpVtbl->GetSelectionMarkedItem(fv, (int *)g_ro_page) == E_POINTER, "FV::GetSelectionMarkedItem(RO)");
                CHECK(fv->lpVtbl->GetFocusedItem(fv, (int *)g_ro_page) == E_POINTER, "FV::GetFocusedItem(RO)");
                CHECK(fv->lpVtbl->GetVisibleItem(fv, 0, FALSE, (int *)g_ro_page) == E_POINTER, "FV::GetVisibleItem(RO)");
                CHECK(fv->lpVtbl->GetSelectedItem(fv, -1, (int *)g_ro_page) == E_POINTER, "FV::GetSelectedItem(RO)");
                CHECK(fv->lpVtbl->GetItemPosition(fv, &fs_in, (POINT *)g_ro_page) == E_INVALIDARG, "FV::GetItemPosition(RO)");
                CHECK(fv->lpVtbl->GetViewProperty(fv, &fs_in, &fs_in, g_ro_page) == E_INVALIDARG, "FV::GetViewProperty(RO)");
                XMM_CHECK("MinFolderView2_cd RO probes");

                /* Multi-out non-clobber: GetGroupBy & GetViewModeAndIconSize */
                T_PKEY pk_set = { kIID_IFolderView2, 42 };
                CHECK(fv->lpVtbl->SetGroupBy(fv, (const T_PKEY *)g_na_page, TRUE) == E_INVALIDARG, "FV::SetGroupBy(NA)");
                CHECK(fv->lpVtbl->SetGroupBy(fv, &pk_set, FALSE) == S_OK, "FV::SetGroupBy valid");
                T_PKEY pk_guard;
                memset(&pk_guard, 0x5A, sizeof(pk_guard));
                T_PKEY pk_ref = pk_guard;
                CHECK(fv->lpVtbl->GetGroupBy(fv, &pk_guard, (BOOL *)g_ro_page) == E_POINTER, "FV::GetGroupBy(valid, RO)");
                CHECK(memcmp(&pk_guard, &pk_ref, sizeof(pk_guard)) == 0, "FV::GetGroupBy clobbered key on RO asc!");
                BOOL asc_out = TRUE;
                CHECK(fv->lpVtbl->GetGroupBy(fv, &pk_guard, &asc_out) == S_OK && pk_guard.pid == 42 && asc_out == FALSE, "FV::GetGroupBy round-trip");

                CHECK(fv->lpVtbl->SetViewModeAndIconSize(fv, 3, 64) == S_OK, "FV::SetViewModeAndIconSize");
                int m_guard = 0x11223344;
                CHECK(fv->lpVtbl->GetViewModeAndIconSize(fv, &m_guard, (int *)g_ro_page) == E_POINTER && m_guard == 0x11223344,
                      "FV::GetViewModeAndIconSize non-clobber");
                int s_out = 0;
                CHECK(fv->lpVtbl->GetViewModeAndIconSize(fv, &m_guard, &s_out) == S_OK && m_guard == 3 && s_out == 64,
                      "FV::GetViewModeAndIconSize round-trip");

                /* Unbounded SetText (>1024 chars) + NA */
                if (long_txt) CHECK(fv->lpVtbl->SetText(fv, 0, long_txt) == S_OK, "FV::SetText(2099 chars)");
                CHECK(fv->lpVtbl->SetText(fv, 0, (LPCWSTR)g_na_page) == S_OK, "FV::SetText(NA)");

                /* SortColumns */
                T_SORTCOL sc = { kIID_IShellItem, 7, 1 };
                CHECK(fv->lpVtbl->SetSortColumns(fv, (const T_SORTCOL *)g_na_page, 1) == E_INVALIDARG, "FV::SetSortColumns(NA)");
                CHECK(fv->lpVtbl->SetSortColumns(fv, &sc, 1) == S_OK, "FV::SetSortColumns valid");
                CHECK(fv->lpVtbl->GetSortColumns(fv, (T_SORTCOL *)g_ro_page, 1) == E_INVALIDARG, "FV::GetSortColumns(RO)");
                T_SORTCOL sc_out;
                memset(&sc_out, 0, sizeof(sc_out));
                CHECK(fv->lpVtbl->GetSortColumns(fv, &sc_out, 1) == S_OK && sc_out.pid == 7 && sc_out.direction == 1, "FV::GetSortColumns round-trip");

                /* GetFolder / Item / ItemCount / Items / GetItem / GetSelection */
                CHECK(fv->lpVtbl->GetFolder(fv, &kIID_IShellItem, (void **)g_ro_page) == E_POINTER, "FV::GetFolder(RO)");
                void *gf_out = (void *)(uintptr_t)0x1;
                CHECK(fv->lpVtbl->GetFolder(fv, (REFIID)g_na_page, &gf_out) == E_INVALIDARG && gf_out == NULL, "FV::GetFolder(NA iid)");
                CHECK(fv->lpVtbl->Item(fv, 0, (void **)g_ro_page) == E_POINTER, "FV::Item(RO)");
                CHECK(fv->lpVtbl->ItemCount(fv, 0, (int *)g_ro_page) == E_POINTER, "FV::ItemCount(RO)");
                CHECK(fv->lpVtbl->Items(fv, 0, &kIID_IShellItemArray, (void **)g_ro_page) == E_POINTER, "FV::Items(RO)");
                CHECK(fv->lpVtbl->GetItem(fv, 0, &kIID_IShellItem, (void **)g_ro_page) == E_POINTER, "FV::GetItem(RO)");
                CHECK(fv->lpVtbl->GetSelection(fv, TRUE, (void **)g_ro_page) == E_POINTER, "FV::GetSelection(RO)");

                /* GetVisibleItem (SysvScopedLock) happy path */
                int vi = 123;
                hr = fv->lpVtbl->GetVisibleItem(fv, 0, FALSE, &vi);
                CHECK(hr == E_FAIL && vi == -1, "FV::GetVisibleItem empty hr=%#lx vi=%d", (unsigned long)hr, vi);
                fv->lpVtbl->Release(fv);
            }
            sv->lpVtbl->Release(sv);
        }
        free(long_txt);
    }

    /* 1d. Exports: GetFileTitleW(RO) and GetOpenFileNameW(NA/RO) */
    if (pGetFileTitleW) {
        short ft = pGetFileTitleW(L"C:\\dir\\sample.txt", (LPWSTR)g_ro_page, 64);
        CHECK(ft == -10, "GetFileTitleW(RO) ret=%d", (int)ft);
    }
    if (pGetOpenFileNameW) {
        CHECK(!pGetOpenFileNameW((LPOPENFILENAMEW)g_na_page), "GetOpenFileNameW(NA)");
        CHECK(!pGetOpenFileNameW((LPOPENFILENAMEW)g_ro_page), "GetOpenFileNameW(RO)");
    }
    check_ro_untouched("comdlg");
}

/* ================================================================== 2. rpcproxy.cpp */

static const GUID kIID_TestCom42 = { 0xc0421440, 0x1111, 0x4222, { 0x83, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };

typedef struct MockSrv {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} MockSrv;
static HRESULT WINAPI msrv_qi(IUnknown *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_TestCom42)) {
        *out = This;
        InterlockedIncrement(&((MockSrv *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msrv_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((MockSrv *)This)->refs); }
static ULONG WINAPI msrv_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((MockSrv *)This)->refs); }
static const IUnknownVtbl g_msrv_vtbl = { msrv_qi, msrv_addref, msrv_release };

typedef struct {
    const GUID *piid;
    const void *pServerInfo;
    ULONG DispatchTableCount;
    const void *pDispatchTable;
} T_StubHdr;
typedef struct {
    T_StubHdr header;
    void *Vtbl[10];
} T_StubVtbl;
typedef struct {
    const void *pStublessProxyInfo;
    const GUID *piid;
    void *Vtbl[3];
} T_ProxyVtbl;
typedef struct {
    void *const *pProxyVtblList;
    T_StubVtbl *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize, TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
} T_ProxyFileInfo;
typedef struct {
    const void *lpVtbl;
    LONG RefCount;
    const T_ProxyFileInfo **pProxyFileList;
    LONG Filler1;
} T_PSFactoryBuf;

static T_PSFactoryBuf g_psf_buf;
typedef ULONG (WINAPI *ndr_rel_t)(void *, void *);
static ndr_rel_t g_ndr_stub_rel;
static ULONG WINAPI test_stub_release(void *This)
{
    return g_ndr_stub_rel ? g_ndr_stub_rel(This, &g_psf_buf) : 0;
}

static void test_rpcproxy(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary rpcrt4");
    if (!hrpc) return;

    typedef HRESULT (WINAPI *gco_t)(const GUID *, const GUID *, void **, const T_ProxyFileInfo **, const GUID *, T_PSFactoryBuf *);
    typedef HRESULT (WINAPI *cun_t)(T_PSFactoryBuf *);
    typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *dbgqi_t)(void *, void **);
    typedef HRESULT (WINAPI *uqi_t)(void *, const GUID *, void **);
    gco_t   pGCO   = (gco_t)(void *)GetProcAddress(hrpc, "NdrDllGetClassObject");
    cun_t   pCUN   = (cun_t)(void *)GetProcAddress(hrpc, "NdrDllCanUnloadNow");
    qi_t    pSQI   = (qi_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_QueryInterface");
    dbgqi_t pDbgQI = (dbgqi_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_DebugServerQueryInterface");
    uqi_t   pUQI   = (uqi_t)(void *)GetProcAddress(hrpc, "IUnknown_QueryInterface_Proxy");
    g_ndr_stub_rel = (ndr_rel_t)(void *)GetProcAddress(hrpc, "NdrCStdStubBuffer_Release");
    CHECK(pGCO && pCUN && pSQI && pDbgQI && pUQI && g_ndr_stub_rel, "rpcrt4 proxy exports");
    if (!pGCO || !pCUN || !pSQI || !pDbgQI || !pUQI || !g_ndr_stub_rel) return;

    static T_StubVtbl stub_vt;
    static T_ProxyVtbl proxy_vt;
    static void *proxy_list[1];
    static T_StubVtbl *stub_list[1];
    static const char *names_list[1] = { "ITestCom42" };
    static T_ProxyFileInfo pfi;
    static const T_ProxyFileInfo *pfi_list[2];

    memset(&stub_vt, 0, sizeof(stub_vt));
    stub_vt.header.piid = &kIID_TestCom42;
    stub_vt.header.DispatchTableCount = 3;
    stub_vt.Vtbl[2] = (void *)test_stub_release;

    memset(&proxy_vt, 0, sizeof(proxy_vt));
    proxy_vt.piid = &kIID_TestCom42;

    proxy_list[0] = &proxy_vt.piid;
    stub_list[0]  = &stub_vt;
    memset(&pfi, 0, sizeof(pfi));
    pfi.pProxyVtblList = proxy_list;
    pfi.pStubVtblList  = stub_list;
    pfi.pNamesArray    = names_list;
    pfi.TableSize      = 1;
    pfi.TableVersion   = 1;
    pfi_list[0] = &pfi;
    pfi_list[1] = NULL;
    memset(&g_psf_buf, 0, sizeof(g_psf_buf));

    /* 2a. NdrDllCanUnloadNow fault safety */
    CHECK(pCUN((T_PSFactoryBuf *)g_na_page) == S_OK, "NdrDllCanUnloadNow(NA)");
    CHECK(pCUN(&g_psf_buf) == S_OK, "NdrDllCanUnloadNow(0)");

    /* 2b. NdrDllGetClassObject fault safety & happy path */
    CHECK(pGCO(&kIID_TestCom42, &IID_IPSFactoryBuffer, (void **)g_ro_page, pfi_list, &kIID_TestCom42, &g_psf_buf) == E_POINTER, "NdrDllGCO(RO out)");
    void *bad_out = (void *)(uintptr_t)0x1;
    CHECK(pGCO((const GUID *)g_na_page, &IID_IPSFactoryBuffer, &bad_out, pfi_list, &kIID_TestCom42, &g_psf_buf) == E_INVALIDARG && bad_out == NULL, "NdrDllGCO(NA clsid)");

    IPSFactoryBuffer *psf = NULL;
    XMM_BEGIN();
    HRESULT hr = pGCO(&kIID_TestCom42, &IID_IPSFactoryBuffer, (void **)&psf, pfi_list, &kIID_TestCom42, &g_psf_buf);
    XMM_CHECK("NdrDllGetClassObject");
    CHECK(hr == S_OK && psf != NULL && g_psf_buf.RefCount == 1, "NdrDllGCO hr=%#lx refs=%ld", (unsigned long)hr, g_psf_buf.RefCount);
    CHECK(pCUN(&g_psf_buf) == S_FALSE, "NdrDllCanUnloadNow(1)");
    if (!psf) return;

    /* 2c. IPSFactoryBuffer::QueryInterface RO out -> E_POINTER + zero ref leak */
    CHECK(IPSFactoryBuffer_QueryInterface(psf, &IID_IPSFactoryBuffer, (void **)g_ro_page) == E_POINTER && g_psf_buf.RefCount == 1,
          "PSF::QI(RO) refs=%ld", g_psf_buf.RefCount);
    bad_out = (void *)(uintptr_t)0x1;
    CHECK(IPSFactoryBuffer_QueryInterface(psf, (REFIID)g_na_page, &bad_out) == E_POINTER && bad_out == NULL, "PSF::QI(NA iid)");

    /* 2d. IPSFactoryBuffer::CreateStub RO out / NA iid / happy path */
    MockSrv srv = { &g_msrv_vtbl, 1 };
    CHECK(IPSFactoryBuffer_CreateStub(psf, &kIID_TestCom42, (IUnknown *)&srv, (IRpcStubBuffer **)g_ro_page) == E_POINTER, "PSF::CreateStub(RO)");
    CHECK(srv.refs == 1 && g_psf_buf.RefCount == 1, "PSF::CreateStub(RO) zero leaks srv=%ld psf=%ld", srv.refs, g_psf_buf.RefCount);
    IRpcStubBuffer *stub = NULL;
    hr = IPSFactoryBuffer_CreateStub(psf, &kIID_TestCom42, (IUnknown *)&srv, &stub);
    CHECK(hr == S_OK && stub != NULL && srv.refs == 2, "PSF::CreateStub hr=%#lx srv=%ld", (unsigned long)hr, srv.refs);
    if (stub) {
        ULONG sc0 = IRpcStubBuffer_CountRefs(stub);
        CHECK(pSQI(stub, &IID_IUnknown, (void **)g_ro_page) == E_POINTER && IRpcStubBuffer_CountRefs(stub) == sc0,
              "CStdStubBuffer_QI(RO) no leak");
        CHECK(pDbgQI(stub, (void **)g_ro_page) == E_POINTER, "DebugServerQI(RO)");
        void *ds = NULL;
        CHECK(pDbgQI(stub, &ds) == S_OK && ds == &srv, "DebugServerQI valid");
        IRpcStubBuffer_Disconnect(stub);
        CHECK(srv.refs == 1, "Stub Disconnect srv=%ld", srv.refs);
        IRpcStubBuffer_Release(stub);
    }

    /* 2e. IPSFactoryBuffer::CreateProxy multi-out non-clobber & proxy_qi / IUnknown_QI_Proxy */
    IRpcProxyBuffer *guard_p = (IRpcProxyBuffer *)(uintptr_t)0x12345678;
    void *guard_itf = (void *)(uintptr_t)0x87654321;
    CHECK(IPSFactoryBuffer_CreateProxy(psf, NULL, &kIID_TestCom42, &guard_p, (void **)g_ro_page) == E_POINTER &&
          guard_p == (IRpcProxyBuffer *)(uintptr_t)0x12345678, "CreateProxy(valid, RO) non-clobber");
    CHECK(IPSFactoryBuffer_CreateProxy(psf, NULL, &kIID_TestCom42, (IRpcProxyBuffer **)g_ro_page, &guard_itf) == E_POINTER &&
          guard_itf == (void *)(uintptr_t)0x87654321, "CreateProxy(RO, valid) non-clobber");
    CHECK(IPSFactoryBuffer_CreateProxy(psf, NULL, (REFIID)g_na_page, &guard_p, &guard_itf) == E_POINTER &&
          guard_p == NULL && guard_itf == NULL, "CreateProxy(NA iid)");

    IRpcProxyBuffer *prx = NULL;
    void *itf = NULL;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &kIID_TestCom42, &prx, &itf);
    CHECK(hr == S_OK && prx != NULL && itf != NULL, "CreateProxy hr=%#lx", (unsigned long)hr);
    if (prx && itf) {
        ULONG pr0 = com_refcount((IUnknown *)prx);
        CHECK(IRpcProxyBuffer_QueryInterface(prx, &IID_IRpcProxyBuffer, (void **)g_ro_page) == E_POINTER &&
              com_refcount((IUnknown *)prx) == pr0, "proxy_qi(IRpcProxyBuffer, RO) no leak");
        CHECK(IRpcProxyBuffer_QueryInterface(prx, &kIID_TestCom42, (void **)g_ro_page) == E_POINTER &&
              com_refcount((IUnknown *)prx) == pr0, "proxy_qi(itf, RO) no leak");
        CHECK(pUQI(itf, &kIID_TestCom42, (void **)g_ro_page) == E_POINTER &&
              com_refcount((IUnknown *)prx) == pr0, "IUnknown_QI_Proxy(RO) no leak");
        bad_out = (void *)(uintptr_t)0x1;
        CHECK(pUQI(itf, (const GUID *)g_na_page, &bad_out) == E_INVALIDARG && bad_out == NULL, "IUnknown_QI_Proxy(NA iid)");
        void *itf2 = NULL;
        CHECK(pUQI(itf, &kIID_TestCom42, &itf2) == S_OK && itf2 == itf, "IUnknown_QI_Proxy happy path");
        if (itf2) IUnknown_Release((IUnknown *)itf2);
        IUnknown_Release((IUnknown *)itf);
        IRpcProxyBuffer_Release(prx);
    }

    IPSFactoryBuffer_Release(psf);
    CHECK(g_psf_buf.RefCount == 0, "PSF released cleanly refs=%ld", g_psf_buf.RefCount);
    check_ro_untouched("rpcproxy");
}

/* ================================================================== 3. msvcirt.cpp */

#ifdef _WIN64
#define IRT_CALL __cdecl
#define M_SYM(x64, x86) x64
#else
#define IRT_CALL __thiscall
#define M_SYM(x64, x86) x86
#endif

static void *g_ssb_last_alloc;
static void *g_ssb_last_freed;
static int g_ssb_free_calls;
static void * __cdecl test_ssb_alloc(LONG sz)
{
    g_ssb_last_alloc = malloc((size_t)(sz > 0 ? sz : 1));
    return g_ssb_last_alloc;
}
static void __cdecl test_ssb_free(void *p)
{
    g_ssb_last_freed = p;
    g_ssb_free_calls++;
    free(p);
}

static void test_msvcirt(void)
{
    HMODULE h = LoadLibraryA("msvcirt.dll");
    CHECK(h != NULL, "LoadLibrary msvcirt.dll");
    if (!h) return;

    typedef void *(IRT_CALL *exc_ctor_t)(void *, const char *const *);
    typedef const char *(IRT_CALL *exc_what_t)(const void *);
    typedef void (IRT_CALL *exc_dtor_t)(void *);
    typedef void *(IRT_CALL *vdtor_t)(void *, unsigned);
    typedef void *(IRT_CALL *sb_ctor_t)(void *);
    typedef void *(IRT_CALL *ssb_funcs_ctor_t)(void *, void *(__cdecl *)(LONG), void (__cdecl *)(void *));
    typedef void  (IRT_CALL *sb_setb_t)(void *, char *, char *, int);
    typedef int   (IRT_CALL *ssb_doalloc_t)(void *);
    typedef void *(IRT_CALL *sb_setbuf_t)(void *, char *, int);
    typedef int   (IRT_CALL *sb_sgetc_t)(void *);
    typedef int   (IRT_CALL *sb_sputn_t)(void *, const char *, int);
    typedef int   (IRT_CALL *sb_sgetn_t)(void *, char *, int);
    typedef int   (IRT_CALL *sb_outwait_t)(const void *);
    typedef void  (IRT_CALL *sb_dtor_t)(void *);

    exc_ctor_t   pExcCtor   = (exc_ctor_t)(void *)GetProcAddress(h, M_SYM("??0exception@@QEAA@AEBQEBD@Z", "??0exception@@QAE@ABQBD@Z"));
    exc_what_t   pExcWhat   = (exc_what_t)(void *)GetProcAddress(h, M_SYM("?what@exception@@UEBAPEBDXZ", "?what@exception@@UBEPBDXZ"));
    exc_dtor_t   pExcDtor   = (exc_dtor_t)(void *)GetProcAddress(h, M_SYM("??1exception@@UEAA@XZ", "??1exception@@UAE@XZ"));
    sb_ctor_t        pSsbCtor      = (sb_ctor_t)(void *)GetProcAddress(h, M_SYM("??0strstreambuf@@QEAA@XZ", "??0strstreambuf@@QAE@XZ"));
    ssb_funcs_ctor_t pSsbFuncsCtor = (ssb_funcs_ctor_t)(void *)GetProcAddress(h, M_SYM("??0strstreambuf@@QEAA@P6APEAXJ@ZP6AXPEAX@Z@Z", "??0strstreambuf@@QAE@P6APAXJ@ZP6AXPAX@Z@Z"));
    sb_setb_t        pSbSetb       = (sb_setb_t)(void *)GetProcAddress(h, M_SYM("?setb@streambuf@@IEAAXPEAD0H@Z", "?setb@streambuf@@IAEXPAD0H@Z"));
    ssb_doalloc_t    pSsbDoalloc   = (ssb_doalloc_t)(void *)GetProcAddress(h, M_SYM("?doallocate@strstreambuf@@MEAAHXZ", "?doallocate@strstreambuf@@MAEHXZ"));
    sb_dtor_t        pSsbDtor      = (sb_dtor_t)(void *)GetProcAddress(h, M_SYM("??1strstreambuf@@UEAA@XZ", "??1strstreambuf@@UAE@XZ"));
    sb_setbuf_t  pSbSetbuf  = (sb_setbuf_t)(void *)GetProcAddress(h, M_SYM("?setbuf@streambuf@@UEAAPEAV1@PEADH@Z", "?setbuf@streambuf@@UAEPAV1@PADH@Z"));
    sb_sgetc_t   pSbSgetc   = (sb_sgetc_t)(void *)GetProcAddress(h, M_SYM("?sgetc@streambuf@@QEAAHXZ", "?sgetc@streambuf@@QAEHXZ"));
    sb_sputn_t   pSbSputn   = (sb_sputn_t)(void *)GetProcAddress(h, M_SYM("?sputn@streambuf@@QEAAHPEBDH@Z", "?sputn@streambuf@@QAEHPBDH@Z"));
    sb_sgetn_t   pSbSgetn   = (sb_sgetn_t)(void *)GetProcAddress(h, M_SYM("?sgetn@streambuf@@QEAAHPEADH@Z", "?sgetn@streambuf@@QAEHPADH@Z"));
    sb_outwait_t pSbOutWait = (sb_outwait_t)(void *)GetProcAddress(h, M_SYM("?out_waiting@streambuf@@QEBAHXZ", "?out_waiting@streambuf@@QBEHXZ"));
    CHECK(pExcCtor && pExcWhat && pExcDtor && pSsbCtor && pSsbDtor && pSbSetbuf && pSbSgetc && pSbSputn && pSbSgetn && pSbOutWait,
          "msvcirt exports");
    if (!pExcCtor || !pExcWhat || !pExcDtor || !pSsbCtor || !pSsbDtor || !pSbSgetc || !pSbSputn || !pSbSgetn) return;

    /* 3a. exception ctor with NOACCESS name** pointer -> safe fallback */
    uint8_t exc_mem[64];
    memset(exc_mem, 0, sizeof(exc_mem));
    XMM_BEGIN();
    pExcCtor(exc_mem, (const char *const *)g_na_page);
    const char *w = pExcWhat(exc_mem);
    XMM_CHECK("msvcirt exception(NA)");
    CHECK(w && strcmp(w, "Unknown exception") == 0, "exception(NA) what=%s", w ? w : "(null)");
    pExcDtor(exc_mem);

    /* 3b. vector_dtor with PAGE_NOACCESS array-count header directly before object */
    uint8_t *two_pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two_pages != NULL, "VirtualAlloc two_pages");
    if (two_pages) {
        DWORD oldp = 0;
        VirtualProtect(two_pages, 4096, PAGE_NOACCESS, &oldp);
        void *obj_at_boundary = two_pages + 4096;
        memset(obj_at_boundary, 0, 256);
        const char *msg = "ok";
        pExcCtor(obj_at_boundary, &msg);
        void *const *vt = *(void *const *const *)obj_at_boundary;
        vdtor_t vd = (vdtor_t)vt[0];
        void *r = vd(obj_at_boundary, 2 /* vector flag, no free */);
        CHECK(r == NULL, "exception vector_dtor with NA count header returned %p (want NULL)", r);
        pExcDtor(obj_at_boundary);

        memset(obj_at_boundary, 0, 256);
        pSsbCtor(obj_at_boundary);
        vt = *(void *const *const *)obj_at_boundary;
        vd = (vdtor_t)vt[0];
        r = vd(obj_at_boundary, 2);
        CHECK(r == NULL, "strstreambuf vector_dtor with NA count header returned %p (want NULL)", r);
        pSsbDtor(obj_at_boundary);
        VirtualFree(two_pages, 0, MEM_RELEASE);
    }

    /* 3c. streambuf with NOACCESS vtable pointer -> safe EOF (no AV) */
    uint8_t fake_sb[256];
    memset(fake_sb, 0, sizeof(fake_sb));
    *(void **)fake_sb = g_na_page;
    CHECK(pSbSgetc(fake_sb) == -1, "sgetc with NA vtable -> EOF");

    /* 3d. strstreambuf happy-path write/read round-trip */
    uint8_t ssb[256];
    memset(ssb, 0, sizeof(ssb));
    pSsbCtor(ssb);
    CHECK(pSbSputn(ssb, "hello-com42", 11) == 11, "strstreambuf sputn");
    CHECK(pSbOutWait(ssb) == 11, "strstreambuf out_waiting=%d", pSbOutWait(ssb));
    char rbuf[32] = { 0 };
    CHECK(pSbSgetn(ssb, rbuf, 11) == 11 && memcmp(rbuf, "hello-com42", 11) == 0, "strstreambuf sgetn=%s", rbuf);
    pSsbDtor(ssb);

    /* 3e. strstreambuf_doallocate with custom f_alloc/f_free must free new_buffer via f_free on copy fault */
    CHECK(pSsbFuncsCtor && pSbSetb && pSsbDoalloc, "strstreambuf custom alloc exports");
    if (pSsbFuncsCtor && pSbSetb && pSsbDoalloc) {
        uint8_t ssb2[256];
        memset(ssb2, 0, sizeof(ssb2));
        g_ssb_last_alloc = NULL;
        g_ssb_last_freed = NULL;
        g_ssb_free_calls = 0;
        pSsbFuncsCtor(ssb2, test_ssb_alloc, test_ssb_free);
        pSbSetb(ssb2, (char *)g_na_page, (char *)g_na_page + 16, 0);
        int rc = pSsbDoalloc(ssb2);
        CHECK(rc == -1 && g_ssb_last_alloc != NULL && g_ssb_free_calls == 1 && g_ssb_last_freed == g_ssb_last_alloc,
              "strstreambuf_doallocate custom f_free rollback rc=%d alloc=%p freed=%p calls=%d",
              rc, g_ssb_last_alloc, g_ssb_last_freed, g_ssb_free_calls);
        pSbSetb(ssb2, NULL, NULL, 0);
        pSsbDtor(ssb2);
    }
    check_ro_untouched("msvcirt");
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc fault pages");
    if (!g_ro_page || !g_na_page) return 1;
    for (int i = 0; i < 4096; i++) g_ro_page[i] = g_ro_ref[i] = (uint8_t)((i * 37 + 0xA5) & 0xFF);
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_comdlg();
    test_rpcproxy();
    test_msvcirt();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H89_P3_COM42_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H89_P3_COM42_1440 OK\n");
    return 0;
}
