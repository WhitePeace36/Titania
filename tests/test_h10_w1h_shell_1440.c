/*
 * Regression test for Hunt-10 Wave 1H (shell32_menu, shell32_ui, shell32_folder, shell32_fs):
 *   H10U-4  (P1): ContextMenu site_ race, unprobed COM/AppCall, paste DragQueryFileW overflow, uncapped make_menu
 *   H10U-5  (P1): ShellFolderViewImpl CreateViewWindow/SetCallback/SetAutomationObject UAF/probes, uncapped SelectAndPositionItems
 *   H10U-8  (P1): shell32_folder bind_find_data & shell32_fs StgMakeUniqueName unprobed COM / AppCall
 *   H10U-9  (P1): shell32_ui 13 guest output-pointer writes under host lock (TOCTOU VirtualProtect + VEH)
 *   H10U-14 (P2): shell32_fs StrRStrA / StrRStrW correctness, unmapped tail, & bounded page-wise probing
 *   H10U-16 (P2): shell32_ui ShellFolderViewImpl unlocked state races (fs_, view_hwnd_, list_hwnd_)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Minimal GUIDs & COM layouts (ABI-matched x64 + i386) ---- */

static const GUID kIID_IUnknown          = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IStream           = { 0x0000000c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IDispatch         = { 0x00020400, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IContextMenu      = { 0x000214e4, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IObjectWithSite   = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };
static const GUID kIID_IContextMenuCB    = { 0x3409e930, 0x5a39, 0x11d1, { 0x83, 0xfa, 0x00, 0xa0, 0xc9, 0x0d, 0xc8, 0x49 } };
static const GUID kIID_IShellView        = { 0x000214e3, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IFolderView       = { 0xcde725b0, 0xccc9, 0x4519, { 0x91, 0x7e, 0x32, 0x5d, 0x72, 0xfa, 0xb4, 0xce } };
static const GUID kIID_IFolderView2      = { 0x1af3a467, 0x214f, 0x4298, { 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9 } };
static const GUID kIID_IShellFolderView  = { 0x37a378c0, 0xf82d, 0x11ce, { 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62 } };
static const GUID kIID_IFileSystemBindData = { 0x01e18d10, 0x4d8b, 0x11d2, { 0x85, 0x5d, 0x00, 0x60, 0x08, 0x05, 0x93, 0x67 } };

typedef struct UnkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} UnkVtbl;

typedef struct UnkObj {
    const void *lpVtbl;
} UnkObj;

typedef struct IObjectWithSiteVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetSite)(void *, void *);
    HRESULT (WINAPI *GetSite)(void *, const GUID *, void **);
} IObjectWithSiteVtbl;

typedef struct IContextMenuVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryContextMenu)(void *, HMENU, UINT, UINT, UINT, UINT);
    HRESULT (WINAPI *InvokeCommand)(void *, void *);
    HRESULT (WINAPI *GetCommandString)(void *, UINT_PTR, UINT, UINT *, char *, UINT);
} IContextMenuVtbl;

typedef struct IContextMenuCBVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CallBack)(void *, void *, HWND, void *, UINT, WPARAM, LPARAM);
} IContextMenuCBVtbl;

typedef struct IShellFolderVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ParseDisplayName)(void *, HWND, void *, WCHAR *, ULONG *, void **, ULONG *);
    HRESULT (WINAPI *EnumObjects)(void *, HWND, DWORD, void **);
    HRESULT (WINAPI *BindToObject)(void *, const void *, void *, const GUID *, void **);
    HRESULT (WINAPI *BindToStorage)(void *, const void *, void *, const GUID *, void **);
    HRESULT (WINAPI *CompareIDs)(void *, LPARAM, const void *, const void *);
    HRESULT (WINAPI *CreateViewObject)(void *, HWND, const GUID *, void **);
    HRESULT (WINAPI *GetAttributesOf)(void *, UINT, const void **, ULONG *);
    HRESULT (WINAPI *GetUIObjectOf)(void *, HWND, UINT, const void **, const GUID *, UINT *, void **);
    HRESULT (WINAPI *GetDisplayNameOf)(void *, const void *, DWORD, void *);
    HRESULT (WINAPI *SetNameOf)(void *, HWND, const void *, const WCHAR *, DWORD, void **);
} IShellFolderVtbl;

typedef struct IShellViewVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(void *, BOOL);
    HRESULT (WINAPI *TranslateAccelerator)(void *, void *);
    HRESULT (WINAPI *EnableModeless)(void *, BOOL);
    HRESULT (WINAPI *UIActivate)(void *, UINT);
    HRESULT (WINAPI *Refresh)(void *);
    HRESULT (WINAPI *CreateViewWindow)(void *, void *, const void *, void *, RECT *, HWND *);
    HRESULT (WINAPI *DestroyViewWindow)(void *);
    HRESULT (WINAPI *GetCurrentInfo)(void *, void *);
    HRESULT (WINAPI *AddPropertySheetPages)(void *, DWORD, void *, LPARAM);
    HRESULT (WINAPI *SaveViewState)(void *);
    HRESULT (WINAPI *SelectItem)(void *, const void *, UINT);
    HRESULT (WINAPI *GetItemObject)(void *, UINT, const GUID *, void **);
} IShellViewVtbl;

typedef struct IFolderView2Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    /* IFolderView */
    HRESULT (WINAPI *GetCurrentViewMode)(void *, UINT *);
    HRESULT (WINAPI *SetCurrentViewMode)(void *, UINT);
    HRESULT (WINAPI *GetFolder)(void *, const GUID *, void **);
    HRESULT (WINAPI *Item)(void *, int, void **);
    HRESULT (WINAPI *ItemCount)(void *, UINT, int *);
    HRESULT (WINAPI *Items)(void *, UINT, const GUID *, void **);
    HRESULT (WINAPI *GetSelectionMarkedItem)(void *, int *);
    HRESULT (WINAPI *GetFocusedItem)(void *, int *);
    HRESULT (WINAPI *GetItemPosition)(void *, const void *, POINT *);
    HRESULT (WINAPI *GetSpacing)(void *, POINT *);
    HRESULT (WINAPI *GetDefaultSpacing)(void *, POINT *);
    HRESULT (WINAPI *GetAutoArrange)(void *);
    HRESULT (WINAPI *SelectItem)(void *, int, DWORD);
    HRESULT (WINAPI *SelectAndPositionItems)(void *, UINT, const void **, POINT *, DWORD);
    /* IFolderView2 */
    HRESULT (WINAPI *SetGroupBy)(void *, const void *, BOOL);
    HRESULT (WINAPI *GetGroupBy)(void *, void *, BOOL *);
    HRESULT (WINAPI *SetViewProperty)(void *, const void *, const void *, const void *);
    HRESULT (WINAPI *GetViewProperty)(void *, const void *, const void *, void *);
    HRESULT (WINAPI *SetTileViewProperties)(void *, const void *, const WCHAR *);
    HRESULT (WINAPI *SetExtendedTileViewProperties)(void *, const void *, const WCHAR *);
    HRESULT (WINAPI *SetText)(void *, int, const WCHAR *);
    HRESULT (WINAPI *SetCurrentFolderFlags)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetCurrentFolderFlags)(void *, DWORD *);
    HRESULT (WINAPI *GetSortColumnCount)(void *, int *);
    HRESULT (WINAPI *SetSortColumns)(void *, const void *, int);
    HRESULT (WINAPI *GetSortColumns)(void *, void *, int);
    HRESULT (WINAPI *GetItem)(void *, int, const GUID *, void **);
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
} IFolderView2Vtbl;

typedef struct IShellFolderViewVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Rearrange)(void *, LPARAM);
    HRESULT (WINAPI *GetArrangeParam)(void *, LPARAM *);
    HRESULT (WINAPI *ArrangeGrid)(void *);
    HRESULT (WINAPI *AutoArrange)(void *);
    HRESULT (WINAPI *GetAutoArrange)(void *);
    HRESULT (WINAPI *AddObject)(void *, void *, UINT *);
    HRESULT (WINAPI *GetObject)(void *, void **, UINT);
    HRESULT (WINAPI *RemoveObject)(void *, void *, UINT *);
    HRESULT (WINAPI *GetObjectCount)(void *, UINT *);
    HRESULT (WINAPI *SetObjectCount)(void *, UINT, UINT);
    HRESULT (WINAPI *UpdateObject)(void *, void *, void *, UINT *);
    HRESULT (WINAPI *RefreshObject)(void *, void *, UINT *);
    HRESULT (WINAPI *SetRedraw)(void *, BOOL);
    HRESULT (WINAPI *GetSelectedCount)(void *, UINT *);
    HRESULT (WINAPI *GetSelectedObjects)(void *, const void ***, UINT *);
    HRESULT (WINAPI *IsDropOnSource)(void *, void *);
    HRESULT (WINAPI *GetDragPoint)(void *, POINT *);
    HRESULT (WINAPI *GetDropPoint)(void *, POINT *);
    HRESULT (WINAPI *MoveIcons)(void *, void *);
    HRESULT (WINAPI *SetItemPos)(void *, const void *, POINT *);
    HRESULT (WINAPI *IsBkDropTarget)(void *, void *);
    HRESULT (WINAPI *SetClipboard)(void *, BOOL);
    HRESULT (WINAPI *SetPoints)(void *, void *);
    HRESULT (WINAPI *GetItemSpacing)(void *, void *);
    HRESULT (WINAPI *SetCallback)(void *, void *, void **);
    HRESULT (WINAPI *Select)(void *, UINT);
    HRESULT (WINAPI *QuerySupport)(void *, UINT *);
    HRESULT (WINAPI *SetAutomationObject)(void *, void *);
} IShellFolderViewVtbl;

typedef struct DEFCONTEXTMENU_T {
    HWND hwnd;
    void *pcmcb;
    const void *pidlFolder;
    void *psf;
    UINT cidl;
    const void **apidl;
    void *punkAssociationInfo;
    UINT cKeys;
    const void *aKeys;
} DEFCONTEXTMENU_T;

typedef struct CMINVOKECOMMANDINFO_T {
    DWORD cbSize, fMask;
    HWND hwnd;
    const char *lpVerb, *lpParameters, *lpDirectory;
    int nShow;
    DWORD dwHotKey;
    HANDLE hIcon;
} CMINVOKECOMMANDINFO_T;

typedef struct SFV_CREATE_T {
    UINT cbSize;
    void *pshf;
    void *psvOuter;
    void *psfvcb;
} SFV_CREATE_T;

typedef struct CSFV_T {
    UINT cbSize;
    void *pshf;
    void *psvOuter;
    const void *pidl;
    LONG lEvents;
    void *pfnCallback;
    UINT fvm;
} CSFV_T;

typedef struct FOLDERSETTINGS_T {
    UINT ViewMode;
    UINT fFlags;
} FOLDERSETTINGS_T;

typedef struct PROPKEY_T {
    GUID fmtid;
    DWORD pid;
} PROPKEY_T;

typedef struct SORTCOLUMN_T {
    GUID fmtid;
    DWORD pid;
    int direction;
} SORTCOLUMN_T;

static void *g_noaccess = NULL;

/* ==================================================================
 * H10U-4: shell32_menu.cpp
 * ================================================================== */

typedef struct SiteMock {
    const UnkVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG alive;
    volatile LONG uaf_seen;
} SiteMock;

static HRESULT WINAPI site_qi(void *self, const GUID *iid, void **out)
{
    SiteMock *s = (SiteMock *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (InterlockedCompareExchange(&s->alive, 1, 1) != 1)
        InterlockedIncrement(&s->uaf_seen);
    Sleep(0);
    if (InterlockedCompareExchange(&s->alive, 1, 1) != 1)
        InterlockedIncrement(&s->uaf_seen);
    if (memcmp(iid, &kIID_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI site_addref(void *self)
{
    SiteMock *s = (SiteMock *)self;
    InterlockedExchange(&s->alive, 1);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI site_release(void *self)
{
    SiteMock *s = (SiteMock *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) InterlockedExchange(&s->alive, 0);
    return (ULONG)r;
}
static const UnkVtbl g_site_vtbl = { site_qi, site_addref, site_release };

typedef struct SiteRaceCtx {
    UnkObj *ows;
    SiteMock *site;
    volatile LONG stop;
} SiteRaceCtx;

static DWORD WINAPI site_writer_thread(void *arg)
{
    SiteRaceCtx *ctx = (SiteRaceCtx *)arg;
    const IObjectWithSiteVtbl *vt = (const IObjectWithSiteVtbl *)ctx->ows->lpVtbl;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        vt->SetSite(ctx->ows, ctx->site);
        vt->SetSite(ctx->ows, NULL);
    }
    return 0;
}

/* Mock IDataObject with bad SetData slot (slot 7 = g_noaccess) */
typedef struct BadDataObjVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *GetData;
    void *GetDataHere;
    void *QueryGetData;
    void *GetCanonicalFormatEtc;
    void *SetData;
} BadDataObjVtbl;

static HRESULT WINAPI bdo_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI bdo_ar(void *s) { (void)s; return 2; }
static ULONG   WINAPI bdo_rel(void *s) { (void)s; return 1; }

static BadDataObjVtbl g_bad_data_vtbl;
static UnkObj g_bad_data_obj = { &g_bad_data_vtbl };

/* Mock IShellFolder whose GetUIObjectOf returns g_bad_data_obj */
static HRESULT WINAPI msf_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI msf_ar(void *s) { (void)s; return 2; }
static ULONG   WINAPI msf_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI msf_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI msf_attrs(void *s, UINT c, const void **a, ULONG *rgf) { (void)s; (void)c; (void)a; if (rgf) *rgf = 1; return S_OK; }
static HRESULT WINAPI msf_ui(void *s, HWND h, UINT c, const void **a, const GUID *riid, UINT *res, void **ppv)
{
    (void)s; (void)h; (void)c; (void)a; (void)riid; (void)res;
    *ppv = &g_bad_data_obj;
    return S_OK;
}
static const IShellFolderVtbl g_mock_sf_vtbl = {
    msf_qi, msf_ar, msf_rel,
    (void *)msf_stub, (void *)msf_stub, (void *)msf_stub, (void *)msf_stub,
    (void *)msf_stub, (void *)msf_stub, msf_attrs, msf_ui,
    (void *)msf_stub, (void *)msf_stub
};
static UnkObj g_mock_sf = { &g_mock_sf_vtbl };

/* Re-entrant IContextMenuCB that drops the caller's ref on the ContextMenu */
static UnkObj *g_reent_cm = NULL;
static int g_reent_cb_called = 0;
static HRESULT WINAPI rcb_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI rcb_ar(void *s) { (void)s; return 2; }
static ULONG   WINAPI rcb_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI rcb_cb(void *s, void *psf, HWND hw, void *d, UINT msg, WPARAM w, LPARAM l)
{
    (void)s; (void)psf; (void)hw; (void)d; (void)msg; (void)w; (void)l;
    g_reent_cb_called++;
    if (g_reent_cm) {
        UnkObj *tmp = g_reent_cm;
        g_reent_cm = NULL;
        ((const UnkVtbl *)tmp->lpVtbl)->Release(tmp);
    }
    return S_FALSE;
}
static const IContextMenuCBVtbl g_reent_cb_vtbl = { rcb_qi, rcb_ar, rcb_rel, rcb_cb };
static UnkObj g_reent_cb = { &g_reent_cb_vtbl };

static void test_h10u4_menu(HMODULE sh32)
{
    typedef HRESULT (WINAPI *fn_shcdcm)(const DEFCONTEXTMENU_T *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_cdfmc2)(const void *, HWND, UINT, const void **, void *, void *, UINT, const HANDLE *, void **);
    fn_shcdcm pSHCreateDefaultContextMenu = (fn_shcdcm)GetProcAddress(sh32, "SHCreateDefaultContextMenu");
    fn_cdfmc2 pCDefFolderMenu_Create2 = (fn_cdfmc2)GetProcAddress(sh32, "CDefFolderMenu_Create2");
    CHECK(pSHCreateDefaultContextMenu != NULL && pCDefFolderMenu_Create2 != NULL, "H10U-4 menu exports resolved");
    if (!pSHCreateDefaultContextMenu || !pCDefFolderMenu_Create2) return;

    /* 1. Unprobed psf vtable must be rejected cleanly with E_INVALIDARG (no crash) */
    UnkObj bad_psf = { g_noaccess };
    DEFCONTEXTMENU_T dcm;
    memset(&dcm, 0, sizeof(dcm));
    dcm.psf = &bad_psf;
    void *cm_out = (void *)(uintptr_t)0x1234;
    HRESULT hr = pSHCreateDefaultContextMenu(&dcm, &kIID_IContextMenu, &cm_out);
    CHECK(hr == E_INVALIDARG && cm_out == NULL, "H10U-4 bad psf vtable rejected hr=0x%lx", (unsigned long)hr);

    /* 2. Uncapped n in make_menu (> 1<<20) must succeed cleanly without crash/leak (no artificial 1<<20 cap) */
    UINT big_n = (1u << 20) + 1u;
    const void **big_arr = (const void **)VirtualAlloc(NULL, (size_t)big_n * sizeof(void *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_arr != NULL, "H10U-4 alloc big_arr");
    if (big_arr) {
        static const uint16_t empty_pidl = 0;
        for (UINT i = 0; i < big_n; i++) big_arr[i] = &empty_pidl;
        cm_out = NULL;
        hr = pCDefFolderMenu_Create2(NULL, NULL, big_n, big_arr, NULL, NULL, 0, NULL, &cm_out);
        CHECK(hr == S_OK && cm_out != NULL, "H10U-4 n>(1<<20) accepted hr=0x%lx", (unsigned long)hr);
        if (cm_out) ((const UnkVtbl *)((UnkObj *)cm_out)->lpVtbl)->Release(cm_out);
        VirtualFree(big_arr, 0, MEM_RELEASE);
    }

    /* 3. ObjectWithSite: bad site vtable, bad riid, and concurrent SetSite/GetSite race */
    memset(&dcm, 0, sizeof(dcm));
    UnkObj *cm = NULL;
    hr = pSHCreateDefaultContextMenu(&dcm, &kIID_IContextMenu, (void **)&cm);
    CHECK(hr == S_OK && cm != NULL, "H10U-4 create empty ContextMenu");
    if (cm) {
        UnkObj *ows = NULL;
        hr = ((const UnkVtbl *)cm->lpVtbl)->QueryInterface(cm, &kIID_IObjectWithSite, (void **)&ows);
        CHECK(hr == S_OK && ows != NULL, "H10U-4 QI IObjectWithSite");
        if (ows) {
            const IObjectWithSiteVtbl *svt = (const IObjectWithSiteVtbl *)ows->lpVtbl;
            UnkObj bad_site = { g_noaccess };
            CHECK(svt->SetSite(ows, &bad_site) == E_INVALIDARG, "H10U-4 SetSite bad vtable");
            void *got = (void *)(uintptr_t)1;
            CHECK(svt->GetSite(ows, (const GUID *)g_noaccess, &got) == E_POINTER && got == NULL, "H10U-4 GetSite bad riid");

            SiteMock site = { &g_site_vtbl, 0, 0, 0 };
            SiteRaceCtx rctx = { ows, &site, 0 };
            HANDLE th = CreateThread(NULL, 0, site_writer_thread, &rctx, 0, NULL);
            CHECK(th != NULL, "H10U-4 spawn site_writer_thread");
            for (int i = 0; i < 400; i++) {
                void *u = NULL;
                if (svt->GetSite(ows, &kIID_IUnknown, &u) == S_OK && u) {
                    ((const UnkVtbl *)((UnkObj *)u)->lpVtbl)->Release(u);
                }
            }
            InterlockedExchange(&rctx.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            svt->SetSite(ows, NULL);
            CHECK(site.uaf_seen == 0 && site.refs == 0, "H10U-4 site race clean uaf=%ld refs=%ld",
                  (long)site.uaf_seen, (long)site.refs);
            svt->Release(ows);
        }
        ((const UnkVtbl *)cm->lpVtbl)->Release(cm);
    }

    /* 4. to_clipboard with bad IDataObject::SetData slot must not crash */
    g_bad_data_vtbl.QI = bdo_qi;
    g_bad_data_vtbl.AddRef = bdo_ar;
    g_bad_data_vtbl.Release = bdo_rel;
    g_bad_data_vtbl.SetData = g_noaccess;
    static const uint16_t item_pidl[3] = { 4, 0x1234, 0 };
    const void *one_item = item_pidl;
    memset(&dcm, 0, sizeof(dcm));
    dcm.psf = &g_mock_sf;
    dcm.cidl = 1;
    dcm.apidl = &one_item;
    cm = NULL;
    hr = pSHCreateDefaultContextMenu(&dcm, &kIID_IContextMenu, (void **)&cm);
    CHECK(hr == S_OK && cm != NULL, "H10U-4 create menu with mock psf");
    if (cm) {
        CMINVOKECOMMANDINFO_T ci;
        memset(&ci, 0, sizeof(ci));
        ci.cbSize = sizeof(ci);
        ci.lpVerb = "copy";
        hr = ((const IContextMenuVtbl *)cm->lpVtbl)->InvokeCommand(cm, &ci);
        CHECK(hr == E_FAIL, "H10U-4 to_clipboard bad SetData fails cleanly hr=0x%lx", (unsigned long)hr);
        ((const UnkVtbl *)cm->lpVtbl)->Release(cm);
    }

    /* 5. Re-entrant CbTearOff::CallBack dropping caller's ref on ContextMenu */
    memset(&dcm, 0, sizeof(dcm));
    dcm.pcmcb = &g_reent_cb;
    cm = NULL;
    hr = pSHCreateDefaultContextMenu(&dcm, &kIID_IContextMenu, (void **)&cm);
    CHECK(hr == S_OK && cm != NULL, "H10U-4 create menu with re-entrant cb");
    if (cm) {
        UnkObj *cb_to = NULL;
        hr = ((const UnkVtbl *)cm->lpVtbl)->QueryInterface(cm, &kIID_IContextMenuCB, (void **)&cb_to);
        CHECK(hr == S_OK && cb_to != NULL, "H10U-4 QI IContextMenuCB");
        if (cb_to) {
            ((const UnkVtbl *)cm->lpVtbl)->Release(cm); /* cb_to now holds the only ref */
            g_reent_cm = cb_to;
            g_reent_cb_called = 0;
            hr = ((const IContextMenuCBVtbl *)cb_to->lpVtbl)->CallBack(cb_to, NULL, NULL, NULL, 0, 0, 0);
            CHECK(hr == S_FALSE && g_reent_cb_called == 1 && g_reent_cm == NULL, "H10U-4 re-entrant CbTearOff safe");
        } else {
            ((const UnkVtbl *)cm->lpVtbl)->Release(cm);
        }
    }
}

/* ==================================================================
 * H10U-5, H10U-9, H10U-16: shell32_ui.cpp
 * ================================================================== */

typedef struct BrowserMock {
    const void *lpVtbl;
    HWND hwnd;
} BrowserMock;

typedef struct BrowserVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
} BrowserVtbl;

static HRESULT WINAPI br_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI br_ar(void *s) { (void)s; return 1; }
static ULONG   WINAPI br_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI br_getwin(void *s, HWND *ph) { *ph = ((BrowserMock *)s)->hwnd; return S_OK; }
static const BrowserVtbl g_br_vtbl = { br_qi, br_ar, br_rel, br_getwin };

/* CBT hook that releases IShellView during CreateViewWindow */
static UnkObj *g_cbt_sv = NULL;
static HHOOK g_cbt_hook = NULL;
static LRESULT CALLBACK cbt_release_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && g_cbt_sv) {
        UnkObj *sv = g_cbt_sv;
        g_cbt_sv = NULL;
        ((const UnkVtbl *)sv->lpVtbl)->Release(sv);
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

/* Re-entrant CB whose Release drops the caller's ref on IShellFolderView */
static UnkObj *g_reent_sfv = NULL;
static volatile LONG g_reent_cb_rel_cnt = 0;
static HRESULT WINAPI rsfv_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI rsfv_ar(void *s) { (void)s; return 2; }
static ULONG   WINAPI rsfv_rel(void *s)
{
    (void)s;
    InterlockedIncrement(&g_reent_cb_rel_cnt);
    if (g_reent_sfv) {
        UnkObj *sfv = g_reent_sfv;
        g_reent_sfv = NULL;
        ((const UnkVtbl *)sfv->lpVtbl)->Release(sfv);
    }
    return 1;
}
static const UnkVtbl g_reent_sfv_cb_vtbl = { rsfv_qi, rsfv_ar, rsfv_rel };
static UnkObj g_reent_sfv_cb = { &g_reent_sfv_cb_vtbl };

/* VEH for H10U-9 TOCTOU VirtualProtect test */
static void *g_flip_page = NULL;
static volatile LONG g_veh_hits = 0;
static volatile LONG g_flip_stop = 0;

static LONG CALLBACK h10u9_veh(PEXCEPTION_POINTERS ep)
{
    if (g_flip_page && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_flip_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old = 0;
            VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI page_flipper_thread(void *arg)
{
    (void)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_flip_stop, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_READONLY, &old);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

typedef struct StateRaceCtx {
    UnkObj *sv;
    UnkObj *fv2;
    volatile LONG stop;
} StateRaceCtx;

static DWORD WINAPI state_race_thread(void *arg)
{
    StateRaceCtx *ctx = (StateRaceCtx *)arg;
    const IFolderView2Vtbl *fvt = (const IFolderView2Vtbl *)ctx->fv2->lpVtbl;
    const IShellViewVtbl *svt = (const IShellViewVtbl *)ctx->sv->lpVtbl;
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        UINT mode = 0;
        DWORD flags = 0;
        FOLDERSETTINGS_T fs;
        HWND hw = NULL;
        fvt->SetCurrentViewMode(ctx->fv2, (UINT)((i % 8) + 1));
        fvt->GetCurrentViewMode(ctx->fv2, &mode);
        fvt->SetCurrentFolderFlags(ctx->fv2, 0x3, (DWORD)(i & 3));
        fvt->GetCurrentFolderFlags(ctx->fv2, &flags);
        fvt->SetRedraw(ctx->fv2, (i & 1) ? TRUE : FALSE);
        svt->GetCurrentInfo(ctx->sv, &fs);
        svt->GetWindow(ctx->sv, &hw);
    }
    return 0;
}

static void test_h10u5_u9_u16_ui(HMODULE sh32)
{
    typedef HRESULT (WINAPI *fn_gdf)(void **);
    typedef HRESULT (WINAPI *fn_csfv)(const SFV_CREATE_T *, void **);
    typedef HRESULT (WINAPI *fn_csfvex)(CSFV_T *, void **);
    typedef BOOL    (WINAPI *fn_preg)(const WCHAR *, DWORD, HANDLE *, HWND *);
    typedef void    (WINAPI *fn_punreg)(HANDLE, HWND);

    fn_gdf pSHGetDesktopFolder = (fn_gdf)GetProcAddress(sh32, "SHGetDesktopFolder");
    fn_csfv pSHCreateShellFolderView = (fn_csfv)GetProcAddress(sh32, "SHCreateShellFolderView");
    fn_csfvex pSHCreateShellFolderViewEx = (fn_csfvex)GetProcAddress(sh32, "SHCreateShellFolderViewEx");
    fn_preg pPrinters_RegisterWindowW = (fn_preg)GetProcAddress(sh32, "Printers_RegisterWindowW");
    fn_punreg pPrinters_UnregisterWindow = (fn_punreg)GetProcAddress(sh32, "Printers_UnregisterWindow");
    CHECK(pSHGetDesktopFolder && pSHCreateShellFolderView && pSHCreateShellFolderViewEx && pPrinters_RegisterWindowW && pPrinters_UnregisterWindow,
          "H10U-5/9/16 exports resolved");
    if (!pSHGetDesktopFolder || !pSHCreateShellFolderView || !pSHCreateShellFolderViewEx) return;

    /* H10U-5 (1): SHCreateShellFolderView / Ex with bad pshf vtable */
    UnkObj bad_sf = { g_noaccess };
    SFV_CREATE_T sfvc = { sizeof(sfvc), &bad_sf, NULL, NULL };
    void *sv_out = (void *)(uintptr_t)1;
    HRESULT hr = pSHCreateShellFolderView(&sfvc, &sv_out);
    CHECK(hr == (HRESULT)0x8000FFFF && sv_out == NULL, "H10U-5 SHCreateShellFolderView bad pshf hr=0x%lx", (unsigned long)hr);

    CSFV_T csfv;
    memset(&csfv, 0, sizeof(csfv));
    csfv.cbSize = sizeof(csfv);
    csfv.pshf = &bad_sf;
    sv_out = (void *)(uintptr_t)1;
    hr = pSHCreateShellFolderViewEx(&csfv, &sv_out);
    CHECK(hr == (HRESULT)0x8000FFFF && sv_out == NULL, "H10U-5 SHCreateShellFolderViewEx bad pshf hr=0x%lx", (unsigned long)hr);

    UnkObj *desk = NULL;
    CHECK(pSHGetDesktopFolder((void **)&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (!desk) return;

    sfvc.pshf = desk;
    UnkObj *sv = NULL;
    CHECK(pSHCreateShellFolderView(&sfvc, (void **)&sv) == S_OK && sv != NULL, "SHCreateShellFolderView valid");
    if (!sv) { ((const UnkVtbl *)desk->lpVtbl)->Release(desk); return; }

    const IShellViewVtbl *svt = (const IShellViewVtbl *)sv->lpVtbl;
    UnkObj *fv2 = NULL, *sfv = NULL;
    CHECK(svt->QueryInterface(sv, &kIID_IFolderView2, (void **)&fv2) == S_OK && fv2 != NULL, "QI IFolderView2");
    CHECK(svt->QueryInterface(sv, &kIID_IShellFolderView, (void **)&sfv) == S_OK && sfv != NULL, "QI IShellFolderView");

    /* H10U-5 (2): CreateViewWindow with bad psb vtable */
    UnkObj bad_psb = { g_noaccess };
    FOLDERSETTINGS_T fs = { 1, 0 };
    RECT rc = { 0, 0, 100, 80 };
    HWND hw = (HWND)(uintptr_t)1;
    hr = svt->CreateViewWindow(sv, NULL, &fs, &bad_psb, &rc, &hw);
    CHECK(hr == E_INVALIDARG && hw == NULL, "H10U-5 CreateViewWindow bad psb rejected hr=0x%lx", (unsigned long)hr);

    /* H10U-5 (3): CreateViewWindow re-entrant WH_CBT hook releasing caller's last ref */
    {
        UnkObj *sv_cbt = NULL;
        CHECK(pSHCreateShellFolderView(&sfvc, (void **)&sv_cbt) == S_OK && sv_cbt != NULL, "H10U-5 sv_cbt create");
        if (sv_cbt) {
            HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 100, 80, NULL, NULL, NULL, NULL);
            BrowserMock br = { &g_br_vtbl, parent };
            g_cbt_sv = sv_cbt;
            g_cbt_hook = SetWindowsHookExW(WH_CBT, cbt_release_proc, NULL, GetCurrentThreadId());
            HWND vh = NULL;
            hr = ((const IShellViewVtbl *)sv_cbt->lpVtbl)->CreateViewWindow(sv_cbt, NULL, &fs, &br, &rc, &vh);
            if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
            CHECK(hr == S_OK && vh != NULL && g_cbt_sv == NULL, "H10U-5 CreateViewWindow CBT re-entrant Release safe");
            if (vh) DestroyWindow(vh); /* WM_NCDESTROY releases view's own ref */
            if (parent) DestroyWindow(parent);
        }
    }

    /* H10U-5 (4): SetCallback & SetAutomationObject with readable vtable but bad AddRef slot */
    if (sfv) {
        const IShellFolderViewVtbl *sfvt = (const IShellFolderViewVtbl *)sfv->lpVtbl;
        UnkVtbl bad_slot_vt = { rsfv_qi, (ULONG (WINAPI *)(void *))g_noaccess, rsfv_rel };
        UnkObj bad_slot_obj = { &bad_slot_vt };
        CHECK(sfvt->SetCallback(sfv, &bad_slot_obj, NULL) == E_INVALIDARG, "H10U-5 SetCallback bad AddRef slot");
        CHECK(sfvt->SetAutomationObject(sfv, &bad_slot_obj) == E_INVALIDARG, "H10U-5 SetAutomationObject bad AddRef slot");

        /* Re-entrant Release during SetCallback(NULL, NULL) on a separate view instance */
        UnkObj *sv_r = NULL;
        if (pSHCreateShellFolderView(&sfvc, (void **)&sv_r) == S_OK && sv_r) {
            UnkObj *sfv_r = NULL;
            if (((const UnkVtbl *)sv_r->lpVtbl)->QueryInterface(sv_r, &kIID_IShellFolderView, (void **)&sfv_r) == S_OK && sfv_r) {
                const IShellFolderViewVtbl *rvt = (const IShellFolderViewVtbl *)sfv_r->lpVtbl;
                ((const UnkVtbl *)sv_r->lpVtbl)->Release(sv_r); /* sfv_r holds sole ref */
                CHECK(rvt->SetCallback(sfv_r, &g_reent_sfv_cb, NULL) == S_OK, "H10U-5 SetCallback install");
                g_reent_cb_rel_cnt = 0;
                g_reent_sfv = sfv_r;
                CHECK(rvt->SetCallback(sfv_r, NULL, NULL) == S_OK && g_reent_cb_rel_cnt == 1 && g_reent_sfv == NULL,
                      "H10U-5 SetCallback re-entrant Release safe");
            } else {
                ((const UnkVtbl *)sv_r->lpVtbl)->Release(sv_r);
            }
        }
    }

    /* H10U-5 (5): SelectAndPositionItems uncapped cidl (> 65536 succeeds; huge unreadable still fails) */
    if (fv2) {
        const IFolderView2Vtbl *fvt = (const IFolderView2Vtbl *)fv2->lpVtbl;
        UINT over_n = 65537;
        const void **arr = (const void **)VirtualAlloc(NULL, (size_t)over_n * sizeof(void *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(arr != NULL, "H10U-5 alloc 65537 ptrs");
        if (arr) {
            static const uint16_t empty_pidl = 0;
            for (UINT i = 0; i < over_n; i++) arr[i] = &empty_pidl;
            hr = fvt->SelectAndPositionItems(fv2, over_n, arr, NULL, 1);
            CHECK(hr == S_OK, "H10U-5 SelectAndPositionItems(65537) == S_OK (got 0x%lx)", (unsigned long)hr);
            VirtualFree(arr, 0, MEM_RELEASE);
        }
        hr = fvt->SelectAndPositionItems(fv2, 0x3FFFFFFFu, (const void **)g_noaccess, NULL, 1);
        CHECK(hr == E_INVALIDARG, "H10U-5 SelectAndPositionItems(0x3FFFFFFF) == E_INVALIDARG");
    }

    /* H10U-9: functional + concurrent VirtualProtect TOCTOU across all 13 guest-write sites in shell32_ui.cpp */
    if (fv2 && sfv) {
        const IFolderView2Vtbl *fvt = (const IFolderView2Vtbl *)fv2->lpVtbl;
        const IShellFolderViewVtbl *sfvt = (const IShellFolderViewVtbl *)sfv->lpVtbl;
        static const uint16_t pidl1[3] = { 4, 0x1111, 0 };
        static const uint16_t pidl2[3] = { 4, 0x2222, 0 };
        UINT idx1 = 99, idx2 = 99, cnt = 0, sel_cnt = 0;
        int icnt = 0, sel_idx = -1, scols = 0;
        DWORD sflags = 0;
        POINT pt_in = { 12, 34 }, pt_out = { 0, 0 };
        PROPKEY_T pk_in = { kIID_IUnknown, 7 }, pk_out;
        BOOL asc = FALSE;
        SORTCOLUMN_T sc_in = { kIID_IUnknown, 3, 1 };

        CHECK(sfvt->AddObject(sfv, (void *)pidl1, &idx1) == S_OK && idx1 == 0, "H10U-9 AddObject 1");
        CHECK(sfvt->AddObject(sfv, (void *)pidl2, &idx2) == S_OK && idx2 == 1, "H10U-9 AddObject 2");
        CHECK(sfvt->GetObjectCount(sfv, &cnt) == S_OK && cnt == 2, "H10U-9 GetObjectCount");
        CHECK(fvt->SelectItem(fv2, 0, 1) == S_OK, "H10U-9 SelectItem");
        CHECK(fvt->ItemCount(fv2, 1, &icnt) == S_OK && icnt == 1, "H10U-9 ItemCount(SELECTION)");
        CHECK(fvt->ItemCount(fv2, 2, &icnt) == S_OK && icnt == 2, "H10U-9 ItemCount(ALLVIEW)");
        CHECK(sfvt->GetSelectedCount(sfv, &sel_cnt) == S_OK && sel_cnt == 1, "H10U-9 GetSelectedCount");
        CHECK(fvt->GetSelectedItem(fv2, -1, &sel_idx) == S_OK && sel_idx == 0, "H10U-9 GetSelectedItem");
        CHECK(fvt->GetSelectionState(fv2, pidl1, &sflags) == S_OK && sflags == 1, "H10U-9 GetSelectionState");
        CHECK(sfvt->SetItemPos(sfv, pidl1, &pt_in) == S_OK, "H10U-9 SetItemPos");
        CHECK(fvt->GetItemPosition(fv2, pidl1, &pt_out) == S_OK && pt_out.x == 12 && pt_out.y == 34, "H10U-9 GetItemPosition");
        CHECK(fvt->SetGroupBy(fv2, &pk_in, TRUE) == S_OK, "H10U-9 SetGroupBy");
        CHECK(fvt->GetGroupBy(fv2, &pk_out, &asc) == S_OK && pk_out.pid == 7 && asc == TRUE, "H10U-9 GetGroupBy");
        CHECK(fvt->SetSortColumns(fv2, &sc_in, 1) == S_OK, "H10U-9 SetSortColumns");
        CHECK(fvt->GetSortColumnCount(fv2, &scols) == S_OK && scols == 1, "H10U-9 GetSortColumnCount");

        /* Register a printer window for Printers_RegisterWindowW */
        HWND pw = CreateWindowExW(0, L"STATIC", L"prn", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        HWND pw_io = pw;
        CHECK(pw && pPrinters_RegisterWindowW(L"H10U9_TestPrinter", 0, NULL, &pw_io) == TRUE, "H10U-9 Printers_RegisterWindowW register");

        /* Concurrent VirtualProtect TOCTOU with VEH: if ANY write happens under host lock, tt_host_fault_fatal kills us! */
        g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_flip_page != NULL, "H10U-9 alloc flip_page");
        if (g_flip_page) {
            PVOID veh = AddVectoredExceptionHandler(1, h10u9_veh);
            g_veh_hits = 0;
            g_flip_stop = 0;
            HANDLE th = CreateThread(NULL, 0, page_flipper_thread, NULL, 0, NULL);
            int *p_int = (int *)g_flip_page;
            UINT *p_uint = (UINT *)((char *)g_flip_page + 64);
            DWORD *p_dw = (DWORD *)((char *)g_flip_page + 128);
            POINT *p_pt = (POINT *)((char *)g_flip_page + 192);
            PROPKEY_T *p_pk = (PROPKEY_T *)((char *)g_flip_page + 256);
            BOOL *p_bool = (BOOL *)((char *)g_flip_page + 320);
            HWND *p_hw = (HWND *)((char *)g_flip_page + 384);
            static const uint16_t pidl3[3] = { 4, 0x3333, 0 };

            for (int i = 0; i < 600; i++) {
                fvt->ItemCount(fv2, 1, p_int);
                fvt->ItemCount(fv2, 2, p_int);
                fvt->GetItemPosition(fv2, pidl1, p_pt);
                fvt->GetGroupBy(fv2, p_pk, p_bool);
                fvt->GetSortColumnCount(fv2, p_int);
                fvt->GetSelectedItem(fv2, -1, p_int);
                fvt->GetSelectionState(fv2, pidl1, p_dw);
                sfvt->GetObjectCount(sfv, p_uint);
                sfvt->GetSelectedCount(sfv, p_uint);
                if ((i & 7) == 0) {
                    sfvt->AddObject(sfv, (void *)pidl3, p_uint);
                    sfvt->RemoveObject(sfv, (void *)pidl3, p_uint);
                }
                pPrinters_RegisterWindowW(L"H10U9_TestPrinter", 0, NULL, p_hw);
            }
            InterlockedExchange(&g_flip_stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            if (veh) RemoveVectoredExceptionHandler(veh);
            VirtualFree(g_flip_page, 0, MEM_RELEASE);
            g_flip_page = NULL;
            CHECK(1, "H10U-9 VirtualProtect TOCTOU survived off-lock (veh_hits=%ld)", (long)g_veh_hits);
        }

        if (pw) {
            pPrinters_UnregisterWindow(NULL, pw);
            DestroyWindow(pw);
        }
        UINT rem_idx = 99;
        CHECK(sfvt->RemoveObject(sfv, (void *)pidl2, &rem_idx) == S_OK && rem_idx == 1, "H10U-9 RemoveObject");
    }

    /* H10U-16: concurrent ShellFolderViewImpl state race (fs_, view_hwnd_, list_hwnd_) */
    if (fv2) {
        HWND parent = CreateWindowExW(0, L"STATIC", L"r", WS_POPUP, 0, 0, 100, 80, NULL, NULL, NULL, NULL);
        BrowserMock br = { &g_br_vtbl, parent };
        StateRaceCtx sctx = { sv, fv2, 0 };
        HANDLE th = CreateThread(NULL, 0, state_race_thread, &sctx, 0, NULL);
        CHECK(th != NULL, "H10U-16 spawn state_race_thread");
        for (int i = 0; i < 40; i++) {
            HWND vh = NULL;
            if (svt->CreateViewWindow(sv, NULL, &fs, &br, &rc, &vh) == S_OK && vh) {
                svt->DestroyViewWindow(sv);
            }
        }
        InterlockedExchange(&sctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        if (parent) DestroyWindow(parent);
        CHECK(1, "H10U-16 concurrent CreateViewWindow/DestroyViewWindow/state race clean");
    }

    if (sfv) ((const UnkVtbl *)sfv->lpVtbl)->Release(sfv);
    if (fv2) ((const UnkVtbl *)fv2->lpVtbl)->Release(fv2);
    svt->Release(sv);
    ((const UnkVtbl *)desk->lpVtbl)->Release(desk);
}

/* ==================================================================
 * H10U-8: shell32_folder.cpp (bind_find_data) & shell32_fs.cpp (StgMakeUniqueName)
 * ================================================================== */

typedef struct BindCtxVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *s3, *s4, *s5, *s6, *s7, *s8, *s9;
    HRESULT (WINAPI *GetObjectParam)(void *, WCHAR *, void **);
} BindCtxVtbl;

static UnkObj g_bad_u = { NULL };
static UnkObj g_bad_d = { NULL };
static int g_bc_mode = 0;

static HRESULT WINAPI good_u_qi(void *s, const GUID *iid, void **out)
{
    (void)s;
    if (memcmp(iid, &kIID_IFileSystemBindData, sizeof(GUID)) == 0) {
        *out = &g_bad_d;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static const UnkVtbl g_good_u_vtbl = { good_u_qi, br_ar, br_rel };
static UnkObj g_good_u = { &g_good_u_vtbl };

static HRESULT WINAPI bc_getparam(void *s, WCHAR *k, void **pp)
{
    (void)s; (void)k;
    *pp = (g_bc_mode == 1) ? (void *)&g_bad_u : (void *)&g_good_u;
    return S_OK;
}
static const BindCtxVtbl g_bc_vtbl = { br_qi, br_ar, br_rel, NULL, NULL, NULL, NULL, NULL, NULL, NULL, bc_getparam };
static UnkObj g_bc_obj = { &g_bc_vtbl };

typedef struct MockStgVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateStream)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
    HRESULT (WINAPI *OpenStream)(void *, const WCHAR *, void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *CreateStorage)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
} MockStgVtbl;

static int g_stg_calls = 0;
static WCHAR g_stg_last_name[260];
static HRESULT WINAPI mock_create_stream(void *s, const WCHAR *name, DWORD m, DWORD r1, DWORD r2, void **ppv)
{
    (void)s; (void)m; (void)r1; (void)r2;
    g_stg_calls++;
    lstrcpynW(g_stg_last_name, name, 260);
    if (g_stg_calls == 1) return (HRESULT)0x80030050u; /* STG_E_FILEALREADYEXISTS */
    *ppv = (void *)(uintptr_t)0x5555;
    return S_OK;
}

static void test_h10u8_folder_fs(HMODULE sh32)
{
    typedef HRESULT (WINAPI *fn_gdf)(void **);
    typedef HRESULT (WINAPI *fn_smun)(void *, const WCHAR *, DWORD, const GUID *, void **);
    fn_gdf pSHGetDesktopFolder = (fn_gdf)GetProcAddress(sh32, "SHGetDesktopFolder");
    fn_smun pStgMakeUniqueName = (fn_smun)GetProcAddress(sh32, "StgMakeUniqueName");
    CHECK(pSHGetDesktopFolder != NULL && pStgMakeUniqueName != NULL, "H10U-8 exports resolved");
    if (!pSHGetDesktopFolder || !pStgMakeUniqueName) return;

    /* 1. shell32_folder.cpp bind_find_data: unprobed pbc, u, d */
    UnkObj *desk = NULL;
    CHECK(pSHGetDesktopFolder((void **)&desk) == S_OK && desk != NULL, "H10U-8 SHGetDesktopFolder");
    if (desk) {
        const IShellFolderVtbl *sfvt = (const IShellFolderVtbl *)desk->lpVtbl;
        WCHAR missing[] = L"C:\\__titania_no_such_h10u8_1440__";
        void *pidl = NULL;

        UnkObj bad_bc = { g_noaccess };
        HRESULT hr = sfvt->ParseDisplayName(desk, NULL, &bad_bc, missing, NULL, &pidl, NULL);
        CHECK(FAILED(hr) && pidl == NULL, "H10U-8 ParseDisplayName bad pbc vtable safe hr=0x%lx", (unsigned long)hr);

        g_bad_u.lpVtbl = g_noaccess;
        g_bc_mode = 1;
        hr = sfvt->ParseDisplayName(desk, NULL, &g_bc_obj, missing, NULL, &pidl, NULL);
        CHECK(FAILED(hr) && pidl == NULL, "H10U-8 ParseDisplayName bad u vtable safe hr=0x%lx", (unsigned long)hr);

        g_bad_d.lpVtbl = g_noaccess;
        g_bc_mode = 2;
        hr = sfvt->ParseDisplayName(desk, NULL, &g_bc_obj, missing, NULL, &pidl, NULL);
        CHECK(FAILED(hr) && pidl == NULL, "H10U-8 ParseDisplayName bad d vtable safe hr=0x%lx", (unsigned long)hr);

        sfvt->Release(desk);
    }

    /* 2. shell32_fs.cpp StgMakeUniqueName: unprobed CreateStream target & valid flow */
    MockStgVtbl bad_stg_vt = { br_qi, br_ar, br_rel, (void *)g_noaccess, NULL, NULL };
    UnkObj bad_stg = { &bad_stg_vt };
    void *out_stm = (void *)(uintptr_t)1;
    HRESULT hr = pStgMakeUniqueName(&bad_stg, L"item", 0, &kIID_IStream, &out_stm);
    CHECK(hr == E_INVALIDARG && out_stm == NULL, "H10U-8 StgMakeUniqueName bad CreateStream rejected hr=0x%lx", (unsigned long)hr);

    MockStgVtbl good_stg_vt = { br_qi, br_ar, br_rel, mock_create_stream, NULL, NULL };
    UnkObj good_stg = { &good_stg_vt };
    g_stg_calls = 0;
    g_stg_last_name[0] = 0;
    out_stm = NULL;
    hr = pStgMakeUniqueName(&good_stg, L"doc", 0, &kIID_IStream, &out_stm);
    CHECK(hr == S_OK && out_stm == (void *)(uintptr_t)0x5555 && g_stg_calls == 2 && lstrcmpW(g_stg_last_name, L"doc (1)") == 0,
          "H10U-8 StgMakeUniqueName valid flow ok calls=%d", g_stg_calls);
}

/* ==================================================================
 * H10U-14: shell32_fs.cpp StrRStrA / StrRStrW
 * ================================================================== */

static void test_h10u14_strrstr(HMODULE sh32)
{
    typedef const char  *(WINAPI *fn_a)(const char *, const char *, const char *);
    typedef const WCHAR *(WINAPI *fn_w)(const WCHAR *, const WCHAR *, const WCHAR *);
    fn_a pA = (fn_a)GetProcAddress(sh32, "StrRStrA");
    fn_w pW = (fn_w)GetProcAddress(sh32, "StrRStrW");
    CHECK(pA != NULL && pW != NULL, "H10U-14 StrRStrA/W resolved");
    if (!pA || !pW) return;

    const char *sa = "abc_def_abc_def";
    CHECK(pA(NULL, NULL, "a") == NULL && pA(sa, NULL, NULL) == NULL && pA(sa, NULL, "") == NULL, "H10U-14 StrRStrA NULL/empty");
    CHECK(pA(sa, sa, "abc") == NULL, "H10U-14 StrRStrA lpLast==lpSource");
    CHECK(pA(sa, NULL, "abc") == sa + 8, "H10U-14 StrRStrA full");
    CHECK(pA(sa, sa + 8, "abc") == sa + 0, "H10U-14 StrRStrA lpLast exclusive");
    /* Match starting before lpLast that extends past lpLast */
    CHECK(pA("abcdef", "abcdef" + 5, "def") != NULL && strcmp(pA("abcdef", "abcdef" + 5, "def"), "def") == 0,
          "H10U-14 StrRStrA match crossing lpLast");
    CHECK(pA("abcdef", "abcdef" + 3, "def") == NULL, "H10U-14 StrRStrA match at lpLast excluded");

    const WCHAR *sw = L"abc_def_abc_def";
    CHECK(pW(NULL, NULL, L"a") == NULL && pW(sw, NULL, NULL) == NULL && pW(sw, NULL, L"") == NULL, "H10U-14 StrRStrW NULL/empty");
    CHECK(pW(sw, sw, L"abc") == NULL, "H10U-14 StrRStrW lpLast==lpSource");
    CHECK(pW(sw, NULL, L"abc") == sw + 8, "H10U-14 StrRStrW full");
    CHECK(pW(sw, sw + 8, L"abc") == sw + 0, "H10U-14 StrRStrW lpLast exclusive");
    const WCHAR *sw2 = L"abcdef";
    CHECK(pW(sw2, sw2 + 5, L"def") == sw2 + 3, "H10U-14 StrRStrW match crossing lpLast");
    CHECK(pW(sw2, sw2 + 3, L"def") == NULL, "H10U-14 StrRStrW match at lpLast excluded");

    /* Guarded page boundary: string ends with NUL right before PAGE_NOACCESS, lpLast points past NUL */
    char *two_pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two_pages != NULL, "H10U-14 alloc two_pages");
    if (two_pages) {
        DWORD old = 0;
        VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &old);
        char *edge_a = two_pages + 4096 - 10;
        memcpy(edge_a, "xy_ab_xy\0", 9);
        CHECK(pA(edge_a, edge_a + 1000, "xy") == edge_a + 6, "H10U-14 StrRStrA NUL before unmapped page");
        WCHAR *edge_w = (WCHAR *)(two_pages + 4096 - 20);
        memcpy(edge_w, L"xy_ab_xy", 9 * sizeof(WCHAR));
        CHECK(pW(edge_w, edge_w + 1000, L"xy") == edge_w + 6, "H10U-14 StrRStrW NUL before unmapped page");
        VirtualFree(two_pages, 0, MEM_RELEASE);
    }

    /* Long-string bounded-probe performance & correctness check (32 KiB) */
    char *big_a = (char *)VirtualAlloc(NULL, 40960, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WCHAR *big_w = (WCHAR *)VirtualAlloc(NULL, 40960 * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (big_a && big_w) {
        memset(big_a, 'z', 32760);
        memcpy(big_a + 100, "NEEDLE", 6);
        memcpy(big_a + 32000, "NEEDLE", 6);
        big_a[32760] = '\0';
        for (int i = 0; i < 32760; i++) big_w[i] = L'z';
        memcpy(big_w + 100, L"NEEDLE", 6 * sizeof(WCHAR));
        memcpy(big_w + 32000, L"NEEDLE", 6 * sizeof(WCHAR));
        big_w[32760] = 0;
        for (int r = 0; r < 50; r++) {
            CHECK(pA(big_a, NULL, "NEEDLE") == big_a + 32000, "H10U-14 StrRStrA 32K");
            CHECK(pW(big_w, NULL, L"NEEDLE") == big_w + 32000, "H10U-14 StrRStrW 32K");
        }
    }
    if (big_a) VirtualFree(big_a, 0, MEM_RELEASE);
    if (big_w) VirtualFree(big_w, 0, MEM_RELEASE);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "alloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    HMODULE sh32 = LoadLibraryW(L"shell32.dll");
    CHECK(sh32 != NULL, "LoadLibraryW(shell32.dll)");
    if (sh32) {
        test_h10u4_menu(sh32);
        test_h10u5_u9_u16_ui(sh32);
        test_h10u8_folder_fs(sh32);
        test_h10u14_strrstr(sh32);
    }

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    printf("test_h10_w1h_shell_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H10_W1H_SHELL_1440 OK\n");
        return 0;
    }
    return 1;
}
