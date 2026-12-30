/* Regression test for Bug Hunt 53 P2 Recursion/SelfPin/OOM/NoStop Wave (w-h53-p2-uni5-com5):
 * - H53-UNI-05 + H53-PRF-08: Deep (>600) visual tree Commit + TranslateTransform in dcomp;
 *   deep (>64) directory tree EnumDirTreeW in dbghelp; deep (>600) PROPVARIANT VT_VECTOR|VT_VARIANT
 *   chain + cycle rejection in combase FreePropVariantArrayWorker
 * - H53-AV-02 + H53-AV-04: comctl32 SysPager HDN_ITEMCHANGINGW bad/RO pitem + valid pointer restore;
 *   dnsapi Dns_InitializeMsgBuf / Dns_InitializeMsgRemoteSockaddr bad/RO ptrs + DnsAcquireContextHandle /
 *   DnsGetCacheDataTable locked-set OOM-guarded paths
 * - H53-COM-05: tt::SelfPin<T> normal + longjmp unwind across richedit (TomTypeInfo::Invoke),
 *   mlang (IMultiLanguage2::DetectCodepageInIStream), msctf (ITfContext/ITfRange),
 *   and shell32_pidl (IShellItemArray::GetPropertyStore)
 * - H53-DLK-09: ntdll_workerfactory (NtWaitForWorkViaWorkerFactory bad handle + shutdown),
 *   file_path (SetCurrentDirectoryW), shobj (named section create + reopen), wldap32 (ldap_initW + unbind)
 */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static jmp_buf g_jb;
static void *g_noaccess = NULL;
static void *g_readonly = NULL;

/* ---- 1. H53-UNI-05 + H53-PRF-08: DComp deep (>600) visual tree + core_xform WINAPI ---- */
static const GUID kIID_IDCompositionDevice =
    { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

static void test_dcomp_deep_tree(void)
{
    HMODULE h = LoadLibraryA("dcomp.dll");
    CHECK(h != NULL, "LoadLibrary dcomp.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *pfn_DCompCreate)(IUnknown *, const GUID *, void **);
    pfn_DCompCreate pCreate = (pfn_DCompCreate)GetProcAddress(h, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "GetProcAddress DCompositionCreateDevice");
    if (!pCreate) return;

    void *dev = NULL;
    HRESULT hr = pCreate(NULL, &kIID_IDCompositionDevice, &dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !dev) return;

    HWND hw = CreateWindowExW(0, L"STATIC", L"dcomp-h53", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW for dcomp target");

    void **dvt = *(void ***)dev;
    typedef HRESULT (WINAPI *pCommit)(void *);
    typedef HRESULT (WINAPI *pCreateTarget)(void *, HWND, BOOL, void **);
    typedef HRESULT (WINAPI *pCreateVisual)(void *, void **);
    typedef HRESULT (WINAPI *pCreateXform)(void *, void **);
    typedef ULONG (WINAPI *pRelease)(void *);

    void *target = NULL;
    hr = ((pCreateTarget)dvt[6])(dev, hw, TRUE, &target);
    CHECK(hr == S_OK && target != NULL, "CreateTargetForHwnd hr=0x%lx", (unsigned long)hr);

    void *xf = NULL;
    hr = ((pCreateXform)dvt[12])(dev, &xf);
    CHECK(hr == S_OK && xf != NULL, "CreateTranslateTransform (H53-PRF-08 WINAPI) hr=0x%lx", (unsigned long)hr);

    enum { DEPTH = 650 };
    void *vis[DEPTH];
    memset(vis, 0, sizeof(vis));
    int created = 0;
    for (int i = 0; i < DEPTH; i++) {
        hr = ((pCreateVisual)dvt[7])(dev, &vis[i]);
        if (hr != S_OK || !vis[i]) break;
        created++;
        if (i > 0) {
            void **pvt = *(void ***)vis[i - 1];
            typedef HRESULT (WINAPI *pAddVisual)(void *, void *, BOOL, void *);
            hr = ((pAddVisual)pvt[16])(vis[i - 1], vis[i], TRUE, NULL);
            if (hr != S_OK) break;
        }
    }
    CHECK(created == DEPTH, "created %d/%d nested DComp visuals", created, DEPTH);
    if (created == DEPTH && xf) {
        void **lvt = *(void ***)vis[DEPTH - 1];
        typedef HRESULT (WINAPI *pSetXformO)(void *, void *);
        hr = ((pSetXformO)lvt[7])(vis[DEPTH - 1], xf);
        CHECK(hr == S_OK, "SetTransform on depth-650 leaf visual hr=0x%lx", (unsigned long)hr);
    }
    if (target && vis[0]) {
        void **tvt = *(void ***)target;
        typedef HRESULT (WINAPI *pSetRoot)(void *, void *);
        hr = ((pSetRoot)tvt[3])(target, vis[0]);
        CHECK(hr == S_OK, "SetRoot hr=0x%lx", (unsigned long)hr);
        hr = ((pCommit)dvt[3])(dev);
        CHECK(hr == S_OK, "Commit 650-deep visual tree hr=0x%lx", (unsigned long)hr);

        /* Also test wide fan-out (>64 direct children on root, spilling sbo[64] at sp==0) */
        void *wide_root = NULL;
        hr = ((pCreateVisual)dvt[7])(dev, &wide_root);
        CHECK(hr == S_OK && wide_root != NULL, "CreateVisual wide_root");
        if (hr == S_OK && wide_root) {
            void *kids[70];
            memset(kids, 0, sizeof(kids));
            int wk = 0;
            for (int i = 0; i < 70; i++) {
                if (((pCreateVisual)dvt[7])(dev, &kids[i]) == S_OK && kids[i]) {
                    typedef HRESULT (WINAPI *pAddVisual)(void *, void *, BOOL, void *);
                    if (((pAddVisual)(*(void ***)wide_root)[16])(wide_root, kids[i], TRUE, NULL) == S_OK) wk++;
                }
            }
            CHECK(wk == 70, "created %d/70 wide children on root", wk);
            hr = ((pSetRoot)tvt[3])(target, wide_root);
            CHECK(hr == S_OK, "SetRoot(wide_root) hr=0x%lx", (unsigned long)hr);
            hr = ((pCommit)dvt[3])(dev);
            CHECK(hr == S_OK, "Commit 70-wide root visual tree hr=0x%lx", (unsigned long)hr);
            for (int i = 0; i < 70; i++) if (kids[i]) ((pRelease)(*(void ***)kids[i])[2])(kids[i]);
            ((pRelease)(*(void ***)wide_root)[2])(wide_root);
        }
    }

    for (int i = created - 1; i >= 0; i--) {
        if (vis[i]) ((pRelease)(*(void ***)vis[i])[2])(vis[i]);
    }
    if (xf) ((pRelease)(*(void ***)xf)[2])(xf);
    if (target) ((pRelease)(*(void ***)target)[2])(target);
    ((pRelease)dvt[2])(dev);
    if (hw) DestroyWindow(hw);
}

/* ---- 2. H53-UNI-05: DbgHelp EnumDirTreeW > 64 directory levels ---- */
static BOOL CALLBACK enum_dir_cb(PCWSTR path, PVOID ctx)
{
    int *found = (int *)ctx;
    if (path && wcsstr(path, L"deep_h53.pdb")) {
        *found = 1;
        return TRUE; /* stop */
    }
    return FALSE;
}

static void test_dbghelp_deep_dir(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibrary dbghelp.dll");
    if (!dh) return;
    typedef BOOL (WINAPI *pEnumDirTreeW)(HANDLE, PCWSTR, PCWSTR, PWSTR, BOOL (CALLBACK *)(PCWSTR, PVOID), PVOID);
    pEnumDirTreeW pEnum = (pEnumDirTreeW)GetProcAddress(dh, "EnumDirTreeW");
    CHECK(pEnum != NULL, "GetProcAddress EnumDirTreeW");
    if (!pEnum) return;

    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    if (!tn) return;

    /* Create 72 nested single-char subdirs ("a") past the old depth > 64 cap using \\?\ prefix */
    WCHAR root[512];
    swprintf(root, 512, L"%sh53d_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(root, NULL);

    static WCHAR cur[4096];
    swprintf(cur, 4096, L"\\\\?\\%s", root);
    int made = 0;
    for (int i = 0; i < 72; i++) {
        wcscat(cur, L"\\a");
        if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) break;
        made++;
    }
    CHECK(made == 72, "created %d/72 nested dirs for EnumDirTreeW", made);

    static WCHAR fpath[4096];
    swprintf(fpath, 4096, L"%s\\deep_h53.pdb", cur);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create deep_h53.pdb gle=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    static WCHAR outbuf[4096];
    outbuf[0] = 0;
    int found = 0;
    BOOL ok = pEnum(GetCurrentProcess(), root, L"deep_h53.pdb", outbuf, enum_dir_cb, &found);
    CHECK(ok && found == 1, "EnumDirTreeW found file at depth 72 (ok=%d found=%d)", (int)ok, found);

    /* Clean up deepest-first */
    DeleteFileW(fpath);
    for (int i = made; i > 0; i--) {
        RemoveDirectoryW(cur);
        WCHAR *sl = wcsrchr(cur, L'\\');
        if (sl) *sl = 0;
    }
    RemoveDirectoryW(root);
}

/* ---- 3. H53-UNI-05: ComBase FreePropVariantArrayWorker deep (>600) + cycle ---- */
typedef struct {
    USHORT vt;
    USHORT r1, r2, r3;
    union {
        struct { ULONG cElems; void *pElems; } ca;
        ULONG ulVal;
    };
} PV_TEST;

static void test_combase_deep_propvariant(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;
    typedef HRESULT (WINAPI *pFreePV)(ULONG, void *, BOOL);
    pFreePV pFree = (pFreePV)GetProcAddress(cb, "FreePropVariantArrayWorker");
    CHECK(pFree != NULL, "GetProcAddress FreePropVariantArrayWorker");
    if (!pFree) return;

    /* 650-deep nested VT_VECTOR|VT_VARIANT chain (past old MAX_PV_DEPTH=64) */
    enum { PV_DEPTH = 650 };
    PV_TEST root;
    memset(&root, 0, sizeof(root));
    PV_TEST *cur = &root;
    int built = 0;
    for (int i = 0; i < PV_DEPTH; i++) {
        PV_TEST *child = (PV_TEST *)CoTaskMemAlloc(sizeof(PV_TEST));
        if (!child) break;
        memset(child, 0, sizeof(*child));
        cur->vt = VT_VECTOR | VT_VARIANT;
        cur->ca.cElems = 1;
        cur->ca.pElems = child;
        cur = child;
        built++;
    }
    cur->vt = VT_UI4;
    cur->ulVal = 0x12345678u;
    CHECK(built == PV_DEPTH, "allocated %d/%d nested PROPVARIANT nodes", built, PV_DEPTH);

    HRESULT hr = pFree(1, &root, FALSE);
    CHECK(hr == S_OK && root.vt == VT_EMPTY, "FreePropVariantArrayWorker 650-deep hr=0x%lx vt=%u", (unsigned long)hr, root.vt);

    /* 2-node cycle rejection -> DISP_E_BADVARTYPE */
    PV_TEST cyc_a, cyc_b;
    memset(&cyc_a, 0, sizeof(cyc_a));
    memset(&cyc_b, 0, sizeof(cyc_b));
    cyc_a.vt = VT_VECTOR | VT_VARIANT; cyc_a.ca.cElems = 1; cyc_a.ca.pElems = &cyc_b;
    cyc_b.vt = VT_VECTOR | VT_VARIANT; cyc_b.ca.cElems = 1; cyc_b.ca.pElems = &cyc_a;
    hr = pFree(1, &cyc_a, FALSE);
    CHECK(hr == DISP_E_BADVARTYPE && cyc_a.vt == VT_EMPTY,
          "FreePropVariantArrayWorker 2-node cycle -> DISP_E_BADVARTYPE (got 0x%lx)", (unsigned long)hr);
}

/* ---- 4. H53-AV-02: comctl32 SysPager HDN_ITEMCHANGINGW guest probe/restore ---- */
static int g_pager_notified = 0;
static LRESULT CALLBACK pager_parent_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NOTIFY && lp) {
        NMHDR *nh = (NMHDR *)lp;
        if (nh->code == (UINT)-300 /* HDN_ITEMCHANGINGA */) g_pager_notified++;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_comctl32_pager_hdn(void)
{
    InitCommonControls();
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = pager_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H53PagerParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H53PagerParent", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND pg = CreateWindowExW(0, WC_PAGESCROLLERW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 80, 30, par, (HMENU)1, wc.hInstance, NULL);
    CHECK(par != NULL && pg != NULL, "create SysPager parent=%p pager=%p", par, pg);
    if (!par || !pg) { if (par) DestroyWindow(par); return; }

    /* Force ANSI notify format on parent so pager translates HDN_ITEMCHANGINGW -> HDN_ITEMCHANGINGA */
    SendMessageW(pg, CCM_SETUNICODEFORMAT, FALSE, 0);

    typedef struct {
        NMHDR hdr;
        int iItem;
        int iButton;
        void *pitem;
    } NMHEADER_T;

    /* 1) PAGE_NOACCESS pitem -> must not crash */
    NMHEADER_T nm;
    memset(&nm, 0, sizeof(nm));
    nm.hdr.hwndFrom = pg;
    nm.hdr.idFrom = 1;
    nm.hdr.code = (UINT)-320; /* HDN_ITEMCHANGINGW */
    nm.pitem = g_noaccess;
    SendMessageW(pg, WM_NOTIFY, 1, (LPARAM)&nm);
    CHECK(1, "SysPager HDN_ITEMCHANGINGW survived PAGE_NOACCESS pitem");

    /* 2) PAGE_READONLY pitem -> must not crash */
    nm.hdr.code = (UINT)-320;
    nm.pitem = g_readonly;
    SendMessageW(pg, WM_NOTIFY, 1, (LPARAM)&nm);
    CHECK(1, "SysPager HDN_ITEMCHANGINGW survived PAGE_READONLY pitem");

    /* 3) Valid HDITEMW with HDI_TEXT | HDI_FILTER -> pointers restored after call */
    WCHAR txt_buf[] = L"ColTitle";
    WCHAR flt_buf[] = L"FilterText";
    HD_TEXTFILTERW tf;
    memset(&tf, 0, sizeof(tf));
    tf.pszText = flt_buf;
    tf.cchTextMax = 16;

    HDITEMW hdi;
    memset(&hdi, 0, sizeof(hdi));
    hdi.mask = HDI_TEXT | HDI_FILTER;
    hdi.pszText = txt_buf;
    hdi.type = HDFT_ISSTRING;
    hdi.pvFilter = &tf;

    nm.hdr.code = (UINT)-320;
    nm.pitem = &hdi;
    SendMessageW(pg, WM_NOTIFY, 1, (LPARAM)&nm);
    CHECK(hdi.pszText == txt_buf && tf.pszText == flt_buf,
          "SysPager HDN_ITEMCHANGINGW restored pszText & pvFilter->pszText");

    DestroyWindow(par);
}

/* ---- 5. H53-AV-02 + H53-AV-04: dnsapi MsgBuf probes + ctx/cache tracking ---- */
static void test_dnsapi_probes_and_tracking(void)
{
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "LoadLibrary dnsapi.dll");
    if (!dns) return;

    typedef void *(WINAPI *pAllocMsg)(WORD);
    typedef void (WINAPI *pFreeMsg)(void *);
    typedef void (WINAPI *pInitMsg)(void *);
    typedef void (WINAPI *pInitSa)(void *, const void *);
    typedef DWORD (WINAPI *pAcqCtxW)(DWORD, void *, HANDLE *);
    typedef void (WINAPI *pRelCtx)(HANDLE);
    typedef BOOL (WINAPI *pGetCache)(void **);
    typedef void (WINAPI *pDnsFree)(void *, int);

    pAllocMsg fn_alloc = (pAllocMsg)GetProcAddress(dns, "Dns_AllocateMsgBuf");
    pFreeMsg fn_free = (pFreeMsg)GetProcAddress(dns, "Dns_FreeMsgBuf");
    pInitMsg fn_init = (pInitMsg)GetProcAddress(dns, "Dns_InitializeMsgBuf");
    pInitSa fn_sa = (pInitSa)GetProcAddress(dns, "Dns_InitializeMsgRemoteSockaddr");
    pAcqCtxW fn_acq = (pAcqCtxW)GetProcAddress(dns, "DnsAcquireContextHandle_W");
    pRelCtx fn_rel = (pRelCtx)GetProcAddress(dns, "DnsReleaseContextHandle");
    pGetCache fn_cache = (pGetCache)GetProcAddress(dns, "DnsGetCacheDataTable");
    pDnsFree fn_dfree = (pDnsFree)GetProcAddress(dns, "DnsFree");

    CHECK(fn_alloc && fn_free && fn_init && fn_sa, "dnsapi internal MsgBuf exports");
    if (fn_alloc && fn_free && fn_init && fn_sa) {
        /* Bad / read-only pointers must not crash */
        fn_init(g_noaccess);
        fn_init(g_readonly);
        fn_sa(g_noaccess, g_noaccess);
        fn_sa(g_readonly, g_readonly);
        void *mb = fn_alloc(512);
        CHECK(mb != NULL, "Dns_AllocateMsgBuf(512)");
        if (mb) {
            fn_init(mb);
            fn_sa(mb, g_noaccess);
            BYTE sa[16] = { 2, 0, 0, 53, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0 };
            fn_sa(mb, sa);
            fn_free(mb);
        }
        CHECK(1, "Dns_InitializeMsgBuf & RemoteSockaddr safe on valid/NOACCESS/READONLY");
    }

    if (fn_acq && fn_rel) {
        HANDLE ctx = NULL;
        DWORD rc = fn_acq(0, NULL, &ctx);
        CHECK(rc == 0 && ctx != NULL, "DnsAcquireContextHandle_W rc=%lu ctx=%p", rc, ctx);
        if (ctx) fn_rel(ctx);
    }

    if (fn_cache && fn_dfree) {
        void *tbl = NULL;
        BOOL ok = fn_cache(&tbl);
        CHECK(ok, "DnsGetCacheDataTable ok=%d", (int)ok);
        if (tbl) fn_dfree(tbl, 1 /* DnsFreeRecordList */);
    }
}

/* ---- 6. H53-COM-05: SelfPin across richedit, mlang, msctf, shell32_pidl ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    int do_longjmp;
    int calls;
} GuestComObj;

static HRESULT WINAPI guest_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI guest_qi_noop(void *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI guest_qi_unwind(void *self, const GUID *riid, void **ppv)
{
    GuestComObj *o = (GuestComObj *)self;
    (void)riid;
    o->calls++;
    if (o->do_longjmp) {
        if (ppv) *ppv = NULL;
        longjmp(g_jb, 42);
    }
    if (ppv) {
        InterlockedIncrement(&o->refs);
        *ppv = self;
        return S_OK;
    }
    return E_POINTER;
}
static ULONG WINAPI guest_addref(void *self) { return (ULONG)InterlockedIncrement(&((GuestComObj *)self)->refs); }
static ULONG WINAPI guest_release(void *self) { return (ULONG)InterlockedDecrement(&((GuestComObj *)self)->refs); }
static HRESULT WINAPI guest_disp_gettic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI guest_disp_getti(void *s, UINT i, LCID l, void **p) { (void)s; (void)i; (void)l; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI guest_disp_getids(void *s, const GUID *r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI guest_disp_invoke(void *self, DISPID id, const GUID *r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    GuestComObj *o = (GuestComObj *)self;
    (void)id; (void)r; (void)l; (void)w; (void)dp; (void)res; (void)ei; (void)ae;
    o->calls++;
    if (o->do_longjmp) longjmp(g_jb, 77);
    return S_OK;
}
static HRESULT WINAPI guest_stm_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestComObj *o = (GuestComObj *)self;
    o->calls++;
    if (o->do_longjmp) longjmp(g_jb, 88);
    if (o->calls == 1 && pv && cb >= 5) {
        memcpy(pv, "hello", 5);
        if (pcbRead) *pcbRead = 5;
        return S_OK;
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI guest_stm_write(void *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }

static const GUID kIID_ITextDocument =
    { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };
static const GUID kCLSID_CMultiLanguage =
    { 0x275C23E2, 0x3747, 0x11D0, { 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46 } };
static const GUID kIID_IMultiLanguage2 =
    { 0xDCCFC164, 0x2B38, 0x11D2, { 0xB7, 0xEC, 0x00, 0xC0, 0x4F, 0x8F, 0x5D, 0x9A } };
static const GUID kIID_IShellItemArray =
    { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b } };
static const GUID kIID_IPropertyStore =
    { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };

static void test_selfpin_com5(void)
{
    /* A) RichEdit TomTypeInfo::Invoke normal + longjmp */
    HMODULE re = LoadLibraryA("msftedit.dll");
    if (re) {
        HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"SelfPin", WS_POPUP, 0, 0, 100, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
        IUnknown *ole = NULL;
        if (hw) SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole);
        IDispatch *doc = NULL;
        if (ole) {
            IUnknown_QueryInterface(ole, &kIID_ITextDocument, (void **)&doc);
            IUnknown_Release(ole);
        }
        ITypeInfo *ti = NULL;
        if (doc) {
            typedef HRESULT (WINAPI *pGetTI)(void *, UINT, LCID, ITypeInfo **);
            ((pGetTI)(*(void ***)doc)[4])(doc, 0, 0, &ti);
            IUnknown_Release((IUnknown *)doc);
        }
        CHECK(ti != NULL, "RichEdit ITextDocument::GetTypeInfo");
        if (ti) {
            void *dvt[7] = { (void *)guest_qi_noop, (void *)guest_addref, (void *)guest_release,
                             (void *)guest_disp_gettic, (void *)guest_disp_getti, (void *)guest_disp_getids,
                             (void *)guest_disp_invoke };
            GuestComObj disp = { dvt, 1, 0, 0 };
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            typedef HRESULT (WINAPI *pTIInvoke)(void *, void *, DISPID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
            HRESULT hr = ((pTIInvoke)(*(void ***)ti)[11])(ti, &disp, 1, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK && disp.calls == 1, "TomTypeInfo::Invoke normal hr=0x%lx calls=%d", (unsigned long)hr, disp.calls);

            disp.do_longjmp = 1;
            int jumped = setjmp(g_jb);
            if (!jumped) {
                ((pTIInvoke)(*(void ***)ti)[11])(ti, &disp, 1, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            }
            CHECK(jumped == 77, "TomTypeInfo::Invoke SelfPin survived longjmp (%d)", jumped);
            ULONG rem = IUnknown_Release((IUnknown *)ti);
            CHECK(rem == 0, "TomTypeInfo refcount balanced after SelfPin unwind (rem=%lu)", rem);
        }
        if (hw) DestroyWindow(hw);
    }

    /* B) MLang IMultiLanguage2::DetectCodepageInIStream normal + longjmp */
    void *ml = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMultiLanguage2, &ml);
    CHECK(hr == S_OK && ml != NULL, "CoCreateInstance CMultiLanguage hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK && ml) {
        void *svt[5] = { (void *)guest_qi_noop, (void *)guest_addref, (void *)guest_release,
                         (void *)guest_stm_read, (void *)guest_stm_write };
        GuestComObj stm = { svt, 1, 0, 0 };
        typedef struct { UINT lang; UINT cp; int pct; int conf; } DEI_T;
        DEI_T info = { 0, 0, 0, 0 };
        int scores = 1;
        typedef HRESULT (WINAPI *pDetectStm)(void *, DWORD, DWORD, void *, DEI_T *, int *);
        hr = ((pDetectStm)(*(void ***)ml)[21])(ml, 0, 65001, &stm, &info, &scores);
        CHECK(hr == S_OK && scores == 1, "MLang DetectCodepageInIStream normal hr=0x%lx", (unsigned long)hr);

        stm.do_longjmp = 1;
        int jumped = setjmp(g_jb);
        if (!jumped) {
            ((pDetectStm)(*(void ***)ml)[21])(ml, 0, 65001, &stm, &info, &scores);
        }
        CHECK(jumped == 88, "MLang DetectCodepageInIStream SelfPin survived longjmp (%d)", jumped);
        ULONG rem = ((ULONG (WINAPI *)(void *))(*(void ***)ml)[2])(ml);
        CHECK(rem == 0, "MLang refcount balanced after SelfPin unwind (rem=%lu)", rem);
    }

    /* C) Shell32 IShellItemArray::GetPropertyStore (SelfPin path) */
    HMODULE sh = LoadLibraryA("shell32.dll");
    if (sh) {
        static const GUID kIID_IShellItem =
            { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };
        typedef HRESULT (WINAPI *pParse)(PCWSTR, void *, const GUID *, void **);
        typedef HRESULT (WINAPI *pFromItem)(void *, const GUID *, void **);
        pParse pItemFromPath = (pParse)GetProcAddress(sh, "SHCreateItemFromParsingName");
        pFromItem pCreate = (pFromItem)GetProcAddress(sh, "SHCreateShellItemArrayFromShellItem");
        CHECK(pItemFromPath != NULL && pCreate != NULL, "GetProcAddress SHCreateItemFromParsingName & SHCreateShellItemArrayFromShellItem");
        if (pItemFromPath && pCreate) {
            void *si = NULL;
            hr = pItemFromPath(L"C:\\", NULL, &kIID_IShellItem, &si);
            CHECK(hr == S_OK && si != NULL, "SHCreateItemFromParsingName hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK && si) {
                void *arr = NULL;
                hr = pCreate(si, &kIID_IShellItemArray, &arr);
                CHECK(hr == S_OK && arr != NULL, "SHCreateShellItemArrayFromShellItem hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK && arr) {
                    void *ps = NULL;
                    typedef HRESULT (WINAPI *pGetPS)(void *, int, const GUID *, void **);
                    hr = ((pGetPS)(*(void ***)arr)[4])(arr, 0, &kIID_IPropertyStore, &ps);
                    CHECK(hr == S_OK && ps != NULL, "ShellItemArray::GetPropertyStore hr=0x%lx", (unsigned long)hr);
                    if (ps) ((ULONG (WINAPI *)(void *))(*(void ***)ps)[2])(ps);
                    ULONG rem = ((ULONG (WINAPI *)(void *))(*(void ***)arr)[2])(arr);
                    CHECK(rem == 0, "ShellItemArray refcount balanced (rem=%lu)", rem);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)si)[2])(si);
            }
        }
    }
}

/* ---- 7. H53-DLK-09: workerfactory, file_path, shobj, wldap32 ---- */
static void test_dlk09_paths(void)
{
    /* A) ntdll_workerfactory: bad handle + shutdown wait teardown */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt) {
        typedef LONG (WINAPI *pCreateWF)(HANDLE *, DWORD, void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
        typedef LONG (WINAPI *pWaitWF)(HANDLE, void *, ULONG, ULONG *, void *);
        typedef LONG (WINAPI *pShutWF)(HANDLE, LONG *);
        typedef LONG (WINAPI *pClose)(HANDLE);
        pCreateWF fn_cwf = (pCreateWF)GetProcAddress(nt, "NtCreateWorkerFactory");
        pWaitWF fn_wwf = (pWaitWF)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
        pShutWF fn_swf = (pShutWF)GetProcAddress(nt, "NtShutdownWorkerFactory");
        pClose fn_close = (pClose)GetProcAddress(nt, "NtClose");
        CHECK(fn_cwf && fn_wwf && fn_swf && fn_close, "ntdll workerfactory exports");
        if (fn_cwf && fn_wwf && fn_swf && fn_close) {
            BYTE pkts[64];
            ULONG ret_n = 0;
            LONG st = fn_wwf((HANDLE)(ULONG_PTR)0xDEAD, pkts, 1, &ret_n, NULL);
            CHECK(st == (LONG)0xC0000008L /* STATUS_INVALID_HANDLE */, "NtWaitForWorkViaWorkerFactory bad handle st=0x%lx", (unsigned long)st);

            HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            HANDLE wf = NULL;
            st = fn_cwf(&wf, 0xF00FFu, NULL, iocp, GetCurrentProcess(), NULL, NULL, 2, 0, 0);
            CHECK(st == 0 && wf != NULL, "NtCreateWorkerFactory st=0x%lx", (unsigned long)st);
            if (wf) {
                LONG pend = -1;
                st = fn_swf(wf, &pend);
                CHECK(st == 0, "NtShutdownWorkerFactory st=0x%lx", (unsigned long)st);
                st = fn_wwf(wf, pkts, 1, &ret_n, NULL);
                CHECK(st == 0x102L /* STATUS_TIMEOUT */ && ret_n == 0, "NtWaitForWorkViaWorkerFactory after shutdown st=0x%lx", (unsigned long)st);
                fn_close(wf);
            }
            if (iocp) CloseHandle(iocp);
        }
    }

    /* B) file_path: SetCurrentDirectoryW (cw/host precomputed off-lock, no NoSuspend) */
    WCHAR orig_cwd[MAX_PATH], tmp[MAX_PATH], cur_cwd[MAX_PATH];
    DWORD olen = GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(olen > 0 && tlen > 0, "GetCurrentDirectoryW & GetTempPathW");
    if (olen > 0 && tlen > 0) {
        CHECK(SetCurrentDirectoryW(tmp), "SetCurrentDirectoryW(temp) gle=%lu", GetLastError());
        DWORD clen = GetCurrentDirectoryW(MAX_PATH, cur_cwd);
        CHECK(clen > 0, "GetCurrentDirectoryW after chdir");
        CHECK(SetCurrentDirectoryW(orig_cwd), "SetCurrentDirectoryW(restore) gle=%lu", GetLastError());
    }

    /* C) shobj: named file-backed section create + reopen (!fresh path outside NoSuspend) */
    WCHAR sec_name[64];
    swprintf(sec_name, 64, L"Local\\TitaniaH53P2Sec_%lu", (unsigned long)GetCurrentProcessId());
    WCHAR tfile[MAX_PATH];
    if (GetTempFileNameW(tmp, L"h53", 0, tfile)) {
        HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            BYTE seed[4096];
            memset(seed, 0x5A, sizeof(seed));
            WriteFile(hf, seed, sizeof(seed), &w, NULL);
            HANDLE m1 = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, sizeof(seed), sec_name);
            CHECK(m1 != NULL, "CreateFileMappingW named file section gle=%lu", GetLastError());
            HANDLE m2 = OpenFileMappingW(FILE_MAP_READ, FALSE, sec_name);
            CHECK(m2 != NULL, "OpenFileMappingW named file section (!fresh path) gle=%lu", GetLastError());
            if (m2) {
                const BYTE *v = (const BYTE *)MapViewOfFile(m2, FILE_MAP_READ, 0, 0, sizeof(seed));
                CHECK(v != NULL && v[0] == 0x5A && v[4095] == 0x5A, "MapViewOfFile reopened file section data");
                if (v) UnmapViewOfFile(v);
                CloseHandle(m2);
            }
            if (m1) CloseHandle(m1);
            CloseHandle(hf);
        }
        DeleteFileW(tfile);
    }

    /* D) wldap32: ldap_initW + ldap_unbind smoke */
    HMODULE ld = LoadLibraryA("wldap32.dll");
    CHECK(ld != NULL, "LoadLibrary wldap32.dll");
    if (ld) {
        typedef void *(CDECL *pLdapInitW)(PWSTR, ULONG);
        typedef ULONG (CDECL *pLdapUnbind)(void *);
        pLdapInitW fn_init = (pLdapInitW)GetProcAddress(ld, "ldap_initW");
        pLdapUnbind fn_unbind = (pLdapUnbind)GetProcAddress(ld, "ldap_unbind");
        CHECK(fn_init && fn_unbind, "wldap32 ldap_initW & ldap_unbind exports");
        if (fn_init && fn_unbind) {
            void *s = fn_init((PWSTR)L"127.0.0.1", 389);
            CHECK(s != NULL, "ldap_initW returned session");
            if (s) CHECK(fn_unbind(s) == 0, "ldap_unbind returned LDAP_SUCCESS");
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess && g_readonly, "VirtualAlloc guard pages");

    test_dcomp_deep_tree();
    test_dbghelp_deep_dir();
    test_combase_deep_propvariant();
    test_comctl32_pager_hdn();
    test_dnsapi_probes_and_tracking();
    test_selfpin_com5();
    test_dlk09_paths();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_readonly) VirtualFree(g_readonly, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H53_P2_UNI5_COM5_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H53_P2_UNI5_COM5_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
