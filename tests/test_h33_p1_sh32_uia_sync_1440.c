/*
 * Bug Hunt 33 P1/P2 + sib-poke-zero regression test (w1440-h33-p1-sh32-uia-sync):
 *   1. shell32_fs.cpp:
 *      - sib-poke-zero Tier 1 #1: SHPropStgReadMultiple with huge cpspec = 0x40000001
 *        and read-only rgvar must return E_POINTER with stack canary 100% intact.
 *      - sib-poke-zero Tier 2: DoEnvironmentSubstW (>64 KiB branch) crossing into
 *        an unwritable page must fail cleanly without partially smashing writable bytes.
 *      - H33-UNIFY-04: safe_read_w / safe_read_a on PAGE_NOACCESS / page-edge strings.
 *   2. shell32_ui.cpp:
 *      - H33-SC-05: O(1) LRU icon cache stores >1024 entries (1500+) without evicting
 *        entry 0, supports case-insensitive update & PurgeSystemIcon.
 *      - H33-UNIFY-04: safe_read_w / safe_read_a on PAGE_NOACCESS / page-edge strings.
 *   3. uiautomation.cpp:
 *      - H33-AV-02: ComElementArray::GetElement on read-only out pointer returns E_POINTER;
 *        valid out pointer returns S_OK with proper refcount.
 *      - H33-AV-05: UiaProviderIAccessible::get_accChildCount / get_accChild cycle detection,
 *        bad out pointer handling, and longjmp/SEH unwind during Navigate(Nav_NextSibling)
 *        without leaking fragment COM refs or seen set.
 *   4. sync.cpp:
 *      - H33-CONT-06: Multi-threaded contended RtlpWaitForCriticalSection /
 *        RtlpUnWaitCriticalSection across 64 CSes concurrently with rapid unrelated
 *        InitializeCriticalSection / DeleteCriticalSection churn + error/probe parity.
 *   5. user32_display.cpp:
 *      - H33-CONT-10: Concurrent GetSystemMetrics readers across NCM/MM metrics while a
 *        writer toggles SPI_SETBORDER / SPI_SETMINIMIZEDMETRICS / SPI_SETNONCLIENTMETRICS.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. shell32_fs.cpp: SHPropStgReadMultiple, DoEnvironmentSubstW, safe_read_*
 * ========================================================================= */

typedef struct MockPropStorage MockPropStorage;
typedef struct MockPropStorageVtbl {
    HRESULT (WINAPI *QueryInterface)(MockPropStorage *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockPropStorage *);
    ULONG   (WINAPI *Release)(MockPropStorage *);
    HRESULT (WINAPI *ReadMultiple)(MockPropStorage *, ULONG, const PROPSPEC *, PROPVARIANT *);
    HRESULT (WINAPI *WriteMultiple)(MockPropStorage *, ULONG, const PROPSPEC *, const PROPVARIANT *, PROPID);
    HRESULT (WINAPI *DeleteMultiple)(MockPropStorage *, ULONG, const PROPSPEC *);
    HRESULT (WINAPI *ReadPropertyNames)(MockPropStorage *, ULONG, const PROPID *, LPOLESTR *);
    HRESULT (WINAPI *WritePropertyNames)(MockPropStorage *, ULONG, const PROPID *, const LPOLESTR *);
    HRESULT (WINAPI *DeletePropertyNames)(MockPropStorage *, ULONG, const PROPID *);
    HRESULT (WINAPI *Commit)(MockPropStorage *, DWORD);
    HRESULT (WINAPI *Revert)(MockPropStorage *);
    HRESULT (WINAPI *Enum)(MockPropStorage *, void **);
    HRESULT (WINAPI *SetTimes)(MockPropStorage *, const FILETIME *, const FILETIME *, const FILETIME *);
    HRESULT (WINAPI *SetClass)(MockPropStorage *, REFCLSID);
    HRESULT (WINAPI *Stat)(MockPropStorage *, STATPROPSETSTG *);
} MockPropStorageVtbl;

struct MockPropStorage {
    const MockPropStorageVtbl *vtbl;
    LONG refs;
    LONG stat_calls;
    LONG read_calls;
};

static HRESULT WINAPI mps_qi(MockPropStorage *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = self;
    self->refs++;
    return S_OK;
}
static ULONG WINAPI mps_addref(MockPropStorage *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mps_release(MockPropStorage *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mps_read_multiple(MockPropStorage *self, ULONG cpspec, const PROPSPEC *rgpspec, PROPVARIANT *rgvar)
{
    (void)rgpspec;
    self->read_calls++;
    if (cpspec == 1 && rgvar) {
        rgvar[0].vt = VT_UI4;
        rgvar[0].ulVal = 0x1440u;
    }
    return S_OK;
}
static HRESULT WINAPI mps_stub_ok(MockPropStorage *self) { (void)self; return S_OK; }
static HRESULT WINAPI mps_stat(MockPropStorage *self, STATPROPSETSTG *st)
{
    self->stat_calls++;
    if (st) memset(st, 0, sizeof(*st));
    return S_OK;
}

static const MockPropStorageVtbl g_mps_vtbl = {
    mps_qi, mps_addref, mps_release, mps_read_multiple,
    (void *)mps_stub_ok, (void *)mps_stub_ok, (void *)mps_stub_ok,
    (void *)mps_stub_ok, (void *)mps_stub_ok, (void *)mps_stub_ok,
    (void *)mps_stub_ok, (void *)mps_stub_ok, (void *)mps_stub_ok,
    (void *)mps_stub_ok, mps_stat
};

static void test_shell32_fs(void *noaccess_page, void *ro_page)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "load shell32.dll");
    if (!sh32) return;

    typedef HRESULT (WINAPI *pSHPropStgReadMultiple)(void *, UINT, ULONG, const PROPSPEC *, PROPVARIANT *);
    typedef DWORD   (WINAPI *pDoEnvironmentSubstW)(LPWSTR, UINT);
    typedef BOOL    (WINAPI *pPathIsExe)(LPCWSTR);
    typedef HRESULT (WINAPI *pSHCLSIDFromString)(LPCWSTR, GUID *);

    pSHPropStgReadMultiple fn_read_mult = (pSHPropStgReadMultiple)GetProcAddress(sh32, "SHPropStgReadMultiple");
    pDoEnvironmentSubstW   fn_env_subst = (pDoEnvironmentSubstW)GetProcAddress(sh32, "DoEnvironmentSubstW");
    pPathIsExe             fn_path_exe  = (pPathIsExe)GetProcAddress(sh32, "PathIsExe");
    pSHCLSIDFromString     fn_clsid_str = (pSHCLSIDFromString)GetProcAddress(sh32, "SHCLSIDFromString");

    CHECK(fn_read_mult != NULL, "SHPropStgReadMultiple export");
    CHECK(fn_env_subst != NULL, "DoEnvironmentSubstW export");
    CHECK(fn_path_exe != NULL, "PathIsExe export");
    CHECK(fn_clsid_str != NULL, "SHCLSIDFromString export");

    if (fn_read_mult) {
        MockPropStorage ps = { &g_mps_vtbl, 1, 0, 0 };
        PROPSPEC spec;
        spec.ulKind = PRSPEC_PROPID;
        spec.propid = 2;

        struct {
            uint64_t pre[8];
            PROPVARIANT pv;
            uint64_t post[8];
        } guarded;
        for (int i = 0; i < 8; i++) {
            guarded.pre[i] = 0xA5A5A5A55A5A5A5AULL ^ (uint64_t)i;
            guarded.post[i] = 0x5A5A5A5AA5A5A5A5ULL ^ (uint64_t)i;
        }
        memset(&guarded.pv, 0xCC, sizeof(guarded.pv));

        /* Huge cpspec = 0x40000001 must return E_POINTER without touching stack or calling ReadMultiple */
        HRESULT hr = fn_read_mult(&ps, 1200, 0x40000001u, &spec, &guarded.pv);
        CHECK(hr == E_POINTER, "SHPropStgReadMultiple huge cpspec returns E_POINTER");
        CHECK(ps.read_calls == 0, "SHPropStgReadMultiple huge cpspec does not call ReadMultiple");
        int canary_ok = 1;
        for (int i = 0; i < 8; i++) {
            if (guarded.pre[i] != (0xA5A5A5A55A5A5A5AULL ^ (uint64_t)i) ||
                guarded.post[i] != (0x5A5A5A5AA5A5A5A5ULL ^ (uint64_t)i))
                canary_ok = 0;
        }
        CHECK(canary_ok, "SHPropStgReadMultiple huge cpspec preserves stack canaries");
        CHECK(((unsigned char *)&guarded.pv)[0] == 0xCC, "SHPropStgReadMultiple huge cpspec leaves rgvar untouched");

        /* Read-only rgvar with cpspec = 1 -> E_POINTER */
        hr = fn_read_mult(&ps, 1200, 1, &spec, (PROPVARIANT *)ro_page);
        CHECK(hr == E_POINTER, "SHPropStgReadMultiple read-only rgvar returns E_POINTER");
        CHECK(ps.read_calls == 0, "SHPropStgReadMultiple read-only rgvar does not call ReadMultiple");

        /* Valid call succeeds */
        hr = fn_read_mult(&ps, 1200, 1, &spec, &guarded.pv);
        CHECK(hr == S_OK, "SHPropStgReadMultiple valid call succeeds");
        CHECK(ps.read_calls == 1 && guarded.pv.vt == VT_UI4 && guarded.pv.ulVal == 0x1440u,
              "SHPropStgReadMultiple valid call populates PROPVARIANT");
    }

    if (fn_env_subst) {
        /* >64 KiB branch (need > 0x7FFF) crossing into an unwritable page must not smash writable prefix */
        const size_t BIG_LEN = 36000;
        WCHAR *big_val = (WCHAR *)malloc((BIG_LEN + 1) * sizeof(WCHAR));
        CHECK(big_val != NULL, "alloc big env value");
        if (big_val) {
            for (size_t i = 0; i < BIG_LEN; i++) big_val[i] = L'X';
            big_val[BIG_LEN] = 0;
            CHECK(SetEnvironmentVariableW(L"TT_H33_BIG_ENV_1440", big_val), "SetEnvironmentVariableW big");

            /* 2 pages: page 0 RW, page 1 NOACCESS */
            unsigned char *region = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(region != NULL, "VirtualAlloc 2 pages for DoEnvironmentSubstW");
            if (region) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(region + 4096, 4096, PAGE_NOACCESS, &oldp), "protect page 1 NOACCESS");
                WCHAR *buf = (WCHAR *)(region + 4096 - 128);
                wcscpy(buf, L"%TT_H33_BIG_ENV_1440%");
                /* Sentinel bytes right after NUL inside writable page 0 */
                buf[32] = 0xBEEFu;
                buf[33] = 0xCAFEu;
                DWORD rc = fn_env_subst(buf, 40000);
                CHECK(HIWORD(rc) == 0, "DoEnvironmentSubstW >64KiB unwritable tail fails cleanly");
                CHECK(buf[32] == 0xBEEFu && buf[33] == 0xCAFEu,
                      "DoEnvironmentSubstW >64KiB unwritable tail does not corrupt writable prefix");
                VirtualFree(region, 0, MEM_RELEASE);
            }
            SetEnvironmentVariableW(L"TT_H33_BIG_ENV_1440", NULL);
            free(big_val);
        }
    }

    if (fn_path_exe) {
        CHECK(fn_path_exe((LPCWSTR)noaccess_page) == FALSE, "PathIsExe PAGE_NOACCESS returns FALSE");
        CHECK(fn_path_exe(L"C:\\test.exe") == TRUE, "PathIsExe valid .exe returns TRUE");
    }
    if (fn_clsid_str) {
        GUID g;
        CHECK(fn_clsid_str((LPCWSTR)noaccess_page, &g) == E_INVALIDARG, "SHCLSIDFromString PAGE_NOACCESS returns E_INVALIDARG");
    }
}

/* =========================================================================
 * 2. shell32_ui.cpp: O(1) LRU icon cache (>1024 entries) + safe_read_*
 * ========================================================================= */

static void test_shell32_ui(void *noaccess_page)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "load shell32.dll for ui");
    if (!sh32) return;

    typedef int  (WINAPI *pAddIcon)(LPCWSTR, int, UINT, int);
    typedef int  (WINAPI *pLookupIcon)(LPCWSTR, int, UINT);
    typedef void (WINAPI *pPurgeIcon)(int);
    typedef BOOL (WINAPI *pInvokePrnA)(HWND, UINT, LPCSTR, LPCSTR, BOOL);
    typedef BOOL (WINAPI *pInvokePrnW)(HWND, UINT, LPCWSTR, LPCWSTR, BOOL);

    pAddIcon    add_back  = (pAddIcon)GetProcAddress(sh32, "SHELL32_AddToBackIconTable");
    pLookupIcon lkp_back  = (pLookupIcon)GetProcAddress(sh32, "SHELL32_LookupBackIconIndex");
    pAddIcon    add_front = (pAddIcon)GetProcAddress(sh32, "SHELL32_AddToFrontIconTable");
    pLookupIcon lkp_front = (pLookupIcon)GetProcAddress(sh32, "SHELL32_LookupFrontIconIndex");
    pPurgeIcon  purge_ic  = (pPurgeIcon)GetProcAddress(sh32, "SHELL32_PurgeSystemIcon");
    pInvokePrnA inv_prn_a = (pInvokePrnA)GetProcAddress(sh32, "SHInvokePrinterCommandA");
    pInvokePrnW inv_prn_w = (pInvokePrnW)GetProcAddress(sh32, "SHInvokePrinterCommandW");

    CHECK(add_back && lkp_back && add_front && lkp_front && purge_ic, "shell32 icon table exports");
    if (add_back && lkp_back && add_front && lkp_front && purge_ic) {
        /* Insert 1500 distinct icons (> old 1024 cap) */
        const int N = 1500;
        WCHAR path[128];
        for (int i = 0; i < N; i++) {
            swprintf(path, 128, L"C:\\H33_Icons\\Icon_%d.ico", i);
            int r = add_back(path, i % 7, (UINT)(i % 3), 2000 + i);
            if (r != 2000 + i) {
                CHECK(0, "SHELL32_AddToBackIconTable insert failed");
                break;
            }
        }
        /* Entry 0 MUST still be present (no artificial 1024 eviction cap) */
        int all_hit = 1;
        for (int i = 0; i < N; i++) {
            swprintf(path, 128, L"c:\\h33_icons\\icon_%d.ico", i);
            if (lkp_back(path, i % 7, (UINT)(i % 3)) != 2000 + i) {
                all_hit = 0;
                break;
            }
        }
        CHECK(all_hit, "all 1500 back icon table entries hit case-insensitively");

        /* Update entry 0 and verify */
        CHECK(add_back(L"C:\\H33_ICONS\\ICON_0.ICO", 0, 0, 9999) == 9999, "update back icon entry 0");
        CHECK(lkp_back(L"c:\\h33_icons\\icon_0.ico", 0, 0) == 9999, "lookup updated back icon entry 0");

        /* Front table + PurgeSystemIcon */
        CHECK(add_front(L"C:\\H33_Icons\\Front.ico", 1, 0, 7777) == 7777, "add front icon");
        CHECK(add_back(L"C:\\H33_Icons\\BackPurge.ico", 1, 0, 7777) == 7777, "add back icon for purge");
        purge_ic(7777);
        CHECK(lkp_front(L"C:\\H33_Icons\\Front.ico", 1, 0) == -1, "PurgeSystemIcon removes front entry");
        CHECK(lkp_back(L"C:\\H33_Icons\\BackPurge.ico", 1, 0) == -1, "PurgeSystemIcon removes back entry");
        CHECK(lkp_back(L"c:\\h33_icons\\icon_1499.ico", 1499 % 7, (UINT)(1499 % 3)) == 2000 + 1499,
              "PurgeSystemIcon preserves unrelated entries");

        /* Bad string pointers via H33-UNIFY-04 safe_read_w */
        CHECK(lkp_back((LPCWSTR)noaccess_page, 0, 0) == -1, "LookupBackIconIndex PAGE_NOACCESS returns -1");
        CHECK(add_back((LPCWSTR)noaccess_page, 0, 0, 1) == -1, "AddToBackIconTable PAGE_NOACCESS returns -1");
    }

    if (inv_prn_a) {
        CHECK(inv_prn_a(NULL, 0, (LPCSTR)noaccess_page, NULL, FALSE) == FALSE,
              "SHInvokePrinterCommandA PAGE_NOACCESS returns FALSE");
    }
    if (inv_prn_w) {
        CHECK(inv_prn_w(NULL, 0, (LPCWSTR)noaccess_page, NULL, FALSE) == FALSE,
              "SHInvokePrinterCommandW PAGE_NOACCESS returns FALSE");
    }
}

/* =========================================================================
 * 3. uiautomation.cpp: ComElementArray::GetElement & UiaProviderIAccessible
 * ========================================================================= */

static const GUID kCLSID_CUIAutomation =
    { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID kIID_IUIAutomation =
    { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const GUID kIID_IRawElementProviderFragment =
    { 0xf7063da8, 0x8359, 0x439c, { 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87 } };

typedef struct MockUiaNode MockUiaNode;
typedef struct MockSimpleVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *get_ProviderOptions)(void *, int *);
    HRESULT (WINAPI *GetPatternProvider)(void *, int, IUnknown **);
    HRESULT (WINAPI *GetPropertyValue)(void *, int, VARIANT *);
    HRESULT (WINAPI *get_HostRawElementProvider)(void *, void **);
} MockSimpleVtbl;

typedef struct MockFragVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Navigate)(void *, int, void **);
    HRESULT (WINAPI *GetRuntimeId)(void *, SAFEARRAY **);
    HRESULT (WINAPI *get_BoundingRectangle)(void *, double *);
    HRESULT (WINAPI *GetEmbeddedFragmentRoots)(void *, SAFEARRAY **);
    HRESULT (WINAPI *SetFocus)(void *);
    HRESULT (WINAPI *get_FragmentRoot)(void *, void **);
} MockFragVtbl;

struct MockUiaNode {
    const MockSimpleVtbl *simple_vtbl;
    const MockFragVtbl   *frag_vtbl;
    LONG refs;
    MockUiaNode *first_child;
    MockUiaNode *next_sibling;
    int unwind_on_next;
};

static jmp_buf g_uia_jmp;
static int g_uia_unwound = 0;

static MockUiaNode *node_from_frag(void *p)
{
    return (MockUiaNode *)((char *)p - offsetof(MockUiaNode, frag_vtbl));
}

static HRESULT WINAPI mn_qi_common(MockUiaNode *n, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IRawElementProviderSimple)) {
        InterlockedIncrement(&n->refs);
        *out = &n->simple_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IRawElementProviderFragment)) {
        InterlockedIncrement(&n->refs);
        *out = &n->frag_vtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI mn_s_qi(void *p, REFIID r, void **o) { return mn_qi_common((MockUiaNode *)p, r, o); }
static ULONG   WINAPI mn_s_ar(void *p) { return (ULONG)InterlockedIncrement(&((MockUiaNode *)p)->refs); }
static ULONG   WINAPI mn_s_rl(void *p) { return (ULONG)InterlockedDecrement(&((MockUiaNode *)p)->refs); }
static HRESULT WINAPI mn_s_opts(void *p, int *o) { (void)p; *o = 2; return S_OK; }
static HRESULT WINAPI mn_s_pat(void *p, int id, IUnknown **o) { (void)p; (void)id; *o = NULL; return S_OK; }
static HRESULT WINAPI mn_s_prop(void *p, int id, VARIANT *v) { (void)p; (void)id; VariantInit(v); return S_OK; }
static HRESULT WINAPI mn_s_host(void *p, void **o) { (void)p; *o = NULL; return S_OK; }

static HRESULT WINAPI mn_f_qi(void *p, REFIID r, void **o) { return mn_qi_common(node_from_frag(p), r, o); }
static ULONG   WINAPI mn_f_ar(void *p) { return (ULONG)InterlockedIncrement(&node_from_frag(p)->refs); }
static ULONG   WINAPI mn_f_rl(void *p) { return (ULONG)InterlockedDecrement(&node_from_frag(p)->refs); }
static HRESULT WINAPI mn_f_nav(void *p, int dir, void **o)
{
    MockUiaNode *n = node_from_frag(p);
    if (!o) return E_POINTER;
    *o = NULL;
    if (dir == 3 /* Nav_FirstChild */ && n->first_child) {
        InterlockedIncrement(&n->first_child->refs);
        *o = &n->first_child->frag_vtbl;
        return S_OK;
    }
    if (dir == 1 /* Nav_NextSibling */) {
        if (n->unwind_on_next) {
            g_uia_unwound++;
            longjmp(g_uia_jmp, 1);
        }
        if (n->next_sibling) {
            InterlockedIncrement(&n->next_sibling->refs);
            *o = &n->next_sibling->frag_vtbl;
            return S_OK;
        }
    }
    return S_OK;
}
static HRESULT WINAPI mn_f_rid(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI mn_f_rect(void *p, double *o) { (void)p; memset(o, 0, 32); return S_OK; }
static HRESULT WINAPI mn_f_emb(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI mn_f_focus(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI mn_f_root(void *p, void **o) { (void)p; *o = NULL; return S_OK; }

static const MockSimpleVtbl g_mn_svtbl = { mn_s_qi, mn_s_ar, mn_s_rl, mn_s_opts, mn_s_pat, mn_s_prop, mn_s_host };
static const MockFragVtbl   g_mn_fvtbl = { mn_f_qi, mn_f_ar, mn_f_rl, mn_f_nav, mn_f_rid, mn_f_rect, mn_f_emb, mn_f_focus, mn_f_root };

/* Minimal IAccessible vtable matching UiaProviderIAccessible */
typedef struct MinIAccVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_accParent)(void *, IDispatch **);
    HRESULT (WINAPI *get_accChildCount)(void *, LONG *);
    HRESULT (WINAPI *get_accChild)(void *, VARIANT, IDispatch **);
} MinIAccVtbl;
typedef struct MinIAcc { const MinIAccVtbl *lpVtbl; } MinIAcc;

/* Minimal IUIAutomation / Element / ElementArray vtables */
typedef struct MinUiaArrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *get_Length)(void *, int *);
    HRESULT (WINAPI *GetElement)(void *, int, void **);
} MinUiaArrVtbl;
typedef struct MinUiaArr { const MinUiaArrVtbl *lpVtbl; } MinUiaArr;

typedef struct MinUiaElVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetFocus)(void *);
    HRESULT (WINAPI *GetRuntimeId)(void *, SAFEARRAY **);
    HRESULT (WINAPI *FindFirst)(void *, int, void *, void **);
    HRESULT (WINAPI *FindAll)(void *, int, void *, MinUiaArr **);
} MinUiaElVtbl;
typedef struct MinUiaEl { const MinUiaElVtbl *lpVtbl; } MinUiaEl;

typedef struct MinUiaVtbl {
    void *slots[24];
} MinUiaVtbl;
typedef struct MinUia { const MinUiaVtbl *lpVtbl; } MinUia;

static void test_uiautomation(void *ro_page)
{
    HMODULE uia_mod = LoadLibraryA("uiautomationcore.dll");
    CHECK(uia_mod != NULL, "load uiautomationcore.dll");
    if (!uia_mod) return;

    /* Part A: ComElementArray::GetElement (H33-AV-02) */
    typedef HRESULT (WINAPI *pDllGetClassObject)(REFCLSID, REFIID, void **);
    pDllGetClassObject fn_gco = (pDllGetClassObject)GetProcAddress(uia_mod, "DllGetClassObject");
    CHECK(fn_gco != NULL, "uia DllGetClassObject");
    if (fn_gco) {
        IClassFactory *cf = NULL;
        HRESULT hr = fn_gco(&kCLSID_CUIAutomation, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "CUIAutomation class factory");
        if (cf) {
            MinUia *uia = NULL;
            hr = cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IUIAutomation, (void **)&uia);
            CHECK(hr == S_OK && uia != NULL, "create IUIAutomation");
            if (uia) {
                typedef HRESULT (WINAPI *pGetRoot)(void *, MinUiaEl **);
                typedef HRESULT (WINAPI *pCreateTrue)(void *, IUnknown **);
                pGetRoot fn_root = (pGetRoot)uia->lpVtbl->slots[5];
                pCreateTrue fn_true = (pCreateTrue)uia->lpVtbl->slots[21];
                MinUiaEl *root = NULL;
                IUnknown *cond = NULL;
                CHECK(fn_root(uia, &root) == S_OK && root != NULL, "GetRootElement");
                CHECK(fn_true(uia, &cond) == S_OK && cond != NULL, "CreateTrueCondition");
                if (root && cond) {
                    MinUiaArr *arr = NULL;
                    hr = root->lpVtbl->FindAll(root, 1 /* TreeScope_Element */, cond, &arr);
                    CHECK(hr == S_OK && arr != NULL, "FindAll returns ComElementArray");
                    if (arr) {
                        int len = -1;
                        CHECK(arr->lpVtbl->get_Length(arr, &len) == S_OK && len == 1, "ComElementArray get_Length == 1");
                        CHECK(arr->lpVtbl->get_Length(arr, (int *)ro_page) == E_POINTER, "ComElementArray get_Length RO returns E_POINTER");
                        CHECK(arr->lpVtbl->GetElement(arr, 0, (void **)ro_page) == E_POINTER,
                              "ComElementArray::GetElement RO out returns E_POINTER");
                        IUnknown *el = NULL;
                        CHECK(arr->lpVtbl->GetElement(arr, 0, (void **)&el) == S_OK && el != NULL,
                              "ComElementArray::GetElement valid returns S_OK");
                        if (el) el->lpVtbl->Release(el);
                        arr->lpVtbl->Release(arr);
                    }
                }
                if (cond) cond->lpVtbl->Release(cond);
                if (root) root->lpVtbl->Release(root);
                ((IUnknown *)uia)->lpVtbl->Release((IUnknown *)uia);
            }
            cf->lpVtbl->Release(cf);
        }
    }

    /* Part B: UiaProviderIAccessible::get_accChildCount & get_accChild (H33-AV-05) */
    typedef HRESULT (WINAPI *pUiaIAccFromProv)(void *, DWORD, MinIAcc **, VARIANT *);
    pUiaIAccFromProv fn_bridge = (pUiaIAccFromProv)GetProcAddress(uia_mod, "UiaIAccessibleFromProvider");
    CHECK(fn_bridge != NULL, "UiaIAccessibleFromProvider export");
    if (fn_bridge) {
        MockUiaNode parent = { &g_mn_svtbl, &g_mn_fvtbl, 1, NULL, NULL, 0 };
        MockUiaNode c1     = { &g_mn_svtbl, &g_mn_fvtbl, 1, NULL, NULL, 0 };
        MockUiaNode c2     = { &g_mn_svtbl, &g_mn_fvtbl, 1, NULL, NULL, 0 };
        MockUiaNode c3     = { &g_mn_svtbl, &g_mn_fvtbl, 1, NULL, NULL, 0 };
        parent.first_child = &c1;
        c1.next_sibling = &c2;
        c2.next_sibling = &c3;
        c3.next_sibling = &c1; /* cycle back to c1: seen set must stop at 3 */

        MinIAcc *acc = NULL;
        VARIANT vchild;
        VariantInit(&vchild);
        HRESULT hr = fn_bridge(&parent.simple_vtbl, 0, &acc, &vchild);
        CHECK(hr == S_OK && acc != NULL, "UiaIAccessibleFromProvider succeeds");
        if (acc) {
            LONG cnt = -1;
            CHECK(acc->lpVtbl->get_accChildCount(acc, (LONG *)ro_page) == E_INVALIDARG,
                  "get_accChildCount RO returns E_INVALIDARG");
            CHECK(acc->lpVtbl->get_accChildCount(acc, &cnt) == S_OK && cnt == 3,
                  "get_accChildCount detects cycle and returns 3");
            CHECK(c1.refs == 1 && c2.refs == 1 && c3.refs == 1,
                  "get_accChildCount releases all fragment refs");

            VARIANT vc;
            VariantInit(&vc);
            vc.vt = VT_I4;
            vc.lVal = 2;
            IDispatch *disp = NULL;
            CHECK(acc->lpVtbl->get_accChild(acc, vc, (IDispatch **)ro_page) == E_INVALIDARG,
                  "get_accChild RO returns E_INVALIDARG");
            CHECK(acc->lpVtbl->get_accChild(acc, vc, &disp) == S_OK && disp != NULL,
                  "get_accChild(2) succeeds");
            if (disp) disp->lpVtbl->Release(disp);
            CHECK(c1.refs == 1 && c2.refs == 1 && c3.refs == 1,
                  "get_accChild releases all fragment refs");

            /* Unwind safety: longjmp out of Navigate(Nav_NextSibling) 64 times */
            c2.unwind_on_next = 1;
            g_uia_unwound = 0;
            for (int i = 0; i < 64; i++) {
                if (setjmp(g_uia_jmp) == 0) {
                    acc->lpVtbl->get_accChildCount(acc, &cnt);
                    CHECK(0, "get_accChildCount should have unwound");
                }
            }
            CHECK(g_uia_unwound == 64, "get_accChildCount unwound 64 times");
            CHECK(c1.refs == 1 && c2.refs == 1 && c3.refs == 1,
                  "get_accChildCount unwind releases cur fragment cleanly");

            g_uia_unwound = 0;
            vc.lVal = 3;
            for (int i = 0; i < 64; i++) {
                if (setjmp(g_uia_jmp) == 0) {
                    acc->lpVtbl->get_accChild(acc, vc, &disp);
                    CHECK(0, "get_accChild should have unwound");
                }
            }
            CHECK(g_uia_unwound == 64, "get_accChild unwound 64 times");
            CHECK(c1.refs == 1 && c2.refs == 1 && c3.refs == 1,
                  "get_accChild unwind releases cur fragment cleanly");

            acc->lpVtbl->Release(acc);
        }
        CHECK(parent.refs == 1, "parent provider refcount balanced");
    }
}

/* =========================================================================
 * 4. sync.cpp: H33-CONT-06 sharded RtlpWait/UnWait + DeleteCriticalSection
 * ========================================================================= */

typedef LONG (WINAPI *pRtlpWaitCS)(CRITICAL_SECTION *);
static pRtlpWaitCS g_rtlp_wait = NULL;
static pRtlpWaitCS g_rtlp_unwait = NULL;
static CRITICAL_SECTION g_sem_cs[64];
static volatile LONG g_sync_errors = 0;

static DWORD WINAPI cs_sem_waiter_thread(LPVOID arg)
{
    int base = (int)(intptr_t)arg;
    for (int iter = 0; iter < 60; iter++) {
        for (int k = 0; k < 16; k++) {
            int idx = base + k;
            if (g_rtlp_wait(&g_sem_cs[idx]) != 0)
                InterlockedIncrement(&g_sync_errors);
        }
    }
    return 0;
}

static DWORD WINAPI cs_sem_unwaiter_thread(LPVOID arg)
{
    int base = (int)(intptr_t)arg;
    for (int iter = 0; iter < 60; iter++) {
        for (int k = 0; k < 16; k++) {
            int idx = base + k;
            if (g_rtlp_unwait(&g_sem_cs[idx]) != 0)
                InterlockedIncrement(&g_sync_errors);
        }
    }
    return 0;
}

static DWORD WINAPI cs_churn_thread(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 4000; i++) {
        CRITICAL_SECTION cs;
        InitializeCriticalSection(&cs);
        EnterCriticalSection(&cs);
        LeaveCriticalSection(&cs);
        DeleteCriticalSection(&cs);
    }
    return 0;
}

static void test_sync(void *ro_page)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "get ntdll.dll");
    if (!ntdll) return;

    g_rtlp_wait = (pRtlpWaitCS)GetProcAddress(ntdll, "RtlpWaitForCriticalSection");
    g_rtlp_unwait = (pRtlpWaitCS)GetProcAddress(ntdll, "RtlpUnWaitCriticalSection");
    CHECK(g_rtlp_wait != NULL && g_rtlp_unwait != NULL, "RtlpWait/UnWaitCriticalSection exports");
    if (!g_rtlp_wait || !g_rtlp_unwait) return;

    CHECK(g_rtlp_wait(NULL) == (LONG)0xC000000Du, "RtlpWaitForCriticalSection(NULL) == STATUS_INVALID_PARAMETER");
    CHECK(g_rtlp_unwait(NULL) == (LONG)0xC000000Du, "RtlpUnWaitCriticalSection(NULL) == STATUS_INVALID_PARAMETER");
    CHECK(g_rtlp_wait((CRITICAL_SECTION *)ro_page) == (LONG)0xC0000005u,
          "RtlpWaitForCriticalSection(ro_page) == STATUS_ACCESS_VIOLATION");

    for (int i = 0; i < 64; i++) InitializeCriticalSection(&g_sem_cs[i]);

    HANDLE th[12];
    for (int i = 0; i < 4; i++) {
        th[i * 2]     = CreateThread(NULL, 0, cs_sem_waiter_thread,   (LPVOID)(intptr_t)(i * 16), 0, NULL);
        th[i * 2 + 1] = CreateThread(NULL, 0, cs_sem_unwaiter_thread, (LPVOID)(intptr_t)(i * 16), 0, NULL);
    }
    for (int i = 0; i < 4; i++)
        th[8 + i] = CreateThread(NULL, 0, cs_churn_thread, NULL, 0, NULL);

    DWORD wr = WaitForMultipleObjects(12, th, TRUE, 30000);
    CHECK(wr == WAIT_OBJECT_0, "sync stress threads completed without deadlock");
    for (int i = 0; i < 12; i++) if (th[i]) CloseHandle(th[i]);
    CHECK(g_sync_errors == 0, "zero RtlpWait/UnWait errors under concurrency");

    for (int i = 0; i < 64; i++) DeleteCriticalSection(&g_sem_cs[i]);
}

/* =========================================================================
 * 5. user32_display.cpp: H33-CONT-10 lock-free seqlock GetSystemMetrics
 * ========================================================================= */

static volatile LONG g_metrics_stop = 0;
static volatile LONG g_metrics_bad = 0;

static DWORD WINAPI metrics_reader_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_metrics_stop, 0, 0)) {
        int sw = GetSystemMetrics(SM_CXVSCROLL);
        int sh = GetSystemMetrics(SM_CYHSCROLL);
        int cap = GetSystemMetrics(SM_CYCAPTION);
        int frm = GetSystemMetrics(SM_CXFRAME);
        int cxmin = GetSystemMetrics(SM_CXMIN);
        int cymin = GetSystemMetrics(SM_CYMIN);
        int mchk = GetSystemMetrics(SM_CXMENUCHECK);
        int cxminim = GetSystemMetrics(SM_CXMINIMIZED);
        int cxminsp = GetSystemMetrics(SM_CXMINSPACING);
        int cyminsp = GetSystemMetrics(SM_CYMINSPACING);
        int arr = GetSystemMetrics(SM_ARRANGE);
        int cxsz = GetSystemMetrics(SM_CXSIZE);
        int cysz = GetSystemMetrics(SM_CYSIZE);
        int cymenu = GetSystemMetrics(SM_CYMENU);
        int cyfs = GetSystemMetrics(SM_CYFULLSCREEN);
        int cxmax = GetSystemMetrics(SM_CXMAXTRACK);
        DWORD border = 0;
        SystemParametersInfoW(SPI_GETBORDER, 0, &border, 0);

        if ((sw != 17 && sw != 21) || (sh != 17 && sh != 21) ||
            cap <= 0 || (frm != 4 && frm != 6 && frm != 8) ||
            cxmin <= 0 || cymin <= 0 || mchk <= 0 ||
            (cxminim != 160 && cxminim != 186) ||
            cxminsp < 160 || cyminsp <= 0 || (arr & ~0xf) != 0 ||
            cxsz <= 0 || cysz <= 0 || cymenu <= 0 || cyfs <= 0 || cxmax <= 0 ||
            (border != 1 && border != 3 && border != 5)) {
            InterlockedIncrement(&g_metrics_bad);
        }
    }
    return 0;
}

static void test_user32_display(void)
{
    NONCLIENTMETRICSW orig_ncm;
    memset(&orig_ncm, 0, sizeof(orig_ncm));
    orig_ncm.cbSize = sizeof(orig_ncm);
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(orig_ncm), &orig_ncm, 0),
          "SPI_GETNONCLIENTMETRICS initial");

    MINIMIZEDMETRICS orig_mm;
    memset(&orig_mm, 0, sizeof(orig_mm));
    orig_mm.cbSize = sizeof(orig_mm);
    CHECK(SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof(orig_mm), &orig_mm, 0),
          "SPI_GETMINIMIZEDMETRICS initial");

    /* Normalize to known baseline first */
    NONCLIENTMETRICSW ncm = orig_ncm;
    ncm.iBorderWidth = 1;
    ncm.iScrollWidth = 17;
    ncm.iScrollHeight = 17;
    CHECK(SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0),
          "SPI_SETNONCLIENTMETRICS baseline");

    MINIMIZEDMETRICS mm = orig_mm;
    mm.iWidth = 154;
    CHECK(SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof(mm), &mm, 0),
          "SPI_SETMINIMIZEDMETRICS baseline");

    CHECK(GetSystemMetrics(SM_CXVSCROLL) == 17, "SM_CXVSCROLL == 17");
    CHECK(GetSystemMetrics(SM_CXFRAME) == 4, "SM_CXFRAME == 4 (border 1 + 3)");
    CHECK(GetSystemMetrics(SM_CXMINIMIZED) == 160, "SM_CXMINIMIZED == 160 (154 + 6)");

    g_metrics_stop = 0;
    g_metrics_bad = 0;
    HANDLE readers[6];
    for (int i = 0; i < 6; i++)
        readers[i] = CreateThread(NULL, 0, metrics_reader_thread, NULL, 0, NULL);

    for (int iter = 0; iter < 80; iter++) {
        UINT b = (iter & 1) ? 3u : 1u;
        SystemParametersInfoW(SPI_SETBORDER, b, NULL, 0);

        mm.iWidth = (iter & 1) ? 180 : 154;
        SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof(mm), &mm, 0);

        ncm.iBorderWidth = (int)b;
        ncm.iScrollWidth = (iter & 1) ? 21 : 17;
        ncm.iScrollHeight = (iter & 1) ? 21 : 17;
        SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
    }

    InterlockedExchange(&g_metrics_stop, 1);
    DWORD wr = WaitForMultipleObjects(6, readers, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "GetSystemMetrics reader threads exited cleanly");
    for (int i = 0; i < 6; i++) if (readers[i]) CloseHandle(readers[i]);
    CHECK(g_metrics_bad == 0, "zero torn/invalid GetSystemMetrics observations");

    /* Restore original settings and verify */
    CHECK(SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof(orig_ncm), &orig_ncm, 0),
          "restore orig NONCLIENTMETRICS");
    CHECK(SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof(orig_mm), &orig_mm, 0),
          "restore orig MINIMIZEDMETRICS");
    CHECK(GetSystemMetrics(SM_CXVSCROLL) == orig_ncm.iScrollWidth, "restored SM_CXVSCROLL matches");
    CHECK(GetSystemMetrics(SM_CXMINIMIZED) == orig_mm.iWidth + 6, "restored SM_CXMINIMIZED matches");
}

int main(void)
{
    void *noaccess_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(noaccess_page != NULL && ro_page != NULL, "alloc guard pages");
    if (!noaccess_page || !ro_page) return 1;

    test_shell32_fs(noaccess_page, ro_page);
    test_shell32_ui(noaccess_page);
    test_uiautomation(ro_page);
    test_sync(ro_page);
    test_user32_display();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noaccess_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H33_P1_SH32_UIA_SYNC_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P1_SH32_UIA_SYNC_1440 OK\n");
    return 0;
}
