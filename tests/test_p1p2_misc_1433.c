/*
 * Wave 1433: P1/P2 misc missing exports + Win11 10.0.26100 oracle-parity verification:
 *   - fusion.dll: PreBindAssembly (5 args), PreBindAssemblyEx (6 args) — validation,
 *     GAC resolution (v4 & partial match), APPBASE private assembly probing, path-traversal
 *     rejection, and HR_FILE_NOT_FOUND when missing.
 *   - updspapi.dll: UpdSpSetDynamicStringW (3 args), UpdSpSetDynamicStringExA (4 args),
 *     UpdSpSetDynamicStringExW (4 args), UpdSpStringTableEnum (5 args) — INF [Strings]
 *     override round-trips, error handling, string table enumeration + early stop.
 *   - Win11 10.0.26100 oracle-verified invariants (gluCheckExtension absent, VerifyConsoleIoHandle
 *     FALSE preserving LastError, DwmGetGraphicsStreamTransformHint DWM_E_COMPOSITIONDISABLED,
 *     CoInternetGetProtocolFlags E_NOTIMPL, InternetQueryFortezzaStatus FALSE/120,
 *     ParseX509EncodedCertificateForListBoxEntry 120, CreateMinidumpA/W TRUE,
 *     ValidateSystemShutdown S_OK, PsmIsProcessInApplication 0xFFFFFF00).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <fusion.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct IAppCtxFull IAppCtxFull;
typedef struct IAppCtxFullVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAppCtxFull *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IAppCtxFull *);
    ULONG   (STDMETHODCALLTYPE *Release)(IAppCtxFull *);
    HRESULT (STDMETHODCALLTYPE *SetContextNameObject)(IAppCtxFull *, IAssemblyName *);
    HRESULT (STDMETHODCALLTYPE *GetContextNameObject)(IAppCtxFull *, IAssemblyName **);
    HRESULT (STDMETHODCALLTYPE *Set)(IAppCtxFull *, LPCWSTR, LPVOID, DWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *Get)(IAppCtxFull *, LPCWSTR, LPVOID, LPDWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetDynamicDirectory)(IAppCtxFull *, LPWSTR, LPDWORD);
    HRESULT (STDMETHODCALLTYPE *GetAppCacheDirectory)(IAppCtxFull *, LPWSTR, LPDWORD);
    HRESULT (STDMETHODCALLTYPE *RegisterKnownAssembly)(IAppCtxFull *, IAssemblyName *, LPCWSTR, IAssemblyName **);
    HRESULT (STDMETHODCALLTYPE *PrefetchAppConfigFile)(IAppCtxFull *);
    HRESULT (STDMETHODCALLTYPE *SxsActivateContext)(IAppCtxFull *, ULONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SxsDeactivateContext)(IAppCtxFull *, ULONG_PTR);
} IAppCtxFullVtbl;
struct IAppCtxFull { const IAppCtxFullVtbl *lpVtbl; };

/* Minimal guest-implemented COM IApplicationContext and IAssemblyName to exercise tt::AppCall + slot probing. */
typedef struct {
    const IAppCtxFullVtbl *lpVtbl;
    const WCHAR *appbase;
    int get_calls;
} GuestAppCtx;

static HRESULT STDMETHODCALLTYPE gctx_qi(IAppCtxFull *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   STDMETHODCALLTYPE gctx_ar(IAppCtxFull *s) { (void)s; return 1; }
static ULONG   STDMETHODCALLTYPE gctx_rl(IAppCtxFull *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE gctx_get(IAppCtxFull *s, LPCWSTR key, LPVOID pv, LPDWORD pcb, DWORD flags)
{
    (void)flags;
    GuestAppCtx *g = (GuestAppCtx *)s;
    g->get_calls++;
    if (!key || !pcb || _wcsicmp(key, L"APPBASE") != 0 || !g->appbase) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
    DWORD need = (DWORD)((wcslen(g->appbase) + 1) * sizeof(WCHAR));
    DWORD cap = *pcb;
    *pcb = need;
    if (!pv || cap < need) return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    memcpy(pv, g->appbase, need);
    return S_OK;
}
static const IAppCtxFullVtbl kGuestAppCtxVtbl = {
    gctx_qi, gctx_ar, gctx_rl, NULL, NULL, NULL, gctx_get, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct {
    const IAssemblyNameVtbl *lpVtbl;
    const WCHAR *name;
    int getprop_calls;
} GuestAsmName;

static HRESULT STDMETHODCALLTYPE gnm_qi(IAssemblyName *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   STDMETHODCALLTYPE gnm_ar(IAssemblyName *s) { (void)s; return 1; }
static ULONG   STDMETHODCALLTYPE gnm_rl(IAssemblyName *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE gnm_getprop(IAssemblyName *s, DWORD id, LPVOID pv, LPDWORD pcb)
{
    GuestAsmName *g = (GuestAsmName *)s;
    g->getprop_calls++;
    if (id == ASM_NAME_NAME && g->name && pv && pcb) {
        DWORD need = (DWORD)((wcslen(g->name) + 1) * sizeof(WCHAR));
        if (*pcb < need) { *pcb = need; return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); }
        memcpy(pv, g->name, need);
        *pcb = need;
        return S_OK;
    }
    return S_FALSE;
}
static const IAssemblyNameVtbl kGuestAsmNameVtbl = {
    gnm_qi, gnm_ar, gnm_rl, NULL, gnm_getprop, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static BOOL write_min_clr_dll(const WCHAR *path, const char *asm_name,
                              WORD v0, WORD v1, WORD v2, WORD v3,
                              const char *clr_ver, BOOL signed_pk)
{
    BYTE *img = (BYTE *)calloc(1, 4096);
    if (!img) return FALSE;
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 60) = 0x80;

    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
    *(WORD *)(nt + 4) = 0x014c;
    *(WORD *)(nt + 6) = 1;
    *(WORD *)(nt + 20) = 0xE0;
    *(WORD *)(nt + 22) = 0x2102;

    BYTE *opt = nt + 24;
    *(WORD *)(opt + 0) = 0x010b;
    *(DWORD *)(opt + 32) = 0x1000;
    *(DWORD *)(opt + 36) = 0x200;
    *(DWORD *)(opt + 56) = 0x4000;
    *(DWORD *)(opt + 60) = 0x200;
    *(DWORD *)(opt + 92) = 16;
    *(DWORD *)(opt + 96 + 14 * 8) = 0x1000;
    *(DWORD *)(opt + 96 + 14 * 8 + 4) = 72;

    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".text\0\0\0", 8);
    *(DWORD *)(sec + 8) = 0xC00;
    *(DWORD *)(sec + 12) = 0x1000;
    *(DWORD *)(sec + 16) = 0xC00;
    *(DWORD *)(sec + 20) = 0x200;

    BYTE *clr = img + 0x200;
    *(DWORD *)(clr + 0) = 72;
    *(WORD *)(clr + 4) = 2;
    *(WORD *)(clr + 6) = 5;
    *(DWORD *)(clr + 8) = 0x1050;
    *(DWORD *)(clr + 12) = 0x800;
    *(DWORD *)(clr + 16) = 1; /* ILONLY -> MSIL */

    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0) = 0x424A5342u;
    *(WORD *)(md + 4) = 1;
    *(WORD *)(md + 6) = 1;
    DWORD vlen = (DWORD)((strlen(clr_ver) + 1 + 3) & ~3u);
    *(DWORD *)(md + 12) = vlen;
    memcpy(md + 16, clr_ver, strlen(clr_ver));
    *(WORD *)(md + 16 + vlen + 2) = 3;

    BYTE *sh = md + 16 + vlen + 4;
    *(DWORD *)(sh + 0) = 0x100; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#~", 3); sh += 12;
    *(DWORD *)(sh + 0) = 0x300; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#Strings", 9); sh += 20;
    *(DWORD *)(sh + 0) = 0x500; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#Blob", 6);

    BYTE *strs = md + 0x300;
    memcpy(strs + 1, asm_name, strlen(asm_name) + 1);

    BYTE *blob = md + 0x500;
    WORD pk_idx = 0;
    if (signed_pk) {
        pk_idx = 1;
        blob[1] = 16;
        for (int i = 0; i < 16; i++) blob[2 + i] = (BYTE)(0x20 + i);
    }

    BYTE *tbl = md + 0x100;
    *(BYTE *)(tbl + 4) = 2;
    uint64_t mask = (1ULL << 0x20);
    memcpy(tbl + 8, &mask, 8);
    BYTE *p = tbl + 24;
    *(DWORD *)p = 1; p += 4;
    *(DWORD *)(p + 0) = 0x8004;
    *(WORD *)(p + 4) = v0;
    *(WORD *)(p + 6) = v1;
    *(WORD *)(p + 8) = v2;
    *(WORD *)(p + 10) = v3;
    *(DWORD *)(p + 12) = 0;
    *(WORD *)(p + 16) = pk_idx;
    *(WORD *)(p + 18) = 1;
    *(WORD *)(p + 20) = 0;

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(h, img, 4096, &wr, NULL) && wr == 4096;
    CloseHandle(h);
    free(img);
    return ok;
}

static void test_fusion_prebind(void *noaccess, const WCHAR *tmpdir)
{
    HMODULE hf = LoadLibraryA("fusion.dll");
    CHECK(hf != NULL, "LoadLibrary(fusion.dll)");
    if (!hf) return;

    typedef HRESULT (WINAPI *pCreateName_t)(IAssemblyName **, LPCWSTR, DWORD, LPVOID);
    typedef HRESULT (WINAPI *pCreateCtx_t)(IAssemblyName *, IAppCtxFull **);
    typedef HRESULT (WINAPI *pCreateCache_t)(IAssemblyCache **, DWORD);
    typedef HRESULT (WINAPI *pPreBind_t)(IAppCtxFull *, IAssemblyName *, void *, IAssemblyName **, void *);
    typedef HRESULT (WINAPI *pPreBindEx_t)(IAppCtxFull *, IAssemblyName *, void *, LPCWSTR, IAssemblyName **, void *);

    pCreateName_t  pCreateName  = (pCreateName_t)(void *)GetProcAddress(hf, "CreateAssemblyNameObject");
    pCreateCtx_t   pCreateCtx   = (pCreateCtx_t)(void *)GetProcAddress(hf, "CreateApplicationContext");
    pCreateCache_t pCreateCache = (pCreateCache_t)(void *)GetProcAddress(hf, "CreateAssemblyCache");
    pPreBind_t     pPreBind     = (pPreBind_t)(void *)GetProcAddress(hf, "PreBindAssembly");
    pPreBindEx_t   pPreBindEx   = (pPreBindEx_t)(void *)GetProcAddress(hf, "PreBindAssemblyEx");

    CHECK(pPreBind != NULL && pPreBindEx != NULL, "PreBindAssembly & PreBindAssemblyEx exported");
    if (!pCreateName || !pCreateCtx || !pCreateCache || !pPreBind || !pPreBindEx) { FreeLibrary(hf); return; }

    IAppCtxFull *ctx = NULL;
    IAssemblyName *nm = NULL, *empty_nm = NULL, *post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pCreateCtx(NULL, &ctx) == S_OK && ctx != NULL, "CreateApplicationContext");
    CHECK(pCreateName(&nm, L"TitaniaNoSuchPreBind1433", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK, "CreateAssemblyNameObject");
    CHECK(pCreateName(&empty_nm, NULL, 0, NULL) == S_OK, "CreateAssemblyNameObject empty");

    /* Invalid arguments & pointer probing */
    CHECK(pPreBind(NULL, nm, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBind NULL ctx");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBind(ctx, NULL, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBind NULL name");
    CHECK(pPreBind(ctx, nm, NULL, NULL, NULL) == E_INVALIDARG, "PreBind NULL out");
    CHECK(pPreBind(ctx, nm, NULL, (IAssemblyName **)noaccess, NULL) == E_INVALIDARG, "PreBind noaccess out");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBind(ctx, nm, NULL, &post, (void *)(uintptr_t)1) == E_INVALIDARG && post == NULL, "PreBind non-NULL reserved");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx(ctx, nm, NULL, (LPCWSTR)noaccess, &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx noaccess rtver");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx(ctx, empty_nm, NULL, L"v4.0.30319", &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx empty name");

    /* Readable zeroed / bad-vtable / bad-slot COM objects (must fail cleanly without faulting) */
    void *zero_obj = NULL;
    void *bad_vtbl_obj = noaccess;
    void *bad_slots[8] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    void *bad_slot_obj = bad_slots;
    void *noaccess_slots[8] = { noaccess, noaccess, noaccess, noaccess, noaccess, noaccess, noaccess, noaccess };
    void *noaccess_slot_obj = noaccess_slots;

    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx((IAppCtxFull *)&zero_obj, nm, NULL, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx zero-vtbl ctx");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx((IAppCtxFull *)&bad_vtbl_obj, nm, NULL, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx noaccess-vtbl ctx");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx((IAppCtxFull *)&bad_slot_obj, nm, NULL, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx null-slot ctx");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx((IAppCtxFull *)&noaccess_slot_obj, nm, NULL, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx noaccess-slot ctx");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx(ctx, (IAssemblyName *)&zero_obj, NULL, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx zero-vtbl name");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx(ctx, (IAssemblyName *)&bad_slot_obj, NULL, NULL, &post, NULL) == E_INVALIDARG && post == NULL, "PreBindEx null-slot name");
    CHECK(ctx->lpVtbl->SetContextNameObject(ctx, (IAssemblyName *)&zero_obj) == E_POINTER, "SetContextNameObject zero-vtbl -> E_POINTER");
    CHECK(ctx->lpVtbl->SetContextNameObject(ctx, (IAssemblyName *)&bad_slot_obj) == E_POINTER, "SetContextNameObject null-slot -> E_POINTER");
    CHECK(IAssemblyName_IsEqual(nm, (IAssemblyName *)&zero_obj, ASM_CMPF_NAME) == S_FALSE, "IsEqual zero-vtbl -> S_FALSE");
    CHECK(IAssemblyName_IsEqual(nm, (IAssemblyName *)&bad_slot_obj, ASM_CMPF_NAME) == S_FALSE, "IsEqual null-slot -> S_FALSE");

    /* Not-found assembly */
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBindEx(ctx, nm, NULL, L"v4.0.30319", &post, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && post == NULL,
          "PreBindEx missing -> FILE_NOT_FOUND");
    post = (IAssemblyName *)(uintptr_t)0xdead;
    CHECK(pPreBind(ctx, nm, NULL, &post, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && post == NULL,
          "PreBind missing -> FILE_NOT_FOUND");

    /* Path-traversal and unsafe path components rejected via is_safe_path_component */
    static const WCHAR *const kUnsafeStems[] = { L"..\\evil", L"foo*", L"foo." };
    for (size_t ui = 0; ui < sizeof(kUnsafeStems) / sizeof(kUnsafeStems[0]); ui++) {
        IAssemblyName *trav = NULL;
        if (pCreateName(&trav, NULL, 0, NULL) == S_OK && trav) {
            IAssemblyName_SetProperty(trav, ASM_NAME_NAME, (void *)kUnsafeStems[ui],
                                      (DWORD)((wcslen(kUnsafeStems[ui]) + 1) * sizeof(WCHAR)));
            post = (IAssemblyName *)(uintptr_t)0xdead;
            CHECK(pPreBind(ctx, trav, NULL, &post, NULL) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && post == NULL,
                  "PreBind unsafe stem rejected (%u)", (unsigned)ui);
            IAssemblyName_Release(trav);
        }
    }

    /* Private assembly resolution via APPBASE (both builtin and guest-implemented COM objects via tt::AppCall) */
    WCHAR priv_path[MAX_PATH];
    swprintf(priv_path, MAX_PATH, L"%ls\\TitaniaPriv1433.dll", tmpdir);
    CHECK(write_min_clr_dll(priv_path, "TitaniaPriv1433", 2, 3, 4, 5, "v4.0.30319", FALSE), "write private CLR dll");
    CHECK(ctx->lpVtbl->Set(ctx, L"APPBASE", (void *)tmpdir, (DWORD)((wcslen(tmpdir) + 1) * sizeof(WCHAR)), 0) == S_OK,
          "IApplicationContext::Set APPBASE");
    IAssemblyName *priv_ref = NULL;
    CHECK(pCreateName(&priv_ref, L"TitaniaPriv1433", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK, "create private ref");
    if (priv_ref) {
        post = NULL;
        HRESULT hr = pPreBindEx(ctx, priv_ref, NULL, L"v4.0.30319", &post, NULL);
        CHECK(hr == S_OK && post != NULL, "PreBindEx APPBASE private hr=0x%08lx", (unsigned long)hr);
        if (post) {
            WCHAR disp[256] = { 0 };
            DWORD cch = 256;
            CHECK(IAssemblyName_GetDisplayName(post, disp, &cch, ASM_DISPLAYF_FULL) == S_OK, "GetDisplayName private");
            CHECK(wcsstr(disp, L"TitaniaPriv1433") != NULL && wcsstr(disp, L"Version=2.3.4.5") != NULL,
                  "private display name: %ls", disp);
            IAssemblyName_Release(post);
        }
        IAssemblyName_Release(priv_ref);
    }

    GuestAppCtx gctx_obj = { &kGuestAppCtxVtbl, tmpdir, 0 };
    GuestAsmName gnm_obj = { &kGuestAsmNameVtbl, L"TitaniaPriv1433", 0 };
    post = NULL;
    HRESULT ghr = pPreBindEx((IAppCtxFull *)&gctx_obj, (IAssemblyName *)&gnm_obj, NULL, L"v4.0.30319", &post, NULL);
    CHECK(ghr == S_OK && post != NULL && gctx_obj.get_calls > 0 && gnm_obj.getprop_calls > 0,
          "PreBindEx guest COM objects hr=0x%08lx get=%d prop=%d", (unsigned long)ghr, gctx_obj.get_calls, gnm_obj.getprop_calls);
    if (post) IAssemblyName_Release(post);

    /* Strong-named GAC resolution via InstallAssembly -> PreBindAssembly & PreBindAssemblyEx + v2 vs v10.0 preference */
    WCHAR gac_src[MAX_PATH], gac_v2_src[MAX_PATH];
    swprintf(gac_src, MAX_PATH, L"%ls\\TitaniaGac1433.dll", tmpdir);
    swprintf(gac_v2_src, MAX_PATH, L"%ls\\TitaniaGac1433_v2.dll", tmpdir);
    CHECK(write_min_clr_dll(gac_src, "TitaniaGac1433", 4, 1, 0, 0, "v4.0.30319", TRUE), "write signed v4 CLR dll");
    CHECK(write_min_clr_dll(gac_v2_src, "TitaniaGac1433", 2, 0, 0, 0, "v2.0.50727", TRUE), "write signed v2 CLR dll");
    IAssemblyCache *cache = NULL;
    CHECK(pCreateCache(&cache, 0) == S_OK && cache != NULL, "CreateAssemblyCache");
    if (cache) {
        HRESULT ihr = IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, gac_src, NULL);
        HRESULT ihr2 = IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, gac_v2_src, NULL);
        CHECK(ihr == S_OK && ihr2 == S_OK, "InstallAssembly GAC v4/v2 hr=0x%08lx/0x%08lx", (unsigned long)ihr, (unsigned long)ihr2);
        if (ihr == S_OK && ihr2 == S_OK) {
            IAssemblyName *gac_ref = NULL;
            CHECK(pCreateName(&gac_ref, L"TitaniaGac1433", CANOF_PARSE_DISPLAY_NAME, NULL) == S_OK, "create GAC partial ref");
            if (gac_ref) {
                /* Use a fresh ctx without APPBASE so resolution must come from GAC */
                IAppCtxFull *gctx = NULL;
                CHECK(pCreateCtx(NULL, &gctx) == S_OK && gctx != NULL, "CreateApplicationContext GAC");
                if (gctx) {
                    post = NULL;
                    HRESULT hr1 = pPreBind(gctx, gac_ref, NULL, &post, NULL);
                    CHECK(hr1 == S_OK && post != NULL, "PreBindAssembly GAC hr=0x%08lx", (unsigned long)hr1);
                    if (post) {
                        WCHAR disp[256] = { 0 };
                        DWORD cch = 256;
                        CHECK(IAssemblyName_GetDisplayName(post, disp, &cch, ASM_DISPLAYF_FULL) == S_OK, "GetDisplayName GAC");
                        CHECK(wcsstr(disp, L"TitaniaGac1433") != NULL && wcsstr(disp, L"Version=4.1.0.0") != NULL,
                              "GAC display name: %ls", disp);
                        IAssemblyName_Release(post);
                    }
                    post = NULL;
                    HRESULT hr2 = pPreBindEx(gctx, gac_ref, NULL, L"v2.0.50727", &post, NULL);
                    CHECK(hr2 == S_OK && post != NULL, "PreBindAssemblyEx v2 legacy hr=0x%08lx", (unsigned long)hr2);
                    if (post) {
                        DWORD hi = 0, lo = 0;
                        CHECK(IAssemblyName_GetVersion(post, &hi, &lo) == S_OK && hi == (2u << 16) && lo == 0,
                              "v2.0.50727 selects legacy GAC hi=0x%lx lo=0x%lx", (unsigned long)hi, (unsigned long)lo);
                        IAssemblyName_Release(post);
                    }
                    post = NULL;
                    HRESULT hr3 = pPreBindEx(gctx, gac_ref, NULL, L"v10.0.0", &post, NULL);
                    CHECK(hr3 == S_OK && post != NULL, "PreBindAssemblyEx v10.0 non-legacy hr=0x%08lx", (unsigned long)hr3);
                    if (post) {
                        DWORD hi = 0, lo = 0;
                        CHECK(IAssemblyName_GetVersion(post, &hi, &lo) == S_OK && hi == ((4u << 16) | 1u) && lo == 0,
                              "v10.0.0 must NOT be treated as legacy v1 hi=0x%lx lo=0x%lx", (unsigned long)hi, (unsigned long)lo);
                        IAssemblyName_Release(post);
                    }
                    gctx->lpVtbl->Release(gctx);
                }
                IAssemblyName_Release(gac_ref);
            }
            ULONG udisp = 0;
            IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaGac1433, Version=4.1.0.0", NULL, &udisp);
            IAssemblyCache_UninstallAssembly(cache, 0, L"TitaniaGac1433, Version=2.0.0.0", NULL, &udisp);
        }
        IAssemblyCache_Release(cache);
    }

    DeleteFileW(priv_path);
    DeleteFileW(gac_src);
    DeleteFileW(gac_v2_src);
    IAssemblyName_Release(empty_nm);
    IAssemblyName_Release(nm);
    ctx->lpVtbl->Release(ctx);
    FreeLibrary(hf);
}

typedef struct {
    int count;
    int stop_after;
    int seen_alpha;
    int seen_beta;
    DWORD alpha_extra;
    DWORD beta_extra;
} StEnumCtx;

static BOOL WINAPI st_enum_cb(void *tbl, DWORD id, const WCHAR *str, void *extra, DWORD extra_sz, LPARAM lp)
{
    (void)tbl; (void)id;
    StEnumCtx *c = (StEnumCtx *)(intptr_t)lp;
    c->count++;
    if (str && wcscmp(str, L"Alpha1433") == 0 && extra && extra_sz == sizeof(DWORD)) {
        c->seen_alpha = 1;
        c->alpha_extra = *(const DWORD *)extra;
    } else if (str && wcscmp(str, L"beta1433") == 0 && extra && extra_sz == sizeof(DWORD)) {
        c->seen_beta = 1;
        c->beta_extra = *(const DWORD *)extra;
    }
    if (c->stop_after > 0 && c->count >= c->stop_after) return FALSE;
    return TRUE;
}

static void test_updspapi_new_exports(void *noaccess, const WCHAR *tmpdir)
{
    HMODULE u = LoadLibraryA("updspapi.dll");
    CHECK(u != NULL, "LoadLibrary(updspapi.dll)");
    if (!u) return;

    typedef HINF  (WINAPI *pOpenW_t)(PCWSTR, PCWSTR, DWORD, PUINT);
    typedef void  (WINAPI *pClose_t)(HINF);
    typedef BOOL  (WINAPI *pFindW_t)(HINF, PCWSTR, PCWSTR, PINFCONTEXT);
    typedef BOOL  (WINAPI *pGetStrW_t)(PINFCONTEXT, DWORD, PWSTR, DWORD, PDWORD);
    typedef DWORD (WINAPI *pSetDynW_t)(HINF, LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *pSetDynExA_t)(HINF, LPCSTR, LPCSTR, DWORD);
    typedef DWORD (WINAPI *pSetDynExW_t)(HINF, LPCWSTR, LPCWSTR, DWORD);
    typedef void *(WINAPI *pStInitEx_t)(DWORD, DWORD);
    typedef void  (WINAPI *pStDestroy_t)(void *);
    typedef DWORD (WINAPI *pStAddEx_t)(void *, LPCWSTR, DWORD, const void *, DWORD);
    typedef BOOL  (WINAPI *pStEnum_t)(void *, void *, DWORD, BOOL (WINAPI *)(void *, DWORD, const WCHAR *, void *, DWORD, LPARAM), LPARAM);

    pOpenW_t     pOpenW     = (pOpenW_t)(void *)GetProcAddress(u, "UpdSpOpenInfFileW");
    pClose_t     pClose     = (pClose_t)(void *)GetProcAddress(u, "UpdSpCloseInfFile");
    pFindW_t     pFindW     = (pFindW_t)(void *)GetProcAddress(u, "UpdSpFindFirstLineW");
    pGetStrW_t   pGetStrW   = (pGetStrW_t)(void *)GetProcAddress(u, "UpdSpGetStringFieldW");
    pSetDynW_t   pSetDynW   = (pSetDynW_t)(void *)GetProcAddress(u, "UpdSpSetDynamicStringW");
    pSetDynExA_t pSetDynExA = (pSetDynExA_t)(void *)GetProcAddress(u, "UpdSpSetDynamicStringExA");
    pSetDynExW_t pSetDynExW = (pSetDynExW_t)(void *)GetProcAddress(u, "UpdSpSetDynamicStringExW");
    pStInitEx_t  pStInitEx  = (pStInitEx_t)(void *)GetProcAddress(u, "UpdSpStringTableInitializeEx");
    pStDestroy_t pStDestroy = (pStDestroy_t)(void *)GetProcAddress(u, "UpdSpStringTableDestroy");
    pStAddEx_t   pStAddEx   = (pStAddEx_t)(void *)GetProcAddress(u, "UpdSpStringTableAddStringEx");
    pStEnum_t    pStEnum    = (pStEnum_t)(void *)GetProcAddress(u, "UpdSpStringTableEnum");

    CHECK(pSetDynW && pSetDynExA && pSetDynExW && pStEnum, "4 new updspapi exports resolved");
    if (!pOpenW || !pClose || !pFindW || !pGetStrW || !pSetDynW || !pSetDynExA || !pSetDynExW ||
        !pStInitEx || !pStDestroy || !pStAddEx || !pStEnum) { FreeLibrary(u); return; }

    /* Error cases for UpdSpSetDynamicString* */
    SetLastError(0);
    CHECK(pSetDynW(INVALID_HANDLE_VALUE, L"K", L"V") == 0 && GetLastError() == ERROR_INVALID_HANDLE, "SetDynW bad handle");
    SetLastError(0);
    CHECK(pSetDynExA(NULL, "K", "V", 0) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "SetDynExA NULL handle");
    SetLastError(0);
    CHECK(pSetDynExW(INVALID_HANDLE_VALUE, L"K", L"V", 0) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "SetDynExW bad handle");

    WCHAR inf_path[MAX_PATH];
    swprintf(inf_path, MAX_PATH, L"%ls\\upd1433.inf", tmpdir);
    static const char kInfBody[] =
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
        "[Data]\r\nW=%KeyW%\r\nExA=%KeyExA%\r\nExW=%KeyExW%\r\n";
    HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create upd1433.inf");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, kInfBody, (DWORD)(sizeof(kInfBody) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    HINF hi = pOpenW(inf_path, NULL, INF_STYLE_WIN4, NULL);
    CHECK(hi != INVALID_HANDLE_VALUE, "UpdSpOpenInfFileW");
    if (hi != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        CHECK(pSetDynW(hi, NULL, L"V") == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SetDynW NULL key");
        SetLastError(0);
        CHECK(pSetDynW(hi, L"", L"V") == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SetDynW empty key");
        SetLastError(0);
        CHECK(pSetDynW(hi, L"KeyW", (LPCWSTR)noaccess) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SetDynW noaccess val");
        SetLastError(0);
        CHECK(pSetDynExA(hi, "KeyExA", (LPCSTR)noaccess, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SetDynExA noaccess val");

        /* Real round-trip with Unicode and Ex variants */
        static const WCHAR kValW[]   = { 'W', 'i', 'd', 'e', '_', 0x00E9, 0 };
        static const WCHAR kValExW[] = { 'E', 'x', 'W', '_', 0x03A9, 0 };
        CHECK(pSetDynW(hi, L"KeyW", kValW) == 1, "UpdSpSetDynamicStringW");
        CHECK(pSetDynExA(hi, "KeyExA", "AnsiExVal1433", 0) == 1, "UpdSpSetDynamicStringExA");
        CHECK(pSetDynExW(hi, L"KeyExW", kValExW, 0) == 1, "UpdSpSetDynamicStringExW");

        INFCONTEXT ic;
        WCHAR buf[64];
        CHECK(pFindW(hi, L"Data", L"W", &ic) && pGetStrW(&ic, 1, buf, 64, NULL) && wcscmp(buf, kValW) == 0, "expand KeyW");
        CHECK(pFindW(hi, L"Data", L"ExA", &ic) && pGetStrW(&ic, 1, buf, 64, NULL) && wcscmp(buf, L"AnsiExVal1433") == 0, "expand KeyExA");
        CHECK(pFindW(hi, L"Data", L"ExW", &ic) && pGetStrW(&ic, 1, buf, 64, NULL) && wcscmp(buf, kValExW) == 0, "expand KeyExW");

        /* NULL val clears to empty string */
        CHECK(pSetDynExW(hi, L"KeyExW", NULL, 0) == 1, "UpdSpSetDynamicStringExW NULL val");
        CHECK(pFindW(hi, L"Data", L"ExW", &ic) && pGetStrW(&ic, 1, buf, 64, NULL) && buf[0] == 0, "KeyExW cleared");

        pClose(hi);
    }
    DeleteFileW(inf_path);

    /* UpdSpStringTableEnum */
    CHECK(!pStEnum(NULL, NULL, 0, st_enum_cb, 0), "UpdSpStringTableEnum NULL tbl");
    void *st = pStInitEx(sizeof(DWORD), 0);
    CHECK(st != NULL, "UpdSpStringTableInitializeEx");
    if (st) {
        CHECK(!pStEnum(st, NULL, 0, NULL, 0), "UpdSpStringTableEnum NULL cb");
        CHECK(!pStEnum(st, noaccess, sizeof(DWORD), st_enum_cb, 0), "UpdSpStringTableEnum noaccess extra");

        DWORD ex1 = 0x11223344u, ex2 = 0x55667788u;
        CHECK(pStAddEx(st, L"Alpha1433", 1 /* ST_CASE_SENSITIVE */, &ex1, sizeof(ex1)) != (DWORD)-1, "add Alpha1433");
        CHECK(pStAddEx(st, L"Beta1433", 0 /* case-insensitive -> lowercased */, &ex2, sizeof(ex2)) != (DWORD)-1, "add Beta1433");

        DWORD extra_buf = 0;
        StEnumCtx ec;
        memset(&ec, 0, sizeof(ec));
        CHECK(pStEnum(st, &extra_buf, sizeof(extra_buf), st_enum_cb, (LPARAM)(intptr_t)&ec) == TRUE, "UpdSpStringTableEnum full");
        CHECK(ec.count == 2 && ec.seen_alpha && ec.seen_beta && ec.alpha_extra == ex1 && ec.beta_extra == ex2,
              "enum saw both entries with extra data (cnt=%d)", ec.count);

        memset(&ec, 0, sizeof(ec));
        ec.stop_after = 1;
        CHECK(pStEnum(st, &extra_buf, sizeof(extra_buf), st_enum_cb, (LPARAM)(intptr_t)&ec) == TRUE && ec.count == 1,
              "UpdSpStringTableEnum early stop");

        pStDestroy(st);
    }
    FreeLibrary(u);
}

static void test_win11_oracle_invariants(void)
{
    /* Verify the 10 oracle-verified Win11 10.0.26100 items remain untouched */
    HMODULE hglu = LoadLibraryA("glu32.dll");
    CHECK(hglu && GetProcAddress(hglu, "gluCheckExtension") == NULL, "glu32!gluCheckExtension absent on Win11");
    if (hglu) FreeLibrary(hglu);

    BOOL (WINAPI *pVcio)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "VerifyConsoleIoHandle");
    if (pVcio) {
        SetLastError(0x12345678u);
        CHECK(pVcio(GetStdHandle(STD_OUTPUT_HANDLE)) == FALSE && GetLastError() == 0x12345678u,
              "VerifyConsoleIoHandle Win11 ConDrv FALSE");
    }

    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    if (hdwm) {
        HRESULT (WINAPI *pGxf)(UINT, void *) = (HRESULT (WINAPI *)(UINT, void *))(void *)GetProcAddress(hdwm, "DwmGetGraphicsStreamTransformHint");
        double mat[6] = { 0 };
        CHECK(pGxf && pGxf(0, mat) == (HRESULT)0x80263001u, "DwmGetGraphicsStreamTransformHint Win11");
        FreeLibrary(hdwm);
    }

    HMODULE hurl = LoadLibraryA("urlmon.dll");
    if (hurl) {
        HRESULT (WINAPI *pPf)(LPCWSTR, DWORD *, DWORD) = (HRESULT (WINAPI *)(LPCWSTR, DWORD *, DWORD))(void *)GetProcAddress(hurl, "CoInternetGetProtocolFlags");
        DWORD fl = 0xCAFEBABEu;
        CHECK(pPf && pPf(L"https://example.com", &fl, 0) == E_NOTIMPL && fl == 0xCAFEBABEu, "CoInternetGetProtocolFlags Win11");
        FreeLibrary(hurl);
    }

    HMODULE hwi = LoadLibraryA("wininet.dll");
    if (hwi) {
        BOOL  (WINAPI *pFort)(DWORD *, DWORD_PTR) = (BOOL (WINAPI *)(DWORD *, DWORD_PTR))(void *)GetProcAddress(hwi, "InternetQueryFortezzaStatus");
        DWORD (WINAPI *pX509)(const BYTE *, DWORD, char *, DWORD *) = (DWORD (WINAPI *)(const BYTE *, DWORD, char *, DWORD *))(void *)GetProcAddress(hwi, "ParseX509EncodedCertificateForListBoxEntry");
        DWORD st = 0xBEEF1433u, olen = 0;
        CHECK(pFort && !pFort(&st, 0) && st == 0xBEEF1433u && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "InternetQueryFortezzaStatus Win11");
        CHECK(pX509 && pX509(NULL, 0, NULL, &olen) == ERROR_CALL_NOT_IMPLEMENTED, "ParseX509EncodedCertificateForListBoxEntry Win11");
        FreeLibrary(hwi);
    }

    HMODULE hfr = LoadLibraryA("faultrep.dll");
    if (hfr) {
        BOOL (WINAPI *pMdA)(DWORD, LPCSTR, void *) = (BOOL (WINAPI *)(DWORD, LPCSTR, void *))(void *)GetProcAddress(hfr, "CreateMinidumpA");
        BOOL (WINAPI *pMdW)(DWORD, LPCWSTR, void *) = (BOOL (WINAPI *)(DWORD, LPCWSTR, void *))(void *)GetProcAddress(hfr, "CreateMinidumpW");
        CHECK(pMdA && pMdW && pMdA(0, NULL, NULL) == TRUE && pMdW(0, NULL, NULL) == TRUE, "CreateMinidumpA/W Win11");
        FreeLibrary(hfr);
    }

    HMODULE htw = LoadLibraryA("twinapi.appcore.dll");
    if (htw) {
        HRESULT (WINAPI *pShut)(DWORD) = (HRESULT (WINAPI *)(DWORD))(void *)GetProcAddress(htw, "ValidateSystemShutdown");
        LONG    (WINAPI *pPsm)(HANDLE, LPCWSTR, BOOLEAN *) = (LONG (WINAPI *)(HANDLE, LPCWSTR, BOOLEAN *))(void *)GetProcAddress(htw, "PsmIsProcessInApplication");
        BOOLEAN ina = 0x5Au;
        CHECK(pShut && pShut(0) == S_OK, "ValidateSystemShutdown Win11");
        CHECK(pPsm && pPsm(GetCurrentProcess(), L"App", &ina) == (LONG)0xFFFFFF00u && ina == 0x5Au, "PsmIsProcessInApplication Win11");
        FreeLibrary(htw);
    }
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    WCHAR tmp_root[MAX_PATH], tmpdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_root);
    swprintf(tmpdir, MAX_PATH, L"%ls\\tt_p1p2_1433_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmpdir, NULL);

    test_fusion_prebind(noaccess, tmpdir);
    test_updspapi_new_exports(noaccess, tmpdir);
    test_win11_oracle_invariants();

    RemoveDirectoryW(tmpdir);
    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);

    printf("test_p1p2_misc_1433: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("TEST_P1P2_MISC_1433 OK");
    return g_fail ? 1 : 0;
}
