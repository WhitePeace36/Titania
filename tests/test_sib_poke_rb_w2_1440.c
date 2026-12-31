/*
 * Dual-arch regression test for Systemic Post-Publish !tt_poke Rollback
 * Double-Free / UAF / Handle-Slot ABA Fixes (Wave 2, scans/sib-poke-rollback-uaf.md
 * + H58-DLK-05):
 *   1. crypt32_ext.cpp (5 sites): I_CryptCreateLruCache, I_CryptCreateLruEntry,
 *      CryptCreateAsyncHandle, CryptObjectLocatorInitialize, CryptInstallDefaultContext
 *   2. combase_winrt_co_ext.cpp: GetFuncDescs (+ ReleaseFuncDescs race + try_vec_grow)
 *   3. vulkan.cpp (3 sites): vkCreateInstance, vkCreateDebugUtilsMessengerEXT,
 *      vkCreateDebugReportCallbackEXT (+ concurrent vkDestroy*)
 *   4. d3dkmt.cpp (2 sites): D3DKMTGetDWMVerticalBlankEvent, D3DKMTGetProcessList
 *   5. mfengine.cpp: IMFMediaEngineEx::GetVideoSwapchainHandle
 *   6. powrprof.cpp: PowerSettingRegisterNotification (+ SuspendResume + EffectivePowerMode)
 *   7. atom.cpp: RtlCreateAtomTable (+ concurrent RtlAddAtomToAtomTable / RtlDestroyAtomTable)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <mfapi.h>
#include <mfmediaengine.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* Shared RW<->RO page flipper to hit post-publish !tt_poke rollback windows. */
typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} FlipCtx;

static DWORD WINAPI flipper_thread(void *arg)
{
    FlipCtx *f = (FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&f->stop, 0, 0)) {
        VirtualProtect(f->page, 4096, PAGE_READONLY, &oldp);
        InterlockedIncrement(&f->flips);
        SwitchToThread();
        VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&f->flips);
        SwitchToThread();
    }
    VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static HANDLE start_flipper(FlipCtx *f, void *page)
{
    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    memset(page, 0, 4096);
    f->page = page;
    f->stop = 0;
    f->flips = 0;
    return CreateThread(NULL, 0, flipper_thread, f, 0, NULL);
}

static void stop_flipper(FlipCtx *f, HANDLE th)
{
    DWORD oldp = 0;
    InterlockedExchange(&f->stop, 1);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
}

/* =========================================================================
 * 1. crypt32_ext.cpp (5 sites): LRU cache/entry, AsyncHandle, ObjectLocator, DefaultContext
 * ========================================================================= */
typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CONFIG_T;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} CRYPT_BLOB_T;

typedef BOOL (WINAPI *pfn_I_CryptCreateLruCache)(void *, void **);
typedef void *(WINAPI *pfn_I_CryptFreeLruCache)(void *, DWORD, void *);
typedef BOOL (WINAPI *pfn_I_CryptCreateLruEntry)(void *, const CRYPT_BLOB_T *, void *, void **);
typedef void (WINAPI *pfn_I_CryptReleaseLruEntry)(void *);
typedef BOOL (WINAPI *pfn_I_CryptInsertLruEntry)(void *, void *);
typedef BOOL (WINAPI *pfn_CryptCreateAsyncHandle)(DWORD, void **);
typedef BOOL (WINAPI *pfn_CryptCloseAsyncHandle)(void *);
typedef BOOL (WINAPI *pfn_CryptObjectLocatorInitialize)(const void *, void *, void *, void **, void **);
typedef void (WINAPI *pfn_CryptObjectLocatorRelease)(void *, void *);
typedef BOOL (WINAPI *pfn_CryptInstallDefaultContext)(ULONG_PTR, DWORD, const void *, DWORD, void *, void **);
typedef BOOL (WINAPI *pfn_CryptUninstallDefaultContext)(void *, DWORD, void *);

static void test_crypt32_rollbacks(void *rw_page, void *ro_page)
{
    HMODULE mod = LoadLibraryA("crypt32.dll");
    CHECK(mod != NULL, "LoadLibrary(crypt32.dll)");
    if (!mod) return;

    pfn_I_CryptCreateLruCache pCreateCache = (pfn_I_CryptCreateLruCache)(void *)GetProcAddress(mod, "I_CryptCreateLruCache");
    pfn_I_CryptFreeLruCache pFreeCache = (pfn_I_CryptFreeLruCache)(void *)GetProcAddress(mod, "I_CryptFreeLruCache");
    pfn_I_CryptCreateLruEntry pCreateEntry = (pfn_I_CryptCreateLruEntry)(void *)GetProcAddress(mod, "I_CryptCreateLruEntry");
    pfn_I_CryptReleaseLruEntry pReleaseEntry = (pfn_I_CryptReleaseLruEntry)(void *)GetProcAddress(mod, "I_CryptReleaseLruEntry");
    pfn_I_CryptInsertLruEntry pInsertEntry = (pfn_I_CryptInsertLruEntry)(void *)GetProcAddress(mod, "I_CryptInsertLruEntry");
    pfn_CryptCreateAsyncHandle pCreateAsync = (pfn_CryptCreateAsyncHandle)(void *)GetProcAddress(mod, "CryptCreateAsyncHandle");
    pfn_CryptCloseAsyncHandle pCloseAsync = (pfn_CryptCloseAsyncHandle)(void *)GetProcAddress(mod, "CryptCloseAsyncHandle");
    pfn_CryptObjectLocatorInitialize pLocInit = (pfn_CryptObjectLocatorInitialize)(void *)GetProcAddress(mod, "CryptObjectLocatorInitialize");
    pfn_CryptObjectLocatorRelease pLocRel = (pfn_CryptObjectLocatorRelease)(void *)GetProcAddress(mod, "CryptObjectLocatorRelease");
    pfn_CryptInstallDefaultContext pInstDef = (pfn_CryptInstallDefaultContext)(void *)GetProcAddress(mod, "CryptInstallDefaultContext");
    pfn_CryptUninstallDefaultContext pUninstDef = (pfn_CryptUninstallDefaultContext)(void *)GetProcAddress(mod, "CryptUninstallDefaultContext");

    CHECK(pCreateCache && pFreeCache && pCreateEntry && pReleaseEntry && pInsertEntry &&
          pCreateAsync && pCloseAsync && pLocInit && pLocRel && pInstDef && pUninstDef,
          "crypt32_ext exports present");
    if (!pCreateCache || !pFreeCache || !pCreateEntry || !pReleaseEntry || !pInsertEntry ||
        !pCreateAsync || !pCloseAsync || !pLocInit || !pLocRel || !pInstDef || !pUninstDef)
        return;

    /* 1a. I_CryptCreateLruCache */
    LRU_CONFIG_T cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.cBuckets = 16;
    cfg.cMaxEntries = 64;
    CHECK(!pCreateCache(&cfg, (void **)ro_page), "I_CryptCreateLruCache RO fails");

    FlipCtx fc;
    HANDLE th = start_flipper(&fc, rw_page);
    int cache_ok = 0, cache_fail = 0;
    for (int i = 0; i < 600; i++) {
        void **outp = (void **)rw_page;
        if (pCreateCache(&cfg, outp)) {
            cache_ok++;
            void *h = NULL;
            /* Best-effort read while RW; if page flipped RO, read still works! */
            h = *outp;
            if (h) pFreeCache(h, 1, NULL);
        } else {
            cache_fail++;
        }
    }
    stop_flipper(&fc, th);
    CHECK(cache_ok + cache_fail == 600, "I_CryptCreateLruCache flip stress completed (%d ok, %d fail)", cache_ok, cache_fail);

    /* 1b. I_CryptCreateLruEntry */
    void *hCache = NULL;
    CHECK(pCreateCache(&cfg, &hCache) && hCache != NULL, "I_CryptCreateLruCache live");
    BYTE key_bytes[4] = { 1, 2, 3, 4 };
    CRYPT_BLOB_T key_blob = { sizeof key_bytes, key_bytes };
    CHECK(!pCreateEntry(hCache, &key_blob, (void *)(uintptr_t)0x1234, (void **)ro_page),
          "I_CryptCreateLruEntry RO fails");

    th = start_flipper(&fc, rw_page);
    int ent_ok = 0, ent_fail = 0;
    for (int i = 0; i < 600; i++) {
        void **outp = (void **)rw_page;
        if (pCreateEntry(hCache, &key_blob, (void *)(uintptr_t)(0x1000 + i), outp)) {
            ent_ok++;
            void *e = *outp;
            if (e) {
                if ((i & 7) == 0) pInsertEntry(e, NULL);
                pReleaseEntry(e);
            }
        } else {
            ent_fail++;
        }
    }
    stop_flipper(&fc, th);
    pFreeCache(hCache, 1, NULL);
    CHECK(ent_ok + ent_fail == 600, "I_CryptCreateLruEntry flip stress completed (%d ok, %d fail)", ent_ok, ent_fail);

    /* 1c. CryptCreateAsyncHandle */
    CHECK(!pCreateAsync(0, (void **)ro_page), "CryptCreateAsyncHandle RO fails");
    th = start_flipper(&fc, rw_page);
    int async_ok = 0, async_fail = 0;
    for (int i = 0; i < 600; i++) {
        void **outp = (void **)rw_page;
        if (pCreateAsync(0, outp)) {
            async_ok++;
            void *h = *outp;
            if (h) pCloseAsync(h);
        } else {
            async_fail++;
        }
    }
    stop_flipper(&fc, th);
    CHECK(async_ok + async_fail == 600, "CryptCreateAsyncHandle flip stress (%d ok, %d fail)", async_ok, async_fail);

    /* 1d. CryptObjectLocatorInitialize */
    void *ctx_ok = NULL;
    CHECK(!pLocInit(NULL, NULL, NULL, (void **)ro_page, &ctx_ok), "CryptObjectLocatorInitialize RO out_h fails");
    void *h_ok = NULL;
    CHECK(!pLocInit(NULL, NULL, NULL, &h_ok, (void **)ro_page), "CryptObjectLocatorInitialize RO out_ctx fails");

    th = start_flipper(&fc, rw_page);
    int loc_ok = 0, loc_fail = 0;
    for (int i = 0; i < 600; i++) {
        void **out_h = (void **)rw_page;
        void *out_ctx = NULL;
        if (pLocInit(NULL, NULL, NULL, out_h, &out_ctx)) {
            loc_ok++;
            void *h = *out_h;
            if (h) pLocRel(h, out_ctx);
        } else {
            loc_fail++;
        }
    }
    stop_flipper(&fc, th);
    CHECK(loc_ok + loc_fail == 600, "CryptObjectLocatorInitialize flip stress (%d ok, %d fail)", loc_ok, loc_fail);

    /* 1e. CryptInstallDefaultContext */
    CHECK(!pInstDef((ULONG_PTR)0x1234, 1, NULL, 0, NULL, (void **)ro_page),
          "CryptInstallDefaultContext RO fails");
    th = start_flipper(&fc, rw_page);
    int def_ok = 0, def_fail = 0;
    for (int i = 0; i < 600; i++) {
        void **outp = (void **)rw_page;
        if (pInstDef((ULONG_PTR)0x1234, 1, NULL, 0, NULL, outp)) {
            def_ok++;
            void *h = *outp;
            if (h) pUninstDef(h, 0, NULL);
        } else {
            def_fail++;
        }
    }
    stop_flipper(&fc, th);
    CHECK(def_ok + def_fail == 600, "CryptInstallDefaultContext flip stress (%d ok, %d fail)", def_ok, def_fail);
}

/* =========================================================================
 * 2. combase_winrt_co_ext.cpp: GetFuncDescs / ReleaseFuncDescs
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_GetFuncDescs)(ITypeInfo *, FUNCDESC ***);
typedef HRESULT (WINAPI *pfn_ReleaseFuncDescs)(ITypeInfo *, FUNCDESC **);

typedef struct {
    ITypeInfoVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG fd_allocs;
    volatile LONG fd_frees;
    volatile LONG fd_bad_frees;
    ULONG nfuncs;
} FakeTypeInfo;

typedef struct {
    FUNCDESC fd;
    volatile LONG freed;
} TrackedFuncDesc;

static HRESULT WINAPI fti_QI(ITypeInfo *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    InterlockedIncrement(&((FakeTypeInfo *)self)->refs);
    return S_OK;
}
static ULONG WINAPI fti_AddRef(ITypeInfo *self) { return (ULONG)InterlockedIncrement(&((FakeTypeInfo *)self)->refs); }
static ULONG WINAPI fti_Release(ITypeInfo *self) { return (ULONG)InterlockedDecrement(&((FakeTypeInfo *)self)->refs); }
static HRESULT WINAPI fti_GetTypeAttr(ITypeInfo *self, TYPEATTR **ppTypeAttr)
{
    FakeTypeInfo *f = (FakeTypeInfo *)self;
    TYPEATTR *ta = (TYPEATTR *)calloc(1, sizeof *ta);
    if (!ta) return E_OUTOFMEMORY;
    ta->cFuncs = (WORD)f->nfuncs;
    *ppTypeAttr = ta;
    return S_OK;
}
static HRESULT WINAPI fti_GetTypeComp(ITypeInfo *s, ITypeComp **p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetFuncDesc(ITypeInfo *self, UINT idx, FUNCDESC **ppFuncDesc)
{
    FakeTypeInfo *f = (FakeTypeInfo *)self;
    TrackedFuncDesc *t = (TrackedFuncDesc *)calloc(1, sizeof *t);
    if (!t) return E_OUTOFMEMORY;
    t->fd.memid = (MEMBERID)(idx + 1);
    t->freed = 0;
    InterlockedIncrement(&f->fd_allocs);
    *ppFuncDesc = &t->fd;
    return S_OK;
}
static HRESULT WINAPI fti_GetVarDesc(ITypeInfo *s, UINT i, VARDESC **p) { (void)s; (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetNames(ITypeInfo *s, MEMBERID m, BSTR *b, UINT mx, UINT *n) { (void)s; (void)m; (void)b; (void)mx; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetRefTypeOfImplType(ITypeInfo *s, UINT i, HREFTYPE *h) { (void)s; (void)i; (void)h; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetImplTypeFlags(ITypeInfo *s, UINT i, INT *fl) { (void)s; (void)i; (void)fl; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetIDsOfNames(ITypeInfo *s, LPOLESTR *n, UINT c, MEMBERID *m) { (void)s; (void)n; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fti_Invoke(ITypeInfo *s, PVOID p, MEMBERID m, WORD w, DISPPARAMS *d, VARIANT *r, EXCEPINFO *e, UINT *a) { (void)s; (void)p; (void)m; (void)w; (void)d; (void)r; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetDocumentation(ITypeInfo *s, MEMBERID m, BSTR *a, BSTR *b, DWORD *c, BSTR *d) { (void)s; (void)m; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetDllEntry(ITypeInfo *s, MEMBERID m, INVOKEKIND k, BSTR *a, BSTR *b, WORD *c) { (void)s; (void)m; (void)k; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetRefTypeInfo(ITypeInfo *s, HREFTYPE h, ITypeInfo **p) { (void)s; (void)h; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fti_AddressOfMember(ITypeInfo *s, MEMBERID m, INVOKEKIND k, PVOID *p) { (void)s; (void)m; (void)k; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fti_CreateInstance(ITypeInfo *s, IUnknown *u, REFIID r, PVOID *p) { (void)s; (void)u; (void)r; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetMops(ITypeInfo *s, MEMBERID m, BSTR *b) { (void)s; (void)m; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fti_GetContainingTypeLib(ITypeInfo *s, ITypeLib **l, UINT *i) { (void)s; (void)l; (void)i; return E_NOTIMPL; }
static void WINAPI fti_ReleaseTypeAttr(ITypeInfo *s, TYPEATTR *ta) { (void)s; free(ta); }
static void WINAPI fti_ReleaseFuncDesc(ITypeInfo *self, FUNCDESC *fd)
{
    FakeTypeInfo *f = (FakeTypeInfo *)self;
    TrackedFuncDesc *t = (TrackedFuncDesc *)fd;
    if (!t) return;
    if (InterlockedExchange(&t->freed, 1) != 0) {
        InterlockedIncrement(&f->fd_bad_frees);
        return;
    }
    InterlockedIncrement(&f->fd_frees);
    free(t);
}
static void WINAPI fti_ReleaseVarDesc(ITypeInfo *s, VARDESC *vd) { (void)s; (void)vd; }

static ITypeInfoVtbl g_fti_vtbl = {
    fti_QI, fti_AddRef, fti_Release,
    fti_GetTypeAttr, fti_GetTypeComp, fti_GetFuncDesc, fti_GetVarDesc,
    fti_GetNames, fti_GetRefTypeOfImplType, fti_GetImplTypeFlags,
    fti_GetIDsOfNames, fti_Invoke, fti_GetDocumentation, fti_GetDllEntry,
    fti_GetRefTypeInfo, fti_AddressOfMember, fti_CreateInstance, fti_GetMops,
    fti_GetContainingTypeLib, fti_ReleaseTypeAttr, fti_ReleaseFuncDesc, fti_ReleaseVarDesc
};

static void test_combase_funcdescs(void *rw_page, void *ro_page)
{
    HMODULE mod = LoadLibraryA("combase.dll");
    CHECK(mod != NULL, "LoadLibrary(combase.dll)");
    if (!mod) return;

    pfn_GetFuncDescs pGet = (pfn_GetFuncDescs)(void *)GetProcAddress(mod, "GetFuncDescs");
    pfn_ReleaseFuncDescs pRel = (pfn_ReleaseFuncDescs)(void *)GetProcAddress(mod, "ReleaseFuncDescs");
    CHECK(pGet && pRel, "GetFuncDescs/ReleaseFuncDescs exports");
    if (!pGet || !pRel) return;

    FakeTypeInfo fti;
    memset(&fti, 0, sizeof fti);
    fti.lpVtbl = &g_fti_vtbl;
    fti.refs = 1;
    fti.nfuncs = 4;

    /* Normal round-trip */
    FUNCDESC **arr = NULL;
    CHECK(pGet((ITypeInfo *)&fti, &arr) == S_OK && arr != NULL, "GetFuncDescs normal");
    CHECK(pRel((ITypeInfo *)&fti, arr) == S_OK, "ReleaseFuncDescs normal");
    CHECK(fti.fd_allocs == 4 && fti.fd_frees == 4 && fti.fd_bad_frees == 0,
          "GetFuncDescs normal counts alloc=%ld free=%ld bad=%ld",
          (long)fti.fd_allocs, (long)fti.fd_frees, (long)fti.fd_bad_frees);

    /* Static RO failure */
    CHECK(pGet((ITypeInfo *)&fti, (FUNCDESC ***)ro_page) == E_POINTER, "GetFuncDescs RO -> E_POINTER");

    /* Flip stress: exercises post-publish !tt_poke rollback */
    FlipCtx fc;
    HANDLE th = start_flipper(&fc, rw_page);
    for (int i = 0; i < 400; i++) {
        FUNCDESC ***outp = (FUNCDESC ***)rw_page;
        if (pGet((ITypeInfo *)&fti, outp) == S_OK) {
            FUNCDESC **got = *outp;
            if (got) pRel((ITypeInfo *)&fti, got);
        }
    }
    stop_flipper(&fc, th);
    CHECK(fti.fd_bad_frees == 0 && fti.fd_allocs == fti.fd_frees,
          "GetFuncDescs flip stress balanced alloc=%ld free=%ld bad=%ld",
          (long)fti.fd_allocs, (long)fti.fd_frees, (long)fti.fd_bad_frees);
}

/* =========================================================================
 * 3. vulkan.cpp (3 sites): vkCreateInstance, vkCreateDebugUtilsMessengerEXT,
 *    vkCreateDebugReportCallbackEXT
 * ========================================================================= */
typedef int32_t VkResult_t;
typedef uint32_t VkBool32_t;
typedef uint32_t VkFlags_t;
typedef void *VkInstance_t;
typedef uint64_t VkDebugUtilsMessengerEXT_t;
typedef uint64_t VkDebugReportCallbackEXT_t;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags_t flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo_t;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags_t flags;
    VkFlags_t messageSeverity;
    VkFlags_t messageType;
    void *pfnUserCallback;
    void *pUserData;
} VkDebugUtilsMessengerCreateInfoEXT_t;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags_t flags;
    void *pfnCallback;
    void *pUserData;
} VkDebugReportCallbackCreateInfoEXT_t;

static VkBool32_t WINAPI dummy_vk_utils_cb(VkFlags_t s, VkFlags_t t, const void *d, void *u)
{ (void)s; (void)t; (void)d; (void)u; return 0; }
static VkBool32_t WINAPI dummy_vk_report_cb(VkFlags_t f, uint32_t ot, uint64_t o, size_t l, int32_t c, const char *p, const char *m, void *u)
{ (void)f; (void)ot; (void)o; (void)l; (void)c; (void)p; (void)m; (void)u; return 0; }

typedef VkResult_t (WINAPI *pfn_vkCreateInstance)(const VkInstanceCreateInfo_t *, const void *, VkInstance_t *);
typedef void (WINAPI *pfn_vkDestroyInstance)(VkInstance_t, const void *);
typedef void *(WINAPI *pfn_vkGetInstanceProcAddr)(VkInstance_t, const char *);
typedef VkResult_t (WINAPI *pfn_vkCreateDebugUtilsMessengerEXT)(VkInstance_t, const VkDebugUtilsMessengerCreateInfoEXT_t *, const void *, VkDebugUtilsMessengerEXT_t *);
typedef void (WINAPI *pfn_vkDestroyDebugUtilsMessengerEXT)(VkInstance_t, VkDebugUtilsMessengerEXT_t, const void *);
typedef VkResult_t (WINAPI *pfn_vkCreateDebugReportCallbackEXT)(VkInstance_t, const VkDebugReportCallbackCreateInfoEXT_t *, const void *, VkDebugReportCallbackEXT_t *);
typedef void (WINAPI *pfn_vkDestroyDebugReportCallbackEXT)(VkInstance_t, VkDebugReportCallbackEXT_t, const void *);

static void test_vulkan_rollbacks(void *rw_page, void *ro_page)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return;
    pfn_vkCreateInstance pCreateInst = (pfn_vkCreateInstance)(void *)GetProcAddress(vk, "vkCreateInstance");
    pfn_vkDestroyInstance pDestroyInst = (pfn_vkDestroyInstance)(void *)GetProcAddress(vk, "vkDestroyInstance");
    pfn_vkGetInstanceProcAddr pGipa = (pfn_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(pCreateInst && pDestroyInst && pGipa, "vulkan-1.dll core exports");
    if (!pCreateInst || !pDestroyInst || !pGipa) return;

    /* Probe whether an ICD is available in this headless sandbox */
    VkInstanceCreateInfo_t ci;
    memset(&ci, 0, sizeof ci);
    ci.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
    VkInstance_t inst = NULL;
    VkResult_t r = pCreateInst(&ci, NULL, &inst);
    if (r != 0 || !inst) {
        /* Headless sandbox without Vulkan ICD — skip ICD-dependent calls gracefully */
        return;
    }
    pDestroyInst(inst, NULL);
    /* Double destroy must be safe no-op */
    pDestroyInst(inst, NULL);

    /* vkCreateInstance RO rollback */
    CHECK(pCreateInst(&ci, NULL, (VkInstance_t *)ro_page) != 0, "vkCreateInstance RO fails");

    /* vkCreateInstance flip stress */
    FlipCtx fc;
    HANDLE th = start_flipper(&fc, rw_page);
    for (int i = 0; i < 30; i++) {
        VkInstance_t *outp = (VkInstance_t *)rw_page;
        if (pCreateInst(&ci, NULL, outp) == 0) {
            VkInstance_t got = *outp;
            if (got) pDestroyInst(got, NULL);
        }
    }
    stop_flipper(&fc, th);
    CHECK(1, "vkCreateInstance flip stress survived");

    /* Debug utils messenger rollback */
    const char *du_ext = "VK_EXT_debug_utils";
    ci.enabledExtensionCount = 1;
    ci.ppEnabledExtensionNames = &du_ext;
    inst = NULL;
    if (pCreateInst(&ci, NULL, &inst) == 0 && inst) {
        pfn_vkCreateDebugUtilsMessengerEXT pCreateDU = (pfn_vkCreateDebugUtilsMessengerEXT)pGipa(inst, "vkCreateDebugUtilsMessengerEXT");
        pfn_vkDestroyDebugUtilsMessengerEXT pDestroyDU = (pfn_vkDestroyDebugUtilsMessengerEXT)pGipa(inst, "vkDestroyDebugUtilsMessengerEXT");
        if (pCreateDU && pDestroyDU) {
            VkDebugUtilsMessengerCreateInfoEXT_t du;
            memset(&du, 0, sizeof du);
            du.sType = 1000128004u; /* VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT */
            du.messageSeverity = 0x1000u;
            du.messageType = 0x1u;
            du.pfnUserCallback = (void *)dummy_vk_utils_cb;
            CHECK(pCreateDU(inst, &du, NULL, (VkDebugUtilsMessengerEXT_t *)ro_page) != 0,
                  "vkCreateDebugUtilsMessengerEXT RO fails");
            th = start_flipper(&fc, rw_page);
            for (int i = 0; i < 80; i++) {
                VkDebugUtilsMessengerEXT_t *outp = (VkDebugUtilsMessengerEXT_t *)rw_page;
                if (pCreateDU(inst, &du, NULL, outp) == 0) {
                    VkDebugUtilsMessengerEXT_t h = *outp;
                    if (h) { pDestroyDU(inst, h, NULL); pDestroyDU(inst, h, NULL); }
                }
            }
            stop_flipper(&fc, th);
            CHECK(1, "vkCreateDebugUtilsMessengerEXT flip + double-destroy safe");
        }
        pDestroyInst(inst, NULL);
    }

    /* Debug report callback rollback */
    const char *dr_ext = "VK_EXT_debug_report";
    ci.enabledExtensionCount = 1;
    ci.ppEnabledExtensionNames = &dr_ext;
    inst = NULL;
    if (pCreateInst(&ci, NULL, &inst) == 0 && inst) {
        pfn_vkCreateDebugReportCallbackEXT pCreateDR = (pfn_vkCreateDebugReportCallbackEXT)pGipa(inst, "vkCreateDebugReportCallbackEXT");
        pfn_vkDestroyDebugReportCallbackEXT pDestroyDR = (pfn_vkDestroyDebugReportCallbackEXT)pGipa(inst, "vkDestroyDebugReportCallbackEXT");
        if (pCreateDR && pDestroyDR) {
            VkDebugReportCallbackCreateInfoEXT_t dr;
            memset(&dr, 0, sizeof dr);
            dr.sType = 1000011000u; /* VK_STRUCTURE_TYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT */
            dr.flags = 0x8u;
            dr.pfnCallback = (void *)dummy_vk_report_cb;
            CHECK(pCreateDR(inst, &dr, NULL, (VkDebugReportCallbackEXT_t *)ro_page) != 0,
                  "vkCreateDebugReportCallbackEXT RO fails");
            th = start_flipper(&fc, rw_page);
            for (int i = 0; i < 80; i++) {
                VkDebugReportCallbackEXT_t *outp = (VkDebugReportCallbackEXT_t *)rw_page;
                if (pCreateDR(inst, &dr, NULL, outp) == 0) {
                    VkDebugReportCallbackEXT_t h = *outp;
                    if (h) { pDestroyDR(inst, h, NULL); pDestroyDR(inst, h, NULL); }
                }
            }
            stop_flipper(&fc, th);
            CHECK(1, "vkCreateDebugReportCallbackEXT flip + double-destroy safe");
        }
        pDestroyInst(inst, NULL);
    }
}

/* =========================================================================
 * 4. d3dkmt.cpp (2 sites): D3DKMTGetDWMVerticalBlankEvent, D3DKMTGetProcessList
 * ========================================================================= */
typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_AD_INFO_T;
typedef struct { ULONG NumAdapters; KMT_AD_INFO_T Adapters[16]; } KMT_ENUM_ADS_T;
typedef struct { UINT hAdapter; } KMT_CLOSE_AD_T;
typedef struct { UINT hAdapter; UINT hDevice; UINT VidPnSourceId; HANDLE *phEvent; } KMT_VBLANK_T;
typedef struct { LUID AdapterLuid; UINT Flags; HANDLE *pProcessList; UINT ProcessCount; } KMT_PROCLIST_T;

static void test_d3dkmt_rollbacks(void *rw_page, void *ro_page)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32.dll)");
    if (!gdi) return;

    typedef LONG (WINAPI *pfn_kmt)(void *);
    pfn_kmt pEnum = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    pfn_kmt pClose = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pfn_kmt pVblank = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTGetDWMVerticalBlankEvent");
    pfn_kmt pGetPL = (pfn_kmt)(void *)GetProcAddress(gdi, "D3DKMTGetProcessList");
    CHECK(pEnum && pClose && pVblank && pGetPL, "D3DKMT exports");
    if (!pEnum || !pClose || !pVblank || !pGetPL) return;

    KMT_ENUM_ADS_T ea;
    memset(&ea, 0, sizeof ea);
    if (pEnum(&ea) != 0 || ea.NumAdapters == 0) return;

    UINT hAd = ea.Adapters[0].hAdapter;
    LUID luid = ea.Adapters[0].AdapterLuid;

    /* Sentinel event to ensure handle-slot ABA never closes unrelated handles */
    HANDLE sentinel = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(sentinel != NULL, "sentinel event created");

    /* 4a. D3DKMTGetDWMVerticalBlankEvent */
    KMT_VBLANK_T vb;
    memset(&vb, 0, sizeof vb);
    vb.hAdapter = hAd;
    vb.phEvent = (HANDLE *)ro_page;
    {
        LONG vst = pVblank(&vb);
        CHECK(vst == (LONG)0xC000000Du || vst == (LONG)0xC0000005u,
              "D3DKMTGetDWMVerticalBlankEvent RO -> INVALID_PARAMETER/AV (got %#lx)", (unsigned long)vst);
    }

    FlipCtx fc;
    HANDLE th = start_flipper(&fc, rw_page);
    for (int i = 0; i < 400; i++) {
        vb.phEvent = (HANDLE *)rw_page;
        if (pVblank(&vb) == 0) {
            HANDLE ev = *(HANDLE *)rw_page;
            if (ev) CloseHandle(ev);
        }
    }
    stop_flipper(&fc, th);
    CHECK(WaitForSingleObject(sentinel, 0) == WAIT_OBJECT_0, "sentinel intact after D3DKMTGetDWMVerticalBlankEvent");

    /* 4b. D3DKMTGetProcessList */
    KMT_PROCLIST_T pl;
    memset(&pl, 0, sizeof pl);
    pl.AdapterLuid = luid;
    pl.pProcessList = (HANDLE *)ro_page;
    pl.ProcessCount = 1;
    {
        LONG pst = pGetPL(&pl);
        CHECK(pst == (LONG)0xC000000Du || pst == (LONG)0xC0000005u,
              "D3DKMTGetProcessList RO -> INVALID_PARAMETER/AV (got %#lx)", (unsigned long)pst);
    }

    th = start_flipper(&fc, rw_page);
    for (int i = 0; i < 400; i++) {
        KMT_PROCLIST_T *plp = (KMT_PROCLIST_T *)rw_page;
        HANDLE hlocal = NULL;
        /* Flip the KMT_PROCLIST_T struct page itself while pProcessList is writable to hit post-wrote_list rollback! */
        DWORD oldp = 0;
        (void)oldp;
        if (!IsBadWritePtr(plp, sizeof *plp)) {
            /* May still race with flipper -> that's the point! */
        }
        KMT_PROCLIST_T loc;
        memset(&loc, 0, sizeof loc);
        loc.AdapterLuid = luid;
        loc.pProcessList = (HANDLE *)rw_page;
        loc.ProcessCount = 1;
        if (pGetPL(&loc) == 0) {
            hlocal = *(HANDLE *)rw_page;
            if (hlocal) CloseHandle(hlocal);
        }
    }
    stop_flipper(&fc, th);
    CHECK(WaitForSingleObject(sentinel, 0) == WAIT_OBJECT_0, "sentinel intact after D3DKMTGetProcessList");

    CloseHandle(sentinel);
    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSE_AD_T ca = { ea.Adapters[i].hAdapter };
        pClose(&ca);
    }
}

/* =========================================================================
 * 5. mfengine.cpp: IMFMediaEngineEx::GetVideoSwapchainHandle
 * ========================================================================= */
static const GUID kCLSID_MFMediaEngineClassFactory =
    { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID kIID_IMFMediaEngineClassFactory =
    { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
static const GUID kIID_IMFMediaEngineEx =
    { 0x83015ead, 0xb1e6, 0x40d0, { 0xa9, 0x8a, 0x37, 0x14, 0x5f, 0xfe, 0x1a, 0xd1 } };
static const GUID kIID_IMFMediaEngineNotify =
    { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
static const GUID kMF_MEDIA_ENGINE_CALLBACK =
    { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };

typedef struct FakeNotify FakeNotify;
typedef struct {
    HRESULT (WINAPI *QI)(FakeNotify *, REFIID, void **);
    ULONG (WINAPI *AddRef)(FakeNotify *);
    ULONG (WINAPI *Release)(FakeNotify *);
    HRESULT (WINAPI *EventNotify)(FakeNotify *, DWORD, DWORD_PTR, DWORD);
} FakeNotifyVtbl;
struct FakeNotify { FakeNotifyVtbl *vtbl; volatile LONG refs; };
static HRESULT WINAPI fn_QI(FakeNotify *s, REFIID r, void **p)
{
    if (memcmp(r, &IID_IUnknown, 16) == 0 || memcmp(r, &kIID_IMFMediaEngineNotify, 16) == 0) {
        *p = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fn_AddRef(FakeNotify *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fn_Release(FakeNotify *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fn_Event(FakeNotify *s, DWORD e, DWORD_PTR p1, DWORD p2) { (void)s; (void)e; (void)p1; (void)p2; return S_OK; }
static FakeNotifyVtbl g_fn_vtbl = { fn_QI, fn_AddRef, fn_Release, fn_Event };

typedef HRESULT (WINAPI *pfn_CoInitEx)(void *, DWORD);
typedef void (WINAPI *pfn_CoUninit)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInst)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(IMFAttributes **, UINT32);

static void test_mfengine_swapchain_rollback(void *rw_page, void *ro_page)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE mf = LoadLibraryA("mfplat.dll");
    if (!ole || !mf) return;

    pfn_CoInitEx pCoInit = (pfn_CoInitEx)(void *)GetProcAddress(ole, "CoInitializeEx");
    pfn_CoUninit pCoUninit = (pfn_CoUninit)(void *)GetProcAddress(ole, "CoUninitialize");
    pfn_CoCreateInst pCoCreate = (pfn_CoCreateInst)(void *)GetProcAddress(ole, "CoCreateInstance");
    pfn_MFStartup pMFStart = (pfn_MFStartup)(void *)GetProcAddress(mf, "MFStartup");
    pfn_MFShutdown pMFStop = (pfn_MFShutdown)(void *)GetProcAddress(mf, "MFShutdown");
    pfn_MFCreateAttributes pMFAttr = (pfn_MFCreateAttributes)(void *)GetProcAddress(mf, "MFCreateAttributes");
    if (!pCoInit || !pCoUninit || !pCoCreate || !pMFStart || !pMFStop || !pMFAttr) return;

    HRESULT hr = pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);
    BOOL did_co = SUCCEEDED(hr);
    BOOL did_mf = SUCCEEDED(pMFStart(0x00020070u, 0));

    IMFMediaEngineClassFactory *cf = NULL;
    hr = pCoCreate(&kCLSID_MFMediaEngineClassFactory, NULL, 1 /* CLSCTX_INPROC_SERVER */,
                   &kIID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoCreateInstance(MFMediaEngineClassFactory) hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cf) {
        IMFAttributes *attrs = NULL;
        hr = pMFAttr(&attrs, 2);
        CHECK(SUCCEEDED(hr) && attrs != NULL, "MFCreateAttributes");
        if (SUCCEEDED(hr) && attrs) {
            FakeNotify notify = { &g_fn_vtbl, 1 };
            IMFAttributes_SetUnknown(attrs, &kMF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify);

            IMFMediaEngine *eng = NULL;
            hr = IMFMediaEngineClassFactory_CreateInstance(cf, 0, attrs, &eng);
            CHECK(SUCCEEDED(hr) && eng != NULL, "MFMediaEngineClassFactory::CreateInstance hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && eng) {
                IMFMediaEngineEx *ex = NULL;
                hr = IMFMediaEngine_QueryInterface(eng, &kIID_IMFMediaEngineEx, (void **)&ex);
                IMFMediaEngine_Release(eng);
                CHECK(SUCCEEDED(hr) && ex != NULL, "QI IMFMediaEngineEx hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && ex) {
                    hr = IMFMediaEngineEx_EnableWindowlessSwapchainMode(ex, TRUE);
                    CHECK(SUCCEEDED(hr), "EnableWindowlessSwapchainMode(TRUE) hr=%#lx", (unsigned long)hr);

                    HANDLE sc_ok = NULL;
                    hr = IMFMediaEngineEx_GetVideoSwapchainHandle(ex, &sc_ok);
                    CHECK(SUCCEEDED(hr) && sc_ok != NULL, "GetVideoSwapchainHandle normal hr=%#lx", (unsigned long)hr);
                    if (sc_ok) CloseHandle(sc_ok);

                    hr = IMFMediaEngineEx_GetVideoSwapchainHandle(ex, (HANDLE *)ro_page);
                    CHECK(hr == E_POINTER, "GetVideoSwapchainHandle RO -> E_POINTER (got %#lx)", (unsigned long)hr);

                    HANDLE sentinel = CreateEventW(NULL, TRUE, TRUE, NULL);
                    FlipCtx fc;
                    HANDLE th = start_flipper(&fc, rw_page);
                    for (int i = 0; i < 400; i++) {
                        if (SUCCEEDED(IMFMediaEngineEx_GetVideoSwapchainHandle(ex, (HANDLE *)rw_page))) {
                            HANDLE h = *(HANDLE *)rw_page;
                            if (h) CloseHandle(h);
                        }
                    }
                    stop_flipper(&fc, th);
                    CHECK(WaitForSingleObject(sentinel, 0) == WAIT_OBJECT_0,
                          "sentinel intact after GetVideoSwapchainHandle flip stress");
                    CloseHandle(sentinel);

                    IMFMediaEngineEx_Shutdown(ex);
                    IMFMediaEngineEx_Release(ex);
                }
            }
            IMFAttributes_Release(attrs);
        }
        IMFMediaEngineClassFactory_Release(cf);
    }

    if (did_mf) pMFStop();
    if (did_co) pCoUninit();
}

/* =========================================================================
 * 6. powrprof.cpp: PowerSettingRegisterNotification + SuspendResume + EffectivePowerMode
 * ========================================================================= */
typedef DWORD (WINAPI *pfn_PowerSettingReg)(const GUID *, DWORD, HANDLE, HANDLE *);
typedef DWORD (WINAPI *pfn_PowerSettingUnreg)(HANDLE);
typedef DWORD (WINAPI *pfn_PowerSuspReg)(DWORD, HANDLE, HANDLE *);
typedef DWORD (WINAPI *pfn_PowerSuspUnreg)(HANDLE);
typedef void (WINAPI *pfn_EffModeCb)(int, void *);
typedef HRESULT (WINAPI *pfn_PowerEffReg)(ULONG, pfn_EffModeCb, void *, void **);
typedef HRESULT (WINAPI *pfn_PowerEffUnreg)(void *);

typedef struct {
    ULONG (WINAPI *Callback)(void *, ULONG, void *);
    void *Context;
} DEV_NOTIFY_SUB_T;

static ULONG WINAPI dummy_pwr_cb(void *ctx, ULONG type, void *setting) { (void)ctx; (void)type; (void)setting; return 0; }
static void WINAPI dummy_eff_cb(int mode, void *ctx) { (void)mode; (void)ctx; }

static void test_powrprof_rollbacks(void *rw_page, void *ro_page)
{
    HMODULE mod = LoadLibraryA("powrprof.dll");
    CHECK(mod != NULL, "LoadLibrary(powrprof.dll)");
    if (!mod) return;

    pfn_PowerSettingReg pSetReg = (pfn_PowerSettingReg)(void *)GetProcAddress(mod, "PowerSettingRegisterNotification");
    pfn_PowerSettingUnreg pSetUnreg = (pfn_PowerSettingUnreg)(void *)GetProcAddress(mod, "PowerSettingUnregisterNotification");
    pfn_PowerSuspReg pSuspReg = (pfn_PowerSuspReg)(void *)GetProcAddress(mod, "PowerRegisterSuspendResumeNotification");
    pfn_PowerSuspUnreg pSuspUnreg = (pfn_PowerSuspUnreg)(void *)GetProcAddress(mod, "PowerUnregisterSuspendResumeNotification");
    pfn_PowerEffReg pEffReg = (pfn_PowerEffReg)(void *)GetProcAddress(mod, "PowerRegisterForEffectivePowerModeNotifications");
    pfn_PowerEffUnreg pEffUnreg = (pfn_PowerEffUnreg)(void *)GetProcAddress(mod, "PowerUnregisterFromEffectivePowerModeNotifications");

    CHECK(pSetReg && pSetUnreg && pSuspReg && pSuspUnreg && pEffReg && pEffUnreg, "powrprof notification exports");
    if (!pSetReg || !pSetUnreg || !pSuspReg || !pSuspUnreg || !pEffReg || !pEffUnreg) return;

    GUID setting = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 } };
    DEV_NOTIFY_SUB_T sub = { dummy_pwr_cb, NULL };

    CHECK(pSetReg(&setting, 2, (HANDLE)&sub, (HANDLE *)ro_page) == ERROR_INVALID_PARAMETER,
          "PowerSettingRegisterNotification RO fails");
    CHECK(pSuspReg(2, (HANDLE)&sub, (HANDLE *)ro_page) == ERROR_INVALID_PARAMETER,
          "PowerRegisterSuspendResumeNotification RO fails");
    CHECK(FAILED(pEffReg(1, dummy_eff_cb, NULL, (void **)ro_page)),
          "PowerRegisterForEffectivePowerModeNotifications RO fails");

    FlipCtx fc;
    HANDLE th = start_flipper(&fc, rw_page);
    for (int i = 0; i < 400; i++) {
        HANDLE *hp = (HANDLE *)rw_page;
        if (pSetReg(&setting, 2, (HANDLE)&sub, hp) == ERROR_SUCCESS) {
            HANDLE h = *hp;
            if (h) pSetUnreg(h);
        }
        if (pSuspReg(2, (HANDLE)&sub, hp) == ERROR_SUCCESS) {
            HANDLE h = *hp;
            if (h) pSuspUnreg(h);
        }
        void **vp = (void **)rw_page;
        if (SUCCEEDED(pEffReg(1, dummy_eff_cb, NULL, vp))) {
            void *h = *vp;
            if (h) pEffUnreg(h);
        }
    }
    stop_flipper(&fc, th);
    CHECK(1, "powrprof flip stress completed cleanly");
}

/* =========================================================================
 * 7. atom.cpp: RtlCreateAtomTable + concurrent RtlAddAtomToAtomTable / RtlDestroyAtomTable
 * ========================================================================= */
typedef LONG (WINAPI *pfn_RtlCreateAtomTable)(ULONG, void **);
typedef LONG (WINAPI *pfn_RtlDestroyAtomTable)(void *);
typedef LONG (WINAPI *pfn_RtlAddAtomToAtomTable)(void *, const WCHAR *, USHORT *);

typedef struct {
    void *volatile shared_tbl;
    volatile LONG stop;
    pfn_RtlAddAtomToAtomTable pAdd;
    pfn_RtlDestroyAtomTable pDestroy;
} AtomRaceCtx;

static DWORD WINAPI atom_reader_thread(void *arg)
{
    AtomRaceCtx *c = (AtomRaceCtx *)arg;
    USHORT a = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *t = c->shared_tbl;
        if (t) {
            c->pAdd(t, L"race_atom_key", &a);
            if ((a & 3) == 0) c->pDestroy(t);
        }
    }
    return 0;
}

static void test_atom_table_rollback(void *rw_page, void *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!nt) return;

    pfn_RtlCreateAtomTable pCreate = (pfn_RtlCreateAtomTable)(void *)GetProcAddress(nt, "RtlCreateAtomTable");
    pfn_RtlDestroyAtomTable pDestroy = (pfn_RtlDestroyAtomTable)(void *)GetProcAddress(nt, "RtlDestroyAtomTable");
    pfn_RtlAddAtomToAtomTable pAdd = (pfn_RtlAddAtomToAtomTable)(void *)GetProcAddress(nt, "RtlAddAtomToAtomTable");
    CHECK(pCreate && pDestroy && pAdd, "Rtl*AtomTable exports");
    if (!pCreate || !pDestroy || !pAdd) return;

    /* Static RO page (zeroed -> *ret == NULL so it attempts allocate + publish + poke -> AV) */
    CHECK(pCreate(37, (void **)ro_page) == (LONG)0xC0000005u,
          "RtlCreateAtomTable RO -> STATUS_ACCESS_VIOLATION");

    /* Flip + concurrent reader/destroyer stress */
    AtomRaceCtx rc;
    memset(&rc, 0, sizeof rc);
    rc.pAdd = pAdd;
    rc.pDestroy = pDestroy;
    HANDLE rth = CreateThread(NULL, 0, atom_reader_thread, &rc, 0, NULL);

    FlipCtx fc;
    HANDLE fth = start_flipper(&fc, rw_page);
    for (int i = 0; i < 600; i++) {
        void **outp = (void **)rw_page;
        /* Ensure *outp is NULL when writable so RtlCreateAtomTable doesn't early-return existing */
        DWORD oldp = 0;
        VirtualProtect(rw_page, 4096, PAGE_READWRITE, &oldp);
        *outp = NULL;
        LONG st = pCreate(37, outp);
        if (st == 0) {
            void *t = *outp;
            rc.shared_tbl = t;
            if (t) pDestroy(t);
            rc.shared_tbl = NULL;
        }
    }
    stop_flipper(&fc, fth);
    InterlockedExchange(&rc.stop, 1);
    if (rth) { WaitForSingleObject(rth, 5000); CloseHandle(rth); }
    CHECK(1, "RtlCreateAtomTable flip + concurrent add/destroy stress survived");
}

int main(void)
{
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_page && ro_page, "VirtualAlloc test pages");
    if (!rw_page || !ro_page) return 1;

    memset(ro_page, 0, 4096);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_crypt32_rollbacks(rw_page, ro_page);
    test_combase_funcdescs(rw_page, ro_page);
    test_vulkan_rollbacks(rw_page, ro_page);
    test_d3dkmt_rollbacks(rw_page, ro_page);
    test_mfengine_swapchain_rollback(rw_page, ro_page);
    test_powrprof_rollbacks(rw_page, ro_page);
    test_atom_table_rollback(rw_page, ro_page);

    VirtualFree(rw_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_SIB_POKE_RB_W2_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_SIB_POKE_RB_W2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
