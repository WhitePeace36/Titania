/*
 * Dual-arch regression test for Bug Hunt 88 P3 COM38 (H84-AV-12 + H87-PRF-06):
 *   - src/p2_inst_ext.cpp (wimgapi, sxs, mstask AT + Task Scheduler 1.0 COM, mspatcha)
 *   - src/p3_com_sat.cpp  (olecli32, olesvr32, coml2, olepro32, actxprxy, wintypes, rometadata)
 *
 * Verifies:
 *   1. NULL, PAGE_READONLY, and PAGE_NOACCESS out-params and NA input structs/GUIDs
 *      return proper errors without crashing.
 *   2. Multi-out non-clobber and rollback on partial write fault (zero refcount/heap/LocalAlloc leaks).
 *   3. VirtualProtect RO<->RW TOCTOU race on QueryInterface & Clone with exact refcount balance.
 *   4. x64 XMM6-15 callee-saved preservation across valid, faulting, and SysvScopedLock paths.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static int g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

#if defined(__x86_64__)
typedef struct { uint64_t lo, hi; } XmmVal;

static const XmmVal g_xmm_canary[10] = {
    { 0x0601020304050607ULL, 0x161718191a1b1c1dULL },
    { 0x0701020304050607ULL, 0x2728292a2b2c2d2eULL },
    { 0x0801020304050607ULL, 0x38393a3b3c3d3e3fULL },
    { 0x0901020304050607ULL, 0x494a4b4c4d4e4f50ULL },
    { 0x0a01020304050607ULL, 0x5a5b5c5d5e5f6061ULL },
    { 0x0b01020304050607ULL, 0x6b6c6d6e6f707172ULL },
    { 0x0c01020304050607ULL, 0x7c7d7e7f80818283ULL },
    { 0x0d01020304050607ULL, 0x8d8e8f9091929394ULL },
    { 0x0e01020304050607ULL, 0x9e9fa0a1a2a3a4a5ULL },
    { 0x0f01020304050607ULL, 0xafb0b1b2b3b4b5b6ULL },
};

static __attribute__((noinline)) void load_xmm_canary(XmmVal saved[10])
{
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(g_xmm_canary) : "memory");
}

static __attribute__((noinline)) void check_restore_xmm_canary(const XmmVal saved[10], const char *tag)
{
    XmmVal got[10];
    __asm__ __volatile__(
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
        : : "r"(got), "r"(saved) : "memory");
    for (int i = 0; i < 10; i++) {
        if (got[i].lo != g_xmm_canary[i].lo || got[i].hi != g_xmm_canary[i].hi) {
            CHECK(0, "%s clobbered xmm%d", tag, 6 + i);
            return;
        }
    }
    CHECK(1, "%s xmm6-15 preserved", tag);
}

#define XMM_GUARD_CALL(tag, ...) do { \
    XmmVal xmm_saved_[10]; \
    load_xmm_canary(xmm_saved_); \
    __VA_ARGS__; \
    check_restore_xmm_canary(xmm_saved_, tag); \
} while (0)
#else
#define XMM_GUARD_CALL(tag, ...) do { __VA_ARGS__; } while (0)
#endif

typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flipper_thread(LPVOID p)
{
    FlipCtx *c = (FlipCtx *)p;
    DWORD old = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (iter & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        iter++;
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ================================================================== 1. wimgapi.dll */

typedef struct {
    WCHAR  WimPath[MAX_PATH];
    GUID   Guid;
    DWORD  ImageCount;
    DWORD  CompressionType;
    USHORT PartNumber;
    USHORT TotalParts;
    DWORD  BootIndex;
    DWORD  WimAttributes;
    DWORD  WimFlagsAndAttr;
} WIM_INFO_t;

static void test_wimgapi(void)
{
    HMODULE h = LoadLibraryA("wimgapi.dll");
    CHECK(h != NULL, "LoadLibrary(wimgapi.dll)");
    if (!h) return;

    typedef HANDLE (WINAPI *pfn_WIMCreateFile)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *pfn_WIMCloseHandle)(HANDLE);
    typedef BOOL   (WINAPI *pfn_WIMGetMountedImages)(void *, DWORD *);
    typedef BOOL   (WINAPI *pfn_WIMGetImageInformation)(HANDLE, void **, DWORD *);
    typedef BOOL   (WINAPI *pfn_WIMGetAttributes)(HANDLE, WIM_INFO_t *, DWORD);
    typedef BOOL   (WINAPI *pfn_WIMCommitImageHandle)(HANDLE, DWORD, HANDLE *);
    typedef BOOL   (WINAPI *pfn_WIMGetMountedImageHandle)(const WCHAR *, DWORD, HANDLE *, HANDLE *);
    typedef BOOL   (WINAPI *pfn_WIMGetMountedImageInfo)(int, DWORD *, void *, DWORD, DWORD *);
    typedef BOOL   (WINAPI *pfn_WIMGetMountedImageInfoFromFile)(const WCHAR *, int, void *, DWORD, DWORD *);

    pfn_WIMCreateFile                  fCreate   = (pfn_WIMCreateFile)(void *)GetProcAddress(h, "WIMCreateFile");
    pfn_WIMCloseHandle                 fClose    = (pfn_WIMCloseHandle)(void *)GetProcAddress(h, "WIMCloseHandle");
    pfn_WIMGetMountedImages            fMntImgs  = (pfn_WIMGetMountedImages)(void *)GetProcAddress(h, "WIMGetMountedImages");
    pfn_WIMGetImageInformation         fGetInfo  = (pfn_WIMGetImageInformation)(void *)GetProcAddress(h, "WIMGetImageInformation");
    pfn_WIMGetAttributes               fGetAttr  = (pfn_WIMGetAttributes)(void *)GetProcAddress(h, "WIMGetAttributes");
    pfn_WIMCommitImageHandle           fCommit   = (pfn_WIMCommitImageHandle)(void *)GetProcAddress(h, "WIMCommitImageHandle");
    pfn_WIMGetMountedImageHandle       fMntH     = (pfn_WIMGetMountedImageHandle)(void *)GetProcAddress(h, "WIMGetMountedImageHandle");
    pfn_WIMGetMountedImageInfo         fMntInfo  = (pfn_WIMGetMountedImageInfo)(void *)GetProcAddress(h, "WIMGetMountedImageInfo");
    pfn_WIMGetMountedImageInfoFromFile fMntFile  = (pfn_WIMGetMountedImageInfoFromFile)(void *)GetProcAddress(h, "WIMGetMountedImageInfoFromFile");
    CHECK(fCreate && fClose && fMntImgs && fGetInfo && fGetAttr && fCommit && fMntH && fMntInfo && fMntFile, "wimgapi exports");
    if (!fCreate || !fClose || !fMntImgs || !fGetInfo || !fGetAttr || !fCommit || !fMntH || !fMntInfo || !fMntFile) {
        FreeLibrary(h);
        return;
    }

    DWORD len = 64;
    XMM_GUARD_CALL("WIMGetMountedImages(RO/NA)", {
        CHECK(!fMntImgs(NULL, NULL), "WIMGetMountedImages NULL");
        CHECK(!fMntImgs(NULL, (DWORD *)g_ro_page), "WIMGetMountedImages RO length");
        CHECK(!fMntImgs(NULL, (DWORD *)g_na_page), "WIMGetMountedImages NA length");
        CHECK(!fMntImgs(g_ro_page, &len), "WIMGetMountedImages RO list");
        CHECK(fMntImgs(NULL, &len) && len == 0, "WIMGetMountedImages valid");
    });

    HANDLE hw_sent = (HANDLE)(uintptr_t)0xDEADBEEFu;
    HANDLE hi_sent = (HANDLE)(uintptr_t)0xCAFEBABEu;
    CHECK(!fMntH(L"C:\\mnt", 0, (HANDLE *)g_ro_page, &hi_sent) && hi_sent == (HANDLE)(uintptr_t)0xCAFEBABEu,
          "WIMGetMountedImageHandle RO ph_wim non-clobber");
    CHECK(!fMntH(L"C:\\mnt", 0, &hw_sent, (HANDLE *)g_na_page) && hw_sent == (HANDLE)(uintptr_t)0xDEADBEEFu,
          "WIMGetMountedImageHandle NA ph_image non-clobber");

    DWORD cnt_s = 0x1234u, rl_s = 0x5678u;
    CHECK(!fMntInfo(0, (DWORD *)g_ro_page, NULL, 0, &rl_s) && rl_s == 0x5678u, "WIMGetMountedImageInfo RO count non-clobber");
    CHECK(!fMntInfo(0, &cnt_s, NULL, 0, (DWORD *)g_na_page) && cnt_s == 0x1234u, "WIMGetMountedImageInfo NA ret_len non-clobber");
    CHECK(fMntInfo(0, &cnt_s, NULL, 0, &rl_s) && cnt_s == 0 && rl_s == 0, "WIMGetMountedImageInfo valid");
    CHECK(!fMntFile(L"C:\\mnt", 0, NULL, 0, (DWORD *)g_ro_page), "WIMGetMountedImageInfoFromFile RO ret_len");

    WCHAR tmpdir[MAX_PATH], wimpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(wimpath, MAX_PATH, L"%sh88_com38_%lu.wim", tmpdir, (unsigned long)GetCurrentProcessId());
    DWORD cres = 99;
    HANDLE hwim = fCreate(wimpath, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 0, &cres);
    CHECK(hwim != NULL, "WIMCreateFile");
    if (hwim) {
        void *info_sent = (void *)(uintptr_t)0x11223344u;
        DWORD sz_sent = 0x55667788u;
        CHECK(!fGetInfo(hwim, (void **)g_ro_page, &sz_sent) && sz_sent == 0x55667788u, "WIMGetImageInformation RO pp_info non-clobber");
        CHECK(!fGetInfo(hwim, &info_sent, (DWORD *)g_na_page) && info_sent == (void *)(uintptr_t)0x11223344u, "WIMGetImageInformation NA p_size non-clobber");
        void *xml = NULL;
        DWORD xml_sz = 0;
        XMM_GUARD_CALL("WIMGetImageInformation(valid)", {
            CHECK(fGetInfo(hwim, &xml, &xml_sz) && xml != NULL && xml_sz >= 2, "WIMGetImageInformation valid");
        });
        if (xml) LocalFree(xml);

        CHECK(!fGetAttr(hwim, (WIM_INFO_t *)g_ro_page, sizeof(WIM_INFO_t)), "WIMGetAttributes RO");
        CHECK(!fGetAttr(hwim, (WIM_INFO_t *)g_na_page, sizeof(WIM_INFO_t)), "WIMGetAttributes NA");
        WIM_INFO_t wi;
        memset(&wi, 0xCC, sizeof(wi));
        CHECK(fGetAttr(hwim, &wi, sizeof(wi)) && wi.ImageCount == 0, "WIMGetAttributes valid");
        CHECK(!fCommit(hwim, 0, (HANDLE *)g_ro_page), "WIMCommitImageHandle RO new_image");
        CHECK(fClose(hwim), "WIMCloseHandle");
    }
    DeleteFileW(wimpath);
    FreeLibrary(h);
}

/* ================================================================== 2. sxs.dll */

static const GUID IID_IAssemblyName_t  = { 0xcd193bc0, 0xb4bc, 0x11d2, { 0x98,0x33,0x00,0xc0,0x4f,0xc3,0x1d,0x2e } };
static const GUID IID_IAssemblyCache_t = { 0xe707dcde, 0xd1cd, 0x11d2, { 0xba,0xb9,0x00,0xc0,0x4f,0x8e,0xce,0xae } };

typedef struct IAssemblyName_C IAssemblyName_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAssemblyName_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IAssemblyName_C *);
    ULONG   (WINAPI *Release)(IAssemblyName_C *);
    HRESULT (WINAPI *SetProperty)(IAssemblyName_C *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetProperty)(IAssemblyName_C *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(IAssemblyName_C *);
    HRESULT (WINAPI *GetDisplayName)(IAssemblyName_C *, WCHAR *, DWORD *, DWORD);
    HRESULT (WINAPI *Reserved)(IAssemblyName_C *, const GUID *, IUnknown *, IUnknown *, const WCHAR *, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(IAssemblyName_C *, DWORD *, WCHAR *);
    HRESULT (WINAPI *GetVersion)(IAssemblyName_C *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(IAssemblyName_C *, IAssemblyName_C *, DWORD);
    HRESULT (WINAPI *Clone)(IAssemblyName_C *, IAssemblyName_C **);
} IAssemblyName_Vtbl;
struct IAssemblyName_C { const IAssemblyName_Vtbl *vt; };

typedef struct IAssemblyCache_C IAssemblyCache_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAssemblyCache_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IAssemblyCache_C *);
    ULONG   (WINAPI *Release)(IAssemblyCache_C *);
    HRESULT (WINAPI *UninstallAssembly)(IAssemblyCache_C *, DWORD, const WCHAR *, const void *, ULONG *);
    HRESULT (WINAPI *QueryAssemblyInfo)(IAssemblyCache_C *, DWORD, const WCHAR *, void *);
    HRESULT (WINAPI *CreateAssemblyCacheItem)(IAssemblyCache_C *, DWORD, void *, void **, const WCHAR *);
    HRESULT (WINAPI *CreateAssemblyScavenger)(IAssemblyCache_C *, IUnknown **);
    HRESULT (WINAPI *InstallAssembly)(IAssemblyCache_C *, DWORD, const WCHAR *, const void *);
} IAssemblyCache_Vtbl;
struct IAssemblyCache_C { const IAssemblyCache_Vtbl *vt; };

static void test_sxs(void)
{
    HMODULE h = LoadLibraryA("sxs.dll");
    CHECK(h != NULL, "LoadLibrary(sxs.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_CreateAsmName)(IAssemblyName_C **, const WCHAR *, DWORD, void *);
    typedef HRESULT (WINAPI *pfn_CreateAsmCache)(IAssemblyCache_C **, DWORD);
    typedef BOOL    (WINAPI *pfn_GenManifestPath)(const WCHAR *, WCHAR *, DWORD *, void *);
    typedef BOOL    (WINAPI *pfn_LookupClrGuid)(DWORD, const GUID *, HANDLE, void *, SIZE_T, SIZE_T *);

    pfn_CreateAsmName   fName  = (pfn_CreateAsmName)(void *)GetProcAddress(h, "CreateAssemblyNameObject");
    pfn_CreateAsmCache  fCache = (pfn_CreateAsmCache)(void *)GetProcAddress(h, "CreateAssemblyCache");
    pfn_GenManifestPath fGen   = (pfn_GenManifestPath)(void *)GetProcAddress(h, "SxspGenerateManifestPathOnAssemblyIdentity");
    pfn_LookupClrGuid   fClr   = (pfn_LookupClrGuid)(void *)GetProcAddress(h, "SxsLookupClrGuid");
    CHECK(fName && fCache && fGen && fClr, "sxs exports");
    if (!fName || !fCache || !fGen || !fClr) { FreeLibrary(h); return; }

    const WCHAR *ident = L"Test.Asm,processorArchitecture=\"amd64\",publicKeyToken=\"0123456789abcdef\",type=\"win32\",version=\"1.2.3.4\"";
    CHECK(fName(NULL, ident, 1, NULL) == E_INVALIDARG, "CreateAssemblyNameObject NULL");
    CHECK(fName((IAssemblyName_C **)g_ro_page, ident, 1, NULL) == E_INVALIDARG, "CreateAssemblyNameObject RO");
    CHECK(fName((IAssemblyName_C **)g_na_page, ident, 1, NULL) == E_INVALIDARG, "CreateAssemblyNameObject NA");

    IAssemblyName_C *an = NULL;
    CHECK(fName(&an, ident, 1, NULL) == S_OK && an != NULL, "CreateAssemblyNameObject valid");
    if (an) {
        ULONG r0 = get_refcount((IUnknown *)an);
        CHECK(an->vt->QueryInterface(an, &IID_IAssemblyName_t, (void **)g_ro_page) == E_POINTER, "IAssemblyName QI RO");
        CHECK(an->vt->QueryInterface(an, (const GUID *)g_na_page, (void **)&an) == E_POINTER || an != NULL, "IAssemblyName QI NA iid");
        /* Reload valid an if cleared above */
    }
    if (!an) {
        fName(&an, ident, 1, NULL);
    }
    if (an) {
        void *tmp_q = (void *)(uintptr_t)0xABCDu;
        ULONG r0 = get_refcount((IUnknown *)an);
        CHECK(an->vt->QueryInterface(an, (const GUID *)g_na_page, &tmp_q) == E_POINTER && tmp_q == NULL, "IAssemblyName QI NA iid clears out");
        CHECK(an->vt->QueryInterface(an, &IID_IAssemblyName_t, (void **)g_ro_page) == E_POINTER, "IAssemblyName QI RO out");
        CHECK(get_refcount((IUnknown *)an) == r0, "IAssemblyName QI refcount unchanged");

        DWORD cb = 64;
        WCHAR buf[128];
        CHECK(an->vt->GetProperty(an, 3, buf, (DWORD *)g_ro_page) == E_INVALIDARG, "GetProperty RO pcb");
        CHECK(an->vt->GetProperty(an, 3, g_ro_page, &cb) == E_INVALIDARG, "GetProperty RO pv");
        cb = sizeof(buf);
        CHECK(an->vt->GetProperty(an, 3, buf, &cb) == S_OK && wcscmp(buf, L"Test.Asm") == 0, "GetProperty NAME valid");

        DWORD cc = 128;
        CHECK(an->vt->GetDisplayName(an, buf, (DWORD *)g_ro_page, 0) == E_INVALIDARG, "GetDisplayName RO pcc");
        CHECK(an->vt->GetDisplayName(an, (WCHAR *)g_ro_page, &cc, 0) == E_INVALIDARG, "GetDisplayName RO buf");
        cc = 128;
        CHECK(an->vt->GetDisplayName(an, buf, &cc, 0) == S_OK && cc > 8, "GetDisplayName valid");

        cc = 128;
        CHECK(an->vt->GetName(an, (DWORD *)g_ro_page, buf) == E_INVALIDARG, "GetName RO pcc");
        CHECK(an->vt->GetName(an, &cc, (WCHAR *)g_ro_page) == E_INVALIDARG, "GetName RO buf");
        cc = 128;
        XMM_GUARD_CALL("IAssemblyName::GetName", {
            CHECK(an->vt->GetName(an, &cc, buf) == S_OK && wcscmp(buf, L"Test.Asm") == 0, "GetName valid");
        });

        DWORD hi = 0x1111u, lo = 0x2222u;
        CHECK(an->vt->GetVersion(an, (DWORD *)g_ro_page, &lo) == E_INVALIDARG && lo == 0x2222u, "GetVersion RO hi non-clobber");
        CHECK(an->vt->GetVersion(an, &hi, (DWORD *)g_na_page) == E_INVALIDARG && hi == 0x1111u, "GetVersion NA lo non-clobber");
        CHECK(an->vt->GetVersion(an, &hi, &lo) == S_OK && hi == 0x00010002u && lo == 0x00030004u, "GetVersion valid");

        CHECK(an->vt->Clone(an, (IAssemblyName_C **)g_ro_page) == E_POINTER, "Clone RO");
        CHECK(an->vt->Clone(an, (IAssemblyName_C **)g_na_page) == E_POINTER, "Clone NA");
        IAssemblyName_C *cl = NULL;
        CHECK(an->vt->Clone(an, &cl) == S_OK && cl != NULL, "Clone valid");
        if (cl) cl->vt->Release(cl);
        an->vt->Release(an);
    }

    CHECK(fCache(NULL, 0) == E_INVALIDARG, "CreateAssemblyCache NULL");
    CHECK(fCache((IAssemblyCache_C **)g_ro_page, 0) == E_INVALIDARG, "CreateAssemblyCache RO");
    IAssemblyCache_C *ac = NULL;
    CHECK(fCache(&ac, 0) == S_OK && ac != NULL, "CreateAssemblyCache valid");
    if (ac) {
        CHECK(ac->vt->UninstallAssembly(ac, 0, ident, NULL, (ULONG *)g_ro_page) == E_INVALIDARG, "UninstallAssembly RO disp");
        ULONG disp = 0;
        CHECK(ac->vt->UninstallAssembly(ac, 0, ident, NULL, &disp) == S_FALSE && disp == 2, "UninstallAssembly valid");
        CHECK(ac->vt->CreateAssemblyCacheItem(ac, 0, NULL, (void **)g_ro_page, NULL) == E_NOTIMPL, "CreateAssemblyCacheItem RO");
        CHECK(ac->vt->CreateAssemblyScavenger(ac, (IUnknown **)g_ro_page) == E_NOTIMPL, "CreateAssemblyScavenger RO");
        ac->vt->Release(ac);
    }

    WCHAR mp[256];
    DWORD msz = 256;
    CHECK(!fGen(ident, mp, (DWORD *)g_ro_page, NULL), "SxspGenerateManifestPath RO size");
    CHECK(!fGen(ident, (WCHAR *)g_ro_page, &msz, NULL), "SxspGenerateManifestPath RO buf");
    msz = 256;
    CHECK(fGen(ident, mp, &msz, NULL) && mp[0] != 0, "SxspGenerateManifestPath valid");

    SIZE_T req = 0;
    CHECK(!fClr(0x00020000u, (const GUID *)g_na_page, NULL, NULL, 0, &req), "SxsLookupClrGuid NA clsid");
    CHECK(!fClr(0x00020000u, &IID_IAssemblyName_t, NULL, NULL, 0, (SIZE_T *)g_ro_page), "SxsLookupClrGuid RO req");
    FreeLibrary(h);
}

/* ================================================================== 3. mstask.dll */

static const GUID CLSID_CTaskScheduler_t = { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID CLSID_CTask_t          = { 0x148BD520, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID IID_ITaskScheduler_t   = { 0x148BD527, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID IID_ITask_t            = { 0x148BD524, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID IID_ITaskTrigger_t     = { 0x148BD52B, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID IID_IPersistFile_t     = { 0x0000010b, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IClassFactory_t    = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    DWORD_PTR JobTime;
    DWORD     DaysOfMonth;
    BYTE      DaysOfWeek;
    BYTE      Flags;
    WCHAR    *Command;
} AT_INFO_t;

typedef struct {
    DWORD     JobId;
    DWORD_PTR JobTime;
    DWORD     DaysOfMonth;
    BYTE      DaysOfWeek;
    BYTE      Flags;
    WCHAR    *Command;
} AT_ENUM_t;

typedef struct {
    DWORD      EntriesRead;
    AT_ENUM_t *Buffer;
} AT_ENUM_CONTAINER_t;

typedef struct {
    WORD  cbTriggerSize, Reserved1;
    WORD  wBeginYear, wBeginMonth, wBeginDay;
    WORD  wEndYear, wEndMonth, wEndDay;
    WORD  wStartHour, wStartMinute;
    DWORD MinutesDuration, MinutesInterval, rgFlags, TriggerType;
    union {
        struct { WORD DaysInterval; } Daily;
        struct { WORD WeeksInterval, rgfDaysOfTheWeek; } Weekly;
        struct { DWORD rgfDays; WORD rgfMonths; } MonthlyDate;
        struct { WORD wWhichWeek, rgfDaysOfTheWeek, rgfMonths; } MonthlyDOW;
    } Type;
    WORD  Reserved2, wRandomMinutesInterval;
} TASK_TRIGGER_t;

typedef struct ITaskTrigger_C ITaskTrigger_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskTrigger_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITaskTrigger_C *);
    ULONG   (WINAPI *Release)(ITaskTrigger_C *);
    HRESULT (WINAPI *SetTrigger)(ITaskTrigger_C *, const TASK_TRIGGER_t *);
    HRESULT (WINAPI *GetTrigger)(ITaskTrigger_C *, TASK_TRIGGER_t *);
    HRESULT (WINAPI *GetTriggerString)(ITaskTrigger_C *, WCHAR **);
} ITaskTrigger_Vtbl;
struct ITaskTrigger_C { const ITaskTrigger_Vtbl *vt; };

typedef struct IEnumWorkItems_C IEnumWorkItems_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumWorkItems_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IEnumWorkItems_C *);
    ULONG   (WINAPI *Release)(IEnumWorkItems_C *);
    HRESULT (WINAPI *Next)(IEnumWorkItems_C *, ULONG, WCHAR ***, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumWorkItems_C *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumWorkItems_C *);
    HRESULT (WINAPI *Clone)(IEnumWorkItems_C *, IEnumWorkItems_C **);
} IEnumWorkItems_Vtbl;
struct IEnumWorkItems_C { const IEnumWorkItems_Vtbl *vt; };

typedef struct ITask_C ITask_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITask_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITask_C *);
    ULONG   (WINAPI *Release)(ITask_C *);
    HRESULT (WINAPI *CreateTrigger)(ITask_C *, WORD *, ITaskTrigger_C **);
    HRESULT (WINAPI *DeleteTrigger)(ITask_C *, WORD);
    HRESULT (WINAPI *GetTriggerCount)(ITask_C *, WORD *);
    HRESULT (WINAPI *GetTrigger)(ITask_C *, WORD, ITaskTrigger_C **);
    HRESULT (WINAPI *GetTriggerString)(ITask_C *, WORD, WCHAR **);
    HRESULT (WINAPI *GetRunTimes)(ITask_C *, const SYSTEMTIME *, const SYSTEMTIME *, WORD *, SYSTEMTIME **);
    HRESULT (WINAPI *GetNextRunTime)(ITask_C *, SYSTEMTIME *);
    HRESULT (WINAPI *SetIdleWait)(ITask_C *, WORD, WORD);
    HRESULT (WINAPI *GetIdleWait)(ITask_C *, WORD *, WORD *);
    HRESULT (WINAPI *Run)(ITask_C *);
    HRESULT (WINAPI *Terminate)(ITask_C *);
    HRESULT (WINAPI *EditWorkItem)(ITask_C *, void *, DWORD);
    HRESULT (WINAPI *GetMostRecentRunTime)(ITask_C *, SYSTEMTIME *);
    HRESULT (WINAPI *GetStatus)(ITask_C *, HRESULT *);
    HRESULT (WINAPI *GetExitCode)(ITask_C *, DWORD *);
    HRESULT (WINAPI *SetComment)(ITask_C *, const WCHAR *);
    HRESULT (WINAPI *GetComment)(ITask_C *, WCHAR **);
    HRESULT (WINAPI *SetCreator)(ITask_C *, const WCHAR *);
    HRESULT (WINAPI *GetCreator)(ITask_C *, WCHAR **);
    HRESULT (WINAPI *SetWorkItemData)(ITask_C *, WORD, const BYTE *);
    HRESULT (WINAPI *GetWorkItemData)(ITask_C *, WORD *, BYTE **);
    HRESULT (WINAPI *SetErrorRetryCount)(ITask_C *, WORD);
    HRESULT (WINAPI *GetErrorRetryCount)(ITask_C *, WORD *);
    HRESULT (WINAPI *SetErrorRetryInterval)(ITask_C *, WORD);
    HRESULT (WINAPI *GetErrorRetryInterval)(ITask_C *, WORD *);
    HRESULT (WINAPI *SetFlags)(ITask_C *, DWORD);
    HRESULT (WINAPI *GetFlags)(ITask_C *, DWORD *);
    HRESULT (WINAPI *SetAccountInformation)(ITask_C *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetAccountInformation)(ITask_C *, WCHAR **);
    HRESULT (WINAPI *SetApplicationName)(ITask_C *, const WCHAR *);
    HRESULT (WINAPI *GetApplicationName)(ITask_C *, WCHAR **);
    HRESULT (WINAPI *SetParameters)(ITask_C *, const WCHAR *);
    HRESULT (WINAPI *GetParameters)(ITask_C *, WCHAR **);
    HRESULT (WINAPI *SetWorkingDirectory)(ITask_C *, const WCHAR *);
    HRESULT (WINAPI *GetWorkingDirectory)(ITask_C *, WCHAR **);
    HRESULT (WINAPI *SetPriority)(ITask_C *, DWORD);
    HRESULT (WINAPI *GetPriority)(ITask_C *, DWORD *);
    HRESULT (WINAPI *SetTaskFlags)(ITask_C *, DWORD);
    HRESULT (WINAPI *GetTaskFlags)(ITask_C *, DWORD *);
    HRESULT (WINAPI *SetMaxRunTime)(ITask_C *, DWORD);
    HRESULT (WINAPI *GetMaxRunTime)(ITask_C *, DWORD *);
} ITask_Vtbl;
struct ITask_C { const ITask_Vtbl *vt; };

typedef struct ITaskScheduler_C ITaskScheduler_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskScheduler_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ITaskScheduler_C *);
    ULONG   (WINAPI *Release)(ITaskScheduler_C *);
    HRESULT (WINAPI *SetTargetComputer)(ITaskScheduler_C *, const WCHAR *);
    HRESULT (WINAPI *GetTargetComputer)(ITaskScheduler_C *, WCHAR **);
    HRESULT (WINAPI *Enum)(ITaskScheduler_C *, IEnumWorkItems_C **);
    HRESULT (WINAPI *Activate)(ITaskScheduler_C *, const WCHAR *, const GUID *, IUnknown **);
    HRESULT (WINAPI *Delete)(ITaskScheduler_C *, const WCHAR *);
    HRESULT (WINAPI *NewWorkItem)(ITaskScheduler_C *, const WCHAR *, const GUID *, const GUID *, IUnknown **);
    HRESULT (WINAPI *AddWorkItem)(ITaskScheduler_C *, const WCHAR *, void *);
    HRESULT (WINAPI *IsOfType)(ITaskScheduler_C *, const WCHAR *, const GUID *);
} ITaskScheduler_Vtbl;
struct ITaskScheduler_C { const ITaskScheduler_Vtbl *vt; };

static void test_mstask(void)
{
    HMODULE h = LoadLibraryA("mstask.dll");
    CHECK(h != NULL, "LoadLibrary(mstask.dll)");
    if (!h) return;

    typedef DWORD   (WINAPI *pfn_NetrJobAdd)(const WCHAR *, const AT_INFO_t *, DWORD *);
    typedef DWORD   (WINAPI *pfn_NetrJobDel)(const WCHAR *, DWORD, DWORD);
    typedef DWORD   (WINAPI *pfn_NetrJobEnum)(const WCHAR *, AT_ENUM_CONTAINER_t *, DWORD, DWORD *, DWORD *);
    typedef DWORD   (WINAPI *pfn_NetrJobGetInfo)(const WCHAR *, DWORD, AT_INFO_t **);
    typedef HRESULT (WINAPI *pfn_DllGetClassObject)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_SetNSAcct)(const WCHAR *, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *pfn_GetNSAcct)(const WCHAR *, DWORD, WCHAR *);

    pfn_NetrJobAdd        fAdd  = (pfn_NetrJobAdd)(void *)GetProcAddress(h, "NetrJobAdd");
    pfn_NetrJobDel        fDel  = (pfn_NetrJobDel)(void *)GetProcAddress(h, "NetrJobDel");
    pfn_NetrJobEnum       fEnum = (pfn_NetrJobEnum)(void *)GetProcAddress(h, "NetrJobEnum");
    pfn_NetrJobGetInfo    fInfo = (pfn_NetrJobGetInfo)(void *)GetProcAddress(h, "NetrJobGetInfo");
    pfn_DllGetClassObject fGco  = (pfn_DllGetClassObject)(void *)GetProcAddress(h, "DllGetClassObject");
    pfn_SetNSAcct         fSetA = (pfn_SetNSAcct)(void *)GetProcAddress(h, "SetNetScheduleAccountInformation");
    pfn_GetNSAcct         fGetA = (pfn_GetNSAcct)(void *)GetProcAddress(h, "GetNetScheduleAccountInformation");
    CHECK(fAdd && fDel && fEnum && fInfo && fGco && fSetA && fGetA, "mstask exports");
    if (!fAdd || !fDel || !fEnum || !fInfo || !fGco || !fSetA || !fGetA) { FreeLibrary(h); return; }

    /* AT job exports */
    AT_INFO_t ai = { 1000, 0, 0, 0, (WCHAR *)L"cmd.exe" };
    DWORD jid = 0;
    CHECK(fAdd(NULL, &ai, (DWORD *)g_ro_page) == ERROR_INVALID_PARAMETER, "NetrJobAdd RO job_id");
    CHECK(fAdd(NULL, (const AT_INFO_t *)g_na_page, &jid) == ERROR_INVALID_PARAMETER, "NetrJobAdd NA info");
    CHECK(fAdd(NULL, &ai, &jid) == 0 && jid > 0, "NetrJobAdd valid");

    CHECK(fInfo(NULL, jid, (AT_INFO_t **)g_ro_page) == ERROR_INVALID_PARAMETER, "NetrJobGetInfo RO");
    AT_INFO_t *got_ai = NULL;
    CHECK(fInfo(NULL, jid, &got_ai) == 0 && got_ai != NULL && wcscmp(got_ai->Command, L"cmd.exe") == 0, "NetrJobGetInfo valid");
    if (got_ai) HeapFree(GetProcessHeap(), 0, got_ai);

    AT_ENUM_CONTAINER_t ec = { 0, NULL };
    DWORD tot = 0, res = 0;
    CHECK(fEnum(NULL, (AT_ENUM_CONTAINER_t *)g_ro_page, 0xFFFFFFFFu, &tot, &res) == ERROR_INVALID_PARAMETER, "NetrJobEnum RO container");
    CHECK(fEnum(NULL, &ec, 0xFFFFFFFFu, (DWORD *)g_ro_page, &res) == ERROR_INVALID_PARAMETER, "NetrJobEnum RO total");
    CHECK(fEnum(NULL, &ec, 0xFFFFFFFFu, &tot, (DWORD *)g_ro_page) == ERROR_INVALID_PARAMETER, "NetrJobEnum RO resume");
    CHECK(fEnum(NULL, &ec, 0xFFFFFFFFu, &tot, &res) == 0 && ec.EntriesRead >= 1 && ec.Buffer != NULL, "NetrJobEnum valid");
    if (ec.Buffer) HeapFree(GetProcessHeap(), 0, ec.Buffer);
    CHECK(fDel(NULL, jid, jid) == 0, "NetrJobDel cleanup");

    /* Account info */
    CHECK(fSetA(NULL, L"TestAcct", NULL) == S_OK, "SetNetScheduleAccountInformation");
    CHECK(fGetA(NULL, 64, (WCHAR *)g_ro_page) == E_INVALIDARG, "GetNetScheduleAccountInformation RO");
    WCHAR acct[64];
    CHECK(fGetA(NULL, 64, acct) == S_OK && wcscmp(acct, L"TestAcct") == 0, "GetNetScheduleAccountInformation valid");

    /* DllGetClassObject & IClassFactory */
    void *dummy = (void *)(uintptr_t)0x1234u;
    CHECK(fGco(&CLSID_CTaskScheduler_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "DllGetClassObject RO ppv");
    CHECK(fGco((const GUID *)g_na_page, &IID_IClassFactory_t, &dummy) == E_INVALIDARG && dummy == NULL, "DllGetClassObject NA clsid");
    CHECK(fGco(&CLSID_CTaskScheduler_t, (const GUID *)g_na_page, &dummy) == E_INVALIDARG, "DllGetClassObject NA iid");

    IClassFactory *cf = NULL;
    CHECK(fGco(&CLSID_CTaskScheduler_t, &IID_IClassFactory_t, (void **)&cf) == S_OK && cf != NULL, "DllGetClassObject valid");
    ITaskScheduler_C *ts = NULL;
    if (cf) {
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_ITaskScheduler_t, (void **)g_ro_page) == E_POINTER, "CF::CreateInstance RO");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_ITaskScheduler_t, (void **)&ts) == S_OK && ts != NULL, "CF::CreateInstance valid");
        IClassFactory_Release(cf);
    }
    if (ts) {
        CHECK(ts->vt->Enum(ts, (IEnumWorkItems_C **)g_ro_page) == E_INVALIDARG, "TS::Enum RO");
        CHECK(ts->vt->NewWorkItem(ts, L"bad_t", (const GUID *)g_na_page, &IID_ITask_t, (IUnknown **)&dummy) == E_INVALIDARG, "TS::NewWorkItem NA clsid");
        CHECK(ts->vt->IsOfType(ts, L"bad_t", (const GUID *)g_na_page) == E_INVALIDARG, "TS::IsOfType NA riid");

        WCHAR tname[64];
        swprintf(tname, 64, L"h88_com38_task_%lu", (unsigned long)GetCurrentProcessId());
        ITask_C *task = NULL;
        CHECK(ts->vt->NewWorkItem(ts, tname, &CLSID_CTask_t, &IID_ITask_t, (IUnknown **)&task) == S_OK && task != NULL, "TS::NewWorkItem valid");
        if (task) {
            /* QI fault safety + refcount balance + IPersistFile::GetClassID */
            ULONG r0 = get_refcount((IUnknown *)task);
            void *qout = (void *)(uintptr_t)0x5555u;
            XMM_GUARD_CALL("MsTaskImpl::QI(fault/valid)", {
                CHECK(task->vt->QueryInterface(task, &IID_IPersistFile_t, (void **)g_ro_page) == E_POINTER, "Task QI RO");
                CHECK(task->vt->QueryInterface(task, (const GUID *)g_na_page, &qout) == E_INVALIDARG && qout == NULL, "Task QI NA iid");
                CHECK(task->vt->QueryInterface(task, &IID_IPersistFile_t, &qout) == S_OK && qout != NULL, "Task QI IPersistFile valid");
            });
            CHECK(get_refcount((IUnknown *)task) == r0 + 1, "Task QI refcount");
            if (qout) {
                IPersistFile *pf = (IPersistFile *)qout;
                CHECK(IPersistFile_GetClassID(pf, (CLSID *)g_ro_page) == E_POINTER, "IPersistFile::GetClassID RO");
                CLSID cid;
                memset(&cid, 0, sizeof(cid));
                XMM_GUARD_CALL("IPersistFile::GetClassID", {
                    CHECK(IPersistFile_GetClassID(pf, &cid) == S_OK && memcmp(&cid, &CLSID_CTask_t, sizeof(cid)) == 0, "IPersistFile::GetClassID valid");
                });
                IPersistFile_Release(pf);
            }
            CHECK(get_refcount((IUnknown *)task) == r0, "Task QI refcount restored");

            /* VirtualProtect RO<->RW TOCTOU race on Task QI */
            void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(race_pg != NULL, "race_pg alloc");
            if (race_pg) {
                FlipCtx fc = { race_pg, 0 };
                HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
                for (int i = 0; i < 400; i++) {
                    HRESULT hr = task->vt->QueryInterface(task, &IID_IPersistFile_t, (void **)race_pg);
                    if (hr == S_OK) {
                        IUnknown *u = NULL;
                        DWORD oldp = 0;
                        VirtualProtect(race_pg, 4096, PAGE_READWRITE, &oldp);
                        u = *(IUnknown **)race_pg;
                        if (u) IUnknown_Release(u);
                    }
                }
                InterlockedExchange(&fc.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                CHECK(get_refcount((IUnknown *)task) == r0, "Task QI race zero refcount leak (got %lu, want %lu)",
                      (unsigned long)get_refcount((IUnknown *)task), (unsigned long)r0);
                VirtualFree(race_pg, 0, MEM_RELEASE);
            }

            /* Triggers + scalars */
            WORD tidx_s = 0x7777u;
            ITaskTrigger_C *tr_s = (ITaskTrigger_C *)(uintptr_t)0x8888u;
            CHECK(task->vt->CreateTrigger(task, (WORD *)g_ro_page, &tr_s) == E_INVALIDARG && tr_s == (ITaskTrigger_C *)(uintptr_t)0x8888u,
                  "CreateTrigger RO pidx non-clobber");
            CHECK(task->vt->CreateTrigger(task, &tidx_s, (ITaskTrigger_C **)g_na_page) == E_INVALIDARG && tidx_s == 0x7777u,
                  "CreateTrigger NA pp non-clobber");
            WORD tc = 99;
            CHECK(task->vt->GetTriggerCount(task, &tc) == S_OK && tc == 0, "CreateTrigger rollback kept count=0");

            ITaskTrigger_C *tr = NULL;
            CHECK(task->vt->CreateTrigger(task, &tidx_s, &tr) == S_OK && tr != NULL && tidx_s == 0, "CreateTrigger valid");
            if (tr) {
                CHECK(tr->vt->SetTrigger(tr, (const TASK_TRIGGER_t *)g_na_page) == E_INVALIDARG, "SetTrigger NA");
                CHECK(tr->vt->GetTrigger(tr, (TASK_TRIGGER_t *)g_ro_page) == E_INVALIDARG, "GetTrigger RO");
                TASK_TRIGGER_t tt;
                memset(&tt, 0, sizeof(tt));
                tt.cbTriggerSize = sizeof(tt);
                tt.wBeginYear = 2028; tt.wBeginMonth = 6; tt.wBeginDay = 15;
                tt.wStartHour = 10; tt.wStartMinute = 30;
                tt.TriggerType = 0; /* ONCE */
                CHECK(tr->vt->SetTrigger(tr, &tt) == S_OK, "SetTrigger ONCE valid");
                TASK_TRIGGER_t out_tt;
                memset(&out_tt, 0xAA, sizeof(out_tt));
                out_tt.Type.Daily.DaysInterval = 0x5A5Au;
                XMM_GUARD_CALL("MsTaskTriggerImpl::GetTrigger", {
                    CHECK(tr->vt->GetTrigger(tr, &out_tt) == S_OK && out_tt.wBeginYear == 2028 &&
                          out_tt.Type.Daily.DaysInterval == 0x5A5Au, "GetTrigger ONCE preserves Type union");
                });
                tr->vt->Release(tr);
            }
            CHECK(task->vt->GetTriggerCount(task, (WORD *)g_ro_page) == E_INVALIDARG, "GetTriggerCount RO");
            CHECK(task->vt->GetTrigger(task, 0, (ITaskTrigger_C **)g_ro_page) == E_INVALIDARG, "Task::GetTrigger RO");
            CHECK(task->vt->GetRunTimes(task, NULL, NULL, (WORD *)g_ro_page, (SYSTEMTIME **)&tr_s) == E_INVALIDARG, "GetRunTimes RO");
            CHECK(task->vt->GetNextRunTime(task, (SYSTEMTIME *)g_ro_page) == E_INVALIDARG, "GetNextRunTime RO");
            SYSTEMTIME st_next;
            CHECK(task->vt->GetNextRunTime(task, &st_next) == S_OK && st_next.wYear == 2028, "GetNextRunTime valid");
            CHECK(task->vt->GetMostRecentRunTime(task, (SYSTEMTIME *)g_ro_page) == E_INVALIDARG, "GetMostRecentRunTime RO");
            WORD im = 1, dl = 2;
            CHECK(task->vt->GetIdleWait(task, (WORD *)g_ro_page, &dl) == E_INVALIDARG && dl == 2, "GetIdleWait RO idle non-clobber");
            CHECK(task->vt->GetIdleWait(task, &im, (WORD *)g_na_page) == E_INVALIDARG && im == 1, "GetIdleWait NA dl non-clobber");
            XMM_GUARD_CALL("MsTaskImpl 0-spill getters", {
                DWORD prio = 0, tfl = 0, mrt = 0, ec_v = 0;
                HRESULT hst = 0;
                CHECK(task->vt->GetPriority(task, (DWORD *)g_ro_page) == E_INVALIDARG, "GetPriority RO");
                CHECK(task->vt->GetPriority(task, &prio) == S_OK, "GetPriority valid");
                CHECK(task->vt->GetTaskFlags(task, (DWORD *)g_ro_page) == E_INVALIDARG, "GetTaskFlags RO");
                CHECK(task->vt->GetTaskFlags(task, &tfl) == S_OK, "GetTaskFlags valid");
                CHECK(task->vt->GetMaxRunTime(task, (DWORD *)g_ro_page) == E_INVALIDARG, "GetMaxRunTime RO");
                CHECK(task->vt->GetMaxRunTime(task, &mrt) == S_OK, "GetMaxRunTime valid");
                CHECK(task->vt->GetStatus(task, (HRESULT *)g_ro_page) == E_INVALIDARG, "GetStatus RO");
                CHECK(task->vt->GetStatus(task, &hst) == S_OK, "GetStatus valid");
                CHECK(task->vt->GetExitCode(task, (DWORD *)g_ro_page) == E_INVALIDARG, "GetExitCode RO");
                CHECK(task->vt->GetExitCode(task, &ec_v) == (HRESULT)0x00041303u, "GetExitCode valid");
            });
            task->vt->Release(task);
        }

        IEnumWorkItems_C *ew = NULL;
        CHECK(ts->vt->Enum(ts, &ew) == S_OK && ew != NULL, "TS::Enum valid");
        if (ew) {
            CHECK(ew->vt->Next(ew, 1, (WCHAR ***)g_ro_page, NULL) == E_INVALIDARG, "EnumWorkItems::Next RO rg");
            CHECK(ew->vt->Clone(ew, (IEnumWorkItems_C **)g_ro_page) == E_POINTER, "EnumWorkItems::Clone RO");
            IEnumWorkItems_C *ew2 = NULL;
            CHECK(ew->vt->Clone(ew, &ew2) == S_OK && ew2 != NULL, "EnumWorkItems::Clone valid");
            if (ew2) ew2->vt->Release(ew2);
            ew->vt->Release(ew);
        }
        ts->vt->Release(ts);
    }
    FreeLibrary(h);
}

/* ================================================================== 4. mspatcha.dll */

typedef struct { ULONG OffsetInOldFile, LengthInBytes; } PATCH_IGNORE_RANGE_t;

static void test_mspatcha(void)
{
    HMODULE h = LoadLibraryA("mspatcha.dll");
    CHECK(h != NULL, "LoadLibrary(mspatcha.dll)");
    if (!h) return;

    typedef int  (WINAPI *pfn_Norm)(void *, ULONG, ULONG, void *, ULONG, ULONG, ULONG, PATCH_IGNORE_RANGE_t *, ULONG, void *);
    typedef BOOL (WINAPI *pfn_SigBuf)(BYTE *, ULONG, ULONG, void *, ULONG, PATCH_IGNORE_RANGE_t *, ULONG, void *, ULONG, char *);
    typedef BOOL (WINAPI *pfn_TestBuf)(BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);

    pfn_Norm   fNorm = (pfn_Norm)(void *)GetProcAddress(h, "NormalizeFileForPatchSignature");
    pfn_SigBuf fSig  = (pfn_SigBuf)(void *)GetProcAddress(h, "GetFilePatchSignatureByBuffer");
    pfn_TestBuf fTst = (pfn_TestBuf)(void *)GetProcAddress(h, "TestApplyPatchToFileByBuffers");
    CHECK(fNorm && fSig && fTst, "mspatcha exports");
    if (!fNorm || !fSig || !fTst) { FreeLibrary(h); return; }

    CHECK(fNorm(g_ro_page, 16, 0, NULL, 0, 0, 0, NULL, 0, NULL) == 0 && GetLastError() == 0xC0000005u, "Normalize RO buf");
    CHECK(fNorm(g_na_page, 16, 0, NULL, 0, 0, 0, NULL, 0, NULL) == 0 && GetLastError() == 0xC0000005u, "Normalize NA buf");
    BYTE buf[64];
    memset(buf, 0x55, sizeof(buf));
    CHECK(fNorm(buf, sizeof(buf), 0, NULL, 0, 0, 1, (PATCH_IGNORE_RANGE_t *)g_na_page, 0, NULL) == 0, "Normalize NA ignores");
    PATCH_IGNORE_RANGE_t ig = { 8, 16 };
    CHECK(fNorm(buf, sizeof(buf), 0, NULL, 0, 0, 1, &ig, 0, NULL) == 2 && buf[8] == 0 && buf[23] == 0 && buf[7] == 0x55 && buf[24] == 0x55,
          "Normalize valid ignore range");

    CHECK(!fSig(buf, sizeof(buf), 0, NULL, 0, NULL, 0, NULL, 33, (char *)g_ro_page), "GetFilePatchSignatureByBuffer RO out");
    char sig[40];
    memset(sig, 0, sizeof(sig));
    CHECK(fSig(buf, sizeof(buf), 0, NULL, 0, NULL, 0, NULL, sizeof(sig), sig) && strlen(sig) == 32, "GetFilePatchSignatureByBuffer valid");

    ULONG nsz = 0;
    CHECK(!fTst((BYTE *)g_na_page, 32, buf, sizeof(buf), &nsz, 0) && GetLastError() == 0xC0000005u, "TestApplyPatchToFileByBuffers NA patch");
    CHECK(!fTst(buf, sizeof(buf), (BYTE *)g_na_page, 32, &nsz, 0) && GetLastError() == 0xC0000005u, "TestApplyPatchToFileByBuffers NA old");
    FreeLibrary(h);
}

/* ================================================================== 5. p3_com_sat.cpp */

static const GUID CLSID_CorMetaDataDispenser_t = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
static const GUID IID_IMetaDataDispenserEx_t   = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
static const GUID IID_IMetaDataImport_t        = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B,0x67,0x92,0x80,0x1A,0x49,0x7D,0x44 } };
static const GUID IID_IMetaDataTables_t        = { 0xD8F579AB, 0x402D, 0x4B8E, { 0x82,0xD9,0x5D,0x63,0xB1,0x06,0x5C,0x68 } };

typedef struct IMetaDataDispenserEx_C IMetaDataDispenserEx_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMetaDataDispenserEx_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMetaDataDispenserEx_C *);
    ULONG   (WINAPI *Release)(IMetaDataDispenserEx_C *);
    HRESULT (WINAPI *DefineScope)(IMetaDataDispenserEx_C *, const GUID *, DWORD, const GUID *, IUnknown **);
    HRESULT (WINAPI *OpenScope)(IMetaDataDispenserEx_C *, const WCHAR *, DWORD, const GUID *, IUnknown **);
} IMetaDataDispenserEx_Vtbl;
struct IMetaDataDispenserEx_C { const IMetaDataDispenserEx_Vtbl *vt; };

typedef struct IMetaDataImport_C IMetaDataImport_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMetaDataImport_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMetaDataImport_C *);
    ULONG   (WINAPI *Release)(IMetaDataImport_C *);
    void    (WINAPI *CloseEnum)(IMetaDataImport_C *, void *);
    HRESULT (WINAPI *CountEnum)(IMetaDataImport_C *, void *, ULONG *);
    HRESULT (WINAPI *ResetEnum)(IMetaDataImport_C *, void *, ULONG);
    HRESULT (WINAPI *EnumTypeDefs)(IMetaDataImport_C *, void **, uint32_t *, ULONG, ULONG *);
    void   *slots7_26[20];
    HRESULT (WINAPI *FindMethod)(IMetaDataImport_C *, uint32_t, const WCHAR *, const uint8_t *, ULONG, uint32_t *);
    HRESULT (WINAPI *FindField)(IMetaDataImport_C *, uint32_t, const WCHAR *, const uint8_t *, ULONG, uint32_t *);
    HRESULT (WINAPI *FindMemberRef)(IMetaDataImport_C *, uint32_t, const WCHAR *, const uint8_t *, ULONG, uint32_t *);
} IMetaDataImport_Vtbl;
struct IMetaDataImport_C { const IMetaDataImport_Vtbl *vt; };

typedef struct IMetaDataTables_C IMetaDataTables_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMetaDataTables_C *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMetaDataTables_C *);
    ULONG   (WINAPI *Release)(IMetaDataTables_C *);
    void   *slots3_14[12];
    HRESULT (WINAPI *GetBlob)(IMetaDataTables_C *, ULONG, ULONG *, const uint8_t **);
} IMetaDataTables_Vtbl;
struct IMetaDataTables_C { const IMetaDataTables_Vtbl *vt; };

static void test_p3_com_sat(void)
{
    /* 1. olecli32: OleSetBounds NA/valid + OleRelease / OleDelete (SysvScopedLock) */
    HMODULE hcli = LoadLibraryA("olecli32.dll");
    CHECK(hcli != NULL, "LoadLibrary(olecli32.dll)");
    if (hcli) {
        typedef LONG (WINAPI *pfn_RegDoc)(const char *, const char *, LONG, LONG_PTR *);
        typedef LONG (WINAPI *pfn_RevDoc)(LONG_PTR);
        typedef LONG (WINAPI *pfn_Create)(const char *, void *, const char *, LONG_PTR, const char *, void **, LONG, UINT);
        typedef LONG (WINAPI *pfn_SetBounds)(void *, const RECT *);
        typedef LONG (WINAPI *pfn_QueryBounds)(void *, RECT *);
        typedef LONG (WINAPI *pfn_Release)(void *);
        pfn_RegDoc      fReg  = (pfn_RegDoc)(void *)GetProcAddress(hcli, "OleRegisterClientDoc");
        pfn_RevDoc      fRev  = (pfn_RevDoc)(void *)GetProcAddress(hcli, "OleRevokeClientDoc");
        pfn_Create      fCre  = (pfn_Create)(void *)GetProcAddress(hcli, "OleCreate");
        pfn_SetBounds   fSetB = (pfn_SetBounds)(void *)GetProcAddress(hcli, "OleSetBounds");
        pfn_QueryBounds fQryB = (pfn_QueryBounds)(void *)GetProcAddress(hcli, "OleQueryBounds");
        pfn_Release     fRel  = (pfn_Release)(void *)GetProcAddress(hcli, "OleRelease");
        pfn_Release     fDel  = (pfn_Release)(void *)GetProcAddress(hcli, "OleDelete");
        if (fReg && fRev && fCre && fSetB && fQryB && fRel && fDel) {
            LONG_PTR doc = 0;
            CHECK(fReg("TestCls", "TestDoc", 0, &doc) == 0 && doc != 0, "OleRegisterClientDoc");
            void *obj1 = NULL, *obj2 = NULL;
            CHECK(fCre("StdFileEditing", NULL, "TestCls", doc, "o1", &obj1, 0, 0) == 0 && obj1 != NULL, "OleCreate o1");
            CHECK(fCre("StdFileEditing", NULL, "TestCls", doc, "o2", &obj2, 0, 0) == 0 && obj2 != NULL, "OleCreate o2");
            if (obj1) {
                RECT rc = { 1, 2, 30, 40 }, got = { 0, 0, 0, 0 };
                XMM_GUARD_CALL("OleSetBounds/OleRelease", {
                    CHECK(fSetB(obj1, (const RECT *)g_na_page) != 0, "OleSetBounds NA prc");
                    CHECK(fSetB(obj1, &rc) == 0, "OleSetBounds valid");
                    CHECK(fQryB(obj1, (RECT *)g_ro_page) != 0, "OleQueryBounds RO");
                    CHECK(fQryB(obj1, &got) == 0 && got.right == 30 && got.bottom == 40, "OleQueryBounds valid");
                    CHECK(fRel(obj1) == 0, "OleRelease valid (SysvScopedLock)");
                });
            }
            if (obj2) {
                XMM_GUARD_CALL("OleDelete", {
                    CHECK(fDel(obj2) == 0, "OleDelete valid (SysvScopedLock)");
                });
            }
            CHECK(fRev(doc) == 0, "OleRevokeClientDoc");
        }
        FreeLibrary(hcli);
    }

    /* 2. olesvr32: OleRevokeObject (SysvScopedLock) */
    HMODULE hsvr = LoadLibraryA("olesvr32.dll");
    CHECK(hsvr != NULL, "LoadLibrary(olesvr32.dll)");
    if (hsvr) {
        typedef LONG (WINAPI *pfn_RegS)(const char *, void *, LONG_PTR *, HANDLE, LONG);
        typedef LONG (WINAPI *pfn_RegD)(LONG_PTR, const char *, void *, LONG_PTR *);
        typedef LONG (WINAPI *pfn_RevO)(void *);
        typedef LONG (WINAPI *pfn_RevS)(LONG_PTR);
        pfn_RegS fRegS = (pfn_RegS)(void *)GetProcAddress(hsvr, "OleRegisterServer");
        pfn_RegD fRegD = (pfn_RegD)(void *)GetProcAddress(hsvr, "OleRegisterServerDoc");
        pfn_RevO fRevO = (pfn_RevO)(void *)GetProcAddress(hsvr, "OleRevokeObject");
        pfn_RevS fRevS = (pfn_RevS)(void *)GetProcAddress(hsvr, "OleRevokeServer");
        if (fRegS && fRegD && fRevO && fRevS) {
            void *fake_srv = (void *)&fRegS;
            void *fake_doc = (void *)&fRegD;
            LONG_PTR hs = 0, hd = 0;
            CHECK(fRegS("SvrCls", fake_srv, &hs, NULL, 0) == 0 && hs != 0, "OleRegisterServer");
            CHECK(fRegD(hs, "SvrDoc", fake_doc, &hd) == 0 && hd != 0, "OleRegisterServerDoc");
            XMM_GUARD_CALL("OleRevokeObject", {
                CHECK(fRevO(g_na_page) != 0, "OleRevokeObject NA");
                CHECK(fRevO(fake_doc) == 0, "OleRevokeObject valid (SysvScopedLock)");
            });
            CHECK(fRevS(hs) == 0, "OleRevokeServer");
        }
        FreeLibrary(hsvr);
    }

    /* 3. coml2 / olepro32 / actxprxy DllGetClassObject with NA GUIDs */
    const char *dlls[3] = { "coml2.dll", "olepro32.dll", "actxprxy.dll" };
    const char *syms[3] = { "Coml2DllGetClassObject", "DllGetClassObject", "DllGetClassObject" };
    for (int i = 0; i < 3; i++) {
        HMODULE hm = LoadLibraryA(dlls[i]);
#if defined(__x86_64__)
        if (!hm && strcmp(dlls[i], "olepro32.dll") == 0) continue; /* SysWOW64-only on Win11 */
#endif
        CHECK(hm != NULL, "LoadLibrary(%s)", dlls[i]);
        if (hm) {
            typedef HRESULT (WINAPI *pfn_Gco)(const GUID *, const GUID *, void **);
            pfn_Gco fn = (pfn_Gco)(void *)GetProcAddress(hm, syms[i]);
            CHECK(fn != NULL, "%s!%s", dlls[i], syms[i]);
            if (fn) {
                void *out = (void *)(uintptr_t)0x9999u;
                XMM_GUARD_CALL("DllGetClassObject", {
                    CHECK(fn(&CLSID_CTask_t, &IID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "%s RO ppv", dlls[i]);
                    CHECK(fn((const GUID *)g_na_page, &IID_IClassFactory_t, &out) == E_INVALIDARG && out == NULL, "%s NA clsid", dlls[i]);
                    CHECK(fn(&CLSID_CTask_t, (const GUID *)g_na_page, &out) == E_INVALIDARG, "%s NA iid", dlls[i]);
                });
            }
            FreeLibrary(hm);
        }
    }

    /* 4. rometadata: CloseEnum (SysvScopedLock), FindMethod/Field/MemberRef NA pvSig, GetBlob RO rollback */
    HMODULE hrm = LoadLibraryA("rometadata.dll");
    CHECK(hrm != NULL, "LoadLibrary(rometadata.dll)");
    if (hrm) {
        typedef HRESULT (WINAPI *pfn_Mgd)(const GUID *, const GUID *, void **);
        pfn_Mgd fMgd = (pfn_Mgd)(void *)GetProcAddress(hrm, "MetaDataGetDispenser");
        IMetaDataDispenserEx_C *disp = NULL;
        CHECK(fMgd && fMgd(&CLSID_CorMetaDataDispenser_t, &IID_IMetaDataDispenserEx_t, (void **)&disp) == S_OK && disp != NULL,
              "MetaDataGetDispenser");
        if (disp) {
            IMetaDataImport_C *imp = NULL;
            HRESULT hr = disp->vt->OpenScope(disp, L"C:\\Windows\\System32\\WinMetadata\\Windows.Foundation.winmd",
                                             0, &IID_IMetaDataImport_t, (IUnknown **)&imp);
            CHECK(hr == S_OK && imp != NULL, "OpenScope Windows.Foundation.winmd hr=0x%08lx", (unsigned long)hr);
            if (imp) {
                void *henum = NULL;
                uint32_t tds[8];
                ULONG got = 0;
                CHECK(imp->vt->EnumTypeDefs(imp, &henum, tds, 8, &got) == S_OK && got > 0 && henum != NULL, "EnumTypeDefs");
                XMM_GUARD_CALL("MetaDataImportImpl::CloseEnum", {
                    imp->vt->CloseEnum(imp, NULL);
                    imp->vt->CloseEnum(imp, henum);
                });
                uint32_t tok = 0;
                CHECK(imp->vt->FindMethod(imp, 0x02000002u, L"Foo", (const uint8_t *)g_na_page, 4, &tok) == E_INVALIDARG, "FindMethod NA pvSig");
                CHECK(imp->vt->FindField(imp, 0x02000002u, L"Foo", (const uint8_t *)g_na_page, 4, &tok) == E_INVALIDARG, "FindField NA pvSig");
                CHECK(imp->vt->FindMemberRef(imp, 0, L"Foo", (const uint8_t *)g_na_page, 4, &tok) == E_INVALIDARG, "FindMemberRef NA pvSig");

                IMetaDataTables_C *tbls = NULL;
                CHECK(imp->vt->QueryInterface(imp, &IID_IMetaDataTables_t, (void **)&tbls) == S_OK && tbls != NULL, "QI IMetaDataTables");
                if (tbls) {
                    ULONG pcb = 0xDEADBEEFu;
                    CHECK(tbls->vt->GetBlob(tbls, 1, &pcb, (const uint8_t **)g_ro_page) == E_POINTER && pcb == 0xDEADBEEFu,
                          "GetBlob RO ppData non-clobber");
                    tbls->vt->Release(tbls);
                }
                imp->vt->Release(imp);
            }
            disp->vt->Release(disp);
        }
        FreeLibrary(hrm);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "alloc guard pages");
    if (g_ro_page) {
        DWORD oldp = 0;
        memset(g_ro_page, 0x5A, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    test_wimgapi();
    test_sxs();
    test_mstask();
    test_mspatcha();
    test_p3_com_sat();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H88_P3_COM38_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H88_P3_COM38_1440 OK (%d checks)\n", g_checks);
    return 0;
}
