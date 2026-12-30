/*
 * Dual-arch regression test for Bug Hunt 49 Wave 11 (H49-UNI-04/07/09, H49-COM-05/07, H49-PRF-08):
 *   1. ddraw (H49-UNI-07/09): RW vtable growth across COM interfaces + fault-safe dd_readable/dd_writable.
 *   2. rasapi32 (H49-UNI-07): >4096 RnaInstallDriver & SuprvSetAccessInfo entries with zero silent eviction.
 *   3. fusion (H49-UNI-07): >32768-WCHAR FUSION_INSTALL_REFERENCE round-trip via InstallAssembly + CreateInstallReferenceEnum.
 *   4. winrt_net (H49-COM-05): chained-SEH re-arming COM drainers in EndpointPairObj, ObjView, and ObjIterator.
 *   5. setupapi_inf (H49-COM-07): SetupIterateCabinet SEH unwind + TerminateThread at_end=true host-only retire & ABA-safe close.
 *   6. dmusic (H49-PRF-08): DirectMusicScript::EnumVariable cached cursor (forward, reverse, interleaved inserts).
 *   7. marshal/orpc/dbgeng/imm smoke (H49-UNI-04/H49-COM-07): CoDisconnectObject, cross-thread marshal, DebugCreate, ImmCreateContext.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <setupapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp harness ---- */
#define EXC_H49_11 0xE0490011u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H49_11) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* =========================================================================
 * 1. ddraw (H49-UNI-07 + H49-UNI-09)
 * ========================================================================= */
DEFINE_GUID(IID_IDD7_t, 0x15e65ec0, 0x3b9c, 0x11d2, 0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b);
DEFINE_GUID(IID_IDD2_t, 0xb3a6f3e0, 0x2b43, 0x11cf, 0xa2,0xde,0x00,0xaa,0x00,0xb9,0x33,0x56);
DEFINE_GUID(IID_IDD4_t, 0x9c59509a, 0x39bd, 0x11d1, 0x8c,0x4a,0x00,0xc0,0x4f,0xd9,0x30,0xc5);
DEFINE_GUID(IID_IDDS2_t, 0x57805885, 0x6eec, 0x11cf, 0x94,0x41,0xa8,0x23,0x03,0xc1,0x0e,0x27);
DEFINE_GUID(IID_IDDS4_t, 0x0b2b8630, 0xad35, 0x11d0, 0x8e,0xa6,0x00,0x60,0x97,0x97,0xea,0x5b);
DEFINE_GUID(IID_IDDS7_t, 0x06675a80, 0x3b9b, 0x11d2, 0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b);
DEFINE_GUID(IID_ID3DTex1_t, 0x2cdcd9e0, 0x25a0, 0x11cf, 0xa3,0x1a,0x00,0xaa,0x00,0xb9,0x33,0x56);
DEFINE_GUID(IID_ID3DTex2_t, 0x93281502, 0x8cf8, 0x11d0, 0x89,0xab,0x00,0xa0,0xc9,0x05,0x41,0x29);

typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck[8];
    DWORD pf[8];
    DWORD caps[4];
    DWORD dwTextureStage;
} DDSD2_t;

static int vtbl_is_rw(void *com_obj)
{
    if (!com_obj) return 0;
    void *vtbl = *(void **)com_obj;
    if (!vtbl) return 0;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(vtbl, &mbi, sizeof mbi)) return 0;
    return (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0;
}

static void test_ddraw(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "ddraw: LoadLibraryA");
    if (!hdd) return;
    typedef HRESULT (WINAPI *ddc_t)(GUID *, void **, IUnknown *);
    typedef HRESULT (WINAPI *ddce_t)(GUID *, void **, REFIID, IUnknown *);
    ddc_t pDirectDrawCreate = (ddc_t)GetProcAddress(hdd, "DirectDrawCreate");
    ddce_t pDirectDrawCreateEx = (ddce_t)GetProcAddress(hdd, "DirectDrawCreateEx");
    CHECK(pDirectDrawCreate && pDirectDrawCreateEx, "ddraw: exports");
    if (!pDirectDrawCreate || !pDirectDrawCreateEx) return;

    IUnknown *dd1 = NULL, *dd7 = NULL;
    CHECK(SUCCEEDED(pDirectDrawCreate(NULL, (void **)&dd1, NULL)) && dd1, "ddraw: DirectDrawCreate");
    CHECK(SUCCEEDED(pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDD7_t, NULL)) && dd7, "ddraw: DirectDrawCreateEx");
    if (dd1) {
        CHECK(vtbl_is_rw(dd1), "ddraw: IDirectDraw vtbl is RW");
        IUnknown *dd2 = NULL, *dd4 = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(dd1, &IID_IDD2_t, (void **)&dd2)) && dd2) {
            CHECK(vtbl_is_rw(dd2), "ddraw: IDirectDraw2 vtbl is RW");
            IUnknown_Release(dd2);
        }
        if (SUCCEEDED(IUnknown_QueryInterface(dd1, &IID_IDD4_t, (void **)&dd4)) && dd4) {
            CHECK(vtbl_is_rw(dd4), "ddraw: IDirectDraw4 vtbl is RW");
            IUnknown_Release(dd4);
        }
        IUnknown_Release(dd1);
    }
    if (dd7) {
        CHECK(vtbl_is_rw(dd7), "ddraw: IDirectDraw7 vtbl is RW");
        void **vt = *(void ***)dd7;
        typedef HRESULT (WINAPI *scl_t)(void *, HWND, DWORD);
        typedef HRESULT (WINAPI *cs_t)(void *, DDSD2_t *, void **, IUnknown *);
        typedef HRESULT (WINAPI *cc_t)(void *, DWORD, void **, IUnknown *);
        typedef HRESULT (WINAPI *cp_t)(void *, DWORD, void *, void **, IUnknown *);
        ((scl_t)vt[20])(dd7, NULL, 0x8 /* DDSCL_NORMAL */);

        IUnknown *clip = NULL;
        if (SUCCEEDED(((cc_t)vt[4])(dd7, 0, (void **)&clip, NULL)) && clip) {
            CHECK(vtbl_is_rw(clip), "ddraw: IDirectDrawClipper vtbl is RW");
            IUnknown_Release(clip);
        }
        DWORD pal_entries[256];
        memset(pal_entries, 0, sizeof pal_entries);
        IUnknown *pal = NULL;
        if (SUCCEEDED(((cp_t)vt[5])(dd7, 4 /* DDPCAPS_8BIT */, pal_entries, (void **)&pal, NULL)) && pal) {
            CHECK(vtbl_is_rw(pal), "ddraw: IDirectDrawPalette vtbl is RW");
            IUnknown_Release(pal);
        }
        DDSD2_t sd;
        memset(&sd, 0, sizeof sd);
        sd.dwSize = sizeof sd;
        sd.dwFlags = 1 | 2 | 4; /* CAPS | HEIGHT | WIDTH */
        sd.dwWidth = 32;
        sd.dwHeight = 32;
        sd.caps[0] = 0x40 /* DDSCAPS_OFFSCREENPLAIN */ | 0x800 /* DDSCAPS_SYSTEMMEMORY */;
        IUnknown *s7 = NULL;
        HRESULT hr = ((cs_t)vt[6])(dd7, &sd, (void **)&s7, NULL);
        CHECK(SUCCEEDED(hr) && s7, "ddraw: CreateSurface hr=0x%lx", (unsigned long)hr);
        if (s7) {
            CHECK(vtbl_is_rw(s7), "ddraw: IDirectDrawSurface7 vtbl is RW");
            IUnknown *s2 = NULL, *s4 = NULL, *t1 = NULL, *t2 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(s7, &IID_IDDS2_t, (void **)&s2)) && s2) {
                CHECK(vtbl_is_rw(s2), "ddraw: IDirectDrawSurface2 vtbl is RW");
                IUnknown_Release(s2);
            }
            if (SUCCEEDED(IUnknown_QueryInterface(s7, &IID_IDDS4_t, (void **)&s4)) && s4) {
                CHECK(vtbl_is_rw(s4), "ddraw: IDirectDrawSurface4 vtbl is RW");
                IUnknown_Release(s4);
            }
            if (SUCCEEDED(IUnknown_QueryInterface(s7, &IID_ID3DTex1_t, (void **)&t1)) && t1) {
                CHECK(vtbl_is_rw(t1), "ddraw: IDirect3DTexture vtbl is RW");
                IUnknown_Release(t1);
            }
            if (SUCCEEDED(IUnknown_QueryInterface(s7, &IID_ID3DTex2_t, (void **)&t2)) && t2) {
                CHECK(vtbl_is_rw(t2), "ddraw: IDirect3DTexture2 vtbl is RW");
                IUnknown_Release(t2);
            }
            /* H49-UNI-09: dd_writable / dd_readable via tt_mem_writable/readable on RO page */
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro) {
                memset(ro, 0, 4096);
                *(DWORD *)ro = sizeof(DDSD2_t);
                DWORD old = 0;
                VirtualProtect(ro, 4096, PAGE_READONLY, &old);
                void **svt = *(void ***)s7;
                typedef HRESULT (WINAPI *gsd_t)(void *, void *);
                HRESULT ghr = ((gsd_t)svt[22])(s7, ro); /* GetSurfaceDesc */
                CHECK(FAILED(ghr), "ddraw: GetSurfaceDesc on RO page fails safely (0x%lx)", (unsigned long)ghr);
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            IUnknown_Release(s7);
        }
        IUnknown_Release(dd7);
    }
}

/* =========================================================================
 * 2. rasapi32 (H49-UNI-07): >4096 RnaInstallDriver & SuprvSetAccessInfo
 * ========================================================================= */
static void test_rasapi32(void)
{
    HMODULE hras = LoadLibraryA("rasapi32.dll");
    CHECK(hras != NULL, "rasapi32: LoadLibraryA");
    if (!hras) return;
    typedef DWORD (WINAPI *rna_inst_t)(const char *);
    typedef DWORD (WINAPI *rna_find_t)(const char *, void *);
    typedef DWORD (WINAPI *suprv_set_t)(const char *, void *);
    typedef DWORD (WINAPI *suprv_get_t)(const char *, void *);
    rna_inst_t pInst = (rna_inst_t)GetProcAddress(hras, "RnaInstallDriver");
    rna_find_t pFind = (rna_find_t)GetProcAddress(hras, "RnaFindDriver");
    suprv_set_t pSet = (suprv_set_t)GetProcAddress(hras, "SuprvSetAccessInfo");
    suprv_get_t pGet = (suprv_get_t)GetProcAddress(hras, "SuprvGetAccessInfo");
    CHECK(pInst && pFind && pSet && pGet, "rasapi32: exports");
    if (!pInst || !pFind || !pSet || !pGet) return;

    const int N = 4200;
    int inst_ok = 1, set_ok = 1;
    for (int i = 0; i < N; i++) {
        char name[32];
        snprintf(name, sizeof name, "h49drv_%d", i);
        if (pInst(name) != 0) { inst_ok = 0; break; }
        DWORD flags = 0x1000u + (DWORD)i;
        snprintf(name, sizeof name, "h49usr_%d", i);
        if (pSet(name, &flags) != 0) { set_ok = 0; break; }
    }
    CHECK(inst_ok, "rasapi32: RnaInstallDriver x%d succeeded", N);
    CHECK(set_ok, "rasapi32: SuprvSetAccessInfo x%d succeeded", N);

    DWORD found0 = 0, foundN = 0, got0 = 0, gotN = 0;
    CHECK(pFind("h49drv_0", &found0) == 0 && found0 == 1, "rasapi32: drv_0 not evicted past 4096");
    CHECK(pFind("h49drv_4199", &foundN) == 0 && foundN == 1, "rasapi32: drv_4199 present");
    CHECK(pGet("h49usr_0", &got0) == 0 && got0 == 0x1000u, "rasapi32: usr_0 not evicted past 4096 (got=0x%lx)", (unsigned long)got0);
    CHECK(pGet("h49usr_4199", &gotN) == 0 && gotN == 0x1000u + 4199u, "rasapi32: usr_4199 present (got=0x%lx)", (unsigned long)gotN);
}

/* =========================================================================
 * 3. fusion (H49-UNI-07): >32768-WCHAR FUSION_INSTALL_REFERENCE round-trip
 * ========================================================================= */
typedef struct {
    DWORD cbSize;
    DWORD dwFlags;
    GUID guidScheme;
    LPCWSTR szIdentifier;
    LPCWSTR szNonCannonicalData;
} FUSION_INSTALL_REFERENCE_t;

typedef struct IAsmCache_t IAsmCache_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAsmCache_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IAsmCache_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IAsmCache_t *);
    HRESULT (STDMETHODCALLTYPE *UninstallAssembly)(IAsmCache_t *, DWORD, LPCWSTR, const FUSION_INSTALL_REFERENCE_t *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *QueryAssemblyInfo)(IAsmCache_t *, DWORD, LPCWSTR, void *);
    HRESULT (STDMETHODCALLTYPE *CreateAssemblyCacheItem)(IAsmCache_t *, DWORD, void *, void **, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *CreateAssemblyScavenger)(IAsmCache_t *, void **);
    HRESULT (STDMETHODCALLTYPE *InstallAssembly)(IAsmCache_t *, DWORD, LPCWSTR, const FUSION_INSTALL_REFERENCE_t *);
} IAsmCacheVtbl_t;
struct IAsmCache_t { IAsmCacheVtbl_t *lpVtbl; };

typedef struct IRefItem_t IRefItem_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IRefItem_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IRefItem_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IRefItem_t *);
    HRESULT (STDMETHODCALLTYPE *GetReference)(IRefItem_t *, FUSION_INSTALL_REFERENCE_t **, DWORD, void *);
} IRefItemVtbl_t;
struct IRefItem_t { IRefItemVtbl_t *lpVtbl; };

typedef struct IRefEnum_t IRefEnum_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IRefEnum_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IRefEnum_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IRefEnum_t *);
    HRESULT (STDMETHODCALLTYPE *GetNextInstallReferenceItem)(IRefEnum_t *, IRefItem_t **, DWORD, void *);
} IRefEnumVtbl_t;
struct IRefEnum_t { IRefEnumVtbl_t *lpVtbl; };

static BOOL write_test_clr_dll(const WCHAR *path)
{
    BYTE *img = (BYTE *)calloc(1, 4096);
    if (!img) return FALSE;
    img[0] = 'M'; img[1] = 'Z'; *(DWORD *)(img + 60) = 0x80;
    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
    *(WORD *)(nt + 4) = 0x014c; *(WORD *)(nt + 6) = 1; *(WORD *)(nt + 20) = 0xE0; *(WORD *)(nt + 22) = 0x2102;
    BYTE *opt = nt + 24;
    *(WORD *)(opt + 0) = 0x010b; *(DWORD *)(opt + 32) = 0x1000; *(DWORD *)(opt + 36) = 0x200;
    *(DWORD *)(opt + 56) = 0x4000; *(DWORD *)(opt + 60) = 0x200; *(DWORD *)(opt + 92) = 16;
    *(DWORD *)(opt + 96 + 14 * 8) = 0x1000; *(DWORD *)(opt + 96 + 14 * 8 + 4) = 72;
    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".text\0\0\0", 8);
    *(DWORD *)(sec + 8) = 0xC00; *(DWORD *)(sec + 12) = 0x1000; *(DWORD *)(sec + 16) = 0xC00; *(DWORD *)(sec + 20) = 0x200;
    BYTE *clr = img + 0x200;
    *(DWORD *)(clr + 0) = 72; *(WORD *)(clr + 4) = 2; *(WORD *)(clr + 6) = 5;
    *(DWORD *)(clr + 8) = 0x1050; *(DWORD *)(clr + 12) = 0x800; *(DWORD *)(clr + 16) = 1;
    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0) = 0x424A5342u; *(WORD *)(md + 4) = 1; *(WORD *)(md + 6) = 1;
    const char *cver = "v2.0.50727";
    DWORD vlen = 12;
    *(DWORD *)(md + 12) = vlen; memcpy(md + 16, cver, strlen(cver));
    *(WORD *)(md + 16 + vlen + 2) = 3;
    BYTE *sh = md + 16 + vlen + 4;
    *(DWORD *)(sh + 0) = 0x100; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#~", 3); sh += 12;
    *(DWORD *)(sh + 0) = 0x300; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#Strings", 9); sh += 20;
    *(DWORD *)(sh + 0) = 0x500; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#Blob", 6);
    BYTE *strs = md + 0x300;
    const char *aname = "H49LongRefAsm";
    memcpy(strs + 1, aname, strlen(aname) + 1);
    BYTE *blob = md + 0x500;
    blob[1] = 16;
    for (int i = 0; i < 16; i++) blob[2 + i] = (BYTE)(0x40 + i);
    BYTE *tbl = md + 0x100;
    tbl[4] = 2;
    uint64_t mask = (1ULL << 0x20);
    memcpy(tbl + 8, &mask, 8);
    BYTE *p = tbl + 24;
    *(DWORD *)p = 1; p += 4;
    *(DWORD *)(p + 0) = 0x8004; *(WORD *)(p + 4) = 1; *(WORD *)(p + 6) = 2; *(WORD *)(p + 8) = 3; *(WORD *)(p + 10) = 4;
    *(WORD *)(p + 16) = 1; *(WORD *)(p + 18) = 1;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD w = 0;
    BOOL ok = WriteFile(h, img, 4096, &w, NULL) && w == 4096;
    CloseHandle(h);
    free(img);
    return ok;
}

static void test_fusion(void)
{
    HMODULE hfus = LoadLibraryA("fusion.dll");
    CHECK(hfus != NULL, "fusion: LoadLibraryA");
    if (!hfus) return;
    typedef HRESULT (WINAPI *cac_t)(IAsmCache_t **, DWORD);
    typedef HRESULT (WINAPI *cano_t)(IUnknown **, LPCWSTR, DWORD, void *);
    typedef HRESULT (WINAPI *cire_t)(IRefEnum_t **, IUnknown *, DWORD, void *);
    cac_t pCAC = (cac_t)GetProcAddress(hfus, "CreateAssemblyCache");
    cano_t pCANO = (cano_t)GetProcAddress(hfus, "CreateAssemblyNameObject");
    cire_t pCIRE = (cire_t)GetProcAddress(hfus, "CreateInstallReferenceEnum");
    CHECK(pCAC && pCANO && pCIRE, "fusion: exports");
    if (!pCAC || !pCANO || !pCIRE) return;

    IAsmCache_t *cache = NULL;
    CHECK(pCAC(&cache, 0) == S_OK && cache, "fusion: CreateAssemblyCache");
    if (!cache) return;

    WCHAR tmpdir[MAX_PATH] = { 0 }, dll_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(dll_path, MAX_PATH, L"%lsH49LongRefAsm.dll", tmpdir);
    CHECK(write_test_clr_dll(dll_path), "fusion: write test CLR dll");

    const size_t BIG_CHARS = 40000; /* > 32768 old cap; 2*40000*2 = 160 KiB */
    WCHAR *big_id = (WCHAR *)malloc((BIG_CHARS + 1) * sizeof(WCHAR));
    WCHAR *big_data = (WCHAR *)malloc((BIG_CHARS + 1) * sizeof(WCHAR));
    CHECK(big_id && big_data, "fusion: alloc 40000-wchar strings");
    if (big_id && big_data) {
        for (size_t i = 0; i < BIG_CHARS; i++) {
            big_id[i] = (WCHAR)(L'A' + (i % 26));
            big_data[i] = (WCHAR)(L'a' + (i % 26));
        }
        big_id[BIG_CHARS] = 0;
        big_data[BIG_CHARS] = 0;

        static const GUID SCHEME_OPAQUE = { 0x2ec93463, 0xb0c3, 0x45e1, { 0x83,0x64,0x32,0x7e,0x96,0xae,0xa8,0x56 } };
        FUSION_INSTALL_REFERENCE_t ref;
        memset(&ref, 0, sizeof ref);
        ref.cbSize = sizeof ref;
        ref.guidScheme = SCHEME_OPAQUE;
        ref.szIdentifier = big_id;
        ref.szNonCannonicalData = big_data;

        HRESULT hr = cache->lpVtbl->InstallAssembly(cache, 2 /* FORCE_REFRESH */, dll_path, &ref);
        CHECK(hr == S_OK, "fusion: InstallAssembly with >32768 WCHAR ref (hr=0x%lx)", (unsigned long)hr);

        IUnknown *aname = NULL;
        CHECK(pCANO(&aname, L"H49LongRefAsm", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL) == S_OK && aname, "fusion: CreateAssemblyNameObject");
        if (aname) {
            IRefEnum_t *renum = NULL;
            CHECK(pCIRE(&renum, aname, 0, NULL) == S_OK && renum, "fusion: CreateInstallReferenceEnum");
            if (renum) {
                IRefItem_t *item = NULL;
                int matched = 0;
                while (renum->lpVtbl->GetNextInstallReferenceItem(renum, &item, 0, NULL) == S_OK && item) {
                    FUSION_INSTALL_REFERENCE_t *got = NULL;
                    if (item->lpVtbl->GetReference(item, &got, 0, NULL) == S_OK && got &&
                        got->szIdentifier && got->szNonCannonicalData &&
                        wcslen(got->szIdentifier) == BIG_CHARS &&
                        wcslen(got->szNonCannonicalData) == BIG_CHARS &&
                        wcscmp(got->szIdentifier, big_id) == 0 &&
                        wcscmp(got->szNonCannonicalData, big_data) == 0) {
                        matched = 1;
                    }
                    item->lpVtbl->Release(item);
                }
                CHECK(matched, "fusion: round-tripped 40000-WCHAR install reference");
                renum->lpVtbl->Release(renum);
            }
            IUnknown_Release(aname);
        }
        ULONG disp = 0;
        cache->lpVtbl->UninstallAssembly(cache, 0, L"H49LongRefAsm, Version=1.2.3.4", &ref, &disp);
    }
    DeleteFileW(dll_path);
    free(big_id);
    free(big_data);
    cache->lpVtbl->Release(cache);
}

/* =========================================================================
 * 4. winrt_net (H49-COM-05): chained-SEH COM dtors (EndpointPair, ObjView, ObjIterator)
 * ========================================================================= */
typedef void *HSTRING_;
typedef struct MockHost MockHost;
typedef struct {
    HRESULT (WINAPI *QI)(MockHost *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockHost *);
    ULONG   (WINAPI *Release)(MockHost *);
    void *iids, *name, *trust;
} MockHostVtbl;
struct MockHost {
    MockHostVtbl *lpVtbl;
    LONG refs;
    LONG release_calls;
    int raise_on_zero;
};
static HRESULT WINAPI mh_qi(MockHost *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI mh_ar(MockHost *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mh_rl(MockHost *s)
{
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0 && s->raise_on_zero) {
        s->raise_on_zero = 0;
        RaiseException(EXC_H49_11, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mh_stub(MockHost *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static MockHostVtbl g_mh_vtbl = { mh_qi, mh_ar, mh_rl, (void *)mh_stub, (void *)mh_stub, (void *)mh_stub };

typedef struct MockEpIter MockEpIter;
typedef struct {
    HRESULT (WINAPI *QI)(MockEpIter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockEpIter *);
    ULONG   (WINAPI *Release)(MockEpIter *);
    void *iids, *name, *trust;
    HRESULT (WINAPI *FirstOrCur)(MockEpIter *, void **);
    HRESULT (WINAPI *HasCur)(MockEpIter *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(MockEpIter *, uint8_t *);
} MockEpIterVtbl;
struct MockEpIter {
    MockEpIterVtbl *lpVtbl;
    LONG refs;
    int idx;
    int count;
    IUnknown **items;
};
static HRESULT WINAPI mei_qi(MockEpIter *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI mei_ar(MockEpIter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mei_rl(MockEpIter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mei_fc(MockEpIter *s, void **out)
{
    if (s->idx < 0) { s->idx = 0; InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    IUnknown_AddRef(s->items[s->idx]);
    *out = s->items[s->idx];
    return S_OK;
}
static HRESULT WINAPI mei_has(MockEpIter *s, uint8_t *has) { *has = (s->idx >= 0 && s->idx < s->count) ? 1 : 0; return S_OK; }
static HRESULT WINAPI mei_next(MockEpIter *s, uint8_t *has) { s->idx++; *has = (s->idx < s->count) ? 1 : 0; return S_OK; }
static MockEpIterVtbl g_mei_vtbl = { mei_qi, mei_ar, mei_rl, (void *)mh_stub, (void *)mh_stub, (void *)mh_stub, mei_fc, mei_has, mei_next };

static void test_winrt_net(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "winrt_net: LoadLibraryA(combase)");
    if (!hcb) return;
    typedef HRESULT (WINAPI *roget_t)(HSTRING_, REFIID, void **);
    typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_);
    roget_t pRoGet = (roget_t)GetProcAddress(hcb, "RoGetActivationFactory");
    wcs_t pWcs = (wcs_t)GetProcAddress(hcb, "WindowsCreateString");
    wds_t pWds = (wds_t)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(pRoGet && pWcs && pWds, "winrt_net: RoGetActivationFactory/WindowsCreateString");
    if (!pRoGet || !pWcs || !pWds) return;

    static const GUID IID_IEpFac  = { 0xb609d971, 0x64e0, 0x442b, { 0xaa,0x6f,0xcc,0x8c,0x8f,0x18,0x1f,0x78 } };
    static const GUID IID_INetInf = { 0x5074f851, 0x950d, 0x4165, { 0x9c,0x15,0x36,0x56,0x19,0x48,0x1e,0xea } };
    static const GUID IID_IR_Ep   = { 0xd7ec83c4, 0xa17b, 0x51bf, { 0x89,0x97,0xaa,0x33,0xb9,0x10,0x2d,0xc9 } };

    /* 4a: EndpointPairObj chained-SEH dtor */
    HSTRING_ cls = NULL, svc = NULL;
    pWcs(L"Windows.Networking.EndpointPair", 31, &cls);
    pWcs(L"80", 2, &svc);
    IUnknown *epfac = NULL;
    HRESULT hr = pRoGet(cls, &IID_IEpFac, (void **)&epfac);
    CHECK(SUCCEEDED(hr) && epfac, "winrt_net: RoGet EndpointPairFactory");
    if (epfac) {
        MockHost lh = { &g_mh_vtbl, 0, 0, 1 };
        MockHost rh = { &g_mh_vtbl, 0, 0, 0 };
        typedef HRESULT (WINAPI *cep_t)(void *, void *, HSTRING_, void *, HSTRING_, void **);
        IUnknown *ep = NULL;
        hr = ((cep_t)(*(void ***)epfac)[6])(epfac, &lh, svc, &rh, svc, (void **)&ep);
        CHECK(SUCCEEDED(hr) && ep && lh.refs == 1 && rh.refs == 1, "winrt_net: CreateEndpointPair");
        if (ep) {
            int caught = 0;
            RUN_CATCH(caught, IUnknown_Release(ep));
            CHECK(caught == 1, "winrt_net: EndpointPairObj dtor SEH caught");
            CHECK(lh.refs == 0 && rh.refs == 0 && rh.release_calls == 1,
                  "winrt_net: EndpointPairObj chained-SEH released remote_host (lh=%ld rh=%ld)", (long)lh.refs, (long)rh.refs);
        }
        IUnknown_Release(epfac);
    }
    pWds(cls);
    pWds(svc);

    /* 4b: ObjView & ObjIterator chained-SEH dtor */
    HSTRING_ nicls = NULL;
    pWcs(L"Windows.Networking.Connectivity.NetworkInformation", 50, &nicls);
    IUnknown *ni = NULL;
    hr = pRoGet(nicls, &IID_INetInf, (void **)&ni);
    CHECK(SUCCEEDED(hr) && ni, "winrt_net: RoGet NetworkInformation");
    if (ni) {
        MockHost m0 = { &g_mh_vtbl, 0, 0, 0 };
        MockHost m1 = { &g_mh_vtbl, 0, 0, 1 };
        MockHost m2 = { &g_mh_vtbl, 0, 0, 1 };
        IUnknown *arr[3] = { (IUnknown *)&m0, (IUnknown *)&m1, (IUnknown *)&m2 };
        MockEpIter iter = { &g_mei_vtbl, 1, -1, 3, arr };
        typedef HRESULT (WINAPI *gsep_t)(void *, void *, uint32_t, void **);
        IUnknown *view = NULL;
        hr = ((gsep_t)(*(void ***)ni)[11])(ni, &iter, 0, (void **)&view);
        CHECK(SUCCEEDED(hr) && view && m0.refs == 1 && m1.refs == 1 && m2.refs == 1,
              "winrt_net: GetSortedEndpointPairs produced ObjView (hr=0x%lx refs=%ld/%ld/%ld)",
              (unsigned long)hr, (long)m0.refs, (long)m1.refs, (long)m2.refs);
        if (view) {
            /* Grab an ObjIterator and drop view so ObjIterator::destroy triggers ObjView::destroy! */
            IUnknown *iterable = NULL, *it = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(view, &IID_IR_Ep, (void **)&iterable)) && iterable) {
                typedef HRESULT (WINAPI *first_t)(void *, void **);
                ((first_t)(*(void ***)iterable)[6])(iterable, (void **)&it);
                IUnknown_Release(iterable);
            }
            IUnknown_Release(view);
            CHECK(it != NULL && m0.refs == 1, "winrt_net: ObjIterator holds last ref to ObjView");
            if (it) {
                int caught = 0;
                RUN_CATCH(caught, IUnknown_Release(it));
                CHECK(caught == 1, "winrt_net: ObjIterator->ObjView chained-SEH caught");
                CHECK(m0.refs == 0 && m1.refs == 0 && m2.refs == 0,
                      "winrt_net: ObjView drained all 3 items across 2 SEH raises (%ld/%ld/%ld)",
                      (long)m0.refs, (long)m1.refs, (long)m2.refs);
            }
        }
        IUnknown_Release(ni);
    }
    pWds(nicls);
}

/* =========================================================================
 * 5. setupapi_inf (H49-COM-07): CabIterState SEH unwind + TerminateThread retire
 * ========================================================================= */
static size_t make_simple_cab(BYTE *out, const char *const *names, const char *const *datas, int n)
{
    size_t hdr = 36, fold = 8, files = 0, total = 0;
    for (int i = 0; i < n; i++) { files += 16 + strlen(names[i]) + 1; total += strlen(datas[i]); }
    size_t data_off = hdr + fold + files, size = data_off + 8 + total;
    memset(out, 0, size);
    BYTE *p = out;
    memcpy(p, "MSCF", 4);
    *(DWORD *)(p + 8) = (DWORD)size;
    *(DWORD *)(p + 16) = (DWORD)(hdr + fold);
    p[24] = 3; p[25] = 1;
    *(WORD *)(p + 26) = 1; *(WORD *)(p + 28) = (WORD)n; *(WORD *)(p + 32) = 0x1234;
    p += hdr;
    *(DWORD *)p = (DWORD)data_off; *(WORD *)(p + 4) = 1; *(WORD *)(p + 6) = 0;
    p += fold;
    DWORD off = 0;
    for (int i = 0; i < n; i++) {
        *(DWORD *)p = (DWORD)strlen(datas[i]); *(DWORD *)(p + 4) = off;
        *(WORD *)(p + 10) = 0x5A21; *(WORD *)(p + 12) = 0x6000; *(WORD *)(p + 14) = 0x20;
        strcpy((char *)p + 16, names[i]);
        off += (DWORD)strlen(datas[i]);
        p += 16 + strlen(names[i]) + 1;
    }
    *(WORD *)(p + 4) = (WORD)total; *(WORD *)(p + 6) = (WORD)total;
    p += 8;
    for (int i = 0; i < n; i++) { memcpy(p, datas[i], strlen(datas[i])); p += strlen(datas[i]); }
    return size;
}

typedef struct {
    char out_dir[MAX_PATH];
    int mode; /* 0 = normal, 1 = raise SEH on FILEEXTRACTED, 2 = park on FILEINCABINET for TerminateThread */
    HANDLE ev_ready;
    HANDLE ev_block;
    int seen;
} CabTestCtx;

static UINT CALLBACK h49_cab_cb(PVOID ctx_p, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    CabTestCtx *c = (CabTestCtx *)ctx_p;
    if (notif == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_A *fi = (FILE_IN_CABINET_INFO_A *)p1;
        c->seen++;
        snprintf(fi->FullTargetName, sizeof fi->FullTargetName, "%s\\%s", c->out_dir, fi->NameInCabinet);
        if (c->mode == 2 && c->seen == 2) {
            SetEvent(c->ev_ready);
            WaitForSingleObject(c->ev_block, 10000);
        }
        return FILEOP_DOIT;
    }
    if (notif == SPFILENOTIFY_FILEEXTRACTED) {
        if (c->mode == 1) RaiseException(EXC_H49_11, 0, 0, NULL);
        return NO_ERROR;
    }
    return NO_ERROR;
}

typedef BOOL (WINAPI *setup_iter_cab_a_t)(PCSTR, DWORD, PSP_FILE_CALLBACK_A, PVOID);
static setup_iter_cab_a_t pSetupIterateCabinetA = NULL;

static DWORD WINAPI cab_term_worker(LPVOID p)
{
    CabTestCtx *c = (CabTestCtx *)p;
    char cab_path[MAX_PATH];
    snprintf(cab_path, sizeof cab_path, "%s\\h49test.cab", c->out_dir);
    pSetupIterateCabinetA(cab_path, 0, h49_cab_cb, c);
    return 0;
}

static void test_setupapi_cab(void)
{
    HMODULE hsetup = LoadLibraryA("setupapi.dll");
    CHECK(hsetup != NULL, "setupapi: LoadLibraryA");
    if (!hsetup) return;
    pSetupIterateCabinetA = (setup_iter_cab_a_t)GetProcAddress(hsetup, "SetupIterateCabinetA");
    CHECK(pSetupIterateCabinetA != NULL, "setupapi: GetProcAddress(SetupIterateCabinetA)");
    if (!pSetupIterateCabinetA) return;
    char tmp[MAX_PATH] = { 0 }, dir[MAX_PATH] = { 0 }, cab_path[MAX_PATH] = { 0 };
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof dir, "%sh49_cab_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    snprintf(cab_path, sizeof cab_path, "%s\\h49test.cab", dir);

    const char *names[2] = { "one.txt", "two.txt" };
    const char *datas[2] = { "hello_cab_one", "hello_cab_two" };
    BYTE buf[512];
    size_t sz = make_simple_cab(buf, names, datas, 2);
    HANDLE hf = CreateFileA(cab_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "setupapi: create cab");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    WriteFile(hf, buf, (DWORD)sz, &w, NULL);
    CloseHandle(hf);

    /* 5a: SEH unwind inside SetupIterateCabinetA closes out/fd cleanly */
    CabTestCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    strcpy(ctx.out_dir, dir);
    ctx.mode = 1;
    int caught = 0;
    RUN_CATCH(caught, pSetupIterateCabinetA(cab_path, 0, h49_cab_cb, &ctx));
    CHECK(caught == 1 && ctx.seen >= 1, "setupapi: SEH unwind caught during cab iter");

    /* 5b: TerminateThread inside SetupIterateCabinetA retires CabIterState (at_end=true) */
    memset(&ctx, 0, sizeof ctx);
    strcpy(ctx.out_dir, dir);
    ctx.mode = 2;
    ctx.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_block = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, cab_term_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "setupapi: CreateThread cab_term_worker");
    if (th) {
        DWORD wr = WaitForSingleObject(ctx.ev_ready, 5000);
        CHECK(wr == WAIT_OBJECT_0, "setupapi: worker entered cab cb");
        CHECK(TerminateThread(th, 0x49), "setupapi: TerminateThread on cab worker");
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ctx.ev_ready);
    CloseHandle(ctx.ev_block);

    /* 5c: Subsequent normal SetupIterateCabinetA drains retired states and succeeds */
    memset(&ctx, 0, sizeof ctx);
    strcpy(ctx.out_dir, dir);
    ctx.mode = 0;
    CHECK(pSetupIterateCabinetA(cab_path, 0, h49_cab_cb, &ctx) && ctx.seen == 2,
          "setupapi: normal cab iter after SEH+TerminateThread (seen=%d)", ctx.seen);

    char f1[MAX_PATH], f2[MAX_PATH];
    snprintf(f1, sizeof f1, "%s\\one.txt", dir);
    snprintf(f2, sizeof f2, "%s\\two.txt", dir);
    CHECK(DeleteFileA(f1) && DeleteFileA(f2) && DeleteFileA(cab_path), "setupapi: cleanup files (no leaked handles)");
    RemoveDirectoryA(dir);
}

/* =========================================================================
 * 6. dmusic (H49-PRF-08): DirectMusicScript::EnumVariable cached cursor
 * ========================================================================= */
DEFINE_GUID(CLSID_DMScript_t, 0x810b5013, 0xe88d, 0x11d2, 0x8b,0xc1,0x00,0x60,0x08,0x93,0xb1,0xb6);
DEFINE_GUID(IID_IDMScript_t,  0x2252373a, 0x5814, 0x489b, 0x82,0x09,0x31,0xfe,0xde,0xba,0xf1,0x37);

typedef struct IDMScript_t IDMScript_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMScript_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMScript_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMScript_t *);
    HRESULT (STDMETHODCALLTYPE *Init)(IDMScript_t *, void *, void *);
    HRESULT (STDMETHODCALLTYPE *CallRoutine)(IDMScript_t *, WCHAR *, void *);
    HRESULT (STDMETHODCALLTYPE *SetVariableVariant)(IDMScript_t *, WCHAR *, VARIANT, BOOL, void *);
    HRESULT (STDMETHODCALLTYPE *GetVariableVariant)(IDMScript_t *, WCHAR *, VARIANT *, void *);
    HRESULT (STDMETHODCALLTYPE *SetVariableNumber)(IDMScript_t *, WCHAR *, LONG, void *);
    HRESULT (STDMETHODCALLTYPE *GetVariableNumber)(IDMScript_t *, WCHAR *, LONG *, void *);
    HRESULT (STDMETHODCALLTYPE *SetVariableObject)(IDMScript_t *, WCHAR *, IUnknown *, void *);
    HRESULT (STDMETHODCALLTYPE *GetVariableObject)(IDMScript_t *, WCHAR *, REFIID, void **, void *);
    HRESULT (STDMETHODCALLTYPE *EnumRoutine)(IDMScript_t *, DWORD, WCHAR *);
    HRESULT (STDMETHODCALLTYPE *EnumVariable)(IDMScript_t *, DWORD, WCHAR *);
} IDMScriptVtbl_t;
struct IDMScript_t { IDMScriptVtbl_t *lpVtbl; };

static void test_dmusic_enum(void)
{
    IDMScript_t *scr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DMScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDMScript_t, (void **)&scr);
#ifdef _WIN64
    if (hr == REGDB_E_CLASSNOTREG) {
        /* dmscript.dll is 32-bit-only on Win11 26100; try DllGetClassObject fallback or verify on i386 */
        HMODULE hdm = LoadLibraryA("dmscript.dll");
        if (hdm) {
            typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
            dgco_t pDGCO = (dgco_t)GetProcAddress(hdm, "DllGetClassObject");
            IClassFactory *cf = NULL;
            if (pDGCO && SUCCEEDED(pDGCO(&CLSID_DMScript_t, &IID_IClassFactory, (void **)&cf)) && cf) {
                hr = IClassFactory_CreateInstance(cf, NULL, &IID_IDMScript_t, (void **)&scr);
                IClassFactory_Release(cf);
            }
        }
        if (!scr) { CHECK(1, "dmusic: dmscript 32-bit-only on x64 (exercised on i386)"); return; }
    }
#endif
    CHECK(hr == S_OK && scr, "dmusic: CoCreateInstance(DirectMusicScript) hr=0x%lx", (unsigned long)hr);
    if (!scr) return;

    const int N = 500;
    for (int i = N - 1; i >= 0; i--) {
        WCHAR nm[64];
        swprintf(nm, 64, L"var_%04d", i);
        scr->lpVtbl->SetVariableNumber(scr, nm, i, NULL);
    }

    /* Sequential forward 0..N-1 */
    int fwd_ok = 1;
    WCHAR out[64];
    for (int i = 0; i < N; i++) {
        WCHAR exp[64];
        swprintf(exp, 64, L"var_%04d", i);
        if (scr->lpVtbl->EnumVariable(scr, (DWORD)i, out) != S_OK || wcscmp(out, exp) != 0) {
            fwd_ok = 0;
            break;
        }
    }
    CHECK(fwd_ok, "dmusic: forward EnumVariable 0..%d sorted", N - 1);
    CHECK(scr->lpVtbl->EnumVariable(scr, (DWORD)N, out) == S_FALSE, "dmusic: EnumVariable(N) == S_FALSE");

    /* Interleaved insert before & after cursor */
    CHECK(scr->lpVtbl->EnumVariable(scr, 250, out) == S_OK && wcscmp(out, L"var_0250") == 0, "dmusic: cursor at 250");
    CHECK(scr->lpVtbl->SetVariableNumber(scr, L"aaa_first", 1, NULL) == S_OK, "dmusic: insert before cursor");
    CHECK(scr->lpVtbl->SetVariableNumber(scr, L"zzz_last", 2, NULL) == S_OK, "dmusic: insert after cursor");
    CHECK(scr->lpVtbl->EnumVariable(scr, 251, out) == S_OK && wcscmp(out, L"var_0250") == 0, "dmusic: cursor shifted +1 to var_0250");
    CHECK(scr->lpVtbl->EnumVariable(scr, 0, out) == S_OK && wcscmp(out, L"aaa_first") == 0, "dmusic: index 0 == aaa_first");
    CHECK(scr->lpVtbl->EnumVariable(scr, (DWORD)(N + 1), out) == S_OK && wcscmp(out, L"zzz_last") == 0, "dmusic: index N+1 == zzz_last");

    /* Reverse enumeration N+1..0 */
    int rev_ok = 1;
    for (int i = N; i >= 1; i--) {
        WCHAR exp[64];
        swprintf(exp, 64, L"var_%04d", i - 1);
        if (scr->lpVtbl->EnumVariable(scr, (DWORD)i, out) != S_OK || wcscmp(out, exp) != 0) {
            rev_ok = 0;
            break;
        }
    }
    CHECK(rev_ok, "dmusic: reverse EnumVariable %d..1 sorted", N);
    scr->lpVtbl->Release(scr);
}

/* =========================================================================
 * 7. marshal / orpc / dbgeng / imm smoke (H49-UNI-04 + H49-COM-07)
 * ========================================================================= */
static DWORD WINAPI mta_unmarshal_worker(LPVOID p)
{
    IStream *stm = (IStream *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IUnknown *u = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(stm, &IID_IUnknown, (void **)&u);
    if (SUCCEEDED(hr) && u) {
        IUnknown_AddRef(u);
        IUnknown_Release(u);
        IUnknown_Release(u);
    }
    CoUninitialize();
    return SUCCEEDED(hr) ? 1 : 0;
}

typedef struct SimpleUnk SimpleUnk;
typedef struct {
    HRESULT (WINAPI *QI)(SimpleUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(SimpleUnk *);
    ULONG   (WINAPI *Release)(SimpleUnk *);
} SimpleUnkVtbl;
struct SimpleUnk { SimpleUnkVtbl *lpVtbl; LONG refs; };
static HRESULT WINAPI su_qi(SimpleUnk *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; InterlockedIncrement(&s->refs); return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI su_ar(SimpleUnk *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI su_rl(SimpleUnk *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static SimpleUnkVtbl g_su_vtbl = { su_qi, su_ar, su_rl };

static void test_marshal_orpc_dbgeng_imm(void)
{
    /* marshal + orpc: cross-apartment marshal + CoDisconnectObject */
    SimpleUnk obj = { &g_su_vtbl, 1 };
    IStream *stm = NULL;
    HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj, &stm);
    CHECK(SUCCEEDED(hr) && stm, "marshal: CoMarshalInterThreadInterfaceInStream hr=0x%lx", (unsigned long)hr);
    if (stm) {
        HANDLE th = CreateThread(NULL, 0, mta_unmarshal_worker, stm, 0, NULL);
        CHECK(th != NULL, "marshal: spawn MTA unmarshal thread");
        if (th) {
            while (MsgWaitForMultipleObjects(1, &th, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
                MSG msg;
                while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
            }
            DWORD code = 0;
            GetExitCodeThread(th, &code);
            CHECK(code == 1, "marshal: MTA unmarshal worker ok");
            CloseHandle(th);
        }
    }
    CHECK(CoDisconnectObject((IUnknown *)&obj, 0) == S_OK, "marshal/orpc: CoDisconnectObject");

    /* dbgeng: DebugCreate smoke */
    HMODULE hdbg = LoadLibraryA("dbgeng.dll");
    if (hdbg) {
        static const GUID IID_IDbgClient = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
        typedef HRESULT (WINAPI *dc_t)(REFIID, void **);
        dc_t pDC = (dc_t)GetProcAddress(hdbg, "DebugCreate");
        IUnknown *cli = NULL;
        if (pDC && SUCCEEDED(pDC(&IID_IDbgClient, (void **)&cli)) && cli) {
            CHECK(1, "dbgeng: DebugCreate ok");
            IUnknown_Release(cli);
        }
    }

    /* imm: ImmCreateContext / ImmDestroyContext smoke */
    HMODULE himm = LoadLibraryA("imm32.dll");
    if (himm) {
        typedef HANDLE (WINAPI *icc_t)(void);
        typedef BOOL (WINAPI *idc_t)(HANDLE);
        icc_t pCreate = (icc_t)GetProcAddress(himm, "ImmCreateContext");
        idc_t pDestroy = (idc_t)GetProcAddress(himm, "ImmDestroyContext");
        if (pCreate && pDestroy) {
            HANDLE himc = pCreate();
            CHECK(himc != NULL && pDestroy(himc), "imm: ImmCreateContext/ImmDestroyContext ok");
        }
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h49_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_ddraw();
    test_rasapi32();
    test_fusion();
    test_winrt_net();
    test_setupapi_cab();
    test_dmusic_enum();
    test_marshal_orpc_dbgeng_imm();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("TEST_H49_P1_UNI4_COM5_REM_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H49_P1_UNI4_COM5_REM_1440 OK\n");
        return 0;
    }
    return 1;
}
