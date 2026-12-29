/* Bug Hunt 33 P1/P2 (dwrite, dcomp, rpcrt4_ext, p3_adsldpc, builtin_programs, fusion, spawn, shobj):
 * 1. dwrite: H33-PERF-05 (rcache for HasCharacter/GetMetrics/GetMetrics1/IsSymbolFont/GetGlyphCount
 *    including concurrent multi-thread readers), H33-AV-01 (LocalLoader::CreateStreamFromKey cache rehash),
 *    H33-AV-02 (Font::GetFontFamily, FontCollection::GetFontFamily, Font::HasCharacter,
 *    FontFace3::GetFontFaceReference, FontFace/Font::GetMetrics fault-safe *out probes & rollback).
 * 2. dcomp: H31-GFX-04 #6 & FactoryMedia siblings (DCompositionCreateSurfaceHandle RO rollback,
 *    FactoryMedia QueryInterface/CreateSwapChainForCompositionSurfaceHandle/CreateDecodeSwapChain RO out
 *    and SEH unwind refcount preservation).
 * 3. rpcrt4_ext: H33-AV-01 (RpcSsAllocate/Free >40 allocs crossing unordered_set prime rehashes,
 *    NdrpGetTypeGenCookie/ReleaseTypeGenCookie >20 cookies crossing rehash).
 * 4. p3_adsldpc: H33-AV-01 (LdapOpenObject2/CloseObject >20 sessions, LdapAddS/SearchS/FirstEntry/
 *    FirstAttribute/NextAttribute >20 iterators crossing g_attr_iters prime rehashes).
 * 5. fusion + builtin_programs: H33-CIO-06 (durable GAC InstallAssembly/QueryAssemblyInfo/UninstallAssembly
 *    with tt_fd_sync + ver_dir_fd sync, plus builtin stub presence check).
 * 6. spawn + shobj: H33-UNIFY-08 (job-chain spill file via 20 nested jobs on a suspended child process,
 *    named mutex/section/private-namespace creation under concurrent SuspendThread/ResumeThread).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <fusion.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. DirectWrite (H33-PERF-05, H33-AV-01, H33-AV-02) ---- */

struct dw_worker_ctx {
    IDWriteFontFace *face;
    IDWriteFontFace1 *face1;
    IDWriteFontFace3 *face3;
    IDWriteFont *font;
    DWRITE_FONT_METRICS ref_m;
    DWRITE_FONT_METRICS1 ref_m1;
    BOOL ref_sym;
    UINT16 ref_gc;
    BOOL ref_has_a;
    BOOL ref_has_missing;
    volatile LONG bad;
};

static DWORD WINAPI dw_reader_thread(void *arg)
{
    struct dw_worker_ctx *c = (struct dw_worker_ctx *)arg;
    for (int i = 0; i < 400; i++) {
        DWRITE_FONT_METRICS m;
        memset(&m, 0xCC, sizeof m);
        IDWriteFontFace_GetMetrics(c->face, &m);
        if (memcmp(&m, &c->ref_m, sizeof m) != 0) InterlockedIncrement(&c->bad);

        if (c->face1) {
            DWRITE_FONT_METRICS1 m1;
            memset(&m1, 0xCC, sizeof m1);
            IDWriteFontFace1_GetMetrics(c->face1, &m1);
            if (memcmp(&m1, &c->ref_m1, sizeof m1) != 0) InterlockedIncrement(&c->bad);
        }
        if (IDWriteFontFace_IsSymbolFont(c->face) != c->ref_sym)
            InterlockedIncrement(&c->bad);
        if (IDWriteFontFace_GetGlyphCount(c->face) != c->ref_gc)
            InterlockedIncrement(&c->bad);
        if (c->face3) {
            if (IDWriteFontFace3_HasCharacter(c->face3, 'A') != c->ref_has_a)
                InterlockedIncrement(&c->bad);
            if (IDWriteFontFace3_HasCharacter(c->face3, 0x10FFFDu) != c->ref_has_missing)
                InterlockedIncrement(&c->bad);
        }
        BOOL ex = FALSE;
        if (IDWriteFont_HasCharacter(c->font, 'A', &ex) != S_OK || ex != c->ref_has_a)
            InterlockedIncrement(&c->bad);
    }
    return 0;
}

static void test_dwrite(void *ro_page)
{
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryW(dwrite.dll)");
    if (!dw) return;
    typedef HRESULT (WINAPI *pDWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pDWriteCreateFactory pCreate = (pDWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL, "GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (coll) {
        /* H33-AV-02: Collection::GetFontFamily with RO pointer */
        hr = IDWriteFontCollection_GetFontFamily(coll, 0, (IDWriteFontFamily **)ro_page);
        CHECK(hr == E_INVALIDARG, "Collection::GetFontFamily RO hr=%#lx", (unsigned long)hr);

        IDWriteFontFamily *fam = NULL;
        hr = IDWriteFontCollection_GetFontFamily(coll, 0, &fam);
        CHECK(hr == S_OK && fam != NULL, "Collection::GetFontFamily(0) hr=%#lx", (unsigned long)hr);
        if (fam) {
            IDWriteFont *font = NULL;
            hr = IDWriteFontFamily_GetFont(fam, 0, &font);
            CHECK(hr == S_OK && font != NULL, "FontFamily::GetFont(0) hr=%#lx", (unsigned long)hr);
            if (font) {
                /* H33-AV-02: Font::GetFontFamily valid + NULL + RO out pointer */
                hr = IDWriteFont_GetFontFamily(font, NULL);
                CHECK(hr == E_INVALIDARG, "Font::GetFontFamily NULL hr=%#lx", (unsigned long)hr);
                hr = IDWriteFont_GetFontFamily(font, (IDWriteFontFamily **)ro_page);
                CHECK(hr == E_INVALIDARG, "Font::GetFontFamily RO hr=%#lx", (unsigned long)hr);
                IDWriteFontFamily *fam2 = NULL;
                hr = IDWriteFont_GetFontFamily(font, &fam2);
                CHECK(hr == S_OK && fam2 != NULL, "Font::GetFontFamily valid hr=%#lx", (unsigned long)hr);
                if (fam2) IDWriteFontFamily_Release(fam2);

                /* H33-AV-02: Font::HasCharacter RO pointer + valid */
                hr = IDWriteFont_HasCharacter(font, 'A', (BOOL *)ro_page);
                CHECK(hr == E_INVALIDARG, "Font::HasCharacter RO hr=%#lx", (unsigned long)hr);
                BOOL fhas = FALSE;
                hr = IDWriteFont_HasCharacter(font, 'A', &fhas);
                CHECK(hr == S_OK, "Font::HasCharacter('A') hr=%#lx", (unsigned long)hr);

                /* Fault-safe GetMetrics with RO pointer */
                IDWriteFont_GetMetrics(font, (DWRITE_FONT_METRICS *)ro_page);

                IDWriteFontFace *face = NULL;
                hr = IDWriteFont_CreateFontFace(font, &face);
                CHECK(hr == S_OK && face != NULL, "Font::CreateFontFace hr=%#lx", (unsigned long)hr);
                if (face) {
                    IDWriteFontFace1 *face1 = NULL;
                    IDWriteFontFace3 *face3 = NULL;
                    IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&face1);
                    IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace3, (void **)&face3);

                    /* H33-AV-02: FontFace3::GetFontFaceReference RO + valid */
                    if (face3) {
                        hr = IDWriteFontFace3_GetFontFaceReference(face3, (IDWriteFontFaceReference **)ro_page);
                        CHECK(hr == E_INVALIDARG, "FontFace3::GetFontFaceReference RO hr=%#lx", (unsigned long)hr);
                        IDWriteFontFaceReference *fref = NULL;
                        hr = IDWriteFontFace3_GetFontFaceReference(face3, &fref);
                        CHECK(hr == S_OK && fref != NULL, "FontFace3::GetFontFaceReference valid hr=%#lx", (unsigned long)hr);
                        if (fref) IDWriteFontFaceReference_Release(fref);
                    }

                    /* Fault-safe FontFace::GetMetrics with RO pointer (cold & warm) */
                    IDWriteFontFace_GetMetrics(face, (DWRITE_FONT_METRICS *)ro_page);
                    DWRITE_FONT_METRICS m0, m1;
                    memset(&m0, 0xAA, sizeof m0);
                    memset(&m1, 0x55, sizeof m1);
                    IDWriteFontFace_GetMetrics(face, &m0);
                    IDWriteFontFace_GetMetrics(face, &m1);
                    CHECK(m0.designUnitsPerEm > 0 && memcmp(&m0, &m1, sizeof m0) == 0,
                          "FontFace::GetMetrics cold vs cached mismatch (upem=%u)", (unsigned)m0.designUnitsPerEm);
                    IDWriteFontFace_GetMetrics(face, (DWRITE_FONT_METRICS *)ro_page);

                    DWRITE_FONT_METRICS1 fm1_a, fm1_b;
                    memset(&fm1_a, 0xAA, sizeof fm1_a);
                    memset(&fm1_b, 0x55, sizeof fm1_b);
                    if (face1) {
                        IDWriteFontFace1_GetMetrics(face1, (DWRITE_FONT_METRICS1 *)ro_page);
                        IDWriteFontFace1_GetMetrics(face1, &fm1_a);
                        IDWriteFontFace1_GetMetrics(face1, &fm1_b);
                        CHECK(fm1_a.designUnitsPerEm == m0.designUnitsPerEm && memcmp(&fm1_a, &fm1_b, sizeof fm1_a) == 0,
                              "FontFace1::GetMetrics cold vs cached mismatch");
                        IDWriteFontFace1_GetMetrics(face1, (DWRITE_FONT_METRICS1 *)ro_page);
                    }

                    BOOL sym0 = IDWriteFontFace_IsSymbolFont(face);
                    BOOL sym1 = IDWriteFontFace_IsSymbolFont(face);
                    CHECK(sym0 == sym1, "IsSymbolFont cold vs cached mismatch (%d vs %d)", (int)sym0, (int)sym1);

                    UINT16 gc0 = IDWriteFontFace_GetGlyphCount(face);
                    UINT16 gc1 = IDWriteFontFace_GetGlyphCount(face);
                    CHECK(gc0 > 0 && gc0 == gc1, "GetGlyphCount cold vs cached mismatch (%u vs %u)", (unsigned)gc0, (unsigned)gc1);

                    BOOL has_a0 = face3 ? IDWriteFontFace3_HasCharacter(face3, 'A') : fhas;
                    BOOL has_a1 = face3 ? IDWriteFontFace3_HasCharacter(face3, 'A') : fhas;
                    BOOL has_m0 = face3 ? IDWriteFontFace3_HasCharacter(face3, 0x10FFFDu) : FALSE;
                    BOOL has_m1 = face3 ? IDWriteFontFace3_HasCharacter(face3, 0x10FFFDu) : FALSE;
                    CHECK(has_a0 == has_a1 && has_m0 == has_m1 && has_m0 == FALSE,
                          "HasCharacter cold vs cached mismatch");

                    /* H33-PERF-05: concurrent multi-threaded rcache hammer */
                    struct dw_worker_ctx ctx;
                    memset(&ctx, 0, sizeof ctx);
                    ctx.face = face;
                    ctx.face1 = face1;
                    ctx.face3 = face3;
                    ctx.font = font;
                    ctx.ref_m = m0;
                    ctx.ref_m1 = fm1_a;
                    ctx.ref_sym = sym0;
                    ctx.ref_gc = gc0;
                    ctx.ref_has_a = has_a0;
                    ctx.ref_has_missing = has_m0;
                    HANDLE th[4];
                    for (int i = 0; i < 4; i++)
                        th[i] = CreateThread(NULL, 0, dw_reader_thread, &ctx, 0, NULL);
                    WaitForMultipleObjects(4, th, TRUE, 15000);
                    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
                    CHECK(ctx.bad == 0, "concurrent dwrite rcache mismatches=%ld", (long)ctx.bad);

                    /* H33-AV-01: exercise LocalLoader::CreateStreamFromKey cache insert */
                    UINT32 nfiles = 1;
                    IDWriteFontFile *ff = NULL;
                    if (IDWriteFontFace_GetFiles(face, &nfiles, &ff) == S_OK && ff) {
                        const void *key = NULL;
                        UINT32 ksz = 0;
                        IDWriteFontFileLoader *ldr = NULL;
                        if (IDWriteFontFile_GetReferenceKey(ff, &key, &ksz) == S_OK &&
                            IDWriteFontFile_GetLoader(ff, &ldr) == S_OK && ldr) {
                            IDWriteFontFileStream *stm = NULL;
                            hr = IDWriteFontFileLoader_CreateStreamFromKey(ldr, key, ksz, &stm);
                            CHECK(hr == S_OK && stm != NULL, "CreateStreamFromKey hr=%#lx", (unsigned long)hr);
                            if (stm) IDWriteFontFileStream_Release(stm);
                            IDWriteFontFileLoader_Release(ldr);
                        }
                        IDWriteFontFile_Release(ff);
                    }

                    if (face3) IDWriteFontFace3_Release(face3);
                    if (face1) IDWriteFontFace1_Release(face1);
                    IDWriteFontFace_Release(face);
                }
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
        IDWriteFontCollection_Release(coll);
    }
    IDWriteFactory_Release(fac);
}

/* ---- 2. DirectComposition (H31-GFX-04 #6 & FactoryMedia siblings) ---- */

static const GUID IID_IDXGIFactoryMedia_t = {
    0x41e7d1f2, 0xa591, 0x4f7b, { 0xa2, 0xe5, 0xfa, 0x9c, 0x84, 0x3e, 0x1c, 0x12 }
};

typedef struct T_IDXGIFactoryMedia T_IDXGIFactoryMedia;
typedef struct T_IDXGIFactoryMediaVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IDXGIFactoryMedia *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IDXGIFactoryMedia *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IDXGIFactoryMedia *);
    HRESULT (STDMETHODCALLTYPE *CreateSwapChainForCompositionSurfaceHandle)(T_IDXGIFactoryMedia *, IUnknown *, HANDLE, const void *, IUnknown *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateDecodeSwapChainForCompositionSurfaceHandle)(T_IDXGIFactoryMedia *, IUnknown *, HANDLE, const void *, IUnknown *, IUnknown *, void **);
} T_IDXGIFactoryMediaVtbl;
struct T_IDXGIFactoryMedia { const T_IDXGIFactoryMediaVtbl *lpVtbl; };

static void test_dcomp(void *ro_page)
{
    HMODULE dcomp = LoadLibraryW(L"dcomp.dll");
    CHECK(dcomp != NULL, "LoadLibraryW(dcomp.dll)");
    if (!dcomp) return;
    typedef HRESULT (WINAPI *pDcCSH)(DWORD, void *, HANDLE *);
    typedef int64_t (WINAPI *pDcTest)(int);
    pDcCSH pCsh = (pDcCSH)(void *)GetProcAddress(dcomp, "DCompositionCreateSurfaceHandle");
    pDcTest pTest = (pDcTest)(void *)GetProcAddress(dcomp, "TitaniaDcompTest");
    CHECK(pCsh != NULL, "DCompositionCreateSurfaceHandle");
    if (!pCsh) return;

    DWORD h0 = 0, h1 = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h0);
    for (int i = 0; i < 8; i++) {
        HRESULT hr = pCsh(0x3u, NULL, (HANDLE *)ro_page);
        CHECK(FAILED(hr), "DCompositionCreateSurfaceHandle RO hr=%#lx", (unsigned long)hr);
    }
    GetProcessHandleCount(GetCurrentProcess(), &h1);
    CHECK(h1 == h0, "DCompositionCreateSurfaceHandle RO leaked handles (%lu -> %lu)", (unsigned long)h0, (unsigned long)h1);

    HANDLE hs = NULL;
    HRESULT hr = pCsh(0x3u, NULL, &hs);
    CHECK(hr == S_OK && hs != NULL, "DCompositionCreateSurfaceHandle valid hr=%#lx", (unsigned long)hr);
    if (pTest) {
        int64_t raw = pTest(14);
        if (raw != 0 && raw != -3) {
            T_IDXGIFactoryMedia *fm = (T_IDXGIFactoryMedia *)(uintptr_t)raw;
            /* FactoryMedia::QueryInterface RO out + self QI */
            CHECK(fm->lpVtbl->QueryInterface(fm, &IID_IDXGIFactoryMedia_t, (void **)ro_page) == E_POINTER,
                  "FactoryMedia::QI RO out");
            void *qout = NULL;
            CHECK(fm->lpVtbl->QueryInterface(fm, &IID_IDXGIFactoryMedia_t, &qout) == S_OK && qout == fm,
                  "FactoryMedia::QI self");
            if (qout) fm->lpVtbl->Release(fm);
            /* CreateSwapChainForCompositionSurfaceHandle & CreateDecodeSwapChain RO out */
            CHECK(fm->lpVtbl->CreateSwapChainForCompositionSurfaceHandle(fm, NULL, hs, NULL, NULL, (void **)ro_page) == (HRESULT)0x887A0001L,
                  "FactoryMedia::CreateSwapChain RO out");
            CHECK(fm->lpVtbl->CreateDecodeSwapChainForCompositionSurfaceHandle(fm, NULL, hs, NULL, NULL, NULL, (void **)ro_page) == E_POINTER,
                  "FactoryMedia::CreateDecodeSwapChain RO out");
            void *dec = (void *)(uintptr_t)1;
            CHECK(fm->lpVtbl->CreateDecodeSwapChainForCompositionSurfaceHandle(fm, NULL, hs, NULL, NULL, NULL, &dec) == E_NOTIMPL && dec == NULL,
                  "FactoryMedia::CreateDecodeSwapChain valid out");
            fm->lpVtbl->Release(fm);
        }
    }
    if (hs) CloseHandle(hs);
    GetProcessHandleCount(GetCurrentProcess(), &h1);
    CHECK(h1 == h0, "dcomp handle count drifted (%lu -> %lu)", (unsigned long)h0, (unsigned long)h1);
}

/* ---- 3. rpcrt4_ext (H33-AV-01 #14 & siblings) ---- */

static void test_rpcrt4_ext(void)
{
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryW(rpcrt4.dll)");
    if (!rpc) return;
    typedef void (WINAPI *pEn)(void);
    typedef void *(WINAPI *pAlloc)(SIZE_T);
    typedef void (WINAPI *pFree)(void *);
    typedef HRESULT (WINAPI *pGetCookie)(void **);
    typedef HRESULT (WINAPI *pRelCookie)(void *);
    pEn pEnable = (pEn)(void *)GetProcAddress(rpc, "RpcSsEnableAllocate");
    pEn pDisable = (pEn)(void *)GetProcAddress(rpc, "RpcSsDisableAllocate");
    pAlloc pRpcAlloc = (pAlloc)(void *)GetProcAddress(rpc, "RpcSsAllocate");
    pFree pRpcFree = (pFree)(void *)GetProcAddress(rpc, "RpcSsFree");
    pGetCookie pCookie = (pGetCookie)(void *)GetProcAddress(rpc, "NdrpGetTypeGenCookie");
    pRelCookie pRel = (pRelCookie)(void *)GetProcAddress(rpc, "NdrpReleaseTypeGenCookie");
    CHECK(pEnable && pDisable && pRpcAlloc && pRpcFree, "RpcSs* exports");
    if (pEnable && pDisable && pRpcAlloc && pRpcFree) {
        pEnable();
        void *ptrs[64];
        int ok_alloc = 1;
        for (int i = 0; i < 64; i++) {
            ptrs[i] = pRpcAlloc(32);
            if (!ptrs[i]) { ok_alloc = 0; break; }
            memset(ptrs[i], (int)(i + 1), 32);
        }
        CHECK(ok_alloc, "RpcSsAllocate 64 items across rehashes");
        for (int i = 0; i < 64; i++) if (ptrs[i]) pRpcFree(ptrs[i]);
        pDisable();
    }
    if (pCookie && pRel) {
        void *cookies[32];
        memset(cookies, 0, sizeof cookies);
        int ok_c = 1;
        for (int i = 0; i < 32; i++) {
            if (pCookie(&cookies[i]) != S_OK || !cookies[i]) { ok_c = 0; break; }
        }
        CHECK(ok_c, "NdrpGetTypeGenCookie 32 items across rehashes");
        for (int i = 0; i < 32; i++) if (cookies[i]) pRel(cookies[i]);
    }
}

/* ---- 4. p3_adsldpc (H33-AV-01 #13 & siblings) ---- */

typedef struct {
    ULONG mod_op;
    WCHAR *mod_type;
    WCHAR **mod_vals;
} LDAPMODW_T;

static void test_adsldpc(void)
{
    HMODULE ad = LoadLibraryW(L"adsldpc.dll");
    CHECK(ad != NULL, "LoadLibraryW(adsldpc.dll)");
    if (!ad) return;
    typedef HRESULT (WINAPI *pOpen2)(const WCHAR *, const WCHAR *, const WCHAR *, void **, void *, DWORD);
    typedef void (WINAPI *pClose)(void *);
    typedef HRESULT (WINAPI *pAddS)(void *, const WCHAR *, LDAPMODW_T **);
    typedef HRESULT (WINAPI *pSearchS)(void *, const WCHAR *, ULONG, const WCHAR *, WCHAR **, ULONG, void **);
    typedef HRESULT (WINAPI *pFirstEntry)(void *, void *, void **);
    typedef HRESULT (WINAPI *pFirstAttr)(void *, void *, void **, WCHAR **);
    typedef HRESULT (WINAPI *pNextAttr)(void *, void *, void *, WCHAR **);
    typedef void (WINAPI *pAttrFree)(WCHAR *);
    typedef void (WINAPI *pMsgFree)(void *);
    pOpen2 pOpen = (pOpen2)(void *)GetProcAddress(ad, "LdapOpenObject2");
    pClose pCls = (pClose)(void *)GetProcAddress(ad, "LdapCloseObject");
    pAddS pAdd = (pAddS)(void *)GetProcAddress(ad, "LdapAddS");
    pSearchS pSrch = (pSearchS)(void *)GetProcAddress(ad, "LdapSearchS");
    pFirstEntry pFE = (pFirstEntry)(void *)GetProcAddress(ad, "LdapFirstEntry");
    pFirstAttr pFA = (pFirstAttr)(void *)GetProcAddress(ad, "LdapFirstAttribute");
    pNextAttr pNA = (pNextAttr)(void *)GetProcAddress(ad, "LdapNextAttribute");
    pAttrFree pAF = (pAttrFree)(void *)GetProcAddress(ad, "LdapAttributeFree");
    pMsgFree pMF = (pMsgFree)(void *)GetProcAddress(ad, "LdapMsgFree");
    CHECK(pOpen && pCls && pAdd && pSrch && pFE && pFA && pNA && pAF && pMF, "adsldpc Ldap* exports");
    if (!(pOpen && pCls && pAdd && pSrch && pFE && pFA && pNA && pAF && pMF)) return;

    /* 24 sessions crossing g_sessions prime rehashes (1->13->29) */
    void *sessions[24];
    memset(sessions, 0, sizeof sessions);
    int ok_s = 1;
    for (int i = 0; i < 24; i++) {
        if (pOpen(L"h33.local", L"dc1.h33.local", NULL, &sessions[i], NULL, 389) != S_OK || !sessions[i]) {
            ok_s = 0;
            break;
        }
    }
    CHECK(ok_s, "LdapOpenObject2 24 sessions across rehashes");

    if (sessions[0]) {
        WCHAR *v_cn[] = { L"h33user", NULL };
        WCHAR *v_mail[] = { L"h33@example.com", NULL };
        LDAPMODW_T m1 = { 0, L"cn", v_cn };
        LDAPMODW_T m2 = { 0, L"mail", v_mail };
        LDAPMODW_T *mods[] = { &m1, &m2, NULL };
        HRESULT hr = pAdd(sessions[0], L"cn=h33user,dc=h33,dc=local", mods);
        CHECK(hr == S_OK, "LdapAddS hr=%#lx", (unsigned long)hr);

        void *msg = NULL;
        hr = pSrch(sessions[0], L"dc=h33,dc=local", 2, L"(cn=h33user)", NULL, 0, &msg);
        CHECK(hr == S_OK && msg != NULL, "LdapSearchS hr=%#lx", (unsigned long)hr);
        if (msg) {
            void *entry = NULL;
            hr = pFE(sessions[0], msg, &entry);
            CHECK(hr == S_OK && entry != NULL, "LdapFirstEntry hr=%#lx", (unsigned long)hr);
            if (entry) {
                /* 32 concurrent attribute iterators crossing g_attr_iters prime rehashes (1->13->29->59) */
                void *iters[32];
                memset(iters, 0, sizeof iters);
                int ok_it = 1;
                for (int i = 0; i < 32; i++) {
                    WCHAR *a1 = NULL;
                    if (pFA(sessions[0], entry, &iters[i], &a1) != S_OK || !iters[i] || !a1) {
                        ok_it = 0;
                        break;
                    }
                    pAF(a1);
                }
                CHECK(ok_it, "LdapFirstAttribute 32 iterators across rehashes");
                for (int i = 0; i < 32; i++) {
                    if (!iters[i]) continue;
                    int seen = 0;
                    for (int step = 0; step < 16; step++) {
                        WCHAR *ax = NULL;
                        HRESULT nhr = pNA(sessions[0], entry, iters[i], &ax);
                        CHECK(nhr == S_OK, "LdapNextAttribute #%d step=%d hr=%#lx", i, step, (unsigned long)nhr);
                        if (!ax) break;
                        seen++;
                        pAF(ax);
                    }
                    CHECK(seen >= 1, "LdapNextAttribute #%d saw %d attrs", i, seen);
                }
            }
            pMF(msg);
        }
    }
    for (int i = 0; i < 24; i++) if (sessions[i]) pCls(sessions[i]);
}

/* ---- 5. fusion + builtin_programs (H33-CIO-06) ---- */

static BOOL write_h33_clr_assembly(const WCHAR *path)
{
    DWORD total_sz = 0x1000;
    BYTE *img = (BYTE *)calloc(1, total_sz);
    if (!img) return FALSE;
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 0x3C) = 0x80;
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
    *(DWORD *)(clr + 16) = 1;

    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0) = 0x424A5342u;
    *(WORD *)(md + 4) = 1;
    *(WORD *)(md + 6) = 1;
    const char *cver = "v2.0.50727";
    DWORD vlen = 12;
    *(DWORD *)(md + 12) = vlen;
    memcpy(md + 16, cver, strlen(cver));
    *(WORD *)(md + 16 + vlen + 2) = 3;
    BYTE *sh = md + 16 + vlen + 4;
    *(DWORD *)(sh + 0) = 0x100; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#~", 3); sh += 12;
    *(DWORD *)(sh + 0) = 0x300; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#Strings", 9); sh += 20;
    *(DWORD *)(sh + 0) = 0x500; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#Blob", 6);

    const char *aname = "H33GacSyncAsm";
    memcpy(md + 0x301, aname, strlen(aname) + 1);
    md[0x501] = 16;
    for (int i = 0; i < 16; i++) md[0x502 + i] = (BYTE)(0x21 + i);

    BYTE *tbl = md + 0x100;
    tbl[4] = 2; tbl[5] = 0; tbl[6] = 0;
    uint64_t mask = (1ULL << 0x20);
    memcpy(tbl + 8, &mask, 8);
    *(DWORD *)(tbl + 24) = 1;
    BYTE *row = tbl + 28;
    *(DWORD *)(row + 0) = 0x8004;
    *(WORD *)(row + 4) = 1; *(WORD *)(row + 6) = 2; *(WORD *)(row + 8) = 3; *(WORD *)(row + 10) = 4;
    *(WORD *)(row + 16) = 1;
    *(WORD *)(row + 18) = 1;

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(h, img, total_sz, &wr, NULL) && wr == total_sz;
    CloseHandle(h);
    free(img);
    return ok;
}

static void test_fusion_and_builtins(void)
{
    /* Verify builtin_programs stub/image installation left valid system files */
    WCHAR sysdir[MAX_PATH] = { 0 };
    UINT slen = GetSystemDirectoryW(sysdir, MAX_PATH);
    CHECK(slen > 0, "GetSystemDirectoryW");
    if (slen > 0) {
        WCHAR probe[MAX_PATH];
        swprintf(probe, MAX_PATH, L"%ls\\cmd.exe", sysdir);
        CHECK(GetFileAttributesW(probe) != INVALID_FILE_ATTRIBUTES, "builtin stub cmd.exe missing");
        swprintf(probe, MAX_PATH, L"%ls\\ntdll.dll", sysdir);
        CHECK(GetFileAttributesW(probe) != INVALID_FILE_ATTRIBUTES, "builtin image ntdll.dll missing");
    }

    HMODULE fus = LoadLibraryW(L"fusion.dll");
    CHECK(fus != NULL, "LoadLibraryW(fusion.dll)");
    if (!fus) return;
    typedef HRESULT (WINAPI *pCreateCache)(IAssemblyCache **, DWORD);
    pCreateCache pCC = (pCreateCache)(void *)GetProcAddress(fus, "CreateAssemblyCache");
    CHECK(pCC != NULL, "CreateAssemblyCache");
    if (!pCC) return;

    IAssemblyCache *cache = NULL;
    HRESULT hr = pCC(&cache, 0);
    CHECK(hr == S_OK && cache != NULL, "CreateAssemblyCache hr=%#lx", (unsigned long)hr);
    if (!cache) return;

    WCHAR tmpdir[MAX_PATH] = { 0 }, dllpath[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(dllpath, MAX_PATH, L"%lsH33GacSyncAsm.dll", tmpdir);
    CHECK(write_h33_clr_assembly(dllpath), "write_h33_clr_assembly");

    static const GUID opaque_guid = { 0x2ec93463, 0xb0c3, 0x45e1, { 0x83, 0x64, 0x32, 0x7e, 0x96, 0xae, 0xa8, 0x56 } };
    FUSION_INSTALL_REFERENCE ref;
    memset(&ref, 0, sizeof ref);
    ref.cbSize = sizeof ref;
    ref.guidScheme = opaque_guid;
    ref.szIdentifier = L"H33SyncRef";
    ref.szNonCannonicalData = L"H33 durability test";

    hr = IAssemblyCache_InstallAssembly(cache, IASSEMBLYCACHE_INSTALL_FLAG_FORCE_REFRESH, dllpath, &ref);
    CHECK(hr == S_OK, "InstallAssembly hr=%#lx", (unsigned long)hr);
    DeleteFileW(dllpath);

    WCHAR pbuf[MAX_PATH] = { 0 };
    ASSEMBLY_INFO info;
    memset(&info, 0, sizeof info);
    info.cbAssemblyInfo = sizeof info;
    info.pszCurrentAssemblyPathBuf = pbuf;
    info.cchBuf = MAX_PATH;
    hr = IAssemblyCache_QueryAssemblyInfo(cache, QUERYASMINFO_FLAG_GETSIZE,
                                          L"H33GacSyncAsm, Version=1.2.3.4", &info);
    CHECK(hr == S_OK && info.dwAssemblyFlags == ASSEMBLYINFO_FLAG_INSTALLED && info.uliAssemblySizeInKB.QuadPart >= 4,
          "QueryAssemblyInfo hr=%#lx flags=%#lx kb=%llu", (unsigned long)hr,
          (unsigned long)info.dwAssemblyFlags, (unsigned long long)info.uliAssemblySizeInKB.QuadPart);

    ULONG disp = 0;
    hr = IAssemblyCache_UninstallAssembly(cache, 0, L"H33GacSyncAsm, Version=1.2.3.4", &ref, &disp);
    CHECK(hr == S_OK && disp == IASSEMBLYCACHE_UNINSTALL_DISPOSITION_UNINSTALLED,
          "UninstallAssembly hr=%#lx disp=%lu", (unsigned long)hr, (unsigned long)disp);

    IAssemblyCache_Release(cache);
}

/* ---- 6. spawn + shobj (H33-UNIFY-08) ---- */

struct shobj_ctx {
    volatile LONG stop;
    volatile LONG iters;
    volatile LONG errors;
    DWORD pid;
};

static DWORD WINAPI shobj_worker(void *arg)
{
    struct shobj_ctx *c = (struct shobj_ctx *)arg;
    WCHAR mname[64], sname[64];
    swprintf(mname, 64, L"Local\\H33FlockMutex_%lu", (unsigned long)c->pid);
    swprintf(sname, 64, L"Local\\H33FlockSec_%lu", (unsigned long)c->pid);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE hm = CreateMutexW(NULL, FALSE, mname);
        HANDLE hs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, sname);
        if (!hm || !hs) InterlockedIncrement(&c->errors);
        if (hs) CloseHandle(hs);
        if (hm) CloseHandle(hm);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_spawn_and_shobj(void)
{
    /* shobj: hammer named mutex/section creation under SuspendThread/ResumeThread (no flock deadlock) */
    struct shobj_ctx sc;
    memset(&sc, 0, sizeof sc);
    sc.pid = GetCurrentProcessId();
    HANDLE w1 = CreateThread(NULL, 0, shobj_worker, &sc, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, shobj_worker, &sc, 0, NULL);
    CHECK(w1 != NULL && w2 != NULL, "shobj worker threads");
    if (w1 && w2) {
        for (int i = 0; i < 40; i++) {
            HANDLE t = (i & 1) ? w1 : w2;
            if (SuspendThread(t) != (DWORD)-1) {
                Sleep(1);
                ResumeThread(t);
            }
        }
        InterlockedExchange(&sc.stop, 1);
        DWORD wr = WaitForMultipleObjects(2, (HANDLE[]){ w1, w2 }, TRUE, 10000);
        CHECK(wr == WAIT_OBJECT_0, "shobj workers deadlocked under SuspendThread (wr=%#lx)", (unsigned long)wr);
        CHECK(sc.iters > 0 && sc.errors == 0, "shobj iters=%ld errors=%ld", (long)sc.iters, (long)sc.errors);
    }
    if (w1) CloseHandle(w1);
    if (w2) CloseHandle(w2);

    /* shobj: private namespace create/open/close */
    WCHAR bname[64];
    swprintf(bname, 64, L"H33Bound_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE bd = CreateBoundaryDescriptorW(bname, 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorW");
    if (bd) {
        BYTE sid_buf[64];
        DWORD sid_sz = sizeof sid_buf;
        if (CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz)) {
            CHECK(AddSIDToBoundaryDescriptor(&bd, sid_buf), "AddSIDToBoundaryDescriptor");
            HANDLE ns = CreatePrivateNamespaceW(NULL, bd, L"h33ns");
            CHECK(ns != NULL, "CreatePrivateNamespaceW gle=%lu", (unsigned long)GetLastError());
            if (ns) ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY);
        }
        DeleteBoundaryDescriptor(bd);
    }

    /* spawn: 20 nested jobs assigned to a suspended child so job_chain_add_at spills to ScopedFlockFd spill file */
    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", self_path);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(spawned, "CreateProcessW(--child) gle=%lu", (unsigned long)GetLastError());
    if (spawned) {
        HANDLE jobs[20];
        memset(jobs, 0, sizeof jobs);
        int ok_j = 1;
        for (int i = 0; i < 20; i++) {
            jobs[i] = CreateJobObjectW(NULL, NULL);
            if (!jobs[i] || !AssignProcessToJobObject(jobs[i], pi.hProcess)) {
                ok_j = 0;
                break;
            }
        }
        CHECK(ok_j, "AssignProcessToJobObject 20 nested jobs (spill file path)");
        for (int i = 0; i < 20; i++) {
            BOOL in_job = FALSE;
            CHECK(jobs[i] && IsProcessInJob(pi.hProcess, jobs[i], &in_job) && in_job,
                  "IsProcessInJob #%d", i);
        }
        ResumeThread(pi.hThread);
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "child exit wait");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child exit code=%lu", (unsigned long)code);
        for (int i = 0; i < 20; i++) if (jobs[i]) CloseHandle(jobs[i]);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0)
        return 0;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    DWORD old_prot = 0;
    CHECK(ro_page && VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect PAGE_READONLY");

    test_dwrite(ro_page);
    test_dcomp(ro_page);
    test_rpcrt4_ext();
    test_adsldpc();
    test_fusion_and_builtins();
    test_spawn_and_shobj();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H33_P1_DWT_DCP_RPC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H33_P1_DWT_DCP_RPC_1440 OK\n");
    return 0;
}
