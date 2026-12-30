/*
 * Dual-arch regression test for Bug Hunt 49 P0 Wave 2 (H49-UNI-02 + H49-ABI-01/02/03 + H49-UNI-05):
 *   1. H49-ABI-01 (crypt_chain, dwrite): <2 GiB guest-heap pointers on non-LAA i386 for
 *      CertGetCertificateChain (ctx/rgpChain/rgpElement/pRevocationInfo/pszRevocationOid)
 *      and IDWriteFontFace4::GetGlyphImageData (imageData + context + fault-safe writeback).
 *   2. H49-ABI-02 (kbdlayout, crt_legacy): <2 GiB guest-mirrored KbdLayerDescriptor KBDTABLES
 *      graph and msvcrtd __p__crtAssertBusy / __p__crtBreakAlloc / __p__crtDbgFlag cells
 *      synchronized with _CrtSetDbgFlag / _CrtSetBreakAlloc.
 *   3. H49-ABI-03 (p2_web_script_classes): <2 GiB staged DISPPARAMS / rgvarg / rgdispidNamedArgs
 *      passed into guest IDispatch::Invoke across JScript method calls and PROPERTYPUT.
 *   4. H49-UNI-02 + H49-COM-03 + H48-COM-06 + H49-UNI-08 (p4_com_classes, d3drm, mapi32):
 *      Chained-SEH re-arming drainers for SpObjectTokenEnum::Next (Box), D3DRMMeshBuilder::Load
 *      (Box<LoadXState>) + D3DRMArray::Release, and MAPI IPropData::HrGetPropAccess (Box<AccState>),
 *      plus lifted D3DX8::CreatePolygon sides > 1024 cap.
 *   5. H49-UNI-05 (crypto_ncrypt): NCryptExportKey / NCryptImportKey PKCS#8 round-trip with
 *      > 600,000 PBKDF2/PBE iterations (600001) and > 64 KiB password buffer (70 KiB).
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
#include <wincrypt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* ---- Chained-SEH VEH + setjmp/longjmp harness (x86_64 + i386) ---- */
#define EXC_H49_1 0xE0490001u
#define EXC_H49_2 0xE0490002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H49_1 && code != EXC_H49_2) return EXCEPTION_CONTINUE_SEARCH;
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

/* =====================================================================
 * 1. H49-ABI-01: CertGetCertificateChain <2 GiB on i386
 * ===================================================================== */
static void test_h49_abi_cert_chain(void)
{
    BYTE name_blob_buf[128];
    DWORD name_cb = sizeof(name_blob_buf);
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaH49Test", CERT_X500_NAME_STR,
                         NULL, name_blob_buf, &name_cb, NULL), "CertStrToNameA");
    CERT_NAME_BLOB subj = { name_cb, name_blob_buf };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate gle=%lu", (unsigned long)GetLastError());
    if (!cert) return;

    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    PCCERT_CHAIN_CONTEXT chain = NULL;
    BOOL ok = CertGetCertificateChain(
        NULL, cert, NULL, NULL, &para,
        CERT_CHAIN_REVOCATION_CHECK_END_CERT | CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY,
        NULL, &chain);
    CHECK(ok && chain != NULL, "CertGetCertificateChain ok=%d chain=%p gle=%lu", ok, (void *)chain, (unsigned long)GetLastError());
    if (chain) {
        CHECK(ptr_guest_ok(chain), "chain=%p <2GiB", (void *)chain);
        CHECK(chain->cChain >= 1 && ptr_guest_ok(chain->rgpChain), "rgpChain=%p <2GiB", (void *)chain->rgpChain);
        if (chain->cChain >= 1 && chain->rgpChain && chain->rgpChain[0]) {
            PCERT_SIMPLE_CHAIN sc = chain->rgpChain[0];
            CHECK(ptr_guest_ok(sc), "rgpChain[0]=%p <2GiB", (void *)sc);
            CHECK(sc->cElement >= 1 && ptr_guest_ok(sc->rgpElement), "rgpElement=%p <2GiB", (void *)sc->rgpElement);
            if (sc->cElement >= 1 && sc->rgpElement && sc->rgpElement[0]) {
                PCERT_CHAIN_ELEMENT el = sc->rgpElement[0];
                CHECK(ptr_guest_ok(el), "rgpElement[0]=%p <2GiB", (void *)el);
                CHECK(ptr_guest_ok(el->pCertContext), "pCertContext=%p <2GiB", (void *)el->pCertContext);
                CHECK(el->pRevocationInfo != NULL && ptr_guest_ok(el->pRevocationInfo),
                      "pRevocationInfo=%p <2GiB", (void *)el->pRevocationInfo);
                if (el->pRevocationInfo) {
                    CHECK(ptr_guest_ok(el->pRevocationInfo->pszRevocationOid),
                          "pszRevocationOid=%p <2GiB", (void *)el->pRevocationInfo->pszRevocationOid);
                    CHECK(strcmp(el->pRevocationInfo->pszRevocationOid, "1.3.6.1.4.1.311.10.1.1") == 0,
                          "pszRevocationOid value");
                }
            }
        }
        CertFreeCertificateChain(chain);
    }
    CertFreeCertificateContext(cert);
}

/* =====================================================================
 * 2. H49-ABI-02: kbdus.dll KbdLayerDescriptor + msvcrtd.dll __p__crt*
 * ===================================================================== */
typedef struct {
    uint64_t pVkToBit;
    WORD wMaxModBits;
    BYTE ModNumber[8];
} KBD_MODS64_;

typedef struct {
    uint64_t pVkToWchars;
    BYTE nModifications;
    BYTE cbSize;
} KBD_V2W_TBL64_;

typedef struct {
    BYTE vsc;
    uint64_t pwsz;
} KBD_VSC_LPWSTR64_;

typedef struct {
    uint64_t pCharModifiers;
    uint64_t pVkToWcharTable;
    uint64_t pDeadKey;
    uint64_t pKeyNames;
    uint64_t pKeyNamesExt;
    uint64_t pKeyNamesDead;
    uint64_t pusVSCtoVK;
    BYTE bMaxVSCtoVK;
    uint64_t pVSCtoVK_E0;
    uint64_t pVSCtoVK_E1;
    DWORD fLocaleFlags;
    BYTE nLgMax;
    BYTE cbLgEntry;
    uint64_t pLigature;
    DWORD dwType;
    DWORD dwSubType;
} KBD_TABLES64_;

static void test_h49_abi_kbdus_and_crt(void)
{
    HMODULE kbd = LoadLibraryA("kbdus.dll");
    CHECK(kbd != NULL, "LoadLibraryA(kbdus.dll)");
    if (kbd) {
        typedef void *(WINAPI *kbd_desc_t)(void);
        kbd_desc_t fn = (kbd_desc_t)(void *)GetProcAddress(kbd, "KbdLayerDescriptor");
        CHECK(fn != NULL, "GetProcAddress(KbdLayerDescriptor)");
        if (fn) {
            const KBD_TABLES64_ *t = (const KBD_TABLES64_ *)fn();
            CHECK(ptr_guest_ok(t), "KbdLayerDescriptor=%p <2GiB", (const void *)t);
            if (t) {
                const KBD_MODS64_ *m = (const KBD_MODS64_ *)(uintptr_t)t->pCharModifiers;
                const KBD_V2W_TBL64_ *wt = (const KBD_V2W_TBL64_ *)(uintptr_t)t->pVkToWcharTable;
                const KBD_VSC_LPWSTR64_ *kn = (const KBD_VSC_LPWSTR64_ *)(uintptr_t)t->pKeyNames;
                const KBD_VSC_LPWSTR64_ *kne = (const KBD_VSC_LPWSTR64_ *)(uintptr_t)t->pKeyNamesExt;
                CHECK(t->dwType == 4 && t->bMaxVSCtoVK == 0x80, "kbdus header fields");
                CHECK(ptr_guest_ok(m) && ptr_guest_ok((const void *)(uintptr_t)m->pVkToBit),
                      "kbdus mods=%p v2b=%p", (const void *)m, (const void *)(uintptr_t)m->pVkToBit);
                CHECK(ptr_guest_ok(wt) && ptr_guest_ok((const void *)(uintptr_t)wt[0].pVkToWchars),
                      "kbdus wtables=%p w0=%p", (const void *)wt, (const void *)(uintptr_t)wt[0].pVkToWchars);
                CHECK(ptr_guest_ok(kn) && ptr_guest_ok((const void *)(uintptr_t)kn[0].pwsz),
                      "kbdus key_names=%p kn0=%p", (const void *)kn, (const void *)(uintptr_t)kn[0].pwsz);
                CHECK(wcscmp((const WCHAR *)(uintptr_t)kn[0].pwsz, L"Esc") == 0, "kbdus kn[0]==Esc");
                CHECK(ptr_guest_ok(kne) && ptr_guest_ok((const void *)(uintptr_t)kne[0].pwsz),
                      "kbdus key_names_ext=%p kne0=%p", (const void *)kne, (const void *)(uintptr_t)kne[0].pwsz);
                CHECK(ptr_guest_ok((const void *)(uintptr_t)t->pusVSCtoVK), "pusVSCtoVK <2GiB");
                CHECK(ptr_guest_ok((const void *)(uintptr_t)t->pVSCtoVK_E0), "pVSCtoVK_E0 <2GiB");
                CHECK(ptr_guest_ok((const void *)(uintptr_t)t->pVSCtoVK_E1), "pVSCtoVK_E1 <2GiB");
            }
        }
        FreeLibrary(kbd);
    }

    HMODULE crtd = LoadLibraryA("msvcrtd.dll");
    CHECK(crtd != NULL, "LoadLibraryA(msvcrtd.dll)");
    if (crtd) {
        typedef int *(__cdecl *p_int_t)(void);
        typedef LONG *(__cdecl *p_long_t)(void);
        typedef int (__cdecl *set_flg_t)(int);
        typedef LONG (__cdecl *set_brk_t)(LONG);
        p_int_t p_busy = (p_int_t)(void *)GetProcAddress(crtd, "__p__crtAssertBusy");
        p_long_t p_brk = (p_long_t)(void *)GetProcAddress(crtd, "__p__crtBreakAlloc");
        p_int_t p_flg = (p_int_t)(void *)GetProcAddress(crtd, "__p__crtDbgFlag");
        set_flg_t set_flg = (set_flg_t)(void *)GetProcAddress(crtd, "_CrtSetDbgFlag");
        set_brk_t set_brk = (set_brk_t)(void *)GetProcAddress(crtd, "_CrtSetBreakAlloc");
        CHECK(p_busy && p_brk && p_flg && set_flg && set_brk, "msvcrtd exports present");
        if (p_busy && p_brk && p_flg && set_flg && set_brk) {
            int *busy = p_busy();
            LONG *brk = p_brk();
            int *flg = p_flg();
            CHECK(ptr_guest_ok(busy), "__p__crtAssertBusy=%p <2GiB", (void *)busy);
            CHECK(ptr_guest_ok(brk), "__p__crtBreakAlloc=%p <2GiB", (void *)brk);
            CHECK(ptr_guest_ok(flg), "__p__crtDbgFlag=%p <2GiB", (void *)flg);
            if (busy && brk && flg) {
                int old_f = *flg;
                *flg = old_f | 0x20;
                CHECK(set_flg(-1) == (old_f | 0x20), "_CrtSetDbgFlag sees *__p__crtDbgFlag()");
                *flg = old_f;
                LONG old_b = *brk;
                set_brk(777);
                CHECK(*brk == 777, "*__p__crtBreakAlloc() sees _CrtSetBreakAlloc");
                set_brk(old_b);
            }
        }
        FreeLibrary(crtd);
    }
}

/* =====================================================================
 * 3. H49-ABI-01: DWrite IDWriteFontFace4::GetGlyphImageData <2 GiB
 * ===================================================================== */
static const GUID IID_IDWriteFactory_L  = {0xb859ee5a,0xd838,0x4b5b,{0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48}};
static const GUID IID_IDWriteFontFace4_L = {0x27f2a904,0x4eb8,0x441d,{0x96,0x78,0x05,0x63,0xf5,0x3e,0x3e,0x2f}};

typedef struct {
    const void *imageData;
    uint32_t imageDataSize;
    uint32_t uniqueDataId;
    uint32_t pixelsPerEm;
    uint32_t pixelW, pixelH;
    int32_t hLeftX, hLeftY;
    int32_t hRightX, hRightY;
    int32_t vTopX, vTopY;
    int32_t vBotX, vBotY;
} DW_GLYPH_IMG_DATA_L;

static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static BOOL write_svg_ttf(const WCHAR *path, const char *svg, size_t svg_len)
{
    uint8_t head[54] = {0}, hhea[36] = {0}, maxp[32] = {0}, hmtx[8] = {0}, loca[6] = {0}, glyf[4] = {0}, post[32] = {0};
    wr_be32(head, 0x00010000); wr_be32(head + 12, 0x5F0F3CF5); wr_be16(head + 18, 1000);
    wr_be16(head + 40, 1000); wr_be16(head + 42, 1000);
    wr_be32(hhea, 0x00010000); wr_be16(hhea + 4, 800); wr_be16(hhea + 6, (uint16_t)-200); wr_be16(hhea + 34, 2);
    wr_be32(maxp, 0x00010000); wr_be16(maxp + 4, 2);
    wr_be16(hmtx, 600); wr_be16(hmtx + 4, 600);
    wr_be32(post, 0x00030000);
    uint8_t cmap[44] = {0};
    wr_be16(cmap, 0); wr_be16(cmap + 2, 1); wr_be16(cmap + 4, 3); wr_be16(cmap + 6, 1); wr_be32(cmap + 8, 12);
    wr_be16(cmap + 12, 4); wr_be16(cmap + 14, 32); wr_be16(cmap + 18, 4); wr_be16(cmap + 20, 4); wr_be16(cmap + 22, 1);
    wr_be16(cmap + 26, 65); wr_be16(cmap + 28, 0xFFFF); wr_be16(cmap + 32, 65); wr_be16(cmap + 34, 0xFFFF);
    wr_be16(cmap + 36, (uint16_t)(1 - 65)); wr_be16(cmap + 38, 1);
    uint8_t name_t[36] = {0};
    wr_be16(name_t + 2, 1); wr_be16(name_t + 4, 18); wr_be16(name_t + 6, 3); wr_be16(name_t + 8, 1);
    wr_be16(name_t + 10, 0x0409); wr_be16(name_t + 12, 1); wr_be16(name_t + 14, 8);
    const char *fn = "H49F";
    for (int i = 0; i < 4; i++) wr_be16(name_t + 18 + i * 2, (uint16_t)fn[i]);
    uint8_t svg_tbl[256] = {0};
    wr_be32(svg_tbl + 2, 10); wr_be16(svg_tbl + 10, 1);
    wr_be16(svg_tbl + 12, 1); wr_be16(svg_tbl + 14, 1); wr_be32(svg_tbl + 16, 14); wr_be32(svg_tbl + 20, (uint32_t)svg_len);
    memcpy(svg_tbl + 24, svg, svg_len);
    struct { const char *tag; const uint8_t *d; size_t n; } tbls[] = {
        {"SVG ", svg_tbl, 24 + svg_len}, {"cmap", cmap, sizeof(cmap)}, {"glyf", glyf, sizeof(glyf)},
        {"head", head, sizeof(head)}, {"hhea", hhea, sizeof(hhea)}, {"hmtx", hmtx, sizeof(hmtx)},
        {"loca", loca, sizeof(loca)}, {"maxp", maxp, sizeof(maxp)}, {"name", name_t, 26}, {"post", post, sizeof(post)},
    };
    const int nt = (int)(sizeof(tbls) / sizeof(tbls[0]));
    uint8_t out[2048] = {0};
    wr_be32(out, 0x00010000); wr_be16(out + 4, (uint16_t)nt);
    wr_be16(out + 6, 128); wr_be16(out + 8, 3); wr_be16(out + 10, (uint16_t)(nt * 16 - 128));
    size_t off = 12 + (size_t)nt * 16;
    for (int i = 0; i < nt; i++) {
        memcpy(out + 12 + i * 16, tbls[i].tag, 4);
        wr_be32(out + 12 + i * 16 + 8, (uint32_t)off);
        wr_be32(out + 12 + i * 16 + 12, (uint32_t)tbls[i].n);
        memcpy(out + off, tbls[i].d, tbls[i].n);
        off = (off + tbls[i].n + 3u) & ~3u;
    }
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(fh, out, (DWORD)off, &wr, NULL) && wr == (DWORD)off;
    CloseHandle(fh);
    return ok;
}

static void test_h49_abi_dwrite(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryA(dwrite.dll)");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(int, const GUID *, void **);
    dw_create_t create_fac = (dw_create_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    void *fac = NULL;
    CHECK(create_fac && SUCCEEDED(create_fac(0, &IID_IDWriteFactory_L, &fac)) && fac, "DWriteCreateFactory");
    if (!fac) { FreeLibrary(dw); return; }

    WCHAR tdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(fpath, L"%s\\tt_h49_svg_%lu.ttf", tdir, GetCurrentProcessId());
    const char *svg = "<svg><rect width=\"8\" height=\"8\"/></svg>";
    CHECK(write_svg_ttf(fpath, svg, strlen(svg)), "write_svg_ttf");

    void *const *fv = *(void *const *const *)fac;
    void *ffile = NULL, *fface = NULL, *ff4 = NULL;
    typedef HRESULT (WINAPI *create_ff_ref_t)(void *, const WCHAR *, const FILETIME *, void **);
    typedef HRESULT (WINAPI *create_face_t)(void *, int, uint32_t, void *const *, uint32_t, int, void **);
    CHECK(SUCCEEDED(((create_ff_ref_t)fv[7])(fac, fpath, NULL, &ffile)) && ffile, "CreateFontFileReference");
    if (ffile) CHECK(SUCCEEDED(((create_face_t)fv[9])(fac, 1, 1, &ffile, 0, 0, &fface)) && fface, "CreateFontFace");
    if (fface) {
        void *const *facev = *(void *const *const *)fface;
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, void **))facev[0])(fface, &IID_IDWriteFontFace4_L, &ff4)) && ff4, "QI(IDWriteFontFace4)");
    }
    if (ff4) {
        void *const *v4 = *(void *const *const *)ff4;
        typedef HRESULT (WINAPI *get_img_t)(void *, uint16_t, uint32_t, int, DW_GLYPH_IMG_DATA_L *, void **);
        typedef void (WINAPI *rel_img_t)(void *, void *);
        DW_GLYPH_IMG_DATA_L d = {0};
        void *ctx = NULL;
        HRESULT hr = ((get_img_t)v4[51])(ff4, 1, 64, 0x08 /* SVG */, &d, &ctx);
        CHECK(hr == S_OK && d.imageDataSize == strlen(svg), "GetGlyphImageData hr=0x%lx sz=%u", (unsigned long)hr, d.imageDataSize);
        CHECK(ptr_guest_ok(d.imageData), "GetGlyphImageData imageData=%p <2GiB", d.imageData);
        CHECK(ptr_guest_ok(ctx), "GetGlyphImageData context=%p <2GiB", ctx);
        if (d.imageData && d.imageDataSize == strlen(svg))
            CHECK(memcmp(d.imageData, svg, strlen(svg)) == 0, "GetGlyphImageData payload");
        ((rel_img_t)v4[52])(ff4, ctx);
        ((ULONG (WINAPI *)(void *))v4[2])(ff4);
    }
    if (fface) ((ULONG (WINAPI *)(void *))(*(void *const *const *)fface)[2])(fface);
    if (ffile) ((ULONG (WINAPI *)(void *))(*(void *const *const *)ffile)[2])(ffile);
    ((ULONG (WINAPI *)(void *))fv[2])(fac);
    DeleteFileW(fpath);
    FreeLibrary(dw);
}

/* =====================================================================
 * 4. H49-ABI-03: JScript -> guest IDispatch::Invoke DISPPARAMS::rgvarg <2 GiB
 * ===================================================================== */
static const GUID CLSID_JScript_L       = {0xf414c260,0x6ac0,0x11cf,{0xb6,0xd1,0x00,0xaa,0x00,0xbb,0xbb,0x58}};
static const GUID CLSID_VBScript_L      = {0xb54f3741,0x5b07,0x11cf,{0xa4,0xb0,0x00,0xaa,0x00,0x4a,0x55,0xe8}};
static const GUID IID_IActiveScript_L   = {0xbb1a2ae1,0xa4f9,0x11cf,{0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64}};
static const GUID IID_IActiveScriptParse_L =
#ifdef _WIN64
    {0xc7ef7658,0xe1ee,0x480e,{0x97,0xea,0xd5,0x2c,0xb4,0xd7,0x6d,0x17}};
#else
    {0xbb1a2ae2,0xa4f9,0x11cf,{0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64}};
#endif
static const GUID IID_IActiveScriptSite_L = {0xdb01a1e3,0xa42b,0x11cf,{0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64}};

typedef struct GuestDisp {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    int fn_calls;
    int put_calls;
    int byref_calls;
    int byref_ok;
    int all_ptrs_ok;
    int varcopy_ok;
} GuestDisp;

static HRESULT WINAPI gdisp_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = iface;
        ((GuestDisp *)iface)->refs++;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gdisp_addref(IDispatch *iface) { return (ULONG)++((GuestDisp *)iface)->refs; }
static ULONG WINAPI gdisp_release(IDispatch *iface) { return (ULONG)--((GuestDisp *)iface)->refs; }
static HRESULT WINAPI gdisp_gtic(IDispatch *iface, UINT *pct) { (void)iface; *pct = 0; return S_OK; }
static HRESULT WINAPI gdisp_gti(IDispatch *iface, UINT i, LCID l, ITypeInfo **pp) { (void)iface;(void)i;(void)l; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gdisp_gid(IDispatch *iface, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)iface; (void)r; (void)l;
    if (c < 1 || !names || !names[0]) return DISP_E_UNKNOWNNAME;
    if (wcscmp(names[0], L"fn") == 0) { ids[0] = 101; return S_OK; }
    if (wcscmp(names[0], L"prop") == 0) { ids[0] = 102; return S_OK; }
    if (wcscmp(names[0], L"byrefTest") == 0) { ids[0] = 103; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI gdisp_invoke(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD fl,
                                   DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)ei; (void)ae;
    GuestDisp *self = (GuestDisp *)iface;
    if (!ptr_guest_ok(dp)) self->all_ptrs_ok = 0;
    if (dp && dp->cArgs > 0 && !ptr_guest_ok(dp->rgvarg)) self->all_ptrs_ok = 0;
    if (dp && dp->cNamedArgs > 0 && !ptr_guest_ok(dp->rgdispidNamedArgs)) self->all_ptrs_ok = 0;
    if (dp && dp->cArgs > 0 && dp->rgvarg) {
        for (UINT i = 0; i < dp->cArgs; i++) {
            VARIANT *v = &dp->rgvarg[i];
            if (v->vt == (VT_BYREF | VT_VARIANT)) {
                if (!ptr_guest_ok(v->pvarVal)) self->all_ptrs_ok = 0;
                else if ((v->pvarVal->vt & (VT_ARRAY | VT_BYREF)) == (VT_ARRAY | VT_BYREF)) {
                    if (!ptr_guest_ok(v->pvarVal->byref)) self->all_ptrs_ok = 0;
                }
            }
            VARIANT cp;
            VariantInit(&cp);
            if (FAILED(VariantCopy(&cp, v))) self->varcopy_ok = 0;
            VariantClear(&cp);
        }
    }
    if (id == 101) {
        self->fn_calls++;
        if (res) { VariantInit(res); res->vt = VT_I4; res->lVal = (LONG)(dp ? dp->cArgs : 0); }
        return S_OK;
    }
    if (id == 102 && (fl & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF))) {
        self->put_calls++;
        return S_OK;
    }
    if (id == 103 && dp && dp->cArgs == 2 && dp->rgvarg) {
        self->byref_calls++;
        /* VBScript passes args in reverse order: rgvarg[1] = x, rgvarg[0] = arr */
        VARIANT *vx = &dp->rgvarg[1];
        VARIANT *va = &dp->rgvarg[0];
        if (vx->vt == (VT_BYREF | VT_VARIANT) && vx->pvarVal && ptr_guest_ok(vx->pvarVal)) {
            VariantClear(vx->pvarVal);
            vx->pvarVal->vt = VT_I4;
            vx->pvarVal->lVal = 99;
        } else {
            self->byref_ok = 0;
        }
        if (va->vt == (VT_BYREF | VT_VARIANT) && va->pvarVal && ptr_guest_ok(va->pvarVal) &&
            (va->pvarVal->vt & (VT_ARRAY | VT_BYREF)) == (VT_ARRAY | VT_BYREF) &&
            va->pvarVal->byref && ptr_guest_ok(va->pvarVal->byref)) {
            SAFEARRAY **psa = (SAFEARRAY **)va->pvarVal->byref;
            SAFEARRAY *nsa = SafeArrayCreateVector(VT_VARIANT, 0, 2);
            if (nsa) {
                LONG idx = 0;
                VARIANT elem;
                VariantInit(&elem);
                elem.vt = VT_I4;
                elem.lVal = 77;
                SafeArrayPutElement(nsa, &idx, &elem);
                if (*psa) SafeArrayDestroy(*psa);
                *psa = nsa;
            } else {
                self->byref_ok = 0;
            }
        } else {
            self->byref_ok = 0;
        }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl g_gdisp_vtbl = {
    gdisp_qi, gdisp_addref, gdisp_release, gdisp_gtic, gdisp_gti, gdisp_gid, gdisp_invoke
};

typedef struct GuestSiteVtbl GuestSiteVtbl;
typedef struct GuestSite {
    const GuestSiteVtbl *lpVtbl;
    LONG refs;
    GuestDisp *host;
} GuestSite;
struct GuestSiteVtbl {
    HRESULT (WINAPI *QI)(GuestSite *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestSite *);
    ULONG   (WINAPI *Release)(GuestSite *);
    HRESULT (WINAPI *GetLCID)(GuestSite *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(GuestSite *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(GuestSite *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(GuestSite *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(GuestSite *, DWORD);
    HRESULT (WINAPI *OnScriptError)(GuestSite *, IUnknown *);
    HRESULT (WINAPI *OnEnterScript)(GuestSite *);
    HRESULT (WINAPI *OnLeaveScript)(GuestSite *);
};
static HRESULT WINAPI gsite_qi(GuestSite *s, REFIID r, void **ppv)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScriptSite_L)) { *ppv = s; s->refs++; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gsite_addref(GuestSite *s) { return (ULONG)++s->refs; }
static ULONG WINAPI gsite_release(GuestSite *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI gsite_lcid(GuestSite *s, LCID *p) { (void)s; *p = 0x0409; return S_OK; }
static HRESULT WINAPI gsite_item(GuestSite *s, LPCOLESTR name, DWORD mask, IUnknown **ppu, ITypeInfo **ppt)
{
    if (ppt) *ppt = NULL;
    if (ppu) *ppu = NULL;
    if (name && wcscmp(name, L"hostObj") == 0 && (mask & 1) && ppu) {
        *ppu = (IUnknown *)s->host;
        s->host->refs++;
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI gsite_doc(GuestSite *s, BSTR *p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gsite_term(GuestSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s;(void)v;(void)e; return S_OK; }
static HRESULT WINAPI gsite_state(GuestSite *s, DWORD st) { (void)s;(void)st; return S_OK; }
static HRESULT WINAPI gsite_err(GuestSite *s, IUnknown *e) { (void)s;(void)e; return S_OK; }
static HRESULT WINAPI gsite_enter(GuestSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI gsite_leave(GuestSite *s) { (void)s; return S_OK; }
static const GuestSiteVtbl g_gsite_vtbl = {
    gsite_qi, gsite_addref, gsite_release, gsite_lcid, gsite_item, gsite_doc,
    gsite_term, gsite_state, gsite_err, gsite_enter, gsite_leave
};

static void test_h49_abi_dispparams(void)
{
    void *eng = NULL, *parse = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_JScript_L, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_L, &eng);
    CHECK(SUCCEEDED(hr) && eng, "CoCreateInstance(JScript) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !eng) return;

    void *const *ev = *(void *const *const *)eng;
    hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))ev[0])(eng, &IID_IActiveScriptParse_L, &parse);
    CHECK(SUCCEEDED(hr) && parse, "QI(IActiveScriptParse) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && parse) {
        GuestDisp disp = { &g_gdisp_vtbl, 1, 0, 0, 0, 1, 1, 1 };
        GuestSite site = { &g_gsite_vtbl, 1, &disp };
        void *const *pv = *(void *const *const *)parse;
        /* IActiveScript: 3=SetScriptSite, 5=SetScriptState, 7=Close, 8=AddNamedItem */
        /* IActiveScriptParse: 3=InitNew, 5=ParseScriptText */
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *))pv[3])(parse)), "InitNew");
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void *))ev[3])(eng, &site)), "SetScriptSite");
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, LPCOLESTR, DWORD))ev[8])(eng, L"hostObj", 2 /* ISVISIBLE */)), "AddNamedItem");
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, DWORD))ev[5])(eng, 1 /* STARTED */)), "SetScriptState(STARTED)");
        typedef HRESULT (WINAPI *parse_text_t)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
        hr = ((parse_text_t)pv[5])(parse, L"hostObj.fn(10, 20, 'hi'); hostObj.prop = 42;",
                                   NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        CHECK(SUCCEEDED(hr), "ParseScriptText hr=0x%lx", (unsigned long)hr);
        CHECK(disp.fn_calls == 1 && disp.put_calls == 1, "fn_calls=%d put_calls=%d", disp.fn_calls, disp.put_calls);
        CHECK(disp.all_ptrs_ok == 1, "DISPPARAMS/rgvarg/rgdispidNamedArgs all <2GiB");
        CHECK(disp.varcopy_ok == 1, "VariantCopy on staged rgvarg succeeded");
        ((HRESULT (WINAPI *)(void *))ev[7])(eng);
        ((ULONG (WINAPI *)(void *))pv[2])(parse);
    }
    ((ULONG (WINAPI *)(void *))ev[2])(eng);

    /* VBScript ByRef scalar + ByRef dynamic array staging & writeback (<2 GiB on i386) */
    void *vb_eng = NULL, *vb_parse = NULL;
    hr = CoCreateInstance(&CLSID_VBScript_L, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_L, &vb_eng);
    CHECK(SUCCEEDED(hr) && vb_eng, "CoCreateInstance(VBScript) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && vb_eng) {
        void *const *vev = *(void *const *const *)vb_eng;
        hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))vev[0])(vb_eng, &IID_IActiveScriptParse_L, &vb_parse);
        CHECK(SUCCEEDED(hr) && vb_parse, "VB QI(IActiveScriptParse) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vb_parse) {
            GuestDisp disp = { &g_gdisp_vtbl, 1, 0, 0, 0, 1, 1, 1 };
            GuestSite site = { &g_gsite_vtbl, 1, &disp };
            void *const *vpv = *(void *const *const *)vb_parse;
            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *))vpv[3])(vb_parse)), "VB InitNew");
            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void *))vev[3])(vb_eng, &site)), "VB SetScriptSite");
            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, LPCOLESTR, DWORD))vev[8])(vb_eng, L"hostObj", 2)), "VB AddNamedItem");
            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, DWORD))vev[5])(vb_eng, 1)), "VB SetScriptState(STARTED)");
            typedef HRESULT (WINAPI *parse_text_t)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
            hr = ((parse_text_t)vpv[5])(vb_parse,
                L"Dim x, a()\r\n"
                L"x = 10\r\n"
                L"ReDim a(1)\r\n"
                L"a(0) = 7\r\n"
                L"hostObj.byrefTest x, a\r\n"
                L"If x = 99 And a(0) = 77 Then hostObj.fn x, a(0)\r\n",
                NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
            CHECK(SUCCEEDED(hr), "VB ParseScriptText hr=0x%lx", (unsigned long)hr);
            CHECK(disp.byref_calls == 1 && disp.byref_ok == 1, "VB byref_calls=%d byref_ok=%d", disp.byref_calls, disp.byref_ok);
            CHECK(disp.fn_calls == 1, "VB ByRef scalar+array writeback verified (fn_calls=%d)", disp.fn_calls);
            CHECK(disp.all_ptrs_ok == 1, "VB DISPPARAMS/rgvarg/pvarVal/byref all <2GiB");
            CHECK(disp.varcopy_ok == 1, "VB VariantCopy on staged ByRef rgvarg succeeded");
            ((HRESULT (WINAPI *)(void *))vev[7])(vb_eng);
            ((ULONG (WINAPI *)(void *))vpv[2])(vb_parse);
        }
        ((ULONG (WINAPI *)(void *))vev[2])(vb_eng);
    }
}

/* =====================================================================
 * 5. H49-UNI-02 + H49-COM-03 + H48-COM-06 + H49-UNI-08:
 *    Chained-SEH unwind in p4_com_classes, d3drm, and mapi32 + D3DX8 CreatePolygon
 * ===================================================================== */
typedef struct ThrowUnk ThrowUnk;
typedef struct {
    HRESULT (WINAPI *QI)(ThrowUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowUnk *);
    ULONG   (WINAPI *Release)(ThrowUnk *);
} ThrowUnkVtbl;
struct ThrowUnk {
    const ThrowUnkVtbl *lpVtbl;
    LONG refs;
    int throw_on_rel;
    int rel_calls;
    void *ro_on_addref;
};
static HRESULT WINAPI tunk_qi(ThrowUnk *u, REFIID r, void **ppv)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *ppv = u; u->refs++; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tunk_addref(ThrowUnk *u)
{
    if (u->ro_on_addref) {
        void *pg = u->ro_on_addref;
        u->ro_on_addref = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI tunk_release(ThrowUnk *u)
{
    u->rel_calls++;
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (u->throw_on_rel) {
        u->throw_on_rel = 0;
        RaiseException(EXC_H49_1, 0, 0, NULL);
    }
    return r;
}
static const ThrowUnkVtbl g_tunk_vtbl = { tunk_qi, tunk_addref, tunk_release };

static const GUID CLSID_D3DX8_L = {0x58356C5D,0x0BFD,0x48ED,{0x93,0xC5,0xF4,0x52,0x0B,0x62,0x33,0xDE}};
static const GUID IID_ID3DX8_L  = {0x3AC50043,0xCF82,0x4C44,{0x86,0x2E,0xB2,0x06,0xB4,0xF0,0x33,0x01}};
static const GUID CLSID_SpObjectTokenEnum_L = {0x3918D75F,0x0ACB,0x41F2,{0xB7,0x33,0x92,0xAA,0x15,0xBC,0xEC,0xF6}};
static const GUID IID_ISpObjectTokenEnumBuilder_L = {0x06B64F9F,0x7FDA,0x11D2,{0xB4,0xF2,0x00,0xC0,0x4F,0x79,0x73,0x96}};

static void test_h49_uni02_p4_com(void)
{
    /* H49-UNI-08: D3DX8::CreatePolygon accepts sides > 1024 */
    void *d3dx = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_D3DX8_L, NULL, CLSCTX_INPROC_SERVER, &IID_ID3DX8_L, &d3dx);
    CHECK(SUCCEEDED(hr) && d3dx, "CoCreateInstance(D3DX8) hr=0x%lx", (unsigned long)hr);
    if (d3dx) {
        void *const *v = *(void *const *const *)d3dx;
        /* ID3DX8 inherits IUnknown(0..2) + 59 methods before CreatePolygon (slot 62) */
        typedef HRESULT (WINAPI *create_poly_t)(void *, IUnknown *, float, LONG, IUnknown **, IUnknown **);
        IUnknown *mesh = NULL;
        hr = ((create_poly_t)v[62])(d3dx, NULL, 1.0f, 2048, NULL, &mesh);
        CHECK(hr == S_OK && mesh != NULL, "D3DX8::CreatePolygon(2048) hr=0x%lx", (unsigned long)hr);
        if (mesh) IUnknown_Release(mesh);
        ((ULONG (WINAPI *)(void *))v[2])(d3dx);
    }

    /* H49-UNI-02 + H49-COM-03: SpObjectTokenEnum::Next chained-SEH unwind drains all items */
    void *en = NULL;
    hr = CoCreateInstance(&CLSID_SpObjectTokenEnum_L, NULL, CLSCTX_INPROC_SERVER, &IID_ISpObjectTokenEnumBuilder_L, &en);
    CHECK(SUCCEEDED(hr) && en, "CoCreateInstance(SpObjectTokenEnum) hr=0x%lx", (unsigned long)hr);
    if (en) {
        void *const *v = *(void *const *const *)en;
        /* IEnumSpObjectTokens: 3=Next; ISpObjectTokenEnumBuilder: 9=SetAttribs, 10=AddTokens */
        typedef HRESULT (WINAPI *set_att_t)(void *, const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *add_tok_t)(void *, ULONG, void **);
        typedef HRESULT (WINAPI *next_t)(void *, ULONG, void **, ULONG *);
        CHECK(SUCCEEDED(((set_att_t)v[9])(en, NULL, NULL)), "SetAttribs");
        ThrowUnk t1 = { &g_tunk_vtbl, 1, 0, 0, NULL };
        ThrowUnk t2 = { &g_tunk_vtbl, 1, 0, 0, NULL };
        void *arr[2] = { &t1, &t2 };
        CHECK(SUCCEEDED(((add_tok_t)v[10])(en, 2, arr)), "AddTokens(2)");
        void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_page != NULL, "VirtualAlloc ro_page");
        if (ro_page) {
            /* During Next: t2->AddRef() flips ro_page to PAGE_READONLY -> tt_probe_poke_copy fails ->
             * Box<BatchCtx>::drop releases ptrs[1] (t2->Release raises SEH) -> UnwindUndo retry
             * MUST still release ptrs[0] (t1->Release) with zero leaked refs! */
            t2.ro_on_addref = ro_page;
            t2.throw_on_rel = 1;
            ULONG fetched = 0;
            int caught = 0;
            RUN_CATCH(caught, ((next_t)v[3])(en, 2, (void **)ro_page, &fetched));
            CHECK(caught == 1, "SpObjectTokenEnum::Next chained-SEH caught=%d", caught);
            /* Both t1 and t2 must be back at 2 (1 ours + 1 enum), proving t1 was released after t2 threw! */
            CHECK(t1.refs == 2 && t2.refs == 2, "SpObjectTokenEnum chained-SEH refs t1=%ld t2=%ld (want 2,2)", t1.refs, t2.refs);
            VirtualFree(ro_page, 0, MEM_RELEASE);
        }
        ((ULONG (WINAPI *)(void *))v[2])(en);
        CHECK(t1.refs == 1 && t2.refs == 1, "SpObjectTokenEnum final refs t1=%ld t2=%ld (want 1,1)", t1.refs, t2.refs);
    }
}

/* d3drm chained-SEH test (H49-UNI-02 LoadXState) */
static ThrowUnk g_d3drm_tex[2];
static int g_d3drm_cb_idx = 0;
static HRESULT WINAPI d3drm_tex_cb(char *name, void *arg, void **out_tex)
{
    (void)name; (void)arg;
    int i = g_d3drm_cb_idx++;
    if (i < 2) {
        g_d3drm_tex[i].refs++;
        *out_tex = &g_d3drm_tex[i];
        return S_OK;
    }
    /* 3rd material triggers SEH inside LoadXState while 2 textures are already in lmats! */
    RaiseException(EXC_H49_2, 0, 0, NULL);
    return E_FAIL;
}

static void test_h49_uni02_d3drm(void)
{
    HMODULE mod = LoadLibraryA("d3drm.dll");
    CHECK(mod != NULL, "LoadLibraryA(d3drm.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *d3drm_create_t)(void **);
    d3drm_create_t pCreate = (d3drm_create_t)(void *)GetProcAddress(mod, "Direct3DRMCreate");
    void *rm = NULL;
    CHECK(pCreate && SUCCEEDED(pCreate(&rm)) && rm, "Direct3DRMCreate");
    if (!rm) { FreeLibrary(mod); return; }

    /* IDirect3DRM: IUnknown(0..2), CreateObject(3), CreateFrame(4), CreateMesh(5), CreateMeshBuilder(6) */
    void *const *rmv = *(void *const *const *)rm;
    void *mb = NULL;
    HRESULT hr = ((HRESULT (WINAPI *)(void *, void **))rmv[6])(rm, &mb);
    CHECK(SUCCEEDED(hr) && mb, "CreateMeshBuilder hr=0x%lx", (unsigned long)hr);
    if (mb) {
        /* IDirect3DRMMeshBuilder: IUnknown(0..2) + IDirect3DRMObject(3..10) + Load(11) */
        static const char kXFile[] =
            "xof 0302txt 0032\n"
            "Mesh {\n"
            " 3; 0.0;0.0;0.0;, 1.0;0.0;0.0;, 0.0;1.0;0.0;;\n"
            " 1; 3;0,1,2;;\n"
            " MeshMaterialList {\n"
            "  3; 1; 0;\n"
            "  Material { 1.0;1.0;1.0;1.0;; 0.0; 0.0;0.0;0.0;; 0.0;0.0;0.0;; TextureFilename { \"t0.bmp\"; } }\n"
            "  Material { 1.0;1.0;1.0;1.0;; 0.0; 0.0;0.0;0.0;; 0.0;0.0;0.0;; TextureFilename { \"t1.bmp\"; } }\n"
            "  Material { 1.0;1.0;1.0;1.0;; 0.0; 0.0;0.0;0.0;; 0.0;0.0;0.0;; TextureFilename { \"t2.bmp\"; } }\n"
            " }\n"
            "}\n";
        struct { const void *buf; DWORD len; } mem_src = { kXFile, (DWORD)(sizeof(kXFile) - 1) };
        g_d3drm_tex[0] = (ThrowUnk){ &g_tunk_vtbl, 1, 0, 0, NULL };
        g_d3drm_tex[1] = (ThrowUnk){ &g_tunk_vtbl, 1, 1, 0, NULL }; /* tex[1] throws SEH on Release -> retry MUST still release tex[0]! */
        g_d3drm_cb_idx = 0;

        void *const *mbv = *(void *const *const *)mb;
        typedef HRESULT (WINAPI *load_t)(void *, void *, void *, DWORD, void *, void *);
        int caught = 0;
        RUN_CATCH(caught, ((load_t)mbv[11])(mb, &mem_src, NULL, 0x2 /* D3DRMLOAD_FROMMEMORY */, (void *)d3drm_tex_cb, NULL));
        CHECK(caught == 1, "D3DRMMeshBuilder::Load chained-SEH caught=%d", caught);
        CHECK(g_d3drm_tex[0].refs == 1 && g_d3drm_tex[1].refs == 1,
              "LoadXState chained-SEH drained both textures: r0=%ld r1=%ld (want 1,1)",
              g_d3drm_tex[0].refs, g_d3drm_tex[1].refs);
        ((ULONG (WINAPI *)(void *))mbv[2])(mb);
    }
    ((ULONG (WINAPI *)(void *))rmv[2])(rm);
    FreeLibrary(mod);
}

/* mapi32 chained-SEH test (H49-UNI-02 AccState) */
static int g_mapi_free_cnt = 0;
static int g_mapi_throw_first_free = 0;
static int g_mapi_alloc_cnt = 0;
static void *g_mapi_ro_page = NULL;
static void **g_mapi_target_ptr = NULL;
static SCODE WINAPI mapi_test_alloc(ULONG cb, LPVOID *pp)
{
    g_mapi_alloc_cnt++;
    *pp = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
    /* On 2nd alloc (amem in HrGetPropAccess), mark the lprgulAccess page read-only so mapi_poke fails and triggers AccState::drop! */
    if (g_mapi_alloc_cnt == 2 && g_mapi_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_mapi_ro_page, 4096, PAGE_READONLY, &old);
    }
    return *pp ? S_OK : E_OUTOFMEMORY;
}
static SCODE WINAPI mapi_test_alloc_more(ULONG cb, LPVOID base, LPVOID *pp)
{
    (void)base;
    *pp = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
    return *pp ? S_OK : E_OUTOFMEMORY;
}
static ULONG WINAPI mapi_test_free(LPVOID p)
{
    g_mapi_free_cnt++;
    if (p) HeapFree(GetProcessHeap(), 0, p);
    if (g_mapi_throw_first_free) {
        g_mapi_throw_first_free = 0;
        RaiseException(EXC_H49_1, 0, 0, NULL);
    }
    return 0;
}

static void test_h49_uni02_mapi32(void)
{
    HMODULE mapi = LoadLibraryA("mapi32.dll");
    CHECK(mapi != NULL, "LoadLibraryA(mapi32.dll)");
    if (!mapi) return;
    typedef SCODE (WINAPI *create_iprop_t)(const GUID *, void *, void *, void *, void *, void **);
    create_iprop_t pCreate = (create_iprop_t)(void *)GetProcAddress(mapi, "CreateIProp@24");
    CHECK(pCreate != NULL, "GetProcAddress(CreateIProp@24)");
    if (!pCreate) { FreeLibrary(mapi); return; }

    void *iprop = NULL;
    SCODE sc = pCreate(NULL, (void *)mapi_test_alloc, (void *)mapi_test_alloc_more, (void *)mapi_test_free, NULL, &iprop);
    CHECK(sc == S_OK && iprop, "CreateIProp sc=0x%lx", (unsigned long)sc);
    if (iprop) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc ro");
        if (ro) {
            void *tags_out = NULL;
            g_mapi_ro_page = ro;
            g_mapi_target_ptr = (void **)ro;
            g_mapi_alloc_cnt = 0;
            g_mapi_free_cnt = 0;
            g_mapi_throw_first_free = 1;
            /* IPropData: IUnknown(0..2), GetLastError(3), SaveChanges(4), GetProps(5), GetPropList(6),
             * OpenProperty(7), SetProps(8), DeleteProps(9), CopyTo(10), CopyProps(11),
             * GetNamesFromIDs(12), GetIDsFromNames(13), HrSetObjAccess(14), HrSetPropAccess(15), HrGetPropAccess(16) */
            void *const *v = *(void *const *const *)iprop;
            typedef HRESULT (WINAPI *get_acc_t)(void *, void **, void **);
            int caught = 0;
            RUN_CATCH(caught, ((get_acc_t)v[16])(iprop, &tags_out, (void **)ro));
            CHECK(caught == 1, "IPropData::HrGetPropAccess chained-SEH caught=%d", caught);
            CHECK(g_mapi_alloc_cnt == 2 && g_mapi_free_cnt == 2,
                  "AccState chained-SEH freed both buffers: allocs=%d frees=%d (want 2,2)",
                  g_mapi_alloc_cnt, g_mapi_free_cnt);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        ((ULONG (WINAPI *)(void *))(*(void *const *const *)iprop)[2])(iprop);
    }
    FreeLibrary(mapi);
}

/* =====================================================================
 * 6. H49-UNI-05: ncrypt PBKDF2/PBE > 600,000 iterations & > 64 KiB secret
 * ===================================================================== */
typedef struct { ULONG cbBuffer; ULONG BufferType; void *pvBuffer; } NC_BUF_;
typedef struct { ULONG ulVersion; ULONG cBuffers; NC_BUF_ *pBuffers; } NC_DESC_;

static void test_h49_uni05_ncrypt(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "LoadLibraryA(ncrypt.dll)");
    if (!nc) return;
    typedef LONG (WINAPI *open_prov_t)(ULONG_PTR *, const WCHAR *, DWORD);
    typedef LONG (WINAPI *create_key_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
    typedef LONG (WINAPI *set_prop_t)(ULONG_PTR, const WCHAR *, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *fin_key_t)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *exp_key_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, NC_DESC_ *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *imp_key_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, NC_DESC_ *, ULONG_PTR *, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *free_obj_t)(ULONG_PTR);
    open_prov_t  pOpen = (open_prov_t)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    create_key_t pCrt  = (create_key_t)(void *)GetProcAddress(nc, "NCryptCreatePersistedKey");
    set_prop_t   pSet  = (set_prop_t)(void *)GetProcAddress(nc, "NCryptSetProperty");
    fin_key_t    pFin  = (fin_key_t)(void *)GetProcAddress(nc, "NCryptFinalizeKey");
    exp_key_t    pExp  = (exp_key_t)(void *)GetProcAddress(nc, "NCryptExportKey");
    imp_key_t    pImp  = (imp_key_t)(void *)GetProcAddress(nc, "NCryptImportKey");
    free_obj_t   pFree = (free_obj_t)(void *)GetProcAddress(nc, "NCryptFreeObject");
    CHECK(pOpen && pCrt && pSet && pFin && pExp && pImp && pFree, "ncrypt exports present");
    if (!pOpen || !pCrt || !pSet || !pFin || !pExp || !pImp || !pFree) { FreeLibrary(nc); return; }

    ULONG_PTR prov = 0, key = 0, key2 = 0;
    CHECK(pOpen(&prov, L"Microsoft Software Key Storage Provider", 0) == 0 && prov, "NCryptOpenStorageProvider");
    if (!prov) { FreeLibrary(nc); return; }
    CHECK(pCrt(prov, &key, L"ECDSA_P256", NULL, 0, 0) == 0 && key, "NCryptCreatePersistedKey");
    if (key) {
        DWORD pol = 0x3; /* ALLOW_EXPORT | ALLOW_PLAINTEXT_EXPORT */
        CHECK(pSet(key, L"Export Policy", (BYTE *)&pol, sizeof(pol), 0) == 0, "SetProperty(Export Policy)");
        CHECK(pFin(key, 0) == 0, "NCryptFinalizeKey");

        /* 1. > 600,000 iterations (600001) round-trip */
        static WCHAR pw[] = L"h49-secret";
        static char oid3des[] = "1.2.840.113549.1.12.1.3";
        struct { int iIterations; ULONG cbSalt; BYTE salt[8]; } pbe = { 600001, 8, { 1,2,3,4,5,6,7,8 } };
        NC_BUF_ bufs[3] = {
            { sizeof(pw), 46 /* NCRYPTBUFFER_PKCS_SECRET */, pw },
            { sizeof(oid3des), 41 /* NCRYPTBUFFER_PKCS_ALG_OID */, oid3des },
            { sizeof(pbe), 42 /* NCRYPTBUFFER_PKCS_ALG_PARAM */, &pbe },
        };
        NC_DESC_ desc = { 0, 3, bufs };
        NC_DESC_ desc1 = { 0, 1, bufs };
        BYTE blob[1024];
        DWORD blen = 0;
        CHECK(pExp(key, 0, L"PKCS8_PRIVATEKEY", &desc, blob, sizeof(blob), &blen, 0) == 0 && blen > 32,
              "NCryptExportKey(iter=600001)");
        CHECK(pImp(prov, 0, L"PKCS8_PRIVATEKEY", &desc1, &key2, blob, blen, 0) == 0 && key2,
              "NCryptImportKey(iter=600001)");
        if (key2) { pFree(key2); key2 = 0; }

        /* 2. > 64 KiB password buffer (70 KiB) round-trip */
        pbe.iIterations = 2000;
        DWORD big_cb = 70 * 1024;
        WCHAR *big_pw = (WCHAR *)malloc(big_cb);
        CHECK(big_pw != NULL, "malloc 70KiB pw");
        if (big_pw) {
            for (DWORD i = 0; i < big_cb / 2 - 1; i++) big_pw[i] = L'K';
            big_pw[big_cb / 2 - 1] = 0;
            bufs[0].pvBuffer = big_pw;
            bufs[0].cbBuffer = big_cb;
            blen = 0;
            CHECK(pExp(key, 0, L"PKCS8_PRIVATEKEY", &desc, blob, sizeof(blob), &blen, 0) == 0 && blen > 32,
                  "NCryptExportKey(secret=70KiB)");
            CHECK(pImp(prov, 0, L"PKCS8_PRIVATEKEY", &desc1, &key2, blob, blen, 0) == 0 && key2,
                  "NCryptImportKey(secret=70KiB)");
            if (key2) { pFree(key2); key2 = 0; }
            free(big_pw);
        }
        pFree(key);
    }
    pFree(prov);
    FreeLibrary(nc);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, h49_veh);

    test_h49_abi_cert_chain();
    test_h49_abi_kbdus_and_crt();
    test_h49_abi_dwrite();
    test_h49_abi_dispparams();
    test_h49_uni02_p4_com();
    test_h49_uni02_d3drm();
    test_h49_uni02_mapi32();
    test_h49_uni05_ncrypt();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H49_P0_UNI2_ABI_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H49_P0_UNI2_ABI_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
