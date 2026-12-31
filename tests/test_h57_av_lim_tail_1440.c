/*
 * Focused regression tests for Hunt 57 AV & Artificial Limits Tail:
 *   - H57-AV-02: Live guest struct/sub-pointer TOCTOU single-snapshot fixes
 *                (atl, wintrust_cat, oleaut32_typelib, msvfw32, dwrite, ndr_ext,
 *                 p3_adsldpc, mssign32, propsheet)
 *   - H57-AV-03: Zero-probe raw *out derefs & post-alloc *out = obj handle/COM leaks
 *                (gdiplus_draw, gdiplus, gdiplus_path, mfsinks, session,
 *                 combase_winrt_co_ext, mshtml_location, mf_dxva_ifaces, mf_ext_asf,
 *                 dshow_classes, dshow_render, p3_zero_empty)
 *   - H57-AV-04: Post-probe raw memcpy TOCTOU
 *                (advapi32_ext, advapi32_lsa_efs_safer, crypt32, kernelbase_win10_sec,
 *                 urlmon, wininet)
 *   - H57-LIM-02: Artificial recursion depth caps removed (d2d1 >64 command lists,
 *                 msxml >64 XSLPattern parens & deep XML nsdefs, advapi32 >16 path)
 *   - H57-LIM-03: Dynamic >512-WCHAR WinRT DllPath, EINTR-safe tt_getline_str
 *                 (bcp_readfmtW >64-char version line), MapFileAndCheckSumW
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <commctrl.h>
#include <urlmon.h>
#include <wininet.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

/* ---- 1. H57-AV-03: GDI+ bad *out (no crash, exact InvalidParameter, no leak) ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread, SuppressExternalCodecs; } GpStartupIn;
typedef struct { void *NotificationHook, *NotificationUnhook; } GpStartupOut;

static void test_gdiplus_bad_out(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!hgp) return;

    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GpStartupIn *, GpStartupOut *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *create_mat_t)(void **);
    typedef int (WINAPI *create_mat2_t)(float, float, float, float, float, float, void **);
    typedef int (WINAPI *clone_t)(void *, void **);
    typedef int (WINAPI *del_t)(void *);
    typedef int (WINAPI *solid_t)(DWORD, void **);
    typedef int (WINAPI *hatch_t)(int, DWORD, DWORD, void **);
    typedef int (WINAPI *pen1_t)(DWORD, float, int, void **);
    typedef int (WINAPI *path_t)(int, void **);
    typedef int (WINAPI *pathiter_t)(void **, void *);
    typedef int (WINAPI *imgattr_t)(void **);
    typedef int (WINAPI *strfmt_t)(int, WORD, void **);
    typedef int (WINAPI *genfmt_t)(void **);
    typedef int (WINAPI *arrow_t)(float, float, BOOL, void **);
    typedef int (WINAPI *scan0_t)(int, int, int, int, BYTE *, void **);
    typedef int (WINAPI *imggfx_t)(void *, void **);

    startup_t pStartup = (startup_t)GetProcAddress(hgp, "GdiplusStartup");
    shutdown_t pShutdown = (shutdown_t)GetProcAddress(hgp, "GdiplusShutdown");
    CHECK(pStartup && pShutdown, "GdiplusStartup/Shutdown");
    if (!pStartup || !pShutdown) return;

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    GpStartupOut out = { 0 };
    CHECK(pStartup(&tok, &in, &out) == 0, "GdiplusStartup == Ok");

    create_mat_t pCreateMat = (create_mat_t)GetProcAddress(hgp, "GdipCreateMatrix");
    create_mat2_t pCreateMat2 = (create_mat2_t)GetProcAddress(hgp, "GdipCreateMatrix2");
    clone_t pCloneMat = (clone_t)GetProcAddress(hgp, "GdipCloneMatrix");
    del_t pDelMat = (del_t)GetProcAddress(hgp, "GdipDeleteMatrix");
    solid_t pSolid = (solid_t)GetProcAddress(hgp, "GdipCreateSolidFill");
    clone_t pCloneBrush = (clone_t)GetProcAddress(hgp, "GdipCloneBrush");
    del_t pDelBrush = (del_t)GetProcAddress(hgp, "GdipDeleteBrush");
    hatch_t pHatch = (hatch_t)GetProcAddress(hgp, "GdipCreateHatchBrush");
    pen1_t pPen1 = (pen1_t)GetProcAddress(hgp, "GdipCreatePen1");
    clone_t pClonePen = (clone_t)GetProcAddress(hgp, "GdipClonePen");
    del_t pDelPen = (del_t)GetProcAddress(hgp, "GdipDeletePen");
    path_t pPath = (path_t)GetProcAddress(hgp, "GdipCreatePath");
    clone_t pClonePath = (clone_t)GetProcAddress(hgp, "GdipClonePath");
    del_t pDelPath = (del_t)GetProcAddress(hgp, "GdipDeletePath");
    pathiter_t pPathIter = (pathiter_t)GetProcAddress(hgp, "GdipCreatePathIter");
    del_t pDelIter = (del_t)GetProcAddress(hgp, "GdipDeletePathIter");
    imgattr_t pImgAttr = (imgattr_t)GetProcAddress(hgp, "GdipCreateImageAttributes");
    clone_t pCloneImgAttr = (clone_t)GetProcAddress(hgp, "GdipCloneImageAttributes");
    del_t pDelImgAttr = (del_t)GetProcAddress(hgp, "GdipDisposeImageAttributes");
    strfmt_t pStrFmt = (strfmt_t)GetProcAddress(hgp, "GdipCreateStringFormat");
    genfmt_t pGenDef = (genfmt_t)GetProcAddress(hgp, "GdipStringFormatGetGenericDefault");
    genfmt_t pGenTyp = (genfmt_t)GetProcAddress(hgp, "GdipStringFormatGetGenericTypographic");
    clone_t pCloneStrFmt = (clone_t)GetProcAddress(hgp, "GdipCloneStringFormat");
    del_t pDelStrFmt = (del_t)GetProcAddress(hgp, "GdipDeleteStringFormat");
    arrow_t pArrow = (arrow_t)GetProcAddress(hgp, "GdipCreateAdjustableArrowCap");
    del_t pDelCap = (del_t)GetProcAddress(hgp, "GdipDeleteCustomLineCap");
    scan0_t pScan0 = (scan0_t)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    imggfx_t pImgGfx = (imggfx_t)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    del_t pDelImg = (del_t)GetProcAddress(hgp, "GdipDisposeImage");
    del_t pDelGfx = (del_t)GetProcAddress(hgp, "GdipDeleteGraphics");

    void **ro = (void **)g_ro_page;
    void **na = (void **)g_na_page;

    CHECK(pCreateMat && pCreateMat(ro) == 2 && pCreateMat(na) == 2, "GdipCreateMatrix bad *out -> InvalidParameter");
    CHECK(pCreateMat2 && pCreateMat2(1, 0, 0, 1, 0, 0, ro) == 2, "GdipCreateMatrix2 bad *out -> InvalidParameter");
    void *m = NULL;
    CHECK(pCreateMat(&m) == 0 && m != NULL, "GdipCreateMatrix valid");
    CHECK(pCloneMat && pCloneMat(m, ro) == 2 && pCloneMat(m, na) == 2, "GdipCloneMatrix bad *out -> InvalidParameter");
    CHECK(pDelMat(m) == 0, "GdipDeleteMatrix");

    CHECK(pSolid && pSolid(0xFFFF0000u, ro) == 2 && pSolid(0xFFFF0000u, na) == 2, "GdipCreateSolidFill bad *out");
    void *br = NULL;
    CHECK(pSolid(0xFF00FF00u, &br) == 0 && br != NULL, "GdipCreateSolidFill valid");
    CHECK(pCloneBrush && pCloneBrush(br, ro) == 2, "GdipCloneBrush bad *out");
    CHECK(pDelBrush(br) == 0, "GdipDeleteBrush");
    CHECK(pHatch && pHatch(0, 0xFFFFFFFFu, 0xFF000000u, ro) == 2, "GdipCreateHatchBrush bad *out");

    CHECK(pPen1 && pPen1(0xFFFFFFFFu, 1.0f, 0, ro) == 2, "GdipCreatePen1 bad *out");
    void *pen = NULL;
    CHECK(pPen1(0xFFFFFFFFu, 1.0f, 0, &pen) == 0 && pen != NULL, "GdipCreatePen1 valid");
    CHECK(pClonePen && pClonePen(pen, ro) == 2, "GdipClonePen bad *out");
    CHECK(pDelPen(pen) == 0, "GdipDeletePen");

    CHECK(pPath && pPath(0, ro) == 2 && pPath(0, na) == 2, "GdipCreatePath bad *out");
    void *path = NULL;
    CHECK(pPath(0, &path) == 0 && path != NULL, "GdipCreatePath valid");
    CHECK(pClonePath && pClonePath(path, ro) == 2, "GdipClonePath bad *out");
    CHECK(pPathIter && pPathIter(ro, path) == 2 && pPathIter(na, NULL) == 2, "GdipCreatePathIter bad *out");
    void *iter = NULL;
    CHECK(pPathIter(&iter, path) == 0 && iter != NULL, "GdipCreatePathIter valid");
    CHECK(pDelIter(iter) == 0 && pDelPath(path) == 0, "GdipDeletePathIter/Path");

    CHECK(pImgAttr && pImgAttr(ro) == 2, "GdipCreateImageAttributes bad *out");
    void *ia = NULL;
    CHECK(pImgAttr(&ia) == 0 && ia != NULL, "GdipCreateImageAttributes valid");
    CHECK(pCloneImgAttr && pCloneImgAttr(ia, ro) == 2, "GdipCloneImageAttributes bad *out");
    CHECK(pDelImgAttr(ia) == 0, "GdipDisposeImageAttributes");

    CHECK(pStrFmt && pStrFmt(0, 0, ro) == 2, "GdipCreateStringFormat bad *out");
    CHECK(pGenDef && pGenDef(ro) == 2, "GdipStringFormatGetGenericDefault bad *out");
    CHECK(pGenTyp && pGenTyp(ro) == 2, "GdipStringFormatGetGenericTypographic bad *out");
    void *sf = NULL;
    CHECK(pStrFmt(0, 0, &sf) == 0 && sf != NULL, "GdipCreateStringFormat valid");
    CHECK(pCloneStrFmt && pCloneStrFmt(sf, ro) == 2, "GdipCloneStringFormat bad *out");
    CHECK(pDelStrFmt(sf) == 0, "GdipDeleteStringFormat");

    CHECK(pArrow && pArrow(4.0f, 2.0f, TRUE, ro) == 2, "GdipCreateAdjustableArrowCap bad *out");
    void *cap = NULL;
    CHECK(pArrow(4.0f, 2.0f, TRUE, &cap) == 0 && cap != NULL, "GdipCreateAdjustableArrowCap valid");
    CHECK(pDelCap(cap) == 0, "GdipDeleteCustomLineCap");

    CHECK(pScan0 && pScan0(4, 4, 0, 0x26200A, NULL, ro) == 2, "GdipCreateBitmapFromScan0 bad *out");
    void *bmp = NULL;
    CHECK(pScan0(4, 4, 0, 0x26200A, NULL, &bmp) == 0 && bmp != NULL, "GdipCreateBitmapFromScan0 valid");
    CHECK(pImgGfx && pImgGfx(bmp, ro) == 2 && pImgGfx(bmp, na) == 2, "GdipGetImageGraphicsContext bad *out");
    void *gfx = NULL;
    CHECK(pImgGfx(bmp, &gfx) == 0 && gfx != NULL, "GdipGetImageGraphicsContext valid");
    CHECK(pDelGfx(gfx) == 0 && pDelImg(bmp) == 0, "GdipDeleteGraphics/DisposeImage");

    pShutdown(tok);
}

/* ---- 2. H57-AV-03: LSA / WinRT / MF / DShow bad *out ---- */
static void test_com_lsa_mf_dshow_bad_out(void)
{
    /* LSA (session.cpp) */
    HMODULE hsec = LoadLibraryA("secur32.dll");
    if (hsec) {
        typedef LONG (WINAPI *lsa_conn_t)(HANDLE *);
        typedef LONG (WINAPI *lsa_reg_t)(void *, HANDLE *, ULONG *);
        typedef LONG (WINAPI *lsa_dereg_t)(HANDLE);
        lsa_conn_t pConn = (lsa_conn_t)GetProcAddress(hsec, "LsaConnectUntrusted");
        lsa_reg_t pReg = (lsa_reg_t)GetProcAddress(hsec, "LsaRegisterLogonProcess");
        lsa_dereg_t pDereg = (lsa_dereg_t)GetProcAddress(hsec, "LsaDeregisterLogonProcess");
        if (pConn && pDereg) {
            CHECK((DWORD)pConn((HANDLE *)g_ro_page) == 0xC0000005u, "LsaConnectUntrusted ro *out -> STATUS_ACCESS_VIOLATION");
            CHECK((DWORD)pConn((HANDLE *)g_na_page) == 0xC0000005u, "LsaConnectUntrusted na *out -> STATUS_ACCESS_VIOLATION");
            HANDLE h = NULL;
            CHECK(pConn(&h) == 0 && h != NULL, "LsaConnectUntrusted valid");
            CHECK(pDereg(h) == 0, "LsaDeregisterLogonProcess");
        }
        if (pReg && pDereg) {
            struct { USHORT len, max_len; char *buf; } str = { 4, 5, (char *)"test" };
            HANDLE h = NULL;
            ULONG mode = 0;
            CHECK((DWORD)pReg(g_na_page, &h, &mode) == 0xC0000005u, "LsaRegisterLogonProcess na proc_name");
            CHECK((DWORD)pReg(&str, (HANDLE *)g_ro_page, &mode) == 0xC0000005u, "LsaRegisterLogonProcess ro h");
            CHECK((DWORD)pReg(&str, &h, (ULONG *)g_ro_page) == 0xC0000005u, "LsaRegisterLogonProcess ro mode");
            CHECK(pReg(&str, &h, &mode) == 0 && h != NULL, "LsaRegisterLogonProcess valid");
            CHECK(pDereg(h) == 0, "LsaDeregisterLogonProcess valid");
        }
    }

    /* MF ASF Profile Clone/CreateStream bad *out (mf_ext_asf.cpp) */
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *mk_prof_t)(void **);
        mk_prof_t pMkProf = (mk_prof_t)GetProcAddress(hmf, "MFCreateASFProfile");
        if (pMkProf) {
            IUnknown *prof = NULL;
            if (SUCCEEDED(pMkProf((void **)&prof)) && prof) {
                /* IMFASFProfile inherits IMFAttributes (33 slots):
                 * 43 = CreateMutualExclusion, 47 = CreateStreamPrioritization.
                 * IMFASFMutualExclusion::Clone = slot 11, IMFASFStreamPrioritization::Clone = slot 7. */
                void **pvt = *(void ***)prof;
                typedef HRESULT (WINAPI *out1_t)(void *, void **);
                IUnknown *me = NULL;
                HRESULT hr = ((out1_t)pvt[43])(prof, (void **)&me);
                CHECK(SUCCEEDED(hr) && me != NULL, "IMFASFProfile::CreateMutualExclusion");
                if (SUCCEEDED(hr) && me) {
                    void **mvt = *(void ***)me;
                    CHECK(((out1_t)mvt[11])(me, (void **)g_ro_page) == E_POINTER, "IMFASFMutualExclusion::Clone ro -> E_POINTER");
                    IUnknown *me2 = NULL;
                    CHECK(SUCCEEDED(((out1_t)mvt[11])(me, (void **)&me2)) && me2 != NULL, "IMFASFMutualExclusion::Clone valid");
                    if (me2) IUnknown_Release(me2);
                    IUnknown_Release(me);
                }
                IUnknown *sp = NULL;
                hr = ((out1_t)pvt[47])(prof, (void **)&sp);
                CHECK(SUCCEEDED(hr) && sp != NULL, "IMFASFProfile::CreateStreamPrioritization");
                if (SUCCEEDED(hr) && sp) {
                    void **svt = *(void ***)sp;
                    CHECK(((out1_t)svt[7])(sp, (void **)g_ro_page) == E_POINTER, "IMFASFStreamPrioritization::Clone ro -> E_POINTER");
                    IUnknown *sp2 = NULL;
                    CHECK(SUCCEEDED(((out1_t)svt[7])(sp, (void **)&sp2)) && sp2 != NULL, "IMFASFStreamPrioritization::Clone valid");
                    if (sp2) IUnknown_Release(sp2);
                    IUnknown_Release(sp);
                }
                IUnknown_Release(prof);
            }
        }
    }

    /* DShow CreateClassEnumerator bad *out (dshow_classes.cpp) */
    static const CLSID CLSID_SysDevEnum = { 0x62BE5D10, 0x60EB, 0x11d0, { 0xBD, 0x3B, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };
    static const IID IID_ICreateDevEnum_ = { 0x29840822, 0x5B84, 0x11D0, { 0xBD, 0x3B, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };
    static const GUID CLSID_LegacyAmFilterCat = { 0x083863F1, 0x70DE, 0x11d0, { 0xBD, 0x40, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };
    void *dev_enum = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_SysDevEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum_, &dev_enum)) && dev_enum) {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *CreateClassEnumerator)(void *, REFCLSID, void **, DWORD);
        } CreateDevEnumVt;
        CreateDevEnumVt *vt = *(CreateDevEnumVt **)dev_enum;
        HRESULT hr = vt->CreateClassEnumerator(dev_enum, &CLSID_LegacyAmFilterCat, (void **)g_ro_page, 0);
        CHECK(hr == E_POINTER, "ICreateDevEnum::CreateClassEnumerator ro -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        IUnknown *en = NULL;
        hr = vt->CreateClassEnumerator(dev_enum, &CLSID_LegacyAmFilterCat, (void **)&en, 0);
        CHECK(SUCCEEDED(hr), "ICreateDevEnum::CreateClassEnumerator valid (hr=0x%08lx)", (unsigned long)hr);
        if (en) IUnknown_Release(en);
        vt->Release(dev_enum);
    }
}

/* ---- 3. H57-AV-02 & H57-AV-04: TOCTOU / bad-ptr checks ---- */
static void test_av02_av04(void)
{
    /* kernelbase GetOsManufacturingMode */
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    if (hkb) {
        typedef BOOL (WINAPI *mfg_t)(BOOL *);
        mfg_t pMfg = (mfg_t)GetProcAddress(hkb, "GetOsManufacturingMode");
        if (pMfg) {
            SetLastError(0);
            CHECK(!pMfg((BOOL *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetOsManufacturingMode ro -> ERROR_NOACCESS");
            BOOL en = TRUE;
            CHECK(pMfg(&en) && en == FALSE, "GetOsManufacturingMode valid");
        }
    }

    /* urlmon CopyBindInfo */
    HMODULE hur = LoadLibraryA("urlmon.dll");
    if (hur) {
        typedef HRESULT (WINAPI *cbi_t)(const BINDINFO *, BINDINFO *);
        cbi_t pCbi = (cbi_t)GetProcAddress(hur, "CopyBindInfo");
        if (pCbi) {
            BINDINFO dst;
            memset(&dst, 0, sizeof dst);
            dst.cbSize = sizeof dst;
            CHECK(pCbi((const BINDINFO *)g_na_page, &dst) == E_POINTER, "CopyBindInfo na src -> E_POINTER");
            BINDINFO *ro_dst = (BINDINFO *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro_dst) {
                ro_dst->cbSize = sizeof(*ro_dst);
                DWORD oldp = 0;
                VirtualProtect(ro_dst, 4096, PAGE_READONLY, &oldp);
                CHECK(pCbi(&dst, ro_dst) == E_POINTER, "CopyBindInfo ro dst -> E_POINTER");
                VirtualFree(ro_dst, 0, MEM_RELEASE);
            }
        }
    }

    /* wininet GetUrlCacheHeaderData */
    HMODULE hwi = LoadLibraryA("wininet.dll");
    if (hwi) {
        typedef BOOL (WINAPI *gch_t)(DWORD, LPDWORD);
        gch_t pGch = (gch_t)GetProcAddress(hwi, "GetUrlCacheHeaderData");
        if (pGch) {
            SetLastError(0);
            CHECK(!pGch(0, (LPDWORD)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "GetUrlCacheHeaderData ro");
            DWORD val = 0x12345678u;
            CHECK(pGch(0, &val), "GetUrlCacheHeaderData valid");
        }
    }

    /* advapi32 A_SHAUpdate + SaferiIsDllAllowed + LsaValidateProcUniqueLuid */
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hadv) {
        typedef struct { BYTE buf[64]; ULONG state[5]; ULONG count[2]; } A_SHA_CTX;
        typedef void (WINAPI *sha_init_t)(A_SHA_CTX *);
        typedef void (WINAPI *sha_upd_t)(A_SHA_CTX *, const BYTE *, UINT);
        typedef void (WINAPI *sha_fin_t)(A_SHA_CTX *, BYTE *);
        sha_init_t pInit = (sha_init_t)GetProcAddress(hadv, "A_SHAInit");
        sha_upd_t pUpd = (sha_upd_t)GetProcAddress(hadv, "A_SHAUpdate");
        sha_fin_t pFin = (sha_fin_t)GetProcAddress(hadv, "A_SHAFinal");
        if (pInit && pUpd && pFin) {
            A_SHA_CTX ctx;
            pInit(&ctx);
            pUpd(&ctx, (const BYTE *)g_na_page, 16); /* must not crash */
            pUpd(&ctx, (const BYTE *)"abc", 3);
            BYTE dig[20] = { 0 };
            pFin(&ctx, dig);
            static const BYTE want[20] = { 0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                                           0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d };
            CHECK(memcmp(dig, want, 20) == 0, "A_SHA1('abc') digest matches");
        }
        typedef LONG (WINAPI *saferi_t)(HANDLE, void *);
        typedef LONG (WINAPI *luid_t)(const void *);
        saferi_t pSaf = (saferi_t)GetProcAddress(hadv, "SaferiIsDllAllowed");
        luid_t pLuid = (luid_t)GetProcAddress(hadv, "LsaValidateProcUniqueLuid");
        if (pSaf) {
            CHECK((DWORD)pSaf(NULL, g_na_page) == 0xC0000005u, "SaferiIsDllAllowed na -> STATUS_ACCESS_VIOLATION");
        }
        if (pLuid) {
            CHECK((DWORD)pLuid(g_na_page) == 0xC0000005u, "LsaValidateProcUniqueLuid na -> STATUS_ACCESS_VIOLATION");
            uint64_t ok_luid = 42;
            CHECK(pLuid(&ok_luid) == 0, "LsaValidateProcUniqueLuid valid");
        }
    }

    /* crypt32 CertAddCertificateContextToStore / CertSetCertificateContextProperty */
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    if (hcr) {
        typedef BOOL (WINAPI *addc_t)(HCERTSTORE, PCCERT_CONTEXT, DWORD, PCCERT_CONTEXT *);
        addc_t pAdd = (addc_t)GetProcAddress(hcr, "CertAddCertificateContextToStore");
        if (pAdd) {
            CHECK(!pAdd(NULL, NULL, 1, (PCCERT_CONTEXT *)g_ro_page), "CertAddCertificateContextToStore ro out");
            CHECK(!pAdd(NULL, (PCCERT_CONTEXT)g_na_page, 1, NULL), "CertAddCertificateContextToStore na pub");
        }
    }

    /* atl AtlModuleRegisterClassObjects / AtlModuleRevokeClassObjects */
    HMODULE hatl = LoadLibraryA("atl.dll");
    if (hatl) {
        typedef HRESULT (WINAPI *reg_t)(void *, DWORD, DWORD);
        typedef HRESULT (WINAPI *rev_t)(void *);
        reg_t pReg = (reg_t)GetProcAddress(hatl, "AtlModuleRegisterClassObjects");
        rev_t pRev = (rev_t)GetProcAddress(hatl, "AtlModuleRevokeClassObjects");
        if (pReg && pRev) {
            CHECK(pReg(g_na_page, 1, 0) == E_INVALIDARG, "AtlModuleRegisterClassObjects na -> E_INVALIDARG");
            CHECK(pRev(g_na_page) == E_INVALIDARG, "AtlModuleRevokeClassObjects na -> E_INVALIDARG");
        }
    }

    /* dwrite IDWriteFactory4::ComputeGlyphOrigins + CreateGlyphRunAnalysis bad ptrs */
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    if (hdw) {
        typedef HRESULT (WINAPI *dwcf_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
        dwcf_t pDw = (dwcf_t)GetProcAddress(hdw, "DWriteCreateFactory");
        if (pDw) {
            static const IID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
            IDWriteFactory *fac = NULL;
            if (SUCCEEDED(pDw(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&fac)) && fac) {
                IDWriteGlyphRunAnalysis *ga = NULL;
                HRESULT hr = IDWriteFactory_CreateGlyphRunAnalysis(
                    fac, (const DWRITE_GLYPH_RUN *)g_na_page, 1.0f, NULL,
                    DWRITE_RENDERING_MODE_ALIASED, DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &ga);
                CHECK(hr == E_INVALIDARG, "CreateGlyphRunAnalysis na run -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
                IDWriteFactory_Release(fac);
            }
        }
    }

    /* propsheet CreatePropertySheetPageW with read-only and valid pcRefParent */
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    if (hcc) {
        typedef HPROPSHEETPAGE (WINAPI *cpsp_t)(const PROPSHEETPAGEW *);
        typedef BOOL (WINAPI *dpsp_t)(HPROPSHEETPAGE);
        cpsp_t pC = (cpsp_t)GetProcAddress(hcc, "CreatePropertySheetPageW");
        dpsp_t pD = (dpsp_t)GetProcAddress(hcc, "DestroyPropertySheetPage");
        if (pC && pD) {
            UINT ref = 10;
            PROPSHEETPAGEW psp;
            memset(&psp, 0, sizeof psp);
            psp.dwSize = sizeof psp;
            psp.dwFlags = PSP_USEREFPARENT;
            psp.pcRefParent = &ref;
            HPROPSHEETPAGE h = pC(&psp);
            CHECK(h != NULL && ref == 11, "CreatePropertySheetPageW increments pcRefParent (%u)", ref);
            if (h) {
                CHECK(pD(h) && ref == 10, "DestroyPropertySheetPage decrements pcRefParent (%u)", ref);
            }
            psp.pcRefParent = (UINT *)g_ro_page;
            h = pC(&psp);
            if (h) pD(h); /* must not crash on read-only pcRefParent */
            CHECK(1, "CreatePropertySheetPageW ro pcRefParent did not crash");
        }
    }

    /* msvfw32 MRLE decompress bad input/output + valid 2x2 RLE8 decompress */
    HMODULE hvfw = LoadLibraryA("msvfw32.dll");
    if (hvfw) {
        typedef HANDLE (WINAPI *icopen_t)(DWORD, DWORD, UINT);
        typedef LRESULT (WINAPI *icsend_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
        typedef LRESULT (WINAPI *icclose_t)(HANDLE);
        icopen_t pOpen = (icopen_t)GetProcAddress(hvfw, "ICOpen");
        icsend_t pSend = (icsend_t)GetProcAddress(hvfw, "ICSendMessage");
        icclose_t pClose = (icclose_t)GetProcAddress(hvfw, "ICClose");
        if (pOpen && pSend && pClose) {
            DWORD fccType = 'V' | ((DWORD)'I' << 8) | ((DWORD)'D' << 16) | ((DWORD)'C' << 24);
            DWORD fccHand = 'M' | ((DWORD)'R' << 8) | ((DWORD)'L' << 16) | ((DWORD)'E' << 24);
            HANDLE hic = pOpen(fccType, fccHand, 2 /* ICMODE_DECOMPRESS */);
            if (hic) {
                struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } biIn, biOut;
                memset(&biIn, 0, sizeof biIn);
                memset(&biOut, 0, sizeof biOut);
                biIn.h.biSize = sizeof(BITMAPINFOHEADER);
                biIn.h.biWidth = 2; biIn.h.biHeight = 2; biIn.h.biPlanes = 1; biIn.h.biBitCount = 8;
                biIn.h.biCompression = BI_RLE8;
                static const BYTE rle_data[] = { 2, 1, 0, 0, 2, 2, 0, 1 };
                biIn.h.biSizeImage = sizeof(rle_data);
                biOut.h.biSize = sizeof(BITMAPINFOHEADER);
                biOut.h.biWidth = 2; biOut.h.biHeight = 2; biOut.h.biPlanes = 1; biOut.h.biBitCount = 8;
                biOut.h.biCompression = BI_RGB;
                BYTE out_pix[16] = { 0 };
                struct { DWORD dwFlags; BITMAPINFOHEADER *lpbiInput; void *lpInput; BITMAPINFOHEADER *lpbiOutput; void *lpOutput; DWORD ckid; } icd;
                memset(&icd, 0, sizeof icd);
                icd.lpbiInput = &biIn.h;
                icd.lpbiOutput = &biOut.h;

                icd.lpInput = g_na_page; icd.lpOutput = out_pix;
                LRESULT lr_bad_in = pSend(hic, 0x4000 + 13 /* ICM_DECOMPRESS */, (DWORD_PTR)&icd, sizeof icd);
                CHECK(lr_bad_in == -6 /* ICERR_BADPARAM */, "MRLE ICM_DECOMPRESS na lpInput -> ICERR_BADPARAM (%ld)", (long)lr_bad_in);

                icd.lpInput = (void *)rle_data; icd.lpOutput = g_ro_page;
                LRESULT lr_bad_out = pSend(hic, 0x4000 + 13, (DWORD_PTR)&icd, sizeof icd);
                CHECK(lr_bad_out == -6 /* ICERR_BADPARAM */, "MRLE ICM_DECOMPRESS ro lpOutput -> ICERR_BADPARAM (%ld)", (long)lr_bad_out);

                icd.lpInput = (void *)rle_data; icd.lpOutput = out_pix;
                LRESULT lr_ok = pSend(hic, 0x4000 + 13, (DWORD_PTR)&icd, sizeof icd);
                CHECK(lr_ok == 0 /* ICERR_OK */ && out_pix[0] == 1 && out_pix[1] == 1 && out_pix[4] == 2 && out_pix[5] == 2,
                      "MRLE ICM_DECOMPRESS valid 2x2 RLE8 (%ld, %u,%u,%u,%u)",
                      (long)lr_ok, out_pix[0], out_pix[1], out_pix[4], out_pix[5]);
                pClose(hic);
            }
        }
    }
}

/* ---- 4. H57-LIM-02: Deep (>64) non-cyclic nesting in D2D1 & MSXML ---- */
static void test_d2d1_deep_command_lists(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    if (!hd2d || !hd3d) return;

    typedef HRESULT (WINAPI *d3dc_t)(void *, int, HMODULE, UINT, const int *, UINT, UINT, void **, int *, void **);
    typedef HRESULT (WINAPI *d2df_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d3dc_t pD3D = (d3dc_t)GetProcAddress(hd3d, "D3D11CreateDevice");
    d2df_t pFac = (d2df_t)GetProcAddress(hd2d, "D2D1CreateFactory");
    if (!pD3D || !pFac) return;

    static const IID IID_ID2D1Factory1_ = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
    static const IID IID_IDXGIDevice_   = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

    IUnknown *d3d_dev = NULL, *d3d_ctx = NULL;
    int fl = 0;
    /* D3D_DRIVER_TYPE_WARP = 5, D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20, D3D11_SDK_VERSION = 7 */
    HRESULT hr = pD3D(NULL, 5, NULL, 0x20, NULL, 0, 7, (void **)&d3d_dev, &fl, (void **)&d3d_ctx);
    if (FAILED(hr) || !d3d_dev) {
        hr = pD3D(NULL, 1 /* HARDWARE */, NULL, 0x20, NULL, 0, 7, (void **)&d3d_dev, &fl, (void **)&d3d_ctx);
    }
    if (FAILED(hr) || !d3d_dev) return;

    IDXGIDevice *dxgi = NULL;
    ID2D1Factory1 *fac = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(d3d_dev, &IID_IDXGIDevice_, (void **)&dxgi)) &&
        SUCCEEDED(pFac(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_, NULL, (void **)&fac)) &&
        SUCCEEDED(ID2D1Factory1_CreateDevice(fac, dxgi, &dev)) &&
        SUCCEEDED(ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc))) {
        enum { DEPTH = 80 }; /* > old MAX_LIST_DEPTH = 64 */
        struct ID2D1Image *lists[DEPTH];
        memset(lists, 0, sizeof lists);
        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
        int built = 0;
        for (int i = 0; i < DEPTH; i++) {
            hr = ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&lists[i]);
            if (FAILED(hr) || !lists[i]) break;
            ID2D1DeviceContext_SetTarget(dc, lists[i]);
            ID2D1RenderTarget_BeginDraw(rt);
            if (i == 0) {
                D2D1_COLOR_F col = { 1.0f, 0.0f, 0.0f, 1.0f };
                ID2D1RenderTarget_Clear(rt, &col);
            } else {
                ID2D1DeviceContext_DrawImage(dc, lists[i - 1], NULL, NULL,
                                             D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                                             D2D1_COMPOSITE_MODE_SOURCE_OVER);
            }
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            if (FAILED(hr)) break;
            hr = ((HRESULT (WINAPI *)(void *))(*(void ***)lists[i])[5])(lists[i]); /* ID2D1CommandList::Close */
            if (FAILED(hr)) break;
            built++;
        }
        CHECK(built == DEPTH, "D2D1 nested CommandList chain built to depth %d (expected %d, hr=0x%08lx)",
              built, DEPTH, (unsigned long)hr);

        /* Also measure bounds & replay the 80-deep command list onto a bitmap target */
        if (built == DEPTH) {
            D2D1_RECT_F lb;
            hr = ID2D1DeviceContext_GetImageLocalBounds(dc, lists[DEPTH - 1], &lb);
            CHECK(SUCCEEDED(hr), "D2D1 GetImageLocalBounds on 80-deep CommandList (hr=0x%08lx)", (unsigned long)hr);

            D2D1_SIZE_U sz = { 4, 4 };
            D2D1_BITMAP_PROPERTIES1 bp;
            memset(&bp, 0, sizeof bp);
            bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
            bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
            bp.dpiX = 96.0f; bp.dpiY = 96.0f;
            bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
            ID2D1Bitmap1 *bmp = NULL;
            typedef HRESULT (WINAPI *cb1_t)(ID2D1DeviceContext *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
            cb1_t pCb1 = (cb1_t)((*(void ***)dc)[57]);
            if (SUCCEEDED(pCb1(dc, sz, NULL, 0, &bp, &bmp)) && bmp) {
                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)bmp);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1DeviceContext_DrawImage(dc, lists[DEPTH - 1], NULL, NULL,
                                             D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                                             D2D1_COMPOSITE_MODE_SOURCE_OVER);
                hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                CHECK(SUCCEEDED(hr), "D2D1 replay 80-deep CommandList -> S_OK (hr=0x%08lx)", (unsigned long)hr);
                ID2D1DeviceContext_SetTarget(dc, NULL);
                IUnknown_Release((IUnknown *)bmp);
            }
        }
        ID2D1DeviceContext_SetTarget(dc, NULL);
        for (int i = DEPTH - 1; i >= 0; i--) {
            if (lists[i]) IUnknown_Release((IUnknown *)lists[i]);
        }
    }
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
    if (dxgi) IUnknown_Release((IUnknown *)dxgi);
    if (d3d_ctx) IUnknown_Release(d3d_ctx);
    IUnknown_Release(d3d_dev);
}

static void test_msxml_deep_nesting(void)
{
    static const CLSID CLSID_DOMDocument30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
    static const IID IID_IXMLDOMDocument2_ = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };

    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2_, &doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(DOMDocument30)");
    if (FAILED(hr) || !doc) return;

    /* IXMLDOMDocument2 vtable offsets (IDispatch=7, IXMLDOMNode=36, IXMLDOMDocument=23, IXMLDOMDocument2=6):
     * selectNodes = 37 (0-indexed: 7 + 30), loadXML = 65 (7 + 36 + 22), setProperty = 70 (7 + 36 + 23 + 4) */
    void **vt = *(void ***)doc;
    typedef HRESULT (WINAPI *loadxml_t)(void *, BSTR, VARIANT_BOOL *);
    typedef HRESULT (WINAPI *selnodes_t)(void *, BSTR, void **);
    typedef HRESULT (WINAPI *setprop_t)(void *, BSTR, VARIANT);
    typedef ULONG   (WINAPI *rel_t)(void *);

    loadxml_t pLoadXML = (loadxml_t)vt[65];
    selnodes_t pSelNodes = (selnodes_t)vt[37];
    setprop_t pSetProp = (setprop_t)vt[70];
    rel_t pRel = (rel_t)vt[2];

    /* Build 100-deep nested XML with xmlns declaration at leaf */
    enum { XML_DEPTH = 100 };
    size_t cap = XML_DEPTH * 8 + 128;
    WCHAR *xml = (WCHAR *)calloc(cap, sizeof(WCHAR));
    WCHAR *p = xml;
    for (int i = 0; i < XML_DEPTH; i++) { *p++ = L'<'; *p++ = L'a'; *p++ = L'>'; }
    const WCHAR *leaf = L"<b xmlns:t=\"urn:test\"/>";
    while (*leaf) *p++ = *leaf++;
    for (int i = 0; i < XML_DEPTH; i++) { *p++ = L'<'; *p++ = L'/'; *p++ = L'a'; *p++ = L'>'; }
    *p = 0;

    BSTR bxml = SysAllocString(xml);
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = pLoadXML(doc, bxml, &ok);
    SysFreeString(bxml);
    free(xml);
    CHECK(SUCCEEDED(hr) && ok == VARIANT_TRUE, "MSXML loadXML 100-deep");

    /* Set SelectionLanguage = "XSLPattern" */
    BSTR bp = SysAllocString(L"SelectionLanguage");
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(L"XSLPattern");
    hr = pSetProp(doc, bp, v);
    VariantClear(&v);
    SysFreeString(bp);
    CHECK(SUCCEEDED(hr), "MSXML setProperty(SelectionLanguage, XSLPattern)");

    /* 1) //@xmlns:* exercises iterative collect_nsdefs_preorder */
    BSTR bq1 = SysAllocString(L"//@xmlns:*");
    void *nl = NULL;
    hr = pSelNodes(doc, bq1, &nl);
    SysFreeString(bq1);
    CHECK(SUCCEEDED(hr) && nl != NULL, "MSXML selectNodes('//@xmlns:*') on 100-deep XML");
    if (nl) ((rel_t)(*(void ***)nl)[2])(nl);

    /* 2) 80-deep nested parentheses in XSLPattern (previously rejected at depth > 64) */
    WCHAR expr[256];
    int pos = 0;
    for (int i = 0; i < 80; i++) expr[pos++] = L'(';
    expr[pos++] = L'/'; expr[pos++] = L'/'; expr[pos++] = L'b';
    for (int i = 0; i < 80; i++) expr[pos++] = L')';
    expr[pos] = 0;
    BSTR bq2 = SysAllocString(expr);
    nl = NULL;
    hr = pSelNodes(doc, bq2, &nl);
    SysFreeString(bq2);
    CHECK(SUCCEEDED(hr) && nl != NULL, "MSXML XSLPattern 80-deep parens -> S_OK (hr=0x%08lx)", (unsigned long)hr);
    if (nl) ((rel_t)(*(void ***)nl)[2])(nl);

    pRel(doc);
}

/* ---- 5. H57-LIM-03: Dynamic >512-WCHAR WinRT DllPath, bcp_readfmtW long line, MapFileAndCheckSumW ---- */
static void test_lim03_dynamic_reads(void)
{
    /* Dynamic >512-WCHAR WinRT DllPath (combase_winrt_co_ext.cpp) */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *wds_t)(void *);
        typedef const WCHAR *(WINAPI *wgb_t)(void *, UINT32 *);
        typedef HRESULT (WINAPI *rgacr_t)(void *, void **);
        wcs_t pCreateStr = (wcs_t)GetProcAddress(hcb, "WindowsCreateString");
        wds_t pDelStr = (wds_t)GetProcAddress(hcb, "WindowsDeleteString");
        wgb_t pGetBuf = (wgb_t)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
        rgacr_t pReg = (rgacr_t)GetProcAddress(hcb, "RoGetActivatableClassRegistration");
        if (pCreateStr && pDelStr && pGetBuf && pReg) {
            const WCHAR *cls = L"Titania.TestH57.LongDllPath";
            const WCHAR *subkey = L"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\Titania.TestH57.LongDllPath";
            WCHAR long_dll[720];
            wcscpy(long_dll, L"C:\\");
            for (int i = 3; i < 690; i++) long_dll[i] = (i % 16 == 15) ? L'\\' : L'a';
            wcscpy(long_dll + 690, L"test.dll");
            size_t want_len = wcslen(long_dll);

            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                RegSetValueExW(hk, L"DllPath", 0, REG_SZ, (const BYTE *)long_dll, (DWORD)((want_len + 1) * sizeof(WCHAR)));
                RegCloseKey(hk);

                void *hs = NULL;
                CHECK(SUCCEEDED(pCreateStr(cls, (UINT32)wcslen(cls), &hs)), "WindowsCreateString");
                CHECK(pReg(hs, (void **)g_ro_page) == E_POINTER, "RoGetActivatableClassRegistration ro *out -> E_POINTER");

                void *reg_obj = NULL;
                HRESULT hr = pReg(hs, &reg_obj);
                CHECK(SUCCEEDED(hr) && reg_obj != NULL, "RoGetActivatableClassRegistration long DllPath (hr=0x%08lx)", (unsigned long)hr);
                if (SUCCEEDED(hr) && reg_obj) {
                    /* QueryInterface for IDllServerActivatableClassRegistration {00E9476E-45E0-4D97-9DA4-FD293674BED4} -> slot 6 get_DllPath */
                    static const IID IID_IDllServerReg = { 0x00E9476E, 0x45E0, 0x4D97, { 0x9D, 0xA4, 0xFD, 0x29, 0x36, 0x74, 0xBE, 0xD4 } };
                    void *dll_reg = NULL;
                    typedef HRESULT (WINAPI *get_hs_t)(void *, void **);
                    hr = IUnknown_QueryInterface((IUnknown *)reg_obj, &IID_IDllServerReg, &dll_reg);
                    CHECK(SUCCEEDED(hr) && dll_reg != NULL, "QI IDllServerActivatableClassRegistration (hr=0x%08lx)", (unsigned long)hr);
                    if (SUCCEEDED(hr) && dll_reg) {
                        void **dvt = *(void ***)dll_reg;
                        void *out_hs = NULL;
                        hr = ((get_hs_t)dvt[6])(dll_reg, &out_hs);
                        UINT32 got_len = 0;
                        const WCHAR *got = out_hs ? pGetBuf(out_hs, &got_len) : NULL;
                        CHECK(SUCCEEDED(hr) && got && got_len == (UINT32)want_len && wcscmp(got, long_dll) == 0,
                              "WinRT DllPath >512 WCHAR preserved (got=%u want=%u)", (unsigned)got_len, (unsigned)want_len);
                        if (out_hs) pDelStr(out_hs);
                        IUnknown_Release((IUnknown *)dll_reg);
                    }
                    IUnknown_Release((IUnknown *)reg_obj);
                }
                if (hs) pDelStr(hs);
                RegDeleteKeyW(HKEY_LOCAL_MACHINE, subkey);
            }
        }
    }

    /* odbcbcp bcp_readfmtW with >64-char version line (p3_nobuiltin_a.cpp) */
    HMODULE hbcp = LoadLibraryA("odbcbcp.dll");
    if (hbcp) {
        typedef int (WINAPI *bcp_init_t)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, int);
        typedef int (WINAPI *bcp_rfmt_t)(HANDLE, const WCHAR *);
        bcp_init_t pInit = (bcp_init_t)GetProcAddress(hbcp, "bcp_initW");
        bcp_rfmt_t pRfmt = (bcp_rfmt_t)GetProcAddress(hbcp, "bcp_readfmtW");
        if (pInit && pRfmt) {
            WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"bcp", 0, tfile)) {
                HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    char fmt_body[256];
                    memset(fmt_body, '9', 120);
                    memcpy(fmt_body, "14.0 ", 5);
                    strcpy(fmt_body + 120, "\n1\n1 47 0 10 1\n");
                    DWORD wr = 0;
                    WriteFile(hf, fmt_body, (DWORD)strlen(fmt_body), &wr, NULL);
                    CloseHandle(hf);

                    HANDLE dummy_hdbc = (HANDLE)(uintptr_t)0x12345;
                    CHECK(pInit(dummy_hdbc, L"tbl", NULL, NULL, 1) == 1, "bcp_initW");
                    CHECK(pRfmt(dummy_hdbc, tfile) == 1, "bcp_readfmtW with 120-char version line succeeds");
                }
                DeleteFileW(tfile);
            }
        }
    }

    /* dbghelp MapFileAndCheckSumW */
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    if (hdbg) {
        typedef DWORD (WINAPI *mfcs_t)(const WCHAR *, DWORD *, DWORD *);
        mfcs_t pMfcs = (mfcs_t)GetProcAddress(hdbg, "MapFileAndCheckSumW");
        if (pMfcs) {
            WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"chk", 0, tfile)) {
                HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    BYTE data[64] = { 'T', 'E', 'S', 'T', 1, 2, 3, 4 };
                    DWORD wr = 0;
                    WriteFile(hf, data, sizeof data, &wr, NULL);
                    CloseHandle(hf);
                    DWORD hs = 0, cs = 0;
                    CHECK(pMfcs(tfile, &hs, &cs) == 0 && cs != 0, "MapFileAndCheckSumW valid (cs=0x%lx)", (unsigned long)cs);
                }
                DeleteFileW(tfile);
            }
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_bad_pages();
    test_gdiplus_bad_out();
    test_com_lsa_mf_dshow_bad_out();
    test_av02_av04();
    test_d2d1_deep_command_lists();
    test_msxml_deep_nesting();
    test_lim03_dynamic_reads();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H57_AV_LIM_TAIL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H57_AV_LIM_TAIL_1440 OK\n");
    return 0;
}
