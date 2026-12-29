/* Regression test for Bug Hunt 33 P1 Wave 5 (AV/TOCTOU/ScopedLock/ABA/OOM/Scaling):
 *   1. d3dcompiler_link: H33-AV-02 (post-writeback *out TOCTOU / unwritable out) + H33-SC-08 (O(N) replace_all)
 *   2. gdiplus_draw:     H33-AV-02 (GdipCreateBitmapFromGraphics unwritable out + local init before poke)
 *   3. opcservices:      H33-AV-03 (GetRelationship, GetPart, SigningOptions Get* off-lock poke)
 *   4. media_mv2_dlls:   H33-AV-03 (RegisterGamingFullScreenExperienceChangeNotification off-lock poke + rollback)
 *   5. mlang:            H33-AV-03 (CMLangString::GetLength off-lock poke)
 *   6. snmp_net_ext:     H33-AV-03 (WSDOutboundAttachment::Write off-lock poke + rollback)
 *   7. wpcap:            H33-AV-04 (create_guest_fp_from_dupfd tt::Ref + tt_handle_close_if)
 *   8. gdi_opm_icm_dpi:  H33-AV-04 (GetPhysicalMonitors / GetPhysicalMonitorFromTargetInternal tt::Ref + tt_handle_close_if)
 *   9. webauthn:         H33-AV-06 (guarded guest-sized vector allocs) + H33-SC-06 (O(1) dynamically grown cancelled-ID set)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    void *ro;
    void *na;
} GuardPages;

static void init_guard_pages(GuardPages *gp)
{
    gp->ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    gp->na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    if (gp->ro) VirtualProtect(gp->ro, 4096, PAGE_READONLY, &oldp);
}

static void free_guard_pages(GuardPages *gp)
{
    if (gp->ro) VirtualFree(gp->ro, 0, MEM_RELEASE);
    if (gp->na) VirtualFree(gp->na, 0, MEM_RELEASE);
}

/* ---- 1. GDI+ (H33-AV-02: GdipCreateBitmapFromGraphics) ---- */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_;

typedef int (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *fn_GdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
typedef int (WINAPI *fn_GdipGetImageGraphicsContext)(void *, void **);
typedef int (WINAPI *fn_GdipCreateBitmapFromGraphics)(INT, INT, void *, void **);
typedef int (WINAPI *fn_GdipImageGetRes)(void *, float *);
typedef int (WINAPI *fn_GdipDisposeImage)(void *);
typedef int (WINAPI *fn_GdipDeleteGraphics)(void *);

static void test_gdiplus_draw(const GuardPages *gp)
{
    HMODULE h = LoadLibraryA("gdiplus.dll");
    CHECK(h != NULL, "load gdiplus.dll");
    if (!h) return;

    fn_GdiplusStartup pStart = (fn_GdiplusStartup)GetProcAddress(h, "GdiplusStartup");
    fn_GdiplusShutdown pStop = (fn_GdiplusShutdown)GetProcAddress(h, "GdiplusShutdown");
    fn_GdipCreateBitmapFromScan0 pBmp = (fn_GdipCreateBitmapFromScan0)GetProcAddress(h, "GdipCreateBitmapFromScan0");
    fn_GdipGetImageGraphicsContext pCtx = (fn_GdipGetImageGraphicsContext)GetProcAddress(h, "GdipGetImageGraphicsContext");
    fn_GdipCreateBitmapFromGraphics pFromG = (fn_GdipCreateBitmapFromGraphics)GetProcAddress(h, "GdipCreateBitmapFromGraphics");
    fn_GdipImageGetRes pHRes = (fn_GdipImageGetRes)GetProcAddress(h, "GdipGetImageHorizontalResolution");
    fn_GdipDisposeImage pDisp = (fn_GdipDisposeImage)GetProcAddress(h, "GdipDisposeImage");
    fn_GdipDeleteGraphics pDelG = (fn_GdipDeleteGraphics)GetProcAddress(h, "GdipDeleteGraphics");
    CHECK(pStart && pStop && pBmp && pCtx && pFromG && pHRes && pDisp && pDelG, "gdiplus exports");
    if (!pStart || !pStop || !pBmp || !pCtx || !pFromG || !pHRes || !pDisp || !pDelG) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &si, NULL) == 0, "GdiplusStartup");

    void *src_bmp = NULL, *gfx = NULL;
    CHECK(pBmp(16, 16, 0, 0x26200A /* PF_32bppARGB */, NULL, &src_bmp) == 0 && src_bmp, "GdipCreateBitmapFromScan0");
    CHECK(pCtx(src_bmp, &gfx) == 0 && gfx, "GdipGetImageGraphicsContext");

    /* Invalid/unwritable out pointers must return InvalidParameter (2) without faulting or deadlocking GP_LOCK */
    CHECK(pFromG(8, 8, gfx, NULL) == 2, "GdipCreateBitmapFromGraphics NULL out");
    CHECK(pFromG(8, 8, gfx, (void **)gp->ro) == 2, "GdipCreateBitmapFromGraphics PAGE_READONLY out");
    CHECK(pFromG(8, 8, gfx, (void **)gp->na) == 2, "GdipCreateBitmapFromGraphics PAGE_NOACCESS out");

    /* Valid call succeeds immediately after unwritable probes (verifies GP_LOCK was not left stuck) */
    void *dst_bmp = (void *)(uintptr_t)0xdead;
    CHECK(pFromG(8, 8, gfx, &dst_bmp) == 0 && dst_bmp != NULL && dst_bmp != (void *)(uintptr_t)0xdead,
          "GdipCreateBitmapFromGraphics valid");
    float dpi = 0.0f;
    CHECK(pHRes(dst_bmp, &dpi) == 0 && dpi > 0.0f, "GdipCreateBitmapFromGraphics DPI copied");

    pDisp(dst_bmp);
    pDelG(gfx);
    pDisp(src_bmp);
    pStop(tok);
}

/* ---- 2. d3dcompiler_link (H33-AV-02 + H33-SC-08) ---- */
typedef struct ID3DBlobV_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *(WINAPI *GetBufferPointer)(void *);
    SIZE_T (WINAPI *GetBufferSize)(void *);
} ID3DBlobV_;
typedef struct { const ID3DBlobV_ *vtbl; } ID3DBlob_;

typedef struct ID3D11LinkerV_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Link)(void *, void *, const char *, const char *, UINT, ID3DBlob_ **, ID3DBlob_ **);
    HRESULT (WINAPI *UseLibrary)(void *, void *);
    HRESULT (WINAPI *AddClipPlaneFromCBuffer)(void *, UINT, UINT);
} ID3D11LinkerV_;
typedef struct { const ID3D11LinkerV_ *vtbl; } ID3D11Linker_;

typedef struct {
    const char *Name;
    const char *SemanticName;
    UINT Type;
    UINT Class;
    UINT Rows;
    UINT Columns;
    UINT InterpolationMode;
    UINT Flags;
    UINT FirstInRegister;
    UINT FirstInComponent;
    UINT FirstOutRegister;
    UINT FirstOutComponent;
} D3D11_PARAM_DESC_;

typedef struct ID3D11FLGV_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateModuleInstance)(void *, void **, ID3DBlob_ **);
    HRESULT (WINAPI *SetInputSignature)(void *, const D3D11_PARAM_DESC_ *, UINT, void **);
    HRESULT (WINAPI *SetOutputSignature)(void *, const D3D11_PARAM_DESC_ *, UINT, void **);
    HRESULT (WINAPI *CallFunction)(void *, const char *, void *, const char *, void **);
    HRESULT (WINAPI *PassValue)(void *, void *, INT, void *, INT);
    HRESULT (WINAPI *PassValueWithSwizzle)(void *, void *, INT, const char *, void *, INT, const char *);
    HRESULT (WINAPI *GetLastError)(void *, ID3DBlob_ **);
    HRESULT (WINAPI *GenerateHlsl)(void *, UINT, ID3DBlob_ **);
} ID3D11FLGV_;
typedef struct { const ID3D11FLGV_ *vtbl; } ID3D11FLG_;

typedef HRESULT (WINAPI *fn_D3DCreateLinker)(ID3D11Linker_ **);
typedef HRESULT (WINAPI *fn_D3DCreateFLG)(UINT, ID3D11FLG_ **);

static void test_d3dcompiler_link(const GuardPages *gp)
{
    HMODULE h = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(h != NULL, "load d3dcompiler_47.dll");
    if (!h) return;

    fn_D3DCreateLinker pLinker = (fn_D3DCreateLinker)GetProcAddress(h, "D3DCreateLinker");
    fn_D3DCreateFLG pFlg = (fn_D3DCreateFLG)GetProcAddress(h, "D3DCreateFunctionLinkingGraph");
    CHECK(pLinker && pFlg, "d3dcompiler_47 linker/FLG exports");
    if (!pLinker || !pFlg) return;

    ID3D11Linker_ *lnk = NULL;
    CHECK(pLinker(&lnk) == S_OK && lnk, "D3DCreateLinker");
    if (!lnk) return;

    ID3DBlob_ *sh = NULL, *msg = NULL;
    /* Unwritable shader/messages out pointers */
    CHECK(lnk->vtbl->Link(lnk, (void *)(uintptr_t)0x1234, "main", "vs_5_0", 0, (ID3DBlob_ **)gp->ro, &msg) == E_INVALIDARG,
          "Linker::Link PAGE_READONLY shader");
    CHECK(lnk->vtbl->Link(lnk, (void *)(uintptr_t)0x1234, "main", "vs_5_0", 0, (ID3DBlob_ **)gp->na, &msg) == E_INVALIDARG,
          "Linker::Link PAGE_NOACCESS shader");
    CHECK(lnk->vtbl->Link(lnk, (void *)(uintptr_t)0x1234, "main", "vs_5_0", 0, &sh, (ID3DBlob_ **)gp->ro) == E_INVALIDARG,
          "Linker::Link PAGE_READONLY messages");
    CHECK(lnk->vtbl->Link(lnk, (void *)(uintptr_t)0x1234, "main", "vs_5_0", 0, &sh, (ID3DBlob_ **)gp->na) == E_INVALIDARG,
          "Linker::Link PAGE_NOACCESS messages");

    /* Valid error message writeback on bad target profile */
    msg = NULL;
    CHECK(lnk->vtbl->Link(lnk, (void *)(uintptr_t)0x1234, "main", "bad_target", 0, &sh, &msg) == E_INVALIDARG && msg != NULL,
          "Linker::Link bad target writes msg blob");
    if (msg) msg->vtbl->Release(msg);

    /* FLG -> Link path (exercises single-pass O(N) replace_all + local-blob writeback) */
    ID3D11FLG_ *flg = NULL;
    if (pFlg(0, &flg) == S_OK && flg) {
        D3D11_PARAM_DESC_ pdesc;
        memset(&pdesc, 0, sizeof pdesc);
        pdesc.Name = "pos";
        pdesc.SemanticName = "SV_Position";
        pdesc.Type = 3;  /* D3D_SVT_FLOAT */
        pdesc.Class = 1; /* D3D_SVC_VECTOR */
        pdesc.Rows = 1;
        pdesc.Columns = 4;
        pdesc.InterpolationMode = 2;
        pdesc.Flags = 1; /* D3D_PF_IN */
        void *in_node = NULL, *out_node = NULL, *mi = NULL;
        HRESULT h1 = flg->vtbl->SetInputSignature(flg, &pdesc, 1, &in_node);
        pdesc.Flags = 2; /* D3D_PF_OUT */
        HRESULT h2 = flg->vtbl->SetOutputSignature(flg, &pdesc, 1, &out_node);
        if (h1 == S_OK && h2 == S_OK && in_node && out_node) {
            flg->vtbl->PassValue(flg, in_node, 0, out_node, 0);
            msg = NULL;
            if (flg->vtbl->CreateModuleInstance(flg, &mi, &msg) == S_OK && mi) {
                if (msg) { msg->vtbl->Release(msg); msg = NULL; }
                sh = NULL;
                /* Link may succeed (if vkd3d present) or return ERROR_MOD_NOT_FOUND, either way must not fault */
                HRESULT lhr = lnk->vtbl->Link(lnk, mi, "vs_main", "vs_5_0", 0, &sh, &msg);
                CHECK(lhr == S_OK || lhr == (HRESULT)0x8007007Eu, "FLG Link clean result");
                if (sh) sh->vtbl->Release(sh);
                if (msg) msg->vtbl->Release(msg);
                ((ID3DBlob_ *)mi)->vtbl->Release(mi);
            } else if (msg) {
                msg->vtbl->Release(msg);
            }
        }
        if (in_node) ((ID3DBlob_ *)in_node)->vtbl->Release(in_node);
        if (out_node) ((ID3DBlob_ *)out_node)->vtbl->Release(out_node);
        flg->vtbl->Release(flg);
    }
    lnk->vtbl->Release(lnk);
}

/* ---- 3. opcservices (H33-AV-03: GetRelationship, GetPart, SigningOptions Get*) ---- */
static const GUID CLSID_OpcFactory_ = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const GUID IID_IOpcFactory_  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

typedef struct IOpcPartSetV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPart)(void *, void *, void **);
    HRESULT (WINAPI *CreatePart)(void *, void *, const WCHAR *, int32_t, void **);
} IOpcPartSetV_;
typedef struct { const IOpcPartSetV_ *vtbl; } IOpcPartSet_;

typedef struct IOpcRelSetV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationship)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateRelationship)(void *, const WCHAR *, const WCHAR *, void *, DWORD, void **);
} IOpcRelSetV_;
typedef struct { const IOpcRelSetV_ *vtbl; } IOpcRelSet_;

typedef struct IOpcPackageV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, IOpcPartSet_ **);
    HRESULT (WINAPI *GetRelationshipSet)(void *, IOpcRelSet_ **);
} IOpcPackageV_;
typedef struct { const IOpcPackageV_ *vtbl; } IOpcPackage_;

typedef struct IOpcSigOptsV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSignatureId)(void *, WCHAR **);
    HRESULT (WINAPI *SetSignatureId)(void *, const WCHAR *);
    HRESULT (WINAPI *GetSignatureMethod)(void *, WCHAR **);
    HRESULT (WINAPI *SetSignatureMethod)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDefaultDigestMethod)(void *, WCHAR **);
    HRESULT (WINAPI *SetDefaultDigestMethod)(void *, const WCHAR *);
    HRESULT (WINAPI *GetCertificateEmbeddingOption)(void *, DWORD *);
    HRESULT (WINAPI *SetCertificateEmbeddingOption)(void *, DWORD);
    HRESULT (WINAPI *GetTimeFormat)(void *, DWORD *);
    HRESULT (WINAPI *SetTimeFormat)(void *, DWORD);
} IOpcSigOptsV_;
typedef struct { const IOpcSigOptsV_ *vtbl; } IOpcSigOpts_;

typedef struct IOpcSigMgrV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSignatureOriginPartName)(void *, void **);
    HRESULT (WINAPI *SetSignatureOriginPartName)(void *, void *);
    HRESULT (WINAPI *GetSignatureEnumerator)(void *, void **);
    HRESULT (WINAPI *RemoveSignature)(void *, void *);
    HRESULT (WINAPI *CreateSigningOptions)(void *, IOpcSigOpts_ **);
} IOpcSigMgrV_;
typedef struct { const IOpcSigMgrV_ *vtbl; } IOpcSigMgr_;

typedef struct IOpcFactoryV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, const WCHAR *, DWORD, void *, DWORD, void **);
    HRESULT (WINAPI *CreatePackage)(void *, IOpcPackage_ **);
    HRESULT (WINAPI *ReadPackageFromStream)(void *, void *, DWORD, IOpcPackage_ **);
    HRESULT (WINAPI *WritePackageToStream)(void *, IOpcPackage_ *, DWORD, void *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(void *, IOpcPackage_ *, IOpcSigMgr_ **);
} IOpcFactoryV_;
typedef struct { const IOpcFactoryV_ *vtbl; } IOpcFactory_;

static void test_opcservices(const GuardPages *gp)
{
    IOpcFactory_ *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(CLSID_OpcFactory)");
    if (hr != S_OK || !fac) return;

    IOpcPackage_ *pkg = NULL;
    CHECK(fac->vtbl->CreatePackage(fac, &pkg) == S_OK && pkg, "OpcFactory::CreatePackage");
    if (pkg) {
        IOpcPartSet_ *pset = NULL;
        IOpcRelSet_ *rset = NULL;
        void *puri = NULL;
        CHECK(fac->vtbl->CreatePartUri(fac, L"/doc.xml", &puri) == S_OK && puri, "CreatePartUri");
        if (pkg->vtbl->GetPartSet(pkg, &pset) == S_OK && pset && puri) {
            void *part = NULL, *got = NULL;
            CHECK(pset->vtbl->CreatePart(pset, puri, L"application/xml", 0, &part) == S_OK && part, "CreatePart");
            CHECK(pset->vtbl->GetPart(pset, puri, NULL) == E_POINTER, "GetPart NULL");
            CHECK(pset->vtbl->GetPart(pset, puri, (void **)gp->ro) == E_POINTER, "GetPart PAGE_READONLY");
            CHECK(pset->vtbl->GetPart(pset, puri, (void **)gp->na) == E_POINTER, "GetPart PAGE_NOACCESS");
            CHECK(pset->vtbl->GetPart(pset, puri, &got) == S_OK && got == part, "GetPart valid after faults");
            if (got) ((ID3DBlob_ *)got)->vtbl->Release(got);
            if (part) ((ID3DBlob_ *)part)->vtbl->Release(part);
            pset->vtbl->Release(pset);
        }
        if (pkg->vtbl->GetRelationshipSet(pkg, &rset) == S_OK && rset && puri) {
            void *rel = NULL, *got = NULL;
            CHECK(rset->vtbl->CreateRelationship(rset, L"rId1", L"http://example/rel", puri, 0, &rel) == S_OK && rel,
                  "CreateRelationship");
            CHECK(rset->vtbl->GetRelationship(rset, L"rId1", NULL) == E_POINTER, "GetRelationship NULL");
            CHECK(rset->vtbl->GetRelationship(rset, L"rId1", (void **)gp->ro) == E_POINTER, "GetRelationship PAGE_READONLY");
            CHECK(rset->vtbl->GetRelationship(rset, L"rId1", (void **)gp->na) == E_POINTER, "GetRelationship PAGE_NOACCESS");
            CHECK(rset->vtbl->GetRelationship(rset, L"rId1", &got) == S_OK && got == rel, "GetRelationship valid after faults");
            if (got) ((ID3DBlob_ *)got)->vtbl->Release(got);
            if (rel) ((ID3DBlob_ *)rel)->vtbl->Release(rel);
            rset->vtbl->Release(rset);
        }
        if (puri) ((ID3DBlob_ *)puri)->vtbl->Release(puri);

        IOpcSigMgr_ *mgr = NULL;
        if (fac->vtbl->CreateDigitalSignatureManager(fac, pkg, &mgr) == S_OK && mgr) {
            IOpcSigOpts_ *opts = NULL;
            if (mgr->vtbl->CreateSigningOptions(mgr, &opts) == S_OK && opts) {
                CHECK(opts->vtbl->SetSignatureId(opts, L"sig1") == S_OK, "SetSignatureId");
                CHECK(opts->vtbl->SetCertificateEmbeddingOption(opts, 2) == S_OK, "SetCertificateEmbeddingOption");
                CHECK(opts->vtbl->SetTimeFormat(opts, 3) == S_OK, "SetTimeFormat");

                CHECK(opts->vtbl->GetSignatureId(opts, (WCHAR **)gp->ro) == E_POINTER, "GetSignatureId PAGE_READONLY");
                CHECK(opts->vtbl->GetSignatureMethod(opts, (WCHAR **)gp->na) == E_POINTER, "GetSignatureMethod PAGE_NOACCESS");
                CHECK(opts->vtbl->GetDefaultDigestMethod(opts, (WCHAR **)gp->ro) == E_POINTER, "GetDefaultDigestMethod PAGE_READONLY");
                CHECK(opts->vtbl->GetCertificateEmbeddingOption(opts, NULL) == E_POINTER, "GetCertEmbed NULL");
                CHECK(opts->vtbl->GetCertificateEmbeddingOption(opts, (DWORD *)gp->ro) == E_POINTER, "GetCertEmbed PAGE_READONLY");
                CHECK(opts->vtbl->GetCertificateEmbeddingOption(opts, (DWORD *)gp->na) == E_POINTER, "GetCertEmbed PAGE_NOACCESS");
                CHECK(opts->vtbl->GetTimeFormat(opts, NULL) == E_POINTER, "GetTimeFormat NULL");
                CHECK(opts->vtbl->GetTimeFormat(opts, (DWORD *)gp->ro) == E_POINTER, "GetTimeFormat PAGE_READONLY");
                CHECK(opts->vtbl->GetTimeFormat(opts, (DWORD *)gp->na) == E_POINTER, "GetTimeFormat PAGE_NOACCESS");

                WCHAR *sid = NULL;
                DWORD ce = 0, tf = 0;
                CHECK(opts->vtbl->GetSignatureId(opts, &sid) == S_OK && sid && wcscmp(sid, L"sig1") == 0, "GetSignatureId valid");
                if (sid) CoTaskMemFree(sid);
                CHECK(opts->vtbl->GetCertificateEmbeddingOption(opts, &ce) == S_OK && ce == 2, "GetCertEmbed valid");
                CHECK(opts->vtbl->GetTimeFormat(opts, &tf) == S_OK && tf == 3, "GetTimeFormat valid");
                opts->vtbl->Release(opts);
            }
            mgr->vtbl->Release(mgr);
        }
        pkg->vtbl->Release(pkg);
    }
    fac->vtbl->Release(fac);
}

/* ---- 4. media_mv2_dlls / gamemode.dll (H33-AV-03) ---- */
static void WINAPI dummy_gm_cb(void *ctx) { (void)ctx; }
typedef HRESULT (WINAPI *fn_RegGmNotif)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_UnregGmNotif)(void *);

static void test_gamemode(const GuardPages *gp)
{
    HMODULE h = LoadLibraryA("gamemode.dll");
    CHECK(h != NULL, "load gamemode.dll");
    if (!h) return;
    fn_RegGmNotif pReg = (fn_RegGmNotif)GetProcAddress(h, "RegisterGamingFullScreenExperienceChangeNotification");
    fn_UnregGmNotif pUnreg = (fn_UnregGmNotif)GetProcAddress(h, "UnregisterGamingFullScreenExperienceChangeNotification");
    CHECK(pReg && pUnreg, "gamemode exports");
    if (!pReg || !pUnreg) return;

    CHECK(pReg((void *)dummy_gm_cb, NULL, NULL) == E_POINTER, "RegGmNotif NULL reg");
    CHECK(pReg((void *)dummy_gm_cb, NULL, (void **)gp->ro) == E_POINTER, "RegGmNotif PAGE_READONLY reg");
    CHECK(pReg((void *)dummy_gm_cb, NULL, (void **)gp->na) == E_POINTER, "RegGmNotif PAGE_NOACCESS reg");
    void *tok = NULL;
    CHECK(pReg(NULL, NULL, &tok) == E_INVALIDARG, "RegGmNotif NULL cb");
    CHECK(pReg((void *)dummy_gm_cb, (void *)0x1, &tok) == S_OK && tok != NULL, "RegGmNotif valid");
    CHECK(pUnreg(tok) == S_OK, "UnregGmNotif valid");
    CHECK(pUnreg(tok) == E_INVALIDARG, "UnregGmNotif double-unreg");
}

/* ---- 5. mlang (H33-AV-03: CMLangString::GetLength) ---- */
static const GUID CLSID_CMLangString_    = { 0xC04D65CF, 0xB70D, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };
static const GUID IID_IMLangStringWStr_  = { 0xC04D65D0, 0xB70D, 0x11D0, { 0xB1, 0x88, 0x00, 0xAA, 0x00, 0x38, 0xC9, 0x69 } };

typedef struct IMLangStrV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Sync)(void *, BOOL);
    HRESULT (WINAPI *GetLength)(void *, LONG *);
} IMLangStrV_;
typedef struct { const IMLangStrV_ *vtbl; } IMLangStr_;

static void test_mlang(const GuardPages *gp)
{
    IMLangStr_ *ms = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CMLangString_, NULL, CLSCTX_INPROC_SERVER, &IID_IMLangStringWStr_, (void **)&ms);
    CHECK(hr == S_OK && ms != NULL, "CoCreateInstance(CLSID_CMLangString)");
    if (hr != S_OK || !ms) return;

    CHECK(ms->vtbl->GetLength(ms, NULL) == E_INVALIDARG, "MLangString::GetLength NULL");
    CHECK(ms->vtbl->GetLength(ms, (LONG *)gp->ro) == E_INVALIDARG, "MLangString::GetLength PAGE_READONLY");
    CHECK(ms->vtbl->GetLength(ms, (LONG *)gp->na) == E_INVALIDARG, "MLangString::GetLength PAGE_NOACCESS");
    LONG len = -1;
    CHECK(ms->vtbl->GetLength(ms, &len) == S_OK && len == 0, "MLangString::GetLength valid");
    ms->vtbl->Release(ms);
}

/* ---- 6. snmp_net_ext / wsdapi.dll (H33-AV-03: WsdOutboundAttachment::Write) ---- */
typedef struct IWsdOutAttV_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Write)(void *, const BYTE *, DWORD, DWORD *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *Abort)(void *);
} IWsdOutAttV_;
typedef struct { const IWsdOutAttV_ *vtbl; } IWsdOutAtt_;
typedef HRESULT (WINAPI *fn_WSDCreateOutboundAttachment)(IWsdOutAtt_ **);

static void test_wsd_attachment(const GuardPages *gp)
{
    HMODULE h = LoadLibraryA("wsdapi.dll");
    CHECK(h != NULL, "load wsdapi.dll");
    if (!h) return;
    fn_WSDCreateOutboundAttachment pCreate = (fn_WSDCreateOutboundAttachment)GetProcAddress(h, "WSDCreateOutboundAttachment");
    CHECK(pCreate != NULL, "WSDCreateOutboundAttachment export");
    if (!pCreate) return;

    IWsdOutAtt_ *att = NULL;
    CHECK(pCreate(&att) == S_OK && att != NULL, "WSDCreateOutboundAttachment");
    if (!att) return;

    const BYTE payload[5] = { 1, 2, 3, 4, 5 };
    DWORD written = 99;
    CHECK(att->vtbl->Write(att, payload, 5, NULL) == E_POINTER, "WsdWrite NULL written");
    CHECK(att->vtbl->Write(att, payload, 5, (DWORD *)gp->ro) == E_POINTER, "WsdWrite PAGE_READONLY written");
    CHECK(att->vtbl->Write(att, payload, 5, (DWORD *)gp->na) == E_POINTER, "WsdWrite PAGE_NOACCESS written");
    CHECK(att->vtbl->Write(att, (const BYTE *)gp->na, 16, &written) == E_INVALIDARG && written == 0, "WsdWrite PAGE_NOACCESS buf");
    CHECK(att->vtbl->Write(att, payload, 5, &written) == S_OK && written == 5, "WsdWrite valid");
    CHECK(att->vtbl->Close(att) == S_OK, "WsdClose");
    CHECK(att->vtbl->Write(att, payload, 5, &written) == E_FAIL, "WsdWrite after Close");
    att->vtbl->Release(att);
}

/* ---- 7. wpcap (H33-AV-04: create_guest_fp_from_dupfd) ---- */
typedef void *(__cdecl *fn_pcap_open_dead)(int, int);
typedef void *(__cdecl *fn_pcap_dump_open)(void *, const char *);
typedef void *(__cdecl *fn_pcap_dump_file)(void *);
typedef void (__cdecl *fn_pcap_dump_close)(void *);
typedef void (__cdecl *fn_pcap_close)(void *);

static void test_wpcap(void)
{
    HMODULE h = LoadLibraryA("wpcap.dll");
    CHECK(h != NULL, "load wpcap.dll");
    if (!h) return;
    fn_pcap_open_dead pDead = (fn_pcap_open_dead)GetProcAddress(h, "pcap_open_dead");
    fn_pcap_dump_open pDumpOpen = (fn_pcap_dump_open)GetProcAddress(h, "pcap_dump_open");
    fn_pcap_dump_file pDumpFile = (fn_pcap_dump_file)GetProcAddress(h, "pcap_dump_file");
    fn_pcap_dump_close pDumpClose = (fn_pcap_dump_close)GetProcAddress(h, "pcap_dump_close");
    fn_pcap_close pClose = (fn_pcap_close)GetProcAddress(h, "pcap_close");
    CHECK(pDead && pDumpOpen && pDumpFile && pDumpClose && pClose, "wpcap exports");
    if (!pDead || !pDumpOpen || !pDumpFile || !pDumpClose || !pClose) return;

    char tdir[MAX_PATH], tfile[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tdir, tdir);
    CHECK(n > 0 && GetTempFileNameA(tdir, "wpc", 0, tfile) != 0, "temp pcap file");
    void *pc = pDead(1 /* DLT_EN10MB */, 65535);
    CHECK(pc != NULL, "pcap_open_dead");
    if (pc) {
        void *dm = pDumpOpen(pc, tfile);
        CHECK(dm != NULL, "pcap_dump_open");
        if (dm) {
            void *fp = pDumpFile(dm);
            CHECK(fp != NULL, "pcap_dump_file creates guest FILE* via tt::Ref-guarded handle");
            pDumpClose(dm);
        }
        pClose(pc);
    }
    DeleteFileA(tfile);
}

/* ---- 8. gdi_opm_icm_dpi (H33-AV-04: GetPhysicalMonitors / FromTargetInternal) ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef LONG (WINAPI *fn_GetPhysicalMonitors)(const UNICODE_STRING_ *, DWORD, DWORD *, HANDLE *);
typedef LONG (WINAPI *fn_DestroyPhysMon)(HANDLE);

static void test_gdi_phys_mon(const GuardPages *gp)
{
    HMODULE h = GetModuleHandleA("gdi32.dll");
    if (!h) h = LoadLibraryA("gdi32.dll");
    CHECK(h != NULL, "load gdi32.dll");
    if (!h) return;
    fn_GetPhysicalMonitors pGet = (fn_GetPhysicalMonitors)GetProcAddress(h, "GetPhysicalMonitors");
    fn_DestroyPhysMon pDestroy = (fn_DestroyPhysMon)GetProcAddress(h, "DestroyPhysicalMonitorInternal");
    CHECK(pGet && pDestroy, "gdi32 GetPhysicalMonitors/DestroyPhysicalMonitorInternal");
    if (!pGet || !pDestroy) return;

    WCHAR dev[] = L"\\\\.\\DISPLAY1";
    UNICODE_STRING_ us;
    us.Length = (USHORT)(wcslen(dev) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Buffer = dev;

    DWORD cnt = 0;
    HANDLE hm[2] = { NULL, NULL };
    CHECK(pGet(&us, 1, (DWORD *)gp->ro, hm) == (LONG)0xC0000005u, "GetPhysicalMonitors PAGE_READONLY count");
    CHECK(pGet(&us, 1, (DWORD *)gp->na, hm) == (LONG)0xC0000005u, "GetPhysicalMonitors PAGE_NOACCESS count");
    CHECK(pGet(&us, 1, &cnt, (HANDLE *)gp->ro) == (LONG)0xC0000005u, "GetPhysicalMonitors PAGE_READONLY array");
    CHECK(pGet(&us, 1, &cnt, (HANDLE *)gp->na) == (LONG)0xC0000005u, "GetPhysicalMonitors PAGE_NOACCESS array");

    LONG st = pGet(&us, 2, &cnt, hm);
    CHECK(st == 0 && cnt == 1 && hm[0] != NULL, "GetPhysicalMonitors valid");
    if (st == 0 && hm[0]) {
        CHECK(pDestroy(hm[0]) == 0, "DestroyPhysicalMonitorInternal");
    }
}

/* ---- 9. webauthn (H33-AV-06 + H33-SC-06) ---- */
typedef struct { DWORD dwVersion; const WCHAR *pwszId; const WCHAR *pwszName; const WCHAR *pwszIcon; } WA_RP_INFO_;
typedef struct { DWORD dwVersion; DWORD cbId; BYTE *pbId; const WCHAR *pwszName; const WCHAR *pwszIcon; const WCHAR *pwszDisplayName; } WA_USER_INFO_;
typedef struct { DWORD dwVersion; const WCHAR *pwszCredentialType; LONG lAlg; } WA_COSE_PARAM_;
typedef struct { DWORD cCredentialParameters; WA_COSE_PARAM_ *pCredentialParameters; } WA_COSE_PARAMS_;
typedef struct { DWORD dwVersion; DWORD cbClientDataJSON; BYTE *pbClientDataJSON; const WCHAR *pwszHashAlgId; } WA_CLIENT_DATA_;
typedef struct { DWORD cCredentials; void *pCredentials; } WA_CREDS_;
typedef struct {
    DWORD dwVersion; DWORD dwTimeoutMilliseconds; WA_CREDS_ CredentialList;
    struct { DWORD cExtensions; void *pExtensions; } Extensions;
    DWORD dwAuthenticatorAttachment; BOOL bRequireResidentKey; DWORD dwUserVerificationRequirement;
    DWORD dwAttestationConveyancePreference; DWORD dwFlags; GUID *pCancellationId; void *pExcludeCredentialList;
} WA_MAKE_OPTS_;
typedef struct {
    DWORD dwVersion; DWORD dwTimeoutMilliseconds; WA_CREDS_ CredentialList;
    struct { DWORD cExtensions; void *pExtensions; } Extensions;
    DWORD dwAuthenticatorAttachment; DWORD dwUserVerificationRequirement; DWORD dwFlags;
    const WCHAR *pwszU2fAppId; BOOL *pbU2fAppId; GUID *pCancellationId; void *pAllowCredentialList;
} WA_ASSERT_OPTS_;

typedef HRESULT (WINAPI *fn_WaCancel)(const GUID *);
typedef HRESULT (WINAPI *fn_WaMake)(HWND, const WA_RP_INFO_ *, const WA_USER_INFO_ *, const WA_COSE_PARAMS_ *,
                                    const WA_CLIENT_DATA_ *, const WA_MAKE_OPTS_ *, void **);
typedef HRESULT (WINAPI *fn_WaAssert)(HWND, const WCHAR *, const WA_CLIENT_DATA_ *, const WA_ASSERT_OPTS_ *, void **);

static void test_webauthn(const GuardPages *gp)
{
    HMODULE h = LoadLibraryA("webauthn.dll");
    CHECK(h != NULL, "load webauthn.dll");
    if (!h) return;
    fn_WaCancel pCancel = (fn_WaCancel)GetProcAddress(h, "WebAuthNCancelCurrentOperation");
    fn_WaMake pMake = (fn_WaMake)GetProcAddress(h, "WebAuthNAuthenticatorMakeCredential");
    fn_WaAssert pAssert = (fn_WaAssert)GetProcAddress(h, "WebAuthNAuthenticatorGetAssertion");
    CHECK(pCancel && pMake && pAssert, "webauthn exports");
    if (!pCancel || !pMake || !pAssert) return;

    /* H33-SC-06: cancel 4200 unique GUIDs -> O(1) dynamically grown unordered_set retains all (no artificial cap/eviction) */
    GUID first_cid = { 0x10000000u, 0x1234, 0x4567, { 0x89, 0xAB, 0, 0, 0, 0, 0, 0 } };
    GUID last_cid = first_cid;
    int ok_cancels = 1;
    for (DWORD i = 0; i < 4200; i++) {
        GUID g = first_cid;
        g.Data1 = 0x10000000u + i;
        if (pCancel(&g) != S_OK) { ok_cancels = 0; break; }
        last_cid = g;
    }
    CHECK(ok_cancels, "4200 unique WebAuthNCancelCurrentOperation calls succeed");

    WA_RP_INFO_ rp = { 1, L"example.com", L"Example", NULL };
    BYTE uid[4] = { 1, 2, 3, 4 };
    WA_USER_INFO_ user = { 1, sizeof uid, uid, L"alice", NULL, L"Alice" };
    WA_COSE_PARAM_ cp = { 1, L"public-key", -7 };
    WA_COSE_PARAMS_ cps = { 1, &cp };
    static BYTE big_json[65536];
    memset(big_json, ' ', sizeof big_json);
    memcpy(big_json, "{\"type\":\"webauthn.create\"}", 26);
    WA_CLIENT_DATA_ cd = { 1, sizeof big_json, big_json, L"SHA-256" };
    WA_MAKE_OPTS_ mopts;
    memset(&mopts, 0, sizeof mopts);
    mopts.dwVersion = 3;
    WA_ASSERT_OPTS_ aopts;
    memset(&aopts, 0, sizeof aopts);
    aopts.dwVersion = 4;

    HWND hwnd = GetDesktopWindow();
    void *out = NULL;

    /* Both first_cid and last_cid stay cancelled (zero eviction, O(1) lookup) */
    mopts.pCancellationId = &last_cid;
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, &mopts, &out) == (HRESULT)0x80090036u, "last_cid cancelled MakeCredential");
    aopts.pCancellationId = &last_cid;
    CHECK(pAssert(hwnd, L"example.com", &cd, &aopts, &out) == (HRESULT)0x80090036u, "last_cid cancelled GetAssertion");

    mopts.pCancellationId = &first_cid;
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, &mopts, &out) == (HRESULT)0x80090036u, "first_cid still cancelled MakeCredential");
    aopts.pCancellationId = &first_cid;
    CHECK(pAssert(hwnd, L"example.com", &cd, &aopts, &out) == (HRESULT)0x80090036u, "first_cid still cancelled GetAssertion");

    /* H33-AV-06: unwritable out / unreadable clientDataJSON fail cleanly without AV/abort */
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, NULL, (void **)gp->ro) == (HRESULT)0x800703E6u, "MakeCredential PAGE_READONLY out");
    CHECK(pAssert(hwnd, L"example.com", &cd, NULL, (void **)gp->ro) == (HRESULT)0x800703E6u, "GetAssertion PAGE_READONLY out");
    WA_CLIENT_DATA_ bad_cd = { 1, 64, (BYTE *)gp->na, L"SHA-256" };
    CHECK(pMake(hwnd, &rp, &user, &cps, &bad_cd, NULL, &out) == (HRESULT)0x800703E6u, "MakeCredential PAGE_NOACCESS json");
    CHECK(pAssert(hwnd, L"example.com", &bad_cd, NULL, &out) == (HRESULT)0x800703E6u, "GetAssertion PAGE_NOACCESS json");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    GuardPages gp = { NULL, NULL };
    init_guard_pages(&gp);
    CHECK(gp.ro != NULL && gp.na != NULL, "guard pages allocated");

    test_gdiplus_draw(&gp);
    test_d3dcompiler_link(&gp);
    test_opcservices(&gp);
    test_gamemode(&gp);
    test_mlang(&gp);
    test_wsd_attachment(&gp);
    test_wpcap();
    test_gdi_phys_mon(&gp);
    test_webauthn(&gp);

    free_guard_pages(&gp);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H33_P1_AV_LOCK_ABA_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H33_P1_AV_LOCK_ABA_1440 OK\n");
    return 0;
}
