/* Hunt-14 SIB-P6-13 / SIB-P6-14 (Graphics / DWrite / GDI+ / Input slice):
 * Exercises tt::try_make_shared / tt::try_wrap_shared / tt::try_make_unique paths
 * across d3dkmt, d3dcompiler_link, dwrite*, gdi_ddi_local_ext, gdiplus_*, vfw_codecs,
 * opengl, and xinput on both x64 and i386. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <dwrite_3.h>
#include <d3d11shader.h>
#include <xinput.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- D3DKMT ---- */
typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *kmt_fn)(void *);
#define KMT_ST_SUCCESS ((NTSTATUS)0x00000000)

typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID;
typedef struct { UINT hAdapter; KMT_LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount; UINT InitialCount; } Semaphore;
        struct { UINT64 FenceValue; } Fence;
        struct { UINT64 InitialFenceValue; void *FenceValueCPUVirtualAddress; UINT64 FenceValueGPUVirtualAddress; UINT EngineAffinity; } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2;
typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2 Info;
    UINT hSyncObject;
} KMT_CREATESYNC2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;
typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATEKM2;
typedef struct {
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_OPENKM2;
typedef struct { UINT hKeyedMutex; } KMT_DESTROYKM;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
} KMT_ALLOCINFO;
typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCINFO *pAllocationInfo;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
} KMT_DESTROYALLOC;

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL);
    if (!gdi) return;
    kmt_fn pEnum = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCreateSync2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pCreateKm2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    kmt_fn pOpenKm2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTOpenKeyedMutex2");
    kmt_fn pDestroyKm = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    kmt_fn pCreateAlloc = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateAllocation");
    kmt_fn pDestroyAlloc = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pCreateSync2 && pDestroySync &&
          pCreateKm2 && pOpenKm2 && pDestroyKm && pCreateAlloc && pDestroyAlloc);
    if (!pEnum || !pClose || !pCreateDev || !pDestroyDev) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof(ea));
    CHECK(pEnum(&ea) == KMT_ST_SUCCESS && ea.NumAdapters > 0);
    if (ea.NumAdapters == 0) return;

    KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof(cd));
    cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(pCreateDev(&cd) == KMT_ST_SUCCESS && cd.hDevice != 0);

    if (cd.hDevice) {
        /* Monitored fence (shared) exercises kmt_sync_obj, kmt_fence_map_create, and alive shared_ptr. */
        KMT_CREATESYNC2 cs;
        memset(&cs, 0, sizeof(cs));
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
        cs.Info.Flags = 0x1; /* Shared */
        cs.Info.MonitoredFence.InitialFenceValue = 7;
        CHECK(pCreateSync2(&cs) == KMT_ST_SUCCESS && cs.hSyncObject != 0);
        if (cs.hSyncObject) {
            KMT_DESTROYSYNC ds = { cs.hSyncObject };
            CHECK(pDestroySync(&ds) == KMT_ST_SUCCESS);
        }

        /* KeyedMutex2 create + open + destroy exercises kmt_mutex_create_shm and alive shared_ptr. */
        KMT_CREATEKM2 ck;
        memset(&ck, 0, sizeof(ck));
        ck.InitialValue = 1;
        CHECK(pCreateKm2(&ck) == KMT_ST_SUCCESS && ck.hKeyedMutex != 0 && ck.hSharedHandle != 0);
        if (ck.hSharedHandle) {
            KMT_OPENKM2 okm;
            memset(&okm, 0, sizeof(okm));
            okm.hSharedHandle = ck.hSharedHandle;
            CHECK(pOpenKm2(&okm) == KMT_ST_SUCCESS && okm.hKeyedMutex != 0);
            if (okm.hKeyedMutex) {
                KMT_DESTROYKM dkm = { okm.hKeyedMutex };
                CHECK(pDestroyKm(&dkm) == KMT_ST_SUCCESS);
            }
        }
        if (ck.hKeyedMutex) {
            KMT_DESTROYKM dkm = { ck.hKeyedMutex };
            CHECK(pDestroyKm(&dkm) == KMT_ST_SUCCESS);
        }

        /* CreateAllocation with resource exercises kmt_resource_obj try_make_shared. */
        KMT_ALLOCINFO ai;
        memset(&ai, 0, sizeof(ai));
        KMT_CREATEALLOC ca;
        memset(&ca, 0, sizeof(ca));
        ca.hDevice = cd.hDevice;
        ca.NumAllocations = 1;
        ca.pAllocationInfo = &ai;
        ca.Flags = 0x1; /* CreateResource */
        CHECK(pCreateAlloc(&ca) == KMT_ST_SUCCESS && ca.hResource != 0 && ai.hAllocation != 0);
        if (ca.hResource) {
            KMT_DESTROYALLOC da;
            memset(&da, 0, sizeof(da));
            da.hDevice = cd.hDevice;
            da.hResource = ca.hResource;
            CHECK(pDestroyAlloc(&da) == KMT_ST_SUCCESS);
        }

        KMT_DESTROYDEVICE dd = { cd.hDevice };
        CHECK(pDestroyDev(&dd) == KMT_ST_SUCCESS);
    }

    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER cl = { ea.Adapters[i].hAdapter };
        CHECK(pClose(&cl) == KMT_ST_SUCCESS);
    }
}

/* ---- GDI DDI Eng*Semaphore ---- */
static void test_eng_semaphore(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) return;
    void *(WINAPI *pCreate)(void) = (void *(WINAPI *)(void))GetProcAddress(gdi, "EngCreateSemaphore");
    void (WINAPI *pAcq)(void *) = (void (WINAPI *)(void *))GetProcAddress(gdi, "EngAcquireSemaphore");
    void (WINAPI *pRel)(void *) = (void (WINAPI *)(void *))GetProcAddress(gdi, "EngReleaseSemaphore");
    void (WINAPI *pDel)(void *) = (void (WINAPI *)(void *))GetProcAddress(gdi, "EngDeleteSemaphore");
    CHECK(pCreate && pAcq && pRel && pDel);
    if (!pCreate || !pAcq || !pRel || !pDel) return;
    void *h = pCreate();
    CHECK(h != NULL);
    if (h) {
        pAcq(h);
        pRel(h);
        pDel(h);
    }
}

/* ---- D3DCompiler FunctionLinkingGraph ---- */
static void test_d3dcompiler_link(void)
{
    HMODULE mod = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_create_flg)(UINT, ID3D11FunctionLinkingGraph **);
    typedef HRESULT (WINAPI *pfn_create_linker)(ID3D11Linker **);
    pfn_create_flg pCreateFlg = (pfn_create_flg)GetProcAddress(mod, "D3DCreateFunctionLinkingGraph");
    pfn_create_linker pCreateLinker = (pfn_create_linker)GetProcAddress(mod, "D3DCreateLinker");
    CHECK(pCreateFlg && pCreateLinker);
    if (pCreateFlg) {
        ID3D11FunctionLinkingGraph *flg = NULL;
        CHECK(pCreateFlg(0, &flg) == S_OK && flg != NULL);
        if (flg) {
            D3D11_PARAMETER_DESC in_p = { "pos", "POSITION", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_IN, 0, 0, 0, 0 };
            D3D11_PARAMETER_DESC out_p = { "outPos", "SV_Position", D3D_SVT_FLOAT, D3D_SVC_VECTOR, 1, 4, D3D_INTERPOLATION_UNDEFINED, D3D_PF_OUT, 0, 0, 0, 0 };
            ID3D11LinkingNode *n_in = NULL, *n_out = NULL;
            CHECK(flg->lpVtbl->SetInputSignature(flg, &in_p, 1, &n_in) == S_OK && n_in != NULL);
            CHECK(flg->lpVtbl->SetOutputSignature(flg, &out_p, 1, &n_out) == S_OK && n_out != NULL);
            if (n_in && n_out) {
                CHECK(flg->lpVtbl->PassValue(flg, n_in, 0, n_out, 0) == S_OK);
                ID3DBlob *hlsl = NULL;
                CHECK(flg->lpVtbl->GenerateHlsl(flg, 0, &hlsl) == S_OK && hlsl != NULL);
                if (hlsl) hlsl->lpVtbl->Release(hlsl);
            }
            if (n_in) n_in->lpVtbl->Release(n_in);
            if (n_out) n_out->lpVtbl->Release(n_out);
            flg->lpVtbl->Release(flg);
        }
    }
    if (pCreateLinker) {
        ID3D11Linker *lnk = NULL;
        CHECK(pCreateLinker(&lnk) == S_OK && lnk != NULL);
        if (lnk) lnk->lpVtbl->Release(lnk);
    }
    FreeLibrary(mod);
}

/* ---- DirectWrite ---- */
static void test_dwrite(void)
{
    IDWriteFactory5 *fac5 = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory5, (IUnknown **)&fac5);
    CHECK(hr == S_OK && fac5 != NULL);
    if (!fac5) return;

    /* System font collection + face open (open_face_file) + shaping (dwrite_text) */
    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)fac5, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL);
    if (coll) {
        UINT32 fam_cnt = IDWriteFontCollection_GetFontFamilyCount(coll);
        CHECK(fam_cnt > 0);
        if (fam_cnt > 0) {
            IDWriteFontFamily *fam = NULL;
            CHECK(IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK && fam != NULL);
            if (fam) {
                IDWriteFont *font = NULL;
                CHECK(IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && font != NULL);
                if (font) {
                    IDWriteFontFace *face = NULL;
                    CHECK(IDWriteFont_CreateFontFace(font, &face) == S_OK && face != NULL);
                    if (face) {
                        IDWriteTextAnalyzer *ta = NULL;
                        CHECK(IDWriteFactory5_CreateTextAnalyzer(fac5, &ta) == S_OK && ta != NULL);
                        if (ta) {
                            static const WCHAR txt[] = { 'H', 'e', 'l', 'l', 'o' };
                            DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
                            UINT16 clusters[5], glyphs[16];
                            DWRITE_SHAPING_TEXT_PROPERTIES tprops[5];
                            DWRITE_SHAPING_GLYPH_PROPERTIES gprops[16];
                            UINT32 actual = 0;
                            hr = IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sa, L"en-US", NULL,
                                                               NULL, NULL, 0, 16, clusters, tprops, glyphs, gprops, &actual);
                            CHECK(hr == S_OK && actual > 0);
                            IDWriteTextAnalyzer_Release(ta);
                        }
                        IDWriteFontFace_Release(face);
                    }
                    IDWriteFont_Release(font);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
        IDWriteFontCollection_Release(coll);
    }

    /* System fallback + FallbackBuilder (dwrite_fallback.cpp) */
    IDWriteFontFallback *sys_fb = NULL;
    CHECK(IDWriteFactory5_GetSystemFontFallback(fac5, &sys_fb) == S_OK && sys_fb != NULL);
    if (sys_fb) IDWriteFontFallback_Release(sys_fb);

    IDWriteFontFallbackBuilder *fbb = NULL;
    CHECK(IDWriteFactory5_CreateFontFallbackBuilder(fac5, &fbb) == S_OK && fbb != NULL);
    if (fbb) {
        DWRITE_UNICODE_RANGE range = { 0x0020, 0x007E };
        const WCHAR *fams[1] = { L"Arial" };
        CHECK(IDWriteFontFallbackBuilder_AddMapping(fbb, &range, 1, fams, 1, NULL, NULL, NULL, 1.0f) == S_OK);
        IDWriteFontFallback *fb = NULL;
        CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(fbb, &fb) == S_OK && fb != NULL);
        if (fb) IDWriteFontFallback_Release(fb);
        IDWriteFontFallbackBuilder_Release(fbb);
    }

    /* System FontSet + FontSetBuilder (dwrite_fontset.cpp) */
    IDWriteFontSet *sys_fs = NULL;
    CHECK(IDWriteFactory5_GetSystemFontSet(fac5, &sys_fs) == S_OK && sys_fs != NULL);
    if (sys_fs) {
        UINT32 cnt = IDWriteFontSet_GetFontCount(sys_fs);
        CHECK(cnt > 0);
        if (cnt > 0) {
            IDWriteFontFaceReference *ref = NULL;
            CHECK(IDWriteFontSet_GetFontFaceReference(sys_fs, 0, &ref) == S_OK && ref != NULL);
            if (ref) {
                IDWriteFontSetBuilder1 *fsb = NULL;
                CHECK(IDWriteFactory5_CreateFontSetBuilder(fac5, &fsb) == S_OK && fsb != NULL);
                if (fsb) {
                    CHECK(IDWriteFontSetBuilder1_AddFontFaceReference(fsb, ref) == S_OK);
                    IDWriteFontSet *fs = NULL;
                    CHECK(IDWriteFontSetBuilder1_CreateFontSet(fsb, &fs) == S_OK && fs != NULL);
                    if (fs) {
                        CHECK(IDWriteFontSet_GetFontCount(fs) == 1);
                        IDWriteFontSet_Release(fs);
                    }
                    IDWriteFontSetBuilder1_Release(fsb);
                }
                IDWriteFontFaceReference_Release(ref);
            }
        }
        IDWriteFontSet_Release(sys_fs);
    }

    /* InMemoryFontFileLoader (dwrite.cpp InMemBuffer) */
    IDWriteInMemoryFontFileLoader *im = NULL;
    CHECK(IDWriteFactory5_CreateInMemoryFontFileLoader(fac5, &im) == S_OK && im != NULL);
    if (im) {
        CHECK(IDWriteFactory_RegisterFontFileLoader((IDWriteFactory *)fac5, (IDWriteFontFileLoader *)im) == S_OK);
        static const BYTE dummy[16] = { 0, 1, 0, 0 };
        IDWriteFontFile *ff = NULL;
        CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(im, (IDWriteFactory *)fac5, dummy, sizeof(dummy), NULL, &ff) == S_OK && ff != NULL);
        if (ff) IDWriteFontFile_Release(ff);
        IDWriteFactory_UnregisterFontFileLoader((IDWriteFactory *)fac5, (IDWriteFontFileLoader *)im);
        IDWriteInMemoryFontFileLoader_Release(im);
    }

    IDWriteFactory5_Release(fac5);
}

/* ---- GDI+ (gdiplus_region, gdiplus_draw, gdiplus_brush) ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { float X, Y; } GpPtF;
typedef struct { float X, Y, Width, Height; } GpRcF;

static void test_gdiplus(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL);
    if (!gp) return;

    typedef int (WINAPI *pfn_startup)(ULONG_PTR *, const GpStartupIn *, void *);
    typedef void (WINAPI *pfn_shutdown)(ULONG_PTR);
    typedef int (WINAPI *pfn_create_rgn)(void **);
    typedef int (WINAPI *pfn_create_rgn_rc)(const GpRcF *, void **);
    typedef int (WINAPI *pfn_comb_rc)(void *, const GpRcF *, int);
    typedef int (WINAPI *pfn_set_rgn)(void *);
    typedef int (WINAPI *pfn_del_obj)(void *);
    typedef int (WINAPI *pfn_create_path)(int, void **);
    typedef int (WINAPI *pfn_add_line)(void *, float, float, float, float);
    typedef int (WINAPI *pfn_create_cap)(void *, void *, int, float, void **);
    typedef int (WINAPI *pfn_create_pen)(DWORD, float, int, void **);
    typedef int (WINAPI *pfn_set_cap)(void *, void *);
    typedef int (WINAPI *pfn_get_cap)(void *, void **);
    typedef int (WINAPI *pfn_create_line_brush)(const GpPtF *, const GpPtF *, DWORD, DWORD, int, void **);
    typedef int (WINAPI *pfn_create_pg)(const GpPtF *, int, int, void **);
    typedef int (WINAPI *pfn_create_tex)(void *, int, void **);
    typedef int (WINAPI *pfn_create_bmp)(int, int, int, int, void *, void **);
    typedef int (WINAPI *pfn_get_gfx)(void *, void **);
    typedef int (WINAPI *pfn_fill_rc)(void *, void *, float, float, float, float);
    typedef int (WINAPI *pfn_eq_rgn)(void *, void *, void *, BOOL *);
    typedef int (WINAPI *pfn_rgn_bounds)(void *, void *, GpRcF *);
    typedef int (WINAPI *pfn_is_inf)(void *, void *, BOOL *);
    typedef int (WINAPI *pfn_rgn_data_sz)(void *, UINT *);
    typedef int (WINAPI *pfn_rgn_data)(void *, BYTE *, UINT, UINT *);
    typedef int (WINAPI *pfn_rgn_hrgn)(void *, void *, HRGN *);

    pfn_startup Startup = (pfn_startup)GetProcAddress(gp, "GdiplusStartup");
    pfn_shutdown Shutdown = (pfn_shutdown)GetProcAddress(gp, "GdiplusShutdown");
    pfn_create_rgn CreateRgn = (pfn_create_rgn)GetProcAddress(gp, "GdipCreateRegion");
    pfn_create_rgn_rc CreateRgnRc = (pfn_create_rgn_rc)GetProcAddress(gp, "GdipCreateRegionRect");
    pfn_comb_rc CombRc = (pfn_comb_rc)GetProcAddress(gp, "GdipCombineRegionRect");
    pfn_set_rgn SetInf = (pfn_set_rgn)GetProcAddress(gp, "GdipSetInfinite");
    pfn_set_rgn SetEmp = (pfn_set_rgn)GetProcAddress(gp, "GdipSetEmpty");
    pfn_del_obj DelRgn = (pfn_del_obj)GetProcAddress(gp, "GdipDeleteRegion");
    pfn_create_path CreatePath = (pfn_create_path)GetProcAddress(gp, "GdipCreatePath");
    pfn_add_line AddLine = (pfn_add_line)GetProcAddress(gp, "GdipAddPathLine");
    pfn_del_obj DelPath = (pfn_del_obj)GetProcAddress(gp, "GdipDeletePath");
    pfn_create_cap CreateCap = (pfn_create_cap)GetProcAddress(gp, "GdipCreateCustomLineCap");
    pfn_del_obj DelCap = (pfn_del_obj)GetProcAddress(gp, "GdipDeleteCustomLineCap");
    pfn_create_pen CreatePen = (pfn_create_pen)GetProcAddress(gp, "GdipCreatePen1");
    pfn_del_obj DelPen = (pfn_del_obj)GetProcAddress(gp, "GdipDeletePen");
    pfn_set_cap SetStartCap = (pfn_set_cap)GetProcAddress(gp, "GdipSetPenCustomStartCap");
    pfn_set_cap SetEndCap = (pfn_set_cap)GetProcAddress(gp, "GdipSetPenCustomEndCap");
    pfn_get_cap GetStartCap = (pfn_get_cap)GetProcAddress(gp, "GdipGetPenCustomStartCap");
    pfn_create_line_brush CreateLineBrush = (pfn_create_line_brush)GetProcAddress(gp, "GdipCreateLineBrush");
    pfn_create_pg CreatePg = (pfn_create_pg)GetProcAddress(gp, "GdipCreatePathGradient");
    pfn_create_tex CreateTex = (pfn_create_tex)GetProcAddress(gp, "GdipCreateTexture");
    pfn_del_obj DelBrush = (pfn_del_obj)GetProcAddress(gp, "GdipDeleteBrush");
    pfn_create_bmp CreateBmp = (pfn_create_bmp)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pfn_del_obj DisposeImg = (pfn_del_obj)GetProcAddress(gp, "GdipDisposeImage");
    pfn_get_gfx GetGfx = (pfn_get_gfx)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    pfn_del_obj DelGfx = (pfn_del_obj)GetProcAddress(gp, "GdipDeleteGraphics");
    pfn_fill_rc FillRc = (pfn_fill_rc)GetProcAddress(gp, "GdipFillRectangle");
    pfn_eq_rgn EqRgn = (pfn_eq_rgn)GetProcAddress(gp, "GdipIsEqualRegion");
    pfn_rgn_bounds RgnBounds = (pfn_rgn_bounds)GetProcAddress(gp, "GdipGetRegionBounds");
    pfn_is_inf IsInfRgn = (pfn_is_inf)GetProcAddress(gp, "GdipIsInfiniteRegion");
    pfn_rgn_data_sz RgnDataSz = (pfn_rgn_data_sz)GetProcAddress(gp, "GdipGetRegionDataSize");
    pfn_rgn_data RgnData = (pfn_rgn_data)GetProcAddress(gp, "GdipGetRegionData");
    pfn_rgn_hrgn RgnHrgn = (pfn_rgn_hrgn)GetProcAddress(gp, "GdipGetRegionHRgn");

    CHECK(Startup && Shutdown && CreateRgn && CreateRgnRc && CombRc && SetInf && SetEmp && DelRgn &&
          CreatePath && AddLine && DelPath && CreateCap && DelCap && CreatePen && DelPen &&
          SetStartCap && SetEndCap && GetStartCap && CreateLineBrush && CreatePg && DelBrush &&
          CreateBmp && DisposeImg && GetGfx && DelGfx && FillRc && EqRgn &&
          RgnBounds && IsInfRgn && RgnDataSz && RgnData && RgnHrgn);
    if (!Startup || !Shutdown) { FreeLibrary(gp); return; }

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(Startup(&tok, &in, NULL) == 0);

    /* Region tree operations */
    void *r1 = NULL, *r2 = NULL, *bmp = NULL, *gfx = NULL;
    GpRcF rc1 = { 0, 0, 16, 16 }, rc2 = { 8, 8, 16, 16 };
    CHECK(CreateRgn(&r1) == 0 && r1 != NULL);
    CHECK(CreateRgnRc(&rc1, &r2) == 0 && r2 != NULL);
    if (r1 && r2) {
        CHECK(CombRc(r2, &rc2, 2 /* Union */) == 0);
        CHECK(SetEmp(r1) == 0);
        CHECK(SetInf(r1) == 0);
    }
    CHECK(CreateBmp(32, 32, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp != NULL);
    if (bmp) CHECK(GetGfx(bmp, &gfx) == 0 && gfx != NULL);
    if (r1 && r2 && gfx) {
        BOOL eq = TRUE, inf1 = FALSE, inf2 = TRUE;
        CHECK(EqRgn(r1, r2, gfx, &eq) == 0 && eq == FALSE);
        CHECK(IsInfRgn(r1, gfx, &inf1) == 0 && inf1 == TRUE);
        CHECK(IsInfRgn(r2, gfx, &inf2) == 0 && inf2 == FALSE);
        GpRcF bnd = { 0, 0, 0, 0 };
        CHECK(RgnBounds(r2, gfx, &bnd) == 0 && bnd.Width == 24.0f && bnd.Height == 24.0f);
        UINT dsz = 0, filled = 0;
        CHECK(RgnDataSz(r2, &dsz) == 0 && dsz > 0 && dsz <= 256);
        if (dsz > 0 && dsz <= 256) {
            BYTE dbuf[256];
            CHECK(RgnData(r2, dbuf, dsz, &filled) == 0 && filled == dsz);
        }
        HRGN hrgn = NULL;
        CHECK(RgnHrgn(r2, gfx, &hrgn) == 0 && hrgn != NULL);
        if (hrgn) DeleteObject(hrgn);
    }

    /* CustomLineCap + Pen custom caps */
    void *path = NULL, *cap = NULL, *cap_out = NULL, *pen = NULL;
    CHECK(CreatePath(0, &path) == 0 && path != NULL);
    if (path) {
        CHECK(AddLine(path, -2.0f, 0.0f, 2.0f, 0.0f) == 0);
        CHECK(CreateCap(NULL, path, 0, 0.0f, &cap) == 0 && cap != NULL);
        CHECK(CreatePen(0xFF0000FF, 2.0f, 2 /* UnitPixel */, &pen) == 0 && pen != NULL);
        if (cap && pen) {
            CHECK(SetStartCap(pen, cap) == 0);
            CHECK(SetEndCap(pen, cap) == 0);
            CHECK(GetStartCap(pen, &cap_out) == 0 && cap_out != NULL);
            if (cap_out) DelCap(cap_out);
        }
        if (pen) DelPen(pen);
        if (cap) DelCap(cap);
        DelPath(path);
    }

    /* Linear gradient LUT (try_make_shared<uint32_t[]>) + PathGradient brush */
    GpPtF p0 = { 0, 0 }, p1 = { 32, 32 };
    void *lb = NULL, *pg = NULL;
    CHECK(CreateLineBrush(&p0, &p1, 0xFFFF0000, 0xFF00FF00, 0, &lb) == 0 && lb != NULL);
    if (lb && gfx) CHECK(FillRc(gfx, lb, 0, 0, 32, 32) == 0);
    if (lb) DelBrush(lb);

    GpPtF tri[3] = { { 0, 0 }, { 32, 0 }, { 16, 32 } };
    CHECK(CreatePg(tri, 3, 0, &pg) == 0 && pg != NULL);
    if (pg) DelBrush(pg);

    if (CreateTex && bmp) {
        void *tb = NULL;
        CHECK(CreateTex(bmp, 0, &tb) == 0 && tb != NULL);
        if (tb) DelBrush(tb);
    }

    if (gfx) DelGfx(gfx);
    if (bmp) DisposeImg(bmp);
    if (r1) DelRgn(r1);
    if (r2) DelRgn(r2);
    Shutdown(tok);
    FreeLibrary(gp);
}

/* ---- VfW Codec DRV_OPEN_ (vfw_codecs.cpp) ---- */
static void test_vfw_codec(void)
{
    HMODULE msvfw = LoadLibraryA("msvfw32.dll");
    CHECK(msvfw != NULL);
    if (!msvfw) return;
    typedef HANDLE (WINAPI *pfn_icopen)(DWORD, DWORD, UINT);
    typedef LRESULT (WINAPI *pfn_icclose)(HANDLE);
    pfn_icopen pOpen = (pfn_icopen)GetProcAddress(msvfw, "ICOpen");
    pfn_icclose pClose = (pfn_icclose)GetProcAddress(msvfw, "ICClose");
    CHECK(pOpen && pClose);
    if (pOpen && pClose) {
        DWORD fcc_type = ((DWORD)'v') | ((DWORD)'i' << 8) | ((DWORD)'d' << 16) | ((DWORD)'c' << 24);
        DWORD fcc_mjpg = ((DWORD)'M') | ((DWORD)'J' << 8) | ((DWORD)'P' << 16) | ((DWORD)'G' << 24);
        HANDLE hic = pOpen(fcc_type, fcc_mjpg, 2 /* ICMODE_DECOMPRESS */);
        if (hic) CHECK(pClose(hic) == 0);
    }
    FreeLibrary(msvfw);
}

/* ---- XInput & OpenGL ---- */
static void test_xinput_and_opengl(void)
{
    XINPUT_STATE xs;
    memset(&xs, 0, sizeof(xs));
    DWORD xr = XInputGetState(0, &xs);
    CHECK(xr == ERROR_DEVICE_NOT_CONNECTED || xr == ERROR_SUCCESS);

    HMODULE gl = LoadLibraryA("opengl32.dll");
    CHECK(gl != NULL);
    if (gl) {
        typedef HGLRC (WINAPI *pfn_wgl_create)(HDC);
        pfn_wgl_create pCreate = (pfn_wgl_create)GetProcAddress(gl, "wglCreateContext");
        CHECK(pCreate != NULL);
        if (pCreate) CHECK(pCreate(NULL) == NULL);
        FreeLibrary(gl);
    }
}

int main(void)
{
    test_d3dkmt();
    test_eng_semaphore();
    test_d3dcompiler_link();
    test_dwrite();
    test_gdiplus();
    test_vfw_codec();
    test_xinput_and_opengl();
    if (fails) {
        printf("TEST_H14_SIBS6G_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_H14_SIBS6G_1440 OK\n");
    return 0;
}
