/*
 * Focused dual-arch regression test for Bug Hunt 84 Wave 1 (w-h84-p0-wsi1):
 *   - H84-WSI-01 (P0): opengl.cpp — eglSwapBuffers outside tt::NoSuspend + CallMutex swap_bind_lock
 *     (bound fast-path & unbound slow-path SwapBuffers round-trip).
 *   - H84-DLK-08 (P0) & H84-WSI-05 (P1): d2d1_effect/d2d1_target/d2d1_geom — MT factory PropsT::GetValue,
 *     PathGeometry GetSegmentCount/GetFigureCount/ComputePointAndSegmentAtLength, Factory Create*RenderTarget
 *     fault-safe probes & pokes.
 *   - H84-WSI-07 (P2) & H84-WSI-05 (P1): dwrite — large glyph counts past old DWRITE_MAX_GLYPHS (1<<20)
 *     in GetGlyphRunOutline, GetGlyphPlacements, GetGdiCompatibleGlyphPlacements, CreateGlyphRunAnalysis,
 *     plus fault-safe probes in GetGdiCompatibleMetrics, CreateFontFace, ConvertFont*ToLOGFONT,
 *     GetFontSignature, ApplyCharacterSpacing, GetJustifiedGlyphs, CreateStreamFromKey.
 *   - H84-WSI-03 (P1): xaudio2_hrtf (CreateHrtfEngineFactory + CreateInstance fault/IID probes) and
 *     dsound_capture (DirectSoundCapture::GetCaps + CreateCaptureBuffer fault/RO probes).
 *   - H84-PRF-03 (P1): pipe.cpp named pipe I/O + CallNamedPipeA round-trip.
 *   - H84-WSI-05 (P1): d3drm.cpp Frame GetOrientation/GetTextureTopology/InverseTransform fault-safe probes.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <dsound.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <dwrite_3.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* Minimal IDWriteGeometrySink (= ID2D1SimplifiedGeometrySink) for large GetGlyphRunOutline testing */
typedef struct {
    ID2D1SimplifiedGeometrySinkVtbl *lpVtbl;
    LONG refs;
    int calls;
} NullSink;

static HRESULT STDMETHODCALLTYPE ns_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; InterlockedIncrement(&((NullSink *)s)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ns_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((NullSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE ns_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((NullSink *)s)->refs); }
static void STDMETHODCALLTYPE ns_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m) { (void)m; ((NullSink *)s)->calls++; }
static void STDMETHODCALLTYPE ns_seg(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE ns_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN f) { (void)s; (void)p; (void)f; }
static void STDMETHODCALLTYPE ns_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT32 n) { (void)s; (void)p; (void)n; }
static void STDMETHODCALLTYPE ns_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT32 n) { (void)s; (void)b; (void)n; }
static void STDMETHODCALLTYPE ns_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END f) { (void)s; (void)f; }
static HRESULT STDMETHODCALLTYPE ns_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }
static ID2D1SimplifiedGeometrySinkVtbl g_ns_vtbl = {
    { ns_qi, ns_addref, ns_release }, ns_fill, ns_seg, ns_begin, ns_lines, ns_beziers, ns_end, ns_close
};

/* ---- 1. DirectWrite: >DWRITE_MAX_GLYPHS (1<<20) + H84-WSI-05 probes ---- */
static void test_dwrite(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryA(dwrite.dll) failed");
    if (!hdw) return;
    typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory missing");
    if (!pCreate) { FreeLibrary(hdw); return; }

    IDWriteFactory3 *fac3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&fac3);
    CHECK(SUCCEEDED(hr) && fac3, "DWriteCreateFactory(IDWriteFactory3) hr=0x%08lx", (unsigned long)hr);
    if (!fac3) { FreeLibrary(hdw); return; }

    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)fac3, &coll, FALSE);
    CHECK(SUCCEEDED(hr) && coll, "GetSystemFontCollection hr=0x%08lx", (unsigned long)hr);
    if (!coll) { IDWriteFactory3_Release(fac3); FreeLibrary(hdw); return; }

    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    IDWriteFontFace3 *face3 = NULL;
    if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
        if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font) {
            IDWriteFont_CreateFontFace(font, &face);
            if (face) IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace3, (void **)&face3);
        }
    }
    CHECK(face != NULL, "failed to get system font face");
    if (face) {
        /* Space glyph (0x20) has empty outline -> fast even past old DWRITE_MAX_GLYPHS (1<<20). */
        UINT32 cp = 0x20;
        UINT16 space_gid = 0;
        hr = IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &space_gid);
        CHECK(SUCCEEDED(hr), "GetGlyphIndices(0x20) hr=0x%08lx", (unsigned long)hr);

        const UINT32 BIG_N = (1u << 20) + 16u; /* > old DWRITE_MAX_GLYPHS = 1<<20 */
        UINT16 *gids = (UINT16 *)VirtualAlloc(NULL, (size_t)BIG_N * sizeof(UINT16), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FLOAT *advs = (FLOAT *)VirtualAlloc(NULL, (size_t)BIG_N * sizeof(FLOAT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWRITE_GLYPH_OFFSET *offs = (DWRITE_GLYPH_OFFSET *)VirtualAlloc(NULL, (size_t)BIG_N * sizeof(DWRITE_GLYPH_OFFSET), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWRITE_SHAPING_GLYPH_PROPERTIES *gprops = (DWRITE_SHAPING_GLYPH_PROPERTIES *)VirtualAlloc(NULL, (size_t)BIG_N * sizeof(DWRITE_SHAPING_GLYPH_PROPERTIES), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(gids && advs && offs && gprops, "VirtualAlloc for BIG_N failed");
        if (gids && advs && offs && gprops) {
            for (UINT32 i = 0; i < BIG_N; i++) { gids[i] = space_gid; advs[i] = 4.0f; }

            /* 1a. GetGlyphRunOutline past old DWRITE_MAX_GLYPHS (1<<20) */
            NullSink sink = { &g_ns_vtbl, 1, 0 };
            hr = IDWriteFontFace_GetGlyphRunOutline(face, 12.0f, gids, advs, offs, BIG_N, FALSE, FALSE, (IDWriteGeometrySink *)&sink);
            CHECK(hr == S_OK && sink.calls >= 1, "GetGlyphRunOutline(BIG_N) hr=0x%08lx calls=%d", (unsigned long)hr, sink.calls);

            /* 1b. TextAnalyzer GetGlyphPlacements + GetGdiCompatibleGlyphPlacements past old DWRITE_MAX_GLYPHS */
            IDWriteTextAnalyzer *ta = NULL;
            hr = IDWriteFactory3_CreateTextAnalyzer(fac3, &ta);
            CHECK(SUCCEEDED(hr) && ta, "CreateTextAnalyzer hr=0x%08lx", (unsigned long)hr);
            if (ta) {
                WCHAR txt[4] = L"    ";
                UINT16 clus[4] = { 0, 1, 2, 3 };
                DWRITE_SHAPING_TEXT_PROPERTIES tprops[4];
                memset(tprops, 0, sizeof(tprops));
                DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
                advs[0] = -1.0f; advs[BIG_N - 1] = -1.0f;
                hr = IDWriteTextAnalyzer_GetGlyphPlacements(ta, txt, clus, tprops, 4, gids, gprops, BIG_N,
                    face, 12.0f, FALSE, FALSE, &sa, L"en-US", NULL, NULL, 0, advs, offs);
                CHECK(hr == S_OK && advs[0] >= 0.0f && advs[BIG_N - 1] >= 0.0f,
                      "GetGlyphPlacements(BIG_N) hr=0x%08lx adv0=%g advLast=%g", (unsigned long)hr, advs[0], advs[BIG_N - 1]);

                advs[0] = -1.0f; advs[BIG_N - 1] = -1.0f;
                hr = IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ta, txt, clus, tprops, 4, gids, gprops, BIG_N,
                    face, 12.0f, 1.0f, NULL, FALSE, FALSE, FALSE, &sa, L"en-US", NULL, NULL, 0, advs, offs);
                CHECK(hr == S_OK && advs[0] >= 0.0f && advs[BIG_N - 1] >= 0.0f,
                      "GetGdiCompatibleGlyphPlacements(BIG_N) hr=0x%08lx", (unsigned long)hr);

                /* 1c. IDWriteTextAnalyzer2 ApplyCharacterSpacing / GetJustifiedGlyphs fault-safe probes */
                IDWriteTextAnalyzer2 *ta2 = NULL;
                if (SUCCEEDED(IDWriteTextAnalyzer_QueryInterface(ta, &IID_IDWriteTextAnalyzer2, (void **)&ta2)) && ta2) {
                    FLOAT oadv[4] = { 0 };
                    DWRITE_GLYPH_OFFSET ooff[4];
                    memset(ooff, 0, sizeof(ooff));
                    hr = IDWriteTextAnalyzer2_ApplyCharacterSpacing(ta2, 1.0f, 1.0f, -1.0f, 4, 4,
                        clus, advs, offs, gprops, (FLOAT *)g_ro_page, ooff);
                    CHECK(hr == E_INVALIDARG, "ApplyCharacterSpacing(neg min_adv, RO out) hr=0x%08lx", (unsigned long)hr);
                    UINT32 actual = 99;
                    hr = IDWriteTextAnalyzer2_GetJustifiedGlyphs(ta2, face, 12.0f, sa, 4, 4, 4,
                        (const UINT16 *)g_na_page, gids, advs, advs, offs, gprops,
                        (UINT32 *)g_ro_page, clus, gids, oadv, ooff);
                    CHECK(hr == E_INVALIDARG, "GetJustifiedGlyphs(RO actual_count) hr=0x%08lx", (unsigned long)hr);
                    hr = IDWriteTextAnalyzer2_GetJustifiedGlyphs(ta2, face, 12.0f, sa, 4, 4, 4,
                        (const UINT16 *)g_na_page, gids, advs, advs, offs, gprops,
                        &actual, clus, gids, oadv, ooff);
                    CHECK(hr == E_INVALIDARG && actual == 0, "GetJustifiedGlyphs(NA clusters) hr=0x%08lx actual=%u", (unsigned long)hr, actual);
                    IDWriteTextAnalyzer2_Release(ta2);
                }
                IDWriteTextAnalyzer_Release(ta);
            }

            /* 1d. CreateGlyphRunAnalysis past old DWRITE_MAX_GLYPHS + CreateAlphaTexture RO probe */
            DWRITE_GLYPH_RUN run;
            memset(&run, 0, sizeof(run));
            run.fontFace = face;
            run.fontEmSize = 12.0f;
            run.glyphCount = BIG_N;
            run.glyphIndices = gids;
            run.glyphAdvances = advs;
            IDWriteGlyphRunAnalysis *gra = NULL;
            hr = IDWriteFactory3_CreateGlyphRunAnalysis(fac3, &run, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE,
                0.0f, 0.0f, &gra);
            CHECK(hr == S_OK && gra != NULL, "CreateGlyphRunAnalysis(BIG_N) hr=0x%08lx", (unsigned long)hr);
            if (gra) {
                RECT rc = { 0, 0, 4, 4 };
                hr = IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(gra, DWRITE_TEXTURE_ALIASED_1x1, (RECT *)g_ro_page);
                CHECK(hr == E_INVALIDARG, "GetAlphaTextureBounds(RO) hr=0x%08lx", (unsigned long)hr);
                hr = IDWriteGlyphRunAnalysis_CreateAlphaTexture(gra, DWRITE_TEXTURE_ALIASED_1x1, (const RECT *)g_na_page, (BYTE *)g_ro_page, 16);
                CHECK(hr == E_INVALIDARG, "CreateAlphaTexture(NA rect) hr=0x%08lx", (unsigned long)hr);
                hr = IDWriteGlyphRunAnalysis_CreateAlphaTexture(gra, DWRITE_TEXTURE_ALIASED_1x1, &rc, (BYTE *)g_ro_page, 16);
                CHECK(hr == E_INVALIDARG, "CreateAlphaTexture(RO out) hr=0x%08lx", (unsigned long)hr);
                IDWriteGlyphRunAnalysis_Release(gra);
            }
        }
        if (gids) VirtualFree(gids, 0, MEM_RELEASE);
        if (advs) VirtualFree(advs, 0, MEM_RELEASE);
        if (offs) VirtualFree(offs, 0, MEM_RELEASE);
        if (gprops) VirtualFree(gprops, 0, MEM_RELEASE);

        /* 1d2. CreateAlphaTexture extreme INT_MAX/INT_MIN rect with non-empty glyph (no int32 narrowing OOB) */
        {
            UINT32 cpA = 'A';
            UINT16 gidA = 0;
            if (SUCCEEDED(IDWriteFontFace_GetGlyphIndices(face, &cpA, 1, &gidA)) && gidA) {
                FLOAT advA = 10.0f;
                DWRITE_GLYPH_RUN runA;
                memset(&runA, 0, sizeof(runA));
                runA.fontFace = face;
                runA.fontEmSize = 16.0f;
                runA.glyphCount = 1;
                runA.glyphIndices = &gidA;
                runA.glyphAdvances = &advA;
                IDWriteGlyphRunAnalysis *graA = NULL;
                hr = IDWriteFactory3_CreateGlyphRunAnalysis(fac3, &runA, NULL, DWRITE_RENDERING_MODE1_NATURAL,
                    DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_DEFAULT, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE,
                    0.0f, 0.0f, &graA);
                CHECK(hr == S_OK && graA != NULL, "CreateGlyphRunAnalysis('A') hr=0x%08lx", (unsigned long)hr);
                if (graA) {
                    BYTE buf[8 * 8 * 3];
                    RECT r_hi = { INT_MAX - 8, 0, INT_MAX, 8 };
                    RECT r_lo = { INT_MIN + 8, 0, INT_MIN + 16, 8 };
                    memset(buf, 0xA5, sizeof(buf));
                    hr = IDWriteGlyphRunAnalysis_CreateAlphaTexture(graA, DWRITE_TEXTURE_ALIASED_1x1, &r_hi, buf, 64);
                    CHECK(hr == S_OK && buf[0] == 0 && buf[63] == 0, "CreateAlphaTexture(INT_MAX rect) hr=0x%08lx", (unsigned long)hr);
                    memset(buf, 0xA5, sizeof(buf));
                    hr = IDWriteGlyphRunAnalysis_CreateAlphaTexture(graA, DWRITE_TEXTURE_ALIASED_1x1, &r_lo, buf, 64);
                    CHECK(hr == S_OK && buf[0] == 0 && buf[63] == 0, "CreateAlphaTexture(INT_MIN rect) hr=0x%08lx", (unsigned long)hr);
                    IDWriteGlyphRunAnalysis_Release(graA);
                }
            }
        }

        /* 1e. FontFace / GdiInterop / Factory / InMemoryFontFileLoader fault-safe probes */
        hr = IDWriteFontFace_GetGdiCompatibleMetrics(face, 12.0f, 1.0f, (const DWRITE_MATRIX *)g_na_page, (DWRITE_FONT_METRICS *)g_ro_page);
        CHECK(hr == E_INVALIDARG, "GetGdiCompatibleMetrics(RO) hr=0x%08lx", (unsigned long)hr);
        DWRITE_FONT_METRICS fm;
        hr = IDWriteFontFace_GetGdiCompatibleMetrics(face, 12.0f, 1.0f, (const DWRITE_MATRIX *)g_na_page, &fm);
        CHECK(hr == E_INVALIDARG, "GetGdiCompatibleMetrics(NA matrix) hr=0x%08lx", (unsigned long)hr);

        IDWriteFontFace *bad_face = NULL;
        hr = IDWriteFactory3_CreateFontFace(fac3, DWRITE_FONT_FACE_TYPE_UNKNOWN, 1, (IDWriteFontFile *const *)g_na_page, 0, 0, (IDWriteFontFace **)g_ro_page);
        CHECK(hr == E_INVALIDARG, "CreateFontFace(RO out) hr=0x%08lx", (unsigned long)hr);
        hr = IDWriteFactory3_CreateFontFace(fac3, DWRITE_FONT_FACE_TYPE_UNKNOWN, 1, (IDWriteFontFile *const *)g_na_page, 0, 0, &bad_face);
        CHECK(hr == E_INVALIDARG && bad_face == NULL, "CreateFontFace(NA files) hr=0x%08lx", (unsigned long)hr);

        IDWriteGdiInterop *gi = NULL;
        if (SUCCEEDED(IDWriteFactory3_GetGdiInterop(fac3, &gi)) && gi) {
            BOOL is_sys = FALSE;
            hr = IDWriteGdiInterop_ConvertFontToLOGFONT(gi, font, (LOGFONTW *)g_ro_page, &is_sys);
            CHECK(hr == E_INVALIDARG, "ConvertFontToLOGFONT(RO lf) hr=0x%08lx", (unsigned long)hr);
            hr = IDWriteGdiInterop_ConvertFontFaceToLOGFONT(gi, face, (LOGFONTW *)g_ro_page);
            CHECK(hr == E_INVALIDARG, "ConvertFontFaceToLOGFONT(RO lf) hr=0x%08lx", (unsigned long)hr);
            IDWriteGdiInterop1 *gi1 = NULL;
            if (SUCCEEDED(IDWriteGdiInterop_QueryInterface(gi, &IID_IDWriteGdiInterop1, (void **)&gi1)) && gi1) {
                /* IDWriteGdiInterop1::GetFontSignature(IDWriteFontFace*, FONTSIGNATURE*) = slot 9 */
                typedef HRESULT (WINAPI *get_sig_face_t)(void *, IDWriteFontFace *, FONTSIGNATURE *);
                void **vt = *(void ***)gi1;
                hr = ((get_sig_face_t)vt[9])(gi1, face, (FONTSIGNATURE *)g_ro_page);
                CHECK(hr == E_INVALIDARG, "GetFontSignature(RO sig) hr=0x%08lx", (unsigned long)hr);
                IDWriteGdiInterop1_Release(gi1);
            }
            IDWriteGdiInterop_Release(gi);
        }

        IDWriteFactory5 *fac5 = NULL;
        if (SUCCEEDED(IDWriteFactory3_QueryInterface(fac3, &IID_IDWriteFactory5, (void **)&fac5)) && fac5) {
            IDWriteInMemoryFontFileLoader *meml = NULL;
            if (SUCCEEDED(IDWriteFactory5_CreateInMemoryFontFileLoader(fac5, &meml)) && meml) {
                IDWriteFontFileStream *stm = NULL;
                hr = IDWriteInMemoryFontFileLoader_CreateStreamFromKey(meml, g_na_page, sizeof(UINT32), (IDWriteFontFileStream **)g_ro_page);
                CHECK(hr == E_INVALIDARG, "InMemLoader::CreateStreamFromKey(RO out) hr=0x%08lx", (unsigned long)hr);
                hr = IDWriteInMemoryFontFileLoader_CreateStreamFromKey(meml, g_na_page, sizeof(UINT32), &stm);
                CHECK(hr == E_INVALIDARG && stm == NULL, "InMemLoader::CreateStreamFromKey(NA key) hr=0x%08lx", (unsigned long)hr);
                IDWriteInMemoryFontFileLoader_Release(meml);
            }
            IDWriteFactory5_Release(fac5);
        }
    }
    if (face3) IDWriteFontFace3_Release(face3);
    if (face) IDWriteFontFace_Release(face);
    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);
    IDWriteFontCollection_Release(coll);
    IDWriteFactory3_Release(fac3);
    FreeLibrary(hdw);
}

/* ---- 2. H84-WSI-03: xaudio2_hrtf (hrtfapo.dll) + dsound_capture ---- */
static void test_hrtf_and_dsound(void)
{
    HMODULE hh = LoadLibraryA("hrtfapo.dll");
    CHECK(hh != NULL, "LoadLibraryA(hrtfapo.dll) failed");
    if (hh) {
        typedef HRESULT (WINAPI *create_fac_t)(void **);
        create_fac_t pFac = (create_fac_t)(void *)GetProcAddress(hh, "CreateHrtfEngineFactory");
        CHECK(pFac != NULL, "CreateHrtfEngineFactory missing");
        if (pFac) {
            CHECK(pFac(NULL) == E_POINTER, "CreateHrtfEngineFactory(NULL)");
            CHECK(pFac((void **)g_ro_page) == E_POINTER, "CreateHrtfEngineFactory(RO)");
            CHECK(pFac((void **)g_na_page) == E_POINTER, "CreateHrtfEngineFactory(NA)");

            IClassFactory *cf = NULL;
            HRESULT hr = pFac((void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "CreateHrtfEngineFactory(valid) hr=0x%08lx", (unsigned long)hr);
            if (cf) {
                void *obj = NULL;
                hr = IClassFactory_CreateInstance(cf, NULL, (REFIID)g_na_page, &obj);
                CHECK(hr == E_POINTER && obj == NULL, "HrtfEngineFactory::CreateInstance(NA iid) hr=0x%08lx", (unsigned long)hr);
                hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)g_ro_page);
                CHECK(hr == E_POINTER, "HrtfEngineFactory::CreateInstance(RO out) hr=0x%08lx", (unsigned long)hr);
                hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, &obj);
                CHECK(hr == S_OK && obj != NULL, "HrtfEngineFactory::CreateInstance(IUnknown) hr=0x%08lx", (unsigned long)hr);
                if (obj) {
                    ULONG rem = IUnknown_Release((IUnknown *)obj);
                    CHECK(rem == 0, "HrtfApo Release remaining=%lu", (unsigned long)rem);
                }
                ULONG rem_cf = IClassFactory_Release(cf);
                CHECK(rem_cf == 0, "HrtfEngineFactory Release remaining=%lu", (unsigned long)rem_cf);
            }
        }
        FreeLibrary(hh);
    }

    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibraryA(dsound.dll) failed");
    if (hds) {
        typedef HRESULT (WINAPI *dsc_create_t)(LPCGUID, LPDIRECTSOUNDCAPTURE *, LPUNKNOWN);
        dsc_create_t pDsc = (dsc_create_t)(void *)GetProcAddress(hds, "DirectSoundCaptureCreate8");
        CHECK(pDsc != NULL, "DirectSoundCaptureCreate8 missing");
        if (pDsc) {
            IDirectSoundCapture *dsc = NULL;
            HRESULT hr = pDsc(NULL, &dsc, NULL);
            if (SUCCEEDED(hr) && dsc) {
                DWORD old_prot = 0;
                DSCCAPS *ro_caps = (DSCCAPS *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(ro_caps != NULL, "VirtualAlloc ro_caps failed");
                if (ro_caps) {
                    ro_caps->dwSize = sizeof(DSCCAPS);
                    VirtualProtect(ro_caps, 4096, PAGE_READONLY, &old_prot);
                    hr = IDirectSoundCapture_GetCaps(dsc, ro_caps);
                    CHECK(hr == DSERR_INVALIDPARAM, "DSoundCapture::GetCaps(RO valid dwSize) hr=0x%08lx", (unsigned long)hr);
                    VirtualFree(ro_caps, 0, MEM_RELEASE);
                }
                hr = IDirectSoundCapture_GetCaps(dsc, (DSCCAPS *)g_na_page);
                CHECK(hr == DSERR_INVALIDPARAM, "DSoundCapture::GetCaps(NA) hr=0x%08lx", (unsigned long)hr);

                DSCCAPS caps;
                memset(&caps, 0, sizeof(caps));
                caps.dwSize = sizeof(caps);
                hr = IDirectSoundCapture_GetCaps(dsc, &caps);
                CHECK(hr == DS_OK && caps.dwFormats == 0xFFFFF, "DSoundCapture::GetCaps(valid) hr=0x%08lx fmt=0x%lx", (unsigned long)hr, (unsigned long)caps.dwFormats);

                IDirectSoundCaptureBuffer *cbuf = NULL;
                hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, (LPCDSCBUFFERDESC)g_na_page, &cbuf, NULL);
                CHECK(hr == DSERR_INVALIDPARAM && cbuf == NULL, "CreateCaptureBuffer(NA desc) hr=0x%08lx", (unsigned long)hr);

                WAVEFORMATEX wfx;
                memset(&wfx, 0, sizeof(wfx));
                wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 2; wfx.nSamplesPerSec = 48000;
                wfx.wBitsPerSample = 16; wfx.nBlockAlign = 4; wfx.nAvgBytesPerSec = 192000;
                DSCBUFFERDESC desc;
                memset(&desc, 0, sizeof(desc));
                desc.dwSize = sizeof(desc); desc.dwBufferBytes = 48000 * 4; desc.lpwfxFormat = &wfx;
                hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, &desc, (IDirectSoundCaptureBuffer **)g_ro_page, NULL);
                CHECK(hr == DSERR_INVALIDPARAM, "CreateCaptureBuffer(RO out) hr=0x%08lx", (unsigned long)hr);

                IDirectSoundCapture_Release(dsc);
            }
        }
        FreeLibrary(hds);
    }
}

/* ---- 3. H84-DLK-08 + H84-WSI-05: D2D1 MT factory, PropsT, PathGeometry, Create*RenderTarget ---- */
typedef struct {
    void **v;
} ComRaw;

static void test_d2d1(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *d2d_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_create_t pCreate = (d2d_create_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory missing");
    if (!pCreate) { FreeLibrary(hd2d); return; }

    ID2D1Factory1 *fac1 = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac1);
    CHECK(SUCCEEDED(hr) && fac1 != NULL, "D2D1CreateFactory(MT) hr=0x%08lx", (unsigned long)hr);
    if (!fac1) { FreeLibrary(hd2d); return; }
    ID2D1Factory *fac = (ID2D1Factory *)fac1;

    /* 3a. PathGeometry GetSegmentCount / GetFigureCount / ComputePointAndSegmentAtLength */
    ID2D1PathGeometry *pg = NULL;
    hr = ID2D1Factory_CreatePathGeometry(fac, &pg);
    CHECK(SUCCEEDED(hr) && pg != NULL, "CreatePathGeometry hr=0x%08lx", (unsigned long)hr);
    if (pg) {
        ID2D1GeometrySink *sink = NULL;
        hr = ID2D1PathGeometry_Open(pg, &sink);
        CHECK(SUCCEEDED(hr) && sink != NULL, "PathGeometry::Open hr=0x%08lx", (unsigned long)hr);
        if (sink) {
            D2D1_POINT_2F p0 = { 0.0f, 0.0f }, p1 = { 10.0f, 0.0f };
            ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_HOLLOW);
            ID2D1GeometrySink_AddLine(sink, p1);
            ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
            CHECK(ID2D1GeometrySink_Close(sink) == S_OK, "GeometrySink::Close");
            ID2D1GeometrySink_Release(sink);
        }
        CHECK(ID2D1PathGeometry_GetSegmentCount(pg, (UINT32 *)g_ro_page) == E_INVALIDARG, "GetSegmentCount(RO)");
        CHECK(ID2D1PathGeometry_GetFigureCount(pg, (UINT32 *)g_ro_page) == E_INVALIDARG, "GetFigureCount(RO)");
        UINT32 segs = 0, figs = 0;
        CHECK(ID2D1PathGeometry_GetSegmentCount(pg, &segs) == S_OK && segs == 1, "GetSegmentCount valid=%u", segs);
        CHECK(ID2D1PathGeometry_GetFigureCount(pg, &figs) == S_OK && figs == 1, "GetFigureCount valid=%u", figs);

        ID2D1PathGeometry1 *pg1 = NULL;
        if (SUCCEEDED(ID2D1PathGeometry_QueryInterface(pg, &IID_ID2D1PathGeometry1, (void **)&pg1)) && pg1) {
            /* ID2D1PathGeometry1::ComputePointAndSegmentAtLength = slot 21 (IUnknown=3, Resource=1, Geometry=13, PathGeometry=4) */
            typedef HRESULT (WINAPI *cps_t)(void *, FLOAT, UINT32, const D2D1_MATRIX_3X2_F *, FLOAT, D2D1_POINT_DESCRIPTION *);
            void **vt = ((ComRaw *)pg1)->v;
            hr = ((cps_t)vt[21])(pg1, 5.0f, 0, NULL, 0.25f, (D2D1_POINT_DESCRIPTION *)g_ro_page);
            CHECK(hr == E_INVALIDARG, "ComputePointAndSegmentAtLength(RO) hr=0x%08lx", (unsigned long)hr);
            D2D1_POINT_DESCRIPTION desc;
            memset(&desc, 0xCC, sizeof(desc));
            hr = ((cps_t)vt[21])(pg1, 5.0f, 0, NULL, 0.25f, &desc);
            CHECK(hr == S_OK && desc.point.x > 4.5f && desc.point.x < 5.5f,
                  "ComputePointAndSegmentAtLength valid hr=0x%08lx x=%g", (unsigned long)hr, desc.point.x);
            IUnknown_Release((IUnknown *)pg1);
        }
        ID2D1PathGeometry_Release(pg);
    }

    /* 3b. Factory::Create*RenderTarget fault-safe out/props probes */
    D2D1_RENDER_TARGET_PROPERTIES rtp;
    memset(&rtp, 0, sizeof(rtp));
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &rtp, (ID2D1DCRenderTarget **)g_ro_page);
    CHECK(hr == E_POINTER, "CreateDCRenderTarget(RO out) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateDCRenderTarget(fac, (const D2D1_RENDER_TARGET_PROPERTIES *)g_na_page, &dcrt);
    CHECK(hr == E_INVALIDARG && dcrt == NULL, "CreateDCRenderTarget(NA props) hr=0x%08lx", (unsigned long)hr);

    ID2D1HwndRenderTarget *hrt = NULL;
    D2D1_HWND_RENDER_TARGET_PROPERTIES hrtp;
    memset(&hrtp, 0, sizeof(hrtp));
    hr = ID2D1Factory_CreateHwndRenderTarget(fac, &rtp, &hrtp, (ID2D1HwndRenderTarget **)g_ro_page);
    CHECK(hr == E_POINTER, "CreateHwndRenderTarget(RO out) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateHwndRenderTarget(fac, (const D2D1_RENDER_TARGET_PROPERTIES *)g_na_page, &hrtp, &hrt);
    CHECK(hr == E_INVALIDARG && hrt == NULL, "CreateHwndRenderTarget(NA props) hr=0x%08lx", (unsigned long)hr);

    ID2D1RenderTarget *dxrt = NULL;
    hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget(fac, NULL, &rtp, (ID2D1RenderTarget **)g_ro_page);
    CHECK(hr == E_POINTER, "CreateDxgiSurfaceRenderTarget(RO out) hr=0x%08lx", (unsigned long)hr);
    hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget(fac, (IDXGISurface *)g_na_page, &rtp, &dxrt);
    CHECK(hr == E_INVALIDARG && dxrt == NULL, "CreateDxgiSurfaceRenderTarget(NA surf) hr=0x%08lx", (unsigned long)hr);

    /* 3c. PropsT::GetValue via ID2D1Factory1::GetEffectProperties */
    ID2D1Properties *props = NULL;
    hr = ID2D1Factory1_GetEffectProperties(fac1, &CLSID_D2D1BitmapSource, &props);
    CHECK(SUCCEEDED(hr) && props != NULL, "GetEffectProperties(BitmapSource) hr=0x%08lx", (unsigned long)hr);
    if (props) {
        /* ID2D1Properties::GetValue = slot 11 */
        typedef HRESULT (WINAPI *get_val_t)(void *, UINT32, UINT32, BYTE *, UINT32);
        void **vt = ((ComRaw *)props)->v;
        hr = ((get_val_t)vt[11])(props, 0, D2D1_PROPERTY_TYPE_UNKNOWN, (BYTE *)g_ro_page, 16);
        CHECK(hr == E_INVALIDARG, "PropsT::GetValue(RO buf) hr=0x%08lx", (unsigned long)hr);
        WCHAR name[64] = { 0 };
        hr = ((get_val_t)vt[11])(props, D2D1_PROPERTY_DISPLAYNAME, D2D1_PROPERTY_TYPE_STRING, (BYTE *)name, sizeof(name));
        CHECK(hr == S_OK && name[0] != 0, "PropsT::GetValue(DISPLAYNAME) hr=0x%08lx", (unsigned long)hr);
        IUnknown_Release((IUnknown *)props);
    }

    IUnknown_Release((IUnknown *)fac1);
    FreeLibrary(hd2d);
}

/* ---- 4. H84-WSI-05: d3drm.cpp GetOrientation / GetTextureTopology / InverseTransform ---- */
typedef struct { float x, y, z; } D3dVec3;

static void test_d3drm(void)
{
    HMODULE hm = LoadLibraryA("d3drm.dll");
    CHECK(hm != NULL, "LoadLibraryA(d3drm.dll) failed");
    if (!hm) return;
    typedef HRESULT (WINAPI *create_t)(void **);
    create_t pCreate = (create_t)(void *)GetProcAddress(hm, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate missing");
    if (!pCreate) { FreeLibrary(hm); return; }

    void *drm = NULL;
    HRESULT hr = pCreate(&drm);
    CHECK(SUCCEEDED(hr) && drm != NULL, "Direct3DRMCreate hr=0x%08lx", (unsigned long)hr);
    if (!drm) { FreeLibrary(hm); return; }

    /* IDirect3DRM::CreateFrame = slot 10 (IUnknown=3, CreateObject=3, CreateFrame=4)
     * Actually check IDirect3DRM vtable: 0=QI,1=AddRef,2=Release,3=CreateObject,4=CreateFrame */
    typedef HRESULT (WINAPI *create_frame_t)(void *, void *, void **);
    void *frame = NULL;
    hr = ((create_frame_t)(((ComRaw *)drm)->v[4]))(drm, NULL, &frame);
    CHECK(SUCCEEDED(hr) && frame != NULL, "CreateFrame hr=0x%08lx", (unsigned long)hr);
    if (frame) {
        /* IDirect3DRMFrame inherits IDirect3DRMVisual -> IDirect3DRMObject (slots 0..10: QI,AddRef,Release,
         * Clone,AddDestroyCallback,DeleteDestroyCallback,SetAppData,GetAppData,SetName,GetName,GetClassName),
         * then Frame methods start at slot 11:
         * 11=AddChild .. 31=GetOrientation (11+20), 33=GetTextureTopology (11+22), 34=InverseTransform (11+23). */
        void **fvt = ((ComRaw *)frame)->v;
        typedef HRESULT (WINAPI *get_orient_t)(void *, void *, D3dVec3 *, D3dVec3 *);
        typedef HRESULT (WINAPI *get_topo_t)(void *, BOOL *, BOOL *);
        typedef HRESULT (WINAPI *inv_xf_t)(void *, D3dVec3 *, D3dVec3 *);

        D3dVec3 dir = { 0, 0, 0 }, up = { 0, 0, 0 }, in_v = { 1.0f, 2.0f, 3.0f }, out_v = { 0, 0, 0 };
        CHECK(((get_orient_t)fvt[31])(frame, NULL, (D3dVec3 *)g_ro_page, &up) == E_INVALIDARG, "GetOrientation(RO dir)");
        CHECK(((get_orient_t)fvt[31])(frame, NULL, &dir, (D3dVec3 *)g_ro_page) == E_INVALIDARG, "GetOrientation(RO up)");
        CHECK(((get_orient_t)fvt[31])(frame, NULL, &dir, &up) == S_OK, "GetOrientation(valid)");

        BOOL wu = FALSE, wv = FALSE;
        CHECK(((get_topo_t)fvt[33])(frame, (BOOL *)g_ro_page, &wv) == E_INVALIDARG, "GetTextureTopology(RO wu)");
        CHECK(((get_topo_t)fvt[33])(frame, &wu, (BOOL *)g_ro_page) == E_INVALIDARG, "GetTextureTopology(RO wv)");
        CHECK(((get_topo_t)fvt[33])(frame, &wu, &wv) == S_OK, "GetTextureTopology(valid)");

        CHECK(((inv_xf_t)fvt[34])(frame, (D3dVec3 *)g_ro_page, &in_v) == E_INVALIDARG, "InverseTransform(RO dst)");
        CHECK(((inv_xf_t)fvt[34])(frame, &out_v, (D3dVec3 *)g_na_page) == E_INVALIDARG, "InverseTransform(NA src)");
        CHECK(((inv_xf_t)fvt[34])(frame, &out_v, &in_v) == S_OK && out_v.x == 1.0f && out_v.y == 2.0f && out_v.z == 3.0f,
              "InverseTransform(valid) = (%g,%g,%g)", out_v.x, out_v.y, out_v.z);

        IUnknown_Release((IUnknown *)frame);
    }
    IUnknown_Release((IUnknown *)drm);
    FreeLibrary(hm);
}

/* ---- 5. H84-PRF-03: pipe.cpp SysvScopedLock/RdLock/WrLock round-trip ---- */
typedef struct {
    HANDLE srv;
    int ok;
} PipeSrvCtx;

static DWORD WINAPI pipe_srv_thread(void *arg)
{
    PipeSrvCtx *c = (PipeSrvCtx *)arg;
    if (!ConnectNamedPipe(c->srv, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) return 1;
    char buf[64] = { 0 };
    DWORD got = 0, wr = 0;
    if (ReadFile(c->srv, buf, sizeof(buf), &got, NULL) && got == 5 && memcmp(buf, "hello", 5) == 0) {
        if (WriteFile(c->srv, "world", 5, &wr, NULL) && wr == 5) {
            FlushFileBuffers(c->srv);
            c->ok = 1;
        }
    }
    DisconnectNamedPipe(c->srv);
    return 0;
}

static void test_pipe(void)
{
    char pname[96];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\titania_h84_wsi1_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 2, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    PipeSrvCtx ctx = { srv, 0 };
    HANDLE th = CreateThread(NULL, 0, pipe_srv_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        char resp[64] = { 0 };
        DWORD got = 0;
        BOOL ok = CallNamedPipeA(pname, (void *)"hello", 5, resp, sizeof(resp), &got, 2000);
        CHECK(ok && got == 5 && memcmp(resp, "world", 5) == 0,
              "CallNamedPipeA ok=%d got=%lu err=%lu", (int)ok, (unsigned long)got, (unsigned long)GetLastError());
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        CHECK(ctx.ok == 1, "pipe server thread failed");
    }
    CloseHandle(srv);
}

/* ---- 6. H84-WSI-01: opengl.cpp bound fast-path + unbound slow-path SwapBuffers ---- */
static void test_opengl_swap(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H84Wsi1GlTest";
    RegisterClassA(&wc);
    HWND hw = CreateWindowA(wc.lpszClassName, "h84", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowA failed");
    if (!hw) return;

    HDC dc = GetDC(hw);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(dc, &pfd);
    if (pf > 0 && SetPixelFormat(dc, pf, &pfd)) {
        HGLRC rc = wglCreateContext(dc);
        CHECK(rc != NULL, "wglCreateContext failed");
        if (rc) {
            CHECK(wglMakeCurrent(dc, rc), "wglMakeCurrent(dc, rc) failed");
            /* glClear + glFlush + bound fast-path SwapBuffers (all outside tt::NoSuspend across eglSwapBuffers) */
            HMODULE hgl = GetModuleHandleA("opengl32.dll");
            typedef void (WINAPI *gl_clear_t)(unsigned int);
            typedef void (WINAPI *gl_void_t)(void);
            gl_clear_t pClear = hgl ? (gl_clear_t)(void *)GetProcAddress(hgl, "glClear") : NULL;
            gl_void_t pFlush = hgl ? (gl_void_t)(void *)GetProcAddress(hgl, "glFlush") : NULL;
            if (pClear) pClear(0x00004000u /* GL_COLOR_BUFFER_BIT */);
            if (pFlush) pFlush();
            CHECK(SwapBuffers(dc), "SwapBuffers bound fast-path failed");
            /* Unbound slow-path SwapBuffers (CallMutex swap_bind_lock + non-nosuspend h_eglSwapBuffers) */
            CHECK(wglMakeCurrent(NULL, NULL), "wglMakeCurrent(NULL, NULL) failed");
            CHECK(SwapBuffers(dc), "SwapBuffers unbound slow-path failed");
            /* Re-bind and exercise glClear/glFlush again after unbound swap */
            CHECK(wglMakeCurrent(dc, rc), "wglMakeCurrent rebind failed");
            if (pClear) pClear(0x00004000u);
            if (pFlush) pFlush();
            CHECK(wglMakeCurrent(NULL, NULL), "wglMakeCurrent unbind failed");
            wglDeleteContext(rc);
        }
    }
    ReleaseDC(hw, dc);
    DestroyWindow(hw);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc sentinel pages failed");

    test_dwrite();
    test_hrtf_and_dsound();
    test_d2d1();
    test_d3drm();
    test_pipe();
    test_opengl_swap();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H84_P0_WSI1_1440 OK\n");
        return 0;
    }
    printf("TEST_H84_P0_WSI1_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
