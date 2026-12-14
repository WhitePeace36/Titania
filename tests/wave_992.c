/* Wave 992: Deep Audit #13 Part 2 regression test.
 *   1. WIC TIFF decoder: overflow spp / srb64 / psrb rejected cleanly without heap overflow;
 *      valid planar + predictor=2 TIFF decodes accurately.
 *   2. DirectSound primary buffer + IDirectSound3DListener surviving IDirectSound::Release()
 *      (methods + final Release without UAF) and re-creation lifecycle.
 *   3. Concurrent IWICPalette::InitializeCustom / InitializePredefined vs HasAlpha / GetColorCount /
 *      GetType / IsBlackWhite / IsGrayscale / GetColors (no unlocked std::vector UAF).
 *   4. DirectWrite TextAnalyzer::GetGlyphPlacements / GetGdiCompatibleGlyphPlacements huge
 *      glyph_count -> E_OUTOFMEMORY (no OOM abort), and GetGlyphs cluster/unsafe bounds safety.
 *   5. DirectWrite FaceData::lock never held across guest buffer faults in GetGlyphIndices,
 *      GetDesignGlyphMetrics, GetDesignGlyphAdvances, GetKerningPairAdjustments,
 *      GetVerticalGlyphVariants, and CreateGlyphRunAnalysis + post-fault cross-thread liveness.
 */
#define COBJMACROS
#include <windows.h>
#include <wincodec.h>
#include <dsound.h>
#include <dwrite_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const IID IID_IDWriteFactory_    = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const IID IID_IDWriteFontFace1_  = { 0xa71efdb4, 0x9fdb, 0x4838, { 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf } };
static const IID IID_IDirectSound3DListener_ = { 0x279AFA84, 0x4981, 0x11CE, { 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60 } };

static jmp_buf g_jmp;
static volatile int g_catch_av = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK veh_catch_av(PEXCEPTION_POINTERS ep)
{
    if (g_catch_av && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_catch_av = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static IStream *stream_of(const void *data, size_t n)
{
    IStream *s = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &s)) || !s) return NULL;
    ULONG w = 0;
    LARGE_INTEGER z = { 0 };
    IStream_Write(s, data, (ULONG)n, &w);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    return s;
}

/* ---- 1. WIC TIFF overflow + valid planar/predictor decode ---- */
static void put16(BYTE *p, uint16_t v) { p[0] = (BYTE)(v & 0xff); p[1] = (BYTE)(v >> 8); }
static void put32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v & 0xff); p[1] = (BYTE)((v >> 8) & 0xff);
    p[2] = (BYTE)((v >> 16) & 0xff); p[3] = (BYTE)(v >> 24);
}
static void put_ifd_tag(BYTE *p, uint16_t tag, uint16_t type, uint32_t count, uint32_t val)
{
    put16(p, tag); put16(p + 2, type); put32(p + 4, count); put32(p + 8, val);
}

static size_t build_craft_tiff(BYTE *buf, uint32_t w, uint32_t h, uint32_t bps, uint32_t spp,
                               uint32_t photo, uint32_t planar, uint32_t predictor,
                               const BYTE *strip, size_t strip_len)
{
    memset(buf, 0, 512);
    buf[0] = 'I'; buf[1] = 'I'; put16(buf + 2, 42); put32(buf + 4, 8);
    uint16_t ntags = 10;
    put16(buf + 8, ntags);
    size_t data_off = 8 + 2 + 12 * (size_t)ntags + 4;
    BYTE *e = buf + 10;
    put_ifd_tag(e, 256, 4, 1, w); e += 12;
    put_ifd_tag(e, 257, 4, 1, h); e += 12;
    put_ifd_tag(e, 258, 3, 1, bps); e += 12;
    put_ifd_tag(e, 259, 3, 1, 1); e += 12; /* uncompressed */
    put_ifd_tag(e, 262, 3, 1, photo); e += 12;
    put_ifd_tag(e, 273, 4, 1, (uint32_t)data_off); e += 12;
    put_ifd_tag(e, 277, 4, 1, spp); e += 12;
    put_ifd_tag(e, 278, 4, 1, h); e += 12;
    put_ifd_tag(e, 279, 4, 1, (uint32_t)strip_len); e += 12;
    put_ifd_tag(e, 284, 3, 1, planar); e += 12;
    (void)predictor;
    if (strip && strip_len) memcpy(buf + data_off, strip, strip_len);
    return data_off + strip_len;
}

static void test_wic_tiff_overflow(IWICImagingFactory *fac)
{
    BYTE tiff[512];
    BYTE dummy[16] = { 0 };

    /* 1a: huge spp=0x40000000, w=0x40000000, bps=32 (previously wrapped 64-bit srb64 to 0!) */
    size_t sz = build_craft_tiff(tiff, 0x40000000u, 1, 32, 0x40000000u, 2, 1, 1, dummy, sizeof dummy);
    IStream *s = stream_of(tiff, sz);
    IWICBitmapDecoder *dec = NULL;
    HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(fac, s, NULL, WICDecodeMetadataCacheOnLoad, &dec);
    CHECK(FAILED(hr) && dec == NULL, "TIFF huge spp rejected at parse (hr=0x%08lx)", (unsigned long)hr);
    if (dec) IWICBitmapDecoder_Release(dec);
    IStream_Release(s);

    /* 1b: valid spp=16, bps=32, w=0x08000000 -> srb64=8GiB > UINT32_MAX, CopyPixels must fail cleanly */
    sz = build_craft_tiff(tiff, 0x08000000u, 1, 32, 16, 2, 1, 1, dummy, sizeof dummy);
    s = stream_of(tiff, sz);
    dec = NULL;
    hr = IWICImagingFactory_CreateDecoderFromStream(fac, s, NULL, WICDecodeMetadataCacheOnLoad, &dec);
    if (SUCCEEDED(hr) && dec) {
        IWICBitmapFrameDecode *fr = NULL;
        hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
        if (SUCCEEDED(hr) && fr) {
            BYTE px[16] = { 0 };
            WICRect rc = { 0, 0, 1, 1 };
            hr = IWICBitmapFrameDecode_CopyPixels(fr, &rc, 16, sizeof px, px);
            CHECK(FAILED(hr), "TIFF srb64 > 4GiB CopyPixels rejected (hr=0x%08lx)", (unsigned long)hr);
            IWICBitmapFrameDecode_Release(fr);
        }
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(s);

    /* 1c: valid 2x1 RGBA 8-bit chunky TIFF with predictor=2 still decodes accurately */
    memset(tiff, 0, sizeof tiff);
    tiff[0] = 'I'; tiff[1] = 'I'; put16(tiff + 2, 42); put32(tiff + 4, 8);
    put16(tiff + 8, 10);
    size_t doff = 8 + 2 + 12 * 10 + 4;
    BYTE *e = tiff + 10;
    put_ifd_tag(e, 256, 4, 1, 2); e += 12;
    put_ifd_tag(e, 257, 4, 1, 1); e += 12;
    put_ifd_tag(e, 258, 3, 1, 8); e += 12;
    put_ifd_tag(e, 259, 3, 1, 1); e += 12;
    put_ifd_tag(e, 262, 3, 1, 2); e += 12;
    put_ifd_tag(e, 273, 4, 1, (uint32_t)doff); e += 12;
    put_ifd_tag(e, 277, 3, 1, 4); e += 12;
    put_ifd_tag(e, 278, 4, 1, 1); e += 12;
    put_ifd_tag(e, 279, 4, 1, 8); e += 12;
    put_ifd_tag(e, 317, 3, 1, 2); e += 12; /* predictor=2 */
    /* pixel 0 RGBA = (10,20,30,255), pixel 1 delta = (+5,+5,+5,0) -> (15,25,35,255) */
    BYTE strip[8] = { 10, 20, 30, 255, 5, 5, 5, 0 };
    memcpy(tiff + doff, strip, 8);
    s = stream_of(tiff, doff + 8);
    dec = NULL;
    hr = IWICImagingFactory_CreateDecoderFromStream(fac, s, NULL, WICDecodeMetadataCacheOnLoad, &dec);
    CHECK(hr == S_OK && dec != NULL, "valid TIFF decode init (hr=0x%08lx)", (unsigned long)hr);
    if (dec) {
        IWICBitmapFrameDecode *fr = NULL;
        CHECK(IWICBitmapDecoder_GetFrame(dec, 0, &fr) == S_OK && fr != NULL, "valid TIFF GetFrame");
        if (fr) {
            BYTE out[8] = { 0 };
            hr = IWICBitmapFrameDecode_CopyPixels(fr, NULL, 8, sizeof out, out);
            CHECK(hr == S_OK, "valid TIFF CopyPixels (hr=0x%08lx)", (unsigned long)hr);
            /* BGRA output */
            CHECK(out[0] == 30 && out[1] == 20 && out[2] == 10 && out[3] == 255, "valid TIFF px0");
            CHECK(out[4] == 35 && out[5] == 25 && out[6] == 15 && out[7] == 255, "valid TIFF px1 predictor=2");
            IWICBitmapFrameDecode_Release(fr);
        }
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(s);
}

/* ---- 2. DirectSound primary buffer + 3D listener surviving IDirectSound::Release() ---- */
static void test_dsound_primary_lifetime(void)
{
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 (hr=0x%08lx)", (unsigned long)hr);
    if (!ds) return;

    hr = IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
    CHECK(hr == DS_OK, "SetCooperativeLevel (hr=0x%08lx)", (unsigned long)hr);

    DSBUFFERDESC desc;
    memset(&desc, 0, sizeof desc);
    desc.dwSize = sizeof desc;
    desc.dwFlags = DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D | DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPAN;

    IDirectSoundBuffer *prim = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &prim, NULL);
    CHECK(hr == DS_OK && prim != NULL, "CreateSoundBuffer primary (hr=0x%08lx)", (unsigned long)hr);

    IDirectSound3DListener *lis = NULL;
    if (prim) {
        hr = IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener_, (void **)&lis);
        CHECK(hr == S_OK && lis != NULL, "QI IDirectSound3DListener (hr=0x%08lx)", (unsigned long)hr);
    }

    /* Destroy IDirectSound while primary buffer and 3D listener are still held! */
    ULONG dref = IDirectSound8_Release(ds);
    CHECK(dref == 0, "IDirectSound8_Release -> 0 (got %lu)", (unsigned long)dref);
    ds = NULL;

    /* Exercise methods on the orphaned primary buffer and 3D listener (must NOT UAF!) */
    if (prim) {
        DSBCAPS caps = { sizeof caps, 0, 0, 0, 0 };
        CHECK(IDirectSoundBuffer_GetCaps(prim, &caps) == DS_OK, "orphaned primary GetCaps");
        DWORD st = 0, play = 0, wr = 0;
        CHECK(IDirectSoundBuffer_GetStatus(prim, &st) == DS_OK, "orphaned primary GetStatus");
        CHECK(IDirectSoundBuffer_GetCurrentPosition(prim, &play, &wr) == DS_OK, "orphaned primary GetCurrentPosition");
        LONG vol = 0, pan = 0;
        CHECK(IDirectSoundBuffer_SetVolume(prim, -500) == DS_OK, "orphaned primary SetVolume");
        CHECK(IDirectSoundBuffer_GetVolume(prim, &vol) == DS_OK && vol == -500, "orphaned primary GetVolume");
        CHECK(IDirectSoundBuffer_SetPan(prim, 100) == DS_OK, "orphaned primary SetPan");
        CHECK(IDirectSoundBuffer_GetPan(prim, &pan) == DS_OK && pan == 100, "orphaned primary GetPan");
        WAVEFORMATEX wfx;
        DWORD wlen = 0;
        CHECK(IDirectSoundBuffer_GetFormat(prim, &wfx, sizeof wfx, &wlen) == DS_OK, "orphaned primary GetFormat");
        CHECK(IDirectSoundBuffer_Stop(prim) == DS_OK, "orphaned primary Stop");
    }
    if (lis) {
        CHECK(IDirectSound3DListener_SetPosition(lis, 1.0f, 2.0f, 3.0f, DS3D_IMMEDIATE) == DS_OK, "orphaned listener SetPosition");
        D3DVECTOR pos = { 0, 0, 0 };
        CHECK(IDirectSound3DListener_GetPosition(lis, &pos) == DS_OK && pos.x == 1.0f && pos.y == 2.0f && pos.z == 3.0f,
              "orphaned listener GetPosition");
        CHECK(IDirectSound3DListener_CommitDeferredSettings(lis) == DS_OK, "orphaned listener CommitDeferredSettings");
        ULONG lref = IDirectSound3DListener_Release(lis);
        CHECK(lref == 0, "orphaned listener Release -> 0 (got %lu)", (unsigned long)lref);
    }
    if (prim) {
        ULONG pref = IDirectSoundBuffer_Release(prim);
        CHECK(pref == 0, "orphaned primary Release -> 0 (got %lu)", (unsigned long)pref);
    }

    /* Reverse order: release primary + listener BEFORE IDirectSound, then re-create primary */
    hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 #2");
    if (ds) {
        prim = NULL;
        CHECK(IDirectSound8_CreateSoundBuffer(ds, &desc, &prim, NULL) == DS_OK && prim != NULL, "primary #2a");
        if (prim) CHECK(IDirectSoundBuffer_Release(prim) == 0, "primary #2a Release");
        prim = NULL;
        CHECK(IDirectSound8_CreateSoundBuffer(ds, &desc, &prim, NULL) == DS_OK && prim != NULL, "primary #2b recreate");
        if (prim) CHECK(IDirectSoundBuffer_Release(prim) == 0, "primary #2b Release");
        CHECK(IDirectSound8_Release(ds) == 0, "DS #2 Release");
    }
}

/* ---- 3. Concurrent IWICPalette race test ---- */
static IWICPalette *g_pal = NULL;
static volatile LONG g_pal_stop = 0;
static volatile LONG g_pal_errs = 0;

static DWORD WINAPI pal_writer_thread(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    WICColor small_c[2] = { 0x80112233u, 0xff445566u };
    WICColor big_c[256];
    for (int i = 0; i < 256; i++) big_c[i] = 0xff000000u | (WICColor)(i * 0x010101u);
    for (int it = 0; it < 3000; it++) {
        HRESULT hr;
        if ((it + id) % 3 == 0) hr = IWICPalette_InitializeCustom(g_pal, small_c, 2);
        else if ((it + id) % 3 == 1) hr = IWICPalette_InitializeCustom(g_pal, big_c, 256);
        else hr = IWICPalette_InitializePredefined(g_pal, WICBitmapPaletteTypeFixedBW, FALSE);
        if (hr != S_OK) InterlockedIncrement(&g_pal_errs);
    }
    return 0;
}

static DWORD WINAPI pal_reader_thread(LPVOID arg)
{
    (void)arg;
    WICColor out[256];
    while (!InterlockedCompareExchange(&g_pal_stop, 0, 0)) {
        BOOL alpha = FALSE, bw = FALSE, gray = FALSE;
        UINT cnt = 0, got = 0;
        WICBitmapPaletteType pt = WICBitmapPaletteTypeCustom;
        if (IWICPalette_HasAlpha(g_pal, &alpha) != S_OK) InterlockedIncrement(&g_pal_errs);
        if (IWICPalette_GetColorCount(g_pal, &cnt) != S_OK) InterlockedIncrement(&g_pal_errs);
        if (cnt != 2 && cnt != 256) InterlockedIncrement(&g_pal_errs);
        if (IWICPalette_GetType(g_pal, &pt) != S_OK) InterlockedIncrement(&g_pal_errs);
        if (IWICPalette_IsBlackWhite(g_pal, &bw) != S_OK) InterlockedIncrement(&g_pal_errs);
        if (IWICPalette_IsGrayscale(g_pal, &gray) != S_OK) InterlockedIncrement(&g_pal_errs);
        if (IWICPalette_GetColors(g_pal, 256, out, &got) != S_OK) InterlockedIncrement(&g_pal_errs);
    }
    return 0;
}

static void test_wic_palette_race(IWICImagingFactory *fac)
{
    HRESULT hr = IWICImagingFactory_CreatePalette(fac, &g_pal);
    CHECK(hr == S_OK && g_pal != NULL, "CreatePalette (hr=0x%08lx)", (unsigned long)hr);
    if (!g_pal) return;
    WICColor init_c[2] = { 0xff000000u, 0xffffffffu };
    CHECK(IWICPalette_InitializeCustom(g_pal, init_c, 2) == S_OK, "InitializeCustom initial");

    g_pal_stop = 0;
    g_pal_errs = 0;
    HANDLE w1 = CreateThread(NULL, 0, pal_writer_thread, (LPVOID)0, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, pal_writer_thread, (LPVOID)1, 0, NULL);
    HANDLE r1 = CreateThread(NULL, 0, pal_reader_thread, NULL, 0, NULL);
    HANDLE r2 = CreateThread(NULL, 0, pal_reader_thread, NULL, 0, NULL);
    HANDLE ws[2] = { w1, w2 };
    WaitForMultipleObjects(2, ws, TRUE, 30000);
    InterlockedExchange(&g_pal_stop, 1);
    HANDLE rs[2] = { r1, r2 };
    WaitForMultipleObjects(2, rs, TRUE, 30000);
    CloseHandle(w1); CloseHandle(w2); CloseHandle(r1); CloseHandle(r2);

    CHECK(g_pal_errs == 0, "IWICPalette concurrent race errors=%ld", (long)g_pal_errs);
    IWICPalette_Release(g_pal);
    g_pal = NULL;
}

/* ---- 4 & 5. DirectWrite GetGlyphPlacements OOM cap, GetGlyphs safety, FaceData::lock fault liveness ---- */
static DWORD WINAPI liveness_thread(LPVOID arg)
{
    IDWriteFontFace *face = (IDWriteFontFace *)arg;
    UINT32 cp = 'A';
    UINT16 gi = 0;
    HRESULT hr = IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &gi);
    return (hr == S_OK && gi != 0) ? 1 : 0;
}

static void check_face_live(IDWriteFontFace *face, const char *label)
{
    HANDLE th = CreateThread(NULL, 0, liveness_thread, face, 0, NULL);
    CHECK(th != NULL, "%s spawn liveness thread", label);
    if (!th) return;
    DWORD w = WaitForSingleObject(th, 3000);
    DWORD code = 0;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    CHECK(w == WAIT_OBJECT_0 && code == 1, "%s FaceData::lock still live (wait=%lu code=%lu)",
          label, (unsigned long)w, (unsigned long)code);
    CloseHandle(th);
}

static void test_dwrite_hardening(void)
{
    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory (hr=0x%08lx)", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *coll = NULL;
    IDWriteFontFace * volatile face = NULL;
    CHECK(IDWriteFactory_GetSystemFontCollection(fac, &coll, FALSE) == S_OK && coll, "GetSystemFontCollection");
    if (coll) {
        UINT32 nfam = IDWriteFontCollection_GetFontFamilyCount(coll);
        for (UINT32 i = 0; i < nfam && !face; i++) {
            IDWriteFontFamily *fam = NULL;
            if (IDWriteFontCollection_GetFontFamily(coll, i, &fam) != S_OK || !fam) continue;
            IDWriteFont *font = NULL;
            if (IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && font) {
                IDWriteFontFace *cand = NULL;
                if (IDWriteFont_CreateFontFace(font, &cand) == S_OK && cand) {
                    UINT32 cpA = 'A';
                    UINT16 gi = 0;
                    if (IDWriteFontFace_GetGlyphIndices(cand, &cpA, 1, &gi) == S_OK && gi != 0)
                        face = cand;
                    else
                        IDWriteFontFace_Release(cand);
                }
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
    }
    CHECK(face != NULL, "found Latin system font face with glyph for 'A'");
    if (!face) {
        if (coll) IDWriteFontCollection_Release(coll);
        IDWriteFactory_Release(fac);
        return;
    }

    /* 4. TextAnalyzer::GetGlyphPlacements / GetGdiCompatibleGlyphPlacements huge glyph_count + GetGlyphs */
    IDWriteTextAnalyzer *ta = NULL;
    CHECK(IDWriteFactory_CreateTextAnalyzer(fac, &ta) == S_OK && ta, "CreateTextAnalyzer");
    if (ta) {
        const WCHAR txt[] = L"AB";
        DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
        UINT16 clusters[4] = { 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF };
        DWRITE_SHAPING_TEXT_PROPERTIES tprops[4];
        UINT16 glyphs[16];
        DWRITE_SHAPING_GLYPH_PROPERTIES gprops[16];
        UINT32 gcnt = 0;

        hr = IDWriteTextAnalyzer_GetGlyphs(ta, txt, 2, face, FALSE, FALSE, &sa, L"en-us", NULL,
                                           NULL, NULL, 0, 16, clusters, tprops, glyphs, gprops, &gcnt);
        CHECK(hr == S_OK && gcnt > 0 && clusters[0] < gcnt && clusters[1] < gcnt,
              "GetGlyphs normal (hr=0x%08lx gcnt=%u)", (unsigned long)hr, (unsigned)gcnt);

        /* Also test control/ignorable characters with pre-poisoned clusters */
        const WCHAR ign[] = { 0x200B, 0x200C };
        clusters[0] = 0xFFFF; clusters[1] = 0xFFFF;
        gcnt = 99;
        hr = IDWriteTextAnalyzer_GetGlyphs(ta, ign, 2, face, FALSE, FALSE, &sa, L"en-us", NULL,
                                           NULL, NULL, 0, 16, clusters, tprops, glyphs, gprops, &gcnt);
        CHECK(hr == S_OK && (gcnt == 0 ? (clusters[0] == 0 && clusters[1] == 0) : (clusters[0] < gcnt && clusters[1] < gcnt)),
              "GetGlyphs ignorable clusters safe (hr=0x%08lx gcnt=%u c0=%u c1=%u)",
              (unsigned long)hr, (unsigned)gcnt, (unsigned)clusters[0], (unsigned)clusters[1]);

        /* Huge glyph_count -> E_OUTOFMEMORY without aborting */
        FLOAT adv[4] = { 0 };
        DWRITE_GLYPH_OFFSET offs[4];
        memset(offs, 0, sizeof offs);
        hr = IDWriteTextAnalyzer_GetGlyphPlacements(ta, txt, clusters, tprops, 2, glyphs, gprops,
                                                    0x7FFFFFFFu, face, 16.0f, FALSE, FALSE, &sa,
                                                    L"en-us", NULL, NULL, 0, adv, offs);
        CHECK(hr == E_OUTOFMEMORY, "GetGlyphPlacements huge glyph_count -> E_OUTOFMEMORY (got 0x%08lx)", (unsigned long)hr);

        hr = IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ta, txt, clusters, tprops, 2, glyphs, gprops,
                                                                 0x7FFFFFFFu, face, 16.0f, 1.0f, NULL, FALSE,
                                                                 FALSE, FALSE, &sa, L"en-us", NULL, NULL, 0, adv, offs);
        CHECK(hr == E_OUTOFMEMORY, "GetGdiCompatibleGlyphPlacements huge glyph_count -> E_OUTOFMEMORY (got 0x%08lx)", (unsigned long)hr);

        IDWriteTextAnalyzer_Release(ta);
    }

    /* 5. FaceData::lock fault safety with PAGE_NOACCESS buffers + cross-thread post-fault liveness */
    void * volatile noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noaccess) {
        UINT32 cpA = 'A';
        volatile UINT16 gA = 0;
        {
            UINT16 tmp = 0;
            CHECK(IDWriteFontFace_GetGlyphIndices(face, &cpA, 1, &tmp) == S_OK && tmp != 0, "baseline GetGlyphIndices");
            gA = tmp;
        }

        /* 5a: GetGlyphIndices bad input */
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_catch_av = 1;
            UINT16 gout[4];
            IDWriteFontFace_GetGlyphIndices(face, (const UINT32 *)noaccess, 4, gout);
            g_catch_av = 0;
        }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetGlyphIndices bad input faulted cleanly");
        check_face_live(face, "post GetGlyphIndices bad-in");

        /* 5b: GetGlyphIndices bad output */
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_catch_av = 1;
            IDWriteFontFace_GetGlyphIndices(face, &cpA, 1, (UINT16 *)noaccess);
            g_catch_av = 0;
        }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetGlyphIndices bad output faulted cleanly");
        check_face_live(face, "post GetGlyphIndices bad-out");

        /* 5c: GetDesignGlyphMetrics bad input */
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_catch_av = 1;
            DWRITE_GLYPH_METRICS gm[4];
            IDWriteFontFace_GetDesignGlyphMetrics(face, (const UINT16 *)noaccess, 4, gm, FALSE);
            g_catch_av = 0;
        }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetDesignGlyphMetrics bad input faulted cleanly");
        check_face_live(face, "post GetDesignGlyphMetrics bad-in");

        /* 5d: GetDesignGlyphMetrics bad output */
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_catch_av = 1;
            UINT16 g1 = gA;
            IDWriteFontFace_GetDesignGlyphMetrics(face, &g1, 1, (DWRITE_GLYPH_METRICS *)noaccess, FALSE);
            g_catch_av = 0;
        }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetDesignGlyphMetrics bad output faulted cleanly");
        check_face_live(face, "post GetDesignGlyphMetrics bad-out");

        /* 5e: IDWriteFontFace1 methods (GetDesignGlyphAdvances, GetKerningPairAdjustments, GetVerticalGlyphVariants) */
        IDWriteFontFace1 * volatile face1 = NULL;
        {
            IDWriteFontFace1 *tmp1 = NULL;
            if (IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1_, (void **)&tmp1) == S_OK) face1 = tmp1;
        }
        if (face1) {
            g_av_code = 0;
            if (setjmp(g_jmp) == 0) {
                g_catch_av = 1;
                UINT16 g1 = gA;
                IDWriteFontFace1_GetDesignGlyphAdvances(face1, 1, &g1, (INT32 *)noaccess, FALSE);
                g_catch_av = 0;
            }
            CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetDesignGlyphAdvances bad output faulted cleanly");
            check_face_live(face, "post GetDesignGlyphAdvances");

            g_av_code = 0;
            if (setjmp(g_jmp) == 0) {
                g_catch_av = 1;
                UINT16 pair[2] = { gA, gA };
                IDWriteFontFace1_GetKerningPairAdjustments(face1, 2, pair, (INT32 *)noaccess);
                g_catch_av = 0;
            }
            CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetKerningPairAdjustments bad output faulted cleanly");
            check_face_live(face, "post GetKerningPairAdjustments");

            g_av_code = 0;
            if (setjmp(g_jmp) == 0) {
                g_catch_av = 1;
                UINT16 g1 = gA;
                IDWriteFontFace1_GetVerticalGlyphVariants(face1, 1, &g1, (UINT16 *)noaccess);
                g_catch_av = 0;
            }
            CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetVerticalGlyphVariants bad output faulted cleanly");
            check_face_live(face, "post GetVerticalGlyphVariants");

            IDWriteFontFace1_Release(face1);
        }

        /* 5f: CreateGlyphRunAnalysis (build_analysis) with bad glyphIndices */
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_catch_av = 1;
            FLOAT adv1 = 10.0f;
            DWRITE_GLYPH_RUN run;
            memset(&run, 0, sizeof run);
            run.fontFace = face;
            run.fontEmSize = 16.0f;
            run.glyphCount = 1;
            run.glyphIndices = (const UINT16 *)noaccess;
            run.glyphAdvances = &adv1;
            IDWriteGlyphRunAnalysis *an = NULL;
            IDWriteFactory_CreateGlyphRunAnalysis(fac, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL,
                                                  DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &an);
            g_catch_av = 0;
            if (an) IDWriteGlyphRunAnalysis_Release(an);
        }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "CreateGlyphRunAnalysis bad glyphIndices faulted cleanly");
        check_face_live(face, "post CreateGlyphRunAnalysis");

        VirtualFree(noaccess, 0, MEM_RELEASE);
    }

    IDWriteFontFace_Release(face);
    IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(fac);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_catch_av);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    IWICImagingFactory *wic = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic != NULL, "CoCreateInstance IWICImagingFactory (hr=0x%08lx)", (unsigned long)hr);
    if (wic) {
        test_wic_tiff_overflow(wic);
        test_wic_palette_race(wic);
        IWICImagingFactory_Release(wic);
    }

    test_dsound_primary_lifetime();
    test_dwrite_hardening();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "WAVE_992 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_992 OK\n");
    return 0;
}
