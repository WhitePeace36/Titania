/* Wave 1386: Win11 10.0.26100 GDI32 / GDI+ Conformance Burn-Down Regression Tests
 *  1. D3DKMTCreateDCFromMemory: Win11 rejects 31/32/33/35 (A2B10G10R10/A8B8G8R8/X8B8G8R8/A2R10G10B10)
 *     with STATUS_INVALID_PARAMETER (0xC000000D) without mutating hDc/hBitmap, and accepts 21/22.
 *  2. Substituted core font VDMX parity: Arial lfHeight=12, -34, 120 GetOutlineTextMetricsW fields.
 *  3. Times New Roman positive lfHeight (12/36/48/72/144) GdipCreateFontFromLogfontA -> GdipGetFontSize.
 *  4. Core font naming consistency across EnumFontFamiliesExA, GetOutlineTextMetricsA, and
 *     GetFontData('name') for Arial, Tahoma (Regular/Bold only), vertical @Arial, partial slices,
 *     and non-aliased installed fonts (Liberation Sans).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. D3DKMTCreateDCFromMemory Win11 format validation ---- */
typedef struct {
    void *pMemory;
    UINT Format, Width, Height, Pitch;
    HDC hDeviceDc;
    const void *pColorTable;
    HDC hDc;
    HBITMAP hBitmap;
} KMT_CREATE_DC;
typedef struct { HDC hDc; HBITMAP hBitmap; } KMT_DESTROY_DC;

static void test_d3dkmt_formats(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef LONG (WINAPI *kmt_create_t)(KMT_CREATE_DC *);
    typedef LONG (WINAPI *kmt_destroy_t)(const KMT_DESTROY_DC *);
    kmt_create_t pCreate = (kmt_create_t)(void *)GetProcAddress(gdi, "D3DKMTCreateDCFromMemory");
    kmt_destroy_t pDestroy = (kmt_destroy_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyDCFromMemory");
    CHECK(pCreate && pDestroy, "D3DKMTCreateDCFromMemory / DestroyDCFromMemory exports");
    if (!pCreate || !pDestroy) return;

    HDC hdc = CreateCompatibleDC(NULL);
    UINT32 pixels[16 * 16];
    memset(pixels, 0, sizeof(pixels));
    const UINT bad_fmts[4] = { 31, 32, 33, 35 };
    for (int i = 0; i < 4; i++) {
        KMT_CREATE_DC d;
        memset(&d, 0, sizeof(d));
        d.pMemory = pixels;
        d.Format = bad_fmts[i];
        d.Width = 9;
        d.Height = 7;
        d.Pitch = 48;
        d.hDeviceDc = hdc;
        d.hDc = (HDC)(UINT_PTR)0x010baade;
        d.hBitmap = (HBITMAP)(UINT_PTR)0x020baade;
        LONG st = pCreate(&d);
        CHECK((DWORD)st == 0xC000000Du, "fmt=%u status=%#lx expected 0xC000000D", bad_fmts[i], (unsigned long)st);
        CHECK(d.hDc == (HDC)(UINT_PTR)0x010baade && d.hBitmap == (HBITMAP)(UINT_PTR)0x020baade,
              "fmt=%u mutated out handles on failure", bad_fmts[i]);
    }
    const UINT ok_fmts[2] = { 21, 22 };
    for (int i = 0; i < 2; i++) {
        KMT_CREATE_DC d;
        memset(&d, 0, sizeof(d));
        d.pMemory = pixels;
        d.Format = ok_fmts[i];
        d.Width = 9;
        d.Height = 7;
        d.Pitch = 48;
        d.hDeviceDc = hdc;
        LONG st = pCreate(&d);
        CHECK(st == 0 && d.hDc && d.hBitmap, "fmt=%u expected success st=%#lx", ok_fmts[i], (unsigned long)st);
        if (st == 0 && d.hDc && d.hBitmap) {
            DIBSECTION ds;
            memset(&ds, 0xCC, sizeof(ds));
            int n = GetObjectA(d.hBitmap, sizeof(ds), &ds);
            CHECK(n == (int)sizeof(ds) && ds.dsBmih.biCompression == BI_RGB && ds.dsBmih.biSizeImage == 0,
                  "fmt=%u DIBSECTION n=%d comp=%lu img=%lu", ok_fmts[i], n,
                  (unsigned long)ds.dsBmih.biCompression, (unsigned long)ds.dsBmih.biSizeImage);
            KMT_DESTROY_DC dd = { d.hDc, d.hBitmap };
            CHECK(pDestroy(&dd) == 0, "fmt=%u destroy failed", ok_fmts[i]);
        }
    }
    DeleteDC(hdc);
}

/* ---- 2. Arial VDMX metrics parity (gdi32:font:1819-1838) ---- */
static void test_arial_vdmx_metrics(void)
{
    static const struct {
        LONG height;
        LONG tmDescent;
        INT otmAscent, otmDescent;
        UINT otmLineGap, otmsCapEmHeight, otmsXHeight;
    } cases[] = {
        { 12,  3, 7,  -2,  1, 5,  2 },
        { -34, 7, 25, -7,  5, 17, 9 },
        { 120, 23, 79, -23, 16, 54, 27 },
    };
    HDC hdc = GetDC(NULL);
    for (int i = 0; i < 3; i++) {
        LOGFONTA lf;
        memset(&lf, 0, sizeof(lf));
        strcpy(lf.lfFaceName, "Arial");
        lf.lfHeight = cases[i].height;
        HFONT hf = CreateFontIndirectA(&lf);
        CHECK(hf != NULL, "CreateFontIndirectA(Arial, %ld)", (long)cases[i].height);
        if (!hf) continue;
        HFONT old = (HFONT)SelectObject(hdc, hf);
        OUTLINETEXTMETRICW otm;
        memset(&otm, 0, sizeof(otm));
        UINT ret = GetOutlineTextMetricsW(hdc, sizeof(otm), &otm);
        CHECK(ret == sizeof(otm), "GetOutlineTextMetricsW h=%ld ret=%u", (long)cases[i].height, ret);
        CHECK(otm.otmTextMetrics.tmDescent == cases[i].tmDescent,
              "Arial h=%ld tmDescent=%ld expected %ld", (long)cases[i].height,
              (long)otm.otmTextMetrics.tmDescent, (long)cases[i].tmDescent);
        CHECK(otm.otmAscent == cases[i].otmAscent && otm.otmDescent == cases[i].otmDescent,
              "Arial h=%ld otmAscent=%d/%d otmDescent=%d/%d", (long)cases[i].height,
              otm.otmAscent, cases[i].otmAscent, otm.otmDescent, cases[i].otmDescent);
        CHECK(otm.otmLineGap == cases[i].otmLineGap,
              "Arial h=%ld otmLineGap=%u expected %u", (long)cases[i].height,
              otm.otmLineGap, cases[i].otmLineGap);
        CHECK(otm.otmsCapEmHeight == cases[i].otmsCapEmHeight && otm.otmsXHeight == cases[i].otmsXHeight,
              "Arial h=%ld cap=%u/%u xh=%u/%u", (long)cases[i].height,
              otm.otmsCapEmHeight, cases[i].otmsCapEmHeight, otm.otmsXHeight, cases[i].otmsXHeight);
        SelectObject(hdc, old);
        DeleteObject(hf);
    }
    ReleaseDC(NULL, hdc);
}

/* ---- 3. Times New Roman positive lfHeight in GDI+ (gdiplus:font:449) ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_STARTUP_IN;
static void test_times_gdip_logfont_sizes(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!gp) return;
    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GP_STARTUP_IN *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *from_lf_t)(HDC, const LOGFONTA *, void **);
    typedef int (WINAPI *get_sz_t)(void *, float *);
    typedef int (WINAPI *del_font_t)(void *);
    startup_t pStartup = (startup_t)(void *)GetProcAddress(gp, "GdiplusStartup");
    shutdown_t pShutdown = (shutdown_t)(void *)GetProcAddress(gp, "GdiplusShutdown");
    from_lf_t pFromLf = (from_lf_t)(void *)GetProcAddress(gp, "GdipCreateFontFromLogfontA");
    get_sz_t pGetSz = (get_sz_t)(void *)GetProcAddress(gp, "GdipGetFontSize");
    del_font_t pDel = (del_font_t)(void *)GetProcAddress(gp, "GdipDeleteFont");
    CHECK(pStartup && pShutdown && pFromLf && pGetSz && pDel, "GDI+ font exports");
    if (!pStartup || !pShutdown || !pFromLf || !pGetSz || !pDel) { FreeLibrary(gp); return; }

    ULONG_PTR tok = 0;
    GP_STARTUP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &in, NULL) == 0, "GdiplusStartup");
    HDC hdc = GetDC(NULL);
    static const struct { LONG in_h; float expect; } sizes[] = {
        { 12, 9.0f }, { 36, 32.0f }, { 48, 42.0f }, { 72, 63.0f }, { 144, 127.0f }
    };
    for (int i = 0; i < 5; i++) {
        LOGFONTA lf;
        memset(&lf, 0, sizeof(lf));
        strcpy(lf.lfFaceName, "Times New Roman");
        lf.lfHeight = sizes[i].in_h;
        void *font = NULL;
        float sz = -1.0f;
        int st1 = pFromLf(hdc, &lf, &font);
        int st2 = font ? pGetSz(font, &sz) : -1;
        CHECK(st1 == 0 && st2 == 0 && fabsf(sz - sizes[i].expect) < 0.01f,
              "Times New Roman h=%ld st=(%d,%d) got=%.3f expected=%.3f",
              (long)sizes[i].in_h, st1, st2, sz, sizes[i].expect);
        if (font) pDel(font);
    }
    ReleaseDC(NULL, hdc);
    pShutdown(tok);
    FreeLibrary(gp);
}

/* ---- 4. Core font naming consistency (EnumFontFamiliesExA == OTM == GetFontData('name')) ---- */
static WORD rd16be(const BYTE *p) { return (WORD)(((WORD)p[0] << 8) | p[1]); }

static int read_sfnt_name_ascii(HDC hdc, WORD want_id, char *out, size_t out_cap)
{
    const DWORD tag = 0x656d616e; /* 'name' */
    DWORD sz = GetFontData(hdc, tag, 0, NULL, 0);
    if (sz == GDI_ERROR || sz < 6) return 0;
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) return 0;
    DWORD got = GetFontData(hdc, tag, 0, buf, sz);
    if (got != sz) { free(buf); return 0; }
    WORD cnt = rd16be(buf + 2), soff = rd16be(buf + 4);
    int found = 0;
    for (int pass = 0; pass < 2 && !found; pass++) {
        for (WORD i = 0; i < cnt && 6u + (size_t)(i + 1) * 12u <= sz; i++) {
            const BYTE *r = buf + 6 + (size_t)i * 12;
            WORD plat = rd16be(r), enc = rd16be(r + 2), lang = rd16be(r + 4), nid = rd16be(r + 6);
            WORD rlen = rd16be(r + 8), roff = rd16be(r + 10);
            if (nid != want_id || plat != 3 || (enc != 1 && enc != 10)) continue;
            if (pass == 0 && lang != 0x0409) continue;
            if ((size_t)soff + roff + rlen > sz) continue;
            size_t nch = rlen / 2;
            if (nch >= out_cap) nch = out_cap - 1;
            for (size_t k = 0; k < nch; k++) out[k] = (char)buf[soff + roff + k * 2 + 1];
            out[nch] = '\0';
            found = 1;
            break;
        }
    }
    free(buf);
    return found;
}

typedef struct {
    ENUMLOGFONTEXA items[32];
    int count;
} enum_ctx_t;

static int CALLBACK enum_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)tm; (void)type;
    enum_ctx_t *c = (enum_ctx_t *)lp;
    const ENUMLOGFONTEXA *elf = (const ENUMLOGFONTEXA *)lf;
    for (int i = 0; i < c->count; i++) {
        if (!strcmp((const char *)c->items[i].elfFullName, (const char *)elf->elfFullName) &&
            !strcmp((const char *)c->items[i].elfStyle, (const char *)elf->elfStyle))
            return 1;
    }
    if (c->count < 32) c->items[c->count++] = *elf;
    return 1;
}

static void check_family_consistency(const char *family, int expect_no_italic)
{
    HDC hdc = CreateCompatibleDC(NULL);
    LOGFONTA lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfCharSet = DEFAULT_CHARSET;
    strcpy(lf.lfFaceName, family);
    enum_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    EnumFontFamiliesExA(hdc, &lf, enum_cb, (LPARAM)&ctx, 0);
    CHECK(ctx.count >= 2, "%s: EnumFontFamiliesExA returned %d distinct styles", family, ctx.count);

    for (int i = 0; i < ctx.count; i++) {
        const char *fam = (const char *)ctx.items[i].elfLogFont.lfFaceName;
        const char *face = (const char *)ctx.items[i].elfFullName;
        const char *style = (const char *)ctx.items[i].elfStyle;
        if (expect_no_italic) {
            CHECK(strstr(style, "Italic") == NULL && strstr(face, "Italic") == NULL,
                  "%s: unexpected italic face=%s style=%s", family, face, style);
        }
        LOGFONTA clf;
        memset(&clf, 0, sizeof(clf));
        clf.lfHeight = 16;
        clf.lfWeight = FW_DONTCARE;
        clf.lfCharSet = DEFAULT_CHARSET;
        strcpy(clf.lfFaceName, face);
        HFONT hf = CreateFontIndirectA(&clf);
        CHECK(hf != NULL, "%s/%s: CreateFontIndirectA", family, face);
        if (!hf) continue;
        HFONT old = (HFONT)SelectObject(hdc, hf);

        DWORD osz = GetOutlineTextMetricsA(hdc, 0, NULL);
        OUTLINETEXTMETRICA *otm = osz ? (OUTLINETEXTMETRICA *)calloc(1, osz) : NULL;
        CHECK(otm && GetOutlineTextMetricsA(hdc, osz, otm) != 0, "%s/%s: GetOutlineTextMetricsA", family, face);

        char nfam[128] = "", nface[128] = "", nstyle[128] = "", nuid[256] = "";
        CHECK(read_sfnt_name_ascii(hdc, 1, nfam, sizeof(nfam)), "%s/%s: name ID 1", family, face);
        CHECK(read_sfnt_name_ascii(hdc, 4, nface, sizeof(nface)), "%s/%s: name ID 4", family, face);
        CHECK(read_sfnt_name_ascii(hdc, 2, nstyle, sizeof(nstyle)), "%s/%s: name ID 2", family, face);
        CHECK(read_sfnt_name_ascii(hdc, 3, nuid, sizeof(nuid)), "%s/%s: name ID 3", family, face);

        CHECK(!strcmp(fam, nfam), "%s: enum fam '%s' != name1 '%s'", face, fam, nfam);
        CHECK(!strcmp(face, nface), "%s: enum face '%s' != name4 '%s'", face, face, nface);
        CHECK(!strcmp(style, nstyle), "%s: enum style '%s' != name2 '%s'", face, style, nstyle);
        if (otm) {
            const char *ofam = (const char *)otm + (UINT_PTR)otm->otmpFamilyName;
            const char *oface = (const char *)otm + (UINT_PTR)otm->otmpFaceName;
            const char *ostyle = (const char *)otm + (UINT_PTR)otm->otmpStyleName;
            const char *ofull = (const char *)otm + (UINT_PTR)otm->otmpFullName;
            CHECK(!strcmp(fam, ofam), "%s: enum fam '%s' != otmpFamilyName '%s'", face, fam, ofam);
            CHECK(!strcmp(face, oface), "%s: enum face '%s' != otmpFaceName '%s'", face, face, oface);
            CHECK(!strcmp(style, ostyle), "%s: enum style '%s' != otmpStyleName '%s'", face, style, ostyle);
            CHECK(!strcmp(ofull, nuid), "%s: otmpFullName '%s' != name3 '%s'", face, ofull, nuid);
        }
        /* Partial GetFontData('name') slice and end-of-table boundary */
        DWORD full_sz = GetFontData(hdc, 0x656d616e, 0, NULL, 0);
        BYTE head6[6] = { 0 }, slice4[4] = { 0 };
        CHECK(GetFontData(hdc, 0x656d616e, 0, head6, 6) == 6, "%s: name slice 0..6", face);
        CHECK(GetFontData(hdc, 0x656d616e, 2, slice4, 4) == 4 && memcmp(head6 + 2, slice4, 4) == 0,
              "%s: name slice 2..6 matches", face);
        CHECK(GetFontData(hdc, 0x656d616e, full_sz, slice4, 4) == GDI_ERROR, "%s: name offset==size -> GDI_ERROR", face);

        free(otm);
        SelectObject(hdc, old);
        DeleteObject(hf);
    }
    DeleteDC(hdc);
}

static void test_vertical_and_native_names(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    /* @Arial: OTM prepends '@', SFNT 'name' ID 1 stays 'Arial' */
    LOGFONTA lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = 16;
    strcpy(lf.lfFaceName, "@Arial");
    HFONT hf = CreateFontIndirectA(&lf);
    CHECK(hf != NULL, "CreateFontIndirectA(@Arial)");
    if (hf) {
        HFONT old = (HFONT)SelectObject(hdc, hf);
        DWORD osz = GetOutlineTextMetricsA(hdc, 0, NULL);
        OUTLINETEXTMETRICA *otm = osz ? (OUTLINETEXTMETRICA *)calloc(1, osz) : NULL;
        if (otm && GetOutlineTextMetricsA(hdc, osz, otm)) {
            const char *ofam = (const char *)otm + (UINT_PTR)otm->otmpFamilyName;
            const char *oface = (const char *)otm + (UINT_PTR)otm->otmpFaceName;
            CHECK(!strcmp(ofam, "@Arial") && !strcmp(oface, "@Arial"),
                  "@Arial OTM got fam='%s' face='%s'", ofam, oface);
        } else {
            CHECK(0, "@Arial GetOutlineTextMetricsA failed");
        }
        char nfam[64] = "";
        CHECK(read_sfnt_name_ascii(hdc, 1, nfam, sizeof(nfam)) && !strcmp(nfam, "Arial"),
              "@Arial SFNT name1 got '%s'", nfam);
        free(otm);
        SelectObject(hdc, old);
        DeleteObject(hf);
    }
    /* Liberation Sans (genuinely installed, non-aliased) must NOT be rewritten to Arial */
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = 16;
    strcpy(lf.lfFaceName, "Liberation Sans");
    hf = CreateFontIndirectA(&lf);
    if (hf) {
        HFONT old = (HFONT)SelectObject(hdc, hf);
        char nfam[64] = "";
        if (read_sfnt_name_ascii(hdc, 1, nfam, sizeof(nfam))) {
            CHECK(!strcmp(nfam, "Liberation Sans"),
                  "Liberation Sans name1 unexpectedly rewritten to '%s'", nfam);
        }
        SelectObject(hdc, old);
        DeleteObject(hf);
    }
    /* Style-suffixed substituted core fonts must keep their own family (not fall back to Noto Sans) */
    {
        LOGFONTA lf;
        memset(&lf, 0, sizeof(lf));
        lf.lfHeight = -20;
        strcpy(lf.lfFaceName, "Courier New Bold");
        HFONT hf_cb = CreateFontIndirectA(&lf);
        CHECK(hf_cb != NULL, "CreateFontIndirectA(Courier New Bold)");
        if (hf_cb) {
            HFONT old = (HFONT)SelectObject(hdc, hf_cb);
            TEXTMETRICA tm;
            memset(&tm, 0, sizeof(tm));
            CHECK(GetTextMetricsA(hdc, &tm) && !(tm.tmPitchAndFamily & TMPF_FIXED_PITCH),
                  "Courier New Bold must remain fixed-pitch (tmPitchAndFamily=%#x)", tm.tmPitchAndFamily);
            INT w_i = 0, w_W = 0;
            CHECK(GetCharWidth32A(hdc, 'i', 'i', &w_i) && GetCharWidth32A(hdc, 'W', 'W', &w_W) && w_i == w_W,
                  "Courier New Bold fixed widths i=%d W=%d", w_i, w_W);
            char nface[64] = "";
            CHECK(read_sfnt_name_ascii(hdc, 4, nface, sizeof(nface)) && !strcmp(nface, "Courier New Bold"),
                  "Courier New Bold name4 got '%s'", nface);
            SelectObject(hdc, old);
            DeleteObject(hf_cb);
        }

        /* Times New Roman Bold (lfWeight=0) matches Times New Roman + FW_BOLD */
        memset(&lf, 0, sizeof(lf));
        lf.lfHeight = -20;
        strcpy(lf.lfFaceName, "Times New Roman Bold");
        HFONT hf_tb1 = CreateFontIndirectA(&lf);
        memset(&lf, 0, sizeof(lf));
        lf.lfHeight = -20;
        lf.lfWeight = FW_BOLD;
        strcpy(lf.lfFaceName, "Times New Roman");
        HFONT hf_tb2 = CreateFontIndirectA(&lf);
        CHECK(hf_tb1 && hf_tb2, "CreateFontIndirectA(Times New Roman Bold)");
        if (hf_tb1 && hf_tb2) {
            TEXTMETRICA tm1 = { 0 }, tm2 = { 0 };
            INT w1[26] = { 0 }, w2[26] = { 0 };
            HFONT old = (HFONT)SelectObject(hdc, hf_tb1);
            GetTextMetricsA(hdc, &tm1);
            GetCharWidth32A(hdc, 'A', 'Z', w1);
            SelectObject(hdc, hf_tb2);
            GetTextMetricsA(hdc, &tm2);
            GetCharWidth32A(hdc, 'A', 'Z', w2);
            SelectObject(hdc, old);
            CHECK(tm1.tmHeight == tm2.tmHeight && tm1.tmAscent == tm2.tmAscent &&
                  tm1.tmDescent == tm2.tmDescent && tm1.tmAveCharWidth == tm2.tmAveCharWidth &&
                  memcmp(w1, w2, sizeof(w1)) == 0,
                  "Times New Roman Bold metrics/widths match Times New Roman + FW_BOLD");
        }
        if (hf_tb1) DeleteObject(hf_tb1);
        if (hf_tb2) DeleteObject(hf_tb2);
    }
    DeleteDC(hdc);
}

int main(void)
{
    test_d3dkmt_formats();
    test_arial_vdmx_metrics();
    test_times_gdip_logfont_sizes();
    check_family_consistency("Arial", 0);
    check_family_consistency("Tahoma", 1);
    test_vertical_and_native_names();
    printf("wave_1386_conf_gdi_dwrite: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1386_CONF_GDI_DWRITE OK\n");
    return g_fail ? 1 : 0;
}
