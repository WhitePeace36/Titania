/*
 * Pass-2 Wave R5 Win11 26100 parity regression tests (#6467):
 *   1. gdi_ext (src/gdi_ext.cpp): CreateColorSpaceW/A lcsIntent validation (0/1/2/4/8)
 *      & LastError clear on success, DeleteColorSpace LastError clear, MirrorRgn(NULL, rgn) == TRUE.
 *   2. gdi_font_emf_ext (src/gdi_font_emf_ext.cpp): AnyLinkedFonts() == TRUE (Win11 system links).
 *   3. msls31 (src/msls31.cpp): LSTFLOW 0..7 encoding & ascent +v = -y in LsPointXYFromPointUV
 *      and LsPointUV2FromPointUV1, LsDestroyContext(NULL) == 0.
 *   4. t2embed (src/t2embed.cpp): TTDeleteEmbeddedFont/TTGetNewFontName invalid handle == 8,
 *      TTLoadEmbeddedFont EOT parser & error codes (263/258/259) + real EOT round-trip.
 *   5. metafile (src/metafile.cpp): SetMetaFileBitsEx header-before-EOF / odd-tail / META_EOF
 *      checks, SetEnhMetaFileBits iType/nBytes LastError parity, EnumEnhMetaFile inverted frame
 *      (GLE=13) & non-positive szlDevice/szlMillimeters (GLE=1).
 *   6. wic_proxy (src/wic_proxy.cpp): windowscodecsext!DllGetClassObject rejects
 *      CLSID_WICImagingFactory / CLSID_WICImagingFactory2 with CLASS_E_CLASSNOTAVAILABLE
 *      while windowscodecs.dll serves them and WICCreateColorTransform_Proxy succeeds.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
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

#define GLE_SENTINEL 0x55AA1234UL

static void wr16_le(BYTE *p, uint16_t v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
}

static void wr32_le(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
    p[2] = (BYTE)((v >> 16) & 0xFFu);
    p[3] = (BYTE)((v >> 24) & 0xFFu);
}

/* ================================================================== 1. gdi_ext */

static void test_gdi_ext(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32 loaded");
    typedef BOOL (WINAPI *mirror_rgn_t)(HWND, HRGN);
    mirror_rgn_t pMirrorRgn = (mirror_rgn_t)(void *)GetProcAddress(gdi, "MirrorRgn");
    CHECK(pMirrorRgn != NULL, "MirrorRgn export");

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");

    /* Invalid lcsIntent values must be rejected by both W and A */
    static const DWORD bad_intents[] = { 3u, 5u, 6u, 7u, 9u, 10u, 15u, 16u, 0xFFFFFFFFu };
    for (size_t i = 0; i < sizeof(bad_intents) / sizeof(bad_intents[0]); i++) {
        LOGCOLORSPACEW lcsW;
        memset(&lcsW, 0, sizeof(lcsW));
        lcsW.lcsSignature = 0x50534F43u;
        lcsW.lcsVersion = 0x400;
        lcsW.lcsSize = sizeof(lcsW);
        lcsW.lcsCSType = 0x73524742u;
        lcsW.lcsIntent = bad_intents[i];
        SetLastError(GLE_SENTINEL);
        HCOLORSPACE h = CreateColorSpaceW(&lcsW);
        CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateColorSpaceW(intent=%lu) -> h=%p gle=%lu",
              (unsigned long)bad_intents[i], (void *)h, (unsigned long)GetLastError());

        LOGCOLORSPACEA lcsA;
        memset(&lcsA, 0, sizeof(lcsA));
        lcsA.lcsSignature = 0x50534F43u;
        lcsA.lcsVersion = 0x400;
        lcsA.lcsSize = sizeof(lcsA);
        lcsA.lcsCSType = 0x73524742u;
        lcsA.lcsIntent = bad_intents[i];
        SetLastError(GLE_SENTINEL);
        h = CreateColorSpaceA(&lcsA);
        CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateColorSpaceA(intent=%lu) -> h=%p gle=%lu",
              (unsigned long)bad_intents[i], (void *)h, (unsigned long)GetLastError());
    }

    /* Valid intents (0, 1, 2, 4, 8): full lifecycle + LastError cleared to 0 */
    static const DWORD ok_intents[] = { 0u, 1u, 2u, 4u, 8u };
    for (size_t i = 0; i < sizeof(ok_intents) / sizeof(ok_intents[0]); i++) {
        LOGCOLORSPACEW lcsW;
        memset(&lcsW, 0, sizeof(lcsW));
        lcsW.lcsSignature = 0x50534F43u;
        lcsW.lcsVersion = 0x400;
        lcsW.lcsSize = sizeof(lcsW);
        lcsW.lcsCSType = 0x73524742u;
        lcsW.lcsIntent = ok_intents[i];
        lstrcpyW(lcsW.lcsFilename, L"sRGB.icm");

        SetLastError(GLE_SENTINEL);
        HCOLORSPACE hcs = CreateColorSpaceW(&lcsW);
        DWORD gle_create = GetLastError();
        CHECK(hcs != NULL && gle_create == 0,
              "CreateColorSpaceW(intent=%lu) h=%p gle=%lu",
              (unsigned long)ok_intents[i], (void *)hcs, (unsigned long)gle_create);
        if (hcs) {
            LOGCOLORSPACEW gotW;
            LOGCOLORSPACEA gotA;
            memset(&gotW, 0, sizeof(gotW));
            memset(&gotA, 0, sizeof(gotA));
            CHECK(GetLogColorSpaceW(hcs, &gotW, sizeof(gotW)) && gotW.lcsIntent == ok_intents[i],
                  "GetLogColorSpaceW roundtrip intent=%lu", (unsigned long)ok_intents[i]);
            CHECK(GetLogColorSpaceA(hcs, &gotA, sizeof(gotA)) && gotA.lcsIntent == ok_intents[i],
                  "GetLogColorSpaceA roundtrip intent=%lu", (unsigned long)ok_intents[i]);
            HCOLORSPACE prev = SetColorSpace(hdc, hcs);
            CHECK(prev != NULL && GetColorSpace(hdc) == hcs, "Set/GetColorSpace");
            if (prev) SetColorSpace(hdc, prev);
            SetLastError(GLE_SENTINEL);
            BOOL del = DeleteColorSpace(hcs);
            DWORD gle_del = GetLastError();
            CHECK(del && gle_del == 0, "DeleteColorSpace ok gle=%lu", (unsigned long)gle_del);
            CHECK(!DeleteColorSpace(hcs), "DeleteColorSpace double-free rejected");
        }
    }

    /* CreateColorSpaceA valid intent round-trip + unaligned guest pointer check */
    {
        BYTE raw_a[sizeof(LOGCOLORSPACEA) + 4];
        LOGCOLORSPACEA lcsA;
        memset(&lcsA, 0, sizeof(lcsA));
        lcsA.lcsSignature = 0x50534F43u;
        lcsA.lcsVersion = 0x400;
        lcsA.lcsSize = sizeof(lcsA);
        lcsA.lcsCSType = 0x73524742u;
        lcsA.lcsIntent = LCS_GM_GRAPHICS;
        memcpy(raw_a + 1, &lcsA, sizeof(lcsA));
        SetLastError(GLE_SENTINEL);
        HCOLORSPACE hcs = CreateColorSpaceA((LPLOGCOLORSPACEA)(void *)(raw_a + 1));
        CHECK(hcs != NULL && GetLastError() == 0, "CreateColorSpaceA valid unaligned");
        if (hcs) CHECK(DeleteColorSpace(hcs), "DeleteColorSpace(A)");

        BYTE raw_w[sizeof(LOGCOLORSPACEW) + 4];
        LOGCOLORSPACEW lcsW;
        memset(&lcsW, 0, sizeof(lcsW));
        lcsW.lcsSignature = 0x50534F43u;
        lcsW.lcsVersion = 0x400;
        lcsW.lcsSize = sizeof(lcsW);
        lcsW.lcsCSType = 0x73524742u;
        lcsW.lcsIntent = LCS_GM_IMAGES;
        memcpy(raw_w + 1, &lcsW, sizeof(lcsW));
        SetLastError(GLE_SENTINEL);
        hcs = CreateColorSpaceW((LPLOGCOLORSPACEW)(void *)(raw_w + 1));
        CHECK(hcs != NULL && GetLastError() == 0, "CreateColorSpaceW valid unaligned");
        if (hcs) CHECK(DeleteColorSpace(hcs), "DeleteColorSpace(W unaligned)");
    }

    /* MirrorRgn: NULL hwnd + valid HRGN -> TRUE (no-op); invalid HRGN or bogus hwnd -> FALSE */
    if (pMirrorRgn) {
        HRGN rgn = CreateRectRgn(2, 5, 12, 15);
        CHECK(rgn != NULL, "CreateRectRgn");
        CHECK(pMirrorRgn(NULL, rgn) == TRUE, "MirrorRgn(NULL, valid_rgn) == TRUE");
        RECT rc = { 0, 0, 0, 0 };
        CHECK(GetRgnBox(rgn, &rc) == SIMPLEREGION &&
              rc.left == 2 && rc.top == 5 && rc.right == 12 && rc.bottom == 15,
              "MirrorRgn(NULL, rgn) leaves region unchanged");
        CHECK(pMirrorRgn(NULL, NULL) == FALSE, "MirrorRgn(NULL, NULL) == FALSE");
        CHECK(pMirrorRgn((HWND)(uintptr_t)0xDEADBEEFu, rgn) == FALSE, "MirrorRgn(bogus_hwnd, rgn) == FALSE");

        /* End-to-end MirrorRgn on a real window flips x across window width */
        HWND hw = CreateWindowExA(0, "STATIC", "mr", WS_POPUP, 0, 0, 100, 40, NULL, NULL, NULL, NULL);
        if (hw) {
            RECT wr = { 0, 0, 0, 0 };
            GetWindowRect(hw, &wr);
            LONG w = wr.right - wr.left;
            CHECK(pMirrorRgn(hw, rgn) == TRUE, "MirrorRgn(real_hwnd, rgn) == TRUE");
            CHECK(GetRgnBox(rgn, &rc) == SIMPLEREGION &&
                  rc.left == w - 12 && rc.right == w - 2 && rc.top == 5 && rc.bottom == 15,
                  "MirrorRgn flipped rect got (%ld,%ld,%ld,%ld) w=%ld",
                  (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom, (long)w);
            CHECK(pMirrorRgn(hw, NULL) == FALSE, "MirrorRgn(real_hwnd, NULL) == FALSE");
            DestroyWindow(hw);
        }
        DeleteObject(rgn);
    }

    if (hdc) DeleteDC(hdc);
}

/* ================================================================== 2. gdi_font_emf_ext */

static void test_any_linked_fonts(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *any_t)(void);
    typedef ULONG (WINAPI *ts_t)(void);
    any_t pAny = (any_t)(void *)GetProcAddress(gdi, "AnyLinkedFonts");
    ts_t pTs = (ts_t)(void *)GetProcAddress(gdi, "GetEUDCTimeStamp");
    CHECK(pAny != NULL, "AnyLinkedFonts export");
    if (pAny) CHECK(pAny() == TRUE, "AnyLinkedFonts() == TRUE (Win11 system font links)");
    if (pTs) CHECK(pTs() >= 1, "GetEUDCTimeStamp() >= 1");
}

/* ================================================================== 3. msls31 */

typedef struct { LONG u, v; } R5PointUV;

static void test_msls31(void)
{
    HMODULE h = LoadLibraryA("msls31.dll");
    CHECK(h != NULL, "LoadLibrary(msls31.dll)");
    if (!h) return;

    typedef LONG (WINAPI *xy_fn)(const POINT *, DWORD, const R5PointUV *, POINT *);
    typedef LONG (WINAPI *uv_fn)(DWORD, const R5PointUV *, const R5PointUV *, DWORD, R5PointUV *);
    typedef LONG (WINAPI *create_fn)(const void *, void **);
    typedef LONG (WINAPI *destroy_fn)(void *);

    xy_fn fXY = (xy_fn)(void *)GetProcAddress(h, "LsPointXYFromPointUV");
    uv_fn fUV = (uv_fn)(void *)GetProcAddress(h, "LsPointUV2FromPointUV1");
    create_fn fCreate = (create_fn)(void *)GetProcAddress(h, "LsCreateContext");
    destroy_fn fDestroy = (destroy_fn)(void *)GetProcAddress(h, "LsDestroyContext");
    CHECK(fXY && fUV && fCreate && fDestroy, "msls31 exports");
    if (!fXY || !fUV || !fCreate || !fDestroy) { FreeLibrary(h); return; }

    /* Verify all 8 Win11 LSTFLOW orientations (0=ES..7=NW) */
    POINT org = { 100, 200 };
    R5PointUV uv = { 30, 10 };
    static const struct { DWORD tf; LONG ex, ey; } kExpected[8] = {
        { 0 /* ES */, 130, 190 },
        { 1 /* EN */, 130, 210 },
        { 2 /* SE */,  90, 230 },
        { 3 /* SW */, 110, 230 },
        { 4 /* WS */,  70, 190 },
        { 5 /* WN */,  70, 210 },
        { 6 /* NE */,  90, 170 },
        { 7 /* NW */, 110, 170 },
    };
    for (int i = 0; i < 8; i++) {
        POINT out = { 0, 0 };
        LONG r = fXY(&org, kExpected[i].tf, &uv, &out);
        CHECK(r == 0 && out.x == kExpected[i].ex && out.y == kExpected[i].ey,
              "LsPointXYFromPointUV tf=%lu got (%ld,%ld) want (%ld,%ld)",
              (unsigned long)kExpected[i].tf, (long)out.x, (long)out.y,
              (long)kExpected[i].ex, (long)kExpected[i].ey);
    }

    /* Exact Win11 p8r5 probe: ES(0) -> SE(2) */
    R5PointUV uv0 = { 0, 0 }, uv2 = { 0, 0 };
    CHECK(fUV(0, &uv0, &uv, 2, &uv2) == 0 && uv2.u == -10 && uv2.v == -30,
          "LsPointUV2FromPointUV1 ES->SE got (%ld,%ld) want (-10,-30)",
          (long)uv2.u, (long)uv2.v);

    /* All 8x8 round-trips f1 -> f2 -> f1 must be exact identity */
    R5PointUV orig = { 17, -23 }, base = { 5, 9 };
    for (DWORD f1 = 0; f1 < 8; f1++) {
        for (DWORD f2 = 0; f2 < 8; f2++) {
            R5PointUV mid = { 0, 0 }, back = { 0, 0 };
            CHECK(fUV(f1, &base, &orig, f2, &mid) == 0, "UV2 f1=%lu->f2=%lu", (unsigned long)f1, (unsigned long)f2);
            CHECK(fUV(f2, &uv0, &mid, f1, &back) == 0 &&
                  back.u == orig.u - base.u && back.v == orig.v - base.v,
                  "UV2 roundtrip f1=%lu f2=%lu got (%ld,%ld)",
                  (unsigned long)f1, (unsigned long)f2, (long)back.u, (long)back.v);
        }
    }

    /* LsDestroyContext(NULL) == 0; valid create/destroy + double-destroy == -4; NULL create == -1 (no AV) */
    CHECK(fDestroy(NULL) == 0, "LsDestroyContext(NULL) == 0");
    void *ctx = (void *)(uintptr_t)0x1234;
    CHECK(fCreate(NULL, &ctx) == -1 && ctx == NULL, "LsCreateContext(NULL) safe -1");
    DWORD fake_lsci[16];
    memset(fake_lsci, 0, sizeof(fake_lsci));
    fake_lsci[0] = 3;
    CHECK(fCreate(fake_lsci, &ctx) == 0 && ctx != NULL, "LsCreateContext valid");
    if (ctx) {
        CHECK(fDestroy(ctx) == 0, "LsDestroyContext valid");
        CHECK(fDestroy(ctx) == -4, "LsDestroyContext double-free == -4");
    }

    FreeLibrary(h);
}

/* ================================================================== 4. t2embed */

typedef struct {
    const BYTE *buf;
    size_t len;
    size_t pos;
} R5ReadStream;

typedef struct {
    BYTE *buf;
    size_t len;
    size_t cap;
} R5WriteStream;

static ULONG __cdecl r5_read_cb(void *pv, void *dst, ULONG cb)
{
    R5ReadStream *s = (R5ReadStream *)pv;
    if (!s || !dst || s->pos >= s->len) return 0;
    size_t rem = s->len - s->pos;
    size_t take = cb < rem ? cb : rem;
    memcpy(dst, s->buf + s->pos, take);
    s->pos += take;
    return (ULONG)take;
}

static ULONG __cdecl r5_write_cb(void *pv, const void *src, ULONG cb)
{
    R5WriteStream *s = (R5WriteStream *)pv;
    if (s->len + cb > s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 65536;
        while (nc < s->len + cb) nc *= 2;
        BYTE *nb = (BYTE *)realloc(s->buf, nc);
        if (!nb) return 0;
        s->buf = nb;
        s->cap = nc;
    }
    memcpy(s->buf + s->len, src, cb);
    s->len += cb;
    return cb;
}

static const BYTE kMinimalEot[128] = {
    0x80,0x00,0x00,0x00, /* EOTSize = 128 */
    0x1C,0x00,0x00,0x00, /* FontDataSize = 28 */
    0x01,0x00,0x02,0x00, /* Version = 0x00020001 */
    0x00,0x00,0x00,0x00, /* Flags = 0 */
    0,0,0,0,0,0,0,0,0,0, /* PANOSE */
    0x01, 0x00,          /* Charset, Italic */
    0x90,0x01,0x00,0x00, /* Weight = 400 */
    0x00,0x00,           /* fsType = 0 */
    0x4C,0x50,           /* Magic = 0x504C */
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,0,0,0, 0,0,0,0,
    0,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0x00,0x00,           /* Padding1 */
    0x00,0x00, 0x00,0x00,/* FamilyNameSize=0, Pad2 */
    0x00,0x00, 0x00,0x00,/* StyleNameSize=0, Pad3 */
    0x00,0x00, 0x00,0x00,/* VersionNameSize=0, Pad4 */
    0x00,0x00, 0x00,0x00,/* FullNameSize=0, Pad5 */
    0x00,0x00,           /* RootStringSize=0 (offset 100) */
    /* Bogus 28-byte SFNT payload */
    0x00,0x01,0x00,0x00, 0x00,0x01,0x00,0x10, 0x00,0x00,0x00,0x00,
    'h','e','a','d', 0,0,0,0, 0,0,0,0x1C, 0,0,0,0
};

static void test_t2embed(void)
{
    HMODULE h = LoadLibraryA("t2embed.dll");
    CHECK(h != NULL, "LoadLibrary(t2embed.dll)");
    if (!h) return;

    typedef LONG (WINAPI *load_t)(HANDLE *, ULONG, ULONG *, ULONG, ULONG *, void *, void *, LPWSTR, LPSTR, void *);
    typedef LONG (WINAPI *del_t)(HANDLE, ULONG, ULONG *);
    typedef LONG (WINAPI *embed_t)(HDC, ULONG, ULONG, ULONG *, ULONG *, void *, void *, USHORT *, USHORT, USHORT, void *);
    typedef LONG (WINAPI *name_t)(HANDLE *, LPWSTR, LONG, LPSTR, LONG);

    load_t pLoad = (load_t)(void *)GetProcAddress(h, "TTLoadEmbeddedFont");
    del_t pDel = (del_t)(void *)GetProcAddress(h, "TTDeleteEmbeddedFont");
    embed_t pEmbed = (embed_t)(void *)GetProcAddress(h, "TTEmbedFont");
    name_t pName = (name_t)(void *)GetProcAddress(h, "TTGetNewFontName");
    CHECK(pLoad && pDel && pEmbed && pName, "t2embed exports");
    if (!pLoad || !pDel || !pEmbed || !pName) { FreeLibrary(h); return; }

    /* TTDeleteEmbeddedFont & TTGetNewFontName invalid handles -> 8 (E_FONTREFERENCEINVALID) */
    ULONG fstat = 99;
    CHECK(pDel(NULL, 0, &fstat) == 8, "TTDeleteEmbeddedFont(NULL) == 8");
    CHECK(pDel((HANDLE)(uintptr_t)0x12345678u, 0, &fstat) == 8, "TTDeleteEmbeddedFont(bogus) == 8");
    HANDLE badh = (HANDLE)(uintptr_t)0x12345678u;
    CHECK(pName(NULL, NULL, 0, NULL, 0) == 8, "TTGetNewFontName(NULL) == 8");
    CHECK(pName(&badh, NULL, 0, NULL, 0) == 8, "TTGetNewFontName(bogus) == 8");

    /* Truncated streams (< 12 bytes) -> 263 (E_READFROMSTREAMFAILED) */
    static const size_t trunc_lens[] = { 0, 5, 11 };
    for (size_t i = 0; i < sizeof(trunc_lens) / sizeof(trunc_lens[0]); i++) {
        R5ReadStream rs = { kMinimalEot, trunc_lens[i], 0 };
        HANDLE hf = NULL;
        ULONG priv = 0, st = 0;
        LONG r = pLoad(&hf, 0, &priv, 0, &st, (void *)r5_read_cb, &rs, L"R5Trunc", NULL, NULL);
        CHECK(r == 263 && hf == NULL, "TTLoadEmbeddedFont(len=%zu) got %ld want 263", trunc_lens[i], (long)r);
    }

    /* Corrupt EOT headers -> 258 (E_FONTDATAINVALID) */
    {
        BYTE b[128];
        HANDLE hf = NULL;
        ULONG priv = 0, st = 0;
        /* Short (< 82) */
        R5ReadStream rs = { kMinimalEot, 26, 0 };
        CHECK(pLoad(&hf, 0, &priv, 0, &st, (void *)r5_read_cb, &rs, L"R5", NULL, NULL) == 258, "EOT len=26 -> 258");
        /* Bad version */
        memcpy(b, kMinimalEot, sizeof(b));
        wr32_le(b + 8, 0x00028000u);
        rs.buf = b; rs.len = sizeof(b); rs.pos = 0;
        CHECK(pLoad(&hf, 0, &priv, 0, &st, (void *)r5_read_cb, &rs, L"R5", NULL, NULL) == 258, "EOT bad ver -> 258");
        /* Bad magic */
        memcpy(b, kMinimalEot, sizeof(b));
        wr16_le(b + 34, 0x1234u);
        rs.buf = b; rs.len = sizeof(b); rs.pos = 0;
        CHECK(pLoad(&hf, 0, &priv, 0, &st, (void *)r5_read_cb, &rs, L"R5", NULL, NULL) == 258, "EOT bad magic -> 258");
        /* Corrupt StyleNameSize overflowing header */
        memcpy(b, kMinimalEot, sizeof(b));
        wr16_le(b + 86, 2u);
        rs.buf = b; rs.len = sizeof(b); rs.pos = 0;
        CHECK(pLoad(&hf, 0, &priv, 0, &st, (void *)r5_read_cb, &rs, L"R5", NULL, NULL) == 258, "EOT bad str len -> 258");
    }

    /* Valid EOT header with un-loadable SFNT payload (+ trailing bytes) -> 259 (E_NAMECHANGEFAILED) */
    {
        BYTE b[160];
        memset(b, 0xAB, sizeof(b));
        memcpy(b, kMinimalEot, sizeof(kMinimalEot));
        R5ReadStream rs = { b, sizeof(b), 0 };
        HANDLE hf = NULL;
        ULONG priv = 0, st = 0;
        LONG r = pLoad(&hf, 0, &priv, 0, &st, (void *)r5_read_cb, &rs, L"R5Font", NULL, NULL);
        CHECK(r == 259 && hf == NULL, "Valid EOT hdr + bogus SFNT got %ld want 259", (long)r);
    }

    /* End-to-end EOT round-trip: embed real Arial SFNT, wrap in valid EOT v2.1, load, query name, delete */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        HFONT fnt = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        HGDIOBJ old = (hdc && fnt) ? SelectObject(hdc, fnt) : NULL;
        R5WriteStream ws = { NULL, 0, 0 };
        ULONG priv = 0, st = 0;
        LONG er = pEmbed(hdc, 0, 1, &priv, &st, (void *)r5_write_cb, &ws, NULL, 0, 0, NULL);
        CHECK(er == 0 && ws.len > 100, "TTEmbedFont(Arial) er=%ld len=%zu", (long)er, ws.len);
        /* End-to-end EOT round-trips: v1 (0x00010000, 96B hdr), v2.1 (0x00020001, 100B hdr), v2.2 (0x00020002, 120B hdr) */
        if (er == 0 && ws.len > 100) {
            static const struct { DWORD ver; size_t hdr_len; const WCHAR *name; } kEotVers[3] = {
                { 0x00010000u,  96, L"R5ArialV1" },
                { 0x00020001u, 100, L"R5ArialV21" },
                { 0x00020002u, 120, L"R5ArialV22" },
            };
            for (int v = 0; v < 3; v++) {
                size_t hl = kEotVers[v].hdr_len;
                size_t eot_total = hl + ws.len;
                BYTE *eot = (BYTE *)calloc(1, eot_total);
                CHECK(eot != NULL, "alloc EOT v%d", v);
                if (eot) {
                    memcpy(eot, kMinimalEot, hl < 100 ? hl : 100);
                    wr32_le(eot + 0, (uint32_t)eot_total);
                    wr32_le(eot + 4, (uint32_t)ws.len);
                    wr32_le(eot + 8, kEotVers[v].ver);
                    memcpy(eot + hl, ws.buf, ws.len);
                    R5ReadStream rs = { eot, eot_total, 0 };
                    HANDLE hf = NULL;
                    ULONG lpriv = 0, lst = 0;
                    LONG lr = pLoad(&hf, 1, &lpriv, 0, &lst, (void *)r5_read_cb, &rs, (LPWSTR)kEotVers[v].name, NULL, NULL);
                    CHECK(lr == 0 && hf != NULL, "TTLoadEmbeddedFont(EOT ver=0x%lx) lr=%ld hf=%p",
                          (unsigned long)kEotVers[v].ver, (long)lr, hf);
                    if (hf) {
                        WCHAR got_name[64] = { 0 };
                        CHECK(pName(&hf, got_name, 64, NULL, 0) == 0 && lstrcmpW(got_name, kEotVers[v].name) == 0,
                              "TTGetNewFontName roundtrip ver=0x%lx", (unsigned long)kEotVers[v].ver);
                        CHECK(pDel(hf, 0, &lst) == 0, "TTDeleteEmbeddedFont(valid) == 0");
                        CHECK(pDel(hf, 0, &lst) == 8, "TTDeleteEmbeddedFont(double-free) == 8");
                    }
                    free(eot);
                }
            }
        }
        free(ws.buf);
        if (old) SelectObject(hdc, old);
        if (fnt) DeleteObject(fnt);
        if (hdc) DeleteDC(hdc);
    }

    FreeLibrary(h);
}

/* ================================================================== 5. metafile */

static int CALLBACK r5_wmf_cb(HDC hdc, HANDLETABLE *ht, METARECORD *rec, int nobj, LPARAM lp)
{
    (void)hdc; (void)ht; (void)rec; (void)nobj;
    (*(int *)(uintptr_t)lp)++;
    return 1;
}

static int CALLBACK r5_emf_cb(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    (void)hdc; (void)ht; (void)rec; (void)nobj;
    (*(int *)(uintptr_t)lp)++;
    return 1;
}

static const BYTE kValidWmf[24] = {
    0x01,0x00, 0x09,0x00, 0x00,0x03,
    0x0C,0x00,0x00,0x00,
    0x00,0x00,
    0x03,0x00,0x00,0x00,
    0x00,0x00,
    0x03,0x00,0x00,0x00, 0x00,0x00
};

static const BYTE kValidEmf[132] = {
    0x01,0x00,0x00,0x00, 0x58,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x04,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x64,0x00,0x00,0x00, 0x64,0x00,0x00,0x00,
    0x20,0x45,0x4D,0x46, 0x00,0x00,0x01,0x00,
    0x84,0x00,0x00,0x00, 0x03,0x00,0x00,0x00,
    0x01,0x00, 0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x04,0x00,0x00, 0x00,0x03,0x00,0x00, 0x40,0x01,0x00,0x00, 0xF0,0x00,0x00,0x00,
    0x2B,0x00,0x00,0x00, 0x18,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x04,0x00,0x00,0x00,
    0x0E,0x00,0x00,0x00, 0x14,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x10,0x00,0x00,0x00, 0x14,0x00,0x00,0x00
};

static void test_metafile(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 16;
    bmi.bmiHeader.biHeight = -16;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ oldb = bmp ? SelectObject(hdc, bmp) : NULL;

    /* WMF 1: odd length with bad header version -> NULL, GLE = ERROR_INVALID_DATA (13) */
    {
        BYTE b[75];
        memset(b, 0, sizeof(b));
        memcpy(b, kValidWmf, sizeof(kValidWmf));
        wr16_le(b + 4, 0x0000u);
        SetLastError(GLE_SENTINEL);
        HMETAFILE hm = SetMetaFileBitsEx(sizeof(b), b);
        CHECK(hm == NULL && GetLastError() == ERROR_INVALID_DATA,
              "SetMetaFileBitsEx(odd, bad ver) hm=%p gle=%lu", (void *)hm, (unsigned long)GetLastError());
    }

    /* WMF 2: valid header + META_EOF with odd trailing bytes -> accepted, GLE untouched */
    {
        BYTE b[61];
        memset(b, 0xCC, sizeof(b));
        memcpy(b, kValidWmf, sizeof(kValidWmf));
        SetLastError(GLE_SENTINEL);
        HMETAFILE hm = SetMetaFileBitsEx(sizeof(b), b);
        CHECK(hm != NULL && GetLastError() == GLE_SENTINEL,
              "SetMetaFileBitsEx(odd tail, valid WMF) hm=%p gle=%lu", (void *)hm, (unsigned long)GetLastError());
        if (hm) {
            int cnt = 0;
            CHECK(EnumMetaFile(hdc, hm, r5_wmf_cb, (LPARAM)&cnt) && cnt == 0, "EnumMetaFile odd-tail");
            DeleteMetaFile(hm);
        }
    }

    /* WMF 3: META_EOF with large rdSize -> accepted */
    {
        BYTE b[24];
        memcpy(b, kValidWmf, sizeof(kValidWmf));
        wr32_le(b + 18, 16387u);
        HMETAFILE hm = SetMetaFileBitsEx(sizeof(b), b);
        CHECK(hm != NULL, "SetMetaFileBitsEx(EOF large rdSize) accepted");
        if (hm) {
            int cnt = 0;
            CHECK(EnumMetaFile(hdc, hm, r5_wmf_cb, (LPARAM)&cnt) && cnt == 0, "EnumMetaFile EOF-large");
            DeleteMetaFile(hm);
        }
    }

    /* WMF 4: missing META_EOF (non-zero rdFunction or truncated 23B) -> NULL, GLE untouched */
    {
        BYTE b[24];
        memcpy(b, kValidWmf, sizeof(kValidWmf));
        wr16_le(b + 22, 0x0040u);
        SetLastError(GLE_SENTINEL);
        CHECK(SetMetaFileBitsEx(sizeof(b), b) == NULL && GetLastError() == GLE_SENTINEL,
              "SetMetaFileBitsEx(no EOF) NULL + untouched GLE");

        memcpy(b, kValidWmf, sizeof(kValidWmf));
        wr32_le(b + 18, 50331657u);
        wr16_le(b + 22, 0x000Cu);
        SetLastError(GLE_SENTINEL);
        CHECK(SetMetaFileBitsEx(sizeof(b), b) == NULL && GetLastError() == GLE_SENTINEL,
              "SetMetaFileBitsEx(bad rec0) NULL + untouched GLE");

        SetLastError(GLE_SENTINEL);
        CHECK(SetMetaFileBitsEx(23, kValidWmf) == NULL && GetLastError() == GLE_SENTINEL,
              "SetMetaFileBitsEx(23B truncated EOF) NULL + untouched GLE");
    }

    /* EMF 1: bad iType leaves LastError untouched; nBytes < 88 sets ERROR_INVALID_DATA */
    {
        BYTE b[132];
        memcpy(b, kValidEmf, sizeof(kValidEmf));
        wr32_le(b + 0, 17u);
        SetLastError(GLE_SENTINEL);
        CHECK(SetEnhMetaFileBits(sizeof(b), b) == NULL && GetLastError() == GLE_SENTINEL,
              "SetEnhMetaFileBits(bad iType) preserves GLE (got %lu)", (unsigned long)GetLastError());

        memcpy(b, kValidEmf, sizeof(kValidEmf));
        wr32_le(b + 48, 0u);
        SetLastError(GLE_SENTINEL);
        CHECK(SetEnhMetaFileBits(sizeof(b), b) == NULL && GetLastError() == ERROR_INVALID_DATA,
              "SetEnhMetaFileBits(nBytes=0) sets ERROR_INVALID_DATA (got %lu)", (unsigned long)GetLastError());
    }

    /* EMF 2: inverted rclFrame fails EnumEnhMetaFile with ERROR_INVALID_DATA (13), 0 callbacks */
    {
        BYTE b[132];
        memcpy(b, kValidEmf, sizeof(kValidEmf));
        wr32_le(b + 24, 500u);
        wr32_le(b + 32, 100u);
        HENHMETAFILE he = SetEnhMetaFileBits(sizeof(b), b);
        CHECK(he != NULL, "SetEnhMetaFileBits(inverted frame)");
        if (he) {
            int cnt = 0;
            RECT rc = { 0, 0, 16, 16 };
            SetLastError(GLE_SENTINEL);
            BOOL ok = EnumEnhMetaFile(hdc, he, r5_emf_cb, &cnt, &rc);
            CHECK(!ok && cnt == 0 && GetLastError() == ERROR_INVALID_DATA,
                  "EnumEnhMetaFile(inverted frame) ok=%d cnt=%d gle=%lu",
                  ok, cnt, (unsigned long)GetLastError());
            DeleteEnhMetaFile(he);
        }
    }

    /* EMF 3: non-positive szlMillimeters or szlDevice fails EnumEnhMetaFile with GLE=1, 0 callbacks */
    {
        static const size_t dim_offs[4] = { 72, 76, 80, 84 };
        for (int i = 0; i < 4; i++) {
            BYTE b[132];
            memcpy(b, kValidEmf, sizeof(kValidEmf));
            wr32_le(b + dim_offs[i], 0u);
            HENHMETAFILE he = SetEnhMetaFileBits(sizeof(b), b);
            CHECK(he != NULL, "SetEnhMetaFileBits(zero dim off=%zu)", dim_offs[i]);
            if (he) {
                int cnt = 0;
                RECT rc = { 0, 0, 16, 16 };
                SetLastError(GLE_SENTINEL);
                BOOL ok = EnumEnhMetaFile(hdc, he, r5_emf_cb, &cnt, &rc);
                CHECK(!ok && cnt == 0 && GetLastError() == ERROR_INVALID_FUNCTION,
                      "EnumEnhMetaFile(zero dim off=%zu) ok=%d cnt=%d gle=%lu",
                      dim_offs[i], ok, cnt, (unsigned long)GetLastError());
                DeleteEnhMetaFile(he);
            }
        }
    }

    /* End-to-end record -> serialize -> reload -> play WMF & EMF */
    {
        HDC wdc = CreateMetaFileW(NULL);
        HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
        HGDIOBJ ob = SelectObject(wdc, red);
        Rectangle(wdc, 0, 0, 16, 16);
        SelectObject(wdc, ob);
        HMETAFILE w1 = CloseMetaFile(wdc);
        UINT wn = w1 ? GetMetaFileBitsEx(w1, 0, NULL) : 0;
        BYTE *wb = wn ? (BYTE *)malloc(wn) : NULL;
        CHECK(w1 && wb && GetMetaFileBitsEx(w1, wn, wb) == wn, "WMF serialize");
        HMETAFILE w2 = wb ? SetMetaFileBitsEx(wn, wb) : NULL;
        CHECK(w2 != NULL, "WMF reload");
        if (w2) {
            PatBlt(hdc, 0, 0, 16, 16, WHITENESS);
            CHECK(PlayMetaFile(hdc, w2) && GetPixel(hdc, 8, 8) == RGB(255, 0, 0), "WMF play pixel");
            DeleteMetaFile(w2);
        }
        free(wb);
        if (w1) DeleteMetaFile(w1);
        DeleteObject(red);

        HDC edc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        HBRUSH blue = CreateSolidBrush(RGB(0, 0, 255));
        ob = SelectObject(edc, blue);
        SelectObject(edc, GetStockObject(NULL_PEN));
        Rectangle(edc, 0, 0, 16, 16);
        SelectObject(edc, ob);
        HENHMETAFILE e1 = CloseEnhMetaFile(edc);
        UINT en = e1 ? GetEnhMetaFileBits(e1, 0, NULL) : 0;
        BYTE *eb = en ? (BYTE *)malloc(en) : NULL;
        CHECK(e1 && eb && GetEnhMetaFileBits(e1, en, eb) == en, "EMF serialize");
        HENHMETAFILE e2 = eb ? SetEnhMetaFileBits(en, eb) : NULL;
        CHECK(e2 != NULL, "EMF reload");
        if (e2) {
            int ecnt = 0;
            RECT pr = { 0, 0, 16, 16 };
            CHECK(EnumEnhMetaFile(hdc, e2, r5_emf_cb, &ecnt, &pr) && ecnt >= 3,
                  "EMF enum reloaded cnt=%d", ecnt);
            PatBlt(hdc, 0, 0, 16, 16, WHITENESS);
            CHECK(PlayEnhMetaFile(hdc, e2, &pr) && GetPixel(hdc, 8, 8) == RGB(0, 0, 255), "EMF play pixel");
            DeleteEnhMetaFile(e2);
        }
        free(eb);
        if (e1) DeleteEnhMetaFile(e1);
        DeleteObject(blue);
    }

    if (oldb) SelectObject(hdc, oldb);
    if (bmp) DeleteObject(bmp);
    if (hdc) DeleteDC(hdc);
}

/* ================================================================== 6. wic_proxy */

static const GUID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kCLSID_WICImagingFactory2 =
    { 0x317d06e8, 0x5f24, 0x433d, { 0xbd, 0xf7, 0x79, 0xce, 0x68, 0xd8, 0xab, 0xc2 } };
static const GUID kIID_IClassFactory =
    { 0x00000001, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };

typedef struct R5UnkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} R5UnkVtbl;
typedef struct { R5UnkVtbl *lpVtbl; } R5Unk;

typedef struct R5CfVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(void *, BOOL);
} R5CfVtbl;
typedef struct { R5CfVtbl *lpVtbl; } R5Cf;

static void test_wic_proxy(void)
{
    HMODULE hExt = LoadLibraryA("windowscodecsext.dll");
    HMODULE hWic = LoadLibraryA("windowscodecs.dll");
    CHECK(hExt && hWic, "LoadLibrary windowscodecsext/windowscodecs");
    if (!hExt || !hWic) return;

    typedef HRESULT (WINAPI *gco_t)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *ct_t)(void **);
    gco_t pExtGco = (gco_t)(void *)GetProcAddress(hExt, "DllGetClassObject");
    gco_t pWicGco = (gco_t)(void *)GetProcAddress(hWic, "DllGetClassObject");
    ct_t pCt = (ct_t)(void *)GetProcAddress(hExt, "WICCreateColorTransform_Proxy");
    CHECK(pExtGco && pWicGco && pCt, "wic exports");
    if (pExtGco && pWicGco && pCt) {
        void *cf = (void *)(uintptr_t)0x1234;
        HRESULT hr1 = pExtGco(&kCLSID_WICImagingFactory, &kIID_IClassFactory, &cf);
        CHECK(hr1 == CLASS_E_CLASSNOTAVAILABLE && cf == NULL,
              "windowscodecsext!DllGetClassObject(WICImagingFactory) hr=0x%lx", (unsigned long)hr1);

        cf = (void *)(uintptr_t)0x1234;
        HRESULT hr2 = pExtGco(&kCLSID_WICImagingFactory2, &kIID_IClassFactory, &cf);
        CHECK(hr2 == CLASS_E_CLASSNOTAVAILABLE && cf == NULL,
              "windowscodecsext!DllGetClassObject(WICImagingFactory2) hr=0x%lx", (unsigned long)hr2);

        /* windowscodecs.dll still serves CLSID_WICImagingFactory end-to-end */
        cf = NULL;
        HRESULT hr3 = pWicGco(&kCLSID_WICImagingFactory, &kIID_IClassFactory, &cf);
        CHECK(hr3 == S_OK && cf != NULL, "windowscodecs!DllGetClassObject(WICImagingFactory) hr=0x%lx", (unsigned long)hr3);
        if (cf) {
            void *fac = NULL;
            HRESULT hr4 = ((R5Cf *)cf)->lpVtbl->CreateInstance(cf, NULL, &kIID_IWICImagingFactory, &fac);
            CHECK(hr4 == S_OK && fac != NULL, "WIC CreateInstance hr=0x%lx", (unsigned long)hr4);
            if (fac) ((R5Unk *)fac)->lpVtbl->Release(fac);
            ((R5Cf *)cf)->lpVtbl->Release(cf);
        }

        /* windowscodecsext color transform proxy still works */
        void *ct = NULL;
        HRESULT hr5 = pCt(&ct);
        CHECK(hr5 == S_OK && ct != NULL, "WICCreateColorTransform_Proxy hr=0x%lx", (unsigned long)hr5);
        if (ct) ((R5Unk *)ct)->lpVtbl->Release(ct);
    }

    FreeLibrary(hWic);
    FreeLibrary(hExt);
}

int main(void)
{
    test_gdi_ext();
    test_any_linked_fonts();
    test_msls31();
    test_t2embed();
    test_metafile();
    test_wic_proxy();
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_R5_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R5_1440 OK\n");
    return 0;
}
