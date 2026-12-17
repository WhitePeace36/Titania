/* d2d1_ink: Direct2D 1.2/1.3 objects (src/d2d1_ink.cpp): ID2D1SpriteBatch, ID2D1Ink/ID2D1InkStyle and
 * ID2D1ImageSourceFromWic, called at their d2d1_3.h vtable slots (mingw's d2d1_3.h is C++ only), drawn on a WIC
 * bitmap target through its ID2D1DeviceContext3 and checked by reading the WIC pixels; also recorded into a command
 * list and played back. Needs DXVK's d3d11.dll (WIC targets render on D3D11). */
#define COBJMACROS
#define CINTERFACE
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <math.h>
#include <windows.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <wincodec.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define QI(o, iid, p) IUnknown_QueryInterface((IUnknown *)(o), iid, (void **)(p))
#define SLOT(o, i) ((*(void ***)(o))[i])
#define GARBAGE ((void *)(ULONG_PTR)0xdeadbeef)
#define BAD_PTR ((void *)(ULONG_PTR)0x10)   /* not mapped */
#define WRONG_STATE ((HRESULT)0x88990001)

DEFINE_GUID(IID_DC3, 0x235a7496, 0x8351, 0x414c, 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00);
DEFINE_GUID(IID_SpriteBatch, 0x4dc583bf, 0x3a10, 0x438a, 0x87, 0x22, 0xe9, 0x76, 0x52, 0x24, 0xf1, 0xf1);
DEFINE_GUID(IID_Ink, 0xb499923b, 0x7029, 0x478f, 0xa8, 0xb3, 0x43, 0x2c, 0x7c, 0x5f, 0x53, 0x12);
DEFINE_GUID(IID_InkStyle, 0xbae8b344, 0x23fc, 0x4071, 0x8c, 0xb5, 0xd0, 0x5d, 0x6f, 0x07, 0x38, 0x48);
DEFINE_GUID(IID_ImageSource, 0xc9b664e5, 0x74a1, 0x4378, 0x9a, 0xc2, 0xee, 0xfc, 0x37, 0xa3, 0xf4, 0xd8);
DEFINE_GUID(IID_ImageSourceFromWic, 0x77395441, 0x1c8f, 0x4555, 0x86, 0x83, 0xf5, 0x0d, 0xab, 0x0f, 0xe7, 0x92);

typedef struct { FLOAT x, y, radius; } INK_POINT;
typedef struct { INK_POINT p1, p2, p3; } INK_SEG;
typedef struct { UINT32 shape; D2D1_MATRIX_3X2_F xf; } INK_STYLE_PROPS;

/* ID2D1DeviceContext2/3 slots: after ID2D1DeviceContext (92) and ID2D1DeviceContext1 (3) */
#define DC2(i) ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)) + 3 + (i))
enum { CREATE_INK = DC2(0), CREATE_INK_STYLE = DC2(1), CREATE_IMAGE_SOURCE_WIC = DC2(3), DRAW_INK = DC2(7),
       CREATE_SPRITE_BATCH = DC2(11), DRAW_SPRITE_BATCH = DC2(12) };
typedef HRESULT (WINAPI *create_ink_t)(void *, const void *, void **);
typedef HRESULT (WINAPI *create_src_t)(void *, IWICBitmapSource *, UINT32, UINT32, void **);
typedef void (WINAPI *draw_ink_t)(void *, void *, ID2D1Brush *, void *);
typedef HRESULT (WINAPI *create_batch_t)(void *, void **);
typedef void (WINAPI *draw_batch_t)(void *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
/* ID2D1SpriteBatch */
typedef HRESULT (WINAPI *add_sprites_t)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *,
                                        UINT32, UINT32, UINT32, UINT32);
typedef HRESULT (WINAPI *set_sprites_t)(void *, UINT32, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *,
                                        const D2D1_MATRIX_3X2_F *, UINT32, UINT32, UINT32, UINT32);
typedef HRESULT (WINAPI *get_sprites_t)(void *, UINT32, UINT32, D2D1_RECT_F *, D2D1_RECT_U *, D2D1_COLOR_F *, D2D1_MATRIX_3X2_F *);
typedef UINT32 (WINAPI *u32_t)(void *);
typedef void (WINAPI *void_t)(void *);
#define ADD_SPRITES(b, ...) ((add_sprites_t)SLOT(b, 4))(b, __VA_ARGS__)
#define SET_SPRITES(b, ...) ((set_sprites_t)SLOT(b, 5))(b, __VA_ARGS__)
#define GET_SPRITES(b, ...) ((get_sprites_t)SLOT(b, 6))(b, __VA_ARGS__)
#define SPRITE_COUNT(b) ((u32_t)SLOT(b, 7))(b)
#define CLEAR_SPRITES(b) ((void_t)SLOT(b, 8))(b)
/* ID2D1Ink */
typedef INK_POINT *(WINAPI *get_start_t)(void *, INK_POINT *);   /* a structure: the MSVC convention (result pointer after this) */
typedef HRESULT (WINAPI *add_segs_t)(void *, const INK_SEG *, UINT32);
typedef HRESULT (WINAPI *remove_segs_t)(void *, UINT32);
typedef HRESULT (WINAPI *set_segs_t)(void *, UINT32, const INK_SEG *, UINT32);
typedef HRESULT (WINAPI *set_seg_end_t)(void *, const INK_SEG *);
typedef HRESULT (WINAPI *get_segs_t)(void *, UINT32, INK_SEG *, UINT32);
typedef HRESULT (WINAPI *stream_t)(void *, void *, const D2D1_MATRIX_3X2_F *, FLOAT, ID2D1SimplifiedGeometrySink *);
typedef HRESULT (WINAPI *ink_bounds_t)(void *, void *, const D2D1_MATRIX_3X2_F *, D2D1_RECT_F *);
/* ID2D1InkStyle */
typedef void (WINAPI *nib_xf_t)(void *, D2D1_MATRIX_3X2_F *);
typedef void (WINAPI *set_shape_t)(void *, UINT32);
/* ID2D1ImageSource(FromWic) */
typedef HRESULT (WINAPI *offer_t)(void *);
typedef HRESULT (WINAPI *reclaim_t)(void *, BOOL *);
typedef HRESULT (WINAPI *cache_t)(void *, const D2D1_RECT_U *);
typedef void (WINAPI *get_source_t)(void *, IWICBitmapSource **);

static ID2D1Factory *factory;
static IWICImagingFactory *wf;
static IWICBitmap *wb;           /* the target's pixels */
static ID2D1RenderTarget *rt;
static void *dc;                 /* its ID2D1DeviceContext3 */
static ID2D1SolidColorBrush *white;
#define W 32
static DWORD px[W * W];
static const D2D1_MATRIX_3X2_F identity = { { { 1, 0, 0, 1, 0, 0 } } };

static DWORD at(int x, int y) { return px[y * W + x]; }
static int lit(int x, int y) { return ((at(x, y) >> 8) & 0xff) > 0x60; }   /* partly covered by white */
static int near_px(DWORD a, DWORD b, int tol)
{
    for (int s = 0; s < 32; s += 8) if (abs((int)((a >> s) & 0xff) - (int)((b >> s) & 0xff)) > tol) return 0;
    return 1;
}
static void begin(float r, float g, float b, UINT32 aa)
{
    D2D1_COLOR_F c = { r, g, b, 1 };
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_SetAntialiasMode(rt, aa);
    ID2D1RenderTarget_Clear(rt, &c);
}
static HRESULT finish(void)
{
    HRESULT hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    IWICBitmap_CopyPixels(wb, NULL, W * 4, sizeof px, (BYTE *)px);
    return hr;
}
static int same_rect(const D2D1_RECT_F *r, float l, float t, float rr, float b)
{
    return fabsf(r->left - l) < 0.02f && fabsf(r->top - t) < 0.02f && fabsf(r->right - rr) < 0.02f && fabsf(r->bottom - b) < 0.02f;
}

/* ---- sprite batches ---- */
static void test_sprite_api(void)
{
    void *b = GARBAGE;
    HRESULT hr = ((create_batch_t)SLOT(dc, CREATE_SPRITE_BATCH))(dc, NULL);
    ok(hr == E_POINTER, "CreateSpriteBatch(NULL): %#lx", hr);
    hr = ((create_batch_t)SLOT(dc, CREATE_SPRITE_BATCH))(dc, &b);
    ok(hr == S_OK && b && b != GARBAGE, "CreateSpriteBatch: %#lx", hr);
    if (hr != S_OK) return;
    void *p = NULL;
    ok(QI(b, &IID_SpriteBatch, &p) == S_OK && p == b, "QI ID2D1SpriteBatch");
    if (p) REL(p);
    ID2D1Factory *f = NULL;
    ID2D1Resource_GetFactory((ID2D1Resource *)b, &f);
    ok(f == factory, "GetFactory");
    if (f) ID2D1Factory_Release(f);

    /* no destination rectangles: Windows 11 grows the batch by default sprites before it faults on NULL
     * (sweep79 fuzz.d2d_ink_sp.012/.093); Titania keeps them, with empty destinations and no fault */
    D2D1_RECT_F gd[4]; D2D1_RECT_U gs[4]; D2D1_COLOR_F gc[4]; D2D1_MATRIX_3X2_F gx[4];
    D2D1_COLOR_F blue = { 0, 0, 1, 1 };
    ok(ADD_SPRITES(b, 2, NULL, NULL, &blue, NULL, 0, 0, 0, 0) == S_OK && SPRITE_COUNT(b) == 2, "AddSprites without rectangles");
    ok(GET_SPRITES(b, 0, 2, gd, NULL, gc, gx) == S_OK && same_rect(&gd[1], 0, 0, 0, 0) && gc[1].b == 1 && gc[1].r == 0
       && !memcmp(&gx[1], &identity, sizeof identity), "sprites without rectangles");
    CLEAR_SPRITES(b);
    D2D1_RECT_F d[2] = { { 0, 0, 4, 4 }, { 5, 5, 9, 9 } };
    ok(ADD_SPRITES(b, 2, d, NULL, NULL, NULL, sizeof *d, 0, 0, 0) == S_OK && SPRITE_COUNT(b) == 2, "AddSprites");
    memset(gc, 0, sizeof gc);
    hr = GET_SPRITES(b, 0, 2, gd, gs, gc, gx);
    ok(hr == S_OK && same_rect(&gd[1], 5, 5, 9, 9), "GetSprites: %#lx", hr);
    ok(gs[0].left == 0 && gs[0].top == 0 && gs[0].right == UINT_MAX && gs[0].bottom == UINT_MAX, "default source rectangle");
    ok(gc[1].r == 1 && gc[1].g == 1 && gc[1].b == 1 && gc[1].a == 1, "default colour");
    ok(!memcmp(&gx[0], &identity, sizeof identity), "default transform");

    /* stride 0: one colour for every sprite; a stride through an array of structures */
    D2D1_COLOR_F red = { 1, 0, 0, 1 };
    ok(ADD_SPRITES(b, 2, d, NULL, &red, NULL, sizeof *d, 0, 0, 0) == S_OK && SPRITE_COUNT(b) == 4, "AddSprites broadcast");
    ok(GET_SPRITES(b, 2, 2, NULL, NULL, gc, NULL) == S_OK && gc[0].r == 1 && gc[0].g == 0 && gc[1].r == 1 && gc[1].g == 0, "broadcast colour");
    struct { D2D1_RECT_F r; D2D1_RECT_U s; } items[2] = { { { 1, 2, 3, 4 }, { 0, 0, 1, 1 } }, { { 5, 6, 7, 8 }, { 1, 1, 2, 2 } } };
    ok(SET_SPRITES(b, 2, 2, &items[0].r, &items[0].s, NULL, NULL, sizeof items[0], sizeof items[0], 0, 0) == S_OK, "SetSprites strided");
    ok(GET_SPRITES(b, 2, 2, gd, gs, gc, NULL) == S_OK && same_rect(&gd[1], 5, 6, 7, 8) && gs[1].right == 2 && gc[1].r == 1 && gc[1].g == 0,
       "strided sprites read back");

    /* ranges (Windows: a count of 0 is always fine) and bad pointers: E_INVALIDARG, nothing changed */
    ok(SET_SPRITES(b, 0, 0, NULL, NULL, NULL, NULL, 0, 0, 0, 0) == S_OK, "SetSprites none");
    ok(SET_SPRITES(b, 0, 8, NULL, NULL, NULL, NULL, 0, 0, 0, 0) == E_INVALIDARG, "SetSprites too many");
    ok(SET_SPRITES(b, 5, 1, d, NULL, NULL, NULL, 0, 0, 0, 0) == E_INVALIDARG, "SetSprites past the end");
    ok(SET_SPRITES(b, 3, 2, d, NULL, NULL, NULL, 0, 0, 0, 0) == E_INVALIDARG, "SetSprites over the end");
    ok(SET_SPRITES(b, UINT_MAX, 2, d, NULL, NULL, NULL, 0, 0, 0, 0) == E_INVALIDARG, "SetSprites overflowing");
    ok(GET_SPRITES(b, 7, 0, gd, gs, gc, gx) == S_OK, "GetSprites none past the end");
    ok(GET_SPRITES(b, 0, 5, gd, gs, gc, gx) == E_INVALIDARG, "GetSprites too many");
    ok(GET_SPRITES(b, 3, 2, gd, NULL, NULL, NULL) == E_INVALIDARG, "GetSprites over the end");
    ok(GET_SPRITES(b, 0, 2, NULL, NULL, NULL, NULL) == S_OK, "GetSprites into nothing");
    ok(GET_SPRITES(b, 0, 2, BAD_PTR, NULL, NULL, NULL) == E_INVALIDARG, "GetSprites into a bad pointer");
    ok(ADD_SPRITES(b, 2, BAD_PTR, NULL, NULL, NULL, 16, 0, 0, 0) == E_INVALIDARG && SPRITE_COUNT(b) == 4, "AddSprites from a bad pointer");
    ok(ADD_SPRITES(b, 0x40000000, d, NULL, NULL, NULL, 16, 0, 0, 0) == E_INVALIDARG && SPRITE_COUNT(b) == 4, "AddSprites past the array");
    ok(SET_SPRITES(b, 0, 2, d, BAD_PTR, NULL, NULL, 16, 16, 0, 0) == E_INVALIDARG, "SetSprites from a bad pointer");
    ok(GET_SPRITES(b, 0, 1, gd, NULL, NULL, NULL) == S_OK && same_rect(&gd[0], 0, 0, 4, 4), "nothing set from a bad pointer");
    CLEAR_SPRITES(b);
    ok(SPRITE_COUNT(b) == 0, "Clear");
    ok(REL(b) == 0, "the batch goes");
}

/* 4x4: the left half red, the right half green */
static ID2D1Bitmap *two_colours(void)
{
    DWORD bits[16];
    for (int i = 0; i < 16; i++) bits[i] = (i & 3) < 2 ? 0xffff0000 : 0xff00ff00;
    D2D1_BITMAP_PROPERTIES p = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };
    D2D1_SIZE_U s = { 4, 4 };
    ID2D1Bitmap *bmp = NULL;
    HRESULT hr = ID2D1RenderTarget_CreateBitmap(rt, s, bits, 16, &p, &bmp);
    ok(hr == S_OK && bmp, "CreateBitmap: %#lx", hr);
    return bmp;
}

static void test_sprite_drawing(void)
{
    void *b = NULL;
    ID2D1Bitmap *bmp = two_colours();
    if (FAILED(((create_batch_t)SLOT(dc, CREATE_SPRITE_BATCH))(dc, &b)) || !bmp) return;
    draw_batch_t draw = (draw_batch_t)SLOT(dc, DRAW_SPRITE_BATCH);
    /* A: the red half; B: the green half at half alpha; C: all of it, moved by its transform, times (1, 0.5, 1);
     * D: the red half times (0.5, 1, 1) */
    D2D1_RECT_F d[4] = { { 0, 0, 8, 8 }, { 8, 0, 16, 8 }, { 0, 0, 4, 4 }, { 24, 0, 32, 8 } };
    D2D1_RECT_U s[4] = { { 0, 0, 2, 4 }, { 2, 0, 4, 4 }, { 0, 0, UINT_MAX, UINT_MAX }, { 0, 0, 2, 4 } };
    D2D1_COLOR_F c[4] = { { 1, 1, 1, 1 }, { 1, 1, 1, 0.5f }, { 1, 0.5f, 1, 1 }, { 0.5f, 1, 1, 1 } };
    D2D1_MATRIX_3X2_F x[4] = { identity, identity, { { { 1, 0, 0, 1, 16, 16 } } }, identity };
    ok(ADD_SPRITES(b, 4, d, s, c, x, sizeof *d, sizeof *s, sizeof *c, sizeof *x) == S_OK, "AddSprites");

    /* as documented: only in the aliased mode */
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    draw(dc, b, 0, 4, bmp, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR, 0);
    ok(finish() == WRONG_STATE, "DrawSpriteBatch antialiased");

    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, b, 0, 3, bmp, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR, 0);
    HRESULT hr = finish();
    ok(hr == S_OK, "DrawSpriteBatch: %#lx", hr);
    ok(at(4, 4) == 0xffff0000, "A: red %08lx", at(4, 4));
    ok(near_px(at(12, 4), 0xff008000, 2), "B: half green %08lx", at(12, 4));
    ok(at(17, 17) == 0xffff0000 && near_px(at(19, 18), 0xff008000, 2), "C: moved and tinted %08lx %08lx", at(17, 17), at(19, 18));
    ok(at(28, 4) == 0xff000000, "D not drawn %08lx", at(28, 4));
    ok(at(4, 12) == 0xff000000 && at(21, 17) == 0xff000000, "nothing else %08lx %08lx", at(4, 12), at(21, 17));

    /* only the range asked for */
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, b, 3, 1, bmp, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, 0);
    ok(finish() == S_OK && near_px(at(28, 4), 0xff800000, 2) && at(4, 4) == 0xff000000, "D alone %08lx %08lx", at(28, 4), at(4, 4));

    /* misuse goes to EndDraw */
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, b, 3, 2, bmp, 0, 0);
    ok(finish() == E_INVALIDARG, "sprites past the end");
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, b, 0, 1, bmp, 2, 0);
    ok(finish() == E_INVALIDARG, "a bad interpolation mode");
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, b, 0, 1, NULL, 0, 0);
    ok(finish() == E_INVALIDARG, "no bitmap");
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, white, 0, 1, bmp, 0, 0);
    ok(finish() == E_INVALIDARG, "not a sprite batch");
    REL(b);
    REL(bmp);
}

/* ---- ink ---- */
static void *make_ink(INK_POINT start, const INK_SEG *segs, UINT32 n)
{
    void *ink = NULL;
    HRESULT hr = ((create_ink_t)SLOT(dc, CREATE_INK))(dc, &start, &ink);
    ok(hr == S_OK && ink, "CreateInk: %#lx", hr);
    if (ink && n) ok(((add_segs_t)SLOT(ink, 6))(ink, segs, n) == S_OK, "AddSegments");
    return ink;
}
static void *make_style(UINT32 shape, float scale)
{
    INK_STYLE_PROPS p = { shape, { { { scale, 0, 0, scale, 0, 0 } } } };
    void *st = NULL;
    HRESULT hr = ((create_ink_t)SLOT(dc, CREATE_INK_STYLE))(dc, &p, &st);
    ok(hr == S_OK && st, "CreateInkStyle: %#lx", hr);
    return st;
}

static void test_ink_api(void)
{
    INK_POINT start = { 4, 16, 2 };
    void *o = GARBAGE;
    HRESULT hr = ((create_ink_t)SLOT(dc, CREATE_INK))(dc, NULL, &o);
    ok(hr == E_INVALIDARG && !o, "CreateInk(NULL): %#lx %p", hr, o);
    ok(((create_ink_t)SLOT(dc, CREATE_INK))(dc, &start, NULL) == E_POINTER, "CreateInk without an out pointer");
    INK_STYLE_PROPS bad = { 2, identity };
    o = GARBAGE;
    hr = ((create_ink_t)SLOT(dc, CREATE_INK_STYLE))(dc, &bad, &o);
    ok(hr == E_INVALIDARG && !o, "CreateInkStyle with a bad nib: %#lx %p", hr, o);

    /* the style: round by default */
    hr = ((create_ink_t)SLOT(dc, CREATE_INK_STYLE))(dc, NULL, &o);
    ok(hr == S_OK && o, "CreateInkStyle(NULL): %#lx", hr);
    if (hr == S_OK) {
        void *p = NULL;
        ok(QI(o, &IID_InkStyle, &p) == S_OK, "QI ID2D1InkStyle");
        if (p) REL(p);
        D2D1_MATRIX_3X2_F m = { { { 9, 9, 9, 9, 9, 9 } } }, two = { { { 2, 0, 0, 2, 0, 0 } } };
        ((nib_xf_t)SLOT(o, 5))(o, &m);
        ok(!memcmp(&m, &identity, sizeof m) && ((u32_t)SLOT(o, 7))(o) == 0, "default style");
        ((nib_xf_t)SLOT(o, 4))(o, &two);
        ((set_shape_t)SLOT(o, 6))(o, 1);
        ((set_shape_t)SLOT(o, 6))(o, 7);   /* not a shape: ignored */
        ((nib_xf_t)SLOT(o, 5))(o, &m);
        ok(!memcmp(&m, &two, sizeof m) && ((u32_t)SLOT(o, 7))(o) == 1, "SetNibTransform, SetNibShape");
        REL(o);
    }

    INK_SEG seg = { { 12, 16, 2 }, { 20, 16, 2 }, { 28, 16, 2 } }, got[2];
    void *ink = make_ink(start, &seg, 1);
    if (!ink) return;
    void *p = NULL;
    ok(QI(ink, &IID_Ink, &p) == S_OK, "QI ID2D1Ink");
    if (p) REL(p);
    INK_POINT sp = { 0, 0, 0 }, *ret = ((get_start_t)SLOT(ink, 5))(ink, &sp);
    ok(ret == &sp && sp.x == 4 && sp.y == 16 && sp.radius == 2, "GetStartPoint %p %g %g %g", (void *)ret, sp.x, sp.y, sp.radius);
    ok(((u32_t)SLOT(ink, 10))(ink) == 1, "GetSegmentCount");
    ok(((get_segs_t)SLOT(ink, 11))(ink, 0, got, 1) == S_OK && !memcmp(got, &seg, sizeof seg), "GetSegments");
    ok(((get_segs_t)SLOT(ink, 11))(ink, 1, got, 1) == E_INVALIDARG, "GetSegments past the end");
    ok(((get_segs_t)SLOT(ink, 11))(ink, 0, got, 2) == E_INVALIDARG, "GetSegments too many");
    ok(((get_segs_t)SLOT(ink, 11))(ink, 0, BAD_PTR, 1) == E_INVALIDARG, "GetSegments into a bad pointer");
    ok(((add_segs_t)SLOT(ink, 6))(ink, NULL, 1) == E_INVALIDARG, "AddSegments(NULL)");
    ok(((add_segs_t)SLOT(ink, 6))(ink, &seg, 0) == S_OK, "AddSegments none");
    ok(((set_segs_t)SLOT(ink, 8))(ink, 1, &seg, 1) == E_INVALIDARG, "SetSegments past the end");
    ok(((set_segs_t)SLOT(ink, 8))(ink, 0, &seg, 1) == S_OK, "SetSegments");
    ok(((set_seg_end_t)SLOT(ink, 9))(ink, NULL) == E_INVALIDARG, "SetSegmentAtEnd(NULL)");
    ok(((set_seg_end_t)SLOT(ink, 9))(ink, &seg) == S_OK, "SetSegmentAtEnd");
    ok(((remove_segs_t)SLOT(ink, 7))(ink, 2) == E_INVALIDARG && ((u32_t)SLOT(ink, 10))(ink) == 1, "RemoveSegmentsAtEnd too many");

    /* bounds: the nib around the line, exact at the axes */
    D2D1_RECT_F r;
    ink_bounds_t bounds = (ink_bounds_t)SLOT(ink, 13);
    hr = bounds(ink, NULL, NULL, &r);
    ok(hr == S_OK && same_rect(&r, 2, 14, 30, 18), "GetBounds: %#lx {%g %g %g %g}", hr, r.left, r.top, r.right, r.bottom);
    D2D1_MATRIX_3X2_F moved = { { { 1, 0, 0, 1, 10, 100 } } };
    hr = bounds(ink, NULL, &moved, &r);
    ok(hr == S_OK && same_rect(&r, 12, 114, 40, 118), "GetBounds transformed: {%g %g %g %g}", r.left, r.top, r.right, r.bottom);
    void *square = make_style(1, 2);
    hr = bounds(ink, square, NULL, &r);
    ok(hr == S_OK && same_rect(&r, 0, 12, 32, 20), "GetBounds with a doubled square nib: {%g %g %g %g}", r.left, r.top, r.right, r.bottom);
    ok(bounds(ink, NULL, NULL, NULL) == E_INVALIDARG, "GetBounds(NULL)");
    ok(bounds(ink, white, NULL, &r) == E_INVALIDARG, "GetBounds with a brush for a style");

    /* the outline into a path geometry: the same area */
    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &pg);
    if (pg) ID2D1PathGeometry_Open(pg, &sink);
    stream_t stream = (stream_t)SLOT(ink, 12);
    ok(stream(ink, NULL, NULL, 0.25f, NULL) == E_INVALIDARG, "StreamAsGeometry(NULL)");
    if (sink) {
        hr = stream(ink, NULL, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)sink);
        ok(hr == S_OK, "StreamAsGeometry: %#lx", hr);
        ok(ID2D1GeometrySink_Close(sink) == S_OK, "the sink closes");
        ID2D1GeometrySink_Release(sink);
        hr = ID2D1PathGeometry_GetBounds(pg, NULL, &r);
        ok(hr == S_OK && same_rect(&r, 2, 14, 30, 18), "streamed bounds: {%g %g %g %g}", r.left, r.top, r.right, r.bottom);
        BOOL in = FALSE, out = TRUE;
        D2D1_POINT_2F a = { 16, 16 }, b = { 16, 19 };
        ID2D1PathGeometry_FillContainsPoint(pg, a, NULL, 0.25f, &in);
        ID2D1PathGeometry_FillContainsPoint(pg, b, NULL, 0.25f, &out);
        ok(in && !out, "streamed area %d %d", in, out);
    }
    if (pg) ID2D1PathGeometry_Release(pg);

    /* ink without segments (Windows 11, sweep79 fuzz.d2d_ink_sp.031/.059/.072): bounds of the nib at the start point,
     * a point when it has no area; streamed as the nib once (square) or twice (round: the start and end caps, four
     * Beziers each) */
    void *flat = make_style(1, 0), *dot = make_ink((INK_POINT){ 36, 71, 0 }, NULL, 0);
    D2D1_MATRIX_3X2_F twice = { { { 2, 0, 0, 2, 0, 0 } } };
    hr = bounds(dot, NULL, &twice, &r);
    ok(hr == S_OK && same_rect(&r, 72, 142, 72, 142), "GetBounds of a point: %#lx {%g %g %g %g}", hr, r.left, r.top, r.right, r.bottom);
    hr = bounds(dot, flat, NULL, &r);
    ok(hr == S_OK && same_rect(&r, 36, 71, 36, 71), "GetBounds of a flat nib: %#lx {%g %g %g %g}", hr, r.left, r.top, r.right, r.bottom);
    void *dot2 = make_ink(start, NULL, 0);   /* radius 2 at (4, 16) */
    for (int k = 0; k < 3; k++) {
        static const UINT32 figs_want[3] = { 2, 1, 1 }, segs_want[3] = { 10, 4, 4 };
        UINT32 figs = 0, segs = 0;
        pg = NULL; sink = NULL;
        ID2D1Factory_CreatePathGeometry(factory, &pg);
        if (pg) ID2D1PathGeometry_Open(pg, &sink);
        if (!sink) { ok(0, "a path geometry"); if (pg) ID2D1PathGeometry_Release(pg); continue; }
        hr = stream(k == 2 ? dot2 : dot, k == 1 ? flat : k == 2 ? square : NULL, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)sink);
        ok(hr == S_OK && ID2D1GeometrySink_Close(sink) == S_OK, "StreamAsGeometry of dot %d: %#lx", k, hr);
        ID2D1GeometrySink_Release(sink);
        ID2D1PathGeometry_GetFigureCount(pg, &figs);
        ID2D1PathGeometry_GetSegmentCount(pg, &segs);
        ok(figs == figs_want[k] && segs == segs_want[k], "dot %d: %u figures, %u segments", k, figs, segs);
        hr = ID2D1PathGeometry_GetBounds(pg, NULL, &r);
        if (k == 2) ok(hr == S_OK && same_rect(&r, 0, 12, 8, 20), "streamed square dot: {%g %g %g %g}", r.left, r.top, r.right, r.bottom);
        ID2D1PathGeometry_Release(pg);
    }
    REL(dot2);
    REL(flat); REL(dot);
    REL(square);
    ok(REL(ink) == 0, "the ink goes");
}

static void test_ink_drawing(void)
{
    draw_ink_t draw = (draw_ink_t)SLOT(dc, DRAW_INK);
    /* a straight stroke of radius 2 along y = 16, and a curve whose radius grows from 1 to 3 */
    INK_SEG line = { { 12, 16, 2 }, { 20, 16, 2 }, { 28, 16, 2 } };
    INK_SEG curve = { { 12, 20, 1 }, { 20, 36, 3 }, { 28, 28, 3 } };
    void *a = make_ink((INK_POINT){ 4, 16, 2 }, &line, 1), *b = make_ink((INK_POINT){ 4, 28, 1 }, &curve, 1);
    if (!a || !b) return;
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    draw(dc, a, (ID2D1Brush *)white, NULL);
    draw(dc, b, (ID2D1Brush *)white, NULL);
    HRESULT hr = finish();
    ok(hr == S_OK, "DrawInk: %#lx", hr);
    ok(at(16, 16) == 0xffffffff && at(3, 16) == 0xffffffff && at(28, 15) == 0xffffffff, "the stroke %08lx %08lx %08lx", at(16, 16), at(3, 16), at(28, 15));
    ok(at(16, 19) == 0xff000000 && at(0, 16) == 0xff000000 && at(16, 12) == 0xff000000, "around it %08lx %08lx %08lx", at(16, 19), at(0, 16), at(16, 12));
    ok(at(27, 27) == 0xffffffff && lit(4, 28), "the curve's ends %08lx %08lx", at(27, 27), at(4, 28));
    ok(at(28, 23) == 0xff000000 && at(4, 31) == 0xff000000, "thin at its start, not past its end %08lx %08lx", at(28, 23), at(4, 31));

    /* a dot: the square nib reaches the corner the round one does not */
    void *dot = make_ink((INK_POINT){ 8, 8, 3 }, NULL, 0), *square = make_style(1, 1);
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, dot, (ID2D1Brush *)white, square);
    ok(finish() == S_OK && at(5, 5) == 0xffffffff && at(10, 10) == 0xffffffff && at(11, 11) == 0xff000000, "square dot %08lx %08lx %08lx",
       at(5, 5), at(10, 10), at(11, 11));
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, dot, (ID2D1Brush *)white, NULL);
    ok(finish() == S_OK && at(5, 5) == 0xff000000 && at(8, 8) == 0xffffffff, "round dot %08lx %08lx", at(5, 5), at(8, 8));

    /* misuse goes to EndDraw */
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, white, (ID2D1Brush *)white, NULL);
    ok(finish() == E_INVALIDARG, "DrawInk of a brush");
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, a, NULL, NULL);
    ok(finish() == E_INVALIDARG, "DrawInk without a brush");
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
    draw(dc, a, (ID2D1Brush *)white, white);
    ok(finish() == E_INVALIDARG, "DrawInk with a brush for a style");

    /* ink and styles of another factory */
    ID2D1Factory *f2 = NULL;
    IWICBitmap *wb2 = NULL;
    ID2D1RenderTarget *rt2 = NULL;
    void *dc2 = NULL, *ink2 = NULL, *style2 = NULL;
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, 0 };
    INK_POINT start = { 4, 16, 2 };
    INK_STYLE_PROPS sp = { 0, { { { 1, 0, 0, 1, 0, 0 } } } };
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&f2);
    if (SUCCEEDED(hr)) hr = IWICImagingFactory_CreateBitmap(wf, W, W, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb2);
    if (SUCCEEDED(hr)) hr = ID2D1Factory_CreateWicBitmapRenderTarget(f2, wb2, &p, &rt2);
    if (SUCCEEDED(hr)) hr = QI(rt2, &IID_DC3, &dc2);
    if (SUCCEEDED(hr)) hr = ((create_ink_t)SLOT(dc2, CREATE_INK))(dc2, &start, &ink2);
    if (SUCCEEDED(hr)) hr = ((create_ink_t)SLOT(dc2, CREATE_INK_STYLE))(dc2, &sp, &style2);
    ok(hr == S_OK && ink2 && style2, "another factory's ink: %#lx", hr);
    if (ink2 && style2) {
        begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
        draw(dc, ink2, (ID2D1Brush *)white, NULL);
        ok((hr = finish()) == D2DERR_WRONG_FACTORY, "DrawInk of another factory's ink: %#lx", hr);
        begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
        draw(dc, a, (ID2D1Brush *)white, style2);
        ok((hr = finish()) == D2DERR_WRONG_FACTORY, "DrawInk with another factory's style: %#lx", hr);
    }
    if (style2) REL(style2);
    if (ink2) REL(ink2);
    if (dc2) REL(dc2);
    if (rt2) ID2D1RenderTarget_Release(rt2);
    if (wb2) IWICBitmap_Release(wb2);
    if (f2) ID2D1Factory_Release(f2);
    REL(square); REL(dot); REL(a); REL(b);
}

/* ---- image sources ---- */
static IWICBitmap *blue_wic(void)
{
    DWORD bits[16];
    for (int i = 0; i < 16; i++) bits[i] = 0xff0000ff;
    IWICBitmap *w = NULL;
    HRESULT hr = IWICImagingFactory_CreateBitmapFromMemory(wf, 4, 4, &GUID_WICPixelFormat32bppPBGRA, 16, sizeof bits, (BYTE *)bits, &w);
    ok(hr == S_OK && w, "CreateBitmapFromMemory: %#lx", hr);
    return w;
}
static HRESULT draw_image(void *img, float x, float y)
{
    D2D1_POINT_2F o = { x, y };
    begin(0, 0, 0, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    ID2D1DeviceContext_DrawImage((ID2D1DeviceContext *)dc, (ID2D1Image *)img, &o, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    return finish();
}

static void test_image_source(void)
{
    IWICBitmap *src = blue_wic();
    if (!src) return;
    create_src_t create = (create_src_t)SLOT(dc, CREATE_IMAGE_SOURCE_WIC);
    void *is = GARBAGE;
    ok(create(dc, NULL, 0, 0, &is) == E_INVALIDARG && !is, "no source");
    is = GARBAGE;
    ok(create(dc, (IWICBitmapSource *)src, 3, 0, &is) == E_INVALIDARG && !is, "release the source but cache on demand");
    is = GARBAGE;
    ok(create(dc, (IWICBitmapSource *)src, 4, 0, &is) == E_INVALIDARG && !is, "a bad option");
    is = GARBAGE;
    ok(create(dc, (IWICBitmapSource *)src, 0, 4, &is) == E_INVALIDARG && !is, "a bad alpha mode");
    ok(create(dc, (IWICBitmapSource *)src, 0, 0, NULL) == E_POINTER, "no out pointer");

    HRESULT hr = create(dc, (IWICBitmapSource *)src, 2 /* CACHE_ON_DEMAND */, 0, &is);
    ok(hr == S_OK && is, "CreateImageSourceFromWic: %#lx", hr);
    if (hr != S_OK) { IWICBitmap_Release(src); return; }
    void *p = NULL;
    ok(QI(is, &IID_ImageSourceFromWic, &p) == S_OK && p == is, "QI ID2D1ImageSourceFromWic");
    if (p) REL(p);
    p = NULL;
    ok(QI(is, &IID_ImageSource, &p) == S_OK, "QI ID2D1ImageSource");
    if (p) REL(p);
    p = GARBAGE;
    ok(QI(is, &IID_ID2D1Bitmap, &p) == E_NOINTERFACE && !p, "not a bitmap");
    IWICBitmapSource *got = NULL;
    ((get_source_t)SLOT(is, 8))(is, &got);
    ok(got == (IWICBitmapSource *)src, "GetSource %p", (void *)got);
    if (got) IWICBitmapSource_Release(got);
    D2D1_RECT_U bad = { 2, 0, 1, 1 }, part = { 0, 0, 2, 2 };
    ok(((cache_t)SLOT(is, 6))(is, &bad) == E_INVALIDARG, "EnsureCached(bad rectangle)");
    ok(((cache_t)SLOT(is, 6))(is, &part) == S_OK, "EnsureCached");

    hr = draw_image(is, 4, 4);
    ok(hr == S_OK && at(5, 5) == 0xff0000ff && at(7, 7) == 0xff0000ff && at(8, 8) == 0xff000000 && at(3, 3) == 0xff000000,
       "DrawImage: %#lx %08lx %08lx", hr, at(5, 5), at(8, 8));
    D2D1_RECT_F lb;
    hr = ID2D1DeviceContext_GetImageLocalBounds((ID2D1DeviceContext *)dc, (ID2D1Image *)is, &lb);
    ok(hr == S_OK && same_rect(&lb, 0, 0, 4, 4), "GetImageLocalBounds: %#lx", hr);

    /* the cache goes and comes back */
    ok(((cache_t)SLOT(is, 7))(is, NULL) == S_OK, "TrimCache");
    ok(draw_image(is, 0, 0) == S_OK && at(1, 1) == 0xff0000ff, "drawn after TrimCache %08lx", at(1, 1));
    ok(((offer_t)SLOT(is, 4))(is) == S_OK, "OfferResources");
    BOOL lost = TRUE;
    ok(((reclaim_t)SLOT(is, 5))(is, &lost) == S_OK && !lost, "TryReclaimResources");
    ok(((reclaim_t)SLOT(is, 5))(is, NULL) == E_INVALIDARG, "TryReclaimResources(NULL)");
    ok(draw_image(is, 0, 0) == S_OK && at(1, 1) == 0xff0000ff, "drawn after reclaiming %08lx", at(1, 1));

    /* through an image brush */
    D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, 4, 4 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR };
    ID2D1ImageBrush *ib = NULL;
    hr = ID2D1DeviceContext_CreateImageBrush((ID2D1DeviceContext *)dc, (ID2D1Image *)is, &ip, NULL, &ib);
    ok(hr == S_OK && ib, "CreateImageBrush: %#lx", hr);
    if (ib) {
        D2D1_RECT_F r = { 16, 16, 24, 24 };
        begin(0, 0, 0, D2D1_ANTIALIAS_MODE_ALIASED);
        ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)ib);
        ok(finish() == S_OK && at(20, 20) == 0xff0000ff && at(25, 25) == 0xff000000, "image brush %08lx", at(20, 20));
        REL(ib);
    }
    ok(REL(is) == 0, "the image source goes");

    /* RELEASE_SOURCE: decoded at once, the source let go of */
    hr = create(dc, (IWICBitmapSource *)src, 1, D2D1_ALPHA_MODE_PREMULTIPLIED, &is);
    ok(hr == S_OK, "released source: %#lx", hr);
    if (hr == S_OK) {
        got = GARBAGE;
        ((get_source_t)SLOT(is, 8))(is, &got);
        ok(!got, "GetSource after RELEASE_SOURCE %p", (void *)got);
        ok(((cache_t)SLOT(is, 7))(is, NULL) == S_OK, "TrimCache keeps what cannot be read again");
        ok(draw_image(is, 2, 2) == S_OK && at(3, 3) == 0xff0000ff, "drawn %08lx", at(3, 3));
        REL(is);
    }

    /* another factory's image source: its cache is under that factory's lock */
    ID2D1Factory *f2 = NULL;
    IWICBitmap *wb2 = NULL;
    ID2D1RenderTarget *rt2 = NULL;
    void *dc2 = NULL, *is2 = NULL;
    D2D1_RENDER_TARGET_PROPERTIES rp = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, 0 };
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&f2);
    if (SUCCEEDED(hr)) hr = IWICImagingFactory_CreateBitmap(wf, W, W, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb2);
    if (SUCCEEDED(hr)) hr = ID2D1Factory_CreateWicBitmapRenderTarget(f2, wb2, &rp, &rt2);
    if (SUCCEEDED(hr)) hr = QI(rt2, &IID_DC3, &dc2);
    if (SUCCEEDED(hr)) hr = ((create_src_t)SLOT(dc2, CREATE_IMAGE_SOURCE_WIC))(dc2, (IWICBitmapSource *)src, 0, 0, &is2);
    ok(hr == S_OK && is2, "another factory's image source: %#lx", hr);
    if (is2) {
        ok((hr = draw_image(is2, 0, 0)) == D2DERR_WRONG_FACTORY && at(1, 1) == 0xff000000, "DrawImage of another factory's image source: %#lx", hr);
        hr = ID2D1DeviceContext_GetImageLocalBounds((ID2D1DeviceContext *)dc, (ID2D1Image *)is2, &lb);
        ok(hr == D2DERR_WRONG_FACTORY, "GetImageLocalBounds of another factory's image source: %#lx", hr);
        /* its own (multithreaded) factory draws it */
        ID2D1RenderTarget_BeginDraw(rt2);
        ID2D1DeviceContext_DrawImage((ID2D1DeviceContext *)dc2, (ID2D1Image *)is2, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        ok((hr = ID2D1RenderTarget_EndDraw(rt2, NULL, NULL)) == S_OK, "DrawImage on its own factory: %#lx", hr);
        REL(is2);
    }
    /* and its command list: playing or measuring it takes that factory's lock */
    ID2D1CommandList *list2 = NULL;
    if (dc2 && SUCCEEDED(ID2D1DeviceContext_CreateCommandList((ID2D1DeviceContext *)dc2, &list2))) {
        ID2D1Image *t2 = NULL;
        D2D1_RECT_F r = { 0, 0, 4, 4 };
        ID2D1DeviceContext_GetTarget((ID2D1DeviceContext *)dc2, &t2);
        ID2D1DeviceContext_SetTarget((ID2D1DeviceContext *)dc2, (ID2D1Image *)list2);
        ID2D1RenderTarget_BeginDraw(rt2);
        ID2D1RenderTarget_Clear(rt2, NULL);
        ok(ID2D1RenderTarget_EndDraw(rt2, NULL, NULL) == S_OK && ((offer_t)SLOT(list2, 5))(list2) /* Close */ == S_OK, "another factory's list");
        ID2D1DeviceContext_SetTarget((ID2D1DeviceContext *)dc2, t2);
        if (t2) ID2D1Image_Release(t2);
        ok((hr = draw_image(list2, 0, 0)) == D2DERR_WRONG_FACTORY, "DrawImage of another factory's list: %#lx", hr);
        hr = ID2D1DeviceContext_GetImageLocalBounds((ID2D1DeviceContext *)dc, (ID2D1Image *)list2, &lb);
        ok(hr == D2DERR_WRONG_FACTORY, "GetImageLocalBounds of another factory's list: %#lx", hr);
        begin(0, 0, 0, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        ID2D1DeviceContext_DrawImage((ID2D1DeviceContext *)dc, (ID2D1Image *)list2, NULL, &r, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        ok((hr = finish()) == D2DERR_WRONG_FACTORY, "DrawImage of another factory's list with a rectangle: %#lx", hr);
        REL(list2);
    }
    if (dc2) REL(dc2);
    if (rt2) ID2D1RenderTarget_Release(rt2);
    if (wb2) IWICBitmap_Release(wb2);
    if (f2) ID2D1Factory_Release(f2);
    ok(IWICBitmap_Release(src) == 0, "nothing keeps the WIC source");
}

/* ---- command lists: recorded, played back ---- */
static void test_command_list(void)
{
    ID2D1DeviceContext *c = dc;
    ID2D1CommandList *list = NULL;
    void *b = NULL, *ink = NULL;
    ID2D1Bitmap *bmp = two_colours();
    INK_SEG seg = { { 20, 24, 2 }, { 24, 24, 2 }, { 28, 24, 2 } };
    D2D1_RECT_F d = { 0, 0, 8, 8 };
    D2D1_RECT_U s = { 2, 0, 4, 4 };
    if (FAILED(ID2D1DeviceContext_CreateCommandList(c, &list)) || !bmp ||
        FAILED(((create_batch_t)SLOT(dc, CREATE_SPRITE_BATCH))(dc, &b)) || !(ink = make_ink((INK_POINT){ 16, 24, 2 }, &seg, 1))) {
        ok(0, "command list setup");
        return;
    }
    ADD_SPRITES(b, 1, &d, &s, NULL, NULL, sizeof d, sizeof s, 0, 0);
    ID2D1Image *target = NULL;
    ID2D1DeviceContext_GetTarget(c, &target);
    ID2D1DeviceContext_SetTarget(c, (ID2D1Image *)list);
    ID2D1RenderTarget_BeginDraw(rt);
    ((draw_batch_t)SLOT(dc, DRAW_SPRITE_BATCH))(dc, b, 0, 1, bmp, 0, 0);   /* antialiased: refused */
    HRESULT hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    ok(hr == WRONG_STATE, "an antialiased sprite batch into a list: %#lx", hr);
    REL(list);
    list = NULL;
    ID2D1DeviceContext_CreateCommandList(c, &list);
    ID2D1DeviceContext_SetTarget(c, (ID2D1Image *)list);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ((draw_batch_t)SLOT(dc, DRAW_SPRITE_BATCH))(dc, b, 0, 1, bmp, 0, 0);
    ((draw_ink_t)SLOT(dc, DRAW_INK))(dc, ink, (ID2D1Brush *)white, NULL);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    ok(hr == S_OK, "recorded: %#lx", hr);
    ok(((offer_t)SLOT(list, 5))(list) /* ID2D1CommandList::Close */ == S_OK, "Close");
    ID2D1DeviceContext_SetTarget(c, target);
    hr = draw_image(list, 0, 0);
    ok(hr == S_OK && at(4, 4) == 0xff00ff00 && at(24, 24) == 0xffffffff && at(4, 12) == 0xff000000, "played back: %#lx %08lx %08lx",
       hr, at(4, 4), at(24, 24));
    D2D1_RECT_F lb;
    hr = ID2D1DeviceContext_GetImageLocalBounds(c, (ID2D1Image *)list, &lb);
    ok(hr == S_OK && same_rect(&lb, 0, 0, 30, 26), "list bounds: %#lx {%g %g %g %g}", hr, lb.left, lb.top, lb.right, lb.bottom);
    if (target) ID2D1Image_Release(target);
    REL(list);
    REL(ink); REL(b); REL(bmp);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&factory);
    ok(hr == S_OK, "D2D1CreateFactory: %#lx", hr);
    if (SUCCEEDED(hr)) hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf);
    if (SUCCEEDED(hr)) hr = IWICImagingFactory_CreateBitmap(wf, W, W, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb);
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, 0 };
    if (SUCCEEDED(hr)) hr = ID2D1Factory_CreateWicBitmapRenderTarget(factory, wb, &p, &rt);
    if (SUCCEEDED(hr)) hr = QI(rt, &IID_DC3, &dc);
    ok(hr == S_OK && dc, "a WIC target's ID2D1DeviceContext3: %#lx", hr);
    D2D1_COLOR_F one = { 1, 1, 1, 1 };
    if (dc) hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &one, NULL, &white);
    if (dc && white) {
        test_sprite_api();
        test_sprite_drawing();
        test_ink_api();
        test_ink_drawing();
        test_image_source();
        test_command_list();
        ID2D1SolidColorBrush_Release(white);
    }
    if (dc) REL(dc);
    if (rt) ID2D1RenderTarget_Release(rt);
    if (wb) IWICBitmap_Release(wb);
    if (wf) IWICImagingFactory_Release(wf);
    if (factory) ok(ID2D1Factory_Release(factory) == 0, "nothing keeps the factory");
    if (SUCCEEDED(co)) CoUninitialize();
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "D2D1 INK FAIL" : "D2D1 INK OK");
    return failures ? 1 : 0;
}
