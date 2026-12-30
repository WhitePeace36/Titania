/* Topic 520: comctl32 v6 parity (DrawShadowText, ImageList_CoCreateInstance, ImageList_WriteEx, ImageList_ReadEx) */
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <commoncontrols.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [%d]: %s\n", __LINE__, msg); fails++; } \
} while (0)

static const GUID kCLSID_ImageList = { 0x7c476ba2, 0x02b1, 0x48f4, { 0x80, 0x48, 0xb2, 0x46, 0x19, 0xdd, 0xc0, 0x58 } };
static const GUID kIID_IImageList  = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
static const GUID kIID_IImageList2 = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };
static const GUID kIID_IUnknown    = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kGUID_Bogus      = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef int (WINAPI *pfn_DrawShadowText)(HDC, LPCWSTR, UINT, RECT *, DWORD, COLORREF, COLORREF, int, int);
typedef HRESULT (WINAPI *pfn_ImageList_CoCreateInstance)(const GUID *, const IUnknown *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_ImageList_WriteEx)(HIMAGELIST, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_ImageList_ReadEx)(DWORD, IStream *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_HIMAGELIST_QueryInterface)(HIMAGELIST, const GUID *, void **);
typedef DWORD (WINAPI *pfn_ImageList_GetFlags)(HIMAGELIST);

typedef struct {
    const struct Iml2Vtbl *lpVtbl;
} Iml2Obj;

struct Iml2Vtbl {
    HRESULT (WINAPI *QueryInterface)(Iml2Obj *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(Iml2Obj *);
    ULONG   (WINAPI *Release)(Iml2Obj *);
    HRESULT (WINAPI *Add)(Iml2Obj *, HBITMAP, HBITMAP, int *);
    HRESULT (WINAPI *ReplaceIcon)(Iml2Obj *, int, HICON, int *);
    HRESULT (WINAPI *SetOverlayImage)(Iml2Obj *, int, int);
    HRESULT (WINAPI *Replace)(Iml2Obj *, int, HBITMAP, HBITMAP);
    HRESULT (WINAPI *AddMasked)(Iml2Obj *, HBITMAP, COLORREF, int *);
    HRESULT (WINAPI *Draw)(Iml2Obj *, IMAGELISTDRAWPARAMS *);
    HRESULT (WINAPI *Remove)(Iml2Obj *, int);
    HRESULT (WINAPI *GetIcon)(Iml2Obj *, int, UINT, HICON *);
    HRESULT (WINAPI *GetImageInfo)(Iml2Obj *, int, IMAGEINFO *);
    HRESULT (WINAPI *Copy)(Iml2Obj *, int, IUnknown *, int, UINT);
    HRESULT (WINAPI *Merge)(Iml2Obj *, int, IUnknown *, int, int, int, const GUID *, void **);
    HRESULT (WINAPI *Clone)(Iml2Obj *, const GUID *, void **);
    HRESULT (WINAPI *GetImageRect)(Iml2Obj *, int, RECT *);
    HRESULT (WINAPI *GetIconSize)(Iml2Obj *, int *, int *);
    HRESULT (WINAPI *SetIconSize)(Iml2Obj *, int, int);
    HRESULT (WINAPI *GetImageCount)(Iml2Obj *, int *);
    HRESULT (WINAPI *SetImageCount)(Iml2Obj *, UINT);
    HRESULT (WINAPI *SetBkColor)(Iml2Obj *, COLORREF, COLORREF *);
    HRESULT (WINAPI *GetBkColor)(Iml2Obj *, COLORREF *);
    HRESULT (WINAPI *BeginDrag)(Iml2Obj *, int, int, int);
    HRESULT (WINAPI *EndDrag)(Iml2Obj *);
    HRESULT (WINAPI *DragEnter)(Iml2Obj *, HWND, int, int);
    HRESULT (WINAPI *DragLeave)(Iml2Obj *, HWND);
    HRESULT (WINAPI *DragMove)(Iml2Obj *, int, int);
    HRESULT (WINAPI *SetDragCursorImage)(Iml2Obj *, IUnknown *, int, int, int);
    HRESULT (WINAPI *DragShowNolock)(Iml2Obj *, BOOL);
    HRESULT (WINAPI *GetDragImage)(Iml2Obj *, POINT *, POINT *, const GUID *, void **);
    HRESULT (WINAPI *GetItemFlags)(Iml2Obj *, int, DWORD *);
    HRESULT (WINAPI *GetOverlayImage)(Iml2Obj *, int, int *);
    /* IImageList2 */
    HRESULT (WINAPI *Resize)(Iml2Obj *, int, int);
    HRESULT (WINAPI *GetOriginalSize)(Iml2Obj *, int, DWORD, int *, int *);
    HRESULT (WINAPI *SetOriginalSize)(Iml2Obj *, int, int, int);
    HRESULT (WINAPI *SetCallback)(Iml2Obj *, IUnknown *);
    HRESULT (WINAPI *GetCallback)(Iml2Obj *, const GUID *, void **);
    HRESULT (WINAPI *ForceImagePresent)(Iml2Obj *, int, DWORD);
    HRESULT (WINAPI *DiscardImages)(Iml2Obj *, int, int, DWORD);
    HRESULT (WINAPI *PreloadImages)(Iml2Obj *, IMAGELISTDRAWPARAMS *);
    HRESULT (WINAPI *GetStatistics)(Iml2Obj *, IMAGELISTSTATS *);
    HRESULT (WINAPI *Initialize)(Iml2Obj *, int, int, UINT, int, int);
    HRESULT (WINAPI *Replace2)(Iml2Obj *, int, HBITMAP, HBITMAP, IUnknown *, DWORD);
    HRESULT (WINAPI *ReplaceFromImageList)(Iml2Obj *, int, Iml2Obj *, int, IUnknown *, DWORD);
};

static HBITMAP make_solid_dib(int w, int h, uint32_t bgra)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    DeleteDC(dc);
    if (bm && bits) {
        uint32_t *px = (uint32_t *)bits;
        for (int i = 0; i < w * h; i++) px[i] = bgra;
    }
    return bm;
}

static HBITMAP make_corner_mask_1bpp(int w, int h)
{
    /* 1-bpp ImageList mask (Win11 convention: 1/white = transparent, 0/black = opaque):
     * top-left 4x4 white (transparent), rest black (opaque) */
    HBITMAP bm = CreateBitmap(w, h, 1, 1, NULL);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, bm);
    HBRUSH blk = CreateSolidBrush(RGB(0, 0, 0));
    HBRUSH wht = CreateSolidBrush(RGB(255, 255, 255));
    RECT full = { 0, 0, w, h };
    RECT hole = { 0, 0, 4, 4 };
    FillRect(dc, &full, blk);
    FillRect(dc, &hole, wht);
    SelectObject(dc, old);
    DeleteObject(blk);
    DeleteObject(wht);
    DeleteDC(dc);
    return bm;
}

static void test_draw_shadow_text(HMODULE cc)
{
    pfn_DrawShadowText pDST = (pfn_DrawShadowText)GetProcAddress(cc, "DrawShadowText");
    CHECK(pDST != NULL, "GetProcAddress(DrawShadowText)");
    if (!pDST) return;

    const int W = 200, H = 80;
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    uint32_t *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP dib = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(dc != NULL && dib != NULL && bits != NULL, "DrawShadowText DIB setup");
    if (!dc || !dib || !bits) return;
    HGDIOBJ old_bm = SelectObject(dc, dib);

    /* Error / misuse paths */
    RECT rc = { 20, 20, 180, 60 };
    CHECK(pDST(NULL, L"Hi", (UINT)-1, &rc, 0, RGB(0, 0, 0), RGB(0, 0, 0), 2, 2) == 0, "DST NULL hdc");
    CHECK(pDST((HDC)(INT_PTR)0xDEAD, L"Hi", (UINT)-1, &rc, 0, RGB(0, 0, 0), RGB(0, 0, 0), 2, 2) == 0, "DST invalid hdc");
    CHECK(pDST(dc, NULL, (UINT)-1, &rc, 0, RGB(0, 0, 0), RGB(0, 0, 0), 2, 2) == 0, "DST NULL text");
    CHECK(pDST(dc, L"Hi", (UINT)-1, NULL, 0, RGB(0, 0, 0), RGB(0, 0, 0), 2, 2) == 0, "DST NULL rect");
    CHECK(pDST(dc, L"Hi", 0, &rc, 0, RGB(0, 0, 0), RGB(0, 0, 0), 2, 2) == 0, "DST cch == 0");
    CHECK(pDST(dc, L"", (UINT)-1, &rc, 0, RGB(0, 0, 0), RGB(0, 0, 0), 2, 2) == 0, "DST empty string");
    CHECK(pDST(dc, L"Hi", 0x80000000u, &rc, 0, RGB(0, 0, 0), RGB(0, 0, 0), 2, 2) == 0, "DST cch > INT_MAX");

    /* Fill white background and verify DT_CALCRECT measures without drawing */
    for (int i = 0; i < W * H; i++) bits[i] = 0x00FFFFFFu;
    RECT calc_full = { 10, 10, 10, 10 };
    int h_full = pDST(dc, L"HelloWorld", (UINT)-1, &calc_full, DT_CALCRECT | DT_SINGLELINE, RGB(255, 0, 0), RGB(0, 0, 255), 3, 3);
    CHECK(h_full > 0, "DST DT_CALCRECT full height > 0");
    CHECK(calc_full.right > calc_full.left && calc_full.bottom > calc_full.top, "DST DT_CALCRECT expands rect");

    int touched = 0;
    for (int i = 0; i < W * H; i++) if ((bits[i] & 0x00FFFFFFu) != 0x00FFFFFFu) touched++;
    CHECK(touched == 0, "DST DT_CALCRECT draws zero pixels");

    RECT calc_short = { 10, 10, 10, 10 };
    int h_short = pDST(dc, L"HelloWorld", 2, &calc_short, DT_CALCRECT | DT_SINGLELINE, RGB(255, 0, 0), RGB(0, 0, 255), 3, 3);
    CHECK(h_short > 0 && (calc_short.right - calc_short.left) < (calc_full.right - calc_full.left),
          "DST explicit cch=2 narrower than full string");

    /* cch larger than NUL-terminated length stops at NUL safely */
    RECT calc_over = { 10, 10, 10, 10 };
    int h_over = pDST(dc, L"Hi", 100, &calc_over, DT_CALCRECT | DT_SINGLELINE, RGB(255, 0, 0), RGB(0, 0, 255), 2, 2);
    RECT calc_exact = { 10, 10, 10, 10 };
    int h_exact = pDST(dc, L"Hi", 2, &calc_exact, DT_CALCRECT | DT_SINGLELINE, RGB(255, 0, 0), RGB(0, 0, 255), 2, 2);
    CHECK(h_over == h_exact && calc_over.right == calc_exact.right, "DST cch > wcslen stops at NUL");

    /* DC state preservation + positive offset (+4, +4) pixel check */
    SetBkMode(dc, OPAQUE);
    SetTextColor(dc, RGB(12, 34, 56));
    RECT draw_rc = { 20, 20, 180, 60 };
    int ret = pDST(dc, L"HM", (UINT)-1, &draw_rc, DT_LEFT | DT_TOP | DT_SINGLELINE,
                   RGB(255, 0, 0), RGB(0, 0, 255), 4, 4);
    CHECK(ret > 0, "DST draw returns height > 0");
    CHECK(GetBkMode(dc) == OPAQUE, "DST preserves BkMode");
    CHECK(GetTextColor(dc) == RGB(12, 34, 56), "DST preserves TextColor");

    int fg_cnt = 0, sh_cnt = 0;
    int64_t fg_sx = 0, fg_sy = 0, sh_sx = 0, sh_sy = 0;
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            uint32_t px = bits[y * W + x];
            int r = (px >> 16) & 0xFF, g = (px >> 8) & 0xFF, b = px & 0xFF;
            if (r > 180 && g < 120 && b < 120) {
                fg_cnt++; fg_sx += x; fg_sy += y;
            } else if (b > r + 15 && b > g + 15) {
                sh_cnt++; sh_sx += x; sh_sy += y;
            }
        }
    }
    CHECK(fg_cnt > 0, "DST drew red foreground pixels");
    CHECK(sh_cnt > 0, "DST drew alpha-blended blue shadow pixels");
    if (fg_cnt > 0 && sh_cnt > 0) {
        CHECK(sh_sx * fg_cnt > fg_sx * sh_cnt, "DST positive ixOffset shifts shadow right");
        CHECK(sh_sy * fg_cnt > fg_sy * sh_cnt, "DST positive iyOffset shifts shadow down");
    }

    /* Negative offset (-4, -3) shifts shadow up-left */
    for (int i = 0; i < W * H; i++) bits[i] = 0x00FFFFFFu;
    ret = pDST(dc, L"HM", (UINT)-1, &draw_rc, DT_LEFT | DT_TOP | DT_SINGLELINE,
               RGB(255, 0, 0), RGB(0, 0, 255), -4, -3);
    CHECK(ret > 0, "DST negative offset returns height > 0");
    fg_cnt = sh_cnt = 0; fg_sx = fg_sy = sh_sx = sh_sy = 0;
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            uint32_t px = bits[y * W + x];
            int r = (px >> 16) & 0xFF, g = (px >> 8) & 0xFF, b = px & 0xFF;
            if (r > 180 && g < 120 && b < 120) {
                fg_cnt++; fg_sx += x; fg_sy += y;
            } else if (b > r + 15 && b > g + 15) {
                sh_cnt++; sh_sx += x; sh_sy += y;
            }
        }
    }
    CHECK(fg_cnt > 0 && sh_cnt > 0, "DST negative offset drew both fg and shadow");
    if (fg_cnt > 0 && sh_cnt > 0) {
        CHECK(sh_sx * fg_cnt < fg_sx * sh_cnt, "DST negative ixOffset shifts shadow left");
        CHECK(sh_sy * fg_cnt < fg_sy * sh_cnt, "DST negative iyOffset shifts shadow up");
    }

    /* Centered single-line text */
    for (int i = 0; i < W * H; i++) bits[i] = 0x00FFFFFFu;
    RECT center_rc = { 0, 0, W, H };
    ret = pDST(dc, L"OK", (UINT)-1, &center_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE,
               RGB(0, 180, 0), RGB(0, 0, 0), 2, 2);
    CHECK(ret > 0, "DST centered draw returns height > 0");

    SelectObject(dc, old_bm);
    DeleteObject(dib);
    DeleteDC(dc);
}

static void test_imagelist_cocreateinstance(HMODULE cc)
{
    pfn_ImageList_CoCreateInstance pCoCreate = (pfn_ImageList_CoCreateInstance)GetProcAddress(cc, "ImageList_CoCreateInstance");
    pfn_HIMAGELIST_QueryInterface pQI = (pfn_HIMAGELIST_QueryInterface)GetProcAddress(cc, "HIMAGELIST_QueryInterface");
    CHECK(pCoCreate != NULL, "GetProcAddress(ImageList_CoCreateInstance)");
    if (!pCoCreate) return;

    void *pv = (void *)(INT_PTR)0x1234;
    CHECK(pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, NULL) == E_POINTER, "IL_CoCreate NULL ppv -> E_POINTER");

    pv = (void *)(INT_PTR)0x1234;
    CHECK(pCoCreate(NULL, NULL, &kIID_IImageList2, &pv) == E_INVALIDARG && pv == NULL, "IL_CoCreate NULL rclsid -> E_INVALIDARG");

    pv = (void *)(INT_PTR)0x1234;
    CHECK(pCoCreate(&kCLSID_ImageList, NULL, NULL, &pv) == E_INVALIDARG && pv == NULL, "IL_CoCreate NULL riid -> E_INVALIDARG");

    pv = (void *)(INT_PTR)0x1234;
    CHECK(pCoCreate(&kCLSID_ImageList, (const IUnknown *)(INT_PTR)0x1000, &kIID_IImageList2, &pv) == CLASS_E_NOAGGREGATION && pv == NULL,
          "IL_CoCreate punkOuter != NULL -> CLASS_E_NOAGGREGATION");

    pv = (void *)(INT_PTR)0x1234;
    CHECK(pCoCreate(&kGUID_Bogus, NULL, &kIID_IImageList2, &pv) == CLASS_E_CLASSNOTAVAILABLE && pv == NULL,
          "IL_CoCreate wrong CLSID -> CLASS_E_CLASSNOTAVAILABLE");

    pv = (void *)(INT_PTR)0x1234;
    CHECK(pCoCreate(&kCLSID_ImageList, NULL, &kGUID_Bogus, &pv) == E_NOINTERFACE && pv == NULL,
          "IL_CoCreate wrong IID -> E_NOINTERFACE");

    /* Create via IID_IImageList2 */
    Iml2Obj *iml2 = NULL;
    CHECK(pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, (void **)&iml2) == S_OK && iml2 != NULL,
          "IL_CoCreate IID_IImageList2");
    if (iml2) {
        int cnt = -1, cx = -1, cy = -1;
        CHECK(iml2->lpVtbl->GetImageCount(iml2, &cnt) == S_OK && cnt == 0, "uninit GetImageCount == 0");
        CHECK(iml2->lpVtbl->GetIconSize(iml2, &cx, &cy) == S_OK && cx == 0 && cy == 0, "uninit GetIconSize == 0,0");

        IMAGELISTSTATS st;
        memset(&st, 0, sizeof(st));
        st.cbSize = sizeof(st);
        CHECK(iml2->lpVtbl->GetStatistics(iml2, &st) == S_OK && st.cAlloc == 0 && st.cUsed == 0, "uninit GetStatistics == 0");

        /* Invalid Initialize calls */
        CHECK(iml2->lpVtbl->Initialize(iml2, 0, 16, ILC_COLOR32, 4, 4) == E_INVALIDARG, "Initialize cx=0 -> E_INVALIDARG");
        CHECK(iml2->lpVtbl->Initialize(iml2, 16, -1, ILC_COLOR32, 4, 4) == E_INVALIDARG, "Initialize cy<0 -> E_INVALIDARG");
        CHECK(iml2->lpVtbl->Initialize(iml2, 16, 16, ILC_COLOR32, -1, 4) == E_INVALIDARG, "Initialize initial<0 -> E_INVALIDARG");

        /* Valid Initialize + Add + GetOriginalSize + SetOriginalSize */
        CHECK(iml2->lpVtbl->Initialize(iml2, 16, 16, ILC_COLOR32 | ILC_MASK, 4, 4) == S_OK, "Initialize 16x16");
        CHECK(iml2->lpVtbl->GetIconSize(iml2, &cx, &cy) == S_OK && cx == 16 && cy == 16, "GetIconSize 16x16");

        HBITMAP bm = make_solid_dib(16, 16, 0xFF00CC44u);
        HBITMAP mk = make_corner_mask_1bpp(16, 16);
        int idx = -1;
        CHECK(iml2->lpVtbl->Add(iml2, bm, mk, &idx) == S_OK && idx == 0, "IImageList2::Add");
        CHECK(iml2->lpVtbl->GetImageCount(iml2, &cnt) == S_OK && cnt == 1, "GetImageCount == 1");

        CHECK(iml2->lpVtbl->SetOriginalSize(iml2, 0, 48, 32) == S_OK, "SetOriginalSize 48x32");
        int ox = 0, oy = 0;
        CHECK(iml2->lpVtbl->GetOriginalSize(iml2, 0, 0, &ox, &oy) == S_OK && ox == 48 && oy == 32, "GetOriginalSize 48x32");

        /* Cast IImageList2* directly to HIMAGELIST (v6 parity) */
        CHECK(ImageList_GetImageCount((HIMAGELIST)iml2) == 1, "HIMAGELIST cast ImageList_GetImageCount == 1");
        cx = cy = 0;
        CHECK(ImageList_GetIconSize((HIMAGELIST)iml2, &cx, &cy) && cx == 16 && cy == 16, "HIMAGELIST cast GetIconSize");
        Iml2Obj *qi_same = NULL;
        CHECK(pQI && pQI((HIMAGELIST)iml2, &kIID_IImageList, (void **)&qi_same) == S_OK && qi_same == iml2,
              "HIMAGELIST_QueryInterface on CoCreated IImageList preserves COM identity");
        if (qi_same) qi_same->lpVtbl->Release(qi_same);

        /* Second list + ReplaceFromImageList */
        Iml2Obj *iml_src = NULL;
        CHECK(pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, (void **)&iml_src) == S_OK && iml_src != NULL,
              "IL_CoCreate second list");
        if (iml_src) {
            CHECK(iml_src->lpVtbl->Initialize(iml_src, 16, 16, ILC_COLOR32 | ILC_MASK, 2, 2) == S_OK, "second Initialize");
            HBITMAP bm2 = make_solid_dib(16, 16, 0xFF2244EEu);
            int idx2 = -1;
            CHECK(iml_src->lpVtbl->Add(iml_src, bm2, NULL, &idx2) == S_OK && idx2 == 0, "second Add");
            CHECK(iml2->lpVtbl->ReplaceFromImageList(iml2, 0, iml_src, 0, NULL, 0) == S_OK, "ReplaceFromImageList");
            DeleteObject(bm2);
            CHECK(iml_src->lpVtbl->Release(iml_src) == 0, "second Release == 0");
        }

        DeleteObject(bm);
        DeleteObject(mk);
        CHECK(iml2->lpVtbl->Release(iml2) == 0, "first Release == 0");
    }

    /* Also test CoCreateInstance(CLSID_ImageList, ...) via ole32 COM class registry */
    HRESULT cohr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(cohr), "CoInitializeEx");
    Iml2Obj *co_iml = NULL;
    CHECK(CoCreateInstance(&kCLSID_ImageList, NULL, CLSCTX_INPROC_SERVER, &kIID_IImageList2, (void **)&co_iml) == S_OK && co_iml != NULL,
          "CoCreateInstance(CLSID_ImageList, IID_IImageList2)");
    if (co_iml) {
        CHECK(co_iml->lpVtbl->Initialize(co_iml, 24, 24, ILC_COLOR32, 2, 2) == S_OK, "CoCreateInstance Initialize");
        int cx = 0, cy = 0;
        CHECK(co_iml->lpVtbl->GetIconSize(co_iml, &cx, &cy) == S_OK && cx == 24 && cy == 24, "CoCreateInstance GetIconSize 24x24");
        CHECK(co_iml->lpVtbl->Release(co_iml) == 0, "CoCreateInstance Release == 0");
    }
    if (SUCCEEDED(cohr)) CoUninitialize();
}

static uint32_t sample_drawn_pixel(HIMAGELIST himl, int idx, int px, int py, uint32_t bg_bgra)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    uint32_t *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP dib = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HGDIOBJ old = SelectObject(dc, dib);
    for (int i = 0; i < 16 * 16; i++) bits[i] = bg_bgra;
    ImageList_DrawEx(himl, idx, dc, 0, 0, 16, 16, CLR_NONE, CLR_NONE, ILD_TRANSPARENT);
    uint32_t out = bits[py * 16 + px];
    SelectObject(dc, old);
    DeleteObject(dib);
    DeleteDC(dc);
    return out;
}

static void test_imagelist_writeex_readex(HMODULE cc)
{
    pfn_ImageList_WriteEx pWriteEx = (pfn_ImageList_WriteEx)GetProcAddress(cc, "ImageList_WriteEx");
    pfn_ImageList_ReadEx pReadEx = (pfn_ImageList_ReadEx)GetProcAddress(cc, "ImageList_ReadEx");
    pfn_ImageList_CoCreateInstance pCoCreate = (pfn_ImageList_CoCreateInstance)GetProcAddress(cc, "ImageList_CoCreateInstance");
    pfn_ImageList_GetFlags pGetFlags = (pfn_ImageList_GetFlags)GetProcAddress(cc, "ImageList_GetFlags");
    CHECK(pWriteEx != NULL, "GetProcAddress(ImageList_WriteEx)");
    CHECK(pReadEx != NULL, "GetProcAddress(ImageList_ReadEx)");
    CHECK(pGetFlags != NULL, "GetProcAddress(ImageList_GetFlags)");
    if (!pWriteEx || !pReadEx || !pGetFlags) return;

    const UINT kFlagsV6 = ILC_COLOR32 | ILC_MASK | 0x00010000u /* ILC_ORIGINALSIZE */;
    HIMAGELIST himl = ImageList_Create(16, 16, kFlagsV6, 4, 4);
    CHECK(himl != NULL, "ImageList_Create for WriteEx");
    HBITMAP bm0 = make_solid_dib(16, 16, 0xFF00DD22u); /* green */
    HBITMAP mk0 = make_corner_mask_1bpp(16, 16);       /* 4x4 top-left transparent */
    HBITMAP bm1 = make_solid_dib(16, 16, 0xFF2233EEu); /* blue-ish (R=0x22, G=0x33, B=0xEE) */
    CHECK(ImageList_Add(himl, bm0, mk0) == 0, "Add image 0");
    CHECK(ImageList_Add(himl, bm1, NULL) == 1, "Add image 1");
    ImageList_SetBkColor(himl, RGB(10, 20, 30));
    CHECK(ImageList_SetOverlayImage(himl, 0, 1), "SetOverlayImage 1 -> 0");
    CHECK(ImageList_SetOverlayImage(himl, 1, 7), "SetOverlayImage 7 -> 1");

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (!stm) return;

    /* Error / misuse checks */
    CHECK(pWriteEx(NULL, ILP_NORMAL, stm) == E_INVALIDARG, "WriteEx NULL himl -> E_INVALIDARG");
    CHECK(pWriteEx(himl, ILP_NORMAL, NULL) == E_INVALIDARG, "WriteEx NULL stm -> E_INVALIDARG");
    CHECK(pWriteEx(himl, 2, stm) == E_INVALIDARG, "WriteEx invalid flags=2 -> E_INVALIDARG");
    CHECK(pWriteEx(himl, 0xFFFFFFFFu, stm) == E_INVALIDARG, "WriteEx invalid flags=~0 -> E_INVALIDARG");

    void *pv = (void *)(INT_PTR)0x1234;
    CHECK(pReadEx(ILP_NORMAL, stm, &kIID_IImageList2, NULL) == E_POINTER, "ReadEx NULL ppv -> E_POINTER");
    CHECK(pReadEx(2, stm, &kIID_IImageList2, &pv) == E_INVALIDARG && pv == NULL, "ReadEx invalid flags -> E_INVALIDARG");
    pv = (void *)(INT_PTR)0x1234;
    CHECK(pReadEx(ILP_NORMAL, NULL, &kIID_IImageList2, &pv) == E_INVALIDARG && pv == NULL, "ReadEx NULL stm -> E_INVALIDARG");
    pv = (void *)(INT_PTR)0x1234;
    CHECK(pReadEx(ILP_NORMAL, stm, NULL, &pv) == E_INVALIDARG && pv == NULL, "ReadEx NULL riid -> E_INVALIDARG");
    pv = (void *)(INT_PTR)0x1234;
    CHECK(pReadEx(ILP_NORMAL, stm, &kGUID_Bogus, &pv) == E_NOINTERFACE && pv == NULL, "ReadEx bad riid -> E_NOINTERFACE");

    /* ILP_NORMAL round-trip */
    CHECK(pWriteEx(himl, ILP_NORMAL, stm) == S_OK, "ImageList_WriteEx(ILP_NORMAL)");
    STATSTG stg_norm;
    memset(&stg_norm, 0, sizeof(stg_norm));
    CHECK(IStream_Stat(stm, &stg_norm, STATFLAG_NONAME) == S_OK && stg_norm.cbSize.QuadPart > 64, "ILP_NORMAL stream non-empty");

    /* Verify "IL" header magic & v6 version */
    LARGE_INTEGER zero; zero.QuadPart = 0;
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    uint16_t hdr_words[2] = { 0, 0 };
    ULONG rd = 0;
    CHECK(IStream_Read(stm, hdr_words, sizeof(hdr_words), &rd) == S_OK && rd == 4, "read magic/ver");
    CHECK(hdr_words[0] == 0x4C49u && hdr_words[1] == 0x0600u, "ILP_NORMAL magic='IL' ver=0x0600");

    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    Iml2Obj *rd_norm = NULL;
    CHECK(pReadEx(ILP_NORMAL, stm, &kIID_IImageList2, (void **)&rd_norm) == S_OK && rd_norm != NULL,
          "ImageList_ReadEx(ILP_NORMAL, IID_IImageList2)");
    if (rd_norm) {
        int cnt = 0, cx = 0, cy = 0, ov1 = -1, ov7 = -1;
        COLORREF bk = 0;
        CHECK(rd_norm->lpVtbl->GetImageCount(rd_norm, &cnt) == S_OK && cnt == 2, "ILP_NORMAL count == 2");
        CHECK(rd_norm->lpVtbl->GetIconSize(rd_norm, &cx, &cy) == S_OK && cx == 16 && cy == 16, "ILP_NORMAL size 16x16");
        CHECK(rd_norm->lpVtbl->GetBkColor(rd_norm, &bk) == S_OK && bk == RGB(10, 20, 30), "ILP_NORMAL bk preserved");
        CHECK(pGetFlags((HIMAGELIST)rd_norm) == kFlagsV6, "ILP_NORMAL full 32-bit flags preserved");
        CHECK(rd_norm->lpVtbl->GetOverlayImage(rd_norm, 1, &ov1) == S_OK && ov1 == 0, "ILP_NORMAL overlay 1 preserved");
        CHECK(rd_norm->lpVtbl->GetOverlayImage(rd_norm, 7, &ov7) == S_OK && ov7 == 1, "ILP_NORMAL overlay 7 preserved");

        /* Pixel & mask round-trip check */
        uint32_t bg = 0x00AA55AAu;
        uint32_t p_trans = sample_drawn_pixel((HIMAGELIST)rd_norm, 0, 1, 1, bg);
        uint32_t p_opaque = sample_drawn_pixel((HIMAGELIST)rd_norm, 0, 8, 8, bg);
        uint32_t p_img1 = sample_drawn_pixel((HIMAGELIST)rd_norm, 1, 8, 8, bg);
        CHECK((p_trans & 0x00FFFFFFu) == bg, "ILP_NORMAL mask transparency preserved at (1,1)");
        CHECK((p_opaque & 0x00FFFFFFu) == 0x0000DD22u, "ILP_NORMAL image 0 green pixel preserved at (8,8)");
        CHECK((p_img1 & 0x00FFFFFFu) == 0x002233EEu, "ILP_NORMAL image 1 blue pixel preserved at (8,8)");

        CHECK(rd_norm->lpVtbl->Release(rd_norm) == 0, "rd_norm Release");
    }

    /* Classic ImageList_Read also reads ILP_NORMAL stream */
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    HIMAGELIST rd_classic = ImageList_Read(stm);
    CHECK(rd_classic != NULL && ImageList_GetImageCount(rd_classic) == 2, "ImageList_Read reads ILP_NORMAL stream");
    if (rd_classic) ImageList_Destroy(rd_classic);
    IStream_Release(stm);

    /* ILP_DOWNLEVEL round-trip */
    IStream *stm_dl = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm_dl) == S_OK && stm_dl != NULL, "CreateStreamOnHGlobal downlevel");
    if (stm_dl) {
        CHECK(pWriteEx(himl, ILP_DOWNLEVEL, stm_dl) == S_OK, "ImageList_WriteEx(ILP_DOWNLEVEL)");
        STATSTG stg_dl;
        memset(&stg_dl, 0, sizeof(stg_dl));
        CHECK(IStream_Stat(stm_dl, &stg_dl, STATFLAG_NONAME) == S_OK && stg_dl.cbSize.QuadPart < stg_norm.cbSize.QuadPart,
              "ILP_DOWNLEVEL stream strictly smaller than ILP_NORMAL");

        IStream_Seek(stm_dl, zero, STREAM_SEEK_SET, NULL);
        hdr_words[0] = hdr_words[1] = 0;
        CHECK(IStream_Read(stm_dl, hdr_words, sizeof(hdr_words), &rd) == S_OK && rd == 4, "read dl magic/ver");
        CHECK(hdr_words[0] == 0x4C49u && hdr_words[1] == 0x0101u, "ILP_DOWNLEVEL magic='IL' ver=0x0101");

        IStream_Seek(stm_dl, zero, STREAM_SEEK_SET, NULL);
        Iml2Obj *rd_dl = NULL;
        CHECK(pReadEx(ILP_DOWNLEVEL, stm_dl, &kIID_IImageList, (void **)&rd_dl) == S_OK && rd_dl != NULL,
              "ImageList_ReadEx(ILP_DOWNLEVEL, IID_IImageList)");
        if (rd_dl) {
            int cnt = 0, ov1 = -1, ov7 = -99;
            CHECK(rd_dl->lpVtbl->GetImageCount(rd_dl, &cnt) == S_OK && cnt == 2, "ILP_DOWNLEVEL count == 2");
            CHECK(rd_dl->lpVtbl->GetOverlayImage(rd_dl, 1, &ov1) == S_OK && ov1 == 0, "ILP_DOWNLEVEL overlay 1 preserved");
            CHECK(rd_dl->lpVtbl->GetOverlayImage(rd_dl, 7, &ov7) == S_OK && ov7 == -1, "ILP_DOWNLEVEL omits v6 overlay 7");
            CHECK((pGetFlags((HIMAGELIST)rd_dl) & 0xFFFF0000u) == 0, "ILP_DOWNLEVEL omits v6 high flags");
            uint32_t bg = 0x00AA55AAu;
            CHECK((sample_drawn_pixel((HIMAGELIST)rd_dl, 0, 1, 1, bg) & 0x00FFFFFFu) == bg, "ILP_DOWNLEVEL mask preserved");
            CHECK((sample_drawn_pixel((HIMAGELIST)rd_dl, 0, 8, 8, bg) & 0x00FFFFFFu) == 0x0000DD22u, "ILP_DOWNLEVEL green preserved");
            CHECK((sample_drawn_pixel((HIMAGELIST)rd_dl, 1, 8, 8, bg) & 0x00FFFFFFu) == 0x002233EEu, "ILP_DOWNLEVEL blue preserved");
            CHECK(rd_dl->lpVtbl->Release(rd_dl) == 0, "rd_dl Release");
        }

        /* Classic ImageList_Read reads ILP_DOWNLEVEL stream */
        IStream_Seek(stm_dl, zero, STREAM_SEEK_SET, NULL);
        HIMAGELIST rd_dl_c = ImageList_Read(stm_dl);
        CHECK(rd_dl_c != NULL && ImageList_GetImageCount(rd_dl_c) == 2, "ImageList_Read reads ILP_DOWNLEVEL stream");
        if (rd_dl_c) ImageList_Destroy(rd_dl_c);
        IStream_Release(stm_dl);
    }

    /* Empty list + back-to-back streams in single IStream */
    HIMAGELIST empty_il = ImageList_Create(16, 16, ILC_COLOR32, 0, 1);
    IStream *stm_b2b = NULL;
    if (empty_il && CreateStreamOnHGlobal(NULL, TRUE, &stm_b2b) == S_OK && stm_b2b) {
        CHECK(pWriteEx(empty_il, ILP_NORMAL, stm_b2b) == S_OK, "WriteEx empty list ILP_NORMAL");
        CHECK(pWriteEx(himl, ILP_DOWNLEVEL, stm_b2b) == S_OK, "WriteEx second list ILP_DOWNLEVEL back-to-back");
        IStream_Seek(stm_b2b, zero, STREAM_SEEK_SET, NULL);
        Iml2Obj *r1 = NULL, *r2 = NULL;
        CHECK(pReadEx(ILP_NORMAL, stm_b2b, &kIID_IImageList2, (void **)&r1) == S_OK && r1 != NULL, "ReadEx back-to-back #1");
        CHECK(pReadEx(ILP_DOWNLEVEL, stm_b2b, &kIID_IImageList2, (void **)&r2) == S_OK && r2 != NULL, "ReadEx back-to-back #2");
        if (r1) {
            int c1 = -1;
            CHECK(r1->lpVtbl->GetImageCount(r1, &c1) == S_OK && c1 == 0, "back-to-back #1 count == 0");
            r1->lpVtbl->Release(r1);
        }
        if (r2) {
            int c2 = -1;
            CHECK(r2->lpVtbl->GetImageCount(r2, &c2) == S_OK && c2 == 2, "back-to-back #2 count == 2");
            r2->lpVtbl->Release(r2);
        }
        IStream_Release(stm_b2b);
    }
    if (empty_il) ImageList_Destroy(empty_il);

    /* Corrupt / truncated stream rejection */
    IStream *stm_bad = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm_bad) == S_OK && stm_bad) {
        uint8_t garbage[32];
        memset(garbage, 0xAB, sizeof(garbage));
        ULONG wr = 0;
        IStream_Write(stm_bad, garbage, sizeof(garbage), &wr);
        IStream_Seek(stm_bad, zero, STREAM_SEEK_SET, NULL);
        void *bad_out = (void *)(INT_PTR)0x1234;
        CHECK(FAILED(pReadEx(ILP_NORMAL, stm_bad, &kIID_IImageList2, &bad_out)) && bad_out == NULL,
              "ReadEx rejects corrupt stream");
        IStream_Release(stm_bad);
    }

    /* WriteEx works on COM IImageList2* from ImageList_CoCreateInstance */
    if (pCoCreate) {
        Iml2Obj *com_il = NULL;
        if (pCoCreate(&kCLSID_ImageList, NULL, &kIID_IImageList2, (void **)&com_il) == S_OK && com_il) {
            CHECK(com_il->lpVtbl->Initialize(com_il, 16, 16, ILC_COLOR32, 1, 1) == S_OK, "com_il Initialize");
            int idx = -1;
            CHECK(com_il->lpVtbl->Add(com_il, bm1, NULL, &idx) == S_OK && idx == 0, "com_il Add");
            IStream *stm_c = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm_c) == S_OK && stm_c) {
                CHECK(pWriteEx((HIMAGELIST)com_il, ILP_NORMAL, stm_c) == S_OK, "WriteEx on CoCreated IImageList2*");
                IStream_Seek(stm_c, zero, STREAM_SEEK_SET, NULL);
                Iml2Obj *rt = NULL;
                CHECK(pReadEx(ILP_NORMAL, stm_c, &kIID_IImageList2, (void **)&rt) == S_OK && rt != NULL, "ReadEx from CoCreated WriteEx");
                if (rt) {
                    int cnt = 0;
                    CHECK(rt->lpVtbl->GetImageCount(rt, &cnt) == S_OK && cnt == 1, "CoCreated roundtrip count == 1");
                    rt->lpVtbl->Release(rt);
                }
                IStream_Release(stm_c);
            }
            com_il->lpVtbl->Release(com_il);
        }
    }

    ImageList_Destroy(himl);
    DeleteObject(bm0);
    DeleteObject(mk0);
    DeleteObject(bm1);
}

static void test_r1_regressions(HMODULE cc)
{
    pfn_ImageList_CoCreateInstance pCoCreate = (pfn_ImageList_CoCreateInstance)GetProcAddress(cc, "ImageList_CoCreateInstance");
    pfn_HIMAGELIST_QueryInterface pQI = (pfn_HIMAGELIST_QueryInterface)GetProcAddress(cc, "HIMAGELIST_QueryInterface");
    pfn_ImageList_WriteEx pWriteEx = (pfn_ImageList_WriteEx)GetProcAddress(cc, "ImageList_WriteEx");
    pfn_ImageList_ReadEx pReadEx = (pfn_ImageList_ReadEx)GetProcAddress(cc, "ImageList_ReadEx");
    CHECK(pCoCreate && pQI && pWriteEx && pReadEx, "R1 regression proc lookups");
    if (!pCoCreate || !pQI || !pWriteEx || !pReadEx) return;

    /* 1. Finding 1: Unified HIMAGELIST <-> IImageList COM identity & refcount lifetime */
    HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    CHECK(himl != NULL, "R1 ImageList_Create");
    HBITMAP bm = make_solid_dib(16, 16, 0xFF11AA22u);
    HBITMAP mk = make_corner_mask_1bpp(16, 16);
    CHECK(ImageList_Add(himl, bm, mk) == 0, "R1 ImageList_Add");

    Iml2Obj *p1 = NULL, *p2 = NULL;
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(pQI(himl, &kIID_IImageList, (void **)&p1) == S_OK && p1 == (Iml2Obj *)himl,
          "R1 HIMAGELIST_QueryInterface(IImageList) == himl");
    CHECK(pQI(himl, &kIID_IImageList2, (void **)&p2) == S_OK && p2 == (Iml2Obj *)himl,
          "R1 HIMAGELIST_QueryInterface(IImageList2) == himl");
    if (p1 && p2) {
        CHECK(p1->lpVtbl->QueryInterface(p1, &kIID_IUnknown, (void **)&u1) == S_OK, "R1 p1 QI IUnknown");
        CHECK(p2->lpVtbl->QueryInterface(p2, &kIID_IUnknown, (void **)&u2) == S_OK, "R1 p2 QI IUnknown");
        CHECK(u1 != NULL && u1 == u2 && (void *)u1 == (void *)himl, "R1 COM identity across HIMAGELIST & QI");
        /* Destroy original HIMAGELIST while COM refs remain alive -> no UAF */
        CHECK(ImageList_Destroy(himl) == TRUE, "R1 ImageList_Destroy releases 1 ref");
        int cnt = -1;
        CHECK(p1->lpVtbl->GetImageCount(p1, &cnt) == S_OK && cnt == 1, "R1 p1 survives ImageList_Destroy");

        /* Duplicate also returns unified refcounted com_IImageList */
        HIMAGELIST dup = ImageList_Duplicate((HIMAGELIST)p1);
        CHECK(dup != NULL && dup != himl, "R1 ImageList_Duplicate");
        if (dup) {
            Iml2Obj *pdup = NULL;
            CHECK(pQI(dup, &kIID_IImageList, (void **)&pdup) == S_OK && pdup == (Iml2Obj *)dup,
                  "R1 Duplicate COM identity");
            CHECK(ImageList_Destroy(dup) == TRUE, "R1 Destroy dup while COM ref live");
            if (pdup) {
                int dcnt = -1;
                CHECK(pdup->lpVtbl->GetImageCount(pdup, &dcnt) == S_OK && dcnt == 1, "R1 pdup survives Destroy");
                CHECK(pdup->lpVtbl->Release(pdup) == 0, "R1 pdup final Release == 0");
            }
        }

        /* Drag image QI holds drag_lock & refcount -> survives EndDrag */
        CHECK(ImageList_BeginDrag((HIMAGELIST)p1, 0, 3, 5) == TRUE, "R1 BeginDrag");
        CHECK(ImageList_DragMove(11, 22) == TRUE, "R1 DragMove");
        POINT dpt = { -1, -1 }, dhot = { -1, -1 };
        Iml2Obj *pDrag = NULL;
        CHECK(p1->lpVtbl->GetDragImage(p1, &dpt, &dhot, &kIID_IImageList, (void **)&pDrag) == S_OK && pDrag != NULL,
              "R1 IImageList::GetDragImage");
        CHECK(dpt.x == 11 && dpt.y == 22 && dhot.x == 3 && dhot.y == 5, "R1 GetDragImage coords/hotspot");
        ImageList_EndDrag();
        if (pDrag) {
            int dcnt = -1, dcx = 0, dcy = 0;
            CHECK(pDrag->lpVtbl->GetImageCount(pDrag, &dcnt) == S_OK && dcnt == 1, "R1 pDrag survives EndDrag");
            CHECK(pDrag->lpVtbl->GetIconSize(pDrag, &dcx, &dcy) == S_OK && dcx == 16 && dcy == 16, "R1 pDrag size intact");
            CHECK(pDrag->lpVtbl->Release(pDrag) == 0, "R1 pDrag final Release == 0");
        }

        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);
        p2->lpVtbl->Release(p2);
        CHECK(p1->lpVtbl->Release(p1) == 0, "R1 final p1 Release == 0");
    }

    /* Probing bogus/unmapped HIMAGELIST handles does not fault */
    HIMAGELIST bogus_h = (HIMAGELIST)(INT_PTR)0x1234;
    CHECK(ImageList_GetImageCount(bogus_h) == 0, "R1 bogus HIMAGELIST GetImageCount == 0");
    CHECK(ImageList_Destroy(bogus_h) == FALSE, "R1 bogus HIMAGELIST Destroy == FALSE");
    void *pv = (void *)(INT_PTR)0x5678;
    CHECK(pQI(bogus_h, &kIID_IImageList, &pv) == E_INVALIDARG && pv == NULL, "R1 bogus HIMAGELIST QI -> E_INVALIDARG");

    /* 2. Finding 4: v5 IMAGELISTDRAWPARAMS at end of page + unwritable out-pointers */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD pgsz = si.dwPageSize ? si.dwPageSize : 4096;
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, pgsz * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "R1 VirtualAlloc guard pages");
    if (pages) {
        DWORD old_prot = 0;
        CHECK(VirtualProtect(pages + pgsz, pgsz, PAGE_NOACCESS, &old_prot) != FALSE, "R1 VirtualProtect NOACCESS");
        BYTE *noacc = pages + pgsz;

        HIMAGELIST hl = ImageList_Create(16, 16, ILC_COLOR32, 1, 1);
        CHECK(hl != NULL && ImageList_Add(hl, bm, NULL) == 0, "R1 guard test list");
        Iml2Obj *iml = NULL;
        CHECK(pQI(hl, &kIID_IImageList2, (void **)&iml) == S_OK && iml != NULL, "R1 guard test QI");
        if (iml) {
            size_t v5_sz = offsetof(IMAGELISTDRAWPARAMS, fState);
            IMAGELISTDRAWPARAMS *v5p = (IMAGELISTDRAWPARAMS *)(noacc - v5_sz);
            memset(v5p, 0, v5_sz);
            v5p->cbSize = (DWORD)v5_sz;
            v5p->himl = hl;
            v5p->i = 0;
            HDC dc = CreateCompatibleDC(NULL);
            HBITMAP dst_bm = make_solid_dib(16, 16, 0xFF000000u);
            HGDIOBJ old_obj = SelectObject(dc, dst_bm);
            v5p->hdcDst = dc;
            v5p->cx = 16;
            v5p->cy = 16;
            v5p->rgbBk = CLR_NONE;
            v5p->rgbFg = CLR_NONE;
            v5p->fStyle = ILD_NORMAL;
            CHECK(iml->lpVtbl->Draw(iml, v5p) == S_OK, "R1 iml_Draw v5 struct at page edge");
            CHECK(ImageList_DrawIndirect(v5p) == TRUE, "R1 ImageList_DrawIndirect v5 struct at page edge");
            CHECK(iml->lpVtbl->Draw(iml, (IMAGELISTDRAWPARAMS *)noacc) == E_INVALIDARG, "R1 iml_Draw NOACCESS -> E_INVALIDARG");

            /* Unwritable out-pointer probes */
            CHECK(iml->lpVtbl->Add(iml, bm, NULL, (int *)noacc) == E_POINTER, "R1 iml_Add bad pi -> E_POINTER");
            CHECK(iml->lpVtbl->GetIcon(iml, 0, 0, (HICON *)noacc) == E_POINTER, "R1 iml_GetIcon bad out -> E_POINTER");
            CHECK(iml->lpVtbl->GetImageInfo(iml, 0, (IMAGEINFO *)noacc) == E_POINTER, "R1 iml_GetImageInfo bad inf -> E_POINTER");
            CHECK(iml->lpVtbl->GetImageRect(iml, 0, (RECT *)noacc) == E_POINTER, "R1 iml_GetImageRect bad r -> E_POINTER");
            CHECK(iml->lpVtbl->GetBkColor(iml, (COLORREF *)noacc) == E_POINTER, "R1 iml_GetBkColor bad out -> E_POINTER");
            CHECK(iml->lpVtbl->SetBkColor(iml, RGB(1, 2, 3), (COLORREF *)noacc) == E_POINTER, "R1 iml_SetBkColor bad old -> E_POINTER");
            CHECK(iml->lpVtbl->GetOverlayImage(iml, 1, (int *)noacc) == E_POINTER, "R1 iml_GetOverlayImage bad pi -> E_POINTER");
            CHECK(iml->lpVtbl->GetItemFlags(iml, 0, (DWORD *)noacc) == E_POINTER, "R1 iml_GetItemFlags bad pf -> E_POINTER");
            int oy = 0;
            CHECK(iml->lpVtbl->GetOriginalSize(iml, 0, 0, (int *)noacc, &oy) == E_INVALIDARG, "R1 iml_GetOriginalSize bad cx -> E_INVALIDARG");
            void *dg_out = NULL;
            CHECK(iml->lpVtbl->GetDragImage(iml, (POINT *)noacc, NULL, &kIID_IImageList, &dg_out) == E_POINTER,
                  "R1 iml_GetDragImage bad pt -> E_POINTER");

            SelectObject(dc, old_obj);
            DeleteObject(dst_bm);
            DeleteDC(dc);
            iml->lpVtbl->Release(iml);
        }
        if (hl) ImageList_Destroy(hl);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* 3. Finding 2: 64 MiB flat-strip OOM amplification bomb rejected (1-bpp 8192x4096 -> 128 MiB 32-bpp) */
    {
        #pragma pack(push, 1)
        struct {
            uint16_t magic, ver, count, max_count, grow, cx, cy;
            uint32_t bk;
            uint16_t flags;
            int16_t ov[4];
        } ilh;
        struct {
            uint16_t bfType;
            uint32_t bfSize;
            uint16_t bfRes1, bfRes2;
            uint32_t bfOffBits;
        } bmfh;
        struct {
            uint32_t biSize;
            int32_t biWidth, biHeight;
            uint16_t biPlanes, biBitCount;
            uint32_t biCompression, biSizeImage;
            int32_t biXPels, biYPels;
            uint32_t biClrUsed, biClrImportant;
        } bmih;
        #pragma pack(pop)
        const int W = 8192, H = 4096;
        const uint32_t raw_bytes = (uint32_t)((W / 8) * H); /* 4 MiB 1-bpp, expands to 128 MiB 32-bpp */
        memset(&ilh, 0, sizeof(ilh));
        ilh.magic = 0x4C49u; ilh.ver = 0x0101u;
        ilh.count = 256; ilh.max_count = 256; ilh.grow = 1;
        ilh.cx = 32; ilh.cy = 4096; ilh.bk = CLR_NONE; ilh.flags = ILC_COLOR;
        for (int i = 0; i < 4; i++) ilh.ov[i] = -1;

        memset(&bmfh, 0, sizeof(bmfh));
        bmfh.bfType = 0x4D42u;
        bmfh.bfOffBits = (uint32_t)(sizeof(bmfh) + sizeof(bmih) + 8);
        bmfh.bfSize = bmfh.bfOffBits + raw_bytes;

        memset(&bmih, 0, sizeof(bmih));
        bmih.biSize = sizeof(bmih);
        bmih.biWidth = W; bmih.biHeight = H;
        bmih.biPlanes = 1; bmih.biBitCount = 1;
        bmih.biSizeImage = raw_bytes; bmih.biClrUsed = 2;
        uint32_t pal[2] = { 0x00000000u, 0x00FFFFFFu };

        IStream *stm_oom = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm_oom) == S_OK && stm_oom) {
            ULONG wr = 0;
            IStream_Write(stm_oom, &ilh, sizeof(ilh), &wr);
            IStream_Write(stm_oom, &bmfh, sizeof(bmfh), &wr);
            IStream_Write(stm_oom, &bmih, sizeof(bmih), &wr);
            IStream_Write(stm_oom, pal, sizeof(pal), &wr);
            BYTE zeros[4096];
            memset(zeros, 0, sizeof(zeros));
            uint32_t rem = raw_bytes;
            while (rem > 0) {
                ULONG chunk = rem > sizeof(zeros) ? (ULONG)sizeof(zeros) : (ULONG)rem;
                IStream_Write(stm_oom, zeros, chunk, &wr);
                rem -= chunk;
            }
            LARGE_INTEGER z; z.QuadPart = 0;
            IStream_Seek(stm_oom, z, STREAM_SEEK_SET, NULL);
            void *oom_out = (void *)(INT_PTR)0x1234;
            /* Hunt 22 S4: no artificial cap, a valid 256 x (32x4096) list loads as on Windows (128 MiB 32-bpp strip) */
            CHECK(pReadEx(ILP_DOWNLEVEL, stm_oom, &kIID_IImageList, &oom_out) == S_OK && oom_out &&
                  ImageList_GetImageCount((HIMAGELIST)oom_out) == 256,
                  "R1 il_read_stream loads a 128 MiB 32-bpp list (no artificial cap)");
            if (oom_out && oom_out != (void *)(INT_PTR)0x1234) ((Iml2Obj *)oom_out)->lpVtbl->Release((Iml2Obj *)oom_out);
            IStream_Release(stm_oom);
        }
    }

    /* 4. Finding 3: Non-1-bpp mask DIB rejected & hdr.flags vs ext.flags mismatch rejected */
    {
        HIMAGELIST hm = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK | 0x00010000u, 1, 1);
        CHECK(hm != NULL && ImageList_Add(hm, bm, mk) == 0, "R1 Finding 3 source list");
        IStream *stm_v6 = NULL;
        if (hm && CreateStreamOnHGlobal(NULL, TRUE, &stm_v6) == S_OK && stm_v6) {
            CHECK(pWriteEx(hm, ILP_NORMAL, stm_v6) == S_OK, "R1 WriteEx v6 for tamper tests");
            STATSTG stg; memset(&stg, 0, sizeof(stg));
            CHECK(IStream_Stat(stm_v6, &stg, STATFLAG_NONAME) == S_OK && stg.cbSize.QuadPart > 128, "R1 Stat v6");
            DWORD sz = (DWORD)stg.cbSize.QuadPart;
            BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz);
            if (buf) {
                LARGE_INTEGER z; z.QuadPart = 0;
                ULONG rd = 0;
                IStream_Seek(stm_v6, z, STREAM_SEEK_SET, NULL);
                IStream_Read(stm_v6, buf, sz, &rd);

                /* 4a: Corrupt ext.flags low 16 bits (at sz - 26) so (ext.flags & 0xFFFF) != hdr.flags */
                BYTE *buf_flag = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz);
                if (buf_flag) {
                    memcpy(buf_flag, buf, sz);
                    uint32_t ext_flags = 0;
                    memcpy(&ext_flags, buf_flag + sz - 26, 4);
                    ext_flags ^= ILC_MASK;
                    memcpy(buf_flag + sz - 26, &ext_flags, 4);
                    IStream *s_flag = NULL;
                    if (CreateStreamOnHGlobal(NULL, TRUE, &s_flag) == S_OK && s_flag) {
                        ULONG wr = 0;
                        IStream_Write(s_flag, buf_flag, sz, &wr);
                        IStream_Seek(s_flag, z, STREAM_SEEK_SET, NULL);
                        void *out = (void *)(INT_PTR)0x1234;
                        CHECK(FAILED(pReadEx(ILP_NORMAL, s_flag, &kIID_IImageList2, &out)) && out == NULL,
                              "R1 ReadEx rejects hdr.flags vs ext.flags mismatch");
                        IStream_Release(s_flag);
                    }
                    HeapFree(GetProcessHeap(), 0, buf_flag);
                }

                /* 4b: Replace mask DIB with a valid 24-bpp DIB -> must be rejected (require_1bpp) */
                /* Stream layout: 28-byte il_stream_hdr + color DIB (bfSize at offset 28+2) + mask DIB */
                uint32_t color_dib_sz = 0;
                memcpy(&color_dib_sz, buf + 28 + 2, 4);
                if (28 + color_dib_sz < sz) {
                    #pragma pack(push, 1)
                    struct { uint16_t bfType; uint32_t bfSize; uint16_t r1, r2; uint32_t bfOffBits; } mbmfh;
                    struct { uint32_t biSize; int32_t w, h; uint16_t pl, bpp; uint32_t comp, img; int32_t xp, yp; uint32_t cu, ci; } mbmih;
                    #pragma pack(pop)
                    uint32_t m24_img = 16 * 3 * 16; /* 16x16 24-bpp, stride 48 */
                    memset(&mbmfh, 0, sizeof(mbmfh));
                    mbmfh.bfType = 0x4D42u;
                    mbmfh.bfOffBits = (uint32_t)(sizeof(mbmfh) + sizeof(mbmih));
                    mbmfh.bfSize = mbmfh.bfOffBits + m24_img;
                    memset(&mbmih, 0, sizeof(mbmih));
                    mbmih.biSize = sizeof(mbmih); mbmih.w = 16; mbmih.h = 16;
                    mbmih.pl = 1; mbmih.bpp = 24; mbmih.img = m24_img;

                    IStream *s_mask24 = NULL;
                    if (CreateStreamOnHGlobal(NULL, TRUE, &s_mask24) == S_OK && s_mask24) {
                        ULONG wr = 0;
                        IStream_Write(s_mask24, buf, 28 + color_dib_sz, &wr);
                        IStream_Write(s_mask24, &mbmfh, sizeof(mbmfh), &wr);
                        IStream_Write(s_mask24, &mbmih, sizeof(mbmih), &wr);
                        BYTE pix[16 * 3 * 16];
                        memset(pix, 0xFF, sizeof(pix));
                        IStream_Write(s_mask24, pix, sizeof(pix), &wr);
                        IStream_Write(s_mask24, buf + sz - 26, 26, &wr);
                        IStream_Seek(s_mask24, z, STREAM_SEEK_SET, NULL);
                        void *out = (void *)(INT_PTR)0x1234;
                        CHECK(FAILED(pReadEx(ILP_NORMAL, s_mask24, &kIID_IImageList2, &out)) && out == NULL,
                              "R1 ReadEx rejects non-1-bpp (24-bpp) mask DIB");
                        IStream_Release(s_mask24);
                    }
                }
                HeapFree(GetProcessHeap(), 0, buf);
            }
            IStream_Release(stm_v6);
        }
        if (hm) ImageList_Destroy(hm);
    }

    /* 5. Finding 6: SetIconSize > 32768 allowed (checked overflow rejected) & rclsid checked before punkOuter */
    {
        HIMAGELIST hs = ImageList_Create(16, 16, ILC_COLOR32, 1, 1);
        CHECK(hs != NULL, "R1 SetIconSize cap list");
        if (hs) {
            CHECK(ImageList_SetIconSize(hs, 32769, 16) == TRUE, "R1 SetIconSize cx > 32768 accepted (H49-UNI-08)");
            CHECK(ImageList_SetIconSize(hs, 16, 32769) == TRUE, "R1 SetIconSize cy > 32768 accepted (H49-UNI-08)");
            CHECK(ImageList_SetIconSize(hs, 0x40000000, 0x40000000) == FALSE, "R1 SetIconSize overflow rejected");
            ImageList_Destroy(hs);
        }
        void *out = (void *)(INT_PTR)0x1234;
        CHECK(pCoCreate(&kGUID_Bogus, (const IUnknown *)(INT_PTR)0x1000, &kIID_IImageList2, &out) == CLASS_E_CLASSNOTAVAILABLE && out == NULL,
              "R1 ImageList_CoCreateInstance checks rclsid before punkOuter");
    }

    DeleteObject(bm);
    DeleteObject(mk);
}

static HANDLE activate_cc6_ctx(char *mpath, size_t msz, ULONG_PTR *cookie)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.CC6.520\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH];
    GetTempPathA(MAX_PATH, td);
    snprintf(mpath, msz, "%scc6_520_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL); CloseHandle(hf); }
    ACTCTXA act = { sizeof(act) }; act.lpSource = mpath;
    HANDLE h = CreateActCtxA(&act);
    if (h != INVALID_HANDLE_VALUE && !ActivateActCtx(h, cookie)) { ReleaseActCtx(h); h = INVALID_HANDLE_VALUE; }
    return h;
}

int main(void)
{
    InitCommonControls();
    char mpath[MAX_PATH + 32];
    ULONG_PTR cookie = 0;
    HANDLE hctx = activate_cc6_ctx(mpath, sizeof(mpath), &cookie);
    CHECK(hctx != INVALID_HANDLE_VALUE, "Activate comctl32 v6 ActCtx");
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "LoadLibraryW(comctl32.dll)");
    if (!cc) return 1;

    test_draw_shadow_text(cc);
    test_imagelist_cocreateinstance(cc);
    test_imagelist_writeex_readex(cc);
    test_r1_regressions(cc);

    FreeLibrary(cc);
    if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
    DeleteFileA(mpath);

    if (!fails) printf("COMCTL32_V6_520 OK\n");
    return fails;
}
