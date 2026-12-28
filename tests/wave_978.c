/*
 * Wave 978: Sweep Pack 19 Win11 10.0.26100 behavioral parity across:
 *   - Direct2D Factory::Create*Geometry / CreateStrokeStyle null-input *out preservation
 *   - GDI+ GdipCloneBitmapAreaI (OutOfMemory), Pen simple enum setters (Ok), GdipGetPropertyItem (GenericError)
 *   - Uniscribe ScriptIsComplex(SIC_NEUTRAL), ScriptLayout(0 / -1), ScriptBreak index-0 fWordStop
 *   - ComCtl32 InitCommonControlsEx v5 mask, Edit EM_LINELENGTH OOB, ComboBox CB_SETDROPPEDWIDTH(0),
 *     ListView LVM_FINDITEM start>=n with LVFI_WRAP, RichEdit EM_GETTEXTLENGTHEX(GTL_NUMBYTES, 1252)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

#define COM_VT(o) (*(const uintptr_t *const *)(o))
#define COM_FN(t, o, s) ((t)(COM_VT(o)[(s)]))

/* ---- 1. Direct2D ---- */
typedef struct { float left, top, right, bottom; } D2D_RECT;
typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT;

static const GUID IID_D2D1Factory =
    { 0x06152247u, 0x6f50u, 0x465au, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };

static void test_d2d1(void)
{
    typedef HRESULT (WINAPI *fn_Create)(UINT, const GUID *, const void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_RectG)(void *, const D2D_RECT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_XformG)(void *, void *, const D2D_MAT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_Bounds)(void *, const D2D_MAT *, D2D_RECT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_Area)(void *, const D2D_MAT *, float, float *);
    typedef void    (STDMETHODCALLTYPE *fn_GetXform)(void *, D2D_MAT *);
    typedef ULONG   (STDMETHODCALLTYPE *fn_Rel)(void *);

    HMODULE m = LoadLibraryW(L"d2d1.dll");
    CHECK(m != NULL, "load d2d1.dll");
    if (!m) return;
    fn_Create pCreate = (fn_Create)(void *)GetProcAddress(m, "D2D1CreateFactory");
    void *fac = NULL;
    HRESULT hr = pCreate ? pCreate(0, &IID_D2D1Factory, NULL, &fac) : E_FAIL;
    CHECK(hr == S_OK && fac, "D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    D2D_RECT r = { 0, 0, 20, 10 };
    void *rg = NULL, *tg = NULL;
    hr = COM_FN(fn_RectG, fac, 5)(fac, &r, &rg);
    CHECK(hr == S_OK && rg, "CreateRectangleGeometry");
    if (rg) {
        D2D_MAT xfm = { 2, 0, 0, 2, 5, 3 };
        hr = COM_FN(fn_XformG, fac, 9)(fac, rg, &xfm, &tg);
        CHECK(hr == S_OK && tg, "CreateTransformedGeometry");
        /* NULL src must fail without clobbering existing *out */
        void *saved_tg = tg;
        hr = COM_FN(fn_XformG, fac, 9)(fac, NULL, &xfm, &tg);
        CHECK(hr == E_INVALIDARG && tg == saved_tg, "null_src preserved *out: hr=0x%lx tg=%p", (unsigned long)hr, tg);
        /* NULL rect on CreateRectangleGeometry must also preserve *out */
        void *saved_rg = rg;
        hr = COM_FN(fn_RectG, fac, 5)(fac, NULL, &rg);
        CHECK(hr == E_INVALIDARG && rg == saved_rg, "null_rect preserved *out: hr=0x%lx", (unsigned long)hr);
        if (tg) {
            D2D_RECT bnd = {0};
            D2D_MAT gm = {0};
            float area = 0;
            COM_FN(fn_GetXform, tg, 18)(tg, &gm);
            hr = COM_FN(fn_Bounds, tg, 4)(tg, NULL, &bnd);
            COM_FN(fn_Area, tg, 13)(tg, NULL, 0.25f, &area);
            CHECK(hr == S_OK && bnd.left == 5.0f && bnd.top == 3.0f && bnd.right == 45.0f &&
                  bnd.bottom == 23.0f && area > 799.0f && area < 801.0f && gm._31 == 5.0f,
                  "xform metrics bnd=(%.1f,%.1f,%.1f,%.1f) area=%.1f tx=%.1f",
                  bnd.left, bnd.top, bnd.right, bnd.bottom, area, gm._31);
            COM_FN(fn_Rel, tg, 2)(tg);
        }
        COM_FN(fn_Rel, rg, 2)(rg);
    }
    COM_FN(fn_Rel, fac, 2)(fac);
    FreeLibrary(m);
}

/* ---- 2. GDI+ ---- */
typedef struct { UINT32 ver; void *cb; BOOL sup_bg; BOOL sup_ext; } GP_IN;
typedef struct { ULONG id; ULONG len; WORD type; void *val; } GP_PROP;

static void test_gdiplus(void)
{
    typedef int  (WINAPI *fn_Start)(ULONG_PTR *, const GP_IN *, void *);
    typedef void (WINAPI *fn_Stop)(ULONG_PTR);
    typedef int  (WINAPI *fn_Scan0)(int, int, int, int, BYTE *, void **);
    typedef int  (WINAPI *fn_Clone)(int, int, int, int, int, void *, void **);
    typedef int  (WINAPI *fn_Del)(void *);
    typedef int  (WINAPI *fn_Pen1)(uint32_t, float, int, void **);
    typedef int  (WINAPI *fn_PenI)(void *, int);
    typedef int  (WINAPI *fn_SetP)(void *, const GP_PROP *);
    typedef int  (WINAPI *fn_GetP)(void *, ULONG, UINT, GP_PROP *);

    HMODULE m = LoadLibraryW(L"gdiplus.dll");
    CHECK(m != NULL, "load gdiplus.dll");
    if (!m) return;
    fn_Start pStart = (fn_Start)(void *)GetProcAddress(m, "GdiplusStartup");
    fn_Stop  pStop  = (fn_Stop)(void *)GetProcAddress(m, "GdiplusShutdown");
    fn_Scan0 pScan0 = (fn_Scan0)(void *)GetProcAddress(m, "GdipCreateBitmapFromScan0");
    fn_Clone pClone = (fn_Clone)(void *)GetProcAddress(m, "GdipCloneBitmapAreaI");
    fn_Del   pDisp  = (fn_Del)(void *)GetProcAddress(m, "GdipDisposeImage");
    fn_Pen1  pPen1  = (fn_Pen1)(void *)GetProcAddress(m, "GdipCreatePen1");
    fn_Del   pDelP  = (fn_Del)(void *)GetProcAddress(m, "GdipDeletePen");
    fn_PenI  pDash  = (fn_PenI)(void *)GetProcAddress(m, "GdipSetPenDashStyle");
    fn_PenI  pSCap  = (fn_PenI)(void *)GetProcAddress(m, "GdipSetPenStartCap");
    fn_PenI  pECap  = (fn_PenI)(void *)GetProcAddress(m, "GdipSetPenEndCap");
    fn_PenI  pJoin  = (fn_PenI)(void *)GetProcAddress(m, "GdipSetPenLineJoin");
    fn_SetP  pSetP  = (fn_SetP)(void *)GetProcAddress(m, "GdipSetPropertyItem");
    fn_GetP  pGetP  = (fn_GetP)(void *)GetProcAddress(m, "GdipGetPropertyItem");

    GP_IN in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *bmp = NULL;
    CHECK(pScan0(16, 16, 0, 0x0026200A, NULL, &bmp) == 0 && bmp, "Scan0");
    if (bmp) {
        void *cl = (void *)(uintptr_t)0xdead;
        CHECK(pClone(0, 0, 0, 0, 0x0026200A, bmp, &cl) == 3 && cl == NULL, "clone zero -> OutOfMemory");
        cl = (void *)(uintptr_t)0xdead;
        CHECK(pClone(12, 12, 10, 10, 0x0026200A, bmp, &cl) == 3 && cl == NULL, "clone oob -> OutOfMemory");
        cl = (void *)(uintptr_t)0xdead;
        CHECK(pClone(0, 0, 4, 4, 0x1234, bmp, &cl) == 3 && cl == NULL, "clone bad_pf -> OutOfMemory");
        CHECK(pClone(0, 0, 4, 4, 0x0026200A, NULL, &cl) == 2, "clone null_src -> InvalidParameter");
        CHECK(pClone(0, 0, 4, 4, 0x0026200A, bmp, NULL) == 2, "clone null_out -> InvalidParameter");

        char tag[] = "Sw19";
        GP_PROP pi = { 0x5099u, sizeof(tag), 2, tag };
        BYTE pbuf[64] = {0};
        CHECK(pSetP(bmp, &pi) == 0, "SetPropertyItem");
        CHECK(pGetP(bmp, 0x5099u, 4, (GP_PROP *)pbuf) == 1, "GetPropertyItem short -> GenericError");
        pDisp(bmp);
    }
    void *pen = NULL;
    CHECK(pPen1(0xFF000000u, 2.0f, 2, &pen) == 0 && pen, "CreatePen1");
    if (pen) {
        CHECK(pDash(pen, 99) == 0, "SetPenDashStyle(99) -> Ok");
        CHECK(pSCap(pen, 999) == 0, "SetPenStartCap(999) -> Ok");
        CHECK(pECap(pen, 999) == 0, "SetPenEndCap(999) -> Ok");
        CHECK(pJoin(pen, 99) == 0, "SetPenLineJoin(99) -> Ok");
        CHECK(pDash(NULL, 0) == 2 && pSCap(NULL, 0) == 2 && pJoin(NULL, 0) == 2, "NULL pen -> InvalidParameter");
        pDelP(pen);
    }
    pStop(tok);
    FreeLibrary(m);
}

/* ---- 3. Uniscribe ---- */
typedef struct { WORD bits; WORD state; } USP_SA;
typedef struct { int pos; USP_SA a; } USP_ITEM;

static void test_usp10(void)
{
    typedef HRESULT (WINAPI *fn_IsComp)(const WCHAR *, int, DWORD);
    typedef HRESULT (WINAPI *fn_Layout)(int, const BYTE *, int *, int *);
    typedef HRESULT (WINAPI *fn_Itemize)(const WCHAR *, int, int, const void *, const void *, USP_ITEM *, int *);
    typedef HRESULT (WINAPI *fn_Break)(const WCHAR *, int, const USP_SA *, BYTE *);

    HMODULE m = LoadLibraryW(L"usp10.dll");
    CHECK(m != NULL, "load usp10.dll");
    if (!m) return;
    fn_IsComp  pIsC = (fn_IsComp)(void *)GetProcAddress(m, "ScriptIsComplex");
    fn_Layout  pLay = (fn_Layout)(void *)GetProcAddress(m, "ScriptLayout");
    fn_Itemize pItm = (fn_Itemize)(void *)GetProcAddress(m, "ScriptItemize");
    fn_Break   pBrk = (fn_Break)(void *)GetProcAddress(m, "ScriptBreak");

    static const WCHAR lre[] = { 0x202A, '1', 0x202C, 0 };
    CHECK(pIsC(L"   ", 3, 4 /* SIC_NEUTRAL */) == S_OK, "ScriptIsComplex space SIC_NEUTRAL -> S_OK");
    CHECK(pIsC(L".,!", 3, 4 /* SIC_NEUTRAL */) == S_OK, "ScriptIsComplex punct SIC_NEUTRAL -> S_OK");
    CHECK(pIsC(lre, 3, 4 /* SIC_NEUTRAL */) == S_FALSE, "ScriptIsComplex LRE+1+PDF SIC_NEUTRAL -> S_FALSE");

    BYTE lv[3] = { 0, 0, 0 };
    int v2l[3] = {0}, l2v[3] = {0};
    CHECK(pLay(0, lv, v2l, l2v) == E_INVALIDARG, "ScriptLayout(0) -> E_INVALIDARG");
    CHECK(pLay(-1, lv, v2l, l2v) == S_OK, "ScriptLayout(-1) -> S_OK");

    USP_ITEM it[8];
    BYTE sla[16];
    int ni = 0;
    memset(it, 0, sizeof(it));
    memset(sla, 0, sizeof(sla));
    CHECK(pItm(L"Hi there!", 9, 7, NULL, NULL, it, &ni) == S_OK, "ScriptItemize");
    CHECK(pBrk(L"Hi there!", 9, &it[0].a, sla) == S_OK, "ScriptBreak");
    CHECK(sla[0] == 0x04 && sla[2] == 0x06 && sla[3] == 0x0d,
          "ScriptBreak b0=0x%02x b2=0x%02x b3=0x%02x", sla[0], sla[2], sla[3]);
    FreeLibrary(m);
}

/* ---- 4. Controls / ComCtl32 / RichEdit ---- */
#pragma pack(push, 4)
typedef struct { DWORD flags; UINT cp; } RE_SETTEXTEX;
typedef struct { DWORD flags; UINT cp; } RE_GTLEX;
#pragma pack(pop)

typedef struct { UINT flags; LPCWSTR psz; LPARAM lParam; POINT pt; UINT vk; } LV_FINDW;
typedef struct { UINT mask; int iItem; int iSub; UINT st; UINT stm; LPWSTR psz; int cch; int img; LPARAM lp; int ind; int grp; UINT cc; UINT *pc; int *pf; int ig; } LV_ITEMW;

static void test_controls(void)
{
    typedef BOOL (WINAPI *fn_InitCC)(const DWORD *);
    HMODULE hcc = LoadLibraryW(L"comctl32.dll");
    CHECK(hcc != NULL, "load comctl32.dll");
    if (hcc) {
        fn_InitCC pInit = (fn_InitCC)(void *)GetProcAddress(hcc, "InitCommonControlsEx");
        DWORD icc_all[2] = { 8, 0x0000FFFFu };
        DWORD icc_std[2] = { 8, 0x00007FFFu };
        DWORD icc_v5[2]  = { 8, 0x00003FFFu };
        SetLastError(0x55AA1234u);
        BOOL r1 = pInit(icc_all);
        DWORD g1 = GetLastError();
        CHECK(!r1 && g1 == 0x55AA1234u, "InitCommonControlsEx(0xFFFF) without v6 -> FALSE, GLE preserved (r=%d g=0x%lx)", r1, (unsigned long)g1);
        SetLastError(0x55AA1235u);
        BOOL r2 = pInit(icc_std);
        DWORD g2 = GetLastError();
        CHECK(!r2 && g2 == 0x55AA1235u, "InitCommonControlsEx(0x7FFF) without v6 -> FALSE (ICC_STANDARD_CLASSES v6-only), GLE preserved (r=%d g=0x%lx)", r2, (unsigned long)g2);
        CHECK(pInit(icc_v5) == TRUE, "InitCommonControlsEx(0x3FFF) -> TRUE");
    }

    /* Edit EM_LINELENGTH OOB */
    HWND he = CreateWindowExW(0, L"EDIT", L"", WS_POPUP | 0x00C4u, 0, 0, 200, 120, NULL, NULL, NULL, NULL);
    CHECK(he != NULL, "create EDIT");
    if (he) {
        SetWindowTextW(he, L"Line1\r\nLine2\r\nLine3");
        CHECK(SendMessageW(he, 0x00C1 /* EM_LINELENGTH */, 999, 0) == 5, "EM_LINELENGTH(999) == 5");
        DestroyWindow(he);
    }

    /* ComboBox CB_SETDROPPEDWIDTH(0) */
    HWND hc = CreateWindowExW(0, L"COMBOBOX", L"", WS_POPUP | 0x0002u, 0, 0, 150, 120, NULL, NULL, NULL, NULL);
    CHECK(hc != NULL, "create COMBOBOX");
    if (hc) {
        CHECK(SendMessageW(hc, 0x0160 /* CB_SETDROPPEDWIDTH */, 200, 0) == 200, "CB_SETDROPPEDWIDTH(200)");
        CHECK(SendMessageW(hc, 0x0160, 0, 0) == 200, "CB_SETDROPPEDWIDTH(0) keeps 200");
        CHECK(SendMessageW(hc, 0x015F /* CB_GETDROPPEDWIDTH */, 0, 0) == 200, "CB_GETDROPPEDWIDTH == 200");
        CHECK(SendMessageW(hc, 0x0160, 10, 0) == 150, "CB_SETDROPPEDWIDTH(10) clamps to combo width");
        DestroyWindow(hc);
    }

    /* ListView LVM_FINDITEM start>=n with LVFI_WRAP */
    HWND hlv = CreateWindowExW(0, L"SysListView32", L"", WS_POPUP | 0x0001u, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(hlv != NULL, "create SysListView32");
    if (hlv) {
        static const WCHAR *names[3] = { L"ItemA", L"ItemB", L"ItemC" };
        for (int i = 0; i < 3; i++) {
            LV_ITEMW it;
            memset(&it, 0, sizeof(it));
            it.mask = 1; it.iItem = i; it.psz = (LPWSTR)names[i];
            SendMessageW(hlv, 0x104D /* LVM_INSERTITEMW */, 0, (LPARAM)&it);
        }
        LV_FINDW fi;
        memset(&fi, 0, sizeof(fi));
        fi.flags = 0x0002u | 0x0020u; /* LVFI_STRING | LVFI_WRAP */
        fi.psz = L"ItemA";
        CHECK(SendMessageW(hlv, 0x1053, 1, (LPARAM)&fi) == 0, "LVM_FINDITEM start=1 WRAP -> 0");
        CHECK(SendMessageW(hlv, 0x1053, 99, (LPARAM)&fi) == -1, "LVM_FINDITEM start=99 WRAP -> -1");
        DestroyWindow(hlv);
    }

    /* RichEdit EM_GETTEXTLENGTHEX GTL_NUMBYTES with CP 1252 */
    HMODULE hre = LoadLibraryW(L"msftedit.dll");
    CHECK(hre != NULL, "load msftedit.dll");
    if (hre) {
        HWND hr = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_POPUP | 0x0044u, 0, 0, 240, 120, NULL, NULL, NULL, NULL);
        CHECK(hr != NULL, "create RICHEDIT50W");
        if (hr) {
            RE_SETTEXTEX st = { 0, 1200 };
            SendMessageW(hr, 0x0461, (WPARAM)&st, (LPARAM)L"Hello RichEdit\r\nLine2");
            RE_GTLEX gtl = { 0x0010u /* GTL_NUMBYTES */, 1252 };
            CHECK(SendMessageW(hr, 0x045F, (WPARAM)&gtl, 0) == 40, "GTL_NUMBYTES cp1252 == 40");
            gtl.flags = 0x0010u | 0x0002u; /* GTL_NUMBYTES | GTL_PRECISE */
            CHECK(SendMessageW(hr, 0x045F, (WPARAM)&gtl, 0) == 20, "GTL_NUMBYTES|GTL_PRECISE cp1252 == 20");
            DestroyWindow(hr);
        }
        FreeLibrary(hre);
    }
    if (hcc) FreeLibrary(hcc);
}

int main(void)
{
    test_d2d1();
    test_gdiplus();
    test_usp10();
    test_controls();
    if (fails) { printf("WAVE_978 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_978 OK\n");
    return 0;
}
