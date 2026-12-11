/*
 * oracle_pass14.h: Oracle Pass 14, included by errcode_oracle.c right before main().
 *   p14.gfx.*   GDI+, OpenGL 1.1, DWM, UxTheme, winspool, mscms
 *   p14.ctrl.*  common controls, RichEdit, MSAA
 *   p14.net.*   dnsapi, WinHTTP, WinINet, Network List Manager
 *   p14.xml.*   MSI database, MSXML6, ActiveScript, SetupAPI .inf
 *   p14.sys.*   processor features, XState, firmware tables, environment
 * Machine-dependent values are only emitted as normalized booleans.
 */

/* ------------------------------------------------------------------ helpers */
/* HRESULT / status / plain value: LastError is not part of the contract. */
#define P14_HRX(id, expr, ...) \
    PROBE_BEGIN(id); \
        _ret = (uint32_t)(expr); \
        snprintf(_extra, sizeof(_extra), __VA_ARGS__); \
        SetLastError(GLE_SENTINEL); \
    PROBE_END()
#define P14_HR(id, expr) P14_HRX(id, expr, "%s", "")
/* Invariant: 1 when it holds, no LastError. */
#define P14_IS(id, cond) P14_HRX(id, !!(cond), "%s", "")
/* BOOL-like API: LastError only counts on failure. */
#define P14_OKX(id, expr, ...) \
    PROBE_BEGIN(id); \
        int p14_ok = !!(expr); \
        DWORD p14_gle = p14_ok ? GLE_SENTINEL : GetLastError(); \
        _ret = (uint32_t)p14_ok; \
        snprintf(_extra, sizeof(_extra), __VA_ARGS__); \
        SetLastError(p14_gle); \
    PROBE_END()
#define P14_OK(id, expr) P14_OKX(id, expr, "%s", "")
/* Value and raw LastError both count. */
#define P14_RAW(id, expr) \
    PROBE_BEGIN(id); \
        _ret = (uint32_t)(expr); \
    PROBE_END()

/* <a>'s value, then runs <b> into p14_r2: printf arguments have no evaluation order, so out-parameters must be filled before. */
static long p14_r1, p14_r2;
#define P14_THEN(a, b) (p14_r1 = (long)(a), p14_r2 = (long)(b), p14_r1)

/* Declares the local function pointer <name>_ . */
#define P14_FN(dll, ret, name, args) ret (WINAPI *name##_) args = (ret (WINAPI *) args)gpa(dll, #name)
/* COM method <slot> of <p>, cast to HRESULT (WINAPI *)<args>. */
#define P14_M(p, slot, args) ((HRESULT (WINAPI *) args)((*(void ***)(p))[slot]))
#define P14_ARRAY(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
    WORD vt, r1, r2, r3;
    union { LONG l; SHORT i; double d; uint64_t q; WCHAR *bstr; void *p; struct { void *a, *b; } rec; } u;
} P14_VARIANT;

typedef struct {
    WORD code, reserved;
    WCHAR *source, *desc, *help;
    DWORD help_ctx;
    void *pv, *deferred;
    LONG scode;
} P14_EXCEPINFO;

static WCHAR *(WINAPI *p14_sas)(const WCHAR *);
static void (WINAPI *p14_sfs)(WCHAR *);
static HRESULT (WINAPI *p14_vclear)(P14_VARIANT *);
static HRESULT (WINAPI *p14_cci)(const GUID *, void *, DWORD, const GUID *, void **);

static const GUID p14_iid_unknown = {0x00000000, 0, 0, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID p14_iid_bogus = {0xdeadbeef, 0x1414, 0x1414, {1, 2, 3, 4, 5, 6, 7, 8}};

static void p14_release(void *p)
{
    if (p) ((ULONG (WINAPI *)(void *))((*(void ***)p)[2]))(p);
}

/* Printable ASCII copy for _extra (TSV safe); four rotating buffers. */
static const char *p14_a(const WCHAR *w)
{
    static char buf[4][64];
    static unsigned n;
    char *d = buf[n++ & 3];
    size_t i = 0;
    if (!w) return "(null)";
    for (; w[i] && i < 63; i++) d[i] = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : '.';
    d[i] = 0;
    return d;
}

static const char *p14_id(const char *prefix, const char *name)
{
    static char buf[96];
    snprintf(buf, sizeof(buf), "%s.%s", prefix, name);
    return buf;
}

static void p14_tmp_path(WCHAR *out, const WCHAR *ext)
{
    swprintf(out, MAX_PATH, L"%ls\\tt_p14_%lu.%ls", g_tmp_dir, (unsigned long)GetCurrentProcessId(), ext);
}

static HWND p14_window(DWORD style)
{
    return CreateWindowExW(0, L"P14Wnd", L"p14 window", style, 0, 0, 320, 240, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static HWND p14_child(HWND parent, const WCHAR *cls, DWORD style)
{
    return CreateWindowExW(0, cls, L"", WS_CHILD | style, 0, 0, 200, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
}

/* ================================================================== p14.gfx */
typedef struct { UINT32 version; void *cb; BOOL no_thread, no_codecs; } P14_GDIP_INPUT;
typedef struct { UINT w, h; INT stride, fmt; void *scan0; UINT_PTR reserved; } P14_BITMAPDATA;

#define P14_ARGB32 0x26200A

static void p14_gfx_gdiplus(void)
{
#define P14_GP(name, args) P14_FN("gdiplus.dll", int, name, args)
    P14_GP(GdiplusStartup, (ULONG_PTR *, const P14_GDIP_INPUT *, void *));
    P14_FN("gdiplus.dll", void, GdiplusShutdown, (ULONG_PTR));
    P14_GP(GdipCreateBitmapFromScan0, (INT, INT, INT, INT, BYTE *, void **));
    P14_GP(GdipBitmapSetPixel, (void *, INT, INT, DWORD));
    P14_GP(GdipBitmapGetPixel, (void *, INT, INT, DWORD *));
    P14_GP(GdipGetImageWidth, (void *, UINT *));
    P14_GP(GdipGetImageHeight, (void *, UINT *));
    P14_GP(GdipGetImagePixelFormat, (void *, INT *));
    P14_GP(GdipGetImageRawFormat, (void *, GUID *));
    P14_GP(GdipBitmapLockBits, (void *, const RECT *, UINT, INT, P14_BITMAPDATA *));
    P14_GP(GdipBitmapUnlockBits, (void *, P14_BITMAPDATA *));
    P14_GP(GdipCloneImage, (void *, void **));
    P14_GP(GdipDisposeImage, (void *));
    P14_GP(GdipGetImageGraphicsContext, (void *, void **));
    P14_GP(GdipCreateFromHDC, (HDC, void **));
    P14_GP(GdipDeleteGraphics, (void *));
    P14_GP(GdipGraphicsClear, (void *, DWORD));
    P14_GP(GdipFillRectangleI, (void *, void *, INT, INT, INT, INT));
    P14_GP(GdipSetCompositingMode, (void *, INT));
    P14_GP(GdipFlush, (void *, INT));
    P14_GP(GdipCreateSolidFill, (DWORD, void **));
    P14_GP(GdipDeleteBrush, (void *));
    P14_GP(GdipCreateFontFamilyFromName, (const WCHAR *, void *, void **));
    P14_GP(GdipLoadImageFromFile, (const WCHAR *, void **));
    P14_GP(GdipSaveImageToFile, (void *, const WCHAR *, const GUID *, const void *));
#undef P14_GP
    static const struct { const char *id; INT w, h, stride, fmt; } bad[] = {
        {"w0", 0, 16, 0, P14_ARGB32}, {"h0", 16, 0, 0, P14_ARGB32}, {"neg_w", -1, 16, 0, P14_ARGB32},
        {"fmt_bogus", 16, 16, 0, 0xdead},
    };
    static const struct { const char *id; INT fmt; } fmts[] = {
        {"8idx", 0x30803}, {"16gray", 0x101004}, {"24rgb", 0x21808}, {"32pargb", 0xE200B}, {"64argb", 0x34400D},
    };
    static const GUID bogus_enc = {0x14141414, 0x1414, 0x1414, {1, 1, 1, 1, 1, 1, 1, 1}};
    P14_GDIP_INPUT in = {1, NULL, FALSE, FALSE};
    ULONG_PTR tok = 0;
    void *bmp = NULL, *g = NULL, *br = NULL, *obj = NULL;
    DWORD px = 0;
    UINT u = 0;
    INT n = 0;
    size_t i;

    if (!GdiplusStartup_ || !GdiplusShutdown_ || !GdipCreateBitmapFromScan0_) return;

    P14_HR("p14.gfx.gdip.pre_startup.solid_fill", GdipCreateSolidFill_(0xFF000000, &obj));
    P14_HR("p14.gfx.gdip.startup.null_token", GdiplusStartup_(NULL, &in, NULL));
    in.version = 99;
    P14_HR("p14.gfx.gdip.startup.bad_version", GdiplusStartup_(&tok, &in, NULL));
    in.version = 1;
    tok = 0;
    P14_HRX("p14.gfx.gdip.startup.ok", GdiplusStartup_(&tok, &in, NULL), "token=%d", tok != 0);
    if (!tok) return;

    for (i = 0; i < P14_ARRAY(bad); i++) {
        obj = NULL;
        P14_HRX(p14_id("p14.gfx.gdip.create_bad", bad[i].id),
                GdipCreateBitmapFromScan0_(bad[i].w, bad[i].h, bad[i].stride, bad[i].fmt, NULL, &obj), "out=%d", obj != NULL);
        if (obj) GdipDisposeImage_(obj);
    }
    P14_HR("p14.gfx.gdip.create_bad.null_out", GdipCreateBitmapFromScan0_(16, 16, 0, P14_ARGB32, NULL, NULL));
    for (i = 0; i < P14_ARRAY(fmts); i++) {
        obj = NULL;
        n = 0;
        P14_HRX(p14_id("p14.gfx.gdip.fmt", fmts[i].id),
                GdipCreateBitmapFromScan0_(16, 16, 0, fmts[i].fmt, NULL, &obj),
                "fmt_match=%d", obj && !GdipGetImagePixelFormat_(obj, &n) && n == fmts[i].fmt);
        if (obj) GdipDisposeImage_(obj);
    }

    P14_HRX("p14.gfx.gdip.create_16x16", GdipCreateBitmapFromScan0_(16, 16, 0, P14_ARGB32, NULL, &bmp), "out=%d", bmp != NULL);
    if (bmp) {
        GUID raw;
        P14_BITMAPDATA bd;
        RECT lr = {0, 0, 16, 16}; /* GpRect: x, y, w, h */
        memset(&raw, 0, sizeof(raw));
        memset(&bd, 0, sizeof(bd));
        P14_HRX("p14.gfx.gdip.width", GdipGetImageWidth_(bmp, &u), "w=%u", u);
        P14_HRX("p14.gfx.gdip.height", GdipGetImageHeight_(bmp, &u), "h=%u", u);
        P14_HRX("p14.gfx.gdip.rawformat", GdipGetImageRawFormat_(bmp, &raw), "d1=0x%lx", (unsigned long)raw.Data1);
        P14_HR("p14.gfx.gdip.setpixel", GdipBitmapSetPixel_(bmp, 3, 4, 0x80123456));
        P14_HRX("p14.gfx.gdip.getpixel", GdipBitmapGetPixel_(bmp, 3, 4, &px), "px=0x%08lx", (unsigned long)px);
        P14_HR("p14.gfx.gdip.getpixel_oob", GdipBitmapGetPixel_(bmp, 16, 0, &px));
        P14_HRX("p14.gfx.gdip.lockbits", GdipBitmapLockBits_(bmp, &lr, 1, P14_ARGB32, &bd), "stride=%d px=0x%08lx", bd.stride,
                bd.scan0 ? (unsigned long)*(DWORD *)((BYTE *)bd.scan0 + 4 * bd.stride + 12) : 0ul);
        P14_HR("p14.gfx.gdip.lockbits_twice", GdipBitmapLockBits_(bmp, &lr, 1, P14_ARGB32, &bd));
        P14_HR("p14.gfx.gdip.unlockbits", GdipBitmapUnlockBits_(bmp, &bd));
        obj = NULL;
        px = 0;
        P14_HRX("p14.gfx.gdip.clone", GdipCloneImage_(bmp, &obj), "px=0x%08lx",
                (obj && !GdipBitmapGetPixel_(obj, 3, 4, &px)) ? (unsigned long)px : 0ul);
        if (obj) GdipDisposeImage_(obj);

        P14_HRX("p14.gfx.gdip.graphics_from_image", GdipGetImageGraphicsContext_(bmp, &g), "out=%d", g != NULL);
        P14_HRX("p14.gfx.gdip.solid_fill", GdipCreateSolidFill_(0xFFFF0000, &br), "out=%d", br != NULL);
        if (g && br) {
            P14_HR("p14.gfx.gdip.clear", GdipGraphicsClear_(g, 0xFF00FF00));
            P14_HR("p14.gfx.gdip.fillrect", GdipFillRectangleI_(g, br, 2, 2, 4, 4));
            P14_HRX("p14.gfx.gdip.fillrect_inside", GdipBitmapGetPixel_(bmp, 2, 2, &px), "px=0x%08lx", (unsigned long)px);
            P14_HRX("p14.gfx.gdip.fillrect_outside", GdipBitmapGetPixel_(bmp, 6, 6, &px), "px=0x%08lx", (unsigned long)px);
            P14_HR("p14.gfx.gdip.fillrect_null_brush", GdipFillRectangleI_(g, NULL, 0, 0, 1, 1));
            P14_HR("p14.gfx.gdip.delete_brush", GdipDeleteBrush_(br));
            br = NULL;
            GdipCreateSolidFill_(0x00000000, &br);
            GdipSetCompositingMode_(g, 1); /* source copy */
            P14_HRX("p14.gfx.gdip.copy_transparent", GdipFillRectangleI_(g, br, 0, 0, 16, 16), "px=0x%08lx",
                    !GdipBitmapGetPixel_(bmp, 8, 8, &px) ? (unsigned long)px : 1ul);
            P14_HR("p14.gfx.gdip.delete_graphics", GdipDeleteGraphics_(g));
            g = NULL;
        }
        if (g) GdipDeleteGraphics_(g);
        if (br) GdipDeleteBrush_(br);
        P14_HR("p14.gfx.gdip.save_bogus_encoder", GdipSaveImageToFile_(bmp, L"C:\\nonexistent_p14\\x.bmp", &bogus_enc, NULL));
        P14_HR("p14.gfx.gdip.dispose_image", GdipDisposeImage_(bmp));
    }

    {
        BITMAPINFO bi;
        void *bits = NULL;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP dib, old;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 8;
        bi.bmiHeader.biHeight = -8;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        dib = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        old = (HBITMAP)SelectObject(dc, dib);
        g = br = NULL;
        P14_HRX("p14.gfx.gdip.from_hdc", GdipCreateFromHDC_(dc, &g), "out=%d", g != NULL);
        if (g && !GdipCreateSolidFill_(0xFF0000FF, &br)) {
            P14_HRX("p14.gfx.gdip.hdc_fill", P14_THEN(GdipFillRectangleI_(g, br, 0, 0, 4, 4), GdipFlush_(g, 1)), "flush=%d in=0x%06lx out=0x%06lx",
                    (int)p14_r2, (unsigned long)GetPixel(dc, 1, 1), (unsigned long)GetPixel(dc, 5, 5));
            GdipDeleteBrush_(br);
        }
        if (g) GdipDeleteGraphics_(g);
        SelectObject(dc, old);
        DeleteObject(dib);
        DeleteDC(dc);
    }

    obj = NULL;
    P14_HR("p14.gfx.gdip.font_family_missing", GdipCreateFontFamilyFromName_(L"NoSuchFontP14", NULL, &obj));
    P14_HR("p14.gfx.gdip.load_missing_file", GdipLoadImageFromFile_(L"C:\\nonexistent_p14\\x.png", &obj));
    P14_HR("p14.gfx.gdip.dispose_null", GdipDisposeImage_(NULL));
    P14_IS("p14.gfx.gdip.shutdown", (GdiplusShutdown_(tok), 1));
    P14_HR("p14.gfx.gdip.post_shutdown.solid_fill", GdipCreateSolidFill_(0xFF000000, &obj));
}

static void p14_gfx_opengl(HWND hwnd)
{
#define P14_GL(ret, name, args) P14_FN("opengl32.dll", ret, name, args)
    P14_GL(HGLRC, wglCreateContext, (HDC));
    P14_GL(BOOL, wglMakeCurrent, (HDC, HGLRC));
    P14_GL(BOOL, wglDeleteContext, (HGLRC));
    P14_GL(HGLRC, wglGetCurrentContext, (void));
    P14_GL(HDC, wglGetCurrentDC, (void));
    P14_GL(void *, wglGetProcAddress, (const char *));
    P14_GL(const unsigned char *, glGetString, (unsigned));
    P14_GL(unsigned, glGetError, (void));
    P14_GL(unsigned char, glIsEnabled, (unsigned));
    P14_GL(void, glViewport, (int, int, int, int));
    P14_GL(void, glGetIntegerv, (unsigned, int *));
#undef P14_GL
    PIXELFORMATDESCRIPTOR pfd, got;
    HDC dc = GetDC(hwnd);
    HGLRC rc = NULL;
    int pf = 0;

    P14_IS("p14.gfx.gl.imports", wglCreateContext_ && wglMakeCurrent_ && wglDeleteContext_ && glGetString_ && glGetError_ && glGetIntegerv_);
    if (!wglCreateContext_ || !wglMakeCurrent_ || !wglDeleteContext_ || !glGetString_ || !glGetError_ || !glGetIntegerv_) {
        ReleaseDC(hwnd, dc);
        return;
    }
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;
    memset(&got, 0, sizeof(got));

    P14_OK("p14.gfx.gl.describe_index_huge", DescribePixelFormat(dc, 0x7fffffff, sizeof(got), &got));
    P14_OK("p14.gfx.gl.get_pf_initial", GetPixelFormat(dc));
    P14_OK("p14.gfx.gl.create_before_set_pf", (rc = wglCreateContext_(dc)) != NULL);
    if (rc) { wglDeleteContext_(rc); rc = NULL; }
    P14_OK("p14.gfx.gl.set_pf_bad_index", SetPixelFormat(dc, 0x7fffffff, &pfd));
    P14_OK("p14.gfx.gl.choose", (pf = ChoosePixelFormat(dc, &pfd)) > 0);
    P14_OKX("p14.gfx.gl.describe_chosen", DescribePixelFormat(dc, pf, sizeof(got), &got), "size=%u ver=%u flags_ok=%d rgba=%d", got.nSize,
            got.nVersion, (got.dwFlags & pfd.dwFlags) == pfd.dwFlags, got.iPixelType == PFD_TYPE_RGBA);
    P14_OK("p14.gfx.gl.set_pf", SetPixelFormat(dc, pf, &pfd));
    P14_IS("p14.gfx.gl.get_pf_matches", GetPixelFormat(dc) == pf);

    P14_IS("p14.gfx.gl.noctx.current_null", wglGetCurrentContext_() == NULL);
    P14_IS("p14.gfx.gl.noctx.version_null", glGetString_(0x1F02) == NULL);
    P14_OK("p14.gfx.gl.delete_null", wglDeleteContext_(NULL));

    P14_OK("p14.gfx.gl.create", (rc = wglCreateContext_(dc)) != NULL);
    if (rc) {
        BOOL current = FALSE;
        P14_OK("p14.gfx.gl.make_current", current = wglMakeCurrent_(dc, rc));
        if (current) {
            int v = -1;
            P14_IS("p14.gfx.gl.current_matches", wglGetCurrentContext_() == rc);
            P14_IS("p14.gfx.gl.current_dc_matches", wglGetCurrentDC_() == dc);
            P14_IS("p14.gfx.gl.version", glGetString_(0x1F02) && glGetString_(0x1F02)[0] >= '1');
            P14_HR("p14.gfx.gl.error_clean", glGetError_());
            P14_HRX("p14.gfx.gl.string_bad_enum", glGetString_(0x9999) == NULL, "err=0x%x", glGetError_());
            P14_HR("p14.gfx.gl.viewport_negative", (glViewport_(0, 0, -1, -1), glGetError_()));
            P14_HR("p14.gfx.gl.depth_test_default", glIsEnabled_(0x0B71));
            P14_IS("p14.gfx.gl.max_texture_ge_64", (glGetIntegerv_(0x0D33, &v), v >= 64));
            P14_OK("p14.gfx.gl.getproc_bogus", wglGetProcAddress_("glNoSuchFunctionP14") != NULL);
            P14_OK("p14.gfx.gl.make_current_none", wglMakeCurrent_(NULL, NULL));
        }
        P14_OK("p14.gfx.gl.delete", wglDeleteContext_(rc));
        P14_OK("p14.gfx.gl.delete_twice", wglDeleteContext_(rc));
    }
    ReleaseDC(hwnd, dc);
}

static void p14_gfx_dwm_theme(HWND hwnd)
{
    P14_FN("dwmapi.dll", HRESULT, DwmGetWindowAttribute, (HWND, DWORD, void *, DWORD));
    P14_FN("dwmapi.dll", HRESULT, DwmSetWindowAttribute, (HWND, DWORD, const void *, DWORD));
    P14_FN("dwmapi.dll", HRESULT, DwmIsCompositionEnabled, (BOOL *));
    P14_FN("dwmapi.dll", HRESULT, DwmExtendFrameIntoClientArea, (HWND, const int *));
    P14_FN("uxtheme.dll", HANDLE, OpenThemeData, (HWND, const WCHAR *));
    P14_FN("uxtheme.dll", HRESULT, CloseThemeData, (HANDLE));
    P14_FN("uxtheme.dll", BOOL, IsThemeActive, (void));
    P14_FN("uxtheme.dll", BOOL, IsAppThemed, (void));
    P14_FN("uxtheme.dll", HANDLE, GetWindowTheme, (HWND));
    P14_FN("uxtheme.dll", BOOL, IsThemePartDefined, (HANDLE, int, int));
    P14_FN("uxtheme.dll", HRESULT, GetThemeColor, (HANDLE, int, int, int, COLORREF *));
    static const struct { const char *id; DWORD attr, cb; } attrs[] = {
        {"a0", 0, 4}, {"nc_enabled", 1, 4}, {"caption_bounds", 5, 16}, {"frame_bounds", 9, 16},
        {"frame_bounds_short", 9, 8}, {"cloaked", 14, 4}, {"cloaked_short", 14, 2}, {"dark_mode", 20, 4}, {"a999", 999, 4},
    };
    BYTE buf[16];
    DWORD v = 0;
    BOOL b = FALSE;
    HANDLE th = NULL;
    int margins[4] = {0, 0, 0, 0};
    size_t i;

    P14_IS("p14.gfx.dwm.imports", DwmGetWindowAttribute_ && DwmSetWindowAttribute_ && DwmIsCompositionEnabled_ && DwmExtendFrameIntoClientArea_);
    if (DwmGetWindowAttribute_ && DwmSetWindowAttribute_) {
        for (i = 0; i < P14_ARRAY(attrs); i++)
            P14_HR(p14_id("p14.gfx.dwm.get", attrs[i].id), DwmGetWindowAttribute_(hwnd, attrs[i].attr, buf, attrs[i].cb));
        P14_HRX("p14.gfx.dwm.cloaked_value", DwmGetWindowAttribute_(hwnd, 14, &v, 4), "v=%lu", (unsigned long)v);
        P14_HR("p14.gfx.dwm.get_null_hwnd", DwmGetWindowAttribute_(NULL, 14, buf, 4));
        P14_HR("p14.gfx.dwm.get_bogus_hwnd", DwmGetWindowAttribute_((HWND)g_bogus_h, 14, buf, 4));
        v = 1;
        P14_HR("p14.gfx.dwm.set_dark", DwmSetWindowAttribute_(hwnd, 20, &v, 4));
        P14_HR("p14.gfx.dwm.set_cloak", DwmSetWindowAttribute_(hwnd, 13, &v, 4));
        v = 0xFF;
        P14_HRX("p14.gfx.dwm.cloaked_after_cloak", DwmGetWindowAttribute_(hwnd, 14, &v, 4), "v=%lu", (unsigned long)v);
        v = 0;
        P14_HR("p14.gfx.dwm.set_uncloak", DwmSetWindowAttribute_(hwnd, 13, &v, 4));
        P14_HR("p14.gfx.dwm.set_bad_attr", DwmSetWindowAttribute_(hwnd, 999, &v, 4));
        P14_HR("p14.gfx.dwm.set_null_value", DwmSetWindowAttribute_(hwnd, 20, NULL, 4));
        P14_HRX("p14.gfx.dwm.composition", DwmIsCompositionEnabled_(&b), "on=%d", b);
        P14_HR("p14.gfx.dwm.extend_frame", DwmExtendFrameIntoClientArea_(hwnd, margins));
    }

    P14_IS("p14.gfx.theme.imports", OpenThemeData_ && CloseThemeData_ && IsThemeActive_ && GetWindowTheme_ && GetThemeColor_);
    if (OpenThemeData_ && CloseThemeData_ && IsThemeActive_ && GetWindowTheme_ && GetThemeColor_) {
        COLORREF c = 0;
        P14_IS("p14.gfx.theme.active", IsThemeActive_());
        P14_IS("p14.gfx.theme.app_themed", IsAppThemed_());
        P14_OK("p14.gfx.theme.open_button", (th = OpenThemeData_(hwnd, L"BUTTON")) != NULL);
        P14_IS("p14.gfx.theme.window_theme_matches", GetWindowTheme_(hwnd) == th);
        if (th) {
            P14_IS("p14.gfx.theme.part_defined", IsThemePartDefined_(th, 1, 0));
            P14_HR("p14.gfx.theme.close", CloseThemeData_(th));
        }
        P14_OK("p14.gfx.theme.open_unknown_class", OpenThemeData_(hwnd, L"NOSUCHCLASSP14") != NULL);
        P14_HR("p14.gfx.theme.close_null", CloseThemeData_(NULL));
        P14_HR("p14.gfx.theme.color_null_theme", GetThemeColor_(NULL, 1, 1, 3803, &c));
    }
}

static void p14_gfx_print_color(void)
{
    P14_FN("winspool.drv", BOOL, GetDefaultPrinterW, (WCHAR *, DWORD *));
    P14_FN("winspool.drv", BOOL, OpenPrinterW, (const WCHAR *, HANDLE *, void *));
    P14_FN("winspool.drv", BOOL, ClosePrinter, (HANDLE));
    P14_FN("winspool.drv", BOOL, EnumPrintersW, (DWORD, WCHAR *, DWORD, BYTE *, DWORD, DWORD *, DWORD *));
    P14_FN("winspool.drv", int, DeviceCapabilitiesW, (const WCHAR *, const WCHAR *, WORD, WCHAR *, const void *));
    P14_FN("mscms.dll", BOOL, GetColorDirectoryW, (const WCHAR *, WCHAR *, DWORD *));
    P14_FN("mscms.dll", BOOL, GetStandardColorSpaceProfileW, (const WCHAR *, DWORD, WCHAR *, DWORD *));
    WCHAR path[MAX_PATH];
    HANDLE h = NULL;
    DWORD cb = 0, n = 0;

    P14_IS("p14.gfx.print.imports", GetDefaultPrinterW_ && OpenPrinterW_ && ClosePrinter_ && EnumPrintersW_ && DeviceCapabilitiesW_);
    if (GetDefaultPrinterW_ && OpenPrinterW_ && ClosePrinter_ && EnumPrintersW_ && DeviceCapabilitiesW_) {
        /* Whether a default printer exists is machine state: accept "too small" and "none". */
        PROBE_BEGIN("p14.gfx.print.default_null_buf");
            BOOL ok = GetDefaultPrinterW_(NULL, &cb);
            DWORD e = GetLastError();
            _ret = !ok && (e == ERROR_INSUFFICIENT_BUFFER ? cb > 1 : e == ERROR_FILE_NOT_FOUND);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
        P14_OKX("p14.gfx.print.open_missing", OpenPrinterW_(L"NoSuchPrinterP14", &h, NULL), "h=%d", h != NULL);
        P14_OK("p14.gfx.print.close_null", ClosePrinter_(NULL));
        P14_OK("p14.gfx.print.enum_bad_level", EnumPrintersW_(2, NULL, 99, NULL, 0, &cb, &n));
        P14_HR("p14.gfx.print.caps_missing", DeviceCapabilitiesW_(L"NoSuchPrinterP14", NULL, 1, NULL, NULL));
    }

    P14_IS("p14.gfx.color.imports", GetColorDirectoryW_ && GetStandardColorSpaceProfileW_);
    if (GetColorDirectoryW_ && GetStandardColorSpaceProfileW_) {
        cb = 2;
        P14_OKX("p14.gfx.color.dir_small", GetColorDirectoryW_(NULL, path, &cb), "need_more=%d", cb > 2);
        cb = 0;
        P14_OKX("p14.gfx.color.dir_null_buf", GetColorDirectoryW_(NULL, NULL, &cb), "need_more=%d", cb > 0);
        cb = sizeof(path);
        path[0] = 0;
        P14_OKX("p14.gfx.color.dir", GetColorDirectoryW_(NULL, path, &cb), "exists=%d",
                GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES && (GetFileAttributesW(path) & FILE_ATTRIBUTE_DIRECTORY));
        P14_OK("p14.gfx.color.dir_null_size", GetColorDirectoryW_(NULL, path, NULL));
        cb = 0;
        P14_OKX("p14.gfx.color.std_srgb_null_buf", GetStandardColorSpaceProfileW_(NULL, 0x73524742, NULL, &cb), "need_more=%d", cb > 0);
    }
}

/* ================================================================= p14.ctrl */
typedef struct { UINT mask; int item, sub; UINT state, state_mask; WCHAR *text; int cch, image; LPARAM lp; int indent, group; UINT cols; UINT *pcols; int *pfmt; int igroup; } P14_LVITEM;
typedef struct { UINT mask; int fmt, cx; WCHAR *text; int cch, sub, image, order, a, b, c; } P14_LVCOLUMN;
typedef struct { UINT flags; const WCHAR *psz; LPARAM lp; POINT pt; UINT vk; } P14_LVFIND;
typedef struct { UINT mask; HANDLE item; UINT state, state_mask; WCHAR *text; int cch, image, sel_image, children; LPARAM lp; int integral; UINT state_ex; HWND hwnd; int expanded, reserved; } P14_TVITEM;
typedef struct { HANDLE parent, after; P14_TVITEM item; } P14_TVINSERT;
typedef struct { UINT mask; DWORD state, state_mask; WCHAR *text; int cch, image; LPARAM lp; } P14_TCITEM;

#define P14_SM(h, m, w, l) SendMessageW(h, m, (WPARAM)(w), (LPARAM)(l))
#define P14_LVM(n) (0x1000 + (n))
#define P14_TVM(n) (0x1100 + (n))
#define P14_TCM(n) (0x1300 + (n))
#define P14_TVI(n) ((HANDLE)(LONG_PTR)(-0x10000 + (n))) /* 0 root, 1 first, 2 last, 3 sort */

static void p14_ctrl_common(HWND parent)
{
    P14_FN("comctl32.dll", BOOL, InitCommonControlsEx, (const void *));
    struct { DWORD cb, icc; } icc = {8, 0x2F};
    WCHAR text[32];
    HWND h;

    P14_IS("p14.ctrl.init.imports", InitCommonControlsEx_);
    if (!InitCommonControlsEx_) return;
    P14_IS("p14.ctrl.init.ok", InitCommonControlsEx_(&icc));
    icc.cb = 4;
    P14_IS("p14.ctrl.init.bad_size", InitCommonControlsEx_(&icc));
    icc.cb = 8;
    icc.icc = 0x80000000;
    P14_IS("p14.ctrl.init.bad_class", InitCommonControlsEx_(&icc));

    P14_IS("p14.ctrl.lv.create", (h = p14_child(parent, L"SysListView32", 1 /* LVS_REPORT */)) != NULL);
    if (h) {
        P14_LVITEM it;
        P14_LVCOLUMN col;
        P14_LVFIND find;
        memset(&col, 0, sizeof(col));
        col.mask = 6; /* LVCF_TEXT | LVCF_WIDTH */
        col.cx = 77;
        col.text = (WCHAR *)L"col";
        P14_HRX("p14.ctrl.lv.insert_column", P14_SM(h, P14_LVM(97), 0, &col), "w=%d", (int)P14_SM(h, P14_LVM(29), 0, 0));
        memset(&it, 0, sizeof(it));
        it.mask = 5; /* LVIF_TEXT | LVIF_PARAM */
        it.text = (WCHAR *)L"alpha";
        it.lp = 0x1414;
        P14_HR("p14.ctrl.lv.insert", P14_SM(h, P14_LVM(77), 0, &it));
        P14_HR("p14.ctrl.lv.count", P14_SM(h, P14_LVM(4), 0, 0));
        it.item = 99;
        it.text = (WCHAR *)L"beta";
        P14_HR("p14.ctrl.lv.insert_past_end", P14_SM(h, P14_LVM(77), 0, &it));
        memset(&it, 0, sizeof(it));
        memset(text, 0, sizeof(text));
        it.mask = 5;
        it.text = text;
        it.cch = 32;
        P14_HRX("p14.ctrl.lv.get_item", P14_SM(h, P14_LVM(75), 0, &it), "text=%s lp=0x%x", p14_a(it.text), (unsigned)it.lp);
        it.cch = 3;
        it.text = text;
        P14_HRX("p14.ctrl.lv.get_text_truncated", P14_SM(h, P14_LVM(115), 0, &it), "text=%s", p14_a(it.text));
        memset(&it, 0, sizeof(it));
        it.state = it.state_mask = 2; /* LVIS_SELECTED */
        P14_HR("p14.ctrl.lv.select", P14_SM(h, P14_LVM(43), 1, &it));
        P14_HRX("p14.ctrl.lv.selected_count", P14_SM(h, P14_LVM(50), 0, 0), "next=%d", (int)P14_SM(h, P14_LVM(12), -1, 2));
        memset(&find, 0, sizeof(find));
        find.flags = 2; /* LVFI_STRING */
        find.psz = L"beta";
        P14_HR("p14.ctrl.lv.find", P14_SM(h, P14_LVM(83), -1, &find));
        P14_HRX("p14.ctrl.lv.delete_item", P14_SM(h, P14_LVM(8), 0, 0), "n=%d", (int)P14_SM(h, P14_LVM(4), 0, 0));
        P14_HRX("p14.ctrl.lv.delete_all", P14_SM(h, P14_LVM(9), 0, 0), "n=%d", (int)P14_SM(h, P14_LVM(4), 0, 0));
        DestroyWindow(h);
    }

    P14_IS("p14.ctrl.tv.create", (h = p14_child(parent, L"SysTreeView32", 7)) != NULL);
    if (h) {
        P14_TVINSERT ins;
        P14_TVITEM it;
        HANDLE root = NULL, kid = NULL;
        memset(&ins, 0, sizeof(ins));
        ins.parent = P14_TVI(0);
        ins.after = P14_TVI(2);
        ins.item.mask = 5; /* TVIF_TEXT | TVIF_PARAM */
        ins.item.text = (WCHAR *)L"root";
        ins.item.lp = 0x77;
        P14_IS("p14.ctrl.tv.insert", (root = (HANDLE)P14_SM(h, P14_TVM(50), 0, &ins)) != NULL);
        P14_HR("p14.ctrl.tv.count", P14_SM(h, P14_TVM(5), 0, 0));
        ins.parent = root;
        ins.after = P14_TVI(3);
        ins.item.text = (WCHAR *)L"zeta";
        P14_SM(h, P14_TVM(50), 0, &ins);
        ins.item.text = (WCHAR *)L"alpha";
        P14_IS("p14.ctrl.tv.insert_child_sorted", (kid = (HANDLE)P14_SM(h, P14_TVM(50), 0, &ins)) != NULL);
        P14_IS("p14.ctrl.tv.root_matches", (HANDLE)P14_SM(h, P14_TVM(10), 0, 0) == root);
        P14_IS("p14.ctrl.tv.first_child_sorted", (HANDLE)P14_SM(h, P14_TVM(10), 4, root) == kid);
        memset(&it, 0, sizeof(it));
        memset(text, 0, sizeof(text));
        it.mask = 5;
        it.item = kid;
        it.text = text;
        it.cch = 32;
        P14_HRX("p14.ctrl.tv.get_item", P14_SM(h, P14_TVM(62), 0, &it), "text=%s lp=0x%x", p14_a(it.text), (unsigned)it.lp);
        P14_HRX("p14.ctrl.tv.select", P14_SM(h, P14_TVM(11), 9, kid), "caret=%d", (HANDLE)P14_SM(h, P14_TVM(10), 9, 0) == kid);
        P14_HRX("p14.ctrl.tv.delete_child", P14_SM(h, P14_TVM(1), 0, kid), "n=%d", (int)P14_SM(h, P14_TVM(5), 0, 0));
        P14_HRX("p14.ctrl.tv.delete_all", P14_SM(h, P14_TVM(1), 0, P14_TVI(0)), "n=%d", (int)P14_SM(h, P14_TVM(5), 0, 0));
        DestroyWindow(h);
    }

    P14_IS("p14.ctrl.tab.create", (h = p14_child(parent, L"SysTabControl32", 0)) != NULL);
    if (h) {
        P14_TCITEM it;
        memset(&it, 0, sizeof(it));
        it.mask = 9; /* TCIF_TEXT | TCIF_PARAM */
        it.text = (WCHAR *)L"one";
        it.lp = 0x33;
        P14_HR("p14.ctrl.tab.insert", P14_SM(h, P14_TCM(62), 0, &it));
        P14_HR("p14.ctrl.tab.count", P14_SM(h, P14_TCM(4), 0, 0));
        P14_HR("p14.ctrl.tab.cursel", P14_SM(h, P14_TCM(11), 0, 0));
        it.text = (WCHAR *)L"two";
        P14_HR("p14.ctrl.tab.insert_past_end", P14_SM(h, P14_TCM(62), 9, &it));
        P14_HRX("p14.ctrl.tab.setcursel", P14_SM(h, P14_TCM(12), 1, 0), "cur=%d", (int)P14_SM(h, P14_TCM(11), 0, 0));
        P14_HRX("p14.ctrl.tab.setcursel_oob", P14_SM(h, P14_TCM(12), 9, 0), "cur=%d", (int)P14_SM(h, P14_TCM(11), 0, 0));
        memset(text, 0, sizeof(text));
        it.text = text;
        it.cch = 32;
        P14_HRX("p14.ctrl.tab.get_item", P14_SM(h, P14_TCM(60), 1, &it), "text=%s lp=0x%x", p14_a(it.text), (unsigned)it.lp);
        P14_HRX("p14.ctrl.tab.delete_all", P14_SM(h, P14_TCM(9), 0, 0), "n=%d", (int)P14_SM(h, P14_TCM(4), 0, 0));
        DestroyWindow(h);
    }

    P14_IS("p14.ctrl.pb.create", (h = p14_child(parent, L"msctls_progress32", 0)) != NULL);
    if (h) {
        P14_IS("p14.ctrl.pb.setrange32", (P14_SM(h, 0x406, 0, 100), 1));
        P14_HRX("p14.ctrl.pb.setpos", P14_SM(h, 0x402, 42, 0), "pos=%d", (int)P14_SM(h, 0x408, 0, 0));
        P14_HRX("p14.ctrl.pb.setpos_over", P14_SM(h, 0x402, 500, 0), "pos=%d", (int)P14_SM(h, 0x408, 0, 0));
        P14_HRX("p14.ctrl.pb.delta", P14_SM(h, 0x403, -30, 0), "pos=%d", (int)P14_SM(h, 0x408, 0, 0));
        DestroyWindow(h);
    }
}

static void p14_ctrl_richedit(HWND parent)
{
    HMODULE mod = LoadLibraryA("msftedit.dll");
    HWND h = NULL;
    WCHAR buf[64];
    struct { LONG min, max; } cr = {-1, -1};
    DWORD a = 99, b = 99;

    P14_IS("p14.ctrl.re.load", mod != NULL);
    P14_IS("p14.ctrl.re.create", (h = p14_child(parent, L"RICHEDIT50W", 4 /* ES_MULTILINE */)) != NULL);
    if (h) {
        P14_HR("p14.ctrl.re.len_empty", P14_SM(h, WM_GETTEXTLENGTH, 0, 0));
        P14_HR("p14.ctrl.re.settext", P14_SM(h, WM_SETTEXT, 0, L"Hello World"));
        P14_HR("p14.ctrl.re.len", P14_SM(h, WM_GETTEXTLENGTH, 0, 0));
        memset(buf, 0, sizeof(buf));
        P14_HRX("p14.ctrl.re.gettext", P14_SM(h, WM_GETTEXT, 64, buf), "text=%s", p14_a(buf));
        P14_HR("p14.ctrl.re.setsel", P14_SM(h, EM_SETSEL, 2, 5));
        P14_HRX("p14.ctrl.re.getsel", P14_SM(h, EM_GETSEL, &a, &b), "a=%lu b=%lu", (unsigned long)a, (unsigned long)b);
        P14_HRX("p14.ctrl.re.exgetsel", (P14_SM(h, 0x434, 0, &cr), 0), "min=%ld max=%ld", (long)cr.min, (long)cr.max);
        memset(buf, 0, sizeof(buf));
        P14_HRX("p14.ctrl.re.getseltext", P14_SM(h, 0x43E, 0, buf), "text=%s", p14_a(buf));
        cr.min = 6;
        cr.max = 11;
        P14_HR("p14.ctrl.re.exsetsel", P14_SM(h, 0x437, 0, &cr));
        P14_HRX("p14.ctrl.re.replacesel", (P14_SM(h, EM_REPLACESEL, 1, L"P14"), P14_SM(h, WM_GETTEXTLENGTH, 0, 0)), "undo=%d mod=%d",
                (int)P14_SM(h, EM_CANUNDO, 0, 0), (int)P14_SM(h, EM_GETMODIFY, 0, 0));
        P14_HRX("p14.ctrl.re.undo", P14_SM(h, EM_UNDO, 0, 0), "len=%d redo=%d", (int)P14_SM(h, WM_GETTEXTLENGTH, 0, 0), (int)P14_SM(h, 0x455, 0, 0));
        P14_HRX("p14.ctrl.re.multiline", P14_SM(h, WM_SETTEXT, 0, L"a\r\nb\r\nc"), "lines=%d len=%d line_of_2=%d idx_1=%d",
                (int)P14_SM(h, EM_GETLINECOUNT, 0, 0), (int)P14_SM(h, WM_GETTEXTLENGTH, 0, 0), (int)P14_SM(h, EM_LINEFROMCHAR, 2, 0),
                (int)P14_SM(h, EM_LINEINDEX, 1, 0));
        DestroyWindow(h);
    }
    LoadLibraryA("riched20.dll");
    P14_IS("p14.ctrl.re20.create", (h = p14_child(parent, L"RichEdit20W", 4)) != NULL);
    if (h) DestroyWindow(h);
}

static void p14_ctrl_msaa(HWND hwnd)
{
    P14_FN("oleacc.dll", HRESULT, CreateStdAccessibleObject, (HWND, LONG, const GUID *, void **));
    P14_FN("oleacc.dll", HRESULT, AccessibleObjectFromWindow, (HWND, DWORD, const GUID *, void **));
    P14_FN("oleacc.dll", HRESULT, WindowFromAccessibleObject, (void *, HWND *));
    P14_FN("oleacc.dll", LRESULT, LresultFromObject, (const GUID *, WPARAM, void *));
    P14_FN("oleacc.dll", HRESULT, ObjectFromLresult, (LRESULT, const GUID *, WPARAM, void **));
    P14_FN("oleacc.dll", UINT, GetRoleTextW, (DWORD, WCHAR *, UINT));
    static const GUID iid_acc = {0x618736e0, 0x3c3d, 0x11cf, {0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
    void *acc = NULL, *obj = NULL;
    WCHAR buf[64];
    HWND w = NULL;

    P14_IS("p14.ctrl.acc.imports", CreateStdAccessibleObject_ && AccessibleObjectFromWindow_ && WindowFromAccessibleObject_ && LresultFromObject_ &&
                                       ObjectFromLresult_ && GetRoleTextW_);
    if (!CreateStdAccessibleObject_ || !AccessibleObjectFromWindow_ || !WindowFromAccessibleObject_ || !LresultFromObject_ ||
        !ObjectFromLresult_ || !GetRoleTextW_)
        return;
    P14_HRX("p14.ctrl.acc.std_client", CreateStdAccessibleObject_(hwnd, -4, &iid_acc, &acc), "out=%d", acc != NULL);
    if (acc) {
        P14_VARIANT self, v;
        LONG n = -1;
        WCHAR *name = NULL;
        LRESULT lr = 0;
        memset(&self, 0, sizeof(self));
        self.vt = 3; /* VT_I4, CHILDID_SELF */
        memset(&v, 0, sizeof(v));
        P14_HRX("p14.ctrl.acc.child_count", P14_M(acc, 8, (void *, LONG *))(acc, &n), "n=%ld", (long)n);
        P14_HRX("p14.ctrl.acc.role", P14_M(acc, 13, (void *, P14_VARIANT, P14_VARIANT *))(acc, self, &v), "vt=%u role=%ld", v.vt, (long)v.u.l);
        memset(&v, 0, sizeof(v));
        P14_HRX("p14.ctrl.acc.state", P14_M(acc, 14, (void *, P14_VARIANT, P14_VARIANT *))(acc, self, &v), "vt=%u invisible=%d", v.vt,
                (v.u.l & 0x8000) != 0);
        P14_HRX("p14.ctrl.acc.name", P14_M(acc, 10, (void *, P14_VARIANT, WCHAR **))(acc, self, &name), "name=%s", p14_a(name));
        if (name && p14_sfs) p14_sfs(name);
        P14_HR("p14.ctrl.acc.default_action", P14_M(acc, 25, (void *, P14_VARIANT))(acc, self));
        self.u.l = 99;
        P14_HR("p14.ctrl.acc.role_bad_child", P14_M(acc, 13, (void *, P14_VARIANT, P14_VARIANT *))(acc, self, &v));
        P14_HRX("p14.ctrl.acc.window_from", WindowFromAccessibleObject_(acc, &w), "match=%d", w == hwnd);
        P14_IS("p14.ctrl.acc.lresult_from_object", (lr = LresultFromObject_(&iid_acc, 0, acc)) > 0);
        if (lr > 0) {
            P14_HRX("p14.ctrl.acc.object_from_lresult", ObjectFromLresult_(lr, &iid_acc, 0, &obj), "out=%d", obj != NULL);
            p14_release(obj);
        }
        p14_release(acc);
    }
    obj = NULL;
    P14_HRX("p14.ctrl.acc.std_bad_iid", CreateStdAccessibleObject_(hwnd, -4, &p14_iid_bogus, &obj), "out=%d", obj != NULL);
    P14_HRX("p14.ctrl.acc.std_bad_hwnd", CreateStdAccessibleObject_((HWND)g_bogus_h, -4, &iid_acc, &obj), "out=%d", obj != NULL);
    P14_HRX("p14.ctrl.acc.std_bad_objid", CreateStdAccessibleObject_(hwnd, 0x1414, &iid_acc, &obj), "out=%d", obj != NULL);
    p14_release(obj);
    obj = NULL;
    P14_HRX("p14.ctrl.acc.from_window", AccessibleObjectFromWindow_(hwnd, (DWORD)-4, &iid_acc, &obj), "out=%d", obj != NULL);
    p14_release(obj);
    obj = NULL;
    P14_HRX("p14.ctrl.acc.from_bad_window", AccessibleObjectFromWindow_((HWND)g_bogus_h, (DWORD)-4, &iid_acc, &obj), "out=%d", obj != NULL);
    P14_HR("p14.ctrl.acc.lresult_null_object", LresultFromObject_(&iid_acc, 0, NULL));
    P14_HR("p14.ctrl.acc.object_from_0", ObjectFromLresult_(0, &iid_acc, 0, &obj));
    P14_OKX("p14.ctrl.acc.role_text", GetRoleTextW_(10, buf, 64), "text=%s", p14_a(buf));
}

/* ================================================================== p14.net */
typedef struct { void *next; WCHAR *name; WORD type, len; DWORD flags, ttl, reserved, a; } P14_DNS_RECORD;

static void p14_net_dns(void)
{
    P14_FN("dnsapi.dll", LONG, DnsQuery_W, (const WCHAR *, WORD, DWORD, void *, P14_DNS_RECORD **, void **));
    P14_FN("dnsapi.dll", void, DnsRecordListFree, (P14_DNS_RECORD *, int));
    P14_FN("dnsapi.dll", LONG, DnsValidateName_W, (const WCHAR *, int));
    P14_FN("dnsapi.dll", BOOL, DnsNameCompare_W, (const WCHAR *, const WCHAR *));
    P14_FN("dnsapi.dll", BOOL, DnsWriteQuestionToBuffer_W, (BYTE *, DWORD *, const WCHAR *, WORD, WORD, BOOL));
    static const struct { const char *id; const WCHAR *name; int fmt; } names[] = {
        {"domain_ok", L"example.com", 0}, {"domain_under", L"a_b.example.com", 0}, {"domain_space", L"a b", 0},
        {"domain_dotdot", L"a..b", 0}, {"domain_star", L"*.example.com", 0}, {"host_full", L"host.example.com", 2},
        {"label_64", L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1},
        {"hostlabel_numeric", L"1234", 3}, {"wild_ok", L"*.example.com", 4},
    };
    P14_DNS_RECORD *rr = NULL;
    BYTE msg[128];
    DWORD cb;
    size_t i;

    P14_IS("p14.net.dns.imports", DnsQuery_W_ && DnsRecordListFree_ && DnsValidateName_W_ && DnsNameCompare_W_ && DnsWriteQuestionToBuffer_W_);
    if (!DnsQuery_W_ || !DnsRecordListFree_ || !DnsValidateName_W_ || !DnsNameCompare_W_ || !DnsWriteQuestionToBuffer_W_) return;
    P14_HRX("p14.net.dns.localhost_a", DnsQuery_W_(L"localhost", 1, 0, NULL, &rr, NULL), "type=%d len=%d loopback=%d", rr ? rr->type : -1,
            rr ? rr->len : -1, rr && rr->a == 0x0100007f);
    if (rr) P14_IS("p14.net.dns.record_list_free", (DnsRecordListFree_(rr, 1), 1));
    rr = NULL;
    P14_HRX("p14.net.dns.localhost_aaaa", DnsQuery_W_(L"localhost", 28, 0, NULL, &rr, NULL), "type=%d len=%d", rr ? rr->type : -1, rr ? rr->len : -1);
    if (rr) DnsRecordListFree_(rr, 1);
    rr = NULL;
    P14_HRX("p14.net.dns.null_name", DnsQuery_W_(NULL, 1, 0, NULL, &rr, NULL), "rr=%d", rr != NULL);
    P14_HR("p14.net.dns.null_out", DnsQuery_W_(L"localhost", 1, 0, NULL, NULL, NULL));
    /* 0x10 = DNS_QUERY_NO_WIRE_QUERY: cache and hosts file only, so no network dependency and no timeout. */
    P14_HR("p14.net.dns.nowire_dotdot", DnsQuery_W_(L"a..b", 1, 0x10, NULL, &rr, NULL));
    P14_HR("p14.net.dns.nowire_missing", DnsQuery_W_(L"titania-p14.invalid", 1, 0x10, NULL, &rr, NULL));
    for (i = 0; i < P14_ARRAY(names); i++)
        P14_HR(p14_id("p14.net.dns.validate", names[i].id), DnsValidateName_W_(names[i].name, names[i].fmt));
    P14_IS("p14.net.dns.compare_case", DnsNameCompare_W_(L"Example.COM", L"example.com"));
    P14_IS("p14.net.dns.compare_trailing_dot", DnsNameCompare_W_(L"example.com.", L"example.com"));
    memset(msg, 0, sizeof(msg));
    cb = sizeof(msg);
    P14_OKX("p14.net.dns.write_question", DnsWriteQuestionToBuffer_W_(msg, &cb, L"a.bc", 1, 0x1414, TRUE),
            "cb=%lu flags=%02x%02x qd=%02x%02x q=%02x%02x%02x%02x%02x%02x", (unsigned long)cb, msg[2], msg[3], msg[4], msg[5], msg[12], msg[13],
            msg[14], msg[15], msg[16], msg[17]);
}

/* URL_COMPONENTSW is identical for WinHTTP and WinINet. */
typedef struct { DWORD cb; WCHAR *scheme; DWORD cscheme; int nscheme; WCHAR *host; DWORD chost; WORD port; WCHAR *user; DWORD cuser; WCHAR *pass; DWORD cpass; WCHAR *path; DWORD cpath; WCHAR *extra; DWORD cextra; } P14_URLCOMP;
typedef BOOL (WINAPI *P14_CRACK)(const WCHAR *, DWORD, DWORD, P14_URLCOMP *);

static void p14_net_crack(const char *prefix, P14_CRACK crack)
{
    static const struct { const char *id; const WCHAR *url; } urls[] = {
        {"plain", L"http://example.com/"}, {"full", L"https://example.com:8443/a/b?q=1#f"},
        {"ipv6", L"http://[::1]:80/x"}, {"ftp", L"ftp://h/"}, {"no_host", L"http://"},
    };
    size_t i;
    for (i = 0; i < P14_ARRAY(urls); i++) {
        P14_URLCOMP c;
        memset(&c, 0, sizeof(c));
        c.cb = sizeof(c);
        c.cscheme = c.chost = c.cuser = c.cpass = c.cpath = c.cextra = 1;
        P14_OKX(p14_id(prefix, urls[i].id), crack(urls[i].url, 0, 0, &c), "s=%d p=%u len=%lu,%lu,%lu,%lu,%lu", c.nscheme, c.port,
                (unsigned long)c.chost, (unsigned long)c.cuser, (unsigned long)c.cpass, (unsigned long)c.cpath, (unsigned long)c.cextra);
    }
}

static void p14_net_http(void)
{
#define P14_WH(ret, name, args) P14_FN("winhttp.dll", ret, name, args)
    P14_WH(BOOL, WinHttpGetDefaultProxyConfiguration, (void *));
    P14_WH(BOOL, WinHttpGetIEProxyConfigForCurrentUser, (void *));
    P14_WH(BOOL, WinHttpGetProxyForUrl, (void *, const WCHAR *, void *, void *));
    P14_WH(void *, WinHttpWebSocketCompleteUpgrade, (void *, DWORD_PTR));
    P14_WH(DWORD, WinHttpWebSocketSend, (void *, int, void *, DWORD));
    P14_WH(DWORD, WinHttpWebSocketReceive, (void *, void *, DWORD, DWORD *, int *));
    P14_WH(DWORD, WinHttpWebSocketShutdown, (void *, USHORT, void *, DWORD));
    P14_WH(DWORD, WinHttpWebSocketClose, (void *, USHORT, void *, DWORD));
    P14_WH(DWORD, WinHttpWebSocketQueryCloseStatus, (void *, USHORT *, void *, DWORD, DWORD *));
    P14_WH(void *, WinHttpOpen, (const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD));
    P14_WH(void *, WinHttpConnect, (void *, const WCHAR *, WORD, DWORD));
    P14_WH(void *, WinHttpOpenRequest, (void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD));
    P14_WH(BOOL, WinHttpSetOption, (void *, DWORD, void *, DWORD));
    P14_WH(BOOL, WinHttpCloseHandle, (void *));
    P14_WH(BOOL, WinHttpCrackUrl, (const WCHAR *, DWORD, DWORD, P14_URLCOMP *));
#undef P14_WH
    struct { DWORD access; WCHAR *proxy, *bypass; } info;
    struct { BOOL detect; WCHAR *url, *proxy, *bypass; } ie;
    struct { DWORD flags, detect; const WCHAR *url; void *pv; DWORD res; BOOL logon; } opt;
    void *ses = NULL, *con = NULL, *req = NULL;
    BYTE data[4] = {0};
    DWORD n = 0;
    int type = 0;
    USHORT st = 0;

    P14_IS("p14.net.winhttp.imports", WinHttpGetDefaultProxyConfiguration_ && WinHttpGetIEProxyConfigForCurrentUser_ && WinHttpGetProxyForUrl_ &&
                                          WinHttpWebSocketCompleteUpgrade_ && WinHttpWebSocketQueryCloseStatus_ && WinHttpOpen_ && WinHttpCrackUrl_);
    if (!WinHttpGetDefaultProxyConfiguration_ || !WinHttpGetIEProxyConfigForCurrentUser_ || !WinHttpGetProxyForUrl_ ||
        !WinHttpWebSocketCompleteUpgrade_ || !WinHttpWebSocketQueryCloseStatus_ || !WinHttpOpen_ || !WinHttpCrackUrl_)
        return;
    memset(&info, 0, sizeof(info));
    P14_OKX("p14.net.winhttp.default_proxy", WinHttpGetDefaultProxyConfiguration_(&info), "access_valid=%d", info.access == 1 || info.access == 3);
    if (info.proxy) GlobalFree(info.proxy);
    if (info.bypass) GlobalFree(info.bypass);
    P14_OK("p14.net.winhttp.default_proxy_null", WinHttpGetDefaultProxyConfiguration_(NULL));
    memset(&ie, 0, sizeof(ie));
    /* ERROR_FILE_NOT_FOUND = no per-user IE settings (service profiles). */
    P14_IS("p14.net.winhttp.ie_proxy", WinHttpGetIEProxyConfigForCurrentUser_(&ie) || GetLastError() == ERROR_FILE_NOT_FOUND);
    if (ie.url) GlobalFree(ie.url);
    if (ie.proxy) GlobalFree(ie.proxy);
    if (ie.bypass) GlobalFree(ie.bypass);
    P14_OK("p14.net.winhttp.ie_proxy_null", WinHttpGetIEProxyConfigForCurrentUser_(NULL));
    memset(&opt, 0, sizeof(opt));
    opt.flags = 2; /* WINHTTP_AUTOPROXY_CONFIG_URL */
    opt.url = L"http://127.0.0.1:9/p14.pac";
    P14_OK("p14.net.winhttp.proxy_for_url_null_session", WinHttpGetProxyForUrl_(NULL, L"http://example.com/", &opt, &info));
    P14_OK("p14.net.winhttp.ws_upgrade_null", WinHttpWebSocketCompleteUpgrade_(NULL, 0) != NULL);
    P14_HR("p14.net.winhttp.ws_send_null", WinHttpWebSocketSend_(NULL, 0, data, 4));
    P14_HR("p14.net.winhttp.ws_receive_null", WinHttpWebSocketReceive_(NULL, data, 4, &n, &type));
    P14_HR("p14.net.winhttp.ws_shutdown_null", WinHttpWebSocketShutdown_(NULL, 1000, NULL, 0));
    P14_HR("p14.net.winhttp.ws_close_null", WinHttpWebSocketClose_(NULL, 1000, NULL, 0));
    P14_HR("p14.net.winhttp.ws_query_close_null", WinHttpWebSocketQueryCloseStatus_(NULL, &st, data, 4, &n));
    P14_OK("p14.net.winhttp.open", (ses = WinHttpOpen_(L"p14", 1, NULL, NULL, 0)) != NULL);
    if (ses) {
        P14_OK("p14.net.winhttp.close_null", WinHttpCloseHandle_(NULL));
        P14_OK("p14.net.winhttp.proxy_for_url_null_url", WinHttpGetProxyForUrl_(ses, NULL, &opt, &info));
        P14_OK("p14.net.winhttp.proxy_for_url_null_options", WinHttpGetProxyForUrl_(ses, L"http://example.com/", NULL, &info));
        opt.flags = 0;
        P14_OK("p14.net.winhttp.proxy_for_url_no_flags", WinHttpGetProxyForUrl_(ses, L"http://example.com/", &opt, &info));
        opt.flags = 2;
        opt.url = NULL;
        P14_OK("p14.net.winhttp.proxy_for_url_null_pac", WinHttpGetProxyForUrl_(ses, L"http://example.com/", &opt, &info));
        P14_OK("p14.net.winhttp.ws_upgrade_session", WinHttpWebSocketCompleteUpgrade_(ses, 0) != NULL);
        P14_OK("p14.net.winhttp.connect", (con = WinHttpConnect_(ses, L"127.0.0.1", 9, 0)) != NULL);
        if (con) req = WinHttpOpenRequest_(con, L"GET", L"/", NULL, NULL, NULL, 0);
        P14_IS("p14.net.winhttp.request", req != NULL);
        if (req) {
            /* 114 = WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET; the request is never sent. */
            P14_OK("p14.net.winhttp.ws_option", WinHttpSetOption_(req, 114, NULL, 0));
            P14_OK("p14.net.winhttp.ws_option_on_session", WinHttpSetOption_(ses, 114, NULL, 0));
            P14_OK("p14.net.winhttp.ws_upgrade_unsent", WinHttpWebSocketCompleteUpgrade_(req, 0) != NULL);
            P14_HR("p14.net.winhttp.ws_send_on_request", WinHttpWebSocketSend_(req, 0, data, 4));
            WinHttpCloseHandle_(req);
        }
        if (con) WinHttpCloseHandle_(con);
        P14_OK("p14.net.winhttp.close", WinHttpCloseHandle_(ses));
    }
    p14_net_crack("p14.net.winhttp.crack", WinHttpCrackUrl_);
}

static void p14_net_inet(void)
{
    P14_FN("wininet.dll", BOOL, InternetGetConnectedStateExW, (DWORD *, WCHAR *, DWORD, DWORD));
    P14_FN("wininet.dll", BOOL, InternetCrackUrlW, (const WCHAR *, DWORD, DWORD, P14_URLCOMP *));
    P14_FN("wininet.dll", BOOL, InternetCanonicalizeUrlW, (const WCHAR *, WCHAR *, DWORD *, DWORD));
    P14_FN("wininet.dll", BOOL, InternetCloseHandle, (void *));
    WCHAR buf[128];
    DWORD fl = 0, cch;

    P14_IS("p14.net.wininet.imports", InternetGetConnectedStateExW_ && InternetCrackUrlW_ && InternetCanonicalizeUrlW_ && InternetCloseHandle_);
    if (!InternetGetConnectedStateExW_ || !InternetCrackUrlW_ || !InternetCanonicalizeUrlW_ || !InternetCloseHandle_) return;
    buf[0] = 0;
    /* Connected or not is machine state; only the call itself must behave. */
    P14_IS("p14.net.wininet.connected_state", (InternetGetConnectedStateExW_(&fl, buf, 128, 0), 1));
    P14_OK("p14.net.wininet.close_null", InternetCloseHandle_(NULL));
    cch = 128;
    P14_OKX("p14.net.wininet.canonicalize", InternetCanonicalizeUrlW_(L"http://h/a/../b c", buf, &cch, 0), "url=%s cch=%lu", p14_a(buf), (unsigned long)cch);
    p14_net_crack("p14.net.wininet.crack", InternetCrackUrlW_);
}

static void p14_net_nlm(void)
{
    static const GUID clsid = {0xDCB00C01, 0x570F, 0x4A9B, {0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}};
    static const GUID iid = {0xDCB00000, 0x570F, 0x4A9B, {0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}};
    void *nlm = NULL, *en = NULL;
    SHORT on = 0x1414, inet = 0x1414;
    DWORD c = 0xffffffff;

    P14_HRX("p14.net.nlm.create", p14_cci(&clsid, NULL, 0x17, &iid, &nlm), "out=%d", nlm != NULL);
    if (!nlm) return;
    P14_HRX("p14.net.nlm.is_connected", P14_M(nlm, 12, (void *, SHORT *))(nlm, &on), "bool=%d", on == 0 || on == -1);
    P14_HRX("p14.net.nlm.is_internet", P14_M(nlm, 11, (void *, SHORT *))(nlm, &inet), "bool=%d", inet == 0 || inet == -1);
    P14_HRX("p14.net.nlm.connectivity", P14_M(nlm, 13, (void *, DWORD *))(nlm, &c), "valid=%d", (c & ~0x773u) == 0);
    P14_IS("p14.net.nlm.consistent", (c & 0x440) ? (on == -1 && inet == -1) : (inet == 0 && (on == -1 || !(c & 0x330))));
    P14_HRX("p14.net.nlm.get_networks", P14_M(nlm, 7, (void *, DWORD, void **))(nlm, 3, &en), "out=%d", en != NULL);
    p14_release(en);
    P14_HR("p14.net.nlm.connectivity_null", P14_M(nlm, 13, (void *, DWORD *))(nlm, NULL));
    p14_release(nlm);
}

/* ================================================================== p14.xml */
static void p14_xml_msi(void)
{
#define P14_MSI(name, args) P14_FN("msi.dll", UINT, name, args)
    P14_MSI(MsiOpenDatabaseW, (const WCHAR *, const WCHAR *, ULONG *));
    P14_MSI(MsiDatabaseOpenViewW, (ULONG, const WCHAR *, ULONG *));
    P14_MSI(MsiDatabaseCommit, (ULONG));
    P14_MSI(MsiViewExecute, (ULONG, ULONG));
    P14_MSI(MsiViewFetch, (ULONG, ULONG *));
    P14_MSI(MsiViewGetColumnInfo, (ULONG, int, ULONG *));
    P14_FN("msi.dll", ULONG, MsiCreateRecord, (UINT));
    P14_MSI(MsiRecordGetStringW, (ULONG, UINT, WCHAR *, DWORD *));
    P14_FN("msi.dll", int, MsiRecordGetInteger, (ULONG, UINT));
    P14_MSI(MsiRecordSetInteger, (ULONG, UINT, int));
    P14_MSI(MsiRecordSetStringW, (ULONG, UINT, const WCHAR *));
    P14_FN("msi.dll", BOOL, MsiRecordIsNull, (ULONG, UINT));
    P14_MSI(MsiFormatRecordW, (ULONG, ULONG, WCHAR *, DWORD *));
    P14_MSI(MsiCloseHandle, (ULONG));
#undef P14_MSI
    static const struct { const char *id; const WCHAR *sql; } sql[] = {
        {"create_table", L"CREATE TABLE `T` (`Id` SHORT NOT NULL, `Name` CHAR(32), `Num` LONG PRIMARY KEY `Id`)"},
        {"insert_1", L"INSERT INTO `T` (`Id`, `Name`, `Num`) VALUES (1, 'one', 100)"},
        {"insert_2", L"INSERT INTO `T` (`Id`, `Name`) VALUES (2, 'two')"},
        {"insert_duplicate", L"INSERT INTO `T` (`Id`, `Name`) VALUES (1, 'dup')"},
        {"update", L"UPDATE `T` SET `Name` = 'deux' WHERE `Id` = 2"},
        {"select_unknown_column", L"SELECT `Nope` FROM `T`"},
        {"syntax_error", L"SELEKT * FROM T"},
    };
    ULONG db = 0, view = 0, rec = 0;
    WCHAR path[MAX_PATH], buf[32];
    DWORD cch;
    size_t i;

    P14_IS("p14.xml.msi.imports", MsiOpenDatabaseW_ && MsiDatabaseOpenViewW_ && MsiViewExecute_ && MsiViewFetch_ && MsiRecordGetStringW_ && MsiCreateRecord_ && MsiCloseHandle_);
    if (!MsiOpenDatabaseW_ || !MsiDatabaseOpenViewW_ || !MsiViewExecute_ || !MsiViewFetch_ || !MsiRecordGetStringW_ || !MsiCreateRecord_ || !MsiCloseHandle_) return;

    P14_HR("p14.xml.msi.record_create", (rec = MsiCreateRecord_(2)) != 0);
    if (rec) {
        P14_HR("p14.xml.msi.record_set_int", MsiRecordSetInteger_(rec, 1, 42));
        P14_HR("p14.xml.msi.record_set_string", MsiRecordSetStringW_(rec, 2, L"abcdef"));
        P14_HR("p14.xml.msi.record_get_int", MsiRecordGetInteger_(rec, 1));
        cch = 32;
        memset(buf, 0, sizeof(buf));
        P14_HRX("p14.xml.msi.record_int_as_string", MsiRecordGetStringW_(rec, 1, buf, &cch), "s=%s cch=%lu", p14_a(buf), (unsigned long)cch);
        cch = 4;
        memset(buf, 0, sizeof(buf));
        P14_HRX("p14.xml.msi.record_string_small", MsiRecordGetStringW_(rec, 2, buf, &cch), "s=%s cch=%lu", p14_a(buf), (unsigned long)cch);
        MsiRecordSetStringW_(rec, 0, L"[2]=[1]");
        cch = 32;
        memset(buf, 0, sizeof(buf));
        P14_HRX("p14.xml.msi.format_record", MsiFormatRecordW_(0, rec, buf, &cch), "s=%s cch=%lu", p14_a(buf), (unsigned long)cch);
        P14_HR("p14.xml.msi.record_close", MsiCloseHandle_(rec));
        P14_HR("p14.xml.msi.record_close_twice", MsiCloseHandle_(rec));
    }

    p14_tmp_path(path, L"msi");
    DeleteFileW(path);
    P14_HR("p14.xml.msi.open_missing", MsiOpenDatabaseW_(path, NULL, &db));
    P14_HRX("p14.xml.msi.open_create", MsiOpenDatabaseW_(path, (const WCHAR *)4 /* MSIDBOPEN_CREATEDIRECT */, &db), "out=%d", db != 0);
    if (db) {
        for (i = 0; i < P14_ARRAY(sql); i++) {
            UINT exec = 0xffff;
            view = 0;
            P14_HRX(p14_id("p14.xml.msi.sql", sql[i].id), MsiDatabaseOpenViewW_(db, sql[i].sql, &view), "exec=%u",
                    view ? (exec = MsiViewExecute_(view, 0)) : exec);
            if (view) MsiCloseHandle_(view);
        }
        view = 0;
        P14_HR("p14.xml.msi.select_open", MsiDatabaseOpenViewW_(db, L"SELECT `Id`, `Name`, `Num` FROM `T` ORDER BY `Id`", &view));
        if (view) {
            P14_HR("p14.xml.msi.fetch_before_execute", MsiViewFetch_(view, &rec));
            P14_HR("p14.xml.msi.select_execute", MsiViewExecute_(view, 0));
            for (i = 0; i < 2; i++) {
                rec = 0;
                cch = 32;
                memset(buf, 0, sizeof(buf));
                P14_HRX(i ? "p14.xml.msi.fetch_2" : "p14.xml.msi.fetch_1", P14_THEN(MsiViewFetch_(view, &rec), rec ? MsiRecordGetStringW_(rec, 2, buf, &cch) : 99u),
                        "id=%d name_rc=%ld name=%s num=0x%x null=%d", rec ? MsiRecordGetInteger_(rec, 1) : -1, p14_r2, p14_a(buf),
                        rec ? (unsigned)MsiRecordGetInteger_(rec, 3) : 0u, rec ? MsiRecordIsNull_(rec, 3) : -1);
                if (rec) MsiCloseHandle_(rec);
            }
            rec = 0;
            P14_HRX("p14.xml.msi.fetch_end", MsiViewFetch_(view, &rec), "rec=%d", rec != 0);
            for (i = 0; i < 2; i++) {
                rec = 0;
                cch = 32;
                memset(buf, 0, sizeof(buf));
                P14_HRX(i ? "p14.xml.msi.column_types" : "p14.xml.msi.column_names", P14_THEN(MsiViewGetColumnInfo_(view, (int)i, &rec), rec ? MsiRecordGetStringW_(rec, 2, buf, &cch) : 99u), "rc=%ld c2=%s", p14_r2, p14_a(buf));
                if (rec) MsiCloseHandle_(rec);
            }
            MsiCloseHandle_(view);
        }
        view = 0;
        if (!MsiDatabaseOpenViewW_(db, L"SELECT `Name` FROM `T` WHERE `Id` = ?", &view) && view) {
            ULONG param = MsiCreateRecord_(1), got = 0;
            MsiRecordSetInteger_(param, 1, 2);
            cch = 32;
            memset(buf, 0, sizeof(buf));
            P14_HR("p14.xml.msi.param_execute", MsiViewExecute_(view, param));
            P14_HRX("p14.xml.msi.param_fetch", P14_THEN(MsiViewFetch_(view, &got), got ? MsiRecordGetStringW_(got, 1, buf, &cch) : 99u), "rc=%ld name=%s", p14_r2, p14_a(buf));
            if (got) MsiCloseHandle_(got);
            MsiCloseHandle_(param);
            MsiCloseHandle_(view);
        }
        P14_HR("p14.xml.msi.commit", MsiDatabaseCommit_(db));
        P14_HR("p14.xml.msi.db_close", MsiCloseHandle_(db));
        P14_HR("p14.xml.msi.view_on_closed_db", MsiDatabaseOpenViewW_(db, L"SELECT * FROM `T`", &view));
        db = 0;
        P14_HRX("p14.xml.msi.reopen_readonly", MsiOpenDatabaseW_(path, NULL, &db), "out=%d", db != 0);
        if (db) MsiCloseHandle_(db);
    }
    P14_IS("p14.xml.msi.cleanup", DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND);
}

static HRESULT p14_dom_load(void *dom, const WCHAR *xml, SHORT *ok)
{
    WCHAR *b = p14_sas(xml);
    HRESULT hr = P14_M(dom, 65, (void *, WCHAR *, SHORT *))(dom, b, ok);
    p14_sfs(b);
    return hr;
}

/* selectNodes (slot 36) / selectSingleNode (37) / getElementsByTagName (55) / createElement (47) */
static HRESULT p14_dom_str(void *node, int slot, const WCHAR *s, void **out)
{
    WCHAR *b = p14_sas(s);
    HRESULT hr = P14_M(node, slot, (void *, WCHAR *, void **))(node, b, out);
    p14_sfs(b);
    return hr;
}

/* A BSTR property as ASCII. */
static const char *p14_dom_prop(void *node, int slot)
{
    WCHAR *b = NULL;
    const char *a;
    if (!node) return "(nonode)";
    if (P14_M(node, slot, (void *, WCHAR **))(node, &b) < 0) return "(fail)";
    a = p14_a(b);
    p14_sfs(b);
    return a;
}

static void p14_xml_dom(void)
{
    static const GUID clsid = {0x88d96a05, 0xf192, 0x11d4, {0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5}};
    static const GUID iid = {0x2933bf95, 0x7b36, 0x11d2, {0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60}}; /* IXMLDOMDocument2 */
    static const struct { const char *id; const WCHAR *xml; } docs[] = {
        {"unclosed", L"<root>"}, {"empty", L""}, {"mismatch", L"<a></b>"}, {"dup_attr", L"<a x='1' x='2'/>"},
        {"text_only", L"text"}, {"undef_entity", L"<a>&undef;</a>"}, {"two_roots", L"<a/><b/>"},
        {"doctype", L"<!DOCTYPE a><a/>"}, {"cdata_ok", L"<a><![CDATA[x<y]]></a>"},
    };
    static const struct { const char *id; const WCHAR *q; } single[] = {
        {"attr_pred", L"//item[@id='2']"}, {"last", L"//item[last()]"},
        {"attribute", L"//item[1]/@id"}, {"missing", L"//nosuch"},
        {"unbalanced", L"//item["}, {"not_nodeset", L"count(//item)"},
    };
    static const struct { const char *id; const WCHAR *q; } multi[] = {
        {"item", L"//item"}, {"all", L"//*"}, {"none", L"//nosuch"}, {"bad", L"//["},
    };
    void *dom = NULL, *node = NULL, *list = NULL, *err = NULL, *root = NULL;
    SHORT ok = 0x1414;
    LONG n = -1, line = -1, pos = -1;
    size_t i;

    P14_HRX("p14.xml.dom.create", p14_cci(&clsid, NULL, 1, &iid, &dom), "out=%d", dom != NULL);
    if (!dom) return;
    P14_M(dom, 63, (void *, SHORT))(dom, 0); /* put_async(FALSE) */
    P14_HRX("p14.xml.dom.empty_root", P14_M(dom, 45, (void *, void **))(dom, &root), "out=%d", root != NULL);
    for (i = 0; i < P14_ARRAY(docs); i++) {
        n = line = pos = -1;
        ok = 0x1414;
        err = NULL;
        PROBE_BEGIN(p14_id("p14.xml.dom.parse", docs[i].id));
            _ret = (uint32_t)p14_dom_load(dom, docs[i].xml, &ok);
            if (!P14_M(dom, 60, (void *, void **))(dom, &err) && err) {
                P14_M(err, 7, (void *, LONG *))(err, &n);
                P14_M(err, 11, (void *, LONG *))(err, &line);
                P14_M(err, 12, (void *, LONG *))(err, &pos);
                p14_release(err);
            }
            snprintf(_extra, sizeof(_extra), "ok=%d code=0x%lx line=%ld pos=%ld", ok, (unsigned long)n, (long)line, (long)pos);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    P14_HRX("p14.xml.dom.load", p14_dom_load(dom, L"<root><item id='1'>hello</item><item id='2'>world</item></root>", &ok), "ok=%d", ok);
    for (i = 0; i < P14_ARRAY(single); i++) {
        node = NULL;
        P14_HRX(p14_id("p14.xml.dom.single", single[i].id), p14_dom_str(dom, 37, single[i].q, &node), "text=%s", p14_dom_prop(node, 26));
        p14_release(node);
    }
    for (i = 0; i < P14_ARRAY(multi); i++) {
        list = NULL;
        n = -1;
        P14_HRX(p14_id("p14.xml.dom.nodes", multi[i].id), P14_THEN(p14_dom_str(dom, 36, multi[i].q, &list), list ? P14_M(list, 8, (void *, LONG *))(list, &n) : -1),
                "rc=%ld n=%ld", p14_r2, (long)n);
        p14_release(list);
    }
    P14_HRX("p14.xml.dom.single_null_query", P14_M(dom, 37, (void *, WCHAR *, void **))(dom, NULL, &node), "%s", "");

    list = NULL;
    P14_HRX("p14.xml.dom.by_tag", p14_dom_str(dom, 55, L"item", &list), "out=%d", list != NULL);
    if (list) {
        node = NULL;
        P14_HRX("p14.xml.dom.list_item_0", P14_M(list, 7, (void *, LONG, void **))(list, 0, &node), "name=%s type=%s", p14_dom_prop(node, 7), p14_dom_prop(node, 25));
        p14_release(node);
        node = NULL;
        P14_HRX("p14.xml.dom.list_item_oob", P14_M(list, 7, (void *, LONG, void **))(list, 9, &node), "out=%d", node != NULL);
        p14_release(list);
    }
    root = NULL;
    P14_HRX("p14.xml.dom.root", P14_M(dom, 45, (void *, void **))(dom, &root), "name=%s", p14_dom_prop(root, 7));
    if (root) {
        void *el = NULL, *out = NULL;
        n = -1;
        P14_HRX("p14.xml.dom.root_type", P14_M(root, 10, (void *, LONG *))(root, &n), "type=%ld text=%s", (long)n, p14_dom_prop(root, 26));
        P14_HRX("p14.xml.dom.create_element", p14_dom_str(dom, 47, L"extra", &el), "out=%d", el != NULL);
        P14_HRX("p14.xml.dom.append", P14_M(root, 21, (void *, void *, void **))(root, el, &out), "same=%d", out == el && el != NULL);
        p14_release(out);
        p14_release(el);
        P14_HRX("p14.xml.dom.xml_after", 0, "xml=%s", p14_dom_prop(root, 34));
        p14_release(root);
    }
    P14_HRX("p14.xml.dom.failed_load_clears", p14_dom_load(dom, L"<root>", &ok), "ok=%d xml=[%s]", ok, p14_dom_prop(dom, 34));
    p14_release(dom);
}

/* Minimal IActiveScriptSite: counts errors and remembers the last SCODE. */
static void *p14_site_vt[11];
static void **p14_site = p14_site_vt;
static int p14_site_errs;
static LONG p14_site_scode;

static HRESULT WINAPI p14_site_qi(void *self, const GUID *iid, void **out)
{
    static const GUID iid_site = {0xdb01a1e3, 0xa42b, 0x11cf, {0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64}};
    int hit = !memcmp(iid, &p14_iid_unknown, sizeof(GUID)) || !memcmp(iid, &iid_site, sizeof(GUID));
    *out = hit ? self : NULL;
    return hit ? S_OK : E_NOINTERFACE;
}
static ULONG WINAPI p14_site_ref(void *self) { (void)self; return 2; }
static HRESULT WINAPI p14_site_lcid(void *self, DWORD *lcid) { (void)self; *lcid = 0x409; return S_OK; }
static HRESULT WINAPI p14_site_item(void *self, const WCHAR *name, DWORD mask, void **unk, void **ti)
{
    (void)self; (void)name; (void)mask; (void)unk; (void)ti;
    return (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
}
static HRESULT WINAPI p14_site_docver(void *self, WCHAR **v) { (void)self; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p14_site_term(void *self, const void *res, const void *ei) { (void)self; (void)res; (void)ei; return S_OK; }
static HRESULT WINAPI p14_site_state(void *self, int s) { (void)self; (void)s; return S_OK; }
static HRESULT WINAPI p14_site_error(void *self, void *e)
{
    P14_EXCEPINFO ei;
    (void)self;
    memset(&ei, 0, sizeof(ei));
    p14_site_errs++;
    if (e && P14_M(e, 3, (void *, P14_EXCEPINFO *))(e, &ei) >= 0) {
        p14_site_scode = ei.scode;
        p14_sfs(ei.source);
        p14_sfs(ei.desc);
        p14_sfs(ei.help);
    }
    return S_OK;
}
static HRESULT WINAPI p14_site_nop(void *self) { (void)self; return S_OK; }

static const char *p14_var(P14_VARIANT *v)
{
    static char buf[96];
    switch (v->vt) {
    case 2: case 11: snprintf(buf, sizeof(buf), "vt=%u v=%d", v->vt, v->u.i); break;
    case 3: snprintf(buf, sizeof(buf), "vt=3 v=%ld", (long)v->u.l); break;
    case 5: snprintf(buf, sizeof(buf), "vt=5 bits=0x%llx", (unsigned long long)v->u.q); break;
    case 8: snprintf(buf, sizeof(buf), "vt=8 v=%s", p14_a(v->u.bstr)); break;
    default: snprintf(buf, sizeof(buf), "vt=%u", v->vt); break;
    }
    return buf;
}

typedef struct { const char *id; const WCHAR *code; DWORD flags; } P14_SCRIPT; /* flags: 0x20 = SCRIPTTEXT_ISEXPRESSION */

static void p14_xml_script(const char *prefix, const GUID *clsid, const P14_SCRIPT *scripts, size_t count)
{
    static const GUID iid_as = {0xbb1a2ae1, 0xa4f9, 0x11cf, {0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64}};
#ifdef _WIN64
    static const GUID iid_parse = {0xc7ef7658, 0xe1ee, 0x480e, {0x97, 0xea, 0xd5, 0x2c, 0xb4, 0xd7, 0x6d, 0x17}};
#else
    static const GUID iid_parse = {0xbb1a2ae2, 0xa4f9, 0x11cf, {0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64}};
#endif
    void *as = NULL, *parse = NULL;
    DWORD st = 99;
    size_t i;

    P14_HRX(p14_id(prefix, "create"), p14_cci(clsid, NULL, 1, &iid_as, &as), "out=%d", as != NULL);
    if (!as) return;
    P14_HRX(p14_id(prefix, "qi_parse"), P14_M(as, 0, (void *, const GUID *, void **))(as, &iid_parse, &parse), "out=%d", parse != NULL);
    P14_HRX(p14_id(prefix, "state_initial"), P14_M(as, 6, (void *, DWORD *))(as, &st), "st=%lu", (unsigned long)st);
    if (parse) {
        P14_HR(p14_id(prefix, "set_site"), P14_M(as, 3, (void *, void *))(as, &p14_site));
        P14_HR(p14_id(prefix, "init_new"), P14_M(parse, 3, (void *))(parse));
        P14_HRX(p14_id(prefix, "set_started"), P14_THEN(P14_M(as, 5, (void *, DWORD))(as, 1), P14_M(as, 6, (void *, DWORD *))(as, &st)), "get=0x%lx st=%lu", (unsigned long)p14_r2, (unsigned long)st);
        for (i = 0; i < count; i++) {
            char id[64];
            P14_VARIANT v;
            P14_EXCEPINFO ei;
            memset(&v, 0, sizeof(v));
            memset(&ei, 0, sizeof(ei));
            p14_site_errs = 0;
            p14_site_scode = 0;
            snprintf(id, sizeof(id), "parse.%s", scripts[i].id);
            PROBE_BEGIN(p14_id(prefix, id));
                _ret = (uint32_t)P14_M(parse, 5, (void *, const WCHAR *, const WCHAR *, void *, const WCHAR *, ULONG_PTR, ULONG, DWORD, P14_VARIANT *, P14_EXCEPINFO *))(
                    parse, scripts[i].code, NULL, NULL, NULL, 0, 0, scripts[i].flags, &v, &ei);
                snprintf(_extra, sizeof(_extra), "%s errs=%d sc=0x%lx", p14_var(&v), p14_site_errs, (unsigned long)p14_site_scode);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            p14_vclear(&v);
            p14_sfs(ei.source);
            p14_sfs(ei.desc);
            p14_sfs(ei.help);
        }
        P14_HRX(p14_id(prefix, "close"), P14_THEN(P14_M(as, 7, (void *))(as), P14_M(as, 6, (void *, DWORD *))(as, &st)), "get=0x%lx st=%lu", (unsigned long)p14_r2, (unsigned long)st);
        P14_HR(p14_id(prefix, "parse_after_close"), P14_M(parse, 5, (void *, const WCHAR *, const WCHAR *, void *, const WCHAR *, ULONG_PTR, ULONG, DWORD, P14_VARIANT *, P14_EXCEPINFO *))(
            parse, L"1", NULL, NULL, NULL, 0, 0, 0, NULL, NULL));
        p14_release(parse);
    }
    p14_release(as);
}

static void p14_xml_scripts(void)
{
    static const GUID js = {0xf414c260, 0x6ac0, 0x11cf, {0xb6, 0xd1, 0x00, 0xaa, 0x00, 0xbb, 0xbb, 0x58}};
    static const GUID vbs = {0xb54f3741, 0x5b07, 0x11cf, {0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8}};
    static const P14_SCRIPT js_tests[] = {
        {"add", L"2 + 2", 0x20}, {"concat", L"'a' + 'b'", 0x20}, {"div0", L"1 / 0", 0x20}, {"typeof", L"typeof nope", 0x20},
        {"hex", L"parseInt('ff', 16)", 0x20},
        {"stmt", L"var p14 = 40;", 0}, {"stmt_persist", L"p14 + 2", 0x20}, {"syntax", L"(", 0}, {"runtime", L"x.y.z", 0}, {"throw", L"throw 5", 0},
    };
    static const P14_SCRIPT vbs_tests[] = {
        {"add", L"2 + 2", 0x20}, {"concat", L"\"a\" & \"b\"", 0x20}, {"bankers", L"CInt(2.5)", 0x20},
        {"typename", L"TypeName(1)", 0x20},
        {"stmt", L"p14 = 40", 0}, {"stmt_persist", L"p14 + 2", 0x20}, {"div0", L"x = 1 / 0", 0},
        {"syntax", L"If Then", 0},
    };
    void *const vt[11] = {
        (void *)(uintptr_t)p14_site_qi, (void *)(uintptr_t)p14_site_ref, (void *)(uintptr_t)p14_site_ref, (void *)(uintptr_t)p14_site_lcid,
        (void *)(uintptr_t)p14_site_item, (void *)(uintptr_t)p14_site_docver, (void *)(uintptr_t)p14_site_term, (void *)(uintptr_t)p14_site_state,
        (void *)(uintptr_t)p14_site_error, (void *)(uintptr_t)p14_site_nop, (void *)(uintptr_t)p14_site_nop,
    };
    memcpy(p14_site_vt, vt, sizeof(vt));
    p14_xml_script("p14.xml.js", &js, js_tests, P14_ARRAY(js_tests));
    p14_xml_script("p14.xml.vbs", &vbs, vbs_tests, P14_ARRAY(vbs_tests));
}

static void p14_xml_inf(void)
{
#define P14_SU(ret, name, args) P14_FN("setupapi.dll", ret, name, args)
    P14_SU(HANDLE, SetupOpenInfFileW, (const WCHAR *, const WCHAR *, DWORD, UINT *));
    P14_SU(void, SetupCloseInfFile, (HANDLE));
    P14_SU(BOOL, SetupFindFirstLineW, (HANDLE, const WCHAR *, const WCHAR *, void *));
    P14_SU(BOOL, SetupFindNextLine, (void *, void *));
    P14_SU(BOOL, SetupGetStringFieldW, (void *, DWORD, WCHAR *, DWORD, DWORD *));
    P14_SU(BOOL, SetupGetIntField, (void *, DWORD, int *));
    P14_SU(DWORD, SetupGetFieldCount, (void *));
    P14_SU(LONG, SetupGetLineCountW, (HANDLE, const WCHAR *));
    P14_SU(BOOL, SetupGetLineByIndexW, (HANDLE, const WCHAR *, DWORD, void *));
#undef P14_SU
    static const char good[] =
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
        "[TestSec]\r\nKey1=ValA,ValB\r\nKey2=42,0x1F,abc ; comment\r\nKey3=\"quoted, text\",%str%,%missing%\r\nKey1=Second\r\nloneval\r\n"
        "[Empty]\r\n[Strings]\r\nstr=\"replaced\"\r\n";
    static const char bad[] = "this is not an inf\r\n";
    struct { void *inf, *cur; UINT sec, line; } ctx, next;
    static const struct { const char *body; DWORD len; const char *id; } bads[] = {
        {bad, sizeof(bad) - 1, "garbage"}, {"", 0, "empty_file"},
        {"[Version]\r\nSignature=\"$Bogus$\"\r\n", 32, "bad_signature"},
    };
    WCHAR path[MAX_PATH], buf[64];
    HANDLE inf = INVALID_HANDLE_VALUE;
    DWORD n = 0;
    UINT line = 0;
    int v = 0;
    size_t i;

    P14_IS("p14.xml.inf.imports", SetupOpenInfFileW_ && SetupCloseInfFile_ && SetupFindFirstLineW_ && SetupFindNextLine_ && SetupGetStringFieldW_ &&
                                      SetupGetIntField_ && SetupGetFieldCount_ && SetupGetLineCountW_ && SetupGetLineByIndexW_);
    if (!SetupOpenInfFileW_ || !SetupCloseInfFile_ || !SetupFindFirstLineW_ || !SetupFindNextLine_ || !SetupGetStringFieldW_ || !SetupGetIntField_ ||
        !SetupGetFieldCount_ || !SetupGetLineCountW_ || !SetupGetLineByIndexW_)
        return;
    memset(&ctx, 0, sizeof(ctx));
    p14_tmp_path(path, L"inf");
    DeleteFileW(path);
    P14_OK("p14.xml.inf.open_missing", SetupOpenInfFileW_(path, NULL, 2, &line) != INVALID_HANDLE_VALUE);
    for (i = 0; i <= P14_ARRAY(bads); i++) {
        BOOL is_good = i == P14_ARRAY(bads);
        HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            WriteFile(h, is_good ? good : bads[i].body, is_good ? (DWORD)sizeof(good) - 1 : bads[i].len, &n, NULL);
            CloseHandle(h);
        }
        if (is_good) break;
        inf = INVALID_HANDLE_VALUE;
        P14_OK(p14_id("p14.xml.inf.open", bads[i].id), (inf = SetupOpenInfFileW_(path, NULL, 2, &line)) != INVALID_HANDLE_VALUE);
        if (inf != INVALID_HANDLE_VALUE) SetupCloseInfFile_(inf);
    }
    inf = INVALID_HANDLE_VALUE;
    P14_OK("p14.xml.inf.open", (inf = SetupOpenInfFileW_(path, NULL, 2, &line)) != INVALID_HANDLE_VALUE);
    if (inf != INVALID_HANDLE_VALUE) {
        P14_HR("p14.xml.inf.line_count", SetupGetLineCountW_(inf, L"TestSec"));
        P14_RAW("p14.xml.inf.line_count_missing", SetupGetLineCountW_(inf, L"NoSec"));
        P14_OK("p14.xml.inf.find_missing_section", SetupFindFirstLineW_(inf, L"NoSec", L"Key1", &ctx));
        P14_OK("p14.xml.inf.find_missing_key", SetupFindFirstLineW_(inf, L"TestSec", L"NoKey", &ctx));
        P14_OK("p14.xml.inf.find_key1", SetupFindFirstLineW_(inf, L"TestSec", L"Key1", &ctx));
        if (ctx.inf) {
            for (i = 0; i < 4; i++) {
                char id[16];
                buf[0] = 0;
                n = 0;
                snprintf(id, sizeof(id), "key1_field%d", (int)i);
                P14_OKX(p14_id("p14.xml.inf", id), SetupGetStringFieldW_(&ctx, (DWORD)i, buf, 64, &n), "s=%s n=%lu", p14_a(buf), (unsigned long)n);
            }
            n = 0;
            P14_OKX("p14.xml.inf.field_small", SetupGetStringFieldW_(&ctx, 1, buf, 2, &n), "n=%lu", (unsigned long)n);
            memset(&next, 0, sizeof(next));
            P14_OKX("p14.xml.inf.find_next", SetupFindNextLine_(&ctx, &next), "s=%s", SetupGetStringFieldW_(&next, 0, buf, 64, &n) ? p14_a(buf) : "");
        }
        memset(&ctx, 0, sizeof(ctx));
        P14_OK("p14.xml.inf.find_key2", SetupFindFirstLineW_(inf, L"TestSec", L"Key2", &ctx));
        if (ctx.inf) {
            P14_OKX("p14.xml.inf.int_dec", SetupGetIntField_(&ctx, 1, &v), "v=%d", v);
            P14_OKX("p14.xml.inf.int_hex", SetupGetIntField_(&ctx, 2, &v), "v=%d", v);
        }
        memset(&ctx, 0, sizeof(ctx));
        P14_OK("p14.xml.inf.find_key3", SetupFindFirstLineW_(inf, L"TestSec", L"Key3", &ctx));
        if (ctx.inf) {
            for (i = 1; i < 4; i++) {
                char id[16];
                buf[0] = 0;
                snprintf(id, sizeof(id), "key3_field%d", (int)i);
                P14_OKX(p14_id("p14.xml.inf", id), SetupGetStringFieldW_(&ctx, (DWORD)i, buf, 64, &n), "s=%s", p14_a(buf));
            }
        }
        memset(&ctx, 0, sizeof(ctx));
        buf[0] = 0;
        P14_OKX("p14.xml.inf.line_by_index_lone", P14_THEN(SetupGetLineByIndexW_(inf, L"TestSec", 4, &ctx), ctx.inf ? SetupGetStringFieldW_(&ctx, 1, buf, 64, &n) : -1), "f1=%ld s=%s", p14_r2, p14_a(buf));
        P14_IS("p14.xml.inf.close", (SetupCloseInfFile_(inf), 1));
    }
    P14_IS("p14.xml.inf.cleanup", DeleteFileW(path));
}

/* ================================================================== p14.sys */
static void p14_sys_cpu(void)
{
    /* Constant on every Windows 11 x86/x64 machine (ARM-only and legacy bits); model-specific bits are only checked for 0/1. */
    static const BYTE fixed[] = {0, 1, 4, 5, 11, 18, 19, 24, 25, 26, 27, 29, 30, 31, 34, 43, 44, 45, 46, 47};
    static const struct { const char *id; BYTE f; } base[] = {
        {"mmx", 3}, {"sse", 6}, {"sse2", 10}, {"nx", 12}, {"sse3", 13}, {"cmpxchg16b", 14},
        {"xsave", 17}, {"ssse3", 36}, {"sse41", 37}, {"sse42", 38},
    };
    static const BYTE invalid[] = {61, 63, 99, 255};
    P14_FN("kernel32.dll", DWORD64, GetEnabledXStateFeatures, (void));
    P14_FN("ntdll.dll", DWORD64, RtlGetEnabledExtendedFeatures, (DWORD64));
    P14_FN("kernel32.dll", BOOL, InitializeContext, (void *, DWORD, void **, DWORD *));
    SYSTEM_INFO si, ni;
    uint64_t mask = 0;
    size_t i;
    int ok = 1;

    for (i = 0; i < P14_ARRAY(base); i++) P14_HR(p14_id("p14.sys.cpu", base[i].id), IsProcessorFeaturePresent(base[i].f));
    for (i = 0; i < P14_ARRAY(fixed); i++) mask |= (uint64_t)!!IsProcessorFeaturePresent(fixed[i]) << fixed[i];
    P14_HRX("p14.sys.cpu.constant_mask", 0, "mask=0x%llx", (unsigned long long)mask);
    for (i = 0; i < P14_ARRAY(invalid); i++) {
        char id[24];
        snprintf(id, sizeof(id), "invalid_%u", invalid[i]);
        P14_HR(p14_id("p14.sys.cpu", id), IsProcessorFeaturePresent(invalid[i]));
    }
    for (i = 0; i <= 60; i++) ok &= (IsProcessorFeaturePresent((DWORD)i) & ~1) == 0;
    P14_IS("p14.sys.cpu.all_boolean", ok);
    P14_IS("p14.sys.cpu.avx2_implies_avx", !IsProcessorFeaturePresent(40) || IsProcessorFeaturePresent(39));

    P14_IS("p14.sys.xstate.imports", GetEnabledXStateFeatures_ && RtlGetEnabledExtendedFeatures_ && InitializeContext_);
    if (GetEnabledXStateFeatures_ && RtlGetEnabledExtendedFeatures_ && InitializeContext_) {
        DWORD cb = 0;
        P14_HR("p14.sys.xstate.x87_sse_avx", GetEnabledXStateFeatures_() & 7);
        P14_IS("p14.sys.xstate.rtl_matches", RtlGetEnabledExtendedFeatures_(~(DWORD64)0) == GetEnabledXStateFeatures_());
        P14_IS("p14.sys.xstate.avx_matches_pf", !!(GetEnabledXStateFeatures_() & 4) == !!IsProcessorFeaturePresent(39));
        P14_OKX("p14.sys.xstate.init_context_size", InitializeContext_(NULL, CONTEXT_FULL, NULL, &cb), "ge_context=%d", cb >= sizeof(CONTEXT));
    }

    memset(&si, 0, sizeof(si));
    memset(&ni, 0, sizeof(ni));
    GetSystemInfo(&si);
    GetNativeSystemInfo(&ni);
    P14_HRX("p14.sys.info.page_size", si.dwPageSize, "native=%lu", (unsigned long)ni.dwPageSize);
    P14_HRX("p14.sys.info.granularity", si.dwAllocationGranularity, "native=%lu", (unsigned long)ni.dwAllocationGranularity);
    P14_HRX("p14.sys.info.arch", si.wProcessorArchitecture, "native=%u", ni.wProcessorArchitecture);
    P14_IS("p14.sys.info.cpus_match", si.dwNumberOfProcessors == ni.dwNumberOfProcessors && si.dwNumberOfProcessors > 0);
    P14_HRX("p14.sys.info.min_address", (ULONG_PTR)si.lpMinimumApplicationAddress, "max=0x%llx", (unsigned long long)(ULONG_PTR)si.lpMaximumApplicationAddress);
}

static void p14_sys_firmware(void)
{
    P14_FN("kernel32.dll", UINT, EnumSystemFirmwareTables, (DWORD, void *, DWORD));
    P14_FN("kernel32.dll", UINT, GetSystemFirmwareTable, (DWORD, DWORD, void *, DWORD));
    enum { P14_RSMB = 0x52534D42, P14_ACPI = 0x41435049, P14_FIRM = 0x4649524D, P14_ZZZZ = 0x5A5A5A5A };
    UINT cb = 0;
    BYTE *buf;

    P14_IS("p14.sys.fw.imports", EnumSystemFirmwareTables_ && GetSystemFirmwareTable_);
    if (!EnumSystemFirmwareTables_ || !GetSystemFirmwareTable_) return;
    P14_IS("p14.sys.fw.enum_rsmb_nonempty", EnumSystemFirmwareTables_(P14_RSMB, NULL, 0) > 0);
    P14_IS("p14.sys.fw.enum_acpi_dwords", (cb = EnumSystemFirmwareTables_(P14_ACPI, NULL, 0)) > 0 && cb % 4 == 0);
    P14_IS("p14.sys.fw.enum_firm_dwords", EnumSystemFirmwareTables_(P14_FIRM, NULL, 0) % 4 == 0);
    P14_RAW("p14.sys.fw.enum_bogus", EnumSystemFirmwareTables_(P14_ZZZZ, NULL, 0));
    P14_RAW("p14.sys.fw.get_bogus", GetSystemFirmwareTable_(P14_ZZZZ, 0, NULL, 0));
    P14_RAW("p14.sys.fw.get_acpi_missing", GetSystemFirmwareTable_(P14_ACPI, 0x34315058, NULL, 0));
    P14_RAW("p14.sys.fw.get_rsmb_size_gt_8", (cb = GetSystemFirmwareTable_(P14_RSMB, 0, NULL, 0)) > 8);
    buf = cb > 8 ? (BYTE *)calloc(1, cb) : NULL;
    if (buf) {
        DWORD table = 0;
        P14_RAW("p14.sys.fw.get_rsmb_small", GetSystemFirmwareTable_(P14_RSMB, 0, buf, 4) == cb);
        P14_IS("p14.sys.fw.get_rsmb_full", GetSystemFirmwareTable_(P14_RSMB, 0, buf, cb) == cb);
        memcpy(&table, buf + 4, 4); /* RawSMBIOSData: method, major, minor, dmi, length, data */
        P14_IS("p14.sys.fw.rsmb_version_ge_2", buf[1] >= 2);
        P14_IS("p14.sys.fw.rsmb_length_matches", table > 0 && table + 8 <= cb);
        free(buf);
    }
}

static void p14_sys_env(void)
{
    P14_FN("userenv.dll", BOOL, CreateEnvironmentBlock, (void **, HANDLE, BOOL));
    P14_FN("userenv.dll", BOOL, DestroyEnvironmentBlock, (void *));
    P14_FN("userenv.dll", BOOL, ExpandEnvironmentStringsForUserW, (HANDLE, const WCHAR *, WCHAR *, DWORD));
    P14_FN("userenv.dll", BOOL, GetProfilesDirectoryW, (WCHAR *, DWORD *));
    P14_FN("userenv.dll", BOOL, GetUserProfileDirectoryW, (HANDLE, WCHAR *, DWORD *));
    static const struct { const char *id; const WCHAR *src; } exp[] = {
        {"set", L"[%TITANIA_P14%]"}, {"unset_literal", L"%TITANIA_UNSET_P14%"}, {"case", L"%titania_p14%"},
        {"double_percent", L"%%"}, {"unterminated", L"%TITANIA_P14"},
        {"not_recursive", L"%TITANIA_P14R%"}, {"empty", L""},
    };
    WCHAR buf[MAX_PATH], win[MAX_PATH];
    void *block = NULL;
    DWORD cch;
    size_t i;

    SetEnvironmentVariableW(L"TITANIA_P14", L"abc");
    SetEnvironmentVariableW(L"TITANIA_P14R", L"%TITANIA_P14%");
    for (i = 0; i < P14_ARRAY(exp); i++) {
        memset(buf, 0, sizeof(buf));
        P14_HRX(p14_id("p14.sys.env.expand", exp[i].id), ExpandEnvironmentStringsW(exp[i].src, buf, MAX_PATH), "s=%s", p14_a(buf));
    }
    buf[0] = win[0] = 0;
    P14_IS("p14.sys.env.expand.systemroot", ExpandEnvironmentStringsW(L"%SystemRoot%", buf, MAX_PATH) > 1 && GetWindowsDirectoryW(win, MAX_PATH) && !lstrcmpiW(buf, win));
    P14_RAW("p14.sys.env.expand.null_dst", ExpandEnvironmentStringsW(L"%TITANIA_P14%", NULL, 0));
    P14_RAW("p14.sys.env.expand.small", ExpandEnvironmentStringsW(L"%TITANIA_P14%", buf, 2));
    P14_RAW("p14.sys.env.get", GetEnvironmentVariableW(L"TITANIA_P14", buf, MAX_PATH));
    P14_RAW("p14.sys.env.get_unset", GetEnvironmentVariableW(L"TITANIA_UNSET_P14", buf, MAX_PATH));
    P14_OK("p14.sys.env.set_eq_in_name", SetEnvironmentVariableW(L"TITANIA=P14", L"x"));
    P14_OKX("p14.sys.env.set_empty_value", SetEnvironmentVariableW(L"TITANIA_P14R", L""), "len=%lu", (unsigned long)GetEnvironmentVariableW(L"TITANIA_P14R", buf, MAX_PATH));
    P14_OK("p14.sys.env.delete", SetEnvironmentVariableW(L"TITANIA_P14", NULL));
    P14_OK("p14.sys.env.delete_missing", SetEnvironmentVariableW(L"TITANIA_P14", NULL));
    SetEnvironmentVariableW(L"TITANIA_P14R", NULL);

    P14_IS("p14.sys.userenv.imports", CreateEnvironmentBlock_ && DestroyEnvironmentBlock_ && ExpandEnvironmentStringsForUserW_ && GetProfilesDirectoryW_ && GetUserProfileDirectoryW_);
    if (!CreateEnvironmentBlock_ || !DestroyEnvironmentBlock_ || !ExpandEnvironmentStringsForUserW_ || !GetProfilesDirectoryW_ ||
        !GetUserProfileDirectoryW_)
        return;
    P14_OKX("p14.sys.userenv.block", CreateEnvironmentBlock_(&block, NULL, FALSE), "nonempty=%d", block && *(WCHAR *)block);
    if (block) {
        const WCHAR *p = (const WCHAR *)block;
        int vars = 0, root = 0, eq = 1;
        for (; *p; p += wcslen(p) + 1) {
            vars++;
            root |= !_wcsnicmp(p, L"SystemRoot=", 11);
            eq &= wcschr(p, L'=') != NULL;
        }
        P14_HRX("p14.sys.userenv.block_content", vars > 3, "systemroot=%d all_have_eq=%d", root, eq);
        P14_OK("p14.sys.userenv.block_destroy", DestroyEnvironmentBlock_(block));
    }
    block = NULL;
    P14_OKX("p14.sys.userenv.block_bogus_token", CreateEnvironmentBlock_(&block, g_bogus_h, FALSE), "out=%d", block != NULL);
    P14_OK("p14.sys.userenv.block_null_out", CreateEnvironmentBlock_(NULL, NULL, FALSE));
    P14_OK("p14.sys.userenv.destroy_null", DestroyEnvironmentBlock_(NULL));
    buf[0] = 0;
    P14_OKX("p14.sys.userenv.expand_user", ExpandEnvironmentStringsForUserW_(NULL, L"%SystemRoot%", buf, MAX_PATH), "is_win=%d", !lstrcmpiW(buf, win));
    P14_OK("p14.sys.userenv.expand_user_small", ExpandEnvironmentStringsForUserW_(NULL, L"%SystemRoot%", buf, 2));
    cch = 2;
    P14_OKX("p14.sys.userenv.profiles_dir_small", GetProfilesDirectoryW_(buf, &cch), "more=%d", cch > 2);
    cch = MAX_PATH;
    P14_OK("p14.sys.userenv.user_dir_bogus_token", GetUserProfileDirectoryW_(g_bogus_h, buf, &cch));
}

/* ==================================================================== entry */
static void probe_pass14_all(void)
{
    P14_FN("ole32.dll", HRESULT, CoInitializeEx, (void *, DWORD));
    P14_FN("ole32.dll", void, CoUninitialize, (void));
    HRESULT co;
    WNDCLASSW wc;
    HWND hwnd;

    p14_sas = (WCHAR *(WINAPI *)(const WCHAR *))gpa("oleaut32.dll", "SysAllocString");
    p14_sfs = (void (WINAPI *)(WCHAR *))gpa("oleaut32.dll", "SysFreeString");
    p14_vclear = (HRESULT (WINAPI *)(P14_VARIANT *))gpa("oleaut32.dll", "VariantClear");
    p14_cci = (HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **))gpa("ole32.dll", "CoCreateInstance");
    if (!CoInitializeEx_ || !CoUninitialize_ || !p14_sas || !p14_sfs || !p14_vclear || !p14_cci) return;
    co = CoInitializeEx_(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    memset(&wc, 0, sizeof(wc));
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P14Wnd";
    RegisterClassW(&wc);

    p14_gfx_gdiplus();
    hwnd = p14_window(WS_OVERLAPPEDWINDOW);
    P14_IS("p14.gfx.window", hwnd != NULL);
    if (hwnd) {
        p14_gfx_opengl(hwnd);
        DestroyWindow(hwnd);
    }
    /* A window with a GL pixel format is not a plain one any more: use a fresh one for the rest. */
    hwnd = p14_window(WS_OVERLAPPEDWINDOW);
    if (hwnd) {
        p14_gfx_dwm_theme(hwnd);
        p14_ctrl_common(hwnd);
        p14_ctrl_richedit(hwnd);
        p14_ctrl_msaa(hwnd);
        DestroyWindow(hwnd);
    }
    UnregisterClassW(L"P14Wnd", wc.hInstance);
    p14_gfx_print_color();
    p14_net_dns();
    p14_net_http();
    p14_net_inet();
    p14_net_nlm();
    p14_xml_msi();
    p14_xml_dom();
    p14_xml_scripts();
    p14_xml_inf();
    p14_sys_cpu();
    p14_sys_firmware();
    p14_sys_env();

    if (SUCCEEDED(co)) CoUninitialize_();
}
