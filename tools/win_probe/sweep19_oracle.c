/*
 * sweep19_oracle.c - Sweep Pack 19: GDI+, Direct2D (Software/Factory Geometry &
 *                    Matrix), Uniscribe (USP10), and User32/ComCtl32/RichEdit Controls
 *
 * Strictly OFFLINE, headless, and CI-safe (no GPU/DXGI required, no network,
 * no interactive desktop, clean teardown of all hidden windows and handles).
 *
 * Covers 4 deterministic Windows 11 10.0.26100 matrices (~550 probes):
 *   1. GDI+ (gdiplus.dll): startup/shutdown, Bitmap/Scan0/LockBits/Pixel/Clone/
 *      Image queries/Graphics, Matrix ops, GraphicsPath, Region, Brush/Pen,
 *      StringFormat/Font/MeasureString/DrawString, ImageAttributes & PropertyItem
 *   2. Direct2D (d2d1.dll): D2D1CreateFactory, matrix exports, PathGeometry &
 *      GeometrySink, Rectangle/RoundedRectangle/Ellipse/Transformed/Group
 *      geometries, bounds/area/length/hit-test/compare, StrokeStyle
 *   3. Uniscribe (usp10.dll): ScriptGetProperties, ScriptIsComplex, ScriptItemize,
 *      ScriptLayout, ScriptBreak, ScriptGetFontProperties/FreeCache,
 *      ScriptStringAnalyse/Out/Free
 *   4. Controls (user32/comctl32/msftedit/riched20): EDIT, LISTBOX, COMBOBOX,
 *      SysListView32, RICHEDIT50W & RichEdit20W
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#ifndef STDMETHODCALLTYPE
#define STDMETHODCALLTYPE __stdcall
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define COM_VT(obj)  (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

/* =========================================================================
 * Manual ABI types & _Static_assert checks (x64 & x86 verified against SDK)
 * ========================================================================= */
typedef int      SW_GP_STATUS;
typedef uint32_t SW_ARGB;
typedef int      SW_PIXELFORMAT;

typedef struct {
    UINT32  GdiplusVersion;
    void   *DebugEventCallback;
    BOOL    SuppressBackgroundThread;
    BOOL    SuppressExternalCodecs;
} SW_GP_STARTUP_INPUT;

typedef struct {
    int X, Y, Width, Height;
} SW_GP_RECT;

typedef struct {
    float X, Y, Width, Height;
} SW_GP_RECTF;

typedef struct {
    float X, Y;
} SW_GP_POINTF;

typedef struct {
    UINT           Width;
    UINT           Height;
    int            Stride;
    SW_PIXELFORMAT PixelFormat;
    void          *Scan0;
    UINT_PTR       Reserved;
} SW_GP_BITMAPDATA;

typedef struct {
    float m[5][5];
} SW_GP_COLORMATRIX;

typedef struct {
    SW_ARGB oldColor;
    SW_ARGB newColor;
} SW_GP_COLORMAP;

typedef struct {
    ULONG  id;
    ULONG  length;
    WORD   type;
    void  *value;
} SW_GP_PROPITEM;

/* D2D1 POD structs */
typedef struct { float x, y; } SW_D2D_PT;
typedef struct { float left, top, right, bottom; } SW_D2D_RECT;
typedef struct { SW_D2D_RECT rect; float radiusX, radiusY; } SW_D2D_RRECT;
typedef struct { SW_D2D_PT point; float radiusX, radiusY; } SW_D2D_ELLIPSE;
typedef struct { float _11, _12, _21, _22, _31, _32; } SW_D2D_MAT;
typedef struct { SW_D2D_PT point1, point2, point3; } SW_D2D_BEZIER;
typedef struct {
    UINT32 startCap;
    UINT32 endCap;
    UINT32 dashCap;
    UINT32 lineJoin;
    float  miterLimit;
    UINT32 dashStyle;
    float  dashOffset;
} SW_D2D_STROKE_PROPS;

/* Uniscribe structs */
typedef struct {
    DWORD bits;
} SW_SCRIPT_CONTROL;

typedef struct {
    WORD bits;
} SW_SCRIPT_STATE;

typedef struct {
    WORD            bits;
    SW_SCRIPT_STATE s;
} SW_SCRIPT_ANALYSIS;

typedef struct {
    int                iCharPos;
    SW_SCRIPT_ANALYSIS a;
} SW_SCRIPT_ITEM;

typedef struct {
    BYTE bits;
} SW_SCRIPT_LOGATTR;

typedef struct {
    DWORD w1;
    DWORD w2;
} SW_SCRIPT_PROPERTIES;

typedef struct {
    int  cBytes;
    WORD wgBlank;
    WORD wgDefault;
    WORD wgInvalid;
    WORD wgKashida;
    int  iKashidaWidth;
} SW_SCRIPT_FONTPROPERTIES;

/* ComCtl32 structs */
typedef struct {
    DWORD dwSize;
    DWORD dwICC;
} SW_ICCEX;

typedef struct {
    UINT   mask;
    int    fmt;
    int    cx;
    LPWSTR pszText;
    int    cchTextMax;
    int    iSubItem;
    int    iImage;
    int    iOrder;
    int    cxMin;
    int    cxDefault;
    int    cxIdeal;
} SW_LVCOLUMNW;

typedef struct {
    UINT    mask;
    int     iItem;
    int     iSubItem;
    UINT    state;
    UINT    stateMask;
    LPWSTR  pszText;
    int     cchTextMax;
    int     iImage;
    LPARAM  lParam;
    int     iIndent;
    int     iGroupId;
    UINT    cColumns;
    UINT   *puColumns;
    int    *piColFmt;
    int     iGroup;
} SW_LVITEMW;

typedef struct {
    UINT    flags;
    LPCWSTR psz;
    LPARAM  lParam;
    POINT   pt;
    UINT    vkDirection;
} SW_LVFINDINFOW;

/* RichEdit structs (pack(4) on Windows x64 & x86!) */
#pragma pack(push, 4)
typedef struct {
    DWORD flags;
    UINT  codepage;
} SW_SETTEXTEX;

typedef struct {
    DWORD       cb;
    DWORD       flags;
    UINT        codepage;
    const char *lpDefaultChar;
    BOOL       *lpUsedDefChar;
} SW_GETTEXTEX;

typedef struct {
    DWORD flags;
    UINT  codepage;
} SW_GETTEXTLENGTHEX;

typedef struct {
    LONG cpMin;
    LONG cpMax;
} SW_CHARRANGE;

typedef struct {
    UINT     cbSize;
    DWORD    dwMask;
    DWORD    dwEffects;
    LONG     yHeight;
    LONG     yOffset;
    COLORREF crTextColor;
    BYTE     bCharSet;
    BYTE     bPitchAndFamily;
    WCHAR    szFaceName[32];
    WORD     wWeight;
    SHORT    sSpacing;
    COLORREF crBackColor;
    LCID     lcid;
    DWORD    dwCookie;
    SHORT    sStyle;
    WORD     wKerning;
    BYTE     bUnderlineType;
    BYTE     bAnimation;
    BYTE     bRevAuthor;
    BYTE     bUnderlineColor;
} SW_CHARFORMAT2W;

typedef struct {
    UINT  cbSize;
    DWORD dwMask;
    WORD  wNumbering;
    WORD  wEffects;
    LONG  dxStartIndent;
    LONG  dxRightIndent;
    LONG  dxOffset;
    WORD  wAlignment;
    SHORT cTabCount;
    LONG  rgxTabs[32];
    LONG  dySpaceBefore;
    LONG  dySpaceAfter;
    LONG  dyLineSpacing;
    SHORT sStyle;
    BYTE  bLineSpacingRule;
    BYTE  bOutlineLevel;
    WORD  wShadingWeight;
    WORD  wShadingStyle;
    WORD  wNumberingStart;
    WORD  wNumberingStyle;
    WORD  wNumberingTab;
    WORD  wBorderSpace;
    WORD  wBorderWidth;
    WORD  wBorders;
} SW_PARAFORMAT2;

typedef struct {
    SW_CHARRANGE chrg;
    LPCWSTR      lpstrText;
    SW_CHARRANGE chrgText;
} SW_FINDTEXTEXW;

typedef DWORD (CALLBACK *SW_EDITSTREAMCB)(DWORD_PTR dwCookie, LPBYTE pbBuff, LONG cb, LONG *pcb);

typedef struct {
    DWORD_PTR       dwCookie;
    DWORD           dwError;
    SW_EDITSTREAMCB pfnCallback;
} SW_EDITSTREAM;
#pragma pack(pop)

/* ABI size & offset verification on both x64 and x86 */
_Static_assert(sizeof(SW_GP_STARTUP_INPUT) == (sizeof(void *) == 8 ? 24u : 16u), "GdiplusStartupInput ABI");
_Static_assert(sizeof(SW_GP_BITMAPDATA) == (sizeof(void *) == 8 ? 32u : 24u), "BitmapData ABI");
_Static_assert(offsetof(SW_GP_BITMAPDATA, Scan0) == 16u, "BitmapData.Scan0 ABI");
_Static_assert(sizeof(SW_GP_COLORMATRIX) == 100u, "ColorMatrix ABI");
_Static_assert(sizeof(SW_GP_COLORMAP) == 8u, "ColorMap ABI");
_Static_assert(sizeof(SW_GP_PROPITEM) == (sizeof(void *) == 8 ? 24u : 16u), "PropertyItem ABI");
_Static_assert(sizeof(SW_D2D_RECT) == 16u, "D2D1_RECT_F ABI");
_Static_assert(sizeof(SW_D2D_RRECT) == 24u, "D2D1_ROUNDED_RECT ABI");
_Static_assert(sizeof(SW_D2D_ELLIPSE) == 16u, "D2D1_ELLIPSE ABI");
_Static_assert(sizeof(SW_D2D_MAT) == 24u, "D2D1_MATRIX_3X2_F ABI");
_Static_assert(sizeof(SW_D2D_STROKE_PROPS) == 28u, "D2D1_STROKE_STYLE_PROPERTIES ABI");
_Static_assert(sizeof(SW_D2D_BEZIER) == 24u, "D2D1_BEZIER_SEGMENT ABI");
_Static_assert(sizeof(SW_SCRIPT_ITEM) == 8u, "SCRIPT_ITEM ABI");
_Static_assert(sizeof(SW_SCRIPT_ANALYSIS) == 4u, "SCRIPT_ANALYSIS ABI");
_Static_assert(sizeof(SW_SCRIPT_FONTPROPERTIES) == 16u, "SCRIPT_FONTPROPERTIES ABI");
_Static_assert(sizeof(SW_LVCOLUMNW) == (sizeof(void *) == 8 ? 56u : 44u), "LVCOLUMNW ABI");
_Static_assert(sizeof(SW_LVITEMW) == (sizeof(void *) == 8 ? 88u : 60u), "LVITEMW ABI");
_Static_assert(sizeof(SW_LVFINDINFOW) == (sizeof(void *) == 8 ? 40u : 24u), "LVFINDINFOW ABI");
_Static_assert(sizeof(SW_SETTEXTEX) == 8u, "SETTEXTEX ABI");
_Static_assert(sizeof(SW_GETTEXTEX) == (sizeof(void *) == 8 ? 28u : 20u), "GETTEXTEX ABI");
_Static_assert(sizeof(SW_GETTEXTLENGTHEX) == 8u, "GETTEXTLENGTHEX ABI");
_Static_assert(sizeof(SW_CHARFORMAT2W) == 116u, "CHARFORMAT2W ABI");
_Static_assert(sizeof(SW_PARAFORMAT2) == 188u, "PARAFORMAT2 ABI");
_Static_assert(sizeof(SW_FINDTEXTEXW) == (sizeof(void *) == 8 ? 24u : 20u), "FINDTEXTEXW ABI");
_Static_assert(sizeof(SW_EDITSTREAM) == (sizeof(void *) == 8 ? 20u : 12u), "EDITSTREAM ABI");
_Static_assert(offsetof(SW_EDITSTREAM, pfnCallback) == (sizeof(void *) == 8 ? 12u : 8u), "EDITSTREAM.cb ABI");

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, quantizers
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    /* Catch only NTSTATUS faults (0xC0xxxxxx), never internal C++ exceptions (0xE06D7363) */
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_gp(const char *key, SW_GP_STATUS st, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "%d", st);
    emit(key, rb, "-", extra);
}

static void emit_hr(const char *key, HRESULT hr, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)(uint32_t)hr);
    emit(key, rb, "-", extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_bool_fn(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

#define TRY_GP(k_, expr_) do { volatile SW_GP_STATUS _ts = -1; \
    probe_try_begin(); _ts = (expr_); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_gp((k_), _ts, "-"); probe_try_done(); } while (0)

#define TRY_HR(k_, expr_) do { volatile HRESULT _th = 0; \
    probe_try_begin(); _th = (expr_); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_hr((k_), _th, "-"); probe_try_done(); } while (0)

#define TRY_INT(k_, expr_) do { volatile long long _ti = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _ti = (long long)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_int_fn((k_), _ti, _tg, "-"); probe_try_done(); } while (0)

/* Deterministic float quantizer: avoids -0.0 and tiny ULP drift across CPUs */
static long q100(float v)
{
    double d = (double)v * 100.0;
    if (d > 1e9) return 1000000000L;
    if (d < -1e9) return -1000000000L;
    long r = (d >= 0.0) ? (long)(d + 0.5) : (long)(d - 0.5);
    return (r == 0) ? 0L : r;
}

static long q10(float v)
{
    double d = (double)v * 10.0;
    if (d > 1e9) return 1000000000L;
    if (d < -1e9) return -1000000000L;
    long r = (d >= 0.0) ? (long)(d + 0.5) : (long)(d - 0.5);
    return (r == 0) ? 0L : r;
}

static void esc_wstr(const WCHAR *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 7 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int r = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

/* =========================================================================
 * Section 1: GDI+ (gdiplus.dll)
 * ========================================================================= */
#define PF_24BPP_RGB   0x00021808
#define PF_32BPP_ARGB  0x0026200A
#define PF_32BPP_PARGB 0x000E200B

static void probe_sec1_gdiplus(void)
{
    typedef SW_GP_STATUS (WINAPI *fn_Startup)(ULONG_PTR *, const SW_GP_STARTUP_INPUT *, void *);
    typedef void         (WINAPI *fn_Shutdown)(ULONG_PTR);
    typedef SW_GP_STATUS (WINAPI *fn_CreateBmpScan0)(int, int, int, SW_PIXELFORMAT, BYTE *, void **);
    typedef SW_GP_STATUS (WINAPI *fn_LockBits)(void *, const SW_GP_RECT *, UINT, SW_PIXELFORMAT, SW_GP_BITMAPDATA *);
    typedef SW_GP_STATUS (WINAPI *fn_UnlockBits)(void *, SW_GP_BITMAPDATA *);
    typedef SW_GP_STATUS (WINAPI *fn_GetPixel)(void *, int, int, SW_ARGB *);
    typedef SW_GP_STATUS (WINAPI *fn_SetPixel)(void *, int, int, SW_ARGB);
    typedef SW_GP_STATUS (WINAPI *fn_CloneAreaI)(int, int, int, int, SW_PIXELFORMAT, void *, void **);
    typedef SW_GP_STATUS (WINAPI *fn_GetImgU)(void *, UINT *);
    typedef SW_GP_STATUS (WINAPI *fn_GetImgPF)(void *, SW_PIXELFORMAT *);
    typedef SW_GP_STATUS (WINAPI *fn_GetImgDim)(void *, float *, float *);
    typedef SW_GP_STATUS (WINAPI *fn_CreateFromHDC)(HDC, void **);
    typedef SW_GP_STATUS (WINAPI *fn_GetImgGfx)(void *, void **);
    typedef SW_GP_STATUS (WINAPI *fn_DelObj)(void *);
    typedef SW_GP_STATUS (WINAPI *fn_CreateMat)(void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreateMat2)(float, float, float, float, float, float, void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreateMat3)(const SW_GP_RECTF *, const SW_GP_POINTF *, void **);
    typedef SW_GP_STATUS (WINAPI *fn_GetMatElems)(const void *, float *);
    typedef SW_GP_STATUS (WINAPI *fn_MulMat)(void *, void *, int);
    typedef SW_GP_STATUS (WINAPI *fn_InvertMat)(void *);
    typedef SW_GP_STATUS (WINAPI *fn_XformPts)(void *, SW_GP_POINTF *, int);
    typedef SW_GP_STATUS (WINAPI *fn_MatBool)(const void *, BOOL *);
    typedef SW_GP_STATUS (WINAPI *fn_MatEq)(const void *, const void *, BOOL *);
    typedef SW_GP_STATUS (WINAPI *fn_Mat2F)(void *, float, float, int);
    typedef SW_GP_STATUS (WINAPI *fn_Mat1F)(void *, float, int);
    typedef SW_GP_STATUS (WINAPI *fn_CreatePath)(int, void **);
    typedef SW_GP_STATUS (WINAPI *fn_Path4F)(void *, float, float, float, float);
    typedef SW_GP_STATUS (WINAPI *fn_Path8F)(void *, float, float, float, float, float, float, float, float);
    typedef SW_GP_STATUS (WINAPI *fn_PathPts)(void *, const SW_GP_POINTF *, int);
    typedef SW_GP_STATUS (WINAPI *fn_GetPtCnt)(void *, int *);
    typedef SW_GP_STATUS (WINAPI *fn_GetPathPts)(void *, SW_GP_POINTF *, int);
    typedef SW_GP_STATUS (WINAPI *fn_GetPathBounds)(void *, SW_GP_RECTF *, const void *, const void *);
    typedef SW_GP_STATUS (WINAPI *fn_IsVisPathPt)(void *, float, float, void *, BOOL *);
    typedef SW_GP_STATUS (WINAPI *fn_WidenPath)(void *, void *, void *, float);
    typedef SW_GP_STATUS (WINAPI *fn_FlattenPath)(void *, void *, float);
    typedef SW_GP_STATUS (WINAPI *fn_CreateReg)(void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreateRegRect)(const SW_GP_RECTF *, void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreateRegPath)(void *, void **);
    typedef SW_GP_STATUS (WINAPI *fn_CombRegRect)(void *, const SW_GP_RECTF *, int);
    typedef SW_GP_STATUS (WINAPI *fn_IsVisRegPt)(void *, float, float, void *, BOOL *);
    typedef SW_GP_STATUS (WINAPI *fn_IsEmptyReg)(void *, void *, BOOL *);
    typedef SW_GP_STATUS (WINAPI *fn_GetRegBounds)(void *, void *, SW_GP_RECTF *);
    typedef SW_GP_STATUS (WINAPI *fn_CreateSolid)(SW_ARGB, void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreateLineBr)(const SW_GP_POINTF *, const SW_GP_POINTF *, SW_ARGB, SW_ARGB, int, void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreatePen1)(SW_ARGB, float, int, void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreatePen2)(void *, float, int, void **);
    typedef SW_GP_STATUS (WINAPI *fn_SetPenInt)(void *, int);
    typedef SW_GP_STATUS (WINAPI *fn_SetPenComp)(void *, const float *, int);
    typedef SW_GP_STATUS (WINAPI *fn_CreateSF)(int, LANGID, void **);
    typedef SW_GP_STATUS (WINAPI *fn_GetGenSF)(void **);
    typedef SW_GP_STATUS (WINAPI *fn_SetSFInt)(void *, int);
    typedef SW_GP_STATUS (WINAPI *fn_CreateFF)(const WCHAR *, void *, void **);
    typedef SW_GP_STATUS (WINAPI *fn_GetGenFF)(void **);
    typedef SW_GP_STATUS (WINAPI *fn_CreateFont)(const void *, float, int, int, void **);
    typedef SW_GP_STATUS (WINAPI *fn_MeasureStr)(void *, const WCHAR *, int, const void *, const SW_GP_RECTF *, const void *, SW_GP_RECTF *, int *, int *);
    typedef SW_GP_STATUS (WINAPI *fn_DrawStr)(void *, const WCHAR *, int, const void *, const SW_GP_RECTF *, const void *, const void *);
    typedef SW_GP_STATUS (WINAPI *fn_CreateIA)(void **);
    typedef SW_GP_STATUS (WINAPI *fn_SetIACMat)(void *, int, BOOL, const SW_GP_COLORMATRIX *, const SW_GP_COLORMATRIX *, int);
    typedef SW_GP_STATUS (WINAPI *fn_SetIARemap)(void *, int, BOOL, UINT, const SW_GP_COLORMAP *);
    typedef SW_GP_STATUS (WINAPI *fn_SetProp)(void *, const SW_GP_PROPITEM *);
    typedef SW_GP_STATUS (WINAPI *fn_GetPropSz)(void *, ULONG, UINT *);
    typedef SW_GP_STATUS (WINAPI *fn_GetProp)(void *, ULONG, UINT, SW_GP_PROPITEM *);
    typedef HDC          (WINAPI *fn_CreateCompDC)(HDC);
    typedef BOOL         (WINAPI *fn_DeleteDC)(HDC);

    fn_Startup       pStartup    = (fn_Startup)gpa(L"gdiplus.dll", "GdiplusStartup");
    fn_Shutdown      pShutdown   = (fn_Shutdown)gpa(L"gdiplus.dll", "GdiplusShutdown");
    fn_CreateBmpScan0 pBmpScan0  = (fn_CreateBmpScan0)gpa(L"gdiplus.dll", "GdipCreateBitmapFromScan0");
    fn_LockBits      pLockBits   = (fn_LockBits)gpa(L"gdiplus.dll", "GdipBitmapLockBits");
    fn_UnlockBits    pUnlockBits = (fn_UnlockBits)gpa(L"gdiplus.dll", "GdipBitmapUnlockBits");
    fn_GetPixel      pGetPixel   = (fn_GetPixel)gpa(L"gdiplus.dll", "GdipBitmapGetPixel");
    fn_SetPixel      pSetPixel   = (fn_SetPixel)gpa(L"gdiplus.dll", "GdipBitmapSetPixel");
    fn_CloneAreaI    pCloneArea  = (fn_CloneAreaI)gpa(L"gdiplus.dll", "GdipCloneBitmapAreaI");
    fn_GetImgU       pGetW       = (fn_GetImgU)gpa(L"gdiplus.dll", "GdipGetImageWidth");
    fn_GetImgU       pGetH       = (fn_GetImgU)gpa(L"gdiplus.dll", "GdipGetImageHeight");
    fn_GetImgPF      pGetPF      = (fn_GetImgPF)gpa(L"gdiplus.dll", "GdipGetImagePixelFormat");
    fn_GetImgU       pGetFlags   = (fn_GetImgU)gpa(L"gdiplus.dll", "GdipGetImageFlags");
    fn_GetImgDim     pGetDim     = (fn_GetImgDim)gpa(L"gdiplus.dll", "GdipGetImageDimension");
    fn_CreateFromHDC pFromHDC    = (fn_CreateFromHDC)gpa(L"gdiplus.dll", "GdipCreateFromHDC");
    fn_GetImgGfx     pFromImg    = (fn_GetImgGfx)gpa(L"gdiplus.dll", "GdipGetImageGraphicsContext");
    fn_DelObj        pDelGfx     = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeleteGraphics");
    fn_DelObj        pDispImg    = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDisposeImage");
    fn_CreateMat     pMat        = (fn_CreateMat)gpa(L"gdiplus.dll", "GdipCreateMatrix");
    fn_CreateMat2    pMat2       = (fn_CreateMat2)gpa(L"gdiplus.dll", "GdipCreateMatrix2");
    fn_CreateMat3    pMat3       = (fn_CreateMat3)gpa(L"gdiplus.dll", "GdipCreateMatrix3");
    fn_DelObj        pDelMat     = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeleteMatrix");
    fn_GetMatElems   pGetMatEl   = (fn_GetMatElems)gpa(L"gdiplus.dll", "GdipGetMatrixElements");
    fn_MulMat        pMulMat     = (fn_MulMat)gpa(L"gdiplus.dll", "GdipMultiplyMatrix");
    fn_InvertMat     pInvMat     = (fn_InvertMat)gpa(L"gdiplus.dll", "GdipInvertMatrix");
    fn_XformPts      pXformPts   = (fn_XformPts)gpa(L"gdiplus.dll", "GdipTransformMatrixPoints");
    fn_MatBool       pIsMatId    = (fn_MatBool)gpa(L"gdiplus.dll", "GdipIsMatrixIdentity");
    fn_MatBool       pIsMatInv   = (fn_MatBool)gpa(L"gdiplus.dll", "GdipIsMatrixInvertible");
    fn_MatEq         pIsMatEq    = (fn_MatEq)gpa(L"gdiplus.dll", "GdipIsMatrixEqual");
    fn_Mat2F         pTransMat   = (fn_Mat2F)gpa(L"gdiplus.dll", "GdipTranslateMatrix");
    fn_Mat2F         pScaleMat   = (fn_Mat2F)gpa(L"gdiplus.dll", "GdipScaleMatrix");
    fn_Mat1F         pRotMat     = (fn_Mat1F)gpa(L"gdiplus.dll", "GdipRotateMatrix");
    fn_Mat2F         pShearMat   = (fn_Mat2F)gpa(L"gdiplus.dll", "GdipShearMatrix");
    fn_CreatePath    pCreatePath = (fn_CreatePath)gpa(L"gdiplus.dll", "GdipCreatePath");
    fn_DelObj        pDelPath    = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeletePath");
    fn_Path4F        pAddLine    = (fn_Path4F)gpa(L"gdiplus.dll", "GdipAddPathLine");
    fn_Path4F        pAddRect    = (fn_Path4F)gpa(L"gdiplus.dll", "GdipAddPathRectangle");
    fn_Path4F        pAddEll     = (fn_Path4F)gpa(L"gdiplus.dll", "GdipAddPathEllipse");
    fn_Path8F        pAddBez     = (fn_Path8F)gpa(L"gdiplus.dll", "GdipAddPathBezier");
    fn_PathPts       pAddPoly    = (fn_PathPts)gpa(L"gdiplus.dll", "GdipAddPathPolygon");
    fn_PathPts       pAddCurve   = (fn_PathPts)gpa(L"gdiplus.dll", "GdipAddPathClosedCurve");
    fn_GetPtCnt      pGetPtCnt   = (fn_GetPtCnt)gpa(L"gdiplus.dll", "GdipGetPointCount");
    fn_GetPathPts    pGetPathPts = (fn_GetPathPts)gpa(L"gdiplus.dll", "GdipGetPathPoints");
    fn_GetPathBounds pGetPathBnd = (fn_GetPathBounds)gpa(L"gdiplus.dll", "GdipGetPathWorldBounds");
    fn_IsVisPathPt   pVisPathPt  = (fn_IsVisPathPt)gpa(L"gdiplus.dll", "GdipIsVisiblePathPoint");
    fn_WidenPath     pWidenPath  = (fn_WidenPath)gpa(L"gdiplus.dll", "GdipWidenPath");
    fn_FlattenPath   pFlatPath   = (fn_FlattenPath)gpa(L"gdiplus.dll", "GdipFlattenPath");
    fn_CreateReg     pCreateReg  = (fn_CreateReg)gpa(L"gdiplus.dll", "GdipCreateRegion");
    fn_CreateRegRect pCreateRegR = (fn_CreateRegRect)gpa(L"gdiplus.dll", "GdipCreateRegionRect");
    fn_CreateRegPath pCreateRegP = (fn_CreateRegPath)gpa(L"gdiplus.dll", "GdipCreateRegionPath");
    fn_DelObj        pDelReg     = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeleteRegion");
    fn_CombRegRect   pCombRegR   = (fn_CombRegRect)gpa(L"gdiplus.dll", "GdipCombineRegionRect");
    fn_IsVisRegPt    pVisRegPt   = (fn_IsVisRegPt)gpa(L"gdiplus.dll", "GdipIsVisibleRegionPoint");
    fn_IsEmptyReg    pEmptyReg   = (fn_IsEmptyReg)gpa(L"gdiplus.dll", "GdipIsEmptyRegion");
    fn_GetRegBounds  pGetRegBnd  = (fn_GetRegBounds)gpa(L"gdiplus.dll", "GdipGetRegionBounds");
    fn_CreateSolid   pSolid      = (fn_CreateSolid)gpa(L"gdiplus.dll", "GdipCreateSolidFill");
    fn_CreateLineBr  pLineBr     = (fn_CreateLineBr)gpa(L"gdiplus.dll", "GdipCreateLineBrush");
    fn_DelObj        pDelBr      = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeleteBrush");
    fn_CreatePen1    pPen1       = (fn_CreatePen1)gpa(L"gdiplus.dll", "GdipCreatePen1");
    fn_CreatePen2    pPen2       = (fn_CreatePen2)gpa(L"gdiplus.dll", "GdipCreatePen2");
    fn_DelObj        pDelPen     = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeletePen");
    fn_SetPenInt     pPenDash    = (fn_SetPenInt)gpa(L"gdiplus.dll", "GdipSetPenDashStyle");
    fn_SetPenComp    pPenComp    = (fn_SetPenComp)gpa(L"gdiplus.dll", "GdipSetPenCompoundArray");
    fn_SetPenInt     pPenSCap    = (fn_SetPenInt)gpa(L"gdiplus.dll", "GdipSetPenStartCap");
    fn_SetPenInt     pPenECap    = (fn_SetPenInt)gpa(L"gdiplus.dll", "GdipSetPenEndCap");
    fn_SetPenInt     pPenJoin    = (fn_SetPenInt)gpa(L"gdiplus.dll", "GdipSetPenLineJoin");
    fn_CreateSF      pCreateSF   = (fn_CreateSF)gpa(L"gdiplus.dll", "GdipCreateStringFormat");
    fn_DelObj        pDelSF      = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeleteStringFormat");
    fn_GetGenSF      pSFDef      = (fn_GetGenSF)gpa(L"gdiplus.dll", "GdipStringFormatGetGenericDefault");
    fn_GetGenSF      pSFTypo     = (fn_GetGenSF)gpa(L"gdiplus.dll", "GdipStringFormatGetGenericTypographic");
    fn_SetSFInt      pSFAlign    = (fn_SetSFInt)gpa(L"gdiplus.dll", "GdipSetStringFormatAlign");
    fn_SetSFInt      pSFLAlign   = (fn_SetSFInt)gpa(L"gdiplus.dll", "GdipSetStringFormatLineAlign");
    fn_SetSFInt      pSFFlags    = (fn_SetSFInt)gpa(L"gdiplus.dll", "GdipSetStringFormatFlags");
    fn_SetSFInt      pSFTrim     = (fn_SetSFInt)gpa(L"gdiplus.dll", "GdipSetStringFormatTrimming");
    fn_CreateFF      pCreateFF   = (fn_CreateFF)gpa(L"gdiplus.dll", "GdipCreateFontFamilyFromName");
    fn_GetGenFF      pGenSansFF  = (fn_GetGenFF)gpa(L"gdiplus.dll", "GdipGetGenericFontFamilySansSerif");
    fn_DelObj        pDelFF      = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeleteFontFamily");
    fn_CreateFont    pCreateFont = (fn_CreateFont)gpa(L"gdiplus.dll", "GdipCreateFont");
    fn_DelObj        pDelFont    = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDeleteFont");
    fn_MeasureStr    pMeasStr    = (fn_MeasureStr)gpa(L"gdiplus.dll", "GdipMeasureString");
    fn_DrawStr       pDrawStr    = (fn_DrawStr)gpa(L"gdiplus.dll", "GdipDrawString");
    fn_CreateIA      pCreateIA   = (fn_CreateIA)gpa(L"gdiplus.dll", "GdipCreateImageAttributes");
    fn_DelObj        pDispIA     = (fn_DelObj)gpa(L"gdiplus.dll", "GdipDisposeImageAttributes");
    fn_SetIACMat     pSetIACMat  = (fn_SetIACMat)gpa(L"gdiplus.dll", "GdipSetImageAttributesColorMatrix");
    fn_SetIARemap    pSetIARemap = (fn_SetIARemap)gpa(L"gdiplus.dll", "GdipSetImageAttributesRemapTable");
    fn_SetProp       pSetProp    = (fn_SetProp)gpa(L"gdiplus.dll", "GdipSetPropertyItem");
    fn_GetPropSz     pGetPropSz  = (fn_GetPropSz)gpa(L"gdiplus.dll", "GdipGetPropertyItemSize");
    fn_GetProp       pGetProp    = (fn_GetProp)gpa(L"gdiplus.dll", "GdipGetPropertyItem");
    fn_CreateCompDC  pCreateCDC  = (fn_CreateCompDC)gpa(L"gdi32.dll", "CreateCompatibleDC");
    fn_DeleteDC      pDeleteDC   = (fn_DeleteDC)gpa(L"gdi32.dll", "DeleteDC");

    char ex[192];
    if (!pStartup || !pShutdown) {
        emit("gp.init", "SKIP", "-", "missing_gdiplus");
        return;
    }

    /* 1A. Startup validation */
    SW_GP_STARTUP_INPUT bad_in;
    memset(&bad_in, 0, sizeof(bad_in));
    bad_in.GdiplusVersion = 99;
    ULONG_PTR bad_tok = 0;
    TRY_GP("gp.startup.bad_ver", pStartup(&bad_tok, &bad_in, NULL));
    TRY_GP("gp.startup.null_tok", pStartup(NULL, &bad_in, NULL));
    TRY_GP("gp.startup.null_in", pStartup(&bad_tok, NULL, NULL));

    SW_GP_STARTUP_INPUT gp_in;
    memset(&gp_in, 0, sizeof(gp_in));
    gp_in.GdiplusVersion = 1;
    ULONG_PTR gp_tok = 0;
    SW_GP_STATUS st = pStartup(&gp_tok, &gp_in, NULL);
    snprintf(ex, sizeof(ex), "tok_nz=%d", gp_tok != 0 ? 1 : 0);
    emit_gp("gp.startup.ok", st, ex);
    if (st != 0) return;

    /* 1B. Bitmap creation, Scan0, Image queries, Pixel, LockBits, Clone, Graphics */
    void *bmp = NULL;
    if (pBmpScan0 && pDispImg) {
        static BYTE ext_buf[16 * 4 * 16];
        memset(ext_buf, 0x22, sizeof(ext_buf));
        void *tmp = NULL;
        st = pBmpScan0(16, 16, 0, PF_32BPP_ARGB, NULL, &bmp);
        emit_gp("gp.bmp.scan0.16x16_argb", st, bmp ? "NONNULL" : "NULL");

        st = pBmpScan0(8, 8, 0, PF_24BPP_RGB, NULL, &tmp);
        emit_gp("gp.bmp.scan0.8x8_24rgb", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(8, 8, 0, PF_32BPP_PARGB, NULL, &tmp);
        emit_gp("gp.bmp.scan0.8x8_pargb", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(16, 16, 64, PF_32BPP_ARGB, ext_buf, &tmp);
        emit_gp("gp.bmp.scan0.ext_buf", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(16, 16, 62, PF_32BPP_ARGB, ext_buf, &tmp);
        emit_gp("gp.bmp.scan0.bad_stride_unaligned", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(16, 16, -64, PF_32BPP_ARGB, ext_buf + 15 * 64, &tmp);
        emit_gp("gp.bmp.scan0.neg_stride", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(16, 16, 16, PF_32BPP_ARGB, ext_buf, &tmp);
        emit_gp("gp.bmp.scan0.short_stride", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(0, 0, 0, PF_32BPP_ARGB, NULL, &tmp);
        emit_gp("gp.bmp.scan0.0x0", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(-1, 4, 0, PF_32BPP_ARGB, NULL, &tmp);
        emit_gp("gp.bmp.scan0.neg_w", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(4, -1, 0, PF_32BPP_ARGB, NULL, &tmp);
        emit_gp("gp.bmp.scan0.neg_h", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(0x40000000, 0x40000000, 0, PF_32BPP_ARGB, NULL, &tmp);
        emit_gp("gp.bmp.scan0.overflow", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(4, 4, 0, 0, NULL, &tmp);
        emit_gp("gp.bmp.scan0.pf_zero", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        st = pBmpScan0(4, 4, 0, 0x1234, NULL, &tmp);
        emit_gp("gp.bmp.scan0.pf_bad", st, tmp ? "NONNULL" : "NULL");
        if (tmp) { pDispImg(tmp); tmp = NULL; }

        TRY_GP("gp.bmp.scan0.null_out", pBmpScan0(4, 4, 0, PF_32BPP_ARGB, NULL, NULL));
        TRY_GP("gp.img.dispose.null", pDispImg(NULL));
    }

    if (bmp) {
        UINT w = 0, h = 0, flg = 0;
        SW_PIXELFORMAT pf = 0;
        float dw = 0.0f, dh = 0.0f;
        if (pGetW) {
            st = pGetW(bmp, &w);
            snprintf(ex, sizeof(ex), "w=%u", w);
            emit_gp("gp.img.width.ok", st, ex);
            TRY_GP("gp.img.width.null_img", pGetW(NULL, &w));
            TRY_GP("gp.img.width.null_out", pGetW(bmp, NULL));
        }
        if (pGetH) {
            st = pGetH(bmp, &h);
            snprintf(ex, sizeof(ex), "h=%u", h);
            emit_gp("gp.img.height.ok", st, ex);
            TRY_GP("gp.img.height.null_img", pGetH(NULL, &h));
            TRY_GP("gp.img.height.null_out", pGetH(bmp, NULL));
        }
        if (pGetPF) {
            st = pGetPF(bmp, &pf);
            snprintf(ex, sizeof(ex), "pf=0x%08x", (unsigned)pf);
            emit_gp("gp.img.pf.ok", st, ex);
            TRY_GP("gp.img.pf.null_img", pGetPF(NULL, &pf));
            TRY_GP("gp.img.pf.null_out", pGetPF(bmp, NULL));
        }
        if (pGetFlags) {
            st = pGetFlags(bmp, &flg);
            snprintf(ex, sizeof(ex), "flags=0x%x", flg);
            emit_gp("gp.img.flags.ok", st, ex);
            TRY_GP("gp.img.flags.null_img", pGetFlags(NULL, &flg));
        }
        if (pGetDim) {
            st = pGetDim(bmp, &dw, &dh);
            snprintf(ex, sizeof(ex), "w=%ld,h=%ld", q100(dw), q100(dh));
            emit_gp("gp.img.dim.ok", st, ex);
            TRY_GP("gp.img.dim.null_img", pGetDim(NULL, &dw, &dh));
            TRY_GP("gp.img.dim.null_w", pGetDim(bmp, NULL, &dh));
            TRY_GP("gp.img.dim.null_h", pGetDim(bmp, &dw, NULL));
        }

        /* GetPixel / SetPixel */
        if (pSetPixel && pGetPixel) {
            SW_ARGB px = 0;
            st = pSetPixel(bmp, 0, 0, 0xFF112233u);
            emit_gp("gp.bmp.setpx.0_0", st, "-");
            st = pGetPixel(bmp, 0, 0, &px);
            snprintf(ex, sizeof(ex), "argb=0x%08x", px);
            emit_gp("gp.bmp.getpx.0_0", st, ex);
            st = pSetPixel(bmp, 15, 15, 0x80AABBCCu);
            emit_gp("gp.bmp.setpx.15_15", st, "-");
            st = pGetPixel(bmp, 15, 15, &px);
            snprintf(ex, sizeof(ex), "argb=0x%08x", px);
            emit_gp("gp.bmp.getpx.15_15", st, ex);
            emit_gp("gp.bmp.setpx.oob_neg", pSetPixel(bmp, -1, 0, 0xFFFFFFFFu), "-");
            emit_gp("gp.bmp.setpx.oob_hi", pSetPixel(bmp, 16, 0, 0xFFFFFFFFu), "-");
            emit_gp("gp.bmp.getpx.oob_neg", pGetPixel(bmp, 0, -1, &px), "-");
            emit_gp("gp.bmp.getpx.oob_hi", pGetPixel(bmp, 0, 16, &px), "-");
            TRY_GP("gp.bmp.getpx.null_bmp", pGetPixel(NULL, 0, 0, &px));
            TRY_GP("gp.bmp.getpx.null_out", pGetPixel(bmp, 0, 0, NULL));
            TRY_GP("gp.bmp.setpx.null_bmp", pSetPixel(NULL, 0, 0, 0xFF000000u));
        }

        /* LockBits / UnlockBits */
        if (pLockBits && pUnlockBits) {
            SW_GP_BITMAPDATA bd;
            SW_GP_RECT r = { 2, 3, 4, 4 };
            memset(&bd, 0, sizeof(bd));
            st = pLockBits(bmp, &r, 3u /* Read|Write */, PF_32BPP_ARGB, &bd);
            snprintf(ex, sizeof(ex), "w=%u,h=%u,stride=%d,pf=0x%x,scan_nz=%d",
                     bd.Width, bd.Height, bd.Stride, (unsigned)bd.PixelFormat, bd.Scan0 != NULL ? 1 : 0);
            emit_gp("gp.bmp.lock.rw_sub", st, ex);
            if (st == 0 && bd.Scan0) {
                ((SW_ARGB *)bd.Scan0)[0] = 0xFF445566u;
                emit_gp("gp.bmp.unlock.rw_sub", pUnlockBits(bmp, &bd), "-");
                if (pGetPixel) {
                    SW_ARGB px = 0;
                    st = pGetPixel(bmp, 2, 3, &px);
                    snprintf(ex, sizeof(ex), "argb=0x%08x", px);
                    emit_gp("gp.bmp.getpx.after_lock", st, ex);
                }
            }
            memset(&bd, 0, sizeof(bd));
            st = pLockBits(bmp, NULL, 1u /* Read */, PF_32BPP_ARGB, &bd);
            snprintf(ex, sizeof(ex), "w=%u,h=%u", bd.Width, bd.Height);
            emit_gp("gp.bmp.lock.null_rect", st, ex);
            if (st == 0) emit_gp("gp.bmp.unlock.null_rect", pUnlockBits(bmp, &bd), "-");

            SW_GP_RECT bad_r = { 14, 14, 10, 10 };
            memset(&bd, 0, sizeof(bd));
            st = pLockBits(bmp, &bad_r, 1u, PF_32BPP_ARGB, &bd);
            emit_gp("gp.bmp.lock.oob_rect", st, "-");
            if (st == 0) pUnlockBits(bmp, &bd);

            SW_GP_RECT neg_r = { 0, 0, -4, 4 };
            memset(&bd, 0, sizeof(bd));
            st = pLockBits(bmp, &neg_r, 1u, PF_32BPP_ARGB, &bd);
            emit_gp("gp.bmp.lock.neg_rect", st, "-");
            if (st == 0) pUnlockBits(bmp, &bd);

            memset(&bd, 0, sizeof(bd));
            st = pLockBits(bmp, &r, 1u, 0x1234, &bd);
            emit_gp("gp.bmp.lock.bad_pf", st, "-");
            if (st == 0) pUnlockBits(bmp, &bd);

            TRY_GP("gp.bmp.lock.null_bmp", pLockBits(NULL, &r, 1u, PF_32BPP_ARGB, &bd));
            TRY_GP("gp.bmp.lock.null_bd", pLockBits(bmp, &r, 1u, PF_32BPP_ARGB, NULL));
            TRY_GP("gp.bmp.unlock.null_bmp", pUnlockBits(NULL, &bd));
            TRY_GP("gp.bmp.unlock.null_bd", pUnlockBits(bmp, NULL));
        }

        /* CloneBitmapAreaI */
        if (pCloneArea) {
            void *cl = NULL;
            st = pCloneArea(2, 3, 4, 4, PF_32BPP_ARGB, bmp, &cl);
            SW_ARGB px = 0;
            if (st == 0 && cl && pGetPixel) pGetPixel(cl, 0, 0, &px);
            snprintf(ex, sizeof(ex), "ok=%d,px=0x%08x", cl != NULL ? 1 : 0, px);
            emit_gp("gp.bmp.clone.sub4x4", st, ex);
            if (cl) { pDispImg(cl); cl = NULL; }

            st = pCloneArea(0, 0, 0, 0, PF_32BPP_ARGB, bmp, &cl);
            emit_gp("gp.bmp.clone.zero", st, cl ? "NONNULL" : "NULL");
            if (cl) { pDispImg(cl); cl = NULL; }

            st = pCloneArea(12, 12, 10, 10, PF_32BPP_ARGB, bmp, &cl);
            emit_gp("gp.bmp.clone.oob", st, cl ? "NONNULL" : "NULL");
            if (cl) { pDispImg(cl); cl = NULL; }

            st = pCloneArea(0, 0, 4, 4, 0x1234, bmp, &cl);
            emit_gp("gp.bmp.clone.bad_pf", st, cl ? "NONNULL" : "NULL");
            if (cl) { pDispImg(cl); cl = NULL; }

            TRY_GP("gp.bmp.clone.null_src", pCloneArea(0, 0, 4, 4, PF_32BPP_ARGB, NULL, &cl));
            TRY_GP("gp.bmp.clone.null_out", pCloneArea(0, 0, 4, 4, PF_32BPP_ARGB, bmp, NULL));
        }
    }

    /* Graphics from HDC and from Image */
    void *gfx_img = NULL;
    HDC memdc = pCreateCDC ? pCreateCDC(NULL) : NULL;
    if (pFromHDC && pDelGfx) {
        void *gdc = NULL;
        if (memdc) {
            st = pFromHDC(memdc, &gdc);
            emit_gp("gp.gfx.from_hdc.ok", st, gdc ? "NONNULL" : "NULL");
            if (gdc) emit_gp("gp.gfx.delete.hdc", pDelGfx(gdc), "-");
        }
        TRY_GP("gp.gfx.from_hdc.null_dc", pFromHDC(NULL, &gdc));
        if (gdc) { pDelGfx(gdc); gdc = NULL; }
        TRY_GP("gp.gfx.from_hdc.null_out", pFromHDC(memdc, NULL));
        TRY_GP("gp.gfx.delete.null", pDelGfx(NULL));
    }
    if (pFromImg && pDelGfx && bmp) {
        st = pFromImg(bmp, &gfx_img);
        emit_gp("gp.gfx.from_img.ok", st, gfx_img ? "NONNULL" : "NULL");
        void *gt = NULL;
        TRY_GP("gp.gfx.from_img.null_img", pFromImg(NULL, &gt));
        TRY_GP("gp.gfx.from_img.null_out", pFromImg(bmp, NULL));
    }

    /* 1C. Matrix operations */
    if (pMat && pMat2 && pDelMat && pGetMatEl) {
        void *m1 = NULL, *m2 = NULL, *msing = NULL, *m3 = NULL;
        float el[6] = {0};
        BOOL b = FALSE;

        st = pMat(&m1);
        emit_gp("gp.mat.create.ok", st, m1 ? "NONNULL" : "NULL");
        TRY_GP("gp.mat.create.null", pMat(NULL));

        if (m1) {
            st = pGetMatEl(m1, el);
            snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                     q100(el[0]), q100(el[1]), q100(el[2]), q100(el[3]), q100(el[4]), q100(el[5]));
            emit_gp("gp.mat.elems.ident", st, ex);
            if (pIsMatId) {
                st = pIsMatId(m1, &b);
                snprintf(ex, sizeof(ex), "id=%d", b ? 1 : 0);
                emit_gp("gp.mat.is_ident.yes", st, ex);
            }
            if (pIsMatInv) {
                st = pIsMatInv(m1, &b);
                snprintf(ex, sizeof(ex), "inv=%d", b ? 1 : 0);
                emit_gp("gp.mat.is_inv.ident", st, ex);
            }
        }

        st = pMat2(2.0f, 0.0f, 0.0f, 3.0f, 10.0f, 20.0f, &m2);
        emit_gp("gp.mat.create2.scale_trans", st, m2 ? "NONNULL" : "NULL");
        TRY_GP("gp.mat.create2.null", pMat2(1, 0, 0, 1, 0, 0, NULL));

        st = pMat2(1.0f, 2.0f, 2.0f, 4.0f, 5.0f, 6.0f, &msing);
        emit_gp("gp.mat.create2.singular", st, msing ? "NONNULL" : "NULL");

        if (pMat3) {
            SW_GP_RECTF r = { 0.0f, 0.0f, 10.0f, 5.0f };
            SW_GP_POINTF pts[3] = { { 1.0f, 2.0f }, { 21.0f, 2.0f }, { 1.0f, 12.0f } };
            st = pMat3(&r, pts, &m3);
            if (st == 0 && m3) {
                pGetMatEl(m3, el);
                snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                         q100(el[0]), q100(el[1]), q100(el[2]), q100(el[3]), q100(el[4]), q100(el[5]));
                emit_gp("gp.mat.create3.ok", st, ex);
                pDelMat(m3); m3 = NULL;
            } else {
                emit_gp("gp.mat.create3.ok", st, "-");
            }
            SW_GP_RECTF zr = { 0.0f, 0.0f, 0.0f, 5.0f };
            st = pMat3(&zr, pts, &m3);
            emit_gp("gp.mat.create3.zero_rect", st, m3 ? "NONNULL" : "NULL");
            if (m3) { pDelMat(m3); m3 = NULL; }
            TRY_GP("gp.mat.create3.null_rect", pMat3(NULL, pts, &m3));
            TRY_GP("gp.mat.create3.null_pts", pMat3(&r, NULL, &m3));
        }

        if (m1 && m2 && msing) {
            if (pIsMatId) {
                st = pIsMatId(m2, &b);
                snprintf(ex, sizeof(ex), "id=%d", b ? 1 : 0);
                emit_gp("gp.mat.is_ident.no", st, ex);
            }
            if (pIsMatEq) {
                st = pIsMatEq(m1, m1, &b);
                snprintf(ex, sizeof(ex), "eq=%d", b ? 1 : 0);
                emit_gp("gp.mat.is_eq.same", st, ex);
                st = pIsMatEq(m1, m2, &b);
                snprintf(ex, sizeof(ex), "eq=%d", b ? 1 : 0);
                emit_gp("gp.mat.is_eq.diff", st, ex);
                TRY_GP("gp.mat.is_eq.null", pIsMatEq(m1, NULL, &b));
            }
            if (pIsMatInv) {
                st = pIsMatInv(msing, &b);
                snprintf(ex, sizeof(ex), "inv=%d", b ? 1 : 0);
                emit_gp("gp.mat.is_inv.singular", st, ex);
            }
            if (pInvMat) {
                emit_gp("gp.mat.invert.singular", pInvMat(msing), "-");
                void *minv = NULL;
                if (pMat2(2.0f, 0.0f, 0.0f, 4.0f, 10.0f, 20.0f, &minv) == 0 && minv) {
                    st = pInvMat(minv);
                    pGetMatEl(minv, el);
                    snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                             q100(el[0]), q100(el[1]), q100(el[2]), q100(el[3]), q100(el[4]), q100(el[5]));
                    emit_gp("gp.mat.invert.ok", st, ex);
                    pDelMat(minv);
                }
                TRY_GP("gp.mat.invert.null", pInvMat(NULL));
            }
            if (pXformPts) {
                SW_GP_POINTF pts[2] = { { 1.0f, 2.0f }, { -3.0f, 4.0f } };
                st = pXformPts(m2, pts, 2);
                snprintf(ex, sizeof(ex), "p0=(%ld,%ld),p1=(%ld,%ld)",
                         q100(pts[0].X), q100(pts[0].Y), q100(pts[1].X), q100(pts[1].Y));
                emit_gp("gp.mat.xform.2pts", st, ex);
                emit_gp("gp.mat.xform.cnt0", pXformPts(m2, pts, 0), "-");
                emit_gp("gp.mat.xform.cnt_neg", pXformPts(m2, pts, -1), "-");
                TRY_GP("gp.mat.xform.null_pts", pXformPts(m2, NULL, 1));
                TRY_GP("gp.mat.xform.null_mat", pXformPts(NULL, pts, 1));
            }
            if (pTransMat && pScaleMat && pRotMat && pShearMat && pMulMat) {
                void *mt = NULL;
                if (pMat(&mt) == 0 && mt) {
                    st = pTransMat(mt, 5.0f, -3.0f, 0 /* Prepend */);
                    pGetMatEl(mt, el);
                    snprintf(ex, sizeof(ex), "%ld,%ld", q100(el[4]), q100(el[5]));
                    emit_gp("gp.mat.translate.prepend", st, ex);

                    st = pScaleMat(mt, 2.0f, 4.0f, 1 /* Append */);
                    pGetMatEl(mt, el);
                    snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld", q100(el[0]), q100(el[3]), q100(el[4]), q100(el[5]));
                    emit_gp("gp.mat.scale.append", st, ex);

                    void *mz = NULL;
                    if (pMat(&mz) == 0 && mz) {
                        st = pScaleMat(mz, 0.0f, 1.0f, 0);
                        BOOL invz = TRUE;
                        if (pIsMatInv) pIsMatInv(mz, &invz);
                        snprintf(ex, sizeof(ex), "inv=%d", invz ? 1 : 0);
                        emit_gp("gp.mat.scale.zero", st, ex);
                        pDelMat(mz);
                    }

                    st = pRotMat(mt, 90.0f, 0 /* Prepend */);
                    pGetMatEl(mt, el);
                    snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld", q100(el[0]), q100(el[1]), q100(el[2]), q100(el[3]));
                    emit_gp("gp.mat.rotate.90", st, ex);

                    st = pShearMat(mt, 0.5f, 0.0f, 0);
                    emit_gp("gp.mat.shear.ok", st, "-");

                    st = pMulMat(mt, m2, 0);
                    emit_gp("gp.mat.mul.prepend", st, "-");
                    st = pMulMat(mt, m2, 1);
                    emit_gp("gp.mat.mul.append", st, "-");
                    TRY_GP("gp.mat.mul.null_m2", pMulMat(mt, NULL, 0));
                    TRY_GP("gp.mat.mul.null_m1", pMulMat(NULL, m2, 0));
                    pDelMat(mt);
                }
            }
        }
        if (m1) pDelMat(m1);
        if (m2) pDelMat(m2);
        if (msing) pDelMat(msing);
        TRY_GP("gp.mat.delete.null", pDelMat(NULL));
    }

    /* 1D. Path operations */
    void *path_rect = NULL;
    if (pCreatePath && pDelPath) {
        void *p = NULL;
        st = pCreatePath(0 /* Alternate */, &p);
        emit_gp("gp.path.create.alt", st, p ? "NONNULL" : "NULL");
        void *pw = NULL;
        st = pCreatePath(1 /* Winding */, &pw);
        emit_gp("gp.path.create.wind", st, pw ? "NONNULL" : "NULL");
        if (pw) pDelPath(pw);
        void *pbad = NULL;
        st = pCreatePath(99, &pbad);
        emit_gp("gp.path.create.bad_fm", st, pbad ? "NONNULL" : "NULL");
        if (pbad) pDelPath(pbad);
        TRY_GP("gp.path.create.null_out", pCreatePath(0, NULL));

        if (p) {
            int cnt = -1;
            if (pGetPtCnt) {
                st = pGetPtCnt(p, &cnt);
                snprintf(ex, sizeof(ex), "cnt=%d", cnt);
                emit_gp("gp.path.ptcnt.empty", st, ex);
            }
            if (pAddLine) {
                emit_gp("gp.path.addline.ok", pAddLine(p, 0.0f, 0.0f, 10.0f, 0.0f), "-");
                TRY_GP("gp.path.addline.null", pAddLine(NULL, 0.0f, 0.0f, 1.0f, 1.0f));
            }
            if (pAddRect) {
                emit_gp("gp.path.addrect.ok", pAddRect(p, 0.0f, 0.0f, 20.0f, 10.0f), "-");
                emit_gp("gp.path.addrect.zero", pAddRect(p, 0.0f, 0.0f, 0.0f, 0.0f), "-");
                emit_gp("gp.path.addrect.neg", pAddRect(p, 5.0f, 5.0f, -2.0f, 4.0f), "-");
            }
            if (pAddEll) emit_gp("gp.path.addell.ok", pAddEll(p, 0.0f, 0.0f, 10.0f, 10.0f), "-");
            if (pAddBez) emit_gp("gp.path.addbez.ok", pAddBez(p, 0, 0, 2, 5, 8, 5, 10, 0), "-");
            if (pAddPoly) {
                SW_GP_POINTF tri[3] = { {0,0}, {10,0}, {5,10} };
                emit_gp("gp.path.addpoly.3pts", pAddPoly(p, tri, 3), "-");
                emit_gp("gp.path.addpoly.2pts", pAddPoly(p, tri, 2), "-");
                emit_gp("gp.path.addpoly.0pts", pAddPoly(p, tri, 0), "-");
                TRY_GP("gp.path.addpoly.null_pts", pAddPoly(p, NULL, 3));
            }
            if (pAddCurve) {
                SW_GP_POINTF tri[3] = { {0,0}, {10,0}, {5,10} };
                emit_gp("gp.path.addcurve.3pts", pAddCurve(p, tri, 3), "-");
                emit_gp("gp.path.addcurve.2pts", pAddCurve(p, tri, 2), "-");
                TRY_GP("gp.path.addcurve.null_pts", pAddCurve(p, NULL, 3));
            }
            if (pGetPtCnt && pGetPathPts) {
                st = pGetPtCnt(p, &cnt);
                snprintf(ex, sizeof(ex), "cnt_gt0=%d", cnt > 0 ? 1 : 0);
                emit_gp("gp.path.ptcnt.filled", st, ex);
                SW_GP_POINTF small_pts[2];
                emit_gp("gp.path.getpts.mismatch", pGetPathPts(p, small_pts, 2), "-");
                TRY_GP("gp.path.getpts.null_pts", pGetPathPts(p, NULL, cnt));
            }
            pDelPath(p);
        }

        /* Clean rect path for deterministic bounds, hit-test, flatten, widen, region */
        if (pCreatePath(0, &path_rect) == 0 && path_rect && pAddRect) {
            pAddRect(path_rect, 10.0f, 20.0f, 30.0f, 40.0f);
            if (pGetPtCnt) {
                int cnt = 0;
                st = pGetPtCnt(path_rect, &cnt);
                snprintf(ex, sizeof(ex), "cnt=%d", cnt);
                emit_gp("gp.path.rect.ptcnt", st, ex);
            }
            if (pGetPathPts) {
                SW_GP_POINTF pts[4];
                st = pGetPathPts(path_rect, pts, 4);
                snprintf(ex, sizeof(ex), "p0=(%ld,%ld),p2=(%ld,%ld)",
                         q100(pts[0].X), q100(pts[0].Y), q100(pts[2].X), q100(pts[2].Y));
                emit_gp("gp.path.rect.getpts", st, ex);
            }
            if (pGetPathBnd) {
                SW_GP_RECTF bnd = {0};
                st = pGetPathBnd(path_rect, &bnd, NULL, NULL);
                snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld",
                         q100(bnd.X), q100(bnd.Y), q100(bnd.Width), q100(bnd.Height));
                emit_gp("gp.path.bounds.ident", st, ex);
                TRY_GP("gp.path.bounds.null_out", pGetPathBnd(path_rect, NULL, NULL, NULL));
            }
            if (pVisPathPt) {
                BOOL vis = FALSE;
                st = pVisPathPt(path_rect, 25.0f, 35.0f, gfx_img, &vis);
                snprintf(ex, sizeof(ex), "vis=%d", vis ? 1 : 0);
                emit_gp("gp.path.vis.inside", st, ex);
                st = pVisPathPt(path_rect, 5.0f, 5.0f, gfx_img, &vis);
                snprintf(ex, sizeof(ex), "vis=%d", vis ? 1 : 0);
                emit_gp("gp.path.vis.outside", st, ex);
                st = pVisPathPt(path_rect, 25.0f, 35.0f, NULL, &vis);
                snprintf(ex, sizeof(ex), "vis=%d", vis ? 1 : 0);
                emit_gp("gp.path.vis.null_gfx", st, ex);
                TRY_GP("gp.path.vis.null_out", pVisPathPt(path_rect, 25.0f, 35.0f, gfx_img, NULL));
            }
            if (pFlatPath) {
                void *pfp = NULL;
                if (pCreatePath(0, &pfp) == 0 && pfp && pAddEll) {
                    pAddEll(pfp, 0.0f, 0.0f, 20.0f, 20.0f);
                    st = pFlatPath(pfp, NULL, 0.25f);
                    int cnt = 0;
                    if (pGetPtCnt) pGetPtCnt(pfp, &cnt);
                    snprintf(ex, sizeof(ex), "cnt_gt10=%d", cnt > 10 ? 1 : 0);
                    emit_gp("gp.path.flatten.ell", st, ex);
                    pDelPath(pfp);
                }
                TRY_GP("gp.path.flatten.null", pFlatPath(NULL, NULL, 0.25f));
            }
            if (pWidenPath && pPen1 && pDelPen) {
                void *pw = NULL, *pen = NULL;
                if (pCreatePath(0, &pw) == 0 && pw && pAddLine && pPen1(0xFF000000u, 4.0f, 2 /* UnitPixel */, &pen) == 0 && pen) {
                    pAddLine(pw, 0.0f, 0.0f, 20.0f, 0.0f);
                    st = pWidenPath(pw, pen, NULL, 0.25f);
                    SW_GP_RECTF wb = {0};
                    if (st == 0 && pGetPathBnd) pGetPathBnd(pw, &wb, NULL, NULL);
                    snprintf(ex, sizeof(ex), "h_ge3=%d", wb.Height >= 3.0f ? 1 : 0);
                    emit_gp("gp.path.widen.line", st, ex);
                    emit_gp("gp.path.widen.null_pen", pWidenPath(pw, NULL, NULL, 0.25f), "-");
                    pDelPen(pen);
                    pDelPath(pw);
                }
                TRY_GP("gp.path.widen.null_path", pWidenPath(NULL, NULL, NULL, 0.25f));
            }
        }
        TRY_GP("gp.path.delete.null", pDelPath(NULL));
    }

    /* 1E. Region operations */
    if (pCreateReg && pCreateRegR && pCreateRegP && pDelReg && pCombRegR && pVisRegPt && pEmptyReg && pGetRegBnd) {
        void *r_inf = NULL, *r_rect = NULL, *r_path = NULL;
        BOOL b = FALSE;
        SW_GP_RECTF bnd = {0};

        st = pCreateReg(&r_inf);
        emit_gp("gp.reg.create.inf", st, r_inf ? "NONNULL" : "NULL");
        if (r_inf && gfx_img) {
            st = pEmptyReg(r_inf, gfx_img, &b);
            snprintf(ex, sizeof(ex), "empty=%d", b ? 1 : 0);
            emit_gp("gp.reg.empty.inf", st, ex);
        }

        SW_GP_RECTF rr = { 10.0f, 10.0f, 20.0f, 20.0f };
        st = pCreateRegR(&rr, &r_rect);
        emit_gp("gp.reg.create.rect", st, r_rect ? "NONNULL" : "NULL");
        TRY_GP("gp.reg.create.rect_null", pCreateRegR(NULL, &r_path));

        if (r_rect && gfx_img) {
            st = pEmptyReg(r_rect, gfx_img, &b);
            snprintf(ex, sizeof(ex), "empty=%d", b ? 1 : 0);
            emit_gp("gp.reg.empty.rect", st, ex);

            st = pVisRegPt(r_rect, 15.0f, 15.0f, gfx_img, &b);
            snprintf(ex, sizeof(ex), "vis=%d", b ? 1 : 0);
            emit_gp("gp.reg.vis.inside", st, ex);

            st = pVisRegPt(r_rect, 5.0f, 5.0f, gfx_img, &b);
            snprintf(ex, sizeof(ex), "vis=%d", b ? 1 : 0);
            emit_gp("gp.reg.vis.outside", st, ex);

            st = pGetRegBnd(r_rect, gfx_img, &bnd);
            snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld",
                     q100(bnd.X), q100(bnd.Y), q100(bnd.Width), q100(bnd.Height));
            emit_gp("gp.reg.bounds.rect", st, ex);

            SW_GP_RECTF r2 = { 15.0f, 15.0f, 20.0f, 20.0f };
            emit_gp("gp.reg.combine.union", pCombRegR(r_rect, &r2, 2 /* Union */), "-");
            st = pGetRegBnd(r_rect, gfx_img, &bnd);
            snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld",
                     q100(bnd.X), q100(bnd.Y), q100(bnd.Width), q100(bnd.Height));
            emit_gp("gp.reg.bounds.after_union", st, ex);

            emit_gp("gp.reg.combine.exclude", pCombRegR(r_rect, &r2, 4 /* Exclude */), "-");
            st = pVisRegPt(r_rect, 20.0f, 20.0f, gfx_img, &b);
            snprintf(ex, sizeof(ex), "vis=%d", b ? 1 : 0);
            emit_gp("gp.reg.vis.after_exclude", st, ex);

            emit_gp("gp.reg.combine.xor", pCombRegR(r_rect, &r2, 3 /* Xor */), "-");
            st = pVisRegPt(r_rect, 20.0f, 20.0f, gfx_img, &b);
            snprintf(ex, sizeof(ex), "vis=%d", b ? 1 : 0);
            emit_gp("gp.reg.vis.after_xor", st, ex);

            emit_gp("gp.reg.combine.complement", pCombRegR(r_rect, &rr, 5 /* Complement */), "-");
            emit_gp("gp.reg.combine.replace", pCombRegR(r_rect, &rr, 0 /* Replace */), "-");
            st = pVisRegPt(r_rect, 15.0f, 15.0f, gfx_img, &b);
            snprintf(ex, sizeof(ex), "vis=%d", b ? 1 : 0);
            emit_gp("gp.reg.vis.after_replace", st, ex);

            SW_GP_RECTF rdisj = { 100.0f, 100.0f, 5.0f, 5.0f };
            emit_gp("gp.reg.combine.intersect_empty", pCombRegR(r_rect, &rdisj, 1 /* Intersect */), "-");
            st = pEmptyReg(r_rect, gfx_img, &b);
            snprintf(ex, sizeof(ex), "empty=%d", b ? 1 : 0);
            emit_gp("gp.reg.empty.after_disj_isect", st, ex);

            emit_gp("gp.reg.combine.bad_mode", pCombRegR(r_rect, &r2, 99), "-");
            TRY_GP("gp.reg.combine.null_rect", pCombRegR(r_rect, NULL, 2));
        }

        if (path_rect) {
            st = pCreateRegP(path_rect, &r_path);
            emit_gp("gp.reg.create.path", st, r_path ? "NONNULL" : "NULL");
            if (r_path && gfx_img) {
                st = pVisRegPt(r_path, 20.0f, 30.0f, gfx_img, &b);
                snprintf(ex, sizeof(ex), "vis=%d", b ? 1 : 0);
                emit_gp("gp.reg.path.vis_in", st, ex);
                pDelReg(r_path); r_path = NULL;
            }
        }
        TRY_GP("gp.reg.create.path_null", pCreateRegP(NULL, &r_path));
        if (r_inf) pDelReg(r_inf);
        if (r_rect) pDelReg(r_rect);
        TRY_GP("gp.reg.delete.null", pDelReg(NULL));
    }
    if (path_rect && pDelPath) pDelPath(path_rect);

    /* 1F. Brushes & Pens */
    void *solid_br = NULL;
    if (pSolid && pDelBr) {
        st = pSolid(0xFF112233u, &solid_br);
        emit_gp("gp.brush.solid.ok", st, solid_br ? "NONNULL" : "NULL");
        TRY_GP("gp.brush.solid.null_out", pSolid(0xFF000000u, NULL));
        TRY_GP("gp.brush.delete.null", pDelBr(NULL));
    }
    if (pLineBr && pDelBr) {
        SW_GP_POINTF p1 = { 0.0f, 0.0f }, p2 = { 10.0f, 10.0f };
        void *lb = NULL;
        st = pLineBr(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, 0 /* WrapModeTile */, &lb);
        emit_gp("gp.brush.line.ok", st, lb ? "NONNULL" : "NULL");
        if (lb) { pDelBr(lb); lb = NULL; }
        st = pLineBr(&p1, &p1, 0xFFFF0000u, 0xFF0000FFu, 0, &lb);
        emit_gp("gp.brush.line.same_pts", st, lb ? "NONNULL" : "NULL");
        if (lb) { pDelBr(lb); lb = NULL; }
        st = pLineBr(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, 4 /* WrapModeClamp invalid for line */, &lb);
        emit_gp("gp.brush.line.bad_wrap", st, lb ? "NONNULL" : "NULL");
        if (lb) { pDelBr(lb); lb = NULL; }
        TRY_GP("gp.brush.line.null_p1", pLineBr(NULL, &p2, 0, 0, 0, &lb));
    }
    if (pPen1 && pPen2 && pDelPen) {
        void *pen = NULL, *pen2 = NULL;
        st = pPen1(0xFF000000u, 2.0f, 2, &pen);
        emit_gp("gp.pen.create1.ok", st, pen ? "NONNULL" : "NULL");
        st = pPen1(0xFF000000u, 0.0f, 2, &pen2);
        emit_gp("gp.pen.create1.w0", st, pen2 ? "NONNULL" : "NULL");
        if (pen2) { pDelPen(pen2); pen2 = NULL; }
        st = pPen1(0xFF000000u, -1.0f, 2, &pen2);
        emit_gp("gp.pen.create1.neg_w", st, pen2 ? "NONNULL" : "NULL");
        if (pen2) { pDelPen(pen2); pen2 = NULL; }
        TRY_GP("gp.pen.create1.null_out", pPen1(0, 1.0f, 2, NULL));

        if (solid_br) {
            st = pPen2(solid_br, 3.0f, 2, &pen2);
            emit_gp("gp.pen.create2.ok", st, pen2 ? "NONNULL" : "NULL");
            if (pen2) { pDelPen(pen2); pen2 = NULL; }
        }
        TRY_GP("gp.pen.create2.null_br", pPen2(NULL, 1.0f, 2, &pen2));

        if (pen) {
            if (pPenDash) {
                emit_gp("gp.pen.dash.dot", pPenDash(pen, 2), "-");
                emit_gp("gp.pen.dash.custom", pPenDash(pen, 5), "-");
                emit_gp("gp.pen.dash.bad", pPenDash(pen, 99), "-");
            }
            if (pPenComp) {
                float ok_c[4] = { 0.0f, 0.3f, 0.7f, 1.0f };
                float odd_c[3] = { 0.0f, 0.5f, 1.0f };
                float uns_c[4] = { 0.0f, 0.8f, 0.2f, 1.0f };
                float oor_c[2] = { -0.1f, 1.0f };
                emit_gp("gp.pen.comp.ok4", pPenComp(pen, ok_c, 4), "-");
                emit_gp("gp.pen.comp.odd3", pPenComp(pen, odd_c, 3), "-");
                emit_gp("gp.pen.comp.unsorted", pPenComp(pen, uns_c, 4), "-");
                emit_gp("gp.pen.comp.oor", pPenComp(pen, oor_c, 2), "-");
                emit_gp("gp.pen.comp.cnt0", pPenComp(pen, ok_c, 0), "-");
                TRY_GP("gp.pen.comp.null", pPenComp(pen, NULL, 2));
            }
            if (pPenSCap) {
                emit_gp("gp.pen.scap.round", pPenSCap(pen, 2), "-");
                emit_gp("gp.pen.scap.bad", pPenSCap(pen, 999), "-");
            }
            if (pPenECap) emit_gp("gp.pen.ecap.sq", pPenECap(pen, 1), "-");
            if (pPenJoin) {
                emit_gp("gp.pen.join.bevel", pPenJoin(pen, 1), "-");
                emit_gp("gp.pen.join.bad", pPenJoin(pen, 99), "-");
            }
            pDelPen(pen);
        }
        TRY_GP("gp.pen.delete.null", pDelPen(NULL));
    }

    /* 1G. StringFormat, FontFamily, Font, MeasureString, DrawString */
    if (pCreateSF && pDelSF && pSFDef && pSFTypo) {
        void *sf = NULL, *sf_def = NULL, *sf_typo = NULL;
        st = pCreateSF(0, 0, &sf);
        emit_gp("gp.sf.create.ok", st, sf ? "NONNULL" : "NULL");
        TRY_GP("gp.sf.create.null_out", pCreateSF(0, 0, NULL));
        st = pSFDef(&sf_def);
        emit_gp("gp.sf.gen_default", st, sf_def ? "NONNULL" : "NULL");
        st = pSFTypo(&sf_typo);
        emit_gp("gp.sf.gen_typo", st, sf_typo ? "NONNULL" : "NULL");

        if (sf) {
            if (pSFAlign) {
                emit_gp("gp.sf.align.center", pSFAlign(sf, 1), "-");
                emit_gp("gp.sf.align.bad", pSFAlign(sf, 99), "-");
            }
            if (pSFLAlign) {
                emit_gp("gp.sf.lalign.far", pSFLAlign(sf, 2), "-");
                emit_gp("gp.sf.lalign.bad", pSFLAlign(sf, 99), "-");
            }
            if (pSFFlags) emit_gp("gp.sf.flags.nowrap", pSFFlags(sf, 0x00001000), "-");
            if (pSFTrim) {
                emit_gp("gp.sf.trim.ellip", pSFTrim(sf, 3), "-");
                emit_gp("gp.sf.trim.bad", pSFTrim(sf, 99), "-");
            }
        }

        void *ff = NULL, *ff_bad = NULL, *fnt = NULL;
        if (pCreateFF && pDelFF) {
            st = pCreateFF(L"__NoSuchFontFamily_Sw19__", NULL, &ff_bad);
            emit_gp("gp.ff.missing", st, ff_bad ? "NONNULL" : "NULL");
            if (ff_bad) pDelFF(ff_bad);
            TRY_GP("gp.ff.null_name", pCreateFF(NULL, NULL, &ff_bad));
            TRY_GP("gp.ff.null_out", pCreateFF(L"Arial", NULL, NULL));
        }
        if (pGenSansFF) {
            st = pGenSansFF(&ff);
            emit_gp("gp.ff.generic_sans", st, ff ? "NONNULL" : "NULL");
        }
        if (!ff && pCreateFF) {
            pCreateFF(L"Arial", NULL, &ff);
        }
        if (ff && pCreateFont && pDelFont) {
            st = pCreateFont(ff, 12.0f, 0, 2 /* UnitPixel */, &fnt);
            emit_gp("gp.font.create.ok", st, fnt ? "NONNULL" : "NULL");
            void *ft = NULL;
            st = pCreateFont(ff, 0.0f, 0, 2, &ft);
            emit_gp("gp.font.create.sz0", st, ft ? "NONNULL" : "NULL");
            if (ft) { pDelFont(ft); ft = NULL; }
            st = pCreateFont(ff, -5.0f, 0, 2, &ft);
            emit_gp("gp.font.create.neg_sz", st, ft ? "NONNULL" : "NULL");
            if (ft) { pDelFont(ft); ft = NULL; }
            TRY_GP("gp.font.create.null_ff", pCreateFont(NULL, 12.0f, 0, 2, &ft));
            TRY_GP("gp.font.create.null_out", pCreateFont(ff, 12.0f, 0, 2, NULL));
        }

        if (gfx_img && fnt && pMeasStr) {
            SW_GP_RECTF layout = { 0.0f, 0.0f, 200.0f, 100.0f };
            SW_GP_RECTF b_def = {0}, b_typ = {0}, b_cust = {0}, b_null = {0};
            int cf = 0, lf = 0;

            st = pMeasStr(gfx_img, L"Hello", 5, fnt, &layout, sf_def, &b_def, &cf, &lf);
            snprintf(ex, sizeof(ex), "w_gt0=%d,h_gt0=%d,cf=%d,lf=%d",
                     b_def.Width > 0.0f ? 1 : 0, b_def.Height > 0.0f ? 1 : 0, cf, lf);
            emit_gp("gp.meas.gen_def", st, ex);

            cf = 0; lf = 0;
            st = pMeasStr(gfx_img, L"Hello", 5, fnt, &layout, sf_typo, &b_typ, &cf, &lf);
            snprintf(ex, sizeof(ex), "w_gt0=%d,typ_le_def=%d,cf=%d,lf=%d",
                     b_typ.Width > 0.0f ? 1 : 0, b_typ.Width <= b_def.Width + 0.01f ? 1 : 0, cf, lf);
            emit_gp("gp.meas.gen_typo", st, ex);

            cf = 0; lf = 0;
            st = pMeasStr(gfx_img, L"Hello", -1, fnt, &layout, sf, &b_cust, &cf, &lf);
            snprintf(ex, sizeof(ex), "w_gt0=%d,cf=%d,lf=%d", b_cust.Width > 0.0f ? 1 : 0, cf, lf);
            emit_gp("gp.meas.custom_lenm1", st, ex);

            cf = 0; lf = 0;
            st = pMeasStr(gfx_img, L"Hello", 5, fnt, &layout, NULL, &b_null, &cf, &lf);
            snprintf(ex, sizeof(ex), "w_gt0=%d,cf=%d,lf=%d", b_null.Width > 0.0f ? 1 : 0, cf, lf);
            emit_gp("gp.meas.null_sf", st, ex);

            cf = -1; lf = -1;
            st = pMeasStr(gfx_img, L"", 0, fnt, &layout, sf_def, &b_null, &cf, &lf);
            snprintf(ex, sizeof(ex), "cf=%d,lf=%d", cf, lf);
            emit_gp("gp.meas.empty", st, ex);

            TRY_GP("gp.meas.null_gfx", pMeasStr(NULL, L"Hi", 2, fnt, &layout, sf_def, &b_null, NULL, NULL));
            TRY_GP("gp.meas.null_str", pMeasStr(gfx_img, NULL, 2, fnt, &layout, sf_def, &b_null, NULL, NULL));
            TRY_GP("gp.meas.null_fnt", pMeasStr(gfx_img, L"Hi", 2, NULL, &layout, sf_def, &b_null, NULL, NULL));
            TRY_GP("gp.meas.null_lay", pMeasStr(gfx_img, L"Hi", 2, fnt, NULL, sf_def, &b_null, NULL, NULL));
            TRY_GP("gp.meas.null_out", pMeasStr(gfx_img, L"Hi", 2, fnt, &layout, sf_def, NULL, NULL, NULL));
        }

        if (gfx_img && fnt && solid_br && pDrawStr) {
            SW_GP_RECTF layout = { 0.0f, 0.0f, 16.0f, 16.0f };
            emit_gp("gp.drawstr.gen_def", pDrawStr(gfx_img, L"A", 1, fnt, &layout, sf_def, solid_br), "-");
            emit_gp("gp.drawstr.gen_typo", pDrawStr(gfx_img, L"A", 1, fnt, &layout, sf_typo, solid_br), "-");
            emit_gp("gp.drawstr.custom_sf", pDrawStr(gfx_img, L"A", -1, fnt, &layout, sf, solid_br), "-");
            emit_gp("gp.drawstr.null_sf", pDrawStr(gfx_img, L"A", 1, fnt, &layout, NULL, solid_br), "-");
            TRY_GP("gp.drawstr.null_gfx", pDrawStr(NULL, L"A", 1, fnt, &layout, sf_def, solid_br));
            TRY_GP("gp.drawstr.null_fnt", pDrawStr(gfx_img, L"A", 1, NULL, &layout, sf_def, solid_br));
            TRY_GP("gp.drawstr.null_br", pDrawStr(gfx_img, L"A", 1, fnt, &layout, sf_def, NULL));
        }

        if (fnt && pDelFont) pDelFont(fnt);
        if (ff && pDelFF) pDelFF(ff);
        if (sf) pDelSF(sf);
        if (sf_def) pDelSF(sf_def);
        if (sf_typo) pDelSF(sf_typo);
        TRY_GP("gp.sf.delete.null", pDelSF(NULL));
    }

    /* 1H. ImageAttributes & PropertyItem */
    if (pCreateIA && pDispIA) {
        void *ia = NULL;
        st = pCreateIA(&ia);
        emit_gp("gp.ia.create.ok", st, ia ? "NONNULL" : "NULL");
        TRY_GP("gp.ia.create.null_out", pCreateIA(NULL));
        if (ia) {
            if (pSetIACMat) {
                SW_GP_COLORMATRIX cm;
                memset(&cm, 0, sizeof(cm));
                cm.m[0][0] = cm.m[1][1] = cm.m[2][2] = cm.m[3][3] = cm.m[4][4] = 1.0f;
                emit_gp("gp.ia.cmat.ident", pSetIACMat(ia, 0, TRUE, &cm, NULL, 0), "-");
                emit_gp("gp.ia.cmat.disable", pSetIACMat(ia, 0, FALSE, NULL, NULL, 0), "-");
                emit_gp("gp.ia.cmat.null_en", pSetIACMat(ia, 0, TRUE, NULL, NULL, 0), "-");
                emit_gp("gp.ia.cmat.bad_type", pSetIACMat(ia, 99, TRUE, &cm, NULL, 0), "-");
                emit_gp("gp.ia.cmat.bad_flags", pSetIACMat(ia, 0, TRUE, &cm, NULL, 99), "-");
            }
            if (pSetIARemap) {
                SW_GP_COLORMAP map = { 0xFF000000u, 0xFFFFFFFFu };
                emit_gp("gp.ia.remap.ok1", pSetIARemap(ia, 0, TRUE, 1, &map), "-");
                emit_gp("gp.ia.remap.cnt0", pSetIARemap(ia, 0, TRUE, 0, &map), "-");
                emit_gp("gp.ia.remap.null_en", pSetIARemap(ia, 0, TRUE, 1, NULL), "-");
                emit_gp("gp.ia.remap.disable", pSetIARemap(ia, 0, FALSE, 0, NULL), "-");
                emit_gp("gp.ia.remap.bad_type", pSetIARemap(ia, 99, TRUE, 1, &map), "-");
            }
            emit_gp("gp.ia.dispose.ok", pDispIA(ia), "-");
        }
        TRY_GP("gp.ia.dispose.null", pDispIA(NULL));
    }

    if (bmp && pSetProp && pGetPropSz && pGetProp) {
        char pval[] = "Sw19Tag";
        SW_GP_PROPITEM pi;
        pi.id = 0x5099u;
        pi.length = (ULONG)sizeof(pval);
        pi.type = 2 /* PropertyTagTypeASCII */;
        pi.value = pval;
        emit_gp("gp.prop.set.ok", pSetProp(bmp, &pi), "-");
        UINT psz = 0;
        st = pGetPropSz(bmp, 0x5099u, &psz);
        snprintf(ex, sizeof(ex), "sz_ge=%d", psz >= sizeof(SW_GP_PROPITEM) + sizeof(pval) ? 1 : 0);
        emit_gp("gp.prop.getsz.ok", st, ex);
        if (st == 0 && psz > 0 && psz <= 512) {
            BYTE pbuf[512];
            memset(pbuf, 0, sizeof(pbuf));
            st = pGetProp(bmp, 0x5099u, psz, (SW_GP_PROPITEM *)pbuf);
            SW_GP_PROPITEM *out = (SW_GP_PROPITEM *)pbuf;
            int eq = (st == 0 && out->id == 0x5099u && out->length == sizeof(pval) &&
                      out->value && memcmp(out->value, pval, sizeof(pval)) == 0);
            snprintf(ex, sizeof(ex), "eq=%d,type=%u", eq, (unsigned)out->type);
            emit_gp("gp.prop.get.ok", st, ex);
            emit_gp("gp.prop.get.short_buf", pGetProp(bmp, 0x5099u, 4, (SW_GP_PROPITEM *)pbuf), "-");
        }
        emit_gp("gp.prop.getsz.missing", pGetPropSz(bmp, 0x509Au, &psz), "-");
        TRY_GP("gp.prop.set.null_img", pSetProp(NULL, &pi));
        TRY_GP("gp.prop.set.null_pi", pSetProp(bmp, NULL));
        TRY_GP("gp.prop.getsz.null_out", pGetPropSz(bmp, 0x5099u, NULL));
    }

    if (solid_br && pDelBr) pDelBr(solid_br);
    if (gfx_img && pDelGfx) pDelGfx(gfx_img);
    if (bmp && pDispImg) pDispImg(bmp);
    if (memdc && pDeleteDC) pDeleteDC(memdc);
    pShutdown(gp_tok);
    emit("gp.shutdown.ok", "0", "-", "-");
}

/* =========================================================================
 * Section 2: Direct2D Software/Factory Geometry & Matrix (d2d1.dll)
 * ========================================================================= */
static const GUID SW_IID_ID2D1Factory =
    { 0x06152247u, 0x6f50u, 0x465au, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID SW_IID_BAD =
    { 0x11111111u, 0x2222u, 0x3333u, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };

static void probe_sec2_d2d1(void)
{
    typedef HRESULT (WINAPI *fn_D2DCreateFactory)(UINT, const GUID *, const void *, void **);
    typedef void    (WINAPI *fn_D2DMakeRot)(float, SW_D2D_PT, SW_D2D_MAT *);
    typedef void    (WINAPI *fn_D2DMakeSkew)(float, float, SW_D2D_PT, SW_D2D_MAT *);
    typedef BOOL    (WINAPI *fn_D2DIsMatInv)(const SW_D2D_MAT *);
    typedef BOOL    (WINAPI *fn_D2DInvMat)(SW_D2D_MAT *);

    /* ID2D1Factory vtable slots (after IUnknown 0..2):
     * 3: ReloadSystemMetrics, 4: GetDesktopDpi,
     * 5: CreateRectangleGeometry, 6: CreateRoundedRectangleGeometry,
     * 7: CreateEllipseGeometry, 8: CreateGeometryGroup,
     * 9: CreateTransformedGeometry, 10: CreatePathGeometry,
     * 11: CreateStrokeStyle */
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateRectG)(void *, const SW_D2D_RECT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateRRectG)(void *, const SW_D2D_RRECT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateEllG)(void *, const SW_D2D_ELLIPSE *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateGrpG)(void *, UINT32, void **, UINT32, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateXformG)(void *, void *, const SW_D2D_MAT *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreatePathG)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateStroke)(void *, const SW_D2D_STROKE_PROPS *, const float *, UINT32, void **);

    /* ID2D1Geometry vtable slots (IUnknown 0..2, ID2D1Resource::GetFactory 3):
     * 4: GetBounds, 5: GetWidenedBounds, 6: StrokeContainsPoint,
     * 7: FillContainsPoint, 8: CompareWithGeometry, ...,
     * 13: ComputeArea, 14: ComputeLength, 15: ComputePointAtLength */
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetBounds)(void *, const SW_D2D_MAT *, SW_D2D_RECT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetWidenedBounds)(void *, float, void *, const SW_D2D_MAT *, float, SW_D2D_RECT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_StrokeContains)(void *, SW_D2D_PT, float, void *, const SW_D2D_MAT *, float, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_FillContains)(void *, SW_D2D_PT, const SW_D2D_MAT *, float, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CompareGeom)(void *, void *, const SW_D2D_MAT *, float, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ComputeArea)(void *, const SW_D2D_MAT *, float, float *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ComputeLen)(void *, const SW_D2D_MAT *, float, float *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ComputePtAtLen)(void *, float, const SW_D2D_MAT *, float, SW_D2D_PT *, SW_D2D_PT *);

    /* ID2D1PathGeometry slots (after ID2D1Geometry 4..16):
     * 17: Open, 18: Stream, 19: GetSegmentCount, 20: GetFigureCount */
    typedef HRESULT (STDMETHODCALLTYPE *fn_PathOpen)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PathGetCount)(void *, UINT32 *);

    /* ID2D1GeometrySink slots (IUnknown 0..2):
     * 3: SetFillMode, 4: SetSegmentFlags, 5: BeginFigure, 6: AddLines,
     * 7: AddBeziers, 8: EndFigure, 9: Close, 10: AddLine, 11: AddBezier */
    typedef void    (STDMETHODCALLTYPE *fn_SinkSetFM)(void *, UINT32);
    typedef void    (STDMETHODCALLTYPE *fn_SinkBegin)(void *, SW_D2D_PT, UINT32);
    typedef void    (STDMETHODCALLTYPE *fn_SinkAddLines)(void *, const SW_D2D_PT *, UINT32);
    typedef void    (STDMETHODCALLTYPE *fn_SinkEnd)(void *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SinkClose)(void *);
    typedef void    (STDMETHODCALLTYPE *fn_SinkAddLine)(void *, SW_D2D_PT);
    typedef void    (STDMETHODCALLTYPE *fn_SinkAddBez)(void *, const SW_D2D_BEZIER *);

    /* Specialized geometry getters (slot 17+) */
    typedef void   (STDMETHODCALLTYPE *fn_GetRect)(void *, SW_D2D_RECT *);
    typedef void   (STDMETHODCALLTYPE *fn_GetRRect)(void *, SW_D2D_RRECT *);
    typedef void   (STDMETHODCALLTYPE *fn_GetEll)(void *, SW_D2D_ELLIPSE *);
    typedef void   (STDMETHODCALLTYPE *fn_GetXform)(void *, SW_D2D_MAT *);
    typedef UINT32 (STDMETHODCALLTYPE *fn_GrpU32)(void *);

    /* ID2D1StrokeStyle slots (IUnknown 0..2, GetFactory 3):
     * 4: GetStartCap, 5: GetEndCap, 6: GetDashCap, 7: GetMiterLimit,
     * 8: GetLineJoin, 9: GetDashOffset, 10: GetDashStyle, 11: GetDashesCount, 12: GetDashes */
    typedef UINT32 (STDMETHODCALLTYPE *fn_SSU32)(void *);
    typedef float  (STDMETHODCALLTYPE *fn_SSFlt)(void *);
    typedef void   (STDMETHODCALLTYPE *fn_SSGetDashes)(void *, float *, UINT32);

    fn_D2DCreateFactory pCreate = (fn_D2DCreateFactory)gpa(L"d2d1.dll", "D2D1CreateFactory");
    fn_D2DMakeRot       pRot    = (fn_D2DMakeRot)gpa(L"d2d1.dll", "D2D1MakeRotateMatrix");
    fn_D2DMakeSkew      pSkew   = (fn_D2DMakeSkew)gpa(L"d2d1.dll", "D2D1MakeSkewMatrix");
    fn_D2DIsMatInv      pIsInv  = (fn_D2DIsMatInv)gpa(L"d2d1.dll", "D2D1IsMatrixInvertible");
    fn_D2DInvMat        pInv    = (fn_D2DInvMat)gpa(L"d2d1.dll", "D2D1InvertMatrix");

    char ex[192];
    if (!pCreate) {
        emit("d2d.init", "SKIP", "-", "missing_d2d1");
        return;
    }

    /* 2A. Matrix exports */
    if (pRot) {
        SW_D2D_MAT m = {0};
        SW_D2D_PT orig = { 0.0f, 0.0f }, ctr = { 10.0f, 20.0f };
        pRot(0.0f, orig, &m);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                 q100(m._11), q100(m._12), q100(m._21), q100(m._22), q100(m._31), q100(m._32));
        emit("d2d.mat.rot.0", "void", "-", ex);

        pRot(90.0f, orig, &m);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                 q100(m._11), q100(m._12), q100(m._21), q100(m._22), q100(m._31), q100(m._32));
        emit("d2d.mat.rot.90", "void", "-", ex);

        pRot(180.0f, orig, &m);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld", q100(m._11), q100(m._12), q100(m._21), q100(m._22));
        emit("d2d.mat.rot.180", "void", "-", ex);

        pRot(90.0f, ctr, &m);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                 q100(m._11), q100(m._12), q100(m._21), q100(m._22), q100(m._31), q100(m._32));
        emit("d2d.mat.rot.90_ctr", "void", "-", ex);
    }
    if (pSkew) {
        SW_D2D_MAT m = {0};
        SW_D2D_PT orig = { 0.0f, 0.0f };
        pSkew(45.0f, 0.0f, orig, &m);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                 q100(m._11), q100(m._12), q100(m._21), q100(m._22), q100(m._31), q100(m._32));
        emit("d2d.mat.skew.45_0", "void", "-", ex);

        pSkew(0.0f, 45.0f, orig, &m);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld", q100(m._11), q100(m._12), q100(m._21), q100(m._22));
        emit("d2d.mat.skew.0_45", "void", "-", ex);
    }
    if (pIsInv && pInv) {
        SW_D2D_MAT mi = { 1, 0, 0, 1, 0, 0 };
        SW_D2D_MAT ms = { 2, 0, 0, 4, 10, 20 };
        SW_D2D_MAT m0 = { 1, 2, 2, 4, 5, 6 };
        emit("d2d.mat.is_inv.ident", pIsInv(&mi) ? "1" : "0", "-", "-");
        emit("d2d.mat.is_inv.scale", pIsInv(&ms) ? "1" : "0", "-", "-");
        emit("d2d.mat.is_inv.singular", pIsInv(&m0) ? "1" : "0", "-", "-");
        BOOL ok = pInv(&ms);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,%ld,%ld",
                 q100(ms._11), q100(ms._12), q100(ms._21), q100(ms._22), q100(ms._31), q100(ms._32));
        emit("d2d.mat.inv.scale", ok ? "1" : "0", "-", ex);
        emit("d2d.mat.inv.singular", pInv(&m0) ? "1" : "0", "-", "-");
    }

    /* 2B. Factory creation */
    void *fac = NULL, *fac_mt = NULL, *fac_bad = NULL;
    HRESULT hr = pCreate(0 /* SINGLE_THREADED */, &SW_IID_ID2D1Factory, NULL, &fac);
    emit_hr("d2d.fac.single", hr, fac ? "NONNULL" : "NULL");
    hr = pCreate(1 /* MULTI_THREADED */, &SW_IID_ID2D1Factory, NULL, &fac_mt);
    emit_hr("d2d.fac.multi", hr, fac_mt ? "NONNULL" : "NULL");
    if (fac_mt) com_release(fac_mt);
    hr = pCreate(99, &SW_IID_ID2D1Factory, NULL, &fac_bad);
    emit_hr("d2d.fac.bad_type", hr, fac_bad ? "NONNULL" : "NULL");
    if (fac_bad) { com_release(fac_bad); fac_bad = NULL; }
    hr = pCreate(0, &SW_IID_BAD, NULL, &fac_bad);
    emit_hr("d2d.fac.bad_iid", hr, fac_bad ? "NONNULL" : "NULL");
    if (fac_bad) { com_release(fac_bad); fac_bad = NULL; }
    TRY_HR("d2d.fac.null_out", pCreate(0, &SW_IID_ID2D1Factory, NULL, NULL));
    if (!fac) return;

    /* 2C. PathGeometry + GeometrySink */
    void *pg_empty = NULL, *pg_sq = NULL, *pg_bez = NULL;
    hr = COM_FN(fn_CreatePathG, fac, 10)(fac, &pg_empty);
    emit_hr("d2d.path.create.empty", hr, pg_empty ? "NONNULL" : "NULL");
    TRY_HR("d2d.path.create.null_out", COM_FN(fn_CreatePathG, fac, 10)(fac, NULL));

    if (pg_empty) {
        UINT32 fc = 99, sc = 99;
        float area = -1.0f, len = -1.0f;
        hr = COM_FN(fn_PathGetCount, pg_empty, 20)(pg_empty, &fc);
        snprintf(ex, sizeof(ex), "fc=%u", fc);
        emit_hr("d2d.path.empty.figcnt", hr, ex);
        hr = COM_FN(fn_PathGetCount, pg_empty, 19)(pg_empty, &sc);
        snprintf(ex, sizeof(ex), "sc=%u", sc);
        emit_hr("d2d.path.empty.segcnt", hr, ex);
        hr = COM_FN(fn_ComputeArea, pg_empty, 13)(pg_empty, NULL, 0.25f, &area);
        snprintf(ex, sizeof(ex), "area=%ld", q100(area));
        emit_hr("d2d.path.empty.area", hr, ex);
        hr = COM_FN(fn_ComputeLen, pg_empty, 14)(pg_empty, NULL, 0.25f, &len);
        snprintf(ex, sizeof(ex), "len=%ld", q100(len));
        emit_hr("d2d.path.empty.len", hr, ex);
        TRY_HR("d2d.path.empty.figcnt_null", COM_FN(fn_PathGetCount, pg_empty, 20)(pg_empty, NULL));
        TRY_HR("d2d.path.empty.segcnt_null", COM_FN(fn_PathGetCount, pg_empty, 19)(pg_empty, NULL));
        void *esink = NULL;
        if (SUCCEEDED(COM_FN(fn_PathOpen, pg_empty, 17)(pg_empty, &esink)) && esink) {
            hr = COM_FN(fn_SinkClose, esink, 9)(esink);
            emit_hr("d2d.path.closed_empty.close", hr, "-");
            com_release(esink);
            fc = 99; sc = 99; area = -1.0f; len = -1.0f;
            hr = COM_FN(fn_PathGetCount, pg_empty, 20)(pg_empty, &fc);
            snprintf(ex, sizeof(ex), "fc=%u", fc);
            emit_hr("d2d.path.closed_empty.figcnt", hr, ex);
            hr = COM_FN(fn_PathGetCount, pg_empty, 19)(pg_empty, &sc);
            snprintf(ex, sizeof(ex), "sc=%u", sc);
            emit_hr("d2d.path.closed_empty.segcnt", hr, ex);
            hr = COM_FN(fn_ComputeArea, pg_empty, 13)(pg_empty, NULL, 0.25f, &area);
            snprintf(ex, sizeof(ex), "area=%ld", q100(area));
            emit_hr("d2d.path.closed_empty.area", hr, ex);
            hr = COM_FN(fn_ComputeLen, pg_empty, 14)(pg_empty, NULL, 0.25f, &len);
            snprintf(ex, sizeof(ex), "len=%ld", q100(len));
            emit_hr("d2d.path.closed_empty.len", hr, ex);
        }
        com_release(pg_empty);
    }

    hr = COM_FN(fn_CreatePathG, fac, 10)(fac, &pg_sq);
    if (SUCCEEDED(hr) && pg_sq) {
        void *sink = NULL;
        hr = COM_FN(fn_PathOpen, pg_sq, 17)(pg_sq, &sink);
        emit_hr("d2d.path.sq.open", hr, sink ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && sink) {
            SW_D2D_PT p0 = { 0.0f, 0.0f }, p1 = { 10.0f, 0.0f };
            SW_D2D_PT pts[2] = { { 10.0f, 10.0f }, { 0.0f, 10.0f } };
            COM_FN(fn_SinkSetFM, sink, 3)(sink, 0 /* ALTERNATE */);
            COM_FN(fn_SinkBegin, sink, 5)(sink, p0, 0 /* FILLED */);
            COM_FN(fn_SinkAddLine, sink, 10)(sink, p1);
            COM_FN(fn_SinkAddLines, sink, 6)(sink, pts, 2);
            COM_FN(fn_SinkEnd, sink, 8)(sink, 1 /* CLOSED */);
            hr = COM_FN(fn_SinkClose, sink, 9)(sink);
            emit_hr("d2d.path.sq.close", hr, "-");
            com_release(sink);
            sink = NULL;
        }
        /* Re-opening a closed PathGeometry */
        hr = COM_FN(fn_PathOpen, pg_sq, 17)(pg_sq, &sink);
        emit_hr("d2d.path.sq.reopen", hr, sink ? "NONNULL" : "NULL");
        if (sink) com_release(sink);

        UINT32 fc = 0, sc = 0;
        float area = 0.0f, len = 0.0f;
        SW_D2D_RECT bnd = {0};
        BOOL hit = FALSE;
        SW_D2D_PT pt_in = { 5.0f, 5.0f }, pt_out = { 20.0f, 5.0f }, pt_edge = { 0.0f, 5.0f };
        SW_D2D_PT pt_at = {0}, tan_at = {0};

        hr = COM_FN(fn_PathGetCount, pg_sq, 20)(pg_sq, &fc);
        snprintf(ex, sizeof(ex), "fc=%u", fc);
        emit_hr("d2d.path.sq.figcnt", hr, ex);

        hr = COM_FN(fn_PathGetCount, pg_sq, 19)(pg_sq, &sc);
        snprintf(ex, sizeof(ex), "sc=%u", sc);
        emit_hr("d2d.path.sq.segcnt", hr, ex);

        hr = COM_FN(fn_ComputeArea, pg_sq, 13)(pg_sq, NULL, 0.25f, &area);
        snprintf(ex, sizeof(ex), "area=%ld", q10(area));
        emit_hr("d2d.path.sq.area", hr, ex);

        hr = COM_FN(fn_ComputeLen, pg_sq, 14)(pg_sq, NULL, 0.25f, &len);
        snprintf(ex, sizeof(ex), "len=%ld", q10(len));
        emit_hr("d2d.path.sq.len", hr, ex);

        hr = COM_FN(fn_GetBounds, pg_sq, 4)(pg_sq, NULL, &bnd);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld",
                 q100(bnd.left), q100(bnd.top), q100(bnd.right), q100(bnd.bottom));
        emit_hr("d2d.path.sq.bounds", hr, ex);

        hr = COM_FN(fn_FillContains, pg_sq, 7)(pg_sq, pt_in, NULL, 0.25f, &hit);
        snprintf(ex, sizeof(ex), "hit=%d", hit ? 1 : 0);
        emit_hr("d2d.path.sq.fill_in", hr, ex);

        hr = COM_FN(fn_FillContains, pg_sq, 7)(pg_sq, pt_out, NULL, 0.25f, &hit);
        snprintf(ex, sizeof(ex), "hit=%d", hit ? 1 : 0);
        emit_hr("d2d.path.sq.fill_out", hr, ex);

        hr = COM_FN(fn_StrokeContains, pg_sq, 6)(pg_sq, pt_edge, 2.0f, NULL, NULL, 0.25f, &hit);
        snprintf(ex, sizeof(ex), "hit=%d", hit ? 1 : 0);
        emit_hr("d2d.path.sq.stroke_edge", hr, ex);

        hr = COM_FN(fn_StrokeContains, pg_sq, 6)(pg_sq, pt_in, 2.0f, NULL, NULL, 0.25f, &hit);
        snprintf(ex, sizeof(ex), "hit=%d", hit ? 1 : 0);
        emit_hr("d2d.path.sq.stroke_ctr", hr, ex);

        hr = COM_FN(fn_ComputePtAtLen, pg_sq, 15)(pg_sq, 5.0f, NULL, 0.25f, &pt_at, &tan_at);
        snprintf(ex, sizeof(ex), "p=(%ld,%ld),t=(%ld,%ld)",
                 q10(pt_at.x), q10(pt_at.y), q10(tan_at.x), q10(tan_at.y));
        emit_hr("d2d.path.sq.pt_at_len5", hr, ex);
    }

    /* Bezier path */
    hr = COM_FN(fn_CreatePathG, fac, 10)(fac, &pg_bez);
    if (SUCCEEDED(hr) && pg_bez) {
        void *sink = NULL;
        if (SUCCEEDED(COM_FN(fn_PathOpen, pg_bez, 17)(pg_bez, &sink)) && sink) {
            SW_D2D_PT p0 = { 0.0f, 0.0f };
            SW_D2D_BEZIER bz = { { 0.0f, 10.0f }, { 10.0f, 10.0f }, { 10.0f, 0.0f } };
            COM_FN(fn_SinkBegin, sink, 5)(sink, p0, 0);
            COM_FN(fn_SinkAddBez, sink, 11)(sink, &bz);
            COM_FN(fn_SinkEnd, sink, 8)(sink, 1);
            hr = COM_FN(fn_SinkClose, sink, 9)(sink);
            emit_hr("d2d.path.bez.close", hr, "-");
            com_release(sink);
        }
        UINT32 fc = 0, sc = 0;
        float area = 0.0f, len = 0.0f;
        COM_FN(fn_PathGetCount, pg_bez, 20)(pg_bez, &fc);
        COM_FN(fn_PathGetCount, pg_bez, 19)(pg_bez, &sc);
        hr = COM_FN(fn_ComputeArea, pg_bez, 13)(pg_bez, NULL, 0.25f, &area);
        COM_FN(fn_ComputeLen, pg_bez, 14)(pg_bez, NULL, 0.25f, &len);
        snprintf(ex, sizeof(ex), "fc=%u,sc=%u,area_gt50=%d,len_gt25=%d",
                 fc, sc, area > 50.0f ? 1 : 0, len > 25.0f ? 1 : 0);
        emit_hr("d2d.path.bez.metrics", hr, ex);
        com_release(pg_bez);
    }

    /* 2D. Rectangle, RoundedRectangle, Ellipse, Transformed, Group, Compare */
    void *rg1 = NULL, *rg2 = NULL, *rg_in = NULL, *rg_disj = NULL;
    SW_D2D_RECT r1 = { 0.0f, 0.0f, 20.0f, 10.0f };
    SW_D2D_RECT r2 = { 10.0f, 0.0f, 30.0f, 10.0f };
    SW_D2D_RECT r_in = { 2.0f, 2.0f, 8.0f, 8.0f };
    SW_D2D_RECT r_disj = { 50.0f, 50.0f, 60.0f, 60.0f };

    hr = COM_FN(fn_CreateRectG, fac, 5)(fac, &r1, &rg1);
    emit_hr("d2d.rect.create.ok", hr, rg1 ? "NONNULL" : "NULL");
    TRY_HR("d2d.rect.create.null_r", COM_FN(fn_CreateRectG, fac, 5)(fac, NULL, &rg2));
    TRY_HR("d2d.rect.create.null_out", COM_FN(fn_CreateRectG, fac, 5)(fac, &r1, NULL));

    if (rg1) {
        SW_D2D_RECT gr = {0}, bnd = {0};
        float area = 0.0f, len = 0.0f;
        COM_FN(fn_GetRect, rg1, 17)(rg1, &gr);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld", q100(gr.left), q100(gr.top), q100(gr.right), q100(gr.bottom));
        emit("d2d.rect.getrect", "void", "-", ex);

        hr = COM_FN(fn_GetBounds, rg1, 4)(rg1, NULL, &bnd);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld", q100(bnd.left), q100(bnd.top), q100(bnd.right), q100(bnd.bottom));
        emit_hr("d2d.rect.bounds", hr, ex);

        hr = COM_FN(fn_ComputeArea, rg1, 13)(rg1, NULL, 0.25f, &area);
        snprintf(ex, sizeof(ex), "area=%ld", q10(area));
        emit_hr("d2d.rect.area", hr, ex);

        hr = COM_FN(fn_ComputeLen, rg1, 14)(rg1, NULL, 0.25f, &len);
        snprintf(ex, sizeof(ex), "len=%ld", q10(len));
        emit_hr("d2d.rect.len", hr, ex);

        SW_D2D_RECT wb = {0};
        hr = COM_FN(fn_GetWidenedBounds, rg1, 5)(rg1, 4.0f, NULL, NULL, 0.25f, &wb);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld", q100(wb.left), q100(wb.top), q100(wb.right), q100(wb.bottom));
        emit_hr("d2d.rect.widened_bounds", hr, ex);
    }
    {
        SW_D2D_RECT rinv = { 20.0f, 10.0f, 0.0f, 0.0f };
        void *rgi = NULL;
        hr = COM_FN(fn_CreateRectG, fac, 5)(fac, &rinv, &rgi);
        emit_hr("d2d.rect.inverted.create", hr, rgi ? "NONNULL" : "NULL");
        if (rgi) {
            SW_D2D_RECT bnd = {0};
            float area = 0.0f;
            hr = COM_FN(fn_GetBounds, rgi, 4)(rgi, NULL, &bnd);
            COM_FN(fn_ComputeArea, rgi, 13)(rgi, NULL, 0.25f, &area);
            snprintf(ex, sizeof(ex), "bnd=%ld,%ld,%ld,%ld,area=%ld",
                     q100(bnd.left), q100(bnd.top), q100(bnd.right), q100(bnd.bottom), q10(area));
            emit_hr("d2d.rect.inverted.metrics", hr, ex);
            com_release(rgi);
        }
    }

    /* RoundedRectangle */
    void *rrg = NULL;
    SW_D2D_RRECT rr = { { 0.0f, 0.0f, 20.0f, 10.0f }, 2.0f, 2.0f };
    hr = COM_FN(fn_CreateRRectG, fac, 6)(fac, &rr, &rrg);
    emit_hr("d2d.rrect.create.ok", hr, rrg ? "NONNULL" : "NULL");
    TRY_HR("d2d.rrect.create.null_out", COM_FN(fn_CreateRRectG, fac, 6)(fac, &rr, NULL));
    if (rrg) {
        SW_D2D_RRECT grr = {0};
        float area = 0.0f;
        COM_FN(fn_GetRRect, rrg, 17)(rrg, &grr);
        hr = COM_FN(fn_ComputeArea, rrg, 13)(rrg, NULL, 0.25f, &area);
        snprintf(ex, sizeof(ex), "rx=%ld,ry=%ld,area_lt200=%d,area_gt190=%d",
                 q100(grr.radiusX), q100(grr.radiusY), area < 200.0f ? 1 : 0, area > 190.0f ? 1 : 0);
        emit_hr("d2d.rrect.metrics", hr, ex);
        com_release(rrg);
    }

    /* Ellipse */
    void *eg = NULL;
    SW_D2D_ELLIPSE ell = { { 10.0f, 10.0f }, 10.0f, 5.0f };
    hr = COM_FN(fn_CreateEllG, fac, 7)(fac, &ell, &eg);
    emit_hr("d2d.ell.create.ok", hr, eg ? "NONNULL" : "NULL");
    TRY_HR("d2d.ell.create.null_out", COM_FN(fn_CreateEllG, fac, 7)(fac, &ell, NULL));
    if (eg) {
        SW_D2D_ELLIPSE ge = {0};
        SW_D2D_RECT bnd = {0};
        float area = 0.0f;
        BOOL hit = FALSE;
        SW_D2D_PT ctr = { 10.0f, 10.0f }, corner = { 0.5f, 5.5f };
        COM_FN(fn_GetEll, eg, 17)(eg, &ge);
        hr = COM_FN(fn_GetBounds, eg, 4)(eg, NULL, &bnd);
        snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%ld,rx=%ld",
                 q100(bnd.left), q100(bnd.top), q100(bnd.right), q100(bnd.bottom), q100(ge.radiusX));
        emit_hr("d2d.ell.bounds", hr, ex);
        hr = COM_FN(fn_ComputeArea, eg, 13)(eg, NULL, 0.01f, &area);
        snprintf(ex, sizeof(ex), "area_near157=%d", (area > 156.0f && area < 158.0f) ? 1 : 0);
        emit_hr("d2d.ell.area", hr, ex);
        hr = COM_FN(fn_FillContains, eg, 7)(eg, ctr, NULL, 0.25f, &hit);
        snprintf(ex, sizeof(ex), "hit=%d", hit ? 1 : 0);
        emit_hr("d2d.ell.fill_ctr", hr, ex);
        hr = COM_FN(fn_FillContains, eg, 7)(eg, corner, NULL, 0.25f, &hit);
        snprintf(ex, sizeof(ex), "hit=%d", hit ? 1 : 0);
        emit_hr("d2d.ell.fill_corner", hr, ex);
        com_release(eg);
    }
    {
        SW_D2D_ELLIPSE ez = { { 5.0f, 5.0f }, 0.0f, 0.0f };
        void *egz = NULL;
        hr = COM_FN(fn_CreateEllG, fac, 7)(fac, &ez, &egz);
        emit_hr("d2d.ell.zero_r.create", hr, egz ? "NONNULL" : "NULL");
        if (egz) {
            float area = -1.0f;
            hr = COM_FN(fn_ComputeArea, egz, 13)(egz, NULL, 0.25f, &area);
            snprintf(ex, sizeof(ex), "area=%ld", q100(area));
            emit_hr("d2d.ell.zero_r.area", hr, ex);
            com_release(egz);
        }
    }

    /* TransformedGeometry */
    if (rg1) {
        SW_D2D_MAT xfm = { 2.0f, 0.0f, 0.0f, 2.0f, 5.0f, 3.0f };
        void *tg = NULL;
        hr = COM_FN(fn_CreateXformG, fac, 9)(fac, rg1, &xfm, &tg);
        emit_hr("d2d.xform.create.ok", hr, tg ? "NONNULL" : "NULL");
        TRY_HR("d2d.xform.create.null_src", COM_FN(fn_CreateXformG, fac, 9)(fac, NULL, &xfm, &tg));
        if (tg) {
            SW_D2D_RECT bnd = {0};
            SW_D2D_MAT gm = {0};
            float area = 0.0f;
            COM_FN(fn_GetXform, tg, 18)(tg, &gm);
            hr = COM_FN(fn_GetBounds, tg, 4)(tg, NULL, &bnd);
            COM_FN(fn_ComputeArea, tg, 13)(tg, NULL, 0.25f, &area);
            snprintf(ex, sizeof(ex), "bnd=%ld,%ld,%ld,%ld,area=%ld,tx=%ld",
                     q100(bnd.left), q100(bnd.top), q100(bnd.right), q100(bnd.bottom),
                     q10(area), q100(gm._31));
            emit_hr("d2d.xform.metrics", hr, ex);
            com_release(tg);
        }
    }

    /* GeometryGroup + CompareWithGeometry */
    COM_FN(fn_CreateRectG, fac, 5)(fac, &r2, &rg2);
    COM_FN(fn_CreateRectG, fac, 5)(fac, &r_in, &rg_in);
    COM_FN(fn_CreateRectG, fac, 5)(fac, &r_disj, &rg_disj);

    if (rg1 && rg2) {
        void *arr[2] = { rg1, rg2 };
        void *grp_alt = NULL, *grp_wnd = NULL;
        SW_D2D_PT pt_ov = { 15.0f, 5.0f };

        hr = COM_FN(fn_CreateGrpG, fac, 8)(fac, 0 /* ALTERNATE */, arr, 2, &grp_alt);
        emit_hr("d2d.grp.create.alt", hr, grp_alt ? "NONNULL" : "NULL");
        hr = COM_FN(fn_CreateGrpG, fac, 8)(fac, 1 /* WINDING */, arr, 2, &grp_wnd);
        emit_hr("d2d.grp.create.wind", hr, grp_wnd ? "NONNULL" : "NULL");
        void *g0 = NULL;
        TRY_HR("d2d.grp.create.cnt0", COM_FN(fn_CreateGrpG, fac, 8)(fac, 0, NULL, 0, &g0));
        if (g0) { com_release(g0); g0 = NULL; }
        TRY_HR("d2d.grp.create.null_arr_cnt2", COM_FN(fn_CreateGrpG, fac, 8)(fac, 0, NULL, 2, &g0));
        if (g0) { com_release(g0); g0 = NULL; }

        if (grp_alt) {
            UINT32 fm = COM_FN(fn_GrpU32, grp_alt, 17)(grp_alt);
            UINT32 sc = COM_FN(fn_GrpU32, grp_alt, 18)(grp_alt);
            BOOL hit = FALSE;
            float area = 0.0f;
            hr = COM_FN(fn_FillContains, grp_alt, 7)(grp_alt, pt_ov, NULL, 0.25f, &hit);
            COM_FN(fn_ComputeArea, grp_alt, 13)(grp_alt, NULL, 0.25f, &area);
            snprintf(ex, sizeof(ex), "fm=%u,sc=%u,ov_hit=%d,area=%ld", fm, sc, hit ? 1 : 0, q10(area));
            emit_hr("d2d.grp.alt.metrics", hr, ex);
            com_release(grp_alt);
        }
        if (grp_wnd) {
            UINT32 fm = COM_FN(fn_GrpU32, grp_wnd, 17)(grp_wnd);
            UINT32 sc = COM_FN(fn_GrpU32, grp_wnd, 18)(grp_wnd);
            BOOL hit = FALSE;
            float area = 0.0f;
            hr = COM_FN(fn_FillContains, grp_wnd, 7)(grp_wnd, pt_ov, NULL, 0.25f, &hit);
            COM_FN(fn_ComputeArea, grp_wnd, 13)(grp_wnd, NULL, 0.25f, &area);
            snprintf(ex, sizeof(ex), "fm=%u,sc=%u,ov_hit=%d,area=%ld", fm, sc, hit ? 1 : 0, q10(area));
            emit_hr("d2d.grp.wind.metrics", hr, ex);
            com_release(grp_wnd);
        }

        /* CompareWithGeometry matrix */
        UINT32 rel = 0;
        hr = COM_FN(fn_CompareGeom, rg1, 8)(rg1, rg2, NULL, 0.25f, &rel);
        snprintf(ex, sizeof(ex), "rel=%u", rel);
        emit_hr("d2d.cmp.overlap", hr, ex);
        if (rg_in) {
            hr = COM_FN(fn_CompareGeom, rg1, 8)(rg1, rg_in, NULL, 0.25f, &rel);
            snprintf(ex, sizeof(ex), "rel=%u", rel);
            emit_hr("d2d.cmp.contains", hr, ex);
            hr = COM_FN(fn_CompareGeom, rg_in, 8)(rg_in, rg1, NULL, 0.25f, &rel);
            snprintf(ex, sizeof(ex), "rel=%u", rel);
            emit_hr("d2d.cmp.is_contained", hr, ex);
        }
        if (rg_disj) {
            hr = COM_FN(fn_CompareGeom, rg1, 8)(rg1, rg_disj, NULL, 0.25f, &rel);
            snprintf(ex, sizeof(ex), "rel=%u", rel);
            emit_hr("d2d.cmp.disjoint", hr, ex);
        }
        hr = COM_FN(fn_CompareGeom, rg1, 8)(rg1, rg1, NULL, 0.25f, &rel);
        snprintf(ex, sizeof(ex), "rel=%u", rel);
        emit_hr("d2d.cmp.self", hr, ex);
        TRY_HR("d2d.cmp.null_in", COM_FN(fn_CompareGeom, rg1, 8)(rg1, NULL, NULL, 0.25f, &rel));
        TRY_HR("d2d.cmp.null_out", COM_FN(fn_CompareGeom, rg1, 8)(rg1, rg2, NULL, 0.25f, NULL));
    }

    /* 2E. StrokeStyle */
    {
        SW_D2D_STROKE_PROPS sp = { 1 /* SQUARE */, 2 /* ROUND */, 3 /* TRIANGLE */, 1 /* BEVEL */, 4.5f, 5 /* CUSTOM */, 1.5f };
        float dashes[2] = { 2.0f, 1.0f };
        void *ss = NULL, *ss_bad = NULL;
        hr = COM_FN(fn_CreateStroke, fac, 11)(fac, &sp, dashes, 2, &ss);
        emit_hr("d2d.stroke.custom.ok", hr, ss ? "NONNULL" : "NULL");
        if (ss) {
            UINT32 sc = COM_FN(fn_SSU32, ss, 4)(ss);
            UINT32 ec = COM_FN(fn_SSU32, ss, 5)(ss);
            UINT32 lj = COM_FN(fn_SSU32, ss, 8)(ss);
            UINT32 ds = COM_FN(fn_SSU32, ss, 10)(ss);
            UINT32 dc = COM_FN(fn_SSU32, ss, 11)(ss);
            float ml = COM_FN(fn_SSFlt, ss, 7)(ss);
            float dof = COM_FN(fn_SSFlt, ss, 9)(ss);
            float outd[2] = {0};
            COM_FN(fn_SSGetDashes, ss, 12)(ss, outd, 2);
            snprintf(ex, sizeof(ex), "sc=%u,ec=%u,lj=%u,ds=%u,dc=%u,ml=%ld,off=%ld,d=%ld/%ld",
                     sc, ec, lj, ds, dc, q100(ml), q100(dof), q100(outd[0]), q100(outd[1]));
            emit("d2d.stroke.custom.props", "void", "-", ex);
            com_release(ss);
        }
        /* Custom with count=0 -> invalid */
        TRY_HR("d2d.stroke.custom.cnt0", COM_FN(fn_CreateStroke, fac, 11)(fac, &sp, NULL, 0, &ss_bad));
        if (ss_bad) { com_release(ss_bad); ss_bad = NULL; }
        /* Solid with dashes -> invalid */
        sp.dashStyle = 0 /* SOLID */;
        hr = COM_FN(fn_CreateStroke, fac, 11)(fac, &sp, dashes, 2, &ss_bad);
        emit_hr("d2d.stroke.solid.with_dashes", hr, ss_bad ? "NONNULL" : "NULL");
        if (ss_bad) { com_release(ss_bad); ss_bad = NULL; }
        /* Solid valid */
        hr = COM_FN(fn_CreateStroke, fac, 11)(fac, &sp, NULL, 0, &ss_bad);
        emit_hr("d2d.stroke.solid.ok", hr, ss_bad ? "NONNULL" : "NULL");
        if (ss_bad) { com_release(ss_bad); ss_bad = NULL; }
        TRY_HR("d2d.stroke.null_props", COM_FN(fn_CreateStroke, fac, 11)(fac, NULL, NULL, 0, &ss_bad));
        TRY_HR("d2d.stroke.null_out", COM_FN(fn_CreateStroke, fac, 11)(fac, &sp, NULL, 0, NULL));
    }

    if (pg_sq) com_release(pg_sq);
    if (rg1) com_release(rg1);
    if (rg2) com_release(rg2);
    if (rg_in) com_release(rg_in);
    if (rg_disj) com_release(rg_disj);
    com_release(fac);
}

/* =========================================================================
 * Section 3: Uniscribe (usp10.dll)
 * ========================================================================= */
static void probe_sec3_usp10(void)
{
    typedef HRESULT (WINAPI *fn_ScriptGetProps)(const SW_SCRIPT_PROPERTIES ***, int *);
    typedef HRESULT (WINAPI *fn_ScriptIsComplex)(const WCHAR *, int, DWORD);
    typedef HRESULT (WINAPI *fn_ScriptItemize)(const WCHAR *, int, int, const SW_SCRIPT_CONTROL *, const SW_SCRIPT_STATE *, SW_SCRIPT_ITEM *, int *);
    typedef HRESULT (WINAPI *fn_ScriptLayout)(int, const BYTE *, int *, int *);
    typedef HRESULT (WINAPI *fn_ScriptBreak)(const WCHAR *, int, const SW_SCRIPT_ANALYSIS *, SW_SCRIPT_LOGATTR *);
    typedef HRESULT (WINAPI *fn_ScriptGetFontProps)(HDC, void **, SW_SCRIPT_FONTPROPERTIES *);
    typedef HRESULT (WINAPI *fn_ScriptFreeCache)(void **);
    typedef HRESULT (WINAPI *fn_ScriptStrAnalyse)(HDC, const void *, int, int, int, DWORD, int, SW_SCRIPT_CONTROL *, SW_SCRIPT_STATE *, const int *, void *, const BYTE *, void **);
    typedef HRESULT (WINAPI *fn_ScriptStrOut)(void *, int, int, UINT, const RECT *, int, int, BOOL);
    typedef HRESULT (WINAPI *fn_ScriptStrFree)(void **);
    typedef HDC     (WINAPI *fn_CreateCompDC)(HDC);
    typedef BOOL    (WINAPI *fn_DeleteDC)(HDC);

    fn_ScriptGetProps     pGetProps = (fn_ScriptGetProps)gpa(L"usp10.dll", "ScriptGetProperties");
    fn_ScriptIsComplex    pIsComp   = (fn_ScriptIsComplex)gpa(L"usp10.dll", "ScriptIsComplex");
    fn_ScriptItemize      pItemize  = (fn_ScriptItemize)gpa(L"usp10.dll", "ScriptItemize");
    fn_ScriptLayout       pLayout   = (fn_ScriptLayout)gpa(L"usp10.dll", "ScriptLayout");
    fn_ScriptBreak        pBreak    = (fn_ScriptBreak)gpa(L"usp10.dll", "ScriptBreak");
    fn_ScriptGetFontProps pFontProp = (fn_ScriptGetFontProps)gpa(L"usp10.dll", "ScriptGetFontProperties");
    fn_ScriptFreeCache    pFreeCch  = (fn_ScriptFreeCache)gpa(L"usp10.dll", "ScriptFreeCache");
    fn_ScriptStrAnalyse   pStrAn    = (fn_ScriptStrAnalyse)gpa(L"usp10.dll", "ScriptStringAnalyse");
    fn_ScriptStrOut       pStrOut   = (fn_ScriptStrOut)gpa(L"usp10.dll", "ScriptStringOut");
    fn_ScriptStrFree      pStrFree  = (fn_ScriptStrFree)gpa(L"usp10.dll", "ScriptStringFree");
    fn_CreateCompDC       pCreateCDC = (fn_CreateCompDC)gpa(L"gdi32.dll", "CreateCompatibleDC");
    fn_DeleteDC           pDeleteDC = (fn_DeleteDC)gpa(L"gdi32.dll", "DeleteDC");

    char ex[192];
    HRESULT hr;

    /* 3A. ScriptGetProperties */
    if (pGetProps) {
        const SW_SCRIPT_PROPERTIES **props = NULL;
        int nscripts = 0;
        hr = pGetProps(&props, &nscripts);
        snprintf(ex, sizeof(ex), "ptr_nz=%d,n_gt50=%d", props != NULL ? 1 : 0, nscripts > 50 ? 1 : 0);
        emit_hr("usp.getprops.ok", hr, ex);
        TRY_HR("usp.getprops.null_pp", pGetProps(NULL, &nscripts));
        TRY_HR("usp.getprops.null_n", pGetProps(&props, NULL));
    }

    /* 3B. ScriptIsComplex */
    if (pIsComp) {
        static const WCHAR w_arab[] = { 0x0627, 0x0644, 0x0639, 0x0631, 0x0628, 0 };
        static const WCHAR w_hebr[] = { 0x05E9, 0x05DC, 0x05D5, 0x05DD, 0 };
        static const WCHAR w_comb[] = { 'e', 0x0301, 0 };
        emit_hr("usp.iscomplex.ascii", pIsComp(L"Hello", 5, 1 /* SIC_COMPLEX */), "-");
        emit_hr("usp.iscomplex.digits_c", pIsComp(L"12345", 5, 1), "-");
        emit_hr("usp.iscomplex.digits_d", pIsComp(L"12345", 5, 2 /* SIC_ASCIIDIGIT */), "-");
        emit_hr("usp.iscomplex.space_n", pIsComp(L"   ", 3, 4 /* SIC_NEUTRAL */), "-");
        emit_hr("usp.iscomplex.arab", pIsComp(w_arab, 5, 1), "-");
        emit_hr("usp.iscomplex.hebr", pIsComp(w_hebr, 4, 1), "-");
        emit_hr("usp.iscomplex.comb", pIsComp(w_comb, 2, 1), "-");
        emit_hr("usp.iscomplex.len0", pIsComp(L"Hello", 0, 1), "-");
        emit_hr("usp.iscomplex.len_neg", pIsComp(L"Hello", -1, 1), "-");
        TRY_HR("usp.iscomplex.null", pIsComp(NULL, 5, 1));
    }

    /* 3C. ScriptItemize */
    SW_SCRIPT_ITEM items[32];
    int nitems = 0;
    if (pItemize) {
        memset(items, 0, sizeof(items));
        hr = pItemize(L"Hello world", 11, 30, NULL, NULL, items, &nitems);
        snprintf(ex, sizeof(ex), "n=%d,p0=%d,pend=%d", nitems, items[0].iCharPos,
                 (nitems > 0 && nitems < 31) ? items[nitems].iCharPos : -1);
        emit_hr("usp.itemize.ascii", hr, ex);

        static const WCHAR w_mix[] = { 'A', 'B', ' ', 0x0627, 0x0628, ' ', '1', '2', 0 };
        nitems = 0;
        hr = pItemize(w_mix, 8, 30, NULL, NULL, items, &nitems);
        snprintf(ex, sizeof(ex), "n_ge3=%d,pend=%d", nitems >= 3 ? 1 : 0,
                 (nitems > 0 && nitems < 31) ? items[nitems].iCharPos : -1);
        emit_hr("usp.itemize.mixed", hr, ex);

        emit_hr("usp.itemize.too_small", pItemize(w_mix, 8, 2, NULL, NULL, items, &nitems), "-");
        emit_hr("usp.itemize.max1", pItemize(L"A", 1, 1, NULL, NULL, items, &nitems), "-");
        emit_hr("usp.itemize.max0", pItemize(L"A", 1, 0, NULL, NULL, items, &nitems), "-");
        emit_hr("usp.itemize.len0", pItemize(L"A", 0, 10, NULL, NULL, items, &nitems), "-");
        emit_hr("usp.itemize.len_neg", pItemize(L"A", -1, 10, NULL, NULL, items, &nitems), "-");
        TRY_HR("usp.itemize.null_str", pItemize(NULL, 5, 10, NULL, NULL, items, &nitems));
        TRY_HR("usp.itemize.null_items", pItemize(L"A", 1, 10, NULL, NULL, NULL, &nitems));
        TRY_HR("usp.itemize.null_cnt", pItemize(L"A", 1, 10, NULL, NULL, items, NULL));
    }

    /* 3D. ScriptLayout */
    if (pLayout) {
        BYTE lv_ltr[3] = { 0, 0, 0 };
        BYTE lv_rtl[3] = { 1, 1, 1 };
        BYTE lv_mix[4] = { 0, 1, 2, 1 };
        int v2l[4] = {0}, l2v[4] = {0};

        hr = pLayout(3, lv_ltr, v2l, l2v);
        snprintf(ex, sizeof(ex), "v2l=%d,%d,%d;l2v=%d,%d,%d", v2l[0], v2l[1], v2l[2], l2v[0], l2v[1], l2v[2]);
        emit_hr("usp.layout.ltr", hr, ex);

        hr = pLayout(3, lv_rtl, v2l, l2v);
        snprintf(ex, sizeof(ex), "v2l=%d,%d,%d;l2v=%d,%d,%d", v2l[0], v2l[1], v2l[2], l2v[0], l2v[1], l2v[2]);
        emit_hr("usp.layout.rtl", hr, ex);

        hr = pLayout(4, lv_mix, v2l, l2v);
        snprintf(ex, sizeof(ex), "v2l=%d,%d,%d,%d;l2v=%d,%d,%d,%d",
                 v2l[0], v2l[1], v2l[2], v2l[3], l2v[0], l2v[1], l2v[2], l2v[3]);
        emit_hr("usp.layout.nested", hr, ex);

        emit_hr("usp.layout.v2l_only", pLayout(3, lv_rtl, v2l, NULL), "-");
        emit_hr("usp.layout.l2v_only", pLayout(3, lv_rtl, NULL, l2v), "-");
        emit_hr("usp.layout.both_null", pLayout(3, lv_rtl, NULL, NULL), "-");
        emit_hr("usp.layout.runs0", pLayout(0, lv_ltr, v2l, l2v), "-");
        emit_hr("usp.layout.runs_neg", pLayout(-1, lv_ltr, v2l, l2v), "-");
        TRY_HR("usp.layout.null_lv", pLayout(3, NULL, v2l, l2v));
    }

    /* 3E. ScriptBreak */
    if (pBreak && pItemize) {
        SW_SCRIPT_ITEM it[8];
        SW_SCRIPT_LOGATTR sla[16];
        int ni = 0;
        memset(it, 0, sizeof(it));
        memset(sla, 0, sizeof(sla));
        pItemize(L"Hi there!", 9, 7, NULL, NULL, it, &ni);
        hr = pBreak(L"Hi there!", 9, &it[0].a, sla);
        snprintf(ex, sizeof(ex), "b0=0x%02x,b2=0x%02x,b3=0x%02x", sla[0].bits, sla[2].bits, sla[3].bits);
        emit_hr("usp.break.ok", hr, ex);
        emit_hr("usp.break.len0", pBreak(L"Hi", 0, &it[0].a, sla), "-");
        emit_hr("usp.break.len_neg", pBreak(L"Hi", -1, &it[0].a, sla), "-");
        TRY_HR("usp.break.null_str", pBreak(NULL, 2, &it[0].a, sla));
        TRY_HR("usp.break.null_psa", pBreak(L"Hi", 2, NULL, sla));
        TRY_HR("usp.break.null_sla", pBreak(L"Hi", 2, &it[0].a, NULL));
    }

    /* 3F. ScriptGetFontProperties & ScriptStringAnalyse/Out/Free */
    HDC hdc = pCreateCDC ? pCreateCDC(NULL) : NULL;
    if (pFontProp && pFreeCch) {
        void *cache = NULL;
        SW_SCRIPT_FONTPROPERTIES sfp;
        memset(&sfp, 0, sizeof(sfp));
        sfp.cBytes = sizeof(sfp);
        emit_hr("usp.fontprop.null_dc_cold", pFontProp(NULL, &cache, &sfp), "-");
        if (hdc) {
            hr = pFontProp(hdc, &cache, &sfp);
            snprintf(ex, sizeof(ex), "cache_nz=%d,cBytes=%d", cache != NULL ? 1 : 0, sfp.cBytes);
            emit_hr("usp.fontprop.ok", hr, ex);
            /* Second call with NULL hdc using warm cache */
            emit_hr("usp.fontprop.null_dc_warm", pFontProp(NULL, &cache, &sfp), "-");
        }
        sfp.cBytes = 4;
        emit_hr("usp.fontprop.bad_cbytes", pFontProp(hdc, &cache, &sfp), "-");
        TRY_HR("usp.fontprop.null_cache", pFontProp(hdc, NULL, &sfp));
        TRY_HR("usp.fontprop.null_sfp", pFontProp(hdc, &cache, NULL));
        emit_hr("usp.freecache.ok", pFreeCch(&cache), "-");
        emit_hr("usp.freecache.again", pFreeCch(&cache), "-");
        TRY_HR("usp.freecache.null", pFreeCch(NULL));
    }

    if (pStrAn && pStrOut && pStrFree) {
        void *ssa = NULL;
        if (hdc) {
            hr = pStrAn(hdc, L"Hello USP10", 11, 0, -1 /* Unicode */, 0x00000001u | 0x00000020u /* GLYPHS|FALLBACK */,
                        0, NULL, NULL, NULL, NULL, NULL, &ssa);
            emit_hr("usp.str.analyse.ok", hr, ssa ? "NONNULL" : "NULL");
            if (SUCCEEDED(hr) && ssa) {
                RECT rc = { 0, 0, 100, 30 };
                emit_hr("usp.str.out.ok", pStrOut(ssa, 0, 0, 0, &rc, 0, 0, FALSE), "-");
                emit_hr("usp.str.free.ok", pStrFree(&ssa), "-");
            }
            ssa = NULL;
            hr = pStrAn(hdc, L"", 0, 0, -1, 0x00000001u, 0, NULL, NULL, NULL, NULL, NULL, &ssa);
            emit_hr("usp.str.analyse.len0", hr, ssa ? "NONNULL" : "NULL");
            if (ssa) { pStrFree(&ssa); ssa = NULL; }

            hr = pStrAn(hdc, L"Hi", -1, 0, -1, 0x00000001u, 0, NULL, NULL, NULL, NULL, NULL, &ssa);
            emit_hr("usp.str.analyse.len_neg", hr, ssa ? "NONNULL" : "NULL");
            if (ssa) { pStrFree(&ssa); ssa = NULL; }
        }
        TRY_HR("usp.str.analyse.null_dc", pStrAn(NULL, L"Hi", 2, 0, -1, 1, 0, NULL, NULL, NULL, NULL, NULL, &ssa));
        if (ssa) { pStrFree(&ssa); ssa = NULL; }
        TRY_HR("usp.str.analyse.null_str", pStrAn(hdc, NULL, 2, 0, -1, 1, 0, NULL, NULL, NULL, NULL, NULL, &ssa));
        TRY_HR("usp.str.analyse.null_out", pStrAn(hdc, L"Hi", 2, 0, -1, 1, 0, NULL, NULL, NULL, NULL, NULL, NULL));
        TRY_HR("usp.str.out.null_ssa", pStrOut(NULL, 0, 0, 0, NULL, 0, 0, FALSE));
        TRY_HR("usp.str.free.null_ptr", pStrFree(NULL));
        void *null_ssa = NULL;
        emit_hr("usp.str.free.null_val", pStrFree(&null_ssa), "-");
    }

    if (hdc && pDeleteDC) pDeleteDC(hdc);
}

/* =========================================================================
 * Section 4: User32 / ComCtl32 / RichEdit Controls (headless hidden windows)
 * ========================================================================= */
typedef struct {
    const BYTE *src;
    LONG        len;
    LONG        pos;
    BYTE        out[256];
    LONG        out_len;
} SW_STREAM_CTX;

static DWORD CALLBACK sw_stream_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    SW_STREAM_CTX *ctx = (SW_STREAM_CTX *)(uintptr_t)cookie;
    LONG rem = ctx->len - ctx->pos;
    LONG n = (cb < rem) ? cb : rem;
    if (n > 0) {
        memcpy(buf, ctx->src + ctx->pos, (size_t)n);
        ctx->pos += n;
    }
    *pcb = n;
    return 0;
}

static DWORD CALLBACK sw_stream_out_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    SW_STREAM_CTX *ctx = (SW_STREAM_CTX *)(uintptr_t)cookie;
    LONG space = (LONG)sizeof(ctx->out) - ctx->out_len;
    LONG n = (cb < space) ? cb : space;
    if (n > 0) {
        memcpy(ctx->out + ctx->out_len, buf, (size_t)n);
        ctx->out_len += n;
    }
    *pcb = cb;
    return 0;
}

static void probe_sec4_controls(void)
{
    typedef HWND    (WINAPI *fn_CreateWndW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL    (WINAPI *fn_DestroyWnd)(HWND);
    typedef LRESULT (WINAPI *fn_SendMsgW)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL    (WINAPI *fn_SetWndTxtW)(HWND, LPCWSTR);
    typedef int     (WINAPI *fn_GetWndTxtW)(HWND, LPWSTR, int);
    typedef BOOL    (WINAPI *fn_InitCCEx)(const SW_ICCEX *);

    fn_CreateWndW pCreateW = (fn_CreateWndW)gpa(L"user32.dll", "CreateWindowExW");
    fn_DestroyWnd pDestroy = (fn_DestroyWnd)gpa(L"user32.dll", "DestroyWindow");
    fn_SendMsgW   pSend    = (fn_SendMsgW)gpa(L"user32.dll", "SendMessageW");
    fn_SetWndTxtW pSetTxt  = (fn_SetWndTxtW)gpa(L"user32.dll", "SetWindowTextW");
    fn_GetWndTxtW pGetTxt  = (fn_GetWndTxtW)gpa(L"user32.dll", "GetWindowTextW");
    fn_InitCCEx   pInitCC  = (fn_InitCCEx)gpa(L"comctl32.dll", "InitCommonControlsEx");

    char ex[192], sb[128];
    if (!pCreateW || !pDestroy || !pSend || !pSetTxt || !pGetTxt) {
        emit("ctl.init", "SKIP", "-", "missing_user32");
        return;
    }

    if (pInitCC) {
        SW_ICCEX icc = { sizeof(icc), 0x0000FFFFu };
        SetLastError(GLE_SENTINEL);
        BOOL ok = pInitCC(&icc);
        DWORD g = GetLastError();
        emit_bool_fn("ctl.initcc.ok", ok, g, "-");
    }

    /* 4A. EDIT control (multiline) */
    {
        /* ES_MULTILINE=0x0004 | ES_AUTOVSCROLL=0x0040 | ES_AUTOHSCROLL=0x0080 */
        HWND h = pCreateW(0, L"EDIT", L"", WS_POPUP | 0x00C4u, 0, 0, 200, 120, NULL, NULL, NULL, NULL);
        emit("ctl.edit.create", h ? "NONNULL" : "NULL", "-", "-");
        if (h) {
            LRESULT r;
            DWORD s0 = 0, s1 = 0;
            r = pSend(h, 0x00D5 /* EM_GETLIMITTEXT */, 0, 0);
            emit_int_fn("ctl.edit.limit.def", (long long)r, GLE_SENTINEL, "-");
            pSend(h, 0x00C5 /* EM_SETLIMITTEXT */, 100, 0);
            r = pSend(h, 0x00D5, 0, 0);
            emit_int_fn("ctl.edit.limit.100", (long long)r, GLE_SENTINEL, "-");
            pSend(h, 0x00C5, 0, 0);
            r = pSend(h, 0x00D5, 0, 0);
            emit_int_fn("ctl.edit.limit.zero_reset", (long long)r, GLE_SENTINEL, "-");

            pSetTxt(h, L"Line1\r\nLine2\r\nLine3");
            emit_int_fn("ctl.edit.linecnt", (long long)pSend(h, 0x00BA /* EM_GETLINECOUNT */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.lineidx.0", (long long)pSend(h, 0x00BB /* EM_LINEINDEX */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.lineidx.1", (long long)pSend(h, 0x00BB, 1, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.lineidx.2", (long long)pSend(h, 0x00BB, 2, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.lineidx.oob", (long long)pSend(h, 0x00BB, 99, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.linelen.0", (long long)pSend(h, 0x00C1 /* EM_LINELENGTH */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.linelen.7", (long long)pSend(h, 0x00C1, 7, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.linelen.oob", (long long)pSend(h, 0x00C1, 999, 0), GLE_SENTINEL, "-");

            pSend(h, 0x00B1 /* EM_SETSEL */, 0, 5);
            pSend(h, 0x00B0 /* EM_GETSEL */, (WPARAM)&s0, (LPARAM)&s1);
            snprintf(ex, sizeof(ex), "s=%lu,e=%lu", (unsigned long)s0, (unsigned long)s1);
            emit("ctl.edit.sel.0_5", "ok", "-", ex);

            pSend(h, 0x00B1, 5, 2);
            pSend(h, 0x00B0, (WPARAM)&s0, (LPARAM)&s1);
            snprintf(ex, sizeof(ex), "s=%lu,e=%lu", (unsigned long)s0, (unsigned long)s1);
            emit("ctl.edit.sel.rev_5_2", "ok", "-", ex);

            pSend(h, 0x00B1, 0, (LPARAM)-1);
            pSend(h, 0x00B0, (WPARAM)&s0, (LPARAM)&s1);
            snprintf(ex, sizeof(ex), "s=%lu,e=%lu", (unsigned long)s0, (unsigned long)s1);
            emit("ctl.edit.sel.all", "ok", "-", ex);

            pSend(h, 0x00B1, 0, 5);
            pSend(h, 0x00C2 /* EM_REPLACESEL */, TRUE, (LPARAM)L"FIRST");
            WCHAR wbuf[64] = {0};
            int len = pGetTxt(h, wbuf, 64);
            esc_wstr(wbuf, (size_t)(len > 0 ? len : 0), sb, sizeof(sb));
            emit("ctl.edit.replacesel", "ok", "-", sb);

            emit_int_fn("ctl.edit.canundo.yes", (long long)pSend(h, 0x00C6 /* EM_CANUNDO */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.edit.undo", (long long)pSend(h, 0x00C7 /* EM_UNDO */, 0, 0), GLE_SENTINEL, "-");
            len = pGetTxt(h, wbuf, 64);
            esc_wstr(wbuf, (size_t)(len > 0 ? len : 0), sb, sizeof(sb));
            emit("ctl.edit.after_undo", "ok", "-", sb);

            LRESULT p0 = pSend(h, 0x00D6 /* EM_POSFROMCHAR */, 0, 0);
            LRESULT p3 = pSend(h, 0x00D6, 3, 0);
            LRESULT poob = pSend(h, 0x00D6, 999, 0);
            snprintf(ex, sizeof(ex), "p0_ok=%d,mono_x=%d,oob_m1=%d",
                     p0 != -1 ? 1 : 0, (int)(short)LOWORD(p3) > (int)(short)LOWORD(p0) ? 1 : 0,
                     poob == -1 ? 1 : 0);
            emit("ctl.edit.posfromchar", "ok", "-", ex);

            LRESULT cfp = pSend(h, 0x00D7 /* EM_CHARFROMPOS */, 0, MAKELPARAM(1, 1));
            snprintf(ex, sizeof(ex), "ch=%u,ln=%u", (unsigned)LOWORD(cfp), (unsigned)HIWORD(cfp));
            emit("ctl.edit.charfrompos.1_1", "ok", "-", ex);

            pDestroy(h);
        }
    }

    /* 4B. LISTBOX (single-sel + multi-sel) */
    {
        HWND h = pCreateW(0, L"LISTBOX", L"", WS_POPUP, 0, 0, 150, 120, NULL, NULL, NULL, NULL);
        emit("ctl.lb.create", h ? "NONNULL" : "NULL", "-", "-");
        if (h) {
            emit_int_fn("ctl.lb.initstorage", (long long)pSend(h, 0x01A8 /* LB_INITSTORAGE */, 16, 256), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.add.alpha", (long long)pSend(h, 0x0180 /* LB_ADDSTRING */, 0, (LPARAM)L"alpha"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.add.beta", (long long)pSend(h, 0x0180, 0, (LPARAM)L"beta"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.add.gamma", (long long)pSend(h, 0x0180, 0, (LPARAM)L"gamma"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.add.empty", (long long)pSend(h, 0x0180, 0, (LPARAM)L""), GLE_SENTINEL, "-");
            pSend(h, 0x0182, 3, 0); /* remove empty so indices stay alpha/beta/gamma */
            emit_int_fn("ctl.lb.insert.0", (long long)pSend(h, 0x0181 /* LB_INSERTSTRING */, 0, (LPARAM)L"zero"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.insert.oob", (long long)pSend(h, 0x0181, 99, (LPARAM)L"bad"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.count", (long long)pSend(h, 0x018B /* LB_GETCOUNT */, 0, 0), GLE_SENTINEL, "-");

            emit_int_fn("ctl.lb.setcursel.1", (long long)pSend(h, 0x0186 /* LB_SETCURSEL */, 1, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.getcursel.1", (long long)pSend(h, 0x0188 /* LB_GETCURSEL */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.setcursel.oob", (long long)pSend(h, 0x0186, 99, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.setcursel.m1", (long long)pSend(h, 0x0186, (WPARAM)-1, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.getcursel.none", (long long)pSend(h, 0x0188, 0, 0), GLE_SENTINEL, "-");

            emit_int_fn("ctl.lb.find.prefix", (long long)pSend(h, 0x018F /* LB_FINDSTRING */, (WPARAM)-1, (LPARAM)L"be"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.find.wrap", (long long)pSend(h, 0x018F, 2, (LPARAM)L"al"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.find.miss", (long long)pSend(h, 0x018F, (WPARAM)-1, (LPARAM)L"zzz"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.findexact.hit", (long long)pSend(h, 0x01A2 /* LB_FINDSTRINGEXACT */, (WPARAM)-1, (LPARAM)L"BETA"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.findexact.prefix", (long long)pSend(h, 0x01A2, (WPARAM)-1, (LPARAM)L"be"), GLE_SENTINEL, "-");

            emit_int_fn("ctl.lb.gettextlen.0", (long long)pSend(h, 0x018A /* LB_GETTEXTLEN */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.gettextlen.oob", (long long)pSend(h, 0x018A, 99, 0), GLE_SENTINEL, "-");
            WCHAR tbuf[32] = {0};
            LRESULT tl = pSend(h, 0x0189 /* LB_GETTEXT */, 1, (LPARAM)tbuf);
            esc_wstr(tbuf, (size_t)(tl > 0 ? tl : 0), sb, sizeof(sb));
            emit_int_fn("ctl.lb.gettext.1", (long long)tl, GLE_SENTINEL, sb);
            emit_int_fn("ctl.lb.gettext.oob", (long long)pSend(h, 0x0189, 99, (LPARAM)tbuf), GLE_SENTINEL, "-");

            INT sel_items[4] = {0};
            emit_int_fn("ctl.lb.getselitems.single_err", (long long)pSend(h, 0x0191 /* LB_GETSELITEMS */, 4, (LPARAM)sel_items), GLE_SENTINEL, "-");

            emit_int_fn("ctl.lb.del.0", (long long)pSend(h, 0x0182 /* LB_DELETESTRING */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lb.del.oob", (long long)pSend(h, 0x0182, 99, 0), GLE_SENTINEL, "-");
            pDestroy(h);
        }

        /* Multi-sel listbox */
        HWND hm = pCreateW(0, L"LISTBOX", L"", WS_POPUP | 0x0008u /* LBS_MULTIPLESEL */, 0, 0, 150, 120, NULL, NULL, NULL, NULL);
        if (hm) {
            pSend(hm, 0x0180, 0, (LPARAM)L"one");
            pSend(hm, 0x0180, 0, (LPARAM)L"two");
            pSend(hm, 0x0180, 0, (LPARAM)L"three");
            pSend(hm, 0x0185 /* LB_SETSEL */, TRUE, 0);
            pSend(hm, 0x0185, TRUE, 2);
            INT arr[4] = { -1, -1, -1, -1 };
            LRESULT n = pSend(hm, 0x0191 /* LB_GETSELITEMS */, 4, (LPARAM)arr);
            snprintf(ex, sizeof(ex), "i0=%d,i1=%d", arr[0], arr[1]);
            emit_int_fn("ctl.lb.msel.items_4", (long long)n, GLE_SENTINEL, ex);
            n = pSend(hm, 0x0191, 1, (LPARAM)arr);
            emit_int_fn("ctl.lb.msel.items_1", (long long)n, GLE_SENTINEL, "-");
            n = pSend(hm, 0x0191, 0, (LPARAM)arr);
            emit_int_fn("ctl.lb.msel.items_0", (long long)n, GLE_SENTINEL, "-");
            pDestroy(hm);
        }
    }

    /* 4C. COMBOBOX */
    {
        HWND h = pCreateW(0, L"COMBOBOX", L"", WS_POPUP | 0x0002u /* CBS_DROPDOWN */, 0, 0, 150, 120, NULL, NULL, NULL, NULL);
        emit("ctl.cb.create", h ? "NONNULL" : "NULL", "-", "-");
        if (h) {
            emit_int_fn("ctl.cb.add.0", (long long)pSend(h, 0x0143 /* CB_ADDSTRING */, 0, (LPARAM)L"red"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.add.1", (long long)pSend(h, 0x0143, 0, (LPARAM)L"green"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.add.2", (long long)pSend(h, 0x0143, 0, (LPARAM)L"blue"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.count", (long long)pSend(h, 0x0146 /* CB_GETCOUNT */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.setcursel.1", (long long)pSend(h, 0x014E /* CB_SETCURSEL */, 1, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.getcursel.1", (long long)pSend(h, 0x0147 /* CB_GETCURSEL */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.setcursel.oob", (long long)pSend(h, 0x014E, 99, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.setcursel.m1", (long long)pSend(h, 0x014E, (WPARAM)-1, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.findexact.hit", (long long)pSend(h, 0x0158 /* CB_FINDSTRINGEXACT */, (WPARAM)-1, (LPARAM)L"GREEN"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.findexact.prefix", (long long)pSend(h, 0x0158, (WPARAM)-1, (LPARAM)L"gr"), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.setdropw.200", (long long)pSend(h, 0x0160 /* CB_SETDROPPEDWIDTH */, 200, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.getdropw.200", (long long)pSend(h, 0x015F /* CB_GETDROPPEDWIDTH */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.setdropw.0", (long long)pSend(h, 0x0160, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.lbtextlen.1", (long long)pSend(h, 0x0149 /* CB_GETLBTEXTLEN */, 1, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.lbtextlen.oob", (long long)pSend(h, 0x0149, 99, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.del.0", (long long)pSend(h, 0x0144 /* CB_DELETESTRING */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.cb.del.oob", (long long)pSend(h, 0x0144, 99, 0), GLE_SENTINEL, "-");
            pDestroy(h);
        }
    }

    /* 4D. SysListView32 */
    {
        HWND h = pCreateW(0, L"SysListView32", L"", WS_POPUP | 0x0001u /* LVS_REPORT */ | 0x0008u /* LVS_SHOWSELALWAYS */,
                          0, 0, 200, 150, NULL, NULL, NULL, NULL);
        emit("ctl.lv.create", h ? "NONNULL" : "NULL", "-", "-");
        if (h) {
            SW_LVCOLUMNW col;
            memset(&col, 0, sizeof(col));
            col.mask = 0x0004u | 0x0002u; /* LVCF_TEXT | LVCF_WIDTH */
            col.cx = 80;
            col.pszText = (LPWSTR)L"Name";
            emit_int_fn("ctl.lv.inscol.0", (long long)pSend(h, 0x1061 /* LVM_INSERTCOLUMNW */, 0, (LPARAM)&col), GLE_SENTINEL, "-");
            col.pszText = (LPWSTR)L"Value";
            emit_int_fn("ctl.lv.inscol.1", (long long)pSend(h, 0x1061, 1, (LPARAM)&col), GLE_SENTINEL, "-");
            TRY_INT("ctl.lv.inscol.null", pSend(h, 0x1061, 0, 0));

            static const WCHAR *const lv_names[3] = { L"ItemA", L"ItemB", L"ItemC" };
            for (int i = 0; i < 3; i++) {
                SW_LVITEMW it;
                memset(&it, 0, sizeof(it));
                it.mask = 0x0001u | 0x0004u; /* LVIF_TEXT | LVIF_PARAM */
                it.iItem = i;
                it.pszText = (LPWSTR)lv_names[i];
                it.lParam = (LPARAM)(100 + i);
                char k[48];
                snprintf(k, sizeof(k), "ctl.lv.insitem.%d", i);
                emit_int_fn(k, (long long)pSend(h, 0x104D /* LVM_INSERTITEMW */, 0, (LPARAM)&it), GLE_SENTINEL, "-");
            }
            TRY_INT("ctl.lv.insitem.null", pSend(h, 0x104D, 0, 0));
            emit_int_fn("ctl.lv.count", (long long)pSend(h, 0x1004 /* LVM_GETITEMCOUNT */, 0, 0), GLE_SENTINEL, "-");

            /* LVM_FINDITEMW edge cases including start & LVFI_WRAP */
            SW_LVFINDINFOW fi;
            memset(&fi, 0, sizeof(fi));
            fi.flags = 0x0002u; /* LVFI_STRING */
            fi.psz = L"ItemB";
            emit_int_fn("ctl.lv.find.m1_exact", (long long)pSend(h, 0x1053 /* LVM_FINDITEMW */, (WPARAM)-1, (LPARAM)&fi), GLE_SENTINEL, "-");
            fi.psz = L"ItemA";
            emit_int_fn("ctl.lv.find.start1_nowrap", (long long)pSend(h, 0x1053, 1, (LPARAM)&fi), GLE_SENTINEL, "-");
            fi.flags = 0x0002u | 0x0020u; /* LVFI_STRING | LVFI_WRAP */
            emit_int_fn("ctl.lv.find.start1_wrap", (long long)pSend(h, 0x1053, 1, (LPARAM)&fi), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lv.find.start_oob_wrap", (long long)pSend(h, 0x1053, 99, (LPARAM)&fi), GLE_SENTINEL, "-");
            fi.flags = 0x0008u; /* LVFI_PARTIAL */
            fi.psz = L"Item";
            emit_int_fn("ctl.lv.find.partial", (long long)pSend(h, 0x1053, (WPARAM)-1, (LPARAM)&fi), GLE_SENTINEL, "-");
            fi.flags = 0x0001u; /* LVFI_PARAM */
            fi.lParam = 102;
            emit_int_fn("ctl.lv.find.param", (long long)pSend(h, 0x1053, (WPARAM)-1, (LPARAM)&fi), GLE_SENTINEL, "-");
            TRY_INT("ctl.lv.find.null", pSend(h, 0x1053, (WPARAM)-1, 0));

            /* LVM_SETITEMSTATE / LVM_GETITEMSTATE */
            SW_LVITEMW st_it;
            memset(&st_it, 0, sizeof(st_it));
            st_it.state = 0x0002u;     /* LVIS_SELECTED */
            st_it.stateMask = 0x0002u;
            emit_int_fn("ctl.lv.setstate.1", (long long)pSend(h, 0x102B /* LVM_SETITEMSTATE */, 1, (LPARAM)&st_it), GLE_SENTINEL, "-");
            emit_u32_fn("ctl.lv.getstate.1", (DWORD)pSend(h, 0x102C /* LVM_GETITEMSTATE */, 1, 0x0002u), GLE_SENTINEL, "-");
            emit_u32_fn("ctl.lv.getstate.0", (DWORD)pSend(h, 0x102C, 0, 0x0002u), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lv.setstate.all", (long long)pSend(h, 0x102B, (WPARAM)-1, (LPARAM)&st_it), GLE_SENTINEL, "-");
            emit_u32_fn("ctl.lv.getstate.0_after_all", (DWORD)pSend(h, 0x102C, 0, 0x0002u), GLE_SENTINEL, "-");
            emit_u32_fn("ctl.lv.getstate.oob", (DWORD)pSend(h, 0x102C, 99, 0x0002u), GLE_SENTINEL, "-");

            emit_int_fn("ctl.lv.del.1", (long long)pSend(h, 0x1008 /* LVM_DELETEITEM */, 1, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lv.del.oob", (long long)pSend(h, 0x1008, 99, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lv.count.after_del", (long long)pSend(h, 0x1004, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lv.delall", (long long)pSend(h, 0x1009 /* LVM_DELETEALLITEMS */, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lv.count.after_delall", (long long)pSend(h, 0x1004, 0, 0), GLE_SENTINEL, "-");
            emit_int_fn("ctl.lv.setitemcnt.10", (long long)pSend(h, 0x102F /* LVM_SETITEMCOUNT */, 10, 0), GLE_SENTINEL, "-");
            pDestroy(h);
        }
    }

    /* 4E. RichEdit (msftedit.dll RICHEDIT50W + riched20.dll RichEdit20W) */
    {
        HMODULE hmsft = LoadLibraryW(L"msftedit.dll");
        emit("ctl.re50.load", hmsft ? "NONNULL" : "NULL", "-", "-");
        if (hmsft) {
            /* ES_MULTILINE=4 | ES_AUTOVSCROLL=0x40 */
            HWND h = pCreateW(0, L"RICHEDIT50W", L"", WS_POPUP | 0x0044u, 0, 0, 240, 120, NULL, NULL, NULL, NULL);
            emit("ctl.re50.create", h ? "NONNULL" : "NULL", "-", "-");
            if (h) {
                SW_SETTEXTEX st = { 0 /* ST_DEFAULT */, 1200 /* UTF-16 */ };
                SW_SETTEXTEX st_ansi = { 0, 1252 };
                emit_int_fn("ctl.re50.settext.cp1252", (long long)pSend(h, 0x0461 /* EM_SETTEXTEX */, (WPARAM)&st_ansi, (LPARAM)"ANSI text"), GLE_SENTINEL, "-");
                TRY_INT("ctl.re50.settext.null_txt", pSend(h, 0x0461, (WPARAM)&st, 0));
                emit_int_fn("ctl.re50.settext.utf16", (long long)pSend(h, 0x0461 /* EM_SETTEXTEX */, (WPARAM)&st, (LPARAM)L"Hello RichEdit\r\nLine2"), GLE_SENTINEL, "-");

                SW_GETTEXTLENGTHEX gtl = { 0x0008u /* GTL_NUMCHARS */, 1200 };
                emit_int_fn("ctl.re50.gtl.numchars", (long long)pSend(h, 0x045F /* EM_GETTEXTLENGTHEX */, (WPARAM)&gtl, 0), GLE_SENTINEL, "-");
                gtl.flags = 0x0010u /* GTL_NUMBYTES */;
                emit_int_fn("ctl.re50.gtl.numbytes_u16", (long long)pSend(h, 0x045F, (WPARAM)&gtl, 0), GLE_SENTINEL, "-");
                gtl.flags = 0x0001u | 0x0008u; /* GTL_USECRLF | GTL_NUMCHARS */
                emit_int_fn("ctl.re50.gtl.usecrlf", (long long)pSend(h, 0x045F, (WPARAM)&gtl, 0), GLE_SENTINEL, "-");
                gtl.flags = 0x0010u; gtl.codepage = 1252;
                emit_int_fn("ctl.re50.gtl.cp1252", (long long)pSend(h, 0x045F, (WPARAM)&gtl, 0), GLE_SENTINEL, "-");

                SW_GETTEXTEX gtx;
                memset(&gtx, 0, sizeof(gtx));
                WCHAR rbuf[64] = {0};
                gtx.cb = sizeof(rbuf);
                gtx.flags = 0;
                gtx.codepage = 1200;
                LRESULT gl = pSend(h, 0x045E /* EM_GETTEXTEX */, (WPARAM)&gtx, (LPARAM)rbuf);
                esc_wstr(rbuf, (size_t)(gl > 0 && gl < 64 ? gl : 0), sb, sizeof(sb));
                emit_int_fn("ctl.re50.gettext.u16", (long long)gl, GLE_SENTINEL, sb);

                gtx.cb = 8; /* only 3 WCHARs + NUL */
                memset(rbuf, 0, sizeof(rbuf));
                gl = pSend(h, 0x045E, (WPARAM)&gtx, (LPARAM)rbuf);
                esc_wstr(rbuf, (size_t)(gl > 0 && gl < 64 ? gl : 0), sb, sizeof(sb));
                emit_int_fn("ctl.re50.gettext.small8", (long long)gl, GLE_SENTINEL, sb);

                /* EXSETSEL / EXGETSEL */
                SW_CHARRANGE cr = { 6, 14 }, crout = { -1, -1 };
                pSend(h, 0x0437 /* EM_EXSETSEL */, 0, (LPARAM)&cr);
                pSend(h, 0x0434 /* EM_EXGETSEL */, 0, (LPARAM)&crout);
                snprintf(ex, sizeof(ex), "min=%ld,max=%ld", (long)crout.cpMin, (long)crout.cpMax);
                emit("ctl.re50.exsel.6_14", "ok", "-", ex);

                cr.cpMin = 0; cr.cpMax = -1;
                pSend(h, 0x0437, 0, (LPARAM)&cr);
                pSend(h, 0x0434, 0, (LPARAM)&crout);
                snprintf(ex, sizeof(ex), "min=%ld,max=%ld", (long)crout.cpMin, (long)crout.cpMax);
                emit("ctl.re50.exsel.all", "ok", "-", ex);

                /* SETCHARFORMAT / GETCHARFORMAT */
                SW_CHARFORMAT2W cf;
                memset(&cf, 0, sizeof(cf));
                cf.cbSize = sizeof(cf);
                cf.dwMask = 0x00000001u | 0x00000002u | 0x80000000u | 0x40000000u; /* BOLD|ITALIC|SIZE|COLOR */
                cf.dwEffects = 0x00000001u | 0x00000002u; /* CFE_BOLD | CFE_ITALIC */
                cf.yHeight = 240;
                cf.crTextColor = 0x00112233u;
                emit_int_fn("ctl.re50.setcf.all", (long long)pSend(h, 0x0444 /* EM_SETCHARFORMAT */, 0x0004 /* SCF_ALL */, (LPARAM)&cf), GLE_SENTINEL, "-");

                SW_CHARFORMAT2W cfout;
                memset(&cfout, 0, sizeof(cfout));
                cfout.cbSize = sizeof(cfout);
                pSend(h, 0x043A /* EM_GETCHARFORMAT */, 0x0001 /* SCF_SELECTION */, (LPARAM)&cfout);
                snprintf(ex, sizeof(ex), "bold=%d,ital=%d,h=%ld,clr=0x%06lx",
                         (cfout.dwEffects & 1u) ? 1 : 0, (cfout.dwEffects & 2u) ? 1 : 0,
                         (long)cfout.yHeight, (unsigned long)(cfout.crTextColor & 0xFFFFFFu));
                emit("ctl.re50.getcf.sel", "ok", "-", ex);

                cfout.cbSize = 4;
                emit_int_fn("ctl.re50.setcf.bad_cb", (long long)pSend(h, 0x0444, 0x0004, (LPARAM)&cfout), GLE_SENTINEL, "-");

                /* SETPARAFORMAT / GETPARAFORMAT */
                SW_PARAFORMAT2 pf;
                memset(&pf, 0, sizeof(pf));
                pf.cbSize = sizeof(pf);
                pf.dwMask = 0x00000008u | 0x00000001u; /* PFM_ALIGNMENT | PFM_STARTINDENT */
                pf.wAlignment = 3; /* PFA_CENTER */
                pf.dxStartIndent = 360;
                emit_int_fn("ctl.re50.setpf.ok", (long long)pSend(h, 0x0447 /* EM_SETPARAFORMAT */, 0, (LPARAM)&pf), GLE_SENTINEL, "-");

                SW_PARAFORMAT2 pfout;
                memset(&pfout, 0, sizeof(pfout));
                pfout.cbSize = sizeof(pfout);
                pSend(h, 0x043D /* EM_GETPARAFORMAT */, 0, (LPARAM)&pfout);
                snprintf(ex, sizeof(ex), "align=%u,ind=%ld", (unsigned)pfout.wAlignment, (long)pfout.dxStartIndent);
                emit("ctl.re50.getpf.ok", "ok", "-", ex);

                pfout.cbSize = 4;
                emit_int_fn("ctl.re50.setpf.bad_cb", (long long)pSend(h, 0x0447, 0, (LPARAM)&pfout), GLE_SENTINEL, "-");

                /* FINDTEXTEXW */
                SW_FINDTEXTEXW ft;
                memset(&ft, 0, sizeof(ft));
                ft.chrg.cpMin = 0; ft.chrg.cpMax = -1;
                ft.lpstrText = L"RichEdit";
                LRESULT fr = pSend(h, 0x047C /* EM_FINDTEXTEXW */, 1 /* FR_DOWN */, (LPARAM)&ft);
                snprintf(ex, sizeof(ex), "min=%ld,max=%ld", (long)ft.chrgText.cpMin, (long)ft.chrgText.cpMax);
                emit_int_fn("ctl.re50.find.hit", (long long)fr, GLE_SENTINEL, ex);

                ft.lpstrText = L"richedit";
                fr = pSend(h, 0x047C, 1 | 4 /* FR_DOWN|FR_MATCHCASE */, (LPARAM)&ft);
                emit_int_fn("ctl.re50.find.case_miss", (long long)fr, GLE_SENTINEL, "-");

                ft.lpstrText = L"Rich";
                fr = pSend(h, 0x047C, 1 | 2 /* FR_DOWN|FR_WHOLEWORD */, (LPARAM)&ft);
                emit_int_fn("ctl.re50.find.whole_miss", (long long)fr, GLE_SENTINEL, "-");

                /* EM_POSFROMCHAR (RichEdit takes WPARAM=&pt, LPARAM=cp!) */
                POINT pt0 = { -1, -1 }, pt5 = { -1, -1 };
                pSend(h, 0x00D6, (WPARAM)&pt0, 0);
                pSend(h, 0x00D6, (WPARAM)&pt5, 5);
                snprintf(ex, sizeof(ex), "x0_ge0=%d,mono_x=%d", pt0.x >= 0 ? 1 : 0, pt5.x > pt0.x ? 1 : 0);
                emit("ctl.re50.posfromchar", "ok", "-", ex);

                /* Undo / Redo via selection replace */
                cr.cpMin = 0; cr.cpMax = 5;
                pSend(h, 0x0437, 0, (LPARAM)&cr);
                SW_SETTEXTEX st_sel = { 2 /* ST_SELECTION */ | 1 /* ST_KEEPUNDO */, 1200 };
                pSend(h, 0x0461, (WPARAM)&st_sel, (LPARAM)L"Howdy");
                emit_int_fn("ctl.re50.canundo", (long long)pSend(h, 0x00C6, 0, 0), GLE_SENTINEL, "-");
                emit_int_fn("ctl.re50.undo", (long long)pSend(h, 0x00C7, 0, 0), GLE_SENTINEL, "-");
                emit_int_fn("ctl.re50.canredo", (long long)pSend(h, 0x0455 /* EM_CANREDO */, 0, 0), GLE_SENTINEL, "-");
                emit_int_fn("ctl.re50.redo", (long long)pSend(h, 0x0454 /* EM_REDO */, 0, 0), GLE_SENTINEL, "-");

                /* EM_STREAMIN / EM_STREAMOUT */
                {
                    static const WCHAR sin_txt[] = L"Stream19Data";
                    SW_STREAM_CTX sctx;
                    memset(&sctx, 0, sizeof(sctx));
                    sctx.src = (const BYTE *)sin_txt;
                    sctx.len = (LONG)(wcslen(sin_txt) * sizeof(WCHAR));
                    SW_EDITSTREAM es;
                    es.dwCookie = (DWORD_PTR)(uintptr_t)&sctx;
                    es.dwError = 0;
                    es.pfnCallback = sw_stream_in_cb;
                    LRESULT n_in = pSend(h, 0x0449 /* EM_STREAMIN */, 0x0001u | 0x0010u /* SF_TEXT|SF_UNICODE */, (LPARAM)&es);
                    snprintf(ex, sizeof(ex), "err=%lu", (unsigned long)es.dwError);
                    emit_int_fn("ctl.re50.streamin.u16", (long long)n_in, GLE_SENTINEL, ex);

                    memset(&sctx, 0, sizeof(sctx));
                    es.dwCookie = (DWORD_PTR)(uintptr_t)&sctx;
                    es.dwError = 0;
                    es.pfnCallback = sw_stream_out_cb;
                    LRESULT n_out = pSend(h, 0x044A /* EM_STREAMOUT */, 0x0001u | 0x0010u, (LPARAM)&es);
                    esc_wstr((const WCHAR *)sctx.out, (size_t)(sctx.out_len / (LONG)sizeof(WCHAR)), sb, sizeof(sb));
                    snprintf(ex, sizeof(ex), "bytes=%ld,txt=%s", (long)sctx.out_len, sb);
                    emit_int_fn("ctl.re50.streamout.u16", (long long)n_out, GLE_SENTINEL, ex);
                }

                pDestroy(h);
            }
            FreeLibrary(hmsft);
        }

        /* RichEdit20W basic parity check */
        HMODULE hre20 = LoadLibraryW(L"riched20.dll");
        emit("ctl.re20.load", hre20 ? "NONNULL" : "NULL", "-", "-");
        if (hre20) {
            HWND h = pCreateW(0, L"RichEdit20W", L"", WS_POPUP | 0x0044u, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
            emit("ctl.re20.create", h ? "NONNULL" : "NULL", "-", "-");
            if (h) {
                SW_SETTEXTEX st = { 0, 1200 };
                emit_int_fn("ctl.re20.settext", (long long)pSend(h, 0x0461, (WPARAM)&st, (LPARAM)L"RE20"), GLE_SENTINEL, "-");
                SW_GETTEXTLENGTHEX gtl = { 0x0008u, 1200 };
                emit_int_fn("ctl.re20.gtl", (long long)pSend(h, 0x045F, (WPARAM)&gtl, 0), GLE_SENTINEL, "-");
                pDestroy(h);
            }
            FreeLibrary(hre20);
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    printf("key\tret\tgle\textra\n");

    probe_sec1_gdiplus();
    probe_sec2_d2d1();
    probe_sec3_usp10();
    probe_sec4_controls();

    fflush(stdout);
    return 0;
}
