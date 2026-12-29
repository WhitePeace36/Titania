/*
 * Regression test for Bug Hunt 35 P2 perf & scaling fixes:
 *  - H35-PERF-16 (uxtheme_ext.cpp): 0 BB0 XMM6-15 spills across uxtheme_ext exports,
 *    XMM6-15 preservation, inline fault-safe probes, dark mode & panning fast paths.
 *  - H35-PERF-16 (oleaut32_var.cpp, oleaut32_num.cpp): 0 BB0 XMM6-15 spills across
 *    Var* exports, XMM6-15 preservation, inline trunc/floor/u64-to-BSTR/dec_to_bstr,
 *    VarDecFromR8/R4 exact integer fast paths & fractional rounding, IDispatch & vector paths.
 *  - H35-SC-06 (listview.cpp): O(N) HDM_SETORDERARRAY valid permutation + OOB/fault parity +
 *    documented Win11 100M LVS_OWNERDATA limit verification.
 *  - H35-SC-06 / H35-SC-08 (xembed.cpp): unbounded c->subs (>64), O(S) tt_xembed_subhosts_sync
 *    pruning, and refcounted client reclamation on close.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <commctrl.h>
#include <oleauto.h>
#include <olectl.h>
#include <uxtheme.h>
#include <vssym32.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* Call a Win64 function with up to 4 args while verifying XMM6-15 are preserved bit-for-bit across the ABI boundary. */
#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaa000000000006ULL },
    { 0x2222222222222207ULL, 0xbbbb000000000007ULL },
    { 0x3333333333333308ULL, 0xcccc000000000008ULL },
    { 0x4444444444444409ULL, 0xdddd000000000009ULL },
    { 0x555555555555550aULL, 0xeeee00000000000aULL },
    { 0x666666666666660bULL, 0xffff00000000000bULL },
    { 0x777777777777770cULL, 0x123400000000000cULL },
    { 0x888888888888880dULL, 0x567800000000000dULL },
    { 0x999999999999990eULL, 0x9abc00000000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0xdef000000000000fULL },
};
extern uint64_t xmm_guard_call4(void *fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                const xmm128_t *canary, xmm128_t *got);
__asm__(
    ".text\n"
    ".globl xmm_guard_call4\n"
    "xmm_guard_call4:\n"
    "    pushq %rbp\n"
    "    movq %rsp, %rbp\n"
    "    pushq %rbx\n"
    "    pushq %rsi\n"
    "    pushq %rdi\n"
    "    subq $200, %rsp\n"
    "    andq $-16, %rsp\n"
    "    movq %rcx, %rax\n"        /* fn */
    "    movq 48(%rbp), %r10\n"    /* a3 */
    "    movq 56(%rbp), %rsi\n"    /* canary */
    "    movq 64(%rbp), %rdi\n"    /* got */
    "    movups %xmm6,   32(%rsp)\n"
    "    movups %xmm7,   48(%rsp)\n"
    "    movups %xmm8,   64(%rsp)\n"
    "    movups %xmm9,   80(%rsp)\n"
    "    movups %xmm10,  96(%rsp)\n"
    "    movups %xmm11, 112(%rsp)\n"
    "    movups %xmm12, 128(%rsp)\n"
    "    movups %xmm13, 144(%rsp)\n"
    "    movups %xmm14, 160(%rsp)\n"
    "    movups %xmm15, 176(%rsp)\n"
    "    movups 0x00(%rsi), %xmm6\n"
    "    movups 0x10(%rsi), %xmm7\n"
    "    movups 0x20(%rsi), %xmm8\n"
    "    movups 0x30(%rsi), %xmm9\n"
    "    movups 0x40(%rsi), %xmm10\n"
    "    movups 0x50(%rsi), %xmm11\n"
    "    movups 0x60(%rsi), %xmm12\n"
    "    movups 0x70(%rsi), %xmm13\n"
    "    movups 0x80(%rsi), %xmm14\n"
    "    movups 0x90(%rsi), %xmm15\n"
    "    movq %rdx, %rcx\n"        /* a0 -> rcx */
    "    movq %r8,  %rdx\n"        /* a1 -> rdx */
    "    movq %r9,  %r8\n"         /* a2 -> r8 */
    "    movq %r10, %r9\n"         /* a3 -> r9 */
    "    call *%rax\n"
    "    movups %xmm6,  0x00(%rdi)\n"
    "    movups %xmm7,  0x10(%rdi)\n"
    "    movups %xmm8,  0x20(%rdi)\n"
    "    movups %xmm9,  0x30(%rdi)\n"
    "    movups %xmm10, 0x40(%rdi)\n"
    "    movups %xmm11, 0x50(%rdi)\n"
    "    movups %xmm12, 0x60(%rdi)\n"
    "    movups %xmm13, 0x70(%rdi)\n"
    "    movups %xmm14, 0x80(%rdi)\n"
    "    movups %xmm15, 0x90(%rdi)\n"
    "    movups  32(%rsp), %xmm6\n"
    "    movups  48(%rsp), %xmm7\n"
    "    movups  64(%rsp), %xmm8\n"
    "    movups  80(%rsp), %xmm9\n"
    "    movups  96(%rsp), %xmm10\n"
    "    movups 112(%rsp), %xmm11\n"
    "    movups 128(%rsp), %xmm12\n"
    "    movups 144(%rsp), %xmm13\n"
    "    movups 160(%rsp), %xmm14\n"
    "    movups 176(%rsp), %xmm15\n"
    "    leaq -24(%rbp), %rsp\n"
    "    popq %rdi\n"
    "    popq %rsi\n"
    "    popq %rbx\n"
    "    popq %rbp\n"
    "    ret\n"
);
static void check_xmm_call(void *fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, const char *tag)
{
    xmm128_t got[10];
    memset(got, 0, sizeof(got));
    (void)xmm_guard_call4(fn, a0, a1, a2, a3, k_xmm_canary, got);
    CHECK(memcmp(got, k_xmm_canary, sizeof(got)) == 0, "XMM6-15 clobbered in %s", tag);
}
#define XMM_CHECK_CALL(fn, a0, a1, a2, a3, tag) \
    check_xmm_call((void *)(fn), (uint64_t)(uintptr_t)(a0), (uint64_t)(uintptr_t)(a1), \
                   (uint64_t)(uintptr_t)(a2), (uint64_t)(uintptr_t)(a3), (tag))
#else
#define XMM_CHECK_CALL(fn, a0, a1, a2, a3, tag) ((void)0)
#endif

/* ---- Mock IDispatch returning a fixed VARIANT from DISPID_VALUE ---- */
typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    VARIANT val;
} MockDisp;

static HRESULT STDMETHODCALLTYPE md_qi(IDispatch *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = self;
        InterlockedIncrement(&((MockDisp *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE md_addref(IDispatch *self) { return (ULONG)InterlockedIncrement(&((MockDisp *)self)->refs); }
static ULONG STDMETHODCALLTYPE md_release(IDispatch *self) { return (ULONG)InterlockedDecrement(&((MockDisp *)self)->refs); }
static HRESULT STDMETHODCALLTYPE md_gtc(IDispatch *self, UINT *n) { (void)self; *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE md_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **p) { (void)self; (void)i; (void)l; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE md_gid(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE md_invoke(IDispatch *self, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                           DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)ae;
    if (id != DISPID_VALUE || !res) return DISP_E_MEMBERNOTFOUND;
    return VariantCopy(res, &((MockDisp *)self)->val);
}
static const IDispatchVtbl k_md_vtbl = { md_qi, md_addref, md_release, md_gtc, md_gti, md_gid, md_invoke };

static void test_uxtheme_ext(HWND hwnd, void *noaccess)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "load uxtheme.dll");
    if (!ux) return;

    typedef BOOL (WINAPI *fn_should_dark_t)(void);
    typedef BOOL (WINAPI *fn_allow_dark_t)(HWND, BOOL);
    typedef BOOL (WINAPI *fn_is_dark_t)(HWND);
    typedef UINT (WINAPI *fn_imm_type_t)(const WCHAR *);
    typedef DWORD (WINAPI *fn_imm_set_t)(BOOL, BOOL);
    typedef struct { DWORD idx, start, accent; } IMM_PREF;
    typedef HRESULT (WINAPI *fn_get_pref_t)(IMM_PREF *, BOOL);
    typedef DWORD (WINAPI *fn_clr_pref_t)(const IMM_PREF *, int, BOOL, int);
    typedef BOOL (WINAPI *fn_begin_pan_t)(HWND);
    typedef BOOL (WINAPI *fn_upd_pan_t)(HWND, LONG, LONG, BOOL);
    typedef BOOL (WINAPI *fn_end_pan_t)(HWND, BOOL);
    typedef HRESULT (WINAPI *fn_anim_prop_t)(HTHEME, int, int, int, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_anim_tr_t)(HTHEME, int, int, DWORD, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_timing_t)(HTHEME, int, void *, DWORD, DWORD *);

    fn_should_dark_t pShouldSys = (fn_should_dark_t)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(138));
    fn_should_dark_t pShouldApp = (fn_should_dark_t)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(132));
    fn_allow_dark_t pAllowDark = (fn_allow_dark_t)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(133));
    fn_is_dark_t pIsDark = (fn_is_dark_t)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(137));
    fn_imm_type_t pImmType = (fn_imm_type_t)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(96));
    fn_imm_set_t pImmSet = (fn_imm_set_t)(void *)GetProcAddress(ux, "GetImmersiveUserColorSetPreference");
    fn_get_pref_t pGetPref = (fn_get_pref_t)(void *)GetProcAddress(ux, "GetUserColorPreference");
    fn_clr_pref_t pClrPref = (fn_clr_pref_t)(void *)GetProcAddress(ux, "GetColorFromPreference");
    fn_begin_pan_t pBeginPan = (fn_begin_pan_t)(void *)GetProcAddress(ux, "BeginPanningFeedback");
    fn_upd_pan_t pUpdPan = (fn_upd_pan_t)(void *)GetProcAddress(ux, "UpdatePanningFeedback");
    fn_end_pan_t pEndPan = (fn_end_pan_t)(void *)GetProcAddress(ux, "EndPanningFeedback");
    fn_anim_prop_t pAnimProp = (fn_anim_prop_t)(void *)GetProcAddress(ux, "GetThemeAnimationProperty");
    fn_anim_tr_t pAnimTr = (fn_anim_tr_t)(void *)GetProcAddress(ux, "GetThemeAnimationTransform");
    fn_timing_t pTiming = (fn_timing_t)(void *)GetProcAddress(ux, "GetThemeTimingFunction");

    typedef HTHEME (WINAPI *fn_open_theme_t)(HWND, LPCWSTR);
    typedef HRESULT (WINAPI *fn_close_theme_t)(HTHEME);
    typedef BOOL (WINAPI *fn_sys_bool_t)(HTHEME, int);
    typedef int (WINAPI *fn_sys_size_t)(HTHEME, int);
    typedef HRESULT (WINAPI *fn_sys_font_t)(HTHEME, int, LOGFONTW *);
    typedef HBRUSH (WINAPI *fn_sys_brush_t)(HTHEME, int);
    typedef HRESULT (WINAPI *fn_doc_prop_t)(LPCWSTR, LPCWSTR, LPWSTR, int);
    typedef BOOL (WINAPI *fn_part_def_t)(HTHEME, int, int);
    typedef HRESULT (WINAPI *fn_theme_bool_t)(HTHEME, int, int, int, BOOL *);
    typedef HRESULT (WINAPI *fn_theme_int_t)(HTHEME, int, int, int, int *);
    typedef HRESULT (WINAPI *fn_theme_metric_t)(HTHEME, HDC, int, int, int, int *);
    typedef HRESULT (WINAPI *fn_theme_ilist_t)(HTHEME, int, int, int, INTLIST *);
    typedef HRESULT (WINAPI *fn_theme_tdur_t)(HTHEME, int, int, int, int, DWORD *);
    typedef HRESULT (WINAPI *fn_theme_pos_t)(HTHEME, int, int, int, POINT *);
    typedef HRESULT (WINAPI *fn_theme_rect_t)(HTHEME, int, int, int, RECT *);
    typedef HRESULT (WINAPI *fn_theme_margins_t)(HTHEME, HDC, int, int, int, LPCRECT, MARGINS *);
    typedef HRESULT (WINAPI *fn_theme_bge_t)(HTHEME, HDC, int, int, LPCRECT, LPRECT);
    typedef HRESULT (WINAPI *fn_theme_bgr_t)(HTHEME, HDC, int, int, LPCRECT, HRGN *);
    typedef HRESULT (WINAPI *fn_theme_orig_t)(HTHEME, int, int, int, PROPERTYORIGIN *);
    typedef HRESULT (WINAPI *fn_theme_str_t)(HTHEME, int, int, int, LPWSTR, int);
    typedef HRESULT (WINAPI *fn_hittest_t)(HTHEME, HDC, int, int, DWORD, LPCRECT, HRGN, POINT, WORD *);
    typedef BOOL (WINAPI *fn_dlg_tex_t)(HWND);

    #define UX_GP(type, var, name) type var = (type)(void *)GetProcAddress(ux, name); CHECK(var != NULL, "GetProcAddress %s", name)
    UX_GP(fn_open_theme_t, pOpenThemeData, "OpenThemeData");
    UX_GP(fn_close_theme_t, pCloseThemeData, "CloseThemeData");
    UX_GP(fn_sys_bool_t, pGetThemeSysBool, "GetThemeSysBool");
    UX_GP(fn_sys_size_t, pGetThemeSysSize, "GetThemeSysSize");
    UX_GP(fn_sys_font_t, pGetThemeSysFont, "GetThemeSysFont");
    UX_GP(fn_sys_brush_t, pGetThemeSysColorBrush, "GetThemeSysColorBrush");
    UX_GP(fn_doc_prop_t, pGetThemeDocumentationProperty, "GetThemeDocumentationProperty");
    UX_GP(fn_part_def_t, pIsThemePartDefined, "IsThemePartDefined");
    UX_GP(fn_theme_bool_t, pGetThemeBool, "GetThemeBool");
    UX_GP(fn_theme_int_t, pGetThemeEnumValue, "GetThemeEnumValue");
    UX_GP(fn_theme_int_t, pGetThemeInt, "GetThemeInt");
    UX_GP(fn_theme_metric_t, pGetThemeMetric, "GetThemeMetric");
    UX_GP(fn_theme_ilist_t, pGetThemeIntList, "GetThemeIntList");
    UX_GP(fn_theme_tdur_t, pGetThemeTransitionDuration, "GetThemeTransitionDuration");
    UX_GP(fn_theme_pos_t, pGetThemePosition, "GetThemePosition");
    UX_GP(fn_theme_rect_t, pGetThemeRect, "GetThemeRect");
    UX_GP(fn_theme_margins_t, pGetThemeMargins, "GetThemeMargins");
    UX_GP(fn_theme_bge_t, pGetThemeBackgroundExtent, "GetThemeBackgroundExtent");
    UX_GP(fn_theme_bgr_t, pGetThemeBackgroundRegion, "GetThemeBackgroundRegion");
    UX_GP(fn_theme_orig_t, pGetThemePropertyOrigin, "GetThemePropertyOrigin");
    UX_GP(fn_theme_str_t, pGetThemeString, "GetThemeString");
    UX_GP(fn_hittest_t, pHitTestThemeBackground, "HitTestThemeBackground");
    UX_GP(fn_dlg_tex_t, pIsThemeDialogTextureEnabled, "IsThemeDialogTextureEnabled");
    #undef UX_GP

    if (pShouldSys) XMM_CHECK_CALL(pShouldSys, 0, 0, 0, 0, "ShouldSystemUseDarkMode");
    if (pShouldApp) XMM_CHECK_CALL(pShouldApp, 0, 0, 0, 0, "ShouldAppsUseDarkMode");
    XMM_CHECK_CALL(pGetThemeSysBool, NULL, TMT_FLATMENUS, 0, 0, "GetThemeSysBool");
    CHECK(pGetThemeSysBool(NULL, TMT_FLATMENUS) == TRUE, "GetThemeSysBool(NULL, TMT_FLATMENUS)");
    CHECK(pGetThemeSysBool(NULL, 9999) == FALSE, "GetThemeSysBool(NULL, unknown)");
    CHECK(pGetThemeSysSize(NULL, TMT_SCROLLBARWIDTH) > 0, "GetThemeSysSize(NULL, TMT_SCROLLBARWIDTH)");
    LOGFONTW lf;
    memset(&lf, 0xCC, sizeof(lf));
    XMM_CHECK_CALL(pGetThemeSysFont, NULL, TMT_MSGBOXFONT, &lf, 0, "GetThemeSysFont");
    CHECK(pGetThemeSysFont(NULL, TMT_MSGBOXFONT, &lf) == S_OK && lf.lfFaceName[0] != 0, "GetThemeSysFont");
    CHECK(pGetThemeSysFont(NULL, TMT_MSGBOXFONT, (LOGFONTW *)noaccess) == E_POINTER, "GetThemeSysFont noaccess");
    HBRUSH br = pGetThemeSysColorBrush(NULL, COLOR_WINDOW);
    CHECK(br != NULL, "GetThemeSysColorBrush");
    if (br) DeleteObject(br);

    if (pImmSet) XMM_CHECK_CALL(pImmSet, FALSE, TRUE, 0, 0, "GetImmersiveUserColorSetPreference");
    if (pGetPref && pClrPref) {
        IMM_PREF pref = { 0, 0, 0 };
        XMM_CHECK_CALL(pGetPref, &pref, FALSE, 0, 0, "GetUserColorPreference");
        CHECK(pGetPref(&pref, FALSE) == S_OK && pref.accent != 0, "GetUserColorPreference");
        CHECK(pGetPref((IMM_PREF *)noaccess, FALSE) == E_POINTER, "GetUserColorPreference noaccess");
        XMM_CHECK_CALL(pClrPref, &pref, 0, FALSE, 0, "GetColorFromPreference");
        CHECK(pClrPref(&pref, 0, FALSE, 0) == 0xFF000000u, "GetColorFromPreference type 0");
        CHECK(pClrPref((const IMM_PREF *)noaccess, 0, FALSE, 0) == 0u, "GetColorFromPreference noaccess");
    }
    if (pImmType) {
        XMM_CHECK_CALL(pImmType, L"ImmersiveApplicationBackground", 0, 0, 0, "ImmType");
        CHECK(pImmType(L"ImmersiveApplicationBackground") == 0u, "ImmType bg");
        CHECK(pImmType(L"ImmersiveSystemAccent") == 2u, "ImmType accent");
        CHECK(pImmType(L"Nope") == ~0u, "ImmType bad");
        CHECK(pImmType((const WCHAR *)noaccess) == ~0u, "ImmType noaccess");
    }
    WCHAR doc[64] = { 0 };
    XMM_CHECK_CALL(pGetThemeDocumentationProperty, L"aero.msstyles", L"DisplayName", doc, 64, "GetThemeDocumentationProperty");
    CHECK(pGetThemeDocumentationProperty(L"aero.msstyles", L"DisplayName", doc, 64) == S_OK &&
          wcscmp(doc, L"Windows Aero") == 0, "GetThemeDocumentationProperty DisplayName");
    CHECK(pGetThemeDocumentationProperty(L"aero.msstyles", L"Version", doc, 64) == S_OK &&
          wcscmp(doc, L"1.0") == 0, "GetThemeDocumentationProperty Version");
    CHECK(pGetThemeDocumentationProperty(L"aero.msstyles", L"NoSuchPropertyName12345", doc, 64) == (HRESULT)0x80070002u,
          "GetThemeDocumentationProperty unknown");
    CHECK(pGetThemeDocumentationProperty((LPCWSTR)noaccess, L"Version", doc, 64) == E_POINTER,
          "GetThemeDocumentationProperty noaccess theme");
    CHECK(pGetThemeDocumentationProperty(L"aero.msstyles", L"Version", (LPWSTR)noaccess, 64) == E_POINTER,
          "GetThemeDocumentationProperty noaccess out");

    HTHEME ht = pOpenThemeData(hwnd, L"BUTTON");
    CHECK(ht != NULL, "OpenThemeData BUTTON");
    if (ht) {
        XMM_CHECK_CALL(pIsThemePartDefined, ht, 1, 0, 0, "IsThemePartDefined");
        CHECK(pIsThemePartDefined(ht, 1, 0) == TRUE, "IsThemePartDefined BP_PUSHBUTTON");
        CHECK(pIsThemePartDefined(ht, 999, 0) == FALSE, "IsThemePartDefined OOB");
        BOOL b = FALSE;
        CHECK(pGetThemeBool(ht, 1, 1, TMT_COMPOSITED, &b) == S_OK && b == TRUE, "GetThemeBool");
        CHECK(pGetThemeBool(ht, 1, 1, TMT_COMPOSITED, (BOOL *)noaccess) == E_POINTER, "GetThemeBool noaccess");
        int ev = -1;
        CHECK(pGetThemeEnumValue(ht, 1, 1, TMT_BGTYPE, &ev) == S_OK && ev == 1, "GetThemeEnumValue");
        int iv = -1;
        CHECK(pGetThemeInt(ht, 1, 1, TMT_ALPHALEVEL, &iv) == S_OK && iv == 255, "GetThemeInt");
        CHECK(pGetThemeMetric(ht, NULL, 1, 1, TMT_SCROLLBARWIDTH, &iv) == S_OK && iv > 0, "GetThemeMetric");
        INTLIST il;
        memset(&il, 0, sizeof(il));
        CHECK(pGetThemeIntList(ht, 1, 0, TMT_TRANSITIONDURATIONS, &il) == S_OK && il.iValueCount == 37,
              "GetThemeIntList pushbtn count=%d", il.iValueCount);
        DWORD dur = 999;
        CHECK(pGetThemeTransitionDuration(ht, 1, 1, 2, TMT_TRANSITIONDURATIONS, &dur) == S_OK && dur == 100,
              "GetThemeTransitionDuration dur=%lu", (unsigned long)dur);
        POINT pt = { 9, 9 };
        CHECK(pGetThemePosition(ht, 1, 1, TMT_OFFSET, &pt) == S_OK && pt.x == 0 && pt.y == 0, "GetThemePosition");
        RECT rc = { 0 };
        CHECK(pGetThemeRect(ht, 1, 1, TMT_DEFAULTPANESIZE, &rc) == S_OK && rc.right == 100 && rc.bottom == 24,
              "GetThemeRect");
        CHECK(pGetThemeRect(ht, 1, 1, TMT_DEFAULTPANESIZE, (RECT *)noaccess) == E_POINTER, "GetThemeRect noaccess");
        MARGINS mg = { 0 };
        CHECK(pGetThemeMargins(ht, NULL, 1, 1, TMT_CONTENTMARGINS, NULL, &mg) == S_OK, "GetThemeMargins");
        RECT ext = { 0 }, content = { 10, 10, 50, 30 };
        CHECK(pGetThemeBackgroundExtent(ht, NULL, 1, 1, &content, &ext) == S_OK, "GetThemeBackgroundExtent");
        HRGN rgn = NULL;
        CHECK(pGetThemeBackgroundRegion(ht, NULL, 1, 1, &content, &rgn) == S_OK && rgn != NULL, "GetThemeBackgroundRegion");
        if (rgn) DeleteObject(rgn);
        PROPERTYORIGIN po = PO_NOTFOUND;
        CHECK(pGetThemePropertyOrigin(ht, 1, 1, TMT_ALPHALEVEL, &po) == S_OK && po == PO_CLASS, "GetThemePropertyOrigin");
        WCHAR sbuf[32] = { 0 };
        CHECK(pGetThemeString(ht, 1, 1, TMT_DISPLAYNAME, sbuf, 32) == S_OK && wcscmp(sbuf, L"Aero") == 0, "GetThemeString");
        WORD htcode = 0;
        POINT hitp = { 20, 20 };
        CHECK(pHitTestThemeBackground(ht, NULL, 1, 1, 0, &content, NULL, hitp, &htcode) == S_OK && htcode == HTCLIENT,
              "HitTestThemeBackground");
        DWORD out_cb = 0, prop_val = 0;
        if (pAnimProp)
            CHECK(pAnimProp(ht, 1, 1, 0, &prop_val, sizeof(prop_val), &out_cb) == (HRESULT)0x80070490u && out_cb == 4u,
                  "GetThemeAnimationProperty BUTTON");
        if (pAnimTr) {
            BYTE tr[32];
            CHECK(pAnimTr(ht, 1, 1, 0, tr, sizeof(tr), &out_cb) == (HRESULT)0x80070490u, "GetThemeAnimationTransform BUTTON");
        }
        if (pTiming) {
            BYTE tf[24];
            CHECK(pTiming(ht, 1, tf, sizeof(tf), &out_cb) == (HRESULT)0x80070490u, "GetThemeTimingFunction BUTTON");
        }
        pCloseThemeData(ht);
    }

    XMM_CHECK_CALL(pIsThemeDialogTextureEnabled, hwnd, 0, 0, 0, "IsThemeDialogTextureEnabled");
    CHECK(pIsThemeDialogTextureEnabled(NULL) == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "IsThemeDialogTextureEnabled NULL");
    CHECK(pIsThemeDialogTextureEnabled(hwnd) == FALSE, "IsThemeDialogTextureEnabled valid");
    if (pIsDark && pAllowDark) {
        XMM_CHECK_CALL(pIsDark, hwnd, 0, 0, 0, "IsDarkModeAllowedForWindow");
        CHECK(pIsDark(hwnd) == FALSE, "IsDarkModeAllowedForWindow initial");
        CHECK(pAllowDark(hwnd, TRUE) == FALSE, "AllowDarkModeForWindow enable");
        CHECK(pIsDark(hwnd) == TRUE, "IsDarkModeAllowedForWindow enabled");
        CHECK(pAllowDark(hwnd, FALSE) == TRUE, "AllowDarkModeForWindow disable");
        CHECK(pIsDark(hwnd) == FALSE, "IsDarkModeAllowedForWindow disabled");
    }
    if (pBeginPan && pUpdPan && pEndPan) {
        XMM_CHECK_CALL(pUpdPan, hwnd, 5, 5, FALSE, "UpdatePanningFeedback");
        CHECK(pUpdPan(hwnd, 5, 5, FALSE) == FALSE, "UpdatePanningFeedback before begin");
        CHECK(pEndPan(hwnd, FALSE) == FALSE, "EndPanningFeedback before begin");
        CHECK(pBeginPan(hwnd) == TRUE, "BeginPanningFeedback");
        CHECK(pUpdPan(hwnd, 10, -4, TRUE) == TRUE, "UpdatePanningFeedback");
        CHECK(pEndPan(hwnd, TRUE) == TRUE, "EndPanningFeedback");
    }
}

static void test_oleaut32_var_num(void *noaccess)
{
    /* VarDecFromR8: exact integer fast paths + fractional slow paths */
    DECIMAL d;
    memset(&d, 0xAA, sizeof(d));
    CHECK(VarDecFromR8(0.0, &d) == S_OK && d.scale == 0 && d.sign == 0 && d.Hi32 == 0 && d.Lo64 == 0, "VarDecFromR8(0.0)");
    CHECK(VarDecFromR8(-0.0, &d) == S_OK && d.scale == 0 && d.sign == 0 && d.Hi32 == 0 && d.Lo64 == 0, "VarDecFromR8(-0.0)");
    CHECK(VarDecFromR8(-123456789012345.0, &d) == S_OK && d.scale == 0 && d.sign == 0x80 && d.Lo64 == 123456789012345ULL,
          "VarDecFromR8(-123456789012345.0)");
    CHECK(VarDecFromR8(123.45, &d) == S_OK && d.scale == 2 && d.sign == 0 && d.Lo64 == 12345ULL, "VarDecFromR8(123.45)");
    CHECK(VarDecFromR8(INFINITY, &d) == DISP_E_OVERFLOW, "VarDecFromR8(INF)");

    /* VarDecFromR4: exact integer fast path + fractional */
    CHECK(VarDecFromR4(-987654.0f, &d) == S_OK && d.scale == 0 && d.sign == 0x80 && d.Lo64 == 987654ULL, "VarDecFromR4(-987654.0f)");
    CHECK(VarDecFromR4(12.5f, &d) == S_OK && d.scale == 1 && d.Lo64 == 125ULL, "VarDecFromR4(12.5f)");

    /* VarDecFromStr / VarCyFromStr / VarBstrFromDec / VarBstrFromCy (incl. leading-zero pad loop) */
    CHECK(VarDecFromStr(L"-0.00005", 0x0409, 0, &d) == S_OK && d.scale == 5 && d.sign == 0x80 && d.Lo64 == 5ULL,
          "VarDecFromStr(-0.00005)");
    BSTR b = NULL;
    CHECK(VarBstrFromDec(&d, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"-0.00005") == 0, "VarBstrFromDec(-0.00005)");
    SysFreeString(b);

    CY cy;
    CHECK(VarCyFromStr(L"12345.6789", 0x0409, 0, &cy) == S_OK && cy.int64 == 123456789LL, "VarCyFromStr");
    b = NULL;
    CHECK(VarBstrFromCy(cy, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"12345.6789") == 0, "VarBstrFromCy");
    SysFreeString(b);
    CHECK(VarBstrFromCy(cy, 0x0409, 0x20000000u, &b) == E_INVALIDARG && GetLastError() == ERROR_INVALID_PARAMETER,
          "VarBstrFromCy bad flags");

    /* Var*FromDec (banker's rounding + overflow) */
    DECIMAL dh = { 0 };
    dh.scale = 1; dh.Lo64 = 25; /* 2.5 -> banker's rounds to 2 */
    LONG i4 = -1; LONGLONG i8 = -1; SHORT i2 = -1; signed char i1 = -1;
    BYTE ui1 = 0; USHORT ui2 = 0; ULONG ui4 = 0; ULONGLONG ui8 = 0;
    CHECK(VarI4FromDec(&dh, &i4) == S_OK && i4 == 2, "VarI4FromDec(2.5)==2");
    CHECK(VarI8FromDec(&dh, &i8) == S_OK && i8 == 2, "VarI8FromDec(2.5)==2");
    CHECK(VarI2FromDec(&dh, &i2) == S_OK && i2 == 2, "VarI2FromDec(2.5)==2");
    CHECK(VarI1FromDec(&dh, &i1) == S_OK && i1 == 2, "VarI1FromDec(2.5)==2");
    CHECK(VarUI1FromDec(&dh, &ui1) == S_OK && ui1 == 2, "VarUI1FromDec(2.5)==2");
    CHECK(VarUI2FromDec(&dh, &ui2) == S_OK && ui2 == 2, "VarUI2FromDec(2.5)==2");
    CHECK(VarUI4FromDec(&dh, &ui4) == S_OK && ui4 == 2, "VarUI4FromDec(2.5)==2");
    CHECK(VarUI8FromDec(&dh, &ui8) == S_OK && ui8 == 2, "VarUI8FromDec(2.5)==2");
    CHECK(VarCyFromDec(&dh, &cy) == S_OK && cy.int64 == 25000LL, "VarCyFromDec(2.5)");
    XMM_CHECK_CALL(VarDecFromStr, L"-0.00005", 0x0409, 0, &d, "VarDecFromStr");
    XMM_CHECK_CALL(VarCyFromDec, &dh, &cy, 0, 0, "VarCyFromDec");
    XMM_CHECK_CALL(VarI4FromDec, &dh, &i4, 0, 0, "VarI4FromDec");
    XMM_CHECK_CALL(VarUI8FromDec, &dh, &ui8, 0, 0, "VarUI8FromDec");

    /* VarDec arithmetic & VarDecCmp / VarDecCmpR8 / VarCyMul / VarCyCmpR8 */
    DECIMAL da = { 0 }, db = { 0 }, dr = { 0 };
    da.scale = 2; da.Lo64 = 1050; /* 10.50 */
    db.scale = 1; db.Lo64 = 25;   /* 2.5 */
    CHECK(VarDecAdd(&da, &db, &dr) == S_OK && dr.Lo64 == 1300 && dr.scale == 2, "VarDecAdd");
    CHECK(VarDecSub(&da, &db, &dr) == S_OK && dr.Lo64 == 800 && dr.scale == 2, "VarDecSub");
    CHECK(VarDecMul(&da, &db, &dr) == S_OK && dr.Lo64 == 26250 && dr.scale == 3, "VarDecMul");
    CHECK(VarDecDiv(&da, &db, &dr) == S_OK && dr.Lo64 == 42 && dr.scale == 1, "VarDecDiv");
    CHECK(VarDecCmp(&da, &db) == VARCMP_GT, "VarDecCmp");
    CHECK(VarDecCmpR8(&da, 10.5) == VARCMP_EQ, "VarDecCmpR8 eq");
    CHECK(VarDecCmpR8(&da, 11.0) == VARCMP_LT, "VarDecCmpR8 lt");
    CHECK(VarDecFix(&db, &dr) == S_OK && dr.Lo64 == 2 && dr.scale == 0, "VarDecFix");
    db.sign = 0x80; /* -2.5 */
    CHECK(VarDecInt(&db, &dr) == S_OK && dr.Lo64 == 3 && dr.sign == 0x80, "VarDecInt(-2.5)==-3");
    CHECK(VarDecRound(&db, 0, &dr) == S_OK && dr.Lo64 == 2 && dr.sign == 0x80, "VarDecRound(-2.5,0)==-2");

    CY c1, c2, c3;
    c1.int64 = 150000LL; c2.int64 = 20000LL;
    CHECK(VarCyMul(c1, c2, &c3) == S_OK && c3.int64 == 300000LL, "VarCyMul");
    CHECK(VarCyCmpR8(c3, 30.0) == VARCMP_EQ, "VarCyCmpR8");

    /* VarBstrFromI1/UI1/I2/UI2/UI8/R4 */
    CHECK(VarBstrFromI1(-128, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"-128") == 0, "VarBstrFromI1"); SysFreeString(b);
    CHECK(VarBstrFromUI1(255, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"255") == 0, "VarBstrFromUI1"); SysFreeString(b);
    CHECK(VarBstrFromI2(-32768, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"-32768") == 0, "VarBstrFromI2"); SysFreeString(b);
    CHECK(VarBstrFromUI2(65535, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"65535") == 0, "VarBstrFromUI2"); SysFreeString(b);
    CHECK(VarBstrFromUI8(18446744073709551615ULL, 0x0409, 0, &b) == S_OK && b &&
          wcscmp(b, L"18446744073709551615") == 0, "VarBstrFromUI8 MAX"); SysFreeString(b);
    CHECK(VarBstrFromR4(0.0f, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"0") == 0, "VarBstrFromR4(0)"); SysFreeString(b);
    CHECK(VarBstrFromR4(654322.25f, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"654322.3") == 0, "VarBstrFromR4(654322.25)"); SysFreeString(b);

    /* VarDateFromStr / VarBstrFromDate (incl. pre-1601 year substitution) */
    DATE dt = 0.0;
    CHECK(VarDateFromStr(L"2025-07-04 13:45:30", 0x0409, 0, &dt) == S_OK && dt > 45000.0, "VarDateFromStr");
    CHECK(VarBstrFromDate(dt, 0x0409, 0, &b) == S_OK && b && wcsstr(b, L"2025") != NULL, "VarBstrFromDate 2025"); SysFreeString(b);
    SYSTEMTIME st1599 = { 1599, 3, 0, 15, 0, 0, 0, 0 };
    DATE dt1599 = 0.0;
    CHECK(SystemTimeToVariantTime(&st1599, &dt1599) != 0, "SystemTimeToVariantTime 1599");
    CHECK(VarBstrFromDate(dt1599, 0x0409, 0, &b) == S_OK && b && wcsstr(b, L"1599") != NULL, "VarBstrFromDate pre-1601"); SysFreeString(b);

    /* OleTranslateColor */
    COLORREF clr = 0;
    XMM_CHECK_CALL(OleTranslateColor, 0x00112233u, NULL, &clr, 0, "OleTranslateColor RGB");
    XMM_CHECK_CALL(OleTranslateColor, 0x80000005u, NULL, &clr, 0, "OleTranslateColor SYS");
    CHECK(OleTranslateColor(0x00112233u, NULL, &clr) == S_OK && clr == 0x00112233u, "OleTranslateColor RGB");
    CHECK(OleTranslateColor(0x80000005u, NULL, &clr) == S_OK, "OleTranslateColor COLOR_WINDOW");
    CHECK(OleTranslateColor(0x800000FFu, NULL, &clr) == E_INVALIDARG, "OleTranslateColor invalid sys");

    /* Var*FromStr & VarNumFromParseNum */
    CHECK(VarI1FromStr(L"-42", 0x0409, 0, &i1) == S_OK && i1 == -42, "VarI1FromStr");
    CHECK(VarUI1FromStr(L"200", 0x0409, 0, &ui1) == S_OK && ui1 == 200, "VarUI1FromStr");
    CHECK(VarI2FromStr(L"-1234", 0x0409, 0, &i2) == S_OK && i2 == -1234, "VarI2FromStr");
    CHECK(VarUI2FromStr(L"60000", 0x0409, 0, &ui2) == S_OK && ui2 == 60000, "VarUI2FromStr");
    CHECK(VarUI8FromStr(L"9999999999999", 0x0409, 0, &ui8) == S_OK && ui8 == 9999999999999ULL, "VarUI8FromStr");
    float f4 = 0.0f;
    CHECK(VarR4FromStr(L"3.5", 0x0409, 0, &f4) == S_OK && f4 == 3.5f, "VarR4FromStr");
    NUMPARSE np;
    BYTE digs[32];
    VARIANT vout;
    VariantInit(&vout);
    CHECK(VarNumFromParseNum((NUMPARSE *)noaccess, digs, VTBIT_I4, &vout) == E_INVALIDARG, "VarNumFromParseNum noaccess np");
    memset(&np, 0, sizeof(np)); np.cDig = 32; np.dwInFlags = NUMPRS_STD;
    CHECK(VarParseNumFromStr(L"&HFF", 0x0409, 0, &np, digs) == S_OK, "VarParseNumFromStr hex");
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_I4, &vout) == S_OK && V_VT(&vout) == VT_I4 && V_I4(&vout) == 255,
          "VarNumFromParseNum hex 255");

    /* VARIANT arithmetic / bitwise / trunc / floor / cmp / cat / IDispatch */
    VARIANT vl, vr, vres;
    VariantInit(&vl); VariantInit(&vr); VariantInit(&vres);
    V_VT(&vl) = VT_I4; V_I4(&vl) = 100;
    V_VT(&vr) = VT_I4; V_I4(&vr) = 23;
    CHECK(VarAdd(&vl, &vr, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == 123, "VarAdd");
    CHECK(VarSub(&vl, &vr, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == 77, "VarSub");
    CHECK(VarMul(&vl, &vr, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == 2300, "VarMul");
    CHECK(VarIdiv(&vl, &vr, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == 4, "VarIdiv");
    CHECK(VarMod(&vl, &vr, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == 8, "VarMod");
    CHECK(VarAnd(&vl, &vr, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == (100 & 23), "VarAnd");
    CHECK(VarNot(&vl, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == ~100, "VarNot");
    CHECK(VarCmp(&vl, &vr, 0x0409, 0) == VARCMP_GT, "VarCmp");

    V_VT(&vl) = VT_R8; V_R8(&vl) = -2.7;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == -2.0, "VarFix(-2.7)==-2.0");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == -3.0, "VarInt(-2.7)==-3.0");
    V_VT(&vl) = VT_R8; V_R8(&vl) = 0.5;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == 0.0 && !signbit(V_R8(&vres)), "VarFix(0.5)==+0.0");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == 0.0 && !signbit(V_R8(&vres)), "VarInt(0.5)==+0.0");
    V_VT(&vl) = VT_R8; V_R8(&vl) = -0.5;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == 0.0 && signbit(V_R8(&vres)), "VarFix(-0.5)==-0.0");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == -1.0, "VarInt(-0.5)==-1.0");
    V_VT(&vl) = VT_R8; V_R8(&vl) = 0.0;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == 0.0 && !signbit(V_R8(&vres)), "VarFix(0.0)==+0.0");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == 0.0 && !signbit(V_R8(&vres)), "VarInt(0.0)==+0.0");
    V_VT(&vl) = VT_R8; V_R8(&vl) = -0.0;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == 0.0 && signbit(V_R8(&vres)), "VarFix(-0.0)==-0.0");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R8 && V_R8(&vres) == 0.0 && signbit(V_R8(&vres)), "VarInt(-0.0)==-0.0");

    V_VT(&vl) = VT_R4; V_R4(&vl) = -2.3f;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == -2.0f, "VarFix(-2.3f)==-2.0f");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == -3.0f, "VarInt(-2.3f)==-3.0f");
    V_VT(&vl) = VT_R4; V_R4(&vl) = 0.5f;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == 0.0f && !signbit(V_R4(&vres)), "VarFix(0.5f)==+0.0f");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == 0.0f && !signbit(V_R4(&vres)), "VarInt(0.5f)==+0.0f");
    V_VT(&vl) = VT_R4; V_R4(&vl) = -0.5f;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == 0.0f && signbit(V_R4(&vres)), "VarFix(-0.5f)==-0.0f");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == -1.0f, "VarInt(-0.5f)==-1.0f");
    V_VT(&vl) = VT_R4; V_R4(&vl) = 0.0f;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == 0.0f && !signbit(V_R4(&vres)), "VarFix(0.0f)==+0.0f");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == 0.0f && !signbit(V_R4(&vres)), "VarInt(0.0f)==+0.0f");
    V_VT(&vl) = VT_R4; V_R4(&vl) = -0.0f;
    CHECK(VarFix(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == 0.0f && signbit(V_R4(&vres)), "VarFix(-0.0f)==-0.0f");
    CHECK(VarInt(&vl, &vres) == S_OK && V_VT(&vres) == VT_R4 && V_R4(&vres) == 0.0f && signbit(V_R4(&vres)), "VarInt(-0.0f)==-0.0f");

    MockDisp md;
    md.lpVtbl = &k_md_vtbl;
    md.refs = 1;
    VariantInit(&md.val);
    V_VT(&md.val) = VT_I4; V_I4(&md.val) = 77;
    CHECK(VarI4FromDisp((IDispatch *)&md, 0x0409, &i4) == S_OK && i4 == 77, "VarI4FromDisp");
    CHECK(VarI4FromDisp(NULL, 0x0409, &i4) == DISP_E_TYPEMISMATCH, "VarI4FromDisp NULL");
    V_VT(&vl) = VT_DISPATCH; V_DISPATCH(&vl) = (IDispatch *)&md;
    V_VT(&vr) = VT_I4; V_I4(&vr) = 23;
    CHECK(VarAdd(&vl, &vr, &vres) == S_OK && V_VT(&vres) == VT_I4 && V_I4(&vres) == 100, "VarAdd VT_DISPATCH");
    XMM_CHECK_CALL(VarAdd, &vl, &vr, &vres, 0, "VarAdd VT_DISPATCH");
    XMM_CHECK_CALL(VarDecAdd, &da, &db, &dr, 0, "VarDecAdd");
    XMM_CHECK_CALL(VarI4FromDisp, &md, 0x0409, &i4, 0, "VarI4FromDisp");
    XMM_CHECK_CALL(VarUI8FromStr, L"9999999999999", 0x0409, 0, &ui8, "VarUI8FromStr");

    /* VectorFromBstr / BstrFromVector / SetOaNoCache */
    BSTR src_b = SysAllocStringByteLen("hello", 5);
    SAFEARRAY *psa = NULL;
    CHECK(VectorFromBstr(src_b, &psa) == S_OK && psa != NULL, "VectorFromBstr");
    BSTR dst_b = NULL;
    CHECK(BstrFromVector(psa, &dst_b) == S_OK && dst_b && SysStringByteLen(dst_b) == 5 &&
          memcmp(dst_b, "hello", 5) == 0, "BstrFromVector");
    CHECK(BstrFromVector((SAFEARRAY *)noaccess, &dst_b) == E_INVALIDARG, "BstrFromVector noaccess psa");
    CHECK(BstrFromVector(psa, (BSTR *)noaccess) == E_INVALIDARG, "BstrFromVector noaccess out");
    if (dst_b) SysFreeString(dst_b);
    if (psa) SafeArrayDestroy(psa);
    SysFreeString(src_b);

    typedef void (WINAPI *fn_set_oa_nocache_t)(void);
    HMODULE oa = GetModuleHandleA("oleaut32.dll");
    fn_set_oa_nocache_t pSetOaNoCache = oa ? (fn_set_oa_nocache_t)(void *)GetProcAddress(oa, "SetOaNoCache") : NULL;
    CHECK(pSetOaNoCache != NULL, "GetProcAddress SetOaNoCache");
    if (pSetOaNoCache) {
        XMM_CHECK_CALL(pSetOaNoCache, 0, 0, 0, 0, "SetOaNoCache 1");
        XMM_CHECK_CALL(pSetOaNoCache, 0, 0, 0, 0, "SetOaNoCache 2");
    }
}

static void test_listview_header(HWND parent, void *noaccess)
{
    /* H35-SC-06: HDM_SETORDERARRAY O(N) on 3000 columns */
    HWND hd = CreateWindowExW(0, WC_HEADERW, L"", WS_CHILD, 0, 0, 400, 30, parent, NULL, NULL, NULL);
    CHECK(hd != NULL, "create SysHeader32");
    if (hd) {
        const int N = 3000;
        HDITEMW hi;
        memset(&hi, 0, sizeof(hi));
        hi.mask = HDI_WIDTH;
        hi.cxy = 10;
        for (int i = 0; i < N; i++) {
            LRESULT idx = SendMessageW(hd, HDM_INSERTITEMW, (WPARAM)i, (LPARAM)&hi);
            if (idx != i) { CHECK(0, "HDM_INSERTITEMW %d got %ld", i, (long)idx); break; }
        }
        int *ord = (int *)malloc((size_t)N * sizeof(int));
        int *got = (int *)malloc((size_t)N * sizeof(int));
        CHECK(ord && got, "alloc order arrays");
        if (ord && got) {
            for (int i = 0; i < N; i++) ord[i] = N - 1 - i;
            DWORD t0 = GetTickCount();
            CHECK(SendMessageW(hd, HDM_SETORDERARRAY, (WPARAM)N, (LPARAM)ord) == TRUE, "HDM_SETORDERARRAY 3000");
            DWORD dt = GetTickCount() - t0;
            CHECK(dt < 500, "HDM_SETORDERARRAY 3000 took %lums (must be O(N))", (unsigned long)dt);
            CHECK(SendMessageW(hd, HDM_GETORDERARRAY, (WPARAM)N, (LPARAM)got) == TRUE, "HDM_GETORDERARRAY 3000");
            CHECK(got[0] == N - 1 && got[N / 2] == N - 1 - N / 2 && got[N - 1] == 0,
                  "HDM_GETORDERARRAY values (%d,%d,%d)", got[0], got[N / 2], got[N - 1]);
            CHECK(SendMessageW(hd, HDM_ORDERTOINDEX, 0, 0) == N - 1, "HDM_ORDERTOINDEX(0)");
            /* Unreadable array rejected without corrupting order */
            CHECK(SendMessageW(hd, HDM_SETORDERARRAY, (WPARAM)N, (LPARAM)noaccess) == FALSE,
                  "HDM_SETORDERARRAY noaccess");
            CHECK(SendMessageW(hd, HDM_ORDERTOINDEX, 0, 0) == N - 1, "order intact after noaccess");
        }
        free(ord);
        free(got);
        DestroyWindow(hd);
    }

    /* Win11 parity on OOB HDM_SETORDERARRAY: (1,0,2) -> (3,0,1) == (0,2,1) */
    HWND hd3 = CreateWindowExW(0, WC_HEADERW, L"", WS_CHILD, 0, 0, 200, 30, parent, NULL, NULL, NULL);
    if (hd3) {
        HDITEMW hi;
        memset(&hi, 0, sizeof(hi));
        hi.mask = HDI_WIDTH; hi.cxy = 20;
        for (int i = 0; i < 3; i++) SendMessageW(hd3, HDM_INSERTITEMW, (WPARAM)i, (LPARAM)&hi);
        int ord1[3] = { 1, 0, 2 }, bad[3] = { 3, 0, 1 }, out[3] = { -1, -1, -1 };
        CHECK(SendMessageW(hd3, HDM_SETORDERARRAY, 3, (LPARAM)ord1) == TRUE, "hd3 valid");
        CHECK(SendMessageW(hd3, HDM_SETORDERARRAY, 3, (LPARAM)bad) == TRUE, "hd3 OOB");
        CHECK(SendMessageW(hd3, HDM_GETORDERARRAY, 3, (LPARAM)out) == TRUE &&
              out[0] == 0 && out[1] == 2 && out[2] == 1,
              "hd3 OOB parity got (%d,%d,%d)", out[0], out[1], out[2]);
        DestroyWindow(hd3);
    }

    /* Documented Win11 LVS_OWNERDATA 100M cap (100M OK, 100M+1 / INT_MAX -> FALSE) */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_OWNERDATA,
                              0, 0, 200, 120, parent, NULL, NULL, NULL);
    CHECK(lv != NULL, "create LVS_OWNERDATA lv");
    if (lv) {
        CHECK(SendMessageW(lv, LVM_SETITEMCOUNT, 100000000, 0) != 0, "LVM_SETITEMCOUNT(100M) OK");
        CHECK(SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0) == 100000000, "LVM_GETITEMCOUNT == 100M");
        CHECK(SendMessageW(lv, LVM_SETITEMCOUNT, 100000001, 0) == 0, "LVM_SETITEMCOUNT(100M+1) FALSE");
        CHECK(SendMessageW(lv, LVM_SETITEMCOUNT, INT_MAX, 0) == 0, "LVM_SETITEMCOUNT(INT_MAX) FALSE");
        DestroyWindow(lv);
    }
}

static void test_xembed_scaling(HWND parent)
{
    typedef int64_t (WINAPI *xembed_fn)(HWND, int, int, uint64_t *);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    xembed_fn xt = u32 ? (xembed_fn)(void *)GetProcAddress(u32, "TitaniaXembedTest") : NULL;
    CHECK(xt != NULL, "TitaniaXembedTest exported (TITANIA_TEST_HOOKS=1)");
    if (!xt) return;
    uint64_t out[4] = { (uint64_t)(uintptr_t)parent, (uint64_t)(uintptr_t)parent, 0, 0 };
    int64_t mask = xt(NULL, -2, 14, out);
    CHECK(mask == 31, "xembed H35-SC-06/08 hook mask=%lld (expected 31)", (long long)mask);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H35P2PerfUxOleWnd";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"H35P2PerfUxOleWnd", L"h35", WS_OVERLAPPEDWINDOW,
                                  0, 0, 400, 300, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "create parent window");

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "alloc PAGE_NOACCESS");

    if (parent && noaccess) {
        test_uxtheme_ext(parent, noaccess);
        test_oleaut32_var_num(noaccess);
        test_listview_header(parent, noaccess);
        test_xembed_scaling(parent);
    }

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (parent) DestroyWindow(parent);

    if (g_fails) {
        fprintf(stderr, "TEST_H35_P2_PERF_UX_OLE_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P2_PERF_UX_OLE_1440 OK\n");
    return 0;
}
