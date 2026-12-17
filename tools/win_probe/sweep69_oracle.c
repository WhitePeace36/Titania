/*
 * sweep69_oracle.c - Sweep Pack 69: DirectWrite/OLE-Variant-Disp/CMS-PKCS7/User32-Menu-Accel/GDI-Font-Path Fuzzer #35
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.dwrite_ana   (200 steps): dwrite.dll (DWriteCreateFactory(SHARED) -> CreateTextAnalyzer -> QI
 *                                     IDWriteTextAnalyzer1/2, AnalyzeScript/Bidi/LineBreakpoints/NumberSubstitution
 *                                     through a C source/sink on ASCII/Arabic/Hebrew/CJK/mixed/newline/empty text,
 *                                     CreateNumberSubstitution, CreateTypography + AddFontFeature/GetFontFeatureCount/
 *                                     GetFontFeature, CreateTextFormat valid/invalid, Create(Custom)RenderingParams)
 *   2. fuzz.ole_var_conv (200 steps): oleaut32 (VariantChangeTypeEx over the scalar/BSTR/DECIMAL types with
 *                                     LCID 0x0409 + VARIANT_NOUSEROVERRIDE, VarAdd/Sub/Mul/Div/Mod/Cmp/Round/Neg/Abs,
 *                                     SafeArrayCreateEx/AccessData/Redim/Copy/Get/PutElement/Destroy)
 *   3. fuzz.cms_pkcs7    (200 steps): crypt32 CryptMsg (encode DATA/HASHED/SIGNED (no signers), plain and
 *                                     streamed, Update chunks + final, GetParam CONTENT/BARE_CONTENT/TYPE/..., decode
 *                                     round trip with content hash check, truncated/corrupted/malformed BER, Close)
 *   4. fuzz.user_menu    (200 steps): user32 menus (Create(Popup)Menu, InsertMenuItemW, Set/GetMenuItemInfoW,
 *                                     GetMenuItemCount, GetMenuStringW, Check/EnableMenuItem, CheckMenuRadioItem,
 *                                     Delete/RemoveMenu, DestroyMenu), accelerator tables, window timers and
 *                                     Set/Get/RemovePropW + EnumPropsExW on a hidden window
 *   5. fuzz.gdi_path     (200 steps): gdi32 paths on a 64x64 32bpp DIB section (Begin/EndPath, MoveToEx, LineTo,
 *                                     Rectangle, PolyBezierTo, ArcTo, CloseFigure, Flatten/WidenPath, GetPath,
 *                                     PathToRegion, SelectClipPath, Stroke/Fill/StrokeAndFillPath, AbortPath) +
 *                                     palettes (Create/Get/SetPaletteEntries, GetNearestPaletteIndex, ResizePalette)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: status codes, GLE, invariants and content hashes. DirectWrite script ids are mapped to ISO 15924 codes,
 * system rendering defaults are range-checked only, pixels and GetPath points are hashed only for straight-line
 * paths (curve flattening is implementation-defined), never pointers, handles, PIDs or host settings.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357363953574545ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static void emit_gle(const char *key, const char *val, DWORD gle)
{
    char e[16];
    snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
    emit(key, val, e, "-");
}

static void emit_hr(const char *key, const char *val, HRESULT hr)
{
    char e[16];
    snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
    emit(key, val, e, "-");
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Payload bytes come from a private LCG so they never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
}

/* float * scale rounded to an integer; (double)f * scale is exact enough that every compiler/FPU agrees. */
static long qd(double d)
{
    if (d != d) return -999999L;
    if (d > 1e9) return 999999999L;
    if (d < -1e9) return -999999999L;
    return (long)(d < 0 ? d - 0.5 : d + 0.5);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_AddRef)(void *);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0xDEAD0u)
#define GLE_SENTINEL 0xE0E0u

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* =========================================================================
 * DOMAIN 1: DirectWrite text analysis (200 steps)
 * ========================================================================= */
static const GUID kIID_DWFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID kIID_DWSource = { 0x688e1a58, 0x5094, 0x47c8, { 0xad, 0xc8, 0xfb, 0xce, 0xa6, 0x0a, 0xe9, 0x2b } };
static const GUID kIID_DWSink = { 0x5810cd44, 0x0ca0, 0x4701, { 0xb3, 0xfa, 0xbe, 0xc5, 0x18, 0x2a, 0xe4, 0xf6 } };
static const GUID kIID_DWAna1 = { 0x80dad800, 0xe21f, 0x4e83, { 0x96, 0xce, 0xbf, 0xcc, 0xe5, 0x00, 0xdb, 0x7c } };
static const GUID kIID_DWAna2 = { 0x553a9ff3, 0x5693, 0x4df7, { 0xb5, 0x2b, 0x74, 0x80, 0x6f, 0x7f, 0x2e, 0xb9 } };

#define DW_MAX 64
/* DWRITE_SCRIPT_ANALYSIS (UINT16 script + 32-bit shapes enum) and DWRITE_SCRIPT_PROPERTIES (5 UINT32). */
typedef struct { UINT16 script; UINT32 shapes; } SW_DW_SA;
typedef struct { UINT32 iso, isonum, lookahead, justchar, flags; } SW_DW_SP;
typedef struct { UINT32 tag, param; } SW_DW_FEAT;

typedef struct SW_SRC SW_SRC;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *qi)(SW_SRC *, const GUID *, void **);
    ULONG (STDMETHODCALLTYPE *addref)(SW_SRC *);
    ULONG (STDMETHODCALLTYPE *release)(SW_SRC *);
    HRESULT (STDMETHODCALLTYPE *at)(SW_SRC *, UINT32, const WCHAR **, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *before)(SW_SRC *, UINT32, const WCHAR **, UINT32 *);
    UINT32 (STDMETHODCALLTYPE *dir)(SW_SRC *);
    HRESULT (STDMETHODCALLTYPE *locale)(SW_SRC *, UINT32, UINT32 *, const WCHAR **);
    HRESULT (STDMETHODCALLTYPE *numsub)(SW_SRC *, UINT32, UINT32 *, void **);
} SW_SRC_VT;
struct SW_SRC { const SW_SRC_VT *vt; const WCHAR *text; UINT32 len, rdir; const WCHAR *loc; void *ns; };

typedef struct SW_SINK SW_SINK;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *qi)(SW_SINK *, const GUID *, void **);
    ULONG (STDMETHODCALLTYPE *addref)(SW_SINK *);
    ULONG (STDMETHODCALLTYPE *release)(SW_SINK *);
    HRESULT (STDMETHODCALLTYPE *script)(SW_SINK *, UINT32, UINT32, const SW_DW_SA *);
    HRESULT (STDMETHODCALLTYPE *breaks)(SW_SINK *, UINT32, UINT32, const BYTE *);
    HRESULT (STDMETHODCALLTYPE *bidi)(SW_SINK *, UINT32, UINT32, UINT8, UINT8);
    HRESULT (STDMETHODCALLTYPE *numsub)(SW_SINK *, UINT32, UINT32, void *);
} SW_SINK_VT;
struct SW_SINK {
    const SW_SINK_VT *vt;
    UINT32 n, oob;
    void *ns;
    UINT16 script[DW_MAX];
    UINT32 shapes[DW_MAX];
    BYTE brk[DW_MAX], bexp[DW_MAX], bres[DW_MAX], nsub[DW_MAX];
};

static int guid_is(const GUID *a, const GUID *b) { return a && memcmp(a, b, sizeof(GUID)) == 0; }

static HRESULT STDMETHODCALLTYPE src_qi(SW_SRC *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = (guid_is(iid, &kIID_IUnknown) || guid_is(iid, &kIID_DWSource)) ? (void *)t : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE src_ref(SW_SRC *t) { (void)t; return 1; }
static HRESULT STDMETHODCALLTYPE src_at(SW_SRC *t, UINT32 pos, const WCHAR **txt, UINT32 *n)
{
    if (pos < t->len) { *txt = t->text + pos; *n = t->len - pos; } else { *txt = NULL; *n = 0; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_before(SW_SRC *t, UINT32 pos, const WCHAR **txt, UINT32 *n)
{
    if (pos > 0 && pos <= t->len) { *txt = t->text; *n = pos; } else { *txt = NULL; *n = 0; }
    return S_OK;
}
static UINT32 STDMETHODCALLTYPE src_dir(SW_SRC *t) { return t->rdir; }
static HRESULT STDMETHODCALLTYPE src_loc(SW_SRC *t, UINT32 pos, UINT32 *n, const WCHAR **loc)
{
    *n = pos < t->len ? t->len - pos : 0;
    *loc = t->loc;
    return S_OK;
}
/* dwrite.h: the source returns the substitution with an extra reference that the analysis releases. */
static HRESULT STDMETHODCALLTYPE src_ns(SW_SRC *t, UINT32 pos, UINT32 *n, void **ns)
{
    *n = pos < t->len ? t->len - pos : 0;
    *ns = t->ns;
    if (t->ns) VCALL(t->ns, 1, PFN_AddRef)(t->ns);
    return S_OK;
}
static const SW_SRC_VT kSrcVt = { src_qi, src_ref, src_ref, src_at, src_before, src_dir, src_loc, src_ns };

static HRESULT STDMETHODCALLTYPE sink_qi(SW_SINK *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = (guid_is(iid, &kIID_IUnknown) || guid_is(iid, &kIID_DWSink)) ? (void *)t : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sink_ref(SW_SINK *t) { (void)t; return 1; }
static int sink_range(SW_SINK *t, UINT32 pos, UINT32 len)
{
    if (pos > t->n || len > t->n - pos) { t->oob++; return 0; }
    return 1;
}
static HRESULT STDMETHODCALLTYPE sink_script(SW_SINK *t, UINT32 pos, UINT32 len, const SW_DW_SA *sa)
{
    if (!sa || !sink_range(t, pos, len)) return S_OK;
    for (UINT32 i = 0; i < len; i++) { t->script[pos + i] = sa->script; t->shapes[pos + i] = sa->shapes; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_breaks(SW_SINK *t, UINT32 pos, UINT32 len, const BYTE *bp)
{
    if (!bp || !sink_range(t, pos, len)) return S_OK;
    memcpy(t->brk + pos, bp, len);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_bidi(SW_SINK *t, UINT32 pos, UINT32 len, UINT8 ex, UINT8 res)
{
    if (!sink_range(t, pos, len)) return S_OK;
    memset(t->bexp + pos, ex, len);
    memset(t->bres + pos, res, len);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_numsub(SW_SINK *t, UINT32 pos, UINT32 len, void *ns)
{
    if (!sink_range(t, pos, len)) return S_OK;
    memset(t->nsub + pos, !ns ? 1 : ns == t->ns ? 2 : 3, len);
    return S_OK;
}
static const SW_SINK_VT kSinkVt = { sink_qi, sink_ref, sink_ref, sink_script, sink_breaks, sink_bidi, sink_numsub };

static SW_SRC g_src = { &kSrcVt, NULL, 0, 0, NULL, NULL };
static SW_SINK g_sink;

#define DW_TEXTS 9
static const WCHAR *const kDwText[DW_TEXTS] = {
    L"Hello, World 123",
    L"\x0645\x0631\x062D\x0628\x0627 123 \x0661\x0662",
    L"\x05E9\x05DC\x05D5\x05DD \x05E2\x05D5\x05DC\x05DD!",
    L"\x65E5\x672C\x8A9E\x306E\x30C6\x30AD\x30B9\x30C8\x3002\x4E2D\x6587",
    L"abc \x05D0\x05D1\x05D2 123 \x0627\x0644 def",
    L"line1\r\nline2\nline3\x2029x",
    L"",
    L"co\x00ADop  re-entry\t\x00A0nbsp",
    L"a\xD83D\xDE00" L"b (x) [y] 4.5%",
};
static const WCHAR *const kDwLoc[4] = { L"en-us", L"ar-eg", L"he-il", L"ja-jp" };

static struct {
    void *fac, *ana, *ana1, *typo, *ns[2];
} S1;

static void dw_release_all(void)
{
    com_rel(S1.ana1); com_rel(S1.ana); com_rel(S1.typo); com_rel(S1.ns[0]); com_rel(S1.ns[1]);
    S1.ana1 = S1.ana = S1.typo = S1.ns[0] = S1.ns[1] = NULL;
}

/* kind 0..3 = AnalyzeScript/Bidi/NumberSubstitution/LineBreakpoints (vtable 3..6).
 * Per-character arrays are hashed (not callbacks) so the run chunking of an implementation never matters. */
static void dw_analyze(uint32_t kind, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Analyze)(void *, SW_SRC *, UINT32, UINT32, SW_SINK *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_ScriptProps)(void *, SW_DW_SA, SW_DW_SP *);
    uint32_t ti = a % DW_TEXTS, li = b % 4, rdir = (b >> 2) & 1, nsi = (b >> 3) % 3;
    UINT32 len = (UINT32)wcslen(kDwText[ti]);
    UINT32 pos = len ? (c % 4 == 0 ? 0 : (c >> 2) % (len + 1)) : 0;
    UINT32 cnt = len - pos;
    if (cnt && (c >> 8) % 3 == 0) cnt = (c >> 10) % (cnt + 1);
    g_src.text = kDwText[ti]; g_src.len = len; g_src.rdir = rdir; g_src.loc = kDwLoc[li];
    g_src.ns = nsi < 2 ? S1.ns[nsi] : NULL;
    memset(&g_sink, 0xFF, sizeof(g_sink));
    g_sink.vt = &kSinkVt; g_sink.n = len; g_sink.oob = 0; g_sink.ns = g_src.ns;
    HRESULT hr = VCALL(S1.ana, 3 + kind, PFN_Analyze)(S1.ana, &g_src, pos, cnt, &g_sink);
    uint32_t h = 2166136261u, runs = 0, prev = 0xFFFFFFFFu;
    for (UINT32 i = pos; i < pos + cnt; i++) {
        uint32_t val;
        if (kind == 0) {
            SW_DW_SP sp;
            memset(&sp, 0, sizeof(sp));
            if (g_sink.script[i] == 0xFFFF) val = 0xFFFFFFFFu;
            else if (S1.ana1) {
                static SW_DW_SA sa; /* static: no setjmp-clobber hazard once inlined */
                sa.script = g_sink.script[i]; sa.shapes = g_sink.shapes[i];
                HRESULT hp = VCALL(S1.ana1, 14, PFN_ScriptProps)(S1.ana1, sa, &sp);
                val = SUCCEEDED(hp) ? sp.iso : 0xEEEEEEEEu;
                h = fnv_acc(h, &g_sink.shapes[i], sizeof(UINT32));
            } else val = g_sink.script[i];
        } else if (kind == 1) val = ((uint32_t)g_sink.bexp[i] << 8) | g_sink.bres[i];
        else if (kind == 2) val = g_sink.nsub[i];
        else val = g_sink.brk[i];
        if (val != prev) runs++;
        prev = val;
        h = fnv_acc(h, &val, sizeof(val));
    }
    snprintf(v, vn, "ana:%u:%u:%u:%u:%u:%u:%u:%08lX:%u:%u:%08X", kind, ti, pos, cnt, li, rdir, nsi, (unsigned long)hr,
             g_sink.oob, runs, h);
}

static void fuzz_dwrite_ana(void)
{
    typedef HRESULT (WINAPI *PFN_DWriteCreate)(DWORD, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetObj)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateNS)(void *, UINT32, const WCHAR *, BOOL, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_AddFeat)(void *, SW_DW_FEAT);
    typedef UINT32 (STDMETHODCALLTYPE *PFN_GetU32)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetFeat)(void *, UINT32, SW_DW_FEAT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateTF)(void *, const WCHAR *, void *, UINT32, UINT32, UINT32, float,
                                                       const WCHAR *, void **);
    typedef float (STDMETHODCALLTYPE *PFN_GetF32)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCRP)(void *, float, float, float, UINT32, UINT32, void **);
    const uint64_t seed = 0x445752495445414EULL;
    HMODULE dw = LoadLibraryA("dwrite.dll");
    PFN_DWriteCreate pCreate = NULL;
    FARPROC fp = dw ? GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    memcpy(&pCreate, &fp, sizeof(fp));
    memset(&S1, 0, sizeof(S1));
    HRESULT hf = pCreate ? pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_DWFactory, &S1.fac) : E_NOINTERFACE;
    if (S1.fac && SUCCEEDED(VCALL(S1.fac, 21, PFN_GetObj)(S1.fac, &S1.ana)) && S1.ana)
        VCALL(S1.ana, 0, PFN_QI)(S1.ana, &kIID_DWAna1, &S1.ana1);
    if (S1.fac) VCALL(S1.fac, 16, PFN_GetObj)(S1.fac, &S1.typo);

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.dwrite_ana.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!S1.fac || !S1.ana) { emit_hr(k, "noapi", hf); continue; }
        HRESULT hr = S_OK;
        if (op <= 4) {
            dw_analyze(op == 4 ? 0 : op, a, b, c, v, sizeof(v));
        } else if (op == 5) {
            static const WCHAR *const kNsLoc[5] = { L"en-us", L"ar-eg", L"", L"xx-invalid-locale", L"hi-in" };
            uint32_t m = a % 6, li = b % 5, slot = c % 2;
            void *ns = NULL;
            hr = VCALL(S1.fac, 22, PFN_CreateNS)(S1.fac, m, kNsLoc[li], (BOOL)((c >> 1) & 1), &ns);
            if (SUCCEEDED(hr) && ns) { com_rel(S1.ns[slot]); S1.ns[slot] = ns; }
            snprintf(v, sizeof(v), "numsub:%u:%u:%u:%u:%08lX:%d", slot, m, li, (c >> 1) & 1, (unsigned long)hr, ns != NULL);
        } else if (op == 6) {
            void *t = NULL;
            hr = VCALL(S1.fac, 16, PFN_GetObj)(S1.fac, &t);
            if (SUCCEEDED(hr) && t) { com_rel(S1.typo); S1.typo = t; }
            snprintf(v, sizeof(v), "typo:%08lX:%d:%u", (unsigned long)hr, t != NULL,
                     S1.typo ? VCALL(S1.typo, 4, PFN_GetU32)(S1.typo) : 0u);
        } else if (op == 7 || op == 8) {
            static const UINT32 kTag[7] = { 0x6E72656Bu /* kern */, 0x6167696Cu /* liga */, 0x70636D73u /* smcp */,
                                            0x31307373u /* ss01 */, 0x6D756E74u /* tnum */, 0u, 0x20202020u };
            static const UINT32 kPar[4] = { 0, 1, 2, 0xFFFFFFFFu };
            if (!S1.typo) snprintf(v, sizeof(v), "notypo:%u", op);
            else if (op == 7) {
                SW_DW_FEAT f;
                f.tag = kTag[a % 7]; f.param = kPar[b % 4];
                hr = VCALL(S1.typo, 3, PFN_AddFeat)(S1.typo, f);
                snprintf(v, sizeof(v), "addfeat:%u:%u:%08lX:%u", a % 7, b % 4, (unsigned long)hr,
                         VCALL(S1.typo, 4, PFN_GetU32)(S1.typo));
            } else {
                UINT32 n = VCALL(S1.typo, 4, PFN_GetU32)(S1.typo);
                UINT32 idx = c % 4 == 0 ? n : c % 4 == 1 ? 0xFFFFFFFFu : (n ? a % n : 0);
                SW_DW_FEAT f;
                f.tag = 0xAAAAAAAAu; f.param = 0xAAAAAAAAu;
                hr = VCALL(S1.typo, 5, PFN_GetFeat)(S1.typo, idx, &f);
                snprintf(v, sizeof(v), "getfeat:%u:%d:%08lX:%08X:%u", n, idx == n ? -1 : idx == 0xFFFFFFFFu ? -2 : (int)idx,
                         (unsigned long)hr, f.tag, f.param);
            }
        } else if (op == 9) {
            static const WCHAR *const kFam[4] = { L"Arial", L"Segoe UI", L"NoSuchFamilyXyz", L"" };
            static const UINT32 kW[6] = { 400, 700, 1, 999, 0, 1000 };
            static const UINT32 kSt[4] = { 0, 1, 2, 3 };
            static const UINT32 kStr[5] = { 5, 1, 9, 0, 10 };
            static const float kSz[5] = { 12.0f, 0.5f, 0.0f, -1.0f, 1.0e6f };
            static const WCHAR *const kLoc[4] = { L"en-us", L"", L"xx-yy", L"ar-eg" };
            uint32_t fi = a % 4, wi = (a >> 2) % 6, si = b % 4, ri = (b >> 2) % 5, zi = c % 5, li = (c >> 3) % 4;
            void *tf = NULL;
            hr = VCALL(S1.fac, 15, PFN_CreateTF)(S1.fac, kFam[fi], NULL, kW[wi], kSt[si], kStr[ri], kSz[zi], kLoc[li], &tf);
            char ex[96] = "-";
            if (SUCCEEDED(hr) && tf)
                snprintf(ex, sizeof(ex), "%u,%u,%u,%ld,%ld,%u,%u,%u,%u", VCALL(tf, 22, PFN_GetU32)(tf),
                         VCALL(tf, 23, PFN_GetU32)(tf), VCALL(tf, 24, PFN_GetU32)(tf),
                         qd(VCALL(tf, 25, PFN_GetF32)(tf) * 100.0), qd(VCALL(tf, 16, PFN_GetF32)(tf) * 100.0),
                         VCALL(tf, 20, PFN_GetU32)(tf), VCALL(tf, 26, PFN_GetU32)(tf), VCALL(tf, 14, PFN_GetU32)(tf),
                         VCALL(tf, 15, PFN_GetU32)(tf));
            com_rel(tf);
            snprintf(v, sizeof(v), "fmt:%u:%u:%u:%u:%u:%u:%08lX:%s", fi, wi, si, ri, zi, li, (unsigned long)hr, ex);
        } else if (op == 10) {
            static const float kG[7] = { 1.8f, 2.2f, 0.0f, -1.0f, 256.0f, 257.0f, 1.0f };
            static const float kC[5] = { 0.5f, 0.0f, -0.1f, 1.0f, 100.0f };
            static const float kL[5] = { 0.5f, 0.0f, 1.0f, 1.5f, -0.5f };
            uint32_t gi = a % 7, ci = b % 5, li = c % 5, geo = (a >> 3) % 4, mode = (b >> 3) % 8;
            void *rp = NULL;
            hr = VCALL(S1.fac, 12, PFN_CreateCRP)(S1.fac, kG[gi], kC[ci], kL[li], geo, mode, &rp);
            char ex[80] = "-";
            if (SUCCEEDED(hr) && rp)
                snprintf(ex, sizeof(ex), "%ld,%ld,%ld,%u,%u", qd(VCALL(rp, 3, PFN_GetF32)(rp) * 1000.0),
                         qd(VCALL(rp, 4, PFN_GetF32)(rp) * 1000.0), qd(VCALL(rp, 5, PFN_GetF32)(rp) * 1000.0),
                         VCALL(rp, 6, PFN_GetU32)(rp), VCALL(rp, 7, PFN_GetU32)(rp));
            com_rel(rp);
            snprintf(v, sizeof(v), "crp:%u:%u:%u:%u:%u:%08lX:%s", gi, ci, li, geo, mode, (unsigned long)hr, ex);
        } else if (op == 11) {
            /* System defaults come from the host's ClearType settings: only range checks are logged. */
            void *rp = NULL;
            hr = VCALL(S1.fac, 10, PFN_GetObj)(S1.fac, &rp);
            int okv = -1;
            if (SUCCEEDED(hr) && rp) {
                float g = VCALL(rp, 3, PFN_GetF32)(rp), ec = VCALL(rp, 4, PFN_GetF32)(rp), lv = VCALL(rp, 5, PFN_GetF32)(rp);
                okv = g > 0.0f && g <= 256.0f && ec >= 0.0f && lv >= 0.0f && lv <= 1.0f && VCALL(rp, 6, PFN_GetU32)(rp) <= 2u;
            }
            com_rel(rp);
            snprintf(v, sizeof(v), "rp:%08lX:%d", (unsigned long)hr, okv);
        } else {
            /* Recreate the analyzer and QI for the newer interfaces (and a bogus one). */
            void *na = NULL, *q1 = NULL, *q2 = NULL, *qb = NULL;
            hr = VCALL(S1.fac, 21, PFN_GetObj)(S1.fac, &na);
            HRESULT h1 = E_FAIL, h2 = E_FAIL, hb = E_FAIL;
            if (SUCCEEDED(hr) && na) {
                h1 = VCALL(na, 0, PFN_QI)(na, &kIID_DWAna1, &q1);
                h2 = VCALL(na, 0, PFN_QI)(na, &kIID_DWAna2, &q2);
                hb = VCALL(na, 0, PFN_QI)(na, &kIID_DWSink, &qb);
                com_rel(S1.ana1); com_rel(S1.ana);
                S1.ana = na; S1.ana1 = q1;
            }
            com_rel(q2); com_rel(qb);
            snprintf(v, sizeof(v), "analyzer:%08lX:%08lX:%08lX:%08lX:%d", (unsigned long)hr, (unsigned long)h1,
                     (unsigned long)h2, (unsigned long)hb, qb != NULL);
        }
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    dw_release_all();
    com_rel(S1.fac);
    S1.fac = NULL;
}

/* =========================================================================
 * DOMAIN 2: OLE VARIANT conversion/arithmetic + SAFEARRAY (200 steps)
 * ========================================================================= */
static HRESULT (WINAPI *p_VariantChangeTypeEx)(VARIANT *, const VARIANT *, LCID, USHORT, VARTYPE);
static HRESULT (WINAPI *p_VariantClear)(VARIANT *);
static void (WINAPI *p_VariantInit)(VARIANT *);
static HRESULT (WINAPI *p_VarAdd)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarSub)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarMul)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarDiv)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarMod)(VARIANT *, VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarCmp)(VARIANT *, VARIANT *, LCID, ULONG);
static HRESULT (WINAPI *p_VarRound)(VARIANT *, int, VARIANT *);
static HRESULT (WINAPI *p_VarNeg)(VARIANT *, VARIANT *);
static HRESULT (WINAPI *p_VarAbs)(VARIANT *, VARIANT *);
static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);
static void (WINAPI *p_SysFreeString)(BSTR);
static UINT (WINAPI *p_SysStringLen)(BSTR);
static SAFEARRAY *(WINAPI *p_SafeArrayCreateEx)(VARTYPE, UINT, SAFEARRAYBOUND *, void *);
static HRESULT (WINAPI *p_SafeArrayAccessData)(SAFEARRAY *, void **);
static HRESULT (WINAPI *p_SafeArrayUnaccessData)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayRedim)(SAFEARRAY *, SAFEARRAYBOUND *);
static HRESULT (WINAPI *p_SafeArrayCopy)(SAFEARRAY *, SAFEARRAY **);
static HRESULT (WINAPI *p_SafeArrayGetElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *);
static UINT (WINAPI *p_SafeArrayGetDim)(SAFEARRAY *);
static UINT (WINAPI *p_SafeArrayGetElemsize)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayGetLBound)(SAFEARRAY *, UINT, LONG *);
static HRESULT (WINAPI *p_SafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);

static const int32_t kVI[16] = { 0, 1, -1, 127, 128, -128, 255, 256, 32767, -32768, 65535, 65536,
                                 0x7FFFFFFF, (int32_t)0x80000000u, 1000000, -42 };
static const int64_t kVI64[16] = { 0, 1, -1, 0x7FFFFFFFFFFFFFFFLL, (int64_t)0x8000000000000000ULL, 0xFFFFFFFFLL,
                                   1000000000000LL, -5, 922337203685477LL, 1234567890123LL, 0x100000000LL, 255, 256,
                                   -129, 65536, 42 };
static const double kVR8[16] = { 0.0, 0.5, 1.5, 2.5, -0.5, -1.5, 1e10, 3e38, 1e300, -1e-300, 123.456, -0.0,
                                 2147483647.5, 4.0e9, 1e-5, 0.1 };
static const float kVR4[16] = { 0.0f, 0.5f, 1.5f, 2.5f, -0.5f, -1.5f, 1e10f, 3e38f, 1e30f, -1e-30f, 123.456f, -0.0f,
                                2147483648.0f, 4.0e9f, 1e-5f, 0.1f };
static const double kVDate[8] = { 0.0, 1.5, -1.25, 36526.5, 2958465.0, 2958466.0, -657434.0, 45000.75 };
static const WCHAR *const kVStr[16] = { L"123", L"-45", L"1.5", L"1e3", L"abc", L"", L" 42 ", L"&H10", L"True",
                                        L"#FALSE#", L"12/31/1999", L"1/1/2000 13:45:00", L"99999999999999999999",
                                        L"1,234.5", L"$12.34", L"2147483648" };
static const struct { BYTE scale, sign; ULONG hi; ULONGLONG lo; } kVDec[8] = {
    { 0, 0, 0, 0 }, { 2, 0, 0, 12345 }, { 0, 0x80, 0, 1 }, { 28, 0, 0, 1 }, { 0, 0, 0xFFFFFFFFu, 0xFFFFFFFFFFFFFFFFULL },
    { 5, 0x80, 0, 123456789 }, { 29, 0, 0, 1 } /* invalid scale */, { 10, 0, 1, 0 } };

#define VT_SEEDS 17
static void var_seed(VARIANT *v, uint32_t a)
{
    uint32_t t = a % VT_SEEDS, i = (a / VT_SEEDS) % 16;
    p_VariantInit(v);
    switch (t) {
    case 0: break;
    case 1: V_VT(v) = VT_NULL; break;
    case 2: V_VT(v) = VT_I1; V_I1(v) = (CHAR)kVI[i]; break;
    case 3: V_VT(v) = VT_UI1; V_UI1(v) = (BYTE)kVI[i]; break;
    case 4: V_VT(v) = VT_I2; V_I2(v) = (SHORT)kVI[i]; break;
    case 5: V_VT(v) = VT_UI2; V_UI2(v) = (USHORT)kVI[i]; break;
    case 6: V_VT(v) = VT_I4; V_I4(v) = kVI[i]; break;
    case 7: V_VT(v) = VT_UI4; V_UI4(v) = (ULONG)kVI[i]; break;
    case 8: V_VT(v) = VT_I8; V_I8(v) = kVI64[i]; break;
    case 9: V_VT(v) = VT_UI8; V_UI8(v) = (ULONGLONG)kVI64[i]; break;
    case 10: V_VT(v) = VT_R4; V_R4(v) = kVR4[i]; break;
    case 11: V_VT(v) = VT_R8; V_R8(v) = kVR8[i]; break;
    case 12: V_VT(v) = VT_CY; V_CY(v).int64 = kVI64[i]; break;
    case 13: V_VT(v) = VT_DATE; V_DATE(v) = kVDate[i % 8]; break;
    case 14: V_VT(v) = VT_BOOL; V_BOOL(v) = i % 3 == 0 ? VARIANT_TRUE : i % 3 == 1 ? VARIANT_FALSE : 1; break;
    case 15: V_VT(v) = VT_BSTR; V_BSTR(v) = p_SysAllocString(kVStr[i]); break;
    default: {
        DECIMAL d;
        memset(&d, 0, sizeof(d));
        d.scale = kVDec[i % 8].scale; d.sign = kVDec[i % 8].sign; d.Hi32 = kVDec[i % 8].hi; d.Lo64 = kVDec[i % 8].lo;
        V_DECIMAL(v) = d;
        V_VT(v) = VT_DECIMAL; /* after the copy: DECIMAL.wReserved overlaps vt */
        break;
    }
    }
}

/* Canonical text of a VARIANT: floating values as raw bits, strings as length + hash. */
static void var_fmt(VARIANT *v, char *o, size_t n)
{
    float f;
    double d;
    uint32_t u4;
    uint64_t u8;
    switch (V_VT(v)) {
    case VT_EMPTY: snprintf(o, n, "E"); break;
    case VT_NULL: snprintf(o, n, "N"); break;
    case VT_I1: snprintf(o, n, "i1=%d", (int)V_I1(v)); break;
    case VT_UI1: snprintf(o, n, "u1=%u", (unsigned)V_UI1(v)); break;
    case VT_I2: snprintf(o, n, "i2=%d", (int)V_I2(v)); break;
    case VT_UI2: snprintf(o, n, "u2=%u", (unsigned)V_UI2(v)); break;
    case VT_I4: snprintf(o, n, "i4=%ld", (long)V_I4(v)); break;
    case VT_UI4: snprintf(o, n, "u4=%lu", (unsigned long)V_UI4(v)); break;
    case VT_INT: snprintf(o, n, "int=%ld", (long)V_INT(v)); break;
    case VT_I8: snprintf(o, n, "i8=%lld", (long long)V_I8(v)); break;
    case VT_UI8: snprintf(o, n, "u8=%llu", (unsigned long long)V_UI8(v)); break;
    case VT_R4: f = V_R4(v); memcpy(&u4, &f, 4); snprintf(o, n, "r4=%08X", u4); break;
    case VT_R8: d = V_R8(v); memcpy(&u8, &d, 8); snprintf(o, n, "r8=%016llX", (unsigned long long)u8); break;
    case VT_DATE: d = V_DATE(v); memcpy(&u8, &d, 8); snprintf(o, n, "dt=%016llX", (unsigned long long)u8); break;
    case VT_CY: snprintf(o, n, "cy=%lld", (long long)V_CY(v).int64); break;
    case VT_BOOL: snprintf(o, n, "b=%d", (int)V_BOOL(v)); break;
    case VT_ERROR: snprintf(o, n, "err=%08lX", (unsigned long)V_ERROR(v)); break;
    case VT_BSTR: {
        UINT l = V_BSTR(v) ? p_SysStringLen(V_BSTR(v)) : 0;
        snprintf(o, n, "s=%u/%08X", l, V_BSTR(v) ? fnv(V_BSTR(v), l * sizeof(WCHAR)) : 0u);
        break;
    }
    case VT_DECIMAL: {
        DECIMAL *dp = &V_DECIMAL(v);
        snprintf(o, n, "dec=%u/%u/%lu/%llu", (unsigned)dp->scale, (unsigned)dp->sign, (unsigned long)dp->Hi32,
                 (unsigned long long)dp->Lo64);
        break;
    }
    default: snprintf(o, n, "vt%u", (unsigned)V_VT(v)); break;
    }
}

static const VARTYPE kVtTarget[20] = { VT_I1, VT_UI1, VT_I2, VT_UI2, VT_I4, VT_UI4, VT_I8, VT_UI8, VT_R4, VT_R8,
                                       VT_CY, VT_DATE, VT_BOOL, VT_BSTR, VT_DECIMAL, VT_EMPTY, VT_NULL, VT_INT,
                                       VT_DISPATCH, (VARTYPE)(VT_ARRAY | VT_I4) };

static struct {
    VARIANT var[4];
    struct { SAFEARRAY *sa; VARTYPE vt; int locks; } arr[2];
} S2;

static void sa_free(int i)
{
    while (S2.arr[i].locks > 0) { p_SafeArrayUnaccessData(S2.arr[i].sa); S2.arr[i].locks--; }
    if (S2.arr[i].sa) p_SafeArrayDestroy(S2.arr[i].sa);
    S2.arr[i].sa = NULL;
    S2.arr[i].locks = 0;
}

static ULONG sa_count(SAFEARRAY *sa)
{
    ULONG n = 1;
    for (USHORT d = 0; d < sa->cDims; d++) n *= sa->rgsabound[d].cElements;
    return n;
}

static void var_sa(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const VARTYPE kSaVt[7] = { VT_I4, VT_R8, VT_BSTR, VT_VARIANT, VT_UI1, VT_I2, VT_EMPTY };
    uint32_t s = a % 2;
    SAFEARRAY *sa = S2.arr[s].sa;
    char f[96];
    HRESULT hr;
    if (op == 0) {
        uint32_t vi = b % 7, dims = (b >> 3) % 4 == 3 ? 0 : 1 + (b >> 3) % 2;
        SAFEARRAYBOUND bd[2];
        bd[0].cElements = c % 9; bd[0].lLbound = (LONG)((c >> 4) % 5) - 2;
        bd[1].cElements = 1 + (c >> 7) % 4; bd[1].lLbound = (LONG)((c >> 9) % 3);
        sa_free((int)s);
        sa = p_SafeArrayCreateEx(kSaVt[vi], dims, bd, NULL);
        S2.arr[s].sa = sa; S2.arr[s].vt = kSaVt[vi];
        snprintf(v, vn, "sa_create:%u:%u:%u:%lu/%ld:%lu/%ld:%d:%u:%u", s, vi, dims, (unsigned long)bd[0].cElements,
                 (long)bd[0].lLbound, (unsigned long)bd[1].cElements, (long)bd[1].lLbound, sa != NULL,
                 sa ? p_SafeArrayGetDim(sa) : 0u, sa ? p_SafeArrayGetElemsize(sa) : 0u);
        return;
    }
    if (!sa) {
        SAFEARRAYBOUND bd = { 4, 1 };
        S2.arr[s].vt = s ? VT_VARIANT : VT_R8;
        S2.arr[s].sa = p_SafeArrayCreateEx(S2.arr[s].vt, 1, &bd, NULL);
        snprintf(v, vn, "sa_refill:%u:%u:%d", s, op, S2.arr[s].sa != NULL);
        return;
    }
    UINT dims = p_SafeArrayGetDim(sa);
    LONG idx[2] = { 0, 0 };
    for (UINT d = 0; d < dims && d < 2; d++) {
        LONG lb = 0, ub = -1;
        p_SafeArrayGetLBound(sa, d + 1, &lb);
        p_SafeArrayGetUBound(sa, d + 1, &ub);
        idx[d] = lb - 1 + (LONG)((d ? c >> 8 : b) % (uint32_t)(ub - lb + 3 > 0 ? ub - lb + 3 : 1));
    }
    VARTYPE vt = S2.arr[s].vt;
    if (op == 1) {
        VARIANT tmp;
        LONG l4 = kVI[c % 16];
        double r8 = kVR8[c % 16];
        BYTE u1 = (BYTE)c;
        SHORT i2 = (SHORT)kVI[c % 16];
        BSTR bs = NULL;
        void *pv = &l4;
        if (vt == VT_R8) pv = &r8;
        else if (vt == VT_UI1) pv = &u1;
        else if (vt == VT_I2) pv = &i2;
        else if (vt == VT_BSTR) { bs = p_SysAllocString(kVStr[c % 16]); pv = bs; }
        else if (vt == VT_VARIANT) { var_seed(&tmp, c); pv = &tmp; }
        hr = p_SafeArrayPutElement(sa, idx, pv);
        if (bs) p_SysFreeString(bs);
        if (vt == VT_VARIANT) p_VariantClear(&tmp);
        snprintf(v, vn, "sa_put:%u:%ld,%ld:%08lX", s, (long)idx[0], (long)idx[1], (unsigned long)hr);
    } else if (op == 2) {
        union { LONG l4; double r8; BYTE u1; SHORT i2; BSTR bs; VARIANT var; } out;
        memset(&out, 0, sizeof(out));
        hr = p_SafeArrayGetElement(sa, idx, &out);
        f[0] = '-'; f[1] = 0;
        if (SUCCEEDED(hr)) {
            if (vt == VT_I4) snprintf(f, sizeof(f), "%ld", (long)out.l4);
            else if (vt == VT_R8) { uint64_t u; memcpy(&u, &out.r8, 8); snprintf(f, sizeof(f), "%016llX", (unsigned long long)u); }
            else if (vt == VT_UI1) snprintf(f, sizeof(f), "%u", out.u1);
            else if (vt == VT_I2) snprintf(f, sizeof(f), "%d", out.i2);
            else if (vt == VT_BSTR) {
                UINT l = out.bs ? p_SysStringLen(out.bs) : 0;
                snprintf(f, sizeof(f), "%d/%u/%08X", out.bs != NULL, l, out.bs ? fnv(out.bs, l * sizeof(WCHAR)) : 0u);
                if (out.bs) p_SysFreeString(out.bs);
            } else if (vt == VT_VARIANT) { var_fmt(&out.var, f, sizeof(f)); p_VariantClear(&out.var); }
        }
        snprintf(v, vn, "sa_get:%u:%ld,%ld:%08lX:%s", s, (long)idx[0], (long)idx[1], (unsigned long)hr, f);
    } else if (op == 3) {
        void *data = NULL;
        if (c % 3 != 0) {
            hr = p_SafeArrayAccessData(sa, &data);
            if (SUCCEEDED(hr)) S2.arr[s].locks++;
            uint32_t h = 0;
            if (SUCCEEDED(hr) && data && (vt == VT_I4 || vt == VT_R8 || vt == VT_UI1 || vt == VT_I2))
                h = fnv(data, (size_t)sa_count(sa) * sa->cbElements);
            snprintf(v, vn, "sa_access:%u:%08lX:%d:%08X", s, (unsigned long)hr, S2.arr[s].locks, h);
        } else {
            hr = p_SafeArrayUnaccessData(sa);
            if (SUCCEEDED(hr) && S2.arr[s].locks > 0) S2.arr[s].locks--;
            snprintf(v, vn, "sa_unaccess:%u:%08lX:%d", s, (unsigned long)hr, S2.arr[s].locks);
        }
    } else {
        uint32_t sub = c % 4;
        if (sub == 0) {
            SAFEARRAYBOUND nb;
            nb.cElements = (c >> 2) % 13; nb.lLbound = (LONG)((c >> 6) % 4) - 1;
            hr = p_SafeArrayRedim(sa, &nb);
            snprintf(v, vn, "sa_redim:%u:%lu/%ld:%08lX:%lu:%d", s, (unsigned long)nb.cElements, (long)nb.lLbound,
                     (unsigned long)hr, (unsigned long)sa_count(sa), S2.arr[s].locks);
        } else if (sub == 1) {
            SAFEARRAY *cp = NULL;
            hr = p_SafeArrayCopy(sa, &cp);
            if (SUCCEEDED(hr) && cp) { sa_free((int)(1 - s)); S2.arr[1 - s].sa = cp; S2.arr[1 - s].vt = vt; }
            snprintf(v, vn, "sa_copy:%u:%08lX:%d:%u:%lu", s, (unsigned long)hr, cp != NULL, cp ? p_SafeArrayGetDim(cp) : 0u,
                     cp ? (unsigned long)sa_count(cp) : 0ul);
        } else if (sub == 2) {
            hr = p_SafeArrayDestroy(sa);
            if (SUCCEEDED(hr)) { S2.arr[s].sa = NULL; S2.arr[s].locks = 0; }
            snprintf(v, vn, "sa_destroy:%u:%08lX:%d", s, (unsigned long)hr, S2.arr[s].locks);
        } else {
            LONG lb = 99, ub = 99;
            HRESULT h1 = p_SafeArrayGetLBound(sa, (c >> 2) % 4, &lb), h2 = p_SafeArrayGetUBound(sa, (c >> 2) % 4, &ub);
            snprintf(v, vn, "sa_bounds:%u:%u:%u:%08lX:%ld:%08lX:%ld:%u", s, dims, (c >> 2) % 4, (unsigned long)h1,
                     (long)lb, (unsigned long)h2, (long)ub, p_SafeArrayGetElemsize(sa));
        }
    }
}

static void fuzz_ole_var_conv(void)
{
    const uint64_t seed = 0x4F4C455641524356ULL;
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    LOAD(oa, VariantChangeTypeEx); LOAD(oa, VariantClear); LOAD(oa, VariantInit); LOAD(oa, VarAdd); LOAD(oa, VarSub);
    LOAD(oa, VarMul); LOAD(oa, VarDiv); LOAD(oa, VarMod); LOAD(oa, VarCmp); LOAD(oa, VarRound); LOAD(oa, VarNeg);
    LOAD(oa, VarAbs); LOAD(oa, SysAllocString); LOAD(oa, SysFreeString); LOAD(oa, SysStringLen);
    LOAD(oa, SafeArrayCreateEx); LOAD(oa, SafeArrayAccessData); LOAD(oa, SafeArrayUnaccessData); LOAD(oa, SafeArrayRedim);
    LOAD(oa, SafeArrayCopy); LOAD(oa, SafeArrayGetElement); LOAD(oa, SafeArrayPutElement); LOAD(oa, SafeArrayDestroy);
    LOAD(oa, SafeArrayGetDim); LOAD(oa, SafeArrayGetElemsize); LOAD(oa, SafeArrayGetLBound); LOAD(oa, SafeArrayGetUBound);
    int ok = p_VariantChangeTypeEx && p_VariantClear && p_VariantInit && p_VarAdd && p_VarSub && p_VarMul && p_VarDiv &&
             p_VarMod && p_VarCmp && p_VarRound && p_VarNeg && p_VarAbs && p_SysAllocString && p_SysFreeString &&
             p_SysStringLen && p_SafeArrayCreateEx && p_SafeArrayAccessData && p_SafeArrayUnaccessData &&
             p_SafeArrayRedim && p_SafeArrayCopy && p_SafeArrayGetElement && p_SafeArrayPutElement &&
             p_SafeArrayDestroy && p_SafeArrayGetDim && p_SafeArrayGetElemsize && p_SafeArrayGetLBound &&
             p_SafeArrayGetUBound;
    memset(&S2, 0, sizeof(S2));
    for (int i = 0; ok && i < 4; i++) var_seed(&S2.var[i], (uint32_t)(i * 5 + 6));
    if (ok) {
        SAFEARRAYBOUND bd[2] = { { 5, 0 }, { 3, 1 } };
        S2.arr[0].sa = p_SafeArrayCreateEx(VT_I4, 1, bd, NULL); S2.arr[0].vt = VT_I4;
        S2.arr[1].sa = p_SafeArrayCreateEx(VT_BSTR, 2, bd, NULL); S2.arr[1].vt = VT_BSTR;
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[240], f1[96], f2[96];
        snprintf(k, sizeof(k), "fuzz.ole_var_conv.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        uint32_t s1 = a % 4, s2 = b % 4, s3 = c % 4;
        static const USHORT kFlags[5] = { 0, VARIANT_ALPHABOOL, VARIANT_LOCALBOOL, VARIANT_NOVALUEPROP, 0x8 /* bogus */ };
        if (op == 0) {
            p_VariantClear(&S2.var[s1]);
            var_seed(&S2.var[s1], b);
            var_fmt(&S2.var[s1], f1, sizeof(f1));
            snprintf(v, sizeof(v), "seed:%u:%u:%s", s1, b % (VT_SEEDS * 16), f1);
        } else if (op <= 3) {
            /* VariantChangeTypeEx: fresh seed or slot source, in place or into a fresh VARIANT. */
            VARIANT src, dst;
            uint32_t ti = c % 20, fi = (c >> 5) % 5, inplace = op == 3 && (c >> 8) % 2;
            USHORT fl = (USHORT)(kFlags[fi] | VARIANT_NOUSEROVERRIDE);
            HRESULT hr;
            if (op == 1) var_seed(&src, b);
            if (inplace) {
                hr = p_VariantChangeTypeEx(&S2.var[s1], &S2.var[s1], 0x0409, fl, kVtTarget[ti]);
                var_fmt(&S2.var[s1], f1, sizeof(f1));
            } else {
                p_VariantInit(&dst);
                hr = p_VariantChangeTypeEx(&dst, op == 1 ? &src : &S2.var[s1], 0x0409, fl, kVtTarget[ti]);
                var_fmt(&dst, f1, sizeof(f1));
                if (op == 2 && SUCCEEDED(hr)) { p_VariantClear(&S2.var[s2]); S2.var[s2] = dst; }
                else p_VariantClear(&dst);
            }
            if (op == 1) p_VariantClear(&src);
            snprintf(v, sizeof(v), "chg:%u:%u:%u:%u:%u:%u:%08lX:%s", op, op == 1 ? b % (VT_SEEDS * 16) : s1, ti, fi, inplace,
                     s2, (unsigned long)hr, f1);
        } else if (op <= 8) {
            static const char *const kOp[5] = { "add", "sub", "mul", "div", "mod" };
            VARIANT r;
            HRESULT hr;
            /* A BSTR operand is parsed with LOCALE_USER_DEFAULT (de-DE: "1.5" is 15); only BSTR + BSTR is a
             * locale-free concatenation. */
            int nb = (V_VT(&S2.var[s1]) == VT_BSTR) + (V_VT(&S2.var[s2]) == VT_BSTR);
            if (nb && !(op == 4 && nb == 2)) {
                snprintf(v, sizeof(v), "%s:%u:%u:bstrmix", kOp[op - 4], s1, s2);
                emit(k, v, "0", "-");
                continue;
            }
            p_VariantInit(&r);
            if (op == 4) hr = p_VarAdd(&S2.var[s1], &S2.var[s2], &r);
            else if (op == 5) hr = p_VarSub(&S2.var[s1], &S2.var[s2], &r);
            else if (op == 6) hr = p_VarMul(&S2.var[s1], &S2.var[s2], &r);
            else if (op == 7) hr = p_VarDiv(&S2.var[s1], &S2.var[s2], &r);
            else hr = p_VarMod(&S2.var[s1], &S2.var[s2], &r);
            var_fmt(&r, f1, sizeof(f1));
            if (SUCCEEDED(hr) && (c >> 4) % 2) { p_VariantClear(&S2.var[s3]); S2.var[s3] = r; }
            else p_VariantClear(&r);
            snprintf(v, sizeof(v), "%s:%u:%u:%u:%08lX:%s", kOp[op - 4], s1, s2, (c >> 4) % 2 ? s3 : 9u,
                     (unsigned long)hr, f1);
        } else if (op == 9) {
            static const ULONG kCmpFl[3] = { 0, NORM_IGNORECASE, NORM_IGNOREWIDTH };
            HRESULT hr = p_VarCmp(&S2.var[s1], &S2.var[s2], 0x0409, kCmpFl[c % 3]);
            var_fmt(&S2.var[s1], f1, sizeof(f1));
            var_fmt(&S2.var[s2], f2, sizeof(f2));
            snprintf(v, sizeof(v), "cmp:%u:%u:%u:%08lX:%s:%s", s1, s2, c % 3, (unsigned long)hr, f1, f2);
        } else if (op >= 10 && op <= 11 && V_VT(&S2.var[s1]) == VT_BSTR) {
            snprintf(v, sizeof(v), "%s:%u:bstrmix", op == 10 ? "round" : c % 2 ? "neg" : "abs", s1); /* user-locale parse */
        } else if (op == 10) {
            VARIANT r;
            int dec = (int)(c % 6) - 1;
            HRESULT hr;
            p_VariantInit(&r);
            hr = p_VarRound(&S2.var[s1], dec, &r);
            var_fmt(&r, f1, sizeof(f1));
            if (SUCCEEDED(hr)) { p_VariantClear(&S2.var[s1]); S2.var[s1] = r; }
            snprintf(v, sizeof(v), "round:%u:%d:%08lX:%s", s1, dec, (unsigned long)hr, f1);
        } else if (op == 11) {
            VARIANT r;
            HRESULT hr;
            p_VariantInit(&r);
            hr = c % 2 ? p_VarNeg(&S2.var[s1], &r) : p_VarAbs(&S2.var[s1], &r);
            var_fmt(&r, f1, sizeof(f1));
            if (SUCCEEDED(hr)) { p_VariantClear(&S2.var[s1]); S2.var[s1] = r; }
            snprintf(v, sizeof(v), "%s:%u:%08lX:%s", c % 2 ? "neg" : "abs", s1, (unsigned long)hr, f1);
        } else {
            var_sa(op - 12, a, b, c, v, sizeof(v));
        }
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        for (int i = 0; i < 4; i++) p_VariantClear(&S2.var[i]);
        sa_free(0);
        sa_free(1);
    }
}

/* =========================================================================
 * DOMAIN 3: CMS / PKCS#7 CryptMsg encode/decode (200 steps)
 * ========================================================================= */
static HCRYPTMSG (WINAPI *p_CryptMsgOpenToEncode)(DWORD, DWORD, DWORD, const void *, LPSTR, PCMSG_STREAM_INFO);
static HCRYPTMSG (WINAPI *p_CryptMsgOpenToDecode)(DWORD, DWORD, DWORD, HCRYPTPROV_LEGACY, PCERT_INFO, PCMSG_STREAM_INFO);
static BOOL (WINAPI *p_CryptMsgUpdate)(HCRYPTMSG, const BYTE *, DWORD, BOOL);
static BOOL (WINAPI *p_CryptMsgGetParam)(HCRYPTMSG, DWORD, DWORD, void *, DWORD *);
static BOOL (WINAPI *p_CryptMsgControl)(HCRYPTMSG, DWORD, DWORD, const void *);
static BOOL (WINAPI *p_CryptMsgClose)(HCRYPTMSG);

#define CMS_ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
#define CMS_BUF 8192
typedef struct {
    HCRYPTMSG m;
    DWORD type, flags;
    int streamed, finals;
    DWORD datalen, outlen;
    uint32_t datahash;
    int outovf;
    BYTE out[CMS_BUF];
} CMS_SLOT;

static struct {
    CMS_SLOT e[2];
    /* Per-slot encode inputs, kept alive as long as the slot's message (pointers may be retained). */
    CMSG_HASHED_ENCODE_INFO hi[2];
    CMSG_SIGNED_ENCODE_INFO sgi[2];
    CMSG_STREAM_INFO sti[2];
    BYTE blob[CMS_BUF];
    DWORD bloblen, blobtype;
    uint32_t blobhash;
} S3;

static BOOL WINAPI cms_stream_out(const void *arg, BYTE *pb, DWORD cb, BOOL fin)
{
    CMS_SLOT *s = (CMS_SLOT *)(ULONG_PTR)arg;
    (void)fin;
    if (cb && pb) {
        if (cb <= CMS_BUF - s->outlen) { memcpy(s->out + s->outlen, pb, cb); s->outlen += cb; }
        else s->outovf = 1;
    }
    return TRUE;
}

static void cms_close(int i)
{
    if (S3.e[i].m) p_CryptMsgClose(S3.e[i].m);
    S3.e[i].m = NULL;
}

/* Decode `n` bytes of `src` and log type, inner content hash vs. the expected one, and the hash check. */
static void cms_decode(const BYTE *src, DWORD n, DWORD xtype, uint32_t xhash, uint32_t mode, uint32_t cut,
                       DWORD dtype, char *v, size_t vn)
{
    static BYTE buf[CMS_BUF];
    DWORD len = n;
    if (mode == 1 && n) len = cut % n;
    if (n) memcpy(buf, src, n);
    if (mode == 2 && n) buf[cut % n] ^= (BYTE)(1u << (cut % 8));
    SetLastError(GLE_SENTINEL);
    HCRYPTMSG m = p_CryptMsgOpenToDecode(CMS_ENC, 0, dtype, 0, NULL, NULL);
    DWORD g0 = GetLastError();
    if (!m) { snprintf(v, vn, "open:0:%lu", (unsigned long)g0); return; }
    BOOL u1 = TRUE, u2;
    DWORD g1 = 0;
    if (mode == 3 && len > 1) {
        SetLastError(GLE_SENTINEL);
        u1 = p_CryptMsgUpdate(m, buf, len / 2, FALSE);
        g1 = u1 ? 0 : GetLastError();
        SetLastError(GLE_SENTINEL);
        u2 = p_CryptMsgUpdate(m, buf + len / 2, len - len / 2, TRUE);
    } else {
        SetLastError(GLE_SENTINEL);
        u2 = p_CryptMsgUpdate(m, buf, len, mode != 4);
    }
    DWORD g2 = u2 ? 0 : GetLastError();
    DWORD type = 0xFFFF, cb = sizeof(type), ccb = 0;
    SetLastError(GLE_SENTINEL);
    BOOL t = p_CryptMsgGetParam(m, CMSG_TYPE_PARAM, 0, &type, &cb);
    DWORD gt = t ? 0 : GetLastError();
    SetLastError(GLE_SENTINEL);
    BOOL c1 = p_CryptMsgGetParam(m, CMSG_CONTENT_PARAM, 0, NULL, &ccb);
    DWORD gc = c1 ? 0 : GetLastError();
    uint32_t ch = 0;
    int match = -1;
    if (c1 && ccb <= CMS_BUF) {
        static BYTE cbuf[CMS_BUF];
        DWORD n2 = ccb;
        if (p_CryptMsgGetParam(m, CMSG_CONTENT_PARAM, 0, cbuf, &n2)) { ch = fnv(cbuf, n2); match = ch == xhash; ccb = n2; }
    }
    int vh = -1;
    DWORD gv = 0;
    if (t && type == CMSG_HASHED) {
        SetLastError(GLE_SENTINEL);
        vh = p_CryptMsgControl(m, 0, CMSG_CTRL_VERIFY_HASH, NULL) != 0;
        gv = vh ? 0 : GetLastError();
    }
    p_CryptMsgClose(m);
    snprintf(v, vn, "dec:%lu:%u:%lu:%d/%lu:%d/%lu:%d/%lu/%lu:%d/%lu/%lu:%d:%d/%lu", (unsigned long)xtype, mode,
             (unsigned long)dtype, u1 != 0, (unsigned long)g1, u2 != 0, (unsigned long)g2, t != 0, (unsigned long)gt,
             t ? (unsigned long)type : 0ul, c1 != 0, (unsigned long)gc, (unsigned long)ccb, match, vh, (unsigned long)gv);
}

static const BYTE kBer0[] = { 0x30 };
static const BYTE kBer1[] = { 0x30, 0x80 };
static const BYTE kBer2[] = { 0x30, 0x03, 0x06, 0x01, 0x00 };
static const BYTE kBer3[] = { 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
static const BYTE kBer4[] = { 0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0x06, 0x09 };
static const BYTE kBer5[] = { 0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x80,
                              0x04, 0x03, 'a', 'b', 'c', 0x00, 0x00, 0x00, 0x00 };
static const BYTE kBer6[] = { 0x30, 0x13, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x06,
                              0x04, 0x04, 't', 'e', 's', 't' };
static const BYTE kBer7[] = { 0x04, 0x03, 'x', 'y', 'z' };
static const BYTE kBer8[] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x63, 0xA0, 0x00 };
static const struct { const BYTE *p; DWORD n; } kBer[9] = {
    { kBer0, sizeof(kBer0) }, { kBer1, sizeof(kBer1) }, { kBer2, sizeof(kBer2) }, { kBer3, sizeof(kBer3) },
    { kBer4, sizeof(kBer4) }, { kBer5, sizeof(kBer5) }, { kBer6, sizeof(kBer6) }, { kBer7, sizeof(kBer7) },
    { kBer8, sizeof(kBer8) } };

static void fuzz_cms_pkcs7(void)
{
    const uint64_t seed = 0x434D53504B435337ULL;
    static char kOidSha1[] = "1.3.14.3.2.26", kOidMd5[] = "1.2.840.113549.2.5", kOidSha256[] = "2.16.840.1.101.3.4.2.1",
                kOidBogus[] = "1.2.3.4", kOidData[] = "1.2.840.113549.1.7.1", kOidCustom[] = "1.2.3.4.5";
    static char *const kAlg[4] = { kOidSha1, kOidMd5, kOidSha256, kOidBogus };
    static char *const kInner[3] = { NULL, kOidData, kOidCustom };
    /* ENCRYPTED (6) is not encodable and 99 is unknown; ENVELOPED is skipped (random session key). */
    static const DWORD kType[5] = { CMSG_DATA, CMSG_SIGNED, CMSG_HASHED, CMSG_ENCRYPTED, 99 };
    static const DWORD kOFlags[3] = { 0, CMSG_DETACHED_FLAG, CMSG_BARE_CONTENT_FLAG };
    HMODULE cr = LoadLibraryA("crypt32.dll");
    LOAD(cr, CryptMsgOpenToEncode); LOAD(cr, CryptMsgOpenToDecode); LOAD(cr, CryptMsgUpdate); LOAD(cr, CryptMsgGetParam);
    LOAD(cr, CryptMsgControl); LOAD(cr, CryptMsgClose);
    int ok = p_CryptMsgOpenToEncode && p_CryptMsgOpenToDecode && p_CryptMsgUpdate && p_CryptMsgGetParam &&
             p_CryptMsgControl && p_CryptMsgClose;
    memset(&S3, 0, sizeof(S3));

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.cms_pkcs7.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        uint32_t si = a % 2;
        CMS_SLOT *s = &S3.e[si];
        DWORD gle = 0;
        if (op == 0 || op == 1) {
            static const uint32_t kTi[8] = { 0, 0, 1, 1, 2, 2, 3, 4 };
            uint32_t ti = kTi[b % 8], fi = (b >> 3) % 3, st = (b >> 5) % 3, al = c % 4, ii = (c >> 2) % 3;
            const void *info = NULL;
            /* The slot's old message is closed before its encode info is rewritten. */
            cms_close((int)si);
            memset(s, 0, sizeof(*s));
            s->datahash = 2166136261u;
            CMSG_HASHED_ENCODE_INFO *hi = &S3.hi[si];
            CMSG_SIGNED_ENCODE_INFO *sgi = &S3.sgi[si];
            CMSG_STREAM_INFO *sti = &S3.sti[si];
            memset(hi, 0, sizeof(*hi)); memset(sgi, 0, sizeof(*sgi)); memset(sti, 0, sizeof(*sti));
            hi->cbSize = sizeof(*hi); hi->HashAlgorithm.pszObjId = kAlg[al];
            sgi->cbSize = sizeof(*sgi);
            if (kType[ti] == CMSG_HASHED) info = hi;
            else if (kType[ti] == CMSG_SIGNED) info = sgi;
            sti->cbContent = st == 1 ? (d % 400) : CMSG_INDEFINITE_LENGTH;
            sti->pfnStreamOutput = cms_stream_out;
            sti->pvArg = s;
            SetLastError(GLE_SENTINEL);
            s->m = p_CryptMsgOpenToEncode(CMS_ENC, kOFlags[fi], kType[ti], info, kInner[ii], st ? sti : NULL);
            gle = s->m ? 0 : GetLastError();
            s->type = kType[ti]; s->flags = kOFlags[fi]; s->streamed = (int)st;
            snprintf(v, sizeof(v), "enc_open:%u:%u:%u:%u:%u:%u:%d", si, ti, fi, st, al, ii, s->m != NULL);
        } else if (op <= 3) {
            static BYTE chunk[400];
            DWORD n = op == 2 ? d % 300 : d % 40;
            BOOL fin = (c % 3) != 0;
            fill_bytes(chunk, n, b);
            BOOL r = FALSE;
            if (!s->m) {
                /* Refill an empty slot with a plain DATA or HASHED(SHA-1) message. */
                CMSG_HASHED_ENCODE_INFO *rhi = &S3.hi[si];
                memset(s, 0, sizeof(*s));
                memset(rhi, 0, sizeof(*rhi));
                rhi->cbSize = sizeof(*rhi); rhi->HashAlgorithm.pszObjId = kOidSha1;
                s->datahash = 2166136261u;
                s->type = c % 2 ? CMSG_HASHED : CMSG_DATA;
                s->m = p_CryptMsgOpenToEncode(CMS_ENC, 0, s->type, c % 2 ? rhi : NULL, NULL, NULL);
                snprintf(v, sizeof(v), "refill:%u:%lu:%d", si, (unsigned long)s->type, s->m != NULL);
                emit_gle(k, v, 0);
                continue;
            }
            SetLastError(GLE_SENTINEL);
            r = p_CryptMsgUpdate(s->m, chunk, n, fin);
            gle = r ? 0 : GetLastError();
            if (r) { s->datahash = fnv_acc(s->datahash, chunk, n); s->datalen += n; s->finals += fin != 0; }
            snprintf(v, sizeof(v), "upd:%u:%lu:%lu:%d:%d:%lu:%lu:%d", si, (unsigned long)s->type, (unsigned long)n, fin != 0,
                     r != 0, (unsigned long)s->datalen, (unsigned long)s->outlen, s->outovf);
        } else if (op <= 5) {
            static const DWORD kPar[6] = { CMSG_CONTENT_PARAM, CMSG_BARE_CONTENT_PARAM, CMSG_TYPE_PARAM,
                                           CMSG_INNER_CONTENT_TYPE_PARAM, CMSG_COMPUTED_HASH_PARAM, 9999 };
            static BYTE pbuf[CMS_BUF];
            uint32_t pi = b % 6, bm = c % 4;
            DWORD need = 0;
            if (!s->m) { snprintf(v, sizeof(v), "get_none:%u:%u", si, pi); emit_gle(k, v, 0); continue; }
            SetLastError(GLE_SENTINEL);
            BOOL r0 = p_CryptMsgGetParam(s->m, kPar[pi], 0, NULL, &need);
            DWORD g0 = r0 ? 0 : GetLastError();
            DWORD cb = bm == 0 ? need : bm == 1 ? (need ? need - 1 : 0) : CMS_BUF;
            if (cb > CMS_BUF) cb = CMS_BUF;
            memset(pbuf, 0xCC, sizeof(pbuf));
            SetLastError(GLE_SENTINEL);
            BOOL r = bm == 3 ? r0 : p_CryptMsgGetParam(s->m, kPar[pi], 0, pbuf, &cb);
            gle = r ? 0 : GetLastError();
            uint32_t h = r && bm != 3 && cb <= CMS_BUF ? fnv(pbuf, cb) : 0;
            /* A complete non-streamed CONTENT blob becomes the decode input of later steps. */
            if (r && bm == 2 && pi == 0 && cb <= CMS_BUF) {
                memcpy(S3.blob, pbuf, cb); S3.bloblen = cb; S3.blobtype = s->type; S3.blobhash = s->datahash;
            }
            snprintf(v, sizeof(v), "get:%u:%lu:%u:%u:%d/%lu:%lu:%d:%lu:%08X", si, (unsigned long)s->type, pi, bm, r0 != 0,
                     (unsigned long)g0, (unsigned long)need, r != 0, bm == 3 ? 0ul : (unsigned long)cb, h);
        } else if (op <= 7) {
            uint32_t mode = b % 5, src = c % 3;
            static const DWORD kDT[4] = { 0, 0, CMSG_DATA, CMSG_HASHED };
            DWORD dt = kDT[(c >> 2) % 4];
            /* A finished non-streamed slot's CONTENT becomes the decode input (else the last saved blob). */
            DWORD cb = CMS_BUF;
            if (s->m && !s->streamed && p_CryptMsgGetParam(s->m, CMSG_CONTENT_PARAM, 0, NULL, &cb) &&
                cb <= CMS_BUF && p_CryptMsgGetParam(s->m, CMSG_CONTENT_PARAM, 0, S3.blob, &cb)) {
                S3.bloblen = cb; S3.blobtype = s->type; S3.blobhash = s->datahash;
            }
            if (src == 0 && s->streamed && s->outlen && !s->outovf) {
                cms_decode(s->out, s->outlen, s->type, s->datahash, mode, d, dt, v, sizeof(v));
            } else if (S3.bloblen) {
                cms_decode(S3.blob, S3.bloblen, S3.blobtype, S3.blobhash, mode, d, dt, v, sizeof(v));
            } else snprintf(v, sizeof(v), "dec_none:%u", mode);
        } else if (op == 8) {
            static BYTE rnd[64];
            uint32_t bi = b % 10;
            const BYTE *p = bi < 9 ? kBer[bi].p : rnd;
            DWORD n = bi < 9 ? kBer[bi].n : 1 + d % 64;
            if (bi == 9) { fill_bytes(rnd, n, c); rnd[0] = 0x30; }
            char t[180];
            cms_decode(p, n, 0, 0, c % 2 ? 0 : 3, d, 0, t, sizeof(t));
            snprintf(v, sizeof(v), "ber:%u:%s", bi, t);
        } else {
            int had = s->m != NULL;
            BOOL r = had ? p_CryptMsgClose(s->m) : TRUE;
            s->m = NULL;
            BOOL rn = p_CryptMsgClose(NULL);
            snprintf(v, sizeof(v), "close:%u:%d:%d:%d", si, had, r != 0, rn != 0);
        }
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    for (int i = 0; ok && i < 2; i++) cms_close(i);
}

/* =========================================================================
 * DOMAIN 4: user32 menus, accelerators, timers and window properties (200 steps)
 * ========================================================================= */
static HMENU (WINAPI *p_CreateMenu)(void);
static HMENU (WINAPI *p_CreatePopupMenu)(void);
static BOOL (WINAPI *p_DestroyMenu)(HMENU);
static BOOL (WINAPI *p_InsertMenuItemW)(HMENU, UINT, BOOL, const MENUITEMINFOW *);
static BOOL (WINAPI *p_SetMenuItemInfoW)(HMENU, UINT, BOOL, const MENUITEMINFOW *);
static BOOL (WINAPI *p_GetMenuItemInfoW)(HMENU, UINT, BOOL, MENUITEMINFOW *);
static int (WINAPI *p_GetMenuItemCount)(HMENU);
static int (WINAPI *p_GetMenuStringW)(HMENU, UINT, WCHAR *, int, UINT);
static DWORD (WINAPI *p_CheckMenuItem)(HMENU, UINT, UINT);
static BOOL (WINAPI *p_EnableMenuItem)(HMENU, UINT, UINT);
static BOOL (WINAPI *p_CheckMenuRadioItem)(HMENU, UINT, UINT, UINT, UINT);
static BOOL (WINAPI *p_DeleteMenu)(HMENU, UINT, UINT);
static BOOL (WINAPI *p_RemoveMenu)(HMENU, UINT, UINT);
static HMENU (WINAPI *p_GetSubMenu)(HMENU, int);
static UINT (WINAPI *p_GetMenuState)(HMENU, UINT, UINT);
static HACCEL (WINAPI *p_CreateAcceleratorTableW)(ACCEL *, int);
static int (WINAPI *p_CopyAcceleratorTableW)(HACCEL, ACCEL *, int);
static BOOL (WINAPI *p_DestroyAcceleratorTable)(HACCEL);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU,
                                        HINSTANCE, void *);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static BOOL (WINAPI *p_SetPropW)(HWND, const WCHAR *, HANDLE);
static HANDLE (WINAPI *p_GetPropW)(HWND, const WCHAR *);
static HANDLE (WINAPI *p_RemovePropW)(HWND, const WCHAR *);
static int (WINAPI *p_EnumPropsExW)(HWND, PROPENUMPROCEXW, LPARAM);
static UINT_PTR (WINAPI *p_SetTimer)(HWND, UINT_PTR, UINT, TIMERPROC);
static BOOL (WINAPI *p_KillTimer)(HWND, UINT_PTR);

#define UM_PROPS 6
static const WCHAR *const kPropName[UM_PROPS] = { L"swp_a", L"swp_b", L"SWP_A", L"swp_long_property_name_0123456789",
                                                  L"swp_c", L"swp_d" };
static const WCHAR *const kMenuStr[6] = { L"&File", L"Open...\tCtrl+O", L"", L"E&xit", L"A very long menu item text",
                                          L"&&Amp" };

static struct {
    HWND wnd;
    HMENU menu[3];
    HACCEL acc[2];
} S4;

typedef struct { uint32_t n, h; } PROP_ACC;

/* Only our own string properties count: the system may attach private (atom) properties to windows. */
static BOOL CALLBACK um_enum(HWND w, LPWSTR name, HANDLE data, ULONG_PTR lp)
{
    PROP_ACC *acc = (PROP_ACC *)lp;
    (void)w;
    /* Prop names are global atoms: the spelling returned ("SWP_A"/"swp_a") is whichever was added first. */
    if (!IS_INTRESOURCE(name) && _wcsnicmp(name, L"swp_", 4) == 0) {
        uint32_t h = 2166136261u;
        for (const WCHAR *p = name; *p; p++) {
            WCHAR ch = *p >= L'A' && *p <= L'Z' ? (WCHAR)(*p + 32) : *p;
            h = fnv_acc(h, &ch, sizeof(ch));
        }
        h ^= (uint32_t)(ULONG_PTR)data * 2654435761u;
        acc->n++;
        acc->h += h; /* order-independent */
    }
    return TRUE;
}

static void um_destroy_menu(int i)
{
    if (S4.menu[i]) p_DestroyMenu(S4.menu[i]);
    S4.menu[i] = NULL;
}

static void um_menu_op(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn, DWORD *gle)
{
    uint32_t mi = a % 4;
    HMENU m = mi < 3 ? S4.menu[mi] : (HMENU)BOGUS_HANDLE;
    UINT by = (b & 1) ? MF_BYPOSITION : MF_BYCOMMAND;
    UINT item = by == MF_BYPOSITION ? (b >> 1) % 6 : 100 + (b >> 1) % 8;
    if (op == 0) {
        if (mi == 3) mi = 0;
        um_destroy_menu((int)mi);
        SetLastError(GLE_SENTINEL);
        S4.menu[mi] = c % 2 ? p_CreatePopupMenu() : p_CreateMenu();
        *gle = S4.menu[mi] ? 0 : GetLastError();
        snprintf(v, vn, "create:%u:%u:%d:%d", mi, c % 2, S4.menu[mi] != NULL,
                 S4.menu[mi] ? p_GetMenuItemCount(S4.menu[mi]) : -9);
        return;
    }
    if (!m) {
        /* An empty slot is refilled so the state machine keeps running. */
        S4.menu[mi] = p_CreatePopupMenu();
        snprintf(v, vn, "refill:%u:%u:%d", mi, op, S4.menu[mi] != NULL);
        return;
    }
    SetLastError(GLE_SENTINEL);
    if (op == 1 || op == 2) {
        static const UINT kType[5] = { MFT_STRING, MFT_SEPARATOR, MFT_STRING | MFT_RADIOCHECK, MFT_STRING | MFT_RIGHTJUSTIFY,
                                       MFT_STRING | MFT_MENUBARBREAK };
        static const UINT kState[5] = { 0, MFS_CHECKED, MFS_GRAYED, MFS_DEFAULT, MFS_CHECKED | MFS_DISABLED };
        MENUITEMINFOW mii;
        memset(&mii, 0, sizeof(mii));
        mii.cbSize = (c >> 12) % 8 == 0 ? 0 : sizeof(mii);
        mii.fMask = MIIM_FTYPE | MIIM_STATE | MIIM_ID | MIIM_DATA | ((c >> 3) % 2 ? MIIM_STRING : 0);
        mii.fType = kType[c % 5];
        mii.fState = kState[(c >> 4) % 5];
        mii.wID = 100 + (c >> 7) % 8;
        mii.dwItemData = (ULONG_PTR)(c % 1000);
        mii.dwTypeData = (WCHAR *)kMenuStr[(c >> 9) % 6];
        HMENU sub = NULL;
        if (op == 1 && (c >> 10) % 4 == 0 && mii.fType != MFT_SEPARATOR) {
            sub = p_CreatePopupMenu();
            mii.fMask |= MIIM_SUBMENU;
            mii.hSubMenu = sub;
        }
        BOOL r = op == 1 ? p_InsertMenuItemW(m, item, by == MF_BYPOSITION, &mii)
                         : p_SetMenuItemInfoW(m, item, by == MF_BYPOSITION, &mii);
        *gle = r ? 0 : GetLastError();
        if (!r && sub) p_DestroyMenu(sub); /* only an inserted submenu is owned by the parent */
        snprintf(v, vn, "%s:%u:%u:%u:%u:%u:%d:%d:%d", op == 1 ? "insert" : "setinfo", mi, by == MF_BYPOSITION, item,
                 c % 5, (c >> 4) % 5, sub != NULL, r != 0, p_GetMenuItemCount(m));
    } else if (op == 3) {
        WCHAR buf[64];
        MENUITEMINFOW mii;
        memset(&mii, 0, sizeof(mii));
        memset(buf, 0, sizeof(buf));
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_FTYPE | MIIM_STATE | MIIM_ID | MIIM_DATA | MIIM_SUBMENU | MIIM_STRING;
        mii.dwTypeData = c % 3 ? buf : NULL;
        mii.cch = c % 3 == 2 ? 3 : 64;
        BOOL r = p_GetMenuItemInfoW(m, item, by == MF_BYPOSITION, &mii);
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "getinfo:%u:%u:%u:%u:%d:%X:%X:%u:%lu:%d:%u:%08X", mi, by == MF_BYPOSITION, item, c % 3, r != 0,
                 r ? mii.fType : 0u, r ? mii.fState : 0u, r ? mii.wID : 0u, r ? (unsigned long)mii.dwItemData : 0ul,
                 r && mii.hSubMenu != NULL, r ? mii.cch : 0u, r ? fnv(buf, wcslen(buf) * sizeof(WCHAR)) : 0u);
    } else if (op == 4) {
        WCHAR buf[16];
        int cap = (int)(c % 5) * 4;
        wmemset(buf, L'#', 16);
        int n = p_GetMenuStringW(m, item, cap ? buf : NULL, cap, by);
        *gle = n ? 0 : GetLastError();
        int nterm = 0;
        while (nterm < 16 && buf[nterm] != L'#') nterm++;
        snprintf(v, vn, "string:%u:%u:%u:%d:%d:%08X:%d:%d", mi, by == MF_BYPOSITION, item, cap, n,
                 cap ? fnv(buf, (size_t)(n < cap ? n : cap) * sizeof(WCHAR)) : 0u, nterm, p_GetMenuItemCount(m));
    } else if (op == 5) {
        static const UINT kChk[3] = { MF_CHECKED, MF_UNCHECKED, MF_CHECKED | 0x1000 };
        DWORD r = p_CheckMenuItem(m, item, by | kChk[c % 3]);
        *gle = r == (DWORD)-1 ? GetLastError() : 0;
        snprintf(v, vn, "check:%u:%u:%u:%u:%ld:%X", mi, by == MF_BYPOSITION, item, c % 3, (long)r,
                 p_GetMenuState(m, item, by));
    } else if (op == 6) {
        static const UINT kEn[4] = { MF_ENABLED, MF_GRAYED, MF_DISABLED, MF_GRAYED | MF_DISABLED };
        BOOL r = p_EnableMenuItem(m, item, by | kEn[c % 4]);
        *gle = r == -1 ? GetLastError() : 0;
        snprintf(v, vn, "enable:%u:%u:%u:%u:%d:%X", mi, by == MF_BYPOSITION, item, c % 4, (int)r, p_GetMenuState(m, item, by));
    } else if (op == 7) {
        UINT first = by == MF_BYPOSITION ? c % 4 : 100 + c % 4, last = first + (c >> 2) % 4, chk = first + (c >> 4) % 5;
        BOOL r = p_CheckMenuRadioItem(m, first, last, chk, by);
        *gle = r ? 0 : GetLastError();
        uint32_t h = 0;
        int n = p_GetMenuItemCount(m);
        for (int i = 0; i < n && i < 16; i++) h = h * 31 + p_GetMenuState(m, (UINT)i, MF_BYPOSITION);
        snprintf(v, vn, "radio:%u:%u:%u:%u:%u:%d:%08X", mi, by == MF_BYPOSITION, first, last, chk, r != 0, h);
    } else if (op == 8) {
        BOOL r;
        int del = c % 2;
        if (del) r = p_DeleteMenu(m, item, by);
        else {
            /* RemoveMenu detaches a submenu instead of destroying it: destroy it here (by position only). */
            HMENU sub = p_GetSubMenu(m, (int)(b >> 1) % 6);
            r = p_RemoveMenu(m, (b >> 1) % 6, MF_BYPOSITION);
            if (r && sub) p_DestroyMenu(sub);
        }
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "%s:%u:%u:%u:%d:%d", del ? "delete" : "remove", mi, del ? by == MF_BYPOSITION : 1u,
                 del ? item : (b >> 1) % 6, r != 0, p_GetMenuItemCount(m));
    } else {
        BOOL r = p_DestroyMenu(m);
        *gle = r ? 0 : GetLastError();
        if (mi < 3) S4.menu[mi] = NULL;
        int cnt = p_GetMenuItemCount((HMENU)BOGUS_HANDLE);
        snprintf(v, vn, "destroy:%u:%d:%d", mi, r != 0, cnt);
    }
}

static void um_other_op(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn, DWORD *gle)
{
    SetLastError(GLE_SENTINEL);
    if (op == 10 || op == 11) {
        uint32_t ai = a % 2;
        if (op == 10) {
            ACCEL t[8];
            int n = (int)(b % 9);
            for (int i = 0; i < 8; i++) {
                t[i].fVirt = (BYTE)(((c >> i) & 1) ? (FVIRTKEY | FCONTROL) : ((c >> (i + 8)) & 1) ? FALT : 0);
                t[i].key = (WORD)('A' + (b + (uint32_t)i * 7) % 26);
                t[i].cmd = (WORD)(1000 + i);
            }
            if (b % 11 == 10) t[0].fVirt = 0xFF; /* unknown flag bits */
            if (S4.acc[ai]) p_DestroyAcceleratorTable(S4.acc[ai]);
            S4.acc[ai] = p_CreateAcceleratorTableW(c % 13 == 0 ? NULL : t, n);
            *gle = S4.acc[ai] ? 0 : GetLastError();
            snprintf(v, vn, "acc_create:%u:%d:%d:%d", ai, n, c % 13 == 0, S4.acc[ai] != NULL);
        } else {
            HACCEL h = c % 5 == 0 ? (HACCEL)BOGUS_HANDLE : S4.acc[ai];
            if (!h) { snprintf(v, vn, "acc_none:%u", ai); return; }
            if (c % 5 == 1 && h != (HACCEL)BOGUS_HANDLE) {
                BOOL r = p_DestroyAcceleratorTable(h);
                *gle = r ? 0 : GetLastError();
                S4.acc[ai] = NULL;
                snprintf(v, vn, "acc_destroy:%u:%d", ai, r != 0);
                return;
            }
            ACCEL out[10];
            memset(out, 0, sizeof(out));
            int total = p_CopyAcceleratorTableW(h, NULL, 0);
            int cap = (int)((b >> 2) % 11);
            int n = p_CopyAcceleratorTableW(h, out, cap);
            *gle = n ? 0 : GetLastError();
            uint32_t hh = 2166136261u;
            for (int i = 0; i < n && i < 10; i++) {
                uint32_t rec[3] = { out[i].fVirt, out[i].key, out[i].cmd };
                hh = fnv_acc(hh, rec, sizeof(rec));
            }
            snprintf(v, vn, "acc_copy:%u:%d:%d:%d:%d:%08X", ai, h == (HACCEL)BOGUS_HANDLE, total, cap, n, hh);
        }
    } else if (op == 12) {
        uint32_t pi = a % UM_PROPS, sub = b % 4;
        HWND w = c % 9 == 0 ? (HWND)BOGUS_HANDLE : S4.wnd;
        if (sub == 0) {
            HANDLE dv = (HANDLE)(ULONG_PTR)(1 + c % 500);
            BOOL r = p_SetPropW(w, kPropName[pi], dv);
            *gle = r ? 0 : GetLastError();
            snprintf(v, vn, "setprop:%u:%d:%lu:%d", pi, w != S4.wnd, (unsigned long)(ULONG_PTR)dv, r != 0);
        } else if (sub == 1) {
            HANDLE g = p_GetPropW(w, kPropName[pi]);
            *gle = g ? 0 : GetLastError();
            snprintf(v, vn, "getprop:%u:%d:%lu", pi, w != S4.wnd, (unsigned long)(ULONG_PTR)g);
        } else if (sub == 2) {
            HANDLE g = p_RemovePropW(w, kPropName[pi]);
            *gle = g ? 0 : GetLastError();
            snprintf(v, vn, "rmprop:%u:%d:%lu", pi, w != S4.wnd, (unsigned long)(ULONG_PTR)g);
        } else {
            PROP_ACC acc = { 0, 0 };
            int r = p_EnumPropsExW(w, um_enum, (LPARAM)&acc);
            *gle = GLE_SENTINEL == GetLastError() ? 0 : GetLastError();
            snprintf(v, vn, "enumprops:%d:%d:%u:%08X", w != S4.wnd, r != -1, acc.n, acc.h);
        }
    } else {
        /* Timers far in the future: no message loop runs, so none ever fires. */
        UINT_PTR id = 1 + a % 4;
        HWND w = c % 7 == 0 ? (HWND)BOGUS_HANDLE : S4.wnd;
        if (b % 2) {
            UINT_PTR r = p_SetTimer(w, id, 0x7FFFFFF0u, NULL);
            *gle = r ? 0 : GetLastError();
            snprintf(v, vn, "settimer:%lu:%d:%lu", (unsigned long)id, w != S4.wnd, (unsigned long)r);
        } else {
            BOOL r = p_KillTimer(w, id);
            *gle = r ? 0 : GetLastError();
            snprintf(v, vn, "killtimer:%lu:%d:%d", (unsigned long)id, w != S4.wnd, r != 0);
        }
    }
}

static void fuzz_user_menu(void)
{
    const uint64_t seed = 0x555345524D454E55ULL;
    HMODULE u = LoadLibraryA("user32.dll");
    LOAD(u, CreateMenu); LOAD(u, CreatePopupMenu); LOAD(u, DestroyMenu); LOAD(u, InsertMenuItemW); LOAD(u, SetMenuItemInfoW);
    LOAD(u, GetMenuItemInfoW); LOAD(u, GetMenuItemCount); LOAD(u, GetMenuStringW); LOAD(u, CheckMenuItem);
    LOAD(u, EnableMenuItem); LOAD(u, CheckMenuRadioItem); LOAD(u, DeleteMenu); LOAD(u, RemoveMenu); LOAD(u, GetSubMenu);
    LOAD(u, GetMenuState); LOAD(u, CreateAcceleratorTableW); LOAD(u, CopyAcceleratorTableW);
    LOAD(u, DestroyAcceleratorTable); LOAD(u, CreateWindowExW); LOAD(u, DestroyWindow); LOAD(u, SetPropW);
    LOAD(u, GetPropW); LOAD(u, RemovePropW); LOAD(u, EnumPropsExW); LOAD(u, SetTimer); LOAD(u, KillTimer);
    int ok = p_CreateMenu && p_CreatePopupMenu && p_DestroyMenu && p_InsertMenuItemW && p_SetMenuItemInfoW &&
             p_GetMenuItemInfoW && p_GetMenuItemCount && p_GetMenuStringW && p_CheckMenuItem && p_EnableMenuItem &&
             p_CheckMenuRadioItem && p_DeleteMenu && p_RemoveMenu && p_GetSubMenu && p_GetMenuState &&
             p_CreateAcceleratorTableW && p_CopyAcceleratorTableW && p_DestroyAcceleratorTable && p_CreateWindowExW &&
             p_DestroyWindow && p_SetPropW && p_GetPropW && p_RemovePropW && p_EnumPropsExW && p_SetTimer && p_KillTimer;
    memset(&S4, 0, sizeof(S4));
    if (ok) {
        S4.wnd = p_CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
        S4.menu[0] = p_CreateMenu();
        S4.menu[1] = p_CreatePopupMenu();
        S4.menu[2] = p_CreatePopupMenu();
        for (int i = 0; i < 3; i++) {
            for (UINT j = 0; j < 3; j++) {
                MENUITEMINFOW mii;
                memset(&mii, 0, sizeof(mii));
                mii.cbSize = sizeof(mii);
                mii.fMask = MIIM_ID | MIIM_STRING;
                mii.wID = 100 + j;
                mii.dwTypeData = (WCHAR *)kMenuStr[j];
                if (S4.menu[i]) p_InsertMenuItemW(S4.menu[i], j, TRUE, &mii);
            }
        }
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.user_menu.%03d", step);
        step_seed(seed, step);
        static const uint32_t kOpMap[16] = { 0, 1, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };
        uint32_t op = kOpMap[rng_u32(16)], a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok || !S4.wnd) { emit(k, ok ? "nownd" : "noapi", "0", "-"); continue; }
        DWORD gle = 0;
        if (op <= 9) um_menu_op(op, a, b, c, v, sizeof(v), &gle);
        else um_other_op(op, a, b, c, v, sizeof(v), &gle);
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    if (ok) {
        for (int i = 0; i < 3; i++) um_destroy_menu(i);
        for (int i = 0; i < 2; i++) if (S4.acc[i]) p_DestroyAcceleratorTable(S4.acc[i]);
        if (S4.wnd) {
            for (UINT_PTR id = 1; id <= 4; id++) p_KillTimer(S4.wnd, id);
            for (int i = 0; i < UM_PROPS; i++) p_RemovePropW(S4.wnd, kPropName[i]);
            p_DestroyWindow(S4.wnd);
        }
    }
}

/* =========================================================================
 * DOMAIN 5: gdi32 paths, clipping and palettes on a 64x64 DIB (200 steps)
 * ========================================================================= */
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static HBITMAP (WINAPI *p_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static BOOL (WINAPI *p_DeleteDC)(HDC);
static BOOL (WINAPI *p_BeginPath)(HDC);
static BOOL (WINAPI *p_EndPath)(HDC);
static BOOL (WINAPI *p_AbortPath)(HDC);
static BOOL (WINAPI *p_CloseFigure)(HDC);
static BOOL (WINAPI *p_FlattenPath)(HDC);
static BOOL (WINAPI *p_WidenPath)(HDC);
static BOOL (WINAPI *p_StrokePath)(HDC);
static BOOL (WINAPI *p_FillPath)(HDC);
static BOOL (WINAPI *p_StrokeAndFillPath)(HDC);
static BOOL (WINAPI *p_SelectClipPath)(HDC, int);
static HRGN (WINAPI *p_PathToRegion)(HDC);
static int (WINAPI *p_GetPath)(HDC, POINT *, BYTE *, int);
static BOOL (WINAPI *p_MoveToEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_LineTo)(HDC, int, int);
static BOOL (WINAPI *p_PolyBezierTo)(HDC, const POINT *, DWORD);
static BOOL (WINAPI *p_ArcTo)(HDC, int, int, int, int, int, int, int, int);
static BOOL (WINAPI *p_Rectangle)(HDC, int, int, int, int);
static HPEN (WINAPI *p_CreatePen)(int, int, COLORREF);
static HBRUSH (WINAPI *p_CreateSolidBrush)(COLORREF);
static BOOL (WINAPI *p_GdiFlush)(void);
static BOOL (WINAPI *p_PatBlt)(HDC, int, int, int, int, DWORD);
static int (WINAPI *p_SelectClipRgn)(HDC, HRGN);
static int (WINAPI *p_GetClipBox)(HDC, RECT *);
static int (WINAPI *p_SetPolyFillMode)(HDC, int);
static DWORD (WINAPI *p_GetRegionData)(HRGN, DWORD, RGNDATA *);
static HPALETTE (WINAPI *p_CreatePalette)(const LOGPALETTE *);
static UINT (WINAPI *p_GetPaletteEntries)(HPALETTE, UINT, UINT, PALETTEENTRY *);
static UINT (WINAPI *p_SetPaletteEntries)(HPALETTE, UINT, UINT, const PALETTEENTRY *);
static UINT (WINAPI *p_GetNearestPaletteIndex)(HPALETTE, COLORREF);
static BOOL (WINAPI *p_ResizePalette)(HPALETTE, UINT);

#define GP_W 64
static struct {
    HDC dc;
    HBITMAP bmp, oldbmp;
    HPEN pen[2], oldpen;
    HBRUSH br, oldbr;
    DWORD *bits;
    int pen_w3;
    int p_open, p_curve, p_approx; /* path state: bracket open, has curves, points implementation-defined */
    int bmp_curvy, clip_curvy;     /* pixels / clip region depend on curve rasterization or wide pens */
    int cp_inexact;                /* current position is an ArcTo end point (implementation-rounded) */
    HPALETTE pal[2];
} S5;

static void gp_pal_entries(PALETTEENTRY *pe, UINT n, uint32_t seed)
{
    for (UINT i = 0; i < n; i++) {
        uint32_t x = (seed + i) * 2654435761u;
        pe[i].peRed = (BYTE)(x >> 8); pe[i].peGreen = (BYTE)(x >> 16); pe[i].peBlue = (BYTE)(x >> 24); pe[i].peFlags = 0;
    }
}

static void gp_palette(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn, DWORD *gle)
{
    static const UINT kN[6] = { 1, 2, 16, 256, 0, 1024 };
    uint32_t pi = a % 2, sub = b % 6;
    static BYTE lpbuf[sizeof(LOGPALETTE) + 1024 * sizeof(PALETTEENTRY)];
    static PALETTEENTRY pe[1100];
    HPALETTE h = c % 11 == 0 ? (HPALETTE)BOGUS_HANDLE : S5.pal[pi];
    SetLastError(GLE_SENTINEL);
    if (sub == 0) {
        LOGPALETTE *lp = (LOGPALETTE *)lpbuf;
        UINT n = kN[c % 6];
        lp->palVersion = (c >> 3) % 5 == 0 ? 0x200 : 0x300;
        lp->palNumEntries = (WORD)n;
        gp_pal_entries(lp->palPalEntry, n, c);
        if (S5.pal[pi]) p_DeleteObject(S5.pal[pi]);
        S5.pal[pi] = p_CreatePalette(lp);
        *gle = S5.pal[pi] ? 0 : GetLastError();
        snprintf(v, vn, "pal_create:%u:%u:%x:%d", pi, n, lp->palVersion, S5.pal[pi] != NULL);
        return;
    }
    if (!h) { snprintf(v, vn, "pal_none:%u:%u", pi, sub); return; }
    if (sub == 1) {
        UINT total = p_GetPaletteEntries(h, 0, 0, NULL);
        UINT start = (c >> 2) % 20, cnt = (c >> 7) % 40;
        memset(pe, 0xAB, sizeof(pe));
        UINT n = p_GetPaletteEntries(h, start, cnt, pe);
        *gle = n ? 0 : GetLastError();
        snprintf(v, vn, "pal_get:%u:%d:%u:%u:%u:%u:%08X", pi, h == (HPALETTE)BOGUS_HANDLE, total, start, cnt, n,
                 fnv(pe, (n < 1100 ? n : 1100) * sizeof(PALETTEENTRY)));
    } else if (sub == 2) {
        UINT start = (c >> 2) % 20, cnt = (c >> 7) % 40;
        gp_pal_entries(pe, cnt, b);
        UINT n = p_SetPaletteEntries(h, start, cnt, pe);
        *gle = n ? 0 : GetLastError();
        snprintf(v, vn, "pal_set:%u:%d:%u:%u:%u", pi, h == (HPALETTE)BOGUS_HANDLE, start, cnt, n);
    } else if (sub == 3 || sub == 4) {
        COLORREF cr = sub == 3 ? RGB(c & 0xFF, (c >> 4) & 0xFF, (c >> 8) & 0xFF) : 0x01000000u | (c % 16);
        UINT idx = p_GetNearestPaletteIndex(h, cr);
        *gle = idx == CLR_INVALID ? GetLastError() : 0;
        snprintf(v, vn, "pal_near:%u:%d:%08lX:%ld", pi, h == (HPALETTE)BOGUS_HANDLE, (unsigned long)cr,
                 idx == CLR_INVALID ? -1L : (long)idx);
    } else {
        UINT n = kN[(c >> 1) % 6] + (c % 2);
        BOOL r = p_ResizePalette(h, n);
        *gle = r ? 0 : GetLastError();
        snprintf(v, vn, "pal_resize:%u:%d:%u:%d:%u", pi, h == (HPALETTE)BOGUS_HANDLE, n, r != 0,
                 p_GetPaletteEntries(h, 0, 0, NULL));
    }
}

static uint32_t gp_rgn_hash(HRGN r, DWORD *nrect)
{
    static BYTE rd[16384];
    DWORD need = p_GetRegionData(r, 0, NULL);
    *nrect = 0;
    if (!need || need > sizeof(rd)) return 0;
    if (!p_GetRegionData(r, need, (RGNDATA *)rd)) return 0;
    RGNDATA *d = (RGNDATA *)rd;
    *nrect = d->rdh.nCount;
    return fnv(d->Buffer, d->rdh.nCount * sizeof(RECT));
}

static uint32_t gp_pixels(void)
{
    p_GdiFlush();
    return S5.bmp_curvy ? 0 : fnv(S5.bits, GP_W * GP_W * 4);
}

/* Pixels drawn with the wide (round-capped) pen or through a curved clip region are not exact. */
static void gp_drew(int pen)
{
    if ((pen && S5.pen_w3) || S5.clip_curvy) S5.bmp_curvy = 1;
}

static void gp_path_op(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn, DWORD *gle)
{
    HDC dc = S5.dc;
    int x = (int)(a % 72) - 4, y = (int)(b % 72) - 4;
    BOOL r = FALSE;
    SetLastError(GLE_SENTINEL);
    switch (op) {
    case 0:
        r = p_BeginPath(dc);
        if (r) { S5.p_open = 1; S5.p_curve = 0; S5.p_approx = 0; }
        snprintf(v, vn, "begin:%d", r != 0);
        break;
    case 1:
        r = p_MoveToEx(dc, x, y, NULL);
        if (r) S5.cp_inexact = 0;
        snprintf(v, vn, "moveto:%d:%d:%d", x, y, r != 0);
        break;
    case 2:
    case 3:
        r = p_LineTo(dc, x, y);
        if (r && S5.cp_inexact) { if (S5.p_open) S5.p_curve = S5.p_approx = 1; else S5.bmp_curvy = 1; }
        if (r) S5.cp_inexact = 0;
        if (r && !S5.p_open) gp_drew(1);
        snprintf(v, vn, "lineto:%d:%d:%d:%d:%08X", x, y, S5.p_open, r != 0, gp_pixels());
        break;
    case 4: {
        int x2 = (int)(c % 64), y2 = (int)((c >> 6) % 64);
        r = p_Rectangle(dc, x < x2 ? x : x2, y < y2 ? y : y2, x < x2 ? x2 : x, y < y2 ? y2 : y);
        if (r && !S5.p_open) gp_drew(1);
        snprintf(v, vn, "rect:%d:%d:%d:%d:%d:%08X", x, y, x2, y2, r != 0, gp_pixels());
        break;
    }
    case 5: {
        POINT pt[6];
        DWORD n = (c % 4 == 3) ? 4 : 3 * (1 + c % 2);
        for (DWORD i = 0; i < 6; i++) { pt[i].x = (LONG)((c * (i + 3) + a) % 64); pt[i].y = (LONG)((b * (i + 5) + c) % 64); }
        r = p_PolyBezierTo(dc, pt, n);
        if (r) { if (S5.p_open) { S5.p_curve = 1; if (S5.cp_inexact) S5.p_approx = 1; } else S5.bmp_curvy = 1; }
        if (r) S5.cp_inexact = 0;
        snprintf(v, vn, "bezierto:%lu:%d:%d", (unsigned long)n, S5.p_open, r != 0);
        break;
    }
    case 6:
        r = p_ArcTo(dc, 4, 4, 4 + (int)(c % 50), 4 + (int)((c >> 6) % 50), x, y, (int)(c % 64), 63 - y);
        if (r) { if (S5.p_open) { S5.p_curve = 1; S5.p_approx = 1; } else S5.bmp_curvy = 1; S5.cp_inexact = 1; }
        snprintf(v, vn, "arcto:%d:%d", S5.p_open, r != 0);
        break;
    case 7:
        r = p_CloseFigure(dc);
        snprintf(v, vn, "closefig:%d:%d", S5.p_open, r != 0);
        break;
    case 8:
    case 9:
        r = p_EndPath(dc);
        if (r) S5.p_open = 0;
        snprintf(v, vn, "end:%d", r != 0);
        break;
    case 10:
        r = p_FlattenPath(dc);
        if (r && S5.p_curve) S5.p_approx = 1;
        snprintf(v, vn, "flatten:%d:%d", S5.p_curve, r != 0);
        break;
    case 11:
        r = p_WidenPath(dc);
        if (r) { S5.p_approx = 1; S5.p_curve = 1; }
        snprintf(v, vn, "widen:%d:%d", S5.pen_w3, r != 0);
        break;
    case 12: {
        POINT pt[512];
        BYTE ty[512];
        int n = p_GetPath(dc, NULL, NULL, 0);
        DWORD g0 = n < 0 ? GetLastError() : 0;
        int cap = c % 4 == 0 && n > 1 ? n - 1 : 512;
        int n2 = n > 0 && n <= 512 ? p_GetPath(dc, pt, ty, cap) : -2;
        r = n >= 0;
        snprintf(v, vn, "getpath:%d:%lu:%d:%d:%08X:%08X", S5.p_approx ? -3 : n, (unsigned long)g0, cap < n ? 1 : 0,
                 S5.p_approx && n2 > 0 ? -3 : n2, n2 > 0 && !S5.p_approx ? fnv(ty, (size_t)n2) : 0u,
                 n2 > 0 && !S5.p_approx ? fnv(pt, (size_t)n2 * sizeof(POINT)) : 0u);
        break;
    }
    case 13: {
        HRGN rg = p_PathToRegion(dc);
        DWORD nr = 0;
        uint32_t h = rg && !S5.p_curve ? gp_rgn_hash(rg, &nr) : 0;
        r = rg != NULL;
        if (rg) { p_DeleteObject(rg); S5.p_open = 0; }
        snprintf(v, vn, "path2rgn:%d:%d:%lu:%08X", r != 0, S5.p_curve, (unsigned long)nr, h);
        break;
    }
    case 14: {
        static const int kMode[6] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY, 0 };
        int mode = kMode[c % 6];
        RECT rc;
        r = p_SelectClipPath(dc, mode);
        if (r && S5.p_curve) S5.clip_curvy = 1;
        int t = p_GetClipBox(dc, &rc);
        snprintf(v, vn, "clippath:%d:%d:%d:%d,%ld,%ld,%ld,%ld", mode, r != 0, S5.clip_curvy ? -1 : t,
                 S5.clip_curvy, S5.clip_curvy ? 0L : (long)rc.left, S5.clip_curvy ? 0L : (long)rc.top,
                 S5.clip_curvy ? 0L : (long)rc.right, S5.clip_curvy ? 0L : (long)rc.bottom);
        break;
    }
    case 15:
    case 16:
    case 17: {
        static const char *const kN[3] = { "stroke", "fill", "strokefill" };
        if (op == 15) r = p_StrokePath(dc);
        else if (op == 16) r = p_FillPath(dc);
        else r = p_StrokeAndFillPath(dc);
        if (r) { if (S5.p_curve) S5.bmp_curvy = 1; gp_drew(op != 16); }
        if (r) S5.p_open = 0;
        snprintf(v, vn, "%s:%d:%08X", kN[op - 15], r != 0, gp_pixels());
        break;
    }
    case 18:
        r = p_AbortPath(dc);
        if (r) { S5.p_open = 0; S5.p_curve = 0; S5.p_approx = 0; }
        snprintf(v, vn, "abort:%d", r != 0);
        break;
    default: {
        /* Reset: clip off, white bitmap, pen/fill mode change. */
        uint32_t sub = c % 3;
        if (sub == 0) {
            int t = p_SelectClipRgn(dc, NULL);
            r = p_PatBlt(dc, 0, 0, GP_W, GP_W, WHITENESS);
            S5.clip_curvy = 0;
            S5.bmp_curvy = 0;
            snprintf(v, vn, "reset:%d:%d:%08X", t, r != 0, gp_pixels());
        } else if (sub == 1) {
            S5.pen_w3 = (int)((c >> 2) & 1);
            r = p_SelectObject(dc, S5.pen[S5.pen_w3]) != NULL;
            snprintf(v, vn, "pen:%d:%d", S5.pen_w3, r != 0);
        } else {
            int prev = p_SetPolyFillMode(dc, (c >> 2) % 3 == 2 ? 7 : (int)((c >> 2) % 2) + 1);
            r = prev != 0;
            snprintf(v, vn, "fillmode:%u:%d", (c >> 2) % 3, prev);
        }
        break;
    }
    }
    *gle = r ? 0 : GetLastError();
}

static void fuzz_gdi_path(void)
{
    const uint64_t seed = 0x4744495041544858ULL;
    HMODULE g = LoadLibraryA("gdi32.dll");
    LOAD(g, CreateCompatibleDC); LOAD(g, CreateDIBSection); LOAD(g, SelectObject); LOAD(g, DeleteObject); LOAD(g, DeleteDC);
    LOAD(g, BeginPath); LOAD(g, EndPath); LOAD(g, AbortPath); LOAD(g, CloseFigure); LOAD(g, FlattenPath); LOAD(g, WidenPath);
    LOAD(g, StrokePath); LOAD(g, FillPath); LOAD(g, StrokeAndFillPath); LOAD(g, SelectClipPath); LOAD(g, PathToRegion);
    LOAD(g, GetPath); LOAD(g, MoveToEx); LOAD(g, LineTo); LOAD(g, PolyBezierTo); LOAD(g, ArcTo); LOAD(g, Rectangle);
    LOAD(g, CreatePen); LOAD(g, CreateSolidBrush); LOAD(g, GdiFlush); LOAD(g, PatBlt); LOAD(g, SelectClipRgn);
    LOAD(g, GetClipBox); LOAD(g, SetPolyFillMode); LOAD(g, GetRegionData); LOAD(g, CreatePalette);
    LOAD(g, GetPaletteEntries); LOAD(g, SetPaletteEntries); LOAD(g, GetNearestPaletteIndex); LOAD(g, ResizePalette);
    int ok = p_CreateCompatibleDC && p_CreateDIBSection && p_SelectObject && p_DeleteObject && p_DeleteDC && p_BeginPath &&
             p_EndPath && p_AbortPath && p_CloseFigure && p_FlattenPath && p_WidenPath && p_StrokePath && p_FillPath &&
             p_StrokeAndFillPath && p_SelectClipPath && p_PathToRegion && p_GetPath && p_MoveToEx && p_LineTo &&
             p_PolyBezierTo && p_ArcTo && p_Rectangle && p_CreatePen && p_CreateSolidBrush && p_GdiFlush && p_PatBlt &&
             p_SelectClipRgn && p_GetClipBox && p_SetPolyFillMode && p_GetRegionData && p_CreatePalette &&
             p_GetPaletteEntries && p_SetPaletteEntries && p_GetNearestPaletteIndex && p_ResizePalette;
    memset(&S5, 0, sizeof(S5));
    if (ok) {
        BITMAPINFO bi;
        void *bits = NULL;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = GP_W; bi.bmiHeader.biHeight = -GP_W;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
        S5.dc = p_CreateCompatibleDC(NULL);
        S5.bmp = S5.dc ? p_CreateDIBSection(S5.dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0) : NULL;
        S5.bits = (DWORD *)bits;
        if (S5.bmp) {
            S5.oldbmp = (HBITMAP)p_SelectObject(S5.dc, S5.bmp);
            S5.pen[0] = p_CreatePen(PS_SOLID, 1, RGB(200, 10, 30));
            S5.pen[1] = p_CreatePen(PS_SOLID, 3, RGB(10, 120, 200));
            S5.br = p_CreateSolidBrush(RGB(40, 200, 90));
            S5.oldpen = (HPEN)p_SelectObject(S5.dc, S5.pen[0]);
            S5.oldbr = (HBRUSH)p_SelectObject(S5.dc, S5.br);
            p_PatBlt(S5.dc, 0, 0, GP_W, GP_W, WHITENESS);
        }
    }

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.gdi_path.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(23), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok || !S5.bits || !S5.pen[0] || !S5.pen[1] || !S5.br) { emit(k, ok ? "nodib" : "noapi", "0", "-"); continue; }
        DWORD gle = 0;
        if (op < 20) gp_path_op(op, a, b, c, v, sizeof(v), &gle);
        else gp_palette(a, b, c, v, sizeof(v), &gle);
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    if (S5.dc) {
        p_AbortPath(S5.dc);
        if (S5.oldbr) p_SelectObject(S5.dc, S5.oldbr);
        if (S5.oldpen) p_SelectObject(S5.dc, S5.oldpen);
        if (S5.oldbmp) p_SelectObject(S5.dc, S5.oldbmp);
        p_DeleteDC(S5.dc);
    }
    for (int i = 0; ok && i < 2; i++) {
        if (S5.pen[i]) p_DeleteObject(S5.pen[i]);
        if (S5.pal[i]) p_DeleteObject(S5.pal[i]);
    }
    if (S5.br) p_DeleteObject(S5.br);
    if (S5.bmp) p_DeleteObject(S5.bmp);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep69_oracle: 5 stateful DWrite/Variant/CMS/Menu/GdiPath fuzzers x 200 steps = 1000 transitions\n");
    fuzz_dwrite_ana();
    fuzz_ole_var_conv();
    fuzz_cms_pkcs7();
    fuzz_user_menu();
    fuzz_gdi_path();
    fflush(stdout);
    return 0;
}
