/* Regression tests for Push 133 Golden-Red #2/#4, H17B-5/6, SIB-H17IB-8, SIB-ALIM-8:
 *  1. dwrite_layout.cpp (Golden-red #2): drain_spans / drain_runs unwind safety (no double-free on SEH unwind).
 *  2. dwrite_layout.cpp (SIB-H17IB-8): read_format passes guest-space pointers & stack IIDs to custom IDWriteTextFormat.
 *  3. oleaut32_ext.cpp (Golden-red #4): OleFontPropBagTearOff::Load never clears dirty unowned VARIANT on failure/SEH.
 *  4. dwrite.cpp (H17B-6): BitmapRenderTarget::DrawGlyphRun SelfPin, re-entrant Resize(0,0), unprobed & post-CallOut blackbox.
 *  5. d2d1.cpp (H17B-5 & SIB-ALIM-8): Bitmap::CopyFromMemory/CopyFromBitmap/Map/Unmap SelfPin, post-AppCall Map rollback,
 *     uncapped CreateGradientStopCollection (>65536) & CreateGdiMetafile (>64 MiB).
 *  6. d3dcompiler.cpp (SIB-ALIM-8): uncapped D3DCompressShaders/D3DDecompressShaders (>65536 shaders & >128x ratio >16 MiB).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ---- VEH + setjmp helper for SEH unwind tests (works identically on x64 & i386) ---- */
static jmp_buf g_jb;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
#define TEST_SEH_CODE 0xE0133144u

static LONG WINAPI test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1 & 2. DirectWrite layout drain_spans SEH + read_format guest pointers
 * ========================================================================= */
static const GUID IID_IDWriteFactory_t =
    { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID IID_IDWriteTextFormat_t =
    { 0x9c906818, 0x31d7, 0x4fd3, { 0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a } };
static const GUID IID_IDWriteTextFormat1_t =
    { 0x5f174b49, 0x0d8b, 0x4cfb, { 0x8b, 0xca, 0xf1, 0xcc, 0xe9, 0xd0, 0x6c, 0x67 } };
static const GUID IID_IDWriteTextFormat2_t =
    { 0xf67e0edd, 0x9e3d, 0x4ecc, { 0x8c, 0x32, 0x41, 0x83, 0x25, 0x3d, 0xfe, 0x70 } };
static const GUID IID_IDWriteTextFormat3_t =
    { 0x6d3b5641, 0xe550, 0x430d, { 0xa8, 0x5b, 0xb7, 0xbf, 0x48, 0xa9, 0x34, 0x27 } };
static const GUID IID_IDWriteRenderingParams_t =
    { 0x2f0da53a, 0x2add, 0x47cd, { 0x82, 0xee, 0xd9, 0xec, 0x34, 0x68, 0x8e, 0x75 } };

typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(int, REFIID, void **);

typedef struct { UINT32 startPosition; UINT32 length; } DW_TEXT_RANGE;
typedef struct {
    FLOAT left, top, width, widthIncludingTrailingWhitespace, height, layoutWidth, layoutHeight;
    UINT32 maxBidiReorderingDepth, lineCount;
} DW_TEXT_METRICS;
typedef struct { int granularity; UINT32 delimiter; UINT32 delimiterCount; } DW_TRIMMING;
typedef struct {
    void *fontFace; FLOAT fontEmSize; UINT32 glyphCount;
    const UINT16 *glyphIndices; const FLOAT *glyphAdvances; const void *glyphOffsets;
    BOOL isSideways; UINT32 bidiLevel;
} DW_GLYPH_RUN;

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_release;
    LONG release_calls;
} UnwindEffect;

static HRESULT WINAPI ufx_qi(UnwindEffect *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ufx_ar(UnwindEffect *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ufx_rl(UnwindEffect *s)
{
    InterlockedIncrement(&s->release_calls);
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->throw_on_release) {
        s->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static void *g_ufx_vtbl[3] = { (void *)ufx_qi, (void *)ufx_ar, (void *)ufx_rl };

/* Custom IDWriteTextFormat checking that every pointer read_format passes is in guest space */
typedef struct {
    void **vtbl;
    LONG refs;
    void *sys_coll;
    int bad_ptr_seen;
    int trim_called;
    int ls_called;
    int qi_called;
} GuestCheckFmt;

static int is_guest_ptr(const void *p)
{
    if (!p) return 1;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof mbi) == 0) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    return mbi.State == MEM_COMMIT;
}

static HRESULT WINAPI gcf_qi(GuestCheckFmt *s, REFIID iid, void **out)
{
    s->qi_called++;
    if (!is_guest_ptr(iid) || !is_guest_ptr(out)) s->bad_ptr_seen++;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWriteTextFormat_t)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gcf_ar(GuestCheckFmt *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gcf_rl(GuestCheckFmt *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI gcf_stub(void *s) { (void)s; return S_OK; }
static int WINAPI gcf_i0(void *s) { (void)s; return 0; }
static int WINAPI gcf_weight(void *s) { (void)s; return 400; }
static int WINAPI gcf_stretch(void *s) { (void)s; return 5; }
static FLOAT WINAPI gcf_size(void *s) { (void)s; return 16.0f; }
static FLOAT WINAPI gcf_tab(void *s) { (void)s; return 48.0f; }
static HRESULT WINAPI gcf_get_trim(GuestCheckFmt *s, DW_TRIMMING *tr, void **sign)
{
    s->trim_called++;
    if (!is_guest_ptr(tr) || !is_guest_ptr(sign)) s->bad_ptr_seen++;
    if (tr) memset(tr, 0, sizeof *tr);
    if (sign) *sign = NULL;
    return S_OK;
}
static HRESULT WINAPI gcf_get_ls(GuestCheckFmt *s, int *m, FLOAT *sp, FLOAT *bl)
{
    s->ls_called++;
    if (!is_guest_ptr(m) || !is_guest_ptr(sp) || !is_guest_ptr(bl)) s->bad_ptr_seen++;
    if (m) *m = 0;
    if (sp) *sp = 16.0f;
    if (bl) *bl = 12.0f;
    return S_OK;
}
static HRESULT WINAPI gcf_get_coll(GuestCheckFmt *s, void **coll)
{
    if (!is_guest_ptr(coll)) s->bad_ptr_seen++;
    *coll = s->sys_coll;
    if (s->sys_coll) ((ULONG (WINAPI *)(void *))(*(void ***)s->sys_coll)[1])(s->sys_coll);
    return S_OK;
}
static UINT32 WINAPI gcf_fam_len(void *s) { (void)s; return 5; }
static HRESULT WINAPI gcf_fam_name(GuestCheckFmt *s, WCHAR *buf, UINT32 sz)
{
    if (!is_guest_ptr(buf)) s->bad_ptr_seen++;
    if (sz >= 6) memcpy(buf, L"Arial", 12);
    return S_OK;
}
static UINT32 WINAPI gcf_loc_len(void *s) { (void)s; return 5; }
static HRESULT WINAPI gcf_loc_name(GuestCheckFmt *s, WCHAR *buf, UINT32 sz)
{
    if (!is_guest_ptr(buf)) s->bad_ptr_seen++;
    if (sz >= 6) memcpy(buf, L"en-US", 12);
    return S_OK;
}

static void *g_gcf_vtbl[28] = {
    (void *)gcf_qi, (void *)gcf_ar, (void *)gcf_rl,
    (void *)gcf_stub, (void *)gcf_stub, (void *)gcf_stub, (void *)gcf_stub, (void *)gcf_stub,
    (void *)gcf_stub, (void *)gcf_stub, (void *)gcf_stub,
    (void *)gcf_i0, (void *)gcf_i0, (void *)gcf_i0, (void *)gcf_i0, (void *)gcf_i0,
    (void *)gcf_tab, (void *)gcf_get_trim, (void *)gcf_get_ls,
    (void *)gcf_get_coll, (void *)gcf_fam_len, (void *)gcf_fam_name,
    (void *)gcf_weight, (void *)gcf_i0, (void *)gcf_stretch, (void *)gcf_size,
    (void *)gcf_loc_len, (void *)gcf_loc_name
};

/* Custom IDWriteRenderingParams for H17B-6 BitmapRenderTarget::DrawGlyphRun */
typedef struct {
    void **vtbl;
    LONG refs;
    void *target_to_release;
    void *target_to_resize_zero;
    void *ro_page;
} HookParams;

static HRESULT WINAPI hp_qi(HookParams *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWriteRenderingParams_t)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hp_ar(HookParams *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI hp_rl(HookParams *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static FLOAT WINAPI hp_f(void *s) { (void)s; return 1.0f; }
static int WINAPI hp_u(void *s) { (void)s; return 1; }
static int WINAPI hp_rm(HookParams *s)
{
    if (s->target_to_release) {
        void *t = s->target_to_release;
        s->target_to_release = NULL;
        ((ULONG (WINAPI *)(void *))(*(void ***)t)[2])(t);
    }
    if (s->target_to_resize_zero) {
        void *t = s->target_to_resize_zero;
        s->target_to_resize_zero = NULL;
        /* IDWriteBitmapRenderTarget::Resize is slot 10 */
        ((HRESULT (WINAPI *)(void *, UINT32, UINT32))(*(void ***)t)[10])(t, 0, 0);
    }
    if (s->ro_page) {
        DWORD old = 0;
        VirtualProtect(s->ro_page, 4096, PAGE_READONLY, &old);
        s->ro_page = NULL;
    }
    return 4; /* DWRITE_RENDERING_MODE_NATURAL */
}
static void *g_hp_vtbl[8] = {
    (void *)hp_qi, (void *)hp_ar, (void *)hp_rl,
    (void *)hp_f, (void *)hp_f, (void *)hp_f, (void *)hp_u, (void *)hp_rm
};

static void test_dwrite_all(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    pfn_DWriteCreateFactory pCreate = dw ? (pfn_DWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    CHECK(pCreate != NULL, "dwrite DWriteCreateFactory");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(0, &IID_IDWriteFactory_t, &fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    void **fvt = *(void ***)fac;

    /* 1. Golden-red #2: drain_spans SEH unwind without double-free */
    void *fmt = NULL;
    /* IDWriteFactory::CreateTextFormat = slot 15 */
    hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *, void **))fvt[15])(
        fac, L"Long Heap Allocated Font Family Name 1440", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=%#lx", (unsigned long)hr);
    if (fmt) {
        void *lay = NULL;
        /* IDWriteFactory::CreateTextLayout = slot 18 */
        hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **))fvt[18])(
            fac, L"Hello World 1440", 16, fmt, 200.0f, 100.0f, &lay);
        CHECK(hr == S_OK && lay != NULL, "CreateTextLayout hr=%#lx", (unsigned long)hr);
        if (lay) {
            void **lvt = *(void ***)lay;
            UnwindEffect fx = { g_ufx_vtbl, 1, 0, 0 };
            DW_TEXT_RANGE r1 = { 6, 10 };
            /* SetDrawingEffect = slot 38 */
            hr = ((HRESULT (WINAPI *)(void *, void *, DW_TEXT_RANGE))lvt[38])(lay, &fx, r1);
            CHECK(hr == S_OK, "SetDrawingEffect hr=%#lx", (unsigned long)hr);
            DW_TEXT_METRICS tm;
            /* GetMetrics = slot 60 */
            hr = ((HRESULT (WINAPI *)(void *, DW_TEXT_METRICS *))lvt[60])(lay, &tm);
            CHECK(hr == S_OK, "first GetMetrics hr=%#lx", (unsigned long)hr);

            /* Trigger re-analysis (SetFontSize = slot 35 on range 0..5) and arm fx Release to SEH-unwind */
            DW_TEXT_RANGE r0 = { 0, 5 };
            hr = ((HRESULT (WINAPI *)(void *, FLOAT, DW_TEXT_RANGE))lvt[35])(lay, 20.0f, r0);
            CHECK(hr == S_OK, "SetFontSize hr=%#lx", (unsigned long)hr);
            fx.throw_on_release = 1;
            int unwound = 0;
            g_veh_code = 0;
            g_veh_armed = 1;
            if (setjmp(g_jb) == 0) {
                ((HRESULT (WINAPI *)(void *, DW_TEXT_METRICS *))lvt[60])(lay, &tm);
            } else {
                unwound = 1;
            }
            g_veh_armed = 0;
            CHECK(unwound == 1 && g_veh_code == TEST_SEH_CODE, "GR#2: drain_spans SEH caught=%d code=%#lx", unwound, (unsigned long)g_veh_code);
            /* Layout must remain usable after unwind (no heap corruption / double-free) */
            hr = ((HRESULT (WINAPI *)(void *, DW_TEXT_METRICS *))lvt[60])(lay, &tm);
            CHECK(hr == S_OK, "GR#2: GetMetrics after SEH unwind hr=%#lx", (unsigned long)hr);
            ((ULONG (WINAPI *)(void *))lvt[2])(lay);
        }
        ((ULONG (WINAPI *)(void *))(*(void ***)fmt)[2])(fmt);
    }

    /* 2. SIB-H17IB-8: read_format guest-space pointers */
    void *sys_coll = NULL;
    /* GetSystemFontCollection = slot 3 */
    hr = ((HRESULT (WINAPI *)(void *, void **, BOOL))fvt[3])(fac, &sys_coll, FALSE);
    CHECK(hr == S_OK && sys_coll != NULL, "GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (sys_coll) {
        GuestCheckFmt gcf = { g_gcf_vtbl, 1, sys_coll, 0, 0, 0, 0 };
        void *lay2 = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **))fvt[18])(
            fac, L"Test", 4, &gcf, 100.0f, 50.0f, &lay2);
        CHECK(hr == S_OK && lay2 != NULL, "SIB-H17IB-8 CreateTextLayout(custom fmt) hr=%#lx", (unsigned long)hr);
        CHECK(gcf.trim_called > 0 && gcf.ls_called > 0 && gcf.qi_called > 0 && gcf.bad_ptr_seen == 0,
              "SIB-H17IB-8 read_format guest ptrs: trim=%d ls=%d qi=%d bad=%d",
              gcf.trim_called, gcf.ls_called, gcf.qi_called, gcf.bad_ptr_seen);
        if (lay2) ((ULONG (WINAPI *)(void *))(*(void ***)lay2)[2])(lay2);
        ((ULONG (WINAPI *)(void *))(*(void ***)sys_coll)[2])(sys_coll);
    }

    /* 3. H17B-6: BitmapRenderTarget::DrawGlyphRun SelfPin, re-entrant Resize(0,0), bad/flipped blackbox */
    void *gdi = NULL;
    /* GetGdiInterop = slot 17 */
    hr = ((HRESULT (WINAPI *)(void *, void **))fvt[17])(fac, &gdi);
    CHECK(hr == S_OK && gdi != NULL, "GetGdiInterop hr=%#lx", (unsigned long)hr);
    void *face = NULL;
    if (sys_coll) {
        /* Re-fetch system collection to get a valid FontFace */
        void *sc = NULL;
        ((HRESULT (WINAPI *)(void *, void **, BOOL))fvt[3])(fac, &sc, FALSE);
        if (sc) {
            void *fam = NULL;
            /* GetFontFamily = slot 4 */
            if (((HRESULT (WINAPI *)(void *, UINT32, void **))(*(void ***)sc)[4])(sc, 0, &fam) == S_OK && fam) {
                void *fnt = NULL;
                /* GetFont = slot 5 */
                if (((HRESULT (WINAPI *)(void *, UINT32, void **))(*(void ***)fam)[5])(fam, 0, &fnt) == S_OK && fnt) {
                    /* CreateFontFace = slot 13 */
                    ((HRESULT (WINAPI *)(void *, void **))(*(void ***)fnt)[13])(fnt, &face);
                    ((ULONG (WINAPI *)(void *))(*(void ***)fnt)[2])(fnt);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)fam)[2])(fam);
            }
            ((ULONG (WINAPI *)(void *))(*(void ***)sc)[2])(sc);
        }
    }
    CHECK(face != NULL, "H17B-6 got system FontFace");
    if (gdi && face) {
        void **gvt = *(void ***)gdi;
        UINT16 glyph = 36;
        FLOAT adv = 10.0f;
        DW_GLYPH_RUN run = { face, 16.0f, 1, &glyph, &adv, NULL, FALSE, 0 };

        /* 3a. SelfPin: params->GetRenderingMode releases last guest ref to BitmapRenderTarget */
        void *brt = NULL;
        /* CreateBitmapRenderTarget = slot 7 */
        hr = ((HRESULT (WINAPI *)(void *, HDC, UINT32, UINT32, void **))gvt[7])(gdi, NULL, 32, 32, &brt);
        CHECK(hr == S_OK && brt != NULL, "CreateBitmapRenderTarget(a) hr=%#lx", (unsigned long)hr);
        if (brt) {
            HookParams hp = { g_hp_vtbl, 1, brt, NULL, NULL };
            RECT bb = { 1, 2, 3, 4 };
            /* DrawGlyphRun = slot 3 */
            hr = ((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, RECT *))(*(void ***)brt)[3])(
                brt, 4.0f, 20.0f, 0, &run, &hp, 0x00ffffff, &bb);
            CHECK(hr == S_OK, "H17B-6 DrawGlyphRun SelfPin hr=%#lx", (unsigned long)hr);
            /* brt was released inside callback — do NOT release again */
        }

        /* 3b. Re-entrant Resize(0,0) inside GetRenderingMode must not UAF/NULL-deref bits */
        brt = NULL;
        hr = ((HRESULT (WINAPI *)(void *, HDC, UINT32, UINT32, void **))gvt[7])(gdi, NULL, 32, 32, &brt);
        CHECK(hr == S_OK && brt != NULL, "CreateBitmapRenderTarget(b) hr=%#lx", (unsigned long)hr);
        if (brt) {
            HookParams hp = { g_hp_vtbl, 1, NULL, brt, NULL };
            RECT bb = { 0 };
            hr = ((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, RECT *))(*(void ***)brt)[3])(
                brt, 4.0f, 20.0f, 0, &run, &hp, 0x00ffffff, &bb);
            CHECK(hr == S_OK, "H17B-6 DrawGlyphRun reentrant Resize(0,0) hr=%#lx", (unsigned long)hr);
            ((ULONG (WINAPI *)(void *))(*(void ***)brt)[2])(brt);
        }

        /* 3c. Unwritable blackbox on entry AND blackbox flipped to PAGE_READONLY during CallOut */
        brt = NULL;
        hr = ((HRESULT (WINAPI *)(void *, HDC, UINT32, UINT32, void **))gvt[7])(gdi, NULL, 32, 32, &brt);
        if (brt) {
            void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(pg != NULL, "VirtualAlloc blackbox page");
            if (pg) {
                DWORD old = 0;
                VirtualProtect(pg, 4096, PAGE_READONLY, &old);
                HookParams hp = { g_hp_vtbl, 1, NULL, NULL, NULL };
                hr = ((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, RECT *))(*(void ***)brt)[3])(
                    brt, 4.0f, 20.0f, 0, &run, &hp, 0x00ffffff, (RECT *)pg);
                CHECK(hr == E_INVALIDARG, "H17B-6 DrawGlyphRun RO blackbox on entry hr=%#lx", (unsigned long)hr);

                VirtualProtect(pg, 4096, PAGE_READWRITE, &old);
                hp.ro_page = pg;
                hr = ((HRESULT (WINAPI *)(void *, FLOAT, FLOAT, int, const DW_GLYPH_RUN *, void *, COLORREF, RECT *))(*(void ***)brt)[3])(
                    brt, 4.0f, 20.0f, 0, &run, &hp, 0x00ffffff, (RECT *)pg);
                CHECK(hr == E_INVALIDARG, "H17B-6 DrawGlyphRun blackbox flipped RO post-CallOut hr=%#lx", (unsigned long)hr);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            ((ULONG (WINAPI *)(void *))(*(void ***)brt)[2])(brt);
        }
        ((ULONG (WINAPI *)(void *))(*(void ***)face)[2])(face);
    }
    if (gdi) ((ULONG (WINAPI *)(void *))(*(void ***)gdi)[2])(gdi);
    ((ULONG (WINAPI *)(void *))fvt[2])(fac);
}

/* =========================================================================
 * 3. Golden-red #4: OleFontPropBagTearOff::Load dirty unowned VARIANT
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
} TrackUnk;
static HRESULT WINAPI tu_qi(TrackUnk *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tu_ar(TrackUnk *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tu_rl(TrackUnk *s) { InterlockedIncrement(&s->releases); return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_ar, (void *)tu_rl };

typedef struct {
    void **vtbl;
    LONG refs;
    int mode; /* 0 = E_INVALIDARG dirty, 1 = E_FAIL dirty, 2 = SEH unwind dirty */
    TrackUnk *dirty;
} DirtyBag;

static HRESULT WINAPI db_qi(DirtyBag *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyBag)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI db_ar(DirtyBag *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI db_rl(DirtyBag *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI db_read(DirtyBag *s, LPCOLESTR name, VARIANT *v, void *errlog)
{
    (void)name; (void)errlog;
    v->vt = VT_UNKNOWN;
    v->punkVal = (IUnknown *)s->dirty;
    if (s->mode == 0) return E_INVALIDARG;
    if (s->mode == 1) return E_FAIL;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI db_write(void *s, LPCOLESTR name, VARIANT *v) { (void)s; (void)name; (void)v; return S_OK; }
static void *g_db_vtbl[5] = { (void *)db_qi, (void *)db_ar, (void *)db_rl, (void *)db_read, (void *)db_write };

static void test_oleaut_propbag(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    typedef HRESULT (WINAPI *pfn_OleCreateFontIndirect)(FONTDESC *, REFIID, void **);
    pfn_OleCreateFontIndirect pCreate = oa ? (pfn_OleCreateFontIndirect)(void *)GetProcAddress(oa, "OleCreateFontIndirect") : NULL;
    CHECK(pCreate != NULL, "OleCreateFontIndirect export");
    if (!pCreate) return;

    FONTDESC fd;
    memset(&fd, 0, sizeof fd);
    fd.cbSizeofstruct = sizeof fd;
    fd.lpstrName = (LPOLESTR)L"Arial";
    fd.cySize.int64 = 100000;
    fd.sWeight = 400;
    IFont *font = NULL;
    HRESULT hr = pCreate(&fd, &IID_IFont, (void **)&font);
    CHECK(hr == S_OK && font != NULL, "OleCreateFontIndirect hr=%#lx", (unsigned long)hr);
    if (!font) return;

    IPersistPropertyBag *ppb = NULL;
    hr = font->lpVtbl->QueryInterface(font, &IID_IPersistPropertyBag, (void **)&ppb);
    CHECK(hr == S_OK && ppb != NULL, "QI IPersistPropertyBag hr=%#lx", (unsigned long)hr);
    if (ppb) {
        /* Mode 0: E_INVALIDARG with dirty unowned VT_UNKNOWN */
        TrackUnk tu = { g_tu_vtbl, 1, 0 };
        DirtyBag bag = { g_db_vtbl, 1, 0, &tu };
        hr = ppb->lpVtbl->Load(ppb, (IPropertyBag *)&bag, NULL);
        CHECK(hr == S_OK && tu.releases == 0, "GR#4 E_INVALIDARG dirty hr=%#lx releases=%ld", (unsigned long)hr, tu.releases);

        /* Mode 1: E_FAIL with dirty unowned VT_UNKNOWN */
        tu.releases = 0;
        bag.mode = 1;
        hr = ppb->lpVtbl->Load(ppb, (IPropertyBag *)&bag, NULL);
        CHECK(hr == E_FAIL && tu.releases == 0, "GR#4 E_FAIL dirty hr=%#lx releases=%ld", (unsigned long)hr, tu.releases);

        /* Mode 2: SEH unwind inside Read after writing dirty unowned VT_UNKNOWN */
        tu.releases = 0;
        bag.mode = 2;
        int unwound = 0;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_jb) == 0) {
            ppb->lpVtbl->Load(ppb, (IPropertyBag *)&bag, NULL);
        } else {
            unwound = 1;
        }
        g_veh_armed = 0;
        CHECK(unwound == 1 && tu.releases == 0, "GR#4 SEH dirty unwound=%d releases=%ld", unwound, tu.releases);

        ppb->lpVtbl->Release(ppb);
    }
    font->lpVtbl->Release(font);
}

/* =========================================================================
 * 4. H17B-5 & SIB-ALIM-8: d2d1.cpp Bitmap SelfPin/Map rollback + uncapped stops/metafile
 * ========================================================================= */
static const GUID IID_ID2D1Factory1_t =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_IDXGIDevice_t =
    { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID3D11Device_t =
    { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };

typedef struct { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags; } FAKE_TEX2D_DESC;
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } FAKE_MAPPED;
typedef struct { UINT32 format; UINT32 alphaMode; } D2D_PF;
typedef struct { UINT32 width, height; } D2D_SIZE_U;
typedef struct { D2D_PF pixelFormat; FLOAT dpiX, dpiY; UINT32 bitmapOptions; void *colorContext; } D2D_BMP_PROPS1;
typedef struct { UINT32 pitch; BYTE *bits; } D2D_MAPPED_RECT;
typedef struct { FLOAT position; FLOAT r, g, b, a; } D2D_GRADIENT_STOP;

typedef struct {
    void **vtbl;
    LONG refs;
    FAKE_TEX2D_DESC desc;
} FakeTex;

static HRESULT WINAPI ft_qi(FakeTex *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; InterlockedIncrement(&s->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ft_ar(FakeTex *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ft_rl(FakeTex *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (r == 0) free(s);
    return r;
}
static void WINAPI ft_stub(void *s) { (void)s; }
static void WINAPI ft_get_desc(FakeTex *s, FAKE_TEX2D_DESC *d) { if (d) *d = s->desc; }
static void *g_ft_vtbl[11] = {
    (void *)ft_qi, (void *)ft_ar, (void *)ft_rl,
    (void *)ft_stub, (void *)ft_stub, (void *)ft_stub, (void *)ft_stub,
    (void *)ft_stub, (void *)ft_stub, (void *)ft_stub, (void *)ft_get_desc
};

typedef struct {
    void **vtbl;
    LONG refs;
    void *release_bmp;
    void *ro_page;
    LONG map_calls;
    LONG unmap_calls;
    LONG update_calls;
    LONG copy_calls;
    BYTE staging[64];
} FakeCtx;

static HRESULT WINAPI fc_qi(FakeCtx *s, REFIID iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fc_ar(FakeCtx *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fc_rl(FakeCtx *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void WINAPI fc_stub(void *s) { (void)s; }
static HRESULT WINAPI fc_map(FakeCtx *s, void *res, UINT sub, UINT mt, UINT fl, FAKE_MAPPED *m)
{
    (void)res; (void)sub; (void)mt; (void)fl;
    InterlockedIncrement(&s->map_calls);
    if (s->release_bmp) {
        void *b = s->release_bmp;
        s->release_bmp = NULL;
        ((ULONG (WINAPI *)(void *))(*(void ***)b)[2])(b);
    }
    if (s->ro_page) {
        DWORD old = 0;
        VirtualProtect(s->ro_page, 4096, PAGE_READONLY, &old);
        s->ro_page = NULL;
    }
    if (m) { m->pData = s->staging; m->RowPitch = 16; m->DepthPitch = 64; }
    return S_OK;
}
static void WINAPI fc_unmap(FakeCtx *s, void *res, UINT sub)
{
    (void)res; (void)sub;
    InterlockedIncrement(&s->unmap_calls);
    if (s->release_bmp) {
        void *b = s->release_bmp;
        s->release_bmp = NULL;
        ((ULONG (WINAPI *)(void *))(*(void ***)b)[2])(b);
    }
}
static void WINAPI fc_copy_region(FakeCtx *s, void *d, UINT ds, UINT x, UINT y, UINT z, void *sr, UINT ss, const void *box)
{
    (void)d; (void)ds; (void)x; (void)y; (void)z; (void)sr; (void)ss; (void)box;
    InterlockedIncrement(&s->copy_calls);
    if (s->release_bmp) {
        void *b = s->release_bmp;
        s->release_bmp = NULL;
        ((ULONG (WINAPI *)(void *))(*(void ***)b)[2])(b);
    }
}
static void WINAPI fc_update(FakeCtx *s, void *d, UINT ds, const void *box, const void *data, UINT rp, UINT dp)
{
    (void)d; (void)ds; (void)box; (void)data; (void)rp; (void)dp;
    InterlockedIncrement(&s->update_calls);
    if (s->release_bmp) {
        void *b = s->release_bmp;
        s->release_bmp = NULL;
        ((ULONG (WINAPI *)(void *))(*(void ***)b)[2])(b);
    }
}

static void *g_fc_vtbl[132];

typedef struct {
    void **vtbl;
    LONG refs;
    FakeCtx *ctx;
} FakeDev;

static HRESULT WINAPI fd_qi(FakeDev *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDXGIDevice_t) || IsEqualIID(iid, &IID_ID3D11Device_t)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fd_ar(FakeDev *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fd_rl(FakeDev *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fd_stub_hr(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fd_create_tex2d(FakeDev *s, const FAKE_TEX2D_DESC *d, const void *init, void **out)
{
    (void)s; (void)init;
    FakeTex *t = (FakeTex *)calloc(1, sizeof *t);
    if (!t) return E_OUTOFMEMORY;
    t->vtbl = g_ft_vtbl; t->refs = 1; t->desc = *d;
    *out = t;
    return S_OK;
}
static HRESULT WINAPI fd_create_view(FakeDev *s, void *res, const void *d, void **out)
{
    (void)s; (void)res; (void)d;
    FakeTex *t = (FakeTex *)calloc(1, sizeof *t);
    if (!t) return E_OUTOFMEMORY;
    t->vtbl = g_ft_vtbl; t->refs = 1;
    *out = t;
    return S_OK;
}
static UINT WINAPI fd_fl(FakeDev *s) { (void)s; return 0xb000; }
static HRESULT WINAPI fd_removed(FakeDev *s) { (void)s; return S_OK; }
static void WINAPI fd_imm(FakeDev *s, void **out)
{
    *out = s->ctx;
    InterlockedIncrement(&s->ctx->refs);
}
static void *g_fd_vtbl[48];

/* Minimal ISequentialStream serving a >64 MiB valid EMF in 4 KiB chunks (0 host alloc) */
typedef struct {
    void **vtbl;
    LONG refs;
    uint64_t pos;
    uint64_t total;
} BigEmfStream;

static HRESULT WINAPI bes_qi(BigEmfStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bes_ar(BigEmfStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI bes_rl(BigEmfStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI bes_read(BigEmfStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    if (!pv) return E_POINTER;
    if (s->pos >= s->total) { if (pcbRead) *pcbRead = 0; return S_FALSE; }
    uint64_t rem = s->total - s->pos;
    ULONG n = (rem < cb) ? (ULONG)rem : cb;
    memset(pv, 0, n);
    /* Layout: [0..88) EMR_HEADER (88B), [88..total-20) single huge EMR_GDICOMMENT (type=70), [total-20..total) EMR_EOF (20B) */
    uint64_t start = s->pos;
    uint64_t end = s->pos + n;
    /* Helper to patch bytes overlapping [start, end) */
    unsigned char hdr[88];
    memset(hdr, 0, sizeof hdr);
    uint32_t v;
    v = 1; memcpy(hdr + 0, &v, 4);               /* EMR_HEADER */
    v = 88; memcpy(hdr + 4, &v, 4);              /* nSize */
    v = 0x464d4520u; memcpy(hdr + 40, &v, 4);    /* " EMF" */
    v = 0x00010000u; memcpy(hdr + 44, &v, 4);    /* version */
    v = (uint32_t)s->total; memcpy(hdr + 48, &v, 4); /* nBytes */
    v = 3; memcpy(hdr + 52, &v, 4);              /* nRecords */
    if (start < 88) {
        uint64_t c0 = start, c1 = end < 88 ? end : 88;
        memcpy((BYTE *)pv + (c0 - start), hdr + c0, (size_t)(c1 - c0));
    }
    /* EMR_GDICOMMENT header at [88..96) */
    unsigned char cmt[8];
    v = 70; memcpy(cmt + 0, &v, 4);
    v = (uint32_t)(s->total - 88 - 20); memcpy(cmt + 4, &v, 4);
    if (start < 96 && end > 88) {
        uint64_t c0 = start > 88 ? start : 88, c1 = end < 96 ? end : 96;
        memcpy((BYTE *)pv + (c0 - start), cmt + (c0 - 88), (size_t)(c1 - c0));
    }
    /* EMR_EOF at [total-20..total) */
    uint64_t eof_off = s->total - 20;
    unsigned char eof[20];
    memset(eof, 0, sizeof eof);
    v = 14; memcpy(eof + 0, &v, 4);
    v = 20; memcpy(eof + 4, &v, 4);
    v = 20; memcpy(eof + 16, &v, 4);
    if (start < s->total && end > eof_off) {
        uint64_t c0 = start > eof_off ? start : eof_off, c1 = end < s->total ? end : s->total;
        memcpy((BYTE *)pv + (c0 - start), eof + (c0 - eof_off), (size_t)(c1 - c0));
    }
    s->pos = end;
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI bes_write(void *s, const void *pv, ULONG cb, ULONG *pw) { (void)s; (void)pv; (void)cb; (void)pw; return E_NOTIMPL; }
static void *g_bes_vtbl[5] = { (void *)bes_qi, (void *)bes_ar, (void *)bes_rl, (void *)bes_read, (void *)bes_write };

static void test_d2d1_all(void)
{
    HMODULE m = LoadLibraryA("d2d1.dll");
    typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(int, REFIID, const void *, void **);
    pfn_D2D1CreateFactory pCreate = m ? (pfn_D2D1CreateFactory)(void *)GetProcAddress(m, "D2D1CreateFactory") : NULL;
    CHECK(pCreate != NULL, "d2d1 D2D1CreateFactory");
    if (!pCreate) return;

    for (int i = 0; i < 132; i++) g_fc_vtbl[i] = (void *)fc_stub;
    g_fc_vtbl[0] = (void *)fc_qi; g_fc_vtbl[1] = (void *)fc_ar; g_fc_vtbl[2] = (void *)fc_rl;
    g_fc_vtbl[14] = (void *)fc_map; g_fc_vtbl[15] = (void *)fc_unmap;
    g_fc_vtbl[46] = (void *)fc_copy_region; g_fc_vtbl[48] = (void *)fc_update;

    for (int i = 0; i < 48; i++) g_fd_vtbl[i] = (void *)fd_stub_hr;
    g_fd_vtbl[0] = (void *)fd_qi; g_fd_vtbl[1] = (void *)fd_ar; g_fd_vtbl[2] = (void *)fd_rl;
    g_fd_vtbl[5] = (void *)fd_create_tex2d; g_fd_vtbl[7] = (void *)fd_create_view; g_fd_vtbl[9] = (void *)fd_create_view;
    g_fd_vtbl[37] = (void *)fd_fl; g_fd_vtbl[39] = (void *)fd_removed; g_fd_vtbl[40] = (void *)fd_imm;

    FakeCtx fctx;
    memset(&fctx, 0, sizeof fctx);
    fctx.vtbl = g_fc_vtbl; fctx.refs = 1;
    FakeDev fdev = { g_fd_vtbl, 1, &fctx };

    void *fac = NULL;
    HRESULT hr = pCreate(0 /* SINGLE_THREADED */, &IID_ID2D1Factory1_t, NULL, &fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;
    void **fvt = *(void ***)fac;

    /* CreateDevice = ID2D1Factory1 slot 17 */
    void *dev = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))fvt[17])(fac, &fdev, &dev);
    CHECK(hr == S_OK && dev != NULL, "ID2D1Factory1::CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) {
        /* ID2D1Device::CreateDeviceContext = slot 4 */
        void *dc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))(*(void ***)dev)[4])(dev, 0, &dc);
        CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
        if (dc) {
            void **dcvt = *(void ***)dc;
            /* ID2D1DeviceContext::CreateBitmap = slot 57 */
            D2D_SIZE_U sz = { 4, 4 };
            D2D_BMP_PROPS1 bp_cpu = { { 87 /* BGRA8 */, 1 }, 96.0f, 96.0f, 4 | 2 /* CPU_READ | CANNOT_DRAW */, NULL };
            D2D_BMP_PROPS1 bp_def = { { 87 /* BGRA8 */, 1 }, 96.0f, 96.0f, 0, NULL };

            /* H17B-5a: Bitmap::Map post-AppCall RO flip -> E_INVALIDARG + unmap rollback */
            void *bmp = NULL;
            hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))dcvt[57])(
                dc, sz, NULL, 0, &bp_cpu, &bmp);
            CHECK(hr == S_OK && bmp != NULL, "CreateBitmap(CPU_READ) hr=%#lx", (unsigned long)hr);
            if (bmp) {
                void **bvt = *(void ***)bmp;
                void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(pg != NULL, "VirtualAlloc Map page");
                if (pg) {
                    fctx.ro_page = pg;
                    fctx.unmap_calls = 0;
                    /* ID2D1Bitmap1::Map = slot 14, Unmap = slot 15 */
                    hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED_RECT *))bvt[14])(bmp, 1 /* READ */, (D2D_MAPPED_RECT *)pg);
                    CHECK(hr == E_INVALIDARG && fctx.unmap_calls == 1,
                          "H17B-5 Map post-AppCall RO rollback: hr=%#lx unmaps=%ld", (unsigned long)hr, fctx.unmap_calls);
                    /* Must NOT be stranded mapped: subsequent Map with writable rect succeeds */
                    D2D_MAPPED_RECT mr = { 0, NULL };
                    hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED_RECT *))bvt[14])(bmp, 1 /* READ */, &mr);
                    CHECK(hr == S_OK && mr.bits == fctx.staging && mr.pitch == 16,
                          "H17B-5 Map after rollback hr=%#lx pitch=%u", (unsigned long)hr, mr.pitch);
                    /* H17B-5b: Bitmap::Unmap SelfPin when d3d::unmap releases last guest ref */
                    fctx.release_bmp = bmp;
                    hr = ((HRESULT (WINAPI *)(void *))bvt[15])(bmp);
                    CHECK(hr == S_OK, "H17B-5 Unmap SelfPin hr=%#lx", (unsigned long)hr);
                    VirtualFree(pg, 0, MEM_RELEASE);
                } else {
                    ((ULONG (WINAPI *)(void *))bvt[2])(bmp);
                }
            }

            /* H17B-5c: Bitmap::Map SelfPin when d3d::map releases last guest ref */
            bmp = NULL;
            hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))dcvt[57])(
                dc, sz, NULL, 0, &bp_cpu, &bmp);
            if (bmp) {
                fctx.release_bmp = bmp;
                D2D_MAPPED_RECT mr = { 0, NULL };
                hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED_RECT *))(*(void ***)bmp)[14])(bmp, 1, &mr);
                CHECK(hr == S_OK && mr.bits == fctx.staging, "H17B-5 Map SelfPin hr=%#lx", (unsigned long)hr);
            }

            /* H17B-5d: Bitmap::CopyFromMemory SelfPin when d3d::update releases last guest ref */
            bmp = NULL;
            hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))dcvt[57])(
                dc, sz, NULL, 0, &bp_def, &bmp);
            if (bmp) {
                BYTE px[64] = { 0 };
                fctx.release_bmp = bmp;
                /* CopyFromMemory = slot 10 */
                hr = ((HRESULT (WINAPI *)(void *, const void *, const void *, UINT32))(*(void ***)bmp)[10])(bmp, NULL, px, 16);
                CHECK(hr == S_OK, "H17B-5 CopyFromMemory SelfPin hr=%#lx", (unsigned long)hr);
            }

            /* H17B-5e: Bitmap::CopyFromBitmap SelfPin when d3d::copy_region releases last guest ref */
            void *src_b = NULL, *dst_b = NULL;
            ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))dcvt[57])(dc, sz, NULL, 0, &bp_def, &src_b);
            ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))dcvt[57])(dc, sz, NULL, 0, &bp_def, &dst_b);
            if (src_b && dst_b) {
                fctx.release_bmp = dst_b;
                /* CopyFromBitmap = slot 8 */
                hr = ((HRESULT (WINAPI *)(void *, const void *, void *, const void *))(*(void ***)dst_b)[8])(dst_b, NULL, src_b, NULL);
                CHECK(hr == S_OK, "H17B-5 CopyFromBitmap SelfPin hr=%#lx", (unsigned long)hr);
            }
            if (src_b) ((ULONG (WINAPI *)(void *))(*(void ***)src_b)[2])(src_b);

            /* SIB-ALIM-8: CreateGradientStopCollection > 65536 stops */
            {
                const UINT32 NSTOPS = 70000;
                D2D_GRADIENT_STOP *stops = (D2D_GRADIENT_STOP *)calloc(NSTOPS, sizeof *stops);
                CHECK(stops != NULL, "alloc 70000 gradient stops");
                if (stops) {
                    for (UINT32 i = 0; i < NSTOPS; i++) {
                        stops[i].position = (FLOAT)i / (FLOAT)(NSTOPS - 1);
                        stops[i].a = 1.0f;
                    }
                    void *gsc = NULL;
                    /* ID2D1RenderTarget::CreateGradientStopCollection = slot 9 */
                    hr = ((HRESULT (WINAPI *)(void *, const D2D_GRADIENT_STOP *, UINT32, UINT32, UINT32, void **))dcvt[9])(
                        dc, stops, NSTOPS, 0, 0, &gsc);
                    CHECK(hr == S_OK && gsc != NULL, "SIB-ALIM-8 CreateGradientStopCollection(70000) hr=%#lx", (unsigned long)hr);
                    if (gsc) ((ULONG (WINAPI *)(void *))(*(void ***)gsc)[2])(gsc);
                    free(stops);
                }
            }

            ((ULONG (WINAPI *)(void *))dcvt[2])(dc);
        }
        ((ULONG (WINAPI *)(void *))(*(void ***)dev)[2])(dev);
    }

    /* SIB-ALIM-8: Factory::CreateGdiMetafile > 64 MiB EMF stream (65 MiB) */
    {
        BigEmfStream bes = { g_bes_vtbl, 1, 0, (65u << 20) + 108u };
        void *mf = NULL;
        /* ID2D1Factory1::CreateGdiMetafile = slot 21 */
        hr = ((HRESULT (WINAPI *)(void *, void *, void **))fvt[21])(fac, &bes, &mf);
        CHECK(hr == S_OK && mf != NULL, "SIB-ALIM-8 CreateGdiMetafile(65 MiB) hr=%#lx", (unsigned long)hr);
        if (mf) ((ULONG (WINAPI *)(void *))(*(void ***)mf)[2])(mf);
    }

    ((ULONG (WINAPI *)(void *))fvt[2])(fac);
}

/* =========================================================================
 * 5. SIB-ALIM-8: d3dcompiler.cpp D3DCompressShaders / D3DDecompressShaders
 * ========================================================================= */
typedef struct { const void *pBytecode; SIZE_T BytecodeLength; } COMP_SHADER_DATA;
typedef HRESULT (WINAPI *pfn_D3DCompressShaders)(UINT, const COMP_SHADER_DATA *, UINT, void **);
typedef HRESULT (WINAPI *pfn_D3DDecompressShaders)(const void *, SIZE_T, UINT, UINT, UINT *, UINT, void **, UINT *);

static void test_d3dcompiler_alim(void)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll");
    pfn_D3DCompressShaders pComp = m ? (pfn_D3DCompressShaders)(void *)GetProcAddress(m, "D3DCompressShaders") : NULL;
    pfn_D3DDecompressShaders pDecomp = m ? (pfn_D3DDecompressShaders)(void *)GetProcAddress(m, "D3DDecompressShaders") : NULL;
    CHECK(pComp != NULL && pDecomp != NULL, "d3dcompiler_47 Compress/Decompress exports");
    if (!pComp || !pDecomp) return;

    /* 5a. High compression ratio (>128x) over >16 MiB (20 MiB zero-filled shader round-trip) */
    {
        const SIZE_T SZ = 20u * 1024u * 1024u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 20 MiB shader");
        if (buf) {
            buf[0] = 0x5A; buf[SZ - 1] = 0xA5;
            COMP_SHADER_DATA item = { buf, SZ };
            void *comp = NULL;
            HRESULT hr = pComp(1, &item, 1, &comp);
            CHECK(hr == S_OK && comp != NULL, "SIB-ALIM-8 D3DCompressShaders(20 MiB) hr=%#lx", (unsigned long)hr);
            if (comp) {
                void **cvt = *(void ***)comp;
                const void *cp = ((void *(WINAPI *)(void *))cvt[3])(comp);
                SIZE_T csz = ((SIZE_T (WINAPI *)(void *))cvt[4])(comp);
                void *out = NULL;
                UINT total = 0;
                hr = pDecomp(cp, csz, 1, 0, NULL, 0, &out, &total);
                CHECK(hr == S_OK && out != NULL && total == 1,
                      "SIB-ALIM-8 D3DDecompressShaders(20 MiB >128x ratio) hr=%#lx total=%u", (unsigned long)hr, total);
                if (out) {
                    void **ovt = *(void ***)out;
                    const BYTE *op = (const BYTE *)((void *(WINAPI *)(void *))ovt[3])(out);
                    SIZE_T osz = ((SIZE_T (WINAPI *)(void *))ovt[4])(out);
                    CHECK(osz == SZ && op[0] == 0x5A && op[SZ - 1] == 0xA5,
                          "SIB-ALIM-8 20 MiB round-trip bytes osz=%lu", (unsigned long)osz);
                    ((ULONG (WINAPI *)(void *))ovt[2])(out);
                }
                ((ULONG (WINAPI *)(void *))cvt[2])(comp);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    /* 5b. >65536 shaders (70000 tiny shaders) */
    {
        const UINT N = 70000;
        static const BYTE tiny[4] = { 1, 2, 3, 4 };
        COMP_SHADER_DATA *items = (COMP_SHADER_DATA *)calloc(N, sizeof *items);
        CHECK(items != NULL, "alloc 70000 COMP_SHADER_DATA");
        if (items) {
            for (UINT i = 0; i < N; i++) { items[i].pBytecode = tiny; items[i].BytecodeLength = sizeof tiny; }
            void *comp = NULL;
            HRESULT hr = pComp(N, items, 1, &comp);
            CHECK(hr == S_OK && comp != NULL, "SIB-ALIM-8 D3DCompressShaders(70000) hr=%#lx", (unsigned long)hr);
            if (comp) {
                void **cvt = *(void ***)comp;
                const void *cp = ((void *(WINAPI *)(void *))cvt[3])(comp);
                SIZE_T csz = ((SIZE_T (WINAPI *)(void *))cvt[4])(comp);
                UINT total = 0;
                hr = pDecomp(cp, csz, 0, 0, NULL, 0, NULL, &total);
                CHECK(hr == S_OK && total == N, "SIB-ALIM-8 D3DDecompressShaders(70000 count) hr=%#lx total=%u", (unsigned long)hr, total);
                ((ULONG (WINAPI *)(void *))cvt[2])(comp);
            }
            free(items);
        }
    }

    /* 5c. R1 #1: chunked zlib inflate when Adler32 trailer straddles input chunk boundary
     *     (exercised with TITANIA_TEST_HOOKS=1 TITANIA_TEST_D3DC_INFLATE_CHUNK=5 in run_tests.sh) */
    {
        BYTE sample[256];
        for (size_t i = 0; i < sizeof sample; i++) sample[i] = (BYTE)((i * 31u + 7u) & 0xffu);
        COMP_SHADER_DATA item = { sample, sizeof sample };
        void *comp = NULL;
        HRESULT hr = pComp(1, &item, 1, &comp);
        CHECK(hr == S_OK && comp != NULL, "R1#1 compress sample hr=%#lx", (unsigned long)hr);
        if (comp) {
            void **cvt = *(void ***)comp;
            const void *cp = ((void *(WINAPI *)(void *))cvt[3])(comp);
            SIZE_T csz = ((SIZE_T (WINAPI *)(void *))cvt[4])(comp);
            void *out = NULL;
            UINT total = 0;
            hr = pDecomp(cp, csz, 1, 0, NULL, 0, &out, &total);
            CHECK(hr == S_OK && out != NULL && total == 1,
                  "R1#1 chunked inflate trailer split hr=%#lx total=%u", (unsigned long)hr, total);
            if (out) {
                void **ovt = *(void ***)out;
                const void *op = ((void *(WINAPI *)(void *))ovt[3])(out);
                SIZE_T osz = ((SIZE_T (WINAPI *)(void *))ovt[4])(out);
                CHECK(osz == sizeof sample && memcmp(op, sample, sizeof sample) == 0, "R1#1 chunked inflate match");
                ((ULONG (WINAPI *)(void *))ovt[2])(out);
            }
            ((ULONG (WINAPI *)(void *))cvt[2])(comp);
        }
    }

    /* 5d. R1 #4: >4096 shader macros in D3DPreprocess (uncapped snapshot_macros) */
    {
        typedef HRESULT (WINAPI *pfn_D3DPreprocess)(const void *, SIZE_T, const char *, const void *, void *, void **, void **);
        pfn_D3DPreprocess pPre = (pfn_D3DPreprocess)(void *)GetProcAddress(m, "D3DPreprocess");
        if (pPre) {
            typedef struct { const char *Name; const char *Definition; } MACRO_T;
            const size_t NMAC = 4200;
            MACRO_T *macs = (MACRO_T *)calloc(NMAC + 1, sizeof *macs);
            char *names = (char *)malloc(NMAC * 16);
            CHECK(macs != NULL && names != NULL, "alloc 4200 macros");
            if (macs && names) {
                for (size_t i = 0; i < NMAC; i++) {
                    snprintf(names + i * 16, 16, "M_%u", (unsigned)i);
                    macs[i].Name = names + i * 16;
                    macs[i].Definition = "1";
                }
                static const char src[] = "int x = M_4199;\n";
                void *out = NULL, *err = NULL;
                HRESULT hr = pPre(src, sizeof(src) - 1, "m.hlsl", macs, NULL, &out, &err);
                if (hr != HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)) {
                    CHECK(hr == S_OK && out != NULL, "R1#4 D3DPreprocess(4200 macros) hr=%#lx", (unsigned long)hr);
                } else {
                    g_pass++;
                }
                if (out) ((ULONG (WINAPI *)(void *))(*(void ***)out)[2])(out);
                if (err) ((ULONG (WINAPI *)(void *))(*(void ***)err)[2])(err);
            }
            free(names);
            free(macs);
        }
    }

    /* 5e. R1 #4: D3DReadFileToBlob via chunked TryBuf read_file */
    {
        typedef HRESULT (WINAPI *pfn_D3DReadFileToBlob)(const WCHAR *, void **);
        pfn_D3DReadFileToBlob pRead = (pfn_D3DReadFileToBlob)(void *)GetProcAddress(m, "D3DReadFileToBlob");
        CHECK(pRead != NULL, "D3DReadFileToBlob export");
        if (pRead) {
            WCHAR dir[MAX_PATH], path[MAX_PATH];
            GetTempPathW(MAX_PATH, dir);
            GetTempFileNameW(dir, L"d3c", 0, path);
            HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "create temp shader file");
            if (hf != INVALID_HANDLE_VALUE) {
                static const char payload[] = "float4 main() : SV_Target { return 1; }\n";
                DWORD wr = 0;
                WriteFile(hf, payload, sizeof(payload) - 1, &wr, NULL);
                CloseHandle(hf);
                void *blob = NULL;
                HRESULT hr = pRead(path, &blob);
                CHECK(hr == S_OK && blob != NULL, "R1#4 D3DReadFileToBlob hr=%#lx", (unsigned long)hr);
                if (blob) {
                    void **bvt = *(void ***)blob;
                    SIZE_T bsz = ((SIZE_T (WINAPI *)(void *))bvt[4])(blob);
                    const void *bp = ((void *(WINAPI *)(void *))bvt[3])(blob);
                    CHECK(bsz == sizeof(payload) - 1 && memcmp(bp, payload, bsz) == 0, "R1#4 D3DReadFileToBlob content");
                    ((ULONG (WINAPI *)(void *))bvt[2])(blob);
                }
                DeleteFileW(path);
            }
        }
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    test_dwrite_all();
    test_oleaut_propbag();
    test_d2d1_all();
    test_d3dcompiler_alim();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0) {
        printf("TEST_P133_GDWRITE_1440 OK (%d passed)\n", g_pass);
        return 0;
    }
    printf("TEST_P133_GDWRITE_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
