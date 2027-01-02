/* Regression test for Bug Hunt 88 P3 COM27 (H84-AV-12 Part 27 + H87-PRF-06):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes,
 * multi-out non-clobber, zero COM refcount leaks, guest input reads,
 * happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/dwrite_fontset.cpp
 *   2. src/dwrite_layout.cpp
 *   3. src/dwrite_text.cpp
 *   4. src/dwrite_analysis.cpp
 *   5. src/dwrite_fallback.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <dwrite_3.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_CHECK(tag) do { (void)(tag); } while (0)
#endif

static void *g_ro;
static void *g_na;

/* ---- minimal IDWriteFontDownloadListener for refcount checks ---- */
typedef struct {
    IDWriteFontDownloadListener iface;
    LONG refs;
} DummyListener;

static HRESULT STDMETHODCALLTYPE dl_qi(IDWriteFontDownloadListener *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteFontDownloadListener)) {
        IDWriteFontDownloadListener_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dl_addref(IDWriteFontDownloadListener *iface)
{ return (ULONG)InterlockedIncrement(&((DummyListener *)iface)->refs); }
static ULONG STDMETHODCALLTYPE dl_release(IDWriteFontDownloadListener *iface)
{ return (ULONG)InterlockedDecrement(&((DummyListener *)iface)->refs); }
static void STDMETHODCALLTYPE dl_completed(IDWriteFontDownloadListener *iface, IDWriteFontDownloadQueue *q, IUnknown *ctx, HRESULT hr)
{ (void)iface; (void)q; (void)ctx; (void)hr; }

static IDWriteFontDownloadListenerVtbl g_dl_vtbl = { dl_qi, dl_addref, dl_release, dl_completed };

/* ---- minimal IUnknown drawing effect for refcount checks ---- */
typedef struct {
    IUnknown iface;
    LONG refs;
} DummyEffect;

static HRESULT STDMETHODCALLTYPE ef_qi(IUnknown *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { IUnknown_AddRef(iface); *out = iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ef_addref(IUnknown *iface)
{ return (ULONG)InterlockedIncrement(&((DummyEffect *)iface)->refs); }
static ULONG STDMETHODCALLTYPE ef_release(IUnknown *iface)
{ return (ULONG)InterlockedDecrement(&((DummyEffect *)iface)->refs); }

static IUnknownVtbl g_ef_vtbl = { ef_qi, ef_addref, ef_release };

/* ---- minimal IDWriteTextAnalysisSource / Sink ---- */
typedef struct {
    IDWriteTextAnalysisSource iface;
    const WCHAR *text;
    UINT32 len;
    const WCHAR *locale;
} SimpleSource;

static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteTextAnalysisSource)) {
        *out = iface; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE src_addref(IDWriteTextAnalysisSource *iface) { (void)iface; return 2; }
static ULONG STDMETHODCALLTYPE src_release(IDWriteTextAnalysisSource *iface) { (void)iface; return 1; }
static HRESULT STDMETHODCALLTYPE src_get_text_at(IDWriteTextAnalysisSource *iface, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *s = (SimpleSource *)iface;
    if (pos >= s->len) { *t = NULL; *n = 0; return S_OK; }
    *t = s->text + pos; *n = s->len - pos; return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_get_text_before(IDWriteTextAnalysisSource *iface, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *s = (SimpleSource *)iface;
    if (!pos || pos > s->len) { *t = NULL; *n = 0; return S_OK; }
    *t = s->text; *n = pos; return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_dir(IDWriteTextAnalysisSource *iface)
{ (void)iface; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE src_locale(IDWriteTextAnalysisSource *iface, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    SimpleSource *s = (SimpleSource *)iface;
    *n = pos < s->len ? s->len - pos : 0;
    *l = s->locale;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_numsubst(IDWriteTextAnalysisSource *iface, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    SimpleSource *s = (SimpleSource *)iface;
    *n = pos < s->len ? s->len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static IDWriteTextAnalysisSourceVtbl g_src_vtbl = {
    src_qi, src_addref, src_release, src_get_text_at, src_get_text_before, src_dir, src_locale, src_numsubst
};

typedef struct {
    IDWriteTextAnalysisSink iface;
    DWRITE_SCRIPT_ANALYSIS last_sa;
    UINT32 script_calls;
    UINT32 bidi_calls;
    UINT32 bp_calls;
} SimpleSink;

static HRESULT STDMETHODCALLTYPE sink_qi(IDWriteTextAnalysisSink *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteTextAnalysisSink)) { *out = iface; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sink_addref(IDWriteTextAnalysisSink *iface) { (void)iface; return 2; }
static ULONG STDMETHODCALLTYPE sink_release(IDWriteTextAnalysisSink *iface) { (void)iface; return 1; }
static HRESULT STDMETHODCALLTYPE sink_set_script(IDWriteTextAnalysisSink *iface, UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS *sa)
{
    SimpleSink *k = (SimpleSink *)iface; (void)pos; (void)len;
    k->last_sa = *sa; k->script_calls++;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_set_bp(IDWriteTextAnalysisSink *iface, UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT *bp)
{ (void)pos; (void)len; (void)bp; ((SimpleSink *)iface)->bp_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE sink_set_bidi(IDWriteTextAnalysisSink *iface, UINT32 pos, UINT32 len, UINT8 ex, UINT8 res)
{ (void)pos; (void)len; (void)ex; (void)res; ((SimpleSink *)iface)->bidi_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE sink_set_ns(IDWriteTextAnalysisSink *iface, UINT32 pos, UINT32 len, IDWriteNumberSubstitution *ns)
{ (void)iface; (void)pos; (void)len; (void)ns; return S_OK; }
static IDWriteTextAnalysisSinkVtbl g_sink_vtbl = {
    sink_qi, sink_addref, sink_release, sink_set_script, sink_set_bp, sink_set_bidi, sink_set_ns
};

/* Helper: get a valid system IDWriteFontFace3 for analyzer/analysis tests */
static IDWriteFontFace *get_system_face(IDWriteFactory3 *f3)
{
    IDWriteFontSet *fs = NULL;
    if (FAILED(IDWriteFactory3_GetSystemFontSet(f3, &fs)) || !fs) return NULL;
    IDWriteFontFaceReference *ref = NULL;
    IDWriteFontFace3 *face3 = NULL;
    IDWriteFontFace *face = NULL;
    UINT32 n = IDWriteFontSet_GetFontCount(fs);
    for (UINT32 i = 0; i < n && !face; i++) {
        if (SUCCEEDED(IDWriteFontSet_GetFontFaceReference(fs, i, &ref)) && ref) {
            if (SUCCEEDED(IDWriteFontFaceReference_CreateFontFace(ref, &face3)) && face3) {
                IDWriteFontFace3_QueryInterface(face3, &IID_IDWriteFontFace, (void **)&face);
                IDWriteFontFace3_Release(face3);
            }
            IDWriteFontFaceReference_Release(ref);
            ref = NULL;
        }
    }
    IDWriteFontSet_Release(fs);
    return face;
}

static void test_fontset(IDWriteFactory3 *f3, IDWriteFontFace *face)
{
    /* Bad out-ptrs on Factory3 entry points */
    CHECK(IDWriteFactory3_GetSystemFontSet(f3, NULL) == E_INVALIDARG, "GetSystemFontSet(NULL)");
    CHECK(FAILED(IDWriteFactory3_GetSystemFontSet(f3, (IDWriteFontSet **)g_ro)), "GetSystemFontSet(RO)");
    CHECK(FAILED(IDWriteFactory3_GetSystemFontSet(f3, (IDWriteFontSet **)g_na)), "GetSystemFontSet(NA)");
    CHECK(IDWriteFactory3_CreateFontSetBuilder(f3, NULL) == E_INVALIDARG, "CreateFontSetBuilder(NULL)");
    CHECK(FAILED(IDWriteFactory3_CreateFontSetBuilder(f3, (IDWriteFontSetBuilder **)g_ro)), "CreateFontSetBuilder(RO)");
    CHECK(FAILED(IDWriteFactory3_GetFontDownloadQueue(f3, (IDWriteFontDownloadQueue **)g_ro)), "GetFontDownloadQueue(RO)");

    /* FontDownloadQueue: bad token ptr + zero listener ref leak + happy path */
    IDWriteFontDownloadQueue *q = NULL;
    CHECK(IDWriteFactory3_GetFontDownloadQueue(f3, &q) == S_OK && q, "GetFontDownloadQueue");
    if (q) {
        DummyListener dl = { { &g_dl_vtbl }, 1 };
        UINT32 tok = 0x55AA55AAu;
        CHECK(IDWriteFontDownloadQueue_AddListener(q, &dl.iface, NULL) == E_INVALIDARG, "AddListener(NULL token)");
        CHECK(IDWriteFontDownloadQueue_AddListener(q, &dl.iface, (UINT32 *)g_ro) == E_INVALIDARG, "AddListener(RO token)");
        CHECK(IDWriteFontDownloadQueue_AddListener(q, &dl.iface, (UINT32 *)g_na) == E_INVALIDARG, "AddListener(NA token)");
        CHECK(dl.refs == 1, "AddListener fault leaked listener ref: %ld", (long)dl.refs);
        XMM_BEGIN();
        HRESULT hr = IDWriteFontDownloadQueue_AddListener(q, &dl.iface, &tok);
        XMM_CHECK("FontDownloadQueue::AddListener");
        CHECK(hr == S_OK && tok != 0 && dl.refs == 2, "AddListener happy hr=0x%lx refs=%ld", (unsigned long)hr, (long)dl.refs);
        XMM_BEGIN();
        hr = IDWriteFontDownloadQueue_RemoveListener(q, tok);
        XMM_CHECK("FontDownloadQueue::RemoveListener");
        CHECK(hr == S_OK && dl.refs == 1, "RemoveListener happy hr=0x%lx refs=%ld", (unsigned long)hr, (long)dl.refs);
        IDWriteFontDownloadQueue_Release(q);
    }

    IDWriteFontSet *sys = NULL;
    CHECK(IDWriteFactory3_GetSystemFontSet(f3, &sys) == S_OK && sys, "GetSystemFontSet");
    if (!sys) return;
    UINT32 total = IDWriteFontSet_GetFontCount(sys);
    CHECK(total > 0, "system fontset non-empty");

    /* FontSet bad out-ptrs & multi-out non-clobber */
    CHECK(IDWriteFontSet_GetFontFaceReference(sys, 0, (IDWriteFontFaceReference **)g_ro) == E_INVALIDARG, "GetFontFaceReference(RO)");
    CHECK(IDWriteFontSet_GetFontFaceReference(sys, 0, (IDWriteFontFaceReference **)g_na) == E_INVALIDARG, "GetFontFaceReference(NA)");

    IDWriteFontFaceReference *ref0 = NULL;
    CHECK(IDWriteFontSet_GetFontFaceReference(sys, 0, &ref0) == S_OK && ref0, "GetFontFaceReference(0)");
    if (ref0) {
        CHECK(IDWriteFontFaceReference_CreateFontFace(ref0, (IDWriteFontFace3 **)g_ro) == E_INVALIDARG, "Ref::CreateFontFace(RO)");
        CHECK(IDWriteFontFaceReference_CreateFontFaceWithSimulations(ref0, DWRITE_FONT_SIMULATIONS_NONE, (IDWriteFontFace3 **)g_na) == E_INVALIDARG, "Ref::CreateFontFaceWithSimulations(NA)");
        CHECK(IDWriteFontFaceReference_GetFontFile(ref0, (IDWriteFontFile **)g_ro) == E_INVALIDARG, "Ref::GetFontFile(RO)");
        CHECK(IDWriteFontFaceReference_GetFileTime(ref0, (FILETIME *)g_ro) == E_INVALIDARG, "Ref::GetFileTime(RO)");
        CHECK(IDWriteFontFaceReference_GetFileTime(ref0, (FILETIME *)g_na) == E_INVALIDARG, "Ref::GetFileTime(NA)");

        /* Multi-out non-clobber on FindFontFaceReference & FindFontFace */
        UINT32 idx_sent = 0x12345678u;
        BOOL ex_sent = 7;
        CHECK(IDWriteFontSet_FindFontFaceReference(sys, ref0, &idx_sent, (BOOL *)g_ro) == E_INVALIDARG, "FindFontFaceReference(valid, RO)");
        CHECK(idx_sent == 0x12345678u, "FindFontFaceReference clobbered idx on RO exists");
        CHECK(IDWriteFontSet_FindFontFaceReference(sys, ref0, (UINT32 *)g_ro, &ex_sent) == E_INVALIDARG, "FindFontFaceReference(RO, valid)");
        CHECK(ex_sent == 7, "FindFontFaceReference clobbered exists on RO idx");

        if (face) {
            CHECK(IDWriteFontSet_FindFontFace(sys, face, &idx_sent, (BOOL *)g_ro) == E_INVALIDARG, "FindFontFace(valid, RO)");
            CHECK(idx_sent == 0x12345678u, "FindFontFace clobbered idx on RO exists");
            CHECK(IDWriteFontSet_FindFontFace(sys, face, (UINT32 *)g_ro, &ex_sent) == E_INVALIDARG, "FindFontFace(RO, valid)");
            CHECK(ex_sent == 7, "FindFontFace clobbered exists on RO idx");
        }
        IDWriteFontFaceReference_Release(ref0);
    }

    /* GetPropertyValues slots 7, 8, 9 */
    CHECK(IDWriteFontSet_GetPropertyValues__(sys, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, (IDWriteStringList **)g_ro) == E_INVALIDARG, "GetPropertyValues(slot7, RO)");
    CHECK(IDWriteFontSet_GetPropertyValues_(sys, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"en-us", (IDWriteStringList **)g_ro) == E_INVALIDARG, "GetPropertyValues(slot8, RO)");
    CHECK(IDWriteFontSet_GetPropertyValues_(sys, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, (const WCHAR *)g_na, (IDWriteStringList **)g_ro) == E_INVALIDARG, "GetPropertyValues(slot8, NA+RO)");
    BOOL ex9 = 9;
    IDWriteLocalizedStrings *ls9 = (IDWriteLocalizedStrings *)(ULONG_PTR)0xdeadbeef;
    CHECK(IDWriteFontSet_GetPropertyValues(sys, 0, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, &ex9, (IDWriteLocalizedStrings **)g_ro) == E_INVALIDARG, "GetPropertyValues(slot9, valid, RO)");
    CHECK(ex9 == 9, "GetPropertyValues(slot9) clobbered exists on RO values");
    CHECK(IDWriteFontSet_GetPropertyValues(sys, 0, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, (BOOL *)g_ro, &ls9) == E_INVALIDARG, "GetPropertyValues(slot9, RO, valid)");
    CHECK(ls9 == (IDWriteLocalizedStrings *)(ULONG_PTR)0xdeadbeef, "GetPropertyValues(slot9) clobbered values on RO exists");

    /* IDWriteStringList fault safety (GetLocaleNameLength, GetStringLength, GetLocaleName, GetString) */
    IDWriteStringList *sl = NULL;
    CHECK(IDWriteFontSet_GetPropertyValues__(sys, DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, &sl) == S_OK && sl, "GetPropertyValues(slot7) happy");
    if (sl) {
        UINT32 sc = IDWriteStringList_GetCount(sl);
        CHECK(sc > 0, "StringList count > 0");
        XMM_BEGIN();
        CHECK(IDWriteStringList_GetLocaleNameLength(sl, 0, (UINT32 *)g_ro) == E_INVALIDARG, "StringList::GetLocaleNameLength(0, RO)");
        CHECK(IDWriteStringList_GetLocaleNameLength(sl, sc + 5, (UINT32 *)g_ro) == E_INVALIDARG, "StringList::GetLocaleNameLength(oob, RO)");
        CHECK(IDWriteStringList_GetStringLength(sl, 0, (UINT32 *)g_ro) == E_INVALIDARG, "StringList::GetStringLength(0, RO)");
        CHECK(IDWriteStringList_GetStringLength(sl, sc + 5, (UINT32 *)g_na) == E_INVALIDARG, "StringList::GetStringLength(oob, NA)");
        CHECK(IDWriteStringList_GetLocaleName(sl, 0, (WCHAR *)g_ro, 128) == E_INVALIDARG, "StringList::GetLocaleName(RO, 128)");
        CHECK(IDWriteStringList_GetLocaleName(sl, 0, (WCHAR *)g_ro, 1) == E_INVALIDARG, "StringList::GetLocaleName(RO, 1)");
        CHECK(IDWriteStringList_GetString(sl, 0, (WCHAR *)g_ro, 128) == E_INVALIDARG, "StringList::GetString(RO, 128)");
        CHECK(IDWriteStringList_GetString(sl, 0, (WCHAR *)g_ro, 1) == E_INVALIDARG, "StringList::GetString(RO, 1)");
        CHECK(IDWriteStringList_GetString(sl, 0, (WCHAR *)g_na, 128) == E_INVALIDARG, "StringList::GetString(NA, 128)");
        XMM_CHECK("IDWriteStringList fault checks");

        UINT32 slen = 0; WCHAR sbuf[256] = {0};
        CHECK(IDWriteStringList_GetStringLength(sl, 0, &slen) == S_OK && slen > 0, "StringList::GetStringLength happy");
        CHECK(IDWriteStringList_GetString(sl, 0, sbuf, 256) == S_OK && sbuf[0] != 0, "StringList::GetString happy");
        IDWriteStringList_Release(sl);
    }

    /* GetPropertyOccurrenceCount, GetMatchingFonts */
    DWRITE_FONT_PROPERTY prop_ok = { DWRITE_FONT_PROPERTY_ID_FAMILY_NAME, L"Arial", L"en-us" };
    CHECK(IDWriteFontSet_GetPropertyOccurrenceCount(sys, &prop_ok, (UINT32 *)g_ro) == E_INVALIDARG, "GetPropertyOccurrenceCount(RO)");
    CHECK(IDWriteFontSet_GetPropertyOccurrenceCount(sys, (const DWRITE_FONT_PROPERTY *)g_na, (UINT32 *)g_ro) == E_INVALIDARG, "GetPropertyOccurrenceCount(NA, RO)");
    CHECK(IDWriteFontSet_GetMatchingFonts_(sys, L"Arial", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, (IDWriteFontSet **)g_ro) == E_INVALIDARG, "GetMatchingFonts(RO)");

    /* IDWriteFontSet1/3/4 methods */
    IDWriteFontSet4 *fs4 = NULL;
    if (SUCCEEDED(IDWriteFontSet_QueryInterface(sys, &IID_IDWriteFontSet4, (void **)&fs4)) && fs4) {
        CHECK(IDWriteFontSet4_GetFontSourceName(fs4, 0, (WCHAR *)g_ro, 256) == E_INVALIDARG, "GetFontSourceName(RO)");
        CHECK(IDWriteFontSet4_GetFontSourceName(fs4, 0, (WCHAR *)g_na, 256) == E_INVALIDARG, "GetFontSourceName(NA)");
        /* ConvertWeightStretchStyleToFontAxisValues with bad in/out */
        CHECK(IDWriteFontSet4_ConvertWeightStretchStyleToFontAxisValues(fs4, (const DWRITE_FONT_AXIS_VALUE *)g_na, 1, 400, 5, 0, 12.0f, NULL) == 0, "ConvertWSS(NA in)");
        CHECK(IDWriteFontSet4_ConvertWeightStretchStyleToFontAxisValues(fs4, NULL, 0, 400, 5, 0, 12.0f, (DWRITE_FONT_AXIS_VALUE *)g_ro) == 0, "ConvertWSS(RO out)");
        DWRITE_FONT_AXIS_VALUE out_ax[5];
        UINT32 nax = IDWriteFontSet4_ConvertWeightStretchStyleToFontAxisValues(fs4, NULL, 0, 700, 5, 0, 14.0f, out_ax);
        CHECK(nax >= 3 && nax <= 5, "ConvertWSS happy nax=%u", nax);
        IDWriteFontSet4_Release(fs4);
    }

    /* FontSetBuilder happy-path round-trip + bad CreateFontSet out-ptr */
    IDWriteFontSetBuilder *builder = NULL;
    CHECK(IDWriteFactory3_CreateFontSetBuilder(f3, &builder) == S_OK && builder, "CreateFontSetBuilder happy");
    if (builder) {
        CHECK(IDWriteFontSetBuilder_CreateFontSet(builder, (IDWriteFontSet **)g_ro) == E_INVALIDARG, "CreateFontSet(RO)");
        IDWriteFontFaceReference *r = NULL;
        if (SUCCEEDED(IDWriteFontSet_GetFontFaceReference(sys, 0, &r)) && r) {
            CHECK(IDWriteFontSetBuilder_AddFontFaceReference(builder, r) == S_OK, "AddFontFaceReference happy");
            IDWriteFontFaceReference_Release(r);
            IDWriteFontSet *built = NULL;
            CHECK(IDWriteFontSetBuilder_CreateFontSet(builder, &built) == S_OK && built, "CreateFontSet happy");
            if (built) {
                CHECK(IDWriteFontSet_GetFontCount(built) == 1, "built FontSet count==1");
                IDWriteFontSet_Release(built);
            }
        }
        IDWriteFontSetBuilder_Release(builder);
    }

    IDWriteFontSet_Release(sys);
}

static void test_fallback(IDWriteFactory3 *f3)
{
    CHECK(IDWriteFactory3_GetSystemFontFallback(f3, NULL) == E_INVALIDARG, "GetSystemFontFallback(NULL)");
    CHECK(IDWriteFactory3_GetSystemFontFallback(f3, (IDWriteFontFallback **)g_ro) == E_INVALIDARG, "GetSystemFontFallback(RO)");
    CHECK(IDWriteFactory3_CreateFontFallbackBuilder(f3, NULL) == E_INVALIDARG, "CreateFontFallbackBuilder(NULL)");
    CHECK(IDWriteFactory3_CreateFontFallbackBuilder(f3, (IDWriteFontFallbackBuilder **)g_ro) == E_INVALIDARG, "CreateFontFallbackBuilder(RO)");

    IDWriteFontFallback *fb = NULL;
    CHECK(IDWriteFactory3_GetSystemFontFallback(f3, &fb) == S_OK && fb, "GetSystemFontFallback happy");
    if (fb) {
        SimpleSource src = { { &g_src_vtbl }, L"Hello", 5, L"en-us" };
        UINT32 mlen = 0x55555555u;
        IDWriteFont *mfont = (IDWriteFont *)(ULONG_PTR)0xdeadbeef;
        FLOAT mscale = 9.5f;

        /* Multi-out partial bad pointers: valid sentinels must NOT be clobbered */
        CHECK(IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 5, NULL, L"Arial", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            &mlen, (IDWriteFont **)g_ro, &mscale) == E_INVALIDARG, "MapCharacters(RO font)");
        CHECK(mlen == 0x55555555u && mscale == 9.5f, "MapCharacters clobbered len/scale on RO font");

        CHECK(IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 5, NULL, L"Arial", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            &mlen, &mfont, (FLOAT *)g_ro) == E_INVALIDARG, "MapCharacters(RO scale)");
        CHECK(mlen == 0x55555555u && mfont == (IDWriteFont *)(ULONG_PTR)0xdeadbeef, "MapCharacters clobbered len/font on RO scale");

        CHECK(IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 5, NULL, (const WCHAR *)g_na, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            &mlen, &mfont, &mscale) == E_INVALIDARG, "MapCharacters(NA base_family)");

        /* Happy path v1 */
        mlen = 0; mfont = NULL; mscale = 0.0f;
        XMM_BEGIN();
        HRESULT hr = IDWriteFontFallback_MapCharacters(fb, &src.iface, 0, 5, NULL, L"Arial", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            &mlen, &mfont, &mscale);
        XMM_CHECK("FontFallback::MapCharacters");
        CHECK(hr == S_OK && mlen == 5 && mscale == 1.0f, "MapCharacters happy hr=0x%lx len=%u", (unsigned long)hr, mlen);
        if (mfont) IDWriteFont_Release(mfont);

        /* IDWriteFontFallback1 v2 */
        IDWriteFontFallback1 *fb1 = NULL;
        if (SUCCEEDED(IDWriteFontFallback_QueryInterface(fb, &IID_IDWriteFontFallback1, (void **)&fb1)) && fb1) {
            UINT32 l2 = 0x77777777u; FLOAT s2 = 3.25f; IDWriteFontFace5 *ff5 = NULL;
            CHECK(IDWriteFontFallback1_MapCharacters(fb1, &src.iface, 0, 5, NULL, L"Arial", NULL, 0, &l2, &s2, (IDWriteFontFace5 **)g_ro) == E_INVALIDARG, "MapCharacters1(RO ff5)");
            CHECK(l2 == 0x77777777u && s2 == 3.25f, "MapCharacters1 clobbered len/scale on RO ff5");
            CHECK(IDWriteFontFallback1_MapCharacters(fb1, &src.iface, 0, 5, NULL, L"Arial", (const DWRITE_FONT_AXIS_VALUE *)g_na, 1, &l2, &s2, &ff5) == E_INVALIDARG, "MapCharacters1(NA axes)");
            DWRITE_FONT_AXIS_VALUE ax = { DWRITE_FONT_AXIS_TAG_WEIGHT, 700.0f };
            hr = IDWriteFontFallback1_MapCharacters(fb1, &src.iface, 0, 5, NULL, L"Arial", &ax, 1, &l2, &s2, &ff5);
            CHECK(hr == S_OK && l2 == 5, "MapCharacters1 happy hr=0x%lx len=%u", (unsigned long)hr, l2);
            if (ff5) IDWriteFontFace5_Release(ff5);
            IDWriteFontFallback1_Release(fb1);
        }

        /* FallbackBuilder (SysvScopedLock + bad ptrs + happy path) */
        IDWriteFontFallbackBuilder *fbb = NULL;
        CHECK(IDWriteFactory3_CreateFontFallbackBuilder(f3, &fbb) == S_OK && fbb, "CreateFontFallbackBuilder");
        if (fbb) {
            DWRITE_UNICODE_RANGE rng = { 0x0020, 0x007E };
            const WCHAR *fams[1] = { L"Arial" };
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fbb, (const DWRITE_UNICODE_RANGE *)g_na, 1, fams, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG, "AddMapping(NA ranges)");
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fbb, &rng, 1, (const WCHAR **)g_na, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG, "AddMapping(NA fams)");
            CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(fbb, (IDWriteFontFallback **)g_ro) == E_INVALIDARG, "CreateFontFallback(RO)");
            XMM_BEGIN();
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fbb, &rng, 1, fams, 1, NULL, L"en-us", NULL, 1.0f) == S_OK, "AddMapping happy");
            CHECK(IDWriteFontFallbackBuilder_AddMappings(fbb, fb) == S_OK, "AddMappings happy");
            IDWriteFontFallback *built_fb = NULL;
            CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(fbb, &built_fb) == S_OK && built_fb, "CreateFontFallback happy");
            XMM_CHECK("FallbackBuilder SysvScopedLock ops");
            if (built_fb) IDWriteFontFallback_Release(built_fb);
            IDWriteFontFallbackBuilder_Release(fbb);
        }
        IDWriteFontFallback_Release(fb);
    }
}

static void test_text_and_analysis(IDWriteFactory3 *f3, IDWriteFontFace *face)
{
    /* Bad out-ptrs on Factory creation */
    CHECK(IDWriteFactory3_CreateTextAnalyzer(f3, (IDWriteTextAnalyzer **)g_ro) == E_INVALIDARG, "CreateTextAnalyzer(RO)");
    CHECK(IDWriteFactory3_CreateTypography(f3, (IDWriteTypography **)g_ro) == E_INVALIDARG, "CreateTypography(RO)");
    CHECK(IDWriteFactory3_CreateNumberSubstitution(f3, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"en-us", FALSE, (IDWriteNumberSubstitution **)g_ro) == E_INVALIDARG, "CreateNumberSubstitution(RO)");

    /* Typography: SysvScopedLock AddFontFeature + fault-safe GetFontFeature */
    IDWriteTypography *typo = NULL;
    CHECK(IDWriteFactory3_CreateTypography(f3, &typo) == S_OK && typo, "CreateTypography happy");
    if (typo) {
        DWRITE_FONT_FEATURE f = { DWRITE_FONT_FEATURE_TAG_KERNING, 1 }, f_out = {0, 0};
        XMM_BEGIN();
        CHECK(IDWriteTypography_AddFontFeature(typo, f) == S_OK, "Typography::AddFontFeature");
        CHECK(IDWriteTypography_GetFontFeatureCount(typo) == 1, "Typography::GetFontFeatureCount==1");
        CHECK(IDWriteTypography_GetFontFeature(typo, 0, (DWRITE_FONT_FEATURE *)g_ro) == E_INVALIDARG, "Typography::GetFontFeature(RO)");
        CHECK(IDWriteTypography_GetFontFeature(typo, 0, (DWRITE_FONT_FEATURE *)g_na) == E_INVALIDARG, "Typography::GetFontFeature(NA)");
        CHECK(IDWriteTypography_GetFontFeature(typo, 0, &f_out) == S_OK && f_out.nameTag == f.nameTag && f_out.parameter == 1, "Typography::GetFontFeature happy");
        XMM_CHECK("Typography ops");
        IDWriteTypography_Release(typo);
    }

    IDWriteTextAnalyzer *ta = NULL;
    CHECK(IDWriteFactory3_CreateTextAnalyzer(f3, &ta) == S_OK && ta, "CreateTextAnalyzer happy");
    if (!ta) return;

    /* Bad QI out-ptr & riid + refcount zero-leak check */
    IDWriteTextAnalyzer_AddRef(ta);
    ULONG rc_before = IDWriteTextAnalyzer_Release(ta);
    CHECK(IDWriteTextAnalyzer_QueryInterface(ta, &IID_IDWriteTextAnalyzer2, (void **)g_ro) == E_POINTER, "TA::QI(RO)");
    CHECK(IDWriteTextAnalyzer_QueryInterface(ta, (REFIID)g_na, (void **)&typo) == E_POINTER, "TA::QI(NA riid)");
    IDWriteTextAnalyzer_AddRef(ta);
    ULONG rc_after = IDWriteTextAnalyzer_Release(ta);
    CHECK(rc_after == rc_before, "TA::QI fault leaked ref (%lu -> %lu)", (unsigned long)rc_before, (unsigned long)rc_after);

    /* Hostile source returning NA text pointer -> AnalyzeBidi / AnalyzeLineBreakpoints / AnalyzeScript */
    SimpleSource bad_src = { { &g_src_vtbl }, (const WCHAR *)g_na, 5, L"en-us" };
    SimpleSink sink = { { &g_sink_vtbl }, {0, 0}, 0, 0, 0 };
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(ta, &bad_src.iface, 0, 5, &sink.iface) == E_INVALIDARG, "AnalyzeScript(NA text)");
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(ta, &bad_src.iface, 0, 5, &sink.iface) == E_INVALIDARG, "AnalyzeBidi(NA text)");
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &bad_src.iface, 0, 5, &sink.iface) == E_INVALIDARG, "AnalyzeLineBreakpoints(NA text)");

    SimpleSource ok_src = { { &g_src_vtbl }, L"Hello", 5, L"en-us" };
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(ta, &ok_src.iface, 0, 5, &sink.iface) == S_OK && sink.script_calls > 0, "AnalyzeScript happy");
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(ta, &ok_src.iface, 0, 5, &sink.iface) == S_OK && sink.bidi_calls > 0, "AnalyzeBidi happy");
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &ok_src.iface, 0, 5, &sink.iface) == S_OK && sink.bp_calls > 0, "AnalyzeLineBreakpoints happy");

    /* GetGlyphs & GetGlyphPlacements & GetGdiCompatibleGlyphPlacements fault safety */
    if (face) {
        const WCHAR txt[] = L"Hello";
        UINT16 cl[8], gl[16];
        DWRITE_SHAPING_TEXT_PROPERTIES tp[8];
        DWRITE_SHAPING_GLYPH_PROPERTIES gp[16];
        UINT32 gc = 0;

        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, NULL, 0, 16,
            (UINT16 *)g_ro, tp, gl, gp, &gc) == E_INVALIDARG, "GetGlyphs(RO clusters)");
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, NULL, 0, 16,
            cl, (DWRITE_SHAPING_TEXT_PROPERTIES *)g_ro, gl, gp, &gc) == E_INVALIDARG, "GetGlyphs(RO tprops)");
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, NULL, 0, 16,
            cl, tp, (UINT16 *)g_ro, gp, &gc) == E_INVALIDARG, "GetGlyphs(RO glyphs)");
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, NULL, 0, 16,
            cl, tp, gl, (DWRITE_SHAPING_GLYPH_PROPERTIES *)g_ro, &gc) == E_INVALIDARG, "GetGlyphs(RO gprops)");
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, NULL, 0, 16,
            cl, tp, gl, gp, (UINT32 *)g_ro) == E_INVALIDARG, "GetGlyphs(RO gcount)");
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, (const DWRITE_TYPOGRAPHIC_FEATURES **)g_na, (const UINT32 *)g_na, 1, 16,
            cl, tp, gl, gp, &gc) == E_INVALIDARG, "GetGlyphs(NA features)");

        XMM_BEGIN();
        HRESULT hr = IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, face, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, NULL, 0, 16,
            cl, tp, gl, gp, &gc);
        XMM_CHECK("TextAnalyzer::GetGlyphs");
        CHECK(hr == S_OK && gc >= 5 && gc <= 16, "GetGlyphs happy hr=0x%lx gc=%u", (unsigned long)hr, gc);

        if (hr == S_OK && gc > 0) {
            FLOAT adv[16] = {0}, adv2[16] = {0};
            DWRITE_GLYPH_OFFSET off[16], off2[16];
            memset(off, 0, sizeof(off));
            memset(off2, 0, sizeof(off2));

            CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta, txt, cl, tp, 5, gl, gp, gc, face, 16.0f, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, 0,
                (FLOAT *)g_ro, off) == E_INVALIDARG, "GetGlyphPlacements(RO adv)");
            CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta, txt, cl, tp, 5, gl, gp, gc, face, 16.0f, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, 0,
                adv, (DWRITE_GLYPH_OFFSET *)g_ro) == E_INVALIDARG, "GetGlyphPlacements(RO off)");
            CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta, (const WCHAR *)g_na, cl, tp, 5, gl, gp, gc, face, 16.0f, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, 0,
                adv, off) == E_INVALIDARG, "GetGlyphPlacements(NA text)");
            CHECK(IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ta, txt, cl, tp, 5, gl, gp, gc, face, 16.0f, 1.0f, NULL, TRUE, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, 0,
                (FLOAT *)g_ro, off) == E_INVALIDARG, "GetGdiCompatibleGlyphPlacements(RO adv)");
            CHECK(IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ta, txt, cl, tp, 5, gl, gp, gc, face, 16.0f, 1.0f, (const DWRITE_MATRIX *)g_na, TRUE, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, 0,
                adv, off) == E_INVALIDARG, "GetGdiCompatibleGlyphPlacements(NA xform)");

            CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta, txt, cl, tp, 5, gl, gp, gc, face, 16.0f, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, 0,
                adv, off) == S_OK && adv[0] > 0.0f, "GetGlyphPlacements happy");
            CHECK(IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ta, txt, cl, tp, 5, gl, gp, gc, face, 16.0f, 1.0f, NULL, TRUE, FALSE, FALSE, &sink.last_sa, L"en-us", NULL, NULL, 0,
                adv2, off2) == S_OK && adv2[0] > 0.0f, "GetGdiCompatibleGlyphPlacements happy");

            /* IDWriteTextAnalyzer2 (src/dwrite_analysis.cpp) */
            IDWriteTextAnalyzer2 *ta2 = NULL;
            CHECK(IDWriteTextAnalyzer_QueryInterface(ta, &IID_IDWriteTextAnalyzer2, (void **)&ta2) == S_OK && ta2, "QI TextAnalyzer2");
            if (ta2) {
                /* GetScriptProperties */
                DWRITE_SCRIPT_PROPERTIES sp;
                XMM_BEGIN();
                CHECK(IDWriteTextAnalyzer2_GetScriptProperties(ta2, sink.last_sa, (DWRITE_SCRIPT_PROPERTIES *)g_ro) == E_INVALIDARG, "GetScriptProperties(RO)");
                CHECK(IDWriteTextAnalyzer2_GetScriptProperties(ta2, sink.last_sa, (DWRITE_SCRIPT_PROPERTIES *)g_na) == E_INVALIDARG, "GetScriptProperties(NA)");
                CHECK(IDWriteTextAnalyzer2_GetScriptProperties(ta2, sink.last_sa, &sp) == S_OK && sp.isoScriptNumber != 0, "GetScriptProperties happy");
                XMM_CHECK("GetScriptProperties");

                /* GetGlyphOrientationTransform (v2) */
                DWRITE_MATRIX mx;
                XMM_BEGIN();
                CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(ta2, DWRITE_GLYPH_ORIENTATION_ANGLE_90_DEGREES, FALSE, 0.0f, 0.0f, (DWRITE_MATRIX *)g_ro) == E_INVALIDARG, "GetGlyphOrientationTransform(RO)");
                CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(ta2, (DWRITE_GLYPH_ORIENTATION_ANGLE)99, FALSE, 0.0f, 0.0f, (DWRITE_MATRIX *)g_ro) == E_INVALIDARG, "GetGlyphOrientationTransform(bad angle, RO)");
                CHECK(IDWriteTextAnalyzer2_GetGlyphOrientationTransform(ta2, DWRITE_GLYPH_ORIENTATION_ANGLE_90_DEGREES, FALSE, 10.0f, 20.0f, &mx) == S_OK && fabsf(mx.m12 - 1.0f) < 1e-4f, "GetGlyphOrientationTransform happy");
                XMM_CHECK("GetGlyphOrientationTransform");

                /* GetBaseline multi-out */
                INT32 coord = 12345; BOOL ex = 7;
                CHECK(IDWriteTextAnalyzer2_GetBaseline(ta2, face, DWRITE_BASELINE_ROMAN, FALSE, TRUE, sink.last_sa, L"en-us", &coord, (BOOL *)g_ro) == E_INVALIDARG, "GetBaseline(valid, RO)");
                CHECK(coord == 12345, "GetBaseline clobbered coord on RO exists");
                CHECK(IDWriteTextAnalyzer2_GetBaseline(ta2, face, DWRITE_BASELINE_ROMAN, FALSE, TRUE, sink.last_sa, L"en-us", (INT32 *)g_ro, &ex) == E_INVALIDARG, "GetBaseline(RO, valid)");
                CHECK(ex == 7, "GetBaseline clobbered exists on RO coord");
                CHECK(IDWriteTextAnalyzer2_GetBaseline(ta2, face, DWRITE_BASELINE_ROMAN, FALSE, TRUE, sink.last_sa, (const WCHAR *)g_na, &coord, &ex) == E_INVALIDARG, "GetBaseline(NA locale)");
                CHECK(IDWriteTextAnalyzer2_GetBaseline(ta2, face, DWRITE_BASELINE_ROMAN, FALSE, TRUE, sink.last_sa, L"en-us", &coord, &ex) == S_OK, "GetBaseline happy");

                /* GetTextComplexity multi-out */
                BOOL simple = 7; UINT32 lread = 0x55AAu;
                CHECK(IDWriteTextAnalyzer2_GetTextComplexity(ta2, txt, 5, face, &simple, (UINT32 *)g_ro, NULL) == E_INVALIDARG, "GetTextComplexity(valid, RO)");
                CHECK(simple == 7, "GetTextComplexity clobbered simple on RO len_read");
                CHECK(IDWriteTextAnalyzer2_GetTextComplexity(ta2, txt, 5, face, (BOOL *)g_ro, &lread, NULL) == E_INVALIDARG, "GetTextComplexity(RO, valid)");
                CHECK(lread == 0x55AAu, "GetTextComplexity clobbered len_read on RO simple");
                CHECK(IDWriteTextAnalyzer2_GetTextComplexity(ta2, (const WCHAR *)g_na, 5, face, &simple, &lread, NULL) == E_INVALIDARG, "GetTextComplexity(NA text)");
                CHECK(IDWriteTextAnalyzer2_GetTextComplexity(ta2, txt, 5, face, &simple, &lread, (UINT16 *)g_ro) == E_INVALIDARG, "GetTextComplexity(RO glyphs)");
                UINT16 cg[8] = {0};
                CHECK(IDWriteTextAnalyzer2_GetTextComplexity(ta2, txt, 5, face, &simple, &lread, cg) == S_OK && simple && lread == 5, "GetTextComplexity happy");

                /* ApplyCharacterSpacing */
                CHECK(IDWriteTextAnalyzer2_ApplyCharacterSpacing(ta2, 1.0f, 1.0f, 0.0f, 5, gc, (const UINT16 *)g_na, adv, off, gp, adv2, off2) == E_INVALIDARG, "ApplyCharacterSpacing(NA clusters)");
                CHECK(IDWriteTextAnalyzer2_ApplyCharacterSpacing(ta2, 1.0f, 1.0f, 0.0f, 5, gc, cl, adv, off, gp, (FLOAT *)g_ro, off2) == E_INVALIDARG, "ApplyCharacterSpacing(RO out_adv)");
                CHECK(IDWriteTextAnalyzer2_ApplyCharacterSpacing(ta2, 1.0f, 1.0f, 0.0f, 5, gc, cl, adv, off, gp, adv2, (DWRITE_GLYPH_OFFSET *)g_ro) == E_INVALIDARG, "ApplyCharacterSpacing(RO out_off)");
                CHECK(IDWriteTextAnalyzer2_ApplyCharacterSpacing(ta2, 1.0f, 1.0f, 0.0f, 5, gc, cl, adv, off, gp, adv2, off2) == S_OK && adv2[0] > adv[0], "ApplyCharacterSpacing happy");

                /* GetJustificationOpportunities + JustifyGlyphAdvances + GetJustifiedGlyphs */
                DWRITE_JUSTIFICATION_OPPORTUNITY jo[16];
                CHECK(IDWriteTextAnalyzer2_GetJustificationOpportunities(ta2, face, 16.0f, sink.last_sa, 5, gc, txt, cl, (const DWRITE_SHAPING_GLYPH_PROPERTIES *)g_na, jo) == E_INVALIDARG, "GetJustificationOpportunities(NA props)");
                CHECK(IDWriteTextAnalyzer2_GetJustificationOpportunities(ta2, face, 16.0f, sink.last_sa, 5, gc, txt, cl, gp, (DWRITE_JUSTIFICATION_OPPORTUNITY *)g_ro) == E_INVALIDARG, "GetJustificationOpportunities(RO jo)");
                CHECK(IDWriteTextAnalyzer2_GetJustificationOpportunities(ta2, face, 16.0f, sink.last_sa, 5, gc, txt, cl, gp, jo) == S_OK, "GetJustificationOpportunities happy");

                CHECK(IDWriteTextAnalyzer2_JustifyGlyphAdvances(ta2, 120.0f, gc, (const DWRITE_JUSTIFICATION_OPPORTUNITY *)g_na, adv, off, adv2, off2) == E_INVALIDARG, "JustifyGlyphAdvances(NA jo)");
                CHECK(IDWriteTextAnalyzer2_JustifyGlyphAdvances(ta2, 120.0f, gc, jo, adv, off, (FLOAT *)g_ro, off2) == E_INVALIDARG, "JustifyGlyphAdvances(RO adv)");
                CHECK(IDWriteTextAnalyzer2_JustifyGlyphAdvances(ta2, 120.0f, gc, jo, adv, off, adv2, (DWRITE_GLYPH_OFFSET *)g_ro) == E_INVALIDARG, "JustifyGlyphAdvances(RO off)");
                CHECK(IDWriteTextAnalyzer2_JustifyGlyphAdvances(ta2, 120.0f, gc, jo, adv, off, adv2, off2) == S_OK, "JustifyGlyphAdvances happy");

                UINT32 actual_g = 999; UINT16 ocl[8], ogl[16]; FLOAT oadv[16]; DWRITE_GLYPH_OFFSET ooff[16];
                CHECK(IDWriteTextAnalyzer2_GetJustifiedGlyphs(ta2, face, 16.0f, sink.last_sa, 5, gc, 16, cl, gl, adv, adv2, off2, gp, (UINT32 *)g_ro, ocl, ogl, oadv, ooff) == E_INVALIDARG, "GetJustifiedGlyphs(RO actual)");
                CHECK(IDWriteTextAnalyzer2_GetJustifiedGlyphs(ta2, face, 16.0f, sink.last_sa, 5, gc, 16, cl, gl, adv, adv2, off2, gp, &actual_g, ocl, (UINT16 *)g_ro, oadv, ooff) == E_INVALIDARG, "GetJustifiedGlyphs(RO ogl)");
                CHECK(actual_g == 0, "GetJustifiedGlyphs did not clobber actual_g on RO ogl (got %u)", actual_g);
                CHECK(IDWriteTextAnalyzer2_GetJustifiedGlyphs(ta2, face, 16.0f, sink.last_sa, 5, gc, 16, cl, gl, adv, adv2, off2, gp, &actual_g, ocl, ogl, oadv, ooff) == S_OK && actual_g == gc, "GetJustifiedGlyphs happy");

                /* GetTypographicFeatures + CheckTypographicFeature */
                UINT32 atags = 0; DWRITE_FONT_FEATURE_TAG tags[32];
                CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(ta2, face, sink.last_sa, L"en-us", 32, (UINT32 *)g_ro, tags) == E_INVALIDARG, "GetTypographicFeatures(RO actual)");
                CHECK(IDWriteTextAnalyzer2_GetTypographicFeatures(ta2, face, sink.last_sa, L"en-us", 32, &atags, (DWRITE_FONT_FEATURE_TAG *)g_ro) == E_INVALIDARG, "GetTypographicFeatures(RO tags)");
                hr = IDWriteTextAnalyzer2_GetTypographicFeatures(ta2, face, sink.last_sa, L"en-us", 32, &atags, tags);
                CHECK(hr == S_OK || hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "GetTypographicFeatures happy hr=0x%lx", (unsigned long)hr);

                UINT8 app[16];
                CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sink.last_sa, L"en-us", DWRITE_FONT_FEATURE_TAG_KERNING, gc, (const UINT16 *)g_na, app) == E_INVALIDARG, "CheckTypographicFeature(NA glyphs)");
                CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sink.last_sa, L"en-us", DWRITE_FONT_FEATURE_TAG_KERNING, gc, gl, (UINT8 *)g_ro) == E_INVALIDARG, "CheckTypographicFeature(RO applies)");
                CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sink.last_sa, L"en-us", DWRITE_FONT_FEATURE_TAG_KERNING, gc, gl, app) == S_OK, "CheckTypographicFeature happy");

                IDWriteTextAnalyzer2_Release(ta2);
            }
        }
    }

    IDWriteTextAnalyzer_Release(ta);
}

static void test_layout(IDWriteFactory3 *f3)
{
    CHECK(IDWriteFactory3_CreateTextFormat(f3, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", (IDWriteTextFormat **)g_ro) == E_INVALIDARG, "CreateTextFormat(RO)");
    CHECK(IDWriteFactory3_CreateTextFormat(f3, (const WCHAR *)g_na, NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", (IDWriteTextFormat **)g_ro) == E_INVALIDARG, "CreateTextFormat(NA fam)");

    IDWriteTextFormat *fmt = NULL;
    CHECK(IDWriteFactory3_CreateTextFormat(f3, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt) == S_OK && fmt, "CreateTextFormat happy");
    if (!fmt) return;

    CHECK(IDWriteFactory3_CreateTextLayout(f3, L"Hello", 5, fmt, 200.0f, 100.0f, (IDWriteTextLayout **)g_ro) == E_INVALIDARG, "CreateTextLayout(RO)");
    CHECK(IDWriteFactory3_CreateTextLayout(f3, (const WCHAR *)g_na, 5, fmt, 200.0f, 100.0f, (IDWriteTextLayout **)g_ro) == E_INVALIDARG, "CreateTextLayout(NA text)");
    CHECK(IDWriteFactory3_CreateEllipsisTrimmingSign(f3, fmt, (IDWriteInlineObject **)g_ro) == E_INVALIDARG, "CreateEllipsisTrimmingSign(RO)");

    /* EllipsisSign fault-safety & refcount zero-leak */
    IDWriteInlineObject *ell = NULL;
    CHECK(IDWriteFactory3_CreateEllipsisTrimmingSign(f3, fmt, &ell) == S_OK && ell, "CreateEllipsisTrimmingSign happy");
    if (ell) {
        IDWriteInlineObject_AddRef(ell);
        ULONG rc0 = IDWriteInlineObject_Release(ell);
        CHECK(IDWriteInlineObject_QueryInterface(ell, &IID_IDWriteInlineObject, (void **)g_ro) == E_POINTER, "Ellipsis::QI(RO)");
        IDWriteInlineObject_AddRef(ell);
        ULONG rc1 = IDWriteInlineObject_Release(ell);
        CHECK(rc1 == rc0, "Ellipsis::QI leaked ref");
        CHECK(IDWriteInlineObject_GetMetrics(ell, (DWRITE_INLINE_OBJECT_METRICS *)g_ro) == E_INVALIDARG, "Ellipsis::GetMetrics(RO)");
        CHECK(IDWriteInlineObject_GetOverhangMetrics(ell, (DWRITE_OVERHANG_METRICS *)g_ro) == E_INVALIDARG, "Ellipsis::GetOverhangMetrics(RO)");
        DWRITE_BREAK_CONDITION bc = DWRITE_BREAK_CONDITION_CAN_BREAK;
        CHECK(IDWriteInlineObject_GetBreakConditions(ell, &bc, (DWRITE_BREAK_CONDITION *)g_ro) == E_INVALIDARG, "Ellipsis::GetBreakConditions(valid, RO)");
        CHECK(bc == DWRITE_BREAK_CONDITION_CAN_BREAK, "Ellipsis::GetBreakConditions clobbered before on RO after");
    }

    IDWriteTextLayout *lay = NULL;
    CHECK(IDWriteFactory3_CreateTextLayout(f3, L"Hello DirectWrite", 17, fmt, 300.0f, 100.0f, &lay) == S_OK && lay, "CreateTextLayout happy");
    if (lay) {
        /* Drawing effect refcount zero-leak on RO GetDrawingEffect */
        DummyEffect ef = { { &g_ef_vtbl }, 1 };
        DWRITE_TEXT_RANGE rng = { 0, 5 };
        CHECK(IDWriteTextLayout_SetDrawingEffect(lay, &ef.iface, rng) == S_OK, "SetDrawingEffect");
        LONG ef_refs = ef.refs;
        DWRITE_TEXT_RANGE r_sent = { 77, 88 };
        CHECK(IDWriteTextLayout_GetDrawingEffect(lay, 0, (IUnknown **)g_ro, &r_sent) == E_INVALIDARG, "GetDrawingEffect(RO, valid)");
        CHECK(ef.refs == ef_refs && r_sent.startPosition == 77, "GetDrawingEffect leaked ref or clobbered range");

        /* Metrics & HitTest fault safety + multi-out non-clobber */
        XMM_BEGIN();
        CHECK(IDWriteTextLayout_GetMetrics(lay, (DWRITE_TEXT_METRICS *)g_ro) == E_INVALIDARG, "GetMetrics(RO)");
        CHECK(IDWriteTextLayout_GetOverhangMetrics(lay, (DWRITE_OVERHANG_METRICS *)g_ro) == E_INVALIDARG, "GetOverhangMetrics(RO)");
        CHECK(IDWriteTextLayout_DetermineMinWidth(lay, (FLOAT *)g_ro) == E_INVALIDARG, "DetermineMinWidth(RO)");

        UINT32 lc_sent = 0x42424242u;
        CHECK(IDWriteTextLayout_GetLineMetrics(lay, (DWRITE_LINE_METRICS *)g_ro, 4, &lc_sent) == E_INVALIDARG, "GetLineMetrics(RO m, max=4)");
        CHECK(lc_sent == 0x42424242u, "GetLineMetrics clobbered count on RO m (got 0x%x)", lc_sent);
        CHECK(IDWriteTextLayout_GetLineMetrics(lay, NULL, 0, (UINT32 *)g_ro) == E_INVALIDARG, "GetLineMetrics(RO count)");

        UINT32 cc_sent = 0x31313131u;
        CHECK(IDWriteTextLayout_GetClusterMetrics(lay, (DWRITE_CLUSTER_METRICS *)g_ro, 32, &cc_sent) == E_INVALIDARG, "GetClusterMetrics(RO m, max=32)");
        CHECK(cc_sent == 0x31313131u, "GetClusterMetrics clobbered count on RO m (got 0x%x)", cc_sent);

        FLOAT hx = 1.5f, hy = 2.5f; DWRITE_HIT_TEST_METRICS htm;
        CHECK(IDWriteTextLayout_HitTestTextPosition(lay, 0, FALSE, &hx, &hy, (DWRITE_HIT_TEST_METRICS *)g_ro) == E_INVALIDARG, "HitTestTextPosition(RO m)");
        CHECK(hx == 1.5f && hy == 2.5f, "HitTestTextPosition clobbered x/y on RO m");

        BOOL tr = 5, ins = 6;
        CHECK(IDWriteTextLayout_HitTestPoint(lay, 5.0f, 5.0f, &tr, &ins, (DWRITE_HIT_TEST_METRICS *)g_ro) == E_INVALIDARG, "HitTestPoint(RO m)");
        CHECK(tr == 5 && ins == 6, "HitTestPoint clobbered tr/ins on RO m");

        UINT32 hrc = 0x99u;
        CHECK(IDWriteTextLayout_HitTestTextRange(lay, 0, 5, 0.0f, 0.0f, (DWRITE_HIT_TEST_METRICS *)g_ro, 4, &hrc) == E_INVALIDARG, "HitTestTextRange(RO m)");
        CHECK(hrc == 0, "HitTestTextRange left non-zero count on RO m (got %u)", hrc);
        XMM_CHECK("TextLayout fault checks");

        /* Happy path layout round-trip */
        DWRITE_TEXT_METRICS tm; DWRITE_LINE_METRICS lm[4]; UINT32 lcnt = 0;
        DWRITE_CLUSTER_METRICS cm[32]; UINT32 ccnt = 0;
        FLOAT minw = 0.0f;
        CHECK(IDWriteTextLayout_GetMetrics(lay, &tm) == S_OK && tm.lineCount >= 1 && tm.width > 0.0f, "GetMetrics happy");
        CHECK(IDWriteTextLayout_GetLineMetrics(lay, lm, 4, &lcnt) == S_OK && lcnt == tm.lineCount, "GetLineMetrics happy");
        CHECK(IDWriteTextLayout_GetClusterMetrics(lay, cm, 32, &ccnt) == S_OK && ccnt == 17, "GetClusterMetrics happy");
        CHECK(IDWriteTextLayout_DetermineMinWidth(lay, &minw) == S_OK && minw > 0.0f, "DetermineMinWidth happy");
        CHECK(IDWriteTextLayout_HitTestTextPosition(lay, 2, FALSE, &hx, &hy, &htm) == S_OK, "HitTestTextPosition happy");
        CHECK(IDWriteTextLayout_HitTestPoint(lay, hx, hy, &tr, &ins, &htm) == S_OK, "HitTestPoint happy");
        DWRITE_HIT_TEST_METRICS rhtm[4]; UINT32 rcnt = 0;
        CHECK(IDWriteTextLayout_HitTestTextRange(lay, 0, 5, 0.0f, 0.0f, rhtm, 4, &rcnt) == S_OK && rcnt >= 1, "HitTestTextRange happy");

        /* IDWriteTextLayout3::GetLineMetrics(DWRITE_LINE_METRICS1*) */
        IDWriteTextLayout3 *lay3 = NULL;
        if (SUCCEEDED(IDWriteTextLayout_QueryInterface(lay, &IID_IDWriteTextLayout3, (void **)&lay3)) && lay3) {
            UINT32 lc3 = 0x56565656u;
            CHECK(IDWriteTextLayout3_GetLineMetrics(lay3, (DWRITE_LINE_METRICS1 *)g_ro, 4, &lc3) == E_INVALIDARG, "GetLineMetrics1(RO m)");
            CHECK(lc3 == 0x56565656u, "GetLineMetrics1 clobbered count on RO m");
            DWRITE_LINE_METRICS1 lm1[4];
            CHECK(IDWriteTextLayout3_GetLineMetrics(lay3, lm1, 4, &lc3) == S_OK && lc3 >= 1, "GetLineMetrics1 happy");
            IDWriteTextLayout3_Release(lay3);
        }

        IDWriteTextLayout_Release(lay);
        CHECK(ef.refs == 1, "TextLayout release leaked DrawingEffect ref (%ld)", (long)ef.refs);
    }
    if (ell) IDWriteInlineObject_Release(ell);
    IDWriteTextFormat_Release(fmt);
}

int main(void)
{
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro && g_na, "VirtualAlloc ro/na pages");
    if (!g_ro || !g_na) return 1;

    HMODULE hm = LoadLibraryA("dwrite.dll");
    CHECK(hm != NULL, "LoadLibraryA(dwrite.dll)");
    typedef HRESULT (WINAPI *pfn_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pfn_create_t pCreate = hm ? (pfn_create_t)GetProcAddress(hm, "DWriteCreateFactory") : NULL;
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!pCreate) return 1;

    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(hr == S_OK && f3 != NULL, "DWriteCreateFactory(IDWriteFactory3) hr=0x%lx", (unsigned long)hr);
    if (f3) {
        IDWriteFontFace *face = get_system_face(f3);
        CHECK(face != NULL, "get_system_face");
        test_fontset(f3, face);
        test_fallback(f3);
        test_text_and_analysis(f3, face);
        test_layout(f3);
        if (face) IDWriteFontFace_Release(face);
        IDWriteFactory3_Release(f3);
    }

    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM27_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM27_1440 OK\n");
    return 0;
}
